#[cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use anyhow::Context;

#[cfg(target_os = "linux")]
use crate::worker::erofs_store::MkfsErofsPacker;

pub const MIN_FIRECRACKER_VERSION: (u32, u32, u32) = (1, 16, 2);

#[cfg(target_os = "linux")]
const FIRECRACKER_FALLBACK_PATHS: &[&str] = &["/usr/local/bin/firecracker", "/usr/bin/firecracker"];
#[cfg(target_os = "linux")]
const JAILER_FALLBACK_PATHS: &[&str] = &["/usr/local/bin/jailer", "/usr/bin/jailer"];
#[cfg(target_os = "linux")]
const MKFS_EXT4_FALLBACK_PATHS: &[&str] =
    &["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4", "/usr/bin/mkfs.ext4"];

#[derive(Debug, Clone)]
pub struct KvmHostProbeConfig<'a> {
    pub toolchains_dir: &'a Path,
    pub base_dir: &'a Path,
    pub chroot_base_dir: &'a Path,
    pub kernel_path: &'a Path,
    pub rootfs_path: &'a Path,
    pub explicit_firecracker: Option<&'a Path>,
    pub explicit_jailer: Option<&'a Path>,
    pub explicit_mkfs_erofs: Option<&'a Path>,
    pub explicit_mkfs_ext4: Option<&'a Path>,
    /// Default `true` in production; set `false` only in unprivileged unit/E2E tests without `/dev/kvm`.
    pub check_kvm_device: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvmHostProbeResult {
    pub firecracker_path: PathBuf,
    pub firecracker_version: (u32, u32, u32),
    pub jailer_path: PathBuf,
    pub jailer_version: (u32, u32, u32),
    pub mkfs_erofs_path: PathBuf,
    pub mkfs_ext4_path: PathBuf,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub fs_dev_id: u64,
}

/// Parses the first line of `firecracker --version` / `jailer --version` (e.g.,
/// `"Firecracker v1.16.2\n..."`, `"Jailer v1.16.2-dev+abc"`) into `(major, minor, patch)`.
pub fn parse_firecracker_semver(output: &str) -> anyhow::Result<(u32, u32, u32)> {
    let first_line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow::anyhow!("empty version output"))?;

    let token = first_line
        .split_whitespace()
        .find(|part| {
            let s = part.strip_prefix('v').or_else(|| part.strip_prefix('V')).unwrap_or(part);
            s.chars().next().is_some_and(|c| c.is_ascii_digit()) && s.contains('.')
        })
        .ok_or_else(|| anyhow::anyhow!("no semver token found in version line {first_line:?}"))?;

    let stripped = token
        .strip_prefix('v')
        .or_else(|| token.strip_prefix('V'))
        .unwrap_or(token);
    let core = stripped.split(['-', '+']).next().unwrap_or(stripped);
    let mut parts = core.split('.');
    let major = parse_u32_part(parts.next(), first_line)?;
    let minor = parse_u32_part(parts.next(), first_line)?;
    let patch = parse_u32_part(parts.next(), first_line)?;
    if parts.next().is_some() {
        anyhow::bail!("unexpected extra semver component in version line {first_line:?}");
    }
    Ok((major, minor, patch))
}

fn parse_u32_part(part: Option<&str>, line: &str) -> anyhow::Result<u32> {
    let raw = part.ok_or_else(|| anyhow::anyhow!("incomplete semver in version line {line:?}"))?;
    anyhow::ensure!(
        !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
        "non-numeric semver component {raw:?} in version line {line:?}"
    );
    raw.parse::<u32>()
        .with_context(|| format!("invalid semver component {raw:?} in version line {line:?}"))
}

/// Pure helper verifying all `(label, dev_id)` pairs share the exact same filesystem device ID.
pub fn verify_same_filesystem_dev_ids(entries: &[(&str, u64)]) -> anyhow::Result<u64> {
    let (first_label, first_dev) = entries
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("filesystem device list must not be empty"))?;
    for &(label, dev) in &entries[1..] {
        anyhow::ensure!(
            dev == first_dev,
            "KVM directory '{label}' is on filesystem device {dev}, expected same filesystem as '{first_label}' ({first_dev})"
        );
    }
    Ok(first_dev)
}

#[cfg(target_os = "linux")]
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(target_os = "linux")]
fn find_executable_in_path_env(name: &Path, path_env: &OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    find_executable_in_path_env(name, &path_env)
}

#[cfg(target_os = "linux")]
fn probe_executable(
    binary_name: &str,
    explicit_path: Option<&Path>,
    fallback_paths: &[&str],
) -> anyhow::Result<PathBuf> {
    let candidate = match explicit_path {
        Some(path) => {
            anyhow::ensure!(!path.as_os_str().is_empty(), "{binary_name} path must not be empty");
            if path.components().count() == 1 && !path.is_absolute() {
                find_executable_in_path(path).ok_or_else(|| {
                    anyhow::anyhow!("{binary_name} not found at {:?} on PATH", path)
                })?
            } else {
                path.to_path_buf()
            }
        }
        None => find_executable_in_path(Path::new(binary_name))
            .or_else(|| {
                fallback_paths
                    .iter()
                    .map(Path::new)
                    .find(|p| is_executable_file(p))
                    .map(Path::to_path_buf)
            })
            .ok_or_else(|| anyhow::anyhow!("{binary_name} not found in PATH or standard locations"))?,
    };

    let canon = std::fs::canonicalize(&candidate).with_context(|| {
        format!(
            "{binary_name} not found or unreadable at {}",
            candidate.display()
        )
    })?;
    anyhow::ensure!(
        is_executable_file(&canon),
        "{binary_name} at {} is not an executable regular file",
        canon.display()
    );
    Ok(canon)
}

#[cfg(target_os = "linux")]
fn probe_firecracker_tool_version(binary_name: &str, bin_path: &Path) -> anyhow::Result<(u32, u32, u32)> {
    let output = Command::new(bin_path)
        .arg("--version")
        .output()
        .with_context(|| format!("failed to execute {binary_name} --version at {}", bin_path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::bail!(
            "{binary_name} --version failed (status {:?}): stdout={}, stderr={}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = parse_firecracker_semver(&stdout).with_context(|| {
        format!(
            "failed to parse {binary_name} --version output from {}",
            bin_path.display()
        )
    })?;
    anyhow::ensure!(
        version >= MIN_FIRECRACKER_VERSION,
        "{binary_name} version {}.{}.{} is below minimum required {}.{}.{} (CVE-2026-122192 / CVE-2026-1386)",
        version.0,
        version.1,
        version.2,
        MIN_FIRECRACKER_VERSION.0,
        MIN_FIRECRACKER_VERSION.1,
        MIN_FIRECRACKER_VERSION.2
    );
    Ok(version)
}

#[cfg(target_os = "linux")]
fn check_dev_kvm_rw() -> anyhow::Result<()> {
    use std::os::unix::io::FromRawFd as _;
    loop {
        let fd = unsafe {
            libc::open(
                c"/dev/kvm".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            let _owned = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) };
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err).context(
            "failed to open /dev/kvm with O_RDWR (ensure KVM is enabled and permissions allow access)",
        );
    }
}

/// Fail-closed host probe verifying KVM, Firecracker >= 1.16.2, jailer >= 1.16.2,
/// `mkfs.erofs`, `mkfs.ext4`, kernel/rootfs files, and single-FS `st_dev` invariants.
pub fn probe_kvm_host_prerequisites(cfg: &KvmHostProbeConfig<'_>) -> anyhow::Result<KvmHostProbeResult> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        anyhow::bail!("KVM microVM execution requires Linux");
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;

        #[cfg(not(target_endian = "little"))]
        anyhow::bail!("KVM microVM execution requires a little-endian host");

        let arch = std::env::consts::ARCH;
        anyhow::ensure!(
            matches!(arch, "x86_64" | "aarch64"),
            "KVM microVM execution requires x86_64 or aarch64, got {arch}"
        );

        if cfg.check_kvm_device {
            check_dev_kvm_rw()?;
        }

        let firecracker_path = probe_executable(
            "firecracker",
            cfg.explicit_firecracker,
            FIRECRACKER_FALLBACK_PATHS,
        )?;
        let firecracker_version =
            probe_firecracker_tool_version("firecracker", &firecracker_path)?;

        let jailer_path =
            probe_executable("jailer", cfg.explicit_jailer, JAILER_FALLBACK_PATHS)?;
        let jailer_version = probe_firecracker_tool_version("jailer", &jailer_path)?;

        anyhow::ensure!(
            (firecracker_version.0, firecracker_version.1)
                == (jailer_version.0, jailer_version.1),
            "firecracker ({}.{}.{}) and jailer ({}.{}.{}) major.minor versions must match",
            firecracker_version.0,
            firecracker_version.1,
            firecracker_version.2,
            jailer_version.0,
            jailer_version.1,
            jailer_version.2
        );

        let mkfs_erofs_path = MkfsErofsPacker::probe(cfg.explicit_mkfs_erofs)?
            .mkfs_bin()
            .to_path_buf();
        let mkfs_ext4_path =
            probe_executable("mkfs.ext4", cfg.explicit_mkfs_ext4, MKFS_EXT4_FALLBACK_PATHS)?;

        let kernel_meta = std::fs::metadata(cfg.kernel_path).with_context(|| {
            format!(
                "KVM guest kernel not accessible at {}",
                cfg.kernel_path.display()
            )
        })?;
        anyhow::ensure!(
            kernel_meta.is_file(),
            "KVM guest kernel {} is not a regular file",
            cfg.kernel_path.display()
        );
        let kernel_path = std::fs::canonicalize(cfg.kernel_path).with_context(|| {
            format!("failed to canonicalize {}", cfg.kernel_path.display())
        })?;

        let rootfs_meta = std::fs::metadata(cfg.rootfs_path).with_context(|| {
            format!(
                "KVM guest rootfs not accessible at {}",
                cfg.rootfs_path.display()
            )
        })?;
        anyhow::ensure!(
            rootfs_meta.is_file(),
            "KVM guest rootfs {} is not a regular file",
            cfg.rootfs_path.display()
        );
        let rootfs_path = std::fs::canonicalize(cfg.rootfs_path).with_context(|| {
            format!("failed to canonicalize {}", cfg.rootfs_path.display())
        })?;

        let mut dev_entries = Vec::with_capacity(5);
        for (label, dir) in [
            ("toolchains_dir", cfg.toolchains_dir),
            ("base_dir", cfg.base_dir),
            ("chroot_base_dir", cfg.chroot_base_dir),
        ] {
            let meta = std::fs::metadata(dir).with_context(|| {
                format!("KVM {label} directory {} does not exist or is unreadable", dir.display())
            })?;
            anyhow::ensure!(
                meta.is_dir(),
                "KVM {label} {} is not a directory",
                dir.display()
            );
            dev_entries.push((label, meta.dev()));
        }
        dev_entries.push(("kernel_path", kernel_meta.dev()));
        dev_entries.push(("rootfs_path", rootfs_meta.dev()));
        let fs_dev_id = verify_same_filesystem_dev_ids(&dev_entries)?;

        Ok(KvmHostProbeResult {
            firecracker_path,
            firecracker_version,
            jailer_path,
            jailer_version,
            mkfs_erofs_path,
            mkfs_ext4_path,
            kernel_path,
            rootfs_path,
            fs_dev_id,
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn parse_firecracker_semver_and_same_fs_enforce_min_1_16_2() {
        assert_eq!(parse_firecracker_semver("Firecracker v1.16.2").unwrap(), (1, 16, 2));
        assert_eq!(
            parse_firecracker_semver("Jailer v1.16.2-dev+abc\nSupported features: none\n")
                .unwrap(),
            (1, 16, 2)
        );
        assert_eq!(
            parse_firecracker_semver("Firecracker v1.17.0\n").unwrap(),
            (1, 17, 0)
        );
        assert!(parse_firecracker_semver("Firecracker v1.16.2").unwrap() >= MIN_FIRECRACKER_VERSION);
        assert!(parse_firecracker_semver("Firecracker v1.16.1").unwrap() < MIN_FIRECRACKER_VERSION);
        assert!(parse_firecracker_semver("Firecracker v1.14.0").unwrap() < MIN_FIRECRACKER_VERSION);

        assert!(parse_firecracker_semver("").is_err());
        assert!(parse_firecracker_semver("Firecracker v1.16").is_err());
        assert!(parse_firecracker_semver("Firecracker v1.16.x").is_err());
        assert!(parse_firecracker_semver("no version here").is_err());

        assert_eq!(
            verify_same_filesystem_dev_ids(&[
                ("toolchains_dir", 42),
                ("base_dir", 42),
                ("chroot_base_dir", 42),
            ])
            .unwrap(),
            42
        );
        let err = verify_same_filesystem_dev_ids(&[
            ("toolchains_dir", 42),
            ("base_dir", 42),
            ("chroot_base_dir", 99),
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("chroot_base_dir"),
            "unexpected error: {err}"
        );
        assert!(verify_same_filesystem_dev_ids(&[]).is_err());
    }
}
