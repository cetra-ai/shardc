use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::config::{
    MAX_FIRECRACKER_VCPUS, MIN_VM_MEM_MIB, MAX_VM_MEM_MIB, MAX_VM_SCRATCH_SIZE_MIB,
    MIN_VM_SCRATCH_SIZE_MIB,
};
use crate::guest_proto::GUEST_TOOLCHAIN_SLOT_COUNT;
#[cfg(target_os = "linux")]
use crate::worker::cgroup::{
    CgroupCpuController, compute_jobs_memory_max_bytes, parse_meminfo_total_bytes,
    parse_memory_events_oom_killed,
};
use crate::worker::erofs_store::{STUB_EROFS_FILENAME, is_valid_erofs_hash};
use crate::worker::kvm_probe::verify_same_filesystem_dev_ids;
use crate::worker::safe_fs;
use crate::worker::vmm_launcher_proto::{
    LAUNCHER_PROTOCOL_VERSION, LauncherRequest, LauncherResponse, MAX_LAUNCHER_FRAME_BYTES,
    SpawnVmMode, VmCgroupStatus, is_valid_vm_id,
};

pub const DEFAULT_API_SOCK_READY_TIMEOUT: Duration = Duration::from_secs(10);

const RPC_IO_TIMEOUT: Duration = Duration::from_secs(15);
const VSOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const SUN_PATH_MAX_BYTES: usize = 108;

#[cfg(target_os = "linux")]
const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;

#[derive(Debug, Clone)]
pub struct VmmLauncherConfig {
    pub socket_path: PathBuf,
    pub kvm_data_dir: PathBuf, // contains toolchains/, base/, chroots/ on ONE filesystem
    pub kernel_path: PathBuf,  // default <base_dir>/<vmlinux-x86_64|Image-aarch64>
    pub rootfs_path: PathBuf,  // default <base_dir>/rootfs-<arch>.erofs
    pub firecracker_path: PathBuf,
    pub jailer_path: PathBuf,
    pub mkfs_ext4_path: PathBuf,
    pub allowed_worker_uid: u32,
    pub allowed_worker_gid: u32,
    /// MUST be `false` in production `Command::VmmLauncher` CLI; only `true` in root-run test harnesses.
    pub allow_root_worker: bool,
    pub vm_uid_base: u32,
    pub vm_uid_count: u32,
    pub parent_cgroup_rel: String,
    pub vmm_memory_max_fraction: f64,
    pub vmm_overhead_mib: u64,
    pub api_sock_ready_timeout: Duration,
}

impl VmmLauncherConfig {
    /// Validates launcher configuration invariants:
    /// - `allowed_worker_uid > 0 || allow_root_worker`
    /// - `vm_uid_base >= 1000`, `vm_uid_count >= 1`, `vm_uid_base + vm_uid_count` does not overflow
    /// - `!(vm_uid_base..end_uid).contains(&allowed_worker_uid)`
    /// - non-empty `parent_cgroup_rel` containing only `Component::Normal` segments
    /// - `vmm_memory_max_fraction` finite and within `0.10..=0.95`
    /// - `firecracker_path`, `kernel_path`, and `rootfs_path` each have a valid `file_name()` and
    ///   non-empty `parent()`.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.allowed_worker_uid > 0 || self.allow_root_worker,
            "allowed_worker_uid must be > 0 unless allow_root_worker is enabled"
        );
        anyhow::ensure!(
            self.vm_uid_base >= 1000,
            "vm_uid_base must be >= 1000, got {}",
            self.vm_uid_base
        );
        anyhow::ensure!(
            self.vm_uid_count >= 1,
            "vm_uid_count must be >= 1, got {}",
            self.vm_uid_count
        );
        let end_uid = self
            .vm_uid_base
            .checked_add(self.vm_uid_count)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "vm_uid_base ({}) + vm_uid_count ({}) overflows u32",
                    self.vm_uid_base,
                    self.vm_uid_count
                )
            })?;
        anyhow::ensure!(
            !(self.vm_uid_base..end_uid).contains(&self.allowed_worker_uid),
            "allowed_worker_uid ({}) must not overlap VM UID range {}..{}",
            self.allowed_worker_uid,
            self.vm_uid_base,
            end_uid
        );

        anyhow::ensure!(
            !self.parent_cgroup_rel.is_empty()
                && !self.parent_cgroup_rel.starts_with('/')
                && !self.parent_cgroup_rel.ends_with('/')
                && !self.parent_cgroup_rel.contains('\0')
                && !self
                    .parent_cgroup_rel
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == ".."),
            "parent_cgroup_rel {:?} must be a non-empty relative path",
            self.parent_cgroup_rel
        );
        let mut cgroup_parts = Path::new(&self.parent_cgroup_rel).components().peekable();
        anyhow::ensure!(
            cgroup_parts.peek().is_some()
                && cgroup_parts.all(|c| matches!(c, Component::Normal(_))),
            "parent_cgroup_rel {:?} must contain only normal path components",
            self.parent_cgroup_rel
        );

        anyhow::ensure!(
            self.vmm_memory_max_fraction.is_finite()
                && (0.10..=0.95).contains(&self.vmm_memory_max_fraction),
            "vmm_memory_max_fraction ({}) must be finite and within 0.10..=0.95",
            self.vmm_memory_max_fraction
        );

        for (label, path) in [
            ("firecracker_path", &self.firecracker_path),
            ("kernel_path", &self.kernel_path),
            ("rootfs_path", &self.rootfs_path),
        ] {
            let has_name = path.file_name().is_some_and(|n| !n.is_empty());
            let has_parent = path.parent().is_some_and(|p| !p.as_os_str().is_empty());
            anyhow::ensure!(
                has_name && has_parent,
                "{label} ({}) must have a valid file_name and non-empty parent",
                path.display()
            );
        }

        Ok(())
    }

    pub fn toolchains_dir(&self) -> PathBuf {
        self.kvm_data_dir.join("toolchains")
    }

    pub fn base_dir(&self) -> PathBuf {
        self.kvm_data_dir.join("base")
    }

    pub fn chroots_dir(&self) -> PathBuf {
        self.kvm_data_dir.join("chroots")
    }

    pub fn scratch_template_path(&self, size_mib: u64) -> PathBuf {
        self.base_dir()
            .join(format!("scratch-template-{size_mib}mib.ext4"))
    }

    fn exec_basename(&self) -> anyhow::Result<&OsStr> {
        self.firecracker_path
            .file_name()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "firecracker_path {} has no valid file name",
                    self.firecracker_path.display()
                )
            })
    }
}

pub trait VmmLauncherOps: Send + Sync {
    fn setup_parent_cgroup(&self, cfg: &VmmLauncherConfig) -> anyhow::Result<()>;
    fn create_scratch_template(
        &self,
        template_path: &Path,
        size_mib: u64,
        mkfs_ext4_path: &Path,
    ) -> anyhow::Result<()>;
    fn clone_scratch_disk(
        &self,
        template_path: &Path,
        dst_path: &Path,
        size_mib: u64,
        vm_uid: u32,
        vm_gid: u32,
    ) -> anyhow::Result<()>;
    /// Symlink-safe ownership change (`lchown` / `fchownat(..., AT_SYMLINK_NOFOLLOW)` — NEVER symlink-following!).
    fn chown_path_nofollow(&self, path: &Path, uid: u32, gid: u32) -> anyhow::Result<()>;
    /// Ownership change directly on an already-opened verified `File` fd (`fchown`) for `PromoteBaseSnapshot`.
    fn fchown_file(&self, file: &File, uid: u32, gid: u32) -> anyhow::Result<()>;
    fn spawn_jailed_firecracker(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        vm_uid: u32,
        vm_gid: u32,
        mem_size_mib: u32,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Child>;
    fn update_vm_cpu_max(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        cpu_slots: u32,
    ) -> anyhow::Result<()>;
    fn query_vm_cgroup_status(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
    ) -> anyhow::Result<VmCgroupStatus>;
    fn kill_and_remove_vm_cgroup(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        child: Option<&mut Child>,
    ) -> anyhow::Result<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealVmmLauncherOps;

#[cfg(unix)]
fn fchmod_fd(fd: std::os::unix::io::RawFd, mode: u32) -> io::Result<()> {
    loop {
        if unsafe { libc::fchmod(fd, mode as libc::mode_t) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
mod linux_ops {
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io::{self, ErrorKind};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use anyhow::Context as _;

    use super::{
        CgroupCpuController, FICLONE, MAX_VM_SCRATCH_SIZE_MIB, MIN_VM_SCRATCH_SIZE_MIB,
        VmCgroupStatus, VmmLauncherConfig, compute_jobs_memory_max_bytes, fchmod_fd, is_valid_vm_id,
        parse_meminfo_total_bytes, parse_memory_events_oom_killed,
    };

    const REQUIRED_CONTROLLERS: &[&str] = &["cpu", "memory", "pids"];

    fn write_ignore_not_found(path: &Path, content: &[u8]) -> anyhow::Result<()> {
        use std::io::Write as _;
        // Open without `O_CREAT` so missing optional kernfs/cgroupfs knobs return `ENOENT`, not `EACCES`.
        let mut file = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(e).with_context(|| format!("failed opening {}", path.display()));
            }
        };
        file.write_all(content)
            .with_context(|| format!("failed writing {}", path.display()))
    }

    fn enable_subtree_controllers(dir: &Path, required: &[&str]) -> anyhow::Result<()> {
        let controllers_path = dir.join("cgroup.controllers");
        let controllers_raw = std::fs::read_to_string(&controllers_path)
            .with_context(|| format!("failed reading {}", controllers_path.display()))?;
        let available: Vec<&str> = controllers_raw.split_whitespace().collect();
        for ctrl in required {
            anyhow::ensure!(
                available.contains(ctrl),
                "cgroup v2 '{ctrl}' controller not available in {}",
                controllers_path.display()
            );
        }

        let subtree_path = dir.join("cgroup.subtree_control");
        let enabled_raw = std::fs::read_to_string(&subtree_path)
            .with_context(|| format!("failed reading {}", subtree_path.display()))?;
        let enabled: Vec<&str> = enabled_raw.split_whitespace().collect();
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|ctrl| !enabled.contains(ctrl))
            .collect();
        if !missing.is_empty() {
            let mut enable_str = String::new();
            for (idx, ctrl) in missing.iter().enumerate() {
                if idx > 0 {
                    enable_str.push(' ');
                }
                enable_str.push('+');
                enable_str.push_str(ctrl);
            }
            enable_str.push('\n');
            std::fs::write(&subtree_path, &enable_str).with_context(|| {
                format!(
                    "failed enabling {} in {}",
                    enable_str.trim(),
                    subtree_path.display()
                )
            })?;
        }
        Ok(())
    }

    fn effective_memory_ceiling_bytes(parent_cgroup_dir: &Path) -> anyhow::Result<u64> {
        let meminfo = std::fs::read_to_string("/proc/meminfo")
            .context("failed reading /proc/meminfo for VMM cgroup memory.max")?;
        let mut ceiling = parse_meminfo_total_bytes(&meminfo)
            .ok_or_else(|| anyhow::anyhow!("missing MemTotal in /proc/meminfo"))?;
        let cgroup_root = Path::new("/sys/fs/cgroup");
        let mut cur = parent_cgroup_dir.parent();
        while let Some(dir) = cur {
            if dir == cgroup_root {
                break;
            }
            if let Ok(raw) = std::fs::read_to_string(dir.join("memory.max"))
                && let Ok(limit) = raw.trim().parse::<u64>()
                && limit > 0
            {
                ceiling = ceiling.min(limit);
            }
            cur = dir.parent();
        }
        Ok(ceiling)
    }

    pub(super) fn setup_parent_cgroup(cfg: &VmmLauncherConfig) -> anyhow::Result<()> {
        let cgroup_root = Path::new("/sys/fs/cgroup");
        anyhow::ensure!(
            cgroup_root.join("cgroup.controllers").exists(),
            "cgroup v2 unified hierarchy not found at /sys/fs/cgroup/cgroup.controllers"
        );

        let mut cur_dir = cgroup_root.to_path_buf();
        for comp in Path::new(&cfg.parent_cgroup_rel).components() {
            enable_subtree_controllers(&cur_dir, REQUIRED_CONTROLLERS)?;
            cur_dir = cur_dir.join(comp.as_os_str());
            match std::fs::create_dir(&cur_dir) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed creating parent cgroup {}", cur_dir.display())
                    });
                }
            }
        }

        // Enable controllers on /sys/fs/cgroup/<parent_cgroup_rel>/cgroup.subtree_control itself
        // so `jailer --parent-cgroup <parent>` can create per-VM children with cpu/memory limits.
        enable_subtree_controllers(&cur_dir, REQUIRED_CONTROLLERS)?;

        let ceiling = effective_memory_ceiling_bytes(&cur_dir)?;
        let bps = (cfg.vmm_memory_max_fraction.clamp(0.10, 0.95) * 10_000.0).round() as u16;
        let cap = compute_jobs_memory_max_bytes(ceiling, bps).ok_or_else(|| {
            anyhow::anyhow!(
                "failed computing VMM parent cgroup memory.max from ceiling {ceiling} and bps {bps}"
            )
        })?;
        let mem_max_path = cur_dir.join("memory.max");
        std::fs::write(&mem_max_path, format!("{cap}\n"))
            .with_context(|| format!("failed writing {}", mem_max_path.display()))?;
        write_ignore_not_found(&cur_dir.join("memory.swap.max"), b"0\n")?;

        Ok(())
    }

    pub(super) fn create_scratch_template(
        template_path: &Path,
        size_mib: u64,
        mkfs_ext4_path: &Path,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            (MIN_VM_SCRATCH_SIZE_MIB..=MAX_VM_SCRATCH_SIZE_MIB).contains(&size_mib),
            "scratch size_mib {size_mib} out of bounds {MIN_VM_SCRATCH_SIZE_MIB}..={MAX_VM_SCRATCH_SIZE_MIB}"
        );
        let total_bytes = size_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("scratch size_mib {size_mib} overflows u64"))?;
        let parent = template_path.parent().ok_or_else(|| {
            anyhow::anyhow!("scratch template path {} has no parent", template_path.display())
        })?;
        let tmp_path = parent.join(format!(
            ".scratch-template-{size_mib}mib.tmp.{}",
            std::process::id()
        ));
        match std::fs::remove_file(&tmp_path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed clearing stale temp template {}", tmp_path.display())
                });
            }
        }

        let res = (|| -> anyhow::Result<()> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed creating temp template {}", tmp_path.display()))?;
            file.set_len(total_bytes).with_context(|| {
                format!(
                    "failed sizing sparse scratch template {} to {total_bytes} bytes",
                    tmp_path.display()
                )
            })?;
            drop(file);

            let output = Command::new(mkfs_ext4_path)
                .args([
                    "-F",
                    "-q",
                    "-m",
                    "0",
                    "-O",
                    "^has_journal",
                    "-E",
                    "lazy_itable_init=0,lazy_journal_init=0,nodiscard",
                    "-L",
                    "shardc-scratch",
                ])
                .arg(&tmp_path)
                .output()
                .with_context(|| {
                    format!(
                        "failed executing {} for scratch template",
                        mkfs_ext4_path.display()
                    )
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                anyhow::bail!(
                    "mkfs.ext4 failed (status {:?}): stdout={}, stderr={}",
                    output.status.code(),
                    stdout.trim(),
                    stderr.trim()
                );
            }

            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o444))
                .with_context(|| format!("failed chmod 0444 on {}", tmp_path.display()))?;
            std::fs::rename(&tmp_path, template_path).with_context(|| {
                format!(
                    "failed renaming {} -> {}",
                    tmp_path.display(),
                    template_path.display()
                )
            })?;
            Ok(())
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    fn open_nofollow_with_retry(path: &Path, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
        let path_c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "path contains NUL"))?;
        loop {
            let fd = unsafe { libc::open(path_c.as_ptr(), flags, mode as libc::mode_t) };
            if fd >= 0 {
                return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn read_retry(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn write_all_retry(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
            if n > 0 {
                buf = &buf[n as usize..];
            } else if n == 0 {
                return Err(io::Error::new(ErrorKind::WriteZero, "write returned 0 bytes"));
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    fn ftruncate_retry(fd: RawFd, len: u64) -> io::Result<()> {
        let off = libc::off_t::try_from(len)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "file length overflows off_t"))?;
        loop {
            if unsafe { libc::ftruncate(fd, off) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn copy_full_fallback(
        src_fd: RawFd,
        dst_fd: RawFd,
        total_bytes: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        if unsafe { libc::lseek(src_fd, 0, libc::SEEK_SET) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::lseek(dst_fd, 0, libc::SEEK_SET) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut remaining = total_bytes;
        while remaining > 0 {
            let chunk = usize::try_from(remaining).unwrap_or(buf.len()).min(buf.len());
            let n = read_retry(src_fd, &mut buf[..chunk])?;
            if n == 0 {
                break;
            }
            write_all_retry(dst_fd, &buf[..n])?;
            remaining -= n as u64;
        }
        ftruncate_retry(dst_fd, total_bytes)
    }

    pub(super) fn copy_sparse_via_seek_data_hole(
        src_fd: RawFd,
        dst_fd: RawFd,
        total_bytes: u64,
    ) -> io::Result<()> {
        let mut buf = vec![0u8; 256 * 1024];
        let mut offset: u64 = 0;

        while offset < total_bytes {
            let off_t = libc::off_t::try_from(offset)
                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "offset overflows off_t"))?;
            let data_off = unsafe { libc::lseek(src_fd, off_t, libc::SEEK_DATA) };
            if data_off < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => break, // Trailing hole to EOF.
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
                        return copy_full_fallback(src_fd, dst_fd, total_bytes, &mut buf);
                    }
                    _ => return Err(err),
                }
            }

            let data_start = data_off as u64;
            if data_start >= total_bytes {
                break;
            }

            let hole_off = unsafe { libc::lseek(src_fd, data_off, libc::SEEK_HOLE) };
            let data_end = if hole_off < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => total_bytes,
                    Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
                        return copy_full_fallback(src_fd, dst_fd, total_bytes, &mut buf);
                    }
                    _ => return Err(err),
                }
            } else {
                (hole_off as u64).min(total_bytes)
            };

            if data_end <= data_start {
                offset = data_start.saturating_add(1);
                continue;
            }

            if unsafe { libc::lseek(src_fd, data_off, libc::SEEK_SET) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::lseek(dst_fd, data_off, libc::SEEK_SET) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut rem = data_end - data_start;
            while rem > 0 {
                let chunk = usize::try_from(rem).unwrap_or(buf.len()).min(buf.len());
                let n = read_retry(src_fd, &mut buf[..chunk])?;
                if n == 0 {
                    break;
                }
                write_all_retry(dst_fd, &buf[..n])?;
                rem -= n as u64;
            }
            offset = data_end;
        }

        ftruncate_retry(dst_fd, total_bytes)
    }

    pub(super) fn clone_scratch_disk(
        template_path: &Path,
        dst_path: &Path,
        size_mib: u64,
        vm_uid: u32,
        vm_gid: u32,
    ) -> anyhow::Result<()> {
        let expected_bytes = size_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("scratch size_mib {size_mib} overflows u64"))?;
        let src_fd = open_nofollow_with_retry(
            template_path,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .with_context(|| {
            format!(
                "failed opening scratch template {}",
                template_path.display()
            )
        })?;
        let mut src_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_fd.as_raw_fd(), &mut src_st) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("failed stat {}", template_path.display()));
        }
        anyhow::ensure!(
            (src_st.st_mode & libc::S_IFMT) == libc::S_IFREG,
            "scratch template {} is not a regular file",
            template_path.display()
        );
        let src_size = u64::try_from(src_st.st_size).unwrap_or(0);
        anyhow::ensure!(
            src_size == expected_bytes,
            "scratch template {} size {} does not match expected {} bytes",
            template_path.display(),
            src_size,
            expected_bytes
        );

        let dst_fd = open_nofollow_with_retry(
            dst_path,
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .with_context(|| format!("failed creating scratch disk {}", dst_path.display()))?;

        let clone_res = (|| -> anyhow::Result<()> {
            let rc = unsafe { libc::ioctl(dst_fd.as_raw_fd(), FICLONE, src_fd.as_raw_fd()) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(
                        libc::EOPNOTSUPP
                        | libc::EXDEV
                        | libc::EINVAL
                        | libc::ENOTTY
                        | libc::ENOSYS,
                    ) => {
                        copy_sparse_via_seek_data_hole(
                            src_fd.as_raw_fd(),
                            dst_fd.as_raw_fd(),
                            expected_bytes,
                        )
                        .with_context(|| {
                            format!(
                                "failed sparse copy from {} to {}",
                                template_path.display(),
                                dst_path.display()
                            )
                        })?;
                    }
                    _ => {
                        return Err(err).with_context(|| {
                            format!(
                                "FICLONE failed cloning {} to {}",
                                template_path.display(),
                                dst_path.display()
                            )
                        });
                    }
                }
            }

            fchmod_fd(dst_fd.as_raw_fd(), 0o600)
                .with_context(|| format!("failed fchmod 0600 on {}", dst_path.display()))?;
            fchown_fd(dst_fd.as_raw_fd(), vm_uid, vm_gid)
                .with_context(|| format!("failed fchown on {}", dst_path.display()))?;
            Ok(())
        })();

        if clone_res.is_err() {
            let _ = std::fs::remove_file(dst_path);
        }
        clone_res
    }

    pub(super) fn fchown_fd(fd: RawFd, uid: u32, gid: u32) -> io::Result<()> {
        loop {
            if unsafe { libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    pub(super) fn chown_path_nofollow(path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid)).with_context(|| {
            format!("failed lchown({uid}, {gid}) on {}", path.display())
        })
    }

    pub(super) fn fchown_file(file: &File, uid: u32, gid: u32) -> anyhow::Result<()> {
        fchown_fd(file.as_raw_fd(), uid, gid)
            .with_context(|| format!("failed fchown({uid}, {gid}) on opened file"))
    }

    pub(super) fn spawn_jailed_firecracker(
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        vm_uid: u32,
        vm_gid: u32,
        mem_size_mib: u32,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Child> {
        anyhow::ensure!(is_valid_vm_id(vm_id), "invalid vm_id {vm_id:?}");
        let chroots_dir = cfg.chroots_dir();
        let mem_limit_bytes = u64::from(mem_size_mib)
            .saturating_add(cfg.vmm_overhead_mib)
            .saturating_mul(1024 * 1024);
        let cpu_max_raw = CgroupCpuController::format_cpu_max(initial_cpu_slots);
        let cpu_max_val = cpu_max_raw.trim();
        let parent_swap_path = Path::new("/sys/fs/cgroup")
            .join(&cfg.parent_cgroup_rel)
            .join("memory.swap.max");

        let mut cmd = Command::new(&cfg.jailer_path);
        cmd.arg("--id")
            .arg(vm_id)
            .arg("--exec-file")
            .arg(&cfg.firecracker_path)
            .arg("--uid")
            .arg(vm_uid.to_string())
            .arg("--gid")
            .arg(vm_gid.to_string())
            .arg("--chroot-base-dir")
            .arg(&chroots_dir)
            .arg("--cgroup-version")
            .arg("2")
            .arg("--parent-cgroup")
            .arg(&cfg.parent_cgroup_rel)
            .arg("--cgroup")
            .arg(format!("memory.max={mem_limit_bytes}"))
            .arg("--cgroup")
            .arg(format!("cpu.max={cpu_max_val}"))
            .arg("--new-pid-ns");

        if parent_swap_path.exists() {
            cmd.arg("--cgroup").arg("memory.swap.max=0");
        }

        cmd.arg("--")
            .arg("--api-sock")
            .arg("/run/firecracker.socket")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        cmd.spawn().with_context(|| {
            format!(
                "failed spawning jailer {} for vm_id={vm_id}",
                cfg.jailer_path.display()
            )
        })
    }

    fn vm_cgroup_dir(cfg: &VmmLauncherConfig, vm_id: &str) -> anyhow::Result<std::path::PathBuf> {
        anyhow::ensure!(is_valid_vm_id(vm_id), "invalid vm_id {vm_id:?}");
        Ok(Path::new("/sys/fs/cgroup")
            .join(&cfg.parent_cgroup_rel)
            .join(vm_id))
    }

    pub(super) fn update_vm_cpu_max(
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        cpu_slots: u32,
    ) -> anyhow::Result<()> {
        let dir = vm_cgroup_dir(cfg, vm_id)?;
        let cpu_max_path = dir.join("cpu.max");
        std::fs::write(&cpu_max_path, CgroupCpuController::format_cpu_max(cpu_slots))
            .with_context(|| format!("failed writing {}", cpu_max_path.display()))
    }

    pub(super) fn query_vm_cgroup_status(
        cfg: &VmmLauncherConfig,
        vm_id: &str,
    ) -> anyhow::Result<VmCgroupStatus> {
        let dir = vm_cgroup_dir(cfg, vm_id)?;
        let alive = match std::fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(raw) => {
                if raw.lines().any(|line| !line.trim().is_empty()) {
                    true
                } else if let Ok(events) = std::fs::read_to_string(dir.join("cgroup.events")) {
                    events.lines().any(|line| line.trim() == "populated 1")
                } else {
                    false
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed reading {}/cgroup.procs", dir.display()));
            }
        };

        let oom_killed = match std::fs::read_to_string(dir.join("memory.events")) {
            Ok(raw) => parse_memory_events_oom_killed(&raw),
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed reading {}/memory.events", dir.display()));
            }
        };

        Ok(VmCgroupStatus { oom_killed, alive })
    }

    fn sigkill_cgroup_procs(procs_path: &Path) -> anyhow::Result<bool> {
        let raw = match std::fs::read_to_string(procs_path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
            Err(e) => {
                return Err(e).with_context(|| format!("failed reading {}", procs_path.display()));
            }
        };
        let mut empty = true;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            empty = false;
            if let Ok(pid) = trimmed.parse::<libc::pid_t>()
                && pid > 1
            {
                let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(pid, error = %err, "SIGKILL on cgroup proc failed");
                    }
                }
            }
        }
        Ok(empty)
    }

    pub(super) fn kill_and_remove_vm_cgroup(
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        child: Option<&mut Child>,
    ) -> anyhow::Result<()> {
        let dir = vm_cgroup_dir(cfg, vm_id)?;
        let procs_path = dir.join("cgroup.procs");

        if dir.exists() {
            let kill_supported = match std::fs::write(dir.join("cgroup.kill"), b"1\n") {
                Ok(()) => true,
                Err(e) if e.kind() == ErrorKind::NotFound => false,
                Err(_) => false,
            };
            if !kill_supported {
                let _ = sigkill_cgroup_procs(&procs_path)?;
            }

            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let empty = match std::fs::read_to_string(&procs_path) {
                    Ok(raw) => raw.lines().all(|l| l.trim().is_empty()),
                    Err(e) if e.kind() == ErrorKind::NotFound => true,
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("failed polling {}", procs_path.display()));
                    }
                };
                if empty {
                    break;
                }
                if Instant::now() >= deadline {
                    anyhow::bail!(
                        "timed out waiting for cgroup {} processes to exit",
                        dir.display()
                    );
                }
                if !kill_supported {
                    let _ = sigkill_cgroup_procs(&procs_path)?;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        if let Some(child) = child {
            match child.try_wait() {
                Ok(Some(_)) => {}
                Ok(None) => {
                    let _ = child.kill();
                    let reap_deadline = Instant::now() + Duration::from_secs(2);
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => break,
                            Ok(None) if Instant::now() < reap_deadline => {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            Ok(None) => {
                                anyhow::bail!("timed out reaping jailer child for vm_id={vm_id}");
                            }
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("failed reaping jailer child for vm_id={vm_id}")
                                });
                            }
                        }
                    }
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failed polling jailer child for vm_id={vm_id}"));
                }
            }
        }

        for attempt in 0..20 {
            match std::fs::remove_dir(&dir) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && attempt < 19 => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failed removing cgroup dir {}", dir.display()));
                }
            }
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl VmmLauncherOps for RealVmmLauncherOps {
    fn setup_parent_cgroup(&self, cfg: &VmmLauncherConfig) -> anyhow::Result<()> {
        linux_ops::setup_parent_cgroup(cfg)
    }

    fn create_scratch_template(
        &self,
        template_path: &Path,
        size_mib: u64,
        mkfs_ext4_path: &Path,
    ) -> anyhow::Result<()> {
        linux_ops::create_scratch_template(template_path, size_mib, mkfs_ext4_path)
    }

    fn clone_scratch_disk(
        &self,
        template_path: &Path,
        dst_path: &Path,
        size_mib: u64,
        vm_uid: u32,
        vm_gid: u32,
    ) -> anyhow::Result<()> {
        linux_ops::clone_scratch_disk(template_path, dst_path, size_mib, vm_uid, vm_gid)
    }

    fn chown_path_nofollow(&self, path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
        linux_ops::chown_path_nofollow(path, uid, gid)
    }

    fn fchown_file(&self, file: &File, uid: u32, gid: u32) -> anyhow::Result<()> {
        linux_ops::fchown_file(file, uid, gid)
    }

    fn spawn_jailed_firecracker(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        vm_uid: u32,
        vm_gid: u32,
        mem_size_mib: u32,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<Child> {
        linux_ops::spawn_jailed_firecracker(
            cfg,
            vm_id,
            vm_uid,
            vm_gid,
            mem_size_mib,
            initial_cpu_slots,
        )
    }

    fn update_vm_cpu_max(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        cpu_slots: u32,
    ) -> anyhow::Result<()> {
        linux_ops::update_vm_cpu_max(cfg, vm_id, cpu_slots)
    }

    fn query_vm_cgroup_status(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
    ) -> anyhow::Result<VmCgroupStatus> {
        linux_ops::query_vm_cgroup_status(cfg, vm_id)
    }

    fn kill_and_remove_vm_cgroup(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        child: Option<&mut Child>,
    ) -> anyhow::Result<()> {
        linux_ops::kill_and_remove_vm_cgroup(cfg, vm_id, child)
    }
}

#[cfg(not(target_os = "linux"))]
impl VmmLauncherOps for RealVmmLauncherOps {
    fn setup_parent_cgroup(&self, _cfg: &VmmLauncherConfig) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn create_scratch_template(
        &self,
        _template_path: &Path,
        _size_mib: u64,
        _mkfs_ext4_path: &Path,
    ) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn clone_scratch_disk(
        &self,
        _template_path: &Path,
        _dst_path: &Path,
        _size_mib: u64,
        _vm_uid: u32,
        _vm_gid: u32,
    ) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn chown_path_nofollow(&self, _path: &Path, _uid: u32, _gid: u32) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn fchown_file(&self, _file: &File, _uid: u32, _gid: u32) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn spawn_jailed_firecracker(
        &self,
        _cfg: &VmmLauncherConfig,
        _vm_id: &str,
        _vm_uid: u32,
        _vm_gid: u32,
        _mem_size_mib: u32,
        _initial_cpu_slots: u32,
    ) -> anyhow::Result<Child> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn update_vm_cpu_max(
        &self,
        _cfg: &VmmLauncherConfig,
        _vm_id: &str,
        _cpu_slots: u32,
    ) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn query_vm_cgroup_status(
        &self,
        _cfg: &VmmLauncherConfig,
        _vm_id: &str,
    ) -> anyhow::Result<VmCgroupStatus> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }

    fn kill_and_remove_vm_cgroup(
        &self,
        _cfg: &VmmLauncherConfig,
        _vm_id: &str,
        _child: Option<&mut Child>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("RealVmmLauncherOps is only supported on Linux")
    }
}

enum VmEntryState {
    Starting,
    Running {
        mode: SpawnVmMode,
        child: Option<Child>,
    },
    Destroying,
}

struct VmEntry {
    vm_uid: u32,
    chroot_root: PathBuf,
    state: VmEntryState,
}

#[derive(Default)]
struct VmRegistry {
    next_uid_offset: u32,
    in_use_uids: HashSet<u32>,
    entries: HashMap<String, VmEntry>,
}

impl VmRegistry {
    fn reserve_vm(
        &mut self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        chroot_root: PathBuf,
    ) -> anyhow::Result<(u32, u32)> {
        if self.entries.contains_key(vm_id) {
            anyhow::bail!("vm_id {vm_id:?} is already active");
        }
        let mut chosen: Option<u32> = None;
        for step in 0..cfg.vm_uid_count {
            let offset = (self.next_uid_offset + step) % cfg.vm_uid_count;
            let candidate = cfg.vm_uid_base + offset;
            if !self.in_use_uids.contains(&candidate) {
                self.next_uid_offset = (offset + 1) % cfg.vm_uid_count;
                chosen = Some(candidate);
                break;
            }
        }
        let uid = chosen.ok_or_else(|| {
            anyhow::anyhow!(
                "no available VM UIDs remaining in pool {}..{}",
                cfg.vm_uid_base,
                cfg.vm_uid_base + cfg.vm_uid_count
            )
        })?;
        self.in_use_uids.insert(uid);
        self.entries.insert(
            vm_id.to_string(),
            VmEntry {
                vm_uid: uid,
                chroot_root,
                state: VmEntryState::Starting,
            },
        );
        Ok((uid, uid))
    }
}

struct LauncherState {
    cfg: VmmLauncherConfig,
    ops: Arc<dyn VmmLauncherOps>,
    scratch_template_lock: Mutex<()>,
    vms: Mutex<VmRegistry>,
}

#[cfg(unix)]
fn create_dir_with_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new().mode(mode).create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(unix)]
fn ensure_dir_with_mode(path: &Path, mode: u32) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("path {} is not a real directory", path.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(path)?;
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        }
        Err(e) => Err(e),
    }
}

fn ensure_scratch_template(state: &LauncherState, size_mib: u64) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        (MIN_VM_SCRATCH_SIZE_MIB..=MAX_VM_SCRATCH_SIZE_MIB).contains(&size_mib),
        "scratch size_mib {size_mib} must be in {MIN_VM_SCRATCH_SIZE_MIB}..={MAX_VM_SCRATCH_SIZE_MIB}"
    );
    let _guard = state
        .scratch_template_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let template_path = state.cfg.scratch_template_path(size_mib);
    match std::fs::symlink_metadata(&template_path) {
        Ok(meta) => {
            anyhow::ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "scratch template {} is not a regular file",
                template_path.display()
            );
            return Ok(template_path);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed inspecting scratch template {}",
                    template_path.display()
                )
            });
        }
    }
    state
        .ops
        .create_scratch_template(&template_path, size_mib, &state.cfg.mkfs_ext4_path)?;
    Ok(template_path)
}

fn get_running_vm_chroot(
    state: &LauncherState,
    vm_id: &str,
    required_mode: Option<SpawnVmMode>,
) -> anyhow::Result<PathBuf> {
    let registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
    let entry = registry
        .entries
        .get(vm_id)
        .ok_or_else(|| anyhow::anyhow!("unknown vm_id {vm_id:?}"))?;
    match &entry.state {
        VmEntryState::Running { mode, .. } => {
            if let Some(req) = required_mode
                && *mode != req
            {
                anyhow::bail!(
                    "vm_id {vm_id:?} is in mode {mode:?}, expected {req:?}"
                );
            }
            Ok(entry.chroot_root.clone())
        }
        VmEntryState::Starting => {
            anyhow::bail!("vm_id {vm_id:?} is still starting")
        }
        VmEntryState::Destroying => {
            anyhow::bail!("vm_id {vm_id:?} is being destroyed")
        }
    }
}

#[cfg(unix)]
fn handle_spawn_vm(
    state: &LauncherState,
    vm_id: String,
    mode: SpawnVmMode,
    vcpu_count: u32,
    mem_size_mib: u32,
    scratch_size_mib: u64,
    initial_cpu_slots: u32,
) -> anyhow::Result<(LauncherResponse, Option<std::os::unix::io::OwnedFd>)> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::OwnedFd;

    anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
    anyhow::ensure!(
        (1..=MAX_FIRECRACKER_VCPUS).contains(&vcpu_count),
        "vcpu_count {vcpu_count} must be in 1..={MAX_FIRECRACKER_VCPUS}"
    );
    anyhow::ensure!(
        (MIN_VM_MEM_MIB..=MAX_VM_MEM_MIB).contains(&mem_size_mib),
        "mem_size_mib {mem_size_mib} must be in {MIN_VM_MEM_MIB}..={MAX_VM_MEM_MIB}"
    );
    anyhow::ensure!(
        (MIN_VM_SCRATCH_SIZE_MIB..=MAX_VM_SCRATCH_SIZE_MIB).contains(&scratch_size_mib),
        "scratch_size_mib {scratch_size_mib} must be in {MIN_VM_SCRATCH_SIZE_MIB}..={MAX_VM_SCRATCH_SIZE_MIB}"
    );

    let cpu_slots = initial_cpu_slots.max(1);
    let exec_basename = state.cfg.exec_basename()?;
    let exec_chroots_dir = state.cfg.chroots_dir().join(exec_basename);
    let vm_base_dir = exec_chroots_dir.join(&vm_id);
    let chroot_root = vm_base_dir.join("root");
    let api_sock_len = chroot_root
        .join("run/firecracker.socket")
        .as_os_str()
        .as_bytes()
        .len();
    anyhow::ensure!(
        api_sock_len < SUN_PATH_MAX_BYTES,
        "Firecracker API socket path length {api_sock_len} >= {SUN_PATH_MAX_BYTES} bytes"
    );

    // Reserve vm_id in Starting state BEFORE touching disk so duplicate vm_ids fail immediately
    // without touching or harming any existing VM's chroot or cgroup.
    let (vm_uid, vm_gid) = {
        let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
        registry.reserve_vm(&state.cfg, &vm_id, chroot_root.clone())?
    };

    let mut child_opt: Option<Child> = None;
    let spawn_res = (|| -> anyhow::Result<std::os::unix::net::UnixStream> {
        let template_path = ensure_scratch_template(state, scratch_size_mib)?;

        ensure_dir_with_mode(&exec_chroots_dir, 0o755).with_context(|| {
            format!(
                "failed preparing exec chroots dir {}",
                exec_chroots_dir.display()
            )
        })?;
        create_dir_with_mode(&vm_base_dir, 0o700).with_context(|| {
            format!("failed creating VM base dir {}", vm_base_dir.display())
        })?;
        state.ops.chown_path_nofollow(&vm_base_dir, 0, 0)?;

        create_dir_with_mode(&chroot_root, 0o755).with_context(|| {
            format!("failed creating VM chroot root {}", chroot_root.display())
        })?;
        state.ops.chown_path_nofollow(&chroot_root, 0, 0)?;

        let run_dir = chroot_root.join("run");
        create_dir_with_mode(&run_dir, 0o700)
            .with_context(|| format!("failed creating run dir {}", run_dir.display()))?;
        state.ops.chown_path_nofollow(&run_dir, vm_uid, vm_gid)?;

        // root/drives MUST be 0755 owned 0:0 (NOT 0555) so launcher swaps & cleanup succeed while
        // unprivileged Firecracker (vm_uid != 0) cannot write inside it.
        let drives_dir = chroot_root.join("drives");
        create_dir_with_mode(&drives_dir, 0o755)
            .with_context(|| format!("failed creating drives dir {}", drives_dir.display()))?;
        state.ops.chown_path_nofollow(&drives_dir, 0, 0)?;

        let snapshot_dir = chroot_root.join("snapshot");
        match mode {
            SpawnVmMode::BootBase => {
                create_dir_with_mode(&snapshot_dir, 0o700).with_context(|| {
                    format!("failed creating snapshot dir {}", snapshot_dir.display())
                })?;
                state
                    .ops
                    .chown_path_nofollow(&snapshot_dir, vm_uid, vm_gid)?;
            }
            SpawnVmMode::RestoreClone => {
                create_dir_with_mode(&snapshot_dir, 0o755).with_context(|| {
                    format!("failed creating snapshot dir {}", snapshot_dir.display())
                })?;
                state.ops.chown_path_nofollow(&snapshot_dir, 0, 0)?;
            }
        }

        // Hardlink rootfs and tc0..tc3 stubs.
        let rootfs_parent = state.cfg.rootfs_path.parent().expect("validated");
        let rootfs_name = state.cfg.rootfs_path.file_name().expect("validated");
        safe_fs::hardlink_confined_regular_file(
            rootfs_parent,
            Path::new(rootfs_name),
            &chroot_root,
            Path::new("drives/rootfs.erofs"),
            false,
            true,
        )
        .context("failed hardlinking rootfs.erofs into VM chroot")?;

        let toolchains_dir = state.cfg.toolchains_dir();
        for slot in 0..GUEST_TOOLCHAIN_SLOT_COUNT {
            let dst_rel = PathBuf::from(format!("drives/tc{slot}.erofs"));
            safe_fs::hardlink_confined_regular_file(
                &toolchains_dir,
                Path::new(STUB_EROFS_FILENAME),
                &chroot_root,
                &dst_rel,
                false,
                true,
            )
            .with_context(|| format!("failed hardlinking stub.erofs to tc{slot}.erofs"))?;
        }

        match mode {
            SpawnVmMode::BootBase => {
                let kernel_parent = state.cfg.kernel_path.parent().expect("validated");
                let kernel_name = state.cfg.kernel_path.file_name().expect("validated");
                safe_fs::hardlink_confined_regular_file(
                    kernel_parent,
                    Path::new(kernel_name),
                    &chroot_root,
                    Path::new("kernel"),
                    false,
                    true,
                )
                .context("failed hardlinking kernel into BootBase chroot")?;
            }
            SpawnVmMode::RestoreClone => {
                let base_dir = state.cfg.base_dir();
                for name in ["vm.state", "vm.mem"] {
                    let rel = Path::new("snapshot").join(name);
                    safe_fs::hardlink_confined_regular_file(
                        &base_dir,
                        &rel,
                        &chroot_root,
                        &rel,
                        false,
                        true,
                    )
                    .with_context(|| {
                        format!("failed hardlinking base snapshot {name} into RestoreClone chroot")
                    })?;
                }
            }
        }

        let scratch_dst = drives_dir.join("scratch.ext4");
        state.ops.clone_scratch_disk(
            &template_path,
            &scratch_dst,
            scratch_size_mib,
            vm_uid,
            vm_gid,
        )?;

        let child = state.ops.spawn_jailed_firecracker(
            &state.cfg,
            &vm_id,
            vm_uid,
            vm_gid,
            mem_size_mib,
            cpu_slots,
        )?;
        child_opt = Some(child);

        let deadline = Instant::now() + state.cfg.api_sock_ready_timeout;
        let api_stream = loop {
            match safe_fs::connect_confined_unix_stream(
                &chroot_root,
                Path::new("run/firecracker.socket"),
            ) {
                Ok(stream) => break stream,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::NotFound | ErrorKind::ConnectionRefused
                    ) =>
                {
                    if let Some(child) = child_opt.as_mut() {
                        match child.try_wait() {
                            Ok(Some(status)) if status.success() => {
                                // Normal exit for `jailer --new-pid-ns` parent process.
                                child_opt = None;
                            }
                            Ok(Some(status)) => {
                                child_opt = None;
                                anyhow::bail!(
                                    "jailer exited prematurely with status {status} before API socket became ready"
                                );
                            }
                            Ok(None) => {}
                            Err(wait_err) => {
                                anyhow::bail!("failed polling jailer child status: {wait_err}");
                            }
                        }
                    }
                    if Instant::now() >= deadline {
                        anyhow::bail!(
                            "timed out after {:?} waiting for Firecracker API socket in {}",
                            state.cfg.api_sock_ready_timeout,
                            chroot_root.display()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    return Err(err)
                        .context("failed connecting to confined Firecracker API socket");
                }
            }
        };

        Ok(api_stream)
    })();

    match spawn_res {
        Ok(api_stream) => {
            let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = registry.entries.get_mut(&vm_id) {
                entry.state = VmEntryState::Running {
                    mode,
                    child: child_opt,
                };
            }
            Ok((
                LauncherResponse::Spawned {
                    vm_id,
                    vm_uid,
                    vm_gid,
                },
                Some(OwnedFd::from(api_stream)),
            ))
        }
        Err(err) => {
            let kill_res =
                state
                    .ops
                    .kill_and_remove_vm_cgroup(&state.cfg, &vm_id, child_opt.as_mut());
            let rm_res = safe_fs::remove_dir_all_confined(&exec_chroots_dir, Path::new(&vm_id));
            let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
            registry.entries.remove(&vm_id);
            if kill_res.is_ok() && rm_res.is_ok() {
                registry.in_use_uids.remove(&vm_uid);
            } else {
                tracing::error!(
                    vm_id = %vm_id,
                    vm_uid,
                    kill_err = ?kill_res.err(),
                    rm_err = ?rm_res.err(),
                    "SpawnVm rollback incomplete; withholding UID from reuse"
                );
            }
            Err(err)
        }
    }
}

#[cfg(unix)]
fn handle_connect_vsock(
    state: &LauncherState,
    vm_id: String,
) -> anyhow::Result<(LauncherResponse, Option<std::os::unix::io::OwnedFd>)> {
    use std::os::unix::io::OwnedFd;

    anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
    let chroot_root = get_running_vm_chroot(state, &vm_id, None)?;

    let deadline = Instant::now() + VSOCK_CONNECT_TIMEOUT;
    let stream = loop {
        match safe_fs::connect_confined_unix_stream(&chroot_root, Path::new("v.sock")) {
            Ok(s) => break s,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(err).with_context(|| {
                        format!(
                            "timed out waiting for Firecracker v.sock in {}",
                            chroot_root.display()
                        )
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                return Err(err).context("failed connecting to confined Firecracker v.sock");
            }
        }
    };

    Ok((LauncherResponse::Ok, Some(OwnedFd::from(stream))))
}

#[cfg(unix)]
fn handle_promote_base_snapshot(
    state: &LauncherState,
    boot_vm_id: String,
) -> anyhow::Result<LauncherResponse> {
    use std::os::unix::io::AsRawFd as _;

    anyhow::ensure!(is_valid_vm_id(&boot_vm_id), "invalid boot_vm_id {boot_vm_id:?}");
    let boot_chroot_root =
        get_running_vm_chroot(state, &boot_vm_id, Some(SpawnVmMode::BootBase))?;
    let base_dir = state.cfg.base_dir();
    let base_snapshot_dir = base_dir.join("snapshot");
    ensure_dir_with_mode(&base_snapshot_dir, 0o755)?;
    let _snapshot_dir_fd = safe_fs::open_confined_dir_nofollow(&base_dir, Path::new("snapshot"))
        .context("base/snapshot must be a real confined directory")?;
    state.ops.chown_path_nofollow(&base_snapshot_dir, 0, 0)?;

    for name in ["vm.state", "vm.mem"] {
        let rel = Path::new("snapshot").join(name);
        let src_file = safe_fs::open_confined_regular_file(&boot_chroot_root, &rel)
            .with_context(|| format!("failed opening BootBase {name} for promotion"))?;
        state.ops.fchown_file(&src_file, 0, 0)?;
        fchmod_fd(src_file.as_raw_fd(), 0o444)
            .with_context(|| format!("failed fchmod 0444 on BootBase {name}"))?;
        drop(src_file);

        safe_fs::hardlink_confined_regular_file(
            &boot_chroot_root,
            &rel,
            &base_dir,
            &rel,
            true,
            true,
        )
        .with_context(|| format!("failed promoting base snapshot {name}"))?;

        let promoted = safe_fs::open_confined_regular_file(&base_dir, &rel)
            .with_context(|| format!("failed re-opening promoted base snapshot {name}"))?;
        state.ops.fchown_file(&promoted, 0, 0)?;
        fchmod_fd(promoted.as_raw_fd(), 0o444)
            .with_context(|| format!("failed fchmod 0444 on promoted {name}"))?;
    }

    Ok(LauncherResponse::Ok)
}

#[cfg(unix)]
fn handle_swap_toolchain_drive(
    state: &LauncherState,
    vm_id: String,
    slot: u8,
    erofs_hash: Option<String>,
) -> anyhow::Result<LauncherResponse> {
    anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
    anyhow::ensure!(
        slot < GUEST_TOOLCHAIN_SLOT_COUNT,
        "toolchain slot {slot} out of bounds (0..{GUEST_TOOLCHAIN_SLOT_COUNT})"
    );
    let src_name = match erofs_hash {
        Some(ref hash) => {
            anyhow::ensure!(
                is_valid_erofs_hash(hash),
                "invalid EROFS toolchain hash {hash:?}"
            );
            format!("{hash}.erofs")
        }
        None => STUB_EROFS_FILENAME.to_string(),
    };

    let chroot_root = get_running_vm_chroot(state, &vm_id, None)?;
    let dst_rel = PathBuf::from(format!("drives/tc{slot}.erofs"));
    safe_fs::hardlink_confined_regular_file(
        &state.cfg.toolchains_dir(),
        Path::new(&src_name),
        &chroot_root,
        &dst_rel,
        true,
        true,
    )
    .with_context(|| format!("failed swapping slot tc{slot} for vm_id={vm_id}"))?;

    Ok(LauncherResponse::Ok)
}

#[cfg(unix)]
fn handle_destroy_vm(state: &LauncherState, vm_id: String) -> anyhow::Result<LauncherResponse> {
    anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
    let (vm_uid, mode, mut child_opt) = {
        let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
        let entry = registry
            .entries
            .get_mut(&vm_id)
            .ok_or_else(|| anyhow::anyhow!("unknown vm_id {vm_id:?}"))?;
        let (mode, child_opt) = match std::mem::replace(&mut entry.state, VmEntryState::Destroying)
        {
            VmEntryState::Running { mode, child } => (mode, child),
            VmEntryState::Starting => {
                entry.state = VmEntryState::Starting;
                anyhow::bail!("vm_id {vm_id:?} is still starting");
            }
            VmEntryState::Destroying => {
                anyhow::bail!("vm_id {vm_id:?} is already being destroyed");
            }
        };
        (entry.vm_uid, mode, child_opt)
    };

    if let Err(err) = state
        .ops
        .kill_and_remove_vm_cgroup(&state.cfg, &vm_id, child_opt.as_mut())
    {
        // Do NOT recycle vm_uid if cgroup teardown failed; keep entry retryable as Running.
        let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = registry.entries.get_mut(&vm_id) {
            entry.state = VmEntryState::Running { mode, child: child_opt };
        }
        return Err(err);
    }

    let exec_basename = state.cfg.exec_basename()?;
    let exec_chroots_dir = state.cfg.chroots_dir().join(exec_basename);
    if let Err(err) = safe_fs::remove_dir_all_confined(&exec_chroots_dir, Path::new(&vm_id)) {
        let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = registry.entries.get_mut(&vm_id) {
            entry.state = VmEntryState::Running { mode, child: None };
        }
        return Err(err).with_context(|| format!("failed removing chroot for vm_id={vm_id}"));
    }

    let mut registry = state.vms.lock().unwrap_or_else(|e| e.into_inner());
    registry.entries.remove(&vm_id);
    registry.in_use_uids.remove(&vm_uid);
    Ok(LauncherResponse::Ok)
}

#[cfg(unix)]
fn dispatch_request(
    state: &LauncherState,
    req: LauncherRequest,
) -> anyhow::Result<(LauncherResponse, Option<std::os::unix::io::OwnedFd>)> {
    match req {
        LauncherRequest::Ping => Ok((
            LauncherResponse::Pong {
                protocol_version: LAUNCHER_PROTOCOL_VERSION,
            },
            None,
        )),
        LauncherRequest::EnsureScratchTemplate { size_mib } => {
            ensure_scratch_template(state, size_mib)?;
            Ok((LauncherResponse::Ok, None))
        }
        LauncherRequest::SpawnVm {
            vm_id,
            mode,
            vcpu_count,
            mem_size_mib,
            scratch_size_mib,
            initial_cpu_slots,
        } => handle_spawn_vm(
            state,
            vm_id,
            mode,
            vcpu_count,
            mem_size_mib,
            scratch_size_mib,
            initial_cpu_slots,
        ),
        LauncherRequest::ConnectVsock { vm_id } => handle_connect_vsock(state, vm_id),
        LauncherRequest::PromoteBaseSnapshot { boot_vm_id } => {
            Ok((handle_promote_base_snapshot(state, boot_vm_id)?, None))
        }
        LauncherRequest::SwapToolchainDrive {
            vm_id,
            slot,
            erofs_hash,
        } => Ok((
            handle_swap_toolchain_drive(state, vm_id, slot, erofs_hash)?,
            None,
        )),
        LauncherRequest::UpdateVmCpuMax { vm_id, cpu_slots } => {
            anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
            anyhow::ensure!(cpu_slots >= 1, "cpu_slots must be >= 1, got {cpu_slots}");
            let _ = get_running_vm_chroot(state, &vm_id, None)?;
            state.ops.update_vm_cpu_max(&state.cfg, &vm_id, cpu_slots)?;
            Ok((LauncherResponse::Ok, None))
        }
        LauncherRequest::QueryVmCgroupStatus { vm_id } => {
            anyhow::ensure!(is_valid_vm_id(&vm_id), "invalid vm_id {vm_id:?}");
            let _ = get_running_vm_chroot(state, &vm_id, None)?;
            let status = state.ops.query_vm_cgroup_status(&state.cfg, &vm_id)?;
            Ok((
                LauncherResponse::CgroupStatus {
                    oom_killed: status.oom_killed,
                    alive: status.alive,
                },
                None,
            ))
        }
        LauncherRequest::DestroyVm { vm_id } => Ok((handle_destroy_vm(state, vm_id)?, None)),
    }
}

#[cfg(unix)]
fn handle_client_connection(stream: tokio::net::UnixStream, state: &LauncherState) {
    use std::os::unix::io::AsRawFd as _;

    use crate::worker::vmm_launcher_proto::{
        peer_credentials, recv_msg_with_optional_fd, send_msg_with_optional_fd,
        set_socket_io_timeout,
    };

    let std_stream = match stream.into_std() {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed converting accepted UDS stream to std");
            return;
        }
    };
    if let Err(err) = std_stream.set_nonblocking(false) {
        tracing::warn!(error = %err, "failed setting launcher client stream blocking");
        return;
    }

    let raw_fd = std_stream.as_raw_fd();
    if let Err(err) = set_socket_io_timeout(raw_fd, RPC_IO_TIMEOUT) {
        tracing::warn!(error = %err, "failed setting launcher socket timeout");
        return;
    }

    let send_err = |msg: String| {
        if let Ok(payload) = serde_json::to_vec(&LauncherResponse::Error { message: msg }) {
            let _ = send_msg_with_optional_fd(raw_fd, &payload, None);
        }
    };

    let (peer_uid, _peer_gid) = match peer_credentials(raw_fd) {
        Ok(creds) => creds,
        Err(err) => {
            send_err(format!("failed reading peer credentials: {err}"));
            return;
        }
    };
    if peer_uid != state.cfg.allowed_worker_uid {
        send_err(format!(
            "unauthorized peer uid {peer_uid} (expected {})",
            state.cfg.allowed_worker_uid
        ));
        return;
    }

    let (req_bytes, maybe_fd) = match recv_msg_with_optional_fd(raw_fd, MAX_LAUNCHER_FRAME_BYTES) {
        Ok(frame) => frame,
        Err(err) => {
            tracing::debug!(error = %err, "failed receiving launcher request");
            return;
        }
    };
    if maybe_fd.is_some() {
        send_err("unexpected SCM_RIGHTS fd attached to launcher request".to_string());
        return;
    }

    let req: LauncherRequest = match serde_json::from_slice(&req_bytes) {
        Ok(r) => r,
        Err(err) => {
            send_err(format!("invalid launcher JSON request: {err}"));
            return;
        }
    };

    match dispatch_request(state, req) {
        Ok((resp, opt_fd)) => match serde_json::to_vec(&resp) {
            Ok(bytes) => {
                if let Err(err) =
                    send_msg_with_optional_fd(raw_fd, &bytes, opt_fd.as_ref().map(|f| f.as_raw_fd()))
                {
                    tracing::debug!(error = %err, "failed sending launcher response");
                }
            }
            Err(err) => {
                send_err(format!("failed serializing launcher response: {err}"));
            }
        },
        Err(err) => {
            send_err(format!("{err:#}"));
        }
    }
}

pub async fn run_vmm_launcher_server(
    cfg: VmmLauncherConfig,
    ops: Arc<dyn VmmLauncherOps>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (cfg, ops, &mut shutdown_rx);
        anyhow::bail!("run_vmm_launcher_server is only supported on Unix");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        cfg.validate()?;

        let toolchains_dir = cfg.toolchains_dir();
        let base_dir = cfg.base_dir();
        let chroots_dir = cfg.chroots_dir();
        let base_snapshot_dir = base_dir.join("snapshot");

        ensure_dir_with_mode(&toolchains_dir, 0o755)?;
        ensure_dir_with_mode(&base_dir, 0o755)?;
        ensure_dir_with_mode(&chroots_dir, 0o755)?;
        ensure_dir_with_mode(&base_snapshot_dir, 0o755)?;

        let tc_dev = std::fs::symlink_metadata(&toolchains_dir)
            .with_context(|| format!("failed stat {}", toolchains_dir.display()))?
            .dev();
        let base_dev = std::fs::symlink_metadata(&base_dir)
            .with_context(|| format!("failed stat {}", base_dir.display()))?
            .dev();
        let chroots_dev = std::fs::symlink_metadata(&chroots_dir)
            .with_context(|| format!("failed stat {}", chroots_dir.display()))?
            .dev();
        verify_same_filesystem_dev_ids(&[
            ("toolchains", tc_dev),
            ("base", base_dev),
            ("chroots", chroots_dev),
        ])?;

        ops.setup_parent_cgroup(&cfg)?;

        if let Some(sock_parent) = cfg.socket_path.parent().filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::create_dir_all(sock_parent).with_context(|| {
                format!(
                    "failed creating launcher socket parent dir {}",
                    sock_parent.display()
                )
            })?;
        }

        match std::fs::symlink_metadata(&cfg.socket_path) {
            Ok(meta) => {
                anyhow::ensure!(
                    meta.file_type().is_socket(),
                    "refusing to replace non-socket path at {}",
                    cfg.socket_path.display()
                );
                std::fs::remove_file(&cfg.socket_path).with_context(|| {
                    format!(
                        "failed removing stale launcher socket {}",
                        cfg.socket_path.display()
                    )
                })?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed inspecting launcher socket {}", cfg.socket_path.display())
                });
            }
        }

        let listener = tokio::net::UnixListener::bind(&cfg.socket_path).with_context(|| {
            format!(
                "failed binding VMM launcher socket {}",
                cfg.socket_path.display()
            )
        })?;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| {
                format!(
                    "failed chmod 0600 on launcher socket {}",
                    cfg.socket_path.display()
                )
            })?;
        ops.chown_path_nofollow(
            &cfg.socket_path,
            cfg.allowed_worker_uid,
            cfg.allowed_worker_gid,
        )?;

        let state = Arc::new(LauncherState {
            cfg,
            ops,
            scratch_template_lock: Mutex::new(()),
            vms: Mutex::new(VmRegistry::default()),
        });

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let state = Arc::clone(&state);
                            tokio::task::spawn_blocking(move || {
                                handle_client_connection(stream, &state);
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "vmm-launcher accept failed");
                        }
                    }
                }
            }
        }

        if let Ok(meta) = std::fs::symlink_metadata(&state.cfg.socket_path)
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&state.cfg.socket_path);
        }

        Ok(())
    }
}

/// Synchronous CLI entrypoint invoked BEFORE main Tokio runtime and BEFORE `Config::load`.
/// Builds its own `tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()`,
/// wires `SIGINT`/`SIGTERM` -> `shutdown_rx`, and runs `run_vmm_launcher_server`.
/// On non-Linux targets, bails cleanly with an explicit unsupported-OS error.
pub fn run_vmm_launcher_cli(cfg: VmmLauncherConfig) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        anyhow::bail!("shardc vmm-launcher is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        cfg.validate()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("failed to build Tokio runtime for shardc vmm-launcher")?;
        rt.block_on(async move {
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut term) = sigterm {
                            term.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
                let _ = shutdown_tx.send(());
            });
            let ops: Arc<dyn VmmLauncherOps> = Arc::new(RealVmmLauncherOps);
            run_vmm_launcher_server(cfg, ops, shutdown_rx).await
        })
    }
}

#[cfg(test)]
pub mod tests {
    #[cfg(target_os = "linux")]
    use std::fs::OpenOptions;
    use std::process::{Command, Stdio};

    use super::*;

    #[cfg(unix)]
    struct MockVmmLauncherOps {
        fchown_calls: Mutex<Vec<(u32, u32)>>,
        killed_vms: Mutex<Vec<String>>,
        cpu_updates: Mutex<Vec<(String, u32)>>,
        bind_api_sock: bool,
    }

    #[cfg(unix)]
    impl MockVmmLauncherOps {
        fn new() -> Self {
            Self {
                fchown_calls: Mutex::new(Vec::new()),
                killed_vms: Mutex::new(Vec::new()),
                cpu_updates: Mutex::new(Vec::new()),
                bind_api_sock: true,
            }
        }
    }

    #[cfg(unix)]
    impl VmmLauncherOps for MockVmmLauncherOps {
        fn setup_parent_cgroup(&self, _cfg: &VmmLauncherConfig) -> anyhow::Result<()> {
            Ok(())
        }

        fn create_scratch_template(
            &self,
            template_path: &Path,
            _size_mib: u64,
            _mkfs_ext4_path: &Path,
        ) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::write(template_path, b"mock-ext4-template")?;
            std::fs::set_permissions(template_path, std::fs::Permissions::from_mode(0o444))?;
            Ok(())
        }

        fn clone_scratch_disk(
            &self,
            template_path: &Path,
            dst_path: &Path,
            _size_mib: u64,
            _vm_uid: u32,
            _vm_gid: u32,
        ) -> anyhow::Result<()> {
            use std::os::unix::fs::PermissionsExt as _;
            let bytes = std::fs::read(template_path)?;
            std::fs::write(dst_path, bytes)?;
            std::fs::set_permissions(dst_path, std::fs::Permissions::from_mode(0o600))?;
            Ok(())
        }

        fn chown_path_nofollow(&self, _path: &Path, _uid: u32, _gid: u32) -> anyhow::Result<()> {
            Ok(())
        }

        fn fchown_file(&self, _file: &File, uid: u32, gid: u32) -> anyhow::Result<()> {
            self.fchown_calls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((uid, gid));
            Ok(())
        }

        fn spawn_jailed_firecracker(
            &self,
            cfg: &VmmLauncherConfig,
            vm_id: &str,
            _vm_uid: u32,
            _vm_gid: u32,
            _mem_size_mib: u32,
            _initial_cpu_slots: u32,
        ) -> anyhow::Result<Child> {
            let exec_name = cfg.exec_basename()?;
            let sock_path = cfg
                .chroots_dir()
                .join(exec_name)
                .join(vm_id)
                .join("root/run/firecracker.socket");
            if self.bind_api_sock {
                let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
                std::thread::spawn(move || {
                    use std::io::{Read as _, Write as _};
                    if let Ok((mut conn, _)) = listener.accept() {
                        let mut buf = [0u8; 4];
                        if conn.read_exact(&mut buf).is_ok() {
                            let _ = conn.write_all(&buf);
                        }
                    }
                });
            }
            // Simulate `jailer --new-pid-ns` exiting cleanly with status 0.
            let child = Command::new("sh")
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            Ok(child)
        }

        fn update_vm_cpu_max(
            &self,
            _cfg: &VmmLauncherConfig,
            vm_id: &str,
            cpu_slots: u32,
        ) -> anyhow::Result<()> {
            self.cpu_updates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((vm_id.to_string(), cpu_slots));
            Ok(())
        }

        fn query_vm_cgroup_status(
            &self,
            _cfg: &VmmLauncherConfig,
            _vm_id: &str,
        ) -> anyhow::Result<VmCgroupStatus> {
            Ok(VmCgroupStatus {
                oom_killed: false,
                alive: true,
            })
        }

        fn kill_and_remove_vm_cgroup(
            &self,
            _cfg: &VmmLauncherConfig,
            vm_id: &str,
            child: Option<&mut Child>,
        ) -> anyhow::Result<()> {
            if let Some(c) = child {
                let _ = c.kill();
                let _ = c.wait();
            }
            self.killed_vms
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(vm_id.to_string());
            Ok(())
        }
    }

    fn base_test_config(root: &Path, uid: u32, gid: u32) -> VmmLauncherConfig {
        let vm_uid_base = if (300_000..300_010).contains(&uid) {
            310_000
        } else {
            300_000
        };
        VmmLauncherConfig {
            socket_path: root.join("vmm.sock"),
            kvm_data_dir: root.join("kvm"),
            kernel_path: root.join("kvm/base/vmlinux-x86_64"),
            rootfs_path: root.join("kvm/base/rootfs-x86_64.erofs"),
            firecracker_path: root.join("bin/firecracker"),
            jailer_path: root.join("bin/jailer"),
            mkfs_ext4_path: root.join("bin/mkfs.ext4"),
            allowed_worker_uid: uid,
            allowed_worker_gid: gid,
            allow_root_worker: uid == 0,
            vm_uid_base,
            vm_uid_count: 2,
            parent_cgroup_rel: "shardc-vmm-test".to_string(),
            vmm_memory_max_fraction: 0.85,
            vmm_overhead_mib: 256,
            api_sock_ready_timeout: Duration::from_secs(2),
        }
    }

    #[test]
    fn launcher_config_validation_rejects_unsafe_configs() {
        let dir = tempfile::Builder::new()
            .prefix("vlc-")
            .tempdir_in("/tmp")
            .unwrap();
        let valid = base_test_config(dir.path(), 1000, 1000);
        valid.validate().unwrap();

        // worker_uid == 0 rejected unless allow_root_worker
        let mut root_disallowed = valid.clone();
        root_disallowed.allowed_worker_uid = 0;
        root_disallowed.allow_root_worker = false;
        assert!(root_disallowed.validate().is_err());

        root_disallowed.allow_root_worker = true;
        root_disallowed.validate().unwrap();

        // worker_uid overlapping vm_uid_base..vm_uid_base+vm_uid_count rejected
        let mut overlap = valid.clone();
        overlap.allowed_worker_uid = overlap.vm_uid_base;
        assert!(overlap.validate().is_err());
        overlap.allowed_worker_uid = overlap.vm_uid_base + overlap.vm_uid_count - 1;
        assert!(overlap.validate().is_err());
        overlap.allowed_worker_uid = overlap.vm_uid_base + overlap.vm_uid_count;
        overlap.validate().unwrap();

        // vm_uid_base < 1000, count == 0, overflow
        let mut bad_uid = valid.clone();
        bad_uid.vm_uid_base = 999;
        assert!(bad_uid.validate().is_err());
        bad_uid.vm_uid_base = 300_000;
        bad_uid.vm_uid_count = 0;
        assert!(bad_uid.validate().is_err());
        bad_uid.vm_uid_base = u32::MAX - 1;
        bad_uid.vm_uid_count = 10;
        assert!(bad_uid.validate().is_err());

        // bad parent_cgroup_rel
        for bad_cg in ["", "/abs", "a/", "../escape", "a/./b"] {
            let mut c = valid.clone();
            c.parent_cgroup_rel = bad_cg.to_string();
            assert!(c.validate().is_err(), "expected error for {bad_cg:?}");
        }

        // bad fraction
        for bad_frac in [0.09, 0.96, f64::NAN, f64::INFINITY] {
            let mut c = valid.clone();
            c.vmm_memory_max_fraction = bad_frac;
            assert!(c.validate().is_err(), "expected error for {bad_frac}");
        }

        // missing parent on firecracker_path / kernel_path / rootfs_path
        let mut no_parent = valid.clone();
        no_parent.firecracker_path = PathBuf::from("firecracker");
        assert!(no_parent.validate().is_err());
        let mut no_kernel_parent = valid.clone();
        no_kernel_parent.kernel_path = PathBuf::from("vmlinux");
        assert!(no_kernel_parent.validate().is_err());
        let mut no_rootfs_parent = valid;
        no_rootfs_parent.rootfs_path = PathBuf::from("rootfs.erofs");
        assert!(no_rootfs_parent.validate().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launcher_enforces_uid_auth_vm_id_erofs_hash_snapshot_fchown_and_scm_rights_handoff() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        use crate::worker::vmm_launcher_proto::{SpawnVmParams, VmmLauncherClient};

        let dir = tempfile::Builder::new()
            .prefix("vmm-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        // 1. Verify SO_PEERCRED UID rejection on a server configured for a different UID.
        {
            let unauth_uid = if uid == 2000 { 2001 } else { 2000 };
            let mut unauth_cfg = base_test_config(root, unauth_uid, gid);
            unauth_cfg.socket_path = root.join("unauth.sock");
            let unauth_ops = Arc::new(MockVmmLauncherOps::new());
            let (tx, rx) = tokio::sync::oneshot::channel();
            let sock_for_client = unauth_cfg.socket_path.clone();
            let srv = tokio::spawn(run_vmm_launcher_server(unauth_cfg, unauth_ops, rx));

            for _ in 0..100 {
                if sock_for_client.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let client = VmmLauncherClient::new(sock_for_client);
            let err = client
                .ping(Duration::from_secs(2))
                .await
                .expect_err("wrong UID must be rejected");
            assert!(
                err.to_string().contains("unauthorized"),
                "unexpected error: {err:#}"
            );
            let _ = tx.send(());
            srv.await.unwrap().unwrap();
        }

        // 2. Full authorized workflow tests.
        let cfg = base_test_config(root, uid, gid);
        std::fs::create_dir_all(cfg.toolchains_dir()).unwrap();
        std::fs::create_dir_all(cfg.base_dir()).unwrap();
        std::fs::create_dir_all(cfg.chroots_dir()).unwrap();
        std::fs::write(&cfg.kernel_path, b"mock-kernel").unwrap();
        std::fs::write(&cfg.rootfs_path, b"mock-rootfs").unwrap();
        std::fs::write(cfg.toolchains_dir().join(STUB_EROFS_FILENAME), b"stub-erofs").unwrap();
        let valid_hash = "a".repeat(64);
        std::fs::write(
            cfg.toolchains_dir().join(format!("{valid_hash}.erofs")),
            b"rustc-toolchain-erofs",
        )
        .unwrap();

        let ops = Arc::new(MockVmmLauncherOps::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let sock_path = cfg.socket_path.clone();
        let srv = tokio::spawn(run_vmm_launcher_server(
            cfg.clone(),
            Arc::clone(&ops) as Arc<dyn VmmLauncherOps>,
            shutdown_rx,
        ));

        for _ in 0..100 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let client = VmmLauncherClient::new(sock_path);
        let proto_ver = client.ping(Duration::from_secs(2)).await.unwrap();
        assert_eq!(proto_ver, LAUNCHER_PROTOCOL_VERSION);

        // Invalid vm_id rejected.
        let bad_spawn = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: "../escape".to_string(),
                    mode: SpawnVmMode::BootBase,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 1,
                },
                Duration::from_secs(2),
            )
            .await
            .expect_err("invalid vm_id must fail");
        assert!(bad_spawn.to_string().contains("invalid vm_id"));

        // Spawn BootBase VM -> receives working SCM_RIGHTS API FD.
        let boot_id = "boot-0001".to_string();
        let mut spawned = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: boot_id.clone(),
                    mode: SpawnVmMode::BootBase,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 1,
                },
                Duration::from_secs(2),
            )
            .await
            .expect("spawn boot vm");
        assert_eq!(spawned.vm_id, boot_id);
        assert!((cfg.vm_uid_base..cfg.vm_uid_base + cfg.vm_uid_count).contains(&spawned.vm_uid));

        // Duplicate vm_id fails WITHOUT harming the running VM!
        let dup_err = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: boot_id.clone(),
                    mode: SpawnVmMode::BootBase,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 1,
                },
                Duration::from_secs(2),
            )
            .await
            .expect_err("duplicate vm_id must fail");
        assert!(dup_err.to_string().contains("already active"));

        // Running VM's SCM_RIGHTS API stream still works!
        spawned.api_stream.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        spawned.api_stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        let boot_chroot_root = cfg.chroots_dir().join("firecracker").join(&boot_id).join("root");
        assert_eq!(
            std::fs::symlink_metadata(boot_chroot_root.join("drives"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!boot_chroot_root.join("dev").exists());
        assert!(!boot_chroot_root.join("old_root").exists());
        assert!(!boot_chroot_root.join("firecracker").exists());

        // ConnectVsock rejects symlinked v.sock pointing outside chroot_root!
        let outside_dir = tempfile::Builder::new()
            .prefix("vmm-out-")
            .tempdir_in("/tmp")
            .unwrap();
        let outside_sock = outside_dir.path().join("outside.sock");
        let _outside_listener = std::os::unix::net::UnixListener::bind(&outside_sock).unwrap();
        symlink(&outside_sock, boot_chroot_root.join("v.sock")).unwrap();
        let vsock_sym_err = client
            .connect_vsock(&boot_id, Duration::from_secs(2))
            .await
            .expect_err("symlinked v.sock must be rejected");
        assert!(
            vsock_sym_err.to_string().contains("not a Unix socket")
                || vsock_sym_err.to_string().contains("InvalidInput")
                || vsock_sym_err.to_string().contains("v.sock"),
            "unexpected vsock symlink error: {vsock_sym_err:#}"
        );
        std::fs::remove_file(boot_chroot_root.join("v.sock")).unwrap();

        // ConnectVsock succeeds on real v.sock and returns working SCM_RIGHTS stream.
        let vsock_listener =
            std::os::unix::net::UnixListener::bind(boot_chroot_root.join("v.sock")).unwrap();
        let vsock_srv = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (mut conn, _) = vsock_listener.accept().unwrap();
            let mut b = [0u8; 5];
            conn.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"hello");
            conn.write_all(b"world").unwrap();
        });
        let mut vsock_stream = client
            .connect_vsock(&boot_id, Duration::from_secs(2))
            .await
            .expect("connect_vsock");
        vsock_stream.write_all(b"hello").await.unwrap();
        let mut vsock_reply = [0u8; 5];
        vsock_stream.read_exact(&mut vsock_reply).await.unwrap();
        assert_eq!(&vsock_reply, b"world");
        vsock_srv.join().unwrap();

        // SwapToolchainDrive rejects bad slot and bad hashes, then swaps cleanly inside 0755 drives/.
        assert!(
            client
                .swap_toolchain_drive(&boot_id, 4, Some(&valid_hash), Duration::from_secs(2))
                .await
                .is_err()
        );
        assert!(
            client
                .swap_toolchain_drive(&boot_id, 0, Some("../evil"), Duration::from_secs(2))
                .await
                .is_err()
        );
        assert!(
            client
                .swap_toolchain_drive(&boot_id, 0, Some("not-64-hex"), Duration::from_secs(2))
                .await
                .is_err()
        );
        client
            .swap_toolchain_drive(&boot_id, 0, Some(&valid_hash), Duration::from_secs(2))
            .await
            .expect("swap toolchain drive");
        let tc0_path = boot_chroot_root.join("drives/tc0.erofs");
        assert_eq!(std::fs::read(&tc0_path).unwrap(), b"rustc-toolchain-erofs");
        assert_eq!(
            std::fs::symlink_metadata(&tc0_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        client
            .swap_toolchain_drive(&boot_id, 0, None, Duration::from_secs(2))
            .await
            .expect("swap back to stub");
        assert_eq!(std::fs::read(&tc0_path).unwrap(), b"stub-erofs");

        // PromoteBaseSnapshot calls fchown_file(0, 0) and hardlinks 0444.
        std::fs::write(boot_chroot_root.join("snapshot/vm.state"), b"state-bytes").unwrap();
        std::fs::write(boot_chroot_root.join("snapshot/vm.mem"), b"mem-bytes").unwrap();
        client
            .promote_base_snapshot(&boot_id, Duration::from_secs(2))
            .await
            .expect("promote base snapshot");
        let fchowns = ops
            .fchown_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(fchowns, vec![(0, 0), (0, 0), (0, 0), (0, 0)]);
        let promoted_state = cfg.base_dir().join("snapshot/vm.state");
        assert_eq!(std::fs::read(&promoted_state).unwrap(), b"state-bytes");
        assert_eq!(
            std::fs::symlink_metadata(&promoted_state)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        assert_eq!(
            std::fs::symlink_metadata(&promoted_state).unwrap().ino(),
            std::fs::symlink_metadata(boot_chroot_root.join("snapshot/vm.state"))
                .unwrap()
                .ino()
        );

        // UpdateVmCpuMax + QueryVmCgroupStatus
        client
            .update_vm_cpu_max(&boot_id, 4, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            ops.cpu_updates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_slice(),
            &[(boot_id.clone(), 4)]
        );
        let cg = client
            .query_vm_cgroup_status(&boot_id, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(cg.alive && !cg.oom_killed);

        // Place symlink inside chroot pointing to outside canary before DestroyVm.
        let canary = outside_dir.path().join("canary.txt");
        std::fs::write(&canary, b"untouched").unwrap();
        symlink(&canary, boot_chroot_root.join("escape_link")).unwrap();

        client
            .destroy_vm(&boot_id, Duration::from_secs(2))
            .await
            .expect("destroy boot vm");
        assert!(!cfg.chroots_dir().join("firecracker").join(&boot_id).exists());
        assert_eq!(std::fs::read(&canary).unwrap(), b"untouched");
        assert!(
            ops.killed_vms
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&boot_id)
        );

        // Verify UID recycling with vm_uid_count = 2 by spawning 2 RestoreClone VMs,
        // exhausting pool on a 3rd, then destroying one and spawning again.
        let _c1 = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: "vm-clone-1".to_string(),
                    mode: SpawnVmMode::RestoreClone,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 2,
                },
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let _c2 = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: "vm-clone-2".to_string(),
                    mode: SpawnVmMode::RestoreClone,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 2,
                },
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(
            client
                .spawn_vm(
                    &SpawnVmParams {
                        vm_id: "vm-clone-3".to_string(),
                        mode: SpawnVmMode::RestoreClone,
                        vcpu_count: 2,
                        mem_size_mib: 512,
                        scratch_size_mib: 256,
                        initial_cpu_slots: 2,
                    },
                    Duration::from_secs(2),
                )
                .await
                .is_err()
        );
        client
            .destroy_vm("vm-clone-1", Duration::from_secs(2))
            .await
            .unwrap();
        let _c3 = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: "vm-clone-3".to_string(),
                    mode: SpawnVmMode::RestoreClone,
                    vcpu_count: 2,
                    mem_size_mib: 512,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 2,
                },
                Duration::from_secs(2),
            )
            .await
            .expect("UID recycled after DestroyVm");
        client
            .destroy_vm("vm-clone-2", Duration::from_secs(2))
            .await
            .unwrap();
        client
            .destroy_vm("vm-clone-3", Duration::from_secs(2))
            .await
            .unwrap();

        let _ = shutdown_tx.send(());
        srv.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sparse_ext4_scratch_clone_copies_holes_quickly() {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::AsRawFd as _;

        let dir = tempfile::Builder::new()
            .prefix("sparse-")
            .tempdir_in("/tmp")
            .unwrap();
        let src_path = dir.path().join("template.ext4");
        let dst_sparse_path = dir.path().join("clone_sparse.ext4");
        let dst_ops_path = dir.path().join("clone_ops.ext4");

        let size_mib: u64 = 64;
        let total_bytes = size_mib * 1024 * 1024;
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&src_path)
                .unwrap();
            f.set_len(total_bytes).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"SUPERBLOCK-HEADER").unwrap();
            f.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
            f.write_all(b"MID-INODE-TABLE").unwrap();
            f.sync_all().unwrap();
        }

        // 1. Directly exercise SEEK_DATA / SEEK_HOLE sparse copy regardless of FICLONE support.
        {
            let src_f = File::open(&src_path).unwrap();
            let dst_f = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&dst_sparse_path)
                .unwrap();
            linux_ops::copy_sparse_via_seek_data_hole(
                src_f.as_raw_fd(),
                dst_f.as_raw_fd(),
                total_bytes,
            )
            .expect("sparse seek_data/seek_hole copy");
        }

        let dst_meta = std::fs::metadata(&dst_sparse_path).unwrap();
        assert_eq!(dst_meta.len(), total_bytes);
        let allocated_bytes = dst_meta.blocks() * 512;
        assert!(
            allocated_bytes < 2 * 1024 * 1024,
            "expected sparse destination (< 2 MiB allocated), got {allocated_bytes} bytes"
        );

        let mut verify = File::open(&dst_sparse_path).unwrap();
        let mut head = [0u8; 17];
        verify.read_exact(&mut head).unwrap();
        assert_eq!(&head, b"SUPERBLOCK-HEADER");
        let mut zero_probe = [0u8; 4096];
        verify.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
        verify.read_exact(&mut zero_probe).unwrap();
        assert!(zero_probe.iter().all(|&b| b == 0));
        let mut mid = [0u8; 15];
        verify.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
        verify.read_exact(&mut mid).unwrap();
        assert_eq!(&mid, b"MID-INODE-TABLE");

        // 2. Also verify RealVmmLauncherOps::clone_scratch_disk end-to-end (FICLONE or fallback).
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        RealVmmLauncherOps
            .clone_scratch_disk(&src_path, &dst_ops_path, size_mib, uid, gid)
            .expect("RealVmmLauncherOps::clone_scratch_disk");
        let ops_meta = std::fs::metadata(&dst_ops_path).unwrap();
        assert_eq!(ops_meta.len(), total_bytes);
        assert!(ops_meta.blocks() * 512 < 2 * 1024 * 1024);
    }
}
