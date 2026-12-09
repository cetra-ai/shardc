use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSandboxMode {
    None,
    LinuxNs {
        bwrap_bin: PathBuf,
        max_job_fsize_bytes: u64,
    },
}

pub struct BwrapMountSpec<'a> {
    pub bwrap_bin: &'a Path,
    pub job_dir: &'a Path,
    pub ctl_dir: &'a Path,
    pub rustc_bin: &'a Path,
    pub rustc_sysroot: &'a Path,
    pub lld_driver_host_exe: Option<&'a Path>,
    pub lld_bin_host: Option<&'a Path>,
    pub env_vars: &'a [(String, String)],
    pub in_sandbox_cwd: &'a str,
    pub in_sandbox_args: &'a [String],
    pub max_job_fsize_bytes: u64,
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::OsString;
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use anyhow::Context;

    use crate::proto::CANONICAL_PREFIX;

    use super::BwrapMountSpec;

    const BASE_SYSTEM_ENTRIES: &[&str] = &["/lib", "/lib64", "/bin", "/sbin"];
    const BASE_ETC_TRY_MOUNTS: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
    ];

    pub(super) fn find_executable_in_path_env(
        name: &Path,
        path_env: &std::ffi::OsStr,
    ) -> Option<PathBuf> {
        for dir in std::env::split_paths(path_env) {
            let candidate = dir.join(name);
            if let Ok(meta) = std::fs::metadata(&candidate)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return Some(candidate);
            }
        }
        None
    }

    fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
        let path_env = std::env::var_os("PATH")?;
        find_executable_in_path_env(name, &path_env)
    }

    fn resolve_bwrap_bin(bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
        let candidate = match bwrap_path {
            Some(path) => {
                if path.as_os_str().is_empty() {
                    anyhow::bail!("worker.bwrap_path must not be empty");
                }
                if path.components().count() == 1 && !path.is_absolute() {
                    find_executable_in_path(path).ok_or_else(|| {
                        anyhow::anyhow!("failed to locate {:?} on PATH", path)
                    })?
                } else {
                    path.to_path_buf()
                }
            }
            None => find_executable_in_path(Path::new("bwrap")).ok_or_else(|| {
                anyhow::anyhow!(
                    "failed to locate 'bwrap' on PATH (install bubblewrap or set worker.bwrap_path)"
                )
            })?,
        };

        let canon = std::fs::canonicalize(&candidate).with_context(|| {
            format!(
                "failed to resolve bwrap binary at {}",
                candidate.display()
            )
        })?;
        if !canon.is_file() {
            anyhow::bail!("bwrap path {} is not a regular file", canon.display());
        }
        Ok(canon)
    }

    fn append_base_system_ro_mounts(args: &mut Vec<OsString>) -> anyhow::Result<()> {
        args.push(OsString::from("--ro-bind"));
        args.push(OsString::from("/usr"));
        args.push(OsString::from("/usr"));

        for path_str in BASE_SYSTEM_ENTRIES {
            let p = Path::new(path_str);
            match std::fs::symlink_metadata(p) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let target = std::fs::read_link(p).with_context(|| {
                            format!("failed reading symlink target for {path_str}")
                        })?;
                        args.push(OsString::from("--symlink"));
                        args.push(target.into_os_string());
                        args.push(OsString::from(path_str));
                    } else if meta.is_dir() {
                        args.push(OsString::from("--ro-bind"));
                        args.push(OsString::from(path_str));
                        args.push(OsString::from(path_str));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("failed inspecting {path_str}"));
                }
            }
        }

        for path_str in BASE_ETC_TRY_MOUNTS {
            args.push(OsString::from("--ro-bind-try"));
            args.push(OsString::from(path_str));
            args.push(OsString::from(path_str));
        }

        Ok(())
    }

    fn seed_base_mounted_ro() -> Vec<PathBuf> {
        let mut mounted = vec![PathBuf::from("/usr")];
        for path_str in BASE_SYSTEM_ENTRIES {
            let p = Path::new(path_str);
            if std::fs::symlink_metadata(p).is_ok() {
                mounted.push(p.to_path_buf());
            }
        }
        mounted
    }

    fn maybe_mount_ro_dir(
        args: &mut Vec<OsString>,
        mounted_ro: &mut Vec<PathBuf>,
        dir: &Path,
    ) -> anyhow::Result<()> {
        if dir == Path::new("/") || dir.as_os_str().is_empty() {
            return Ok(());
        }
        if mounted_ro.iter().any(|root| dir.starts_with(root)) {
            return Ok(());
        }
        if !dir.is_dir() {
            anyhow::bail!("expected directory for RO bwrap mount: {}", dir.display());
        }
        args.push(OsString::from("--ro-bind"));
        args.push(dir.as_os_str().to_os_string());
        args.push(dir.as_os_str().to_os_string());
        mounted_ro.push(dir.to_path_buf());
        Ok(())
    }

    pub fn probe_bwrap_sandbox(bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
        let bwrap_bin = resolve_bwrap_bin(bwrap_path)?;
        let true_bin = if Path::new("/usr/bin/true").exists() {
            "/usr/bin/true"
        } else {
            "/bin/true"
        };

        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("many-rusts"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args)?;
        args.extend([
            OsString::from("--size"),
            OsString::from("67108864"),
            OsString::from("--tmpfs"),
            OsString::from("/tmp"),
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
            OsString::from("--"),
            OsString::from(true_bin),
        ]);

        let out = std::process::Command::new(&bwrap_bin)
            .args(&args)
            .env_clear()
            .output()
            .with_context(|| {
                format!(
                    "failed executing bwrap probe via {}",
                    bwrap_bin.display()
                )
            })?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!(
                "bwrap startup self-test probe failed ({}): {}",
                out.status,
                stderr.trim()
            );
        }

        Ok(bwrap_bin)
    }

    pub fn build_bwrap_rustc_command(
        spec: &BwrapMountSpec<'_>,
    ) -> anyhow::Result<tokio::process::Command> {
        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("many-rusts"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args)?;

        // Mount /tmp, /proc, /dev before toolchain mounts so any /tmp-resident test toolchain
        // directory mounted afterwards is not shadowed by the fresh tmpfs.
        let tmpfs_cap = if spec.max_job_fsize_bytes > 0 {
            spec.max_job_fsize_bytes.min(512 * 1024 * 1024)
        } else {
            512 * 1024 * 1024
        };
        args.extend([
            OsString::from("--size"),
            OsString::from(tmpfs_cap.to_string()),
            OsString::from("--tmpfs"),
            OsString::from("/tmp"),
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);

        // Emit `--dir /__many_rusts__` before any mounts underneath it.
        args.push(OsString::from("--dir"));
        args.push(OsString::from(CANONICAL_PREFIX));

        let mut mounted_ro = seed_base_mounted_ro();
        maybe_mount_ro_dir(&mut args, &mut mounted_ro, spec.rustc_sysroot)?;
        if let Some(rustc_parent) = spec.rustc_bin.parent() {
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, rustc_parent)?;
        }
        if let Ok(canon_rustc) = std::fs::canonicalize(spec.rustc_bin)
            && let Some(canon_parent) = canon_rustc.parent()
        {
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, canon_parent)?;
        }
        if let Some(lld_bin) = spec.lld_bin_host {
            if let Some(lld_parent) = lld_bin.parent() {
                maybe_mount_ro_dir(&mut args, &mut mounted_ro, lld_parent)?;
            }
            if let Ok(canon_lld) = std::fs::canonicalize(lld_bin)
                && let Some(canon_parent) = canon_lld.parent()
            {
                maybe_mount_ro_dir(&mut args, &mut mounted_ro, canon_parent)?;
            }
        }
        if let Some(driver_exe) = spec.lld_driver_host_exe {
            let canon_exe = std::fs::canonicalize(driver_exe).with_context(|| {
                format!(
                    "failed to canonicalize lld driver executable {}",
                    driver_exe.display()
                )
            })?;
            args.push(OsString::from("--dir"));
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/bin")));
            args.push(OsString::from("--ro-bind"));
            args.push(canon_exe.into_os_string());
            args.push(OsString::from(format!(
                "{CANONICAL_PREFIX}/bin/many-rusts-lld-driver"
            )));
        }

        // Read-only job inputs (src/ and out/ always exist; deps/, native/, sysroot/ are optional).
        for sub in ["src", "out"] {
            args.push(OsString::from("--ro-bind"));
            args.push(spec.job_dir.join(sub).into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/{sub}")));
        }
        for sub in ["deps", "native", "sysroot"] {
            args.push(OsString::from("--ro-bind-try"));
            args.push(spec.job_dir.join(sub).into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/{sub}")));
        }

        // Read-write ephemeral job output, scratch, and control directories.
        args.push(OsString::from("--bind"));
        args.push(spec.job_dir.join("emit").into_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/emit")));

        args.push(OsString::from("--bind"));
        args.push(spec.job_dir.join("tmp").into_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/tmp")));

        args.push(OsString::from("--bind"));
        args.push(spec.ctl_dir.as_os_str().to_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/ctl")));

        args.push(OsString::from("--chdir"));
        args.push(OsString::from(spec.in_sandbox_cwd));

        for (key, value) in spec.env_vars {
            if matches!(
                key.as_str(),
                "TMPDIR" | "PATH" | "MAKEFLAGS" | "MFLAGS" | "CARGO_MAKEFLAGS"
            ) {
                continue;
            }
            args.push(OsString::from("--setenv"));
            args.push(OsString::from(key));
            args.push(OsString::from(value));
        }
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("TMPDIR"));
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/tmp")));
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("PATH"));
        args.push(OsString::from("/usr/bin:/bin"));

        args.push(OsString::from("--"));
        args.push(spec.rustc_bin.as_os_str().to_os_string());
        for arg in spec.in_sandbox_args {
            args.push(OsString::from(arg));
        }

        let mut cmd = tokio::process::Command::new(spec.bwrap_bin);
        cmd.args(&args).env_clear();

        let max_fsize = spec.max_job_fsize_bytes;
        if max_fsize > 0 {
            let limit = libc::rlim_t::try_from(max_fsize).unwrap_or(libc::RLIM_INFINITY);
            unsafe {
                cmd.pre_exec(move || {
                    let mut cur: libc::rlimit = std::mem::zeroed();
                    if libc::getrlimit(libc::RLIMIT_FSIZE, &mut cur) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let clamped = cur.rlim_max.min(limit);
                    let new_limit = libc::rlimit {
                        rlim_cur: clamped,
                        rlim_max: clamped,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &new_limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        Ok(cmd)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::{Path, PathBuf};

    use super::BwrapMountSpec;

    pub fn probe_bwrap_sandbox(_bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }

    pub fn build_bwrap_rustc_command(
        _spec: &BwrapMountSpec<'_>,
    ) -> anyhow::Result<tokio::process::Command> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }
}

/// Resolves `bwrap` binary (explicit `bwrap_path` or `"bwrap"` on `PATH`) and runs a fail-closed
/// self-test using the shared RO base-system mount helper + `--unshare-all --die-with-parent`
/// executing `/usr/bin/true` (or `/bin/true` fallback).
pub fn probe_bwrap_sandbox(bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    imp::probe_bwrap_sandbox(bwrap_path)
}

/// Constructs a `tokio::process::Command` running `rustc` inside `bwrap` aligned to `/__many_rusts__`.
pub fn build_bwrap_rustc_command(
    spec: &BwrapMountSpec<'_>,
) -> anyhow::Result<tokio::process::Command> {
    imp::build_bwrap_rustc_command(spec)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;

    use crate::proto::{CANONICAL_PREFIX, InputFile, InputKind, LinkMode};
    use crate::worker::executor::{
        ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor, OutputUploader,
    };
    use crate::worker::sandbox::SandboxManager;
    use crate::worker::toolchain::discover_toolchains;

    #[derive(Default)]
    struct MockUploader {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for MockUploader {
        async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
            self.blobs
                .lock()
                .unwrap()
                .insert(digest.to_string(), data);
            Ok(())
        }
    }

    #[tokio::test]
    async fn bwrap_sandbox_compiles_real_rlib_blocks_network_blocks_ro_cas_write_and_blocks_host_symlink() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        eprintln!(
            "bwrap_sandbox test using real bubblewrap at {}",
            bwrap_bin.display()
        );

        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin: bwrap_bin.clone(),
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
        });

        // (b) Real .rlib compilation inside bwrap
        let valid_src = b"pub fn add_ns(a: i32, b: i32) -> i32 { a + b }\n";
        let valid_digest = mgr
            .cas
            .put_bytes(None, false, valid_src, Duration::from_secs(30))
            .unwrap();
        let sb_ok = mgr
            .materialize(
                "bwrap_rlib_ok",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: valid_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let ok_job_dir_str = sb_ok.job_dir.to_string_lossy().to_string();

        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "bwrap_rlib_ok".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_ok,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "bwrap_demo".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
            } => (result, inline_outputs),
            other => panic!("expected Completed for real .rlib in bwrap, got {other:?}"),
        };
        assert_eq!(
            res.exit_code,
            0,
            "bwrap rustc stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(
            res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
            "expected .rlib output, got {:?}",
            res.outputs
        );
        let d_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path.ends_with(".d"))
            .expect("expected .d output");
        let d_bytes = inline_outputs
            .iter()
            .find(|b| b.digest == d_out.digest)
            .map(|b| {
                crate::cas::decode_inline_blob(b.clone(), crate::proto::MAX_INLINE_OUTPUT_TOTAL_BYTES)
                    .unwrap()
                    .1
            })
            .or_else(|| uploader.blobs.lock().unwrap().get(&d_out.digest).cloned())
            .expect(".d bytes");
        let d_text = String::from_utf8(d_bytes).unwrap();
        assert!(d_text.contains("/__many_rusts__/src/lib.rs"));
        assert!(!d_text.contains(&ok_job_dir_str));

        // (c) include_bytes!("/etc/hostname") fails inside bwrap (not mounted)
        let host_probe_src = b"pub const HOST: &[u8] = include_bytes!(\"/etc/hostname\");\n";
        let host_probe_digest = mgr
            .cas
            .put_bytes(None, false, host_probe_src, Duration::from_secs(30))
            .unwrap();
        let sb_host_probe = mgr
            .materialize(
                "bwrap_etc_hostname",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: host_probe_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let host_probe_outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "bwrap_etc_hostname".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_host_probe,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "host_probe".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;
        match host_probe_outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_ne!(
                    result.exit_code, 0,
                    "include_bytes!(/etc/hostname) must fail inside bwrap"
                );
            }
            other => panic!("expected Completed(non-zero) for /etc/hostname probe, got {other:?}"),
        }

        // (d) & (e) & network isolation:
        // Compile a helper binary on the host using bwrap, or run a script inside bwrap that:
        // 1) verifies RO src/ cannot be mutated,
        // 2) attempts TCP connect to a host listener on 127.0.0.1:port (proving --unshare-all blocks loopback/network),
        // 3) places a symlink in emit/ and asserts executor rejects it with ExecutionError.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let canary_port = listener.local_addr().unwrap().port();

        let src_ro_digest = mgr
            .cas
            .put_bytes(None, false, b"immutable_cas_payload\n", Duration::from_secs(30))
            .unwrap();

        // Build a small binary on host in dir to test TCP connect from inside bwrap without relying on nc/python.
        let net_probe_rs = dir.path().join("net_probe.rs");
        let net_probe_bin = dir.path().join("net_probe");
        std::fs::write(
            &net_probe_rs,
            format!(
                r#"fn main() {{
    if std::net::TcpStream::connect("127.0.0.1:{canary_port}").is_ok() {{
        std::process::exit(42);
    }}
}}
"#
            ),
        )
        .unwrap();
        let compile_status = std::process::Command::new(&tc.rustc_bin)
            .arg(&net_probe_rs)
            .arg("-o")
            .arg(&net_probe_bin)
            .status()
            .unwrap();
        assert!(compile_status.success(), "host compile of net_probe failed");

        let probe_script = dir.path().join("probe_bwrap.sh");
        std::fs::write(
            &probe_script,
            format!(
                r#"#!/bin/sh
set -u
# 1. RO src/ must reject mutation
if (printf 'tampered' >> /__many_rusts__/src/lib.rs) 2>/dev/null; then
  echo "ERROR: src was writable" >&2
  exit 11
fi
if chmod 644 /__many_rusts__/src/lib.rs 2>/dev/null; then
  echo "ERROR: chmod on RO src succeeded" >&2
  exit 12
fi
# 2. Network must be isolated (--unshare-all)
"{}" || exit 13
# 3. Create symlink in emit/ to test host output-collection rejection
ln -s /etc/passwd /__many_rusts__/emit/leak.rlib
exit 0
"#,
                net_probe_bin.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&probe_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_adv = mgr
            .materialize(
                "bwrap_adv",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_ro_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let adv_outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "bwrap_adv".to_string(),
                    rustc_bin: probe_script,
                    sandbox: sb_adv,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;

        assert!(
            matches!(
                adv_outcome,
                ExecutionOutcome::ExecutionError(ref msg)
                    if msg.contains("non-regular output entry rejected in emit_dir")
            ),
            "expected symlink in emit/ to trigger ExecutionError, got {adv_outcome:?}"
        );
        assert!(
            matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "canary listener must have received 0 connections from inside bwrap"
        );
        // Verify CAS file remained intact and read-only
        let cas_key = crate::cas::CasBlobKey::new(&src_ro_digest, false);
        let cas_blob_path = mgr.cas.blob_path(&cas_key).unwrap();
        assert_eq!(std::fs::read(&cas_blob_path).unwrap(), b"immutable_cas_payload\n");
    }

    #[test]
    fn resolve_bwrap_skips_non_executable_shadow_file_in_path() {
        let dir = TempDir::new().unwrap();
        let bad_dir = dir.path().join("bad");
        let good_dir = dir.path().join("good");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::create_dir_all(&good_dir).unwrap();
        let non_exec = bad_dir.join("dummy_bwrap");
        std::fs::write(&non_exec, b"not executable").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        let exec = good_dir.join("dummy_bwrap");
        std::fs::write(&exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        let joined = std::env::join_paths([&bad_dir, &good_dir]).unwrap();
        let found = imp::find_executable_in_path_env(Path::new("dummy_bwrap"), &joined);
        assert_eq!(found, Some(exec));
    }
}
