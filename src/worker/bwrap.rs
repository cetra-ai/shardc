use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::worker::bitcode::BitcodeCodeGenSpec;
use crate::worker::cgroup::{CgroupCpuController, JobCgroupGuard};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSandboxMode {
    None,
    LinuxNs {
        bwrap_bin: PathBuf,
        max_job_fsize_bytes: u64,
        helper_exe: Option<PathBuf>,
        cgroup_cpu: CgroupCpuController,
        seccomp_mode: crate::worker::seccomp::SeccompMode,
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
    pub dsymutil_bin_host: Option<&'a Path>,
    pub bc_objs_host_dir: Option<&'a Path>,
    pub bc_lld_sock_host_path: Option<&'a Path>,
    pub lld_boost_sock_host_path: Option<&'a Path>,
    pub dtlto_host_dir: Option<&'a Path>,
    pub dtlto_read_only: bool,
    pub dtlto_sock_host_path: Option<&'a Path>,
    pub mount_emit_dir: bool,
    pub doctest_capture_host_exe: Option<&'a Path>,
    pub doctest_capture_host_dir: Option<&'a Path>,
    pub cargo_locate_host_exe: Option<&'a Path>,
    pub env_vars: &'a [(String, String)],
    pub jobserver_fifo_in_sandbox: Option<&'a str>,
    pub in_sandbox_cwd: &'a str,
    pub in_sandbox_args: &'a [String],
    pub max_job_fsize_bytes: u64,
    pub real_manifest_dir_mount: Option<&'a str>,
    pub real_out_dir_mount: Option<&'a str>,
    pub real_ws_manifest_root: Option<&'a str>,
    /// Optional workspace-relative subdirectory (`""` for `/__shardc__/ws`,
    /// or `"crates/foo"` for `/__shardc__/ws/crates/foo`). When `Some(rel)`,
    /// bwrap mounts `<job_dir>/src` RO at `/__shardc__/ws[/<rel>]` (in addition
    /// to `/__shardc__/src`); the caller sets `in_sandbox_cwd = "/__shardc__/ws"`
    /// for `--chdir`.
    pub canonical_ws_rel_dir: Option<&'a str>,
    pub cpu_slots: u32,
    pub min_memory_bytes: u64,
    pub cgroup_cpu: &'a CgroupCpuController,
    pub seccomp_mode: crate::worker::seccomp::SeccompMode,
    pub extra_ro_bind_dirs: &'a [&'a Path],
    pub extra_ld_library_paths: &'a [&'a Path],
    pub controlled_ld_preload: Option<&'a str>,
    pub emit_dir_override: Option<&'a Path>,
    pub tmp_dir_override: Option<&'a Path>,
}

#[derive(Debug, Clone)]
pub struct ClangCompileOutcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub object_bytes: Option<Vec<u8>>,
    pub embeds_canonical_path: bool,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub struct BwrapDtltoOutput {
    pub obj_bytes: Vec<u8>,
    pub dwo_bytes: Option<Vec<u8>>,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub enum BwrapDtltoError {
    OomKilled { limit_bytes: u64, stderr: String },
    Cancelled,
    Failed(anyhow::Error),
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::{OsStr, OsString};
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use anyhow::Context;

    use crate::coordinator::validate::clang_cpp_output_language;
    use crate::dtlto_validate::{
        DTLTO_CANONICAL_DIR, validate_dtlto_common_backend_args, validate_dtlto_dwo_file_name,
        validate_dtlto_stage_filename,
    };
    use crate::path_leak::{PathLeakNeedles, scan_bytes_for_canonical_path_leaks};
    use crate::proto::CANONICAL_PREFIX;
    use crate::worker::bitcode::{
        BitcodeCodeGenSpec, INTERNAL_BITCODE_COMPILE_SUBCOMMAND, MAX_BITCODE_INPUT_BYTES,
        MAX_BITCODE_OBJECT_BYTES,
    };
    use crate::worker::cgroup::{CgroupCpuController, JobCgroupGuard};
    use crate::worker::clang::{
        MAX_C_OBJECT_STDIO_BYTES, build_remote_clang_args, is_valid_object_for_target,
        maybe_splice_trusted_clang_x86_intrinsics, spawn_bounded_pipe_reader,
    };
    use crate::worker::safe_fs;
    use crate::worker::seccomp::{SeccompFdGuard, SeccompMode};

    use super::{BwrapDtltoError, BwrapDtltoOutput, BwrapMountSpec, ClangCompileOutcome};

    const MAX_BWRAP_HELPER_STDERR_BYTES: usize = 16 * 1024;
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

    pub(super) fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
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

    pub(super) fn append_base_system_ro_mounts(args: &mut Vec<OsString>) -> anyhow::Result<()> {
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

    pub(super) fn seed_base_mounted_ro() -> Vec<PathBuf> {
        let mut mounted = vec![PathBuf::from("/usr")];
        for path_str in BASE_SYSTEM_ENTRIES {
            let p = Path::new(path_str);
            if std::fs::symlink_metadata(p).is_ok() {
                mounted.push(p.to_path_buf());
            }
        }
        mounted
    }

    fn path_overlaps_any<'a>(candidate: &Path, existing: &'a [PathBuf]) -> Option<&'a Path> {
        existing
            .iter()
            .find(|root| candidate.starts_with(root) || root.starts_with(candidate))
            .map(PathBuf::as_path)
    }

    pub(super) fn maybe_mount_ro_dir(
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

    fn bwrap_supports_size_flag(bwrap_bin: &Path) -> bool {
        use std::sync::{Mutex, OnceLock};
        static CACHE: OnceLock<Mutex<std::collections::HashMap<PathBuf, bool>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        if let Some(&supported) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(bwrap_bin)
        {
            return supported;
        }
        let supported = std::process::Command::new(bwrap_bin)
            .arg("--help")
            .env_clear()
            .output()
            .map(|out| {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                stdout.contains("--size") || stderr.contains("--size")
            })
            .unwrap_or(false);
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(bwrap_bin.to_path_buf(), supported);
        supported
    }

    pub(super) fn push_tmpfs_tmp_mount(args: &mut Vec<OsString>, bwrap_bin: &Path, tmpfs_cap: u64) {
        // bubblewrap < 0.7.0 (e.g. 0.6.1 in Ubuntu 22.04 guest rootfs) does not support `--size`;
        // inside microVMs / cgroup v2, tmpfs memory is still strictly bounded by `memory.max`.
        if bwrap_supports_size_flag(bwrap_bin) {
            args.push(OsString::from("--size"));
            args.push(OsString::from(tmpfs_cap.to_string()));
        }
        args.push(OsString::from("--tmpfs"));
        args.push(OsString::from("/tmp"));
    }

    pub fn probe_bwrap_sandbox_with_seccomp(
        bwrap_path: Option<&Path>,
        seccomp_mode: SeccompMode,
    ) -> anyhow::Result<PathBuf> {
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
            OsString::from("shardc"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args)?;
        push_tmpfs_tmp_mount(&mut args, &bwrap_bin, 67_108_864);
        args.extend([
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);
        let seccomp_guard = prepare_seccomp_arg(&mut args, seccomp_mode)?;
        args.extend([OsString::from("--"), OsString::from(true_bin)]);

        let mut cmd = std::process::Command::new(&bwrap_bin);
        cmd.args(&args).env_clear();
        if let Some(guard) = seccomp_guard.as_ref() {
            let raw_fd = guard.raw_fd();
            // SAFETY: clears FD_CLOEXEC on `raw_fd` strictly inside the forked child before exec.
            unsafe {
                std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
                    SeccompFdGuard::clear_cloexec_in_pre_exec(raw_fd)
                });
            }
        }

        let out = cmd.output().with_context(|| {
            format!(
                "failed executing bwrap probe via {}",
                bwrap_bin.display()
            )
        })?;
        drop(seccomp_guard);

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

    fn prepare_seccomp_arg(
        args: &mut Vec<OsString>,
        seccomp_mode: SeccompMode,
    ) -> anyhow::Result<Option<SeccompFdGuard>> {
        if !seccomp_mode.is_enforced() {
            return Ok(None);
        }
        let guard = SeccompFdGuard::new_default()?;
        args.push(OsString::from("--seccomp"));
        args.push(OsString::from(guard.raw_fd().to_string()));
        Ok(Some(guard))
    }

    fn attach_seccomp_pre_exec(
        cmd: &mut tokio::process::Command,
        guard: Option<&SeccompFdGuard>,
    ) {
        if let Some(guard) = guard {
            let raw_fd = guard.raw_fd();
            // SAFETY: clears FD_CLOEXEC on `raw_fd` strictly inside the forked child before exec.
            unsafe {
                cmd.pre_exec(move || SeccompFdGuard::clear_cloexec_in_pre_exec(raw_fd));
            }
        }
    }

    fn apply_rlimit_fsize(cmd: &mut tokio::process::Command, max_job_fsize_bytes: u64) {
        if max_job_fsize_bytes > 0 {
            let limit = libc::rlim_t::try_from(max_job_fsize_bytes).unwrap_or(libc::RLIM_INFINITY);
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
    }

    fn cleanup_writable_temp_dir(dir: tempfile::TempDir) {
        let path = dir.keep();
        crate::worker::sandbox::make_dirs_writable(&path);
        for attempt in 0..5 {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::NotFound => return,
                Err(e)
                    if (e.raw_os_error() == Some(libc::ENOTEMPTY)
                        || e.kind() == ErrorKind::DirectoryNotEmpty)
                        && attempt < 4 =>
                {
                    crate::worker::sandbox::make_dirs_writable(&path);
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return,
            }
        }
    }

    struct WritableTempDirGuard(Option<tempfile::TempDir>);

    impl Drop for WritableTempDirGuard {
        fn drop(&mut self) {
            if let Some(dir) = self.0.take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn_blocking(move || cleanup_writable_temp_dir(dir));
                } else {
                    cleanup_writable_temp_dir(dir);
                }
            }
        }
    }

    struct ProcessGroupKillGuard {
        pgid: Option<i32>,
        stdout_abort: Option<tokio::task::AbortHandle>,
        stderr_abort: Option<tokio::task::AbortHandle>,
    }

    impl ProcessGroupKillGuard {
        fn disarm(&mut self) {
            self.pgid = None;
        }
    }

    impl Drop for ProcessGroupKillGuard {
        fn drop(&mut self) {
            if let Some(pgid) = self.pgid.take()
                && pgid > 0
            {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            if let Some(abort) = self.stdout_abort.take() {
                abort.abort();
            }
            if let Some(abort) = self.stderr_abort.take() {
                abort.abort();
            }
        }
    }

    async fn recv_cancel(rx: &mut Option<tokio::sync::oneshot::Receiver<()>>) {
        let Some(inner) = rx.as_mut() else {
            std::future::pending::<()>().await;
            return;
        };
        if inner.await.is_err() {
            *rx = None;
            std::future::pending::<()>().await;
        }
    }

    async fn kill_child_and_reap(
        child: &mut tokio::process::Child,
        pgid: Option<i32>,
        kill_guard: &mut ProcessGroupKillGuard,
    ) {
        if let Some(pgid) = pgid
            && pgid > 0
        {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.start_kill();
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_ok_and(|r| r.is_ok())
        {
            kill_guard.disarm();
        }
        if let Some(abort) = kill_guard.stdout_abort.take() {
            abort.abort();
        }
        if let Some(abort) = kill_guard.stderr_abort.take() {
            abort.abort();
        }
    }

    pub(super) fn is_forbidden_clang_mount_root(path: &Path) -> bool {
        matches!(
            path.to_str(),
            Some("/" | "/tmp" | "/var" | "/home" | "/opt" | "/usr" | "/etc" | "/run")
        ) || path.as_os_str().is_empty()
    }

    fn mount_clang_dir_and_libs(
        args: &mut Vec<OsString>,
        mounted_ro: &mut Vec<PathBuf>,
        dir: &Path,
    ) -> anyhow::Result<()> {
        let norm_dir = std::fs::canonicalize(dir)
            .unwrap_or_else(|_| crate::client::classify::lexical_normalize(dir));
        if is_forbidden_clang_mount_root(&norm_dir) || is_forbidden_clang_mount_root(dir) {
            return Ok(());
        }
        maybe_mount_ro_dir(args, mounted_ro, dir)?;
        if dir.file_name() == Some(OsStr::new("bin"))
            && let Some(prefix) = dir.parent()
        {
            let norm_prefix = std::fs::canonicalize(prefix)
                .unwrap_or_else(|_| crate::client::classify::lexical_normalize(prefix));
            if !is_forbidden_clang_mount_root(&norm_prefix)
                && !is_forbidden_clang_mount_root(prefix)
            {
                for lib_sub in ["lib", "lib64"] {
                    let lib_dir = prefix.join(lib_sub);
                    if lib_dir.is_dir() {
                        maybe_mount_ro_dir(args, mounted_ro, &lib_dir)?;
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_bitcode_compile_with_cgroup(
        bwrap_bin: &Path,
        helper_exe: &Path,
        llvm_lib_path: &Path,
        bc_bytes: &[u8],
        spec: &BitcodeCodeGenSpec,
        max_job_fsize_bytes: u64,
        timeout: Duration,
        cgroup_cpu: &CgroupCpuController,
        seccomp_mode: SeccompMode,
        target_triple: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(!bc_bytes.is_empty(), "LLVM bitcode input is empty");
        anyhow::ensure!(
            bc_bytes.len() <= MAX_BITCODE_INPUT_BYTES,
            "bitcode input ({} bytes) exceeds max size of {MAX_BITCODE_INPUT_BYTES} bytes",
            bc_bytes.len()
        );

        let helper_exe_owned = helper_exe.to_path_buf();
        let llvm_lib_path_owned = llvm_lib_path.to_path_buf();
        let bc_owned = bc_bytes.to_vec();
        let spec_bytes =
            serde_json::to_vec(spec).context("failed to serialize BitcodeCodeGenSpec")?;

        let (work_dir_guard, in_dir, out_dir, canon_helper, canon_llvm) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let canon_helper = std::fs::canonicalize(&helper_exe_owned).with_context(|| {
                    format!(
                        "failed to canonicalize bitcode helper {}",
                        helper_exe_owned.display()
                    )
                })?;
                anyhow::ensure!(
                    canon_helper.is_file(),
                    "bitcode helper {} is not a regular file",
                    canon_helper.display()
                );

                let canon_llvm =
                    std::fs::canonicalize(&llvm_lib_path_owned).with_context(|| {
                        format!(
                            "failed to canonicalize libLLVM path {}",
                            llvm_lib_path_owned.display()
                        )
                    })?;
                anyhow::ensure!(
                    canon_llvm.is_file(),
                    "libLLVM path {} is not a regular file",
                    canon_llvm.display()
                );

                let work_dir = tempfile::Builder::new()
                    .prefix("shardc-bc-")
                    .tempdir()
                    .context("failed creating ephemeral bwrap bitcode tempdir")?;
                let guard = WritableTempDirGuard(Some(work_dir));
                let root = guard.0.as_ref().expect("guard holds TempDir").path();
                let in_dir = root.join("in");
                let out_dir = root.join("out");
                std::fs::create_dir_all(&in_dir).with_context(|| {
                    format!("failed creating bwrap bitcode in dir {}", in_dir.display())
                })?;
                std::fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed creating bwrap bitcode out dir {}", out_dir.display())
                })?;
                std::fs::write(in_dir.join("input.bc"), &bc_owned)
                    .context("failed writing bwrap bitcode input.bc")?;
                std::fs::write(in_dir.join("spec.json"), &spec_bytes)
                    .context("failed writing bwrap bitcode spec.json")?;

                Ok((guard, in_dir, out_dir, canon_helper, canon_llvm))
            })
            .await
            .context("bwrap bitcode setup task panicked")??;

        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("shardc"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args)?;

        let tmpfs_cap = if max_job_fsize_bytes > 0 {
            max_job_fsize_bytes.min(512 * 1024 * 1024)
        } else {
            512 * 1024 * 1024
        };
        push_tmpfs_tmp_mount(&mut args, bwrap_bin, tmpfs_cap);
        args.extend([
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);

        let mut mounted_ro = seed_base_mounted_ro();
        if let Some(llvm_lib_dir) = canon_llvm.parent() {
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, llvm_lib_dir)?;
        }
        if let Some(orig_llvm_dir) = llvm_lib_path.parent()
            && orig_llvm_dir.is_absolute()
            && canon_llvm.parent() != Some(orig_llvm_dir)
        {
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, orig_llvm_dir)?;
        }

        let helper_in_sandbox = format!("{CANONICAL_PREFIX}/bin/shardc");
        let in_mount = format!("{CANONICAL_PREFIX}/in");
        let out_mount = format!("{CANONICAL_PREFIX}/out");

        args.extend([
            OsString::from("--dir"),
            OsString::from(CANONICAL_PREFIX),
            OsString::from("--dir"),
            OsString::from(format!("{CANONICAL_PREFIX}/bin")),
            OsString::from("--ro-bind"),
            canon_helper.into_os_string(),
            OsString::from(&helper_in_sandbox),
            OsString::from("--ro-bind"),
            in_dir.into_os_string(),
            OsString::from(&in_mount),
            OsString::from("--bind"),
            out_dir.clone().into_os_string(),
            OsString::from(&out_mount),
            OsString::from("--chdir"),
            OsString::from(&out_mount),
            OsString::from("--setenv"),
            OsString::from("TMPDIR"),
            OsString::from("/tmp"),
        ]);
        let seccomp_guard = prepare_seccomp_arg(&mut args, seccomp_mode)?;
        args.extend([
            OsString::from("--"),
            OsString::from(&helper_in_sandbox),
            OsString::from(INTERNAL_BITCODE_COMPILE_SUBCOMMAND),
            OsString::from("--llvm-lib"),
            canon_llvm.into_os_string(),
            OsString::from("--input"),
            OsString::from(format!("{in_mount}/input.bc")),
            OsString::from("--spec"),
            OsString::from(format!("{in_mount}/spec.json")),
            OsString::from("--output"),
            OsString::from(format!("{out_mount}/output.o")),
        ]);

        let (mut cmd, cg_guard) = cgroup_cpu.wrap_bwrap_bitcode_command(bwrap_bin, &args)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        apply_rlimit_fsize(&mut cmd, max_job_fsize_bytes);
        attach_seccomp_pre_exec(&mut cmd, seccomp_guard.as_ref());

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn bwrap bitcode helper via {}",
                bwrap_bin.display()
            )
        })?;
        drop(seccomp_guard);
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 0);
        let mut kill_guard = ProcessGroupKillGuard {
            pgid,
            stdout_abort: None,
            stderr_abort: None,
        };

        let stderr_pipe = child.stderr.take();
        let stderr_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt as _;
            let Some(mut stderr) = stderr_pipe else {
                return Vec::new();
            };
            let mut kept = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let rem = MAX_BWRAP_HELPER_STDERR_BYTES.saturating_sub(kept.len());
                        if rem > 0 {
                            kept.extend_from_slice(&buf[..n.min(rem)]);
                        }
                    }
                }
            }
            kept
        });
        kill_guard.stderr_abort = Some(stderr_task.abort_handle());

        let wait_res = tokio::time::timeout(timeout, child.wait()).await;
        let status = match wait_res {
            Ok(Ok(status)) => {
                // Disarm immediately after reaping to avoid signalling a recycled PID.
                kill_guard.disarm();
                status
            }
            Ok(Err(err)) => {
                return Err(err).context("failed waiting for bwrap bitcode helper");
            }
            Err(_elapsed) => {
                if let Some(pgid) = pgid
                    && pgid > 0
                {
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = child.start_kill();
                if tokio::time::timeout(Duration::from_secs(5), child.wait())
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    kill_guard.disarm();
                }
                stderr_task.abort();
                anyhow::bail!("bwrap bitcode helper timed out after {timeout:?}");
            }
        };

        let stderr_bytes = stderr_task.await.unwrap_or_default();
        kill_guard.stderr_abort = None;
        if !status.success() {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match (status.code(), status.signal()) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(sig)) => format!("signal {sig}"),
                _ => format!("status {status}"),
            };
            if let Some(limit_bytes) = cg_guard.as_ref().and_then(|cg| cg.oom_kill_limit_bytes(status))
            {
                if limit_bytes > 0 {
                    let limit_mib = limit_bytes.div_ceil(1024 * 1024);
                    anyhow::bail!(
                        "bwrap bitcode helper exceeded worker memory limit ({limit_mib} MiB) ({detail}): {}",
                        String::from_utf8_lossy(&stderr_bytes).trim()
                    );
                }
                anyhow::bail!(
                    "bwrap bitcode helper exceeded worker memory limit ({detail}): {}",
                    String::from_utf8_lossy(&stderr_bytes).trim()
                );
            }
            anyhow::bail!(
                "bwrap bitcode helper failed ({detail}): {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }

        let target_triple_owned = target_triple.map(str::to_string);
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let _keep_dir_alive = work_dir_guard;
            let mut file = safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))
                .with_context(|| {
                    format!(
                        "bwrap bitcode helper did not produce confined regular output.o in {}",
                        out_dir.display()
                    )
                })?;
            let obj_bytes = safe_fs::read_opened_file_bounded(&mut file, MAX_BITCODE_OBJECT_BYTES)
                .context("failed reading bounded bitcode object output.o")?;
            anyhow::ensure!(
                crate::worker::bitcode::is_valid_bitcode_object_bytes(
                    &obj_bytes,
                    target_triple_owned.as_deref(),
                ),
                "bwrap bitcode helper output.o is empty or not a valid ELF/Mach-O object ({} bytes)",
                obj_bytes.len()
            );
            Ok(obj_bytes)
        })
        .await
        .context("bwrap bitcode output read task panicked")?
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_clang_compile_with_cgroup(
        bwrap_bin: &Path,
        clang_bin: &Path,
        req: &crate::proto::ExecuteCRequest,
        preprocessed_bytes: &[u8],
        timeout: Duration,
        max_job_fsize_bytes: u64,
        max_object_bytes: u64,
        cgroup_cpu: &CgroupCpuController,
        seccomp_mode: SeccompMode,
        mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    ) -> anyhow::Result<ClangCompileOutcome> {
        anyhow::ensure!(
            !preprocessed_bytes.is_empty(),
            "preprocessed C input is empty"
        );
        anyhow::ensure!(
            !clang_bin.as_os_str().is_empty(),
            "clang_bin must not be empty"
        );
        let (_cpp_lang, input_filename) = clang_cpp_output_language(&req.language)
            .ok_or_else(|| anyhow::anyhow!("unsupported remote C language: {:?}", req.language))?;

        let clang_bin_owned = clang_bin.to_path_buf();
        let req_for_splice = req.clone();
        let bytes_owned = preprocessed_bytes.to_vec();
        let input_filename_owned = input_filename.to_string();

        let (work_dir_guard, in_dir, out_dir, resolved_clang, canon_clang) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let resolved_clang =
                    if clang_bin_owned.components().count() == 1 && !clang_bin_owned.is_absolute()
                    {
                        find_executable_in_path(&clang_bin_owned).ok_or_else(|| {
                            anyhow::anyhow!(
                                "failed to locate {:?} on PATH",
                                clang_bin_owned.display()
                            )
                        })?
                    } else {
                        clang_bin_owned
                    };
                let resolved_clang = if resolved_clang.is_absolute() {
                    crate::client::classify::lexical_normalize(&resolved_clang)
                } else {
                    let cwd = std::env::current_dir().context(
                        "failed to determine current working directory for clang_bin",
                    )?;
                    crate::client::classify::lexical_normalize(&cwd.join(&resolved_clang))
                };
                let canon_clang = std::fs::canonicalize(&resolved_clang).with_context(|| {
                    format!(
                        "failed to canonicalize clang binary {}",
                        resolved_clang.display()
                    )
                })?;
                anyhow::ensure!(
                    canon_clang.is_file(),
                    "clang binary {} is not a regular file",
                    canon_clang.display()
                );

                let work_dir = tempfile::Builder::new()
                    .prefix("shardc-c-")
                    .tempdir()
                    .context("failed creating ephemeral bwrap clang tempdir")?;
                let guard = WritableTempDirGuard(Some(work_dir));
                let root = guard.0.as_ref().expect("guard holds TempDir").path();
                let in_dir = root.join("in");
                let out_dir = root.join("out");
                std::fs::create_dir_all(&in_dir).with_context(|| {
                    format!("failed creating bwrap clang in dir {}", in_dir.display())
                })?;
                std::fs::create_dir_all(&out_dir).with_context(|| {
                    format!("failed creating bwrap clang out dir {}", out_dir.display())
                })?;
                let in_path = in_dir.join(&input_filename_owned);
                let effective_bytes = match maybe_splice_trusted_clang_x86_intrinsics(
                    &resolved_clang,
                    &req_for_splice,
                    &bytes_owned,
                )? {
                    Some(spliced) => spliced,
                    None => bytes_owned,
                };
                std::fs::write(&in_path, &effective_bytes).with_context(|| {
                    format!(
                        "failed writing bwrap clang input {}",
                        in_path.display()
                    )
                })?;
                Ok((guard, in_dir, out_dir, resolved_clang, canon_clang))
            })
            .await
            .context("bwrap clang setup task panicked")??;

        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("shardc"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args)?;

        let tmpfs_cap = if max_job_fsize_bytes > 0 {
            max_job_fsize_bytes.min(512 * 1024 * 1024)
        } else {
            512 * 1024 * 1024
        };
        push_tmpfs_tmp_mount(&mut args, bwrap_bin, tmpfs_cap);
        args.extend([
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);

        let mut mounted_ro = seed_base_mounted_ro();
        if let Some(clang_parent) = resolved_clang.parent() {
            mount_clang_dir_and_libs(&mut args, &mut mounted_ro, clang_parent)?;
        }
        if let Some(canon_parent) = canon_clang.parent() {
            mount_clang_dir_and_libs(&mut args, &mut mounted_ro, canon_parent)?;
        }

        let in_mount = format!("{CANONICAL_PREFIX}/in");
        let out_mount = format!("{CANONICAL_PREFIX}/emit");
        let in_sandbox_input = PathBuf::from(format!("{in_mount}/{input_filename}"));
        let in_sandbox_output = PathBuf::from(format!("{out_mount}/output.o"));
        let clang_args = build_remote_clang_args(req, &in_sandbox_input, &in_sandbox_output)?;

        args.extend([
            OsString::from("--dir"),
            OsString::from(CANONICAL_PREFIX),
            OsString::from("--ro-bind"),
            in_dir.into_os_string(),
            OsString::from(&in_mount),
            OsString::from("--bind"),
            out_dir.clone().into_os_string(),
            OsString::from(&out_mount),
            OsString::from("--chdir"),
            OsString::from(&out_mount),
            OsString::from("--setenv"),
            OsString::from("TMPDIR"),
            OsString::from("/tmp"),
            OsString::from("--setenv"),
            OsString::from("PATH"),
            OsString::from("/usr/bin:/bin"),
        ]);
        let seccomp_guard = prepare_seccomp_arg(&mut args, seccomp_mode)?;
        args.extend([OsString::from("--"), resolved_clang.into_os_string()]);
        for arg in &clang_args {
            args.push(OsString::from(arg));
        }

        let mut cancel_rx = match cancel_rx.try_recv() {
            Ok(()) => anyhow::bail!("remote clang compile cancelled"),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => Some(cancel_rx),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => None,
        };
        let (mut cmd, cg_guard) = cgroup_cpu.wrap_bwrap_command(1, bwrap_bin, &args)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        apply_rlimit_fsize(&mut cmd, max_job_fsize_bytes);
        attach_seccomp_pre_exec(&mut cmd, seccomp_guard.as_ref());

        let started = Instant::now();
        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn bwrap clang compile via {}",
                bwrap_bin.display()
            )
        })?;
        drop(seccomp_guard);
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 0);
        let mut kill_guard = ProcessGroupKillGuard {
            pgid,
            stdout_abort: None,
            stderr_abort: None,
        };

        let stdout_task =
            spawn_bounded_pipe_reader(child.stdout.take(), MAX_C_OBJECT_STDIO_BYTES);
        let stderr_task =
            spawn_bounded_pipe_reader(child.stderr.take(), MAX_C_OBJECT_STDIO_BYTES);
        kill_guard.stdout_abort = Some(stdout_task.abort_handle());
        kill_guard.stderr_abort = Some(stderr_task.abort_handle());

        let status = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => {
                kill_child_and_reap(&mut child, pgid, &mut kill_guard).await;
                anyhow::bail!("bwrap clang compile cancelled");
            }
            wait_res = tokio::time::timeout(timeout, child.wait()) => {
                match wait_res {
                    Ok(Ok(status)) => {
                        kill_guard.disarm();
                        status
                    }
                    Ok(Err(err)) => {
                        return Err(err).context("failed waiting for bwrap clang compile");
                    }
                    Err(_elapsed) => {
                        kill_child_and_reap(&mut child, pgid, &mut kill_guard).await;
                        anyhow::bail!("bwrap clang compile timed out after {timeout:?}");
                    }
                }
            }
        };

        let stdout_bytes = stdout_task.await.unwrap_or_default();
        let stderr_bytes = stderr_task.await.unwrap_or_default();
        kill_guard.stdout_abort = None;
        kill_guard.stderr_abort = None;

        if !status.success()
            && let Some(limit_bytes) =
                cg_guard.as_ref().and_then(|cg| cg.oom_kill_limit_bytes(status))
        {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match (status.code(), status.signal()) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(sig)) => format!("signal {sig}"),
                _ => format!("status {status}"),
            };
            if limit_bytes > 0 {
                let limit_mib = limit_bytes.div_ceil(1024 * 1024);
                anyhow::bail!(
                    "bwrap clang compile exceeded worker memory limit ({limit_mib} MiB) ({detail}): {}",
                    String::from_utf8_lossy(&stderr_bytes).trim()
                );
            }
            anyhow::bail!(
                "bwrap clang compile exceeded worker memory limit ({detail}): {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }

        if status.code().is_none() {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match status.signal() {
                Some(sig) => format!("signal {sig}"),
                None => format!("status {status}"),
            };
            anyhow::bail!(
                "bwrap clang compile terminated by {detail}: {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }

        let exit_code = status.code().unwrap_or(-1);
        let duration_ms = started.elapsed().as_millis() as u64;
        if exit_code != 0 {
            return Ok(ClangCompileOutcome {
                exit_code,
                stdout: stdout_bytes,
                stderr: stderr_bytes,
                object_bytes: None,
                embeds_canonical_path: false,
                duration_ms,
            });
        }

        let target_triple = req.target_triple.clone();
        let (obj_bytes, embeds_canonical_path) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<u8>, bool)> {
                let _keep_dir_alive = work_dir_guard;
                let mut file = safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))
                    .with_context(|| {
                        format!(
                            "bwrap clang did not produce confined regular output.o in {}",
                            out_dir.display()
                        )
                    })?;
                let max_len = usize::try_from(max_object_bytes).unwrap_or(usize::MAX);
                let obj_bytes = safe_fs::read_opened_file_bounded(&mut file, max_len)
                    .context("failed reading bounded clang object output.o")?;
                anyhow::ensure!(
                    is_valid_object_for_target(&obj_bytes, &target_triple),
                    "bwrap clang output.o is not a valid object file for target {target_triple} ({} bytes)",
                    obj_bytes.len()
                );
                let leaks = scan_bytes_for_canonical_path_leaks(
                    &obj_bytes,
                    &PathLeakNeedles {
                        src_needles: vec![CANONICAL_PREFIX.as_bytes().to_vec()],
                        out_needles: Vec::new(),
                    },
                );
                Ok((obj_bytes, leaks.any()))
            })
            .await
            .context("bwrap clang output read task panicked")??;

        Ok(ClangCompileOutcome {
            exit_code: 0,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            object_bytes: Some(obj_bytes),
            embeds_canonical_path,
            duration_ms,
        })
    }

    /// Returns `true` if `bytes` has any `.debug_*` / `.zdebug_*` ELF section, or fail-safely
    /// returns `true` when the ELF header, section table, or `.shstrtab` cannot be parsed cleanly
    /// (e.g. non-ELF inputs, extended `SHN_XINDEX` tables, or truncated/corrupt headers).
    /// Returns `false` ONLY when an ELF32/ELF64 section table parses cleanly with zero debug sections
    /// (such as `clang`'s 208-byte `[NULL, .strtab]` stub on `-g0` bitcode).
    pub(super) fn elf_dwo_has_debug_sections(bytes: &[u8]) -> bool {
        if bytes.len() < 16 || &bytes[0..4] != b"\x7fELF" {
            return true;
        }
        let ei_class = bytes[4];
        let ei_data = bytes[5];
        let is_le = match ei_data {
            1 => true,
            2 => false,
            _ => return true,
        };
        let read_u16 = |off: usize| -> Option<u16> {
            let s: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
            Some(if is_le {
                u16::from_le_bytes(s)
            } else {
                u16::from_be_bytes(s)
            })
        };
        let read_u32 = |off: usize| -> Option<u32> {
            let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
            Some(if is_le {
                u32::from_le_bytes(s)
            } else {
                u32::from_be_bytes(s)
            })
        };
        let read_u64 = |off: usize| -> Option<u64> {
            let s: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
            Some(if is_le {
                u64::from_le_bytes(s)
            } else {
                u64::from_be_bytes(s)
            })
        };

        let (e_shoff, e_shentsize, e_shnum, e_shstrndx, min_shentsize) = match ei_class {
            1 => {
                if bytes.len() < 52 {
                    return true;
                }
                let Some(shoff) = read_u32(32).map(u64::from) else {
                    return true;
                };
                let (Some(shentsize), Some(shnum), Some(shstrndx)) =
                    (read_u16(46), read_u16(48), read_u16(50))
                else {
                    return true;
                };
                (shoff, shentsize, shnum, shstrndx, 40u16)
            }
            2 => {
                if bytes.len() < 64 {
                    return true;
                }
                let Some(shoff) = read_u64(40) else {
                    return true;
                };
                let (Some(shentsize), Some(shnum), Some(shstrndx)) =
                    (read_u16(58), read_u16(60), read_u16(62))
                else {
                    return true;
                };
                (shoff, shentsize, shnum, shstrndx, 64u16)
            }
            _ => return true,
        };

        if e_shoff == 0
            || e_shnum == 0
            || e_shnum >= 0xff00
            || e_shstrndx == 0
            || e_shstrndx >= e_shnum
            || e_shstrndx >= 0xff00
            || e_shentsize < min_shentsize
        {
            return true;
        }
        let Some(table_bytes) = u64::from(e_shnum).checked_mul(u64::from(e_shentsize)) else {
            return true;
        };
        let Some(table_end) = e_shoff.checked_add(table_bytes) else {
            return true;
        };
        let Ok(table_end_usize) = usize::try_from(table_end) else {
            return true;
        };
        if table_end_usize > bytes.len() {
            return true;
        }

        let sh_range = |idx: u16| -> Option<(usize, u64, u64)> {
            let off = e_shoff
                .checked_add(u64::from(idx).checked_mul(u64::from(e_shentsize))?)?;
            let off = usize::try_from(off).ok()?;
            let sh_name = usize::try_from(read_u32(off)?).ok()?;
            let (sh_offset, sh_size) = if ei_class == 1 {
                (u64::from(read_u32(off + 16)?), u64::from(read_u32(off + 20)?))
            } else {
                (read_u64(off + 24)?, read_u64(off + 32)?)
            };
            Some((sh_name, sh_offset, sh_size))
        };

        let Some((_, shstr_off, shstr_size)) = sh_range(e_shstrndx) else {
            return true;
        };
        let Some(shstr_end) = shstr_off.checked_add(shstr_size) else {
            return true;
        };
        let (Ok(s_start), Ok(s_end)) = (usize::try_from(shstr_off), usize::try_from(shstr_end))
        else {
            return true;
        };
        let Some(shstrtab) = bytes.get(s_start..s_end) else {
            return true;
        };

        for idx in 0..e_shnum {
            let Some((sh_name, _, _)) = sh_range(idx) else {
                return true;
            };
            let Some(tail) = shstrtab.get(sh_name..) else {
                return true;
            };
            let Some(nul_pos) = tail.iter().position(|&b| b == 0) else {
                return true;
            };
            let name = &tail[..nul_pos];
            if name.starts_with(b".debug_") || name.starts_with(b".zdebug_") {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_dtlto_compile_with_cgroup(
        bwrap_bin: &Path,
        max_job_fsize_bytes: u64,
        clang_bin: &Path,
        stage_dir: &Path,
        primary_bc_name: &str,
        index_bc_name: &str,
        target_triple: &str,
        validated_common_args: &[String],
        dwo_file_name: Option<&str>,
        min_memory_bytes: u64,
        timeout: Duration,
        cgroup_cpu: &CgroupCpuController,
        seccomp_mode: SeccompMode,
        mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<BwrapDtltoOutput, BwrapDtltoError> {
        if clang_bin.as_os_str().is_empty() {
            return Err(BwrapDtltoError::Failed(anyhow::anyhow!(
                "clang_bin must not be empty"
            )));
        }
        validate_dtlto_stage_filename(primary_bc_name)
            .map_err(|e| BwrapDtltoError::Failed(anyhow::anyhow!(e)))?;
        validate_dtlto_stage_filename(index_bc_name)
            .map_err(|e| BwrapDtltoError::Failed(anyhow::anyhow!(e)))?;
        if primary_bc_name == index_bc_name {
            return Err(BwrapDtltoError::Failed(anyhow::anyhow!(
                "primary_bc_name and index_bc_name collide on {primary_bc_name:?}"
            )));
        }
        if let Some(dwo_name) = dwo_file_name {
            validate_dtlto_dwo_file_name(dwo_name)
                .map_err(|e| BwrapDtltoError::Failed(anyhow::anyhow!(e)))?;
        }
        let dwo_name_nonempty = dwo_file_name.filter(|s| !s.is_empty());
        let expect_dwo = dwo_name_nonempty.is_some();
        let validated_args =
            validate_dtlto_common_backend_args(validated_common_args, target_triple)
                .map_err(|e| BwrapDtltoError::Failed(anyhow::anyhow!(e)))?;

        let mut cancel_rx = match cancel_rx.try_recv() {
            Ok(()) => return Err(BwrapDtltoError::Cancelled),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => Some(cancel_rx),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => None,
        };

        let clang_bin_owned = clang_bin.to_path_buf();
        let stage_dir_owned = stage_dir.to_path_buf();
        let (work_dir_guard, out_dir, canon_stage_dir, resolved_clang, canon_clang) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let canon_stage_dir = std::fs::canonicalize(&stage_dir_owned).with_context(|| {
                    format!(
                        "failed to canonicalize DTLTO stage_dir {}",
                        stage_dir_owned.display()
                    )
                })?;
                anyhow::ensure!(
                    canon_stage_dir.is_dir(),
                    "DTLTO stage_dir {} is not a directory",
                    canon_stage_dir.display()
                );

                let resolved_clang = if clang_bin_owned.components().count() == 1
                    && !clang_bin_owned.is_absolute()
                {
                    find_executable_in_path(&clang_bin_owned).ok_or_else(|| {
                        anyhow::anyhow!(
                            "failed to locate {:?} on PATH",
                            clang_bin_owned.display()
                        )
                    })?
                } else {
                    clang_bin_owned
                };
                let resolved_clang = if resolved_clang.is_absolute() {
                    crate::client::classify::lexical_normalize(&resolved_clang)
                } else {
                    let cwd = std::env::current_dir().context(
                        "failed to determine current working directory for clang_bin",
                    )?;
                    crate::client::classify::lexical_normalize(&cwd.join(&resolved_clang))
                };
                let canon_clang = std::fs::canonicalize(&resolved_clang).with_context(|| {
                    format!(
                        "failed to canonicalize clang binary {}",
                        resolved_clang.display()
                    )
                })?;
                anyhow::ensure!(
                    canon_clang.is_file(),
                    "clang binary {} is not a regular file",
                    canon_clang.display()
                );

                let out_temp = tempfile::Builder::new()
                    .prefix("shardc-dtlto-out-")
                    .tempdir()
                    .context("failed creating ephemeral bwrap DTLTO output tempdir")?;
                std::fs::set_permissions(out_temp.path(), std::fs::Permissions::from_mode(0o700))
                    .with_context(|| {
                        format!(
                            "failed setting 0700 permissions on DTLTO out_dir {}",
                            out_temp.path().display()
                        )
                    })?;
                let guard = WritableTempDirGuard(Some(out_temp));
                let out_dir = guard
                    .0
                    .as_ref()
                    .expect("guard holds TempDir")
                    .path()
                    .to_path_buf();
                Ok((guard, out_dir, canon_stage_dir, resolved_clang, canon_clang))
            })
            .await
            .context("bwrap DTLTO setup task panicked")
            .map_err(BwrapDtltoError::Failed)?
            .map_err(BwrapDtltoError::Failed)?;

        if let Some(rx) = cancel_rx.as_mut() {
            match rx.try_recv() {
                Ok(()) => return Err(BwrapDtltoError::Cancelled),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => cancel_rx = None,
            }
        }

        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("shardc"),
            OsString::from("--die-with-parent"),
            OsString::from("--new-session"),
            OsString::from("--clearenv"),
        ];
        append_base_system_ro_mounts(&mut args).map_err(BwrapDtltoError::Failed)?;

        let tmpfs_cap = if max_job_fsize_bytes > 0 {
            max_job_fsize_bytes.min(512 * 1024 * 1024)
        } else {
            512 * 1024 * 1024
        };
        push_tmpfs_tmp_mount(&mut args, bwrap_bin, tmpfs_cap);
        args.extend([
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);

        let mut mounted_ro = seed_base_mounted_ro();
        if let Some(clang_parent) = resolved_clang.parent() {
            mount_clang_dir_and_libs(&mut args, &mut mounted_ro, clang_parent)
                .map_err(BwrapDtltoError::Failed)?;
        }
        if let Some(canon_parent) = canon_clang.parent() {
            mount_clang_dir_and_libs(&mut args, &mut mounted_ro, canon_parent)
                .map_err(BwrapDtltoError::Failed)?;
        }

        let out_mount = format!("{CANONICAL_PREFIX}/emit");
        args.extend([
            OsString::from("--dir"),
            OsString::from(CANONICAL_PREFIX),
            OsString::from("--ro-bind"),
            canon_stage_dir.into_os_string(),
            OsString::from(DTLTO_CANONICAL_DIR),
            OsString::from("--bind"),
            out_dir.clone().into_os_string(),
            OsString::from(&out_mount),
            OsString::from("--chdir"),
            OsString::from(&out_mount),
            OsString::from("--setenv"),
            OsString::from("TMPDIR"),
            OsString::from("/tmp"),
            OsString::from("--setenv"),
            OsString::from("PATH"),
            OsString::from("/usr/bin:/bin"),
        ]);
        let seccomp_guard =
            prepare_seccomp_arg(&mut args, seccomp_mode).map_err(BwrapDtltoError::Failed)?;
        args.extend([OsString::from("--"), resolved_clang.into_os_string()]);
        for arg in &validated_args {
            args.push(OsString::from(arg));
        }
        if !validated_args.iter().any(|a| a.starts_with("--target=")) {
            args.push(OsString::from(format!("--target={target_triple}")));
        }
        args.extend([
            OsString::from("-c"),
            OsString::from("-x"),
            OsString::from("ir"),
            OsString::from(format!("{DTLTO_CANONICAL_DIR}/{primary_bc_name}")),
            OsString::from(format!("-fthinlto-index={DTLTO_CANONICAL_DIR}/{index_bc_name}")),
            OsString::from("-o"),
            OsString::from(format!("{out_mount}/output.o")),
        ]);
        if let Some(dwo_name) = dwo_name_nonempty {
            args.extend([
                OsString::from("-gsplit-dwarf"),
                OsString::from("-Xclang"),
                OsString::from("-split-dwarf-file"),
                OsString::from("-Xclang"),
                OsString::from(dwo_name),
                OsString::from("-Xclang"),
                OsString::from("-split-dwarf-output"),
                OsString::from("-Xclang"),
                OsString::from(format!("{out_mount}/output.dwo")),
            ]);
        }

        let (mut cmd, cg_guard) = cgroup_cpu
            .wrap_bwrap_dtlto_command(bwrap_bin, &args, min_memory_bytes)
            .map_err(BwrapDtltoError::Failed)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        apply_rlimit_fsize(&mut cmd, max_job_fsize_bytes);
        attach_seccomp_pre_exec(&mut cmd, seccomp_guard.as_ref());

        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .with_context(|| {
                format!(
                    "failed to spawn bwrap DTLTO clang compile via {}",
                    bwrap_bin.display()
                )
            })
            .map_err(BwrapDtltoError::Failed)?;
        drop(seccomp_guard);
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 0);
        let mut kill_guard = ProcessGroupKillGuard {
            pgid,
            stdout_abort: None,
            stderr_abort: None,
        };

        let stderr_task =
            spawn_bounded_pipe_reader(child.stderr.take(), MAX_C_OBJECT_STDIO_BYTES);
        kill_guard.stderr_abort = Some(stderr_task.abort_handle());

        let status = tokio::select! {
            biased;
            _ = recv_cancel(&mut cancel_rx) => {
                kill_child_and_reap(&mut child, pgid, &mut kill_guard).await;
                return Err(BwrapDtltoError::Cancelled);
            }
            wait_res = tokio::time::timeout(timeout, child.wait()) => {
                match wait_res {
                    Ok(Ok(status)) => {
                        kill_guard.disarm();
                        status
                    }
                    Ok(Err(err)) => {
                        return Err(BwrapDtltoError::Failed(
                            anyhow::Error::new(err).context("failed waiting for bwrap DTLTO clang compile")
                        ));
                    }
                    Err(_elapsed) => {
                        kill_child_and_reap(&mut child, pgid, &mut kill_guard).await;
                        return Err(BwrapDtltoError::Failed(anyhow::anyhow!(
                            "bwrap DTLTO clang compile timed out after {timeout:?}"
                        )));
                    }
                }
            }
        };

        let stderr_bytes = stderr_task.await.unwrap_or_default();
        kill_guard.stderr_abort = None;

        if !status.success() {
            use std::os::unix::process::ExitStatusExt as _;
            let detail = match (status.code(), status.signal()) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(sig)) => format!("signal {sig}"),
                _ => format!("status {status}"),
            };
            let trimmed_stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            if let Some(limit_bytes) = cg_guard.as_ref().and_then(|cg| cg.oom_kill_limit_bytes(status))
            {
                let prefix = if limit_bytes > 0 {
                    format!(
                        "DTLTO clang exceeded worker memory limit ({} MiB)",
                        limit_bytes.div_ceil(1024 * 1024)
                    )
                } else {
                    "DTLTO clang killed by cgroup OOM".to_string()
                };
                let stderr = if trimmed_stderr.is_empty() {
                    prefix
                } else {
                    format!("{prefix}: {trimmed_stderr}")
                };
                return Err(BwrapDtltoError::OomKilled {
                    limit_bytes,
                    stderr,
                });
            }
            return Err(BwrapDtltoError::Failed(anyhow::anyhow!(
                "bwrap DTLTO clang compile failed ({detail}): {trimmed_stderr}"
            )));
        }

        let duration_ms = started.elapsed().as_millis() as u64;
        let target_triple_owned = target_triple.to_string();
        let (obj_bytes, dwo_bytes) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<u8>, Option<Vec<u8>>)> {
                let _keep_dir_alive = work_dir_guard;
                let mut file = safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))
                    .with_context(|| {
                        format!(
                            "bwrap DTLTO clang did not produce confined regular output.o in {}",
                            out_dir.display()
                        )
                    })?;
                let obj_bytes =
                    safe_fs::read_opened_file_bounded(&mut file, MAX_BITCODE_OBJECT_BYTES)
                        .context("failed reading bounded DTLTO object output.o")?;
                anyhow::ensure!(
                    is_valid_object_for_target(&obj_bytes, &target_triple_owned),
                    "bwrap DTLTO clang output.o is empty or not a valid ELF object for target {} ({} bytes)",
                    target_triple_owned,
                    obj_bytes.len()
                );
                let dwo_bytes = if expect_dwo {
                    match safe_fs::open_confined_regular_file(&out_dir, Path::new("output.dwo")) {
                        Err(err) if err.kind() == ErrorKind::NotFound => None,
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!(
                                    "failed opening confined DTLTO output.dwo in {}",
                                    out_dir.display()
                                )
                            });
                        }
                        Ok(mut dwo_file) => {
                            let bytes = safe_fs::read_opened_file_bounded(
                                &mut dwo_file,
                                MAX_BITCODE_OBJECT_BYTES,
                            )
                            .context("failed reading bounded DTLTO split-debuginfo output.dwo")?;
                            anyhow::ensure!(
                                is_valid_object_for_target(&bytes, &target_triple_owned),
                                "bwrap DTLTO clang output.dwo is empty or not a valid ELF object for target {} ({} bytes)",
                                target_triple_owned,
                                bytes.len()
                            );
                            if elf_dwo_has_debug_sections(&bytes) {
                                Some(bytes)
                            } else {
                                None
                            }
                        }
                    }
                } else {
                    None
                };
                Ok((obj_bytes, dwo_bytes))
            })
            .await
            .context("bwrap DTLTO output read task panicked")
            .map_err(BwrapDtltoError::Failed)?
            .map_err(BwrapDtltoError::Failed)?;

        Ok(BwrapDtltoOutput {
            obj_bytes,
            dwo_bytes,
            duration_ms,
        })
    }

    pub fn build_bwrap_rustc_command(
        spec: &BwrapMountSpec<'_>,
    ) -> anyhow::Result<(
        tokio::process::Command,
        Option<JobCgroupGuard>,
        Option<SeccompFdGuard>,
    )> {
        let mut args = vec![
            OsString::from("--unshare-all"),
            OsString::from("--cap-drop"),
            OsString::from("ALL"),
            OsString::from("--hostname"),
            OsString::from("shardc"),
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
        push_tmpfs_tmp_mount(&mut args, spec.bwrap_bin, tmpfs_cap);
        args.extend([
            OsString::from("--proc"),
            OsString::from("/proc"),
            OsString::from("--dev"),
            OsString::from("/dev"),
        ]);

        // Emit `--dir /__shardc__` before any mounts underneath it.
        args.push(OsString::from("--dir"));
        args.push(OsString::from(CANONICAL_PREFIX));

        let mut mounted_ro = seed_base_mounted_ro();
        for dir in spec.extra_ro_bind_dirs {
            let canon = std::fs::canonicalize(dir).with_context(|| {
                format!(
                    "failed to canonicalize extra_ro_bind_dir {}",
                    dir.display()
                )
            })?;
            anyhow::ensure!(
                canon != Path::new("/"),
                "extra_ro_bind_dir must not be '/': {}",
                dir.display()
            );
            anyhow::ensure!(
                canon.is_dir(),
                "extra_ro_bind_dir must be a directory: {}",
                dir.display()
            );
            maybe_mount_ro_dir(&mut args, &mut mounted_ro, &canon)?;
        }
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
        let ws_manifest_staged = spec.canonical_ws_rel_dir.is_some_and(|rel| {
            crate::action_key::can_stage_ws_manifest_for_rel(rel)
                && spec.job_dir.join("ws_manifest").join("Cargo.toml").is_file()
        });
        let real_ws_manifest_staged = spec.real_ws_manifest_root.is_some()
            && spec.real_manifest_dir_mount.is_some()
            && spec.job_dir.join("ws_manifest").join("Cargo.toml").is_file();
        let mount_cargo_locate =
            (ws_manifest_staged || real_ws_manifest_staged) && spec.cargo_locate_host_exe.is_some();
        let mount_dtlto_helper =
            spec.dtlto_host_dir.is_some() && spec.lld_driver_host_exe.is_some();
        if spec.lld_driver_host_exe.is_some()
            || spec.dsymutil_bin_host.is_some()
            || spec.doctest_capture_host_exe.is_some()
            || mount_cargo_locate
            || mount_dtlto_helper
        {
            args.push(OsString::from("--dir"));
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/bin")));
        }
        if let Some(driver_exe) = spec.lld_driver_host_exe {
            let canon_exe = std::fs::canonicalize(driver_exe).with_context(|| {
                format!(
                    "failed to canonicalize lld driver executable {}",
                    driver_exe.display()
                )
            })?;
            if spec.dtlto_host_dir.is_some() {
                args.push(OsString::from("--ro-bind"));
                args.push(canon_exe.clone().into_os_string());
                args.push(OsString::from(format!("{CANONICAL_PREFIX}/bin/shardc")));
            }
            args.push(OsString::from("--ro-bind"));
            args.push(canon_exe.into_os_string());
            args.push(OsString::from(format!(
                "{CANONICAL_PREFIX}/bin/shardc-lld-driver"
            )));
        }
        if let Some(cap_exe) = spec.doctest_capture_host_exe {
            let canon_cap = std::fs::canonicalize(cap_exe).with_context(|| {
                format!(
                    "failed to canonicalize doctest capture executable {}",
                    cap_exe.display()
                )
            })?;
            args.push(OsString::from("--ro-bind"));
            args.push(canon_cap.into_os_string());
            args.push(OsString::from(format!(
                "{CANONICAL_PREFIX}/bin/{}",
                crate::doctest::DOCTEST_CAPTURE_BIN_NAME
            )));
        }
        if mount_cargo_locate
            && let Some(cargo_locate_exe) = spec.cargo_locate_host_exe
        {
            let canon_exe = std::fs::canonicalize(cargo_locate_exe).with_context(|| {
                format!(
                    "failed to canonicalize cargo-locate executable {}",
                    cargo_locate_exe.display()
                )
            })?;
            args.push(OsString::from("--ro-bind"));
            args.push(canon_exe.into_os_string());
            args.push(OsString::from(format!(
                "{CANONICAL_PREFIX}/bin/{}",
                crate::worker::cargo_locate::CARGO_LOCATE_BIN_NAME
            )));
        }
        if let Some(dsym_bin) = spec.dsymutil_bin_host {
            let canon_dsym = std::fs::canonicalize(dsym_bin).with_context(|| {
                format!(
                    "failed to canonicalize dsymutil executable {}",
                    dsym_bin.display()
                )
            })?;
            anyhow::ensure!(
                canon_dsym.is_file(),
                "dsymutil executable {} is not a regular file",
                canon_dsym.display()
            );
            if let Some(dsym_parent) = dsym_bin.parent() {
                mount_clang_dir_and_libs(&mut args, &mut mounted_ro, dsym_parent)?;
            }
            if let Some(canon_parent) = canon_dsym.parent() {
                mount_clang_dir_and_libs(&mut args, &mut mounted_ro, canon_parent)?;
            }
            args.push(OsString::from("--symlink"));
            args.push(canon_dsym.into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/bin/dsymutil")));
        }

        // Read-only job inputs (src/ and out/ always exist; deps/, native/, sysroot/, clippy_conf/ are optional).
        for sub in ["src", "out"] {
            args.push(OsString::from("--ro-bind"));
            args.push(spec.job_dir.join(sub).into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/{sub}")));
        }
        for sub in ["deps", "native", "sysroot", "clippy_conf"] {
            args.push(OsString::from("--ro-bind-try"));
            args.push(spec.job_dir.join(sub).into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/{sub}")));
        }

        if spec.real_manifest_dir_mount.is_some() && spec.canonical_ws_rel_dir.is_some() {
            anyhow::bail!("real_manifest_dir_mount and canonical_ws_rel_dir cannot both be set");
        }
        if spec.real_ws_manifest_root.is_some()
            && (spec.canonical_ws_rel_dir.is_some() || spec.real_manifest_dir_mount.is_none())
        {
            anyhow::bail!(
                "real_ws_manifest_root requires real_manifest_dir_mount and cannot be combined with canonical_ws_rel_dir"
            );
        }
        if (spec.canonical_ws_rel_dir.is_none_or(str::is_empty)
            || spec.real_ws_manifest_root.is_some())
            && std::fs::symlink_metadata(spec.job_dir.join("ws_extra")).is_ok()
        {
            anyhow::bail!(
                "ws_extra requires non-empty canonical_ws_rel_dir and cannot be combined with real_ws_manifest_root"
            );
        }
        if let Some(ws_rel) = spec.canonical_ws_rel_dir {
            let ws_dest = if ws_rel.is_empty() {
                format!("{CANONICAL_PREFIX}/ws")
            } else {
                format!("{CANONICAL_PREFIX}/ws/{ws_rel}")
            };
            crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest)
                .map_err(|e| anyhow::anyhow!("invalid canonical_ws_rel_dir: {e}"))?;
            if !ws_rel.is_empty() {
                args.push(OsString::from("--dir"));
                args.push(OsString::from(format!("{CANONICAL_PREFIX}/ws")));
            }
            args.push(OsString::from("--ro-bind"));
            args.push(spec.job_dir.join("src").into_os_string());
            args.push(OsString::from(ws_dest));
            if crate::action_key::can_stage_ws_manifest_for_rel(ws_rel) {
                let ws_manifest_host = spec.job_dir.join("ws_manifest").join("Cargo.toml");
                if ws_manifest_host.is_file() {
                    args.push(OsString::from("--ro-bind"));
                    args.push(ws_manifest_host.into_os_string());
                    args.push(OsString::from(format!("{CANONICAL_PREFIX}/ws/Cargo.toml")));
                }
            }
            if !ws_rel.is_empty() {
                for (extra_rel, host_path) in
                    crate::worker::sandbox::collect_staged_ws_extra_files(spec.job_dir, ws_rel)?
                {
                    args.push(OsString::from("--ro-bind"));
                    args.push(host_path.into_os_string());
                    args.push(OsString::from(format!("{CANONICAL_PREFIX}/ws/{extra_rel}")));
                }
            }
        }

        // Read-write ephemeral job output, scratch, and control directories.
        if spec.mount_emit_dir {
            args.push(OsString::from("--bind"));
            let emit_host = spec
                .emit_dir_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| spec.job_dir.join("emit"));
            args.push(emit_host.into_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/emit")));
        }
        if let Some(cap_dir) = spec.doctest_capture_host_dir {
            args.push(OsString::from("--bind"));
            args.push(cap_dir.as_os_str().to_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/capture")));
        }

        args.push(OsString::from("--bind"));
        let tmp_host = spec
            .tmp_dir_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| spec.job_dir.join("tmp"));
        args.push(tmp_host.into_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/tmp")));

        args.push(OsString::from("--bind"));
        args.push(spec.ctl_dir.as_os_str().to_os_string());
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/ctl")));

        if let Some(dir) = spec.bc_objs_host_dir {
            args.push(OsString::from("--ro-bind"));
            args.push(dir.as_os_str().to_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/bc_objs")));
        }
        if let Some(sock) = spec.bc_lld_sock_host_path {
            args.push(OsString::from("--bind"));
            args.push(sock.as_os_str().to_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/bc_lld.sock")));
        }
        if let Some(sock) = spec.lld_boost_sock_host_path {
            args.push(OsString::from("--bind"));
            args.push(sock.as_os_str().to_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/lld_boost.sock")));
        }
        if let Some(dir) = spec.dtlto_host_dir {
            args.push(OsString::from(if spec.dtlto_read_only {
                "--ro-bind"
            } else {
                "--bind"
            }));
            args.push(dir.as_os_str().to_os_string());
            args.push(OsString::from(crate::dtlto_validate::DTLTO_CANONICAL_DIR));
        }
        if let Some(sock) = spec.dtlto_sock_host_path {
            args.push(OsString::from("--bind"));
            args.push(sock.as_os_str().to_os_string());
            args.push(OsString::from(format!("{CANONICAL_PREFIX}/dtlto.sock")));
        }

        if let Some(mount_path_str) = spec.real_manifest_dir_mount {
            crate::coordinator::validate::validate_real_manifest_dir_mount_path(mount_path_str)
                .map_err(|e| anyhow::anyhow!("invalid real_manifest_dir_mount: {e}"))?;
            let mount_path = Path::new(mount_path_str);
            if let Some(conflict) = path_overlaps_any(mount_path, &mounted_ro) {
                anyhow::bail!(
                    "real manifest dir mount {} overlaps worker read-only mount {}",
                    mount_path.display(),
                    conflict.display()
                );
            }
            args.push(OsString::from("--ro-bind"));
            args.push(spec.job_dir.join("src").into_os_string());
            args.push(OsString::from(mount_path_str));
            mounted_ro.push(PathBuf::from(mount_path_str));
        }

        if let Some(out_mount_str) = spec.real_out_dir_mount {
            crate::coordinator::validate::validate_real_manifest_dir_mount_path(out_mount_str)
                .map_err(|e| anyhow::anyhow!("invalid real_out_dir_mount: {e}"))?;
            let out_mount_path = Path::new(out_mount_str);
            if let Some(conflict) = path_overlaps_any(out_mount_path, &mounted_ro) {
                anyhow::bail!(
                    "real out dir mount {} overlaps mount {}",
                    out_mount_path.display(),
                    conflict.display()
                );
            }
            args.push(OsString::from("--ro-bind"));
            args.push(spec.job_dir.join("out").into_os_string());
            args.push(OsString::from(out_mount_str));
            mounted_ro.push(PathBuf::from(out_mount_str));
        }

        if let Some(real_ws_root) = spec.real_ws_manifest_root {
            let real_mdir = spec.real_manifest_dir_mount.ok_or_else(|| {
                anyhow::anyhow!("real_ws_manifest_root requires real_manifest_dir_mount")
            })?;
            crate::coordinator::validate::validate_real_ws_manifest_root(
                real_ws_root,
                real_mdir,
                spec.real_out_dir_mount,
            )
            .map_err(|e| anyhow::anyhow!("invalid real_ws_manifest_root: {e}"))?;
            let ws_toml_dest = Path::new(real_ws_root).join("Cargo.toml");
            if let Some(conflict) = path_overlaps_any(&ws_toml_dest, &mounted_ro) {
                anyhow::bail!(
                    "real ws manifest path {} overlaps worker read-only mount {}",
                    ws_toml_dest.display(),
                    conflict.display()
                );
            }
            let ws_manifest_host = spec.job_dir.join("ws_manifest").join("Cargo.toml");
            if ws_manifest_host.is_file() {
                args.push(OsString::from("--ro-bind"));
                args.push(ws_manifest_host.into_os_string());
                args.push(ws_toml_dest.clone().into_os_string());
                mounted_ro.push(ws_toml_dest);
            }
        }

        args.push(OsString::from("--chdir"));
        args.push(OsString::from(spec.in_sandbox_cwd));

        for (key, value) in spec.env_vars {
            if matches!(
                key.as_str(),
                "TMPDIR"
                    | "PATH"
                    | "LD_LIBRARY_PATH"
                    | "LD_PRELOAD"
                    | "MAKEFLAGS"
                    | "MFLAGS"
                    | "CARGO_MAKEFLAGS"
                    | "CARGO"
            ) {
                continue;
            }
            args.push(OsString::from("--setenv"));
            args.push(OsString::from(key));
            args.push(OsString::from(value));
        }
        if mount_cargo_locate {
            args.push(OsString::from("--setenv"));
            args.push(OsString::from("CARGO"));
            args.push(OsString::from(format!(
                "{CANONICAL_PREFIX}/bin/{}",
                crate::worker::cargo_locate::CARGO_LOCATE_BIN_NAME
            )));
        }
        if let Some(fifo) = spec.jobserver_fifo_in_sandbox {
            args.push(OsString::from("--setenv"));
            args.push(OsString::from("CARGO_MAKEFLAGS"));
            args.push(OsString::from(format!("--jobserver-auth=fifo:{fifo}")));
        }
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("TMPDIR"));
        args.push(OsString::from(format!("{CANONICAL_PREFIX}/tmp")));
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("PATH"));
        let sandbox_path = if spec.dsymutil_bin_host.is_some() {
            format!("{CANONICAL_PREFIX}/bin:/usr/bin:/bin")
        } else {
            "/usr/bin:/bin".to_string()
        };
        args.push(OsString::from(sandbox_path));
        // Mirror rustup's shim by setting LD_LIBRARY_PATH=<sysroot>/lib (with any extra
        // bundle library directories prepended) so nested rustc helper tools such as
        // `lib/rustlib/<host>/bin/rust-objcopy` (invoked for `-C strip=debuginfo`)
        // can resolve `libLLVM.so.*` inside `<sysroot>/lib`.
        let sysroot_lib = spec.rustc_sysroot.join("lib");
        let ld_library_path = std::env::join_paths(
            spec.extra_ld_library_paths
                .iter()
                .copied()
                .chain(std::iter::once(sysroot_lib.as_path())),
        )
        .context("failed to join LD_LIBRARY_PATH entries")?;
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("LD_LIBRARY_PATH"));
        args.push(ld_library_path);
        if let Some(preload) = spec.controlled_ld_preload.filter(|s| !s.is_empty()) {
            args.push(OsString::from("--setenv"));
            args.push(OsString::from("LD_PRELOAD"));
            args.push(OsString::from(preload));
        }

        let seccomp_guard = prepare_seccomp_arg(&mut args, spec.seccomp_mode)?;

        args.push(OsString::from("--"));
        args.push(spec.rustc_bin.as_os_str().to_os_string());
        for arg in spec.in_sandbox_args {
            args.push(OsString::from(arg));
        }

        let (mut cmd, cg_guard) = spec
            .cgroup_cpu
            .wrap_bwrap_command_with_memory_floor(
                spec.cpu_slots,
                spec.min_memory_bytes,
                spec.bwrap_bin,
                &args,
            )?;
        apply_rlimit_fsize(&mut cmd, spec.max_job_fsize_bytes);
        attach_seccomp_pre_exec(&mut cmd, seccomp_guard.as_ref());

        Ok((cmd, cg_guard, seccomp_guard))
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use crate::worker::bitcode::BitcodeCodeGenSpec;
    use crate::worker::cgroup::{CgroupCpuController, JobCgroupGuard};

    use super::{BwrapMountSpec, ClangCompileOutcome};

    pub fn probe_bwrap_sandbox_with_seccomp(
        _bwrap_path: Option<&Path>,
        _seccomp_mode: crate::worker::seccomp::SeccompMode,
    ) -> anyhow::Result<PathBuf> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }

    pub fn build_bwrap_rustc_command(
        _spec: &BwrapMountSpec<'_>,
    ) -> anyhow::Result<(
        tokio::process::Command,
        Option<JobCgroupGuard>,
        Option<crate::worker::seccomp::SeccompFdGuard>,
    )> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_bitcode_compile_with_cgroup(
        _bwrap_bin: &Path,
        _helper_exe: &Path,
        _llvm_lib_path: &Path,
        _bc_bytes: &[u8],
        _spec: &BitcodeCodeGenSpec,
        _max_job_fsize_bytes: u64,
        _timeout: Duration,
        _cgroup_cpu: &CgroupCpuController,
        _seccomp_mode: crate::worker::seccomp::SeccompMode,
        _target_triple: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("linux-ns bwrap bitcode compile is only supported on Linux")
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_clang_compile_with_cgroup(
        _bwrap_bin: &Path,
        _clang_bin: &Path,
        _req: &crate::proto::ExecuteCRequest,
        _preprocessed_bytes: &[u8],
        _timeout: Duration,
        _max_job_fsize_bytes: u64,
        _max_object_bytes: u64,
        _cgroup_cpu: &CgroupCpuController,
        _seccomp_mode: crate::worker::seccomp::SeccompMode,
        _cancel_rx: tokio::sync::oneshot::Receiver<()>,
    ) -> anyhow::Result<ClangCompileOutcome> {
        anyhow::bail!("linux-ns bwrap clang compile is only supported on Linux")
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_bwrap_dtlto_compile_with_cgroup(
        _bwrap_bin: &Path,
        _max_job_fsize_bytes: u64,
        _clang_bin: &Path,
        _stage_dir: &Path,
        _primary_bc_name: &str,
        _index_bc_name: &str,
        _target_triple: &str,
        _validated_common_args: &[String],
        _dwo_file_name: Option<&str>,
        _min_memory_bytes: u64,
        _timeout: Duration,
        _cgroup_cpu: &CgroupCpuController,
        _seccomp_mode: crate::worker::seccomp::SeccompMode,
        _cancel_rx: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<super::BwrapDtltoOutput, super::BwrapDtltoError> {
        Err(super::BwrapDtltoError::Failed(anyhow::anyhow!(
            "linux-ns bwrap DTLTO compile requires Linux"
        )))
    }
}

/// Resolves `bwrap` binary (explicit `bwrap_path` or `"bwrap"` on `PATH`) and runs a fail-closed
/// self-test using the shared RO base-system mount helper + `--unshare-all --die-with-parent`
/// (and `--seccomp <fd>` when `seccomp_mode` is `Enforce`) executing `/usr/bin/true` (or
/// `/bin/true` fallback).
pub fn probe_bwrap_sandbox_with_seccomp(
    bwrap_path: Option<&Path>,
    seccomp_mode: crate::worker::seccomp::SeccompMode,
) -> anyhow::Result<PathBuf> {
    imp::probe_bwrap_sandbox_with_seccomp(bwrap_path, seccomp_mode)
}

/// Resolves `bwrap` binary (explicit `bwrap_path` or `"bwrap"` on `PATH`) and runs a fail-closed
/// self-test with seccomp enforcement enabled.
pub fn probe_bwrap_sandbox(bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    probe_bwrap_sandbox_with_seccomp(bwrap_path, crate::worker::seccomp::SeccompMode::Enforce)
}

/// Constructs a `tokio::process::Command` running `rustc` inside `bwrap` aligned to `/__shardc__`.
pub fn build_bwrap_rustc_command(
    spec: &BwrapMountSpec<'_>,
) -> anyhow::Result<(
    tokio::process::Command,
    Option<JobCgroupGuard>,
    Option<crate::worker::seccomp::SeccompFdGuard>,
)> {
    imp::build_bwrap_rustc_command(spec)
}

/// Runs `shardc __internal-bitcode-compile` inside a fresh `bwrap --unshare-all` sandbox
/// with RO `libLLVM`/`input.bc`/`spec.json`, concurrent capped stderr draining, process-group
/// timeout/drop cleanup, `safe_fs` read-back + ELF validation, and cgroup v2 CPU quota.
#[allow(clippy::too_many_arguments)]
pub async fn run_bwrap_bitcode_compile_with_cgroup(
    bwrap_bin: &Path,
    helper_exe: &Path,
    llvm_lib_path: &Path,
    bc_bytes: &[u8],
    spec: &BitcodeCodeGenSpec,
    max_job_fsize_bytes: u64,
    timeout: Duration,
    cgroup_cpu: &CgroupCpuController,
    seccomp_mode: crate::worker::seccomp::SeccompMode,
    target_triple: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    imp::run_bwrap_bitcode_compile_with_cgroup(
        bwrap_bin,
        helper_exe,
        llvm_lib_path,
        bc_bytes,
        spec,
        max_job_fsize_bytes,
        timeout,
        cgroup_cpu,
        seccomp_mode,
        target_triple,
    )
    .await
}

/// Runs `shardc __internal-bitcode-compile` inside a fresh `bwrap --unshare-all` sandbox
/// with RO `libLLVM`/`input.bc`/`spec.json`, concurrent capped stderr draining, process-group
/// timeout/drop cleanup, and `safe_fs` read-back + ELF validation.
pub async fn run_bwrap_bitcode_compile(
    bwrap_bin: &Path,
    helper_exe: &Path,
    llvm_lib_path: &Path,
    bc_bytes: &[u8],
    spec: &BitcodeCodeGenSpec,
    max_job_fsize_bytes: u64,
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    run_bwrap_bitcode_compile_with_cgroup(
        bwrap_bin,
        helper_exe,
        llvm_lib_path,
        bc_bytes,
        spec,
        max_job_fsize_bytes,
        timeout,
        &CgroupCpuController::Disabled,
        crate::worker::seccomp::SeccompMode::Enforce,
        None,
    )
    .await
}

/// Runs `clang` inside a fresh `bwrap --unshare-all --clearenv` sandbox + cgroup v2 (`cpu_slots = 1`),
/// with bounded stdout/stderr draining, process-group timeout/cancel cleanup, `safe_fs` read-back,
/// Mach-O/ELF object header verification, and canonical path-leak scanning.
#[allow(clippy::too_many_arguments)]
pub async fn run_bwrap_clang_compile_with_cgroup(
    bwrap_bin: &Path,
    clang_bin: &Path,
    req: &crate::proto::ExecuteCRequest,
    preprocessed_bytes: &[u8],
    timeout: Duration,
    max_job_fsize_bytes: u64,
    max_object_bytes: u64,
    cgroup_cpu: &CgroupCpuController,
    seccomp_mode: crate::worker::seccomp::SeccompMode,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<ClangCompileOutcome> {
    imp::run_bwrap_clang_compile_with_cgroup(
        bwrap_bin,
        clang_bin,
        req,
        preprocessed_bytes,
        timeout,
        max_job_fsize_bytes,
        max_object_bytes,
        cgroup_cpu,
        seccomp_mode,
        cancel_rx,
    )
    .await
}

/// Runs version-matched `clang-<major>` inside a fresh `bwrap --unshare-all --clearenv` sandbox
/// with a single `--ro-bind <stage_dir> /__shardc__/dtlto` mount, dedicated DTLTO cgroup v2 limits,
/// bounded stderr capture, process-group timeout/cancel cleanup, `safe_fs` read-back, and ELF
/// `ET_REL` object validation.
#[allow(clippy::too_many_arguments)]
pub async fn run_bwrap_dtlto_compile_with_cgroup(
    bwrap_bin: &Path,
    max_job_fsize_bytes: u64,
    clang_bin: &Path,
    stage_dir: &Path,
    primary_bc_name: &str,
    index_bc_name: &str,
    target_triple: &str,
    validated_common_args: &[String],
    dwo_file_name: Option<&str>,
    min_memory_bytes: u64,
    timeout: Duration,
    cgroup_cpu: &CgroupCpuController,
    seccomp_mode: crate::worker::seccomp::SeccompMode,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<BwrapDtltoOutput, BwrapDtltoError> {
    imp::run_bwrap_dtlto_compile_with_cgroup(
        bwrap_bin,
        max_job_fsize_bytes,
        clang_bin,
        stage_dir,
        primary_bc_name,
        index_bc_name,
        target_triple,
        validated_common_args,
        dwo_file_name,
        min_memory_bytes,
        timeout,
        cgroup_cpu,
        seccomp_mode,
        cancel_rx,
    )
    .await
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
            helper_exe: None,
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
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
                    cpu_slots: 1,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    dtlto_config: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    fast_rmeta: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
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
        assert!(d_text.contains("/__shardc__/src/lib.rs"));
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
                    cpu_slots: 1,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    dtlto_config: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    fast_rmeta: None,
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
if (printf 'tampered' >> /__shardc__/src/lib.rs) 2>/dev/null; then
  echo "ERROR: src was writable" >&2
  exit 11
fi
if chmod 644 /__shardc__/src/lib.rs 2>/dev/null; then
  echo "ERROR: chmod on RO src succeeded" >&2
  exit 12
fi
# 2. Network must be isolated (--unshare-all)
"{}" || exit 13
# 3. Create symlink in emit/ to test host output-collection rejection
ln -s /etc/passwd /__shardc__/emit/leak.rlib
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
                    cpu_slots: 1,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    dtlto_config: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    fast_rmeta: None,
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

    #[tokio::test]
    async fn bwrap_bitcode_helper_isolation_symlink_crash_and_timeout() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        eprintln!(
            "bwrap_bitcode_helper test using real bubblewrap at {}",
            bwrap_bin.display()
        );

        let dir = TempDir::new().unwrap();
        let llvm_dir = dir.path().join("llvm");
        std::fs::create_dir_all(&llvm_dir).unwrap();
        let fake_llvm = llvm_dir.join("libLLVM.so.19");
        std::fs::write(&fake_llvm, b"\x7fELF_fake_llvm").unwrap();

        let write_helper = |name: &str, body: &str| -> PathBuf {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let spec = BitcodeCodeGenSpec::default();
        let bc_bytes = b"BC\xc0\xde_test_payload";
        let fsize = crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES;

        // (a) Valid ELF output + RO /__shardc__/in/{input.bc,spec.json}
        let ok_helper = write_helper(
            "helper_ok.sh",
            r#"#!/bin/sh
PATH=/usr/bin:/bin
set -u
if [ "${1:-}" != "__internal-bitcode-compile" ]; then
  echo "unexpected subcommand: ${1:-}" >&2
  exit 2
fi
test -f /__shardc__/in/input.bc || exit 3
test -f /__shardc__/in/spec.json || exit 4
if (printf 'mutated' >> /__shardc__/in/input.bc) 2>/dev/null; then
  echo "input.bc was writable!" >&2
  exit 5
fi
if (printf 'mutated' > /__shardc__/in/extra) 2>/dev/null; then
  echo "/__shardc__/in was writable!" >&2
  exit 6
fi
printf '\177ELFvalid_object_payload' > /__shardc__/out/output.o
exit 0
"#,
        );
        let obj = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &ok_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .expect("valid bwrap helper should succeed");
        assert_eq!(obj, b"\x7fELFvalid_object_payload");

        // (b) Symlink output.o -> /etc/passwd rejected by safe_fs
        let symlink_helper = write_helper(
            "helper_symlink.sh",
            "#!/bin/sh\nPATH=/usr/bin:/bin\nln -s /etc/passwd /__shardc__/out/output.o\nexit 0\n",
        );
        let symlink_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &symlink_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{symlink_err:#}").contains("output.o"),
            "expected safe_fs rejection for symlink output.o, got {symlink_err:#}"
        );

        // (c) Non-ELF output.o rejected by is_elf_bytes
        let non_elf_helper = write_helper(
            "helper_non_elf.sh",
            "#!/bin/sh\nPATH=/usr/bin:/bin\nprintf 'NOT_AN_ELF' > /__shardc__/out/output.o\nexit 0\n",
        );
        let non_elf_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &non_elf_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            non_elf_err.to_string().contains("not a valid ELF"),
            "expected non-ELF rejection, got {non_elf_err:#}"
        );

        // (d1) Signal crash (SIGSEGV) returns Err
        let segv_helper = write_helper(
            "helper_segv.sh",
            "#!/bin/sh\nPATH=/usr/bin:/bin\necho 'simulated crash' >&2\nkill -SEGV $$\n",
        );
        let segv_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &segv_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            segv_err.to_string().contains("failed"),
            "expected signal crash error, got {segv_err:#}"
        );

        // (d2) Non-zero exit with >16 KiB stderr drains to EOF without deadlock and caps stderr
        let noisy_helper = write_helper(
            "helper_noisy_fail.sh",
            r#"#!/bin/sh
PATH=/usr/bin:/bin
i=0
while [ "$i" -lt 400 ]; do
  printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' >&2
  i=$((i + 1))
done
exit 7
"#,
        );
        let noisy_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &noisy_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        let noisy_msg = noisy_err.to_string();
        assert!(noisy_msg.contains("exit code 7"), "{noisy_msg}");
        assert!(
            noisy_msg.len() <= 16 * 1024 + 256,
            "stderr was not capped: {} bytes",
            noisy_msg.len()
        );

        // (e) Hang (sleep 60) killed cleanly on short timeout
        let hang_helper = write_helper(
            "helper_hang.sh",
            "#!/bin/sh\nPATH=/usr/bin:/bin\nsleep 60\n",
        );
        let started = std::time::Instant::now();
        let hang_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &hang_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_millis(250),
        )
        .await
        .unwrap_err();
        assert!(
            hang_err.to_string().contains("timed out"),
            "expected timeout error, got {hang_err:#}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout kill took too long: {:?}",
            started.elapsed()
        );

        // (f) Missing helper returns Err
        let missing_helper = dir.path().join("does_not_exist");
        let missing_err = run_bwrap_bitcode_compile(
            &bwrap_bin,
            &missing_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            fsize,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{missing_err:#}").contains("canonicalize bitcode helper"),
            "expected missing helper error, got {missing_err:#}"
        );
    }

    #[tokio::test]
    async fn bwrap_real_manifest_dir_mount_compiles_env_and_include_str_under_home_and_tmp() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let tc = discover_toolchains()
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
            bwrap_bin,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: None,
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });

        let lib_src = br#"pub const DIR: &str = env!("CARGO_MANIFEST_DIR");
pub const DATA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"));
"#;
        let data_bytes = b"manifest_mount_payload\n";
        let lib_digest = mgr
            .cas
            .put_bytes(None, false, lib_src, Duration::from_secs(30))
            .unwrap();
        let data_digest = mgr
            .cas
            .put_bytes(None, false, data_bytes, Duration::from_secs(30))
            .unwrap();

        for (idx, real_path) in [
            "/home/shardc-fake-user/ws/crates/demo",
            "/tmp/shardc-fake-ws/crates/demo",
        ]
        .into_iter()
        .enumerate()
        {
            let job_id = format!("bwrap_manifest_mount_{idx}");
            let sb = mgr
                .materialize(
                    &job_id,
                    &[
                        InputFile {
                            canonical_path: "src/lib.rs".to_string(),
                            kind: InputKind::Regular as i32,
                            is_executable: false,
                            digest: lib_digest.clone(),
                            symlink_target: String::new(),
                        },
                        InputFile {
                            canonical_path: "src/data.txt".to_string(),
                            kind: InputKind::Regular as i32,
                            is_executable: false,
                            digest: data_digest.clone(),
                            symlink_target: String::new(),
                        },
                    ],
                )
                .unwrap();

            let uploader = Arc::new(MockUploader::default());
            let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
            let outcome = executor
                .execute(
                    ExecutionContext {
                        job_id,
                        rustc_bin: tc.rustc_bin.clone(),
                        sandbox: sb,
                        normalized_args: vec![
                            "--crate-name".to_string(),
                            "manifest_mount_demo".to_string(),
                            "--crate-type".to_string(),
                            "rlib".to_string(),
                            "--emit=dep-info,link".to_string(),
                            "--out-dir".to_string(),
                            format!("{CANONICAL_PREFIX}/emit"),
                            format!("{CANONICAL_PREFIX}/src/lib.rs"),
                        ],
                        normalized_env: vec![crate::proto::EnvVar {
                            key: "CARGO_MANIFEST_DIR".to_string(),
                            value: real_path.to_string(),
                        }],
                        timeout: Duration::from_secs(30),
                        jobserver_fifo: None,
                        pipelined_tx: None,
                        shard_execution: None,
                        link_mode: LinkMode::None,
                        worker_glibc: None,
                        sysroot_lld: None,
                        bitcode_shard: None,
                        parallel_frontend_threads: 0,
                        cpu_slots: 1,
                        slot_control_tx: None,
                        rustdoc_test: None,
                    dtlto_config: None,
                        min_memory_bytes: 0,
                        real_ws_manifest_root: None,
                        post_link_bg_tx: None,
                    fast_rmeta: None,
                    },
                    cancel_rx,
                    uploader.clone(),
                )
                .await;

            let (res, inline_outputs) = match outcome {
                ExecutionOutcome::Completed {
                    result,
                    inline_outputs,
                    ..
                } => (result, inline_outputs),
                other => panic!("expected Completed for {real_path}, got {other:?}"),
            };
            assert_eq!(
                res.exit_code,
                0,
                "bwrap rustc failed for {real_path}: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            assert!(
                res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
                "expected .rlib output for {real_path}, got {:?}",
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
                    crate::cas::decode_inline_blob(
                        b.clone(),
                        crate::proto::MAX_INLINE_OUTPUT_TOTAL_BYTES,
                    )
                    .unwrap()
                    .1
                })
                .or_else(|| uploader.blobs.lock().unwrap().get(&d_out.digest).cloned())
                .expect(".d bytes");
            let d_text = String::from_utf8(d_bytes).unwrap();
            assert!(
                d_text.contains(&format!("# env-dep:CARGO_MANIFEST_DIR={real_path}")),
                "missing env-dep for {real_path} in .d: {d_text}"
            );
            assert!(
                d_text.contains(&format!("{real_path}/data.txt")),
                "missing include_str path {real_path}/data.txt in .d: {d_text}"
            );

            // Verify the real manifest-dir bind mount is strictly read-only inside bwrap.
            let ro_probe = dir.path().join(format!("ro_probe_{idx}.sh"));
            std::fs::write(
                &ro_probe,
                format!(
                    r#"#!/bin/sh
set -u
test -f "{real_path}/data.txt" || exit 10
if (printf 'tampered' >> "{real_path}/data.txt") 2>/dev/null; then
  echo "ERROR: {real_path}/data.txt was writable" >&2
  exit 11
fi
if (printf 'new' > "{real_path}/new_file.txt") 2>/dev/null; then
  echo "ERROR: {real_path} directory was writable" >&2
  exit 12
fi
exit 0
"#
                ),
            )
            .unwrap();
            std::fs::set_permissions(&ro_probe, std::fs::Permissions::from_mode(0o755)).unwrap();
            let sb_ro = mgr
                .materialize(
                    &format!("bwrap_manifest_ro_{idx}"),
                    &[InputFile {
                        canonical_path: "src/data.txt".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: data_digest.clone(),
                        symlink_target: String::new(),
                    }],
                )
                .unwrap();
            let (_cancel_ro_tx, cancel_ro_rx) = tokio::sync::oneshot::channel();
            let ro_outcome = executor
                .execute(
                    ExecutionContext {
                        job_id: format!("bwrap_manifest_ro_{idx}"),
                        rustc_bin: ro_probe,
                        sandbox: sb_ro,
                        normalized_args: Vec::new(),
                        normalized_env: vec![crate::proto::EnvVar {
                            key: "CARGO_MANIFEST_DIR".to_string(),
                            value: real_path.to_string(),
                        }],
                        timeout: Duration::from_secs(30),
                        jobserver_fifo: None,
                        pipelined_tx: None,
                        shard_execution: None,
                        link_mode: LinkMode::None,
                        worker_glibc: None,
                        sysroot_lld: None,
                        bitcode_shard: None,
                        parallel_frontend_threads: 0,
                        cpu_slots: 1,
                        slot_control_tx: None,
                        rustdoc_test: None,
                    dtlto_config: None,
                        min_memory_bytes: 0,
                        real_ws_manifest_root: None,
                        post_link_bg_tx: None,
                    fast_rmeta: None,
                    },
                    cancel_ro_rx,
                    Arc::new(MockUploader::default()),
                )
                .await;
            match ro_outcome {
                ExecutionOutcome::Completed { result, .. } => {
                    assert_eq!(
                        result.exit_code,
                        0,
                        "RO probe failed for {real_path}: {}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                }
                other => panic!("expected Completed for RO probe ({real_path}), got {other:?}"),
            }
        }
    }

    #[test]
    fn bwrap_real_manifest_dir_mount_rejects_toolchain_overlap_and_reserved_paths() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let bwrap_bin = Path::new("/usr/bin/bwrap");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let build_with_mount = |mount: Option<&str>| {
            let spec = BwrapMountSpec {
                bwrap_bin,
                job_dir: &job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &rustc_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: None,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/src",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: mount,
                real_out_dir_mount: None,
                real_ws_manifest_root: None,
                canonical_ws_rel_dir: None,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            build_bwrap_rustc_command(&spec)
        };

        let sysroot_str = rustc_sysroot.to_str().unwrap().to_string();
        let sysroot_parent_str = rustc_sysroot.parent().unwrap().to_str().unwrap().to_string();
        let sysroot_desc_str = rustc_sysroot
            .join("lib/rustlib")
            .to_str()
            .unwrap()
            .to_string();

        for bad in [&sysroot_str, &sysroot_parent_str, &sysroot_desc_str] {
            let err = build_with_mount(Some(bad)).unwrap_err();
            assert!(
                err.to_string().contains("overlaps worker read-only mount"),
                "expected toolchain overlap rejection for {bad}, got {err:#}"
            );
        }

        let reserved_err = build_with_mount(Some("/etc/foo")).unwrap_err();
        assert!(
            reserved_err
                .to_string()
                .contains("invalid real_manifest_dir_mount"),
            "expected reserved-path rejection for /etc/foo, got {reserved_err:#}"
        );

        // Non-overlapping /tmp subpath is accepted.
        assert!(build_with_mount(Some("/tmp/non-overlapping-ws/crate")).is_ok());
    }

    #[tokio::test]
    async fn bwrap_private_jobserver_fifo_sets_cargo_makeflags_and_blocks_spoof() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let tc = discover_toolchains()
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
            bwrap_bin,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: None,
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });

        let probe_rs = dir.path().join("fifo_probe.rs");
        let probe_bin = dir.path().join("fifo_probe");
        std::fs::write(
            &probe_rs,
            r#"use std::io::Read as _;
use std::sync::mpsc;
use std::time::Duration;

fn main() {
    let makeflags = std::env::var("CARGO_MAKEFLAGS").expect("CARGO_MAKEFLAGS must be set");
    assert_eq!(makeflags, "--jobserver-auth=fifo:/__shardc__/ctl/jobserver.fifo");
    assert!(std::env::var_os("MAKEFLAGS").is_none(), "MAKEFLAGS must be stripped");
    assert!(std::env::var_os("MFLAGS").is_none(), "MFLAGS must be stripped");
    assert!(
        std::env::var_os("SHARDC_LLD_THREADS").is_none(),
        "untrusted SHARDC_LLD_THREADS must be stripped"
    );

    let mut f = std::fs::File::open("/__shardc__/ctl/jobserver.fifo")
        .expect("open private jobserver FIFO inside sandbox");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1];
        loop {
            let n = f.read(&mut buf).expect("read FIFO");
            assert_eq!(n, 1, "unexpected EOF on private jobserver FIFO");
            if tx.send(buf[0]).is_err() {
                break;
            }
        }
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), b'+');
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), b'+');
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "cpu_slots=3 must seed exactly 2 tokens"
    );
}
"#,
        )
        .unwrap();
        let compile_status = std::process::Command::new(&tc.rustc_bin)
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_bin)
            .status()
            .unwrap();
        assert!(compile_status.success(), "host compile of fifo_probe failed");

        let dummy_digest = mgr
            .cas
            .put_bytes(None, false, b"pub fn x() {}\n", Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "bwrap_fifo_probe",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: dummy_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let ctl_fifo_host = sb.ctl_dir.join("jobserver.fifo");

        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "bwrap_fifo_probe".to_string(),
                    rustc_bin: probe_bin,
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: vec![
                        crate::proto::EnvVar {
                            key: "CARGO_MAKEFLAGS".to_string(),
                            value: "--jobserver-auth=fifo:/tmp/spoof".to_string(),
                        },
                        crate::proto::EnvVar {
                            key: "MAKEFLAGS".to_string(),
                            value: "spoof".to_string(),
                        },
                        crate::proto::EnvVar {
                            key: "MFLAGS".to_string(),
                            value: "spoof".to_string(),
                        },
                        crate::proto::EnvVar {
                            key: crate::worker::lld_driver::ENV_LLD_THREADS.to_string(),
                            value: "99".to_string(),
                        },
                    ],
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: Some(PathBuf::from("/tmp/should_be_ignored_in_linux_ns")),
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 3,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    dtlto_config: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    fast_rmeta: None,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;

        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.exit_code,
                    0,
                    "fifo_probe failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            other => panic!("expected Completed for fifo_probe, got {other:?}"),
        }
        assert!(
            !ctl_fifo_host.exists(),
            "private jobserver FIFO must be removed after execution"
        );
    }

    #[tokio::test]
    async fn bwrap_bitcode_compile_reports_memory_limit_on_oom() {
        const MIB: u64 = 1024 * 1024;
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let policy = crate::worker::cgroup::CgroupResourcePolicy {
            max_job_memory_bytes: 512 * MIB,
            bitcode_job_memory_bytes: 32 * MIB,
            max_job_pids: 128,
            bitcode_job_pids: 16,
            ..crate::worker::cgroup::CgroupResourcePolicy::default()
        };
        let cgroup_cpu = CgroupCpuController::probe_with_policy("required", None, policy)
            .expect("probe_with_policy(required) must succeed");

        let dir = TempDir::new().unwrap();
        let llvm_dir = dir.path().join("llvm");
        std::fs::create_dir_all(&llvm_dir).unwrap();
        let fake_llvm = llvm_dir.join("libLLVM.so.19");
        std::fs::write(&fake_llvm, b"\x7fELF_fake_llvm").unwrap();

        let oom_helper = dir.path().join("helper_oom.sh");
        std::fs::write(
            &oom_helper,
            "#!/bin/sh\nexec /usr/bin/python3 -c 'b = bytearray(96 * 1024 * 1024); b[::4096] = b\"\\x01\" * (len(b) // 4096)'\n",
        )
        .unwrap();
        std::fs::set_permissions(&oom_helper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let spec = BitcodeCodeGenSpec::default();
        let bc_bytes = b"BC\xc0\xde_test_payload";
        let err = run_bwrap_bitcode_compile_with_cgroup(
            &bwrap_bin,
            &oom_helper,
            &fake_llvm,
            bc_bytes,
            &spec,
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            Duration::from_secs(30),
            &cgroup_cpu,
            crate::worker::seccomp::SeccompMode::Enforce,
            None,
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bwrap bitcode helper exceeded worker memory limit (32 MiB)"),
            "expected bitcode OOM diagnostic, got: {msg}"
        );
    }

    #[test]
    fn bwrap_command_mounts_canonical_ws_root_and_member_and_sets_chdir() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let bwrap_bin = Path::new("/usr/bin/bwrap");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let build_with_ws = |ws_rel: Option<&str>| {
            let spec = BwrapMountSpec {
                bwrap_bin,
                job_dir: &job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &rustc_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: None,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/ws",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
                real_ws_manifest_root: None,
                canonical_ws_rel_dir: ws_rel,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            build_bwrap_rustc_command(&spec)
        };

        let job_src = job_dir.join("src").to_string_lossy().into_owned();

        let (cmd_root, _, _) = build_with_ws(Some("")).unwrap();
        let root_args: Vec<String> = cmd_root
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            root_args
                .windows(3)
                .any(|w| w == ["--ro-bind", job_src.as_str(), "/__shardc__/ws"]),
            "expected --ro-bind <job>/src /__shardc__/ws in {root_args:?}"
        );
        assert!(
            !root_args.windows(2).any(|w| w == ["--dir", "/__shardc__/ws"]),
            "unexpected --dir /__shardc__/ws for workspace root in {root_args:?}"
        );
        assert!(
            root_args
                .windows(2)
                .any(|w| w == ["--chdir", "/__shardc__/ws"]),
            "expected --chdir /__shardc__/ws in {root_args:?}"
        );

        let (cmd_member, _, _) = build_with_ws(Some("crates/foo")).unwrap();
        let member_args: Vec<String> = cmd_member
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            member_args
                .windows(2)
                .any(|w| w == ["--dir", "/__shardc__/ws"]),
            "expected --dir /__shardc__/ws in {member_args:?}"
        );
        assert!(
            member_args
                .windows(3)
                .any(|w| w == ["--ro-bind", job_src.as_str(), "/__shardc__/ws/crates/foo"]),
            "expected --ro-bind <job>/src /__shardc__/ws/crates/foo in {member_args:?}"
        );
        assert!(
            member_args
                .windows(2)
                .any(|w| w == ["--chdir", "/__shardc__/ws"]),
            "expected --chdir /__shardc__/ws in {member_args:?}"
        );

        assert!(build_with_ws(Some("../escape")).is_err());
        assert!(build_with_ws(Some("crates/")).is_err());
    }

    #[tokio::test]
    async fn bwrap_clang_compile_produces_valid_arm64_macho_and_linux_elf_and_enforces_isolation() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let clang = crate::worker::clang::discover_clang(None)
            .expect("host must have LLVM 19+ clang installed");

        // 1. Darwin arm64 Mach-O Objective-C compile inside bwrap (dropping cancel_tx must not cancel).
        let src = b"# 1 \"src/demo.m\"\nint objc_add(int a, int b) { return a + b; }\n";
        let req = crate::proto::ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: "aarch64-apple-darwin".to_string(),
            deployment_target: "14.0".to_string(),
            language: "objective-c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: blake3::hash(src).to_hex().to_string(),
            preprocessed_size_bytes: src.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "demo.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };
        let (tx_drop, rx_drop) = tokio::sync::oneshot::channel();
        drop(tx_drop);
        let darwin_out = run_bwrap_clang_compile_with_cgroup(
            &bwrap_bin,
            &clang.clang_bin,
            &req,
            src,
            Duration::from_secs(30),
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            rx_drop,
        )
        .await
        .expect("bwrap darwin clang compile must succeed");
        assert_eq!(darwin_out.exit_code, 0);
        assert!(!darwin_out.embeds_canonical_path);
        let darwin_obj = darwin_out.object_bytes.expect("object bytes");
        assert!(crate::worker::clang::is_valid_object_for_target(
            &darwin_obj,
            "aarch64-apple-darwin"
        ));

        // 2. Linux x86_64 ELF compile + canonical path-leak detection.
        let leak_src = b"const char *leak(void) { return \"/__shardc__/in/secret.c\"; }\n";
        let linux_req = crate::proto::ExecuteCRequest {
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            preprocessed_digest: blake3::hash(leak_src).to_hex().to_string(),
            preprocessed_size_bytes: leak_src.len() as u64,
            ..req.clone()
        };
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let linux_out = run_bwrap_clang_compile_with_cgroup(
            &bwrap_bin,
            &clang.clang_bin,
            &linux_req,
            leak_src,
            Duration::from_secs(30),
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            rx2,
        )
        .await
        .expect("bwrap linux clang compile must succeed");
        assert_eq!(linux_out.exit_code, 0);
        assert!(linux_out.embeds_canonical_path);
        let linux_obj = linux_out.object_bytes.expect("object bytes");
        assert!(crate::worker::clang::is_valid_object_for_target(
            &linux_obj,
            "x86_64-unknown-linux-gnu"
        ));

        // 3. Compiler syntax error returns exit_code != 0 with object_bytes == None.
        let bad_src = b"int broken( { return ; }\n";
        let bad_req = crate::proto::ExecuteCRequest {
            preprocessed_digest: blake3::hash(bad_src).to_hex().to_string(),
            preprocessed_size_bytes: bad_src.len() as u64,
            ..linux_req
        };
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let err_out = run_bwrap_clang_compile_with_cgroup(
            &bwrap_bin,
            &clang.clang_bin,
            &bad_req,
            bad_src,
            Duration::from_secs(30),
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            rx3,
        )
        .await
        .expect("compiler error should return Ok(ClangCompileOutcome)");
        assert_ne!(err_out.exit_code, 0);
        assert!(err_out.object_bytes.is_none());
        assert!(!err_out.stderr.is_empty());
    }

    #[tokio::test]
    async fn run_bwrap_clang_compile_splices_trusted_emmintrin_under_pure_cpp_output() {
        let Ok(bwrap_bin) = probe_bwrap_sandbox(None) else {
            eprintln!("skipping: bwrap sandbox unavailable");
            return;
        };
        let Some(clang) = crate::worker::clang::discover_clang(None) else {
            eprintln!("skipping: host clang 19+ not installed");
            return;
        };
        let inc_dir = crate::worker::clang::discover_clang_resource_include_dir(&clang.clang_bin)
            .expect("host clang resource include dir must exist");
        let inc_dir_bytes = inc_dir.to_string_lossy().as_bytes().to_vec();

        // 1. Valid splice compiles with -g inside bwrap and leaks zero worker inc_dir paths.
        let src = b"# 1 \"src/simd.c\"\n/* shardc:splice-x86-intrin:v1 emmintrin.h */\n__m128i test_vec(void) { return _mm_set1_epi32(42); }\n";
        let req = crate::proto::ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-g".to_string(), "-O2".to_string()],
            preprocessed_digest: blake3::hash(src).to_hex().to_string(),
            preprocessed_size_bytes: src.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "simd.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let outcome = run_bwrap_clang_compile_with_cgroup(
            &bwrap_bin,
            &clang.clang_bin,
            &req,
            src,
            Duration::from_secs(30),
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            rx1,
        )
        .await
        .expect("bwrap clang compile with trusted emmintrin splice must succeed");
        assert_eq!(
            outcome.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert!(!outcome.embeds_canonical_path);
        let obj = outcome.object_bytes.expect("object bytes");
        assert!(crate::worker::clang::is_valid_object_for_target(
            &obj,
            "x86_64-unknown-linux-gnu"
        ));
        assert!(
            !obj.windows(inc_dir_bytes.len()).any(|w| w == inc_dir_bytes.as_slice()),
            "worker clang resource include path {} leaked into object bytes",
            inc_dir.display()
        );

        // 2. Disallowed splice header returns Err before spawning bwrap.
        let bad_splice = b"/* shardc:splice-x86-intrin:v1 stdlib.h */\nint f(void) { return 0; }\n";
        let bad_req = crate::proto::ExecuteCRequest {
            preprocessed_digest: blake3::hash(bad_splice).to_hex().to_string(),
            preprocessed_size_bytes: bad_splice.len() as u64,
            ..req.clone()
        };
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        assert!(
            run_bwrap_clang_compile_with_cgroup(
                &bwrap_bin,
                &clang.clang_bin,
                &bad_req,
                bad_splice,
                Duration::from_secs(30),
                crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
                &CgroupCpuController::Disabled,
                crate::worker::seccomp::SeccompMode::Enforce,
                rx2,
            )
            .await
            .is_err()
        );

        // 3. #include "/etc/passwd" alongside a valid splice directive fails and does not leak host /etc/passwd.
        let passwd_src = b"# 1 \"src/escape.c\"\n/* shardc:splice-x86-intrin:v1 emmintrin.h */\n#include \"/etc/passwd\"\nint f(void) { return 0; }\n";
        let passwd_req = crate::proto::ExecuteCRequest {
            preprocessed_digest: blake3::hash(passwd_src).to_hex().to_string(),
            preprocessed_size_bytes: passwd_src.len() as u64,
            ..req
        };
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let passwd_out = run_bwrap_clang_compile_with_cgroup(
            &bwrap_bin,
            &clang.clang_bin,
            &passwd_req,
            passwd_src,
            Duration::from_secs(30),
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES,
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            rx3,
        )
        .await
        .expect("bwrap compile error should return Ok(ClangCompileOutcome)");
        assert_ne!(passwd_out.exit_code, 0);
        assert!(
            !String::from_utf8_lossy(&passwd_out.stderr).contains("root:"),
            "stderr leaked /etc/passwd content"
        );
    }

    #[test]
    fn probe_bwrap_sandbox_with_seccomp_succeeds_in_enforce_and_off_modes() {
        let enforce_bin = probe_bwrap_sandbox_with_seccomp(
            None,
            crate::worker::seccomp::SeccompMode::Enforce,
        )
        .expect(
            "probe_bwrap_sandbox_with_seccomp(Enforce) must succeed on Linux with bwrap installed",
        );
        let off_bin = probe_bwrap_sandbox_with_seccomp(
            None,
            crate::worker::seccomp::SeccompMode::Off,
        )
        .expect(
            "probe_bwrap_sandbox_with_seccomp(Off) must succeed on Linux with bwrap installed",
        );
        assert_eq!(enforce_bin, off_bin);
    }

    #[tokio::test]
    async fn bwrap_seccomp_enforces_denylist_and_allows_threads_and_unix_sockets() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let tc = discover_toolchains()
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let probe_bin_dir = dir.path().join("bin");
        let rustc_sysroot = dir.path().join("sysroot");
        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        std::fs::create_dir_all(&probe_bin_dir).unwrap();
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        for sub in ["src", "out", "emit", "tmp"] {
            std::fs::create_dir_all(job_dir.join(sub)).unwrap();
        }
        std::fs::create_dir_all(&ctl_dir).unwrap();

        let probe_rs = dir.path().join("seccomp_probe.rs");
        let probe_bin = probe_bin_dir.join("seccomp_probe");
        let probe_src = format!(
            r#"unsafe extern "C" {{
    fn syscall(num: i64, ...) -> i64;
    fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn personality(persona: u64) -> i32;
}}

const SYS_UNSHARE: i64 = {sys_unshare};
const CLONE_NEWUSER: i64 = {clone_newuser};
const SYS_IO_URING_SETUP: i64 = {sys_io_uring_setup};
const SYS_BPF: i64 = {sys_bpf};
const SYS_PTRACE: i64 = {sys_ptrace};
const AF_NETLINK: i32 = {af_netlink};
const AF_UNIX: i32 = {af_unix};
const SOCK_RAW: i32 = {sock_raw};
const SOCK_STREAM: i32 = {sock_stream};
const ADDR_NO_RANDOMIZE: u64 = {addr_no_randomize};
const EPERM: i32 = {eperm};

fn main() {{
    let h1 = std::thread::spawn(|| 21u32);
    let h2 = std::thread::spawn(|| 21u32);
    assert_eq!(h1.join().unwrap() + h2.join().unwrap(), 42);

    unsafe {{
        assert_eq!(syscall(SYS_UNSHARE, CLONE_NEWUSER), -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));

        assert_eq!(
            syscall(SYS_IO_URING_SETUP, 1i64, std::ptr::null::<u8>()),
            -1
        );
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));

        assert_eq!(
            syscall(SYS_BPF, 0i64, std::ptr::null::<u8>(), 0i64),
            -1
        );
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));

        assert_eq!(syscall(SYS_PTRACE, 0i64, 0i64, 0i64, 0i64), -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));

        assert_eq!(socket(AF_NETLINK, SOCK_RAW, 0), -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));

        let unix_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        assert!(unix_fd >= 0, "AF_UNIX socket failed: {{}}", std::io::Error::last_os_error());
        assert_eq!(close(unix_fd), 0);

        let cur_persona = personality(0xffff_ffff);
        assert!(cur_persona >= 0, "personality query failed: {{}}", std::io::Error::last_os_error());
        assert_eq!(personality(ADDR_NO_RANDOMIZE), -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(EPERM));
    }}
}}
"#,
            sys_unshare = libc::SYS_unshare,
            clone_newuser = libc::CLONE_NEWUSER as i64,
            sys_io_uring_setup = libc::SYS_io_uring_setup,
            sys_bpf = libc::SYS_bpf,
            sys_ptrace = libc::SYS_ptrace,
            af_netlink = libc::AF_NETLINK,
            af_unix = libc::AF_UNIX,
            sock_raw = libc::SOCK_RAW,
            sock_stream = libc::SOCK_STREAM,
            addr_no_randomize = libc::ADDR_NO_RANDOMIZE as u64,
            eperm = libc::EPERM,
        );
        std::fs::write(&probe_rs, probe_src).unwrap();
        let compile_status = std::process::Command::new(&tc.rustc_bin)
            .arg("--edition")
            .arg("2024")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_bin)
            .status()
            .unwrap();
        assert!(compile_status.success(), "host compile of seccomp_probe failed");

        let cgroup_required = CgroupCpuController::probe("required", None)
            .expect("CgroupCpuController::probe(required, None) must succeed");

        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();
        for (label, cgroup_cpu) in [
            ("disabled", &CgroupCpuController::Disabled),
            ("required", &cgroup_required),
        ] {
            let spec = BwrapMountSpec {
                bwrap_bin: &bwrap_bin,
                job_dir: &job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &probe_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: None,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/src",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
                real_ws_manifest_root: None,
                canonical_ws_rel_dir: None,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            let (mut cmd, _cg_guard, _seccomp_guard) =
                build_bwrap_rustc_command(&spec).unwrap();
            let out = cmd.output().await.unwrap();
            assert!(
                out.status.success(),
                "seccomp_probe failed under cgroup={label} ({}): stdout={} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
        }
    }

    #[test]
    fn bwrap_seccomp_off_omits_flag_and_guard() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let bwrap_bin = Path::new("/usr/bin/bwrap");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let spec_off = BwrapMountSpec {
            bwrap_bin,
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &rustc_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: None,
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: None,
            dtlto_read_only: false,
            dtlto_sock_host_path: None,
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd_off, _, seccomp_guard_off) = build_bwrap_rustc_command(&spec_off).unwrap();
        assert!(seccomp_guard_off.is_none());
        let off_args: Vec<String> = cmd_off
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !off_args.iter().any(|a| a == "--seccomp"),
            "unexpected --seccomp in Off mode: {off_args:?}"
        );

        let spec_enforce = BwrapMountSpec {
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
            ..spec_off
        };
        let (cmd_enforce, _, seccomp_guard_enforce) =
            build_bwrap_rustc_command(&spec_enforce).unwrap();
        let guard = seccomp_guard_enforce.expect("Enforce mode must return SeccompFdGuard");
        let enforce_args: Vec<String> = cmd_enforce
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let expected_fd = guard.raw_fd().to_string();
        assert!(
            enforce_args
                .windows(2)
                .any(|w| w == ["--seccomp", expected_fd.as_str()]),
            "expected --seccomp {expected_fd} in Enforce mode: {enforce_args:?}"
        );
    }

    #[test]
    fn build_bwrap_rustc_command_symlinks_dsymutil_and_prepends_bin_path() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let llvm_prefix = dir.path().join("custom-llvm");
        let llvm_bin = llvm_prefix.join("bin");
        let llvm_lib = llvm_prefix.join("lib");
        std::fs::create_dir_all(&llvm_bin).unwrap();
        std::fs::create_dir_all(&llvm_lib).unwrap();
        let real_dsym = llvm_bin.join("dsymutil-real");
        std::fs::write(&real_dsym, b"#!/bin/sh\n").unwrap();
        let dsym_link = llvm_bin.join("dsymutil");
        std::os::unix::fs::symlink(&real_dsym, &dsym_link).unwrap();

        let driver_bin = dir.path().join("shardc-lld-driver");
        std::fs::write(&driver_bin, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let bwrap_bin = Path::new("/usr/bin/bwrap");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let spec = BwrapMountSpec {
            bwrap_bin,
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &rustc_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: Some(&driver_bin),
            lld_bin_host: None,
            dsymutil_bin_host: Some(&dsym_link),
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: None,
            dtlto_read_only: false,
            dtlto_sock_host_path: None,
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd, _, _seccomp_guard) = build_bwrap_rustc_command(&spec).unwrap();
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let canon_dsym = std::fs::canonicalize(&dsym_link).unwrap();
        let canon_dsym_str = canon_dsym.to_string_lossy().into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--symlink", canon_dsym_str.as_str(), "/__shardc__/bin/dsymutil"]),
            "expected --symlink <canon_dsym> /__shardc__/bin/dsymutil in {argv:?}"
        );
        assert_eq!(
            argv.windows(2)
                .filter(|w| *w == ["--dir", "/__shardc__/bin"])
                .count(),
            1,
            "expected deduplicated --dir /__shardc__/bin in {argv:?}"
        );
        let llvm_bin_str = llvm_bin.to_string_lossy().into_owned();
        let llvm_lib_str = llvm_lib.to_string_lossy().into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", llvm_bin_str.as_str(), llvm_bin_str.as_str()]),
            "expected --ro-bind for custom llvm bin dir in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", llvm_lib_str.as_str(), llvm_lib_str.as_str()]),
            "expected --ro-bind for custom llvm lib dir in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--setenv", "PATH", "/__shardc__/bin:/usr/bin:/bin"]),
            "expected /__shardc__/bin prepended to PATH in {argv:?}"
        );
        let expected_ld_lib = rustc_sysroot.join("lib").to_string_lossy().into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--setenv", "LD_LIBRARY_PATH", expected_ld_lib.as_str()]),
            "expected LD_LIBRARY_PATH={expected_ld_lib} in {argv:?}"
        );
    }

    #[test]
    fn build_bwrap_command_mounts_clippy_conf_ro() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let clippy_bin = rustc_bin_dir.join("clippy-driver");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&clippy_bin, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let spec = BwrapMountSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &clippy_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: None,
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: None,
            dtlto_read_only: false,
            dtlto_sock_host_path: None,
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd, _, _seccomp_guard) = build_bwrap_rustc_command(&spec).unwrap();
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let expected_host_dir = job_dir.join("clippy_conf").to_string_lossy().into_owned();
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--ro-bind-try",
                    expected_host_dir.as_str(),
                    "/__shardc__/clippy_conf",
                ]
            }),
            "expected --ro-bind-try {expected_host_dir} /__shardc__/clippy_conf in {argv:?}"
        );
    }

    #[test]
    fn build_bwrap_command_rustdoc_unmounts_emit_and_mounts_capture() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustdoc_bin = rustc_bin_dir.join("rustdoc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustdoc_bin, b"#!/bin/sh\n").unwrap();

        let cap_exe = dir.path().join("shardc-doctest-capture");
        std::fs::write(&cap_exe, b"#!/bin/sh\n").unwrap();
        let cap_dir = dir.path().join("job").join("capture");
        std::fs::create_dir_all(&cap_dir).unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let spec = BwrapMountSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &rustdoc_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: None,
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: None,
            dtlto_read_only: false,
            dtlto_sock_host_path: None,
            mount_emit_dir: false,
            doctest_capture_host_exe: Some(&cap_exe),
            doctest_capture_host_dir: Some(&cap_dir),
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd, _, _seccomp_guard) = build_bwrap_rustc_command(&spec).unwrap();
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert!(
            !argv.iter().any(|a| a == "/__shardc__/emit"),
            "emit_dir must NOT be mounted in bwrap for rustdoc_test: {argv:?}"
        );
        let canon_cap = std::fs::canonicalize(&cap_exe)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    canon_cap.as_str(),
                    "/__shardc__/bin/shardc-doctest-capture",
                ]
            }),
            "expected --ro-bind <cap_exe> /__shardc__/bin/shardc-doctest-capture in {argv:?}"
        );
        let cap_dir_str = cap_dir.to_string_lossy().into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--bind", cap_dir_str.as_str(), "/__shardc__/capture"]),
            "expected --bind <cap_dir> /__shardc__/capture in {argv:?}"
        );
    }

    #[tokio::test]
    async fn bwrap_real_out_dir_mount_compiles_env_and_include_str_and_rejects_manifest_overlap() {
        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");
        let tc = discover_toolchains()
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
            helper_exe: None,
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });

        let lib_src = br#"pub const OUT: &str = env!("OUT_DIR");
pub const GEN: &str = include_str!(concat!(env!("OUT_DIR"), "/gen.txt"));
"#;
        let gen_bytes = b"generated_out_payload\n";
        let lib_digest = mgr
            .cas
            .put_bytes(None, false, lib_src, Duration::from_secs(30))
            .unwrap();
        let gen_digest = mgr
            .cas
            .put_bytes(None, false, gen_bytes, Duration::from_secs(30))
            .unwrap();

        let real_out_path = "/tmp/shardc-fake-target/debug/build/demo-123/out";
        let sb = mgr
            .materialize(
                "bwrap_out_mount_0",
                &[
                    InputFile {
                        canonical_path: "src/lib.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: lib_digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "out/gen.txt".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: gen_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();

        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "bwrap_out_mount_0".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "out_mount_demo".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: vec![crate::proto::EnvVar {
                        key: "OUT_DIR".to_string(),
                        value: real_out_path.to_string(),
                    }],
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    dtlto_config: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    fast_rmeta: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("expected Completed for {real_out_path}, got {other:?}"),
        };
        assert_eq!(
            res.exit_code,
            0,
            "bwrap rustc failed for {real_out_path}: {}",
            String::from_utf8_lossy(&res.stderr)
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
                crate::cas::decode_inline_blob(
                    b.clone(),
                    crate::proto::MAX_INLINE_OUTPUT_TOTAL_BYTES,
                )
                .unwrap()
                .1
            })
            .or_else(|| uploader.blobs.lock().unwrap().get(&d_out.digest).cloned())
            .expect(".d bytes");
        let d_text = String::from_utf8(d_bytes).unwrap();
        assert!(
            d_text.contains(&format!("# env-dep:OUT_DIR={real_out_path}")),
            "missing env-dep for {real_out_path} in .d: {d_text}"
        );
        assert!(
            d_text.contains(&format!("{real_out_path}/gen.txt")),
            "missing include_str path {real_out_path}/gen.txt in .d: {d_text}"
        );

        // Verify build_bwrap_rustc_command rejects overlapping real_manifest_dir_mount + real_out_dir_mount
        // and accepts disjoint ones.
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();
        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let build_with_both = |manifest: Option<&str>, out: Option<&str>| {
            let spec = BwrapMountSpec {
                bwrap_bin: &bwrap_bin,
                job_dir: &job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &rustc_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: None,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/src",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: manifest,
                real_out_dir_mount: out,
                real_ws_manifest_root: None,
                canonical_ws_rel_dir: None,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            build_bwrap_rustc_command(&spec)
        };

        let overlap_err = build_with_both(
            Some("/tmp/ws/crate"),
            Some("/tmp/ws/crate/target/debug/build/foo/out"),
        )
        .unwrap_err();
        assert!(
            overlap_err.to_string().contains("real out dir mount")
                && overlap_err.to_string().contains("overlaps mount"),
            "unexpected overlap error: {overlap_err:#}"
        );

        let reserved_err = build_with_both(None, Some("/etc/out")).unwrap_err();
        assert!(
            reserved_err.to_string().contains("invalid real_out_dir_mount"),
            "unexpected reserved error: {reserved_err:#}"
        );

        assert!(build_with_both(
            Some("/tmp/ws/crate"),
            Some("/tmp/scratch-target/debug/build/foo/out"),
        )
        .is_ok());
    }

    #[test]
    fn build_bwrap_command_mounts_ws_manifest_ro_iff_present_and_non_root_rel() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let ctl_dir = dir.path().join("ctl");
        let locate_exe = dir.path().join("shardc-cargo-locate");
        std::fs::write(&locate_exe, b"#!/bin/sh\n").unwrap();
        let canon_locate = std::fs::canonicalize(&locate_exe)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = vec![("CARGO".to_string(), "/bad/cargo".to_string())];

        let run_bwrap = |job_dir: &Path,
                         ws_rel: Option<&str>,
                         cargo_locate_host_exe: Option<&Path>|
         -> Vec<String> {
            let spec = BwrapMountSpec {
                bwrap_bin: Path::new("/usr/bin/bwrap"),
                job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &rustc_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/ws",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
                real_ws_manifest_root: None,
                canonical_ws_rel_dir: ws_rel,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            let (cmd, _, _seccomp_guard) = build_bwrap_rustc_command(&spec).unwrap();
            cmd.as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };

        // 1. Member rel with ws_manifest/Cargo.toml present emits --ro-bind ... /__shardc__/ws/Cargo.toml
        //    and mounts + sets CARGO=/__shardc__/bin/shardc-cargo-locate iff cargo_locate_host_exe is Some.
        let job_with_manifest = dir.path().join("job_with");
        std::fs::create_dir_all(job_with_manifest.join("ws_manifest")).unwrap();
        let ws_manifest_host = job_with_manifest.join("ws_manifest").join("Cargo.toml");
        std::fs::write(&ws_manifest_host, b"[workspace]\n").unwrap();
        let argv_with = run_bwrap(&job_with_manifest, Some("crates/foo"), Some(&locate_exe));
        let expected_host_str = ws_manifest_host.to_string_lossy().into_owned();
        assert!(
            argv_with.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    expected_host_str.as_str(),
                    "/__shardc__/ws/Cargo.toml",
                ]
            }),
            "expected --ro-bind for ws_manifest/Cargo.toml in {argv_with:?}"
        );
        assert!(
            argv_with.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    canon_locate.as_str(),
                    "/__shardc__/bin/shardc-cargo-locate",
                ]
            }),
            "expected --ro-bind for shardc-cargo-locate in {argv_with:?}"
        );
        assert!(
            argv_with.windows(3).any(|w| {
                w == [
                    "--setenv",
                    "CARGO",
                    "/__shardc__/bin/shardc-cargo-locate",
                ]
            }),
            "expected --setenv CARGO in {argv_with:?}"
        );
        assert!(
            !argv_with
                .windows(3)
                .any(|w| w == ["--setenv", "CARGO", "/bad/cargo"]),
            "spec.env_vars CARGO override must be skipped: {argv_with:?}"
        );

        let argv_with_no_exe = run_bwrap(&job_with_manifest, Some("crates/foo"), None);
        assert!(
            !argv_with_no_exe
                .iter()
                .any(|a| a == "/__shardc__/bin/shardc-cargo-locate"),
            "missing cargo_locate_host_exe must not bind shardc-cargo-locate: {argv_with_no_exe:?}"
        );
        assert!(
            !argv_with_no_exe
                .windows(2)
                .any(|w| w == ["--setenv", "CARGO"]),
            "missing cargo_locate_host_exe must not set CARGO: {argv_with_no_exe:?}"
        );

        // 2. Root ws_rel = "" does NOT emit /__shardc__/ws/Cargo.toml or CARGO even if file & exe exist.
        let argv_root = run_bwrap(&job_with_manifest, Some(""), Some(&locate_exe));
        assert!(
            !argv_root.iter().any(|a| a == "/__shardc__/ws/Cargo.toml"),
            "root ws_rel must not bind /__shardc__/ws/Cargo.toml: {argv_root:?}"
        );
        assert!(
            !argv_root
                .iter()
                .any(|a| a == "/__shardc__/bin/shardc-cargo-locate"),
            "root ws_rel must not bind shardc-cargo-locate: {argv_root:?}"
        );
        assert!(
            !argv_root.windows(2).any(|w| w == ["--setenv", "CARGO"]),
            "root ws_rel must not set CARGO: {argv_root:?}"
        );

        // 3. Member rel without ws_manifest/Cargo.toml on disk does NOT emit /__shardc__/ws/Cargo.toml or CARGO.
        let job_without_manifest = dir.path().join("job_without");
        let argv_without = run_bwrap(&job_without_manifest, Some("crates/foo"), Some(&locate_exe));
        assert!(
            !argv_without.iter().any(|a| a == "/__shardc__/ws/Cargo.toml"),
            "missing ws_manifest/Cargo.toml must not bind /__shardc__/ws/Cargo.toml: {argv_without:?}"
        );
        assert!(
            !argv_without
                .iter()
                .any(|a| a == "/__shardc__/bin/shardc-cargo-locate"),
            "missing ws_manifest/Cargo.toml must not bind shardc-cargo-locate: {argv_without:?}"
        );
        assert!(
            !argv_without.windows(2).any(|w| w == ["--setenv", "CARGO"]),
            "missing ws_manifest/Cargo.toml must not set CARGO: {argv_without:?}"
        );
    }

    #[test]
    fn build_bwrap_command_mounts_real_ws_manifest_and_cargo_locate_without_overlapping_real_out_dir()
    {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let ctl_dir = dir.path().join("ctl");
        let locate_exe = dir.path().join("shardc-cargo-locate");
        std::fs::write(&locate_exe, b"#!/bin/sh\n").unwrap();
        let canon_locate = std::fs::canonicalize(&locate_exe)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = vec![("CARGO".to_string(), "/bad/cargo".to_string())];

        let job_dir = dir.path().join("job_real_ws");
        std::fs::create_dir_all(job_dir.join("src")).unwrap();
        std::fs::create_dir_all(job_dir.join("out")).unwrap();
        std::fs::create_dir_all(job_dir.join("ws_manifest")).unwrap();
        let ws_manifest_host = job_dir.join("ws_manifest").join("Cargo.toml");
        std::fs::write(&ws_manifest_host, b"[workspace]\n").unwrap();

        let real_ws_root = "/home/dev/ws";
        let real_mdir = "/home/dev/ws/crates/core";
        let real_out = "/home/dev/ws/target/debug/build/core/out";

        let run_bwrap = |job: &Path,
                         ws_root: Option<&str>,
                         mdir: Option<&str>,
                         out_dir: Option<&str>,
                         ws_rel: Option<&str>,
                         custom_rustc: Option<(&Path, &Path)>|
         -> anyhow::Result<Vec<String>> {
            let (r_bin, r_sysroot) = custom_rustc.unwrap_or((&rustc_bin, &rustc_sysroot));
            let spec = BwrapMountSpec {
                bwrap_bin: Path::new("/usr/bin/bwrap"),
                job_dir: job,
                ctl_dir: &ctl_dir,
                rustc_bin: r_bin,
                rustc_sysroot: r_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: Some(&locate_exe),
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: "/__shardc__/src",
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: mdir,
                real_out_dir_mount: out_dir,
                real_ws_manifest_root: ws_root,
                canonical_ws_rel_dir: ws_rel,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            let (cmd, _, _) = build_bwrap_rustc_command(&spec)?;
            Ok(cmd
                .as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect())
        };

        // 1. Valid real_ws_manifest_root alongside real_manifest_dir_mount and real_out_dir_mount mounts
        //    {real_ws_root}/Cargo.toml + shardc-cargo-locate + CARGO=/__shardc__/bin/shardc-cargo-locate.
        let argv = run_bwrap(
            &job_dir,
            Some(real_ws_root),
            Some(real_mdir),
            Some(real_out),
            None,
            None,
        )
        .expect("valid real_ws_manifest_root must build cleanly alongside real_out_dir_mount");
        let expected_host_str = ws_manifest_host.to_string_lossy().into_owned();
        let expected_dest_str = format!("{real_ws_root}/Cargo.toml");
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    expected_host_str.as_str(),
                    expected_dest_str.as_str(),
                ]
            }),
            "expected --ro-bind for real ws Cargo.toml in {argv:?}"
        );
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    canon_locate.as_str(),
                    "/__shardc__/bin/shardc-cargo-locate",
                ]
            }),
            "expected --ro-bind for shardc-cargo-locate in {argv:?}"
        );
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--setenv",
                    "CARGO",
                    "/__shardc__/bin/shardc-cargo-locate",
                ]
            }),
            "expected --setenv CARGO in {argv:?}"
        );

        // 2. Rejects missing real_manifest_dir_mount or combined canonical_ws_rel_dir.
        assert!(run_bwrap(&job_dir, Some(real_ws_root), None, None, None, None).is_err());
        assert!(
            run_bwrap(
                &job_dir,
                Some(real_ws_root),
                Some(real_mdir),
                None,
                Some("crates/core"),
                None,
            )
            .is_err()
        );

        // 3. Rejects real_out_dir_mount overlapping {real_ws_root}/Cargo.toml.
        assert!(
            run_bwrap(
                &job_dir,
                Some(real_ws_root),
                Some(real_mdir),
                Some("/home/dev/ws/Cargo.toml/out"),
                None,
                None,
            )
            .is_err()
        );

        // 4. Rejects {real_ws_root}/Cargo.toml overlapping mounted_ro (e.g. fake toolchain sysroot).
        //    Use a path under /tmp where fake_tc lives, and create a fake_tc/Cargo.toml/sysroot-like layout.
        let overlap_ws = dir.path().join("overlap_ws");
        let overlap_tc_bin_dir = overlap_ws.join("Cargo.toml").join("bin");
        let overlap_tc_sysroot = overlap_ws.join("Cargo.toml").join("sysroot");
        std::fs::create_dir_all(&overlap_tc_bin_dir).unwrap();
        std::fs::create_dir_all(&overlap_tc_sysroot).unwrap();
        let overlap_rustc = overlap_tc_bin_dir.join("rustc");
        std::fs::write(&overlap_rustc, b"#!/bin/sh\n").unwrap();
        let overlap_ws_str = overlap_ws.to_string_lossy().into_owned();
        let overlap_mdir = overlap_ws.join("crates/core").to_string_lossy().into_owned();
        let err = run_bwrap(
            &job_dir,
            Some(&overlap_ws_str),
            Some(&overlap_mdir),
            None,
            None,
            Some((&overlap_rustc, &overlap_tc_sysroot)),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("overlaps worker read-only mount"),
            "expected overlap error, got: {err:#}"
        );
    }

    #[test]
    fn build_bwrap_command_mounts_ws_extra_files_ro_and_rejects_conflicts() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let ctl_dir = dir.path().join("ctl");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();

        let run_bwrap = |job_dir: &Path,
                         ws_rel: Option<&str>,
                         mdir: Option<&str>,
                         ws_root: Option<&str>|
         -> anyhow::Result<Vec<String>> {
            let spec = BwrapMountSpec {
                bwrap_bin: Path::new("/usr/bin/bwrap"),
                job_dir,
                ctl_dir: &ctl_dir,
                rustc_bin: &rustc_bin,
                rustc_sysroot: &rustc_sysroot,
                lld_driver_host_exe: None,
                lld_bin_host: None,
                dsymutil_bin_host: None,
                bc_objs_host_dir: None,
                bc_lld_sock_host_path: None,
                lld_boost_sock_host_path: None,
                dtlto_host_dir: None,
                dtlto_read_only: false,
                dtlto_sock_host_path: None,
                mount_emit_dir: true,
                doctest_capture_host_exe: None,
                doctest_capture_host_dir: None,
                cargo_locate_host_exe: None,
                env_vars: &env,
                jobserver_fifo_in_sandbox: None,
                in_sandbox_cwd: if ws_rel.is_some() {
                    "/__shardc__/ws/src/cmd"
                } else {
                    "/__shardc__/src"
                },
                in_sandbox_args: &args,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                real_manifest_dir_mount: mdir,
                real_out_dir_mount: None,
                real_ws_manifest_root: ws_root,
                canonical_ws_rel_dir: ws_rel,
                cpu_slots: 1,
                min_memory_bytes: 0,
                cgroup_cpu: &CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                extra_ro_bind_dirs: &[],
                extra_ld_library_paths: &[],
                controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
            };
            let (cmd, _, _) = build_bwrap_rustc_command(&spec)?;
            Ok(cmd
                .as_std()
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect())
        };

        // 1. Valid ws_extra/README.md and ws_extra/docs/spec.txt with canonical_ws_rel_dir = Some("src/cmd")
        let job_ok = dir.path().join("job_ok");
        std::fs::create_dir_all(job_ok.join("src")).unwrap();
        std::fs::create_dir_all(job_ok.join("ws_extra/docs")).unwrap();
        let readme_host = job_ok.join("ws_extra/README.md");
        let spec_host = job_ok.join("ws_extra/docs/spec.txt");
        std::fs::write(&readme_host, b"readme").unwrap();
        std::fs::write(&spec_host, b"spec").unwrap();
        let argv = run_bwrap(&job_ok, Some("src/cmd"), None, None).unwrap();
        let readme_host_str = readme_host.to_string_lossy().into_owned();
        let spec_host_str = spec_host.to_string_lossy().into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", readme_host_str.as_str(), "/__shardc__/ws/README.md"]),
            "expected --ro-bind for ws_extra/README.md in {argv:?}"
        );
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--ro-bind",
                    spec_host_str.as_str(),
                    "/__shardc__/ws/docs/spec.txt",
                ]
            }),
            "expected --ro-bind for ws_extra/docs/spec.txt in {argv:?}"
        );

        // 2. Rejects ws_extra/src (ancestor of src/cmd)
        let job_conflict = dir.path().join("job_conflict");
        std::fs::create_dir_all(job_conflict.join("ws_extra")).unwrap();
        std::fs::write(job_conflict.join("ws_extra/src"), b"conflict").unwrap();
        assert!(run_bwrap(&job_conflict, Some("src/cmd"), None, None).is_err());

        // 3. Rejects ws_extra/README.md when canonical_ws_rel_dir is Some("") or None
        assert!(run_bwrap(&job_ok, Some(""), None, None).is_err());
        assert!(run_bwrap(&job_ok, None, None, None).is_err());

        // 4. Rejects ws_extra/ when real_ws_manifest_root.is_some()
        std::fs::create_dir_all(job_ok.join("ws_manifest")).unwrap();
        std::fs::write(job_ok.join("ws_manifest/Cargo.toml"), b"[workspace]\n").unwrap();
        assert!(
            run_bwrap(
                &job_ok,
                None,
                Some("/home/dev/ws/crates/core"),
                Some("/home/dev/ws"),
            )
            .is_err()
        );

        // 5. Rejects a dangling ws_extra symlink
        let job_dangling = dir.path().join("job_dangling");
        std::fs::create_dir_all(&job_dangling).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", job_dangling.join("ws_extra")).unwrap();
        assert!(run_bwrap(&job_dangling, Some("src/cmd"), None, None).is_err());
        assert!(run_bwrap(&job_dangling, Some(""), None, None).is_err());
        assert!(run_bwrap(&job_dangling, None, None, None).is_err());
    }

    fn discover_host_dtlto_clang_and_lld(
        host_triple: &str,
    ) -> Option<(
        crate::worker::clang::DiscoveredDtltoClang,
        PathBuf,
        Option<PathBuf>,
    )> {
        let lld_matches_major = |lld_bin: &Path, major: u32| -> bool {
            let Ok(out) = std::process::Command::new(lld_bin)
                .args(["-flavor", "gnu", "--version"])
                .output()
            else {
                return false;
            };
            if !out.status.success() {
                return false;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout.contains(&format!("LLD {major}."))
        };

        let clangs = crate::worker::clang::discover_dtlto_clang_backends();
        let toolchains = discover_toolchains();

        for clang in clangs {
            if !clang.info.supported_targets.iter().any(|t| t == host_triple) {
                continue;
            }
            let major = clang.info.llvm_major;
            if let Some(tc_lld) = toolchains.iter().find_map(|tc| {
                let tc_major = tc
                    .info
                    .llvm_version
                    .split('.')
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())?;
                if tc_major != major {
                    return None;
                }
                let lld = tc.lld_bin.as_ref()?;
                if lld_matches_major(lld, major) {
                    Some((lld.clone(), tc.sysroot().map(Path::to_path_buf)))
                } else {
                    None
                }
            }) {
                return Some((clang, tc_lld.0, tc_lld.1));
            }
            let candidate_names = [format!("ld.lld-{major}"), "ld.lld".to_string()];
            for name in &candidate_names {
                if let Some(lld) = imp::find_executable_in_path(Path::new(name))
                    && lld_matches_major(&lld, major)
                {
                    return Some((clang, lld, None));
                }
            }
        }
        None
    }

    fn run_bwrap_thinlink_in_dir(
        bwrap_bin: &Path,
        lld_bin: &Path,
        maybe_sysroot: Option<&Path>,
        bc_dir: &Path,
        bc_names: &[&str],
    ) {
        let canon_bc_dir = std::fs::canonicalize(bc_dir).unwrap();
        let canon_lld = std::fs::canonicalize(lld_bin).unwrap_or_else(|_| lld_bin.to_path_buf());
        let mut lld_args = vec![
            std::ffi::OsString::from("--unshare-all"),
            std::ffi::OsString::from("--cap-drop"),
            std::ffi::OsString::from("ALL"),
            std::ffi::OsString::from("--hostname"),
            std::ffi::OsString::from("shardc"),
            std::ffi::OsString::from("--die-with-parent"),
            std::ffi::OsString::from("--new-session"),
            std::ffi::OsString::from("--clearenv"),
        ];
        imp::append_base_system_ro_mounts(&mut lld_args).unwrap();
        imp::push_tmpfs_tmp_mount(&mut lld_args, bwrap_bin, 64 * 1024 * 1024);
        lld_args.extend([
            std::ffi::OsString::from("--proc"),
            std::ffi::OsString::from("/proc"),
            std::ffi::OsString::from("--dev"),
            std::ffi::OsString::from("/dev"),
        ]);
        let mut mounted_ro = imp::seed_base_mounted_ro();
        if let Some(sysroot) = maybe_sysroot {
            let canon_sysroot = std::fs::canonicalize(sysroot).unwrap_or_else(|_| sysroot.to_path_buf());
            if !imp::is_forbidden_clang_mount_root(sysroot)
                && !imp::is_forbidden_clang_mount_root(&canon_sysroot)
            {
                imp::maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, sysroot).unwrap();
                if canon_sysroot != sysroot {
                    imp::maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, &canon_sysroot).unwrap();
                }
            }
        }
        for dir in [lld_bin.parent(), canon_lld.parent()].into_iter().flatten() {
            let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            if !imp::is_forbidden_clang_mount_root(dir)
                && !imp::is_forbidden_clang_mount_root(&canon_dir)
            {
                imp::maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, dir).unwrap();
            }
        }
        lld_args.extend([
            std::ffi::OsString::from("--dir"),
            std::ffi::OsString::from(CANONICAL_PREFIX),
            std::ffi::OsString::from("--bind"),
            canon_bc_dir.into_os_string(),
            std::ffi::OsString::from(crate::dtlto_validate::DTLTO_CANONICAL_DIR),
            std::ffi::OsString::from("--chdir"),
            std::ffi::OsString::from(crate::dtlto_validate::DTLTO_CANONICAL_DIR),
            std::ffi::OsString::from("--setenv"),
            std::ffi::OsString::from("TMPDIR"),
            std::ffi::OsString::from("/tmp"),
            std::ffi::OsString::from("--setenv"),
            std::ffi::OsString::from("PATH"),
            std::ffi::OsString::from("/usr/bin:/bin"),
            std::ffi::OsString::from("--"),
            lld_bin.as_os_str().to_os_string(),
            std::ffi::OsString::from("-flavor"),
            std::ffi::OsString::from("gnu"),
            std::ffi::OsString::from("-r"),
            std::ffi::OsString::from("--thinlto-index-only"),
        ]);
        for bc in bc_names {
            lld_args.push(std::ffi::OsString::from(format!(
                "{}/{bc}",
                crate::dtlto_validate::DTLTO_CANONICAL_DIR
            )));
        }
        let thinlink_out = std::process::Command::new(bwrap_bin)
            .args(&lld_args)
            .env_clear()
            .output()
            .unwrap();
        assert!(
            thinlink_out.status.success(),
            "bwrap ThinLink failed ({}): {}",
            thinlink_out.status,
            String::from_utf8_lossy(&thinlink_out.stderr)
        );
    }

    #[tokio::test]
    async fn run_bwrap_dtlto_compile_compiles_real_thinlto_bitcode_in_single_ro_bind_mount() {
        let Ok(bwrap_bin) = probe_bwrap_sandbox(None) else {
            return;
        };
        #[cfg(target_arch = "x86_64")]
        let host_triple = "x86_64-unknown-linux-gnu";
        #[cfg(target_arch = "aarch64")]
        let host_triple = "aarch64-unknown-linux-gnu";
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return;

        let Some((clang, lld_bin, maybe_sysroot)) = discover_host_dtlto_clang_and_lld(host_triple)
        else {
            return;
        };

        let bc_dir = tempfile::tempdir().unwrap();
        let a_c = bc_dir.path().join("a.c");
        let b_c = bc_dir.path().join("b.c");
        let a_bc = bc_dir.path().join("a.bc");
        let b_bc = bc_dir.path().join("b.bc");
        std::fs::write(
            &a_c,
            b"extern int helper(int x);\nint entry(int x) { return helper(x) * 2; }\n",
        )
        .unwrap();
        std::fs::write(&b_c, b"int helper(int x) { return x + 1; }\n").unwrap();

        for (src, dst) in [(&a_c, &a_bc), (&b_c, &b_bc)] {
            let st = std::process::Command::new(&clang.clang_bin)
                .args([
                    "-flto=thin",
                    "-c",
                    "-O2",
                    "-fpic",
                    &format!("--target={host_triple}"),
                ])
                .arg(src)
                .arg("-o")
                .arg(dst)
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "clang -flto=thin failed: {}",
                String::from_utf8_lossy(&st.stderr)
            );
        }

        run_bwrap_thinlink_in_dir(
            &bwrap_bin,
            &lld_bin,
            maybe_sysroot.as_deref(),
            bc_dir.path(),
            &["a.bc", "b.bc"],
        );

        let stage_dir = tempfile::tempdir().unwrap();
        for fname in ["a.bc", "b.bc", "a.bc.thinlto.bc", "b.bc.thinlto.bc"] {
            std::fs::hard_link(bc_dir.path().join(fname), stage_dir.path().join(fname)).unwrap();
        }

        let common_args = vec![
            format!("--target={host_triple}"),
            "-O2".to_string(),
            "-fpic".to_string(),
        ];
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let out = run_bwrap_dtlto_compile_with_cgroup(
            &bwrap_bin,
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            &clang.clang_bin,
            stage_dir.path(),
            "a.bc",
            "a.bc.thinlto.bc",
            host_triple,
            &common_args,
            None,
            0,
            Duration::from_secs(30),
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            cancel_rx,
        )
        .await
        .expect("run_bwrap_dtlto_compile_with_cgroup must succeed on real ThinLTO bitcode");
        assert!(
            crate::worker::clang::is_valid_object_for_target(&out.obj_bytes, host_triple),
            "expected valid ET_REL ELF64 object for {host_triple} ({} bytes)",
            out.obj_bytes.len()
        );
    }

    #[tokio::test]
    async fn run_bwrap_dtlto_compile_split_debuginfo_produces_obj_and_dwo_and_handles_no_debuginfo()
    {
        let Ok(bwrap_bin) = probe_bwrap_sandbox(None) else {
            return;
        };
        #[cfg(target_arch = "x86_64")]
        let host_triple = "x86_64-unknown-linux-gnu";
        #[cfg(target_arch = "aarch64")]
        let host_triple = "aarch64-unknown-linux-gnu";
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return;

        let Some((clang, lld_bin, maybe_sysroot)) = discover_host_dtlto_clang_and_lld(host_triple)
        else {
            return;
        };

        // 1. ThinLTO bitcode WITH DWARF debug info -> produces both valid output.o and output.dwo,
        //    and embeds dwo_file_name (DW_AT_GNU_dwo_name) inside output.o.
        let bc_dir = tempfile::tempdir().unwrap();
        let a_c = bc_dir.path().join("a.c");
        let b_c = bc_dir.path().join("b.c");
        let a_bc = bc_dir.path().join("a.bc");
        let b_bc = bc_dir.path().join("b.bc");
        std::fs::write(
            &a_c,
            b"extern int helper(int x);\nint entry(int x) { return helper(x) * 2; }\n",
        )
        .unwrap();
        std::fs::write(&b_c, b"int helper(int x) { return x + 1; }\n").unwrap();

        for (src, dst) in [(&a_c, &a_bc), (&b_c, &b_bc)] {
            let st = std::process::Command::new(&clang.clang_bin)
                .args([
                    "-flto=thin",
                    "-c",
                    "-O2",
                    "-fpic",
                    "-g",
                    &format!("--target={host_triple}"),
                ])
                .arg(src)
                .arg("-o")
                .arg(dst)
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "clang -flto=thin -g failed: {}",
                String::from_utf8_lossy(&st.stderr)
            );
        }

        run_bwrap_thinlink_in_dir(
            &bwrap_bin,
            &lld_bin,
            maybe_sysroot.as_deref(),
            bc_dir.path(),
            &["a.bc", "b.bc"],
        );

        let stage_dir = tempfile::tempdir().unwrap();
        for fname in ["a.bc", "b.bc", "a.bc.thinlto.bc", "b.bc.thinlto.bc"] {
            std::fs::hard_link(bc_dir.path().join(fname), stage_dir.path().join(fname)).unwrap();
        }

        let common_args = vec![
            format!("--target={host_triple}"),
            "-O2".to_string(),
            "-fpic".to_string(),
        ];
        let dwo_name = "/abs/out/dwo/test/mod.dwo";
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let out = run_bwrap_dtlto_compile_with_cgroup(
            &bwrap_bin,
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            &clang.clang_bin,
            stage_dir.path(),
            "a.bc",
            "a.bc.thinlto.bc",
            host_triple,
            &common_args,
            Some(dwo_name),
            0,
            Duration::from_secs(30),
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            cancel_rx,
        )
        .await
        .expect("run_bwrap_dtlto_compile_with_cgroup with dwo_file_name must succeed");
        assert!(
            crate::worker::clang::is_valid_object_for_target(&out.obj_bytes, host_triple),
            "expected valid ET_REL ELF64 object for {host_triple} ({} bytes)",
            out.obj_bytes.len()
        );
        let dwo_bytes = out
            .dwo_bytes
            .as_ref()
            .expect("expected Some(dwo_bytes) for debuginfo-enabled ThinLTO bitcode");
        assert!(
            crate::worker::clang::is_valid_object_for_target(dwo_bytes, host_triple),
            "expected valid ET_REL ELF64 .dwo object for {host_triple} ({} bytes)",
            dwo_bytes.len()
        );
        assert!(
            out.obj_bytes
                .windows(dwo_name.len())
                .any(|w| w == dwo_name.as_bytes()),
            "expected obj_bytes to contain DW_AT_GNU_dwo_name {dwo_name:?}"
        );

        // 2. Debuginfo-free ThinLTO bitcode with non-empty dwo_file_name -> dwo_bytes is cleanly None.
        let nodebug_dir = tempfile::tempdir().unwrap();
        let nd_c = nodebug_dir.path().join("nd.c");
        let nd_bc = nodebug_dir.path().join("nd.bc");
        std::fs::write(&nd_c, b"int nodebug_fn(int x) { return x + 7; }\n").unwrap();
        let st_nd = std::process::Command::new(&clang.clang_bin)
            .args([
                "-flto=thin",
                "-c",
                "-O2",
                "-fpic",
                "-g0",
                &format!("--target={host_triple}"),
            ])
            .arg(&nd_c)
            .arg("-o")
            .arg(&nd_bc)
            .output()
            .unwrap();
        assert!(
            st_nd.status.success(),
            "clang -flto=thin -g0 failed: {}",
            String::from_utf8_lossy(&st_nd.stderr)
        );
        run_bwrap_thinlink_in_dir(
            &bwrap_bin,
            &lld_bin,
            maybe_sysroot.as_deref(),
            nodebug_dir.path(),
            &["nd.bc"],
        );
        let nd_stage = tempfile::tempdir().unwrap();
        for fname in ["nd.bc", "nd.bc.thinlto.bc"] {
            std::fs::hard_link(nodebug_dir.path().join(fname), nd_stage.path().join(fname))
                .unwrap();
        }
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let out_nd = run_bwrap_dtlto_compile_with_cgroup(
            &bwrap_bin,
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            &clang.clang_bin,
            nd_stage.path(),
            "nd.bc",
            "nd.bc.thinlto.bc",
            host_triple,
            &common_args,
            Some("/abs/out/dwo/test/nodebug.dwo"),
            0,
            Duration::from_secs(30),
            &CgroupCpuController::Disabled,
            crate::worker::seccomp::SeccompMode::Enforce,
            cancel_rx2,
        )
        .await
        .expect("run_bwrap_dtlto_compile_with_cgroup on debuginfo-free bitcode must succeed");
        assert!(
            crate::worker::clang::is_valid_object_for_target(&out_nd.obj_bytes, host_triple),
            "expected valid ET_REL ELF64 object for debuginfo-free bitcode"
        );
        assert!(
            out_nd.dwo_bytes.is_none(),
            "expected dwo_bytes to be None for debuginfo-free bitcode, got {} bytes",
            out_nd.dwo_bytes.as_ref().map_or(0, Vec::len)
        );
        assert!(
            !out_nd
                .obj_bytes
                .windows(b"nodebug.dwo".len())
                .any(|w| w == b"nodebug.dwo"),
            "debuginfo-free obj_bytes must not embed dangling nodebug.dwo reference"
        );
    }

    #[test]
    fn elf_dwo_has_debug_sections_filters_empty_stubs_and_fails_safe() {
        let build_elf = |is_64: bool, is_le: bool, section_names: &[&[u8]]| -> Vec<u8> {
            let ehdr_len = if is_64 { 64usize } else { 52usize };
            let sh_len = if is_64 { 64usize } else { 40usize };
            let mut strtab = Vec::new();
            let mut offsets = Vec::with_capacity(section_names.len());
            for name in section_names {
                offsets.push(strtab.len() as u32);
                strtab.extend_from_slice(name);
                strtab.push(0);
            }
            let strtab_off = ehdr_len;
            let shoff = strtab_off + strtab.len();
            let mut buf = vec![0u8; shoff + section_names.len() * sh_len];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = if is_64 { 2 } else { 1 };
            buf[5] = if is_le { 1 } else { 2 };
            let put_u16 = |b: &mut [u8], o: usize, v: u16| {
                b[o..o + 2].copy_from_slice(&if is_le { v.to_le_bytes() } else { v.to_be_bytes() });
            };
            let put_u32 = |b: &mut [u8], o: usize, v: u32| {
                b[o..o + 4].copy_from_slice(&if is_le { v.to_le_bytes() } else { v.to_be_bytes() });
            };
            let put_u64 = |b: &mut [u8], o: usize, v: u64| {
                b[o..o + 8].copy_from_slice(&if is_le { v.to_le_bytes() } else { v.to_be_bytes() });
            };
            let shstrndx = (section_names.len() - 1) as u16;
            if is_64 {
                put_u64(&mut buf, 40, shoff as u64);
                put_u16(&mut buf, 58, 64);
                put_u16(&mut buf, 60, section_names.len() as u16);
                put_u16(&mut buf, 62, shstrndx);
            } else {
                put_u32(&mut buf, 32, shoff as u32);
                put_u16(&mut buf, 46, 40);
                put_u16(&mut buf, 48, section_names.len() as u16);
                put_u16(&mut buf, 50, shstrndx);
            }
            buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
            for (i, &name_off) in offsets.iter().enumerate() {
                let off = shoff + i * sh_len;
                put_u32(&mut buf, off, name_off);
                if i == shstrndx as usize {
                    if is_64 {
                        put_u64(&mut buf, off + 24, strtab_off as u64);
                        put_u64(&mut buf, off + 32, strtab.len() as u64);
                    } else {
                        put_u32(&mut buf, off + 16, strtab_off as u32);
                        put_u32(&mut buf, off + 20, strtab.len() as u32);
                    }
                }
            }
            buf
        };

        for (is_64, is_le) in [(true, true), (true, false), (false, true), (false, false)] {
            assert!(!imp::elf_dwo_has_debug_sections(&build_elf(
                is_64,
                is_le,
                &[b"", b".strtab"]
            )));
            assert!(imp::elf_dwo_has_debug_sections(&build_elf(
                is_64,
                is_le,
                &[b"", b".debug_info.dwo", b".shstrtab"]
            )));
            assert!(imp::elf_dwo_has_debug_sections(&build_elf(
                is_64,
                is_le,
                &[b"", b".zdebug_abbrev.dwo", b".shstrtab"]
            )));
        }

        // Fail-safe cases must return true.
        assert!(imp::elf_dwo_has_debug_sections(b"not-elf"));
        let mut xindex = build_elf(true, true, &[b"", b".strtab"]);
        xindex[60..62].copy_from_slice(&0xff00u16.to_le_bytes());
        assert!(imp::elf_dwo_has_debug_sections(&xindex));
        let mut truncated = build_elf(true, true, &[b"", b".strtab"]);
        truncated.pop();
        assert!(imp::elf_dwo_has_debug_sections(&truncated));
    }

    #[test]
    fn bwrap_rustc_mounts_disk_backed_dtlto_dir_sock_and_shardc_helper() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();

        let driver_bin = dir.path().join("shardc");
        std::fs::write(&driver_bin, b"#!/bin/sh\n").unwrap();
        let canon_driver = std::fs::canonicalize(&driver_bin).unwrap();
        let canon_driver_str = canon_driver.to_string_lossy().into_owned();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let dtlto_dir = job_dir.join("dtlto");
        let dtlto_sock = dir.path().join("dtlto.sock");
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        std::fs::write(&dtlto_sock, b"").unwrap();
        let dtlto_dir_str = dtlto_dir.to_string_lossy().into_owned();
        let dtlto_sock_str = dtlto_sock.to_string_lossy().into_owned();

        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();
        let spec = BwrapMountSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &rustc_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: Some(&driver_bin),
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: Some(&dtlto_dir),
            dtlto_read_only: false,
            dtlto_sock_host_path: Some(&dtlto_sock),
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd, _, _) = build_bwrap_rustc_command(&spec).unwrap();
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert!(
            argv.windows(3)
                .any(|w| w == ["--bind", dtlto_dir_str.as_str(), "/__shardc__/dtlto"]),
            "expected --bind <dir> /__shardc__/dtlto in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--bind", dtlto_sock_str.as_str(), "/__shardc__/dtlto.sock"]),
            "expected --bind <sock> /__shardc__/dtlto.sock in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", canon_driver_str.as_str(), "/__shardc__/bin/shardc"]),
            "expected --ro-bind <exe> /__shardc__/bin/shardc in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", canon_driver_str.as_str(), "/__shardc__/bin/shardc-lld-driver"]),
            "expected --ro-bind <exe> /__shardc__/bin/shardc-lld-driver in {argv:?}"
        );

        let ro_spec = BwrapMountSpec {
            dtlto_read_only: true,
            ..spec
        };
        let (ro_cmd, _, _) = build_bwrap_rustc_command(&ro_spec).unwrap();
        let ro_argv: Vec<String> = ro_cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            ro_argv
                .windows(3)
                .any(|w| w == ["--ro-bind", dtlto_dir_str.as_str(), "/__shardc__/dtlto"]),
            "expected --ro-bind <dir> /__shardc__/dtlto in {ro_argv:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bwrap_dtlto_read_only_blocks_write_and_chmod_on_hardlinked_cache_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let bwrap_bin = probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux with bwrap installed");

        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        let rustc_bin_dir = fake_tc.join("bin");
        let rustc_bin = rustc_bin_dir.join("rustc");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();
        std::fs::create_dir_all(&rustc_bin_dir).unwrap();
        std::fs::write(
            &rustc_bin,
            r#"#!/bin/sh
set -eu
content=$(cat /__shardc__/dtlto/cached.bc)
[ "$content" = "cached-bitcode-payload" ]
if printf 'tamper' > /__shardc__/dtlto/new.bc 2>/dev/null; then
  echo "write to ro dtlto dir unexpectedly succeeded" >&2
  exit 10
fi
if chmod 0644 /__shardc__/dtlto/cached.bc 2>/dev/null; then
  echo "chmod on ro dtlto file unexpectedly succeeded" >&2
  exit 11
fi
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&rustc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let job_dir = dir.path().join("job");
        for sub in ["src", "out", "emit", "tmp", "dtlto"] {
            std::fs::create_dir_all(job_dir.join(sub)).unwrap();
        }
        let ctl_dir = dir.path().join("ctl");
        std::fs::create_dir_all(&ctl_dir).unwrap();

        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let cache_file = cache_dir.join("cached.bc");
        std::fs::write(&cache_file, b"cached-bitcode-payload").unwrap();
        std::fs::set_permissions(&cache_file, std::fs::Permissions::from_mode(0o444)).unwrap();

        let dtlto_dir = job_dir.join("dtlto");
        let staged_file = dtlto_dir.join("cached.bc");
        std::fs::hard_link(&cache_file, &staged_file).unwrap();

        let dtlto_sock = dir.path().join("dtlto.sock");
        std::fs::write(&dtlto_sock, b"").unwrap();

        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = Vec::new();
        let spec = BwrapMountSpec {
            bwrap_bin: &bwrap_bin,
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &rustc_bin,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: None,
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: Some(&dtlto_dir),
            dtlto_read_only: true,
            dtlto_sock_host_path: Some(&dtlto_sock),
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            extra_ro_bind_dirs: &[],
            extra_ld_library_paths: &[],
            controlled_ld_preload: None,
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (mut cmd, _cg, _sec) = build_bwrap_rustc_command(&spec).unwrap();
        let out = cmd.output().await.unwrap();
        assert!(
            out.status.success(),
            "ro-bind dtlto bwrap check failed (status={:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let cache_mode = std::fs::metadata(&cache_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(cache_mode, 0o444, "host cache inode mode must stay 0o444");
        assert_eq!(std::fs::read(&cache_file).unwrap(), b"cached-bitcode-payload");
        assert!(!dtlto_dir.join("new.bc").exists());
    }

    #[test]
    fn bwrap_extra_ro_bind_ld_library_path_and_controlled_ld_preload() {
        let dir = TempDir::new().unwrap();
        let fake_tc = dir.path().join("fake-tc");
        let rustc_sysroot = fake_tc.join("sysroot");
        std::fs::create_dir_all(&rustc_sysroot).unwrap();

        let bundle_dir = dir.path().join("fast-rmeta-bundle");
        let bundle_bin_dir = bundle_dir.join("bin");
        let bundle_lib_dir = bundle_dir.join("lib");
        let bundle_rustc = bundle_bin_dir.join("rustc");
        std::fs::create_dir_all(&bundle_bin_dir).unwrap();
        std::fs::create_dir_all(&bundle_lib_dir).unwrap();
        std::fs::write(&bundle_rustc, b"#!/bin/sh\n").unwrap();

        let job_dir = dir.path().join("job");
        let ctl_dir = dir.path().join("ctl");
        let args: Vec<String> = Vec::new();
        let env: Vec<(String, String)> = vec![
            ("LD_PRELOAD".to_string(), "/untrusted/evil.so".to_string()),
            ("LD_LIBRARY_PATH".to_string(), "/untrusted/lib".to_string()),
            ("RUSTC_LOG".to_string(), "info".to_string()),
        ];

        let extra_ro = [bundle_dir.as_path()];
        let extra_ld = [bundle_lib_dir.as_path()];
        let controlled_preload = "/bundle/lib/libjemalloc.so.2:/bundle/lib/libdet_getrandom.so";

        let spec = BwrapMountSpec {
            bwrap_bin: Path::new("/usr/bin/bwrap"),
            job_dir: &job_dir,
            ctl_dir: &ctl_dir,
            rustc_bin: &bundle_rustc,
            rustc_sysroot: &rustc_sysroot,
            lld_driver_host_exe: None,
            lld_bin_host: None,
            dsymutil_bin_host: None,
            bc_objs_host_dir: None,
            bc_lld_sock_host_path: None,
            lld_boost_sock_host_path: None,
            dtlto_host_dir: None,
            dtlto_read_only: false,
            dtlto_sock_host_path: None,
            mount_emit_dir: true,
            doctest_capture_host_exe: None,
            doctest_capture_host_dir: None,
            cargo_locate_host_exe: None,
            env_vars: &env,
            jobserver_fifo_in_sandbox: None,
            in_sandbox_cwd: "/__shardc__/src",
            in_sandbox_args: &args,
            max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
            real_ws_manifest_root: None,
            canonical_ws_rel_dir: None,
            cpu_slots: 1,
            min_memory_bytes: 0,
            cgroup_cpu: &CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            extra_ro_bind_dirs: &extra_ro,
            extra_ld_library_paths: &extra_ld,
            controlled_ld_preload: Some(controlled_preload),
            emit_dir_override: None,
            tmp_dir_override: None,
        };
        let (cmd, _, _) = build_bwrap_rustc_command(&spec).unwrap();
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let canon_bundle = std::fs::canonicalize(&bundle_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let canon_bundle_bin = std::fs::canonicalize(&bundle_bin_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            argv.windows(3)
                .any(|w| w == ["--ro-bind", canon_bundle.as_str(), canon_bundle.as_str()]),
            "expected --ro-bind for bundle dir in {argv:?}"
        );
        assert!(
            !argv
                .windows(3)
                .any(|w| w == ["--ro-bind", canon_bundle_bin.as_str(), canon_bundle_bin.as_str()]),
            "bundle/bin must be deduplicated under bundle root mount in {argv:?}"
        );

        let expected_ld_lib = format!(
            "{}:{}",
            bundle_lib_dir.display(),
            rustc_sysroot.join("lib").display()
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--setenv", "LD_LIBRARY_PATH", expected_ld_lib.as_str()]),
            "expected LD_LIBRARY_PATH={expected_ld_lib} in {argv:?}"
        );
        assert!(
            !argv
                .windows(3)
                .any(|w| w == ["--setenv", "LD_PRELOAD", "/untrusted/evil.so"]),
            "untrusted LD_PRELOAD from env_vars must be stripped: {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--setenv", "LD_PRELOAD", controlled_preload]),
            "expected controlled LD_PRELOAD in {argv:?}"
        );
        assert!(
            argv.windows(3)
                .any(|w| w == ["--setenv", "RUSTC_LOG", "info"]),
            "unrelated env var should still be forwarded: {argv:?}"
        );

        // Empty controlled_ld_preload must omit --setenv LD_PRELOAD while still stripping env_vars.
        let empty_preload_spec = BwrapMountSpec {
            controlled_ld_preload: Some(""),
            ..spec
        };
        let (empty_cmd, _, _) = build_bwrap_rustc_command(&empty_preload_spec).unwrap();
        let empty_argv: Vec<String> = empty_cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !empty_argv
                .windows(2)
                .any(|w| w == ["--setenv", "LD_PRELOAD"]),
            "empty controlled_ld_preload must not emit --setenv LD_PRELOAD: {empty_argv:?}"
        );

        // Reject `/` in extra_ro_bind_dirs.
        let root_ro = [Path::new("/")];
        let root_spec = BwrapMountSpec {
            extra_ro_bind_dirs: &root_ro,
            ..spec
        };
        assert!(
            build_bwrap_rustc_command(&root_spec).is_err(),
            "extra_ro_bind_dirs must reject '/'"
        );

        // Reject non-directory file in extra_ro_bind_dirs.
        let file_ro = [bundle_rustc.as_path()];
        let file_spec = BwrapMountSpec {
            extra_ro_bind_dirs: &file_ro,
            ..spec
        };
        assert!(
            build_bwrap_rustc_command(&file_spec).is_err(),
            "extra_ro_bind_dirs must reject non-directory paths"
        );
    }
}
