use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::worker::bitcode::BitcodeCodeGenSpec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSandboxMode {
    None,
    LinuxNs {
        bwrap_bin: PathBuf,
        max_job_fsize_bytes: u64,
        helper_exe: Option<PathBuf>,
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
    pub bc_objs_host_dir: Option<&'a Path>,
    pub bc_lld_sock_host_path: Option<&'a Path>,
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
    use std::process::Stdio;
    use std::time::Duration;

    use anyhow::Context;

    use crate::proto::CANONICAL_PREFIX;
    use crate::worker::bitcode::{
        BitcodeCodeGenSpec, INTERNAL_BITCODE_COMPILE_SUBCOMMAND, MAX_BITCODE_INPUT_BYTES,
        MAX_BITCODE_OBJECT_BYTES,
    };
    use crate::worker::safe_fs;

    use super::BwrapMountSpec;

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
            if let Some(abort) = self.stderr_abort.take() {
                abort.abort();
            }
        }
    }

    pub async fn run_bwrap_bitcode_compile(
        bwrap_bin: &Path,
        helper_exe: &Path,
        llvm_lib_path: &Path,
        bc_bytes: &[u8],
        spec: &BitcodeCodeGenSpec,
        max_job_fsize_bytes: u64,
        timeout: Duration,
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
                    .prefix("many-rusts-bc-")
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
            OsString::from("many-rusts"),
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

        let helper_in_sandbox = format!("{CANONICAL_PREFIX}/bin/many-rusts");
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

        let mut cmd = tokio::process::Command::new(bwrap_bin);
        cmd.args(&args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        apply_rlimit_fsize(&mut cmd, max_job_fsize_bytes);

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn bwrap bitcode helper via {}",
                bwrap_bin.display()
            )
        })?;
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 0);
        let mut kill_guard = ProcessGroupKillGuard {
            pgid,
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
            anyhow::bail!(
                "bwrap bitcode helper failed ({detail}): {}",
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }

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
                crate::elf::is_elf_bytes(&obj_bytes),
                "bwrap bitcode helper output.o is empty or not a valid ELF object ({} bytes)",
                obj_bytes.len()
            );
            Ok(obj_bytes)
        })
        .await
        .context("bwrap bitcode output read task panicked")?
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
        apply_rlimit_fsize(&mut cmd, spec.max_job_fsize_bytes);

        Ok(cmd)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use crate::worker::bitcode::BitcodeCodeGenSpec;

    use super::BwrapMountSpec;

    pub fn probe_bwrap_sandbox(_bwrap_path: Option<&Path>) -> anyhow::Result<PathBuf> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }

    pub fn build_bwrap_rustc_command(
        _spec: &BwrapMountSpec<'_>,
    ) -> anyhow::Result<tokio::process::Command> {
        anyhow::bail!("linux-ns bwrap worker sandbox is only supported on Linux")
    }

    pub async fn run_bwrap_bitcode_compile(
        _bwrap_bin: &Path,
        _helper_exe: &Path,
        _llvm_lib_path: &Path,
        _bc_bytes: &[u8],
        _spec: &BitcodeCodeGenSpec,
        _max_job_fsize_bytes: u64,
        _timeout: Duration,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("linux-ns bwrap bitcode compile is only supported on Linux")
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

/// Runs `many-rusts __internal-bitcode-compile` inside a fresh `bwrap --unshare-all` sandbox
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
    imp::run_bwrap_bitcode_compile(
        bwrap_bin,
        helper_exe,
        llvm_lib_path,
        bc_bytes,
        spec,
        max_job_fsize_bytes,
        timeout,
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

        // (a) Valid ELF output + RO /__many_rusts__/in/{input.bc,spec.json}
        let ok_helper = write_helper(
            "helper_ok.sh",
            r#"#!/bin/sh
PATH=/usr/bin:/bin
set -u
if [ "${1:-}" != "__internal-bitcode-compile" ]; then
  echo "unexpected subcommand: ${1:-}" >&2
  exit 2
fi
test -f /__many_rusts__/in/input.bc || exit 3
test -f /__many_rusts__/in/spec.json || exit 4
if (printf 'mutated' >> /__many_rusts__/in/input.bc) 2>/dev/null; then
  echo "input.bc was writable!" >&2
  exit 5
fi
if (printf 'mutated' > /__many_rusts__/in/extra) 2>/dev/null; then
  echo "/__many_rusts__/in was writable!" >&2
  exit 6
fi
printf '\177ELFvalid_object_payload' > /__many_rusts__/out/output.o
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
            "#!/bin/sh\nPATH=/usr/bin:/bin\nln -s /etc/passwd /__many_rusts__/out/output.o\nexit 0\n",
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
            "#!/bin/sh\nPATH=/usr/bin:/bin\nprintf 'NOT_AN_ELF' > /__many_rusts__/out/output.o\nexit 0\n",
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
}
