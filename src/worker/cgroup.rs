use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use crate::config::{
    CGROUP_CPU_MODE_OFF, CGROUP_CPU_MODE_REQUIRED, normalize_and_validate_cgroup_cpu_mode,
};

pub const CGROUP_CPU_PERIOD_USEC: u64 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupCpuController {
    Disabled,
    #[cfg(target_os = "linux")]
    Direct {
        jobs_dir: PathBuf,
    },
    #[cfg(target_os = "linux")]
    SystemdUserScope {
        systemd_run_bin: PathBuf,
        systemctl_bin: Option<PathBuf>,
    },
}

/// RAII guard for a per-job Linux cgroup v2 CPU quota (`Direct` cgroup dir or `SystemdScope`).
/// On Linux (`#[cfg(target_os = "linux")]`):
/// - `Direct`: holds the directory path and `procs_fd` (`O_WRONLY | O_CLOEXEC`). Must outlive
///   `Command::spawn()` so `pre_exec` can write `"0\n"` to `procs_fd`. `Drop` closes `procs_fd`,
///   best-effort writes `1\n` to `cgroup.kill`, tries immediate `rmdir`, and on `EBUSY` offloads the
///   `20 × 5ms` retry loop to `tokio::runtime::Handle::try_current().spawn_blocking(...)`.
/// - `SystemdScope`: holds the `--unit=<unit_name>` and optional `systemctl` binary path for live
///   `systemctl --user --runtime set-property` updates (`--collect` handles unit teardown).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum JobCgroupGuard {
    Direct {
        dir: PathBuf,
        procs_fd: Option<std::os::fd::OwnedFd>,
    },
    SystemdScope {
        unit_name: String,
        systemctl_bin: Option<PathBuf>,
    },
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct JobCgroupGuard;

#[cfg(not(target_os = "linux"))]
impl JobCgroupGuard {
    pub async fn update_cpu_slots(&self, _new_cpu_slots: u32) -> anyhow::Result<bool> {
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::OsStr;
    use std::io::ErrorKind;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use anyhow::Context as _;

    use super::{CgroupCpuController, JobCgroupGuard};

    static NEXT_CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);
    static PROBE_DIRECT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    const SYSTEMD_PRESERVED_ENV_VARS: &[&str] = &[
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "HOME",
        "USER",
        "PATH",
    ];

    impl Drop for JobCgroupGuard {
        fn drop(&mut self) {
            match self {
                Self::Direct { dir, procs_fd } => {
                    drop(procs_fd.take());
                    if dir.as_os_str().is_empty() {
                        return;
                    }
                    let _ = std::fs::write(dir.join("cgroup.kill"), b"1\n");
                    match std::fs::remove_dir(&*dir) {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                            let dir = std::mem::take(dir);
                            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                                handle.spawn_blocking(move || cleanup_cgroup_dir_retry(&dir));
                            } else {
                                cleanup_cgroup_dir_retry(&dir);
                            }
                        }
                        Err(_) => {}
                    }
                }
                Self::SystemdScope { .. } => {}
            }
        }
    }

    impl JobCgroupGuard {
        /// Updates this running job's cgroup CPU ceiling to `new_cpu_slots` (`>= 1`).
        /// - `Direct`: writes `CgroupCpuController::format_cpu_max(new_cpu_slots)` to `<dir>/cpu.max` -> `Ok(true)`.
        /// - `SystemdScope`: runs `systemctl --user --runtime set-property <unit_name> CPUQuota=<k*100>%`
        ///   with `.env_clear()` + minimal D-Bus host env vars, null stdio, `.kill_on_drop(true)`, and
        ///   a 2s timeout -> `Ok(true)` on exit 0, `Ok(false)` if `systemctl_bin` is `None`, timed out,
        ///   or unit exited.
        pub async fn update_cpu_slots(&self, new_cpu_slots: u32) -> anyhow::Result<bool> {
            match self {
                Self::Direct { dir, .. } => {
                    let cpu_max_path = dir.join("cpu.max");
                    std::fs::write(
                        &cpu_max_path,
                        CgroupCpuController::format_cpu_max(new_cpu_slots),
                    )
                    .with_context(|| format!("failed writing {}", cpu_max_path.display()))?;
                    Ok(true)
                }
                Self::SystemdScope {
                    unit_name,
                    systemctl_bin,
                } => {
                    let Some(systemctl_bin) = systemctl_bin else {
                        return Ok(false);
                    };
                    let mut cmd = tokio::process::Command::new(systemctl_bin);
                    cmd.arg("--user")
                        .arg("--runtime")
                        .arg("set-property")
                        .arg(unit_name)
                        .arg(CgroupCpuController::format_systemd_cpu_quota(new_cpu_slots))
                        .env_clear()
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    for key in SYSTEMD_PRESERVED_ENV_VARS {
                        if let Some(val) = std::env::var_os(key) {
                            cmd.env(key, val);
                        }
                    }
                    let mut child = cmd.spawn().with_context(|| {
                        format!(
                            "failed spawning systemctl set-property for {unit_name} via {}",
                            systemctl_bin.display()
                        )
                    })?;
                    match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                        Ok(Ok(status)) => Ok(status.success()),
                        Ok(Err(e)) => Err(e).with_context(|| {
                            format!("failed waiting on systemctl set-property for {unit_name}")
                        }),
                        Err(_) => {
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            Ok(false)
                        }
                    }
                }
            }
        }
    }

    fn cleanup_cgroup_dir_retry(dir: &Path) {
        for attempt in 0..20 {
            match std::fs::remove_dir(dir) {
                Ok(()) => return,
                Err(e) if e.kind() == ErrorKind::NotFound => return,
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && attempt < 19 => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
    }

    fn cgroup_file_has_token(path: &Path, token: &str) -> bool {
        std::fs::read_to_string(path)
            .map(|contents| contents.split_whitespace().any(|t| t == token))
            .unwrap_or(false)
    }

    fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
        let path_env = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_env) {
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

    fn resolve_self_cgroup_dir() -> anyhow::Result<PathBuf> {
        let cgroup_proc = std::fs::read_to_string("/proc/self/cgroup")
            .context("failed reading /proc/self/cgroup")?;
        let rel = cgroup_proc
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(str::trim)
            .ok_or_else(|| anyhow::anyhow!("no cgroup v2 '0::' entry in /proc/self/cgroup"))?;
        anyhow::ensure!(
            !rel.is_empty() && rel != "/",
            "refusing to mutate root cgroup v2 path {rel:?} without explicit --cgroup-root"
        );
        Ok(Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
    }

    pub(super) fn probe_direct(explicit_root: Option<&Path>) -> anyhow::Result<PathBuf> {
        let _probe_guard = PROBE_DIRECT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        anyhow::ensure!(
            Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            "cgroup v2 unified hierarchy not found at /sys/fs/cgroup/cgroup.controllers"
        );

        let root = match explicit_root {
            Some(path) => {
                anyhow::ensure!(
                    !path.as_os_str().is_empty(),
                    "explicit cgroup root must not be empty"
                );
                path.to_path_buf()
            }
            None => resolve_self_cgroup_dir()?,
        };

        let jobs_dir = if explicit_root.is_none()
            && root.file_name() == Some(OsStr::new("worker"))
            && let Some(parent) = root.parent()
            && cgroup_file_has_token(&parent.join("jobs/cgroup.subtree_control"), "cpu")
        {
            parent.join("jobs")
        } else {
            let controllers_path = root.join("cgroup.controllers");
            let controllers = std::fs::read_to_string(&controllers_path).with_context(|| {
                format!("failed reading {}", controllers_path.display())
            })?;
            anyhow::ensure!(
                controllers.split_whitespace().any(|t| t == "cpu"),
                "cgroup v2 'cpu' controller not available in {}",
                controllers_path.display()
            );

            let subtree_path = root.join("cgroup.subtree_control");
            if !cgroup_file_has_token(&subtree_path, "cpu") {
                let procs_path = root.join("cgroup.procs");
                let procs_raw = std::fs::read_to_string(&procs_path).with_context(|| {
                    format!("failed reading {}", procs_path.display())
                })?;
                let pids: Vec<&str> = procs_raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();

                if !pids.is_empty() {
                    if explicit_root.is_some() {
                        anyhow::bail!(
                            "cannot enable +cpu on {} because {} is non-empty (refusing to relocate processes out of explicit --cgroup-root)",
                            root.display(),
                            procs_path.display()
                        );
                    }
                    let self_pid = std::process::id();
                    let all_self = pids.iter().all(|p| p.parse::<u32>() == Ok(self_pid));
                    anyhow::ensure!(
                        all_self,
                        "cannot enable +cpu on {} because {} contains non-self PID(s)",
                        root.display(),
                        procs_path.display()
                    );

                    let worker_dir = root.join("worker");
                    let created_worker = match std::fs::create_dir(&worker_dir) {
                        Ok(()) => true,
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed creating worker leaf cgroup {}",
                                    worker_dir.display()
                                )
                            });
                        }
                    };
                    if let Err(e) =
                        std::fs::write(worker_dir.join("cgroup.procs"), format!("{self_pid}\n"))
                    {
                        if created_worker {
                            let _ = std::fs::remove_dir(&worker_dir);
                        }
                        return Err(e).with_context(|| {
                            format!(
                                "failed moving worker PID {self_pid} to {}",
                                worker_dir.display()
                            )
                        });
                    }
                    if let Err(e) = std::fs::write(&subtree_path, "+cpu\n") {
                        let _ = std::fs::write(&procs_path, format!("{self_pid}\n"));
                        if created_worker {
                            let _ = std::fs::remove_dir(&worker_dir);
                        }
                        return Err(e).with_context(|| {
                            format!("failed enabling +cpu in {}", subtree_path.display())
                        });
                    }
                } else {
                    std::fs::write(&subtree_path, "+cpu\n").with_context(|| {
                        format!("failed enabling +cpu in {}", subtree_path.display())
                    })?;
                }
            }

            let jobs_dir = root.join("jobs");
            std::fs::create_dir_all(&jobs_dir).with_context(|| {
                format!("failed creating jobs cgroup dir {}", jobs_dir.display())
            })?;
            let jobs_subtree = jobs_dir.join("cgroup.subtree_control");
            if !cgroup_file_has_token(&jobs_subtree, "cpu") {
                std::fs::write(&jobs_subtree, "+cpu\n").with_context(|| {
                    format!("failed enabling +cpu in {}", jobs_subtree.display())
                })?;
            }
            jobs_dir
        };

        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_dir = jobs_dir.join(format!(".probe-{}-{seq}", std::process::id()));
        std::fs::create_dir(&probe_dir).with_context(|| {
            format!("failed creating probe cgroup {}", probe_dir.display())
        })?;
        let probe_res = (|| -> anyhow::Result<()> {
            let cpu_max_path = probe_dir.join("cpu.max");
            std::fs::write(&cpu_max_path, CgroupCpuController::format_cpu_max(1)).with_context(
                || format!("failed writing {}", cpu_max_path.display()),
            )?;
            let readback = std::fs::read_to_string(&cpu_max_path)
                .with_context(|| format!("failed reading {}", cpu_max_path.display()))?;
            anyhow::ensure!(
                readback.trim_start().starts_with("100000 100000"),
                "unexpected cpu.max readback from {}: {:?}",
                cpu_max_path.display(),
                readback.trim()
            );
            Ok(())
        })();
        let _ = std::fs::remove_dir(&probe_dir);
        probe_res?;

        Ok(jobs_dir)
    }

    pub(super) fn probe_systemd_user_scope() -> anyhow::Result<(PathBuf, Option<PathBuf>)> {
        let systemd_run_bin = find_executable_in_path(Path::new("systemd-run"))
            .ok_or_else(|| anyhow::anyhow!("failed to locate 'systemd-run' on PATH"))?;
        let true_bin = if Path::new("/usr/bin/true").exists() {
            "/usr/bin/true"
        } else {
            "/bin/true"
        };

        let mut cmd = std::process::Command::new(&systemd_run_bin);
        cmd.args([
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            "-p",
            "CPUQuota=100%",
            "--",
            true_bin,
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        for key in SYSTEMD_PRESERVED_ENV_VARS {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed spawning systemd-run probe via {}",
                systemd_run_bin.display()
            )
        })?;

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        anyhow::bail!("systemd-run --user --scope probe timed out after 5s");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e).context("failed polling systemd-run probe child");
                }
            }
        };

        anyhow::ensure!(
            status.success(),
            "systemd-run --user --scope probe failed ({status})"
        );

        let systemctl_bin = find_executable_in_path(Path::new("systemctl")).filter(|bin| {
            let mut sc = std::process::Command::new(bin);
            sc.arg("--version")
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for key in SYSTEMD_PRESERVED_ENV_VARS {
                if let Some(val) = std::env::var_os(key) {
                    sc.env(key, val);
                }
            }
            let Ok(mut child) = sc.spawn() else {
                return false;
            };
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => return st.success(),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return false;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                }
            }
        });

        Ok((systemd_run_bin, systemctl_bin))
    }

    pub(super) fn wrap_direct(
        jobs_dir: &Path,
        cpu_slots: u32,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let job_dir = jobs_dir.join(format!("job-{}-{seq}", std::process::id()));
        std::fs::create_dir(&job_dir)
            .with_context(|| format!("failed creating job cgroup {}", job_dir.display()))?;

        let setup_res = (|| -> anyhow::Result<OwnedFd> {
            let cpu_max_path = job_dir.join("cpu.max");
            std::fs::write(&cpu_max_path, CgroupCpuController::format_cpu_max(cpu_slots))
                .with_context(|| format!("failed writing {}", cpu_max_path.display()))?;
            let procs_path = job_dir.join("cgroup.procs");
            let file = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(&procs_path)
                .with_context(|| format!("failed opening {}", procs_path.display()))?;
            Ok(OwnedFd::from(file))
        })();

        let procs_fd = match setup_res {
            Ok(fd) => fd,
            Err(e) => {
                let _ = std::fs::remove_dir(&job_dir);
                return Err(e);
            }
        };

        let raw_fd = procs_fd.as_raw_fd();
        let mut cmd = tokio::process::Command::new(bwrap_bin);
        cmd.args(bwrap_args).env_clear();
        unsafe {
            cmd.pre_exec(move || {
                let buf = b"0\n";
                let mut written = 0usize;
                while written < buf.len() {
                    let ret = libc::write(
                        raw_fd,
                        buf[written..].as_ptr().cast(),
                        buf.len() - written,
                    );
                    if ret > 0 {
                        written += ret as usize;
                    } else if ret == 0 {
                        return Err(std::io::Error::from_raw_os_error(libc::EIO));
                    } else {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(err);
                    }
                }
                Ok(())
            });
        }

        let guard = JobCgroupGuard::Direct {
            dir: job_dir,
            procs_fd: Some(procs_fd),
        };
        Ok((cmd, Some(guard)))
    }

    pub(super) fn wrap_systemd_user_scope(
        systemd_run_bin: &Path,
        systemctl_bin: Option<&Path>,
        cpu_slots: u32,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> (tokio::process::Command, Option<JobCgroupGuard>) {
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let unit_name = format!("shardc-job-{}-{seq}.scope", std::process::id());
        let mut cmd = tokio::process::Command::new(systemd_run_bin);
        cmd.arg("--user")
            .arg("--scope")
            .arg("--quiet")
            .arg("--collect")
            .arg(format!("--unit={unit_name}"))
            .arg("-p")
            .arg(CgroupCpuController::format_systemd_cpu_quota(cpu_slots))
            .arg("--")
            .arg(bwrap_bin)
            .args(bwrap_args)
            .env_clear();
        for key in SYSTEMD_PRESERVED_ENV_VARS {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        (
            cmd,
            Some(JobCgroupGuard::SystemdScope {
                unit_name,
                systemctl_bin: systemctl_bin.map(Path::to_path_buf),
            }),
        )
    }
}

impl CgroupCpuController {
    /// Probes cgroup v2 availability according to `mode` (`"auto" | "required" | "off"`).
    /// - `"off"` -> `Ok(Disabled)`.
    /// - If `explicit_root.is_some()` and Direct probe fails -> returns `Err` (even in `"auto"`,
    ///   so an explicit `--cgroup-root` is never silently ignored).
    /// - Otherwise on Linux: tries `Direct`, then `SystemdUserScope`. If neither works: `Err`
    ///   when `mode == "required"`, `tracing::warn!` + `Ok(Disabled)` when `mode == "auto"`.
    pub fn probe(mode: &str, explicit_root: Option<&Path>) -> anyhow::Result<Self> {
        let normalized = normalize_and_validate_cgroup_cpu_mode(mode)?;
        if normalized == CGROUP_CPU_MODE_OFF {
            return Ok(Self::Disabled);
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(root) = explicit_root {
                let jobs_dir = linux_impl::probe_direct(Some(root))?;
                return Ok(Self::Direct { jobs_dir });
            }

            match linux_impl::probe_direct(None) {
                Ok(jobs_dir) => Ok(Self::Direct { jobs_dir }),
                Err(direct_err) => match linux_impl::probe_systemd_user_scope() {
                    Ok((systemd_run_bin, systemctl_bin)) => Ok(Self::SystemdUserScope {
                        systemd_run_bin,
                        systemctl_bin,
                    }),
                    Err(systemd_err) => {
                        if normalized == CGROUP_CPU_MODE_REQUIRED {
                            anyhow::bail!(
                                "cgroup v2 CPU controller unavailable in required mode \
                                 (direct probe: {direct_err:#}; systemd-user-scope probe: {systemd_err:#})"
                            );
                        }
                        tracing::warn!(
                            direct_error = %format!("{direct_err:#}"),
                            systemd_error = %format!("{systemd_err:#}"),
                            "cgroup v2 CPU controller unavailable; continuing without kernel CPU quota enforcement"
                        );
                        Ok(Self::Disabled)
                    }
                },
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            if explicit_root.is_some() || normalized == CGROUP_CPU_MODE_REQUIRED {
                anyhow::bail!("Linux cgroup v2 CPU controller is only supported on Linux");
            }
            tracing::warn!(
                "cgroup v2 CPU controller is only supported on Linux; continuing without kernel CPU quota enforcement"
            );
            Ok(Self::Disabled)
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            #[cfg(target_os = "linux")]
            Self::Direct { .. } => "direct-cgroupv2",
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope { .. } => "systemd-user-scope",
        }
    }

    /// Formats `cpu.max` with trailing newline:
    /// `format!("{} {}\n", u64::from(cpu_slots.max(1)) * CGROUP_CPU_PERIOD_USEC, CGROUP_CPU_PERIOD_USEC)`
    pub fn format_cpu_max(cpu_slots: u32) -> String {
        format!(
            "{} {}\n",
            u64::from(cpu_slots.max(1)) * CGROUP_CPU_PERIOD_USEC,
            CGROUP_CPU_PERIOD_USEC
        )
    }

    /// Formats `CPUQuota=` property value: `format!("CPUQuota={}%", u64::from(cpu_slots.max(1)) * 100)`
    pub fn format_systemd_cpu_quota(cpu_slots: u32) -> String {
        format!("CPUQuota={}%", u64::from(cpu_slots.max(1)) * 100)
    }

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and CPU quota enforcement for `cpu_slots`.
    pub fn wrap_bwrap_command(
        &self,
        cpu_slots: u32,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        match self {
            Self::Disabled => {
                #[cfg(not(target_os = "linux"))]
                let _ = cpu_slots;
                let mut cmd = tokio::process::Command::new(bwrap_bin);
                cmd.args(bwrap_args).env_clear();
                Ok((cmd, None))
            }
            #[cfg(target_os = "linux")]
            Self::Direct { jobs_dir } => {
                linux_impl::wrap_direct(jobs_dir, cpu_slots, bwrap_bin, bwrap_args)
            }
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope {
                systemd_run_bin,
                systemctl_bin,
            } => Ok(linux_impl::wrap_systemd_user_scope(
                systemd_run_bin,
                systemctl_bin.as_deref(),
                cpu_slots,
                bwrap_bin,
                bwrap_args,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_cpu_max_and_systemd_quota_values() {
        assert_eq!(CgroupCpuController::format_cpu_max(0), "100000 100000\n");
        assert_eq!(CgroupCpuController::format_cpu_max(1), "100000 100000\n");
        assert_eq!(CgroupCpuController::format_cpu_max(2), "200000 100000\n");
        assert_eq!(CgroupCpuController::format_cpu_max(16), "1600000 100000\n");

        assert_eq!(
            CgroupCpuController::format_systemd_cpu_quota(0),
            "CPUQuota=100%"
        );
        assert_eq!(
            CgroupCpuController::format_systemd_cpu_quota(1),
            "CPUQuota=100%"
        );
        assert_eq!(
            CgroupCpuController::format_systemd_cpu_quota(2),
            "CPUQuota=200%"
        );
        assert_eq!(
            CgroupCpuController::format_systemd_cpu_quota(16),
            "CPUQuota=1600%"
        );
    }

    #[test]
    fn probe_off_returns_disabled_and_explicit_bad_root_errors() {
        assert_eq!(
            CgroupCpuController::probe("off", None).unwrap(),
            CgroupCpuController::Disabled
        );
        assert_eq!(
            CgroupCpuController::probe("OFF", Some(Path::new("/nonexistent/shardc-cgroup-root")))
                .unwrap(),
            CgroupCpuController::Disabled
        );
        assert!(
            CgroupCpuController::probe("auto", Some(Path::new("/nonexistent/shardc-cgroup-root")))
                .is_err()
        );
        assert!(
            CgroupCpuController::probe(
                "required",
                Some(Path::new("/nonexistent/shardc-cgroup-root"))
            )
            .is_err()
        );
        assert!(CgroupCpuController::probe("invalid-mode", None).is_err());
    }

    #[cfg(target_os = "linux")]
    fn parse_shell_times_duration(line: &str) -> f64 {
        line.split_whitespace()
            .map(|tok| {
                let (mins_str, rest) = tok
                    .split_once('m')
                    .unwrap_or_else(|| panic!("unexpected times token {tok:?} in line {line:?}"));
                let secs_str = rest
                    .strip_suffix('s')
                    .unwrap_or_else(|| panic!("unexpected times token {tok:?} in line {line:?}"));
                let mins: f64 = mins_str.parse().unwrap();
                let secs: f64 = secs_str.parse().unwrap();
                mins * 60.0 + secs
            })
            .sum()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_throttles_multithreaded_cpu_burn_in_bwrap() {
        let controller = CgroupCpuController::probe("required", None)
            .expect("CgroupCpuController::probe(required, None) must succeed on Linux cgroup v2 host");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");
        eprintln!(
            "cgroup_v2_throttles_multithreaded_cpu_burn_in_bwrap backend={}",
            controller.backend_name()
        );

        let bwrap_args: Vec<std::ffi::OsString> = vec![
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--",
            "/bin/sh",
            "-c",
            "pids=\"\"; for i in 1 2 3 4; do ( while :; do :; done ) & pids=\"$pids $!\"; done; sleep 1.5; kill $pids 2>/dev/null || true; wait; times",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();

        let measure_cpu = |slots: u32| {
            let controller = &controller;
            let bwrap_bin = &bwrap_bin;
            let bwrap_args = &bwrap_args;
            async move {
                let (mut cmd, _guard) = controller
                    .wrap_bwrap_command(slots, bwrap_bin, bwrap_args)
                    .expect("wrap_bwrap_command");
                let out = cmd.output().await.expect("run bwrap cpu burn");
                assert!(
                    out.status.success(),
                    "bwrap cpu burn failed (slots={slots}): {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let stdout = String::from_utf8_lossy(&out.stdout);
                let line2 = stdout
                    .lines()
                    .nth(1)
                    .unwrap_or_else(|| panic!("missing line 2 in `times` output: {stdout:?}"));
                let cpu_secs = parse_shell_times_duration(line2);
                eprintln!(
                    "cpu_slots={slots} times_line2={line2:?} total_cpu_secs={cpu_secs:.3}"
                );
                cpu_secs
            }
        };

        let cpu_1 = measure_cpu(1).await;
        assert!(
            (0.5..=1.9).contains(&cpu_1),
            "expected cpu_slots=1 total CPU time in [0.5, 1.9]s, got {cpu_1:.3}s"
        );

        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        if host_cpus >= 2 {
            let cpu_2 = measure_cpu(2).await;
            assert!(
                cpu_2 >= 1.5 * cpu_1 && cpu_2 <= 3.8,
                "expected cpu_slots=2 total CPU time in [1.5 * {cpu_1:.3} = {:.3}, 3.8], got {cpu_2:.3}s",
                1.5 * cpu_1
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_update_cpu_slots_shrinks_running_cgroup() {
        use std::collections::BTreeSet;
        use std::process::Stdio;
        use std::time::Duration;

        let controller = CgroupCpuController::probe("required", None)
            .expect("CgroupCpuController::probe(required, None) must succeed on Linux cgroup v2 host");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");

        let user_control_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".config/systemd/user.control"));
        let snapshot_dir = |dir_opt: &Option<PathBuf>| -> BTreeSet<String> {
            let Some(dir) = dir_opt.as_ref() else {
                return BTreeSet::new();
            };
            std::fs::read_dir(dir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        };
        let before_control_entries = snapshot_dir(&user_control_dir);

        let bwrap_args: Vec<std::ffi::OsString> = vec![
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--",
            "/bin/sh",
            "-c",
            "sleep 5",
        ]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect();

        let (mut cmd, guard_opt) = controller
            .wrap_bwrap_command(4, &bwrap_bin, &bwrap_args)
            .expect("wrap_bwrap_command");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let guard = guard_opt.expect("expected JobCgroupGuard on Linux cgroup backend");
        let mut child = cmd.spawn().expect("spawn bwrap child");

        // Wait briefly for systemd scope registration if using SystemdUserScope.
        let mut updated = false;
        for _ in 0..20 {
            match guard.update_cpu_slots(2).await {
                Ok(true) => {
                    updated = true;
                    break;
                }
                Ok(false) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(e) => panic!("update_cpu_slots failed: {e:#}"),
            }
        }
        assert!(updated, "update_cpu_slots(2) must succeed on running job");

        match &guard {
            JobCgroupGuard::Direct { dir, .. } => {
                let cpu_max = std::fs::read_to_string(dir.join("cpu.max"))
                    .expect("read cpu.max after live shrink");
                assert!(
                    cpu_max.trim_start().starts_with("200000 100000"),
                    "expected cpu.max '200000 100000', got {:?}",
                    cpu_max.trim()
                );
            }
            JobCgroupGuard::SystemdScope {
                unit_name,
                systemctl_bin,
            } => {
                let systemctl = systemctl_bin
                    .as_ref()
                    .expect("systemctl_bin must be present for SystemdScope live shrink");
                let mut show = tokio::process::Command::new(systemctl);
                show.args([
                    "--user",
                    "show",
                    unit_name,
                    "-p",
                    "CPUQuotaPerSecUSec",
                    "--value",
                ])
                .env_clear();
                for key in [
                    "XDG_RUNTIME_DIR",
                    "DBUS_SESSION_BUS_ADDRESS",
                    "HOME",
                    "USER",
                    "PATH",
                ] {
                    if let Some(val) = std::env::var_os(key) {
                        show.env(key, val);
                    }
                }
                let out = show.output().await.expect("systemctl show");
                assert!(
                    out.status.success(),
                    "systemctl show failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
                assert_eq!(val, "2s", "expected CPUQuotaPerSecUSec=2s for 200%, got {val:?}");
            }
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        drop(guard);

        let after_control_entries = snapshot_dir(&user_control_dir);
        assert_eq!(
            after_control_entries, before_control_entries,
            "systemctl --runtime must not leak persistent files in ~/.config/systemd/user.control/"
        );
    }
}
