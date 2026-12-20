use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use crate::config::{
    CGROUP_CPU_MODE_OFF, CGROUP_CPU_MODE_REQUIRED, normalize_and_validate_cgroup_cpu_mode,
};

pub const CGROUP_CPU_PERIOD_USEC: u64 = 100_000;
const CGROUP_PAGE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupJobLimits {
    /// Per-job memory ceiling in bytes (`0` = no per-job `memory.max`).
    pub memory_max_bytes: u64,
    /// Per-job PID/thread ceiling (`0` = no per-job `pids.max`).
    pub pids_max: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupResourcePolicy {
    pub job_memory_base_bytes: u64,
    pub job_memory_per_slot_bytes: u64,
    pub max_job_memory_bytes: u64,
    pub bitcode_job_memory_bytes: u64,
    pub dtlto_job_memory_bytes: u64,
    /// Parent `<root>/jobs/memory.max` fraction in basis points (`0` = disabled, `1000..=9500` = `10%..=95%`).
    pub jobs_memory_max_bps: u16,
    pub job_pids_base: u32,
    pub job_pids_per_slot: u32,
    pub max_job_pids: u32,
    pub bitcode_job_pids: u32,
}

impl Default for CgroupResourcePolicy {
    fn default() -> Self {
        Self {
            job_memory_base_bytes: crate::config::DEFAULT_JOB_MEMORY_BASE_BYTES,
            job_memory_per_slot_bytes: crate::config::DEFAULT_JOB_MEMORY_PER_SLOT_BYTES,
            max_job_memory_bytes: crate::config::DEFAULT_MAX_JOB_MEMORY_BYTES,
            bitcode_job_memory_bytes: crate::config::DEFAULT_BITCODE_JOB_MEMORY_BYTES,
            dtlto_job_memory_bytes: crate::config::DEFAULT_DTLTO_JOB_MEMORY_BYTES,
            jobs_memory_max_bps: 8500,
            job_pids_base: crate::config::DEFAULT_JOB_PIDS_BASE,
            job_pids_per_slot: crate::config::DEFAULT_JOB_PIDS_PER_SLOT,
            max_job_pids: crate::config::DEFAULT_MAX_JOB_PIDS,
            bitcode_job_pids: crate::config::DEFAULT_BITCODE_JOB_PIDS,
        }
    }
}

fn align_memory_limit_down(limit_bytes: u64, ceiling_bytes: u64) -> u64 {
    let capped = limit_bytes.min(ceiling_bytes);
    if capped == 0 {
        return 0;
    }
    let aligned = capped & !(CGROUP_PAGE_BYTES - 1);
    let min_floor = crate::config::MIN_JOB_MEMORY_BYTES.min(capped);
    let floor_aligned = (min_floor & !(CGROUP_PAGE_BYTES - 1)).max(CGROUP_PAGE_BYTES.min(capped));
    aligned.max(floor_aligned).min(capped)
}

impl CgroupResourcePolicy {
    pub fn from_worker_config(cfg: &crate::config::WorkerConfig) -> Self {
        let jobs_memory_max_bps = if !cfg.jobs_memory_max_fraction.is_finite()
            || cfg.jobs_memory_max_fraction <= 0.0
        {
            0
        } else {
            let clamped = cfg.jobs_memory_max_fraction.clamp(
                crate::config::MIN_JOBS_MEMORY_MAX_FRACTION,
                crate::config::MAX_JOBS_MEMORY_MAX_FRACTION,
            );
            (clamped * 10_000.0).round() as u16
        };
        Self {
            job_memory_base_bytes: cfg.job_memory_base_bytes,
            job_memory_per_slot_bytes: cfg.job_memory_per_slot_bytes,
            max_job_memory_bytes: cfg.max_job_memory_bytes,
            bitcode_job_memory_bytes: cfg.bitcode_job_memory_bytes,
            dtlto_job_memory_bytes: cfg.dtlto_job_memory_bytes,
            jobs_memory_max_bps,
            job_pids_base: cfg.job_pids_base,
            job_pids_per_slot: cfg.job_pids_per_slot,
            max_job_pids: cfg.max_job_pids,
            bitcode_job_pids: cfg.bitcode_job_pids,
        }
    }

    pub fn has_per_job_memory_limits(&self) -> bool {
        self.max_job_memory_bytes > 0
            || self.bitcode_job_memory_bytes > 0
            || self.dtlto_job_memory_bytes > 0
    }

    pub fn wants_memory_controller(&self) -> bool {
        self.has_per_job_memory_limits() || self.jobs_memory_max_bps > 0
    }

    pub fn wants_pids_controller(&self) -> bool {
        self.max_job_pids > 0 || self.bitcode_job_pids > 0
    }

    pub fn compute_rustc_limits(
        &self,
        cpu_slots: u32,
        jobs_memory_max_bytes: Option<u64>,
    ) -> CgroupJobLimits {
        self.compute_rustc_limits_with_floor(cpu_slots, jobs_memory_max_bytes, 0)
    }

    pub fn compute_rustc_limits_with_floor(
        &self,
        cpu_slots: u32,
        jobs_memory_max_bytes: Option<u64>,
        min_memory_bytes: u64,
    ) -> CgroupJobLimits {
        let slots = cpu_slots.max(1);
        let memory_max_bytes = if self.max_job_memory_bytes == 0 {
            0
        } else {
            let raw = self
                .job_memory_base_bytes
                .saturating_add(u64::from(slots).saturating_mul(self.job_memory_per_slot_bytes));
            let requested = if raw == 0 {
                self.max_job_memory_bytes
            } else {
                raw.max(min_memory_bytes).min(self.max_job_memory_bytes)
            };
            let ceiling = match jobs_memory_max_bytes {
                Some(p) if p > 0 => p,
                _ => u64::MAX,
            };
            align_memory_limit_down(requested, ceiling)
        };
        let pids_max = if self.max_job_pids == 0 {
            0
        } else {
            let raw = self
                .job_pids_base
                .saturating_add(slots.saturating_mul(self.job_pids_per_slot));
            let base_limit = if raw == 0 {
                self.max_job_pids
            } else {
                raw.min(self.max_job_pids)
            };
            base_limit.max(crate::config::MIN_JOB_PIDS.min(self.max_job_pids))
        };
        CgroupJobLimits {
            memory_max_bytes,
            pids_max,
        }
    }

    /// Effective upper bound on a single Rust job's memory.max on this worker
    /// given an optional parent `jobs/memory.max` cap. Returns `0` if
    /// per-job memory limits are disabled (`max_job_memory_bytes == 0`).
    pub fn effective_max_job_memory_bytes(&self, jobs_memory_max_bytes: Option<u64>) -> u64 {
        if self.max_job_memory_bytes == 0 {
            return 0;
        }
        let ceiling = match jobs_memory_max_bytes {
            Some(p) if p > 0 => p,
            _ => u64::MAX,
        };
        align_memory_limit_down(self.max_job_memory_bytes, ceiling)
    }

    pub fn compute_bitcode_limits(&self, jobs_memory_max_bytes: Option<u64>) -> CgroupJobLimits {
        let memory_max_bytes = if self.bitcode_job_memory_bytes == 0 {
            0
        } else {
            let ceiling = match jobs_memory_max_bytes {
                Some(p) if p > 0 => p,
                _ => u64::MAX,
            };
            align_memory_limit_down(self.bitcode_job_memory_bytes, ceiling)
        };
        let pids_max = self.bitcode_job_pids;
        CgroupJobLimits {
            memory_max_bytes,
            pids_max,
        }
    }

    pub fn compute_dtlto_limits(
        &self,
        jobs_memory_max_bytes: Option<u64>,
        min_memory_bytes: u64,
    ) -> CgroupJobLimits {
        let memory_max_bytes = if self.dtlto_job_memory_bytes == 0 {
            0
        } else {
            let base = self.dtlto_job_memory_bytes.max(min_memory_bytes);
            let requested = if self.max_job_memory_bytes > 0 {
                base.min(self.max_job_memory_bytes)
            } else {
                base
            };
            let ceiling = match jobs_memory_max_bytes {
                Some(p) if p > 0 => p,
                _ => u64::MAX,
            };
            align_memory_limit_down(requested, ceiling)
        };
        let pids_max = self.bitcode_job_pids;
        CgroupJobLimits {
            memory_max_bytes,
            pids_max,
        }
    }
}

/// Computes the parent `<root>/jobs/memory.max` cap from an effective memory ceiling and basis
/// points (`0` => `None`; non-zero is clamped to `1000..=9500`, rounded down to a 4 KiB page
/// boundary, floored at `min(MIN_JOB_MEMORY_BYTES, ceiling_bytes)`, and never exceeds `ceiling_bytes`).
pub fn compute_jobs_memory_max_bytes(ceiling_bytes: u64, bps: u16) -> Option<u64> {
    if bps == 0 || ceiling_bytes == 0 {
        return None;
    }
    let clamped_bps = bps.clamp(1000, 9500);
    let raw = ((u128::from(ceiling_bytes) * u128::from(clamped_bps)) / 10_000) as u64;
    let aligned = raw & !(CGROUP_PAGE_BYTES - 1);
    let min_floor = crate::config::MIN_JOB_MEMORY_BYTES.min(ceiling_bytes);
    let floor_aligned =
        (min_floor & !(CGROUP_PAGE_BYTES - 1)).max(CGROUP_PAGE_BYTES.min(ceiling_bytes));
    Some(aligned.max(floor_aligned).min(ceiling_bytes))
}

fn parse_meminfo_field_bytes(contents: &str, prefix: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix(prefix) else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let val: u64 = parts.next()?.parse().ok()?;
        let unit = parts.next().unwrap_or("kB");
        let mult: u64 = match unit {
            "kB" | "KB" => 1024,
            "mB" | "MB" => 1024 * 1024,
            "gB" | "GB" => 1024 * 1024 * 1024,
            "B" => 1,
            _ => return None,
        };
        return val.checked_mul(mult);
    }
    None
}

/// Parses `MemTotal: <N> <unit>` from `/proc/meminfo` into bytes.
pub fn parse_meminfo_total_bytes(contents: &str) -> Option<u64> {
    parse_meminfo_field_bytes(contents, "MemTotal:")
}

/// Parses `MemAvailable: <N> <unit>` from `/proc/meminfo` into bytes.
pub fn parse_meminfo_available_bytes(contents: &str) -> Option<u64> {
    parse_meminfo_field_bytes(contents, "MemAvailable:")
}

/// Returns `true` if a Linux cgroup v2 `memory.events` payload reports `oom_kill > 0`
/// or `oom_group_kill > 0`.
pub fn parse_memory_events_oom_killed(contents: &str) -> bool {
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val_str) = parts.next() else { continue };
        if matches!(key, "oom_kill" | "oom_group_kill")
            && val_str.parse::<u64>().is_ok_and(|n| n > 0)
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupCpuController {
    Disabled,
    #[cfg(target_os = "linux")]
    Direct {
        jobs_dir: PathBuf,
        policy: CgroupResourcePolicy,
        jobs_memory_max_bytes: Option<u64>,
    },
    #[cfg(target_os = "linux")]
    SystemdUserScope {
        systemd_run_bin: PathBuf,
        systemctl_bin: Option<PathBuf>,
        policy: CgroupResourcePolicy,
        supports_memory_swap_max: bool,
        supports_oom_policy: bool,
    },
}

/// RAII guard for a per-job Linux cgroup v2 resource slice (`Direct` cgroup dir or `SystemdScope`).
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
        policy: CgroupResourcePolicy,
        jobs_memory_max_bytes: Option<u64>,
        applied_memory_max_bytes: std::sync::atomic::AtomicU64,
        applied_pids_max: std::sync::atomic::AtomicU32,
    },
    SystemdScope {
        unit_name: String,
        systemctl_bin: Option<PathBuf>,
        policy: CgroupResourcePolicy,
        applied_memory_max_bytes: std::sync::atomic::AtomicU64,
        applied_pids_max: std::sync::atomic::AtomicU32,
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

    pub fn oom_kill_limit_bytes(&self, _status: std::process::ExitStatus) -> Option<u64> {
        None
    }

    pub fn applied_memory_max_bytes(&self) -> u64 {
        0
    }

    pub fn applied_pids_max(&self) -> u32 {
        0
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::OsStr;
    use std::io::ErrorKind;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use anyhow::Context as _;

    use super::{CgroupCpuController, CgroupJobLimits, CgroupResourcePolicy, JobCgroupGuard};

    static NEXT_CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);
    static PROBE_DIRECT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    const SYSTEMD_PRESERVED_ENV_VARS: &[&str] = &[
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "HOME",
        "USER",
        "PATH",
    ];

    pub(super) struct SystemdUserScopeProbe {
        pub(super) systemd_run_bin: PathBuf,
        pub(super) systemctl_bin: Option<PathBuf>,
        pub(super) supports_memory_swap_max: bool,
        pub(super) supports_oom_policy: bool,
    }

    pub(super) struct DirectWrapConfig<'a> {
        pub(super) jobs_dir: &'a Path,
        pub(super) policy: CgroupResourcePolicy,
        pub(super) jobs_memory_max_bytes: Option<u64>,
    }

    pub(super) struct SystemdWrapConfig<'a> {
        pub(super) systemd_run_bin: &'a Path,
        pub(super) systemctl_bin: Option<&'a Path>,
        pub(super) policy: CgroupResourcePolicy,
        pub(super) supports_memory_swap_max: bool,
        pub(super) supports_oom_policy: bool,
    }

    impl Drop for JobCgroupGuard {
        fn drop(&mut self) {
            match self {
                Self::Direct { dir, procs_fd, .. } => {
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
        pub fn applied_memory_max_bytes(&self) -> u64 {
            match self {
                Self::Direct {
                    applied_memory_max_bytes,
                    ..
                }
                | Self::SystemdScope {
                    applied_memory_max_bytes,
                    ..
                } => applied_memory_max_bytes.load(Ordering::Acquire),
            }
        }

        pub fn applied_pids_max(&self) -> u32 {
            match self {
                Self::Direct {
                    applied_pids_max, ..
                }
                | Self::SystemdScope {
                    applied_pids_max, ..
                } => applied_pids_max.load(Ordering::Acquire),
            }
        }

        /// Updates this running job's cgroup CPU ceiling to `new_cpu_slots` (`>= 1`), and
        /// monotonically raises `memory.max`/`MemoryMax` and `pids.max`/`TasksMax` when
        /// `new_cpu_slots` requires higher limits (never shrinking them, and never tightening an
        /// unlimited `0` cgroup).
        pub async fn update_cpu_slots(&self, new_cpu_slots: u32) -> anyhow::Result<bool> {
            match self {
                Self::Direct {
                    dir,
                    policy,
                    jobs_memory_max_bytes,
                    applied_memory_max_bytes,
                    applied_pids_max,
                    ..
                } => {
                    let target = policy.compute_rustc_limits(new_cpu_slots, *jobs_memory_max_bytes);
                    let applied_mem = applied_memory_max_bytes.load(Ordering::Acquire);
                    let applied_pids = applied_pids_max.load(Ordering::Acquire);
                    let raise_mem = (applied_mem > 0 && target.memory_max_bytes > applied_mem)
                        .then_some(target.memory_max_bytes);
                    let raise_pids = (applied_pids > 0 && target.pids_max > applied_pids)
                        .then_some(target.pids_max);

                    if let Some(mem) = raise_mem {
                        let mem_max_path = dir.join("memory.max");
                        std::fs::write(&mem_max_path, format!("{mem}\n"))
                            .with_context(|| format!("failed writing {}", mem_max_path.display()))?;
                        applied_memory_max_bytes.store(mem, Ordering::Release);
                    }
                    if let Some(pids) = raise_pids {
                        let pids_max_path = dir.join("pids.max");
                        std::fs::write(&pids_max_path, format!("{pids}\n"))
                            .with_context(|| format!("failed writing {}", pids_max_path.display()))?;
                        applied_pids_max.store(pids, Ordering::Release);
                    }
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
                    policy,
                    applied_memory_max_bytes,
                    applied_pids_max,
                } => {
                    let Some(systemctl_bin) = systemctl_bin else {
                        return Ok(false);
                    };
                    let target = policy.compute_rustc_limits(new_cpu_slots, None);
                    let applied_mem = applied_memory_max_bytes.load(Ordering::Acquire);
                    let applied_pids = applied_pids_max.load(Ordering::Acquire);
                    let raise_mem = (applied_mem > 0 && target.memory_max_bytes > applied_mem)
                        .then_some(target.memory_max_bytes);
                    let raise_pids = (applied_pids > 0 && target.pids_max > applied_pids)
                        .then_some(target.pids_max);

                    let mut cmd = tokio::process::Command::new(systemctl_bin);
                    cmd.arg("--user")
                        .arg("--runtime")
                        .arg("set-property")
                        .arg(unit_name)
                        .arg(CgroupCpuController::format_systemd_cpu_quota(new_cpu_slots));
                    if let Some(mem) = raise_mem {
                        cmd.arg(CgroupCpuController::format_systemd_memory_max(mem));
                    }
                    if let Some(pids) = raise_pids {
                        cmd.arg(CgroupCpuController::format_systemd_tasks_max(pids));
                    }
                    cmd.env_clear()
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
                        Ok(Ok(status)) => {
                            if status.success() {
                                if let Some(mem) = raise_mem {
                                    applied_memory_max_bytes.store(mem, Ordering::Release);
                                }
                                if let Some(pids) = raise_pids {
                                    applied_pids_max.store(pids, Ordering::Release);
                                }
                                Ok(true)
                            } else {
                                Ok(false)
                            }
                        }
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

        pub fn oom_kill_limit_bytes(&self, status: std::process::ExitStatus) -> Option<u64> {
            use std::os::unix::process::ExitStatusExt as _;

            if status.success() {
                return None;
            }
            match self {
                Self::Direct {
                    dir,
                    jobs_memory_max_bytes,
                    applied_memory_max_bytes,
                    ..
                } => {
                    let contents = std::fs::read_to_string(dir.join("memory.events")).ok()?;
                    if super::parse_memory_events_oom_killed(&contents) {
                        let applied = applied_memory_max_bytes.load(Ordering::Acquire);
                        Some(if applied > 0 {
                            applied
                        } else {
                            jobs_memory_max_bytes.unwrap_or(0)
                        })
                    } else {
                        None
                    }
                }
                Self::SystemdScope {
                    applied_memory_max_bytes,
                    ..
                } => {
                    let applied_mem = applied_memory_max_bytes.load(Ordering::Acquire);
                    if applied_mem > 0
                        && (status.signal() == Some(libc::SIGKILL) || status.code() == Some(137))
                    {
                        Some(applied_mem)
                    } else {
                        None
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

    fn write_ignore_not_found(path: &Path, content: &[u8]) -> anyhow::Result<()> {
        use std::io::Write as _;
        // Open without `O_CREAT`: on Linux kernfs/cgroupfs, `std::fs::write` (`O_CREAT`) on a
        // missing optional knob like `memory.swap.max` (when `CONFIG_SWAP=n`) returns `EACCES`
        // instead of `ENOENT`.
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

    fn missing_subtree_controllers<'a>(subtree_path: &Path, required: &[&'a str]) -> Vec<&'a str> {
        let contents = std::fs::read_to_string(subtree_path).unwrap_or_default();
        let enabled: Vec<&str> = contents.split_whitespace().collect();
        required
            .iter()
            .copied()
            .filter(|ctrl| !enabled.contains(ctrl))
            .collect()
    }

    fn format_enable_controllers(missing: &[&str]) -> String {
        let mut s = String::new();
        for (idx, ctrl) in missing.iter().enumerate() {
            if idx > 0 {
                s.push(' ');
            }
            s.push('+');
            s.push_str(ctrl);
        }
        s.push('\n');
        s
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

    fn effective_memory_ceiling_bytes(container_root: &Path) -> anyhow::Result<u64> {
        let meminfo = std::fs::read_to_string("/proc/meminfo")
            .context("failed reading /proc/meminfo for cgroup parent memory shield")?;
        let mut ceiling = super::parse_meminfo_total_bytes(&meminfo)
            .ok_or_else(|| anyhow::anyhow!("missing MemTotal in /proc/meminfo"))?;
        let cgroup_fs_root = Path::new("/sys/fs/cgroup");
        let mut cur = Some(container_root);
        while let Some(dir) = cur {
            if dir == cgroup_fs_root {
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

    pub(super) fn probe_direct(
        explicit_root: Option<&Path>,
        policy: CgroupResourcePolicy,
    ) -> anyhow::Result<(PathBuf, Option<u64>)> {
        let _probe_guard = PROBE_DIRECT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        anyhow::ensure!(
            Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            "cgroup v2 unified hierarchy not found at /sys/fs/cgroup/cgroup.controllers"
        );

        let container_root = match explicit_root {
            Some(path) => {
                anyhow::ensure!(
                    !path.as_os_str().is_empty(),
                    "explicit cgroup root must not be empty"
                );
                path.to_path_buf()
            }
            None => {
                let self_dir = resolve_self_cgroup_dir()?;
                if self_dir.file_name() == Some(OsStr::new("worker"))
                    && self_dir.parent().is_some_and(|p| p.join("jobs").is_dir())
                {
                    self_dir.parent().unwrap().to_path_buf()
                } else {
                    self_dir
                }
            }
        };

        let mut required = vec!["cpu"];
        if policy.wants_memory_controller() {
            required.push("memory");
        }
        if policy.wants_pids_controller() {
            required.push("pids");
        }

        let controllers_path = container_root.join("cgroup.controllers");
        let controllers = std::fs::read_to_string(&controllers_path)
            .with_context(|| format!("failed reading {}", controllers_path.display()))?;
        let available: Vec<&str> = controllers.split_whitespace().collect();
        for ctrl in &required {
            anyhow::ensure!(
                available.contains(ctrl),
                "cgroup v2 '{ctrl}' controller not available in {}",
                controllers_path.display()
            );
        }

        let subtree_path = container_root.join("cgroup.subtree_control");
        let missing_root = missing_subtree_controllers(&subtree_path, &required);
        if !missing_root.is_empty() {
            let enable_root_str = format_enable_controllers(&missing_root);
            let procs_path = container_root.join("cgroup.procs");
            let procs_raw = std::fs::read_to_string(&procs_path)
                .with_context(|| format!("failed reading {}", procs_path.display()))?;
            let pids: Vec<&str> = procs_raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();

            if !pids.is_empty() {
                if explicit_root.is_some() {
                    anyhow::bail!(
                        "cannot enable {} on {} because {} is non-empty (refusing to relocate processes out of explicit --cgroup-root)",
                        enable_root_str.trim(),
                        container_root.display(),
                        procs_path.display()
                    );
                }
                let self_pid = std::process::id();
                let all_self = pids.iter().all(|p| p.parse::<u32>() == Ok(self_pid));
                anyhow::ensure!(
                    all_self,
                    "cannot enable {} on {} because {} contains non-self PID(s)",
                    enable_root_str.trim(),
                    container_root.display(),
                    procs_path.display()
                );

                let worker_dir = container_root.join("worker");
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
                if let Err(e) = std::fs::write(&subtree_path, &enable_root_str) {
                    let _ = std::fs::write(&procs_path, format!("{self_pid}\n"));
                    if created_worker {
                        let _ = std::fs::remove_dir(&worker_dir);
                    }
                    return Err(e).with_context(|| {
                        format!(
                            "failed enabling {} in {}",
                            enable_root_str.trim(),
                            subtree_path.display()
                        )
                    });
                }
            } else {
                std::fs::write(&subtree_path, &enable_root_str).with_context(|| {
                    format!(
                        "failed enabling {} in {}",
                        enable_root_str.trim(),
                        subtree_path.display()
                    )
                })?;
            }
        }

        let jobs_dir = container_root.join("jobs");
        std::fs::create_dir_all(&jobs_dir).with_context(|| {
            format!("failed creating jobs cgroup dir {}", jobs_dir.display())
        })?;
        let jobs_subtree = jobs_dir.join("cgroup.subtree_control");
        let missing_jobs = missing_subtree_controllers(&jobs_subtree, &required);
        if !missing_jobs.is_empty() {
            let enable_jobs_str = format_enable_controllers(&missing_jobs);
            std::fs::write(&jobs_subtree, &enable_jobs_str).with_context(|| {
                format!(
                    "failed enabling {} in {}",
                    enable_jobs_str.trim(),
                    jobs_subtree.display()
                )
            })?;
        }

        let jobs_memory_max_bytes = if policy.jobs_memory_max_bps > 0 {
            let ceiling = effective_memory_ceiling_bytes(&container_root)?;
            let cap = super::compute_jobs_memory_max_bytes(ceiling, policy.jobs_memory_max_bps)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "failed computing parent jobs/memory.max from ceiling {ceiling} and bps {}",
                        policy.jobs_memory_max_bps
                    )
                })?;
            let jobs_mem_max = jobs_dir.join("memory.max");
            std::fs::write(&jobs_mem_max, format!("{cap}\n"))
                .with_context(|| format!("failed writing {}", jobs_mem_max.display()))?;
            write_ignore_not_found(&jobs_dir.join("memory.swap.max"), b"0\n")?;
            Some(cap)
        } else {
            let jobs_mem_max = jobs_dir.join("memory.max");
            if jobs_mem_max.exists()
                && let Err(e) = std::fs::write(&jobs_mem_max, b"max\n")
                && !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied)
            {
                return Err(e).with_context(|| {
                    format!("failed resetting {}", jobs_mem_max.display())
                });
            }
            None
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

            if policy.has_per_job_memory_limits() {
                let test_mem = {
                    let r = policy
                        .compute_rustc_limits(1, jobs_memory_max_bytes)
                        .memory_max_bytes;
                    let b = policy
                        .compute_bitcode_limits(jobs_memory_max_bytes)
                        .memory_max_bytes;
                    let d = policy
                        .compute_dtlto_limits(jobs_memory_max_bytes, 0)
                        .memory_max_bytes;
                    if r > 0 {
                        r
                    } else if b > 0 {
                        b
                    } else if d > 0 {
                        d
                    } else {
                        crate::config::MIN_JOB_MEMORY_BYTES
                    }
                };
                let mem_max_path = probe_dir.join("memory.max");
                std::fs::write(&mem_max_path, format!("{test_mem}\n"))
                    .with_context(|| format!("failed writing {}", mem_max_path.display()))?;
                let readback = std::fs::read_to_string(&mem_max_path)
                    .with_context(|| format!("failed reading {}", mem_max_path.display()))?;
                let parsed: u64 = readback.trim().parse().map_err(|_| {
                    anyhow::anyhow!(
                        "unexpected memory.max readback from {}: {:?}",
                        mem_max_path.display(),
                        readback.trim()
                    )
                })?;
                anyhow::ensure!(
                    parsed > 0 && parsed <= test_mem,
                    "unexpected memory.max readback from {}: expected 1..={test_mem}, got {parsed}",
                    mem_max_path.display()
                );
                write_ignore_not_found(&probe_dir.join("memory.swap.max"), b"0\n")?;
                write_ignore_not_found(&probe_dir.join("memory.oom.group"), b"1\n")?;
            }

            if policy.wants_pids_controller() {
                let test_pids = {
                    let r = policy
                        .compute_rustc_limits(1, jobs_memory_max_bytes)
                        .pids_max;
                    let b = policy
                        .compute_bitcode_limits(jobs_memory_max_bytes)
                        .pids_max;
                    if r > 0 {
                        r
                    } else if b > 0 {
                        b
                    } else {
                        crate::config::MIN_JOB_PIDS
                    }
                };
                let pids_max_path = probe_dir.join("pids.max");
                std::fs::write(&pids_max_path, format!("{test_pids}\n"))
                    .with_context(|| format!("failed writing {}", pids_max_path.display()))?;
                let readback = std::fs::read_to_string(&pids_max_path)
                    .with_context(|| format!("failed reading {}", pids_max_path.display()))?;
                let parsed: u32 = readback.trim().parse().map_err(|_| {
                    anyhow::anyhow!(
                        "unexpected pids.max readback from {}: {:?}",
                        pids_max_path.display(),
                        readback.trim()
                    )
                })?;
                anyhow::ensure!(
                    parsed == test_pids,
                    "unexpected pids.max readback from {}: expected {test_pids}, got {parsed}",
                    pids_max_path.display()
                );
            }

            Ok(())
        })();
        let _ = std::fs::remove_dir(&probe_dir);
        probe_res?;

        Ok((jobs_dir, jobs_memory_max_bytes))
    }

    fn run_systemd_probe(systemd_run_bin: &Path, props: &[&str]) -> anyhow::Result<bool> {
        let true_bin = if Path::new("/usr/bin/true").exists() {
            "/usr/bin/true"
        } else {
            "/bin/true"
        };

        let mut cmd = std::process::Command::new(systemd_run_bin);
        cmd.args(["--user", "--scope", "--quiet", "--collect"]);
        for prop in props {
            cmd.arg("-p").arg(prop);
        }
        cmd.arg("--")
            .arg(true_bin)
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

        Ok(status.success())
    }

    pub(super) fn probe_systemd_user_scope(
        policy: CgroupResourcePolicy,
    ) -> anyhow::Result<SystemdUserScopeProbe> {
        let systemd_run_bin = find_executable_in_path(Path::new("systemd-run"))
            .ok_or_else(|| anyhow::anyhow!("failed to locate 'systemd-run' on PATH"))?;

        let mut mandatory = vec!["CPUQuota=100%"];
        if policy.has_per_job_memory_limits() {
            mandatory.push("MemoryMax=67108864");
        }
        if policy.wants_pids_controller() {
            mandatory.push("TasksMax=64");
        }

        let (supports_memory_swap_max, supports_oom_policy) =
            if policy.has_per_job_memory_limits() {
                let mut combined = mandatory.clone();
                combined.push("MemorySwapMax=0");
                combined.push("OOMPolicy=kill");
                if run_systemd_probe(&systemd_run_bin, &combined)? {
                    (true, true)
                } else {
                    anyhow::ensure!(
                        run_systemd_probe(&systemd_run_bin, &mandatory)?,
                        "systemd-run --user --scope probe failed for {mandatory:?}"
                    );
                    let mut swap_props = mandatory.clone();
                    swap_props.push("MemorySwapMax=0");
                    let swap_ok = run_systemd_probe(&systemd_run_bin, &swap_props)?;
                    let mut oom_props = mandatory.clone();
                    oom_props.push("OOMPolicy=kill");
                    let oom_ok = run_systemd_probe(&systemd_run_bin, &oom_props)?;
                    (swap_ok, oom_ok)
                }
            } else {
                anyhow::ensure!(
                    run_systemd_probe(&systemd_run_bin, &mandatory)?,
                    "systemd-run --user --scope probe failed for {mandatory:?}"
                );
                (false, false)
            };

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

        Ok(SystemdUserScopeProbe {
            systemd_run_bin,
            systemctl_bin,
            supports_memory_swap_max,
            supports_oom_policy,
        })
    }

    pub(super) fn wrap_direct(
        cfg: &DirectWrapConfig<'_>,
        cpu_slots: u32,
        limits: CgroupJobLimits,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let job_dir = cfg
            .jobs_dir
            .join(format!("job-{}-{seq}", std::process::id()));
        std::fs::create_dir(&job_dir)
            .with_context(|| format!("failed creating job cgroup {}", job_dir.display()))?;

        let setup_res = (|| -> anyhow::Result<OwnedFd> {
            let cpu_max_path = job_dir.join("cpu.max");
            std::fs::write(&cpu_max_path, CgroupCpuController::format_cpu_max(cpu_slots))
                .with_context(|| format!("failed writing {}", cpu_max_path.display()))?;
            if limits.memory_max_bytes > 0 {
                let mem_max_path = job_dir.join("memory.max");
                std::fs::write(&mem_max_path, format!("{}\n", limits.memory_max_bytes))
                    .with_context(|| format!("failed writing {}", mem_max_path.display()))?;
                write_ignore_not_found(&job_dir.join("memory.swap.max"), b"0\n")?;
            }
            if limits.memory_max_bytes > 0 || cfg.jobs_memory_max_bytes.is_some() {
                write_ignore_not_found(&job_dir.join("memory.oom.group"), b"1\n")?;
            }
            if limits.pids_max > 0 {
                let pids_max_path = job_dir.join("pids.max");
                std::fs::write(&pids_max_path, format!("{}\n", limits.pids_max))
                    .with_context(|| format!("failed writing {}", pids_max_path.display()))?;
            }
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
            policy: cfg.policy,
            jobs_memory_max_bytes: cfg.jobs_memory_max_bytes,
            applied_memory_max_bytes: AtomicU64::new(limits.memory_max_bytes),
            applied_pids_max: AtomicU32::new(limits.pids_max),
        };
        Ok((cmd, Some(guard)))
    }

    pub(super) fn wrap_systemd_user_scope(
        cfg: &SystemdWrapConfig<'_>,
        cpu_slots: u32,
        limits: CgroupJobLimits,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> (tokio::process::Command, Option<JobCgroupGuard>) {
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let unit_name = format!("shardc-job-{}-{seq}.scope", std::process::id());
        let mut cmd = tokio::process::Command::new(cfg.systemd_run_bin);
        cmd.arg("--user")
            .arg("--scope")
            .arg("--quiet")
            .arg("--collect")
            .arg(format!("--unit={unit_name}"))
            .arg("-p")
            .arg(CgroupCpuController::format_systemd_cpu_quota(cpu_slots));
        if limits.memory_max_bytes > 0 {
            cmd.arg("-p")
                .arg(CgroupCpuController::format_systemd_memory_max(
                    limits.memory_max_bytes,
                ));
            if cfg.supports_memory_swap_max {
                cmd.arg("-p").arg("MemorySwapMax=0");
            }
            if cfg.supports_oom_policy {
                cmd.arg("-p").arg("OOMPolicy=kill");
            }
        }
        if limits.pids_max > 0 {
            cmd.arg("-p")
                .arg(CgroupCpuController::format_systemd_tasks_max(limits.pids_max));
        }
        cmd.arg("--")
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
                systemctl_bin: cfg.systemctl_bin.map(Path::to_path_buf),
                policy: cfg.policy,
                applied_memory_max_bytes: AtomicU64::new(limits.memory_max_bytes),
                applied_pids_max: AtomicU32::new(limits.pids_max),
            }),
        )
    }
}

impl CgroupCpuController {
    /// Probes cgroup v2 availability according to `mode` (`"auto" | "required" | "off"`) using the
    /// default [`CgroupResourcePolicy`].
    pub fn probe(mode: &str, explicit_root: Option<&Path>) -> anyhow::Result<Self> {
        Self::probe_with_policy(mode, explicit_root, CgroupResourcePolicy::default())
    }

    /// Probes cgroup v2 availability according to `mode` (`"auto" | "required" | "off"`) and
    /// `policy`.
    /// - `"off"` -> `Ok(Disabled)`.
    /// - If `explicit_root.is_some()` and Direct probe fails -> returns `Err` (even in `"auto"`,
    ///   so an explicit `--cgroup-root` is never silently ignored).
    /// - Otherwise on Linux: tries `Direct`, then `SystemdUserScope`. If neither works: `Err`
    ///   when `mode == "required"`, `tracing::warn!` + `Ok(Disabled)` when `mode == "auto"`.
    pub fn probe_with_policy(
        mode: &str,
        explicit_root: Option<&Path>,
        policy: CgroupResourcePolicy,
    ) -> anyhow::Result<Self> {
        let normalized = normalize_and_validate_cgroup_cpu_mode(mode)?;
        if normalized == CGROUP_CPU_MODE_OFF {
            return Ok(Self::Disabled);
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(root) = explicit_root {
                let (jobs_dir, jobs_memory_max_bytes) =
                    linux_impl::probe_direct(Some(root), policy)?;
                return Ok(Self::Direct {
                    jobs_dir,
                    policy,
                    jobs_memory_max_bytes,
                });
            }

            match linux_impl::probe_direct(None, policy) {
                Ok((jobs_dir, jobs_memory_max_bytes)) => Ok(Self::Direct {
                    jobs_dir,
                    policy,
                    jobs_memory_max_bytes,
                }),
                Err(direct_err) => match linux_impl::probe_systemd_user_scope(policy) {
                    Ok(probe) => Ok(Self::SystemdUserScope {
                        systemd_run_bin: probe.systemd_run_bin,
                        systemctl_bin: probe.systemctl_bin,
                        policy,
                        supports_memory_swap_max: probe.supports_memory_swap_max,
                        supports_oom_policy: probe.supports_oom_policy,
                    }),
                    Err(systemd_err) => {
                        if normalized == CGROUP_CPU_MODE_REQUIRED {
                            anyhow::bail!(
                                "cgroup v2 resource controller unavailable in required mode \
                                 (direct probe: {direct_err:#}; systemd-user-scope probe: {systemd_err:#})"
                            );
                        }
                        tracing::warn!(
                            direct_error = %format!("{direct_err:#}"),
                            systemd_error = %format!("{systemd_err:#}"),
                            "cgroup v2 resource controller unavailable; continuing without kernel CPU/memory/PIDs enforcement"
                        );
                        Ok(Self::Disabled)
                    }
                },
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = policy;
            if explicit_root.is_some() || normalized == CGROUP_CPU_MODE_REQUIRED {
                anyhow::bail!("Linux cgroup v2 resource controller is only supported on Linux");
            }
            tracing::warn!(
                "cgroup v2 resource controller is only supported on Linux; continuing without kernel CPU/memory/PIDs enforcement"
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

    pub fn jobs_memory_max_bytes(&self) -> Option<u64> {
        match self {
            Self::Disabled => None,
            #[cfg(target_os = "linux")]
            Self::Direct {
                jobs_memory_max_bytes,
                ..
            } => *jobs_memory_max_bytes,
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope { .. } => None,
        }
    }

    pub fn effective_max_job_memory_bytes(&self) -> u64 {
        match self {
            Self::Disabled => 0,
            #[cfg(target_os = "linux")]
            Self::Direct {
                policy,
                jobs_memory_max_bytes,
                ..
            } => policy.effective_max_job_memory_bytes(*jobs_memory_max_bytes),
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope { policy, .. } => policy.effective_max_job_memory_bytes(None),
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

    /// Formats `MemoryMax=` property value: `format!("MemoryMax={bytes}")`
    pub fn format_systemd_memory_max(bytes: u64) -> String {
        format!("MemoryMax={bytes}")
    }

    /// Formats `TasksMax=` property value: `format!("TasksMax={pids}")`
    pub fn format_systemd_tasks_max(pids: u32) -> String {
        format!("TasksMax={pids}")
    }

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and CPU/memory/PIDs enforcement for
    /// `cpu_slots`.
    pub fn wrap_bwrap_command(
        &self,
        cpu_slots: u32,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        self.wrap_bwrap_command_with_memory_floor(cpu_slots, 0, bwrap_bin, bwrap_args)
    }

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and CPU/memory/PIDs enforcement for
    /// `cpu_slots`, raising the memory limit to at least `min_memory_bytes` (clamped by policy
    /// `max_job_memory_bytes` and parent `jobs/memory.max`).
    pub fn wrap_bwrap_command_with_memory_floor(
        &self,
        cpu_slots: u32,
        min_memory_bytes: u64,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        match self {
            Self::Disabled => {
                #[cfg(not(target_os = "linux"))]
                let _ = (cpu_slots, min_memory_bytes);
                let mut cmd = tokio::process::Command::new(bwrap_bin);
                cmd.args(bwrap_args).env_clear();
                Ok((cmd, None))
            }
            #[cfg(target_os = "linux")]
            Self::Direct {
                jobs_dir,
                policy,
                jobs_memory_max_bytes,
            } => {
                let limits = policy.compute_rustc_limits_with_floor(
                    cpu_slots,
                    *jobs_memory_max_bytes,
                    min_memory_bytes,
                );
                let cfg = linux_impl::DirectWrapConfig {
                    jobs_dir,
                    policy: *policy,
                    jobs_memory_max_bytes: *jobs_memory_max_bytes,
                };
                linux_impl::wrap_direct(&cfg, cpu_slots, limits, bwrap_bin, bwrap_args)
            }
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope {
                systemd_run_bin,
                systemctl_bin,
                policy,
                supports_memory_swap_max,
                supports_oom_policy,
            } => {
                let limits =
                    policy.compute_rustc_limits_with_floor(cpu_slots, None, min_memory_bytes);
                let cfg = linux_impl::SystemdWrapConfig {
                    systemd_run_bin,
                    systemctl_bin: systemctl_bin.as_deref(),
                    policy: *policy,
                    supports_memory_swap_max: *supports_memory_swap_max,
                    supports_oom_policy: *supports_oom_policy,
                };
                Ok(linux_impl::wrap_systemd_user_scope(
                    &cfg, cpu_slots, limits, bwrap_bin, bwrap_args,
                ))
            }
        }
    }

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and dedicated bitcode helper limits
    /// (`cpu_slots = 1` plus `bitcode_job_memory_bytes` / `bitcode_job_pids`).
    pub fn wrap_bwrap_bitcode_command(
        &self,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        match self {
            Self::Disabled => {
                let mut cmd = tokio::process::Command::new(bwrap_bin);
                cmd.args(bwrap_args).env_clear();
                Ok((cmd, None))
            }
            #[cfg(target_os = "linux")]
            Self::Direct {
                jobs_dir,
                policy,
                jobs_memory_max_bytes,
            } => {
                let limits = policy.compute_bitcode_limits(*jobs_memory_max_bytes);
                let cfg = linux_impl::DirectWrapConfig {
                    jobs_dir,
                    policy: *policy,
                    jobs_memory_max_bytes: *jobs_memory_max_bytes,
                };
                linux_impl::wrap_direct(&cfg, 1, limits, bwrap_bin, bwrap_args)
            }
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope {
                systemd_run_bin,
                systemctl_bin,
                policy,
                supports_memory_swap_max,
                supports_oom_policy,
            } => {
                let limits = policy.compute_bitcode_limits(None);
                let cfg = linux_impl::SystemdWrapConfig {
                    systemd_run_bin,
                    systemctl_bin: systemctl_bin.as_deref(),
                    policy: *policy,
                    supports_memory_swap_max: *supports_memory_swap_max,
                    supports_oom_policy: *supports_oom_policy,
                };
                Ok(linux_impl::wrap_systemd_user_scope(
                    &cfg, 1, limits, bwrap_bin, bwrap_args,
                ))
            }
        }
    }

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and dedicated DTLTO backend limits
    /// (`cpu_slots = 1` plus `dtlto_job_memory_bytes` floored at `min_memory_bytes` and
    /// `bitcode_job_pids`).
    pub fn wrap_bwrap_dtlto_command(
        &self,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
        min_memory_bytes: u64,
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)> {
        match self {
            Self::Disabled => {
                #[cfg(not(target_os = "linux"))]
                let _ = min_memory_bytes;
                let mut cmd = tokio::process::Command::new(bwrap_bin);
                cmd.args(bwrap_args).env_clear();
                Ok((cmd, None))
            }
            #[cfg(target_os = "linux")]
            Self::Direct {
                jobs_dir,
                policy,
                jobs_memory_max_bytes,
            } => {
                let limits =
                    policy.compute_dtlto_limits(*jobs_memory_max_bytes, min_memory_bytes);
                let cfg = linux_impl::DirectWrapConfig {
                    jobs_dir,
                    policy: *policy,
                    jobs_memory_max_bytes: *jobs_memory_max_bytes,
                };
                linux_impl::wrap_direct(&cfg, 1, limits, bwrap_bin, bwrap_args)
            }
            #[cfg(target_os = "linux")]
            Self::SystemdUserScope {
                systemd_run_bin,
                systemctl_bin,
                policy,
                supports_memory_swap_max,
                supports_oom_policy,
            } => {
                let limits = policy.compute_dtlto_limits(None, min_memory_bytes);
                let cfg = linux_impl::SystemdWrapConfig {
                    systemd_run_bin,
                    systemctl_bin: systemctl_bin.as_deref(),
                    policy: *policy,
                    supports_memory_swap_max: *supports_memory_swap_max,
                    supports_oom_policy: *supports_oom_policy,
                };
                Ok(linux_impl::wrap_systemd_user_scope(
                    &cfg, 1, limits, bwrap_bin, bwrap_args,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    #[test]
    fn resource_policy_limits_and_parsers() {
        let policy = CgroupResourcePolicy::default();

        // 0 slots clamps to 1 slot (2 GiB + 1.5 GiB = 3.5 GiB, 64 + 16 = 80).
        let l0 = policy.compute_rustc_limits(0, None);
        assert_eq!(l0.memory_max_bytes, 3584 * MIB);
        assert_eq!(l0.pids_max, 80);

        let l1 = policy.compute_rustc_limits(1, None);
        assert_eq!(l1, l0);

        // 4 slots: 2 GiB + 6 GiB = 8 GiB, 64 + 64 = 128.
        let l4 = policy.compute_rustc_limits(4, None);
        assert_eq!(l4.memory_max_bytes, 8 * GIB);
        assert_eq!(l4.pids_max, 128);

        // 8 slots: 2 GiB + 12 GiB = 14 GiB, 64 + 128 = 192.
        let l8 = policy.compute_rustc_limits(8, None);
        assert_eq!(l8.memory_max_bytes, 14 * GIB);
        assert_eq!(l8.pids_max, 192);

        // 12 slots: 2 GiB + 18 GiB = 20 GiB (< 32 GiB cap), 64 + 192 = 256.
        let l12 = policy.compute_rustc_limits(12, None);
        assert_eq!(l12.memory_max_bytes, 20 * GIB);
        assert_eq!(l12.pids_max, 256);

        // 16 slots: 2 GiB + 24 GiB = 26 GiB (< 32 GiB cap), 64 + 256 = 320.
        let l16 = policy.compute_rustc_limits(16, None);
        assert_eq!(l16.memory_max_bytes, 26 * GIB);
        assert_eq!(l16.pids_max, 320);

        // 24 slots: 2 GiB + 36 GiB -> clamped to 32 GiB cap, 64 + 384 = 448.
        let l24 = policy.compute_rustc_limits(24, None);
        assert_eq!(l24.memory_max_bytes, 32 * GIB);
        assert_eq!(l24.pids_max, 448);

        // Parent jobs/memory.max cap clamps and aligns down to 4 KiB page boundary.
        let capped = policy.compute_rustc_limits(12, Some(6 * GIB + 1234));
        assert_eq!(capped.memory_max_bytes, 6 * GIB);

        // Some(0) parent cap is ignored.
        let zero_parent = policy.compute_rustc_limits(4, Some(0));
        assert_eq!(zero_parent.memory_max_bytes, 8 * GIB);

        // Disabled memory and pids (max=0).
        let disabled = CgroupResourcePolicy {
            max_job_memory_bytes: 0,
            max_job_pids: 0,
            ..policy
        };
        assert_eq!(
            disabled.compute_rustc_limits(8, Some(4 * GIB)),
            CgroupJobLimits {
                memory_max_bytes: 0,
                pids_max: 0,
            }
        );

        // Bitcode limits.
        assert_eq!(
            policy.compute_bitcode_limits(None),
            CgroupJobLimits {
                memory_max_bytes: 2 * GIB,
                pids_max: 64,
            }
        );
        assert_eq!(
            policy.compute_bitcode_limits(Some(1024 * MIB + 2000)),
            CgroupJobLimits {
                memory_max_bytes: 1024 * MIB,
                pids_max: 64,
            }
        );

        // compute_jobs_memory_max_bytes
        assert_eq!(compute_jobs_memory_max_bytes(10 * GIB, 0), None);
        assert_eq!(compute_jobs_memory_max_bytes(0, 8500), None);
        // 85% of 10 GiB = 8.5 GiB
        assert_eq!(
            compute_jobs_memory_max_bytes(10 * GIB, 8500),
            Some(85 * 1024 * MIB / 10)
        );
        // Clamped bps below 1000 -> 1000 (10%) and above 9500 -> 9500 (95%).
        assert_eq!(compute_jobs_memory_max_bytes(100 * MIB, 500), Some(10 * MIB));
        assert_eq!(
            compute_jobs_memory_max_bytes(100 * MIB, 9999),
            Some(95 * MIB)
        );
        // Page alignment down & floor/ceiling clamping.
        let odd_ceiling = 100 * MIB + 3000;
        let odd_cap = compute_jobs_memory_max_bytes(odd_ceiling, 8500).unwrap();
        assert_eq!(odd_cap % CGROUP_PAGE_BYTES, 0);
        assert!(odd_cap <= odd_ceiling);
        // Small ceiling where 10% < MIN_JOB_MEMORY_BYTES (4 MiB): floored at min(4 MiB, ceiling).
        assert_eq!(compute_jobs_memory_max_bytes(10 * MIB, 1000), Some(4 * MIB));
        assert_eq!(compute_jobs_memory_max_bytes(2 * MIB, 1000), Some(2 * MIB));

        // parse_meminfo_total_bytes
        let meminfo = "MemTotal:       32768000 kB\nMemFree:        123456 kB\n";
        assert_eq!(parse_meminfo_total_bytes(meminfo), Some(32_768_000 * 1024));
        assert_eq!(parse_meminfo_total_bytes("MemTotal: 64 GB\n"), Some(64 * GIB));
        assert_eq!(parse_meminfo_total_bytes("MemFree: 100 kB\n"), None);

        // parse_memory_events_oom_killed
        assert!(parse_memory_events_oom_killed(
            "low 0\nhigh 3\nmax 2\noom 1\noom_kill 1\noom_group_kill 0\n"
        ));
        assert!(parse_memory_events_oom_killed(
            "oom 1\noom_kill 0\noom_group_kill 1\n"
        ));
        assert!(!parse_memory_events_oom_killed(
            "oom 1\noom_kill 0\noom_group_kill 0\n"
        ));
        assert!(!parse_memory_events_oom_killed("low 0\nhigh 0\n"));
    }

    #[test]
    fn compute_rustc_limits_with_floor_raises_single_slot_and_clamps_to_policy_and_parent() {
        let policy = CgroupResourcePolicy::default();

        // 1 slot with min_memory_bytes = 0 -> 3.5 GiB (3584 MiB).
        assert_eq!(
            policy
                .compute_rustc_limits_with_floor(1, None, 0)
                .memory_max_bytes,
            3584 * MIB
        );

        // 1 slot with 8 GiB floor -> 8 GiB.
        assert_eq!(
            policy
                .compute_rustc_limits_with_floor(1, None, 8 * GIB)
                .memory_max_bytes,
            8 * GIB
        );

        // 1 slot with 48 GiB floor -> clamped to 32 GiB policy max.
        assert_eq!(
            policy
                .compute_rustc_limits_with_floor(1, None, 48 * GIB)
                .memory_max_bytes,
            32 * GIB
        );

        // Parent cap 6 GiB + 1234 -> clamped and page-aligned down to 6 GiB.
        assert_eq!(
            policy
                .compute_rustc_limits_with_floor(1, Some(6 * GIB + 1234), 8 * GIB)
                .memory_max_bytes,
            6 * GIB
        );

        // Disabled policy (max_job_memory_bytes = 0) -> 0 regardless of floor.
        let disabled = CgroupResourcePolicy {
            max_job_memory_bytes: 0,
            ..policy
        };
        assert_eq!(
            disabled
                .compute_rustc_limits_with_floor(1, None, 8 * GIB)
                .memory_max_bytes,
            0
        );
    }

    #[test]
    fn effective_max_job_memory_bytes_clamps_to_parent_and_handles_disabled() {
        let policy = CgroupResourcePolicy::default();
        assert_eq!(policy.effective_max_job_memory_bytes(None), 32 * GIB);
        assert_eq!(policy.effective_max_job_memory_bytes(Some(0)), 32 * GIB);
        assert_eq!(
            policy.effective_max_job_memory_bytes(Some(48 * GIB)),
            32 * GIB
        );
        assert_eq!(
            policy.effective_max_job_memory_bytes(Some(24 * GIB)),
            24 * GIB
        );
        assert_eq!(
            policy.effective_max_job_memory_bytes(Some(6 * GIB + 1234)),
            6 * GIB
        );

        let disabled_policy = CgroupResourcePolicy {
            max_job_memory_bytes: 0,
            ..policy
        };
        assert_eq!(
            disabled_policy.effective_max_job_memory_bytes(Some(8 * GIB)),
            0
        );

        assert_eq!(CgroupCpuController::Disabled.effective_max_job_memory_bytes(), 0);
        #[cfg(target_os = "linux")]
        {
            let tmp = tempfile::tempdir().unwrap();
            let direct = CgroupCpuController::Direct {
                jobs_dir: tmp.path().to_path_buf(),
                policy,
                jobs_memory_max_bytes: Some(12 * GIB + 1234),
            };
            assert_eq!(direct.effective_max_job_memory_bytes(), 12 * GIB);

            let systemd = CgroupCpuController::SystemdUserScope {
                systemd_run_bin: PathBuf::from("/usr/bin/systemd-run"),
                systemctl_bin: None,
                policy,
                supports_memory_swap_max: true,
                supports_oom_policy: true,
            };
            assert_eq!(systemd.effective_max_job_memory_bytes(), 32 * GIB);
        }
    }

    #[test]
    fn parse_meminfo_available_bytes_parses_units() {
        let sample = "MemTotal:       32768000 kB\nMemFree:         1000000 kB\nMemAvailable:   16384000 kB\n";
        assert_eq!(
            parse_meminfo_available_bytes(sample),
            Some(16_384_000 * 1024)
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 512 MB\n"),
            Some(512 * MIB)
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 8 GB\n"),
            Some(8 * GIB)
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 4096 B\n"),
            Some(4096)
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 128\n"),
            Some(128 * 1024)
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 128 XB\n"),
            None
        );
        assert_eq!(parse_meminfo_available_bytes("MemTotal: 100 kB\n"), None);
    }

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
    fn bwrap_ro_args(cmd: &[&str]) -> Vec<std::ffi::OsString> {
        let mut args = vec![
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
        ];
        args.extend_from_slice(cmd);
        args.into_iter().map(std::ffi::OsString::from).collect()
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

        let bwrap_args = bwrap_ro_args(&[
            "/bin/sh",
            "-c",
            "pids=\"\"; for i in 1 2 3 4; do ( while :; do :; done ) & pids=\"$pids $!\"; done; sleep 1.5; kill $pids 2>/dev/null || true; wait; times",
        ]);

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

        let bwrap_args = bwrap_ro_args(&["/bin/sh", "-c", "sleep 5"]);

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
                ..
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_enforces_memory_max_oom_kill_and_detects_oom() {
        let policy = CgroupResourcePolicy {
            max_job_memory_bytes: 32 * MIB,
            ..CgroupResourcePolicy::default()
        };
        let controller = CgroupCpuController::probe_with_policy("required", None, policy)
            .expect("probe_with_policy(required) must succeed");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed");

        let bwrap_args = bwrap_ro_args(&[
            "/usr/bin/python3",
            "-c",
            "b = bytearray(96 * 1024 * 1024); b[::4096] = b\"\\x01\" * (len(b) // 4096); print(len(b))",
        ]);
        let (mut cmd, guard_opt) = controller
            .wrap_bwrap_command(1, &bwrap_bin, &bwrap_args)
            .expect("wrap_bwrap_command");
        let guard = guard_opt.expect("expected JobCgroupGuard");
        assert_eq!(guard.applied_memory_max_bytes(), 32 * MIB);

        let out = cmd.output().await.expect("run bwrap OOM child");
        assert!(
            !out.status.success(),
            "96 MiB allocation inside 32 MiB cgroup must fail, stdout={:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(guard.oom_kill_limit_bytes(out.status), Some(32 * MIB));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_bitcode_limits_enforce_dedicated_cap_and_detect_oom() {
        let policy = CgroupResourcePolicy {
            max_job_memory_bytes: 512 * MIB,
            bitcode_job_memory_bytes: 32 * MIB,
            max_job_pids: 128,
            bitcode_job_pids: 16,
            ..CgroupResourcePolicy::default()
        };
        let controller = CgroupCpuController::probe_with_policy("required", None, policy)
            .expect("probe_with_policy(required) must succeed");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed");

        let bwrap_args = bwrap_ro_args(&[
            "/usr/bin/python3",
            "-c",
            "b = bytearray(96 * 1024 * 1024); b[::4096] = b\"\\x01\" * (len(b) // 4096); print(len(b))",
        ]);
        let (mut cmd, guard_opt) = controller
            .wrap_bwrap_bitcode_command(&bwrap_bin, &bwrap_args)
            .expect("wrap_bwrap_bitcode_command");
        let guard = guard_opt.expect("expected JobCgroupGuard");
        assert_eq!(guard.applied_memory_max_bytes(), 32 * MIB);
        assert_eq!(guard.applied_pids_max(), 16);

        let out = cmd.output().await.expect("run bwrap bitcode OOM child");
        assert!(!out.status.success());
        assert_eq!(guard.oom_kill_limit_bytes(out.status), Some(32 * MIB));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_enforces_pids_max_fork_bomb_containment() {
        let policy = CgroupResourcePolicy {
            max_job_pids: 16,
            ..CgroupResourcePolicy::default()
        };
        let controller = CgroupCpuController::probe_with_policy("required", None, policy)
            .expect("probe_with_policy(required) must succeed");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed");

        let script = r#"
import os
r, w = os.pipe()
pids = []
hit_eagain = False
for _ in range(40):
    try:
        pid = os.fork()
        if pid == 0:
            os.close(w)
            os.read(r, 1)
            os._exit(0)
        pids.append(pid)
    except BlockingIOError:
        hit_eagain = True
        break
    except OSError as e:
        if e.errno in (11, 12):
            hit_eagain = True
            break
        raise
os.close(w)
os.close(r)
for p in pids:
    os.waitpid(p, 0)
assert hit_eagain and len(pids) < 40, f"hit_eagain={hit_eagain} count={len(pids)}"
print(f"fork_blocked_at={len(pids)}")
"#;
        let bwrap_args = bwrap_ro_args(&["/usr/bin/python3", "-c", script]);
        let (mut cmd, guard_opt) = controller
            .wrap_bwrap_command(1, &bwrap_bin, &bwrap_args)
            .expect("wrap_bwrap_command");
        let guard = guard_opt.expect("expected JobCgroupGuard");
        assert_eq!(guard.applied_pids_max(), 16);

        let out = cmd.output().await.expect("run bwrap fork containment child");
        assert!(
            out.status.success(),
            "fork containment script failed: stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("fork_blocked_at="),
            "expected fork_blocked_at output, got {stdout:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cgroup_v2_update_cpu_slots_is_monotonic_for_memory_and_pids() {
        use std::process::Stdio;
        use std::time::Duration;

        let policy = CgroupResourcePolicy {
            job_memory_base_bytes: 64 * MIB,
            job_memory_per_slot_bytes: 64 * MIB,
            max_job_memory_bytes: 512 * MIB,
            job_pids_base: 32,
            job_pids_per_slot: 16,
            max_job_pids: 256,
            ..CgroupResourcePolicy::default()
        };
        let controller = CgroupCpuController::probe_with_policy("required", None, policy)
            .expect("probe_with_policy(required) must succeed");
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed");

        let bwrap_args = bwrap_ro_args(&["/bin/sh", "-c", "sleep 10"]);
        let (mut cmd, guard_opt) = controller
            .wrap_bwrap_command(4, &bwrap_bin, &bwrap_args)
            .expect("wrap_bwrap_command");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let guard = guard_opt.expect("expected JobCgroupGuard");
        assert_eq!(guard.applied_memory_max_bytes(), 320 * MIB);
        assert_eq!(guard.applied_pids_max(), 96);

        let mut child = cmd.spawn().expect("spawn bwrap child");

        let mut shrank = false;
        for _ in 0..20 {
            match guard.update_cpu_slots(1).await {
                Ok(true) => {
                    shrank = true;
                    break;
                }
                Ok(false) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(e) => panic!("update_cpu_slots(1) failed: {e:#}"),
            }
        }
        assert!(shrank, "update_cpu_slots(1) must succeed");
        assert_eq!(guard.applied_memory_max_bytes(), 320 * MIB);
        assert_eq!(guard.applied_pids_max(), 96);

        async fn verify_limits(
            guard: &JobCgroupGuard,
            expected_cpu_quota_sec: &str,
            expected_cpu_max_prefix: &str,
            expected_mem: u64,
            expected_pids: u32,
        ) {
            match guard {
                JobCgroupGuard::Direct { dir, .. } => {
                    let cpu_max =
                        std::fs::read_to_string(dir.join("cpu.max")).expect("read cpu.max");
                    assert!(
                        cpu_max.trim_start().starts_with(expected_cpu_max_prefix),
                        "expected cpu.max starting with {expected_cpu_max_prefix:?}, got {:?}",
                        cpu_max.trim()
                    );
                    let mem_max = std::fs::read_to_string(dir.join("memory.max"))
                        .expect("read memory.max");
                    assert_eq!(mem_max.trim(), expected_mem.to_string());
                    let pids_max =
                        std::fs::read_to_string(dir.join("pids.max")).expect("read pids.max");
                    assert_eq!(pids_max.trim(), expected_pids.to_string());
                }
                JobCgroupGuard::SystemdScope {
                    unit_name,
                    systemctl_bin,
                    ..
                } => {
                    let systemctl = systemctl_bin
                        .as_ref()
                        .expect("systemctl_bin must be present");
                    let mut show = tokio::process::Command::new(systemctl);
                    show.args([
                        "--user",
                        "show",
                        unit_name,
                        "-p",
                        "CPUQuotaPerSecUSec",
                        "-p",
                        "MemoryMax",
                        "-p",
                        "TasksMax",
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
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
                    assert_eq!(
                        lines.len(),
                        3,
                        "expected 3 property lines from systemctl show, got {stdout:?}"
                    );
                    assert_eq!(lines[0], expected_cpu_quota_sec);
                    assert_eq!(lines[1], expected_mem.to_string());
                    assert_eq!(lines[2], expected_pids.to_string());
                }
            }
        }

        verify_limits(&guard, "1s", "100000 100000", 320 * MIB, 96).await;

        assert!(
            guard
                .update_cpu_slots(6)
                .await
                .expect("update_cpu_slots(6) must not error"),
            "update_cpu_slots(6) must succeed"
        );
        assert_eq!(guard.applied_memory_max_bytes(), 448 * MIB);
        assert_eq!(guard.applied_pids_max(), 128);
        verify_limits(&guard, "6s", "600000 100000", 448 * MIB, 128).await;

        let _ = child.kill().await;
        let _ = child.wait().await;
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v2_direct_parent_jobs_memory_shield() {
        static SHIELD_TEST_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);

        let controller = CgroupCpuController::probe("required", None)
            .expect("CgroupCpuController::probe(required, None) must succeed");

        match controller {
            CgroupCpuController::Direct { jobs_dir, .. } => {
                struct ShieldCleanup(PathBuf);
                impl Drop for ShieldCleanup {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_dir(self.0.join("jobs"));
                        let _ = std::fs::remove_dir(&self.0);
                    }
                }

                let seq = SHIELD_TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let test_root = jobs_dir.join(format!("shield-test-{}-{seq}", std::process::id()));
                std::fs::create_dir(&test_root).expect("create isolated test_root cgroup");
                let _cleanup = ShieldCleanup(test_root.clone());

                std::fs::write(test_root.join("memory.max"), format!("{}\n", 64 * MIB))
                    .expect("write test_root/memory.max");

                let policy_50 = CgroupResourcePolicy {
                    jobs_memory_max_bps: 5000,
                    ..CgroupResourcePolicy::default()
                };
                let controller_50 =
                    CgroupCpuController::probe_with_policy("required", Some(&test_root), policy_50)
                        .expect("probe_with_policy 50% must succeed");
                assert_eq!(controller_50.jobs_memory_max_bytes(), Some(32 * MIB));
                let readback_50 = std::fs::read_to_string(test_root.join("jobs/memory.max"))
                    .expect("read test_root/jobs/memory.max");
                assert_eq!(readback_50.trim(), (32 * MIB).to_string());

                let policy_0 = CgroupResourcePolicy {
                    jobs_memory_max_bps: 0,
                    ..CgroupResourcePolicy::default()
                };
                let controller_0 =
                    CgroupCpuController::probe_with_policy("required", Some(&test_root), policy_0)
                        .expect("probe_with_policy 0% must succeed");
                assert_eq!(controller_0.jobs_memory_max_bytes(), None);
                let readback_0 = std::fs::read_to_string(test_root.join("jobs/memory.max"))
                    .expect("read test_root/jobs/memory.max after reset");
                assert_eq!(readback_0.trim(), "max");
            }
            CgroupCpuController::SystemdUserScope { .. } => {
                assert_eq!(controller.jobs_memory_max_bytes(), None);
            }
            CgroupCpuController::Disabled => {
                panic!("probe(required) must not return Disabled");
            }
        }
    }

    #[test]
    fn compute_dtlto_limits_honors_zero_disabled_default_floor_and_max_cap() {
        let policy = CgroupResourcePolicy::default();
        assert!(policy.has_per_job_memory_limits());

        // Default 4 GiB with bitcode_job_pids = 64.
        assert_eq!(
            policy.compute_dtlto_limits(None, 0),
            CgroupJobLimits {
                memory_max_bytes: 4 * GIB,
                pids_max: 64,
            }
        );

        // min_memory_bytes = 8 GiB OOM retry escalation.
        assert_eq!(
            policy.compute_dtlto_limits(None, 8 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 8 * GIB,
                pids_max: 64,
            }
        );

        // Escalation above max_job_memory_bytes (32 GiB) clamps to max_job_memory_bytes.
        assert_eq!(
            policy.compute_dtlto_limits(None, 48 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 32 * GIB,
                pids_max: 64,
            }
        );

        // Parent jobs/memory.max cap clamps and aligns down to 4 KiB page boundary.
        assert_eq!(
            policy.compute_dtlto_limits(Some(6 * GIB + 1234), 8 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 6 * GIB,
                pids_max: 64,
            }
        );

        // dtlto_job_memory_bytes == 0 disables DTLTO memory limit regardless of floor or parent cap.
        let disabled_dtlto = CgroupResourcePolicy {
            dtlto_job_memory_bytes: 0,
            ..policy
        };
        assert_eq!(
            disabled_dtlto.compute_dtlto_limits(Some(6 * GIB), 8 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 0,
                pids_max: 64,
            }
        );

        // Only dtlto_job_memory_bytes > 0 still reports has_per_job_memory_limits() == true,
        // and max_job_memory_bytes == 0 leaves floor uncapped except for jobs_memory_max_bytes.
        let dtlto_only = CgroupResourcePolicy {
            max_job_memory_bytes: 0,
            bitcode_job_memory_bytes: 0,
            dtlto_job_memory_bytes: 4 * GIB,
            ..policy
        };
        assert!(dtlto_only.has_per_job_memory_limits());
        assert_eq!(
            dtlto_only.compute_dtlto_limits(None, 24 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 24 * GIB,
                pids_max: 64,
            }
        );
        assert_eq!(
            dtlto_only.compute_dtlto_limits(Some(10 * GIB + 512), 24 * GIB),
            CgroupJobLimits {
                memory_max_bytes: 10 * GIB,
                pids_max: 64,
            }
        );
    }
}
