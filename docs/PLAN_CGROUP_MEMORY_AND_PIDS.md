# Plan: Cgroup v2 Memory & PIDs Limits + Parent `jobs/` RAM Shield

## Summary

Extend the Linux cgroup v2 worker isolation layer (`src/worker/cgroup.rs`) from CPU-only (`cpu.max` / `CPUQuota`) to full per-job memory and PIDs containment (`memory.max`, `memory.swap.max=0`, `memory.oom.group=1`, `pids.max` on `Direct`; `MemoryMax`, `MemorySwapMax=0`, `OOMPolicy=kill`, `TasksMax` on `SystemdUserScope`), add a parent `<root>/jobs/memory.max` aggregate RAM shield (default 85% of effective host/container RAM, reserving 15% for the worker process, kernel, and SSH), enforce monotonic RAM/PIDs scaling across mid-job CPU reclaim (never shrink RAM/PIDs) and link-time re-boost (raise RAM/PIDs alongside CPU), and surface clean OOM-kill diagnostics (`exit_code: 137`, `"shardc: compilation exceeded worker memory limit (X MiB)"`) without penalizing the worker or retrying an OOM-bomb across the fleet.

## Prerequisites

- Repository `many-rusts` at `main` (`>= 54c53a2`, with `docs/PLAN_CPU_BUDGET_AND_CGROUP.md` merged).
- Linux build/test host (`big-server-vm`) with cgroup v2 unified hierarchy, `bwrap`, `systemd-run`/`systemctl` user session (and `systemd-run --user --scope --quiet --collect -p Delegate=yes` for `Direct` cgroup v2 tests).
- Never run `cargo`/`rustc` on `ragnarok` — sync and build/test on `big-server-vm` under `flock /tmp/mr-big-build.lock` with `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`.

## Read First

- `src/config.rs` (`L15-35`, `L240-295`, `L655-865`, `L1180-1235`)
- `src/worker/cgroup.rs` (`L1-978`)
- `src/worker/bwrap.rs` (`L1-40`, `L338-600`, `L755-855`)
- `src/worker/executor.rs` (`L740-840`, `L2045-2165`, `L2450-2505`, `L2970-3180`, `L7807-7915`)
- `src/worker/runner.rs` (`L1825-1850`, `L4465-4610`)
- `tests/cpu_budget_and_cgroup_e2e.rs` (`L255-285`, `L1600-1670`, `L2620-2650`)
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs` (`L1150-1215`)

## What It Is, and What It Is Not

**What works when done:**
- Every `linux-ns` job running under cgroup v2 (`Direct` or `SystemdUserScope`) enforces slot-scaled `memory.max` (`base + slots * per_slot`, clamped to `max_job_memory_bytes` and to the parent `jobs/memory.max` cap), `memory.swap.max = 0`, `memory.oom.group = 1` (`OOMPolicy=kill`), and slot-scaled `pids.max` (`base + slots * per_slot`, clamped to `max_job_pids`).
- Bitcode CGU helper sandboxes (`run_bwrap_bitcode_compile_with_cgroup`) enforce dedicated `bitcode_job_memory_bytes` (default `2 GiB`) and `bitcode_job_pids` (default `64`).
- Under `Direct` cgroup v2 (`Delegate=yes` or explicit `--cgroup-root`), `probe_direct` computes `min(MemTotal from /proc/meminfo, finite ancestor memory.max)` and writes `floor(ceiling * jobs_memory_max_fraction)` (default `0.85`, page-aligned down) to `<root>/jobs/memory.max` and `"0\n"` to `<root>/jobs/memory.swap.max` (or resets `<root>/jobs/memory.max` to `"max\n"` when `jobs_memory_max_fraction == 0.0`).
- Mid-job CPU reclamation (`10 -> 2` slots) shrinks ONLY `cpu.max` / `CPUQuota` and NEVER shrinks `memory.max` or `pids.max`.
- Link-time re-boost (`1 -> 8` slots for `rust-lld`) monotonically raises `memory.max` and `pids.max` (before or atomically with raising `cpu.max`) so large binary links get up to `14–16 GiB` RAM and `192+` threads. Unlimited (`0`) limits are never tightened during `update_cpu_slots`.
- When a `rustc` / `rust-lld` / proc-macro job is OOM-killed inside a job cgroup (whether by its per-job `memory.max` or by the parent `jobs/memory.max` shield), the worker detects it before tearing down the cgroup (`<dir>/memory.events` `oom_kill > 0 || oom_group_kill > 0` on `Direct`; `SIGKILL`/exit `137` with `applied_memory_max_bytes > 0` on `SystemdScope`), appends `"shardc: compilation exceeded worker memory limit (X MiB)\n"` to `stderr`, and returns `ExecutionOutcome::Completed { exit_code: 137 }` (not cached, not retried on another worker, no worker speed-score penalty).
- Fork-bombing proc-macros hit `EAGAIN` from `pids.max` without destabilizing the worker or host.

**What is out of scope:**
- Disk/I/O throttling (`io.max` — `RLIMIT_FSIZE` and tmpfs size caps already bound disk writes).
- Per-tenant/plan memory quotas from the coordinator (all limits are worker-local config/policy in this plan).
- New CLI flags in `src/cli.rs` (matches `max_job_fsize_bytes`: configured via TOML `[worker]` and `SHARDC_WORKER_*` env vars).
- Non-Linux memory/PIDs limits (`WorkerSandboxMode::LinuxNs` is Linux-only).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | **Option 3 (approved by user):** Slot-scaled per-job `memory.max` (`2 GiB + 1.5 GiB * slots`, cap `16 GiB`, bitcode `2 GiB`) + `memory.swap.max=0` + `memory.oom.group=1` + `pids.max` (`64 + 16 * slots`, cap `512`, bitcode `64`) + monotonic RAM/PIDs scaling + clean OOM diagnostics + parent `<root>/jobs/memory.max` shield (`0.85` of effective host/container RAM). |
| D2 | **Monotonic memory/PIDs:** Never shrink `memory.max` or `pids.max` during mid-job CPU reclaim (shrinking RAM while `rustc` holds AST/MIR causes false OOM kills), and never tighten an unlimited (`0`) cgroup; DO raise finite limits monotonically on link-time re-boost (`update_cpu_slots`). |
| D3 | **OOM returns `Completed { exit_code: 137 }`, not `ExecutionError`:** Avoids penalizing worker `speed_score`, avoids retrying an OOM-bomb onto a second worker, never caches in ActionCache (`exit_code != 0`), avoids `lease.release_abnormal()` (which triggers on `101`), and avoids false `LinkFallback` when `rust-lld` OOMs. |
| D4 | **Keep `PartialEq, Eq` on `CgroupCpuController` / `WorkerSandboxMode`:** Store `jobs_memory_max_bps: u16` (basis points `0..=10_000`) inside `CgroupResourcePolicy` while exposing human-friendly `jobs_memory_max_fraction: f64` in `WorkerConfig` TOML/env. |
| D5 | **Controller availability:** `probe_direct` checks `cgroup.controllers` for `cpu` plus `memory` (when any memory limit or parent shield is enabled) and `pids` (when any pids limit is enabled); `memory.swap.max` and `memory.oom.group` tolerate `ErrorKind::NotFound` on kernels lacking those files while failing on real I/O errors. `probe_systemd_user_scope` tries all enabled properties in one `systemd-run` probe first, falling back to probing optional `MemorySwapMax=0` / `OOMPolicy=kill` only if the combined probe exits non-zero (while failing fast on spawn/5s timeout). |

## Versions

No new crate dependencies.

## Phase Dependency Graph

```text
Phase 1 (src/config.rs, src/worker/cgroup.rs, src/worker/executor.rs[2 test literals])
   │
   ▼
Phase 2 (src/worker/runner.rs, src/worker/bwrap.rs, src/worker/executor.rs)
   │
   ▼
Phase 3 (tests/cgroup_memory_and_pids_e2e.rs)
```

Phases run sequentially in a single worktree `.claude/worktrees/cgroup-mem-pids` on branch `feat/cgroup-mem-pids` (Phase 2 depends on Phase 1's types/methods; Phase 3 tests Phase 1 + Phase 2 end-to-end).

---

## Phase 1: Worker Memory & PIDs Config + Cgroup v2 Enforcement & Parent RAM Shield

### Goal
Add validated memory/PIDs worker configuration in `src/config.rs` and implement slot-scaled `memory.max` / `memory.swap.max=0` / `memory.oom.group=1` / `pids.max`, monotonic RAM/PIDs raising in `JobCgroupGuard::update_cpu_slots`, OOM detection (`oom_kill_limit_bytes`), and the parent `<root>/jobs/memory.max` aggregate RAM shield in `src/worker/cgroup.rs`.

### Edit
- `src/config.rs`
- `src/worker/cgroup.rs`
- `src/worker/executor.rs` *(ONLY the two `JobCgroupGuard::Direct` test struct literals and assertions in `lld_boost_ipc_raises_cgroup_pauses_reclaim_and_rolls_back_on_error` at `L7817-7876` so `cargo test --lib` compiles cleanly in Phase 1)*

### Contracts

#### 1. `src/config.rs` constants & `WorkerConfig` fields

Add constants alongside `DEFAULT_MAX_JOB_FSIZE_BYTES`:
```rust
pub const DEFAULT_JOB_MEMORY_BASE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const DEFAULT_JOB_MEMORY_PER_SLOT_BYTES: u64 = 1536 * 1024 * 1024; // 1.5 GiB
pub const DEFAULT_MAX_JOB_MEMORY_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const DEFAULT_BITCODE_JOB_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MIN_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
pub const DEFAULT_JOBS_MEMORY_MAX_FRACTION: f64 = 0.85;
pub const MIN_JOBS_MEMORY_MAX_FRACTION: f64 = 0.10;
pub const MAX_JOBS_MEMORY_MAX_FRACTION: f64 = 0.95;
pub const DEFAULT_JOB_PIDS_BASE: u32 = 64;
pub const DEFAULT_JOB_PIDS_PER_SLOT: u32 = 16;
pub const DEFAULT_MAX_JOB_PIDS: u32 = 512;
pub const DEFAULT_BITCODE_JOB_PIDS: u32 = 64;
pub const MIN_JOB_PIDS: u32 = 8;
```

Add fields to `WorkerConfig` (with corresponding defaults in `impl Default for WorkerConfig`):
```rust
    pub job_memory_base_bytes: u64,
    pub job_memory_per_slot_bytes: u64,
    pub max_job_memory_bytes: u64,
    pub bitcode_job_memory_bytes: u64,
    pub jobs_memory_max_fraction: f64,
    pub job_pids_base: u32,
    pub job_pids_per_slot: u32,
    pub max_job_pids: u32,
    pub bitcode_job_pids: u32,
```

Env var overrides in `Config::load_with_env`:
- `SHARDC_WORKER_JOB_MEMORY_BASE_BYTES` -> `parse_env_int` (`u64`)
- `SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES` -> `parse_env_int` (`u64`)
- `SHARDC_WORKER_MAX_JOB_MEMORY_BYTES` -> `parse_env_int` (`u64`)
- `SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES` -> `parse_env_int` (`u64`)
- `SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION` -> `parse_env_f64` (`f64`)
- `SHARDC_WORKER_JOB_PIDS_BASE` -> `parse_env_int` (`u32`)
- `SHARDC_WORKER_JOB_PIDS_PER_SLOT` -> `parse_env_int` (`u32`)
- `SHARDC_WORKER_MAX_JOB_PIDS` -> `parse_env_int` (`u32`)
- `SHARDC_WORKER_BITCODE_JOB_PIDS` -> `parse_env_int` (`u32`)

Validation in `Config::load_with_env` (after env overrides):
```rust
        if config.worker.max_job_memory_bytes > 0 {
            anyhow::ensure!(
                config.worker.max_job_memory_bytes >= MIN_JOB_MEMORY_BYTES,
                "worker.max_job_memory_bytes ({}) must be 0 (disabled) or >= {MIN_JOB_MEMORY_BYTES} bytes",
                config.worker.max_job_memory_bytes
            );
            let one_slot_mem = config
                .worker
                .job_memory_base_bytes
                .saturating_add(config.worker.job_memory_per_slot_bytes)
                .min(config.worker.max_job_memory_bytes);
            anyhow::ensure!(
                one_slot_mem >= MIN_JOB_MEMORY_BYTES,
                "effective 1-slot worker job memory limit ({one_slot_mem} bytes) must be >= {MIN_JOB_MEMORY_BYTES} bytes when worker.max_job_memory_bytes > 0"
            );
        }
        if config.worker.bitcode_job_memory_bytes > 0 {
            anyhow::ensure!(
                config.worker.bitcode_job_memory_bytes >= MIN_JOB_MEMORY_BYTES,
                "worker.bitcode_job_memory_bytes ({}) must be 0 (disabled) or >= {MIN_JOB_MEMORY_BYTES} bytes",
                config.worker.bitcode_job_memory_bytes
            );
        }
        let jobs_mem_frac = config.worker.jobs_memory_max_fraction;
        anyhow::ensure!(
            jobs_mem_frac.is_finite()
                && (jobs_mem_frac == 0.0
                    || (MIN_JOBS_MEMORY_MAX_FRACTION..=MAX_JOBS_MEMORY_MAX_FRACTION)
                        .contains(&jobs_mem_frac)),
            "invalid worker.jobs_memory_max_fraction ({jobs_mem_frac}): expected 0.0 (disabled) or {MIN_JOBS_MEMORY_MAX_FRACTION}..={MAX_JOBS_MEMORY_MAX_FRACTION}"
        );
        if config.worker.max_job_pids > 0 {
            anyhow::ensure!(
                config.worker.max_job_pids >= MIN_JOB_PIDS,
                "worker.max_job_pids ({}) must be 0 (disabled) or >= {MIN_JOB_PIDS}",
                config.worker.max_job_pids
            );
            let one_slot_pids = config
                .worker
                .job_pids_base
                .saturating_add(config.worker.job_pids_per_slot)
                .min(config.worker.max_job_pids);
            anyhow::ensure!(
                one_slot_pids >= MIN_JOB_PIDS,
                "effective 1-slot worker job pids limit ({one_slot_pids}) must be >= {MIN_JOB_PIDS} when worker.max_job_pids > 0"
            );
        }
        if config.worker.bitcode_job_pids > 0 {
            anyhow::ensure!(
                config.worker.bitcode_job_pids >= MIN_JOB_PIDS,
                "worker.bitcode_job_pids ({}) must be 0 (disabled) or >= {MIN_JOB_PIDS}",
                config.worker.bitcode_job_pids
            );
        }
```

#### 2. `src/worker/cgroup.rs` types, pure helpers, and public API

All pure helpers are `pub fn` at module level (outside `#[cfg(target_os = "linux")]`) so they compile and run unit tests cleanly on every platform with zero `dead_code` warnings:

```rust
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
            jobs_memory_max_bps,
            job_pids_base: cfg.job_pids_base,
            job_pids_per_slot: cfg.job_pids_per_slot,
            max_job_pids: cfg.max_job_pids,
            bitcode_job_pids: cfg.bitcode_job_pids,
        }
    }

    pub fn has_per_job_memory_limits(&self) -> bool {
        self.max_job_memory_bytes > 0 || self.bitcode_job_memory_bytes > 0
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
        let slots = cpu_slots.max(1);
        let memory_max_bytes = if self.max_job_memory_bytes == 0 {
            0
        } else {
            let raw = self
                .job_memory_base_bytes
                .saturating_add(u64::from(slots).saturating_mul(self.job_memory_per_slot_bytes));
            let base_limit = if raw == 0 {
                self.max_job_memory_bytes
            } else {
                raw.min(self.max_job_memory_bytes)
            };
            let ceiling = match jobs_memory_max_bytes {
                Some(p) if p > 0 => p,
                _ => u64::MAX,
            };
            align_memory_limit_down(base_limit, ceiling)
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

/// Parses `MemTotal: <N> <unit>` from `/proc/meminfo` into bytes.
pub fn parse_meminfo_total_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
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
```

Updated `CgroupCpuController` and `JobCgroupGuard`:
```rust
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
```
*(On `#[cfg(not(target_os = "linux"))]`, `JobCgroupGuard` provides:
- `pub async fn update_cpu_slots(&self, _new_cpu_slots: u32) -> anyhow::Result<bool> { Ok(false) }`
- `pub fn oom_kill_limit_bytes(&self, _status: std::process::ExitStatus) -> Option<u64> { None }`
- `pub fn applied_memory_max_bytes(&self) -> u64 { 0 }`
- `pub fn applied_pids_max(&self) -> u32 { 0 }`)*

Internal Linux backend structs inside `mod linux_impl` (so every helper takes <= 5 arguments — zero `clippy::too_many_arguments` warnings):
```rust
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
```

Public methods on `CgroupCpuController`:
- `pub fn probe(mode: &str, explicit_root: Option<&Path>) -> anyhow::Result<Self>` — delegates to `Self::probe_with_policy(mode, explicit_root, CgroupResourcePolicy::default())`.
- `pub fn probe_with_policy(mode: &str, explicit_root: Option<&Path>, policy: CgroupResourcePolicy) -> anyhow::Result<Self>` (in the `#[cfg(not(target_os = "linux"))]` branch, include `let _ = policy;`).
- `pub fn jobs_memory_max_bytes(&self) -> Option<u64>` — matches explicitly like `backend_name` (`Self::Disabled => None`, `#[cfg(target_os = "linux")] Self::Direct { jobs_memory_max_bytes, .. } => *jobs_memory_max_bytes`, `#[cfg(target_os = "linux")] Self::SystemdUserScope { .. } => None`) to avoid non-Linux `clippy::match_single_binding`.
- `pub fn format_systemd_memory_max(bytes: u64) -> String` — `format!("MemoryMax={bytes}")`.
- `pub fn format_systemd_tasks_max(pids: u32) -> String` — `format!("TasksMax={pids}")`.
- `pub fn wrap_bwrap_command(&self, cpu_slots: u32, bwrap_bin: &Path, bwrap_args: &[std::ffi::OsString]) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>` — applies `policy.compute_rustc_limits(cpu_slots, jobs_memory_max_bytes)`.
- `pub fn wrap_bwrap_bitcode_command(&self, bwrap_bin: &Path, bwrap_args: &[std::ffi::OsString]) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>` — applies `cpu_slots = 1` and `policy.compute_bitcode_limits(jobs_memory_max_bytes)`.

Public methods on `JobCgroupGuard`:
- `pub fn applied_memory_max_bytes(&self) -> u64`
- `pub fn applied_pids_max(&self) -> u32`
- `pub async fn update_cpu_slots(&self, new_cpu_slots: u32) -> anyhow::Result<bool>`:
  - Computes `target = policy.compute_rustc_limits(new_cpu_slots, jobs_memory_max_bytes)` (`None` for `SystemdScope`).
  - Reads `applied_mem = applied_memory_max_bytes.load(Ordering::Acquire)` and `applied_pids = applied_pids_max.load(Ordering::Acquire)`.
  - **Monotonic rule (never shrink, never tighten an unlimited `0` cgroup):**
    - `raise_mem = (applied_mem > 0 && target.memory_max_bytes > applied_mem).then_some(target.memory_max_bytes)`
    - `raise_pids = (applied_pids > 0 && target.pids_max > applied_pids).then_some(target.pids_max)`
  - On `Direct`:
    1. If `let Some(mem) = raise_mem`: write `format!("{mem}\n")` to `<dir>/memory.max` and store `applied_memory_max_bytes.store(mem, Ordering::Release)`.
    2. If `let Some(pids) = raise_pids`: write `format!("{pids}\n")` to `<dir>/pids.max` and store `applied_pids_max.store(pids, Ordering::Release)`.
    3. Write `CgroupCpuController::format_cpu_max(new_cpu_slots)` to `<dir>/cpu.max`.
    4. Return `Ok(true)`.
  - On `SystemdScope`:
    1. Build one `systemctl --user --runtime set-property <unit_name> CPUQuota=<k*100>%` command, appending `MemoryMax=<mem>` if `raise_mem` is `Some(mem)` and `TasksMax=<pids>` if `raise_pids` is `Some(pids)`.
    2. On `status.success()`: store updated `applied_memory_max_bytes` / `applied_pids_max` (for whichever were raised) and return `Ok(true)`.
- `pub fn oom_kill_limit_bytes(&self, status: std::process::ExitStatus) -> Option<u64>`:
  - If `status.success()` -> `return None`.
  - On `Direct`:
    - Reads `<dir>/memory.events`; if `Ok(contents)` and `parse_memory_events_oom_killed(&contents)`:
      - `let applied = applied_memory_max_bytes.load(Ordering::Acquire);`
      - Returns `Some(if applied > 0 { applied } else { jobs_memory_max_bytes.unwrap_or(0) })`.
    - Otherwise `None`.
  - On `SystemdScope`:
    - Uses `std::os::unix::process::ExitStatusExt as _`.
    - `let applied_mem = applied_memory_max_bytes.load(Ordering::Acquire);`
    - If `applied_mem > 0 && (status.signal() == Some(libc::SIGKILL) || status.code() == Some(137))` -> `Some(applied_mem)`, else `None`.

### Steps
1. In `src/config.rs`, add the constants, `WorkerConfig` fields, `Default` values, `SHARDC_WORKER_*` env var parsing, and 1-slot + absolute validation bounds from Contracts #1.
2. In `src/worker/cgroup.rs`, add `CgroupJobLimits`, `CgroupResourcePolicy`, `align_memory_limit_down`, `compute_jobs_memory_max_bytes`, `parse_meminfo_total_bytes`, and `parse_memory_events_oom_killed` at module level per Contracts #2.
3. Update `CgroupCpuController` and `JobCgroupGuard` enum variants, and update all exhaustive pattern matches in `src/worker/cgroup.rs` (`Drop` at `L86`, `update_cpu_slots` at `L129`, and `live_update_cpu_slots_shrinks_running_cgroup` at `L929-932`).
4. Update `linux_impl::probe_direct(explicit_root: Option<&Path>, policy: CgroupResourcePolicy) -> anyhow::Result<(PathBuf, Option<u64>)>`:
   - Resolve `container_root`:
     - If `explicit_root.is_some()`: validate non-empty and use `explicit_root`.
     - Else resolve `self_dir = resolve_self_cgroup_dir()?`. If `self_dir.file_name() == Some(OsStr::new("worker")) && self_dir.parent().is_some_and(|p| p.join("jobs").is_dir())`, use `container_root = self_dir.parent().unwrap().to_path_buf()`, else `container_root = self_dir`.
   - Build `required: Vec<&str>` = `["cpu"]` + (`"memory"` if `policy.wants_memory_controller()`) + (`"pids"` if `policy.wants_pids_controller()`).
   - Verify EVERY controller in `required` appears in `container_root/cgroup.controllers`.
   - Compute `missing_root: Vec<&str>` not yet present in `container_root/cgroup.subtree_control`. If `!missing_root.is_empty()`:
     - Run the existing `cgroup.procs` check / self-PID relocation into `container_root/worker` (with exact same rollback on failure if `subtree_control` write fails!), writing `missing_root` formatted as `"+cpu +memory +pids\n"`.
   - Create `jobs_dir = container_root.join("jobs")` if needed (`create_dir_all`).
   - Compute `missing_jobs: Vec<&str>` not yet present in `jobs_dir/cgroup.subtree_control`. If `!missing_jobs.is_empty()`: write `+...` to `jobs_dir/cgroup.subtree_control`.
   - Parent RAM shield:
     - If `policy.jobs_memory_max_bps > 0`:
       - Compute `ceiling = effective_memory_ceiling_bytes(&container_root)?`: reads `/proc/meminfo` (errors if unreadable or missing `MemTotal`), then walks from `container_root` up to (not including) `/sys/fs/cgroup`, skipping any unreadable/missing `memory.max` files and taking `ceiling.min(limit)` for every finite positive `u64` value (`!= "max"`).
       - Compute `cap = compute_jobs_memory_max_bytes(ceiling, policy.jobs_memory_max_bps).ok_or_else(...)`.
       - Write `format!("{cap}\n")` to `jobs_dir.join("memory.max")`.
       - Write `"0\n"` to `jobs_dir.join("memory.swap.max")` (ignoring `ErrorKind::NotFound`, failing on other errors).
       - Record `jobs_memory_max_bytes = Some(cap)`.
     - Else (`policy.jobs_memory_max_bps == 0`):
       - If `jobs_dir.join("memory.max").exists()`: best-effort write `"max\n"` to `jobs_dir.join("memory.max")` (ignoring `NotFound`/`PermissionDenied`) so restarting a worker with `jobs_memory_max_fraction = 0.0` clears any stale finite shield cap.
       - Record `jobs_memory_max_bytes = None`.
   - Probe child `.probe-<pid>-<seq>` under `jobs_dir`:
     - Write & readback `cpu.max` (`100000 100000`).
     - If `policy.has_per_job_memory_limits()`: compute test value `let test_mem = { let r = policy.compute_rustc_limits(1, jobs_memory_max_bytes).memory_max_bytes; let b = policy.compute_bitcode_limits(jobs_memory_max_bytes).memory_max_bytes; if r > 0 { r } else if b > 0 { b } else { crate::config::MIN_JOB_MEMORY_BYTES } };`, write `format!("{test_mem}\n")` to `probe_dir/memory.max`, verify readback parses to a finite positive `u64` `<= test_mem` (tolerating 16 KiB/64 KiB kernel page rounding on aarch64); write `"0\n"` to `probe_dir/memory.swap.max` (ignore `NotFound`); write `"1\n"` to `probe_dir/memory.oom.group` (ignore `NotFound`).
     - If `policy.wants_pids_controller()`: compute test value `let test_pids = { let r = policy.compute_rustc_limits(1, jobs_memory_max_bytes).pids_max; let b = policy.compute_bitcode_limits(jobs_memory_max_bytes).pids_max; if r > 0 { r } else if b > 0 { b } else { crate::config::MIN_JOB_PIDS } };`, write `format!("{test_pids}\n")` to `probe_dir/pids.max`, verify readback parses to `test_pids`.
     - Always remove `probe_dir` before returning `probe_res?`.
   - Return `Ok((jobs_dir, jobs_memory_max_bytes))`.
5. Update `linux_impl::probe_systemd_user_scope(policy: CgroupResourcePolicy) -> anyhow::Result<SystemdUserScopeProbe>`:
   - Extract `run_systemd_probe(systemd_run_bin: &Path, props: &[&str]) -> anyhow::Result<bool>` using the existing 5s timeout, `.env_clear()`, and `SYSTEMD_PRESERVED_ENV_VARS`. Returns `Ok(status.success())` on normal exit, and `Err(...)` on spawn error or 5s timeout (so a hung D-Bus session fails fast in 5s rather than retrying 4 times).
   - Build mandatory probe props: `["CPUQuota=100%"]` + (`"MemoryMax=67108864"` if `policy.has_per_job_memory_limits()`) + (`"TasksMax=64"` if `policy.wants_pids_controller()`).
   - If `policy.has_per_job_memory_limits()`:
     - First try one combined probe with `mandatory + ["MemorySwapMax=0", "OOMPolicy=kill"]`. If `Ok(true)` -> `(supports_memory_swap_max = true, supports_oom_policy = true)` in a single subprocess!
     - Else if `Ok(false)`: run `mandatory` alone (`anyhow::ensure!(run_systemd_probe(...)?, ...)`), then individually probe `mandatory + ["MemorySwapMax=0"]` and `mandatory + ["OOMPolicy=kill"]` to set the two booleans.
   - Else run `mandatory` alone (`anyhow::ensure!(run_systemd_probe(...)?, ...)`), with `(false, false)`.
   - Locate `systemctl` as before and return `Ok(SystemdUserScopeProbe { ... })`.
6. Update `linux_impl::wrap_direct(cfg: &DirectWrapConfig<'_>, cpu_slots: u32, limits: CgroupJobLimits, bwrap_bin: &Path, bwrap_args: &[OsString])` and `linux_impl::wrap_systemd_user_scope(cfg: &SystemdWrapConfig<'_>, cpu_slots: u32, limits: CgroupJobLimits, bwrap_bin: &Path, bwrap_args: &[OsString])`:
   - `wrap_direct`: writes `cpu.max`; if `limits.memory_max_bytes > 0`: writes `memory.max` and `"0\n"` to `memory.swap.max` (ignore `NotFound`); if `limits.memory_max_bytes > 0 || cfg.jobs_memory_max_bytes.is_some()`: writes `"1\n"` to `memory.oom.group` (ignore `NotFound`, so parent-shield-only OOM kills the whole job cgroup atomically!); if `limits.pids_max > 0`: writes `pids.max`; opens `cgroup.procs` with `O_CLOEXEC`. Any setup failure removes `job_dir` and returns `Err`.
   - `wrap_systemd_user_scope`: adds `-p CPUQuota=...`; if `limits.memory_max_bytes > 0`: adds `-p MemoryMax=...`, plus `-p MemorySwapMax=0` if `cfg.supports_memory_swap_max`, plus `-p OOMPolicy=kill` if `cfg.supports_oom_policy`; if `limits.pids_max > 0`: adds `-p TasksMax=...`.
7. Implement monotonic `JobCgroupGuard::update_cpu_slots` and `JobCgroupGuard::oom_kill_limit_bytes` per Contracts #2.
8. Update the two `JobCgroupGuard::Direct { ... }` test literals in `src/worker/executor.rs` (`L7817` and `L7873`) to supply the new fields (`policy`, `jobs_memory_max_bytes: None`, `applied_memory_max_bytes` initialized to 2-slot limit, `applied_pids_max` initialized to 2-slot limit), and assert in `lld_boost_ipc_raises_cgroup_pauses_reclaim_and_rolls_back_on_error` that `cg_dir/memory.max` and `cg_dir/pids.max` were raised from 2-slot limits to 6-slot limits!

### Tests
- In `src/config.rs`:
  - `worker_cgroup_memory_and_pids_config_defaults_toml_env_and_validation`: verifies all 9 defaults, TOML parsing, all 9 `SHARDC_WORKER_*` env overrides, `0` / `0.0` disabling, and rejection of invalid bounds (`max_job_memory_bytes = 1024`, sub-minimum 1-slot memory `max = 16 GiB, base = 1024, per_slot = 0`, `bitcode_job_memory_bytes = 1024`, `jobs_memory_max_fraction` = `-0.1`, `0.05`, `0.99`, `NaN`, `max_job_pids = 4`, sub-minimum 1-slot pids `max = 512, base = 1, per_slot = 0`, `bitcode_job_pids = 3`).
- In `src/worker/cgroup.rs`:
  - `resource_policy_limits_and_parsers` *(un-gated, runs on all OSes)*: verifies `compute_rustc_limits` for 0/1/4/8/12/16 slots (with & without parent cap, with `Some(0)` parent cap ignored, with `max=0` disabled, page alignment down), `compute_bitcode_limits`, `compute_jobs_memory_max_bytes` (`bps=0 => None`, `1000..=9500` clamp, page alignment down, floor/ceiling clamping), `parse_meminfo_total_bytes`, and `parse_memory_events_oom_killed` (`oom_kill 1` -> true, `oom_group_kill 1` -> true, `oom 1` alone -> false, `0` -> false).
  - `cgroup_v2_enforces_memory_max_oom_kill_and_detects_oom` (`#[cfg(target_os = "linux")]`): probes with default `jobs_memory_max_bps = 8500` and tight `max_job_memory_bytes = 32 MiB`, spawns a `bwrap` child running `/usr/bin/python3 -c 'b = bytearray(96 * 1024 * 1024); b[::4096] = b"\x01" * (len(b) // 4096); print(len(b))'` (dirtying every 4 KiB page to defeat zero-page demand paging), asserts `!out.status.success()` and `guard.oom_kill_limit_bytes(out.status) == Some(32 * 1024 * 1024)`.
  - `cgroup_v2_bitcode_limits_enforce_dedicated_cap_and_detect_oom` (`#[cfg(target_os = "linux")]`): probes with `max_job_memory_bytes = 512 MiB`, `bitcode_job_memory_bytes = 32 MiB`, `max_job_pids = 128`, `bitcode_job_pids = 16`, calls `wrap_bwrap_bitcode_command`, asserts `guard.applied_memory_max_bytes() == 32 * 1024 * 1024` and `guard.applied_pids_max() == 16`, runs the same 96 MiB page-dirtying allocator, and asserts `guard.oom_kill_limit_bytes(out.status) == Some(32 * 1024 * 1024)`.
  - `cgroup_v2_enforces_pids_max_fork_bomb_containment` (`#[cfg(target_os = "linux")]`): probes with `max_job_pids = 16`, spawns a `bwrap` child running `python3` attempting `40` `os.fork()` calls (keeping children alive until the loop ends, catching `BlockingIOError`), asserts fork hits `EAGAIN` before 40 and exits cleanly.
  - `cgroup_v2_update_cpu_slots_is_monotonic_for_memory_and_pids` (`#[cfg(target_os = "linux")]`): probes with `job_memory_base_bytes = 64 MiB`, `job_memory_per_slot_bytes = 64 MiB`, `max_job_memory_bytes = 512 MiB`, `job_pids_base = 32`, `job_pids_per_slot = 16`, `max_job_pids = 256`; wraps a `sleep 10` `bwrap` job at `4` slots (`320 MiB`, `96` pids); uses the `20 × 50ms` retry loop on the first `update_cpu_slots(1)` -> asserts `cpu.max`/`CPUQuota` shrank to 1 CPU while `memory.max`/`MemoryMax` stayed `320 MiB` and `pids.max`/`TasksMax` stayed `96`; then calls `update_cpu_slots(6)` -> asserts `cpu.max`/`CPUQuota` rose to 6 CPUs AND `memory.max`/`MemoryMax` rose to `448 MiB` AND `pids.max`/`TasksMax` rose to `128`.
  - `cgroup_v2_direct_parent_jobs_memory_shield` (`#[cfg(target_os = "linux")]`): when `CgroupCpuController::probe("required", None)` returns `Direct { jobs_dir, .. }`, creates an isolated child cgroup `<jobs_dir>/shield-test-<pid>-<seq>` with an RAII `Drop` cleanup guard that calls `std::fs::remove_dir(test_root.join("jobs"))` before `std::fs::remove_dir(&test_root)`, writes `64 MiB` to `<test_root>/memory.max`, calls `CgroupCpuController::probe_with_policy("required", Some(&test_root), policy_with_50pct)`, asserts `controller.jobs_memory_max_bytes() == Some(32 * 1024 * 1024)` and `<test_root>/jobs/memory.max` reads `33554432`; then re-probes with `jobs_memory_max_bps = 0` and verifies `<test_root>/jobs/memory.max` resets to `max` and `jobs_memory_max_bytes() == None`. (Outside `Delegate=yes`, verifies `SystemdUserScope` returns `jobs_memory_max_bytes() == None`.)

### Done When
On `big-server-vm` (under `flock /tmp/mr-big-build.lock`, with `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, unset `RUSTC_WRAPPER`/`RUSTC_WORKSPACE_WRAPPER`/`RUSTUP_TOOLCHAIN`, toolchain `1.99.1` on `PATH`):
1. `cargo test --lib config::tests::worker_cgroup_memory_and_pids_config_defaults_toml_env_and_validation` passes.
2. `cargo test --lib worker::cgroup::tests` passes BOTH normally (`SystemdUserScope`) AND inside `systemd-run --user --scope --quiet --collect -p Delegate=yes -- ...` (`Direct` cgroup v2)!
3. `cargo test --lib worker::executor::tests::lld_boost_ipc_raises_cgroup_pauses_reclaim_and_rolls_back_on_error` passes.
4. `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(worker): enforce cgroup v2 memory.max, pids.max, and parent jobs RAM shield`

---

## Phase 2: Worker Wiring — Runner Policy, Bitcode Limits, and Clean OOM-Kill Diagnostics

### Goal
Wire `CgroupResourcePolicy::from_worker_config` into `src/worker/runner.rs`, apply bitcode-specific cgroup memory/PIDs limits and OOM diagnostics in `src/worker/bwrap.rs`, and return clean user-facing OOM diagnostics (`Completed { exit_code: 137 }`) in `src/worker/executor.rs`.

### Edit
- `src/worker/runner.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`

### Contracts

#### 1. Clean OOM-kill diagnostic format
- In `src/worker/executor.rs`:
  ```rust
  fn format_oom_diagnostic_line(limit_bytes: u64) -> String {
      if limit_bytes > 0 {
          let limit_mib = limit_bytes.div_ceil(1024 * 1024);
          format!("shardc: compilation exceeded worker memory limit ({limit_mib} MiB)\n")
      } else {
          "shardc: compilation exceeded worker memory limit\n".to_string()
      }
  }
  ```
- In `src/worker/bwrap.rs` (`run_bwrap_bitcode_compile_with_cgroup`):
  ```rust
  if let Some(limit_bytes) = cg_guard.as_ref().and_then(|cg| cg.oom_kill_limit_bytes(status)) {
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
  ```

### Steps
1. In `src/worker/runner.rs` (`L1830-1840`):
   - Construct `let cgroup_policy = crate::worker::cgroup::CgroupResourcePolicy::from_worker_config(&config.worker);`.
   - Call `CgroupCpuController::probe_with_policy(&config.worker.cgroup_cpu_mode, config.worker.cgroup_root.as_deref(), cgroup_policy)?`.
   - Update the startup `tracing::info!` to log `backend`, `mode`, `jobs_memory_max_bytes = ?cgroup_cpu.jobs_memory_max_bytes()`, `max_job_memory_bytes = config.worker.max_job_memory_bytes`, and `max_job_pids = config.worker.max_job_pids` with message `"initialized worker cgroup v2 resource controller"`.
2. In `src/worker/bwrap.rs` (`run_bwrap_bitcode_compile_with_cgroup`, `L488` and `L566-577`):
   - Change `let (mut cmd, _cg_guard) = cgroup_cpu.wrap_bwrap_command(1, bwrap_bin, &args)?;` to `let (mut cmd, cg_guard) = cgroup_cpu.wrap_bwrap_bitcode_command(bwrap_bin, &args)?;`.
   - Inside `if !status.success()`, check `cg_guard.as_ref().and_then(|cg| cg.oom_kill_limit_bytes(status))` BEFORE the generic `anyhow::bail!` and bail with the memory-limit diagnostic from Contracts #1 (`cg_guard` stays alive until after this check so `<dir>/memory.events` is intact!).
3. In `src/worker/executor.rs` (`LocalProcessExecutor::execute`, right after draining `stdout` and `stderr_raw` at `L3101` and BEFORE `let Some(exit_code) = status.code()` at `L3103`):
   - Check:
     ```rust
     if !status.success()
         && let Some(limit_bytes) = cgroup_guard
             .as_ref()
             .and_then(|cg| cg.oom_kill_limit_bytes(status))
     {
         if let Some(mut drv) = bc_driver.take() {
             drv.watcher_stop.store(true, Ordering::Release);
             drv.bg_tasks.abort_all();
             while drv.bg_tasks.join_next().await.is_some() {}
         }
         let mut stderr = normalize_worker_stderr(&stderr_raw, sandbox_root_str);
         if is_bitcode_shard && !original_requested_llvm_bc {
             stderr = filter_synthetic_llvm_bc_stderr(&stderr);
         }
         if !stderr.is_empty() && !stderr.ends_with(b"\n") {
             stderr.push(b'\n');
         }
         stderr.extend_from_slice(format_oom_diagnostic_line(limit_bytes).as_bytes());
         return ExecutionOutcome::Completed {
             result: ActionResult {
                 exit_code: 137,
                 stdout,
                 stderr,
                 outputs: Vec::new(),
                 linked_glibc: None,
                 orig_compile_ms: 0,
                 orig_worker_speed_score: 0.0,
             },
             inline_outputs: Vec::new(),
         };
     }
     ```
   - Verify ordering: runs AFTER `stdout_task`/`stderr_task` complete, BEFORE `cgroup_guard` drops, BEFORE `status.code().is_none()`, and BEFORE `bc_lld_swap_err` / `LinkFallback`.
   - `handle_lld_boost_connection` (`L741-837`) already calls `cg.update_cpu_slots(new_slots)`, which via Phase 1 raises `memory.max` and `pids.max` monotonically when `new_slots` increases.
4. Add unit tests in `src/worker/bwrap.rs` and `src/worker/executor.rs`:
   - `src/worker/bwrap.rs`: `bwrap_bitcode_compile_reports_memory_limit_on_oom` (`#[cfg(target_os = "linux")]`): probes `CgroupCpuController::probe_with_policy("required", None, policy_with_bitcode_32m)`, passes a small executable helper script (mode `0o755`) as `helper_exe` that invokes `/usr/bin/python3 -c 'b = bytearray(96 * 1024 * 1024); b[::4096] = b"\x01" * (len(b) // 4096)'`, calls `run_bwrap_bitcode_compile_with_cgroup`, and asserts the returned `Err` contains `"bwrap bitcode helper exceeded worker memory limit (32 MiB)"`.
   - `src/worker/executor.rs`: `linux_ns_executor_oom_kill_returns_completed_137_with_clean_diagnostic` (`#[cfg(target_os = "linux")]`): probes `CgroupCpuController::probe_with_policy("required", None, policy)` (NOT `"auto"`!) with `max_job_memory_bytes = 32 MiB`, `job_memory_base_bytes = 32 MiB`, `job_memory_per_slot_bytes = 0`, runs a fake `rustc_bin` script that writes `"compiling huge_crate...\n"` to stderr, flushes stderr (`sys.stderr.flush()`), and allocates + page-dirties `96 MiB` (`b[::4096] = b"\x01" * (len(b) // 4096)`), asserts `ExecutionOutcome::Completed { result, .. }` with `result.exit_code == 137` and stderr containing both `"compiling huge_crate..."` and `"shardc: compilation exceeded worker memory limit (32 MiB)"`.
   - `src/worker/executor.rs`: `linux_ns_executor_pids_max_contains_fork_bomb_without_crashing_executor` (`#[cfg(target_os = "linux")]`): probes `CgroupCpuController::probe_with_policy("required", None, policy)` with `max_job_pids = 16`, runs a fake `rustc_bin` script that attempts to fork `40` child processes and prints `"FORK_CONTAINED"` when `EAGAIN` occurs, asserts `ExecutionOutcome::Completed { result, .. }` with `result.exit_code == 0` and `"FORK_CONTAINED"` in stdout.

### Tests
- `src/worker/bwrap.rs`:
  - `bwrap_bitcode_compile_reports_memory_limit_on_oom`
- `src/worker/executor.rs`:
  - `linux_ns_executor_oom_kill_returns_completed_137_with_clean_diagnostic`
  - `linux_ns_executor_pids_max_contains_fork_bomb_without_crashing_executor`

### Done When
On `big-server-vm`:
1. `cargo test --lib worker::bwrap::tests::bwrap_bitcode_compile_reports_memory_limit_on_oom` passes (both normal and under `Delegate=yes`).
2. `cargo test --lib worker::executor::tests::linux_ns_executor_oom_kill_returns_completed_137_with_clean_diagnostic` and `linux_ns_executor_pids_max_contains_fork_bomb_without_crashing_executor` pass (both normal and under `Delegate=yes`).
3. `cargo test --lib` passes completely.
4. `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(worker): wire cgroup resource policy, bitcode limits, and clean OOM diagnostics`

---

## Phase 3: End-to-End Integration Test Suite (`tests/cgroup_memory_and_pids_e2e.rs`)

### Goal
Prove full client → coordinator → `linux-ns` worker (`cgroup_cpu_mode = "required"`) memory/PIDs containment, clean OOM diagnostics without worker degradation, monotonic RAM/PIDs link-time scaling, and zero post-shutdown leaks in a dedicated integration test suite.

### Edit
- `tests/cgroup_memory_and_pids_e2e.rs` *(new file)*

### Steps
1. Create `tests/cgroup_memory_and_pids_e2e.rs` starting with `#![cfg(target_os = "linux")]` (so non-Linux `clippy --all-targets -- -D warnings` has zero unused-import warnings).
2. Reuse the exact `TestCoordinator` / `RealWorkerHandle` / `WritableTempDir` / raw `Execute` gRPC patterns from `tests/cpu_budget_and_cgroup_e2e.rs` (`L257`, `L1604-1663`, `L2620-2650`) and `tests/m9b1_worker_sandbox_and_validation_e2e.rs` (`L1156-1215`):
   - Extend `RealWorkerHandle::spawn` to take a `configure_worker: impl FnOnce(&mut shardc::config::WorkerConfig)` callback so each test can configure memory/PIDs limits and `cgroup_root` cleanly.
   - Add a per-test `TestDirectCgroupRoot` RAII helper to avoid parallel-test interference under `Delegate=yes`:
     - Calls `CgroupCpuController::probe("required", None)`.
     - If `Direct { jobs_dir, .. }`: creates a unique child directory `<jobs_dir>/e2e-<test_name>-<pid>-<seq>` (using an `AtomicU64` sequence counter) and returns `Some(root_path)` for `worker.cgroup_root`; its `Drop` removes `<root>/jobs` and `<root>` cleanly.
     - If `SystemdUserScope`: returns `None`.
   - Add a helper `assert_no_leftover_job_cgroups(test_cgroup_root: Option<&Path>)` that, when `Some(root)` is present, polls `<root>/jobs` every `25ms` for up to `500ms` (absorbing `JobCgroupGuard::drop`'s async `20 × 5ms` `EBUSY` cleanup retry loop) and asserts zero `job-*` directories remain.
3. Implement 3 real end-to-end tests using real `rustc` compilations through Coordinator → `linux-ns` Worker (`cgroup_cpu_mode = "required"`):
   - **Test 1: `oom_proc_macro_returns_clean_diagnostic_and_worker_stays_healthy`**:
     - Allocate `TestDirectCgroupRoot::new("oom_pm")`.
     - Start `TestCoordinator` + 1 `RealWorkerHandle` (`max_concurrent_jobs = 4`, `max_job_memory_bytes = 256 * 1024 * 1024`, `job_memory_base_bytes = 256 * 1024 * 1024`, `job_memory_per_slot_bytes = 0`, `cgroup_root = test_cg.root_opt()`).
     - Compile a real proc-macro `.so` (`oom_macro`, matching the worker's discovered toolchain just like `tests/m9b1_worker_sandbox_and_validation_e2e.rs:1156-1174`) whose `#[proc_macro]` function `blow_up!` allocates and page-dirties `400 MiB` (`let mut v = vec![0u8; 400 * 1024 * 1024]; for b in v.iter_mut().step_by(4096) { *b = 1; } std::hint::black_box(&v);`).
     - Submit a consumer crate calling `oom_macro::blow_up!()` directly via gRPC `ExecutionService::Execute` (`is_executable: true`, `deps/liboom_macro.so`, `no_cache = true`).
     - Assert:
       1. Stream yields `Completed` (NOT `UnavailableReason`), `exit_code == 137`, and `stderr` contains `"shardc: compilation exceeded worker memory limit (256 MiB)"`.
       2. Worker remains connected and healthy: immediately submit a second normal crate (`pub fn ok() -> u32 { 42 }`) via `Execute` -> asserts `Completed`, `exit_code == 0`, and non-empty `.rlib` output!
       3. Shutdown worker -> assert `data_dir` still exists, zero leftover `work/` job sandboxes, and `assert_no_leftover_job_cgroups(test_cg.root_opt())`.
   - **Test 2: `fork_bomb_proc_macro_is_contained_by_pids_max_and_worker_stays_healthy`**:
     - Allocate `TestDirectCgroupRoot::new("fork_pm")`.
     - Start `TestCoordinator` + 1 `RealWorkerHandle` (`max_concurrent_jobs = 2`, `job_pids_base = 24`, `job_pids_per_slot = 8`, `max_job_pids = 32`, `cgroup_root = test_cg.root_opt()`).
     - Compile a real proc-macro `.so` (`fork_macro`) whose `#[proc_macro]` spawns up to `80` threads gated on a shared `Arc<(Mutex<bool>, Condvar)>` (threads wait until the spawn loop finishes, avoiding sleep timing flakiness), counts how many `std::thread::Builder::new().spawn(...)` returned `Err(_)`, signals the `Condvar`, joins all spawned threads, and emits `format!("compile_error!(\"PIDS_LIMITED: spawned={spawned} failed={failed}\");").parse().unwrap()` (no `panic!` backtrace overhead near `pids.max`).
     - Submit consumer crate via gRPC `Execute` (`no_cache = true`) -> assert `Completed`, `exit_code != 0`, and `stderr` contains `"PIDS_LIMITED:"` with parsed `failed > 0` (confirming kernel `pids.max` blocked spawning!).
     - Immediately submit a normal crate (`-C codegen-units=1`) on the same worker -> assert `Completed`, `exit_code == 0`!
     - Shutdown worker cleanly and verify zero leftover sandboxes and `assert_no_leftover_job_cgroups(test_cg.root_opt())`.
   - **Test 3: `direct_parent_jobs_memory_shield_and_healthy_build_with_zero_leaks`**:
     - Allocate `TestDirectCgroupRoot::new("shield_build")`.
     - Start `TestCoordinator` + 1 `RealWorkerHandle` (`max_concurrent_jobs = 4`, `jobs_memory_max_fraction = 0.85`, default memory/pids policy, `driver_target_exe = Some(PathBuf::from(env!("CARGO_BIN_EXE_shardc")))`, `cgroup_root = test_cg.root_opt()`).
     - Compile a real multi-CGU Rust binary crate (`-C codegen-units=4`) remotely via `ClientVirtualSysroot` linking (through `ClientTestEnv` + `env.shardc_command(...)` and `env.shutdown_daemon().await` as in `tests/cpu_budget_and_cgroup_e2e.rs:1775,2428-2490`), exercising default memory/pids limits + live CPU reclaim + link-time boost.
     - Assert `exit_code == 0`, execute the compiled binary, and assert expected stdout!
     - When `test_cg.root_opt()` is `Some(root)` (`Direct`): assert `<root>/jobs/memory.max` parses to a finite positive `u64` (`!= "max"`).
     - Shutdown worker -> assert `data_dir` exists, zero leftover `work/` job sandboxes, and `assert_no_leftover_job_cgroups(test_cg.root_opt())`.

### Tests
- `tests/cgroup_memory_and_pids_e2e.rs`:
  - `oom_proc_macro_returns_clean_diagnostic_and_worker_stays_healthy`
  - `fork_bomb_proc_macro_is_contained_by_pids_max_and_worker_stays_healthy`
  - `direct_parent_jobs_memory_shield_and_healthy_build_with_zero_leaks`

### Done When
On `big-server-vm`:
1. `cargo test --test cgroup_memory_and_pids_e2e` passes **3/3** normally (`SystemdUserScope`) AND **3/3** inside `systemd-run --user --scope --quiet --collect -p Delegate=yes -- ...` (`Direct` cgroup v2)!
2. `cargo test --test cpu_budget_and_cgroup_e2e` passes **4/4** (zero regression).
3. `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`test(e2e): add cgroup v2 memory, pids, OOM diagnostic, and parent RAM shield suite`
