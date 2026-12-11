# Plan: Coordinator CPU-Slot Budget, Private Jobserver FIFO, Linux cgroup v2 `cpu.max`, Live Reclamation, and Link-Time Re-Boost

## Summary

Enforce strict per-tenant and per-worker CPU budgets across `shardc`, reclaim idle CPU slots mid-job when multi-threaded compilation tapers down (e.g., 10 threads for 20s tapering to 2 threads for 5s -> 8 CPUs reclaimed in ~0.75s and handed to queued crates), **and** dynamically re-boost linked targets (`rust-lld`) at link start so reclaiming down to 1–2 CPUs during a CGU tail never slows down final linking.

The Coordinator tracks **CPU slots** (not raw job counts) against both `worker.max_concurrent_jobs` and `tenant_active_jobs` (`32` Starter / `128` Pro), allocates dynamic `cpu_slots` per `AssignJob` (1 for light crates & bitcode CGUs; bursting up to `min(max_cpu_slots_per_job, cgu_cap, available_free_after_waiters, cpu_cap, tenant_free)` for heavy crates), handles `JobSlotsReleased` to free reclaimed slots immediately and wake queued waiters, and handles non-blocking `JobSlotsRequest` / `JobSlotsGrant` to grant available slots back at link time within worker + tenant + `max_cpu_slots_per_job` caps. Each `linux-ns` worker enforces `cpu_slots` via: (1) a private per-job jobserver FIFO at `/__shardc__/ctl/jobserver.fifo` seeded with `cpu_slots - 1` tokens, (2) `rust-lld --threads=<live_slots>` via `shardc-lld-driver`, and (3) Linux cgroup v2 `cpu.max` (`<k * 100_000> 100000` via direct delegated cgroupfs fast path, or `systemd-run --user --scope -p CPUQuota=<k*100>%` fallback) covering both `rustc` and bitcode `.bc -> .o` `bwrap` sandboxes.

## Prerequisites

- Base commit: `main` at `4452bbf` (clean working tree).
- All Rust compilation and test execution runs on `big-server-vm` (Linux with `bwrap`, unified `cgroup2fs` at `/sys/fs/cgroup`, and both `Delegate=yes` direct sub-cgroups and `systemd-run --user --scope` + `systemctl --user --runtime set-property ... CPUQuota=...` verified working).
- Build/test command convention on `big-server-vm`:
  - `rsync` the worktree to a remote scratch path (e.g. `/tmp/mr-cpu-budget`), `touch` edited files so cargo mtime invalidation fires, and run under `flock /tmp/mr-big-build.lock` with `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, unsetting `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTUP_TOOLCHAIN`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`, and prepending `/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin` to `PATH`.

## Read First

- [proto/shardc.proto](file:///home/sebastien/travaux/many-rusts/proto/shardc.proto) — `WorkerToCoordinator` (`L573-587`), `AssignJob` (`L595-604`), `CoordinatorToWorker` (`L615-626`), `TenantQuotasProto` (`L643-648`).
- [src/config.rs](file:///home/sebastien/travaux/many-rusts/src/config.rs) — `CoordinatorConfig` (`L126-225`), `WorkerConfig` (`L236-283`), `Config::load_with_env` (`L405-740`), `normalize_and_validate_sandbox_mode` (`L1133-1142`).
- [src/cli.rs](file:///home/sebastien/travaux/many-rusts/src/cli.rs) (`L75-103`, `L766-795`) and [src/main.rs](file:///home/sebastien/travaux/many-rusts/src/main.rs) (`L285-356`) — `Command::Worker` flags, test destructure, and wiring.
- [src/coordinator/state.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/state.rs) — `AssignedJob` (`L433-443`), `WorkerSessionEntry` & `worker_active_load` (`L501-532`), `reserve_parallel_frontend_slots` (`L579-615`), `InFlightJob` (`L635-641`), `try_assign_job_for_waiter_with_access` (`L1762-2149`), `try_assign_sharded_job_with_access` (`L2163-2275`), `try_assign_client_shards_with_access` (`L2293-2410`), `try_assign_bitcode_shard0_with_access` (`L2416-2555`), `deliver_bitcode_cgu_emit` (`L2567-2595`), `try_assign_bitcode_cgu_task_with_access` (`L2621-2686`), `finish/cancel/cleanup_bitcode_*` (`L2688-2781`), `emit_pipelined_metadata` (`L2783-2822`), `finish_job` (`L2824-2847`), `cancel_job` (`L2849-2880`), `drain_worker_orphans_locked` (`L4321-4351`), `inc_tenant_active` / `dec_tenant_active` (`L4446-4463`), existing unit tests (`L6135-6269`, `L7831-7885`).
- [src/coordinator/service.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/service.rs) — 4 `AssignJob` literals (`L3176`, `L3993`, `L4650`, `L5559`), `cpu_ms` usage calculation (`L4331`, `L4468`, `L5937`, `L6064`), and `WorkerToCoordinator` dispatch loop (`L6264-6325`).
- [src/jobserver.rs](file:///home/sebastien/travaux/many-rusts/src/jobserver.rs) — imports (`L1-15`), `EpochJobserver::create_epoch` (`L327-448`).
- [src/worker/lld_driver.rs](file:///home/sebastien/travaux/many-rusts/src/worker/lld_driver.rs) — env constants (`L11-17`), `swap_bitcode_objects_over_uds` (`L845-886`), `run_lld_driver_inner` (`L895-1012`), `run_lld_driver_from_env` (`L1021-1055`), tests (`L1660-1735`).
- [src/worker/bwrap.rs](file:///home/sebastien/travaux/many-rusts/src/worker/bwrap.rs) — `WorkerSandboxMode` (`L7-14`), `BwrapMountSpec` (`L16-31`), `apply_rlimit_fsize` (`L248-269`), `WritableTempDirGuard` (`L291-303`), `run_bwrap_bitcode_compile` (`L331-592`), `build_bwrap_rustc_command` (`L594-751`), non-Linux stubs (`L754-784`), `ExecutionContext` test literals (`L911, L999, L1116, L1448, L1564`), `BwrapMountSpec` test literal (`L1619`).
- [src/worker/executor.rs](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs) — `ExecutionContext` (`L164-179`), `spawn_emit_cgu` (`L1058-1142`), `bc_lld_listener` setup (`L1796-1834`), `LocalProcessExecutor::execute` (`L1571-2630`).
- [src/worker/runner.rs](file:///home/sebastien/travaux/many-rusts/src/worker/runner.rs) — worker startup (`L1794-1882`), `AssignJob` extraction (`L2291-2403`), `CoordinatorToWorker` match (`L2661-2672`), `run_bitcode_cgu_task` (`L3274-3517`), `run_assigned_job` (`L3604-4225`), test call sites (`L7686, L7860, L7931`).
- [src/worker/bitcode.rs](file:///home/sebastien/travaux/many-rusts/src/worker/bitcode.rs) — `compile_bc_to_obj_in_sandbox` (`L1420-1455`).
- [src/worker/toolchain.rs](file:///home/sebastien/travaux/many-rusts/src/worker/toolchain.rs) — `probe_rustc_binary_in_dir` (`L156-210`).
- [tests/m6a1_tree_bundles_e2e.rs](file:///home/sebastien/travaux/many-rusts/tests/m6a1_tree_bundles_e2e.rs) — `ExecutionContext` literal (`L595-610`).

## What It Is, and What It Is Not

**What works when done:**
- Coordinator enforces `sum(cpu_slots across all active jobs + bitcode CGU tasks) <= tenant.max_concurrent_jobs` (`32` Starter, `128` Pro) and `<= worker.max_concurrent_jobs` on every worker at all times.
- Light crates (`!should_try_bitcode_sharding`) and bitcode CGU tasks get `1` CPU slot so parallel fan-out fills all `32`/`128` tenant CPUs with zero starvation.
- Heavy crates (`should_try_bitcode_sharding`) burst up to `min(max_cpu_slots_per_job, cgu_cap, worker_free_after_waiters, tenant_free_after_waiters, cpu_cap)` when solo, or take a fair bounded share (`<= min(worker_slot_cap / 2, tenant_cap / 2)`) when sharing a worker/tenant.
- Action Cache keys remain 100% unchanged (`cpu_slots` is non-keyed).
- Inside `linux-ns` `bwrap` sandboxes:
  - Private per-job GNU Make jobserver FIFO at `/__shardc__/ctl/jobserver.fifo` seeded with `cpu_slots - 1` tokens (`CARGO_MAKEFLAGS=--jobserver-auth=fifo:/__shardc__/ctl/jobserver.fifo`), with zero cross-tenant leakage.
  - `shardc-lld-driver` enforces `--threads=<live_slots>` on `rust-lld`, stripping client `--threads`/`--no-threads`/`--thinlto-jobs`.
  - Linux cgroup v2 `cpu.max` (`<k * 100_000> 100000`) enforces a kernel-level hard CPU ceiling on every `rustc` sandbox (`k` CPUs) and every bitcode `.bc -> .o` sandbox (`1` CPU), via `Direct` delegated cgroupfs or `SystemdUserScope` fallback.
- **Live mid-job idle-CPU reclamation (Phase 4):** When a multi-slot `linux-ns` job's LLVM codegen tapers down and `k` tokens sit continuously idle in the private FIFO (`3 × 250ms = 750ms`, or `8 × 250ms = 2.0s` under `-Z threads`), the worker drains `k` tokens, lowers cgroup `cpu.max`/`CPUQuota=`, drops `k` semaphore permits, and sends `JobSlotsReleased` -> Coordinator frees `k` slots for worker & tenant and wakes queued waiters.
- **Dynamic link-time slot re-boost (Phase 5):** Right when `shardc-lld-driver` starts linking a binary (`LinkMode::ClientVirtualSysroot`), it pings `/__shardc__/lld_boost.sock` -> worker sends non-blocking `JobSlotsRequest` (up to `DEFAULT_LINK_BOOST_SLOTS = 8` total CPUs) -> Coordinator grants whatever free slots exist within worker + tenant + `max_cpu_slots_per_job` caps (0 if full or wait queue non-empty) -> worker acquires matching semaphore permits, raises cgroup `cpu.max`/`CPUQuota=`, pauses FIFO reclamation for the link phase, and replies `{"threads": new_slots}` -> `rust-lld` links at full parallel speed!
- `worker.cgroup_cpu_mode` supports `"auto"` (default), `"required"` (fail-closed at startup for cloud workers), and `"off"`.

**What is out of scope:**
- Re-boosting `WorkerNativeLibc` (`cc`) links (only `ClientVirtualSysroot` / `shardc-lld-driver` has the UDS handshake; `WorkerNativeLibc` still runs under its active `cpu_slots` cgroup).
- Memory (`memory.max`) or PIDs (`pids.max`) cgroup enforcement.
- Portal/billing database schema changes or renaming `TenantQuotas.max_concurrent_jobs`.
- Changing `WorkerSandboxMode::None` to use cgroups, private FIFOs, live reclamation, or link re-boost.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | User chose **Option 1+ with cgroup v2** (Coordinator CPU-slot budget + private per-job FIFO + cgroup v2 `cpu.max` + live mid-job reclamation) and **Option 3** (dynamic link-time slot re-boost via `shardc-lld-driver` UDS + `JobSlotsRequest`/`JobSlotsGrant`), split into small phases. |
| D2 | `tenant_active_jobs` (capped by `TenantQuotas.max_concurrent_jobs`: 32 Starter, 128 Pro) accounts **CPU slots**, not raw job count. Every increment, release, boost grant, completion, cancellation, and worker-disconnect orphan drain uses the exact slot count stored on `InFlightJob`. |
| D3 | Action Cache keys are untouched (`cpu_slots` is non-keyed). |
| D4 | Normal multi-CGU heavy jobs do NOT release extra slots on `JobPipelinedMetadata` (LLVM codegen runs after `.rmeta`); instead, idle slots are reclaimed dynamically via `JobSlotsReleased` as CGUs complete. Static early release on `JobPipelinedMetadata` applies only when `codegen_slots == 1 && cpu_slots > 1`. Bitcode Shard 0 continues early release of `(cpu_slots - 1)` on `deliver_bitcode_cgu_emit`, lowers its cgroup to `1`, and re-boosts via Option 3 right before `rust-lld` links. |
| D5 | Strict ordering for **reclamation**: (1) drain FIFO tokens -> (2) lower cgroup `cpu.max`/`CPUQuota=` -> (3) drop semaphore permits -> (4) send `JobSlotsReleased`. If step (2) fails, re-inject drained tokens into the FIFO and do NOT release permits or notify Coordinator. |
| D6 | Strict ordering for **link-time re-boost**: (1) Coordinator grants `granted` slots -> (2) worker acquires `granted` semaphore permits -> (3) worker delivers `granted` to `executor` (rolling back via `JobSlotsReleased` if `reply_tx` is already closed, or if `JobSlotsGrant` arrives after `slot_grant_mailboxes` timeout!) -> (4) worker raises cgroup `cpu.max`/`CPUQuota=` -> (5) worker replies `{"threads": new_slots}` to `shardc-lld-driver`. If step (2), (3), or (4) fails, immediately send `JobSlotsReleased` for `granted` and drop any acquired permits so Coordinator/worker never drift or leak. |
| D7 | Frontend protection: live reclamation NEVER arms until the FIFO monitor observes `in_use = current_capacity.saturating_sub(idle_tokens) >= 2` (proving `rustc` actually drew at least 1 token from the FIFO). |
| D8 | `bwrap` already passes `--clearenv` in both `build_bwrap_rustc_command` and `run_bwrap_bitcode_compile`, so ownership of `.env_clear()` + minimal D-Bus host env preservation (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `HOME`, `USER`, `PATH`) lives solely in `CgroupCpuController::wrap_bwrap_command` without leaking host env into the sandbox. |

## Versions

No new external dependencies. Reuses existing workspace crates:
- `libc = "0.2.191"`
- `tokio = "1.54.1"` (`OwnedSemaphorePermit::split`, `OwnedSemaphorePermit::merge`, `tokio::process::Command`, `tokio::net::UnixListener`)
- `anyhow = "1.0.105"`, `tracing = "0.1.44"`, `prost = "0.14.6"`, `tonic = "0.14.9"`, `serde` / `serde_json`

## Dependency Graph

```text
Phase 1: Proto + Config + CLI + Coordinator CPU-slot accounting (allocate, release, grant)
   │
   ▼
Phase 2: Worker PrivateJobserverFifo + lld --threads + bwrap FIFO & multi-slot semaphore
   │
   ▼
Phase 3: Worker Linux cgroup v2 cpu.max enforcement (Direct + SystemdUserScope)
   │
   ▼
Phase 4: Live mid-job idle-CPU reclamation (FIFO FIONREAD -> drain -> cgroup shrink -> JobSlotsReleased)
   │
   ▼
Phase 5: Dynamic link-time slot re-boost (lld_driver UDS -> JobSlotsRequest/Grant -> cgroup raise)
   │
   ▼
Phase 6: End-to-end integration test suite (tests/cpu_budget_and_cgroup_e2e.rs)
```

Phases run sequentially; every phase has zero dead code (every added symbol/field has a live non-test caller in the same phase) and compiles cleanly with `cargo clippy --all-targets -- -D warnings`.

---

## Phase 1: Proto, Config, CLI, and Coordinator CPU-Slot Accounting

**Goal:** Add `AssignJob.cpu_slots`, `JobSlotsReleased`, `JobSlotsRequest`, and `JobSlotsGrant` to the gRPC protocol, add coordinator/worker CPU-budget & cgroup config/CLI knobs, and switch Coordinator tenant and worker slot accounting to enforce exact CPU-slot budgets with live release and boost grant support.

**Edit:**
- `proto/shardc.proto`
- `src/config.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs` (only add `| Some(coordinator_to_worker::Msg::JobSlotsGrant(_))` to exhaustive match at `L2671`)
- `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
- Exhaustive `coordinator_to_worker::Msg` match arm updates (1 line each: add `| Some(coordinator_to_worker::Msg::JobSlotsGrant(_))`):
  - `tests/m12_cranelift_backend_e2e.rs`
  - `tests/m2b_daemon_cargo_e2e.rs`
  - `tests/m3_cluster_e2e.rs`
  - `tests/m4a2_sched_opt_e2e.rs`
  - `tests/m4a_perf_pipelining_e2e.rs`
  - `tests/m4b_cross_compile_e2e.rs`
  - `tests/m5a2_remote_rlib_sharding_e2e.rs`
  - `tests/m5b_client_assembler_e2e.rs`
  - `tests/m6a1_tree_bundles_e2e.rs`
  - `tests/m7b_speed_ranking_and_timings_e2e.rs`
  - `tests/m7e1_bitcode_sharding_e2e.rs`
  - `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
  - `tests/m8b_binary_action_cache_e2e.rs`

**Contracts:**

1. `proto/shardc.proto`:
```protobuf
message JobSlotsReleased {
  string job_id = 1;
  // Number of CPU slots permanently reclaimed from this running job (>= 1).
  uint32 released_slots = 2;
}

message JobSlotsRequest {
  string job_id = 1;
  // Desired additional CPU slots (e.g. for parallel rust-lld linking).
  // Non-blocking: Coordinator grants 0..=desired_extra_slots immediately.
  uint32 desired_extra_slots = 2;
}

message JobSlotsGrant {
  string job_id = 1;
  // Granted additional CPU slots (0 if worker/tenant is at cap or wait queue is non-empty).
  uint32 granted_extra_slots = 2;
}

// In WorkerToCoordinator.msg:
//   JobSlotsReleased job_slots_released = 12;
//   JobSlotsRequest job_slots_request = 13;

// In AssignJob:
//   uint32 cpu_slots = 8; // 0 = legacy default of 1

// In CoordinatorToWorker.msg:
//   JobSlotsGrant job_slots_grant = 9;
```

2. `src/config.rs`:
```rust
pub const DEFAULT_MAX_CPU_SLOTS_PER_JOB: u32 = 16;
pub const MAX_ALLOWED_CPU_SLOTS_PER_JOB: u32 = 64;
pub const CGROUP_CPU_MODE_AUTO: &str = "auto";
pub const CGROUP_CPU_MODE_REQUIRED: &str = "required";
pub const CGROUP_CPU_MODE_OFF: &str = "off";

// On CoordinatorConfig:
pub max_cpu_slots_per_job: u32, // Default: DEFAULT_MAX_CPU_SLOTS_PER_JOB (16)
// Env: SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB
// Validation: (1..=MAX_ALLOWED_CPU_SLOTS_PER_JOB).contains(&config.coordinator.max_cpu_slots_per_job)

// On WorkerConfig:
pub cgroup_cpu_mode: String,      // Default: CGROUP_CPU_MODE_AUTO ("auto")
pub cgroup_root: Option<PathBuf>, // Default: None
// Env: SHARDC_WORKER_CGROUP_CPU_MODE, SHARDC_WORKER_CGROUP_ROOT (empty string -> explicitly set `None`, AND normalize empty TOML `cgroup_root` to `None` mirroring `bwrap_path` at `config.rs:711-718`)

pub fn normalize_and_validate_cgroup_cpu_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | CGROUP_CPU_MODE_AUTO => Ok(CGROUP_CPU_MODE_AUTO.to_string()),
        CGROUP_CPU_MODE_REQUIRED => Ok(CGROUP_CPU_MODE_REQUIRED.to_string()),
        CGROUP_CPU_MODE_OFF => Ok(CGROUP_CPU_MODE_OFF.to_string()),
        _ => anyhow::bail!(
            "invalid worker.cgroup_cpu_mode {mode:?}: expected \"auto\", \"required\", or \"off\""
        ),
    }
}
```

3. `src/cli.rs` & `src/main.rs` — add `--cgroup-cpu-mode` (`Option<String>`) and `--cgroup-root` (`Option<PathBuf>`) to `Command::Worker`; update exhaustive destructure in `src/cli.rs:766` (asserting both are `None`); validate `cgroup_cpu_mode` via `normalize_and_validate_cgroup_cpu_mode` and normalize empty `cgroup_root` to `None` in `src/main.rs`.

4. `src/coordinator/state.rs`:
```rust
// On AssignedJob: add `pub cpu_slots: u32`
// On InFlightJob:
struct InFlightJob {
    worker_id: String,
    session_id: u64,
    namespace: String,
    tenant_max_concurrent_jobs: Option<u32>,
    event_tx: mpsc::UnboundedSender<JobEvent>,
    pipelined_sent: u8,
    reserved_slots: usize,
    early_release_extra_slots: usize,
}

pub(crate) fn effective_codegen_slot_cap(args: &[String]) -> u32 {
    let mut saw_emit = false;
    let mut has_codegen_emit = false;
    let mut explicit_cgu: Option<u32> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            saw_emit = true;
            for item in val.split(',') {
                let kind = item.split('=').next().unwrap_or("");
                if matches!(kind, "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir") {
                    has_codegen_emit = true;
                }
            }
        } else if arg == "--emit" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                saw_emit = true;
                for item in val.split(',') {
                    let kind = item.split('=').next().unwrap_or("");
                    if matches!(kind, "link" | "obj" | "asm" | "llvm-bc" | "llvm-ir" | "mir") {
                        has_codegen_emit = true;
                    }
                }
                i += 1;
            }
        } else if arg == "-C" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                if let Some(n_str) = val.strip_prefix("codegen-units=")
                    && let Ok(n) = n_str.parse::<u32>()
                {
                    explicit_cgu = Some(n.max(1));
                }
                i += 1;
            }
        } else if let Some(n_str) = arg.strip_prefix("-Ccodegen-units=")
            && let Ok(n) = n_str.parse::<u32>()
        {
            explicit_cgu = Some(n.max(1));
        }
        i += 1;
    }

    if saw_emit && !has_codegen_emit {
        1
    } else {
        explicit_cgu.unwrap_or(16)
    }
}

pub fn release_job_slots(&self, session_id: u64, job_id: &str, released_slots: u32) -> usize;
pub fn grant_extra_job_slots(
    &self,
    session_id: u64,
    job_id: &str,
    desired_extra_slots: u32,
) -> (u32, Option<mpsc::Sender<Result<CoordinatorToWorker, Status>>>);
```

**Steps:**
1. Update `proto/shardc.proto`, `src/config.rs`, `src/cli.rs` (including test destructure at `L766`), `src/main.rs`, `src/worker/runner.rs` (`L2671`), and the 13 exhaustive test matches on `coordinator_to_worker::Msg`.
2. In `src/coordinator/state.rs`:
   - Update `inc_tenant_active(inner, ns, delta: usize)` and `dec_tenant_active(inner, ns, delta: usize)` — both MUST early-return if `ns.is_empty() || delta == 0` so `0` entries are never inserted.
   - Replace `reserve_parallel_frontend_slots` with `#[allow(clippy::too_many_arguments)] fn allocate_job_cpu_slots(...) -> (u32 /* cpu_slots */, u32 /* parallel_frontend_threads */, usize /* early_release_extra_slots */)`:
     - `cpu_cap = if worker.cpu_cores > 0 { worker.cpu_cores } else { worker.max_concurrent_jobs.max(1) }`.
     - `worker_slot_cap = worker.max_concurrent_jobs.max(1).min(cpu_cap)`.
     - `max_per_job = config.max_cpu_slots_per_job.max(1)`.
     - `parallel_frontend_threads`: same eligibility check as today, using `available_free_for_pf` (which is `codegen_available_free` for normal jobs and `capped_available_free` for Bitcode Shard 0 where `wait_queue` is empty), clamped by `desired.min(u32::try_from(available_free_for_pf).unwrap_or(u32::MAX)).min(cpu_cap).min(max_per_job).min(MAX_PARALLEL_FRONTEND_THREADS)` (0 if `< 2`).
     - `codegen_slots`:
       - `1` if `bitcode_arch_opt.is_some()` OR `!should_try_bitcode_sharding(config, req)`.
       - Else (heavy normal crate):
         - `cgu_cap = effective_codegen_slot_cap(&req.normalized_args)`.
         - `raw = max_per_job.min(cgu_cap).min(cpu_cap).min(u32::try_from(codegen_available_free).unwrap_or(u32::MAX))`.
         - If `is_solo`: `raw.max(1)`.
         - Else: `raw.min((worker_slot_cap / 2).max(1)).min(tenant_cap.map_or(u32::MAX, |c| (c / 2).max(1))).max(1)`.
     - `cpu_slots = codegen_slots.max(parallel_frontend_threads).max(1)`.
     - If `cpu_slots > 1`, insert `(job_id.to_string(), (cpu_slots - 1) as usize)` into `worker.reserved_extra_slots`.
     - `early_release_extra_slots`: `(cpu_slots - 1) as usize` if `bitcode_arch_opt.is_some()` OR (`codegen_slots == 1 && cpu_slots > 1`), else `0`.
   - In `try_assign_job_for_waiter_with_access`:
     - Preserve `(remaining_free, remaining_keys, mut sim_active)` from the wait-queue simulation when `!inner.wait_queue.is_empty()`.
     - **Before** taking `&mut inner.workers[&chosen_id]` (to avoid borrowing `inner.workers` mutably while reading `inner.wait_queue`), compute:
       - `effective_tenant_active`: if simulation ran and `!access.namespace.is_empty()`, `sim_active.get(&access.namespace).copied().unwrap_or(0)` (so simulated higher-priority same-tenant waiters are ALREADY counted against `tenant_free`!), else `tenant_active`.
       - `unsimulated_worker_waiters` and `unsimulated_same_tenant_waiters`: iterate keys still in `remaining_keys` (excluding `waiter_guard.map(|g| g.key)`). For each matching waiter (`waiter_matches_worker(w, &inner.workers[&chosen_id])`) whose tenant satisfies `w.access.max_concurrent_jobs.is_none_or(|cap| sim_active.get(ns).copied().unwrap_or(0) < cap as usize)`: increment `unsimulated_worker_waiters += 1`, increment `unsimulated_same_tenant_waiters += 1` if `!access.namespace.is_empty() && w.access.namespace == access.namespace`, AND mutate `*sim_active.entry(ns.to_string()).or_insert(0) += 1` (when `!ns.is_empty()`) so over-cap queued waiters from another tenant can NEVER contribute more than their tenant's remaining `cap - sim_active` slots!
     - Compute:
       - `raw_worker_free = (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker))`.
       - `available_free`: from `remaining_free` or `raw_worker_free`.
       - `had_simulated_worker_waiters = available_free < raw_worker_free`.
       - `worker_free_after_waiters = available_free.saturating_sub(unsimulated_worker_waiters).max(1)`.
       - `tenant_free = access.max_concurrent_jobs.map_or(usize::MAX, |cap| (cap as usize).saturating_sub(effective_tenant_active))`.
       - `tenant_free_after_waiters = tenant_free.saturating_sub(unsimulated_same_tenant_waiters).max(1)`.
       - `codegen_available_free = worker_free_after_waiters.min(tenant_free_after_waiters).max(1)`.
       - `is_solo = worker_active_load(worker) == 0 && effective_tenant_active == 0 && !had_simulated_worker_waiters && unsimulated_worker_waiters == 0`.
     - Call `allocate_job_cpu_slots` (passing `available_free_for_pf = codegen_available_free`, `codegen_available_free`, `is_solo`, `tenant_cap = access.max_concurrent_jobs`), insert `InFlightJob { ..., tenant_max_concurrent_jobs: access.max_concurrent_jobs, reserved_slots: cpu_slots as usize, early_release_extra_slots }`, call `inc_tenant_active(&mut inner, &access.namespace, cpu_slots as usize)`, return `AssignedJob { ..., parallel_frontend_threads, cpu_slots }`.
   - In `try_assign_bitcode_shard0_with_access`: `wait_queue` is already verified empty -> `capped_available_free = available_free.min(tenant_free)`, call `allocate_job_cpu_slots(..., available_free_for_pf = capped_available_free, codegen_available_free = capped_available_free, is_solo = ..., bitcode_arch_opt = Some(target_arch))`, store `tenant_max_concurrent_jobs: access.max_concurrent_jobs`, `reserved_slots: cpu_slots as usize`, `early_release_extra_slots`, call `inc_tenant_active(..., cpu_slots as usize)`.
   - In `try_assign_sharded_job_with_access` and `try_assign_client_shards_with_access`: store `tenant_max_concurrent_jobs: access.max_concurrent_jobs`, `reserved_slots: 1`, `early_release_extra_slots: 0` on `InFlightJob`, call `inc_tenant_active(..., 1)`.
   - In `try_assign_bitcode_cgu_task_with_access`: keep `InFlightBitcodeTask` unchanged (always 1 slot) and update `inc_tenant_active(&mut inner, &access.namespace, 1)`.
   - Implement `release_job_slots_locked(inner, session_id, job_id, max_to_release) -> usize`:
     - If `max_to_release == 0`, return `0`.
     - Verify `in_flight_jobs[job_id]` exists and matches `session_id`; compute `actual = max_to_release.min(job.reserved_slots.saturating_sub(1))`; if `actual == 0`, return `0`.
     - `job.reserved_slots -= actual`; `job.early_release_extra_slots = job.early_release_extra_slots.min(job.reserved_slots.saturating_sub(1))`; capture `(worker_id, ns)`.
     - On `workers.get_mut(&worker_id)` (matching `session_id`): touch `worker.last_heartbeat = Instant::now()`; decrement `worker.reserved_extra_slots[job_id]` by `actual`, **removing the key via `.remove(job_id)` when the value reaches `0`**.
     - Call `dec_tenant_active(inner, &ns, actual)` and `wake_eligible_waiters_locked(inner)`. Return `actual`.
   - Expose `pub fn release_job_slots` delegating to `release_job_slots_locked`.
   - Update `emit_pipelined_metadata`: always update `worker.last_heartbeat = Instant::now()` (matching existing behavior even when `early_release_extra_slots == 0`), read & zero `job.early_release_extra_slots`, and if `> 0` delegate to `release_job_slots_locked`.
   - Update `deliver_bitcode_cgu_emit`: read & zero `job.early_release_extra_slots`, and if `> 0` delegate to `release_job_slots_locked`.
   - Implement `pub fn grant_extra_job_slots(&self, session_id, job_id, desired_extra_slots) -> (u32, Option<Sender>)`:
     - Under lock: verify `in_flight_jobs[job_id]` and `workers[job.worker_id]` match `session_id`; capture `worker_tx = worker.tx.clone()`.
     - If `desired_extra_slots == 0` or `!inner.wait_queue.is_empty()`: return `(0, Some(worker_tx))`.
     - Compute:
       - `worker_free = (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker))`
       - `cpu_cap = if worker.cpu_cores > 0 { worker.cpu_cores } else { worker.max_concurrent_jobs.max(1) }`
       - `worker_cpu_headroom = (cpu_cap as usize).saturating_sub(job.reserved_slots)`
       - `per_job_headroom = (self.config.max_cpu_slots_per_job.max(1) as usize).saturating_sub(job.reserved_slots)`
       - `tenant_free = job.tenant_max_concurrent_jobs.map_or(usize::MAX, |c| (c as usize).saturating_sub(tenant_active_for(&inner, &job.namespace)))`
       - `granted = (desired_extra_slots as usize).min(worker_free).min(worker_cpu_headroom).min(per_job_headroom).min(tenant_free)`
     - If `granted > 0`: `job.reserved_slots += granted`, `*worker.reserved_extra_slots.entry(job_id.to_string()).or_insert(0) += granted`, `inc_tenant_active(&mut inner, &ns, granted)`.
     - Return `(granted as u32, Some(worker_tx))`.
   - Update `finish_job`, `cancel_job`, and `drain_worker_orphans_locked` (for jobs) to pass `job.reserved_slots` to `dec_tenant_active`. Update `finish_bitcode_cgu_task` (`L2698`), `cancel_bitcode_cgu_task` (`L2717`), `cleanup_bitcode_parent_and_tasks` (`L2756`), and `drain_worker_orphans_locked` (bitcode tasks, `L4342`) to pass `1` to `dec_tenant_active`.
3. In `src/coordinator/service.rs`:
   - Wire `cpu_slots` into all 4 `AssignJob` literals (`1` at `L3176` & `L4650`, `shard0_cpu_slots` at `L3993`, `assigned_cpu_slots` at `L5559`) and use `cpu_slots.max(1)` in `cpu_ms` calculations (`L4331`, `L4468`, `L5937`, `L6064`).
   - Handle `WorkerToCoordinator::Msg::JobSlotsReleased(rel)` -> `state.touch_worker_liveness(&worker_id, session_id); state.release_job_slots(session_id, &rel.job_id, rel.released_slots);`.
   - Handle `WorkerToCoordinator::Msg::JobSlotsRequest(req)` -> `state.touch_worker_liveness(&worker_id, session_id); let (granted, worker_tx) = state.grant_extra_job_slots(session_id, &req.job_id, req.desired_extra_slots);` -> if `Some(tx) = worker_tx`, send `JobSlotsGrant { job_id: req.job_id.clone(), granted_extra_slots: granted }` via `tx.try_send(...)`; if `try_send` fails and `granted > 0`, immediately call `state.release_job_slots(session_id, &req.job_id, granted)` so slots never leak!
4. Update existing tests for Option 1 semantics:
   - `src/coordinator/service.rs:17958` (`usage_service_role_scoping_and_metering_counters`): remove the unneeded `cfg.coordinator.cgu_shard_min_duration_ms = 0;` line (the test does not exercise sharding; keeping the default `2000` keeps `req1` as a 1-slot light job so `t.remote_cpu_ms == 250` remains exact!).
   - `src/coordinator/state.rs:7228` (`dispatch_enforces_sandbox_mode_pools_and_blocks_tenant_auto_install_across_all_5_paths`): finish `assigned_1` right after `assert_eq!(assigned_1.worker_id, "w-def-ns-1");` (`state.finish_job(assigned_1.session_id, &assigned_1.job_id, JobEvent::Failed("cleanup".to_string()));`) because solo heavy `sharding_request()` now reserves all 4/4 slots on `w-def-ns-1` instead of 1/4, which would otherwise exclude `w-def-ns-1` from the subsequent sharding check at `L7270`.
   - `src/coordinator/state.rs:6135-6269`: pass `-C codegen-units=1` on the 1-CGU early-release checks (and verify multi-CGU jobs hold slots past `emit_pipelined_metadata`).
   - `src/coordinator/state.rs:7831-7885` (section `(e)`): update assertions to assert strict `sum(cpu_slots) <= cap`.
   - `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs:1068-1097`: push `"-C", "codegen-units=1"` onto `req_ice_post.normalized_args` so part 4 explicitly exercises 1-CGU parallel-frontend early release.

**Tests:**
- `config::tests::cpu_slots_and_cgroup_config_defaults_env_and_validation`
- `coordinator::state::tests::effective_codegen_slot_cap_parses_emit_and_cgu_flags`
- `coordinator::state::tests::cpu_slot_budget_solo_burst_shared_split_and_waiter_headroom` (including cross-tenant waiter isolation: Tenant B's waiters do NOT reduce Tenant A's `tenant_free` when worker has ample free slots!)
- `coordinator::state::tests::release_and_grant_job_slots_respect_caps_queue_max_per_job_and_prevent_double_release`
- `coordinator::state::tests::cpu_slot_tenant_accounting_symmetric_on_finish_cancel_early_release_boost_and_disconnect`

**Done when:**
- On `big-server-vm`: `cargo test --lib coordinator::state::tests coordinator::service::tests config::tests` passes.
- On `big-server-vm`: `cargo test --test m8d_cold_sharding_and_parallel_frontend_e2e --test m9d_fair_share_quotas_and_metering_e2e` passes.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `feat(proto,coordinator): enforce CPU-slot budgets with live release and boost grants`

---

## Phase 2: Worker Private Per-Job Jobserver FIFO, `rust-lld` Thread Cap, and Multi-Slot Semaphore

**Goal:** Enforce each job's allocated `cpu_slots` cooperatively inside `linux-ns` `bwrap` sandboxes via a private per-job jobserver FIFO, cap `rust-lld` threads via `SHARDC_LLD_THREADS`, and acquire matching worker semaphore permits.

**Edit:**
- `src/jobserver.rs`
- `src/worker/lld_driver.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m6a1_tree_bundles_e2e.rs` (`L595`: add `cpu_slots: 1`)

**Contracts:**

1. `src/jobserver.rs` (note: `src/jobserver.rs` is already Unix-only):
```rust
/// Ephemeral per-job GNU Make jobserver FIFO seeded with `cpu_slots - 1` tokens.
/// Holding an `O_RDWR` descriptor open in the worker for the job lifetime prevents
/// child `open(O_RDONLY)` / `open(O_WRONLY)` from blocking or hitting EOF/EPIPE.
pub struct PrivateJobserverFifo {
    path: PathBuf,
    fd: Option<std::os::fd::OwnedFd>,
}

impl PrivateJobserverFifo {
    /// Creates a mode-0o600 FIFO at `path`, opens `O_RDWR | O_NONBLOCK | O_CLOEXEC`,
    /// and writes `cpu_slots.max(1).saturating_sub(1).min(MAX_BUDGET as u32)` `'+'` bytes
    /// (with `EINTR` retry).
    pub fn create(path: PathBuf, cpu_slots: u32) -> anyhow::Result<Self>;
    pub fn path(&self) -> &Path;
}

impl Drop for PrivateJobserverFifo {
    fn drop(&mut self) {
        drop(self.fd.take());
        let _ = std::fs::remove_file(&self.path);
    }
}
```
*(Note: `capacity: AtomicU32` and live inspection/reclaim methods are added in Phase 4 so Phase 2 has zero unused fields.)*

2. `src/worker/lld_driver.rs`:
- `pub const ENV_LLD_THREADS: &str = "SHARDC_LLD_THREADS";`
- `apply_lld_thread_limit(lld_args: &mut Vec<String>, max_threads: usize)`:
  - Iterates with index `i`:
    - If `arg == "--threads"` or `arg == "--thinlto-jobs"`: skip `i` and (if `i + 1 < lld_args.len()`) skip `i + 1` (2-token option!).
    - Else if `arg.starts_with("--threads=")` || `arg == "--no-threads"` || `arg.starts_with("--thinlto-jobs=")`: skip `i`.
    - Else keep `arg`.
  - Appends `format!("--threads={}", max_threads.max(1))`.
- Add `#[allow(clippy::too_many_arguments)]` on `run_lld_driver_inner` and add `max_threads: Option<usize>` parameter (update test calls at `L1668`, `L1716` to pass `None`).
- Parse optional `ENV_LLD_THREADS` (`usize`, `>= 1`) in `run_lld_driver_from_env` (invalid non-empty value returns via `record_fallback_and_report(..., 2)`).

3. `src/worker/bwrap.rs`:
- Add `pub jobserver_fifo_in_sandbox: Option<&'a str>` to `BwrapMountSpec<'a>` (update existing test literal at `L1619` to `None`).
- In `build_bwrap_rustc_command`, after the `spec.env_vars` loop (which continues stripping untrusted `TMPDIR`, `PATH`, `MAKEFLAGS`, `MFLAGS`, `CARGO_MAKEFLAGS`): emit `--setenv CARGO_MAKEFLAGS --jobserver-auth=fifo:<fifo>` when `spec.jobserver_fifo_in_sandbox` is `Some`.

4. `src/worker/executor.rs`:
- Add `pub cpu_slots: u32` to `ExecutionContext` (update all struct literals in `src/worker/executor.rs`, `src/worker/bwrap.rs` `L911, L999, L1116, L1448, L1564`, and `tests/m6a1_tree_bundles_e2e.rs:595` to `cpu_slots: 1`).
- In `LocalProcessExecutor::execute`:
  - `let effective_cpu_slots = ctx.cpu_slots.max(1);`
  - Strip untrusted `ENV_LLD_THREADS` from `ctx.normalized_env` in **both** branches (`LinuxNs` filter on `env_vars` AND `None` `cmd.env_remove(ENV_LLD_THREADS)` before setting worker value).
  - When `sysroot_lld_env.is_some()`: set `ENV_LLD_THREADS = effective_cpu_slots.to_string()` (both branches).
  - Bind `let (mut cmd, _private_fifo)` in the **outer scope** of `execute` (NOT inside the `if let Some(...) = bwrap_cfg` block!): in `LinuxNs`, call `PrivateJobserverFifo::create(ctx.sandbox.ctl_dir.join("jobserver.fifo"), effective_cpu_slots)` mapping `Err(e)` to `return ExecutionOutcome::ExecutionError(format!("failed creating private jobserver FIFO: {e:#}"))`, pass `jobserver_fifo_in_sandbox: Some(&in_sandbox_fifo)` (`/__shardc__/ctl/jobserver.fifo`), and return `(cmd, Some(fifo))` so `_private_fifo` stays alive until `execute` returns.

5. `src/worker/runner.rs`:
- Extract `let requested_cpu_slots = assign.cpu_slots.max(1);` at `L2291` and pass `requested_cpu_slots`, `cpu_cores`, `max_concurrent_jobs` into `run_assigned_job` (update the 3 test call sites at `L7686`, `L7860`, `L7931` to pass `1, 4, 4` or matching worker config).
- In `run_assigned_job`:
  - `let semaphore_permits = requested_cpu_slots.clamp(1, max_concurrent_jobs.max(1));`
  - `let effective_cpu_slots = requested_cpu_slots.clamp(1, max_concurrent_jobs.max(1).min(cpu_cores.max(1)));`
  - Acquire `let mut permit = Arc::clone(&semaphore).acquire_many_owned(semaphore_permits)` (cancel-aware via `tokio::select!`).
  - Compute `let codegen_slot_cap = crate::coordinator::state::effective_codegen_slot_cap(&req.normalized_args);` and `let can_pipeline_rmeta = link_mode == LinkMode::None && crate::worker::executor::should_pipeline_rmeta(&req.normalized_args);` BEFORE `req.normalized_args` is moved.
  - Synchronize static early permit release with Coordinator:
    - If `is_bitcode_shard0 && semaphore_permits > 1`: `let mut extra = permit.split((semaphore_permits - 1) as usize);` moved into `bc_emit_forwarder`; drop `extra.take()` right **after** `out_tx_c.send(BitcodeCguEmit).await.is_ok()`!
    - Else if `!disable_pipelining && !is_sharded && can_pipeline_rmeta && semaphore_permits > 1 && codegen_slot_cap == 1`: `let mut extra = permit.split((semaphore_permits - 1) as usize);` moved into `forwarder_task`; drop `extra.take()` right **after** `out_tx_c.send(JobPipelinedMetadata).await.is_ok()`!
  - Whenever `forwarder_task` is aborted (`L3985`, `L4028`, `L4104`, `L4219`), await `let _ = handle.await;` after `handle.abort()` so any owned `extra` permits drop deterministically before sending `JobError`.
  - In `is_linux_ns`: skip acquiring from the unused host `EpochJobserver` (`let lease: Option<JobserverLease> = if is_linux_ns { None } else { ... }`).
  - Clamp `effective_parallel_frontend_threads` to `.min(effective_cpu_slots)` (and `.min(jobserver.budget())` when `!is_linux_ns`).
  - Pass `cpu_slots: effective_cpu_slots` into `ExecutionContext`.

**Steps:**
1. Implement `PrivateJobserverFifo` + unit tests in `src/jobserver.rs`.
2. Add `ENV_LLD_THREADS`, `apply_lld_thread_limit`, `#[allow(clippy::too_many_arguments)]` on `run_lld_driver_inner`, and unit tests in `src/worker/lld_driver.rs`.
3. Add `jobserver_fifo_in_sandbox` to `BwrapMountSpec` and `--setenv CARGO_MAKEFLAGS` in `src/worker/bwrap.rs` + unit test.
4. Wire `cpu_slots`, `PrivateJobserverFifo`, and `ENV_LLD_THREADS` in `src/worker/executor.rs` (and update `ExecutionContext` literals in `bwrap.rs` and `tests/m6a1_tree_bundles_e2e.rs`).
5. Wire `assign.cpu_slots`, `acquire_many_owned`, synchronized static early split, `forwarder_task` abort+await, and `LinuxNs` `EpochJobserver` skip in `src/worker/runner.rs`.

**Tests:**
- `jobserver::tests::private_jobserver_fifo_seeds_exact_tokens_and_cleans_up`
- `worker::lld_driver::tests::apply_lld_thread_limit_overrides_client_flags` (covers `--threads=64`, `--threads 64`, `--no-threads`, `--thinlto-jobs=64`, `--thinlto-jobs 64`)
- `worker::bwrap::tests::bwrap_private_jobserver_fifo_sets_cargo_makeflags_and_blocks_spoof`

**Done when:**
- On `big-server-vm`: `cargo test --lib jobserver::tests worker::lld_driver::tests worker::bwrap::tests worker::executor::tests worker::runner::tests` passes.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `feat(worker): enforce cpu_slots via private bwrap jobserver FIFO and lld thread cap`

---

## Phase 3: Worker Linux cgroup v2 `cpu.max` Enforcement (`Direct` + `SystemdUserScope`)

**Goal:** Enforce a kernel-level Linux cgroup v2 CPU ceiling (`cpu.max` / `CPUQuota=`) on every `linux-ns` `bwrap` sandbox (both `rustc` jobs at `cpu_slots` CPUs and bitcode `.bc -> .o` helpers at `1` CPU), via direct delegated cgroupfs when available and `systemd-run --user --scope` as automatic fallback.

**Edit:**
- `src/worker/cgroup.rs` (new)
- `src/worker/mod.rs`
- `src/worker/bwrap.rs`
- `src/worker/bitcode.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

**Contracts:**

1. `src/worker/cgroup.rs`:
```rust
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
    },
}

/// RAII guard for a `Direct` per-job cgroup v2 directory.
/// On Linux (`#[cfg(target_os = "linux")]`), holds the directory path and `procs_fd` (`O_WRONLY | O_CLOEXEC`).
/// `Drop` closes `procs_fd`, best-effort writes `1\n` to `cgroup.kill`, tries immediate `rmdir`,
/// and on `EBUSY` offloads the `20 × 5ms` retry loop to `tokio::runtime::Handle::try_current().spawn_blocking(...)`
/// (falling back to synchronous retry only outside a Tokio runtime).
/// On non-Linux (`#[cfg(not(target_os = "linux"))]`), defined as a unit struct `pub struct JobCgroupGuard;`
/// (and all Linux-only helpers are gated under `#[cfg(target_os = "linux")]` so non-Linux `clippy --all-targets -- -D warnings` has zero `dead_code` warnings).
#[derive(Debug)]
pub struct JobCgroupGuard { ... }

impl CgroupCpuController {
    /// Probes cgroup v2 availability according to `mode` (`"auto" | "required" | "off"`).
    /// - `"off"` -> `Ok(Disabled)`.
    /// - If `explicit_root.is_some()` and Direct probe fails -> returns `Err` (even in `"auto"`,
    ///   so an explicit `--cgroup-root` is never silently ignored!).
    /// - Otherwise on Linux: tries `Direct`, then `SystemdUserScope`. If neither works: `Err`
    ///   when `mode == "required"`, `tracing::warn!` + `Ok(Disabled)` when `mode == "auto"`.
    pub fn probe(mode: &str, explicit_root: Option<&Path>) -> anyhow::Result<Self>;

    pub fn backend_name(&self) -> &'static str; // "disabled" | "direct-cgroupv2" | "systemd-user-scope"

    /// Formats `cpu.max` with trailing newline:
    /// `format!("{} {}\n", u64::from(cpu_slots.max(1)) * CGROUP_CPU_PERIOD_USEC, CGROUP_CPU_PERIOD_USEC)`
    pub fn format_cpu_max(cpu_slots: u32) -> String;

    /// Formats `CPUQuota=` property value: `format!("CPUQuota={}%", u64::from(cpu_slots.max(1)) * 100)`
    pub fn format_systemd_cpu_quota(cpu_slots: u32) -> String;

    /// Wraps `bwrap_bin` + `bwrap_args` with `.env_clear()` and CPU quota enforcement for `cpu_slots`.
    /// - `Disabled`: `Command::new(bwrap_bin).args(bwrap_args).env_clear()`, returns `(cmd, None)`.
    /// - `Direct`: creates `<jobs_dir>/job-<pid>-<seq>`, writes `format_cpu_max(cpu_slots)`,
    ///   opens `cgroup.procs` (`O_WRONLY | O_CLOEXEC`), attaches async-signal-safe `pre_exec`
    ///   calling ONLY `libc::write(raw_fd, b"0\n".as_ptr().cast(), 2)` (`EINTR` loop; errors return
    ///   ONLY `io::Error::last_os_error()` or `io::Error::from_raw_os_error(libc::EIO)` — zero
    ///   allocations!), sets `.env_clear()`, returns `(cmd, Some(JobCgroupGuard))`.
    /// - `SystemdUserScope`: runs `systemd-run --user --scope --quiet --collect -p CPUQuota=<k*100>% -- <bwrap_bin> <bwrap_args...>`,
    ///   sets `.env_clear()` and preserves ONLY `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`,
    ///   `HOME`, `USER`, `PATH` from current host env, returns `(cmd, None)` in Phase 3.
    pub fn wrap_bwrap_command(
        &self,
        cpu_slots: u32,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>;
}
```
*(Note: `JobCgroupGuard` becomes an enum with `SystemdScope { unit_name, systemctl_bin }` in Phase 4 when `update_cpu_slots` consumes it — zero unused fields in Phase 3.)*

**Linux Probe Details (`src/worker/cgroup.rs`):**
- **Direct probe:**
  - Normalize `mode` first via `crate::config::normalize_and_validate_cgroup_cpu_mode(mode)?` (so direct Rust callers/tests handle empty/mixed-case/invalid modes identically to `Config::load`).
  - Use a process-global `static NEXT_CGROUP_SEQ: AtomicU64 = AtomicU64::new(1);` for both `job-<pid>-<seq>` and `.probe-<pid>-<seq>` so multiple in-process workers never collide on directory names; on any error after `create_dir`, call `let _ = std::fs::remove_dir(...)` so partial failures never leak empty directories.
  - Verify `/sys/fs/cgroup/cgroup.controllers` exists.
  - Resolve root: `explicit_root` if `Some`, else read `/proc/self/cgroup`, find line starting with `"0::"`, strip `"0::"` and trim, reject empty/`"/"`, join via `Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'))`.
  - **Idempotent re-probe:** if `explicit_root.is_none() && root.file_name() == Some(std::ffi::OsStr::new("worker"))`, check if `root.parent()` has `jobs/cgroup.subtree_control` already containing `"cpu"` — if so, reuse `parent/jobs` directly (still running the `.probe` self-test below) so calling `probe()` twice in the same process never nests `worker/worker/jobs`.
  - Verify `"cpu"` is in whitespace-separated tokens of `<root>/cgroup.controllers`.
  - If `"cpu"` is not yet in `<root>/cgroup.subtree_control`:
    - Read `<root>/cgroup.procs` non-empty lines. If non-empty:
      - Only proceed if `explicit_root.is_none()` AND **every** non-empty PID line equals `std::process::id()` (if any foreign PID like `sshd`/`bash`/`cargo` is present, return `Err` immediately WITHOUT mutating `<root>`!).
      - Create `<root>/worker` and write `format!("{}\n", std::process::id())` to `<root>/worker/cgroup.procs`.
      - Try writing `"+cpu\n"` to `<root>/cgroup.subtree_control`; if this fails, best-effort move self back to `<root>/cgroup.procs` and `rmdir <root>/worker` before returning `Err`!
    - Else (`<root>/cgroup.procs` is empty): write `"+cpu\n"` to `<root>/cgroup.subtree_control`.
  - Create `<root>/jobs` (`create_dir_all`) and ensure `"+cpu\n"` is in `<root>/jobs/cgroup.subtree_control`.
  - Self-test: create `<root>/jobs/.probe-<pid>-<seq>`, write `format_cpu_max(1)` to `cpu.max`, read back verifying prefix `"100000 100000"`, `rmdir`.
- **`SystemdUserScope` probe:**
  - Resolve `systemd-run` on `PATH`, resolve `/usr/bin/true` with `/bin/true` fallback (mirroring `bwrap.rs:195-199`).
  - Spawn `systemd-run --user --scope --quiet --collect -p CPUQuota=100% -- <true_bin>` with `stdin/stdout/stderr(Stdio::null())` and wait with a **5s timeout** via `try_wait()` poll loop (`10ms` sleep; on timeout `let _ = child.kill(); let _ = child.wait();` and return `Err`).
- **Non-Linux stub:** normalize `mode` via `normalize_and_validate_cgroup_cpu_mode(mode)?`; `"off"` -> `Ok(Disabled)`; if `explicit_root.is_some() || normalized == CGROUP_CPU_MODE_REQUIRED` -> `Err(...)`; `"auto"` with `explicit_root.is_none()` -> `tracing::warn!` + `Ok(Disabled)`. In non-Linux `wrap_bwrap_command`, bind `let _ = cpu_slots;` so non-Linux `cargo clippy --all-targets -- -D warnings` is warning-free.

2. `src/worker/bwrap.rs`, `src/worker/bitcode.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`:
- Add `cgroup_cpu: CgroupCpuController` to `WorkerSandboxMode::LinuxNs` (update the 2 existing test literals in `bwrap.rs:881, 1395` to `CgroupCpuController::Disabled`).
- Add `cpu_slots: u32` and `cgroup_cpu: &'a CgroupCpuController` to `BwrapMountSpec<'a>` (update ALL existing test literals in `bwrap.rs`, including both `L1619` and Phase 2's new `bwrap_private_jobserver_fifo_sets_cargo_makeflags_and_blocks_spoof`, and destructure the `(cmd, _cg_guard)` return tuple!).
- `build_bwrap_rustc_command` returns `anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>`: calls `spec.cgroup_cpu.wrap_bwrap_command(spec.cpu_slots, spec.bwrap_bin, &args)?` (**remove** the redundant `.env_clear()` at `bwrap.rs:747`!), then `apply_rlimit_fsize(&mut cmd, spec.max_job_fsize_bytes)`.
- Add `#[allow(clippy::too_many_arguments)] pub async fn run_bwrap_bitcode_compile_with_cgroup(..., cgroup_cpu: &CgroupCpuController)` (annotate all 3 definitions: Linux `imp`, non-Linux `imp`, and outer `pub async fn`) calling `cgroup_cpu.wrap_bwrap_command(1, bwrap_bin, &args)?` (**remove** `.env_clear()` at `bwrap.rs:481`!) and holding `_cg_guard` declared BEFORE `kill_guard` so `kill_guard` kills the process group before `_cg_guard` drops. Keep `run_bwrap_bitcode_compile` delegating with `&CgroupCpuController::Disabled`.
- Update `bitcode.rs::compile_bc_to_obj_in_sandbox` to pass `cgroup_cpu`.
- In `executor.rs`: declare `let (mut cmd, _private_fifo, _cgroup_guard)` BEFORE `child` and `let mut pg_guard = ProcessGroupGuard::new(...)` so `pg_guard` drops (killing process group) BEFORE `_cgroup_guard` drops (`cgroup.kill` + `rmdir`).
- In `runner.rs`: at startup (`L1794`), when `sandbox_mode == SANDBOX_MODE_LINUX_NS`, call `CgroupCpuController::probe(&config.worker.cgroup_cpu_mode, config.worker.cgroup_root.as_deref())?`, log `tracing::info!(backend = cgroup_cpu.backend_name(), mode = %config.worker.cgroup_cpu_mode, "initialized worker cgroup v2 CPU controller")`, and store in `WorkerSandboxMode::LinuxNs`.

**Steps:**
1. Implement `src/worker/cgroup.rs` and export `pub mod cgroup;` in `src/worker/mod.rs`.
2. Wire `CgroupCpuController` and `JobCgroupGuard` through `bwrap.rs`, `bitcode.rs`, `executor.rs`, and `runner.rs`.
3. Add unit tests in `src/worker/cgroup.rs` verifying real Linux kernel CPU throttling (`cpu_slots = 1` vs `cpu_slots = 2`).

**Tests:**
- `worker::cgroup::tests::format_cpu_max_and_systemd_quota_values`
- `worker::cgroup::tests::probe_off_returns_disabled_and_explicit_bad_root_errors`
- `worker::cgroup::tests::cgroup_v2_throttles_multithreaded_cpu_burn_in_bwrap` (Linux: probes `CgroupCpuController::probe("required", None)` + `probe_bwrap_sandbox(None)`, runs `bwrap` with `--ro-bind / / --unshare-all --die-with-parent --new-session --clearenv --setenv PATH /usr/bin:/bin -- /bin/sh -c 'pids=""; for i in 1 2 3 4; do ( while :; do :; done ) & pids="$pids $!"; done; sleep 1.5; kill $pids 2>/dev/null || true; wait; times'`, parses line 2 of `times` to get exact child user+sys CPU seconds: asserts `cpu_slots = 1` total CPU time `<= 1.9s`; and on `>= 2`-core host `cpu_slots = 2` total CPU time `>= 1.5×` of 1-CPU burn and `<= 3.8s`).

**Done when:**
- On `big-server-vm`: `cargo test --lib worker::cgroup::tests worker::bwrap::tests worker::executor::tests worker::bitcode::tests` passes.
- On `big-server-vm`: `cargo test --test m9b1_worker_sandbox_and_validation_e2e --test m9b2_bitcode_sandbox_e2e` passes.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `feat(worker): enforce Linux cgroup v2 cpu.max on bwrap rustc and bitcode sandboxes`

---

## Phase 4: Live Mid-Job Idle-CPU Reclamation

**Goal:** Poll the private jobserver FIFO of running multi-slot `linux-ns` jobs (`cpu_slots >= 2`), and once multi-threaded codegen tapers down and tokens stay continuously idle, atomically reclaim those tokens, lower the job's cgroup `cpu.max`/`CPUQuota=`, drop worker semaphore permits, and notify the Coordinator via `JobSlotsReleased`.

**Edit:**
- `src/jobserver.rs`
- `src/worker/cgroup.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/worker/bwrap.rs` (add `slot_control_tx: None` to the 5 `ExecutionContext` test literals at `L911, L999, L1116, L1448, L1564`)
- `tests/m6a1_tree_bundles_e2e.rs` (add `slot_control_tx: None` to `ExecutionContext` at `L595`)

**Contracts:**

1. `src/jobserver.rs` — add `capacity: AtomicU32` (initialized to `seeded + 1` where `seeded = cpu_slots.max(1).saturating_sub(1).min(MAX_BUDGET as u32)`) and live inspection/reclamation methods on `PrivateJobserverFifo`:
```rust
impl PrivateJobserverFifo {
    /// Current total CPU-slot capacity (`1` implicit + tokens in circulation).
    pub fn current_capacity(&self) -> u32;

    /// Unread token bytes currently sitting idle in the kernel FIFO buffer via
    /// `libc::ioctl(fd, libc::FIONREAD, &mut avail)` (`avail: libc::c_int`, clamping `< 0` to `0`).
    pub fn idle_tokens(&self) -> std::io::Result<u32>;

    /// Atomically drains up to `count` unread tokens without dropping `capacity` below
    /// `min_retained_slots.max(1)`.
    /// Uses non-blocking `libc::read` with `EINTR` retry; `EAGAIN`/`EWOULDBLOCK` returns `Ok(0)`.
    /// Uses `capacity.fetch_update` (CAS) to reserve the reclaimable ceiling, deriving `reserved`
    /// strictly from `Ok(prev) => prev - target` (NEVER from a mutable local captured inside the
    /// closure, which retains stale values on CAS retries!), then performs the non-blocking read
    /// and restores `reserved - drained` back to `capacity` on both `WouldBlock` and error paths
    /// so `capacity` never drops below `min_retained_slots.max(1)` and returns actual bytes drained.
    pub fn try_reclaim_tokens(&self, count: u32, min_retained_slots: u32) -> std::io::Result<u32>;

    /// Rollback helper: writes `count` `'+'` bytes back (with `EINTR` retry) and adds `count`
    /// back to `capacity` if a subsequent cgroup shrink fails.
    pub fn restore_tokens(&self, count: u32) -> std::io::Result<()>;
}
```

2. `src/worker/cgroup.rs` — live cgroup quota update on `JobCgroupGuard`:
- Store `systemctl_bin: Option<PathBuf>` in `CgroupCpuController::SystemdUserScope` (probed via `systemctl --version` during `CgroupCpuController::probe()`).
- Convert `JobCgroupGuard` into a 2-variant internal enum (`Direct { dir, procs_fd }` and `SystemdScope { unit_name, systemctl_bin }`), still `#[derive(Debug)]`, returning `Some(JobCgroupGuard::SystemdScope { .. })` with `--unit=<unit_name>` (`format!("shardc-job-{}-{}.scope", std::process::id(), seq)`) from `SystemdUserScope::wrap_bwrap_command`.
- Add:
```rust
impl JobCgroupGuard {
    /// Updates this running job's cgroup CPU ceiling to `new_cpu_slots` (`>= 1`).
    /// - `Direct`: writes `CgroupCpuController::format_cpu_max(new_cpu_slots)` to `<dir>/cpu.max` -> `Ok(true)`.
    /// - `SystemdScope`: runs `systemctl --user --runtime set-property <unit_name> CPUQuota=<k*100>%`
    ///   (NOTE `--runtime` so zero persistent drop-in dirs leak to `~/.config/systemd/user.control/`!)
    ///   with `.env_clear()` + minimal D-Bus host env vars (`XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`,
    ///   `HOME`, `USER`, `PATH`), `.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true)`,
    ///   and a 2s timeout -> `Ok(true)` on exit 0, `Ok(false)` if `systemctl_bin` is `None` or unit exited.
    /// - Non-Linux stub: returns `Ok(false)`.
    pub async fn update_cpu_slots(&self, new_cpu_slots: u32) -> anyhow::Result<bool>;
}
```

3. `src/worker/executor.rs`:
```rust
#[derive(Debug)]
pub enum SlotControlMsg {
    /// Permanently release `n` reclaimed CPU slots (drop worker permits + send `JobSlotsReleased`).
    Release(u32),
}

// On ExecutionContext: add `pub slot_control_tx: Option<tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>`

pub(crate) struct SlotReclaimTracker {
    armed: bool,
    stable_ticks: u32,
    stable_min_idle: u32,
    required_stable_ticks: u32,
}

impl SlotReclaimTracker {
    pub(crate) fn new(required_stable_ticks: u32) -> Self; // clamps required_stable_ticks.max(1)
    /// Uses `in_use = current_capacity.saturating_sub(idle_tokens)` (safe against adversarial
    /// sandbox writes making `idle_tokens > current_capacity`!).
    /// Arms once `in_use >= 2`. Once armed, after `required_stable_ticks` consecutive ticks with
    /// `idle_tokens > 0`, returns `stable_min_idle.min(current_capacity.saturating_sub(1))` and
    /// resets the window.
    pub(crate) fn observe(&mut self, current_capacity: u32, idle_tokens: u32) -> u32;
}
```
- In `LocalProcessExecutor::execute` non-bitcode wait loop (`L2618`, removing `enum WaitBranch` at `L2199` if converting to an inline `loop` makes it unused!):
  - Enable live reclamation when `is_linux_ns && effective_cpu_slots >= 2 && !is_bitcode_shard && ctx.shard_execution.is_none() && ctx.slot_control_tx.is_some() && crate::coordinator::state::effective_codegen_slot_cap(&ctx.normalized_args) > 1`.
  - Initialize `let mut reclaim_interval = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_millis(250), Duration::from_millis(250));` with `reclaim_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);` (prevents burst false-reclaim after slow `systemctl`!).
  - `required_stable_ticks = if ctx.parallel_frontend_threads >= 2 { 8 } else { 3 }`.
  - On tick: query `(fifo.current_capacity(), fifo.idle_tokens())`; if `tracker.observe(cap, idle)` returns `reclaim > 0`:
    1. `let drained = fifo.try_reclaim_tokens(reclaim, 1).unwrap_or(0);`
    2. If `drained > 0`:
       - `let new_slots = fifo.current_capacity();`
       - If `Some(ref cg) = _cgroup_guard`: wrap `cg.update_cpu_slots(new_slots)` inside `tokio::select! { biased; _ = &mut cancel_fut => ..., _ = &mut sleep => ..., res = cg.update_cpu_slots(new_slots) => res }` (so cancel/timeout NEVER stalls for 2s!). If `Ok(true)`, send `SlotControlMsg::Release(drained)`; else call `let _ = fifo.restore_tokens(drained);`!
       - Else (cgroup `Disabled`): send `SlotControlMsg::Release(drained)`.

4. `src/worker/runner.rs`:
- In `run_assigned_job`: spawn `slot_control_task` right before `executor.execute(...)` (after all early error returns at `L3982, L4025, L4101`!) when `is_linux_ns && effective_cpu_slots >= 2 && !is_sharded && codegen_slot_cap > 1`:
  - Split `extra_permits = permit.split((semaphore_permits - 1) as usize)` into `slot_control_task`.
  - On `SlotControlMsg::Release(n)`: compute `to_drop = (n as usize).min(extra_permits.num_permits())`; if `to_drop > 0`, drop `extra_permits.split(to_drop)` and send `WorkerToCoordinator::JobSlotsReleased { job_id, released_slots: to_drop as u32 }` on `out_tx`.
  - Drop `slot_control_tx` (via `execute` returning) and **await `slot_control_task` BEFORE sending `JobCompleted` / `JobError`** so Coordinator never receives `JobSlotsReleased` after `JobCompleted`.

**Steps:**
1. Add `capacity`, `current_capacity`, `idle_tokens`, `try_reclaim_tokens`, `restore_tokens` + unit tests in `src/jobserver.rs`.
2. Add `systemctl_bin`, `JobCgroupGuard::SystemdScope` (`--unit` + `--runtime`), and `update_cpu_slots` + unit test in `src/worker/cgroup.rs`.
3. Add `SlotControlMsg::Release`, `SlotReclaimTracker`, `ExecutionContext.slot_control_tx`, and the 250ms reclamation loop + unit tests in `src/worker/executor.rs` (updating `ExecutionContext` literals in `bwrap.rs` and `tests/m6a1_tree_bundles_e2e.rs`).
4. Wire `slot_control_task` (permit split + `JobSlotsReleased` send + join before `JobCompleted`) in `src/worker/runner.rs`.

**Tests:**
- `jobserver::tests::private_jobserver_fifo_fionread_reclaim_and_restore`
- `worker::cgroup::tests::live_update_cpu_slots_shrinks_running_cgroup` (Linux: verifies live `cpu.max` / `systemctl --user show` shrink and zero leaked files in `~/.config/systemd/user.control/`)
- `worker::executor::tests::slot_reclaim_tracker_ignores_frontend_and_reclaims_after_taper` (including adversarial `idle_tokens > current_capacity` no-panic check!)
- `worker::executor::tests::live_reclamation_releases_idle_slots_mid_job_in_bwrap` (Linux: fake `rustc` script inside `bwrap` with `cpu_slots = 4` reads 3 tokens for 0.4s, writes 2 tokens back and sleeps 1.5s -> asserts `SlotControlMsg::Release(2)` arrives BEFORE exit!)

**Done when:**
- On `big-server-vm`: `cargo test --lib jobserver::tests worker::cgroup::tests worker::executor::tests worker::runner::tests` passes.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `feat(worker): live mid-job idle-CPU reclamation via FIFO FIONREAD and cgroup shrink`

---

## Phase 5: Dynamic Link-Time Slot Re-Boost (Option 3)

**Goal:** When `shardc-lld-driver` starts linking a `ClientVirtualSysroot` binary inside `linux-ns` (either after CGU-tail reclamation on a normal binary or after `.bc` emit on Bitcode Shard 0), ping the worker over a per-job UDS to request available CPU slots from the Coordinator (`JobSlotsRequest`/`JobSlotsGrant`), raise the job's cgroup `cpu.max`/`CPUQuota=`, and pass `--threads=<granted_total>` to `rust-lld`.

**Edit:**
- `src/worker/lld_driver.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

**Contracts:**

1. `src/worker/lld_driver.rs`:
```rust
pub const ENV_LLD_BOOST_IPC_SOCKET: &str = "SHARDC_LLD_BOOST_IPC_SOCKET";
pub const DEFAULT_LINK_BOOST_SLOTS: u32 = 8;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldLinkBoostRequest {
    pub desired_threads: u32,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct LldLinkBoostResponse {
    pub threads: u32,
}
```
- Add `lld_boost_sock: Option<&Path>` to `run_lld_driver_inner` (updating the 2 test call sites at `L1668`, `L1716` to pass `None`).
- In `run_lld_driver_from_env`, read optional `ENV_LLD_BOOST_IPC_SOCKET`.
- **AFTER** `swap_bitcode_objects_over_uds` completes and **BEFORE** `apply_lld_thread_limit`:
  - If `lld_boost_sock` is `Some(path)`, call `request_link_boost_over_uds(path, DEFAULT_LINK_BOOST_SLOTS)` (`2s` read/write timeout, response read capped at `4096 + 1` bytes via `stream.take(4097)`).
  - On `Ok(threads)` with `threads >= 1`, override `max_threads = Some(threads as usize)`.
  - On any UDS error/timeout: **silently** fall back to static `max_threads` (write nothing to stdout/stderr since `rustc` captures driver stderr!).

2. `src/worker/bwrap.rs`:
- Add `pub lld_boost_sock_host_path: Option<&'a Path>` to `BwrapMountSpec<'a>` (update BOTH `BwrapMountSpec` test literals in `bwrap.rs` — `L1619` and Phase 2's test — to `None`).
- In `build_bwrap_rustc_command`, mirror `bc_lld_sock_host_path`:
  ```rust
  if let Some(sock) = spec.lld_boost_sock_host_path {
      args.push(OsString::from("--bind"));
      args.push(sock.as_os_str().to_os_string());
      args.push(OsString::from(format!("{CANONICAL_PREFIX}/lld_boost.sock")));
  }
  ```

3. `src/worker/executor.rs`:
- Extend `SlotControlMsg`:
```rust
#[derive(Debug)]
pub enum SlotControlMsg {
    Release(u32),
    RequestBoost {
        desired_extra: u32,
        reply_tx: tokio::sync::oneshot::Sender<u32>,
    },
}
```
- Strip untrusted `ENV_LLD_BOOST_IPC_SOCKET` from `ctx.normalized_env` (both `LinuxNs` and `None` branches).
- When `is_linux_ns && ctx.link_mode == LinkMode::ClientVirtualSysroot && ctx.slot_control_tx.is_some()`:
  - Bind per-job `lld_boost_listener` at `tempfile::Builder::new().prefix("mr-lb-").tempdir()?.path().join("s")` (mode `0o600`, exact mirror of `bc_lld_listener`), mount at `/__shardc__/lld_boost.sock`, and set `ENV_LLD_BOOST_IPC_SOCKET=/__shardc__/lld_boost.sock`.
- Track:
  - `current_held_slots: u32` (starts at `effective_cpu_slots`; decrements on each successful live reclaim).
  - `last_cgroup_slots: u32` (starts at `effective_cpu_slots`; updated on every successful `cg.update_cpu_slots`).
  - `lld_boost_handled: bool = false` (single-accept cap: once accepted, set `lld_boost_handled = true; let _ = lld_boost_listener.take();` so an adversarial sandbox can never spam `JobSlotsRequest`s, AND pause FIFO reclamation during linking!).
- **Bitcode Shard 0 `emitted_any` tracking:** Add `#[allow(clippy::too_many_arguments)]` on `spawn_emit_cgu` (`L1058`), pass `emitted_any: Arc<AtomicBool>` into `spawn_emit_cgu` (updating its unit-test call at `executor.rs:6684`, and `BitcodeDriverState` at `L6651` if stored there), setting `emitted_any.store(true, Ordering::Release)` right after `emit_tx.send(emit).is_ok()` (`L1137`). In the Bitcode Shard 0 wait loop (and right before `handle_lld_boost_connection`), when `emitted_any.load(Ordering::Acquire)` first becomes true and `current_held_slots > 1`, set `current_held_slots = 1` and best-effort lower cgroup (`cg.update_cpu_slots(1)` wrapped in cancel/timeout `tokio::select!` with `drv.watcher_stop.store(true, Ordering::Release); drv.bg_tasks.abort_all(); kill_child_pg_and_wait(...)` -> update `last_cgroup_slots = 1`).
- Handle `lld_boost_listener.accept()` (when `lld_boost_listener.is_some() && !lld_boost_handled`) in **both** wait loops via a shared helper `handle_lld_boost_connection(...)` wrapped in `tokio::select! { biased; _ = &mut cancel_fut => ..., _ = &mut sleep => ..., ... }` (in the bitcode loop, cancel/timeout arms MUST also run `drv.watcher_stop.store(true, Ordering::Release); drv.bg_tasks.abort_all();` before `kill_child_pg_and_wait(...)`, matching `L2218-2226`!):
  1. Read `LldLinkBoostRequest` JSON line (bounded `4096 + 1` bytes, `500ms` timeout).
  2. `let target = req.desired_threads.clamp(1, DEFAULT_LINK_BOOST_SLOTS);`
  3. `let desired_extra = target.saturating_sub(current_held_slots);`
  4. If `desired_extra > 0`:
     - Send `SlotControlMsg::RequestBoost { desired_extra, reply_tx }` and borrow `&mut reply_rx` in `tokio::time::timeout(Duration::from_millis(750), &mut reply_rx).await`:
       - On `Err(_elapsed)`: call `reply_rx.close();` and check `if let Ok(late_g) = reply_rx.try_recv() && late_g > 0`, immediately send `SlotControlMsg::Release(late_g)` (eliminates the oneshot timeout race so `slot_control_task` can never merge permits while `executor` treats it as `0`!), then treat `granted = 0`.
       - On `Ok(Ok(g))` -> `granted = g`; on `Ok(Err(_))` -> `granted = 0`.
     - If `granted > 0`:
       - `let new_slots = current_held_slots + granted;`
       - If `Some(ref cg) = _cgroup_guard`: call `cg.update_cpu_slots(new_slots).await`:
         - If `Ok(true)`: `current_held_slots = new_slots; last_cgroup_slots = new_slots;`
         - Else: immediately send `SlotControlMsg::Release(granted)` to roll back Coordinator + worker permits!
       - Else (cgroup `Disabled`): `current_held_slots = new_slots;`
  5. Sync cgroup if `last_cgroup_slots != current_held_slots` (handles Bitcode Shard 0 when `granted == 0` and earlier shrink hadn't run yet!).
  6. Write `LldLinkBoostResponse { threads: current_held_slots }` JSON line with a `500ms` timeout.

4. `src/worker/runner.rs`:
- Add `slot_grant_mailboxes: Arc<Mutex<HashMap<String, oneshot::Sender<u32>>>>` in `worker_session` (cleared on disconnect so waiting tasks wake immediately; pass to `run_assigned_job` and update all 3 unit test call sites at `L7686, L7860, L7931`).
- Wire `Some(coordinator_to_worker::Msg::JobSlotsGrant(grant))` at `L2671` with **lossless, leak-free late-grant rollback**:
  ```rust
  let delivered = slot_grant_mailboxes
      .lock()
      .expect("slot_grant_mailboxes mutex poisoned")
      .remove(&grant.job_id)
      .is_some_and(|tx| tx.send(grant.granted_extra_slots).is_ok());
  if !delivered && grant.granted_extra_slots > 0 {
      let msg = WorkerToCoordinator {
          msg: Some(worker_to_coordinator::Msg::JobSlotsReleased(JobSlotsReleased {
              job_id: grant.job_id,
              released_slots: grant.granted_extra_slots,
          })),
      };
      if let Err(mpsc::error::TrySendError::Full(msg)) = out_tx.try_send(msg) {
          let out_tx_c = out_tx.clone();
          tokio::spawn(async move {
              let _ = out_tx_c.send(msg).await;
          });
      }
  }
  ```
- In `run_assigned_job`:
  - Spawn `slot_control_task` whenever `is_linux_ns && ( (effective_cpu_slots >= 2 && !is_sharded && codegen_slot_cap > 1) || link_mode == LinkMode::ClientVirtualSysroot )`.
  - `slot_control_task` owns `extra_permits: Option<OwnedSemaphorePermit>` (initial `permit.split((semaphore_permits - 1) as usize)` for multi-slot normal jobs; `None` for 1-slot binaries or Bitcode Shard 0 whose initial frontend permits belong to `bc_emit_forwarder`).
  - On `SlotControlMsg::RequestBoost { desired_extra, mut reply_tx }`:
    1. Register `(job_id, grant_tx)` in `slot_grant_mailboxes` behind `SlotGrantMailboxGuard` (Drop removes entry).
    2. If `out_tx.send(WorkerToCoordinator::JobSlotsRequest { job_id, desired_extra_slots: desired_extra }).await.is_err()`: `let _ = reply_tx.send(0); break;`.
    3. Borrow `&mut grant_rx` inside `tokio::select! { biased; _ = reply_tx.closed() => None, res = tokio::time::timeout(Duration::from_millis(500), &mut grant_rx) => Some(res) }`, then drop `SlotGrantMailboxGuard` immediately:
       - On `None` (executor cancelled/dropped `reply_rx` -> 0ms wake!) OR `Some(Err(_elapsed))` (500ms timeout): call `grant_rx.close();` and check `if let Ok(late_g) = grant_rx.try_recv() && late_g > 0` -> immediately send `JobSlotsReleased { job_id, released_slots: late_g }` on `out_tx` (zero leak, zero double-rollback because `grant_rx.close()` and `grant_tx.send()` synchronize atomically!). On timeout also `let _ = reply_tx.send(0);`. Then `continue`.
       - On `Some(Ok(Ok(g)))` -> `granted = g`; on `Some(Ok(Err(_)))` -> `let _ = reply_tx.send(0); continue;`.
    4. If `granted == 0`: `let _ = reply_tx.send(0); continue;`.
    5. Acquire worker permits: `try_acquire_many_owned(granted)`, or fallback to `tokio::time::timeout(Duration::from_millis(50), Arc::clone(&semaphore).acquire_many_owned(granted))`:
       - If acquired `p`: check `if reply_tx.send(granted).is_ok()` **BEFORE** merging `p` into `extra_permits`! On `Ok(())`, merge `p` into `extra_permits` (`OwnedSemaphorePermit::merge`); on `Err(_)` (executor timed out!), drop `p` immediately and send `JobSlotsReleased { job_id, released_slots: granted }` on `out_tx`!
       - If failed to acquire permits: immediately send `JobSlotsReleased { job_id, released_slots: granted }` on `out_tx` and `let _ = reply_tx.send(0);`.

**Steps:**
1. Add `ENV_LLD_BOOST_IPC_SOCKET`, `LldLinkBoostRequest`/`Response`, `request_link_boost_over_uds`, and unit tests in `src/worker/lld_driver.rs`.
2. Add `lld_boost_sock_host_path` mount in `src/worker/bwrap.rs` (updating both test literals).
3. Add `SlotControlMsg::RequestBoost`, `emitted_any`, `lld_boost_listener`, cancel-safe `handle_lld_boost_connection`, and `last_cgroup_slots` sync in `src/worker/executor.rs`.
4. Add `slot_grant_mailboxes`, leak-free `JobSlotsGrant` dispatch, and `RequestBoost` handling in `src/worker/runner.rs` (updating the 3 test call sites).

**Tests:**
- `worker::lld_driver::tests::request_link_boost_over_uds_overrides_threads_and_falls_back_silently_on_error`
- `worker::executor::tests::lld_boost_ipc_raises_cgroup_pauses_reclaim_and_rolls_back_on_error` (tests `handle_lld_boost_connection` directly + a real `bwrap` execution check with `ClientVirtualSysroot` `sysroot/metadata.json` + `SysrootLldConfig` verifying UDS boost triggers `RequestBoost`, raises cgroup, pauses reclaim, and rolls back via `Release(granted)` on cgroup error).

**Done when:**
- On `big-server-vm`: `cargo test --lib worker::lld_driver::tests worker::bwrap::tests worker::executor::tests worker::runner::tests` passes.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `feat(worker): dynamically re-boost CPU slots for rust-lld at link start`

---

## Phase 6: End-to-End Integration Test Suite (`tests/cpu_budget_and_cgroup_e2e.rs`)

**Goal:** Verify end-to-end across Coordinator + real `linux-ns` Worker + real `rustc` / `rust-lld` that multi-tenant CPU-slot caps hold strictly, live mid-job reclamation unblocks queued jobs, link-time re-boost restores parallel linking when capacity is free, and `cgroup_cpu_mode = "required"` works for both normal and bitcode-sharded builds.

**Edit:**
- `tests/cpu_budget_and_cgroup_e2e.rs` (new)

**Steps:**
1. Create `tests/cpu_budget_and_cgroup_e2e.rs` (gating Linux-only helpers/imports under `#[cfg(target_os = "linux")]` so non-Linux `cargo clippy --all-targets` is warning-free!) reusing the patterns in `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, and `tests/m9b2_bitcode_sandbox_e2e.rs`.
2. Implement 4 focused, deterministic end-to-end tests:
   - **`cpu_budget_multi_tenant_cap_reclaim_and_boost_grants`**:
     - Multi-tenant Coordinator (`max_cpu_slots_per_job = 4`) + mock `linux-ns` worker (`cpu_cores = 16, max_concurrent_jobs = 16`).
     - Tenant A (`cap = 4`) submits heavy crate -> `cpu_slots == 4`, `tenant_active == 4`; 2nd job queues.
     - Mock worker sends `JobSlotsReleased { job_id: a1, released_slots: 3 }` -> `tenant_active("tenant-a")` drops to `1` and queued light job `a2` immediately dispatches (`cpu_slots == 1`, `tenant_active == 2`).
     - Mock worker sends `JobSlotsRequest { job_id: a1, desired_extra_slots: 4 }` -> receives `JobSlotsGrant { granted_extra_slots: 2 }` (clamped by Tenant A's remaining cap `4 - 2 = 2`!), bringing `tenant_active("tenant-a")` to `4/4` without exceeding cap.
     - When a waiter is queued, `JobSlotsRequest` returns `granted_extra_slots == 0`.
     - Completing/canceling all jobs drains every counter back to exact `0`.
   - **`cpu_budget_live_mid_job_reclamation_wakes_queued_job_end_to_end`** (`#[cfg(target_os = "linux")]`):
     - Skip cleanly if `available_parallelism() < 2`. Set `slots = 4.min(available_parallelism)`.
     - Create a temp `<fake_sysroot>/bin/rustc` `#!/bin/sh` script (chmod `0o755`) that handles:
       - `-vV`: prints all 5 required `rustc -vV` lines (`rustc 1.99.0-fake`, `release: 1.99.0`, `commit-hash: deadbeef1234567890abcdef1234567890abcdef`, `commit-date: 2026-01-01`, `host: x86_64-unknown-linux-gnu`, `LLVM version: 20.1.0`).
       - `--print sysroot`: prints `<fake_sysroot>`.
       - Invocation containing `fake_slow`: reads `slots - 1` bytes from `/__shardc__/ctl/jobserver.fifo` via `dd`, sleeps `0.4s`, writes `slots - 2` (or `1` if `slots == 2`) `'+'` bytes back to `/__shardc__/ctl/jobserver.fifo`, sleeps `2.5s`, writes dummy output `.rlib` to `--out-dir` and exits `0`.
       - Invocation containing `fake_fast`: writes dummy output `.rlib` to `--out-dir` and exits `0`.
     - Start real Coordinator (`queue_wait_ms = 10_000`, `max_cpu_slots_per_job = slots`) and spawn the real `SHARDC_BIN` child process (`shardc worker --coordinator ... --data-dir ... --max-jobs <slots> --allow-root --sandbox-mode linux-ns --cgroup-cpu-mode required`) with `.env("PATH", format!("{}:{}", fake_bin_dir.display(), orig_path))` and `.kill_on_drop(true)` (never mutating in-process `PATH`!).
     - Submit Job 1 (`fake_slow`, `is_workspace_crate: true`, `source_bytes: 128 * 1024`) -> occupies all `slots`/`slots` on worker. Once active, submit Job 2 (`fake_fast`, light crate) -> enters wait queue.
     - Assert Job 2 **completes BEFORE Job 1 finishes**, proving end-to-end FIFO reclamation + cgroup shrink + `JobSlotsReleased`!
   - **`cpu_budget_linux_ns_real_rustc_fifo_cgroup_and_lld_boost`** (`#[cfg(target_os = "linux")]`):
     - Real Coordinator + real `linux-ns` worker via `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(SHARDC_BIN)))` with `cgroup_cpu_mode = "required"`, routed through a lightweight `WorkerControlProxy` (mirroring `m9b2_bitcode_sandbox_e2e.rs`) to observe `AssignJob.cpu_slots` and `JobSlotsRequest`.
     - Compiles a real heavy multi-module `.rlib` crate (`is_workspace_crate: true`, `source_bytes >= 64 KiB` -> asserts `AssignJob.cpu_slots > 1` on `>= 2`-core host), a light `.rlib` crate (`AssignJob.cpu_slots == 1`), AND a real **light** (`source_bytes < 64 KiB` -> `AssignJob.cpu_slots == 1 < DEFAULT_LINK_BOOST_SLOTS`) `ClientVirtualSysroot` linked binary (`bin` invoking `shardc-lld-driver` with `/__shardc__/lld_boost.sock` -> unconditionally asserts `JobSlotsRequest` is observed, `exit_code == 0`, valid ELF output), identical Action Cache hits regardless of `cpu_slots`, and zero leftover FIFOs or sandbox dirs.
   - **`cpu_budget_linux_ns_bitcode_cgu_under_cgroup_required`** (`#[cfg(target_os = "linux")]`):
     - Real Coordinator (`enable_bitcode_sharding = true`, `cgu_shard_min_duration_ms = 0`) + 2 real `linux-ns` workers via `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(SHARDC_BIN)))` with `cgroup_cpu_mode = "required"` and `enable_cgu_sharding = true`.
     - Compiles a real heavy multi-CGU Rust crate (`SHARDC_CGU_SHARDING=1`, `-C opt-level=2`, `-C codegen-units=4` — or `--release`, since `analyze_bitcode_sharding` requires `opt-level` in `1|2|3|s|z`) triggering bitcode sharding across both workers (each peer `.bc -> .o` runs in a 1-CPU cgroup v2 `bwrap` sandbox), asserting `was_sharded == true`, `exit_code == 0`, valid output, and zero active jobs after completion.

**Tests:**
- `cpu_budget_multi_tenant_cap_reclaim_and_boost_grants`
- `cpu_budget_live_mid_job_reclamation_wakes_queued_job_end_to_end`
- `cpu_budget_linux_ns_real_rustc_fifo_cgroup_and_lld_boost`
- `cpu_budget_linux_ns_bitcode_cgu_under_cgroup_required`

**Done when:**
- On `big-server-vm`: `cargo test --test cpu_budget_and_cgroup_e2e` passes (`4/4`).
- On `big-server-vm`: `cargo test --lib` passes completely.
- On `big-server-vm`: `cargo test --test m8d_cold_sharding_and_parallel_frontend_e2e --test m9b1_worker_sandbox_and_validation_e2e --test m9b2_bitcode_sandbox_e2e --test m9d_fair_share_quotas_and_metering_e2e` passes completely.
- On `big-server-vm`: `cargo clippy --all-targets -- -D warnings` passes cleanly.

**Commit:** `test(e2e): verify CPU-slot budgets, live reclamation, link re-boost, and cgroup v2`
