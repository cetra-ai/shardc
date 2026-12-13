# Plan: Phase B1 — Tenant-Aware Protocol, Sandbox Policy Generalization & Warm-VM Affinity

This plan implements Milestone B1 of [DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) in `many-rusts`: adding authoritative `tenant_id` (principal namespace) propagation on every worker job assignment, introducing the `"kvm-microvm"` worker sandbox mode in config/CLI/protocol (with `sandbox_mode` exposed on `Admin`/`Legacy` status and `ListWorkers` while hidden from anonymized tenant status), generalizing all Coordinator and Worker sandbox predicates so both `"linux-ns"` and `"kvm-microvm"` are treated as sandboxed (plus an opt-in `require_microvm_workers` Coordinator dispatch/status policy), and wiring bounded `warm_tenants` heartbeats (with debounced immediate updates on change), pool/capability-scoped `other_tenants_queued` pressure hints on `HeartbeatAck`, and latency-credit warm-VM affinity across all four microVM-eligible Coordinator dispatch paths without restricting parallel fan-out.

## Prerequisites

- Base commit: `main` at `7402f57` (`docs: add Phase B per-tenant Firecracker microVM isolation design doc`), which includes Phase A (`bwrap --seccomp`) and M11d/M11e/M13d.
- Isolated git worktree cut from `7402f57` under `.claude/worktrees/phase-b1` (branch `feat/phase-b1-tenant-protocol`), with parallel sub-worktrees cut from the Phase 1 commit for Phases 2 and 3.
- All Rust compilation, `clippy`, and `cargo test` commands run on `big-server-vm` via `rsync` to a dedicated subdirectory under `~/many-rusts-build/<name>` and `ssh big-server-vm 'bash -lc "..."'` (never locally on `ragnarok`, never on `precision-5770-vm` or `macbook-m4-vm`).

## Read First

- [docs/DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) — Sections 2.2A, 3 (`B7`, `B10`), 4 (`3A`), and 5 (Milestone B1).
- `proto/shardc.proto` — `WorkerSummary` (L230–248), `WorkerRegister` (L485–503), `WorkerHeartbeat` (L505–510), `BitcodeCguTask` (L626–637), `AssignCJob` (L660–663), `AssignJob` (L722–733), `HeartbeatAck` (L740–742), `WorkerAdminInfo` (L888–899).
- `src/config.rs` — sandbox constants (L23–27), `CoordinatorConfig` (L203–298), env loading (L764–780), `normalize_and_validate_sandbox_mode` (L1601–1610).
- `src/cli.rs` — `Command::Coordinator` (L55–88, L1068–1105); `src/main.rs` — `Command::Coordinator` dispatch (L224–275).
- `src/coordinator/auth.rs` — `validate_tenant_id` (L618–638); `src/action_cache.rs` — `LEGACY_NAMESPACE`, `PUBLIC_NAMESPACE` (L12–13).
- `src/coordinator/state.rs` — `DispatchAccess` & `WorkerSessionEntry` (L589–633), `AdminWorkerSnapshot` (L986–998), `dispatch_access_for_principal` / `legacy_dispatch_access` (L1579–1636), `register_worker_for_principal` (L1795–1932), `update_heartbeat` (L2202–2215), `try_assign_job_for_waiter_with_access` (L2560–2577), `try_assign_c_job` (L2804–2820), `try_assign_sharded_job_with_access` (L2923–2925), `try_assign_client_shards_with_access` (L3064–3066), `try_assign_bitcode_shard0_with_access` (L3226–3235), `try_assign_bitcode_cgu_task_with_access` (L3448–3462), `cluster_status` / `cluster_status_filtered` / `cluster_status_for_principal` / `list_workers_admin` (L3728–4175), `predicted_worker_completion_ms` / `cmp_single_job_worker` / `cmp_shard_worker` / `reserve_waiter_slot` (L5297–5401), `worker_matches_access` / `waiter_matches_worker` (L5711–5757).
- `src/coordinator/service.rs` — `AssignCJob` (L3880–3886), `AssignJob` (L4428–4447, L5247–5266, L5904–5923, L6844–6859), `BitcodeCguTask` (L5428–5443), `Heartbeat` / `HeartbeatAck` (L7549–7560), `ListWorkers` (L7923–7956).
- `src/worker/runner.rs` — `run_worker_inner` startup & sandbox resolution (L2683–2740), `WorkerRegister` (L3114–3136), initial/periodic/drain `WorkerHeartbeat` & session `select!` loop (L3259–3443, L3906–4131), `run_assigned_job` `is_linux_ns` checks (L5515–5575, L5816–5862, L6104–6125).
- `src/client/wrap.rs` — `format_cluster_status` (L4093–4115) and its unit tests (L10040–10153).

## What It Is, and What It Is Not

**What works when Milestone B1 is done:**
- Coordinator populates `tenant_id` from the authenticated principal's namespace (`"legacy"`, `"public"`, or validated customer `tenant_id`) on every `AssignJob`, `AssignCJob`, and `BitcodeCguTask`.
- Config, CLI (`--require-microvm-workers`, `SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS`), and `WorkerRegister.sandbox_mode` accept `"kvm-microvm"` alongside `"none"` and `"linux-ns"`.
- Coordinator and Worker treat both `"linux-ns"` and `"kvm-microvm"` as sandboxed (`is_sandboxed_mode`) for `require_sandboxed_workers`, `supports_manifest_dir_mount`, disabling legacy plugin CGU sharding, and live slot control.
- `require_microvm_workers` filters non-microVM workers at dispatch and in `Legacy`/`Tenant`/`Prewarmer` `ClusterStatus`, while still allowing `WorkerRegister` and keeping `Admin` `ClusterStatus` and `ListWorkers` unfiltered.
- `WorkerSummary.sandbox_mode` and `WorkerAdminInfo.sandbox_mode` expose each worker's isolation mode to `Admin`/`Legacy` callers (and `shardc status` prints `, sandbox=<mode>` when non-empty), while anonymized `Tenant`/`Prewarmer` `ClusterStatus` leaves `sandbox_mode` empty and does not group by it.
- Workers configured with `--sandbox-mode kvm-microvm` fail closed at startup until Milestones B4a/B4b add the Firecracker runtime, and worker assignment handlers include a fail-closed `validate_assigned_tenant_id` guard rejecting empty `tenant_id` in `kvm-microvm` mode.
- Workers track warm tenants via `WarmTenantsTracker`, send `warm_tenants` in heartbeats (including debounced immediate `ping_seq = 0` heartbeats on warm-set changes), and record `HeartbeatAck.other_tenants_queued`.
- Coordinator validates/caps `warm_tenants` (`<= 256` valid namespaces), computes pool/capability/cap-aware `other_tenants_queued` on `HeartbeatAck` (`ping_seq > 0`), and applies a bounded 50 ms warm-VM affinity bonus across all four microVM-eligible dispatch paths without hurting parallel fan-out.

**What is out of scope (deferred to later Phase B milestones):**
- EROFS toolchain store and guest kernel/rootfs builder (Milestone B2).
- Guest agent, two-port vsock protocol, and in-guest job execution (Milestones B3a / B3b).
- Privileged VMM launcher, Firecracker snapshot/restore, per-tenant microVM pool supervisor, and actual `kvm-microvm` job execution (Milestones B4a / B4b).
- Pre-baked KVM AMI profile and systemd units in `shardc-cloud` (Milestone B5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **B7** | Authoritative `tenant_id` always comes from the authenticated principal namespace (`"legacy"`, `"public"`, or validated customer `tenant_id`); workers in `kvm-microvm` mode fail closed on empty `tenant_id`. |
| **B10 / Q3A** | `sandbox_mode` is exposed on `Admin`/`Legacy` `ClusterStatus` (`WorkerSummary`) and `ListWorkers` (`WorkerAdminInfo`), and hidden (empty string, excluded from grouping key) on anonymized `Tenant`/`Prewarmer` `ClusterStatus`. |
| **Sec 2.2A** | Unified sandbox predicate (`is_sandboxed_mode`) accepts `"linux-ns"` and `"kvm-microvm"`; `require_microvm_workers` (default `false`) filters at dispatch and status rather than rejecting `WorkerRegister`; `warm_tenants` capped at `<= 256` entries with debounced immediate `ping_seq = 0` heartbeats; bounded 50 ms warm-VM affinity bonus across all four microVM-eligible dispatch paths; `HeartbeatAck.other_tenants_queued` scoped strictly to dispatchable queued waiters matching worker pool/policy/capabilities whose namespace is not warm on that worker. |

## Versions

No new external crates or dependencies are added in Milestone B1.

## Phase Dependency Graph

```text
Phase 1: Proto, Config/CLI & Mechanical Struct Literal Updates
          │
          ├──────────────────────────────────┐
          ▼                                  ▼
Phase 2 (PARALLEL):                  Phase 3 (PARALLEL):
Coordinator Tenant Propagation,      Worker MicroVM Guard, Debounced
Unified Sandbox Policy, Warm-VM      Warm-Tenant Heartbeat Plumbing &
Affinity & Pressure Hints            Client Status Display
          │                                  │
          └──────────────┬───────────────────┘
                         ▼
               Merge Phase 2 + Phase 3
                         │
                         ▼
Phase 4: End-to-End Integration Test Suite (`phase_b1_tenant_protocol_and_affinity_e2e.rs`)
```

**Disjoint Edit Lists for Parallel Phases:**
- **Phase 2 Edit list:** `src/coordinator/auth.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`.
- **Phase 3 Edit list:** `src/worker/mod.rs`, `src/worker/runner.rs`, `src/client/wrap.rs`.
- Zero overlapping files between Phase 2 and Phase 3.

---

## Phase 1: Proto, Config/CLI & Mechanical Struct Literal Updates

### Goal
Add all Milestone B1 protobuf fields, config constants/predicates, Coordinator `require_microvm_workers` config/env/CLI plumbing, and update all existing struct literals and exhaustive patterns so the workspace compiles and passes existing tests cleanly.

### Edit
- `proto/shardc.proto`
- `src/config.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/client/cargo_cmd.rs`
- `src/client/daemon.rs`
- `src/client/onboard.rs`
- `src/client/shadow.rs`
- `src/client/wrap.rs`
- `src/coordinator/service.rs`
- `src/coordinator/state.rs`
- `src/worker/runner.rs`
- `tests/m12_cranelift_backend_e2e.rs`
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- `tests/m8b_binary_action_cache_e2e.rs`
- `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`

### Contracts

#### 1. `proto/shardc.proto` additions
```protobuf
// In message WorkerSummary (after field 17):
  string sandbox_mode = 18;

// In message WorkerRegister (update comment on field 14):
  // Worker execution sandbox mode: "" / "none", "linux-ns", or "kvm-microvm".
  string sandbox_mode = 14;

// In message WorkerHeartbeat (after field 4):
  // Bounded list of tenant namespaces currently warm in this worker's microVM pool.
  repeated string warm_tenants = 5;

// In message BitcodeCguTask (after field 10):
  // Authoritative principal namespace ("legacy", "public", or customer tenant_id).
  string tenant_id = 11;

// In message AssignCJob (after field 2):
  // Authoritative principal namespace ("legacy", "public", or customer tenant_id).
  string tenant_id = 3;

// In message AssignJob (after field 8):
  // Authoritative principal namespace ("legacy", "public", or customer tenant_id).
  string tenant_id = 9;

// In message HeartbeatAck (after field 1):
  // True when at least one dispatchable waiter for a non-warm tenant matches this worker.
  bool other_tenants_queued = 2;

// In message WorkerAdminInfo (after field 10):
  string sandbox_mode = 11;
```

#### 2. `src/config.rs` constants, predicates, and `CoordinatorConfig` field
```rust
pub const SANDBOX_MODE_NONE: &str = "none";
pub const SANDBOX_MODE_LINUX_NS: &str = "linux-ns";
pub const SANDBOX_MODE_KVM_MICROVM: &str = "kvm-microvm";
pub const MAX_WARM_TENANTS_PER_HEARTBEAT: usize = 256;

/// Returns true for isolation modes that isolate jobs from the host OS (`linux-ns` or `kvm-microvm`).
pub fn is_sandboxed_mode(mode: &str) -> bool {
    matches!(mode, SANDBOX_MODE_LINUX_NS | SANDBOX_MODE_KVM_MICROVM)
}

/// Returns true strictly for per-tenant KVM microVM isolation (`kvm-microvm`).
pub fn is_microvm_mode(mode: &str) -> bool {
    mode == SANDBOX_MODE_KVM_MICROVM
}
```
Update `normalize_and_validate_sandbox_mode`:
```rust
pub fn normalize_and_validate_sandbox_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | SANDBOX_MODE_NONE => Ok(SANDBOX_MODE_NONE.to_string()),
        SANDBOX_MODE_LINUX_NS => Ok(SANDBOX_MODE_LINUX_NS.to_string()),
        SANDBOX_MODE_KVM_MICROVM => Ok(SANDBOX_MODE_KVM_MICROVM.to_string()),
        _ => anyhow::bail!(
            "invalid worker.sandbox_mode {mode:?}: expected \"none\", \"linux-ns\", or \"kvm-microvm\""
        ),
    }
}
```
Add to `CoordinatorConfig` (right after `require_sandboxed_workers: Option<bool>`):
```rust
    /// When true, only `"kvm-microvm"` workers are eligible for dispatch and non-admin status.
    pub require_microvm_workers: bool,
```
Default in `CoordinatorConfig::default()`: `require_microvm_workers: false`.
Env var in `Config::load_with_env`:
```rust
        if let Some(val) = env("SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS") {
            config.coordinator.require_microvm_workers = parse_env_bool(
                "SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS",
                &val,
            )?;
        }
```

#### 3. `src/cli.rs` and `src/main.rs`
Add to `Command::Coordinator` (right after `require_sandboxed_workers: Option<bool>`):
```rust
        #[arg(long)]
        require_microvm_workers: Option<bool>,
```
Wire in `src/main.rs` inside `Command::Coordinator { .. }`:
```rust
                    if let Some(val) = require_microvm_workers {
                        config.coordinator.require_microvm_workers = val;
                    }
```

### Steps
1. Apply the proto additions in `proto/shardc.proto`.
2. Add `SANDBOX_MODE_KVM_MICROVM`, `MAX_WARM_TENANTS_PER_HEARTBEAT`, `is_sandboxed_mode`, `is_microvm_mode`, update `normalize_and_validate_sandbox_mode`, and add `CoordinatorConfig::require_microvm_workers` + `SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS` in `src/config.rs`.
3. Add `require_microvm_workers: Option<bool>` to `Command::Coordinator` in `src/cli.rs`, update the exhaustive match at `src/cli.rs:1068`, and wire it in `src/main.rs:224`.
4. Mechanically initialize the new protobuf fields to empty/default values (`sandbox_mode: String::new()`, `warm_tenants: Vec::new()`, `tenant_id: String::new()`, `other_tenants_queued: false`) at all existing struct literals and update the two exhaustive `HeartbeatAck` match patterns at `src/coordinator/service.rs:10819` and `10840` (match `HeartbeatAck { ping_seq: 42, .. }` / `HeartbeatAck { ping_seq: 99, .. }`) across the listed files in `src/` and `tests/`. Do NOT implement Phase 2 or Phase 3 behavioral logic yet.
5. Add unit tests in `src/config.rs` and `src/cli.rs` for the new mode, predicates, env var, TOML key, and CLI flag.

### Tests
- `src/config.rs`:
  - `sandbox_config_defaults_and_validation` (extend or add `microvm_sandbox_config_and_predicates`): verifies `require_microvm_workers` defaults to `false`, TOML `[coordinator] require_microvm_workers = true`, env `SHARDC_COORDINATOR_REQUIRE_MICROVM_WORKERS=true`, `normalize_and_validate_sandbox_mode("  KVM-MICROVM ") == "kvm-microvm"`, `is_sandboxed_mode` true for `"linux-ns"` and `"kvm-microvm"` and false for `"none"`/`""`/`"other"`, `is_microvm_mode` true only for `"kvm-microvm"`.
- `src/cli.rs`:
  - `cli_parses_require_microvm_workers_and_kvm_sandbox_mode`: verifies `shardc coordinator --require-microvm-workers true` (`Some(true)`), `--require-microvm-workers false` (`Some(false)`), and `shardc worker --sandbox-mode kvm-microvm`.

### Done When
On `big-server-vm` in a dedicated build directory (e.g. `~/many-rusts-build/b1-p1`):
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib config::tests` and `cargo test --lib cli::tests` pass.
- `cargo test --no-run` compiles all integration test binaries cleanly.

### Commit
`feat(phase-b1): add microvm sandbox mode, proto fields, and require_microvm_workers config`

---

## Phase 2 (PARALLEL with Phase 3): Coordinator Tenant Propagation, Unified Sandbox Policy, Warm-VM Affinity & Pressure Hints

### Goal
Populate authoritative `tenant_id` on all worker job dispatches, unify Coordinator sandbox/microVM eligibility and `sandbox_mode` status visibility, validate/store `warm_tenants` with pool/capability-scoped `other_tenants_queued` acks, and apply bounded warm-VM affinity across all four microVM-eligible dispatch paths.

### Edit
- `src/coordinator/auth.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Contracts

#### 1. `src/coordinator/auth.rs`
Add public validator right after `validate_tenant_id`:
```rust
/// Returns true if `ns` is a valid warm-tenant namespace reported by a worker heartbeat:
/// either a reserved system namespace (`"legacy"`, `"public"`) or a valid customer `tenant_id`.
pub fn is_valid_warm_tenant_namespace(ns: &str) -> bool {
    ns == LEGACY_NAMESPACE || ns == PUBLIC_NAMESPACE || validate_tenant_id(ns).is_ok()
}
```

#### 2. `src/coordinator/state.rs`
Constants and struct field additions:
```rust
pub(crate) const WARM_VM_AFFINITY_BONUS_MS: f64 = 50.0;
```
- `DispatchAccess`: add `pub require_microvm: bool,`
- `WorkerSessionEntry`: add `warm_tenants: HashSet<String>,` (initialized to `HashSet::new()` in `register_worker_for_principal` and test helper at L7906)
- `AdminWorkerSnapshot`: add `pub sandbox_mode: String,` (populated from `w.sandbox_mode.clone()` in `list_workers_admin`)

Updated signatures and core bodies:
```rust
fn worker_matches_access(w: &WorkerSessionEntry, access: &DispatchAccess) -> bool {
    (!access.require_sandboxed || is_sandboxed_mode(&w.sandbox_mode))
        && (!access.require_microvm || is_microvm_mode(&w.sandbox_mode))
        && access
            .allowed_pools
            .as_ref()
            .is_none_or(|pools| pools.iter().any(|p| p == &w.tenant_pool))
}
```
```rust
/// Updates worker liveness, metrics, and bounded `warm_tenants`.
/// When `hb.ping_seq > 0`, returns whether at least one dispatchable queued waiter for a
/// non-warm tenant matches this worker's pool, sandbox policy, and capabilities.
pub fn update_heartbeat(&self, worker_id: &str, session_id: u64, hb: WorkerHeartbeat) -> bool {
    let mut inner = self.inner.lock().expect("coordinator state mutex poisoned");
    let ping_seq = hb.ping_seq;
    {
        let Some(worker) = inner.workers.get_mut(worker_id) else {
            return false;
        };
        if worker.session_id != session_id {
            return false;
        }
        worker.last_heartbeat = Instant::now();
        if hb.speed_score.is_finite() && hb.speed_score > 0.0 {
            worker.last_speed_score = hb.speed_score;
        }
        if hb.rtt_ms.is_finite() && hb.rtt_ms > 0.0 {
            worker.last_rtt_ms = hb.rtt_ms;
        }
        let mut warm_tenants = HashSet::with_capacity(
            hb.warm_tenants.len().min(MAX_WARM_TENANTS_PER_HEARTBEAT),
        );
        for ns in hb.warm_tenants.into_iter().take(MAX_WARM_TENANTS_PER_HEARTBEAT) {
            if crate::coordinator::auth::is_valid_warm_tenant_namespace(&ns) {
                warm_tenants.insert(ns);
            }
        }
        worker.warm_tenants = warm_tenants;
    }
    if ping_seq == 0 {
        return false;
    }
    let Some(worker) = inner.workers.get(worker_id) else {
        return false;
    };
    if worker.draining {
        return false;
    }
    inner.wait_queue.values().any(|waiter| {
        let ns = waiter.access.namespace.as_str();
        if ns.is_empty() || worker.warm_tenants.contains(ns) {
            return false;
        }
        let cap_ok = waiter.access.max_concurrent_jobs.is_none_or(|cap| {
            inner.tenant_active_jobs.get(ns).copied().unwrap_or(0) < cap as usize
        });
        cap_ok && waiter_matches_worker(waiter, worker)
    })
}
```
```rust
/// Predicted completion time in milliseconds (lower is better).
/// When `tenant_ns` is non-empty and the worker does NOT have that tenant warm,
/// adds `WARM_VM_AFFINITY_BONUS_MS` (50 ms cold-restore credit) so warm workers
/// beat otherwise-equal cold workers while preserving speed/RTT ranking between
/// two warm workers even for `< 50ms` crates.
fn predicted_worker_completion_ms(
    w: &WorkerSessionEntry,
    unit_work_ms: f64,
    active_jobs: usize,
    slot_cap: usize,
    tenant_ns: Option<&str>,
) -> f64 {
    let cap = slot_cap.max(1) as f64;
    let utilization = ((active_jobs as f64) / cap).clamp(0.0, 1.0);
    let load_factor = 1.0 + WORKER_RANK_LOAD_PENALTY * utilization;
    let speed = effective_worker_speed(w.last_speed_score);
    let rtt = effective_worker_rtt_ms(w.last_rtt_ms);
    let network_overhead_ms = rtt * WORKER_RANK_RTT_MULTIPLIER * (1.0 + utilization);
    let base_ms = network_overhead_ms + (unit_work_ms / speed) * load_factor;
    let cold_penalty = if tenant_ns
        .filter(|ns| !ns.is_empty())
        .is_some_and(|ns| !w.warm_tenants.contains(ns))
    {
        WARM_VM_AFFINITY_BONUS_MS
    } else {
        0.0
    };
    base_ms + cold_penalty
}
```
Also add a read-only inspection helper on `CoordinatorState` (used by Phase 4 E2E tests and admin/diagnostics):
```rust
    /// Returns a sorted snapshot of the warm tenant namespaces currently reported by `worker_id`,
    /// or `None` if no worker with that ID is connected.
    pub fn worker_warm_tenants(&self, worker_id: &str) -> Option<Vec<String>> {
        let inner = self.inner.lock().expect("coordinator state mutex poisoned");
        let worker = inner.workers.get(worker_id)?;
        let mut tenants: Vec<String> = worker.warm_tenants.iter().cloned().collect();
        tenants.sort();
        Some(tenants)
    }
```
Update `cmp_single_job_worker` and `cmp_shard_worker` to accept `tenant_ns: Option<&str>` and forward it to `predicted_worker_completion_ms`.

### Steps
1. In `src/coordinator/auth.rs`, import `use crate::action_cache::{LEGACY_NAMESPACE, PUBLIC_NAMESPACE};` and add `pub fn is_valid_warm_tenant_namespace(ns: &str) -> bool`.
2. In `src/coordinator/state.rs`:
   - Update top-level `crate::config` imports (L18–21): replace `SANDBOX_MODE_LINUX_NS` with `MAX_WARM_TENANTS_PER_HEARTBEAT`, `is_microvm_mode`, `is_sandboxed_mode`, and import `use crate::config::SANDBOX_MODE_LINUX_NS;` inside `#[cfg(test)] mod tests` (L6185+) so non-test `lib` builds have zero `unused_imports` warnings under `clippy --all-targets -- -D warnings`.
   - Add `pub require_microvm: bool` to `DispatchAccess` and populate it from `self.config.require_microvm_workers` in `dispatch_access_for_principal` (`Legacy`, `Tenant`, `Prewarmer`; set `true` for `Worker | Admin` defensive arm) and `legacy_dispatch_access`. Update all test `DispatchAccess` literals in `src/coordinator/state.rs` with `require_microvm: false`.
   - Add `warm_tenants: HashSet<String>` to `WorkerSessionEntry` and `pub sandbox_mode: String` to `AdminWorkerSnapshot`.
   - In `register_worker_for_principal`: generalize `supports_manifest_dir_mount` to `reg.supports_manifest_dir_mount && is_sandboxed_mode(&sandbox_mode)`. Do NOT reject non-microVM workers at registration when `require_microvm_workers = true`.
   - Update `worker_matches_access` per contract above.
   - Update `cluster_status_filtered` to accept `(host_triple: Option<&str>, require_sandboxed: bool, require_microvm: bool)`:
     - Skip workers where `require_sandboxed && !is_sandboxed_mode(&w.sandbox_mode)` OR `require_microvm && !is_microvm_mode(&w.sandbox_mode)`.
     - Populate `WorkerSummary.sandbox_mode: w.sandbox_mode.clone()`.
   - Update `cluster_status` to call `self.cluster_status_filtered(host_triple, false, false)` (keeps `Admin` view unfiltered).
   - Update `cluster_status_for_principal`:
     - `AuthPrincipal::Legacy` calls `self.cluster_status_filtered(host_triple, self.config.resolved_require_sandboxed_workers(), self.config.require_microvm_workers)`.
     - `AuthPrincipal::Tenant | AuthPrincipal::Prewarmer` keeps `GroupKey` unchanged (do NOT include `sandbox_mode`) and leaves anonymized `WorkerSummary.sandbox_mode: String::new()`.
   - In `list_workers_admin`, populate `AdminWorkerSnapshot.sandbox_mode: w.sandbox_mode.clone()`.
   - Update `update_heartbeat` per contract above to validate/cap `warm_tenants` and return `other_tenants_queued: bool`, and add `pub fn worker_warm_tenants(&self, worker_id: &str) -> Option<Vec<String>>`.
   - Add `WARM_VM_AFFINITY_BONUS_MS = 50.0` and wire `tenant_ns: Option<&str>` through `predicted_worker_completion_ms`, `cmp_single_job_worker`, `cmp_shard_worker`, and ALL callers:
     - `try_assign_job_for_waiter_with_access`: `Some(access.namespace.as_str())`
     - `try_assign_c_job`: `Some(access.namespace.as_str())`
     - `try_assign_bitcode_shard0_with_access`: `Some(access.namespace.as_str())`
     - `try_assign_bitcode_cgu_task_with_access`: `Some(access.namespace.as_str())`
     - `try_assign_sharded_job_with_access`: `Some(access.namespace.as_str())`
     - `try_assign_client_shards_with_access`: `Some(access.namespace.as_str())`
     - `reserve_waiter_slot`: `Some(waiter.access.namespace.as_str())`
3. In `src/coordinator/service.rs`:
   - Populate `tenant_id` on all 6 dispatch sites:
     - `AssignCJob` (L3881): `tenant_id: ns.to_string()`
     - `run_execute_shards_task` `AssignJob` (L4429): `tenant_id: caller_namespace.clone()`
     - `run_bitcode_sharded_attempt` Shard 0 `AssignJob` (L5248): `tenant_id: caller_namespace.to_string()`
     - `run_bitcode_sharded_attempt` `BitcodeCguTask` (L5430): `tenant_id: task_caller_namespace.clone()`
     - `run_sharded_attempt` `AssignJob` (L5905): `tenant_id: caller_namespace.to_string()`
     - `run_execute_task` `AssignJob` (L6845): `tenant_id: caller_namespace.clone()`
   - In `WorkerSession` heartbeat handler (L7550–7559): capture `let other_tenants_queued = state.update_heartbeat(&worker_id, session_id, hb);` and when `ping_seq > 0` send `HeartbeatAck { ping_seq, other_tenants_queued }`.
   - In `list_workers` (L7937): set `WorkerAdminInfo.sandbox_mode: w.sandbox_mode`.
4. Add unit tests in `src/coordinator/auth.rs`, `src/coordinator/state.rs`, and `src/coordinator/service.rs`.

### Tests
- `src/coordinator/auth.rs`:
  - `warm_tenant_namespace_validation`: accepts `"legacy"`, `"public"`, `"org-123"`, `"tenant_a"`; rejects `""`, `"PUBLIC"`, `"Legacy"`, `"bad/slash"`, `"bad space"`, and strings `> MAX_TENANT_ID_BYTES`.
- `src/coordinator/state.rs`:
  - `kvm_microvm_satisfies_require_sandboxed_and_supports_manifest_dir_mount`: verifies `"kvm-microvm"` matches `require_sandboxed_workers = true`, preserves `supports_manifest_dir_mount = true`, and is eligible in dispatch + `Legacy`/`Tenant` `ClusterStatus`.
  - `require_microvm_workers_filters_dispatch_and_status_without_blocking_register`: verifies `"none"` and `"linux-ns"` workers still register and appear in `Admin` `cluster_status` and `list_workers_admin` (with accurate `sandbox_mode`), while being excluded from `Legacy`/`Tenant` `ClusterStatus` and all dispatch paths; `"kvm-microvm"` worker is selected; anonymized `Tenant` `ClusterStatus` returns empty `sandbox_mode` and merges identical `"linux-ns"` + `"kvm-microvm"` workers into a single anonymized group when `require_microvm_workers = false`.
  - `update_heartbeat_caps_validates_warm_tenants_and_computes_scoped_pressure_hint`: verifies `warm_tenants` drops invalid strings and caps at `MAX_WARM_TENANTS_PER_HEARTBEAT`, returns `false` on `ping_seq == 0` or draining workers, returns `false` when queued waiter is for a tenant already warm on that worker / different pool / incompatible capability / tenant already at `max_concurrent_jobs` cap, and returns `true` for a dispatchable queued waiter of another tenant matching pool + policy + capabilities (both Rust and C waiters).
  - `warm_vm_affinity_prefers_warm_worker_but_preserves_speed_and_parallel_fanout`: verifies across single-job `AssignJob`, `AssignCJob`, bitcode Shard 0, and `BitcodeCguTask` that equal workers prefer the warm worker, a much faster cold worker still beats a slow warm worker, and once the warm worker takes load on a large crate, the next job fans out to an idle cold worker.
- `src/coordinator/service.rs`:
  - Update `coordinator_heartbeat_ack_echoes_ping_seq` to assert `other_tenants_queued == false` when no waiters are queued.
  - `list_workers_reports_worker_sandbox_mode`: verifies `AdminService/ListWorkers` populates `WorkerAdminInfo.sandbox_mode`.

### Done When
On `big-server-vm` in a dedicated build directory (e.g. `~/many-rusts-build/b1-p2`):
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib coordinator::auth::tests` passes.
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.

### Commit
`feat(phase-b1): wire coordinator tenant_id, microvm policy, warm-VM affinity, and queue hints`

---

## Phase 3 (PARALLEL with Phase 2): Worker MicroVM Guard, Debounced Warm-Tenant Heartbeat Plumbing & Client Status Display

### Goal
Fail closed on `"kvm-microvm"` startup and empty `tenant_id` assignments, generalize worker sandbox checks to `is_sandboxed_mode`, wire `WarmTenantsTracker` with debounced immediate `ping_seq = 0` heartbeats and `HeartbeatAck.other_tenants_queued` storage in `run_worker_inner`, and render non-empty `sandbox_mode` in `format_cluster_status`.

### Edit
- `src/worker/mod.rs`
- `src/worker/runner.rs`
- `src/client/wrap.rs`

### Contracts

#### 1. `src/worker/runner.rs`
```rust
pub const WARM_TENANTS_HEARTBEAT_DEBOUNCE: Duration = Duration::from_millis(50);

/// Thread-safe state shared between the worker gRPC session loop and the future
/// microVM pool supervisor (Milestones B4a/B4b): tracks warm tenant namespaces
/// for debounced immediate heartbeats and records the Coordinator's
/// `HeartbeatAck.other_tenants_queued` pressure hint.
#[derive(Debug)]
pub struct WarmTenantsTracker {
    warm_tenants: Mutex<std::collections::BTreeSet<String>>,
    dirty_tx: tokio::sync::watch::Sender<u64>,
    other_tenants_queued: std::sync::atomic::AtomicBool,
}

impl Default for WarmTenantsTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WarmTenantsTracker {
    pub fn new() -> Self {
        let (dirty_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            warm_tenants: Mutex::new(std::collections::BTreeSet::new()),
            dirty_tx,
            other_tenants_queued: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Replaces the warm tenant set (filtering empty strings and capping at
    /// `MAX_WARM_TENANTS_PER_HEARTBEAT`). Returns true and notifies watchers iff changed.
    pub fn set_warm_tenants<I, S>(&self, tenants: I) -> bool
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut next = std::collections::BTreeSet::new();
        for t in tenants {
            let s = t.into();
            if s.is_empty() {
                continue;
            }
            if next.len() >= crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT {
                break;
            }
            next.insert(s);
        }
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if *guard == next {
            return false;
        }
        *guard = next;
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn add_warm_tenant(&self, tenant: impl Into<String>) -> bool {
        let s = tenant.into();
        if s.is_empty() {
            return false;
        }
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.contains(&s) || guard.len() >= crate::config::MAX_WARM_TENANTS_PER_HEARTBEAT {
            return false;
        }
        guard.insert(s);
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn remove_warm_tenant(&self, tenant: &str) -> bool {
        let mut guard = self
            .warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.remove(tenant) {
            return false;
        }
        drop(guard);
        self.dirty_tx.send_modify(|v| *v = v.wrapping_add(1));
        true
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.warm_tenants
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.dirty_tx.subscribe()
    }

    pub fn set_other_tenants_queued(&self, queued: bool) {
        self.other_tenants_queued
            .store(queued, Ordering::Release);
    }

    pub fn other_tenants_queued(&self) -> bool {
        self.other_tenants_queued.load(Ordering::Acquire)
    }
}

/// Fail-closed tenant guard for worker job assignments.
pub fn validate_assigned_tenant_id(sandbox_mode: &str, tenant_id: &str) -> Result<(), String> {
    if crate::config::is_microvm_mode(sandbox_mode) && tenant_id.trim().is_empty() {
        return Err("missing tenant_id in kvm-microvm sandbox mode".to_string());
    }
    Ok(())
}

pub async fn run_worker_with_warm_tenants(
    config: &Config,
    shutdown: oneshot::Receiver<()>,
    warm_tenants: Arc<WarmTenantsTracker>,
) -> anyhow::Result<()> {
    run_worker_inner(config, shutdown, None, None, Some(warm_tenants)).await
}
```

#### 2. `src/client/wrap.rs` (`format_cluster_status`)
Right after computing `rtt`:
```rust
            let sandbox = if !w.sandbox_mode.is_empty() {
                format!(", sandbox={}", w.sandbox_mode)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "  - {}: {}/{} jobs, {} cores, speed={:.2}{}, glibc={}, auto-install={}, hb={}{}, toolchains=[{}]",
                w.worker_id,
                w.active_jobs,
                w.max_concurrent_jobs,
                w.cpu_cores,
                w.speed_score,
                rtt,
                glibc,
                auto_install,
                hb,
                sandbox,
                toolchains
            );
```

### Steps
1. In `src/worker/mod.rs`:
   - Re-export `WarmTenantsTracker` and `run_worker_with_warm_tenants` alongside `run_worker*` (`pub use runner::{...};`).
2. In `src/worker/runner.rs`:
   - Import `is_microvm_mode`, `is_sandboxed_mode` from `crate::config`.
   - Add `WARM_TENANTS_HEARTBEAT_DEBOUNCE`, `WarmTenantsTracker`, `validate_assigned_tenant_id`, and `run_worker_with_warm_tenants`.
   - Extend `run_worker_inner` with `warm_tenants: Option<Arc<WarmTenantsTracker>>` (pass `None` from existing `run_worker`, `run_worker_with_shutdown_with_driver_exe`, `run_worker_with_drain`; unwrap via `warm_tenants.unwrap_or_else(|| Arc::new(WarmTenantsTracker::new()))`).
   - Move `let sandbox_mode = normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?;` and the fail-closed check above `persist_worker_id_file` (before L2675) so rejected startups fail immediately without writing `worker_id` to disk:
     ```rust
     let sandbox_mode = normalize_and_validate_sandbox_mode(&config.worker.sandbox_mode)?;
     if is_microvm_mode(&sandbox_mode) {
         anyhow::bail!(
             "worker sandbox_mode {:?} is not yet available in this build (Firecracker microVM runtime lands in Milestones B4a/B4b)",
             sandbox_mode
         );
     }
     ```
   - Generalize `is_linux_ns` -> `is_sandboxed` (`is_sandboxed_mode(&sandbox_mode)`) at L2733–2738, L3130 (`supports_manifest_dir_mount: is_sandboxed`), L3557, and in `run_assigned_job` (L5521, L5549, L5559, L5816, L5856, L6104). Update the two `runner.rs` error strings at L5554 (`"real manifest dir mount requires a sandboxed worker"`) and L5564 (`"sharding disabled in sandboxed mode"`).
   - Call `validate_assigned_tenant_id(&sandbox_mode, &assign.tenant_id)` (or `&task.tenant_id`) in all 3 inbound assignment arms in `run_worker_inner`:
     - `AssignJob` (after `if draining` check): on `Err(reason)`, send `JobExecutionError { job_id: assign.job_id, reason }` and `continue`.
     - `BitcodeCguTask` (after `if draining` check): on `Err(reason)`, call `send_bitcode_cgu_done_err(&out_tx, &task, reason, Instant::now()).await` and `continue`.
     - `AssignCJob` (after `if draining` check): on `Err(reason)`, send `JobExecutionError { job_id: assign.job_id, reason }` and `continue`.
   - Wire `warm_tenants_tracker` into the session loop:
     - **Before** building the initial `WorkerHeartbeat` at L3259, create `let mut warm_tenants_rx = warm_tenants_tracker.subscribe(); warm_tenants_rx.borrow_and_update();` so any concurrent mutation between the initial snapshot and entering `select!` leaves `warm_tenants_rx` dirty instead of being lost.
     - Populate `warm_tenants: warm_tenants_tracker.snapshot()` on the initial heartbeat (L3261), periodic heartbeat (L3402), and drain heartbeat (L4120).
     - Before entering the session `loop` (L3344), initialize `let mut warm_hb_deadline: Option<tokio::time::Instant> = None;`.
     - Inside `tokio::select!`:
       - Watch `Ok(()) = warm_tenants_rx.changed(), if warm_hb_deadline.is_none() => { warm_hb_deadline = Some(tokio::time::Instant::now() + WARM_TENANTS_HEARTBEAT_DEBOUNCE); }`
       - Fire debounced heartbeat when `warm_hb_deadline` elapses: clear `warm_hb_deadline = None`, call `warm_tenants_rx.borrow_and_update()`, send `WorkerHeartbeat { active_jobs, speed_score, rtt_ms, ping_seq: 0, warm_tenants: warm_tenants_tracker.snapshot() }` (do NOT insert into `pending_pings`), and break with `stream_closed = true` if send fails.
       - On `hb_interval.tick()`: clear `warm_hb_deadline = None` and call `warm_tenants_rx.borrow_and_update()` before building the periodic heartbeat so no redundant duplicate follows immediately.
     - In `HeartbeatAck(ack)`: call `warm_tenants_tracker.set_other_tenants_queued(ack.other_tenants_queued);`.
     - On session teardown at L4214 (next to `*active_out_tx.lock() = None;`): call `warm_tenants_tracker.set_other_tenants_queued(false);` so disconnect/reconnect never retains a stale pressure hint.
3. In `src/client/wrap.rs`, update `format_cluster_status` per contract above.
4. Add unit tests in `src/worker/runner.rs` and `src/client/wrap.rs`.

### Tests
- `src/worker/runner.rs`:
  - `validate_assigned_tenant_id_enforces_non_empty_in_microvm_mode`: allows empty in `"none"` and `"linux-ns"`, rejects empty/whitespace-only in `"kvm-microvm"`, accepts `"legacy"`, `"public"`, `"tenant-a"` in `"kvm-microvm"`.
  - `run_worker_fails_closed_for_kvm_microvm_mode_until_b4`: calls `run_worker_with_shutdown` with a `TempDir` `data_dir` and `sandbox_mode = "kvm-microvm"`, asserts it returns `Err` mentioning `"kvm-microvm"` without connecting or falling back to unsandboxed execution, and asserts no `worker_id` file was persisted.
  - `warm_tenants_tracker_dedups_caps_notifies_and_stores_pressure_hint`: verifies add/remove/set dedup, sorted deterministic `snapshot()`, cap at `MAX_WARM_TENANTS_PER_HEARTBEAT`, `watch` notification only on actual changes, and `other_tenants_queued` toggle.
- `src/client/wrap.rs`:
  - `format_cluster_status_shows_sandbox_mode_only_when_non_empty`: verifies empty `sandbox_mode` omits `sandbox=`, while `"linux-ns"` and `"kvm-microvm"` render `, sandbox=linux-ns` and `, sandbox=kvm-microvm`.

### Done When
On `big-server-vm` in a dedicated build directory (e.g. `~/many-rusts-build/b1-p3`):
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::runner::tests` passes.
- `cargo test --lib client::wrap::tests::format_cluster_status` passes.

### Commit
`feat(phase-b1): add worker microvm guard, warm-tenant heartbeat plumbing, and status sandbox display`

---

## Phase 4: End-to-End Integration Test Suite

### Goal
Verify all Milestone B1 contracts end-to-end over real gRPC coordinator and worker sessions in a dedicated integration test suite.

### Edit
- `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs` (new file)

### Steps
1. Create `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs` using real `CoordinatorService` + tonic gRPC streams (following the multi-tenant harness pattern in `tests/m9b1_worker_sandbox_and_validation_e2e.rs` and `tests/m9b2_bitcode_sandbox_e2e.rs` — mock worker streams for deterministic `"kvm-microvm"` protocol tests plus a real `run_worker_with_warm_tenants` session for live debounced heartbeat + `HeartbeatAck.other_tenants_queued` verification).
2. Implement the 6 E2E test cases listed below.
3. Run the new E2E suite plus key regression E2E suites (`m9b1`, `m9b2`, `m13c`) and `clippy` on `big-server-vm`.

### Tests
1. `b1_e2e_authoritative_tenant_id_propagated_on_rust_c_and_bitcode_assignments`:
   - Verifies `AssignJob.tenant_id`, `AssignCJob.tenant_id`, and `BitcodeCguTask.tenant_id` (plus bitcode Shard 0 `AssignJob.tenant_id`) carry the authenticated customer `tenant_id` in multi-tenant mode, `"public"` for a `Prewarmer` principal, and `"legacy"` in legacy LAN mode.
2. `b1_e2e_require_microvm_workers_filters_dispatch_and_status_while_keeping_admin_unfiltered`:
   - Starts a multi-tenant coordinator with `require_microvm_workers = true`, registers one `"none"`, one `"linux-ns"`, and one `"kvm-microvm"` worker.
   - Verifies all 3 register successfully and appear in `AdminService/ListWorkers` and `Admin` `ClusterStatus` with their exact `sandbox_mode`.
   - Verifies `Tenant` `ClusterStatus` only counts the `"kvm-microvm"` worker and leaves `WorkerSummary.sandbox_mode` empty.
   - Verifies `Execute` and `ExecuteC` dispatch strictly to the `"kvm-microvm"` worker (0 dispatches to `"none"` / `"linux-ns"`).
3. `b1_e2e_admin_legacy_vs_anonymized_tenant_sandbox_mode_visibility`:
   - With `require_microvm_workers = false`, registers both `"linux-ns"` and `"kvm-microvm"` workers with identical capabilities.
   - Verifies `Admin` `ClusterStatus` and `ListWorkers` expose `"linux-ns"` and `"kvm-microvm"`; `Tenant` `ClusterStatus` merges them into one anonymized group with `sandbox_mode == ""`.
4. `b1_e2e_warm_vm_affinity_and_parallel_fanout`:
   - Registers two identical `"kvm-microvm"` workers `w-a` and `w-b`.
   - `w-b` sends `WorkerHeartbeat { ping_seq: 0, warm_tenants: ["tenant-alpha"] }`.
   - Verifies `tenant-alpha`'s `Execute` and `ExecuteC` jobs prefer `w-b` (even though `w-a` sorts lexicographically first), while a simultaneous second heavy job fans out to idle `w-a` instead of queuing behind `w-b`.
5. `b1_e2e_heartbeat_ack_other_tenants_queued_scoped_by_pool_and_warm_set`:
   - Registers two workers in pool `"pool-a"` (`w-a1`, `w-a2`, each `max_concurrent_jobs = 1`) and one worker in pool `"pool-b"` (`w-b1`).
   - Occupies `w-a1` and `w-a2` with `tenant-alpha` jobs (`w-a1` reports `warm_tenants: ["tenant-alpha"]`, `w-a2` reports `warm_tenants: ["tenant-alpha", "tenant-beta"]`).
   - Enqueues a `tenant-beta` job in `"pool-a"`.
   - Verifies periodic heartbeat (`ping_seq > 0`) returns `other_tenants_queued == true` to `w-a1` (does not have `tenant-beta` warm), `other_tenants_queued == false` to `w-a2` (already has `tenant-beta` warm), and `other_tenants_queued == false` to `w-b1` (different pool `"pool-b"`).
6. `b1_e2e_live_worker_debounced_warm_tenants_heartbeat_and_pressure_ack`:
   - Part A (debounced immediate heartbeat): starts a Coordinator with `heartbeat_interval_secs = 30` and a real `shardc::worker::run_worker_with_warm_tenants` (`sandbox_mode = "none"`). Calls `tracker.add_warm_tenant("tenant-live")` and polls `coord.state.worker_warm_tenants(&worker_id)` verifying `Some(vec!["tenant-live"])` arrives within `< 1s` (proving the debounced `ping_seq = 0` heartbeat fired without waiting 30s).
   - Part B (live `HeartbeatAck.other_tenants_queued`): starts a Coordinator with `heartbeat_interval_secs = 0` (which `runner.rs` clamps to `100ms` periodic `ping_seq > 0` ticks) and a real `shardc::worker::run_worker_with_warm_tenants` (`max_concurrent_jobs = 1`, `sandbox_mode = "none"`), occupies its single slot with a `tenant-alpha` job while `tracker.add_warm_tenant("tenant-alpha")`, queues a matching `tenant-beta` waiter on the Coordinator, and polls `tracker.other_tenants_queued()` verifying it flips to `true` (and back to `false` once the `tenant-beta` waiter is cancelled/drained).

### Done When
On `big-server-vm` in `~/many-rusts-build/b1`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --test phase_b1_tenant_protocol_and_affinity_e2e` passes (all 6 tests).
- `cargo test --test m9b1_worker_sandbox_and_validation_e2e` passes.
- `cargo test --test m9b2_bitcode_sandbox_e2e` passes.
- `cargo test --test m13c_remote_clang_e2e` passes.

### Commit
`test(phase-b1): add E2E tests for tenant_id propagation, microvm policy, and warm-VM affinity`
