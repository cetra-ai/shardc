# Plan: Milestone 7e-1b — Coordinator Bitcode CGU Broker, Worker Execution & Cross-Arch E2E Suite

## Summary

Milestone 7e-1b wires the standalone cross-arch LLVM bitcode engine and proto contracts delivered in M7e-1a (`69a1ba4`) into full end-to-end production execution: the coordinator matches remote bitcode CGU workers strictly on `(rustc_commit_hash, llvm_version, target_arch in llvm_targets)` without host-ABI, glibc, or proc-macro `.so` constraints, brokers incremental `BitcodeCguEmit → BitcodeCguTask → BitcodeCguDone → BitcodeCguResult` with 1-retry fault tolerance and Shard 0 local fallback, and stores/retrieves bitcode-sharded `.rlib`s under the dedicated tertiary Action Cache key (`many-rusts-action-key-v2-bitcode-sharded`). Workers execute Shard 0 (`--emit=llvm-bc` + `inotify` watcher + deterministic `.rlib` repack + `*.bc`/stderr cleanup) and cancellable remote `BitcodeCguTask` jobs, verified by a 6-test cross-arch E2E suite (`tests/m7e1_bitcode_sharding_e2e.rs`).

## Prerequisites

- Base commit: `main` at `e36e259` (includes M7a, M7b, Trace Profiler, M7c-1a/1b, M7e-1a, and M7c-2a/2b).
- Remote build/test hosts: `big-server-vm` (`RUSTC_WRAPPER="" ~/.cargo/bin/cargo`, `--lib` + `clippy`), `precision-5770-vm` (full `cargo test` + all E2E suites + `clippy`), and `macbook-m4-vm` (`aarch64` cross-arch verification). Never run `cargo` locally on `ragnarok`.
- No new external crate dependencies are required.

## Read First

- [docs/DESIGN_COLD_BUILDS.md](DESIGN_COLD_BUILDS.md) — §3.4, §4 (D5–D6), §6 (Milestone 7e-1b)
- [docs/SPIKE_M7E0.md](SPIKE_M7E0.md) — Shard 0 flags, `lib` prefix `.rlib` member mismatch, `embed-bitcode<thinlto>` + `.llvmbc` rewrite
- [proto/many_rusts.proto](../proto/many_rusts.proto) — `BitcodeCodeGenSpecProto`, `BitcodeShardSpec`, `BitcodeCguEmit`, `BitcodeCguTask`, `BitcodeCguDone`, `BitcodeCguResult`, `AssignJob`, `WorkerToCoordinator`, `CoordinatorToWorker`
- [src/action_key.rs](../src/action_key.rs) — `analyze_bitcode_sharding`, `compute_bitcode_sharded_action_key`, `BitcodeShardingAnalysis`
- [src/worker/bitcode.rs](../src/worker/bitcode.rs) — `compile_bc_to_obj`, `repack_rlib_with_objects`, `list_rlib_members`, `extract_rlib_member`, `spawn_rcgu_bc_watcher`, `compress_bitcode_inline`, `decompress_bitcode_inline`, `is_llvm_bitcode_bytes`, `target_arch_from_triple`, `BitcodeCodeGenSpec::{to_proto, try_from_proto}`
- [src/elf.rs](../src/elf.rs) — `is_elf_bytes`
- [src/coordinator/state.rs](../src/coordinator/state.rs) — `WorkerSessionEntry`, `RegistryInner`, `register_worker`, `unregister_worker_session`, `expire_stale_workers`, `try_assign_sharded_job`, `cancel_job`, `worker_matches_spec`, `matches_requirements`, `cmp_single_job_worker`, `cmp_shard_worker`
- [src/coordinator/service.rs](../src/coordinator/service.rs) — `lookup_action_cache_entry`, `ExecutionServiceImpl::get_action_result`, `run_sharded_attempt`, `run_execute_task`, `WorkerServiceImpl::worker_session`
- [src/worker/executor.rs](../src/worker/executor.rs) — `OutputUploader`, `ExecutionContext`, `LocalProcessExecutor::execute`
- [src/worker/runner.rs](../src/worker/runner.rs) — `MatchedToolchain`, `find_matching_toolchain`, `run_worker_with_shutdown_with_driver_exe`, `run_assigned_job`, `ensure_blob_in_cas_singleflight`
- [tests/m5a2_remote_rlib_sharding_e2e.rs](../tests/m5a2_remote_rlib_sharding_e2e.rs) — `TestCoordinator`, `RealWorkerHandle`, `MockWorkerHandle`, `ClientTestEnv`

## What It Is, and What It Is Not

**What works when done:**
- Cross-arch LLVM bitcode CGU sharding on **both stable (`1.99.1+` / LLVM ≥ 18) and nightly** for eligible `rlib`/`lib` crates (`opt-level != 0`, non-LTO `rlib`, Linux target), including crates depending on `x86_64` proc-macro `.so`s whose CGUs compile natively on `aarch64` workers!
- Coordinator dynamic post-frontend CGU broker: zero upfront remote slot reservation, 1-retry fault tolerance on remote CGU failure/disconnect, instant Shard 0 local fallback when remote workers are busy or fail, and full cancellation cleanup on every exit path.
- Tertiary Action Cache lookup & isolated write under `many-rusts-action-key-v2-bitcode-sharded` (`GetActionResult` + `run_execute_task`), never polluting the primary unsharded key.
- Deterministic `.rlib` repack preserving verbatim member names (handling `lib` prefix discrepancies), unconditional zero-bitcode-leak verification, cleanup of emitted `*.rcgu.bc`/`*.bc` files, and filtering of synthetic `llvm-bc` JSON artifact lines from stderr.
- 6-test end-to-end suite (`tests/m7e1_bitcode_sharding_e2e.rs`) covering cross-arch `aarch64`-worker execution, downstream `-C lto=no/thin/fat`, 1-retry + local fallback, fast-fail compile error, Shard 0 disconnect fallback, `> 512 KiB` CAS transport, and full Cargo 3-crate proc-macro workspace build.

**What is out of scope:**
- BwoB `ClientVirtualSysroot` non-LTO `bin`/`test` bitcode sharding (`lld_driver` UDS `.o`-swap handshake) → **M7e-2**.
- Cross-module `bin`/`test` ThinLTO and fat-LTO (`cgu=1`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D5** | Unlock `aarch64` workers for `x86_64` proc-macro graphs via cross-arch LLVM bitcode CGU sharding (`M7e`), dropping Rosetta (`M7d`). |
| **D6** | Refined Candidate A (`libLLVM.so.*` standard LLVM C API + `assign-guid,embed-bitcode<thinlto>` + `.llvm.lto` → `.llvmbc` rewrite) proven in `docs/SPIKE_M7E0.md`. |

## Versions

No new external crate dependencies are added in Milestone 7e-1b.

## Phase Dependency Graph

```text
  Phase 7e1b.1 (Coordinator: src/coordinator/state.rs, src/coordinator/service.rs)
        │                                       (runs IN PARALLEL with 7e1b.2!)
  Phase 7e1b.2 (Worker: src/worker/executor.rs, src/worker/runner.rs,
                        tests/m6a1_tree_bundles_e2e.rs)
        │
        └──────────────────┬───────────────────┘
                           ▼
  Phase 7e1b.3 (E2E Suite: tests/m7e1_bitcode_sharding_e2e.rs)
```

- **Phases 7e1b.1 (coordinator)** and **7e1b.2 (worker)** have strictly disjoint **Edit** lists and run **in parallel**!

---

## Phase 7e1b.1 — Coordinator Cross-Arch Bitcode CGU Broker & Tertiary Action Cache

### Goal
Implement cross-arch bitcode worker matching, dynamic CGU task scheduling/cancellation/eviction cleanup in `CoordinatorState`, the `run_bitcode_sharded_attempt` broker in `src/coordinator/service.rs`, and tertiary `bitcode_action_key` Action Cache lookup/write across `get_action_result` and `run_execute_task`.

### Edit
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Contracts

In `src/coordinator/state.rs`:
1. **New public assignment type:**
   ```rust
   #[derive(Debug)]
   pub struct AssignedBitcodeCguTask {
       pub task_id: String,
       pub worker_id: String,
       pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
       pub done_rx: oneshot::Receiver<BitcodeCguDone>,
   }
   ```
2. **State additions on `WorkerSessionEntry` and `RegistryInner`:**
   - On `WorkerSessionEntry`: add `active_bitcode_tasks: HashSet<String>` (initialized `HashSet::new()`).
   - Define helper `fn worker_active_load(w: &WorkerSessionEntry) -> usize { w.active_jobs.len() + w.active_bitcode_tasks.len() }` and use it consistently everywhere worker load/free slots are read:
     - single-job, sharded, client-shard, and bitcode capacity checks (`worker_active_load(w) < slot_cap`),
     - `try_assign_job_for_waiter`'s `free_for` closure (`(w.max_concurrent_jobs as usize).saturating_sub(worker_active_load(w))`),
     - `free_worker_slot_counts` (`(w.max_concurrent_jobs as usize).saturating_sub(worker_active_load(w))`),
     - `cmp_shard_worker` (`a_free`, `b_free`, and `predicted_worker_completion_ms(..., worker_active_load(a), a_cap)`),
     - `cluster_status` (`WorkerSummary.active_jobs` and `ClusterStatus.total_active_jobs` use `u32::try_from(worker_active_load(w)).unwrap_or(u32::MAX)`).
   - On `RegistryInner`:
     - `bitcode_emit_txs: HashMap<String, mpsc::UnboundedSender<BitcodeCguEmit>>` (keyed by `parent_job_id`).
     - `bitcode_tasks: HashMap<String, InFlightBitcodeTask>` (keyed by `task_id`), where:
       ```rust
       #[derive(Debug)]
       struct InFlightBitcodeTask {
           worker_id: String,
           session_id: u64,
           parent_job_id: String,
           cgu_id: String,
           done_tx: oneshot::Sender<BitcodeCguDone>,
       }
       ```
3. **Matching helpers:**
   - Keep `matches_requirements(worker, req, needs_glibc, requires_host_abi, requires_tree_bundles, require_cgu_sharding) -> bool` with its exact **6-argument** signature unchanged!
   - Add `require_bitcode_target_arch: Option<&str>` to `worker_matches_spec` (passed as `None` by existing `matches_requirements` and `waiter_matches_worker`): when `Some(arch)`, requires `!arch.is_empty()` and the matched `ToolchainInfo` entry MUST also satisfy `tc.bitcode_sharding_supported && tc.llvm_targets.iter().any(|t| t == arch)`.
   - Add private helper `fn worker_matches_bitcode_cgu(worker: &WorkerSessionEntry, commit_hash: &str, llvm_version: &str, target_arch: &str) -> bool` (private, matching `worker_matches_spec` since `WorkerSessionEntry` is private): returns `true` iff `!commit_hash.is_empty() && commit_hash != "unknown" && !llvm_version.is_empty() && llvm_version != "unknown" && !target_arch.is_empty()` AND `worker.toolchains.iter().any(|tc| tc.bitcode_sharding_supported && tc.commit_hash == commit_hash && tc.llvm_version == llvm_version && tc.llvm_targets.iter().any(|t| t == target_arch))` — checking **NO** `host_triple`, **NO** `glibc_version`, **NO** `target_triples`, **NO** `supports_tree_bundles`!
4. **CoordinatorState broker methods:**
   - `pub fn try_assign_bitcode_shard0(&self, req: &ExecuteRequest) -> Option<AssignedJob>`:
     - Rejects empty/`"unknown"` `rustc_commit_hash` or `llvm_version`. Computes `target_arch = crate::worker::bitcode::target_arch_from_triple(&req.target_triple)`; rejects if `target_arch.is_empty()`.
     - Under `self.inner.lock()`: requires `inner.wait_queue.is_empty()`.
     - Finds free Shard 0 candidates using `effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref())` (plus `request_needs_glibc(req)`, `request_requires_host_abi(req)`, `request_has_tree_bundles(req)`, matching `matches_requirements`), `worker_matches_spec(..., effective_min_glibc, ..., require_cgu_sharding: false, require_bitcode_target_arch: Some(target_arch))`, `cpu_cores > 0`, `max_concurrent_jobs > 0`, `worker_active_load(w) < w.max_concurrent_jobs as usize`, **AND** requires that at least ONE OTHER connected worker (`other.worker_id != candidate.worker_id`, `other.cpu_cores > 0`, `other.max_concurrent_jobs > 0`) satisfies `worker_matches_bitcode_cgu(other, &req.rustc_commit_hash, &req.llvm_version, target_arch)`.
     - Computes `unit_work_ms = request_unit_work_ms(req.estimated_duration_ms, &candidates)` and selects best Shard 0 candidate with `cmp_single_job_worker(a, (a.max_concurrent_jobs as usize).saturating_sub(worker_active_load(a)), b, (b.max_concurrent_jobs as usize).saturating_sub(worker_active_load(b)), unit_work_ms)`, allocates `job_id = Uuid::new_v4().to_string()`, registers `InFlightJob` + `worker.active_jobs.insert(job_id.clone())`, and returns `Some(AssignedJob { ... })`.
   - `pub fn register_bitcode_parent(&self, parent_job_id: String) -> mpsc::UnboundedReceiver<BitcodeCguEmit>`.
   - `pub fn deliver_bitcode_cgu_emit(&self, session_id: u64, emit: BitcodeCguEmit)`: verifies `inner.in_flight_jobs.get(&emit.parent_job_id).is_some_and(|j| j.session_id == session_id)` (preventing stale-session spoofing!) and forwards `emit` to `inner.bitcode_emit_txs.get(&emit.parent_job_id)`.
   - `pub fn try_assign_bitcode_cgu_task(&self, parent_job_id: &str, cgu_id: &str, shard0_worker_id: &str, exclude_worker_id: Option<&str>, commit_hash: &str, llvm_version: &str, target_arch: &str) -> Option<AssignedBitcodeCguTask>`:
     - Under `self.inner.lock()`: **FIRST requires `inner.bitcode_emit_txs.contains_key(parent_job_id)`** (returning `None` immediately once the parent has been unregistered — closing the cleanup/spawn slot-leak race!).
     - Filters `inner.workers.values()` for `w.worker_id != shard0_worker_id`, `exclude_worker_id != Some(w.worker_id.as_str())`, `worker_matches_bitcode_cgu(w, commit_hash, llvm_version, target_arch)`, `w.cpu_cores > 0`, `w.max_concurrent_jobs > 0`, and `worker_active_load(w) < w.max_concurrent_jobs.min(w.cpu_cores) as usize`.
     - Sorts candidates by `cmp_shard_worker(a, b, 500.0)` (preferring faster-IPC workers such as `aarch64` M4 while spreading load via `worker_active_load`).
     - Allocates `task_id = format!("bc-{}-{}", parent_job_id, Uuid::new_v4())`, inserts into `worker.active_bitcode_tasks` and `inner.bitcode_tasks` (storing `cgu_id: cgu_id.to_string()`), returns `Some(AssignedBitcodeCguTask { ... })`.
   - `pub fn finish_bitcode_cgu_task(&self, session_id: u64, done: BitcodeCguDone)`: under lock, verifies `task.session_id == session_id`, removes from `inner.bitcode_tasks` & `worker.active_bitcode_tasks`, updates `worker.last_heartbeat`, wakes waiters, sends `done` on `done_tx`.
   - `pub fn cancel_bitcode_cgu_task(&self, task_id: &str, reason: &str)`: removes from `inner.bitcode_tasks` & `worker.active_bitcode_tasks`, wakes waiters, `try_send`s `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob { job_id: task_id.to_string(), reason: reason.to_string() })) }` on `worker.tx`.
   - `pub fn cleanup_bitcode_parent_and_tasks(&self, parent_job_id: &str, reason: &str)`: **atomically under a single `self.inner.lock()`**, removes `parent_job_id` from `inner.bitcode_emit_txs` AND drains all `task_id`s in `inner.bitcode_tasks` where `t.parent_job_id == parent_job_id` (removing each from `bitcode_tasks` and its worker's `active_bitcode_tasks`), wakes waiters, drops the lock, and `try_send`s `CancelJob` to each affected worker. (Because `try_assign_bitcode_cgu_task` checks `inner.bitcode_emit_txs.contains_key(parent_job_id)` under the same lock, no racing broker task can ever insert a leaked slot after cleanup!)
   - **Eviction cleanup in ALL 3 paths (`register_worker` replacement, `unregister_worker_session`, `expire_stale_workers`):** drain `old.active_bitcode_tasks` from `inner.bitcode_tasks` and send `BitcodeCguDone { task_id, parent_job_id, cgu_id, ok: false, error: <reason>, ..Default::default() }` on each `done_tx` (after dropping lock) so broker retries immediately!

In `src/coordinator/service.rs`:
1. **Constants & Tertiary Action Cache lookup:**
   - Add `const BITCODE_CGU_TASK_TIMEOUT: Duration = Duration::from_secs(300);` (remember `CoordinatorConfig` has no `job_timeout_secs` field!).
   - Update `lookup_action_cache_entry` signature to:
     ```rust
     async fn lookup_action_cache_entry(
         state: &CoordinatorState,
         primary_key: &str,
         secondary_key: Option<&str>,
         bitcode_key: Option<&str>,
         omit_output_blobs: bool,
         max_worker_glibc: Option<&GlibcVersion>,
     ) -> anyhow::Result<Option<(ActionResult, Vec<InlineBlob>)>>
     ```
     Checking `primary_key` → `secondary_key` (if non-empty & `!= primary_key`) → `bitcode_key` (if non-empty & `!= primary_key` & `Some(bc) != secondary_key`).
   - Update `ExecutionServiceImpl::get_action_result` to pass `req.bitcode_action_key.as_deref()`.
   - Update `run_execute_task` to compute `let bitcode_sharding = analyze_bitcode_sharding(&req);` and `let bitcode_key = compute_bitcode_sharded_action_key(&req);`, and pass `bitcode_key.as_deref()` into `lookup_action_cache_entry`.
2. **`WorkerServiceImpl::worker_session` dispatch (inside the spawned `async move` loop using captured local `state`, NOT `self.state`!):**
   - Wire `Some(worker_to_coordinator::Msg::BitcodeCguEmit(emit))`: call `state.touch_worker_liveness(&worker_id, session_id);` and `state.deliver_bitcode_cgu_emit(session_id, emit);`.
   - Wire `Some(worker_to_coordinator::Msg::BitcodeCguDone(done))`: call `state.touch_worker_liveness(&worker_id, session_id);` and `state.finish_bitcode_cgu_task(session_id, done);`.
3. **`run_bitcode_sharded_attempt`:**
   - Signature:
     ```rust
     async fn run_bitcode_sharded_attempt(
         state: &Arc<CoordinatorState>,
         tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
         req: &ExecuteRequest,
         bitcode_key: Option<&str>,
         analysis: &BitcodeShardingAnalysis,
         shard0: AssignedJob,
     ) -> ShardedAttemptOutcome
     ```
   - Define an RAII `struct BitcodeParentCleanupGuard { state: Arc<CoordinatorState>, parent_job_id: String, reason: &'static str }` whose `Drop` calls `self.state.cleanup_bitcode_parent_and_tasks(&self.parent_job_id, self.reason)` (avoiding any borrow-checker conflict with `&mut broker_tasks` and protecting against future drop/cancellation!), and call `broker_tasks.abort_all()` + explicit `cleanup_guard` drop on exit.
   - **Strict `state.cancel_job(&parent_job_id, ...).await` (`async fn`!) invariant:**
     - If `!send_accepted_event(tx, parent_job_id.clone(), false, true).await`: call `state.cancel_job(&parent_job_id, "client disconnected").await`, return `ShardedAttemptOutcome::ClientDisconnected`.
     - Register `let mut emit_rx = state.register_bitcode_parent(parent_job_id.clone());` and arm `BitcodeParentCleanupGuard` BEFORE sending `AssignJob`.
     - Send `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob { job_id: parent_job_id.clone(), request: Some(req.clone()), disable_pipelining: true, shard_spec: None, bitcode_shard_spec: Some(BitcodeShardSpec { parent_job_id: parent_job_id.clone(), codegen_spec: Some(analysis.codegen_spec.to_proto()), explicit_codegen_units: analysis.explicit_codegen_units.unwrap_or(0) }) })) }` raced against `tx.closed()` and `tokio::time::timeout(Duration::from_secs(5), ...)`. On `tx.closed()`: `state.cancel_job(...).await`, return `ClientDisconnected`. On timeout or send error: `state.cancel_job(&parent_job_id, "failed to dispatch bitcode shard0").await`, return `ShardedAttemptOutcome::FallbackUnsharded { reason, failed_worker_id: Some(shard0.worker_id) }`.
   - Event loop (`tokio::select!`) with `broker_tasks: JoinSet<Option<PinGuard>>` and `cgu_obj_pins: Vec<PinGuard>` (holding CAS-backed remote `.o` pins alive for the full lifetime of `run_bitcode_sharded_attempt`, matching `shard_blob_pins` in `run_sharded_attempt`!) racing:
     - `tx.closed()`: `state.cancel_job(&parent_job_id, "client disconnected").await`, `broker_tasks.abort_all()`, return `ShardedAttemptOutcome::ClientDisconnected`.
     - `Some(res) = broker_tasks.join_next(), if !broker_tasks.is_empty()`: if `Ok(Some(pin)) = res`, push `pin` onto `cgu_obj_pins` (reaping finished broker handles so high-CGU crates never leak `JoinSet` entries).
     - `Some(emit) = emit_rx.recv()`: spawn a broker task in `broker_tasks` (cloning owned `target_arch: String`, `commit_hash`, `llvm_version`, `codegen_spec_proto`, `emit.bc_digest`, `emit.bc_zstd_inline` per attempt):
       - If `emit.bc_zstd_inline.is_empty()`: validate `CasStore::validate_digest(&emit.bc_digest)` and pin `let _bc_pin = state.cas.pin(&CasBlobKey::new(emit.bc_digest.clone(), false), CAS_PIN_GRACE)` (held across remote attempts; if invalid/missing, immediately send `compile_locally: true` to Shard 0 and return `None`!).
       - Attempt up to 2 remote workers (`let mut exclude: Option<String> = None; for _attempt in 0..2 { ... }`):
         - Call `state.try_assign_bitcode_cgu_task(&parent_job_id, &emit.cgu_id, &shard0_worker_id, exclude.as_deref(), &commit_hash, &llvm_version, &target_arch)`: if `None`, break to local fallback!
         - Send `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::BitcodeCguTask(BitcodeCguTask { task_id, parent_job_id, cgu_id, rustc_commit_hash, llvm_version, target_triple, codegen_spec: Some(codegen_spec_proto.clone()), bc_digest: emit.bc_digest.clone(), bc_raw_size: emit.bc_raw_size, bc_zstd_inline: emit.bc_zstd_inline.clone() })) }` to remote worker with 5s timeout; on **either** timeout (`Err(_)`) OR channel error (`Ok(Err(_))`), call `state.cancel_bitcode_cgu_task(&task_id, "send failed")`, set `exclude = Some(remote_worker_id)`, continue to retry.
         - Await `tokio::time::timeout(BITCODE_CGU_TASK_TIMEOUT, done_rx)`:
           - On `Ok(Ok(done))` with `done.ok`: validate `CasStore::validate_digest(&done.obj_digest).is_ok() && done.obj_raw_size > 0`, and if `done.obj_zstd_inline.is_empty()` verify & pin via `state.cas.pin_with_size(&CasBlobKey::new(done.obj_digest.clone(), false), CAS_PIN_GRACE)` asserting `cas_size == done.obj_raw_size` (returning `Some(pin)` from the broker task so `cgu_obj_pins` keeps the `.o` pinned until Shard 0 finishes!). If valid, send `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::BitcodeCguResult(BitcodeCguResult { parent_job_id, cgu_id, compile_locally: false, obj_digest: done.obj_digest, obj_raw_size: done.obj_raw_size, obj_zstd_inline: done.obj_zstd_inline })) }` to `shard0_tx` with a 5s timeout and return `obj_pin`! If invalid/missing/size-mismatch in CAS, set `exclude = Some(remote_worker_id)` and continue to retry!
           - On `Ok(Ok(done))` with `!done.ok`, timeout, or channel close: `state.cancel_bitcode_cgu_task(&task_id, "bitcode cgu failed/timed out")`, set `exclude = Some(remote_worker_id)`, continue to retry.
       - If no remote attempt succeeded: send `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::BitcodeCguResult(BitcodeCguResult { parent_job_id, cgu_id, compile_locally: true, obj_digest: String::new(), obj_raw_size: 0, obj_zstd_inline: Vec::new() })) }` to `shard0_tx` with a 5s timeout and return `None`.
     - `ev = shard0.event_rx.recv()`:
       - `Some(JobEvent::Completed { result, inline_outputs, duration_ms })`: call `broker_tasks.abort_all()` first, then drop `cleanup_guard` (preserving exact reverse-declaration order!). If `result.exit_code != 0`, send `Completed` (`was_sharded = true`, `executed_speed_score = 0.0`) and return `Done` (fast-fail compile error, no unsharded retry!). If `exit_code == 0` (mirroring `handle_w0_terminal_event` exactly!):
         - If `!inline_outputs.is_empty()`, run `tokio::task::spawn_blocking(move || ingest_inline_blobs_blocking(cas, inline_outputs)).await` producing `(_inline_output_pins, verified_inline_map)`; on join or ingest error, skip Action Cache write and return `ShardedAttemptOutcome::FallbackUnsharded { reason, failed_worker_id: Some(shard0_worker_id) }`.
         - Call `let _output_pins = verify_and_pin_outputs(&state.cas, &result.outputs)` (holding BOTH `_inline_output_pins` and `_output_pins` alive through AC put, session pin, and inline output collection!); on error, skip Action Cache write and return `ShardedAttemptOutcome::FallbackUnsharded { reason, failed_worker_id: Some(shard0_worker_id) }`.
         - Write `state.action_cache.put(bk, &result)` under `bitcode_key` when `!should_skip_action_cache(req)` (NEVER under `action_key`), and call `state.pin_digests_for_session(&req.session_id, result.outputs.iter().map(|o| o.digest.as_str()))`.
         - Always collect inline outputs via `tokio::task::spawn_blocking(move || collect_inline_outputs_blocking(cas, hot_cache, &outputs_clone, verified_inline_map, &HashSet::new(), omit_output_blobs)).await` (exact 6-arg signature, cloning `result.outputs` so `result` remains available, ensuring BwoB clients still receive inlined `.d` dep-info while omitting stub-eligible `.rlib`/`.rmeta`!).
         - Send `send_completed_event(tx, result, out_inline_blobs, duration_ms, true, 0.0).await` (matching `handle_w0_terminal_event` since daemon ignores `executed_speed_score` when `was_sharded == true`), and return `Done`!
       - Any other event (`Some(JobEvent::Failed(reason))`, `Some(JobEvent::LinkFallback { reason, .. })`, `Some(JobEvent::ShardCompleted(_))`, `Some(JobEvent::ShardCompileError(_))`, or `None`): call `state.cancel_job(&parent_job_id, "bitcode shard0 aborted").await`, `broker_tasks.abort_all()`, and return `ShardedAttemptOutcome::FallbackUnsharded { reason, failed_worker_id: Some(shard0.worker_id) }`!
       - (`Some(JobEvent::PipelinedMetadata(_))`: ignore since `disable_pipelining = true`.)
4. **Dispatch in `run_execute_task`:**
   - Right BEFORE the existing M5a-2 `if sharding.eligible ...` block:
     ```rust
     if state.config.enable_bitcode_sharding
         && bitcode_sharding.eligible
         && (state.config.cgu_shard_min_duration_ms == 0
             || req.estimated_duration_ms >= state.config.cgu_shard_min_duration_ms)
         && let Some(shard0) = state.try_assign_bitcode_shard0(&req)
     {
         match run_bitcode_sharded_attempt(
             &state,
             &tx,
             &req,
             bitcode_key.as_deref(),
             &bitcode_sharding,
             shard0,
         )
         .await
         {
             ShardedAttemptOutcome::Done | ShardedAttemptOutcome::ClientDisconnected => return,
             ShardedAttemptOutcome::FallbackUnsharded {
                 reason,
                 failed_worker_id,
             } => {
                 tracing::warn!(%action_key, ?failed_worker_id, %reason, "bitcode sharded attempt failed; falling back to single unsharded attempt");
                 last_failure_reason = Some(reason);
                 exclude_worker_id = failed_worker_id;
                 attempted_sharded = true;
             }
         }
     }
     ```
   - Guard the existing M5a-2 `if sharding.eligible ...` block with `if !attempted_sharded && sharding.eligible ...` so a failed bitcode sharded attempt falls directly to the unsharded attempt (never trying M5a-2 after a failed bitcode shard).

### Steps
1. Add `AssignedBitcodeCguTask`, `active_bitcode_tasks`, `worker_active_load`, `bitcode_emit_txs`, `bitcode_tasks`, `worker_matches_bitcode_cgu`, `try_assign_bitcode_shard0`, `try_assign_bitcode_cgu_task`, `finish_bitcode_cgu_task`, `cancel_bitcode_cgu_task`, `cleanup_bitcode_parent_and_tasks`, and eviction cleanup across all 3 worker-removal paths in `src/coordinator/state.rs`.
2. Update `lookup_action_cache_entry` + `get_action_result` + `run_execute_task` for tertiary `bitcode_action_key`, wire `BitcodeCguEmit`/`BitcodeCguDone` (with `touch_worker_liveness`) in `WorkerServiceImpl::worker_session`, and implement `run_bitcode_sharded_attempt` in `src/coordinator/service.rs`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

### Tests
- In `src/coordinator/state.rs`:
  - `bitcode_cgu_worker_matching_ignores_host_abi_glibc_and_respects_load_and_eviction`: registers an `x86_64` Shard 0 worker and an `aarch64` worker (`host_triple = "aarch64-unknown-linux-gnu"`, `glibc_version = None`, `bitcode_sharding_supported = true`, `llvm_targets = ["aarch64", "x86_64"]`), verifies `try_assign_bitcode_shard0` picks the `x86_64` worker (even with proc-macro `.so` inputs), calls `register_bitcode_parent`, verifies `try_assign_bitcode_cgu_task` assigns to the `aarch64` worker, active bitcode tasks count against `slot_cap` and `cluster_status`, `cleanup_bitcode_parent_and_tasks` prevents further assignments, and `unregister_worker_session` fails in-flight `done_rx` immediately.
- In `src/coordinator/service.rs`:
  - `lookup_action_cache_entry_checks_tertiary_bitcode_action_key`: stores an entry under `bitcode_action_key`, verifies `GetActionResult` with `bitcode_action_key` hits while primary-only lookup misses.
  - `coordinator_execute_bitcode_sharding_broker_retry_local_fallback_and_ac_isolation`: drives `ExecutionService::execute` with mock Shard 0 + mock `aarch64` bitcode workers, verifying `BitcodeCguEmit → BitcodeCguTask → BitcodeCguDone → BitcodeCguResult`, 1-retry on remote failure + local fallback when all remote workers fail, `bitcode_action_key` write isolation (primary key remains a miss), and cleanup on client disconnect.

### Done When
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7e-1b): implement coordinator cross-arch bitcode CGU broker and tertiary AC lookup`

---

## Phase 7e1b.2 — Worker Bitcode Shard 0 Execution, Remote `BitcodeCguTask` & Cancellation

### Goal
Implement Bitcode Shard 0 execution in `LocalProcessExecutor` (incremental `.rcgu.bc` dispatch via `inotify`, race-free `CguBgOutcome` local fallback, ELF validation on remote `.o`s, verbatim `.rlib` member reconciliation & repack, `*.bc`/stderr cleanup) and wire `BitcodeShardSpec`, `BitcodeCguResult` mailboxes, and cancellable `BitcodeCguTask` execution in `src/worker/runner.rs`.

### Edit
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m6a1_tree_bundles_e2e.rs`

### Contracts

In `src/worker/executor.rs`:
1. **Extend `OutputUploader` with a default download helper** (zero edits to existing mocks):
   ```rust
   async fn download_blob_bytes(
       &self,
       _digest: &str,
       _expected_size: u64,
   ) -> anyhow::Result<Vec<u8>> {
       anyhow::bail!("download_blob_bytes not supported by this OutputUploader")
   }
   ```
2. **Add `BitcodeShardExecutionConfig` and field on `ExecutionContext`:**
   ```rust
   pub struct BitcodeShardExecutionConfig {
       pub parent_job_id: String,
       pub llvm_lib_path: PathBuf,
       pub codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec,
       pub explicit_codegen_units: u32,
       pub emit_tx: tokio::sync::mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>,
       pub result_rx: tokio::sync::mpsc::UnboundedReceiver<crate::proto::BitcodeCguResult>,
   }
   ```
   Add `pub bitcode_shard: Option<BitcodeShardExecutionConfig>` to `ExecutionContext` (set `bitcode_shard: None` in all 30 test literals in `src/worker/executor.rs`, 1 literal in `src/worker/runner.rs:3011`, and `tests/m6a1_tree_bundles_e2e.rs:592`).
3. **Arg rewriting helper `pub(crate) fn rewrite_args_for_bitcode_shard0(expanded_args: &[String], explicit_codegen_units: u32) -> (Vec<String>, bool)`:**
   - Returns `(rewritten_args, original_requested_llvm_bc)`.
   - Inspects `--emit=<val>` and `--emit <val>` tokens (before `"--"`):
     - If any `--emit` token exists: records whether `"llvm-bc"` was already present; if not, appends `,llvm-bc` to the last `--emit` token's value.
     - If no `--emit` token exists: splices `--emit=llvm-bc,link` before `"--"` (or at end).
   - Appends (right before `"--"` or at end, AFTER `expanded_args` so last-flag-wins overrides any prior flags):
     - `"-C"`, `"linker-plugin-lto"`, `"-C"`, `"no-prepopulate-passes"`, `"-C"`, `"lto=no"`, `"-C"`, `"embed-bitcode=yes"`.
     - If `explicit_codegen_units == 0`: also `"-C"`, `"codegen-units=16"`.
4. **Stderr JSON artifact filter `fn filter_synthetic_llvm_bc_stderr(stderr: &[u8]) -> Vec<u8>`:**
   - Operates on raw bytes (matching `normalize_worker_stderr` which returns `Vec<u8>`), splitting on `b'\n'` (preserving trailing newlines and non-UTF-8 bytes verbatim); drops any line that is valid UTF-8 where `serde_json::from_str::<serde_json::Value>(line.trim())` succeeds AND `val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")` AND `val.get("emit").and_then(|v| v.as_str()) == Some("llvm-bc")`.
5. **`.rlib` member matching helper `fn match_rlib_member_to_cgu<'a>(member_name: &str, compiled: &'a HashMap<String, PathBuf>) -> Option<&'a PathBuf>`:**
   - Strip `.o` suffix from `member_name` → `stem`.
   - 1st try: exact `compiled.get(stem)`.
   - 2nd try: `stem.strip_prefix("lib").and_then(|s| compiled.get(s))` (handles `librich.rich.<hash>-cgu.0.rcgu.o` vs `rich.rich.<hash>-cgu.0.rcgu.bc`).
   - 3rd try: `stem.split_once('.').and_then(|(_, suffix)| compiled.get(suffix))` (handles `libfoo.foo.<hash>-cgu.0.rcgu.o` vs `foo.<hash>-cgu.0.rcgu.bc` when `-C extra-filename` is omitted, matching `src/worker/bitcode.rs:1699–1703`).
   - 4th try: if `let Some((_, suffix)) = stem.split_once('.')`: find unique entry in `compiled` whose key has `k.split_once('.').is_some_and(|(_, ks)| ks == suffix)`.
6. **Shard 0 concurrent driver inside `LocalProcessExecutor::execute`:**
   - Bind `let is_bitcode_shard = ctx.bitcode_shard.is_some();` up front, defensively reject `is_bitcode_shard && ctx.shard_execution.is_some()` with `ExecutionOutcome::ExecutionError(...)`, and gate `.rmeta` pipelining on `&& !is_bitcode_shard` (NOT `ctx.bitcode_shard.is_none()` after `.take()`!).
   - When `ctx.bitcode_shard` is `Some(mut bc_cfg)`:
     - Create `bc_obj_dir = ctx.sandbox.job_dir.join("bc_objs")` (`std::fs::create_dir_all`).
     - Wrap `watcher_stop: Arc<AtomicBool>` in a small RAII `WatcherStopGuard` (whose `Drop` stores `true` with `Ordering::Release` so every early return immediately signals the watcher thread!) and start `spawn_rcgu_bc_watcher(ctx.sandbox.emit_dir.clone(), Arc::clone(&watcher_stop), bc_path_tx)` BEFORE spawning `rustc`.
     - Spawn `rustc` with rewritten args.
     - Define exact race-free background outcome enum:
       ```rust
       enum CguBgOutcome {
           EmitSent,
           EmitFailed(String),
           LocalCompiled { cgu_id: String, obj_path: PathBuf },
           LocalFailed { cgu_id: String, err: String },
           RemoteSaved { cgu_id: String, obj_path: PathBuf },
           RemoteFailed { cgu_id: String, err: String },
       }
       ```
     - Maintain `pending_remote: HashSet<String>`, `bc_paths_by_cgu: HashMap<String, PathBuf>`, `compiled_objs: HashMap<String, PathBuf>`, `bg_tasks: JoinSet<CguBgOutcome>`, `bc_rx_closed = false`, `result_rx_closed = false`.
     - Helper `spawn_local_compile(&mut bg_tasks, cgu_id, bc_path, llvm_lib_path, codegen_spec, bc_obj_dir)` runs `spawn_blocking` `std::fs::read(&bc_path)` + `compile_bc_to_obj` + atomic write to `bc_obj_dir.join(format!("{cgu_id}.o"))`, returning `LocalCompiled` or `LocalFailed`.
     - Shared `handle_bc_path` logic (invoked both during the `rustc` loop AND during the post-`rustc` drain): derive `cgu_id = file_stem`; if already in `bc_paths_by_cgu`, skip; insert into `bc_paths_by_cgu`. **CRITICAL invariant (`result_rx_closed => pending_remote.is_empty()`):** if `result_rx_closed` is `true`, immediately call `spawn_local_compile(...)` without inserting into `pending_remote` or sending on `emit_tx`! Otherwise insert into `pending_remote` and spawn emit task reading `bc_path`, verifying `is_llvm_bitcode_bytes`, computing `blake3::hash(&raw)`, calling `compress_bitcode_inline(&raw)` (if `None`, uploading raw bytes via `cas_uploader.upload_blob(&bc_digest, raw).await`), and sending `BitcodeCguEmit` on `bc_cfg.emit_tx` — returning `CguBgOutcome::EmitSent` or `CguBgOutcome::EmitFailed(cgu_id)`.
     - Inside the `tokio::select!` loop while `rustc` runs (racing `cancel_fut`, `sleep(timeout)`, `child.wait()`, `bc_path_rx.recv()` if `!bc_rx_closed`, `bc_cfg.result_rx.recv()` if `!result_rx_closed`, and `bg_tasks.join_next()` if `!bg_tasks.is_empty()`):
       - On new `bc_path` from watcher: invoke `handle_bc_path`.
       - On `Some(Err(join_err))` from `bg_tasks.join_next()` (in BOTH select loops!): stop watcher, abort `bg_tasks`, and if `rustc` is still running kill the process group, `let _ = child.wait().await`, and `pg_guard.disarm_process()` before returning `ExecutionOutcome::ExecutionError(format!("bitcode background task panicked: {join_err}"))`.
       - On `CguBgOutcome::EmitFailed(cgu_id)`: **ONLY** if `pending_remote.remove(&cgu_id)` is `true`, spawn local compile via `spawn_local_compile` (eliminating any concurrent duplicate local-compile / `.o` overwrite race!).
       - On `BitcodeCguResult` from `bc_cfg.result_rx`: if `pending_remote.remove(&res.cgu_id)` is `true`:
         - If `res.compile_locally`: call `spawn_local_compile`.
         - Else: spawn decode/download task: if `!res.obj_zstd_inline.is_empty()`, convert `usize::try_from(res.obj_raw_size)` and run `decompress_bitcode_inline(&res.obj_zstd_inline, raw_len)`, else call `cas_uploader.download_blob_bytes(&res.obj_digest, res.obj_raw_size).await`; verify `blake3::hash(&obj_bytes).to_hex().as_str() == res.obj_digest` AND **`crate::elf::is_elf_bytes(&obj_bytes)`**; write to `bc_obj_dir.join(format!("{}.o", res.cgu_id))`, returning `RemoteSaved` or `RemoteFailed`.
       - On `CguBgOutcome::RemoteFailed { cgu_id, .. }`: spawn local fallback `spawn_local_compile` (note: `cgu_id` was already removed from `pending_remote`, so no duplicate possible!).
       - On `CguBgOutcome::RemoteSaved { cgu_id, obj_path }` or `LocalCompiled { cgu_id, obj_path }`: insert into `compiled_objs`.
       - On `CguBgOutcome::LocalFailed { cgu_id, err }`: abort `bg_tasks`, stop watcher, and if `rustc` is still running kill the process group, `let _ = child.wait().await`, and `pg_guard.disarm_process()` before returning `ExecutionOutcome::ExecutionError(format!("local bitcode compile failed for {cgu_id}: {err}"))`.
       - On `bc_cfg.result_rx.recv() == None`: set `result_rx_closed = true` (preventing `tokio::select!` busy-spin!) and drain `pending_remote` into `spawn_local_compile`!
     - Once `rustc` exits:
       - Drain `stdout_task` & `stderr_task`, normalize `stderr` (filtering synthetic `llvm-bc` lines via `filter_synthetic_llvm_bc_stderr(&stderr)` when `!original_requested_llvm_bc`), and check `exit_code` **FIRST**:
         - If `exit_code != 0`: set `watcher_stop`, abort/drain `bg_tasks`, and return `ExecutionOutcome::Completed { exit_code, stdout, stderr, outputs: [] }` immediately (no spurious CGU dispatches on compile error!).
         - If `exit_code == 0`: set `watcher_stop.store(true, Ordering::Release)`, await `watcher_handle` raced with `cancel_fut`/`sleep`, then drain ALL remaining paths from `bc_path_rx` through the exact same `handle_bc_path` logic (remote emit if `!result_rx_closed`, else `spawn_local_compile` — ensuring fast crates whose final `.rcgu.bc` files flush after `rustc` exits still shard remotely!).
         - Finish awaiting all `pending_remote` (via `result_rx` if `!result_rx_closed`) and all `bg_tasks` under the remaining job timeout + `cancel_fut` (handling `Some(Err(join_err))` and `LocalFailed` identically).
         - Reconcile & repack every emitted `.rlib` in `ctx.sandbox.emit_dir` inside a single **`spawn_blocking`** task raced against `cancel_fut` and `sleep` (so synchronous `ar` invocations in `list_rlib_members`/`extract_rlib_member`/`repack_rlib_with_objects` never block Tokio or ignore cancellation!):
           - For each `.rlib`, call `list_rlib_members(&rlib_path)`.
           - For every member ending in `.rcgu.o`: look up via `match_rlib_member_to_cgu(&member, &compiled_objs)`. If `None`, call `extract_rlib_member(&rlib_path, &member)`: if `is_llvm_bitcode_bytes(&member_bytes)`, compile it locally via `compile_bc_to_obj` into `bc_obj_dir` and insert into `replacements`.
           - Call `repack_rlib_with_objects(&rlib_path, &replacements)` (enforcing zero bitcode leaks!).
         - If `!original_requested_llvm_bc`: delete all `*.rcgu.bc` and `*.bc` files in `ctx.sandbox.emit_dir` BEFORE the standard output discovery/hashing/upload walk!

In `src/worker/runner.rs`:
1. **Toolchain matching & LLVM lookup:**
   - Add `llvm_lib_path: Option<PathBuf>` to `MatchedToolchain` (updating destructuring at `src/worker/runner.rs:2716` and all 8 `MatchedToolchain { ... }` unit test literals in `src/worker/runner.rs`).
   - Keep `find_matching_toolchain(toolchains, req, require_cgu_plugin)` with its exact 3-arg signature (delegating to `find_matching_toolchain_inner(toolchains, req, require_cgu_plugin, None)` so zero existing unit test call sites break!).
   - Add `find_matching_toolchain_for_bitcode_shard0(toolchains: &[DiscoveredToolchain], req: &ExecuteRequest, target_arch: &str) -> Option<MatchedToolchain>` delegating to `find_matching_toolchain_inner(..., Some(target_arch))` (explicitly rejecting `target_arch.is_empty() || req.rustc_commit_hash.is_empty() || req.rustc_commit_hash == "unknown" || req.llvm_version.is_empty() || req.llvm_version == "unknown"`, and requiring `tc.info.bitcode_sharding_supported`, `tc.info.llvm_targets.iter().any(|t| t == target_arch)`, and `tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())`).
   - Add `fn find_llvm_lib_for_bitcode_task(toolchains: &[DiscoveredToolchain], commit_hash: &str, llvm_version: &str, target_arch: &str) -> Option<PathBuf>`: matches strictly on `tc.info.bitcode_sharding_supported && !commit_hash.is_empty() && commit_hash != "unknown" && !llvm_version.is_empty() && llvm_version != "unknown" && !target_arch.is_empty() && tc.info.commit_hash == commit_hash && tc.info.llvm_version == llvm_version && tc.info.llvm_targets.iter().any(|t| t == target_arch)` with `tc.llvm_lib_path.as_ref().filter(|p| p.is_file()).cloned()`.
2. **`GrpcOutputUploader::download_blob_bytes`:**
   - Pass `cas: Arc<CasStore>` into `GrpcOutputUploader` (updating all 7 construction sites in `src/worker/runner.rs`: production `:2842` + 6 unit-test literals at `:4971, :6438, :6794, :6876, :6924, :6974`).
   - Implement `download_blob_bytes(&self, digest, expected_size)`: validate `CasStore::validate_digest(digest)?` first, call `let _pin = ensure_blob_in_cas_singleflight(&self.cas_pool, &self.cas, &CasBlobKey::new(digest.to_string(), false)).await?;`, and **hold `_pin` alive** across `spawn_blocking(cas.read_bytes(&key))`, verifying `bytes.len() as u64 == expected_size`.
3. **Session wiring in `run_worker_with_shutdown_with_driver_exe`:**
   - Add `bitcode_result_mailboxes: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<BitcodeCguResult>>>>` (cleared on session teardown alongside `assemble_mailboxes`).
   - On `AssignJob(assign)`: extract `assign.bitcode_shard_spec` and pass `bitcode_shard_spec: Option<BitcodeShardSpec>` **unconditionally** into `run_assigned_job` (so `run_assigned_job` can explicitly reject `shard_spec.is_some() && bitcode_shard_spec.is_some()` with `JobExecutionError`!). When `bitcode_shard_spec.is_some() && shard_spec.is_none()`, construct the `(res_tx, res_rx)` channel and a `BitcodeMailboxGuard` right inside the `AssignJob` arm (mirroring `assemble_mailbox` so aborting before first poll never leaks a mailbox entry!).
   - On `CoordinatorToWorker::BitcodeCguResult(res)`: look up `bitcode_result_mailboxes.lock()` by `res.parent_job_id` and `let _ = tx.send(res);`.
   - On `CoordinatorToWorker::BitcodeCguTask(task)`:
     - Register `(cancel_tx, cancel_rx) = oneshot::channel()` in `active_cancels` under `task.task_id` with an RAII `CancelKeyGuard` (preventing leaks on abort/early exit).
     - Spawn onto `job_tasks` calling `run_bitcode_cgu_task(task, toolchains, cas_pool, sandbox_mgr.cas.clone(), semaphore, active_jobs, out_tx, cancel_rx, cancel_guard)`:
       - Acquires `semaphore` permit (raced with `cancel_rx`) + `ActiveJobGuard`.
       - Resolves `llvm_lib_path` via `find_llvm_lib_for_bitcode_task` using `target_arch_from_triple(&task.target_triple)`.
       - Parses `BitcodeCodeGenSpec::try_from_proto(task.codegen_spec.as_ref()?)`.
       - Fetches `.bc` bytes: if `!task.bc_zstd_inline.is_empty()`, convert `usize::try_from(task.bc_raw_size)` and call `decompress_bitcode_inline(&task.bc_zstd_inline, raw_len)`; else validate `CasStore::validate_digest(&task.bc_digest)?`, race `ensure_blob_in_cas_singleflight` + `spawn_blocking(cas.read_bytes)` (holding `PinGuard` alive!) against `cancel_rx`, verifying `bc_bytes.len() as u64 == task.bc_raw_size`. Verifies `blake3::hash(&bc_bytes).to_hex().as_str() == task.bc_digest`.
       - Runs `tokio::task::spawn_blocking(move || compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec))` raced against `cancel_rx` (if cancelled, exits cleanly without sending bogus success!).
       - Computes `obj_digest = blake3::hash(&obj_bytes).to_hex().to_string()`, `obj_raw_size = obj_bytes.len() as u64`.
       - Calls `compress_bitcode_inline(&obj_bytes)`: if `Some(zstd)`, sends `obj_zstd_inline = zstd`; if `None`, races `GrpcOutputUploader::upload_blob` against `cancel_rx` and sends empty `obj_zstd_inline`.
       - Sends `WorkerToCoordinator::BitcodeCguDone(BitcodeCguDone { ok: true, ... })` (or `ok: false, error` on any non-cancel failure).
4. **Update `run_assigned_job`:**
   - Reject `shard_spec.is_some() && bitcode_shard_spec.is_some()`, `parent_job_id != job_id`, `codegen_spec.is_none()` / invalid `try_from_proto`, or `bitcode_mailbox.is_none()` (when `bitcode_shard_spec.is_some()`, mirroring `validate_shard_spec`'s `has_mailbox` check!) with `JobExecutionError`.
   - Include `validated_bitcode.is_some()` in `is_sharded` (disabling unused `pipelined_tx` forwarder and preventing Shard 0 from distorting worker `speed_score`) AND exclude `validated_bitcode.is_some()` from `allow_overlapped_upload` (`should_allow_overlapped_upload(&req) && validated_shard.is_none() && validated_bitcode.is_none()`).
   - When `bitcode_shard_spec` is `Some`: bind `_bc_mb_guard` in outer scope across `executor.execute(...).await` (mirroring `_assemble_mb_guard`), use `find_matching_toolchain_for_bitcode_shard0` to obtain `llvm_lib_path`, spawn an `emit_tx` → `out_tx` (`WorkerToCoordinator::BitcodeCguEmit`) forwarder task whose `JoinHandle` is **aborted & awaited before emitting `JobCompleted`/`JobError`** (preventing stale emits from racing with job completion!), and populate `ExecutionContext.bitcode_shard = Some(BitcodeShardExecutionConfig { ... })`. (Also add positional `None` argument(s) at the `run_assigned_job` unit test call in `src/worker/runner.rs:6255`.)

### Steps
1. Implement `OutputUploader::download_blob_bytes`, `BitcodeShardExecutionConfig`, `rewrite_args_for_bitcode_shard0`, `filter_synthetic_llvm_bc_stderr`, `match_rlib_member_to_cgu`, and Shard 0 execution in `src/worker/executor.rs` (+ update `tests/m6a1_tree_bundles_e2e.rs:592`).
2. Implement `find_matching_toolchain_for_bitcode_shard0`, `find_llvm_lib_for_bitcode_task`, `GrpcOutputUploader::download_blob_bytes`, `bitcode_result_mailboxes`, `run_bitcode_cgu_task`, and `AssignJob.bitcode_shard_spec` wiring in `src/worker/runner.rs`.
3. Add unit tests in `src/worker/executor.rs` and `src/worker/runner.rs`.

### Tests
- In `src/worker/executor.rs`:
  - `rewrite_args_for_bitcode_shard0_and_stderr_filter_and_member_matching`: tests `--emit` append vs injection, `-C codegen-units=16` default vs explicit, `filter_synthetic_llvm_bc_stderr` preserving real diagnostics & non-`llvm-bc` artifacts, and `match_rlib_member_to_cgu` exact / `lib`-stripped / `libfoo.foo.<hash>-cgu.0.rcgu.o` → `foo.<hash>-cgu.0.rcgu` / unique suffix matching.
- In `src/worker/runner.rs`:
  - `find_llvm_lib_for_bitcode_task_matches_cross_arch_ignoring_host_triple`: verifies an `aarch64` `DiscoveredToolchain` with `llvm_targets: ["aarch64", "x86_64"]` matches an `x86_64` bitcode task while rejecting mismatched `commit_hash`/`llvm_version`/missing target.
  - `run_bitcode_cgu_task_compiles_inline_rejects_bad_inputs_and_handles_cancel`: exercises `run_bitcode_cgu_task` directly for (a) valid inline `.bc → .o` compilation (using a host-discovered bitcode-capable toolchain and real `.bc` emitted by `rustc` or test IR) returning `BitcodeCguDone { ok: true, .. }` with valid ELF bytes and BLAKE3 parity, (b) missing toolchain / invalid digest returning `BitcodeCguDone { ok: false, .. }`, and (c) pre-signalled `cancel_rx` cleaning up `active_cancels` without emitting `BitcodeCguDone`.

### Done When
- `cargo test --lib worker::executor::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7e-1b): implement worker bitcode Shard 0 execution and cancellable BitcodeCguTask runner`

---

## Phase 7e1b.3 — Cross-Arch Bitcode Sharding End-to-End Test Suite

### Goal
Verify the complete cross-arch LLVM bitcode sharding pipeline end-to-end across stable `rustc`, simulated `aarch64` remote workers, downstream `-C lto=no/thin/fat`, fault tolerance, CAS transport, and full Cargo proc-macro workspaces.

### Edit
- `tests/m7e1_bitcode_sharding_e2e.rs` (new)

### Contracts & Tests

Create `tests/m7e1_bitcode_sharding_e2e.rs` with 6 end-to-end tests (reusing `TestCoordinator` / `RealWorkerHandle` / `ClientTestEnv` patterns from `tests/m5a2_remote_rlib_sharding_e2e.rs`, with `enable_bitcode_sharding = true` and `cgu_shard_min_duration_ms = 0`, waiting for `bitcode_sharding_supported == true` on `RealWorkerHandle` rather than `cgu_sharding_supported`):
1. **`m7e1_e2e_cross_arch_stable_rlib_sharding_and_bitcode_action_cache`:**
   - Starts real host worker (`RealWorkerHandle`) + simulated opposite-arch remote bitcode worker: sets **both** `host_triple = opposite_triple` AND `target_triples = vec![opposite_triple.to_string()]` (explicitly excluding the host target triple so `worker_matches_spec` NEVER selects the simulated bitcode-only worker as Shard 0!), with `glibc_version = None`, `bitcode_sharding_supported = true`, `llvm_targets` containing the host arch, executing real `many_rusts::worker::bitcode::compile_bc_to_obj` on incoming `BitcodeCguTask`s and counting tasks.
   - Compiles a multi-CGU `--crate-type rlib` crate with `-C opt-level=2 -C codegen-units=4` (stable `rustc`!): asserts `was_sharded == true`, cross-arch worker compiled `>= 1` CGU, emitted `.rlib` has zero `LLVM_BITCODE_MAGIC` leaks across all `*.rcgu.o` members, downstream binary links and runs cleanly under **`-C lto=no`**, **`-C lto=thin`**, AND **`-C lto=fat`**, and a second identical request hits `bitcode_action_key` in Action Cache (`GetActionResult` with `bitcode_action_key` returns `hit == true`, primary-only lookup returns `hit == false`).
2. **`m7e1_e2e_remote_cgu_failure_retries_then_falls_back_locally_on_shard0`:**
   - Part A: connects a failing opposite-arch remote bitcode worker (`host_triple = opposite_triple`, `target_triples = vec![opposite_triple.to_string()]`, never eligible as Shard 0!) with a higher `speed_score` AND **both** `cpu_cores >= num_cgus` AND `max_concurrent_jobs >= num_cgus` than a healthy opposite-arch remote bitcode worker so attempt 0 deterministically hits the failing worker; verifies retry succeeds on the healthy worker.
   - Part B: uses a distinct crate name (or `no_cache = true`) with only failing opposite-arch remote bitcode workers; verifies Shard 0 falls back locally via `compile_bc_to_obj` and still produces a valid, linkable `.rlib`.
3. **`m7e1_e2e_shard0_compile_error_fast_fails_without_unsharded_retry`:**
   - Submits syntactically invalid Rust source (with real host worker + opposite-arch remote bitcode worker); asserts `exit_code != 0`, compiler diagnostic returned, and `accepted.len() == 1` (zero unsharded retry).
4. **`m7e1_e2e_shard0_disconnect_falls_back_to_unsharded_worker`:**
   - Waits for the real worker's post-registration heartbeat to settle (per `m5a2:483–501`), then connects a mock Shard 0 worker (with host `target_triples` and calibrated higher `speed_score`) that disconnects immediately after `AssignJob` + an opposite-arch remote bitcode worker; asserts coordinator falls back transparently to the healthy real worker unsharded and returns `exit_code == 0`.
5. **`m7e1_e2e_large_cgu_uses_cas_transport_beyond_512kib_inline_threshold`:**
   - Starts **two real `RealWorkerHandle` workers** (exercising the real production `CoordinatorToWorker::BitcodeCguTask` → `run_bitcode_cgu_task` CAS `DownloadBlob` + `GrpcOutputUploader::upload_blob` path end-to-end!) connected through a coordinator/proxy observing `BitcodeCguEmit`/`BitcodeCguDone` (or verifying CAS contains the large `.bc` and `.o` digests!). Compiles a crate with `pub static DATA: &[u8] = include_bytes!("blob.bin");` (~768 KiB deterministic PRNG bytes in `input_manifest`) so both compressed `.bc` and `.o` exceed `BITCODE_INLINE_MAX_COMPRESSED_BYTES` (`512 KiB`) quickly, verifying `was_sharded == true`, CAS transport (empty `bc_zstd_inline` and/or empty `obj_zstd_inline`), both real workers active, and valid runnable `.rlib`!
6. **`m7e1_e2e_cargo_workspace_proc_macro_rlib_cross_arch_sharding_with_bwob_disabled`:**
   - Builds a 3-crate Cargo workspace (`pm` proc-macro → `pm_lib` `rlib` invoking `pm` across multiple modules → `pm_bin`) via `many-rusts cargo build --release` with `cgu_shard_min_duration_ms = 0`, **`MANY_RUSTS_BWOB=0`**, `MANY_RUSTS_COLOCATED_WORKER=0`, `MANY_RUSTS_HEDGE_DELAY_MS=0`, `MANY_RUSTS_CGU_SHARDING=1`, and registering all discovered `bitcode_sharding_supported` toolchains on the simulated opposite-arch worker (`host_triple = opposite_triple`, `target_triples = vec![opposite_triple.to_string()]`, looking up `llvm_lib_path` by `(task.rustc_commit_hash, task.llvm_version)` from discovered toolchains); asserts the simulated cross-arch worker compiled `>= 1` CGU for `pm_lib` (despite `pm_lib` depending on a host proc-macro `.so`!) and `pm_bin` runs with expected output.

### Steps
1. Create `tests/m7e1_bitcode_sharding_e2e.rs` implementing all 6 E2E tests.
2. Run `cargo test --test m7e1_bitcode_sharding_e2e`, full `cargo test`, and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm`, and verify `worker::bitcode::tests` + cross-arch compilation on `macbook-m4-vm`.

### Done When
- `cargo test --test m7e1_bitcode_sharding_e2e` passes (6/6).
- Full `cargo test` passes across all unit and E2E suites.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7e-1b): add cross-arch bitcode CGU sharding end-to-end test suite`
