# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 2a-2

## Summary

Milestone 2a-2 builds the Coordinator DTLTO control and data plane on top of Milestone 2a-1:
1. Ordered reliable outbound `WorkerSession` delivery (`reliable_tx` + forwarder) and deadlock-free Link Leader zero-slot parking with strict priority resume (including on draining workers) and `active_compile_ms` crediting.
2. An isolated ephemeral `DtltoTransientStore` (wiped on startup, fail-closed byte cap, owner provenance, zero S3 / `hot_cache` / `cas_visibility` / `cas_eviction_seq`, eager post-batch and post-download deletion) paired with the Coordinator's two-phase DTLTO batch state machine and queued fair-share scheduler (OOM retry escalation, `excluded_workers` fallback, zero-compatible-peer fast-fail with batch finalization, 1:1 non-deduplicated CAS auth, parent-job-scoped `.o` pins/auths, and `DtltoCleanupWork` executed strictly outside `self.inner.lock()`).
3. `DtltoService/UploadTransientBlobs` (`spawn_blocking`), `BlobStreamSource::TransientDisk` (bypassing `hot_cache` and calling `try_delete_if_unpinned` after streaming completes), `prepare_blob_stream_source` routing, and the remaining `WorkerSession` DTLTO batch handlers.
4. Full Coordinator + Peer Worker E2E integration tests.

## Prerequisites
- Milestone 2a-1 complete (proto `DtltoService` + `WorkerSession` DTLTO messages, `src/dtlto_validate.rs`, `src/config.rs`, and Peer Worker `ThinLtoBackendTask` execution).
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.1, §3.2.C, §3.2.D, §3.2.F, §4 D4, §6 Milestone 2a-2)
- `docs/PLAN_DISTRIBUTED_THINLTO_M2A1.md` (proto messages, `src/dtlto_validate.rs`, `src/config.rs`)
- `src/cas.rs` (lines 210–230, 283–344, 455–555, 720–785)
- `src/coordinator/state.rs` (lines 635–735, 931–1095, 1251–1286, 1504–1661, 1705–1715, 2231–2600, 3065–3135, 3530–4690, 5330–5380, 7894–7940, 8516–8615, 10495–10540)
- `src/coordinator/service.rs` (lines 1590–1620, 2475–2490, 2688–2850, 3285–3496, 6485–6530, 6604–6635, 9440–9800, 11095–11145, 17385–17405)

## What It Is, and What It Is Not
- **What works when done:**
  - Link Leaders park at **0 compute slots** during DTLTO wait (zero deadlock even at `max_concurrent_jobs = 1`, crediting `active_compile_ms` accurately on `>0 -> 0` transitions) and resume with strict priority ahead of regular `wait_queue` waiters, `grant_extra_job_slots`, and queued DTLTO tasks (including on draining workers).
  - Must-not-drop DTLTO control/result frames (`ThinLtoRequestBlobs`, `ThinLtoJobResult`, `DtltoLeaderParkAck`, `DtltoLeaderResumeGrant`, `CancelJob`) flow over an ordered reliable per-session queue (`reliable_tx`), while `ThinLtoBackendTask` dispatch uses backpressured `peer.tx.try_send`.
  - Transient `.bc`/`.thinlto.bc` miss inputs live in a dedicated ephemeral store wiped on Coordinator startup, capped fail-closed by `dtlto_transient_cas_max_bytes`, never spilled to S3, never touching `state.cas` / `hot_cache` / `cas_visibility` / `cas_eviction_seq`, and eagerly deleted when batches finish/cancel AND when active `TransientDisk` downloads finish.
  - Coordinator two-phase brokering (`ThinLtoBatchSubmit` → `ThinLtoRequestBlobs` → `UploadTransientBlobs` → `ThinLtoBatchInputsReady` → `ThinLtoBackendTask` → `ThinLtoBackendDone` → `ThinLtoJobResult`) dispatches queued tasks fairly across matching `linux-ns` peers (respecting `allowed_pools`, `fair_share_weight`, `require_microvm`, `excluded_workers`, and including the parked Link Leader's freed slots), retries OOM kills on higher-RAM peers, fast-fails closed (`compile_locally = true`) when zero compatible peers exist, holds Link Leader `.o` authorizations/pins for parent job lifetime, and cancels cleanly on disconnect.
- **What is out of scope:**
  - Link Leader `.rlib` archive unpacking, disk-backed `/__shardc__/dtlto` mount on `rustc` jobs, `SlotControlMsg::ParkDtlto`/`ResumeDtlto` worker-side wiring, and `rust-lld --thinlto-distributor` IPC wiring (Milestone 2b).
  - Cross-build Cloud ThinLTO Object Cache hits (Milestone 3; M2a-2 returns `from_cache = false` on all Phase-1 jobs).
  - Transparent `-C lto=thin` → `-C linker-plugin-lto` translation (Milestone 4) and KVM microVM DTLTO parity (Milestone 5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D4 | Two-phase digest-first handshake (`ThinLtoBatchSubmit` → `ThinLtoRequestBlobs` → transient upload → `ThinLtoBatchInputsReady`), dedicated ephemeral transient store isolated from persistent CAS/S3/`hot_cache`/`cas_eviction_seq`, zero-slot Link Leader parking with priority resume, and queued fair-share ThinLTO scheduler. |

## Versions
- No new external crate dependencies in `Cargo.toml`.

## Phase Dependency Graph

```
Phase 1: Reliable WorkerSession Outbound Delivery + Zero-Slot Link Leader Parking & Priority Resume
         - src/coordinator/state.rs
         - src/coordinator/service.rs
   │
   ▼
Phase 2: Ephemeral DtltoTransientStore + Coordinator DTLTO Batch State Machine & Queued Scheduler
         - src/coordinator/dtlto_transient.rs (new)
         - src/coordinator/mod.rs
         - src/coordinator/state.rs
   │
   ▼
Phase 3: Coordinator DtltoService, BlobStreamSource::TransientDisk & WorkerSession Batch Handlers
         - src/coordinator/service.rs
   │
   ▼
Phase 4: Milestone 2a-2 Full Coordinator + Peer Worker E2E Integration Tests
         - tests/m2a2_dtlto_coordinator_and_peer_e2e.rs (new)
```

*(Note: Every phase in M2a-2 is strictly sequential because Phases 1–3 build incrementally on `state.rs` and `service.rs`, and every new helper has a live non-test caller in the same phase so `RUSTFLAGS="-D warnings"` stays green on every commit.)*

---

## Phase 1: Reliable WorkerSession Outbound Delivery & Zero-Slot Link Leader Parking

**Goal:** Add per-session ordered reliable outbound delivery (`reliable_tx` + clean-shutdown forwarder), zero-slot Link Leader parking (`parked_dtlto_leaders`, `active_compile_ms` crediting), strict priority resume (`dtlto_resume_waiters` drained before `wake_eligible_waiters_locked` across all slot-release paths and allowed on draining workers), and live `WorkerSession` handlers for `DtltoLeaderParkRequest` / `DtltoLeaderResumeRequest`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**

In `src/coordinator/state.rs`:
1. **Reliable ordered outbound delivery:**
   - Add `reliable_tx: Option<mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>>` and `parked_dtlto_leaders: HashSet<String>` to `WorkerSessionEntry` (update `register_worker_for_principal` and `make_worker` test helper at `state.rs:10502`).
   - Add `pub fn attach_worker_reliable_tx(&self, worker_id: &str, session_id: u64, reliable_tx: mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>)`.
   - Add `pub(crate) fn send_reliable_to_worker(w: &WorkerSessionEntry, msg: CoordinatorToWorker) -> bool`: uses `reliable_tx.send(Ok(msg)).is_ok()` when `Some`, else `w.tx.try_send(Ok(msg)).is_ok()` (for sync unit tests).
2. **Zero-slot Link Leader parking & priority resume queue:**
   - Add `dtlto_resume_waiters: VecDeque<DtltoResumeWaiter>` to `RegistryInner` where `DtltoResumeWaiter { job_id: String, worker_id: String, session_id: u64, namespace: String, desired_extra_slots: u32 }`.
   - Add two pure helpers on `RegistryInner`:
     - `fn pending_resume_waiters_for_worker(inner: &RegistryInner, worker_id: &str) -> usize` (counts waiters in `inner.dtlto_resume_waiters` with `rw.worker_id == worker_id`).
     - `fn pending_resume_waiters_for_ns(inner: &RegistryInner, ns: &str) -> usize` (counts waiters in `inner.dtlto_resume_waiters` with `!ns.is_empty() && rw.namespace == ns`).
   - **Priority-resume slot reservation across ALL regular schedulers (eliminates starvation/livelock):**
     - In `free_worker_slot_counts(workers, resume_waiters)` (`state.rs:7604`), subtract `pending_resume_waiters_for_worker` from each worker's free count.
     - In `wake_eligible_waiters_locked` (`state.rs:8663–8664`) and `simulate_fair_share_for_candidate` (`state.rs:8350–8351`), seed `sim_active` by adding `1` per waiter in `inner.dtlto_resume_waiters` with non-empty `namespace` (reserving tenant concurrency cap for queued resume waiters).
     - In all direct dispatchers (`try_assign_job_for_waiter` at `state.rs:3262/3359/3486`, `try_assign_c_job_with_label` at `3635/3645`, `try_assign_sharded_job_with_access` at `3794/3819`, `try_assign_client_shards_with_access` at `3942/3968`, `try_assign_bitcode_shard0_with_memory_policy` at `4102/4148/4193`, and `try_assign_bitcode_cgu_task_with_access` at `4399/4417`), subtract `pending_resume_waiters_for_worker(&inner, &w.worker_id)` from each worker's free slot count and add `pending_resume_waiters_for_ns(&inner, ns)` to `tenant_active` (including before `allocate_job_cpu_slots`!).
   - Update `worker_active_load(w)`:
     ```rust
     fn worker_active_load(w: &WorkerSessionEntry) -> usize {
         w.active_jobs.len().saturating_sub(w.parked_dtlto_leaders.len())
             + w.active_bitcode_tasks.len()
             + w.reserved_extra_slots.values().sum::<usize>()
     }
     ```
     *(Note: `w.active_jobs.is_empty()` remains unchanged in `refresh_worker_idle_locked`, so a worker hosting a parked leader is NOT marked idle/evictable.)*
   - Update `grant_extra_job_slots` (`state.rs:4292`) to return `(0, Some(worker_tx))` when `job.reserved_slots == 0` (parked) OR `!inner.dtlto_resume_waiters.is_empty()` (preserving strict priority for parked leaders waiting to resume).
   - `pub fn park_dtlto_leader_job(&self, worker_id: &str, session_id: u64, job_id: &str) -> Result<(), String>`:
     - Rejects if `self.config.dtlto_max_parked_leaders_per_worker == 0`, job not found or not owned by `(worker_id, session_id)`, already parked (`job.reserved_slots == 0`), or `worker.parked_dtlto_leaders.len() >= self.config.dtlto_max_parked_leaders_per_worker`.
     - Releases all `old_slots = job.reserved_slots`: sets `job.reserved_slots = 0`, `job.early_release_extra_slots = 0`, removes `job_id` from `worker.reserved_extra_slots`, inserts `job_id` into `worker.parked_dtlto_leaders`.
     - Calls `if let Some((ns, elapsed_ms)) = dec_tenant_active(&mut inner, &ns, old_slots) { self.credit_active_compile_ms(&ns, elapsed_ms); }` (matching existing `credit_active_compile_ms` call sites).
     - Calls `drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job)` → `wake_eligible_waiters_locked(&mut inner)` (which sends any granted `DtltoLeaderResumeGrant` messages directly via `send_reliable_to_worker`, non-blocking).
   - `pub enum ResumeDtltoResult { Granted(u32), Queued, Rejected(String) }`
   - `pub fn resume_dtlto_leader_job(&self, worker_id: &str, session_id: u64, job_id: &str, desired_extra_slots: u32) -> ResumeDtltoResult`:
     - Verifies job exists, is owned by `(worker_id, session_id)`, and is currently parked (`job.reserved_slots == 0`).
     - Rejects immediately if `worker.max_concurrent_jobs == 0` or `job.tenant_max_concurrent_jobs == Some(0)`.
     - Allows resuming on a **`draining == true`** worker (so draining workers hosting a parked leader never deadlock!).
     - Deduplicates repeat requests if `job_id` is already in `inner.dtlto_resume_waiters`: updates `desired_extra_slots` in place and returns `ResumeDtltoResult::Queued`.
     - Computes capacity:
       - `worker_free = (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker))`
       - `tenant_free = job.tenant_max_concurrent_jobs.map_or(usize::MAX, |c| (c as usize).saturating_sub(tenant_active_for(&inner, &ns)))`
       - `pending_w = pending_resume_waiters_for_worker(&inner, worker_id)`
       - `pending_ns = pending_resume_waiters_for_ns(&inner, &ns)`
       - `cpu_cap = if worker.cpu_cores > 0 { worker.cpu_cores } else { worker.max_concurrent_jobs.max(1) }`
       - `per_job_extra_cap = (self.config.max_cpu_slots_per_job.max(1) as usize).saturating_sub(1)`
     - **Strict FIFO check:** If `worker_free > pending_w && tenant_free > pending_ns`: grants `1 + extra` immediately where `extra = if !inner.dtlto_resume_waiters.is_empty() || !inner.wait_queue.is_empty() { 0 } else { (desired_extra_slots as usize).min(worker_free - pending_w - 1).min(tenant_free - pending_ns - 1).min((cpu_cap as usize).saturating_sub(1)).min(per_job_extra_cap) }`; sets `job.reserved_slots = 1 + extra`, records `extra` in `worker.reserved_extra_slots` (if `extra > 0`), removes `job_id` from `worker.parked_dtlto_leaders`, calls `inc_tenant_active(&mut inner, &ns, 1 + extra)`, returns `ResumeDtltoResult::Granted((1 + extra) as u32)`.
     - Otherwise pushes `DtltoResumeWaiter` onto `inner.dtlto_resume_waiters` (preserving strict FIFO order!) and returns `ResumeDtltoResult::Queued`.
   - `fn drain_dtlto_resume_waiters_locked(inner: &mut RegistryInner, max_cpu_slots_per_job: u32)` (free function matching `wake_eligible_waiters_locked` so free function `release_job_slots_locked` at `state.rs:8516` can call it directly by taking `max_cpu_slots_per_job: u32`!):
     - Iterates through all waiters in `inner.dtlto_resume_waiters` in FIFO order (retaining waiters whose worker or tenant still has 0 free slots, dropping stale waiters whose job/worker/session disappeared or is no longer parked).
     - For each waiter whose worker (`worker_free >= 1`, even if `draining == true`) and tenant (`tenant_free >= 1`) have capacity: grants `1 + extra` (with `extra = 0` if other resume waiters remain or `!inner.wait_queue.is_empty()`, else clamped by `worker_free - 1`, `tenant_free - 1`, `cpu_cap - 1`, and `(max_cpu_slots_per_job.max(1) as usize).saturating_sub(1)`), updates `job.reserved_slots`, `worker.reserved_extra_slots`, `worker.parked_dtlto_leaders`, `inc_tenant_active`, and delivers `CoordinatorToWorker { msg: Some(DtltoLeaderResumeGrant { job_id, granted_slots }) }` via `send_reliable_to_worker`.
   - Call `drain_dtlto_resume_waiters_locked(&mut inner, self.config.max_cpu_slots_per_job)` **strictly BEFORE `wake_eligible_waiters_locked(&mut inner)`** on EVERY slot/tenant release path:
     - `finish_job` (`state.rs:4616`), `cancel_job_sync` (`state.rs:4661`), `release_job_slots_locked` (`state.rs:8516`, passing `self.config.max_cpu_slots_per_job` from its callers), `finish_bitcode_cgu_task` (`state.rs:4454`), `cancel_bitcode_cgu_task` (`state.rs:4490`), `cleanup_bitcode_parent_and_tasks` (`state.rs:4526`), `park_dtlto_leader_job`, and **after** the worker-removal loop in `expire_stale_workers` (`state.rs:3111`), `register_worker_for_principal` (replacement path), and `unregister_worker_session` (NOT per-iteration inside `drain_worker_orphans_locked`, so `expire_stale_workers` never tries to grant a resume slot to another expired worker not yet removed in the same sweep!).
   - Clean up `parked_dtlto_leaders` and `dtlto_resume_waiters` in `finish_job`, `cancel_job_sync`, and `drain_worker_orphans_locked` (for disconnected worker's `old.session_id` / `old.active_jobs`).

In `src/coordinator/service.rs`:
- In `WorkerSession` (`service.rs:9474–9792`):
  - Right **after** `tx.send(Ok(registered)).await` succeeds (`service.rs:9493`), create `(reliable_tx, mut reliable_rx) = mpsc::unbounded_channel()`, attach via `self.state.attach_worker_reliable_tx(&worker_id, session_id, reliable_tx.clone())`, and create a dedicated `let (fwd_stop_tx, mut fwd_stop_rx) = oneshot::channel::<()>();` (signaled when the `WorkerSession` loop exits/shuts down).
  - Spawn the lightweight forwarder task:
    ```rust
    let fwd_tx = tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut fwd_stop_rx => break,
                _ = fwd_tx.closed() => break,
                maybe_item = reliable_rx.recv() => {
                    let Some(item) = maybe_item else { break };
                    tokio::select! {
                        biased;
                        _ = &mut fwd_stop_rx => break,
                        res = fwd_tx.send(item) => {
                            if res.is_err() { break; }
                        }
                    }
                }
            }
        }
    });
    ```
    *(Guarantees `WorkerRegistered` is always frame #0, never leaks on early registration failure, and never holds `ReceiverStream` open past `shutdown_all_workers()` even if the 256-slot outbound channel is full! Signal `let _ = fwd_stop_tx.send(());` when the `WorkerSession` loop exits right before `unregister_worker_session`.)*
  - Replace the Phase 1 placeholder arms for `DtltoLeaderPark` and `DtltoLeaderResume`:
    - `DtltoLeaderPark(req)`: call `state.touch_worker_liveness(&worker_id, session_id)`, call `state.park_dtlto_leader_job(&worker_id, session_id, &req.job_id)`, send `DtltoLeaderParkAck { job_id: req.job_id, parked, reason }` via `reliable_tx`.
    - `DtltoLeaderResume(req)`: call `state.touch_worker_liveness(&worker_id, session_id)`, call `state.resume_dtlto_leader_job(&worker_id, session_id, &req.job_id, req.desired_extra_slots)`:
      - `Granted(slots)` -> send `DtltoLeaderResumeGrant { job_id: req.job_id, granted_slots: slots }` via `reliable_tx`.
      - `Queued` -> no immediate send (`drain_dtlto_resume_waiters_locked` sends the grant when a slot frees).
      - `Rejected(_)` -> send `DtltoLeaderResumeGrant { job_id: req.job_id, granted_slots: 0 }` via `reliable_tx`.

**Steps:**
1. Implement `reliable_tx`, `attach_worker_reliable_tx`, `send_reliable_to_worker`, `parked_dtlto_leaders`, `dtlto_resume_waiters`, `park_dtlto_leader_job`, `resume_dtlto_leader_job`, `drain_dtlto_resume_waiters_locked`, `grant_extra_job_slots` guard, and cleanup paths in `src/coordinator/state.rs`.
2. Wire the `reliable_tx` forwarder (with clean shutdown) and `DtltoLeaderPark` / `DtltoLeaderResume` `WorkerSession` arms in `src/coordinator/service.rs`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

**Tests:**
- `coordinator::state::tests::dtlto_zero_slot_parking_prevents_deadlock_priority_resume_and_draining_resume`: verifies `max_concurrent_jobs = 1` parking drops `worker_active_load` to `0` while keeping `active_jobs.len() == 1` (worker not idle), credits `active_compile_ms`, blocks `grant_extra_job_slots` when parked or resume waiter pending, resumes parked leader strictly ahead of a queued `wait_queue` job, handles `max_cpu_slots_per_job == 0` without underflow, deduplicates repeat resume requests, and resumes cleanly on a `draining == true` worker.
- `coordinator::service::tests::dtlto_worker_session_park_resume_and_reliable_tx_shutdown`: exercises `DtltoLeaderParkRequest` → `DtltoLeaderParkAck` → `DtltoLeaderResumeRequest` → `DtltoLeaderResumeGrant` over a real `WorkerSession` stream and verifies `shutdown_all_workers()` cleanly terminates the session even when the outbound channel is backed up.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- coordinator::state::tests::dtlto_zero_slot coordinator::service::tests::dtlto_worker_session_park` passes.

**Commit:** `feat(coordinator): add reliable WorkerSession delivery and zero-slot DTLTO leader parking`

---

## Phase 2: Ephemeral `DtltoTransientStore`, Batch State Machine & Queued Fair-Share Scheduler

**Goal:** Implement the isolated ephemeral `DtltoTransientStore` (startup wipe, fail-closed byte cap, owner provenance, eager post-batch and post-download deletion) and the Coordinator's two-phase DTLTO batch state machine + queued fair-share ThinLTO task scheduler with OOM retry escalation, `excluded_workers` fallback, zero-compatible-peer fast-fail with batch finalization, 1:1 non-deduplicated CAS authorization, parent-job-scoped `.o` output pin/auth lifetime, and lock-safe `DtltoCleanupWork`.

**Edit:**
- `src/coordinator/dtlto_transient.rs` (new file)
- `src/coordinator/mod.rs`
- `src/coordinator/state.rs`

**Contracts:**

In `src/coordinator/mod.rs`:
- Add `#[cfg(unix)] pub mod dtlto_transient;` alongside existing `#[cfg(unix)]` Coordinator modules.

In `src/coordinator/dtlto_transient.rs`:
```rust
pub struct TransientReserveGuard { /* RAII: subtracts reserved_bytes under meta lock on Drop unless disarmed */ }

pub struct DtltoTransientStore {
    // Implements `std::fmt::Debug` (required because `CoordinatorState` derives `Debug`).
    // Owns `_temp_dir: Option<TempDir>` (underscored to avoid `dead_code` warnings under `-D warnings`),
    // CasStore opened with max_bytes = u64::MAX (CasKeyMode::DigestOnly, NO eviction_hook, NO S3 spill,
    // NO hot_cache, NO cas_visibility), max_bytes: u64, and `meta: Arc<Mutex<TransientMeta>>` (Arc-shared
    // so `TransientReserveGuard` is owned/'static across `spawn_blocking`) holding reserved_bytes +
    // provenance HashMap<String, HashSet<(String, String)>>.
}

impl DtltoTransientStore {
    pub fn open_wiped(dir: &Path, max_bytes: u64) -> anyhow::Result<Arc<Self>>
    pub fn open_temp(max_bytes: u64) -> anyhow::Result<Arc<Self>>
    pub fn max_bytes(&self) -> u64
    /// Phase 1 presence check (lock order: meta -> cas): iff `digest` is in `meta.provenance`
    /// for `(namespace, worker_token_id)` AND `cas.pin` succeeds, returns `Some(PinGuard)`.
    pub fn pin_present_for_owner(&self, digest: &str, namespace: &str, worker_token_id: &str) -> Option<PinGuard>
    /// Atomically reserves `size_bytes` conservatively (always charges `size_bytes`, no 0-charge TOCTOU)
    /// against `cas.stats().total_bytes + meta.reserved_bytes + size_bytes <= max_bytes`.
    /// Fails closed if `max_bytes == 0` or cap exceeded.
    pub fn reserve_upload_bytes(&self, size_bytes: u64) -> Result<TransientReserveGuard, String>
    pub fn begin_write(&self, expected_digest: &str) -> Result<CasWriter, CasError>
    /// Commits `writer` via `writer.commit_and_pin(Duration::ZERO)` first (holding `pin` so `d`
    /// cannot be deleted), then locks `meta` (strict order: no lock held during I/O, then meta)
    /// to disarm `reserve_guard` WHILE holding `meta` (before dropping it so `Drop` never re-locks `meta`!),
    /// subtract its reserved bytes, and insert `(namespace, worker_token_id)` into `provenance[d]`.
    pub fn commit_and_pin(
        &self,
        writer: CasWriter,
        reserve_guard: TransientReserveGuard,
        expected_digest: &str,
        namespace: &str,
        worker_token_id: &str,
    ) -> Result<PinGuard, CasError>
    pub fn open_for_download(&self, digest: &str) -> Result<Option<(PathBuf, u64, PinGuard)>, CasError>
    /// Drops all `pins` first, then locks `meta` (lock order `meta -> cas.inner`) and for each `d`
    /// in `digests`, calls `cas.delete_if_unpinned_if(d, || true)`; removes `d` from `meta.provenance`
    /// ONLY when `delete_if_unpinned_if` returns `true` (eliminates provenance-wipe race!).
    pub fn release_batch_pins(&self, pins: Vec<PinGuard>, digests: &[String])
    /// Single-digest eager cleanup invoked after a `TransientDisk` download drops its `PinGuard`.
    /// Locks `meta` (lock order `meta -> cas.inner`), calls `cas.delete_if_unpinned_if(digest, || true)`,
    /// and removes `digest` from `meta.provenance` ONLY when deletion succeeded (active batches keep
    /// `pin_count >= 1`, so this is a safe no-op while any batch still pins `digest`).
    pub fn try_delete_if_unpinned(&self, digest: &str)
    /// Returns `self.cas.stats().total_bytes`.
    pub fn live_bytes(&self) -> u64
}
```

In `src/coordinator/state.rs`:
1. **`CoordinatorState` transient store wiring:**
   - Add `pub dtlto_transient: Arc<DtltoTransientStore>` to `CoordinatorState`.
   - Factor a private constructor helper taking `dtlto_transient: Arc<DtltoTransientStore>` so:
     - `CoordinatorState::open(config: &Config)` (`state.rs:1615`) passes `DtltoTransientStore::open_wiped(&config.coordinator_dtlto_transient_cas_dir(), config.coordinator.dtlto_transient_cas_max_bytes)?`;
     - `with_auth_visibility_usage_builds_prewarm_and_s3_cas` (`state.rs:1504`) keeps its exact signature unchanged (preserving all test callers at `state.rs:14983, 18256, 18352, 18523`) and passes `DtltoTransientStore::open_temp(config.dtlto_transient_cas_max_bytes).expect("temp dtlto transient store")`.
2. **Lock-safe 1:1 batch CAS authorization & `DtltoCleanupWork`:**
   - Add two private `&self` helpers on `CoordinatorState` that lock `self.worker_cas_auth` directly (strictly AFTER dropping `self.inner.lock()`):
     - `fn add_worker_digest_auth(&self, worker_token_id: &str, digests: &[String])`
     - `fn remove_worker_digest_auth(&self, worker_token_id: &str, digests: &[String])`
     - **CRITICAL non-deduplication contract:** Both helpers MUST increment/decrement `active_digests[worker_token_id][d]` **1:1 per non-empty entry in `digests` without deduplicating `digests` via a `HashSet`!** (Peer batch inputs use `batch.unique_digests` which is already deduplicated; Link Leader outputs push one digest onto `InFlightJob.dtlto_leader_output_digests` per `add_worker_digest_auth` call, so identical `.o` outputs from two ThinLTO jobs increment twice and decrement twice with zero refcount leaks!)
   - Always call `add_worker_digest_auth` **before** sending `ThinLtoBackendTask` (for peer input digests) or `ThinLtoJobResult` (for leader output `.o` digest)! Whenever `add_worker_digest_auth` runs outside `self.inner.lock()` and we re-lock `self.inner` to attach to `parent_job` or insert `peer_token_id` into `batch.authorized_peer_tokens`, if `parent_job`/batch disappeared or another thread already inserted `peer_token_id`, immediately roll back via `remove_worker_digest_auth` after unlocking `self.inner`.
   - Define `struct DtltoCleanupWork`:
     ```rust
     #[derive(Default)]
     struct DtltoCleanupWork {
         cancel_peer_tasks: Vec<(String, String, Option<mpsc::UnboundedSender<Result<CoordinatorToWorker, Status>>>, mpsc::Sender<Result<CoordinatorToWorker, Status>>)>,
         remove_worker_auths: Vec<(String, Vec<String>)>,
         transient_releases: Vec<(Vec<PinGuard>, Vec<String>)>,
         drop_output_pins: Vec<PinGuard>,
     }
     ```
     and `fn execute_dtlto_cleanup(&self, cleanup: DtltoCleanupWork)` called strictly **after** dropping `self.inner.lock()`: sends `CancelJob` (preferring `reliable_tx`, else `tx.try_send`), calls `self.remove_worker_digest_auth(&token, &digests)`, calls `self.dtlto_transient.release_batch_pins(pins, &digests)`, and drops `drop_output_pins`.
   - Accumulate `DtltoCleanupWork` via a shared helper `fn cleanup_in_flight_job_dtlto_locked(inner: &mut RegistryInner, job_id: &str, job: &mut InFlightJob, cleanup: &mut DtltoCleanupWork, credits: &mut Vec<(String, u64)>)` that:
     1. Cancels every batch in `inner.dtlto_batches` with `batch.parent_job_id == job_id` (removing its queued & in-flight peer tasks, decrementing peer `active_dtlto_tasks`, calling `refresh_worker_idle_locked(peer, now_secs)`, decrementing tenant active count into `credits`, and pushing peer `CancelJob`, peer CAS auth removals, and transient pin releases into `cleanup`);
     2. Moves `std::mem::take(&mut job.dtlto_output_pins)` into `cleanup.drop_output_pins` (so `PinGuard::drop` NEVER locks `self.cas.inner` while holding `self.inner.lock()`!);
     3. When `job.leader_token_id` is `Some(tok)` and `!job.dtlto_leader_output_digests.is_empty()`, pushes `(tok, std::mem::take(&mut job.dtlto_leader_output_digests))` into `cleanup.remove_worker_auths`.
   - Call `cleanup_in_flight_job_dtlto_locked` in **ALL THREE** `InFlightJob` removal paths (`finish_job`, `cancel_job_sync`, and `drain_worker_orphans_locked` strictly **BEFORE** iterating `old.active_dtlto_tasks` so a disconnected worker hosting both a Link Leader and a peer task of its own dead batch cancels the batch cleanly without redundantly re-queuing/failing its own tasks), and execute `self.execute_dtlto_cleanup(cleanup)` strictly after dropping `self.inner.lock()` in all callers of `drain_worker_orphans_locked` (`shutdown_all_workers` at `state.rs:1785`, `register_worker_for_principal`, `unregister_worker_session`, and `expire_stale_workers` at `state.rs:3060`) as well as `finish_job`, `cancel_job_sync`, `cancel_dtlto_batch`, `complete_dtlto_backend_task`, and `pump_dtlto_scheduler`.
   - Also include `!old.active_dtlto_tasks.is_empty()` in `drain_worker_orphans_locked` (`state.rs:7901`) for `last_cluster_activity_unix_secs` and orphan counting.
3. **Multi-tenant policy & leader `.o` pin lifetime on `InFlightJob`:**
   - Add `allowed_pools: Option<Vec<String>>`, `fair_share_weight: u32`, `require_microvm: bool`, `leader_token_id: Option<String>`, `dtlto_output_pins: Vec<PinGuard>`, `dtlto_leader_output_digests: Vec<String>` to `InFlightJob` at all 5 construction sites (`state.rs:3533, 3731, 3863, 4011, 4225`), populated from `access: &DispatchAccess` and `worker.owner_token_id`.
   - Add `active_dtlto_tasks: HashSet<String>` to `WorkerSessionEntry` (`make_worker` at `state.rs:10502`), include `+ w.active_dtlto_tasks.len()` in `worker_active_load(w)`, require `w.active_dtlto_tasks.is_empty()` in `refresh_worker_idle_locked(w)`, and include `inner.in_flight_dtlto_tasks.len()` in `metrics_snapshot().active_jobs` (`state.rs:6569`). *(Note: `DrainWorkerOutcome.active_bitcode_tasks` / `AdminWorkerSnapshot.active_bitcode_tasks` remain CGU-only while DTLTO load is reflected in `occupied_slots`.)*
4. **Shared batch finalization helper `mark_dtlto_job_finished_locked`:**
   - Track `remaining_jobs: usize` on `DtltoBatchState`.
   - Helper `fn mark_dtlto_job_finished_locked(inner: &mut RegistryInner, batch_id: &str, cleanup: &mut DtltoCleanupWork)`: decrements `batch.remaining_jobs`; when it reaches `0`, removes the batch from `inner.dtlto_batches` and pushes its `(batch_pins.into_values().collect(), batch.unique_digests)` into `cleanup.transient_releases` and each `peer_token_id` in `batch.authorized_peer_tokens` into `cleanup.remove_worker_auths` (leaving `parent_job`'s `dtlto_output_pins` and `dtlto_leader_output_digests` intact until `finish_job`!).
   - Call `mark_dtlto_job_finished_locked` on **BOTH** `complete_dtlto_backend_task` (on `ok` or retry-exhausted `compile_locally`) **AND** `pump_dtlto_scheduler` (on zero-compatible-peer fast-fail) **AND** `drain_worker_orphans_locked` (when peer disconnect exhausts `attempts >= DTLTO_MAX_PEER_ATTEMPTS`)!
5. **Two-phase batch methods & queued fair-share scheduler (`pub` methods for Phase 3 `service.rs`):**
   - `pub fn submit_dtlto_batch(&self, worker_id: &str, session_id: u64, leader_token_id: Option<&str>, submit: ThinLtoBatchSubmit) -> ThinLtoRequestBlobs`:
     - Validates via `validate_dtlto_batch_submit(&submit)`, verifies `parent_job_id` owned by `(worker_id, session_id)`, rejects duplicate `batch_id`, rejects suspended tenants.
     - Checks Phase-1 presence outside `self.inner.lock()` via `dtlto_transient.pin_present_for_owner(d, &ns, owner_key)` (`owner_key = leader_token_id.unwrap_or("")`).
     - If `!missing_digests.is_empty() && self.dtlto_transient.max_bytes() == 0`, releases any Phase-1 pins via `dtlto_transient.release_batch_pins` and returns `rejected_reason`.
     - Re-locks `self.inner` to verify `parent_job` is still live and `batch_id` unused (releasing Phase-1 pins outside lock on race!), inserts `DtltoBatchState { state: AwaitingBlobs, batch_pins, remaining_missing_digests, remaining_jobs: submit.jobs.len(), .. }`, returns `ThinLtoRequestBlobs { batch_id, parent_job_id, missing_digests, rejected_reason: String::new() }`.
   - `pub fn validate_dtlto_transient_upload_digest(&self, batch_id: &str, worker_token_id: Option<&str>, digest: &str, total_size: u64) -> Result<(String, String), Status>`:
     - Verifies batch exists and is in `AwaitingBlobs` (else `Status::failed_precondition`), caller matches leader `owner_key` in multi-tenant mode (else `Status::permission_denied`), `digest` is in `remaining_missing_digests` and `total_size <= MAX_DTLTO_SINGLE_INPUT_BYTES` (else `Status::invalid_argument`); returns `(namespace, owner_key)`.
   - `pub fn record_dtlto_transient_blob_pinned(&self, batch_id: &str, digest: &str, pin: PinGuard) -> Result<(), (Status, PinGuard)>`:
     - Under `self.inner.lock()`: if batch is missing, not in `AwaitingBlobs`, `!remaining_missing_digests.contains(digest)`, or `batch_pins.contains_key(digest)`, returns `Err((Status::failed_precondition(...), pin))` WITHOUT dropping `pin` inside `self.inner.lock()`! (Caller releases `pin` via `dtlto_transient.release_batch_pins(vec![pin], &[digest])` outside the lock.)
     - Otherwise inserts `(digest.to_string(), pin)` into `batch_pins` and removes `digest` from `remaining_missing_digests`.
   - `pub fn mark_dtlto_batch_inputs_ready(&self, worker_id: &str, session_id: u64, batch_id: &str, parent_job_id: &str) -> Result<(), String>`:
     - Verifies `batch.leader_worker_id == worker_id && batch.leader_session_id == session_id && batch.parent_job_id == parent_job_id`, `AwaitingBlobs`, and `remaining_missing_digests.is_empty()`; transitions to `Running`, enqueues all jobs into `dtlto_task_queue`, unlocks, and calls `self.pump_dtlto_scheduler()`.
   - `pub fn cancel_dtlto_batch(&self, worker_id: &str, session_id: u64, batch_id: &str, parent_job_id: &str)`:
     - Verifies leader ownership, removes batch + queued/in-flight peer tasks (decrementing peer `active_dtlto_tasks`, tenant active count, and crediting `active_compile_ms`), populates `DtltoCleanupWork`, drains `drain_dtlto_resume_waiters_locked` → `wake_eligible_waiters_locked`, unlocks, runs `execute_dtlto_cleanup(cleanup)`, and pumps `pump_dtlto_scheduler()` if queued tasks remain.
   - `pub fn complete_dtlto_backend_task(&self, worker_id: &str, session_id: u64, peer_token_id: Option<&str>, done: ThinLtoBackendDone)`:
     - **Lock 1:** Looks up `task` in `inner.in_flight_dtlto_tasks` by `done.task_id`, verifies `task.worker_id == worker_id && task.session_id == session_id`, removes `task`, releases peer slot (`active_dtlto_tasks.remove`, `dec_tenant_active` + `credit_active_compile_ms`, `refresh_worker_idle_locked`), snapshots `leader_token_id` and trusted Coordinator fields (`task.batch_id`, `task.parent_job_id`, `task.job_index` — NEVER trust `done.batch_id`/`done.parent_job_id`/`done.job_index`!), and checks whether `inner.dtlto_batches.contains_key(&task.batch_id)` (if already cancelled, drain resume waiters → normal waiters, unlock, and pump scheduler immediately!).
     - **Outside lock (only when `done.ok`):** validates `is_valid_blake3_hex(&done.obj_digest)` & `done.obj_raw_size > 0`; if inline (`!done.obj_zstd_inline.is_empty()`), validates `done.obj_raw_size <= BITCODE_INLINE_MAX_RAW_BYTES as u64` and `done.obj_zstd_inline.len() <= bitcode_inline_max_wire_bytes(done.obj_raw_size as usize)`; if CAS (`done.obj_zstd_inline.is_empty()`), verifies `verify_worker_output_provenance` (when multi-tenant) AND `self.pin_or_verify_blob_any_tier(&done.obj_digest, Duration::ZERO)` (`state.rs:7013`) with `cas_size == done.obj_raw_size` (matching `BitcodeCguDone`, so S3-spilled `.o` outputs succeed cleanly), then calls `add_worker_digest_auth(leader_token_id, &[done.obj_digest])` outside lock. Any validation/pin failure marks `effective_ok = false`.
     - **Lock 2:** Re-verify **BOTH** `inner.dtlto_batches.contains_key(&task.batch_id)` **AND** `inner.in_flight_jobs.get_mut(&task.parent_job_id)` matching the batch's leader `(worker_id, session_id)`!
       - If **either** the batch was cancelled or `parent_job` disappeared while unlocked: do NOT emit `ThinLtoJobResult` and do NOT re-enqueue; push any acquired `PinGuard` and `(leader_token_id, vec![done.obj_digest])` rollback into `cleanup` to release outside lock!
       - If `effective_ok`: attach `pin` (when `Some(pin)`) to `parent_job.dtlto_output_pins` and push `done.obj_digest` onto `parent_job.dtlto_leader_output_digests` (when CAS + `leader_token_id.is_some()`), snapshot `(leader_worker_id, leader_session_id)` from the batch and emit `ThinLtoJobResult` (using trusted `task.batch_id`/`task.parent_job_id`/`task.job_index`) via `send_reliable_to_worker`, then call `mark_dtlto_job_finished_locked(&mut inner, &task.batch_id, &mut cleanup)`.
       - If `!effective_ok`: capture a non-empty descriptive `failure_reason` (using `done.error` if non-empty, else the Coordinator-side validation/provenance/pinning error string so `ThinLtoJobResult.error` is never empty!). If `task.attempts < DTLTO_MAX_PEER_ATTEMPTS` (3): if `done.oom_killed`, compute `failed_limit = done.oom_limit_bytes.max(DEFAULT_DTLTO_JOB_MEMORY_BYTES).max(task.min_memory_bytes)` and set `task.required_min_memory_bytes = failed_limit.saturating_add(1)` + `task.target_min_memory_bytes = failed_limit.saturating_mul(2)` and re-enqueue; if non-OOM failure, insert `worker_id` into `task.excluded_workers` and re-enqueue. On exhaustion (`attempts >= DTLTO_MAX_PEER_ATTEMPTS`), snapshot leader and emit `ThinLtoJobResult { batch_id: task.batch_id, parent_job_id: task.parent_job_id, job_index: task.job_index, compile_locally: true, error: failure_reason, .. }` via `send_reliable_to_worker`, then call `mark_dtlto_job_finished_locked`.
     - Always drains `drain_dtlto_resume_waiters_locked` → `wake_eligible_waiters_locked`, unlocks, runs `execute_dtlto_cleanup(cleanup)`, and calls `self.pump_dtlto_scheduler()`.
   - **Peer disconnect orphan handling in `drain_worker_orphans_locked`:**
     - Processed **after** `old.active_jobs` (which already called `cleanup_in_flight_job_dtlto_locked`).
     - For each `task_id` in `old.active_dtlto_tasks`: remove from `inner.in_flight_dtlto_tasks` (skipping if already removed by leader batch cancellation above), decrement tenant active count + push credit. **Do NOT increment `task.attempts` again** (it was already incremented on dispatch in `pump_dtlto_scheduler`!): check `task.attempts < DTLTO_MAX_PEER_ATTEMPTS`; if `<` and `inner.dtlto_batches.contains_key(&task.batch_id)`, insert `old.worker_id` into `task.excluded_workers` and push back onto `inner.dtlto_task_queue`; if `>=` and batch is still live, send `ThinLtoJobResult { batch_id: task.batch_id, parent_job_id: task.parent_job_id, job_index: task.job_index, compile_locally: true, error: "peer worker disconnected", .. }` to leader via `send_reliable_to_worker` and call `mark_dtlto_job_finished_locked`.
   - `pub fn pump_dtlto_scheduler(&self)`:
     - Maintains a per-pump `skipped_peers: HashSet<String>` (peers whose bounded `tx.try_send` returned `Full` or `Closed` in this pump call) and `cleanup = DtltoCleanupWork::default()`.
     - Loops while acquiring `self.inner.lock()` per iteration:
       1. **Peer compatibility predicate** (ignoring `excluded_workers`, `skipped_peers`, and `dtlto_resume_waiters`): `!w.draining && w.max_concurrent_jobs > 0 && w.sandbox_mode == "linux-ns" && worker_matches_access(w, &batch_access) && w.dtlto_clang_backends.iter().any(|b| b.llvm_major == batch.llvm_major && b.supported_targets.iter().any(|t| t == &batch.target_triple)) && (task.required_min_memory_bytes == 0 || w.max_job_memory_bytes == 0 || w.max_job_memory_bytes >= task.required_min_memory_bytes)`. *(Explicitly INCLUDES the parked Link Leader worker!)*
       2. **Zero-compatible-peer fast-fail:** Scan queued tasks; for any queued task whose batch vanished, drop it; for any queued task with zero connected non-draining peers satisfying the compatibility predicate, pop it, emit `ThinLtoJobResult { compile_locally: true, error: "no compatible DTLTO peer worker", .. }` via `send_reliable_to_worker`, and call `mark_dtlto_job_finished_locked(&mut inner, &batch_id, &mut cleanup)`.
       3. **Priority-resume slot reservation (ONLY in free-peer/tenant dispatchable check, NEVER in the compatibility predicate above!):**
          - Reserve 1 worker slot per pending waiter on `w` (`worker_active_load(w) + pending_resume_waiters_for_worker(&inner, &w.worker_id) < cap`, keeping remaining slots on multi-core workers usable while guaranteeing a parked leader's slot is never stolen).
          - Reserve 1 tenant slot per pending waiter of `ns`: require `tenant_active_for(&inner, &ns) + pending_resume_waiters_for_ns(&inner, &ns) < tenant_cap`.
       4. **`excluded_workers` preference + capacity + tie-breaker:**
          - Worker capacity cap: `let cap = if w.cpu_cores > 0 { w.max_concurrent_jobs.min(w.cpu_cores) } else { w.max_concurrent_jobs } as usize; worker_active_load(w) + pending_resume_waiters_for_worker(&inner, &w.worker_id) < cap` (consistent with `grant_extra_job_slots` at `state.rs:4331-4335`) and `!skipped_peers.contains(&w.worker_id)`.
          - Among compatible peers for a task, if at least one compatible peer exists outside `task.excluded_workers`, restrict candidate peers to `!task.excluded_workers.contains(&w.worker_id)`; otherwise allow any compatible peer (preventing hangs when other peers disappear).
          - Pick next dispatchable task by tenant fair-share (`cmp_fair_share_candidate` using `fair_share_weight`), and pick best free candidate peer by preferring higher `max_job_memory_bytes` when `task.required_min_memory_bytes > 0`, then `cmp_shard_worker(a, b, 500.0, Some(batch.namespace.as_str()))`. If no task is dispatchable, break out of the loop!
       5. **Atomic peer CAS-auth pre-step (no TOCTOU reservation leak!):**
          - If chosen peer has `owner_token_id = Some(tok)` not yet in `batch.authorized_peer_tokens`: do **NOT** pop `task` or mutate any reservations yet — clone `(batch_id, tok, batch.unique_digests.clone())`, drop `self.inner.lock()`, call `self.add_worker_digest_auth(&tok, &unique_digests)`, re-lock `self.inner`, and insert `tok` into `batch.authorized_peer_tokens` (if batch vanished or `insert` returned `false`, push `(tok, unique_digests)` onto `cleanup.remove_worker_auths` for rollback); then `continue` the outer scheduling loop from step 1!
       6. **Send-before-commit dispatch (`Full` & `Closed` safe, exact `task_id`):**
          - Construct `task_id = format!("dtlto-{}", uuid::Uuid::new_v4())` (fixed 42 bytes, always `<= MAX_DTLTO_ID_BYTES`), `tenant_id = batch.namespace.clone()`, and `task_min_memory = if task.target_min_memory_bytes > 0 { let cap = if w.max_job_memory_bytes > 0 { w.max_job_memory_bytes } else { u64::MAX }; task.target_min_memory_bytes.min(cap).max(task.required_min_memory_bytes) } else { 0 }`.
          - Call `peer.tx.try_send(Ok(task_msg))` **BEFORE** popping `task` or mutating reservations!
          - On `Err(_)` (`TrySendError::Full` or `TrySendError::Closed`): insert `peer.worker_id.clone()` into `skipped_peers` and `continue` with **zero** state rollback needed!
          - On `Ok(())`: pop `task`, increment `task.attempts += 1`, insert into `inner.in_flight_dtlto_tasks` and `peer.active_dtlto_tasks`, clear `peer.idle_since_unix_secs`, and call `inc_tenant_active(&mut inner, &batch.namespace, 1)`.
     - After breaking out of the loop (with `self.inner.lock()` dropped), call `self.execute_dtlto_cleanup(cleanup)`.
   - **Mandatory `pump_dtlto_scheduler()` wakeups:** Capture `let should_pump_dtlto = !inner.dtlto_task_queue.is_empty();` before dropping `self.inner.lock()` and call `if should_pump_dtlto { self.pump_dtlto_scheduler(); }` strictly **after** releasing `self.inner.lock()` (and after `execute_dtlto_cleanup`) in ALL 17 slot-release and worker-lifecycle transitions:
     - Slot/tenant release: `finish_job`, `cancel_job_sync`, `release_job_slots`, `deliver_bitcode_cgu_emit`, `emit_pipelined_metadata`, `finish_bitcode_cgu_task`, `cancel_bitcode_cgu_task`, `cleanup_bitcode_parent_and_tasks`, `park_dtlto_leader_job`, `complete_dtlto_backend_task`, `cancel_dtlto_batch`, `mark_dtlto_batch_inputs_ready`;
     - Worker membership/draining: `register_worker_for_principal`, `unregister_worker_session`, `expire_stale_workers`, `drain_worker`, `mark_worker_draining`.

**Steps:**
1. Create `src/coordinator/dtlto_transient.rs` (including `try_delete_if_unpinned`) and export `#[cfg(unix)] pub mod dtlto_transient;` in `src/coordinator/mod.rs`.
2. Wire `dtlto_transient`, 1:1 `add_worker_digest_auth`/`remove_worker_digest_auth`, `DtltoCleanupWork`, `InFlightJob` policy/output-pin fields, and `WorkerSessionEntry.active_dtlto_tasks` into `src/coordinator/state.rs`.
3. Implement `mark_dtlto_job_finished_locked`, the two-phase batch methods, `pump_dtlto_scheduler`, peer-disconnect orphan handling, and all 17 `pump_dtlto_scheduler()` wakeups in `src/coordinator/state.rs`.
4. Add comprehensive unit tests in `src/coordinator/dtlto_transient.rs` and `src/coordinator/state.rs`.

**Tests:**
- `coordinator::dtlto_transient::tests::wipe_on_open_cap_enforcement_owner_provenance_and_eager_delete`: verifies startup wipe deletes stale files, `reserve_upload_bytes` fails closed above `max_bytes` (rolling back on drop), `pin_present_for_owner` rejects cross-tenant/cross-worker provenance, `release_batch_pins` eagerly deletes unpinned blobs while preserving provenance for concurrently pinned overlapping batches, and `try_delete_if_unpinned` deletes an orphaned blob only once the last download `PinGuard` drops.
- `coordinator::state::tests::dtlto_queued_scheduler_fair_share_pools_oom_retry_zero_peer_and_leader_pin_lifetime`: verifies 10 queued tasks on a 2-slot fleet queue without bouncing and wake when a regular job finishes, `allowed_pools` isolation, OOM retry (`4 GiB -> 8 GiB`) routes only to higher-RAM peer, zero-compatible-peer fast-fail emits `compile_locally = true` AND finalizes the batch (transient `live_bytes == 0`), `excluded_workers` prefers another peer but falls back cleanly if the other peer disconnects, duplicate identical `.o` digests decrement `worker_cas_auth` cleanly to 0 on `finish_job`, peer disconnect re-queues and respects `DTLTO_MAX_PEER_ATTEMPTS`, leader disconnect cancels all peer tasks and deletes transient blobs, and leader `.o` CAS pin + auth outlives batch completion until `finish_job`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- coordinator::dtlto_transient::tests coordinator::state::tests::dtlto_` passes.

**Commit:** `feat(coordinator): add DTLTO ephemeral transient store, batch state machine, and queued scheduler`

---

## Phase 3: Coordinator `DtltoService`, `TransientDisk` Downloads & `WorkerSession` Batch Handlers

**Goal:** Wire `DtltoService/UploadTransientBlobs` (`spawn_blocking`), `BlobStreamSource::TransientDisk` (bypassing `hot_cache` and calling `try_delete_if_unpinned` on all exit paths after `enc_handle.await`), `prepare_blob_stream_source` routing, and the 4 remaining `WorkerSession` DTLTO batch handlers in `src/coordinator/service.rs`.

**Edit:**
- `src/coordinator/service.rs`

**Contracts:**
- Register `DtltoServiceServer::new(DtltoServiceImpl { state: Arc::clone(&state) })` (cloning `transport.auth_interceptor.clone()` before moving into `build_script_svc` at `service.rs:11105`, with `MAX_GRPC_MESSAGE_BYTES`) via `.add_service(dtlto_svc)` right next to `build_script_svc` in `serve_coordinator_on_listener_with_shutdown` at `service.rs:11127–11138` (shared by both production and test server helpers in `service.rs`).
- `DtltoServiceImpl::upload_transient_blobs`:
  - `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Worker], "DtltoService/UploadTransientBlobs")?`
  - Extracts `worker_token_id: Option<&str>` (`None` for `Legacy`, `Some(token_id)` for `Worker`).
  - Streams `DtltoTransientChunk`s (multiple sequential blobs per stream), forwarding chunks over a bounded `mpsc::channel` into a `tokio::task::spawn_blocking` worker for zstd decompression + `CasWriter` disk I/O (mirroring `batch_upload_blobs_blocking` at `service.rs:3438`):
    - On first chunk of each blob (tracking `stream_batch_id` across sequential blobs in the stream, mirroring `stream_session_id` at `service.rs:3455–3462`: blob #1 requires non-empty `batch_id`, blob #2+ inherits `stream_batch_id` if empty or validates explicit `batch_id`; continuation chunks `chunk_idx > 0` allow empty or matching `batch_id` and reject mismatch): validates `batch_id`, `digest`, `total_size`, `offset == 0` via `state.validate_dtlto_transient_upload_digest(&batch_id, worker_token_id, &digest, total_size)?` -> returns `(namespace, owner_key)`; reserves bytes via `state.dtlto_transient.reserve_upload_bytes(total_size)` (returning `Status::resource_exhausted` on cap exceeded); opens `state.dtlto_transient.begin_write(&digest)`.
    - Streams/decompresses chunks (verifying bounds & offsets), commits via `state.dtlto_transient.commit_and_pin(writer, reserve_guard, &digest, &namespace, &owner_key)`, and attaches the `PinGuard` via `state.record_dtlto_transient_blob_pinned(&batch_id, &digest, pin)`.
    - **Cancel/duplicate cleanup:** If `record_dtlto_transient_blob_pinned` returns `Err((status, pin))`, immediately call `state.dtlto_transient.release_batch_pins(vec![pin], &[digest])` before returning `Err(status)` so zero orphan transient files leak!
    - **NEVER** touches `state.cas`, `state.hot_cache`, `state.cas_visibility`, `state.s3_cas`, or `state.cas_eviction_seq`!
- `BlobStreamSource`:
  - Add `TransientDisk { path: PathBuf, total_size: u64, pin: PinGuard, zstd_level: i32 }` variant (matching `Disk`/`S3` `zstd_level: i32`, constructed with `zstd_level = resolve_download_zstd_level(total_size, preferred_zstd_level)`).
  - In `stream_blob_source`: stream `TransientDisk` via `spawn_stream_encode_file_chunks_with_level` identically to `Disk` EXCEPT:
    1. **NEVER** insert chunks into `state.hot_cache`.
    2. On **every** exit path (stream error, sink closed early, encoder `JoinError`, or clean completion), strictly **after** `drop(chunk_rx); let enc_res = enc_handle.await;` (once `pin` has been dropped inside the encoder task) and **before** propagating any `enc_res` error, call `state.dtlto_transient.try_delete_if_unpinned(&digest)` so a batch that canceled/finished mid-download never leaks an orphaned transient blob!
- `prepare_blob_stream_source`:
  - `AuthPrincipal::Tenant | Prewarmer | Admin`: unchanged (NEVER reads `state.dtlto_transient`).
  - `AuthPrincipal::Worker { token_id, .. }`: after `can_worker_download_digest(token_id, digest)` passes and `try_open_committed_blob_source` returns `None`, check `state.dtlto_transient.open_for_download(digest)` **before** `state.hot_cache.remove(digest)` (`service.rs:2740`) -> return `TransientDisk`.
  - `AuthPrincipal::Legacy`: after `try_open_committed_blob_source` + `live_uploads` return `None`, check `state.dtlto_transient.open_for_download(digest)` **before** `state.hot_cache.remove(digest)` (`service.rs:2759`) -> return `TransientDisk`.
- `WorkerSession` (`service.rs:9544–9792`):
  - Extract `worker_token_id: Option<String>` from `principal` before `tokio::spawn`.
  - Replace the 4 remaining placeholder match arms:
    - `ThinLtoBatchSubmit(submit)`: `touch_worker_liveness`, call `state.submit_dtlto_batch(&worker_id, session_id, worker_token_id.as_deref(), submit)`, send resulting `ThinLtoRequestBlobs` via `reliable_tx`.
    - `ThinLtoBatchInputsReady(ready)`: `touch_worker_liveness`, call `state.mark_dtlto_batch_inputs_ready(&worker_id, session_id, &ready.batch_id, &ready.parent_job_id)`. On `Err(reason)`, log warning and send `ThinLtoRequestBlobs { batch_id: ready.batch_id, parent_job_id: ready.parent_job_id, missing_digests: Vec::new(), rejected_reason: reason }` via `reliable_tx` so the leader never hangs waiting.
    - `ThinLtoBatchCancel(cancel)`: `touch_worker_liveness`, call `state.cancel_dtlto_batch(&worker_id, session_id, &cancel.batch_id, &cancel.parent_job_id)`.
    - `ThinLtoBackendDone(done)`: `touch_worker_liveness`, call `state.complete_dtlto_backend_task(&worker_id, session_id, worker_token_id.as_deref(), done)`.

**Steps:**
1. Implement `DtltoServiceImpl::upload_transient_blobs` (with bounded channel + `spawn_blocking`) and register `DtltoServiceServer` in `serve_coordinator_on_listener_with_shutdown`.
2. Add `BlobStreamSource::TransientDisk`, update `stream_blob_source` (zero `hot_cache`, post-`enc_handle.await` `try_delete_if_unpinned`), and update `prepare_blob_stream_source`.
3. Wire the 4 remaining DTLTO `WorkerSession` arms (`ThinLtoBatchSubmit`, `ThinLtoBatchInputsReady`, `ThinLtoBatchCancel`, `ThinLtoBackendDone`).
4. Add unit tests in `src/coordinator/service.rs`.

**Tests:**
- `coordinator::service::tests::dtlto_transient_upload_rbac_cancel_cleanup_and_download_isolation`: verifies `Tenant`/`Prewarmer` tokens are rejected from `DtltoService/UploadTransientBlobs` (`PermissionDenied`) and cannot download transient digests via `DownloadBlob`; authorized `Worker` (and `Legacy`) CAN upload requested missing digests and download via `BatchDownloadBlobs`; unauthorized `Worker` gets `NotFound`; cancel-during-upload AND cancel-during-active-download both leave `dtlto_transient.live_bytes() == 0`; `state.cas.stats()`, `cas_eviction_seq`, `hot_cache`, and `s3_cas` remain 100% untouched!
- `coordinator::service::tests::dtlto_worker_session_two_phase_roundtrip_and_inputs_ready_error`: exercises full `ThinLtoBatchSubmit` → `ThinLtoRequestBlobs` → `UploadTransientBlobs` → `ThinLtoBatchInputsReady` → `ThinLtoBackendTask` → `ThinLtoBackendDone` → `ThinLtoJobResult`, plus verifies `ThinLtoBatchInputsReady` with un-uploaded digests returns a rejected `ThinLtoRequestBlobs` rather than hanging.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- coordinator::service::tests::dtlto_` passes.

**Commit:** `feat(coordinator): wire DtltoService transient uploads, TransientDisk downloads, and WorkerSession DTLTO batch handlers`

---

## Phase 4: Milestone 2a-2 Full Coordinator + Peer Worker E2E Integration Tests

**Goal:** Verify the entire Milestone 2a-1 + 2a-2 Coordinator + Peer Worker distributed ThinLTO plane end-to-end against real tonic servers, real `bwrap` + `clang-<major>` peers (when available on host), real transient store isolation, and deadlock-free zero-slot parking.

**Edit:**
- `tests/m2a2_dtlto_coordinator_and_peer_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`.
2. Spin up a real Coordinator (with small persistent `cas_max_bytes` + `dtlto_transient_cas_max_bytes` + multi-tenant auth) and Worker(s), and exercise the 3 integration scenarios below.

**Tests:**
- `m2a2_end_to_end_two_phase_dtlto_compiles_real_thinlto_objects_across_peer_and_cleans_transient`: submits a real 2-crate ThinLTO batch, uploads missing `.bc`/`.thinlto.bc` via `DtltoService/UploadTransientBlobs`, dispatches to a real `linux-ns` Peer Worker running `clang-<major>` (if host has matching `clang` + `bwrap`, else mock peer worker verifying full wire protocol + real ELF object), verifies Link Leader receives valid `ET_REL` `.o` outputs via `ThinLtoJobResult`, persistent `state.cas` / `cas_eviction_seq` were NEVER touched by transient `.bc` inputs, and `dtlto_transient.live_bytes()` returns to `0` immediately after batch completion while leader's `.o` download succeeds until `finish_job`!
- `m2a2_zero_slot_parking_avoids_deadlock_with_cap_one_and_oom_retries_on_higher_ram_peer`: runs with tenant `max_concurrent_jobs = 1` on a 1-slot worker + higher-RAM peer; parks Link Leader, verifies DTLTO task runs without deadlock, simulates OOM (`oom_killed = true, oom_limit_bytes = 4 GiB`) on a low-RAM peer and verifies automatic retry on the higher-RAM peer with `min_memory_bytes > 4 GiB`, then verifies priority resume grant!
- `m2a2_transient_cap_and_tenant_isolation_fail_closed`: verifies uploading beyond `dtlto_transient_cas_max_bytes` returns `ResourceExhausted` without evicting persistent `.rlib` blobs, Tenant B cannot download Tenant A's transient `.bc` digests, and leader disconnect cancels in-flight peer tasks and deletes all transient blobs on disk.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m2a2_dtlto_coordinator_and_peer_e2e` passes.
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 2a-2 DTLTO coordinator, transient store, parking, and peer E2E tests`
