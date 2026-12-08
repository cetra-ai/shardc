# Plan: Milestone 7b — Speed-Weighted Remote Worker Ranking & Unit-Normalized Crate Timings

## Summary

Milestone 7b introduces speed- and RTT-weighted predicted-completion-time remote worker ranking across coordinator single-job assignment, wait-queue slot reservation/wakeups, and CGU shard worker selection, paired with unit-speed-normalized crate timing history (`ExecuteEvent.executed_speed_score` + version 2 `crate_times.json`). Faster-IPC remote workers (`macbook-m4-vm`, `speed=9.37`) are prioritized ahead of slower workers (`ragnarok`, `speed=5.94`) for eligible heavy crates and shards, high-RTT workers are penalized for short crates, parallel waves spread naturally as slots fill, and `ExecuteRequest.estimated_duration_ms` plus speculative-hedge timers preserve exact wall-clock millisecond semantics. Remote-first scheduling is strictly preserved: `TryLocalReason` is never emitted while any eligible remote worker has a free slot.

## Prerequisites

- Base commit: `main` at `a5cdb63` (includes `docs/DESIGN_COLD_BUILDS.md` and completed Milestone 7a).
- Remote build/test host: `precision-5770-vm` (per workspace convention, never run `cargo` locally on `ragnarok`).
- No new external crate dependencies are required.

## Read First

- [docs/DESIGN_COLD_BUILDS.md](../docs/DESIGN_COLD_BUILDS.md) — §3.2, §4 (D3), §5 (#1), §6 (Milestone 7b)
- [proto/many_rusts.proto](../proto/many_rusts.proto) — `ExecuteEvent` (lines 239–254), `WorkerSummary` (lines 153–166)
- [src/coordinator/state.rs](../src/coordinator/state.rs) — `AssignedJob` (lines 66–71), `WorkerSessionEntry` (lines 106–122), `try_assign_job_for_waiter` (lines 525–655), `try_assign_sharded_job` & `try_assign_client_shards` (lines 733–932), `worker_slot_rank` / `worker_shard_slot_rank` / `sorted_free_workers` / `wake_eligible_waiters_locked` (lines 1315–1510)
- [src/coordinator/service.rs](../src/coordinator/service.rs) — `send_execute_event_with_blobs` / `send_completed_event` / `send_accepted_event` (lines 181–233), completion call sites (`:1591`, `:1668`, `:2089`, `:2576`, `:2606`), `TryLocalReason` busy boundary (`:2211–2231`)
- [src/client/cache.rs](../src/client/cache.rs) — `CrateTimeStore` (lines 716–882)
- [src/client/daemon.rs](../src/client/daemon.rs) — `ClusterHostSnapshot` (lines 662–703), `ExecuteRemote` (`:2174–2357`), `ExecuteShards` (`:2359–2410`), `RecordCrateTime` (`:2507–2510`), `RemotePipelineOutcome::Completed` (`:2802`, `:3241`, `:3620`, `:3658`)

## What It Is, and What It Is Not

**What works when done:**
- `ExecuteEvent` carries additive `double executed_speed_score = 13;` (default `0.0` from legacy coordinators → client falls back to `1.0`). `PROTOCOL_VERSION` stays `1`.
- `CrateTimeStore` persists a versioned v2 JSON envelope (`PersistedCrateTimesV2 { version: 2, entries }` storing `unit_ewma_ms` normalized to `speed_score = 1.0`), cleanly discards legacy v1 raw-ms files on load, and raises the unit-ms sample clamp ceiling to `12_000_000` (`600s × 20.0`) so heavy crates on fast workers (`105s × 9.4 ≈ 987,000 unit-ms`) are never clamped.
- Client daemon caches `WorkerSummary` entries in `ClusterHostSnapshot`, converts `unit_ewma_ms` back into wall-clock milliseconds using the best eligible worker's `speed_score` (default `1.0` if unknown) for `ExecuteRequest.estimated_duration_ms` (both `ExecuteRemote` and `ExecuteShards`) and `ExecuteRemoteEstimate` (adaptive speculative-hedge timer), and normalizes recorded samples by `executed_speed_score` (remote) or `state.local_speed_score` (local).
- Coordinator replaces free-ratio-only remote worker selection with predicted-completion-time ranking (`rtt_ms + (unit_work_ms / speed_score) * (1.0 + 0.5 * utilization)`) consistently across single-job assignment, wait-queue anti-stealing reservation + wakeups, and remote/client shard worker selection.
- `TryLocalReason` remains strictly busy-overflow only (never emitted while any eligible remote worker has a free slot).

**What is out of scope:**
- Speed-aware local routing / client bandwidth EWMA (explicitly removed per user decision D3 / §5 #1).
- Streaming CAS / file-backed UDS / cut-through relay / direct worker fetch → **M7c-1 / M7c-2 / M7c-3**.
- Cross-arch LLVM bitcode CGU sharding → **M7e-0 / M7e-1 / M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D3** | Use speed-/RTT-weighted predicted-completion ranking among remote workers only; do NOT add speed-aware local routing or client bandwidth heuristics. |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5 (#1): Option 2b removed; remote-only speed/RTT ranking + unit-normalized crate timings approved.

## Versions

No new dependencies are added in Milestone 7b.

## Phase Dependency Graph

```text
  Phase 7b.1 (proto + executed_speed_score plumbing)
         │
         ├───────────────────────────────────────┐
         ▼                                       ▼
  Phase 7b.2 (CrateTimeStore v2 +          Phase 7b.3 (Coordinator speed/RTT
   client wall-ms conversion & tests)       predicted-completion ranking & tests)
         │                                       │
         └───────────────────┬───────────────────┘
                             ▼
                  Phase 7b.4 (tests/m7b_speed_ranking_and_timings_e2e.rs)
```

- **Sequential first:** Phase 7b.1 updates `proto/many_rusts.proto` and `ExecuteEvent` literals across coordinator/client.
- **Parallelizable after 7b.1:** Phase 7b.2 (`src/client/cache.rs`, `src/client/daemon.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m5b_client_assembler_e2e.rs`) and Phase 7b.3 (`src/coordinator/state.rs`, `src/coordinator/service.rs`, `tests/m3_cluster_e2e.rs`) have completely disjoint **Edit** lists and may run in parallel from the Phase 7b.1 commit!
- **Sequential after merge of 7b.2 + 7b.3:** Phase 7b.4 adds end-to-end Milestone 7b verification tests.

---

## Phase 7b.1 — Additive `ExecuteEvent.executed_speed_score` Wire Contract & Plumbing

### Goal
Add `double executed_speed_score = 13;` to `ExecuteEvent`, carry the executing worker's `speed_score` from coordinator assignment/completion into `ExecuteEvent`, and update all existing `ExecuteEvent` struct literals across coordinator and client tests. (Client `RemotePipelineOutcome::Completed` wiring happens in Phase 7b.2 so there is zero `dead_code` in Phase 7b.1.)

### Edit
- `proto/many_rusts.proto`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

### Contracts

In `proto/many_rusts.proto`, extend `ExecuteEvent` (keep `PROTOCOL_VERSION = 1` in `src/proto.rs`):
```protobuf
message ExecuteEvent {
  oneof event {
    string accepted_job_id = 1;
    ActionResult completed = 2;
    MissingBlobsEvent missing_blobs = 3;
    string try_local_reason = 4;
    string unavailable_reason = 5;
    PipelinedMetadataEvent pipelined_metadata = 6;
    LinkFallbackEvent link_fallback = 12;
  }
  repeated InlineBlob inline_blobs = 7;
  bool slow_spillover = 8;
  uint64 remote_duration_ms = 9; // worker compile duration on non-cached Completed (0 on cache hit)
  bool is_sharded = 10;
  bool was_sharded = 11;
  double executed_speed_score = 13; // executing worker speed_score on non-cached Completed (0.0 if unknown/cache hit)
}
```

In `src/coordinator/state.rs`:
- Extend `AssignedJob` (`lines 66–71`):
  ```rust
  pub struct AssignedJob {
      pub job_id: String,
      pub worker_id: String,
      pub speed_score: f64,
      pub worker_tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>,
      pub event_rx: mpsc::UnboundedReceiver<JobEvent>,
  }
  ```
- Add helper method on `CoordinatorState`:
  ```rust
  pub fn worker_speed_score(&self, worker_id: &str) -> Option<f64> {
      let inner = self.inner.lock().expect("coordinator state mutex poisoned");
      inner.workers.get(worker_id).map(|w| {
          if w.last_speed_score.is_finite() && w.last_speed_score > 0.0 {
              w.last_speed_score
          } else {
              1.0
          }
      })
  }
  ```
  (Populate `AssignedJob.speed_score` in `try_assign_job_for_waiter` with the same sanitized `worker.last_speed_score`, fallback `1.0`.)

In `src/coordinator/service.rs`:
- Update `send_completed_event` signature (`lines 198–215`):
  ```rust
  async fn send_completed_event(
      tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
      result: ActionResult,
      inline_blobs: Vec<InlineBlob>,
      remote_duration_ms: u64,
      was_sharded: bool,
      executed_speed_score: f64,
  ) -> bool
  ```
  Setting `executed_speed_score` on `ExecuteEvent`.
- Set `executed_speed_score: 0.0` in `send_execute_event_with_blobs` (`:186`) and `send_accepted_event` (`:223`).
- Update all **6** `send_completed_event` call sites in `src/coordinator/service.rs`:
  - Action Cache hit (`:2089`): `executed_speed_score = 0.0`
  - Single unsharded exit_code == 0 (`:2576`): `let exec_speed = state.worker_speed_score(&worker_id).unwrap_or(assigned_speed_score);`
  - Single unsharded exit_code != 0 (`:2606`): same `exec_speed`
  - Sharded W0 completion (`:1591`, `:1668`) and `ShardCompileError` (`:1988`): `executed_speed_score = 0.0` (client ignores `was_sharded == true` for `crate_times`)

In `src/client/daemon.rs` and `src/client/wrap.rs`:
- Update all 11 test `ExecuteEvent` literals in `src/client/daemon.rs` (`:7269`, `:7284`, `:8932`, `:9330`, `:9671`, `:9686`, `:10475`, `:10800`, `:10998`, `:11244`, `:12685`) to include `executed_speed_score: 0.0`.
- Update the 1 test `ExecuteEvent` literal in `src/client/wrap.rs` (`:7151`) to include `executed_speed_score: 0.0`.

### Steps
1. Add `double executed_speed_score = 13;` to `ExecuteEvent` in `proto/many_rusts.proto`.
2. Add `pub speed_score: f64` to `AssignedJob` and `pub fn worker_speed_score(&self, worker_id: &str) -> Option<f64>` on `CoordinatorState` in `src/coordinator/state.rs`; populate `speed_score` inside `try_assign_job_for_waiter` (sanitizing non-finite/`<= 0.0` to `1.0`).
3. Update `send_execute_event_with_blobs`, `send_accepted_event`, `send_completed_event`, and all 6 `send_completed_event` call sites (`:1591`, `:1668`, `:1988`, `:2089`, `:2576`, `:2606`) in `src/coordinator/service.rs`. In `let AssignedJob { job_id, worker_id, speed_score: assigned_speed_score, worker_tx, mut event_rx } = assigned;` (`:2318–2323`), bind `assigned_speed_score` directly in the struct destructuring.
4. Update all 12 test `ExecuteEvent` literals (`11` in `src/client/daemon.rs`, `1` in `src/client/wrap.rs`) to set `executed_speed_score: 0.0`.
5. Add a unit test in `src/coordinator/service.rs` reading `ExecuteEvent` directly from `stream.message()` (not `recv_terminal_event`, which strips `executed_speed_score`) with `no_cache = false`, verifying that `ExecuteEvent.executed_speed_score` equals the executing worker's `speed_score` on unsharded completion and `0.0` on Action Cache hit.

### Tests
- In `src/coordinator/service.rs`:
  - `coordinator_execute_event_reports_executed_speed_score_on_miss_and_zero_on_ac_hit`:
    - Connect a mock worker with `speed_score = 7.5`.
    - Run first `Execute` with `make_rs_request(&coord, ..., false)` (`no_cache = false`, cache miss), reading `ExecuteEvent` directly from `stream.message()` → assert `Completed` `ExecuteEvent` has `remote_duration_ms > 0` and `(ev.executed_speed_score - 7.5).abs() < 1e-9`.
    - Run second identical `Execute` (`no_cache = false`, AC hit), reading `ExecuteEvent` directly from `stream.message()` → assert `Completed` `ExecuteEvent` has `remote_duration_ms == 0` and `ev.executed_speed_score == 0.0`.

### Done When
- `cargo test --lib coordinator::service::tests::coordinator_execute_event_reports_executed_speed_score_on_miss_and_zero_on_ac_hit` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7b): add ExecuteEvent.executed_speed_score field and propagate from coordinator`

---

## Phase 7b.2 — Unit-Normalized `CrateTimeStore` (v2) & Client Wall-Clock Conversion

### Goal
Upgrade `CrateTimeStore` to version 2 storing unit-speed-normalized timings (`unit_ewma_ms`) with a raised `12_000_000` unit-ms ceiling and clean v1 discard, cache `WorkerSummary` in `ClusterHostSnapshot` to compute the best eligible remote worker's `speed_score`, convert `unit_ewma_ms` back to wall-clock ms for `ExecuteRequest.estimated_duration_ms` and adaptive hedge timers, and update existing v1 `crate_times.json` test fixtures.

### Edit
- `src/client/cache.rs`
- `src/client/daemon.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`

### Contracts

In `src/client/cache.rs`:
```rust
pub const CRATE_TIME_STORE_VERSION: u32 = 2;
pub const CRATE_TIME_MAX_ENTRIES: usize = 4096;
pub const CRATE_TIME_MIN_SAMPLE_MS: u64 = 10;
pub const CRATE_TIME_MAX_SAMPLE_MS: u64 = 600_000;
pub const CRATE_TIME_MAX_UNIT_SAMPLE_MS: u64 = 12_000_000; // 600s * max worker speed 20.0
const CRATE_TIME_ALPHA: f64 = 0.35;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CrateTimeEntry {
    pub unit_ewma_ms: f64,
    pub samples: u32,
    pub last_updated_unix_secs: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PersistedCrateTimesV2 {
    pub version: u32,
    pub entries: BTreeMap<String, CrateTimeEntry>,
}
```

Methods on `CrateTimeStore` in `src/client/cache.rs`:
- `fn sanitize_speed_score(speed_score: f64) -> f64`: returns `speed_score` if `speed_score.is_finite() && speed_score > 0.0`, else `1.0`.
- `pub fn open(path: PathBuf) -> Arc<Self>`:
  - Reads file bytes and attempts `serde_json::from_slice::<PersistedCrateTimesV2>(&bytes)`.
  - If `Ok(doc)` AND `doc.version == CRATE_TIME_STORE_VERSION`: retain `!k.is_empty() && v.unit_ewma_ms.is_finite() && v.unit_ewma_ms > 0.0`, clamp `v.unit_ewma_ms = v.unit_ewma_ms.clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64)`, evict oldest > `CRATE_TIME_MAX_ENTRIES`.
  - Otherwise (legacy v1 bare map, wrong `version`, or corrupt JSON): log at `tracing::debug!` and start with empty `BTreeMap::new()`.
- `pub fn estimate_unit_ms(&self, key: &str) -> Option<f64>`:
  - Returns `Some(entry.unit_ewma_ms.clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64))` if present, finite, and `> 0.0`.
- `pub fn estimate_wall_ms(&self, key: &str, worker_speed_score: f64) -> Option<u64>`:
  - Computes `let unit = self.estimate_unit_ms(key)?;`
  - Computes `let speed = sanitize_speed_score(worker_speed_score);`
  - Returns `Some((unit / speed).round().clamp(1.0, CRATE_TIME_MAX_SAMPLE_MS as f64) as u64)`.
- `pub fn record_normalized(&self, key: &str, wall_duration_ms: u64, speed_score: f64)`:
  - If `key.is_empty() || wall_duration_ms < CRATE_TIME_MIN_SAMPLE_MS`, return immediately.
  - `let speed = sanitize_speed_score(speed_score);`
  - `let wall_clamped = wall_duration_ms.min(CRATE_TIME_MAX_SAMPLE_MS) as f64;`
  - `let unit_sample = (wall_clamped * speed).clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64);`
  - Blend into `entry.unit_ewma_ms` with `CRATE_TIME_ALPHA = 0.35`, increment `samples`, update `last_updated_unix_secs`, increment `write_gen`, evict oldest > `CRATE_TIME_MAX_ENTRIES`.
- Replace legacy `estimate_ms` and `record` methods completely with `estimate_unit_ms`, `estimate_wall_ms`, and `record_normalized` (zero remaining callers).
- `pub fn flush_if_dirty(&self) -> anyhow::Result<bool>`:
  - Serializes `PersistedCrateTimesV2 { version: CRATE_TIME_STORE_VERSION, entries: snapshot }` atomically via `NamedTempFile::new_in(parent)` + `persist(&self.path)`.

In `src/client/daemon.rs`:
- Add `executed_speed_score: f64` to `RemotePipelineOutcome::Completed` (`:2802`):
  - On Action Cache hit (`:3241`): `executed_speed_score: 0.0`
  - On `ExecuteEvent::Completed` (`:3620`, `:3658`): `executed_speed_score: ev.executed_speed_score`
- Extend `ClusterHostSnapshot` (`lines 662–703`) to retain `workers: Vec<WorkerSummary>` (populated in `from_status` via `status.workers.clone()`).
- Add private fail-closed helpers in `src/client/daemon.rs` mirroring `src/coordinator/state.rs:1301–1313`:
  ```rust
  fn glibc_at_least(
      worker: Option<&crate::proto::GlibcVersion>,
      min_required: Option<&crate::proto::GlibcVersion>,
  ) -> bool {
      match (worker, min_required) {
          (Some(w), Some(m)) => (w.major, w.minor) >= (m.major, m.minor),
          _ => false,
      }
  }

  fn glibc_at_most(
      worker: Option<&crate::proto::GlibcVersion>,
      max_allowed: Option<&crate::proto::GlibcVersion>,
  ) -> bool {
      match (worker, max_allowed) {
          (Some(w), Some(m)) => (w.major, w.minor) <= (m.major, m.minor),
          _ => false,
      }
  }
  ```
- Add helper on `ClusterHostSnapshot`:
  ```rust
  fn best_eligible_worker_speed(
      &self,
      req: &ExecuteRequest,
      exclude_worker_id: Option<&str>,
      require_cgu_sharding: bool,
  ) -> Option<f64>
  ```
  Checks eligibility identically to coordinator (`src/coordinator/state.rs:1330–1418`):
  - `w.max_concurrent_jobs > 0`
  - `exclude_worker_id.is_none_or(|ex| w.worker_id != ex)`
  - `!require_cgu_sharding || w.cpu_cores > 0`
  - `let needs_glibc = crate::action_key::request_needs_glibc(req);`
  - `let requires_host_abi = crate::action_key::request_requires_host_abi(req);`
  - `let requires_tree_bundles = crate::action_key::request_has_tree_bundles(req);`
  - `if requires_tree_bundles && !w.supports_tree_bundles { return false; }`
  - `if req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty() { return false; }`
  - `let effective_min_glibc = req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref());`
  - `if needs_glibc && !glibc_at_least(w.glibc_version.as_ref(), effective_min_glibc) { return false; }` (fail-closed, identical to `worker_matches_spec`).
  - `LinkMode`: `WorkerNativeLibc` requires `w.supports_native_linking && req.target_triple == req.host_triple && glibc_at_most(w.glibc_version.as_ref(), req.max_worker_glibc.as_ref())` (fail-closed); `ClientVirtualSysroot` requires `w.supports_tree_bundles`; invalid `LinkMode` → `false`.
  - Toolchain match in `w.toolchains`: `tc.commit_hash != "unknown"`, `tc.rustc_release == req.rustc_release`, `tc.commit_hash == req.rustc_commit_hash`, `!requires_host_abi || tc.host_triple == req.host_triple`, `parsed_link_mode != WorkerNativeLibc || tc.host_triple == req.target_triple`, `parsed_link_mode != ClientVirtualSysroot || tc.supports_sysroot_lld_linking`, `tc.llvm_version == req.llvm_version`, `tc.target_triples.iter().any(|t| t == &req.target_triple)`, `!require_cgu_sharding || tc.cgu_sharding_supported`.
  - Returns the maximum sanitized speed (`if w.speed_score.is_finite() && w.speed_score > 0.0 { w.speed_score } else { 1.0 }`) across all matching workers (`None` if no matching worker).
- Add helper on `DaemonState`:
  ```rust
  fn cached_best_eligible_worker_speed(
      &self,
      coordinator_url: &str,
      req: &ExecuteRequest,
      exclude_worker_id: Option<&str>,
      require_cgu_sharding: bool,
  ) -> f64
  ```
  Reads `self.cluster_host_snapshots` (using `self.cached_usable_cluster_snapshot(coordinator_url)`), calls `best_eligible_worker_speed`, and falls back to `1.0` when `None`.
- Update lookup & record sites in `src/client/daemon.rs`:
  1. `DaemonRequest::ExecuteRemote` (`:2174–2179`):
     ```rust
     let best_speed = state.cached_best_eligible_worker_speed(&coordinator_url, &exec_req, None, false);
     let estimated_duration_ms = crate_time_key
         .as_deref()
         .and_then(|k| state.crate_times.estimate_wall_ms(k, best_speed))
         .unwrap_or(0);
     ```
  2. `DaemonRequest::ExecuteShards` (`:2385–2389`):
     ```rust
     let best_speed = state.cached_best_eligible_worker_speed(
         &coordinator_url,
         &exec_req,
         exclude_worker_id.as_deref(),
         true,
     );
     let estimated_duration_ms = crate_time_key
         .as_deref()
         .and_then(|k| state.crate_times.estimate_wall_ms(k, best_speed))
         .unwrap_or(0);
     ```
  3. Remote completion (`:2305–2319`):
     Call `state.crate_times.record_normalized(key, remote_duration_ms, executed_speed_score);`.
  4. `DaemonRequest::RecordCrateTime { key, duration_ms }` (`:2507–2510`):
     Call `state.crate_times.record_normalized(&key, duration_ms, state.local_speed_score);`.

### Steps
1. Update `src/client/cache.rs` with `CRATE_TIME_STORE_VERSION`, `CRATE_TIME_MAX_UNIT_SAMPLE_MS`, `CrateTimeEntry { unit_ewma_ms, samples, last_updated_unix_secs }`, `PersistedCrateTimesV2`, `open`, `estimate_unit_ms`, `estimate_wall_ms`, `record_normalized`, and `flush_if_dirty`.
2. Update `ClusterHostSnapshot`, `DaemonState::cached_best_eligible_worker_speed`, and all 4 lookup/record sites in `src/client/daemon.rs`.
3. Update existing tests that read/write `crate_times.json` directly or call `CrateTimeStore` methods:
   - `src/client/cache.rs` (`crate_time_store_ewma_eviction_and_persistence` — including serializing `capped.json` at `:1187` as `PersistedCrateTimesV2 { version: CRATE_TIME_STORE_VERSION, entries: raw_map }` — plus new v2 unit tests).
   - `src/client/daemon.rs` (`daemon_sharded_completion_does_not_overwrite_crate_times` + `ClusterHostSnapshot` best-speed test): add `executed_speed_score: Arc<AtomicU64>` (using `f64::to_bits`/`from_bits`) on `MockCoordExec` (`:7222`), update both construction sites (`:7499` and `:7591`), and verify both non-zero `executed_speed_score` normalization and `0.0` fallback to `1.0` on sequential calls.
   - `tests/m4a2_sched_opt_e2e.rs`:
     - `:778–812`: parse/write `PersistedCrateTimesV2`; verify `persisted.version == CRATE_TIME_STORE_VERSION`, `samples == 1`, and `unit_ewma_ms` matches `(CRATE_TIME_MIN_SAMPLE_MS + 40)` normalized by local speed (`>= 10.0 && <= 1000.0`). Seed `short_crate` with `unit_ewma_ms: 120.0 * 100.0` and `heavy_crate` with `unit_ewma_ms: 2000.0 * 100.0` (matching `w-high-rtt`'s `speed_score: 100.0`) so `req_short.estimated_duration_ms == 120` and `req_heavy.estimated_duration_ms == 2000`.
     - `:1068–1083`: write `PersistedCrateTimesV2 { version: CRATE_TIME_STORE_VERSION, entries: seed }` with `unit_ewma_ms: 300.0` (`w_stall` has `speed_score: 0.0` → sanitized `1.0`, so `estimated_duration_ms == 300`).
   - `tests/m5a2_remote_rlib_sharding_e2e.rs`:
     - `:1531–1540` & `:1623–1635`: write/read `PersistedCrateTimesV2`, seeding `heavy_key` with `unit_ewma_ms: 100_000.0` (so `100_000 / worker_speed >= 5000ms >= 2000ms` on any machine up to `speed_score = 20.0`), and assert `entry.unit_ewma_ms == 100_000.0` and `entry.samples == 1` are preserved after sharded build.
   - `tests/m5b_client_assembler_e2e.rs`:
     - `:1057–1075` & `:1126–1138`: read/write `PersistedCrateTimesV2`, assert `cold_entry.unit_ewma_ms > 0.0`, seed `bin_key` with `unit_ewma_ms: 100_000.0`, and assert `entry_after.unit_ewma_ms == 100_000.0` and `entry_after.samples == 1`.

### Tests
- In `src/client/cache.rs`:
  - `crate_time_store_v2_unit_normalization_heavy_ceiling_and_v1_discard`:
    - Recording `105_000 ms` at `speed_score = 9.4` stores `987_000.0 unit-ms` (unclamped!) and `estimate_wall_ms(key, 9.4) == Some(105_000)` while `estimate_wall_ms(key, 5.94) == Some(166_162)`.
    - Recording at `speed_score = 0.0`, `-1.0`, `f64::NAN`, `f64::INFINITY` falls back cleanly to `1.0`.
    - `estimate_wall_ms` with `worker_speed_score <= 0.0` or non-finite falls back to `1.0`.
    - Opening a legacy v1 JSON file (`{"foo": {"ewma_ms": 500.0, "samples": 2, "last_updated_unix_secs": 100}}`) cleanly discards all v1 entries (`estimate_unit_ms("foo") == None`) and does not error.
    - Opening a wrong-version JSON file (`{"version": 99, "entries": {...}}`) cleanly discards entries.
    - Clamping ceiling enforces `CRATE_TIME_MAX_UNIT_SAMPLE_MS = 12_000_000`.
- In `src/client/daemon.rs`:
  - `cluster_host_snapshot_best_eligible_worker_speed_respects_abi_and_exclusions`:
    - With an `aarch64` worker (`speed = 9.4`) and an `x86_64` worker (`speed = 5.9`):
      - Pure-Rust `x86_64` request (`requires_host_abi = false`) picks `9.4`.
      - Proc-macro consumer (`deps/0/libpm.so` input so `request_needs_glibc = true` and `requires_host_abi = true`, `host_triple = x86_64`, with compatible `glibc_version` on the `x86_64` worker and `client_glibc` on the request) picks `5.9` (excludes `aarch64`), and returns `None` if `glibc_version` or `client_glibc` is missing (fail-closed).
      - `exclude_worker_id = Some("arm64")` picks `5.9`.
      - `require_cgu_sharding = true` skips workers with `cgu_sharding_supported = false`.
      - When no worker matches, returns `None` (`cached_best_eligible_worker_speed` returns `1.0`).
  - Updated `daemon_sharded_completion_does_not_overwrite_crate_times` verifies `executed_speed_score` normalization on unsharded completion and fallback to `1.0` when `executed_speed_score == 0.0`.

### Done When
- `cargo test --lib client::cache::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --test m4a2_sched_opt_e2e` passes.
- `cargo test --test m5a2_remote_rlib_sharding_e2e` passes.
- `cargo test --test m5b_client_assembler_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7b): upgrade CrateTimeStore to v2 unit-normalized timings with wall-ms conversion`

---

## Phase 7b.3 — Coordinator Speed- & RTT-Weighted Predicted-Completion Ranking

### Goal
Replace free-ratio-only remote worker selection in the coordinator with predicted-completion-time ranking incorporating worker `speed_score`, `rtt_ms`, and a gentle load factor across single-job assignment, wait-queue reservation/wakeups, and shard worker selection, while preserving strictly remote-first `TryLocalReason` semantics.

### Edit
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `tests/m3_cluster_e2e.rs`

### Contracts

In `src/coordinator/state.rs`:
```rust
const WORKER_RANK_DEFAULT_WALL_MS: f64 = 1000.0;
const WORKER_RANK_LOAD_PENALTY: f64 = 0.5;

fn effective_worker_speed(speed_score: f64) -> f64 {
    if speed_score.is_finite() && speed_score > 0.0 {
        speed_score
    } else {
        1.0
    }
}

fn effective_worker_rtt_ms(rtt_ms: f64) -> f64 {
    if rtt_ms.is_finite() && rtt_ms > 0.0 {
        rtt_ms
    } else {
        0.0
    }
}

/// Converts a request's wall-clock `estimated_duration_ms` (measured at the best eligible
/// worker's speed) into unit-speed work milliseconds across `candidates`.
/// When `estimated_duration_ms == 0` (unknown crate), uses `WORKER_RANK_DEFAULT_WALL_MS`.
fn request_unit_work_ms(estimated_duration_ms: u64, candidates: &[&WorkerSessionEntry]) -> f64 {
    let max_speed = candidates
        .iter()
        .map(|w| effective_worker_speed(w.last_speed_score))
        .reduce(f64::max)
        .unwrap_or(1.0);
    let wall_ms = if estimated_duration_ms > 0 {
        estimated_duration_ms as f64
    } else {
        WORKER_RANK_DEFAULT_WALL_MS
    };
    wall_ms * max_speed
}

/// Predicted completion time in milliseconds (lower is better).
fn predicted_worker_completion_ms(
    w: &WorkerSessionEntry,
    unit_work_ms: f64,
    active_jobs: usize,
    slot_cap: usize,
) -> f64 {
    let cap = slot_cap.max(1) as f64;
    let utilization = ((active_jobs as f64) / cap).clamp(0.0, 1.0);
    let load_factor = 1.0 + WORKER_RANK_LOAD_PENALTY * utilization;
    let speed = effective_worker_speed(w.last_speed_score);
    let rtt = effective_worker_rtt_ms(w.last_rtt_ms);
    rtt + (unit_work_ms / speed) * load_factor
}

/// Orders `a` before `b` when `a` is a better candidate (lower predicted completion time,
/// then higher free slots, then optional `cpu_cores` desc for shards, then `worker_id` asc).
fn cmp_single_job_worker(
    a: &WorkerSessionEntry,
    a_free: usize,
    b: &WorkerSessionEntry,
    b_free: usize,
    unit_work_ms: f64,
) -> std::cmp::Ordering {
    let a_cap = a.max_concurrent_jobs.max(1) as usize;
    let b_cap = b.max_concurrent_jobs.max(1) as usize;
    let a_active = a_cap.saturating_sub(a_free);
    let b_active = b_cap.saturating_sub(b_free);
    let pa = predicted_worker_completion_ms(a, unit_work_ms, a_active, a_cap);
    let pb = predicted_worker_completion_ms(b, unit_work_ms, b_active, b_cap);
    pa.total_cmp(&pb)
        .then_with(|| b_free.cmp(&a_free))
        .then_with(|| a.worker_id.cmp(&b.worker_id))
}

fn cmp_shard_worker(
    a: &WorkerSessionEntry,
    b: &WorkerSessionEntry,
    unit_work_ms: f64,
) -> std::cmp::Ordering {
    let a_cap = a.max_concurrent_jobs.min(a.cpu_cores).max(1) as usize;
    let b_cap = b.max_concurrent_jobs.min(b.cpu_cores).max(1) as usize;
    let a_free = a_cap.saturating_sub(a.active_jobs.len());
    let b_free = b_cap.saturating_sub(b.active_jobs.len());
    let pa = predicted_worker_completion_ms(a, unit_work_ms, a.active_jobs.len(), a_cap);
    let pb = predicted_worker_completion_ms(b, unit_work_ms, b.active_jobs.len(), b_cap);
    pa.total_cmp(&pb)
        .then_with(|| b_free.cmp(&a_free))
        .then_with(|| b.cpu_cores.cmp(&a.cpu_cores))
        .then_with(|| a.worker_id.cmp(&b.worker_id))
}
```

### Steps
1. In `src/coordinator/state.rs`:
   - Replace `worker_slot_rank`, `worker_shard_slot_rank`, and `sorted_free_workers` with the predicted-completion ranking helpers above plus a shared waiter-reservation helper:
     - Build `free_counts: HashMap<String, usize>` of all workers with `free = (w.max_concurrent_jobs as usize).saturating_sub(w.active_jobs.len()) > 0`.
     - For a given waiter `(k, waiter)` (`est_ms = k.rev_est_ms.0`), collect matching workers with `free_counts[id] > 0`, compute `unit_work_ms = request_unit_work_ms(est_ms, &matching)`, choose the minimum under `cmp_single_job_worker(a, free_counts[&a.worker_id], b, free_counts[&b.worker_id], unit_work_ms)`, and decrement `free_counts[chosen_id] -= 1`.
   - Use this helper in:
     1. `try_assign_job_for_waiter` (`lines 562–588`): reserve slots for higher-priority waiters in `inner.wait_queue`, retain only `free_candidates` with `free_counts[id] > 0`.
     2. `try_assign_job_for_waiter` (`lines 602–615`): compute `unit_work_ms = request_unit_work_ms(req.estimated_duration_ms, &free_candidates)` and select the minimum worker via `free_candidates.iter().copied().min_by(|a, b| cmp_single_job_worker(a, free_a, b, free_b, unit_work_ms))` (using remaining unreserved `free_counts[id]` when `wait_queue` was non-empty, or current `free = (w.max_concurrent_jobs as usize).saturating_sub(w.active_jobs.len())` when empty).
     3. `wake_eligible_waiters_locked` (`lines 1464–1496`): iterate `(k, waiter)` in `wait_queue.iter_mut()` using `free_counts` and the exact same `cmp_single_job_worker` ranking (preserving the `!any_matching_worker` wakeup branch).
     4. `try_assign_sharded_job` (`lines 768–775`) and `try_assign_client_shards` (`lines 872–879`): compute `unit_work_ms = request_unit_work_ms(req.estimated_duration_ms, &candidates)` and sort `candidates` ascending with `cmp_shard_worker(a, b, unit_work_ms)`.
   - Verify `TryLocalReason` in `src/coordinator/service.rs:2211–2231` is **untouched** (never emitted unless `AssignDecision::Busy` and `req.local_idle_slots > 0`).
2. Update the 4 existing tests that asserted legacy free-ratio-only remote ranking:
   - `src/coordinator/state.rs:1664–1675` (`coordinator_sharded_assignment_respects_queue_budget_and_cgu_cap`): `w0` (`10.0`) and `w3` (`9.0`) are now picked ahead of `w2` (`8.0`) and `w1` (`5.0`); update assertions (`shards[0] == "w0"`, `shards[1] == "w3"`) and cleanup `sid` lookup accordingly.
   - `src/coordinator/state.rs:1903–1957` (rename to `coordinator_slot_pool_ranks_by_speed_and_rtt_without_local_override`):
     - Verify `w-wan` (`4` slots, `speed=1.0`, `rtt=2500ms`) is still assigned (never rejected via `TryLocal`) when it's the only idle worker even with `local_idle_slots = 4, local_speed_score = 10.0`.
     - Add `w-b` (`2` slots, `speed=0.5`, `rtt=0.0ms`): verify `w-b` wins jobs 2 and 3 over `w-wan` because `w-wan`'s `2500ms` RTT makes its predicted completion (`2556.25ms` at `1/4` load for a `50ms` crate) far worse than `w-b`'s (`100ms` / `125ms`), and only overflows back to `w-wan` once `w-b` is full (`2/2`) — cleaning up all 4 jobs via `finish_job`.
   - `src/coordinator/service.rs:3668–3750` (rename to `coordinator_scheduler_prioritizes_faster_worker_and_spreads_load`):
     - `w-a` (`2` slots, `speed=0.5`) and `w-b` (`2` slots, `speed=4.0`): jobs 1 & 2 land on `w-b` (8× faster, predicted `1000ms` and `1250ms` vs `w-a` `8000ms`), job 3 overflows to `w-a` once `w-b` is full.
   - `tests/m3_cluster_e2e.rs:721–803` (rename to `e2e_slot_pool_scheduler_prioritizes_faster_worker`):
     - `w-a` (`2` slots, `speed=0.4`) and `w-b` (`2` slots, `speed=6.0`): jobs 1 & 2 land on `w-b`, job 3 lands on `w-a`.
3. Add new unit tests in `src/coordinator/state.rs`.

### Tests
- In `src/coordinator/state.rs`:
  - `coordinator_speed_rtt_ranking_prefers_fast_worker_for_heavy_and_low_rtt_for_tiny`:
    - `w-x86` (`speed=5.94, rtt=0.4ms, 10 slots`) vs `w-arm` (`speed=9.37, rtt=93.0ms, 10 slots`):
      - Tiny crate (`estimated_duration_ms = 50`): `w-x86` wins (`0.4 + 78.9 = 79.3ms < 93 + 50 = 143ms`).
      - Heavy crate (`estimated_duration_ms = 5000`): `w-arm` wins (`93 + 5000 = 5093ms < 0.4 + 7887 = 7887ms`).
  - `coordinator_speed_ranking_spreads_parallel_wave_across_similar_speed_workers`:
    - `w-a` (`speed=5.5, 2 slots, rtt=0`) and `w-b` (`speed=6.0, 2 slots, rtt=0` — faster worker named lexicographically *after* slower worker so legacy tie-break would fail):
      - Job 1 lands on `w-b` (`1000ms < 1091ms`).
      - Job 2 lands on `w-a` (`1091ms < 1250ms` for `w-b` at 50% load).
  - `coordinator_wait_queue_reservation_uses_speed_ranking_for_higher_priority_waiter`:
    - When `w-a-slow` (`speed=2.0, 1 slot`) and `w-z-fast` (`speed=10.0, 1 slot` — faster worker named lexicographically *after* slower worker) are both free and a higher-priority queued waiter is waiting for any matching worker, the waiter reserves `w-z-fast`, leaving `w-a-slow` (NOT `w-z-fast`) for a lower-priority incoming job!

### Done When
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --test m3_cluster_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7b): rank remote workers by speed/RTT predicted completion across single, wait-queue, and shard paths`

---

## Phase 7b.4 — End-to-End Tests for Milestone 7b

### Goal
Add end-to-end integration tests verifying speed-/RTT-weighted remote worker selection, absence of local-routing override when remote slots are free, end-to-end `ExecuteEvent.executed_speed_score` propagation, v2 `crate_times.json` unit normalization + wall-clock conversion, and legacy v1 discard.

### Edit
- `tests/m7b_speed_ranking_and_timings_e2e.rs`

### Steps
1. Create `tests/m7b_speed_ranking_and_timings_e2e.rs` using the standard in-process `TestCoordinator`, `MockWorkerHandle`, and `ClientTestEnv` harness conventions (with daemon shutdown in `Drop` and sanitized env vars).
2. Implement 4 focused E2E tests:
   - **Test 1 (`m7b_e2e_speed_and_rtt_worker_ranking_without_try_local`)**:
     - Start coordinator with two mock workers: `w-low-rtt` (`speed=5.94`, `rtt=0.4`, `4` slots) and `w-fast-wan` (`speed=9.37`, `rtt=93.0`, `4` slots).
     - Submit a heavy crate (`estimated_duration_ms = 5000`, `local_idle_slots = 4`, `local_speed_score = 10.0`) → assert it assigns to `w-fast-wan` (and NEVER emits `TryLocalReason`).
     - Submit a tiny crate (`estimated_duration_ms = 50`, `local_idle_slots = 4`, `local_speed_score = 10.0`) → assert it assigns to `w-low-rtt` (and NEVER emits `TryLocalReason`).
   - **Test 2 (`m7b_e2e_executed_speed_score_persists_unit_ewma_and_converts_wall_ms`)**:
     - Pass `MANY_RUSTS_HEDGE_DELAY_MS=0` and `MANY_RUSTS_COLOCATED_WORKER=0` on all commands/daemons so local speculative hedging never races the mock worker; use distinct daemon socket paths (`daemon1.sock` / `daemon2.sock`) and await daemon #1 process exit after `shutdown()` before reading `crate_times.json`.
     - Start coordinator + mock worker `w-fast` (`speed_score = 8.0`, `rtt_ms = 1.0`, real discovered toolchains) + client daemon #1.
     - Run `many-rusts wrap rustc` on a test crate; `w-fast` returns `duration_ms = 500` (with a valid pre-compiled `.rlib`).
     - Shut down daemon #1, await its exit, and inspect `crate_times.json`:
       - Assert it parses as `PersistedCrateTimesV2` with `version == CRATE_TIME_STORE_VERSION`, `samples == 1`, and `unit_ewma_ms` equals `500.0 * 8.0 = 4000.0`.
     - Re-start coordinator with a **slower** mock worker `w-slow` (`speed_score = 2.0`, `rtt_ms = 1.0`, same toolchains) and start daemon #2 on the same `MANY_RUSTS_DATA_DIR`.
     - Run `many-rusts wrap rustc` on the same crate name (modified source so it's a cache miss): assert the `ExecuteRequest` received by `w-slow` carries `estimated_duration_ms == 2000` (`4000.0 unit-ms / 2.0`)!
   - **Test 3 (`m7b_e2e_legacy_v1_crate_times_discarded_cleanly_on_daemon_start`)**:
     - Pre-write a legacy v1 JSON map `{"legacy_crate|lib|0|x86_64|0": {"ewma_ms": 5000.0, "samples": 3, "last_updated_unix_secs": 1700000000}}` to `<data_dir>/client/crate_times.json`.
     - Start daemon, record one new crate time via `DaemonClient::record_crate_time(key, CRATE_TIME_MIN_SAMPLE_MS + 40)` (`>= CRATE_TIME_MIN_SAMPLE_MS` so `flush_if_dirty()` writes the v2 file), shut down daemon, and await its exit.
     - Assert `crate_times.json` now parses as `PersistedCrateTimesV2` (`version == 2`), contains the new key, and does NOT contain the legacy v1 key.
   - **Test 4 (`m7b_e2e_heavy_crate_unit_timing_not_clamped_at_600k`)**:
     - Use the same `MANY_RUSTS_HEDGE_DELAY_MS=0`, `MANY_RUSTS_COLOCATED_WORKER=0`, distinct daemon sockets, and daemon-exit wait discipline as Test 2.
     - Start coordinator + mock worker `w-m4` (`speed_score = 9.4`) + daemon #1.
     - Complete a job with `duration_ms = 105_000` (simulating `cetra-server`).
     - Shut down daemon #1, await its exit, inspect `crate_times.json`: assert `unit_ewma_ms` is `987_000.0` (not clamped to `600_000.0`!).
     - Restart daemon #2 against a worker with `speed_score = 5.94`, run cache-miss build of the same crate, and assert `ExecuteRequest.estimated_duration_ms == 166_162` (`(987_000.0 / 5.94).round()`).

### Done When
- `cargo test --test m7b_speed_ranking_and_timings_e2e` passes.
- Full test suite `cargo test` passes (all unit + all E2E suites).
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7b): add end-to-end tests for speed/RTT worker ranking and v2 unit-normalized crate timings`
