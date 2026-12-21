# Plan: Milestone 6a — Coordinator DTLTO Leader-Sink Refactor (Behavior-Preserving)

## Summary

Milestone 6a performs the behavior-preserving coordinator refactor mandated by Decision D8 in [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md) before Milestone 6b (Hybrid Local Leader + Remote Cloud DTLTO) is built on top. It decouples `DtltoBatchState`, DTLTO output pin/cleanup lifetimes, tenant concurrency cap lookup in `pump_dtlto_scheduler`, and `ThinLtoJobResult` delivery from worker-only `in_flight_jobs` and `WorkerSessionEntry` behind three small, cohesive abstractions in `src/coordinator/state.rs`: `DtltoLeaderKind`, `DtltoLeaderSink`, and `DtltoLeaderOutputLease`. Zero behavioral, wire-protocol, or external API changes occur for existing worker-led LinuxNs and KVM DTLTO.

## Prerequisites

- Milestones 1–5 merged on `main`.

## Read First

- [DESIGN_DTLTO_SCALE_AND_SPEED.md](file:///home/sebastien/.gemini/antigravity/brain/42138922-a82d-4ac0-9c8f-a508b258668b/DESIGN_DTLTO_SCALE_AND_SPEED.md) — Section 3.7 ("Hybrid Local Leader + Remote Cloud DTLTO — Hard refactor boundary (`M6a` before `M6b`)"), Decision D8, and Section 6 Milestone 6a.
- [src/coordinator/state.rs](file:///home/sebastien/travaux/many-rusts/src/coordinator/state.rs):
  - `DtltoBatchState` (~L827–L853)
  - `InFlightJob` (~L1190–L1215) and its 5 construction sites (~L4037, L4262, L4412, L4578, L4829)
  - `finish_job` (~L5280–L5350) and `cancel_job_sync` (~L5365–L5400)
  - `submit_dtlto_batch` (~L5650–L6095)
  - `validate_dtlto_transient_upload_digest` (~L6097–L6140)
  - `begin_verify_dtlto_s3_inputs` (~L6168–L6216)
  - `finish_verify_dtlto_s3_inputs_and_start` (~L6218–L6295)
  - `cancel_dtlto_batch_if_verifying` (~L6297–L6337)
  - `mark_dtlto_batch_inputs_ready` (~L6608–L6688)
  - `cancel_dtlto_batch` (~L6690–L6728)
  - `complete_dtlto_backend_task` (~L6730–L7301)
  - `pump_dtlto_scheduler` (~L7303–L7590)
  - `drain_worker_orphans_locked` (~L11296–L11406)
  - `cleanup_in_flight_job_dtlto_locked` & `cancel_dtlto_batch_locked` (~L11410–L11536)

## What It Is, and What It Is Not

- **What works when done:**
  - `DtltoBatchState` holds `leader: DtltoLeaderKind`, `leader_sink: DtltoLeaderSink`, and `tenant_max_concurrent_jobs: Option<u32>` instead of raw `leader_worker_id` / `leader_session_id` / `leader_token_id` fields and ad-hoc `in_flight_jobs` lookups.
  - `InFlightJob` replaces its 7 flat DTLTO output-pin / telemetry fields with a single `dtlto_lease: DtltoLeaderOutputLease` field.
  - All leader-liveness checks, ownership checks, output-pin attachments, cleanup draining, and `ThinLtoJobResult` deliveries flow through 5 small internal helpers (`leader_is_active_locked`, `leader_lease_mut_locked`, `send_dtlto_result_to_leader_locked`, `DtltoLeaderKind::matches_worker_session`, and `DtltoLeaderOutputLease::drain_into_cleanup`), ready for M6b to add a `Client` variant without rewriting the DTLTO scheduler or completion paths.
  - All existing DTLTO unit and E2E tests pass unchanged.
- **What is out of scope:**
  - Client-authenticated DTLTO RPCs, client-leader variants (`DtltoLeaderKind::Client` / `DtltoLeaderSink::Client`), or local `rust-lld` driver changes (all belong to Milestone 6b).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D8** | Split M6 into behavior-preserving `M6a` refactor before `M6b` client-led DTLTO, honoring the hard refactor boundary in `src/coordinator/state.rs` (>28k LOC). |

## Versions

No new dependencies.

## Phase Dependency Graph

```text
Phase 1 (Coordinator DTLTO Leader-Sink & Output-Lease Refactor)
  [src/coordinator/state.rs]
```

*(Single cohesive behavior-preserving phase; ends right at the hard refactor boundary so the compiler and full existing test suite verify the refactored API before drafting M6b.)*

---

## Phase 1: Decouple Coordinator DTLTO Batch Lifecycle Behind `DtltoLeaderKind`, `DtltoLeaderSink`, and `DtltoLeaderOutputLease`

**Goal:** Refactor `src/coordinator/state.rs` so DTLTO batch ownership, output pin/telemetry lifetimes, tenant concurrency cap lookup, and result delivery flow through `DtltoLeaderKind`, `DtltoLeaderSink`, and `DtltoLeaderOutputLease` with zero behavioral change.

**Edit:**
- `src/coordinator/state.rs`

**Contracts:**

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DtltoLeaderKind {
    Worker {
        parent_job_id: String,
        worker_id: String,
        session_id: u64,
        token_id: Option<String>,
    },
}

impl DtltoLeaderKind {
    fn token_id(&self) -> Option<&str> {
        match self {
            Self::Worker { token_id, .. } => token_id.as_deref(),
        }
    }

    fn matches_worker_session(
        &self,
        worker_id: &str,
        session_id: u64,
        parent_job_id: &str,
    ) -> bool {
        match self {
            Self::Worker {
                parent_job_id: p,
                worker_id: w,
                session_id: s,
                ..
            } => w == worker_id && *s == session_id && p == parent_job_id,
        }
    }

    fn matches_parent_job(&self, job_id: &str) -> bool {
        match self {
            Self::Worker { parent_job_id, .. } => parent_job_id == job_id,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum DtltoLeaderSink {
    Worker {
        worker_id: String,
        session_id: u64,
    },
}

#[derive(Debug, Default)]
pub(crate) struct DtltoLeaderOutputLease {
    pub(crate) output_pins: Vec<PinGuard>,
    pub(crate) s3_pinned_digests: Vec<String>,
    pub(crate) leader_output_digests: Vec<String>,
    pub(crate) transient_s3_output_keys: Vec<String>,
    pub(crate) dtlto_jobs: u64,
    pub(crate) dtlto_hits: u64,
    pub(crate) dtlto_misses: u64,
}

impl DtltoLeaderOutputLease {
    fn attach_batch_hits(
        &mut self,
        total_jobs: u64,
        hit_count: u64,
        miss_count: u64,
        local_pins: Vec<PinGuard>,
        s3_pins: Vec<String>,
        authed_digests: Vec<String>,
    ) {
        self.output_pins.extend(local_pins);
        self.s3_pinned_digests.extend(s3_pins);
        self.leader_output_digests.extend(authed_digests);
        self.dtlto_jobs = self.dtlto_jobs.saturating_add(total_jobs);
        self.dtlto_hits = self.dtlto_hits.saturating_add(hit_count);
        self.dtlto_misses = self.dtlto_misses.saturating_add(miss_count);
    }

    fn attach_task_output(
        &mut self,
        local_pin: Option<PinGuard>,
        s3_pin: Option<String>,
        authed_digest: Option<String>,
        transient_s3_key: Option<String>,
    ) {
        if let Some(k) = transient_s3_key {
            self.transient_s3_output_keys.push(k);
        }
        if let Some(pin) = local_pin {
            self.output_pins.push(pin);
        }
        if let Some(d) = s3_pin {
            self.s3_pinned_digests.push(d);
        }
        if let Some(d) = authed_digest {
            self.leader_output_digests.push(d);
        }
    }

    fn drain_into_cleanup(
        &mut self,
        leader_token_id: Option<&str>,
        cleanup: &mut DtltoCleanupWork,
    ) {
        if !self.output_pins.is_empty() {
            cleanup.drop_output_pins.append(&mut self.output_pins);
        }
        if !self.s3_pinned_digests.is_empty() {
            cleanup.release_s3_pins.append(&mut self.s3_pinned_digests);
        }
        if !self.transient_s3_output_keys.is_empty() {
            cleanup
                .s3_delete_keys
                .append(&mut self.transient_s3_output_keys);
        }
        let digests = std::mem::take(&mut self.leader_output_digests);
        if let Some(tok) = leader_token_id
            && !digests.is_empty()
        {
            cleanup.remove_worker_auths.push((tok.to_string(), digests));
        }
    }
}
```

Internal helpers in `src/coordinator/state.rs`:
```rust
fn leader_is_active_locked(inner: &RegistryInner, leader: &DtltoLeaderKind) -> bool {
    match leader {
        DtltoLeaderKind::Worker {
            parent_job_id,
            worker_id,
            session_id,
            ..
        } => {
            inner
                .in_flight_jobs
                .get(parent_job_id)
                .is_some_and(|j| j.worker_id == *worker_id && j.session_id == *session_id)
                && inner
                    .workers
                    .get(worker_id)
                    .is_some_and(|w| w.session_id == *session_id)
        }
    }
}

fn leader_lease_mut_locked<'a>(
    inner: &'a mut RegistryInner,
    leader: &DtltoLeaderKind,
) -> Option<&'a mut DtltoLeaderOutputLease> {
    match leader {
        DtltoLeaderKind::Worker {
            parent_job_id,
            worker_id,
            session_id,
            ..
        } => inner
            .in_flight_jobs
            .get_mut(parent_job_id)
            .filter(|j| j.worker_id == *worker_id && j.session_id == *session_id)
            .map(|j| &mut j.dtlto_lease),
    }
}

fn send_dtlto_result_to_leader_locked(
    workers: &HashMap<String, WorkerSessionEntry>,
    sink: &DtltoLeaderSink,
    result: ThinLtoJobResult,
) {
    match sink {
        DtltoLeaderSink::Worker {
            worker_id,
            session_id,
        } => {
            if let Some(leader) = workers.get(worker_id)
                && leader.session_id == *session_id
            {
                let msg = CoordinatorToWorker {
                    msg: Some(coordinator_to_worker::Msg::ThinLtoJobResult(result)),
                };
                let _ = send_reliable_to_worker(leader, msg);
            }
        }
    }
}
```

**Steps:**
1. Add `DtltoLeaderKind`, `DtltoLeaderSink`, `DtltoLeaderOutputLease`, `leader_is_active_locked`, `leader_lease_mut_locked`, and `send_dtlto_result_to_leader_locked` to `src/coordinator/state.rs`.
2. Update `DtltoBatchState` (~L827):
   - Replace `parent_job_id`, `leader_worker_id`, `leader_session_id`, and `leader_token_id` with:
     - `leader: DtltoLeaderKind`,
     - `leader_sink: DtltoLeaderSink`,
     - `tenant_max_concurrent_jobs: Option<u32>`.
3. Update `InFlightJob` (~L1190):
   - Replace the 7 flat fields (`dtlto_output_pins`, `dtlto_s3_pinned_digests`, `dtlto_leader_output_digests`, `dtlto_transient_s3_output_keys`, `dtlto_jobs`, `dtlto_hits`, `dtlto_misses`) with `dtlto_lease: DtltoLeaderOutputLease`.
   - Update all 5 `InFlightJob` construction sites (~L4037, L4262, L4412, L4578, L4829) to initialize `dtlto_lease: DtltoLeaderOutputLease::default()`.
   - Update `finish_job` (~L5286) to read `(job.dtlto_lease.dtlto_jobs, job.dtlto_lease.dtlto_hits, job.dtlto_lease.dtlto_misses)`.
4. Refactor all DTLTO batch lifecycle methods in `src/coordinator/state.rs` to use the new abstractions with zero behavioral change:
   - `submit_dtlto_batch` (~L5660–L6075): capture `tenant_max_concurrent_jobs: job.tenant_max_concurrent_jobs` during initial validation; construct `leader = DtltoLeaderKind::Worker { ... }` and `leader_sink = DtltoLeaderSink::Worker { ... }`; in the post-lookup commit block, check `leader_is_active_locked(&inner, &leader)`, call `leader_lease_mut_locked(&mut inner, &leader)` -> `attach_batch_hits(...)`, and insert `DtltoBatchState` with `leader`, `leader_sink`, `tenant_max_concurrent_jobs`.
   - `validate_dtlto_transient_upload_digest` (~L6118–L6139): replace both `batch.leader_token_id` reads — at ~L6119 (`batch.leader.token_id() != worker_token_id`) and at ~L6138 (`batch.leader.token_id().unwrap_or_default().to_string()`).
   - Transition methods (`begin_verify_dtlto_s3_inputs` ~L6168, `finish_verify_dtlto_s3_inputs_and_start` ~L6218, `mark_dtlto_batch_inputs_ready` ~L6608): leave the `dtlto_batches.get(batch_id) == None` early-return branch unchanged; when `batch` exists, check ownership via `batch.leader.matches_worker_session(worker_id, session_id, parent_job_id)` and liveness via `leader_is_active_locked(&inner, &batch.leader)`.
   - Cancel methods (`cancel_dtlto_batch_if_verifying` ~L6297, `cancel_dtlto_batch` ~L6690): check ownership via `b.leader.matches_worker_session(worker_id, session_id, parent_job_id)` ONLY (do **not** add `leader_is_active_locked` here; preserve exact cancel semantics even if parent job/worker already ended).
   - `complete_dtlto_backend_task` (~L6767, L7149–L7290):
     - Read `b.leader.token_id().map(str::to_string)` at ~L6767.
     - Extract `let batch_leader: Option<(DtltoLeaderKind, DtltoLeaderSink)> = inner.dtlto_batches.get(&task.batch_id).map(|b| (b.leader.clone(), b.leader_sink.clone()));` at ~L7149, and compute `let parent_live = batch_leader.as_ref().is_some_and(|(leader, _)| leader_is_active_locked(&inner, leader));`.
     - On `effective_ok`: unwrap `(leader, leader_sink) = batch_leader.expect("checked above")`, attach outputs via `leader_lease_mut_locked(&mut inner, &leader)` -> `attach_task_output(...)`, and deliver `ThinLtoJobResult` via `send_dtlto_result_to_leader_locked(&inner.workers, &leader_sink, result)`.
     - On exhausted retries: unwrap `(_, leader_sink) = batch_leader.expect("checked above")` and deliver local-fallback `ThinLtoJobResult` via `send_dtlto_result_to_leader_locked(&inner.workers, &leader_sink, result)`.
   - `pump_dtlto_scheduler` (~L7326–L7360, L7424–L7443):
     - On zero compatible peers fast-fail: capture `batch.leader_sink.clone()` and deliver `ThinLtoJobResult` via `send_dtlto_result_to_leader_locked(&inner.workers, &leader_sink, result)`.
     - For `tenant_cap` at ~L7424: skip when `!leader_is_active_locked(&inner, &batch.leader)`, then read `batch.tenant_max_concurrent_jobs` directly.
   - `drain_worker_orphans_locked` (~L11375–L11400): when a peer worker disconnects after exhausting retries (`task.attempts >= DTLTO_MAX_PEER_ATTEMPTS`), extract `leader_sink = b.leader_sink.clone()` from `inner.dtlto_batches.get(&task.batch_id)` and deliver the `compile_locally: true` `"peer worker disconnected"` `ThinLtoJobResult` via `send_dtlto_result_to_leader_locked(&inner.workers, &leader_sink, result)`.
   - `cleanup_in_flight_job_dtlto_locked` (~L11470–L11508): filter batches via `b.leader.matches_parent_job(job_id)` and drain `job.dtlto_lease.drain_into_cleanup(job.leader_token_id.as_deref(), cleanup)`.
5. Verify zero remaining references to the removed `DtltoBatchState` (`parent_job_id`, `leader_worker_id`, `leader_session_id`, `leader_token_id`) or `InFlightJob` (`dtlto_output_pins`, `dtlto_s3_pinned_digests`, `dtlto_leader_output_digests`, `dtlto_transient_s3_output_keys`, `dtlto_jobs`, `dtlto_hits`, `dtlto_misses`) fields exist anywhere in `src/coordinator/state.rs`.

**Tests (in `src/coordinator/state.rs`):**
- Add focused unit test `dtlto_leader_output_lease_attaches_and_drains_pins_auths_and_s3_keys`: verifies `DtltoLeaderOutputLease::attach_batch_hits`, `attach_task_output`, and `drain_into_cleanup` preserve counts, pins, S3 pins, transient S3 delete keys, and worker auth revocations (and leave the lease completely empty after drain, including when `leader_token_id` is `None`).
- Verify ALL existing DTLTO coordinator unit tests and E2E suites pass unchanged (`dtlto`, `m2a2_dtlto_coordinator_and_peer_e2e`, `m2b_dtlto_link_leader_e2e`, `m2_dtlto_s3_data_plane_e2e`, `m3_dtlto_cloud_cache_and_telemetry_e2e`, `m4_transparent_thinlto_e2e`).

**Done when:**
- `RUSTFLAGS="-D warnings" cargo test --lib dtlto` passes.
- `RUSTFLAGS="-D warnings" cargo test --test m2a2_dtlto_coordinator_and_peer_e2e --test m2b_dtlto_link_leader_e2e --test m2_dtlto_s3_data_plane_e2e --test m3_dtlto_cloud_cache_and_telemetry_e2e --test m4_transparent_thinlto_e2e` passes.
- `RUSTFLAGS="-D warnings" cargo check --all-targets` passes with 0 warnings.

**Commit:** `refactor(coordinator): decouple DTLTO batch lifecycle behind leader sink and output lease`
