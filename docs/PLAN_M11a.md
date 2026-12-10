# Milestone 11a Plan: Cross-Glibc Proc-Macro Caching, Public C-Object Cache, Telemetry Priority Retention & Coordinator Demand Queue (`PrewarmService`)

## Summary

Milestone 11a implements the core coordinator, cache, and telemetry changes for Milestone 11: (1) cross-glibc `WorkerNativeLibc` proc-macro cache sharing (with an atomic monotonic lowest-`linked_glibc` overwrite guard so newer-glibc workers never poison older-glibc clients) plus `PUBLIC_NAMESPACE` support and eviction protection for C/C++ `c_action_cache` (`AuthRole::Prewarmer`); (2) priority-based 512-span retention in M10b build telemetry so 600+ crate workspaces keep errors, final binaries/tests, and slowest crates; and (3) the coordinator-side Option 2 demand-driven pre-warmer queue (`prewarm_queue.db` + miss hook across all 3 execution completion paths + `PrewarmService` gRPC + Prometheus gauges).

*(CLI subcommands `shardc prewarm generate-seed`, `seed`, `stats`, `daemon`, and the M11 E2E test suite live in `docs/PLAN_M11b.md` once M11a lands.)*

## Prerequisites

- Repository `/home/sebastien/travaux/many-rusts` clean on `main` (`>= 3273637`), with M9a–M10b merged.
- All Rust compilation and tests MUST execute on `big-server-vm` (`CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, `flock /tmp/mr-big-build.lock`, `touch` edited files after `rsync`), NEVER locally on `ragnarok`.

## Read First

- `src/action_key.rs` (`L31-201`, `L239-311`: `args_are_proc_macro`, `request_is_proc_macro`, `should_skip_action_cache`, `compute_action_key`, codegen flag parsing)
- `src/action_cache.rs` (`L15-38`, `L181-352`, `L386-470`: `C_ACTION_CACHE_TABLE`, `ActionCache`, `PUBLIC_NAMESPACE`, `get_in`, `put_in`, `get_c_object_in`, `put_c_object_in`)
- `src/coordinator/service.rs` (`L18-22`, `L580-670`, `L2545-2680`, `L2868-2879`, `L3606-3627`, `L3748-3766`, `L4387-4406`, `L4881`, `L5000`, `L5028-5225`, `L5815-5840`, `L6560-6680`, `L6852-6889`, `L16460-16500`)
- `tests/m9a1_multitenant_auth_e2e.rs` (`L1242-1288`: Prewarmer RBAC matrix)
- `src/coordinator/state.rs` (`L748-998`, `L3727-3796`: `CoordinatorMetricsSnapshot`, `CoordinatorState`, constructors, `metrics_snapshot`)
- `src/coordinator/metrics.rs` (`L40-179`: `render_prometheus_metrics`)
- `src/coordinator/crates_io.rs` (`L728-765`: `validate_crates_io_hint`)
- `src/telemetry.rs` (`L1-20`, `L252-270`), `src/client/daemon.rs` (`L42-53`, `L493-506`, `L1718-1742`, `L5544-5565`, `L6022`, `L22618-22713`), `src/coordinator/builds.rs` (`L210-235`, `L310-370`)
- `src/config.rs` (`L123`, `L625-835`), `proto/shardc.proto` (`L76-90`, `L204-268`, `L810-920`)

## What It Is, and What It Is Not

**What works when M11a is done:**
- A `WorkerNativeLibc` proc-macro compiled on a `glibc 2.35`/`2.39` prewarmer/worker hits `public` (and private) cache for any `glibc >= 2.35`/`2.39` client while still failing closed if `linked_glibc > max_worker_glibc`.
- A newer-glibc worker (`2.43`) or missing-glibc result completing a proc-macro never overwrites an existing valid lower-glibc (`2.35`/`2.39`) Action Cache entry under the same `(namespace, action_key)`; a lower-glibc build strictly replaces a higher-glibc entry atomically (zero TOCTOU, zero lock nesting).
- `AuthRole::Prewarmer` can read/write `c_action_cache` in `PUBLIC_NAMESPACE` (with `protect_public_on_evict = true`), and `AuthRole::Tenant` falls back to `PUBLIC_NAMESPACE` on `GetCObjectResult` misses or stale private rows.
- `builds.db` and `daemon.rs` retain the most informative 512 spans on 600+ crate builds (all `CrateOutcomeCompileError` spans, then `CrateKindBin`/`CrateKindTest` spans, then slowest spans by `duration_ms`), while indexing crate names from up to 4,096 incoming spans.
- Coordinator records heavy **verified** `crates.io` (`cas_visibility.is_public` in multi-tenant mode) library/proc-macro public-cache misses from tenant builds (across normal, CGU-sharded, and bitcode-sharded completion paths) into `prewarm_queue.db` (metadata only, never tenant code/outputs) and exposes `PrewarmService` (`LeasePrewarmSpecs`, `ReportPrewarmResult`, `GetPrewarmStats`) strictly to `Prewarmer`, `Admin`, and `Legacy` roles.

**What is out of scope (deferred to M11b):**
- `shardc prewarm generate-seed`, `shardc prewarm seed`, `shardc prewarm stats`, `shardc prewarm daemon`, and `tests/m11_prewarm_and_cross_glibc_e2e.rs` (all in `docs/PLAN_M11b.md`).
- Automatic R2/S3 snapshot upload/download orchestration and `shardc-portal` / `website/` changes.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | **Zero untrusted tenant promotion:** Tenant build outputs NEVER enter `PUBLIC_NAMESPACE`. Demand-driven pre-warming records only sanitized specs whose primary `"src"` `TreeBundle` is confirmed public (`cas_visibility.is_public` in multi-tenant mode) and whose `CratesIoHint` passes `validate_crates_io_hint`. |
| D2 | **Cross-glibc proc-macro safety:** Drop `max_worker_glibc` from `compute_action_key` for `WorkerNativeLibc` proc-macros (with distinct domain tag `"proc-macro-cross-glibc"`), keep strict fail-closed `linked_glibc <= max_worker_glibc` checks in Coordinator and Client, and enforce an atomic monotonic lowest-`linked_glibc` overwrite guard on AC writes. |
| D3 | **Public C-object cache:** Allow `AuthRole::Prewarmer` on `GetCObjectResult` / `PutCObjectResult` (writing to `PUBLIC_NAMESPACE`), enable `C_ACTION_CACHE_TABLE.protect_public_on_evict = true`, and add per-namespace `PUBLIC_NAMESPACE` fallback on `GetCObjectResult` misses/stale private rows for `Tenant` in multi-tenant mode. |
| D4 | **Priority telemetry span retention:** Share a single deterministic priority selector in `src/telemetry.rs` used by both `daemon.rs` and `builds.rs`: preserve input order when `len <= max_spans`; when `len > max_spans`, keep (1) `CrateOutcomeCompileError`, (2) `CrateKindBin`/`CrateKindTest`, (3) slowest `duration_ms`, then re-sort by `(start_ms, original_index)` ascending. |
| D5 | **Zero new Cargo dependencies:** Use existing crates only. |

## Versions

No new Cargo dependencies are added in M11a.

## Dependency Graph

```text
Phase 11.1 (Cross-glibc proc-macro + public c_action_cache + 512-span retention)
    │
    ▼
Phase 11.2 (Coordinator prewarm_queue.db + miss hook + PrewarmService gRPC)
```

*(Phases 11.1 and 11.2 both edit `src/coordinator/service.rs`, so they run sequentially in `.claude/worktrees/m11a`.)*

---

## Phase 11.1: Cross-Glibc Proc-Macro Caching, Public C-Object Cache & 512-Span Priority Retention

**Goal:** Enable cross-glibc `WorkerNativeLibc` proc-macro cache reuse with an atomic monotonic lowest-`linked_glibc` overwrite guard, add `PUBLIC_NAMESPACE` support + eviction protection to `c_action_cache`, and replace front-truncation of 512 build telemetry spans with priority retention.

**Edit:**
- `src/action_key.rs`
- `src/action_cache.rs`
- `src/coordinator/service.rs`
- `src/telemetry.rs`
- `src/client/daemon.rs`
- `src/coordinator/builds.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`

**Contracts:**

```rust
// src/action_cache.rs
impl ActionCache {
    /// Atomically writes `(namespace, action_key) -> result` unless an existing row in
    /// `(namespace, action_key)` decodes with `existing.linked_glibc = Some(old_g)` such that:
    ///   - `result.linked_glibc` is `None` (never clobber a valid glibc-tagged entry with `None`), OR
    ///   - `result.linked_glibc = Some(new_g)` AND `(old_g.major, old_g.minor) < (new_g.major, new_g.minor)`,
    /// AND `existing_is_valid(&existing)` returns `true`.
    /// Uses optimistic compare-and-swap on the raw `result_proto` bytes (up to 4 retries) so
    /// `existing_is_valid` is never invoked while holding `self.inner` (zero lock nesting, zero TOCTOU).
    /// Returns `Ok(true)` if `result` was written, `Ok(false)` if an existing entry was preserved.
    pub fn put_in_preserving_lower_glibc<F>(
        &self,
        namespace: &str,
        action_key: &str,
        result: &ActionResult,
        mut existing_is_valid: F,
    ) -> anyhow::Result<bool>
    where
        F: FnMut(&ActionResult) -> bool;
}

// src/telemetry.rs
/// Priority-selects up to `max_spans` indices from `items`:
/// - Returns `Vec::new()` if `max_spans == 0` or `items.is_empty()`.
/// - If `items.len() <= max_spans`, returns `(0..items.len()).collect()` preserving input order
///   (zero churn for small builds and existing unit tests such as `daemon.rs:22618-22713`).
/// - If `items.len() > max_spans`, selects `max_spans` indices using the priority tiers below,
///   then returns the selected original indices sorted by `(start_ms(item), original_index)` ascending.
/// Priority tiers when `items.len() > max_spans`:
///   1. `is_error == true` (ordered by `(start_ms asc, original_index asc)` — earliest errors first)
///   2. `is_primary_target == true` (`CrateKindProto::CrateKindBin | CrateKindProto::CrateKindTest`,
///      ordered by `(duration_ms desc, start_ms desc, original_index asc)`)
///   3. Remaining spans ordered by `(duration_ms desc, start_ms desc, original_index asc)`
pub fn select_priority_span_indices<T>(
    items: &[T],
    max_spans: usize,
    is_error: impl Fn(&T) -> bool,
    is_primary_target: impl Fn(&T) -> bool,
    duration_ms: impl Fn(&T) -> u64,
    start_ms: impl Fn(&T) -> u64,
) -> Vec<usize>;
```

**Steps:**
1. **`src/action_key.rs` (`compute_action_key`, lines 184–198):**
   - When `req.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32`:
     - If `request_is_proc_macro(req)`: write `write_str(&mut h, "proc-macro-cross-glibc");` and do **NOT** hash `req.max_worker_glibc`.
     - If `!request_is_proc_macro(req)`: keep the existing `match &req.max_worker_glibc { Some(g) => ..., None => ... }` block unchanged.
   - Note: `should_skip_action_cache(req)` continues to return `true` when `link_mode == WorkerNativeLibc` and `max_worker_glibc.is_none()` (unchanged).
   - Update existing test `action_key_unchanged_for_link_mode_none_and_keys_worker_native_libc_max_glibc` if needed, and add `proc_macro_worker_native_libc_key_is_cross_glibc_and_non_pm_still_keys_glibc`.
2. **`src/action_cache.rs` (`C_ACTION_CACHE_TABLE` & `put_in_preserving_lower_glibc`):**
   - Flip `C_ACTION_CACHE_TABLE.protect_public_on_evict` (`L31`) from `false` to `true` so private tenant C-object churn never evicts pre-warmed `PUBLIC_NAMESPACE` C objects.
   - Extract `fn put_raw_locked(&self, inner: &mut ActionCacheInner, spec: CacheTableSpec, namespace: &str, key: &str, result_proto: &[u8]) -> anyhow::Result<()>` from `put_raw` (`L213-352`) so `put_raw` delegates to it under `self.inner.lock()`.
   - Implement `put_in_preserving_lower_glibc` using an optimistic CAS loop (max 4 attempts):
     1. Acquire `self.inner`, read raw `Option<Vec<u8>>` from `ACTION_CACHE_TABLE` via `SELECT result_proto FROM action_cache WHERE namespace = ?1 AND action_key = ?2` (do **NOT** bump `last_accessed_ns`).
     2. If `None`: write via `put_raw_locked` while still holding `self.inner` and return `Ok(true)`.
     3. If `Some(existing_bytes)`: inspect `ActionResult::decode(existing_bytes.as_slice())` before releasing lock. Decide whether `existing` would beat `result`:
        - `existing_beats = decoded.ok().and_then(|e| e.linked_glibc.clone().map(|old_g| (e, old_g))).filter(|(_, old_g)| match &result.linked_glibc { None => true, Some(new_g) => (old_g.major, old_g.minor) < (new_g.major, new_g.minor) })`.
        - If `existing_beats` is `None`: write via `put_raw_locked` while still holding `self.inner` and return `Ok(true)`.
        - If `Some((existing_result, _))`: **drop `self.inner`**, call `let valid = existing_is_valid(&existing_result);`. If `valid`, return `Ok(false)` immediately.
        - If `!valid` (stale/evicted CAS outputs): re-acquire `self.inner`, re-read `current_bytes` for `(namespace, action_key)`. If `current_bytes.as_deref() == Some(existing_bytes.as_slice())` or `current_bytes.is_none()`, write via `put_raw_locked` and return `Ok(true)`. Otherwise another writer raced and updated the row — loop to re-check the new row (after 4 retries, return `Ok(false)` conservatively).
3. **`src/coordinator/service.rs` (monotonic proc-macro AC write + public `c_action_cache` + RBAC test):**
   - Add `request_is_proc_macro` to `use crate::action_key::{...};` at `L18-22`.
   - Add helper `fn existing_action_outputs_present_in_cas(state: &CoordinatorState, namespace: &str, existing: &ActionResult) -> bool`:
     - Returns `false` if `existing.exit_code != 0`.
     - For every `o` in `&existing.outputs`: returns `false` if `CasStore::validate_digest(&o.digest).is_err()`, or `!is_digest_visible_to(state, namespace, &o.digest)`, or `state.cas.pin_with_size(&CasBlobKey::new(o.digest.clone(), false), CAS_PIN_GRACE)` does not return `Ok((_guard, actual_size))` with `actual_size == o.size_bytes`.
     - Returns `true` otherwise.
   - At `Execute` completion (`L5825-5833`):
     - When `should_write_ac`:
       - If `req.link_mode == LinkMode::WorkerNativeLibc as i32 && request_is_proc_macro(&req)`:
         - Skip writing to Action Cache completely if `result.linked_glibc.is_none()` (log warning and continue).
         - Otherwise call `state.action_cache.put_in_preserving_lower_glibc(&caller_namespace, &action_key, &result, |existing| existing_action_outputs_present_in_cas(&state, &caller_namespace, existing))`.
       - Else keep `state.action_cache.put_in(&caller_namespace, &action_key, &result)`.
   - Refactor `get_c_object_result` (`L2545-2667`):
     - Update `require_roles` to `&[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer]`.
     - Extract per-namespace helper `async fn try_lookup_c_object_in(state: &CoordinatorState, hit_ns: &str, caller_ns: &str, session_id: &str, max_pin_bytes: Option<u64>, cache_key: &str) -> Result<Option<(CObjectResult, Option<InlineBlob>)>, Status>`:
       - Mirrors `try_lookup_single_key_in`: fetches `state.action_cache.get_c_object_in(hit_ns, cache_key)`, validates `object_file`, `exit_code == 0`, stdio bounds, `!obj.is_executable`, `is_safe_filename`, `CasStore::validate_digest`, `obj.size_bytes <= max_cached_c_object_bytes`, `is_digest_visible_to(state, hit_ns, &obj.digest)`, and `state.cas.pin_with_size(...)` with `actual_size == obj.size_bytes`.
       - On corrupt/invisible/missing-CAS row, deletes `(hit_ns, cache_key)` from `action_cache` and returns `Ok(None)` (so the caller can still fall back to `PUBLIC_NAMESPACE`).
       - On valid hit: pins digest in session under `caller_ns` (if `!session_id.is_empty()`), loads `inline_object` if `<= MAX_INLINE_OUTPUT_FILE_BYTES`, drops `pin_guard`, returns `Ok(Some((result, inline_object)))`.
     - In `get_c_object_result`:
       - First call `try_lookup_c_object_in(&self.state, ns, ns, &req.session_id, max_pin_bytes, &req.cache_key).await?`.
       - If `None` and `self.state.is_multi_tenant() && ns != PUBLIC_NAMESPACE`, fall back to `try_lookup_c_object_in(&self.state, PUBLIC_NAMESPACE, ns, &req.session_id, max_pin_bytes, &req.cache_key).await?`.
       - On hit from either tier: `self.state.usage.record_c_ac_hit(ns)` and return `hit: true`. On miss from both: return `miss()`.
   - In `put_c_object_result` (`L2674-2678`):
     - Update `require_roles` to `&[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer]`. (`principal_namespace(&principal)` already resolves `Prewarmer` to `PUBLIC_NAMESPACE`.)
   - Update unit RBAC matrix in `src/coordinator/service.rs:16467-16486`: change `if matches!(role, AuthRole::Tenant)` to `if matches!(role, AuthRole::Tenant | AuthRole::Prewarmer)` for both `GetCObjectResult` and `PutCObjectResult`.
4. **`tests/m9a1_multitenant_auth_e2e.rs:1242-1287`:**
   - Update comment at `L1242` and assertions at `L1256-1279`: `Prewarmer` is now **allowed** on `GetCObjectResult` (returns `Ok` with `hit == false` for `empty_digest`) and `PutCObjectResult` (returns `InvalidArgument` rather than `PermissionDenied` when `result: None`), while still asserting `Code::PermissionDenied` on `ExecuteShards`, `WorkerSession`, and `AdminService::ListTokens`.
5. **`src/telemetry.rs`, `src/client/daemon.rs`, `src/coordinator/builds.rs` (512-span priority retention):**
   - Implement `select_priority_span_indices` in `src/telemetry.rs` per the exact contract above.
   - Update `retain_bounded_spans` in `src/client/daemon.rs:1718-1742` (importing `CrateKindProto` at `L42-53` or qualifying `crate::proto::CrateKindProto`) to call `crate::telemetry::select_priority_span_indices` with:
     - `is_error`: `|s| s.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32`
     - `is_primary_target`: `|s| matches!(s.kind, k if k == CrateKindProto::CrateKindBin as i32 || k == CrateKindProto::CrateKindTest as i32)`
     - `duration_ms`: `|s| s.duration_ms`
     - `start_ms`: `|s| s.start_unix_ms`
   - Update `BuildStore::record_build` in `src/coordinator/builds.rs:334-362`:
     - Bound incoming spans slice to `let bounded_in = &req.spans[..req.spans.len().min(4096)];`.
     - Populate `crate_names` `BTreeSet` from all spans in `bounded_in`.
     - Select indices via `crate::telemetry::select_priority_span_indices(bounded_in, MAX_BUILD_SPANS, |s| normalize_crate_outcome(s.outcome) == CrateOutcomeProto::CrateOutcomeCompileError as i32, |s| matches!(normalize_crate_kind(s.kind), k if k == CrateKindProto::CrateKindBin as i32 || k == CrateKindProto::CrateKindTest as i32), |s| s.duration_ms.min(MAX_BUILD_WALL_MS), |s| s.start_ms.min(MAX_BUILD_WALL_MS))` and build `stored_spans` from those selected indices.

**Tests:**
- `action_key::tests::proc_macro_worker_native_libc_key_is_cross_glibc_and_non_pm_still_keys_glibc`
- `action_cache::tests::put_in_preserving_lower_glibc_keeps_valid_older_and_replaces_newer_or_stale`
- `action_cache::tests::c_action_cache_eviction_protects_public_entries`
- `coordinator::service::tests::proc_macro_cross_glibc_public_hit_and_fail_closed_newer_glibc`
- `coordinator::service::tests::c_action_cache_prewarmer_write_and_tenant_public_fallback_including_stale_private`
- `telemetry::tests::select_priority_span_indices_keeps_errors_bins_and_slowest_sorted_by_start`
- `coordinator::builds::tests::record_build_retains_final_bin_and_slowest_spans_beyond_512`

**Done when:**
- On `big-server-vm`: `cargo test --lib` + `cargo test --test m9a1_multitenant_auth_e2e --test m10b_build_telemetry_e2e` + `cargo clippy --all-targets -- -D warnings`.

**Commit:** `feat(m11a): cross-glibc proc-macro caching, public c_action_cache, and priority span retention`

---

## Phase 11.2: Coordinator Demand-Driven Pre-Warm Queue & `PrewarmService` gRPC

**Goal:** Record heavy verified `crates.io` library/proc-macro public-cache misses from tenant builds (across normal, CGU-sharded, and bitcode-sharded completion paths) into `prewarm_queue.db` and mount `PrewarmService` (`LeasePrewarmSpecs`, `ReportPrewarmResult`, `GetPrewarmStats`) restricted to `Prewarmer`, `Admin`, and `Legacy` roles.

**Edit:**
- `proto/shardc.proto`
- `src/config.rs`
- `src/coordinator/prewarm.rs` (new)
- `src/coordinator/mod.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/coordinator/metrics.rs`

**Contracts:**

```protobuf
// proto/shardc.proto (appended after BuildTelemetryService)
message PrewarmSpecProto {
  string spec_hash = 1;           // BLAKE3 hex key over canonical spec fields
  string crate_name = 2;          // crates.io package name
  string crate_version = 3;       // exact SemVer version
  string rustc_release = 4;       // e.g. "1.100.0"
  string target_triple = 5;       // e.g. "x86_64-unknown-linux-gnu"
  string profile_preset = 6;      // "dev" | "release-unwind" | "release-abort"
  repeated string features = 7;   // sorted enabled cargo features (<= 32)
  uint64 demand_count = 8;        // how many tenant misses requested this spec
  uint64 max_compile_ms = 9;      // highest observed orig_compile_ms
  uint32 attempts = 10;           // prior prewarm attempts
}

message LeasePrewarmSpecsRequest {
  uint32 limit = 1;               // 0 -> default 8, then clamped to 1..=32
  uint64 lease_secs = 2;          // 0 -> default 600, then clamped to 60..=3600
  string worker_id = 3;           // non-empty prewarmer daemon identifier (<= 128 bytes)
  repeated string rustc_releases = 4; // optional filter (empty = any, max 32)
  repeated string target_triples = 5; // optional filter (empty = any, max 32)
}

message LeasePrewarmSpecsResponse {
  repeated PrewarmSpecProto specs = 1;
}

enum PrewarmReportOutcomeProto {
  PREWARM_OUTCOME_UNSPECIFIED = 0;
  PREWARM_OUTCOME_COMPLETED = 1;
  PREWARM_OUTCOME_RETRYABLE_ERROR = 2;
  PREWARM_OUTCOME_PERMANENT_ERROR = 3;
}

message ReportPrewarmResultRequest {
  string spec_hash = 1;
  string worker_id = 2;
  PrewarmReportOutcomeProto outcome = 3;
  string error_message = 4;       // scrubbed & UTF-8 truncated to <= 512 bytes
  uint64 compile_ms = 5;
}

message ReportPrewarmResultResponse {
  bool accepted = 1;
}

message GetPrewarmStatsRequest {}

message GetPrewarmStatsResponse {
  uint64 pending_count = 1;
  uint64 leased_count = 2;
  uint64 completed_count = 3;
  uint64 failed_count = 4;
  uint64 total_demand_events = 5;
}

service PrewarmService {
  rpc LeasePrewarmSpecs(LeasePrewarmSpecsRequest) returns (LeasePrewarmSpecsResponse);
  rpc ReportPrewarmResult(ReportPrewarmResultRequest) returns (ReportPrewarmResultResponse);
  rpc GetPrewarmStats(GetPrewarmStatsRequest) returns (GetPrewarmStatsResponse);
}
```

```sql
-- prewarm_queue.db schema (SQLite WAL mode, 0o600 permissions)
CREATE TABLE IF NOT EXISTS prewarm_queue (
    spec_hash TEXT PRIMARY KEY,
    crate_name TEXT NOT NULL,
    crate_version TEXT NOT NULL,
    rustc_release TEXT NOT NULL,
    target_triple TEXT NOT NULL,
    profile_preset TEXT NOT NULL,
    features_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'leased' | 'completed' | 'failed'
    demand_count INTEGER NOT NULL DEFAULT 1,
    max_compile_ms INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    leased_by TEXT,
    lease_expires_at INTEGER,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prewarm_queue_sched
    ON prewarm_queue(status, next_retry_at, demand_count DESC, max_compile_ms DESC);
```

```rust
// src/coordinator/prewarm.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmSpec {
    pub crate_name: String,
    pub crate_version: String,
    pub rustc_release: String,
    pub target_triple: String,
    pub profile_preset: String, // "dev" | "release-unwind" | "release-abort"
    pub features: Vec<String>,  // sorted, deduplicated, len <= 32
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrewarmQueueCounts {
    pub pending: u64,
    pub leased: u64,
    pub completed: u64,
    pub failed: u64,
    pub total_demand_events: u64,
}

pub fn compute_spec_hash(spec: &PrewarmSpec) -> String;
pub fn extract_prewarm_spec_from_request(
    req: &ExecuteRequest,
    cas_visibility: Option<&CasVisibilityStore>,
) -> Option<PrewarmSpec>;

impl PrewarmQueueStore {
    pub fn open(path: &Path, max_entries: usize, max_attempts: u32) -> anyhow::Result<Arc<Self>>;
    pub fn in_memory(max_entries: usize, max_attempts: u32) -> Arc<Self>;
    pub fn record_miss(&self, spec: &PrewarmSpec, compile_ms: u64) -> anyhow::Result<()>;
    pub fn lease_specs(
        &self,
        limit: u32,
        lease_secs: u64,
        worker_id: &str,
        rustc_releases: &[String],
        target_triples: &[String],
    ) -> anyhow::Result<Vec<PrewarmSpecProto>>;
    pub fn report_result(
        &self,
        spec_hash: &str,
        worker_id: &str,
        outcome: PrewarmReportOutcomeProto,
        error_msg: &str,
        compile_ms: u64,
    ) -> anyhow::Result<bool>;
    pub fn stats(&self) -> anyhow::Result<GetPrewarmStatsResponse>;
    pub fn snapshot_counts(&self) -> PrewarmQueueCounts;
}
```

```rust
// src/config.rs (added to CoordinatorConfig; struct already has #[serde(default)] at L123)
pub prewarm_queue_enabled: bool,          // default: true
pub prewarm_min_compile_ms: u64,          // default: 500
pub prewarm_max_queue_entries: usize,     // default: 50_000
pub prewarm_max_attempts: u32,            // default: 3

impl Config {
    pub fn coordinator_prewarm_queue_db_path(&self) -> PathBuf {
        self.resolved_data_dir()
            .join("coordinator")
            .join("prewarm_queue.db")
    }
}
```

**Steps:**
1. Append `PrewarmService` and its 6 messages + 1 enum to `proto/shardc.proto`.
2. **`src/config.rs`:**
   - Add the 4 `CoordinatorConfig` fields with defaults (`true`, `500`, `50_000`, `3`) to `CoordinatorConfig` and its `Default` impl.
   - Add env var overrides in `Config::load_with_env` using `parse_env_bool` / `parse_env_int`:
     - `SHARDC_COORDINATOR_PREWARM_QUEUE_ENABLED`
     - `SHARDC_COORDINATOR_PREWARM_MIN_COMPILE_MS`
     - `SHARDC_COORDINATOR_PREWARM_MAX_QUEUE_ENTRIES`
     - `SHARDC_COORDINATOR_PREWARM_MAX_ATTEMPTS`
   - Add bounds checks in `Config::load_with_env` (`L776`): `prewarm_max_queue_entries >= 1` and `prewarm_max_attempts >= 1`.
   - Add `Config::coordinator_prewarm_queue_db_path(&self) -> PathBuf`.
3. **Create `src/coordinator/prewarm.rs` (export `pub mod prewarm;` in `src/coordinator/mod.rs`):**
   - `compute_spec_hash(spec)`: BLAKE3 hash with domain `"shardc-prewarm-spec-v1"` and length-prefixed framing (`u64` LE byte len + bytes) over `crate_name`, `crate_version`, `rustc_release`, `target_triple`, `profile_preset`, `features.len() as u64`, then each feature.
   - `is_stable_rustc_release(s: &str) -> bool`: exactly 3 `.`-separated non-empty ASCII decimal segments (`X.Y.Z`, each parsable as `u32`, total len `<= 32`).
   - `extract_prewarm_spec_from_request(req, cas_visibility) -> Option<PrewarmSpec>`:
     - Rejects if `!is_stable_rustc_release(&req.rustc_release)` or `req.target_triple` not in `["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]` or `req.crates_io_hints.is_empty()`.
     - Scans `req.normalized_args` stopping at `"--"`:
       - Rejects `--test`, `-Z`, or any arg starting with `"-Z"`.
       - Collects `--crate-name <name>` / `--crate-name=<name>`: rejects `"build_script_build"`.
       - Collects all `--crate-type <t>` / `--crate-type=<t>` (splitting comma-separated lists): requires **at least 1** crate type AND every crate type in `["lib", "rlib", "proc-macro"]`.
       - Parses `-O`, `-C <k>=<v>`, `-C<k>=<v>`, `--codegen <k>=<v>`, `--codegen=<k>=<v>` normalizing `_` to `-` in `<k>`: tracks `opt_level`, `panic`, `codegen_units`, `lto`, and `embed_bitcode`.
       - Extracts enabled features ONLY from `--cfg` + `feature="<name>"` or `--cfg=feature="<name>"` (never `--check-cfg`). Validates each feature matches `^[A-Za-z0-9_.-]{1,64}$`, sorts + dedups; returns `None` if `> 32` or invalid.
       - Finds the positional `.rs` root source argument (not starting with `"-"` and not a flag value, ending with `".rs"`): strips leading `"/__shardc__/"` and verifies remainder starts with `"src/"`.
     - Looks up `InputFile` (`proto/shardc.proto:254`) in `req.input_manifest` with `kind == InputKind::TreeBundle as i32 && canonical_path == "src"`. Fails closed `None` if absent.
     - Security verification (D1): finds matching `CratesIoHint` where `hint.bundle_digest == src_entry.digest`; validates via `crate::coordinator::crates_io::validate_crates_io_hint(hint).ok()?`; if `let Some(vis) = cas_visibility`, requires `vis.is_public(&src_entry.digest)`; validates `hint.crate_name` (`^[A-Za-z0-9_-]{1,64}$`) and `hint.crate_version` (`^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`, len `<= 64`).
     - Classifies `profile_preset`:
       - `"dev"`: `opt_level` in `None | Some("0")`, `panic` in `None | Some("unwind")`, `lto` in `None | Some("off" | "false" | "no" | "n")`, `codegen_units` in `None | Some("16") | Some("256")`.
       - `"release-unwind"`: `opt_level == Some("3")`, `panic` in `None | Some("unwind")`, `lto` in `None | Some("off" | "false" | "no" | "n")`, `codegen_units` in `None | Some("16")`.
       - `"release-abort"`: `opt_level == Some("3")`, `panic == Some("abort")`, `codegen_units == Some("1")`, `lto` in `None | Some("fat" | "yes" | "true" | "y")`, and `!matches!(embed_bitcode.as_deref(), Some("off" | "false" | "no" | "n"))`.
       - Any other combination returns `None`.
   - `PrewarmQueueStore`:
     - `open(path, max_entries, max_attempts)`: creates parent dirs, opens SQLite WAL, sets Unix permissions `0o600`, initializes schema.
     - `in_memory(max_entries, max_attempts)`: `Connection::open_in_memory()`, initializes schema.
     - `record_miss(&self, spec, compile_ms)`: upserts row (`demand_count += 1`, `max_compile_ms = MAX(...)`, `updated_at = now`) — NEVER resets `'completed'` or `'failed'` to `'pending'`; prunes excess rows above `max_entries` (`completed`/`failed` oldest first, then `pending` lowest demand/compile_ms/oldest first; never `leased`).
     - `lease_specs(&self, limit, lease_secs, worker_id, rustc_releases, target_triples)`: normalizes `limit = if limit == 0 { 8 } else { limit }.clamp(1, 32)` and `lease_secs = if lease_secs == 0 { 600 } else { lease_secs }.clamp(60, 3600)`; inside `TransactionBehavior::Immediate`, reclaims expired leases, selects up to `limit` eligible `'pending'` rows (`next_retry_at <= now`, optional `rustc_release`/`target_triple` filters) ordered by `demand_count DESC, max_compile_ms DESC, created_at ASC`, marks them `'leased'`.
     - `report_result(&self, spec_hash, worker_id, outcome, error_msg, compile_ms)`:
       - Sanitizes `error_msg` via `crate::telemetry::scrub_secrets_and_paths(error_msg, &[], 512)`.
       - Verifies row exists with `status = 'leased' AND leased_by = worker_id`; if not, returns `Ok(false)`.
       - On `PrewarmOutcomeCompleted`: `status = 'completed'`, `leased_by = NULL`, `lease_expires_at = NULL`, `last_error = ''`, `max_compile_ms = MAX(max_compile_ms, compile_ms)`, `updated_at = now`.
       - On `PrewarmOutcomeRetryableError`: `new_attempts = attempts.saturating_add(1)`, clears `leased_by = NULL`, `lease_expires_at = NULL`, sets `last_error = scrubbed_err`, `updated_at = now`; if `new_attempts >= max_attempts` sets `status = 'failed'`, else sets `status = 'pending'` and `next_retry_at = now + 300u64.saturating_mul(1u64 << new_attempts.saturating_sub(1).min(10))`.
       - On `PrewarmOutcomePermanentError`: `status = 'failed'`, `attempts = attempts.saturating_add(1)`, `leased_by = NULL`, `lease_expires_at = NULL`, `last_error = scrubbed_err`, `updated_at = now`.
     - `stats(&self)` and `snapshot_counts(&self)`.
4. **`src/coordinator/state.rs` & `src/coordinator/metrics.rs`:**
   - Add `pub prewarm_queue: Arc<PrewarmQueueStore>` to `CoordinatorState` (`L774`).
   - Add `with_auth_visibility_usage_builds_and_prewarm(...)`; existing `with_auth_visibility_usage_and_builds(...)` delegates to it with `PrewarmQueueStore::in_memory(config.prewarm_max_queue_entries, config.prewarm_max_attempts)`.
   - In `CoordinatorState::open(config)`: open `PrewarmQueueStore::open(&config.coordinator_prewarm_queue_db_path(), config.coordinator.prewarm_max_queue_entries, config.coordinator.prewarm_max_attempts)?`.
   - Add `pub prewarm_queue_counts: PrewarmQueueCounts` to `CoordinatorMetricsSnapshot`, populate in `metrics_snapshot()`, and render `shardc_prewarm_queue_entries{status="pending"|"leased"|"completed"|"failed"}` gauges in `src/coordinator/metrics.rs`.
5. **`src/coordinator/service.rs`:**
   - Add `#[allow(clippy::too_many_arguments)]` on `run_execute_task` (`L5028`) and pass `is_tenant: bool` (`matches!(principal, AuthPrincipal::Tenant { .. })`) from `execute()` (`L2868-2879`) into `run_execute_task` (`L5028`), `run_bitcode_sharded_attempt` (`L5176`), `run_sharded_attempt` (`L5211`), and both `is_tenant: bool` + `req: &ExecuteRequest` into `handle_w0_terminal_event` (`L3606-3627`) at both call sites (`L4881` and `L5000`).
   - Add `fn maybe_record_prewarm_miss(state: &Arc<CoordinatorState>, is_tenant: bool, req: &ExecuteRequest, cpu_ms: u64)` skipping `!state.config.prewarm_queue_enabled || !is_tenant || req.no_cache || cpu_ms < state.config.prewarm_min_compile_ms`, calling `extract_prewarm_spec_from_request(req, state.cas_visibility.as_deref())`, and running `queue.record_miss(&spec, cpu_ms)` inside fire-and-forget `tokio::task::spawn_blocking`.
   - Invoke `maybe_record_prewarm_miss` at ALL THREE completion sites (`L3765`, `L4405`, `L5833`).
   - Implement `PrewarmServiceImpl` (gating all 3 RPCs to `AuthRole::Legacy | AuthRole::Prewarmer | AuthRole::Admin`, `require_not_suspended`, `spawn_blocking`, validating `worker_id`, filter lengths `<= 32`, non-unspecified `outcome`) and mount `prewarm_svc` at `L6861-6885` (cloning `state` and `transport.auth_interceptor` for `build_telemetry_svc`).

**Tests:**
- `coordinator::prewarm::tests::extract_spec_matches_verified_public_crates_io_and_rejects_forged_private_or_bin_or_build_rs`
- `coordinator::prewarm::tests::extract_spec_classifies_dev_release_unwind_release_abort_and_features`
- `coordinator::prewarm::tests::queue_dedups_demand_leases_by_priority_reclaims_expired_backs_off_and_never_resets_permanent_failure`
- `coordinator::service::tests::prewarm_service_rbac_blocks_tenant_and_worker_allows_prewarmer_and_admin`
- `coordinator::metrics::tests::prometheus_metrics_renders_prewarm_queue_entries`

**Done when:**
- On `big-server-vm`: `cargo test --lib` + `cargo clippy --all-targets -- -D warnings`.

**Commit:** `feat(m11a): add coordinator demand-driven prewarm_queue.db and PrewarmService gRPC`
