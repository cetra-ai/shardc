# Plan M9d — Weighted Fair-Share Scheduling, Per-Tenant Quotas, Private CAS Soft-LRU Eviction, Metering & Usage CLI

## Summary

Milestone M9d implements Option A (Elastic Burst + Weighted Fair-Share) scheduling, TOCTOU-free soft per-tenant private CAS LRU eviction, per-tenant `crates.io` fetch rate limiting, durable hourly SQLite usage rollups (`usage.db`, including `remote_cpu_ms`), `UsageService::GetUsage` + `many-rusts usage`, real per-tenant hit/miss counts in `GetClusterStatus`, and an optional Admin-authenticated Prometheus `/metrics` HTTP endpoint — with zero new crate dependencies and 100% backwards compatibility for legacy LAN clusters.

## Prerequisites

- Base: M9b-1 merged into `main` (uses `DispatchAccess` and all 6 `*_with_access` dispatch methods from Phase 9b1.4 `b3342c6`, and `CasVisibilityStore` from M9a-2 `3339f6a`).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §3.5, §4 (D14, D15), §5 (#3), §6 (M9d)
- `proto/many_rusts.proto` (`IdentityService`, `AdminService`, lines 642–720)
- `src/config.rs` (`CoordinatorConfig`, `coordinator_cas_visibility_path`, validation lines 650–705)
- `src/cas.rs` (`CasEntry`, `CasWriter::commit`, `put_bytes`, `remove_entry_for_eviction`, lines 55–70, 215–265, 830–925)
- `src/action_cache.rs` (`put_raw`, `idx_action_cache_ns_lru`, lines 40–50, 100–310)
- `src/coordinator/auth.rs` (`TenantQuotas`, `AuthPrincipal`, `authenticate(token, now_unix_secs)`, `list_tokens`, lines 16–260, 880–990)
- `src/coordinator/cas_visibility.rs` (`VisibilityCache`, `record_blob`, `remove_evicted_digests`, `namespace_stats`)
- `src/coordinator/crates_io.rs` (`CratesIoFetcher`, `fetch_missing_with_visibility`, lines 44–55, 250–400)
- `src/coordinator/state.rs` (`DispatchAccess`, `QueuedWaiter`, `QueueWaiterGuard`, `InFlightJob`, `InFlightBitcodeTask`, `RegistryInner`, `try_assign_*_with_access`, `finish_job`, `cancel_job`, `finish_bitcode_cgu_task`, `cancel_bitcode_cgu_task`, `cleanup_bitcode_parent_and_tasks`, `drain_worker_orphans_locked`, `wake_eligible_waiters_locked`, `remove_waiter_and_maybe_wake`, `request_unit_work_ms`, `cluster_status_for_principal`, `session_lease_pinned_bytes`, tests at `5741–5742` and `6365`)
- `src/coordinator/service.rs` (`record_visibility_*`, `record_ingested_inline_blobs`, `try_lookup_single_key`, `lookup_action_cache_entry`, `get_c_object_result`, `upload_blob*`, `stream_blob_source`, `run_execute_task`, `run_execute_shards_task`, `run_bitcode_sharded_attempt`, `run_sharded_attempt`, `serve_coordinator_on_listener`)
- `src/coordinator/admin_cli.rs` (`connect_coordinator_channel`, `run_whoami`, JSON DTOs lines 156–222)
- `src/cli.rs` (`Command`, `KNOWN_SUBCOMMANDS`) & `src/main.rs`
- `tests/m9a1_multitenant_auth_e2e.rs` (lines 960–975)

## What it is, and what it is not

**What works when done:**
- A single idle tenant bursts up to its tier cap (`Starter = 32`, `Pro = 128` concurrent jobs). Under cluster contention, wait-queue scheduling selects waiters minimizing `active_jobs / fair_share_weight` (exact integer cross-multiplication, `Starter = 1`, `Pro = 4`) with server-side clamped `estimated_duration_ms` and FIFO tie-breaking — while legacy LAN mode preserves exact longest-estimate-first ordering and preemption!
- Per-tenant active job caps (including `parallel_frontend_threads` reservation and sharding/bitcode paths) and wait-queue depth caps (`max_queued_jobs_per_tenant`) prevent any single tenant from starving the cluster.
- TOCTOU-free soft per-tenant private CAS LRU eviction keeps each tenant's private CAS under `max_private_cas_bytes` (`Starter = 20 GiB`, `Pro = 100 GiB`) by evicting oldest unpinned private visibility rows (scanning past pinned pages cleanly and unlinking physical blobs strictly under `cas.inner` when `pin_count == 0 && !vis.is_referenced(digest)`), without ever failing builds or evicting `"public"` blobs or concurrent uploads!
- Per-tenant `crates.io` fetch caps (`crates_io_max_concurrent_per_tenant`, `crates_io_max_fetches_per_min_per_tenant`) prevent noisy-neighbor hint floods from exhausting the shared outbound fetch pool, falling back gracefully to client upload.
- Durable SQLite hourly usage rollups (`usage.db`, `0o600`) track `jobs_executed`, `jobs_failed`, `remote_cpu_ms`, `remote_wall_ms`, `private_ac_hits`, `public_ac_hits`, `ac_misses`, `c_ac_hits`, `cas_upload_bytes`, `cas_download_bytes`, and `peak_private_cas_bytes`, queryable via `UsageService::GetUsage` and `many-rusts usage [--tenant-id <id>] [--days <n>] [--json]`.
- `GetClusterStatus` surfaces real per-tenant `action_cache_hits` (`private + public`) and `action_cache_misses`.
- Optional `--metrics-listen <addr>` (fail-fast bind, concurrency-capped, read/write timeouts) serves standard Prometheus `/metrics` gated on `Admin` bearer token in multi-tenant mode and legacy bearer token in single-token mode (zero new crate dependencies).

**Out of scope:**
- Hard monthly billing cutoffs or Stripe integration (website uses flat-rate fair-use; `remote_cpu_ms` is metered internally via `UsageService` for future billing/fair-use monitoring).
- `many-rusts login` / `init` / `doctor` onboarding CLI (M9e-1).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D15 / User Decision #3** | Option A (Elastic Burst + Weighted Fair-Share): Starter (`weight=1, max_jobs=32, cas=20 GiB, pin=4 GiB`), Pro (`weight=4, max_jobs=128, cas=100 GiB, pin=8 GiB`); exact integer cross-multiplied `active_jobs / fair_share_weight` wait-queue scheduling with clamped `estimated_duration_ms`; soft per-tenant LRU private CAS eviction (never fails builds); internal `remote_cpu_ms` metering; dedicated `UsageService` RPC (zero churn on `ExecutionService` test mocks). |

## Versions

No new dependencies are added in M9d (reuses existing `rusqlite`, `tokio`, `tonic`, `prost`, `serde_json`, `sha2`).

## Phase dependency graph

```
Phase 9d.1 (proto, config.rs, usage.rs, coordinator/mod.rs)   Phase 9d.2 (cas.rs, cas_visibility.rs, action_cache.rs, crates_io.rs)
                        │                                                                │
                        └───────────────────────────────┬────────────────────────────────┘
                                                        ▼
                              Phase 9d.3 (coordinator/state.rs, coordinator/metrics.rs, coordinator/mod.rs)
                                                        │
                                                        ▼
                              Phase 9d.4 (coordinator/service.rs, admin_cli.rs, cli.rs, main.rs, m9a1 test)
                                                        │
                                                        ▼
                              Phase 9d.5 (tests/m9d_fair_share_quotas_and_metering_e2e.rs)
```

Phases **9d.1** and **9d.2** have completely disjoint **Edit** lists and run in **parallel**!

---

## Phase 9d.1 — `UsageService` Proto, Quota/Metering Config & Durable `UsageStore`

*(Runs in parallel with Phase 9d.2.)*

**Goal:** Add `UsageService::GetUsage` to `proto/many_rusts.proto`, add M9d config fields & TOML/env validation to `src/config.rs`, and implement durable hourly SQLite + in-memory `UsageStore` (`src/coordinator/usage.rs`).

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/coordinator/usage.rs` (new)
- `src/coordinator/mod.rs`

**Contracts:**

1. **`proto/many_rusts.proto`:**
   - Add dedicated `service UsageService` right after `AdminService` (zero churn to existing `ExecutionService` / `CasService` mocks!):
     ```protobuf
     message GetUsageRequest {
       // Admin may specify any tenant_id; Tenant omits or must match own tenant_id.
       optional string tenant_id = 1;
       // Inclusive UTC epoch seconds filter on bucket_start_unix_secs (must be <= i64::MAX).
       optional uint64 from_unix_secs = 2;
       optional uint64 to_unix_secs = 3;
       // Max hourly buckets to return (0 = server default 168 = 7 days; capped at 2160 = 90 days).
       uint32 limit_buckets = 4;
     }

     message UsageBucketProto {
       uint64 bucket_start_unix_secs = 1;
       uint64 jobs_executed = 2;
       uint64 jobs_failed = 3;
       uint64 remote_cpu_ms = 4;
       uint64 remote_wall_ms = 5;
       uint64 private_ac_hits = 6;
       uint64 public_ac_hits = 7;
       uint64 ac_misses = 8;
       uint64 c_ac_hits = 9;
       uint64 cas_upload_bytes = 10;
       uint64 cas_download_bytes = 11;
       uint64 peak_private_cas_bytes = 12;
     }

     message GetUsageResponse {
       string tenant_id = 1;
       UsageBucketProto totals = 2;
       repeated UsageBucketProto buckets = 3;
       uint64 current_private_cas_bytes = 4;
       uint64 current_private_cas_blobs = 5;
       uint64 current_session_pinned_bytes = 6;
       uint32 current_active_jobs = 7;
       optional TenantQuotasProto quotas = 8;
     }

     service UsageService {
       rpc GetUsage(GetUsageRequest) returns (GetUsageResponse);
     }
     ```

2. **`src/config.rs`:**
   - Constants:
     ```rust
     pub const DEFAULT_MAX_QUEUED_JOBS_PER_TENANT: usize = 128;
     pub const DEFAULT_MAX_ESTIMATED_DURATION_MS: u64 = 600_000;
     pub const DEFAULT_MAX_PRIVATE_AC_ENTRIES_PER_TENANT: u64 = 50_000;
     pub const DEFAULT_CRATES_IO_MAX_CONCURRENT_PER_TENANT: usize = 4;
     pub const DEFAULT_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT: u32 = 120;
     ```
   - Add to `CoordinatorConfig` (with `Default`):
     ```rust
     pub max_queued_jobs_per_tenant: usize,
     pub max_estimated_duration_ms: u64,
     pub max_private_ac_entries_per_tenant: u64,
     pub crates_io_max_concurrent_per_tenant: usize,
     pub crates_io_max_fetches_per_min_per_tenant: u32,
     pub metrics_listen_addr: Option<String>,
     ```
   - Env overrides in `Config::load_with_env`:
     - `MANY_RUSTS_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT` (`usize`)
     - `MANY_RUSTS_COORDINATOR_MAX_ESTIMATED_DURATION_MS` (`u64`)
     - `MANY_RUSTS_COORDINATOR_MAX_PRIVATE_AC_ENTRIES_PER_TENANT` (`u64`)
     - `MANY_RUSTS_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT` (`usize`)
     - `MANY_RUSTS_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT` (`u32`)
     - `MANY_RUSTS_COORDINATOR_METRICS_LISTEN` (`filter(|s| !s.is_empty())`)
   - Unconditional normalization & validation at the bottom of `Config::load_with_env` (covering BOTH TOML and env!):
     - Normalize `metrics_listen_addr`: trim and map empty string to `None`; if `Some(ref addr)`, validate `addr.parse::<std::net::SocketAddr>()` (matching `worker.cas_listen` at `config.rs:693–697`)!
     - `anyhow::ensure!(config.coordinator.max_queued_jobs_per_tenant >= 1, ...)`
     - `anyhow::ensure!(config.coordinator.max_estimated_duration_ms >= 1_000, ...)`
     - `anyhow::ensure!(config.coordinator.crates_io_max_concurrent_per_tenant >= 1, ...)`
     - `anyhow::ensure!(config.coordinator.crates_io_max_fetches_per_min_per_tenant >= 1, ...)`
   - Path helper on `Config`:
     ```rust
     pub fn coordinator_usage_db_path(&self) -> PathBuf {
         self.resolved_data_dir().join("coordinator").join("usage.db")
     }
     ```

3. **`src/coordinator/usage.rs` (exported as `pub mod usage;` in `src/coordinator/mod.rs`):**
   - SQLite schema (`WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `0o600` on Unix):
     ```sql
     CREATE TABLE IF NOT EXISTS tenant_usage_hourly (
         tenant_id TEXT NOT NULL,
         bucket_start_unix_secs INTEGER NOT NULL,
         jobs_executed INTEGER NOT NULL DEFAULT 0,
         jobs_failed INTEGER NOT NULL DEFAULT 0,
         remote_cpu_ms INTEGER NOT NULL DEFAULT 0,
         remote_wall_ms INTEGER NOT NULL DEFAULT 0,
         private_ac_hits INTEGER NOT NULL DEFAULT 0,
         public_ac_hits INTEGER NOT NULL DEFAULT 0,
         ac_misses INTEGER NOT NULL DEFAULT 0,
         c_ac_hits INTEGER NOT NULL DEFAULT 0,
         cas_upload_bytes INTEGER NOT NULL DEFAULT 0,
         cas_download_bytes INTEGER NOT NULL DEFAULT 0,
         peak_private_cas_bytes INTEGER NOT NULL DEFAULT 0,
         PRIMARY KEY (tenant_id, bucket_start_unix_secs)
     );
     CREATE INDEX IF NOT EXISTS idx_tenant_usage_bucket
         ON tenant_usage_hourly(bucket_start_unix_secs);
     ```
   - Constructors:
     - `UsageStore::open(path: &Path) -> anyhow::Result<Arc<Self>>` (file-backed SQLite; in-memory session cache starts empty on open).
     - `UsageStore::in_memory() -> Arc<Self>` (backed by `Connection::open_in_memory()` with the exact same schema so `flush()` and `query_usage()` work identically in unit tests!).
   - Concurrency & lock ordering:
     - `db: Mutex<Connection>`, `pending: Mutex<HashMap<(String, u64), UsageCounters>>`, `session_totals: Mutex<HashMap<String, UsageCounters>>` (strict lock order: `db` → `pending`; recorders only acquire `pending` and `session_totals` independently, never `db`).
     - **`flush()` race-free contract:** acquires `db` FIRST, then briefly locks `pending` solely to `std::mem::take` the drained map and immediately drops `pending` lock (so recorders never block on SQLite disk I/O, while concurrent `query_usage()` callers block on `db` until `flush()` commits!), writes all drained buckets in one SQLite transaction using clamped `i64` values (`val.min(i64::MAX as u64) as i64`) and overflow-safe SQL `CASE WHEN col > 9223372036854775807 - excluded.col THEN 9223372036854775807 ELSE col + excluded.col END` (plus `MAX(peak_private_cas_bytes, excluded.peak_private_cas_bytes)`). On transaction error, merges the drained map back into `pending` before returning `Err`!
   - Exact `query_usage` contract:
     ```rust
     pub fn query_usage(
         &self,
         tenant_id: &str,
         from_unix_secs: Option<u64>,
         to_unix_secs: Option<u64>,
         limit_buckets: u32,
     ) -> anyhow::Result<(UsageCounters, Vec<(u64, UsageCounters)>)>;
     ```
     - Rejects `from_unix_secs > i64::MAX as u64` or `to_unix_secs > i64::MAX as u64` with an explicit error (and `UsageService::get_usage` maps that to `Status::invalid_argument`).
     - Calls `self.flush()?` first.
     - Clamps `effective_limit`: `0 => 168`, else `.min(2160)`.
     - Queries the **most recent** `effective_limit` buckets matching `tenant_id` and `[from_unix_secs, to_unix_secs]` (`ORDER BY bucket_start_unix_secs DESC LIMIT ?`), then reverses them to **chronological ASC** order before returning!
     - Computes `totals` by summing all counters (and taking `max` of `peak_private_cas_bytes`) across the returned buckets.
   - Public methods (every method used live in M9d):
     ```rust
     #[derive(Debug, Clone, Default, PartialEq, Eq)]
     pub struct UsageCounters {
         pub jobs_executed: u64,
         pub jobs_failed: u64,
         pub remote_cpu_ms: u64,
         pub remote_wall_ms: u64,
         pub private_ac_hits: u64,
         pub public_ac_hits: u64,
         pub ac_misses: u64,
         pub c_ac_hits: u64,
         pub cas_upload_bytes: u64,
         pub cas_download_bytes: u64,
         pub peak_private_cas_bytes: u64,
     }

     pub fn open(path: &Path) -> anyhow::Result<Arc<Self>>;
     pub fn in_memory() -> Arc<Self>;
     pub fn record_job(&self, tenant_id: &str, failed: bool, remote_cpu_ms: u64, remote_wall_ms: u64);
     pub fn record_ac_hit(&self, tenant_id: &str, is_public: bool);
     pub fn record_ac_miss(&self, tenant_id: &str);
     pub fn record_c_ac_hit(&self, tenant_id: &str);
     pub fn record_cas_upload(&self, tenant_id: &str, bytes: u64);
     pub fn record_cas_download(&self, tenant_id: &str, bytes: u64);
     pub fn record_peak_private_cas_bytes(&self, tenant_id: &str, current_bytes: u64);
     pub fn flush(&self) -> anyhow::Result<usize>;
     pub fn query_usage(&self, tenant_id: &str, from_unix_secs: Option<u64>, to_unix_secs: Option<u64>, limit_buckets: u32) -> anyhow::Result<(UsageCounters, Vec<(u64, UsageCounters)>)>;
     pub fn live_tenant_ac_counts(&self, tenant_id: &str) -> (u64, u64); // (private+public hits, misses)
     pub fn snapshot_all_totals(&self) -> HashMap<String, UsageCounters>;
     ```
   - `Drop` impl calls `let _ = self.flush();`.

**Steps:**
1. Update `proto/many_rusts.proto` with `UsageService` and messages.
2. Update `src/config.rs` with M9d fields, defaults, env overrides, TOML/env validations, and `coordinator_usage_db_path()`.
3. Implement `src/coordinator/usage.rs`, export in `src/coordinator/mod.rs`, and add unit tests.

**Tests:**
- `config::tests::m9d_quota_and_metrics_config_defaults_env_and_validation`
- `coordinator::usage::tests::usage_store_rollup_flush_query_peak_and_reload`: verifies hourly bucket aggregation, `remote_cpu_ms`, `peak_private_cas_bytes` MAX semantics, `from`/`to`/`limit` chronological ASC ordering, `> i64::MAX` rejection, saturating overflow protection, `0o600` permissions, and reload persistence across reopen.

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo test --lib coordinator::usage::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9d: add UsageService proto, quota/metrics config, and durable hourly UsageStore`

---

## Phase 9d.2 — TOCTOU-Free Storage Soft-LRU Primitives & Per-Tenant `crates.io` Fetch Rate Limiting

*(Runs in parallel with Phase 9d.1 — do NOT import `DEFAULT_CRATES_IO_MAX_*` from `src/config.rs` here!)*

**Goal:** Add TOCTOU-free pin-on-commit and predicate-guarded deletion to `CasStore`, paginated/monotonic LRU eviction & reference checks to `CasVisibilityStore`, per-namespace private entry caps to `ActionCache`, and per-tenant concurrent & per-minute fetch limits to `CratesIoFetcher`.

**Edit:**
- `src/cas.rs`
- `src/coordinator/cas_visibility.rs`
- `src/action_cache.rs`
- `src/coordinator/crates_io.rs`

**Contracts:**

1. **`src/cas.rs`:**
   ```rust
   /// Returns `true` if the non-executable blob `digest` currently exists and has `pin_count > 0`.
   pub fn is_pinned(&self, digest: &str) -> bool;

   /// Physically unlinks the non-executable blob `digest` iff it exists, has `pin_count == 0`,
   /// AND `can_delete()` returns `true` — evaluated atomically under `self.inner.lock()`
   /// (lock order `cas.inner -> vis.cache.read()` matches `protected_policy`, deadlock-free!).
   /// Intentionally bypasses `grace_until` once zero namespaces reference `digest`.
   /// Does NOT invoke `eviction_hook` (caller already removed the last visibility reference).
   pub fn delete_if_unpinned_if(&self, digest: &str, can_delete: impl FnOnce() -> bool) -> bool;

   /// Like `put_bytes`, but also increments `pin_count` atomically under the same `self.inner` lock
   /// and returns a `PinGuard` so the blob cannot be evicted by concurrent soft-LRU before
   /// `CasVisibilityStore::record_blob` finishes!
   pub fn put_bytes_and_pin(
       self: &Arc<Self>,
       expected_digest: Option<&str>,
       is_executable: bool,
       bytes: &[u8],
       grace: Duration,
   ) -> Result<(String, PinGuard), CasError>;
   ```
   - Also add `CasWriter::commit_and_pin(self, grace: Duration) -> Result<(u64, PinGuard), CasError>` (commits and acquires `PinGuard` atomically under the same `self.inner` lock before returning; `CasWriter::commit` can delegate or stay parallel!).

2. **`src/coordinator/cas_visibility.rs`:**
   - Wrap the SQLite connection in `struct VisibilityDb { conn: Connection, last_ts_ns: i64 }` inside `db: Mutex<VisibilityDb>` (STRICTLY under `db`, NEVER inside `VisibilityCache` — preserving `db -> cache` lock ordering!). In `CasVisibilityStore::open`, seed `last_ts_ns` from `SELECT COALESCE(MAX(last_accessed_ns), 0) FROM cas_visibility` (mirroring `src/action_cache.rs:154–162`), and bump monotonically (`next_ts_ns(&mut db)`) on every write so rapid sequential uploads always have strictly increasing `last_accessed_ns` across restarts!
   - Public methods:
     ```rust
     /// Returns `true` iff at least one namespace currently references `digest` (acquires `cache.read()` only — safe inside `CasStore::delete_if_unpinned_if`!).
     pub fn is_referenced(&self, digest: &str) -> bool;

     /// Returns up to `limit` oldest `(digest, size_bytes)` entries for `namespace` starting at `offset`,
     /// ordered by `last_accessed_ns ASC, rowid ASC` (uses `idx_cas_visibility_ns_lru`).
     pub fn lru_digests_for_namespace(
         &self,
         namespace: &str,
         limit: usize,
         offset: usize,
     ) -> anyhow::Result<Vec<(String, u64)>>;

     /// Removes `(namespace, digest)` from SQLite and in-memory cache.
     /// Returns `Ok(Some((removed_size_bytes, is_now_unreferenced)))` if the row existed, else `Ok(None)`.
     pub fn remove_namespace_digest(
         &self,
         namespace: &str,
         digest: &str,
     ) -> anyhow::Result<Option<(u64, bool)>>;

     /// Returns a snapshot of `(blob_count, total_bytes)` for all tracked namespaces (for Prometheus `/metrics`).
     pub fn all_namespace_stats(&self) -> HashMap<String, (u64, u64)>;
     ```

3. **`src/action_cache.rs`:**
   - Exact method (NO builder ambiguity!):
     ```rust
     /// Sets an optional per-namespace entry limit for private tenant namespaces
     /// (neither `"public"` nor `"legacy"`). `Some(0)` is normalized to `None`.
     pub fn set_max_private_entries_per_namespace(&self, limit: Option<u64>);
     ```
     (Stored as `AtomicU64` on `ActionCache` with `0 = disabled` — zero extra locking!)
   - Inside `put_raw` (covering both `action_cache` and `c_action_cache`): when `namespace != PUBLIC_NAMESPACE && namespace != LEGACY_NAMESPACE` and `limit > 0`, **BEFORE** running the global `SELECT COUNT(*), SUM(metadata_bytes)` and global eviction loop, evict oldest rows strictly for `namespace` (`WHERE namespace = ?1 ORDER BY last_accessed_ns ASC LIMIT 1` using `idx_*_ns_lru`) until that namespace's count `<= limit`! (Prevents a noisy tenant from evicting other tenants' entries before evicting its own.)

4. **`src/coordinator/crates_io.rs`:**
   - Define local default constants `const DEFAULT_MAX_CONCURRENT_PER_TENANT: usize = 4;` and `const DEFAULT_MAX_FETCHES_PER_MIN_PER_TENANT: u32 = 120;` (do NOT import from `src/config.rs` since Phase 9d.1 runs in parallel!).
   - Add per-tenant rate/concurrency fields to `CratesIoFetcher`:
     - `max_concurrent_per_tenant: usize` (clamped `.max(1)`)
     - `max_fetches_per_min_per_tenant: u32` (clamped `.max(1)`)
     - `tenant_limits: Mutex<HashMap<String, TenantFetchState>>` where `TenantFetchState { in_flight: usize, recent_fetches: VecDeque<Instant> }`
   - Add constructor `pub fn with_tenant_limits(base_url: &str, max_source_bytes: u64, max_concurrent_per_tenant: usize, max_fetches_per_min_per_tenant: u32) -> anyhow::Result<Self>` (existing `new(...)` delegates with local defaults `(4, 120)`!).
   - Add `pub async fn fetch_missing_for_namespace(self: &Arc<Self>, cas: &Arc<CasStore>, missing_digests: &[String], hints: &[CratesIoHint], pin_grace: Duration, cas_visibility: Option<&Arc<CasVisibilityStore>>, tenant_key: Option<&str>) -> HashSet<String>` (existing `fetch_missing_with_visibility` delegates with `tenant_key = None`).
   - In `run_single_fetch`: use `cas_cloned.put_bytes_and_pin(Some(&expected_bundle_digest), false, &bundle_bytes, pin_grace)?` so the blob stays pinned across `vis.record_blob(PUBLIC_NAMESPACE, ...)`!
   - **Cap semantics:**
     - Already-public cache hits and joining an already-in-flight deduplicated fetch do **NOT** consume a tenant slot/token!
     - Before spawning a new outbound `run_single_fetch` when `tenant_key = Some(tk)` (non-empty, `tk != "public"`, `tk != "legacy"`): opportunistically prune expired idle tenant keys when map grows, prune `recent_fetches` older than `60s`; if `recent_fetches.len() >= max_per_min` OR `in_flight >= max_concurrent_per_tenant`, skip this candidate gracefully (returning it omitted from `fetched` so the client uploads locally — never failing the RPC!); otherwise increment `in_flight`, push `Instant::now()`, and attach an RAII `TenantFetchSlotGuard` that is explicitly **dropped BEFORE `InFlightFetchGuard::finish(ok)`** sends on `watch::Sender` (so waking callers never race a still-held slot!).

**Steps:**
1. Add `is_pinned`, `delete_if_unpinned_if`, `put_bytes_and_pin`, and `CasWriter::commit_and_pin` in `src/cas.rs` + unit test.
2. Add monotonic `last_ts_ns`, `is_referenced`, paginated `lru_digests_for_namespace`, `remove_namespace_digest`, and `all_namespace_stats` in `src/coordinator/cas_visibility.rs` + unit test.
3. Add `set_max_private_entries_per_namespace` and pre-global per-namespace LRU eviction in `src/action_cache.rs` + unit test.
4. Add `with_tenant_limits`, `fetch_missing_for_namespace`, and `put_bytes_and_pin` usage in `src/coordinator/crates_io.rs` + unit test.

**Tests:**
- `cas::tests::is_pinned_delete_if_unpinned_if_and_commit_and_pin`: tests `is_pinned`, `delete_if_unpinned_if` respecting `pin_count > 0` and predicate `false`, bypassing `grace_until` when `pin_count == 0 && predicate == true`, and `put_bytes_and_pin` / `commit_and_pin`.
- `coordinator::cas_visibility::tests::lru_pagination_monotonic_timestamps_and_remove_namespace_digest`: verifies strict monotonic ordering, `offset` pagination, `is_referenced`, and `remove_namespace_digest` `is_now_unreferenced` return value.
- `action_cache::tests::per_namespace_private_entry_cap_evicts_only_offending_tenant`: verifies private tenant cap evicts only that tenant's oldest rows without touching other tenants or `"public"`.
- `coordinator::crates_io::tests::per_tenant_fetch_concurrency_and_rate_limit_fallback`: verifies concurrent cap and per-minute cap fall back cleanly per tenant without affecting another tenant.

**Done when:**
- `cargo test --lib cas::tests` passes.
- `cargo test --lib coordinator::cas_visibility::tests` passes.
- `cargo test --lib action_cache::tests` passes.
- `cargo test --lib coordinator::crates_io::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9d: add TOCTOU-free soft-LRU CAS/AC primitives and per-tenant crates.io fetch rate limits`

---

## Phase 9d.3 — Weighted Fair-Share Scheduler, Concurrency/Queue Caps, Soft-LRU Enforcement & Prometheus `/metrics`

**Goal:** Upgrade `CoordinatorState` with dynamic weighted fair-share wait-queue scheduling, per-tenant active/queued job caps across all 5 dispatch paths (including `parallel_frontend_threads`), TOCTOU-free paginated soft-LRU private CAS enforcement, `UsageStore` integration (including per-tenant `GetClusterStatus` hit/miss counters), and hardened Admin-authenticated Prometheus `/metrics`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/metrics.rs` (new)
- `src/coordinator/mod.rs`

**Contracts:**

1. **`src/coordinator/state.rs`:**
   - Extend `DispatchAccess` (keeping all 6 `*_with_access` signatures unchanged!):
     ```rust
     #[derive(Debug, Clone)]
     pub struct DispatchAccess {
         pub allowed_pools: Option<Vec<String>>,
         pub require_sandboxed: bool,
         pub allow_auto_install: bool,
         pub namespace: String,
         pub fair_share_weight: u32,
         pub max_concurrent_jobs: Option<u32>,
     }
     ```
     - In `dispatch_access_for_principal`:
       - `Legacy` → `namespace: LEGACY_NAMESPACE`, `fair_share_weight: 1`, `max_concurrent_jobs: None`
       - `Tenant { tenant_id, quotas, .. }` → `namespace: tenant_id`, `fair_share_weight: quotas.fair_share_weight.max(1)`, `max_concurrent_jobs: Some(quotas.max_concurrent_jobs)`
       - `Prewarmer { .. }` → `namespace: PUBLIC_NAMESPACE`, `fair_share_weight: 1`, `max_concurrent_jobs: None`
       - `Worker | Admin` → `namespace: ""`, `fair_share_weight: 1`, `max_concurrent_jobs: Some(0)`
   - **Per-tenant active job & queue depth accounting inside `RegistryInner`:**
     - Add `namespace: String` to `InFlightJob` and `InFlightBitcodeTask`.
     - Add `tenant_active_jobs: HashMap<String, usize>` and `tenant_queued_waiters: HashMap<String, usize>` to `RegistryInner`.
     - Helpers `inc_tenant_active(&mut inner, &ns)` / `dec_tenant_active(&mut inner, &ns)` called at ALL 5 insertion sites and ALL 6 removal sites (`finish_job`, `cancel_job`, `finish_bitcode_cgu_task`, `cancel_bitcode_cgu_task`, `cleanup_bitcode_parent_and_tasks` — **outside** the `if let Some(worker)` check whenever `inner.bitcode_tasks.remove` returns `Some(task)`!, and `drain_worker_orphans_locked`).
     - **CRITICAL (Queue-counter leak fix):** Route BOTH `remove_waiter_and_maybe_wake` (`state.rs:3671`) AND `QueueWaiterGuard::drop` (`state.rs:671`) through ONE single helper `remove_waiter_locked(inner: &mut RegistryInner, key: u64) -> Option<QueuedWaiter>` that removes `key` from `inner.wait_queue` and decrements `inner.tenant_queued_waiters[removed.access.namespace]` (removing `0` entries) iff `Some(removed)`! Keep `QueueWaiterGuard.key: u64` field name so existing test `state.rs:6380` (`inner.wait_queue.get(&waiter_def.key)`) continues compiling, and remove the now-unused private `struct WaiterPriorityKey` (`state.rs:631`) so `clippy -D warnings` stays clean!
     - Clamp `estimated_duration_ms` server-side via `let clamped_est_ms = req.estimated_duration_ms.min(self.config.max_estimated_duration_ms);` in `register_queue_waiter_with_access`, `try_assign_job_for_waiter_with_access`, and pass `clamped_est_ms` into `request_unit_work_ms` at all 5 callers (`state.rs:1585, 1793, 1912, 2042, 3357`).
   - **Dynamic Weighted Fair-Share Wait Queue (`wait_queue: BTreeMap<u64, QueuedWaiter>` keyed by monotonic `seq: u64`):**
     - `QueuedWaiter` stores `clamped_est_ms: u64`, `seq: u64`, `access: DispatchAccess`, plus existing matching fields.
     - Add `pub fn try_register_queue_waiter_with_access(self: &Arc<Self>, req: &ExecuteRequest, exclude_worker_id: Option<&str>, access: DispatchAccess) -> Option<QueueWaiterGuard>`: when `self.is_multi_tenant() && access.max_concurrent_jobs.is_some()` and `tenant_queued_waiters[ns] >= self.config.max_queued_jobs_per_tenant`, returns `None`; otherwise inserts, increments `tenant_queued_waiters[ns]`, and returns `Some(guard)`. Keep `register_queue_waiter` and `register_queue_waiter_with_access` for legacy/test callers (unbounded fallback or delegating).
     - **`wake_eligible_waiters_locked` (preserves fast-fail disconnect wake!):**
       1. Pass 1: preserve existing `!any_matching_worker` check — wake every waiter matching zero connected workers immediately regardless of tenant concurrency cap so jobs fail fast on worker disconnect!
       2. Pass 2: run the iterative fair-share selection loop over remaining waiters (`sim_active = inner.tenant_active_jobs.clone()`, `free_counts = free_worker_slot_counts(&inner.workers)`). Already-woken waiters (`w.woken == true`) MUST still participate in Pass 2's slot/cap simulation so a second wake does not double-book slots or tenant caps! Pick at each step the unreserved waiter with `access.max_concurrent_jobs.is_none_or(|cap| sim_active[ns] < cap as usize)` and at least one matching worker with `free_counts[wid] > 0`, minimizing:
          - `(a_active as u128) * (b_weight as u128)` vs `(b_active as u128) * (a_weight as u128)` (exact integer cross-multiplication — ties in legacy LAN mode where every waiter shares `LEGACY_NAMESPACE` with weight 1!),
          - `Reverse(clamped_est_ms)`,
          - `seq` ASC.
          Reserve a slot via `reserve_waiter_slot`, increment `sim_active[ns] += 1`, and iff `!w.woken`, set `w.woken = true` and call `notify.notify_one()`!
     - **`try_assign_job_for_waiter_with_access` (all 5 edge invariants):**
       1. First check whether ANY connected worker matches requirements + `access` (`has_matching_worker`); if NONE match, remove waiter (if `Some(g)`) and return `AssignDecision::NoEligibleWorker { auto_install_targets }` (NEVER return `Busy` when no matching worker exists!).
       2. Next check tenant concurrency cap: if `access.max_concurrent_jobs.is_some_and(|cap| tenant_active >= cap as usize)`, if `let Some(g) = waiter_guard` reset `w.woken = false` and call `wake_eligible_waiters_locked(&mut inner)`, then return `AssignDecision::Busy`!
       3. Run the iterative fair-share simulation loop:
          - If `waiter_guard` is `Some(g)`: include all queued waiters (including `g.key`); if the picked winner IS `g.key`, **break BEFORE decrementing `free_counts`** (`picked_self = true`) so `g` keeps its eligible free slots! If the loop exhausts without picking `g.key` (`!picked_self`), reset `w.woken = false`, call `wake_eligible_waiters_locked(&mut inner)`, and return `AssignDecision::Busy`!
          - If `waiter_guard` is `None`: include a **virtual candidate** representing this arriving request `(access, clamped_est_ms, seq = u64::MAX)` alongside all queued waiters in the exact same fair-share loop! When the virtual candidate wins, break BEFORE decrementing `free_counts` (`picked_self = true`) — preserving BOTH legacy LAN longest-job preemption AND idle Pro preemption over queued Starter waiters! If `!picked_self`, return `AssignDecision::Busy`!
       4. Cap `parallel_frontend_threads` reservation (`reserve_parallel_frontend_slots` at `state.rs:1612, 2058`) by the tenant's remaining concurrency budget `access.max_concurrent_jobs.map_or(available_free, |cap| available_free.min((cap as usize).saturating_sub(tenant_active)))`!
     - **`try_assign_sharded_job_with_access` & `try_assign_client_shards_with_access`:** cap `best_k` / `best_m` by `access.max_concurrent_jobs.map_or(usize::MAX, |cap| (cap as usize).saturating_sub(tenant_active))` (returning `None` if `< 2` / `< 1`).
     - **`try_assign_bitcode_shard0_with_access` & `try_assign_bitcode_cgu_task_with_access`:** return `None` if `access.max_concurrent_jobs.is_some_and(|cap| tenant_active >= cap as usize)`.
   - **UsageStore, Soft-LRU Enforcement & Metrics Snapshot on `CoordinatorState`:**
     - Add `pub usage: Arc<UsageStore>`, `tenant_cas_quotas: Mutex<HashMap<String, u64>>`, and `metrics_local_addr: std::sync::OnceLock<std::net::SocketAddr>` (set via `pub fn set_metrics_local_addr(&self, addr: std::net::SocketAddr)` and read via `pub fn metrics_local_addr(&self) -> Option<std::net::SocketAddr>` so E2E tests can bind `"127.0.0.1:0"` ephemerally!) to `CoordinatorState`.
     - Update `build_crates_io_fetcher(&config)` (`state.rs:754`) to construct `CratesIoFetcher::with_tenant_limits(&config.crates_io_base_url, config.max_source_bytes, config.crates_io_max_concurrent_per_tenant, config.crates_io_max_fetches_per_min_per_tenant)` so ALL constructors stay consistent.
     - Inside `CoordinatorState::with_auth_and_visibility` (keeping all test constructors consistent with `open()`!): call `action_cache.set_max_private_entries_per_namespace((config.max_private_ac_entries_per_tenant > 0).then_some(config.max_private_ac_entries_per_tenant))`. In `CoordinatorState::open`: open `UsageStore::open(&config.coordinator_usage_db_path())?` and wire into `CoordinatorState` (add `pub fn with_usage_store(...)` or `usage: Option<Arc<UsageStore>>` helper while keeping `new`, `with_crates_io_fetcher`, `with_auth_store`, `with_auth_and_visibility` defaulting to `UsageStore::in_memory()` so zero existing callers break!).
     - Public helpers:
       ```rust
       pub fn register_tenant_cas_quota(&self, namespace: &str, max_private_cas_bytes: u64);
       pub fn tenant_cas_quota(&self, namespace: &str) -> Option<u64>;
       pub fn enforce_tenant_private_cas_quota(&self, namespace: &str, max_private_cas_bytes: u64, skip_digests: &[&str]) -> u64;
       pub fn sweep_all_tenant_private_cas_quotas(&self) -> u64;
       pub fn session_lease_pinned_bytes_in(&self, namespace: &str) -> u64;
       pub fn tenant_active_job_count(&self, namespace: &str) -> u32;
       pub fn set_metrics_local_addr(&self, addr: std::net::SocketAddr);
       pub fn metrics_local_addr(&self) -> Option<std::net::SocketAddr>;
       pub fn metrics_snapshot(&self) -> CoordinatorMetricsSnapshot;
       ```
     - **`enforce_tenant_private_cas_quota` exact paginated TOCTOU-free algorithm:**
       - No-op if `namespace.is_empty() || namespace == PUBLIC_NAMESPACE || namespace == LEGACY_NAMESPACE || max_private_cas_bytes == 0`.
       - Fast path: `if vis.namespace_stats(namespace).1 <= max_private_cas_bytes { return 0; }`.
       - Page loop (`offset = 0`, `page_size = 256`): fetch `candidates = vis.lru_digests_for_namespace(namespace, page_size, offset)` (on `Err`, log warning and break!); if `candidates.is_empty()`, break!
       - Track `skipped_in_page = 0usize`; `let page_len = candidates.len();` for `(digest, _)` in candidates:
         - If `vis.namespace_stats(namespace).1 <= max_private_cas_bytes`, return `evicted_count`.
         - If `skip_digests.contains(&digest.as_str()) || self.cas.is_pinned(&digest)` → `skipped_in_page += 1; continue;`.
         - Match `vis.remove_namespace_digest(namespace, &digest)`:
           - `Ok(Some((_, is_unref)))`: if `is_unref` && `self.cas.delete_if_unpinned_if(&digest, || !vis.is_referenced(&digest))` → `self.hot_cache.remove(&digest);`; increment `evicted_count += 1`.
           - `Ok(None)`: already removed concurrently; do NOT increment `skipped_in_page` or `evicted_count`.
           - `Err(err)`: log warning and `return evicted_count;` (breaks out of outer page loop cleanly — zero infinite-loop hazard on SQLite I/O error!).
       - If `page_len < page_size`, break! Otherwise advance `offset += skipped_in_page` (because evicted rows were deleted from the front of the table, only skipped/pinned rows remain at the front!) — cleanly scans past arbitrarily many (>256) pinned blobs!
     - **`CoordinatorMetricsSnapshot` (acquired sequentially across `inner`, `session_leases`, `cas`, `cas_visibility`, `usage` — NEVER nested locks!):**
       ```rust
       #[derive(Debug, Clone, Default)]
       pub struct CoordinatorMetricsSnapshot {
           pub workers_connected: usize,
           pub cluster_cores: u32,
           pub active_jobs: usize,
           pub wait_queue_depth: usize,
           pub cas_bytes: u64,
           pub cas_blobs: u64,
           pub tenant_active_jobs: HashMap<String, usize>,
           pub tenant_queued_jobs: HashMap<String, usize>,
           pub tenant_private_cas_bytes: HashMap<String, u64>,
           pub tenant_session_pinned_bytes: HashMap<String, u64>,
           pub tenant_usage_totals: HashMap<String, UsageCounters>,
       }
       ```
     - Update `cluster_status_for_principal` (`Tenant` / `Prewarmer`): populate `action_cache_hits` and `action_cache_misses` from `self.usage.live_tenant_ac_counts(ns)` (keeping `state.rs:5756–5757` green!).

2. **`src/coordinator/metrics.rs` (exported as `pub mod metrics;` in `src/coordinator/mod.rs`):**
   - Hardened HTTP/1.1 Prometheus exporter using `tokio::net::TcpListener` (zero new dependencies!):
     ```rust
     pub fn render_prometheus_metrics(state: &CoordinatorState) -> String;
     pub async fn serve_metrics_http(
         listener: tokio::net::TcpListener,
         state: Arc<CoordinatorState>,
         legacy_token_sha256: Option<[u8; 32]>,
     );
     ```
   - DoS & HTTP hardening:
     - Concurrent connection cap `Arc::new(Semaphore::new(64))` (`try_acquire_owned`; on overload use non-blocking `let _ = stream.try_write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); drop(stream);` right in the accept loop — NEVER `.await` or spawn unbounded overload tasks!).
     - 5s read timeout (max 8 KiB headers), 5s write timeout.
     - Accept `HTTP/1.0` and `HTTP/1.1`, strip optional `?query` from path, ASCII case-insensitive header parsing (`authorization:` -> `Bearer <token>`).
   - **Fail-closed auth enforcement (ALWAYS runs BEFORE path/method routing and BEFORE `metrics_snapshot()`!):**
     - If `state.is_multi_tenant()`:
       - Must have `Some(token_store) = &state.auth_store` (if `None`, fail closed with `401 Unauthorized`!).
       - Extract `Bearer <token>`; if missing → `401 Unauthorized`.
       - Authenticate via `token_store.authenticate(token, now_unix_secs())` (returns `Option<AuthPrincipal>`): `None` → `401 Unauthorized`; `Some(AuthPrincipal::Admin { .. })` → proceed; any other `Some(_)` → `403 Forbidden`!
     - Else if `let Some(expected_sha256) = legacy_token_sha256`:
       - Require `Bearer <token>` matching `crate::direct_fetch::constant_time_eq_32(&Sha256::digest(token.as_bytes()).into(), &expected_sha256)` (`401 Unauthorized` otherwise).
     - Else (unauthenticated LAN mode): allow.
   - Routing (after auth passes): `GET /metrics` → `200 OK` (`Content-Type: text/plain; version=0.0.4; charset=utf-8`), non-`GET` → `405 Method Not Allowed`, other paths → `404 Not Found`.
   - Format: emit `# TYPE <metric> gauge|counter` header lines for every exported metric (`many_rusts_workers_connected`, `many_rusts_cluster_cores`, `many_rusts_active_jobs`, `many_rusts_wait_queue_depth`, `many_rusts_cas_bytes`, `many_rusts_cas_blobs`, and per-tenant labeled metrics with Prometheus-escaped `tenant="..."` for `many_rusts_tenant_active_jobs`, `many_rusts_tenant_queued_jobs`, `many_rusts_tenant_private_cas_bytes`, `many_rusts_tenant_session_pinned_bytes`, `many_rusts_tenant_jobs_total`, `many_rusts_tenant_remote_cpu_ms_total`, `many_rusts_tenant_ac_hits_total{tenant="...",tier="private|public"}`, `many_rusts_tenant_ac_misses_total`).

**Steps:**
1. Update `src/coordinator/state.rs` with weighted fair-share queue, concurrency & queue caps across all 5 dispatch paths, `UsageStore` wiring, paginated TOCTOU-free soft-LRU enforcement, `CoordinatorMetricsSnapshot`, `cluster_status_for_principal` hit/miss wiring, and unit tests.
2. Implement `src/coordinator/metrics.rs`, export in `src/coordinator/mod.rs`, and add unit tests.

**Tests:**
- `coordinator::state::tests::weighted_fair_share_burst_cap_queue_cap_and_soft_lru_eviction`: proves (a) idle Starter bursts up to cap / Pro up to cap, (b) under contention Pro (`weight=4`) receives ~4:1 dispatch share over Starter (`weight=1`) even when Starter spoofs `estimated_duration_ms = u64::MAX`, (c) `waiter_guard = None` idle Pro preempts queued Starter and legacy LAN keeps longest-first preemption, (d) `max_queued_jobs_per_tenant` rejects excess waiters and `remove_waiter_locked` never leaks queue counts on assign OR drop, (e) `parallel_frontend_threads` respects tenant remaining cap, (f) worker disconnect fast-fails queued waiters, (g) paginated `enforce_tenant_private_cas_quota` skips >256 pinned blobs and evicts unpinned private blobs while preserving `"public"` & shared blobs!
- `coordinator::metrics::tests::prometheus_metrics_auth_modes_and_text_format`: tests multi-tenant (`401` missing, `403` Tenant, `200` Admin, fail-closed `401` when `auth_store = None`), legacy single-token (`401` wrong, `200` right), case-insensitive `authorization:` header, `404`/`405`, and valid `# TYPE` + metric lines.

**Done when:**
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::metrics::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9d: implement weighted fair-share scheduling, soft-LRU private CAS eviction, and admin Prometheus metrics`

---

## Phase 9d.4 — Wire `UsageService`, Metering, Soft-LRU, `crates.io` Limits, `/metrics` & `many-rusts usage` CLI

**Goal:** Mount `UsageService` and fail-fast `/metrics` listener in `serve_coordinator_on_listener`, wire usage metering (`remote_cpu_ms`, wall time, AC tiers, CAS transfer bytes), awaited TOCTOU-free soft-LRU quota enforcement, queue-full handling, and per-tenant `crates.io` fetch caps into `service.rs`, and add `many-rusts usage` + `--metrics-listen` CLI support.

**Edit:**
- `src/coordinator/service.rs`
- `src/coordinator/admin_cli.rs`
- `src/cli.rs`
- `src/main.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`

**Contracts:**

1. **`src/coordinator/service.rs`:**
   - Implement `UsageServiceImpl { state: Arc<CoordinatorState> }` (`UsageService::get_usage`):
     - `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Admin], "UsageService/GetUsage")?`.
     - Validate `req.from_unix_secs` / `req.to_unix_secs` `<= i64::MAX as u64` (returning `Status::invalid_argument` if exceeded).
     - Resolve `target_tenant` and `quotas`:
       - `AuthPrincipal::Tenant { tenant_id, quotas, .. }`: reject if `req.tenant_id` is `Some(other)` where `!other.is_empty() && other != *tenant_id` (`Status::permission_denied`); set `quotas = Some(quotas.to_proto())`.
       - `AuthPrincipal::Admin { .. }`: require non-empty `req.tenant_id` (`Status::invalid_argument` if empty); look up active quotas via `auth_store.list_tokens(false, Some(&target_tenant), Some(AuthRole::Tenant))` inside `spawn_blocking`, filtering out expired tokens (`t.expires_at_unix_secs.is_none_or(|exp| exp > now_unix_secs())`) before taking the first active token's quotas if present.
       - `AuthPrincipal::Legacy`: default empty `req.tenant_id` to `LEGACY_NAMESPACE`, `quotas = None`.
     - Call `state.usage.query_usage(&target_tenant, req.from_unix_secs, req.to_unix_secs, req.limit_buckets)` inside `spawn_blocking`, populate `current_private_cas_bytes`, `current_private_cas_blobs`, `current_session_pinned_bytes` (`state.session_lease_pinned_bytes_in(&target_tenant)`), `current_active_jobs` (`state.tenant_active_job_count(&target_tenant)`), `quotas`.
   - Mount `UsageServiceServer` with `auth_interceptor` in `serve_coordinator_on_listener`.
   - **Fail-fast `/metrics` bind in `serve_coordinator_on_listener`:** when `let Some(ref addr) = state.config.metrics_listen_addr`, call `let metrics_listener = tokio::net::TcpListener::bind(addr).await?;` and `state.set_metrics_local_addr(metrics_listener.local_addr()?);` BEFORE serving gRPC so bind errors fail Coordinator startup immediately and tests using `"127.0.0.1:0"` can read `state.metrics_local_addr()`; compute `legacy_token_sha256` once (if `!state.is_multi_tenant()` and `state.config.auth_token_file` is `Some(p)`, load via `crate::transport::load_auth_token_file(p)?` and SHA-256 hash it); spawn `serve_metrics_http(metrics_listener, Arc::clone(&state), legacy_token_sha256)` inside a `TaskAbortGuard`.
   - In the background reaper loop (`serve_coordinator_on_listener`): every 5 seconds run `state.usage.flush()` and `state.sweep_all_tenant_private_cas_quotas()` inside `spawn_blocking`.
   - **TOCTOU-free pin-across-record & awaited soft-LRU quota enforcement:**
     - In `upload_blob` (`ActiveBlobUpload::commit_and_pin`), `batch_upload_blobs`, `upload_blob_live`, `put_c_object_result` inline, AND `ingest_inline_blobs_blocking` (`service.rs:372–373`, replacing `put_bytes` + `pin` with `cas.put_bytes_and_pin(Some(&digest), false, &raw, CAS_PIN_GRACE)?.1`): hold the `PinGuard` from `commit_and_pin` / `put_bytes_and_pin` until AFTER `vis.record_blob` / `vis.record_blobs_batch` succeeds!
     - Register tenant private CAS quota via `state.register_tenant_cas_quota(ns, q.max_private_cas_bytes)` at all tenant write RPC entry points (`upload_blob`, `batch_upload_blobs`, `put_c_object_result`, `execute`, `execute_shards`).
     - Change `handle_w0_terminal_event` (`service.rs:3278`) parameter `state: &CoordinatorState` → `state: &Arc<CoordinatorState>` (callers in `run_sharded_attempt` already hold `&Arc<CoordinatorState>`).
     - Add `async fn post_record_visibility_quota_check(state: &Arc<CoordinatorState>, namespace: &str, skip_digests: Vec<String>)`: reads `current_bytes = vis.namespace_stats(namespace).1`, calls `state.usage.record_peak_private_cas_bytes(namespace, current_bytes)`, and if `let Some(limit) = state.tenant_cas_quota(namespace)` with `limit > 0 && current_bytes > limit`, awaits `tokio::task::spawn_blocking(move || state_c.enforce_tenant_private_cas_quota(&ns_c, limit, &skip_refs)).await`! Call `.await` right after EVERY visibility write (`upload_blob`, `batch_upload_blobs`, `put_c_object_result`, `upload_blob_live` for each bound namespace, `record_ingested_inline_blobs`, and all completion paths)!
   - **Metering wiring across RPCs:**
     - `try_lookup_single_key` (`service.rs:555–587`, NOT `try_lookup_single_key_in`): return `Option<(ActionResult, Vec<InlineBlob>, bool /* is_public_hit */)>`; `lookup_action_cache_entry` records `state.usage.record_ac_hit(caller_namespace, is_public)` on hit and `state.usage.record_ac_miss(caller_namespace)` on ALL miss paths (including early `is_linked_binary && max_cached_binary_bytes == 0` at `service.rs:600–603`!).
     - `get_c_object_result`: on hit, call `state.usage.record_c_ac_hit(ns)`.
     - Client CAS uploads (`cas_upload_bytes`, strictly client uploads — NEVER worker inline outputs!): record `state.usage.record_cas_upload(ns, bytes)` directly at `upload_blob`, `batch_upload_blobs`, `put_c_object_result` inline, and the 2 client inline-input sites (`service.rs:2777` and `4662` — pass explicit `is_client_upload: bool` to `record_ingested_inline_blobs`!).
     - Client CAS downloads (`cas_download_bytes`): track total uncompressed logical bytes (`chunk.raw_len as u64`) delivered across ALL 3 `BlobStreamSource` arms (`Hot`, `Disk`, `Live` including `stream_remaining_from_committed_cas`) in `stream_blob_source`, and for `Tenant`/`Prewarmer`/`Legacy` (NOT `Worker`) call `state.usage.record_cas_download(ns, bytes)` in `download_blob` and `batch_download_blobs`!
     - Execution metering (`remote_cpu_ms` & `remote_wall_ms`):
       - `run_execute_task`: on terminal `JobCompleted`, `record_job(ns, result.exit_code != 0, duration_ms.saturating_mul(u64::from(assigned_parallel_frontend_threads.max(1))), duration_ms)`; on terminal failure, `record_job(ns, true, 0, 0)`.
       - `run_bitcode_sharded_attempt`: accumulate peer `BitcodeCguDone.duration_ms` in `Arc<AtomicU64>` across broker tasks; on shard-0 completion, `remote_cpu_ms = peer_ms + duration_ms * shard0_threads.max(1)`, `remote_wall_ms = duration_ms`.
       - `run_sharded_attempt` / `handle_w0_terminal_event` & `run_execute_shards_task`: accumulate shard `duration_ms` into `remote_cpu_ms` and wall elapsed into `remote_wall_ms`.
     - `find_missing_and_pin_blobs` & `pin_manifest_inputs_with_crates_io_fallback`: call `fetcher.fetch_missing_for_namespace(..., Some(namespace))`.
     - `run_execute_task`: use `state.try_register_queue_waiter_with_access(...)`; on `None` (tenant wait queue full), emit `UnavailableReason("tenant wait queue full")` cleanly!
   - **Update `tests/m9a1_multitenant_auth_e2e.rs` (`lines 968–969`):**
     - After Tenant `acme`'s cold build, assert `assert_eq!(tenant_status.action_cache_hits, 0);` and `assert!(tenant_status.action_cache_misses > 0 && tenant_status.action_cache_misses <= admin_status.action_cache_misses);`!

2. **`src/coordinator/admin_cli.rs`, `src/cli.rs`, `src/main.rs`:**
   - Add `"usage"` to `KNOWN_SUBCOMMANDS` in `src/cli.rs`!
   - Add `#[arg(long)] metrics_listen: Option<String>` to `Command::Coordinator` (update exhaustive test in `src/cli.rs`; in `main.rs`, normalize empty → `None` and validate `SocketAddr` when `Some`).
   - Add `Command::Usage { coordinator: Option<String>, tls_ca_cert: Option<PathBuf>, auth_token_file: Option<PathBuf>, tenant_id: Option<String>, days: Option<u64>, json: bool }` to `src/cli.rs` and wire in `src/main.rs` (clearing `auth_token_env` when `--auth-token-file` is passed, mirroring `Command::Whoami`).
   - In `src/coordinator/admin_cli.rs`:
     - Exact `--days` semantics: default `7`, validate `(1..=90)` (erroring on `0` or `> 90`); compute `from_unix_secs = Some(now_unix_secs.saturating_sub(days * 86_400))`, `to_unix_secs = None`, `limit_buckets = (days * 24) as u32`.
     - Exact `--json` DTO schema:
       ```rust
       #[derive(serde::Serialize)]
       struct UsageBucketJson {
           bucket_start_unix_secs: u64,
           jobs_executed: u64,
           jobs_failed: u64,
           remote_cpu_ms: u64,
           remote_wall_ms: u64,
           private_ac_hits: u64,
           public_ac_hits: u64,
           ac_misses: u64,
           c_ac_hits: u64,
           cas_upload_bytes: u64,
           cas_download_bytes: u64,
           peak_private_cas_bytes: u64,
       }

       #[derive(serde::Serialize)]
       struct UsageResponseJson {
           tenant_id: String,
           totals: UsageBucketJson,
           buckets: Vec<UsageBucketJson>,
           current_private_cas_bytes: u64,
           current_private_cas_blobs: u64,
           current_session_pinned_bytes: u64,
           current_active_jobs: u32,
           quotas: Option<TenantQuotasJson>,
       }
       ```
     - Implement `pub async fn run_usage(config: &Config, tenant_id: Option<String>, days: Option<u64>, json: bool) -> anyhow::Result<()>` + human-readable `format_usage_response(&resp)`.

**Steps:**
1. Wire `UsageServiceImpl`, fail-fast `/metrics` listener, reaper flush/sweep, pin-across-record, awaited soft-LRU, metering, `crates.io` tenant caps, and queue-full handling in `src/coordinator/service.rs`.
2. Update `tests/m9a1_multitenant_auth_e2e.rs` lines `968–969`.
3. Add `many-rusts usage` and `--metrics-listen` in `src/cli.rs`, `src/main.rs`, and `src/coordinator/admin_cli.rs`.
4. Add unit tests in `src/coordinator/service.rs` and `src/cli.rs`.

**Tests:**
- `coordinator::service::tests::usage_service_role_scoping_and_metering_counters`
- `cli::tests::cli_parses_usage_and_coordinator_metrics_listen`

**Done when:**
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --lib cli::tests` passes.
- `cargo test --test m9a1_multitenant_auth_e2e --test m9a2_multitenant_storage_isolation_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9d: wire UsageService, per-tenant metering, soft-LRU eviction, crates.io limits, metrics, and usage CLI`

---

## Phase 9d.5 — End-to-End Fair-Share, Quota, Soft-LRU, Metering & Prometheus `/metrics` Tests

**Goal:** Prove end-to-end over HTTPS multi-tenant gRPC that Option A weighted fair-share scheduling, burst/queue caps, soft private CAS LRU eviction, `crates.io` fetch rate limiting, durable `UsageService::GetUsage` + `many-rusts usage --json`, and Admin-gated `/metrics` all work cleanly.

**Edit:**
- `tests/m9d_fair_share_quotas_and_metering_e2e.rs` (new)

**Steps:**
1. Create `tests/m9d_fair_share_quotas_and_metering_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (setting `require_sandboxed_workers: Some(false)` so it runs cleanly on both `precision-5770-vm` and `big-server-vm`).
2. Implement **4 concrete E2E tests:**
   - **`m9d_e2e_weighted_fair_share_and_burst_cap_under_contention`:**
     - Provision Starter (`weight=1, max_concurrent_jobs=2`) and Pro (`weight=4, max_concurrent_jobs=8`) tenants on a Coordinator with a controlled 4-slot mock worker.
     - Prove: (a) Starter bursts up to its cap of 2 while 3rd concurrent job waits in queue, (b) under contention with both Starter and Pro flooding queued jobs (Starter spoofing `estimated_duration_ms = u64::MAX`), Pro receives strictly more dispatches (~4:1 ratio) than Starter, and (c) exceeding `max_queued_jobs_per_tenant` returns `UnavailableReason` cleanly.
   - **`m9d_e2e_soft_private_cas_lru_eviction_never_fails_builds_and_preserves_public`:**
     - Provision Tenant A with `max_private_cas_bytes = 128 KiB` and a `Prewarmer` uploading `64 KiB` `D_pub`.
     - Tenant A uploads `4 × 48 KiB` private blobs (`192 KiB > 128 KiB`): assert every upload succeeds (never fails!), oldest unpinned private blob is evicted from Tenant A's visibility (and disk), newest blobs remain readable, `D_pub` stays intact, and a pinned blob is spared during eviction!
   - **`m9d_e2e_crates_io_per_tenant_fetch_rate_cap_falls_back_cleanly`:**
     - Coordinator with `crates_io_max_fetches_per_min_per_tenant = 2` pointing to a local mock HTTP server; Tenant A sends 4 hints -> at most 2 outbound HTTP fetches occur for Tenant A (others omitted cleanly without error), while Tenant B still gets its own 2-fetch budget!
   - **`m9d_e2e_usage_service_cli_persistence_and_admin_prometheus_metrics`:**
     - Run a real remote cold build + warm AC hit + `PutCObjectResult`/`GetCObjectResult` + explicit `DownloadBlob` (guaranteeing non-inline CAS download traffic!) for Tenant A (`acme`) on an HTTPS multi-tenant Coordinator with `metrics_listen_addr` enabled.
     - Assert `UsageService::GetUsage` (both via gRPC AND via `many-rusts usage --json` CLI parsing `UsageResponseJson`!) reports `jobs_executed > 0`, `remote_cpu_ms > 0`, `remote_wall_ms > 0`, `private_ac_hits > 0`, `ac_misses > 0`, `c_ac_hits > 0`, `cas_upload_bytes > 0`, `cas_download_bytes > 0`, and rejects Tenant A querying Tenant B (`Code::PermissionDenied`) while Admin can query Tenant A!
     - Reopen Coordinator on the same `data_dir` and assert `usage.db` totals persisted across restart!
     - Fetch HTTP `GET /metrics`: assert unauthenticated → `401`, Tenant token → `403`, Admin token → `200 OK` containing `many_rusts_tenant_remote_cpu_ms_total{tenant="acme"}` and `many_rusts_workers_connected`!

**Tests:**
- All 4 tests in `tests/m9d_fair_share_quotas_and_metering_e2e.rs`.

**Done when:**
- `cargo test --test m9d_fair_share_quotas_and_metering_e2e` passes (4/4) on `precision-5770-vm`.
- `cargo test --lib` + M8 + M9a-1 + M9a-2 + M9b-1 + M9d E2E regression suite + `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `m9d: add E2E tests for weighted fair-share scheduling, soft-LRU quotas, usage rollups, and Prometheus metrics`
