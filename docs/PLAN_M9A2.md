# Plan M9a-2 — Tenant-Partitioned Storage, Proof-of-Possession CAS, Output Provenance & Session Isolation

## Summary

Milestone M9a-2 enforces strict multi-tenant data isolation across Coordinator storage and caching without duplicating physical blobs on disk. It partitions SQLite `action_cache` and `c_action_cache` by `namespace` (with zero-loss legacy migration), introduces a durable SQLite + in-memory `CasVisibilityStore` (`cas-visibility.db`) synced with `CasStore` physical eviction and protected `"public"` capacity reservation, enforces Proof-of-Possession visibility uniformly across all 7 blob-referencing RPCs (`FindMissingBlobs`, `PrepareAction`, `DownloadBlob`, `BatchDownloadBlobs`, `Execute`, `ExecuteShards`, `PutCObjectResult`) plus `GetActionResult`/`GetCObjectResult`, fixes `CratesIoFetcher`'s pre-fetch shortcuts to check `"public"` visibility instead of raw physical CAS, adds worker CAS download scoping and verified-PoP `worker_token_id` output provenance checks, isolates concurrent `LiveUploadRegistry` streams per uploader without cross-worker/cross-tenant piggybacking or failover leaks, scopes session leases to `(namespace, session_id)` with per-tenant session count and pinned-byte limits, and surfaces real per-tenant CAS/AC counts in `GetClusterStatus`.

## Prerequisites

- Base commit: `9dc177d` (`main`, post-M9a-1 + website brand rename).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §2, §3.2, §4 (D11, D12), §6 (M9a-2)
- `src/action_cache.rs` (entire file, lines 1–392)
- `src/cas.rs` (lines 55–275, 290–380, 530–585, 655–765, 1228–1343)
- `src/config.rs` (lines 110–175, 470–620)
- `src/coordinator/auth.rs` (lines 185–230, 442–462)
- `src/coordinator/crates_io.rs` (lines 250–516)
- `src/coordinator/state.rs` (lines 25–355, 580–665, 780–960, 1680–1760, 2205–2420)
- `src/coordinator/service.rs`:
  - Helpers: `verify_and_pin_outputs` / `verify_and_pin_outputs_or_live` (`149–186`), `ingest_inline_blobs_blocking` (`244–267`), `try_lookup_single_key` / `lookup_action_cache_entry` (`392–499`), `find_missing_and_pin_blobs` (`547–581`), `prepare_blob_stream_source` (`1244–1286`), `stream_blob_source` (`1288–1460`), `pin_manifest_inputs_with_crates_io_fallback` (`1862–1883`)
  - `CasServiceImpl` (`583–1072`)
  - `ExecutionServiceImpl` (`1885–2341`, `run_execute_shards_task` `2343–2753`, `handle_w0_terminal_event` `2810–2972`, `run_bitcode_sharded_attempt` `3005–3465`, `run_sharded_attempt` `3468–3848`, `run_execute_task` `3850–4598`)
  - Unit tests calling `verify_and_pin_outputs*`: `11065–11125`
- `tests/m9a1_multitenant_auth_e2e.rs` (lines 935–965)

## What it is, and what it is not

**What works when done:**
- Tenant A and Tenant B sharing one multi-tenant Coordinator cannot probe, read, size-check, or poison each other's blobs, Rust Action Cache entries, C Action Cache entries, live uploads, or session leases.
- Physical CAS deduplicates identical blobs on disk (uploading bytes already on disk verifies BLAKE3 Proof-of-Possession and records `(caller_namespace, digest)` without duplicating storage).
- `CratesIoFetcher` never short-circuits on non-public physical CAS blobs; only verified `static.crates.io` bundles enter `"public"`.
- Workers can download only active-job input/intermediate digests (and `"public"` blobs), and non-inline worker output digests require verified-PoP `worker_token_id` upload provenance (or prior visibility to `caller_namespace`/`"public"`, or an active live upload owned strictly by that assigned worker).
- `CasStore` physical eviction atomically prunes evicted digests from `CasVisibilityStore` and `HotChunkCache`, and prioritizes evicting private blobs before reserved `"public"` capacity (`cas_public_reserved_bytes`).
- Legacy single-token and unauthenticated LAN modes behave identically to pre-M9a-2 (all operations use `LEGACY_NAMESPACE`).

**Out of scope:**
- Worker `bwrap` OS sandboxing and server-side arg/env allowlist (M9b-1 / M9b-2).
- `many-rusts prewarm` CLI & D17 ActionKey `v3` canonicalization (M9c, deferred).
- Weighted fair-share scheduling, per-tenant private CAS soft-LRU eviction enforcement (including `delete_if_unpinned`, `remove_namespace_digest`, `is_unreferenced`), and SQLite usage rollups (M9d).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D11** | Physical CAS deduplication + durable `(namespace, digest)` visibility index with Proof-of-Possession across all blob-referencing RPCs, worker output provenance (`worker_token_id`), eviction sync, and reserved `"public"` capacity budget. |
| **D12** | `c_action_cache` is strictly tenant-private (no `"public"` tier); Rust `action_cache` reads private-then-public and writes strictly to caller namespace. |

## Versions

No new dependencies are added in M9a-2 (reuses existing `rusqlite`, `blake3`, `anyhow`, `tokio`, `tonic`).

## Phase dependency graph

```
Phase 9a2.1 (src/action_cache.rs, src/cas.rs)     Phase 9a2.2 (src/config.rs, src/coordinator/auth.rs, cas_visibility.rs, mod.rs)
                      │                                                      │
                      └──────────────────────────┬───────────────────────────┘
                                                 ▼
                           Phase 9a2.3 (src/coordinator/crates_io.rs, src/coordinator/state.rs)
                                                 │
                                                 ▼
                           Phase 9a2.4 (src/coordinator/service.rs, tests/m9a1_multitenant_auth_e2e.rs)
                                                 │
                                                 ▼
                           Phase 9a2.5 (tests/m9a2_multitenant_storage_isolation_e2e.rs)
```

Phases **9a2.1** and **9a2.2** have completely disjoint **Edit** lists and run in **parallel** from `HEAD` (`9dc177d`).

---

## Phase 9a2.1 — Namespace-Partitioned `ActionCache` & Eviction-Hook / Tiered `CasStore`

*(Runs in parallel with Phase 9a2.2.)*

**Goal:** Partition `action_cache` and `c_action_cache` by `namespace` (with transparent zero-loss legacy migration), and add eviction callbacks, protected-`"public"` eviction priority, and `all_digests()` to `CasStore`.

**Edit:**
- `src/action_cache.rs`
- `src/cas.rs`

**Contracts:**

1. **`src/action_cache.rs`:**
   - Public constants:
     ```rust
     pub const LEGACY_NAMESPACE: &str = "legacy";
     pub const PUBLIC_NAMESPACE: &str = "public";
     ```
   - Schema (created fresh or migrated from v1 on `ActionCache::open`):
     ```sql
     CREATE TABLE IF NOT EXISTS action_cache (
         namespace TEXT NOT NULL DEFAULT 'legacy',
         action_key TEXT NOT NULL,
         result_proto BLOB NOT NULL,
         metadata_bytes INTEGER NOT NULL,
         last_accessed_ns INTEGER NOT NULL,
         PRIMARY KEY (namespace, action_key)
     );
     CREATE INDEX IF NOT EXISTS idx_action_cache_lru
         ON action_cache(last_accessed_ns);
     CREATE INDEX IF NOT EXISTS idx_action_cache_ns_lru
         ON action_cache(namespace, last_accessed_ns);

     CREATE TABLE IF NOT EXISTS c_action_cache (
         namespace TEXT NOT NULL DEFAULT 'legacy',
         cache_key TEXT NOT NULL,
         result_proto BLOB NOT NULL,
         metadata_bytes INTEGER NOT NULL,
         last_accessed_ns INTEGER NOT NULL,
         PRIMARY KEY (namespace, cache_key)
     );
     CREATE INDEX IF NOT EXISTS idx_c_action_cache_lru
         ON c_action_cache(last_accessed_ns);
     CREATE INDEX IF NOT EXISTS idx_c_action_cache_ns_lru
         ON c_action_cache(namespace, last_accessed_ns);
     ```
   - **Zero-loss migration in `ActionCache::open`:**
     - For each table (`action_cache` with key col `action_key`, `c_action_cache` with key col `cache_key`), query `PRAGMA table_info(<table>)`.
     - If the table already exists AND has no `namespace` column, run a single SQLite transaction:
       1. `ALTER TABLE <table> RENAME TO <table>_v1_migrating;`
       2. `CREATE TABLE <table> (namespace TEXT NOT NULL DEFAULT 'legacy', <key_col> TEXT NOT NULL, result_proto BLOB NOT NULL, metadata_bytes INTEGER NOT NULL, last_accessed_ns INTEGER NOT NULL, PRIMARY KEY (namespace, <key_col>));`
       3. `INSERT INTO <table> (namespace, <key_col>, result_proto, metadata_bytes, last_accessed_ns) SELECT 'legacy', <key_col>, result_proto, metadata_bytes, last_accessed_ns FROM <table>_v1_migrating;`
       4. `DROP TABLE <table>_v1_migrating;` (which also drops the v1 `idx_<table>_lru` index attached to the renamed table).
     - **AFTER** the migration block (and after `DROP TABLE <table>_v1_migrating`), run `CREATE TABLE IF NOT EXISTS ...` and `CREATE INDEX IF NOT EXISTS idx_<table>_lru ...` + `CREATE INDEX IF NOT EXISTS idx_<table>_ns_lru ...` so both indexes are guaranteed to exist on the live table!
   - New namespace-aware public methods:
     ```rust
     pub fn get_in(&self, namespace: &str, action_key: &str) -> anyhow::Result<Option<ActionResult>>;
     pub fn put_in(&self, namespace: &str, action_key: &str, result: &ActionResult) -> anyhow::Result<()>;
     pub fn delete_in(&self, namespace: &str, action_key: &str) -> anyhow::Result<()>;
     pub fn entry_count_in(&self, namespace: &str) -> anyhow::Result<u64>;
     pub fn get_c_object_in(&self, namespace: &str, cache_key: &str) -> anyhow::Result<Option<CObjectResult>>;
     pub fn put_c_object_in(&self, namespace: &str, cache_key: &str, result: &CObjectResult) -> anyhow::Result<()>;
     pub fn delete_c_object_in(&self, namespace: &str, cache_key: &str) -> anyhow::Result<()>;
     ```
   - Keep ALL existing methods (`get`, `put`, `delete`, `get_c_object`, `put_c_object`, `delete_c_object`) delegating to `LEGACY_NAMESPACE`. Keep `entry_count()` and `c_entry_count()` returning total row count across all namespaces (identical in legacy mode where all rows are `'legacy'` and used for Admin global `ClusterStatus`), while `entry_count_in(ns)` returns strictly `WHERE namespace = ?1`.
   - Eviction in `put_raw(spec, namespace, key, bytes)`:
     - Select victim with:
       - For `spec.table == "action_cache"`: `SELECT namespace, action_key, metadata_bytes FROM action_cache ORDER BY (namespace = 'public') ASC, last_accessed_ns ASC, namespace ASC, action_key ASC LIMIT 1` (evicts private tenant entries before `'public'` entries).
       - For `spec.table == "c_action_cache"`: `SELECT namespace, cache_key, metadata_bytes FROM c_action_cache ORDER BY last_accessed_ns ASC, namespace ASC, cache_key ASC LIMIT 1`.
     - Delete victim with two-column key: `DELETE FROM {} WHERE namespace = ?1 AND {} = ?2`.

2. **`src/cas.rs`:**
   - Hook type aliases:
     ```rust
     pub type CasEvictionHook = Arc<dyn Fn(&[String]) + Send + Sync>;
     pub type CasProtectedPredicate = Arc<dyn Fn(&str) -> bool + Send + Sync>;
     ```
   - Add inside `CasStore`:
     - `eviction_hook: Mutex<Option<CasEvictionHook>>`
     - `protected_policy: Mutex<Option<(CasProtectedPredicate, u64)>>` (`(is_protected_digest, reserved_bytes)`)
     - Implement manual `impl fmt::Debug for CasStore` (printing `root`, `mode`, `max_bytes`, `has_eviction_hook`, `has_protected_policy`) so closures do not break `Debug`.
   - New public methods on `CasStore`:
     ```rust
     pub fn set_eviction_hook(&self, hook: CasEvictionHook);
     pub fn set_protected_policy(&self, predicate: CasProtectedPredicate, reserved_bytes: u64);
     pub fn all_digests(&self) -> HashSet<String>;
     ```
   - Lock ordering & eviction notifications:
     - Helper `fn snapshot_protected_policy(&self) -> Option<(CasProtectedPredicate, u64)>` acquires `self.protected_policy` **BEFORE** locking `self.inner` in ALL 5 eviction callers (`CasWriter::commit`, `put_bytes`, `put_verified_file`, `evict_if_needed`, `evict_to_bytes_at`) — zero nested locks!
     - Helper `fn notify_evicted(&self, digests: &[String])`: if `!digests.is_empty()`, clones the `Option<CasEvictionHook>` under `self.eviction_hook`, drops that lock, and invokes `hook(digests)` **AFTER `self.inner` lock is dropped** (zero lock-order cycle with `CasVisibilityStore` or `HotChunkCache`!).
     - Change `evict_to_bytes_locked` (and `evict_if_needed_locked`) to accept `protected_policy: Option<&(CasProtectedPredicate, u64)>` and return `Vec<String>` (`evicted_digests`), where `evicted_digests.len() as u64` preserves the exact existing **evicted blob count** (`u64`) return value of `evict_if_needed`, `evict_to_bytes`, and `evict_to_bytes_at`! Every caller calls `self.notify_evicted(&evicted_digests)` immediately after dropping `self.inner`.
     - Stale-on-disk cleanup notifications (all invoked outside `self.inner` lock):
       - `pin_with_size`, `read_bytes`: when a missing-on-disk entry is removed, notify `self.notify_evicted(&[key.digest.clone()])` after dropping `self.inner`.
       - `contains_and_touch_locked`: returns `(bool, Option<String>)` (`(exists, stale_removed_digest)`); `contains_and_touch` notifies immediately outside lock, and `find_missing` (`cas.rs:311–327`) collects all `stale_removed` digests across its loop and calls `self.notify_evicted(&stale)` once after dropping `self.inner`.
       - `commit_temp_file_locked` (`cas.rs:689–716`): returns `Result<Vec<String>, (CasError, Option<String>)>` (or populates an out-vec `evicted_digests: &mut Vec<String>`): **CRITICAL** — if `inner.entries.remove(key)` ran because `final_path.is_file()` was false and `fs::rename(tmp_path, final_path)` **succeeds**, do **NOT** push `key.digest` into `evicted_digests` (the blob is live on disk now; only push blobs evicted by `evict_if_needed_locked`)! Only push `key.digest` as evicted if `fs::rename` returns `Err` after `inner.entries.remove(key)` removed the stale entry!
   - Protected-`"public"` eviction priority inside `evict_to_bytes_locked`:
     - Compute `protected_total_bytes` across ALL entries in `inner.entries` matching `is_protected(&k.digest)`.
     - Partition eligible unpinned & past-grace candidates into `unprotected` and `protected`, each sorted by `last_used_seq ASC`.
     - Pass 1: evict oldest candidates from `unprotected` while `inner.total_bytes > target_bytes`.
     - Pass 2: if `inner.total_bytes > target_bytes`, evict oldest candidates from `protected` while `inner.total_bytes > target_bytes && protected_total_bytes > reserved_bytes` (decrementing `protected_total_bytes = protected_total_bytes.saturating_sub(size_bytes)` on each evicted protected blob, stopping as soon as `protected_total_bytes <= reserved_bytes`).

**Steps:**
1. Update `src/action_cache.rs` with `(namespace, key)` schema, automatic v1→v2 migration (creating indexes after `DROP TABLE`), `*_in` methods, protected-`'public'` AC eviction ordering, and unit tests.
2. Update `src/cas.rs` with `CasEvictionHook`, `CasProtectedPredicate`, manual `Debug`, `all_digests`, protected-tier eviction priority, out-of-lock hook firing across all eviction and stale-cleanup paths (preserving exact evicted-blob-count `u64` returns and never notifying live re-committed digests in `commit_temp_file_locked`), and unit tests.

**Tests:**
- `action_cache::tests::namespace_isolation_and_v1_schema_migration`: creates an old v1 schema DB with raw SQL (including old `idx_action_cache_lru` and `idx_c_action_cache_lru`), reopens via `ActionCache::open`, verifies existing rows survive in `LEGACY_NAMESPACE`, verifies both `idx_action_cache_lru` and `idx_action_cache_ns_lru` (and `c_action_cache` equivalents) exist via `sqlite_master`, verifies Tenant A & Tenant B entries with identical keys are isolated in both tables, verifies `'public'` AC rows survive private eviction churn, and verifies `entry_count_in`.
- `cas::tests::cas_eviction_hook_protected_public_budget_and_stale_cleanup`: registers an eviction hook + `is_protected` predicate + `reserved_bytes`, inserts protected blobs within budget + private blobs exceeding `max_bytes`, asserts private blobs are evicted first, `evict_to_bytes_at` returns exact evicted blob count, protected blobs remain intact, hook receives exact evicted digests (outside lock, no deadlock even when hook calls back into `CasStore::all_digests()`), and unlinking a file on disk + calling `pin_with_size` / `find_missing` fires the eviction hook while re-putting an unlinked file via `put_bytes` does NOT fire the hook for that live digest.

**Done when:**
- `cargo test --lib action_cache::tests` passes.
- `cargo test --lib cas::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9a2: partition ActionCache by namespace and add CasStore eviction hooks and public budget`

---

## Phase 9a2.2 — `CasVisibilityStore`, Reserved `"legacy"` Tenant Validation & Storage Config

*(Runs in parallel with Phase 9a2.1.)*

**Goal:** Add `CoordinatorConfig` storage/session-limit fields, reserve `"legacy"` in `auth.rs`, and implement the durable SQLite + in-memory `CasVisibilityStore` in `src/coordinator/cas_visibility.rs`.

**Edit:**
- `src/config.rs`
- `src/coordinator/auth.rs`
- `src/coordinator/cas_visibility.rs` (new)
- `src/coordinator/mod.rs`

**Contracts:**

1. **`src/config.rs`:**
   - Constants:
     ```rust
     pub const DEFAULT_CAS_PUBLIC_RESERVED_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
     pub const DEFAULT_MAX_SESSIONS_PER_TENANT: usize = 64;
     ```
   - Add to `CoordinatorConfig` (with `Default`):
     ```rust
     pub cas_public_reserved_bytes: u64,    // default: DEFAULT_CAS_PUBLIC_RESERVED_BYTES
     pub max_sessions_per_tenant: usize,    // default: DEFAULT_MAX_SESSIONS_PER_TENANT
     ```
   - Env overrides in `Config::load_with_env`:
     - `MANY_RUSTS_COORDINATOR_CAS_PUBLIC_RESERVED_BYTES` (`u64`)
     - `MANY_RUSTS_COORDINATOR_MAX_SESSIONS_PER_TENANT` (`usize`, validated `>= 1`)
   - Validation in `Config::load_with_env`:
     `anyhow::ensure!(config.coordinator.max_sessions_per_tenant >= 1, "coordinator.max_sessions_per_tenant must be >= 1");`
   - Path helper on `Config`:
     ```rust
     pub fn coordinator_cas_visibility_path(&self) -> PathBuf {
         self.resolved_data_dir()
             .join("coordinator")
             .join("cas-visibility.db")
     }
     ```

2. **`src/coordinator/auth.rs`:**
   - In `validate_tenant_id` (`lines 442–462`), reserve `"legacy"` (case-insensitive) alongside `"public"`:
     ```rust
     if id.eq_ignore_ascii_case("public") || id.eq_ignore_ascii_case("legacy") {
         return Err(TokenStoreError::InvalidArgument(format!(
             "tenant_id {id:?} is reserved and cannot be used"
         )));
     }
     ```

3. **`src/coordinator/cas_visibility.rs`:**
   - Define local constant `const PUBLIC_NAMESPACE: &str = "public";` (do **not** import from `crate::action_cache` here because Phase 9a2.1 runs in parallel!).
   - SQLite schema (`WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, pre-created `0o600` on Unix):
     ```sql
     CREATE TABLE IF NOT EXISTS cas_visibility (
         namespace TEXT NOT NULL,
         digest TEXT NOT NULL,
         size_bytes INTEGER NOT NULL,
         last_accessed_ns INTEGER NOT NULL,
         PRIMARY KEY (namespace, digest)
     );
     CREATE INDEX IF NOT EXISTS idx_cas_visibility_digest ON cas_visibility(digest);
     CREATE INDEX IF NOT EXISTS idx_cas_visibility_ns_lru ON cas_visibility(namespace, last_accessed_ns);
     ```
   - In-memory `RwLock<VisibilityCache>` storing:
     - `by_digest: HashMap<String, HashSet<String>>` (digest → set of namespaces)
     - `ns_stats: HashMap<String, (u64, u64)>` (`namespace -> (blob_count, total_bytes)`)
     - `ns_blob_sizes: HashMap<(String, String), u64>` (used to guarantee idempotent duplicate inserts and accurate decrement on eviction!)
   - Strict lock ordering: always acquire `db: Mutex<Connection>` BEFORE `cache: RwLock<VisibilityCache>` on writes; reads only acquire `cache.read()`.
   - Redacted `impl fmt::Debug for CasVisibilityStore` (prints tracked digest/namespace counts).
   - Public methods (every method has a live non-test caller in M9a-2):
     ```rust
     pub fn open(path: &Path) -> anyhow::Result<Arc<Self>>;
     /// Prunes all rows whose `digest` is not in `live_digests`; returns number of pruned `(namespace, digest)` rows.
     pub fn reconcile_with_cas(&self, live_digests: &HashSet<String>) -> anyhow::Result<usize>;
     /// Returns `false` if `namespace.is_empty()`. Otherwise returns `true` iff `(namespace, digest)` OR `("public", digest)` is tracked.
     pub fn is_visible(&self, namespace: &str, digest: &str) -> bool;
     /// Returns `true` iff `("public", digest)` is tracked.
     pub fn is_public(&self, digest: &str) -> bool;
     /// Records `(namespace, digest, size_bytes)`. Duplicate `(namespace, digest)` updates `last_accessed_ns` without double-counting `ns_stats` (if size differs, adjusts `ns_stats` delta). Rejects empty `namespace` or `size_bytes > i64::MAX as u64`.
     pub fn record_blob(&self, namespace: &str, digest: &str, size_bytes: u64) -> anyhow::Result<()>;
     /// Records a batch of `(digest, size_bytes)` in a single SQLite transaction.
     pub fn record_blobs_batch(&self, namespace: &str, blobs: &[(String, u64)]) -> anyhow::Result<()>;
     /// Deletes all visibility rows for any digest in `digests` in a single transaction, updating `ns_stats`; returns number of deleted rows.
     pub fn remove_evicted_digests(&self, digests: &[String]) -> anyhow::Result<usize>;
     /// Returns `(blob_count, total_bytes)` strictly for `namespace` (not including `"public"` unless `namespace == "public"`).
     pub fn namespace_stats(&self, namespace: &str) -> (u64, u64);
     ```
   - Export `pub mod cas_visibility;` in `src/coordinator/mod.rs`.

**Steps:**
1. Update `src/config.rs` with the new fields, defaults, env overrides, validation, and `coordinator_cas_visibility_path()`.
2. Update `src/coordinator/auth.rs` to reserve `"legacy"` in `validate_tenant_id` (and add a unit test case).
3. Create `src/coordinator/cas_visibility.rs` and export it in `src/coordinator/mod.rs`.
4. Add unit tests in `src/config.rs`, `src/coordinator/auth.rs`, and `src/coordinator/cas_visibility.rs`.

**Tests:**
- `coordinator::cas_visibility::tests::visibility_record_public_reconcile_evict_stats_and_reload`: tests per-tenant visibility isolation, `is_visible("", d) == false`, `"public"` readability for all non-empty tenants, idempotent duplicate `record_blob` / `record_blobs_batch` keeping `namespace_stats` exact, `reconcile_with_cas` pruning stale rows, `remove_evicted_digests`, `0o600` file permissions on Unix, and SQLite reload persistence.
- `coordinator::auth::tests::validate_tenant_id_rejects_reserved_legacy_and_public`.

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo test --lib coordinator::auth::tests` passes.
- `cargo test --lib coordinator::cas_visibility::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9a2: add durable CasVisibilityStore, reserve legacy tenant_id, and add storage config`

---

## Phase 9a2.3 — `CratesIoFetcher` Anti-Oracle, Per-Uploader `LiveUploadRegistry`, Worker CAS Auth/Provenance & Scoped Leases

**Goal:** Fix `CratesIoFetcher`'s physical-CAS shortcuts to require `"public"` visibility, wire `CasVisibilityStore` + eviction sync + protected `"public"` policy into `CoordinatorState`, isolate concurrent `LiveUploadRegistry` streams per uploader without piggybacking or abort coupling, add worker CAS download authorization & verified-PoP upload provenance tracking, and scope session leases to `(namespace, session_id)`.

**Edit:**
- `src/coordinator/crates_io.rs`
- `src/coordinator/state.rs`

**Contracts:**

1. **`src/coordinator/crates_io.rs`:**
   - Add:
     ```rust
     pub async fn fetch_missing_with_visibility(
         self: &Arc<Self>,
         cas: &Arc<CasStore>,
         missing_digests: &[String],
         hints: &[CratesIoHint],
         pin_grace: Duration,
         cas_visibility: Option<&Arc<CasVisibilityStore>>,
     ) -> HashSet<String>
     ```
     Keep existing `pub async fn fetch_missing(self: &Arc<Self>, ...) -> HashSet<String>` delegating to `fetch_missing_with_visibility(..., None)`.
   - In BOTH short-circuit sites (`fetch_missing` `L317–324` and `run_single_fetch` `L384–389`):
     - Compute `let already_public = cas_visibility.is_none_or(|v| v.is_public(&digest));`
     - Short-circuit ONLY when `already_public && cas.pin(&CasBlobKey::new(&digest, false), pin_grace).is_ok()`!
   - When `run_single_fetch` finishes downloading, SHA-256 + BLAKE3 verifying, and committing `bundle_bytes` via `cas.put_bytes(...)` inside `spawn_blocking`:
     - If `let Some(vis) = cas_visibility`, call `vis.record_blob(crate::action_cache::PUBLIC_NAMESPACE, &expected_bundle_digest, bundle_bytes.len() as u64)?;` (propagating any DB error via `?` so `run_single_fetch` logs the warning and returns `false` rather than telling the client the blob is present when visibility wasn't persisted!).

2. **`src/coordinator/state.rs`:**
   - Add to `CoordinatorState`:
     - `pub cas_visibility: Option<Arc<CasVisibilityStore>>`
     - `worker_cas_auth: Mutex<WorkerCasAuthInner>`
   - Constructor wiring:
     - Replace private `with_crates_io_fetcher_and_auth_store` with public `with_auth_and_visibility` (so `open`, `new`, `with_crates_io_fetcher`, and `with_auth_store` all call it directly with zero dead constructors!):
       ```rust
       pub fn with_auth_and_visibility(
           cas: Arc<CasStore>,
           action_cache: Arc<ActionCache>,
           config: CoordinatorConfig,
           crates_io_fetcher: Option<Arc<CratesIoFetcher>>,
           auth_store: Option<Arc<TokenStore>>,
           cas_visibility: Option<Arc<CasVisibilityStore>>,
       ) -> Arc<Self>
       ```
       Whenever `let Some(vis) = &cas_visibility`:
       - Attach `cas.set_protected_policy(Arc::new(move |d| vis_p.is_public(d)), config.cas_public_reserved_bytes.min(config.cas_max_bytes))`
       - Attach `cas.set_eviction_hook(Arc::new(move |digests| { if let Err(err) = vis_e.remove_evicted_digests(digests) { tracing::warn!(error = %err, "failed to prune evicted digests from cas_visibility"); } for d in digests { hot_e.remove(d); } }))`
     - Keep `new`, `with_crates_io_fetcher`, and `with_auth_store` unchanged in signature (passing `cas_visibility = None`).
     - In `CoordinatorState::open(config: &Config)`:
       - When `config.coordinator.multi_tenant`, open `let vis = CasVisibilityStore::open(&config.coordinator_cas_visibility_path())?;`, call `vis.reconcile_with_cas(&cas.all_digests())?;`, and pass `build_crates_io_fetcher(&config.coordinator)` + `Some(vis)` to `Self::with_auth_and_visibility(...)` (preserving `crates_io_fetcher` wiring)!
   - Update `cluster_status_for_principal` for `AuthPrincipal::Tenant` and `AuthPrincipal::Prewarmer`:
     - Let `ns = match principal { AuthPrincipal::Tenant { tenant_id, .. } => tenant_id.as_str(), AuthPrincipal::Prewarmer { .. } => crate::action_cache::PUBLIC_NAMESPACE, _ => "" };`
     - Set `(cas_blob_count, cas_total_bytes)` from `self.cas_visibility.as_ref().map(|v| v.namespace_stats(ns)).unwrap_or((0, 0))` and `action_cache_entries` from `self.action_cache.entry_count_in(ns).unwrap_or(0)` (keep `action_cache_hits: 0, action_cache_misses: 0` until M9d).
   - **Per-uploader isolated, commit-race-free `LiveUploadRegistry`:**
     - **CRITICAL (Security):** Never merge two workers' `UploadBlobLive` streams into one shared entry! Store `active: Mutex<HashMap<String, Vec<Arc<LiveUploadEntry>>>>` (one isolated `LiveUploadEntry` per upload stream, each with its own immutable `pub uploader_token_id: Option<String>`, its own `tmp_path`, its own ring buffer, and its own `authorized_namespaces: HashSet<String>` + `committing: bool` inside `LiveUploadInner`).
     - `mark_committed` and `mark_aborted` remove ONLY the entry matching `e.upload_id == self.upload_id` from `active.get_mut(&self.digest)` (removing the `digest` key when the `Vec` becomes empty).
     - `pub fn register_for_worker(&self, digest: String, total_size: u64, tmp_path: PathBuf, chunk0: BlobChunk, worker_token_id: Option<String>, initial_namespace: Option<String>) -> Arc<LiveUploadEntry>`:
       - Always creates a fresh `LiveUploadEntry` with immutable `uploader_token_id: worker_token_id` and `authorized_namespaces` initialized with `initial_namespace` (if `Some`), appends it to `active.entry(digest).or_default()`, and returns `entry`.
     - Keep `register(...)` delegating to `register_for_worker(..., None, Some(LEGACY_NAMESPACE.to_string()))` and `get(&self, digest: &str)` returning the most recent active entry for legacy mode.
     - Add methods:
       - `LiveUploadRegistry::verify_and_authorize_for_worker(&self, digest: &str, expected_size: u64, worker_token_ids: &[&str], namespace: &str, multi_tenant: bool) -> bool`:
         - Under `self.active` lock, scans the `Vec<Arc<LiveUploadEntry>>` for `digest` (newest first).
         - Finds an entry where `entry.total_size == expected_size`, AND (`!multi_tenant || entry.uploader_token_id.as_deref().is_some_and(|tid| worker_token_ids.contains(&tid))`), AND locking `entry.inner` shows `!inner.committing && inner.terminal.is_none()`.
         - Inserts `namespace.to_string()` into THAT entry's `inner.authorized_namespaces` and returns `true` (never touching any other worker's live upload!).
       - `LiveUploadRegistry::get_for_namespace(&self, digest: &str, namespace: &str) -> Option<Arc<LiveUploadEntry>>`:
         - Under `self.active` lock, scans the `Vec` for `digest` and returns the first entry where `inner.terminal.is_none() && inner.authorized_namespaces.contains(namespace)`.
       - `LiveUploadEntry::begin_commit_namespaces(&self) -> Vec<String>`:
         - Locks `self.inner`, sets `inner.committing = true`, and returns `inner.authorized_namespaces.iter().cloned().collect()`.
   - **Worker CAS download authorization, verified-PoP upload provenance & disconnect-safe session token map (`WorkerCasAuthInner`):**
     - `active_digests: HashMap<String, HashMap<String, usize>>` (`worker_token_id -> digest -> refcount`)
     - `uploaded_digests: HashMap<String, HashMap<String, Instant>>` (`worker_token_id -> digest -> uploaded_at`; prune entries older than `15 min` and evict oldest if a token exceeds `65,536` digests)
     - `session_owner_tokens: BTreeMap<u64, String>` (`session_id -> worker_token_id`, populated in `register_worker_for_principal` AFTER anti-hijack validation succeeds and AFTER dropping `self.inner` lock whenever `owner_token_id` is `Some`; when length exceeds `8192`, pop oldest via `while map.len() > 4096 { map.pop_first(); }`).
     - Add `pub session_id: u64` and `pub owner_token_id: Option<String>` to `AssignedBitcodeCguTask` (`state.rs:333–338`, never destructured in `service.rs` — only field-accessed — so Phase 9a2.3 compiles cleanly without touching `service.rs`!).
     - RAII `pub struct WorkerDigestLease` dropping refcounts automatically on job end/cancel/panic.
     - Public methods on `CoordinatorState`:
       - `pub fn authorize_worker_digests(self: &Arc<Self>, worker_token_id: &str, digests: &[String]) -> WorkerDigestLease`
       - `pub fn can_worker_download_digest(&self, worker_token_id: &str, digest: &str) -> bool` (true iff `active_digests[worker_token_id]` has `digest` with refcount > 0 OR `cas_visibility.as_ref().is_some_and(|v| v.is_public(digest))`)
       - `pub fn record_worker_uploaded_digest(&self, worker_token_id: &str, digest: &str)`
       - `pub fn verify_worker_output_provenance(&self, worker_token_ids: &[&str], caller_namespace: &str, digest: &str) -> bool` (true iff `!self.is_multi_tenant()` OR `cas_visibility.as_ref().is_some_and(|v| v.is_visible(caller_namespace, digest))` OR any `tid` in `worker_token_ids` has a non-expired `digest` in `uploaded_digests[tid]`)
       - `pub fn worker_owner_token_id_for_session(&self, session_id: u64) -> Option<String>` (reads `session_owner_tokens` — immune to worker-disconnect race!)
   - **Namespace-scoped session leases (`SessionLeaseInner`):**
     - Define error enum:
       ```rust
       #[derive(Debug, Clone, Copy, PartialEq, Eq)]
       pub enum SessionLeaseError {
           EmptySessionId,
           TooLongSessionId,
           InvalidControlChars,
           TenantSessionLimitExceeded,
       }
       ```
     - Key `SessionLeaseInner.sessions` by `(String, String)` (`(namespace, session_id)`).
     - Track per-namespace unique pinned blobs & bytes:
       - `ns_pinned_blobs: HashMap<String, HashMap<String, (u64, usize)>>` (`namespace -> digest -> (size_bytes, ref_count_in_ns)`)
       - `ns_pinned_bytes: HashMap<String, u64>` (`namespace -> total_unique_pinned_bytes_in_ns`)
       - Helper `release_session_digests_locked` decrements both global `pinned_blobs` AND `ns_pinned_blobs[ns]`/`ns_pinned_bytes[ns]` cleanly!
     - `pub fn renew_session_lease_in(&self, namespace: &str, session_id: &str, now: Instant) -> Result<u64, SessionLeaseError>`:
       - Validate `session_id`:
         - `if session_id.is_empty()` → `Err(EmptySessionId)`
         - `if session_id.len() > MAX_SESSION_ID_LEN` (`128` — preserving existing `MAX_SESSION_ID_LEN` constant!) → `Err(TooLongSessionId)`
         - `if session_id.chars().any(|c| c.is_ascii_control())` → `Err(InvalidControlChars)`
       - Collect `let mut freed_guards: Vec<PinnedSessionBlob> = Vec::new();` outside lock:
         - Under `self.session_leases` lock: FIRST reap all expired (`expires_at <= now`) sessions in `namespace` (pushing freed `PinnedSessionBlob`s into `freed_guards`, never dropping them under lock!).
         - Then if `(namespace, session_id)` still exists (active), refresh `expires_at` and set `result = Ok(ttl_secs)`.
         - Else count remaining active sessions in `namespace`: if `active_for_ns >= self.config.max_sessions_per_tenant`, set `result = Err(TenantSessionLimitExceeded)`; otherwise insert new active session and set `result = Ok(ttl_secs)`.
       - AFTER dropping `self.session_leases` lock: `let had_freed = !freed_guards.is_empty(); drop(freed_guards); if had_freed { self.cas.evict_if_needed(); }` — preserving the strict lock-order invariant at `state.rs:2251–2255`!
     - `pub fn release_session_lease_in(&self, namespace: &str, session_id: &str) -> bool`
     - `pub fn pin_digests_for_session_in<'a, I>(&self, namespace: &str, session_id: &str, max_ns_pin_bytes: Option<u64>, digests: I)`:
       - Enforces `max_ns_pin_bytes` strictly against `ns_pinned_bytes[namespace]` **BOTH** when hitting an existing global `pinned_blobs` entry (e.g., a `"public"` blob already pinned by another tenant) AND when pinning a new blob from `CasStore`! If adding `size_bytes` for a digest not yet in `ns_pinned_blobs[namespace]` would exceed `max_ns_pin_bytes`, skip pinning that digest for this session (leaving grace TTL only).
     - Keep existing `renew_session_lease` (mapping `SessionLeaseError` to `&'static str`), `release_session_lease`, and `pin_digests_for_session` delegating to `LEGACY_NAMESPACE` with `max_ns_pin_bytes = None`.

**Steps:**
1. Update `src/coordinator/crates_io.rs` with `fetch_missing_with_visibility`, `"public"`-only short-circuiting at both sites, and error-propagating `vis.record_blob(PUBLIC_NAMESPACE, ...)`.
2. Update `src/coordinator/state.rs` with `cas_visibility`, `with_auth_and_visibility` eviction & protected-policy hooks, per-tenant `cluster_status_for_principal`, per-uploader isolated `LiveUploadRegistry`, `WorkerCasAuthInner` + `WorkerDigestLease` + `session_owner_tokens` (`BTreeMap`) + `AssignedBitcodeCguTask` fields, and `(namespace, session_id)` leases with `ns_pinned_blobs` + out-of-lock guard drop.
3. Add unit tests in `src/coordinator/crates_io.rs` and `src/coordinator/state.rs`.

**Tests:**
- `coordinator::crates_io::tests::fetch_missing_with_visibility_never_short_circuits_private_cas_blob`: puts a private blob `D` in physical `CasStore` (NOT in `CasVisibilityStore` `"public"`), calls `fetch_missing_with_visibility` with a forged hint for `D` pointing to an unreachable/failing mock URL, asserts `D` is NOT returned as fetched and NOT promoted to `"public"`.
- `coordinator::state::tests::worker_cas_auth_provenance_live_upload_and_scoped_session_leases`: verifies `WorkerDigestLease` refcount + Drop cleanup, `can_worker_download_digest`, `verify_worker_output_provenance`, `worker_owner_token_id_for_session` surviving `unregister_worker_session`, `LiveUploadRegistry` per-uploader isolation (concurrent W1/W2 uploading same digest stay isolated: W2 cannot piggyback onto W1's entry and W1 aborting does not affect W2!), `verify_and_authorize_for_worker` + `begin_commit_namespaces` blocking concurrent authorize + `get_for_namespace`, and `(namespace, session_id)` isolation + `MAX_SESSION_ID_LEN` (`128`) & control-char rejection + expired-session reaping before `max_sessions_per_tenant` + `max_ns_pin_bytes` enforced even on shared global blobs.

**Done when:**
- `cargo test --lib coordinator::crates_io::tests` passes.
- `cargo test --lib coordinator::state::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9a2: add CratesIoFetcher anti-oracle, isolated LiveUploadRegistry, worker provenance, and scoped leases`

---

## Phase 9a2.4 — Enforce Complete Multi-Tenant Storage Isolation in `src/coordinator/service.rs`

**Goal:** Wire `CasVisibilityStore`, Proof-of-Possession, worker CAS download scoping, verified-PoP worker output provenance, race-free live-upload visibility/failover, partitioned `action_cache` / `c_action_cache`, and `(namespace, session_id)` leases into every RPC and job completion path in `src/coordinator/service.rs`, and update M9a-1's `GetClusterStatus` assertion for the new real per-tenant counts.

**Edit:**
- `src/coordinator/service.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`

**Contracts & Wiring:**

1. **Principal helpers (`src/coordinator/service.rs`):**
   ```rust
   fn principal_namespace(principal: &AuthPrincipal) -> &str {
       match principal {
           AuthPrincipal::Legacy => crate::action_cache::LEGACY_NAMESPACE,
           AuthPrincipal::Tenant { tenant_id, .. } => tenant_id.as_str(),
           AuthPrincipal::Prewarmer { .. } => crate::action_cache::PUBLIC_NAMESPACE,
           AuthPrincipal::Worker { .. } | AuthPrincipal::Admin { .. } => "",
       }
   }

   fn principal_max_pin_bytes(principal: &AuthPrincipal) -> Option<u64> {
       principal.quotas().map(|q| q.max_session_pin_bytes)
   }

   fn is_digest_visible_to(state: &CoordinatorState, namespace: &str, digest: &str) -> bool {
       match &state.cas_visibility {
           Some(vis) => vis.is_visible(namespace, digest),
           None => !state.is_multi_tenant(),
       }
   }
   ```

2. **`CasServiceImpl` (all 8 RPCs):**
   - `find_missing_blobs` & `find_missing_and_pin_blobs`:
     - Check `is_digest_visible_to(&state, ns, d)` BEFORE calling `cas.find_missing`: any digest not visible to `ns` is immediately treated as missing (zero `cas.contains_and_touch` side-effect on hidden blobs!).
     - Call `fetcher.fetch_missing_with_visibility(..., state.cas_visibility.as_ref())`.
     - Pin present/fetched digests via `pin_digests_for_session_in(ns, session_id, principal_max_pin_bytes(&principal), ...)`.
   - `upload_blob`:
     - After verified BLAKE3 `upload.commit(&hot_cache)` succeeds:
       - For `Tenant`/`Prewarmer`: call `vis.record_blob(ns, &digest, committed_bytes)` (return `Status::internal` on DB error) and `pin_digests_for_session_in(ns, &session_id, max_pin_bytes, [digest.as_str()])`.
       - For `Worker`: call `state.record_worker_uploaded_digest(token_id, &digest)`.
       - For `Legacy`: `pin_digests_for_session(&session_id, [digest.as_str()])`.
   - `batch_upload_blobs` (already restricted to `Legacy | Tenant | Prewarmer` at `service.rs:926`):
     - Collect verified `(digest, committed_bytes)` pairs.
     - For `Tenant`/`Prewarmer`: call `vis.record_blobs_batch(ns, &committed_pairs)` (return `Status::internal` on DB error) and `pin_digests_for_session_in`.
   - `upload_blob_live`:
     - Pass `worker_token_id` (`Some(token_id)` for `Worker`, `None` for `Legacy`) and `initial_namespace` (`Some(LEGACY_NAMESPACE)` for `Legacy`, `None` for `Worker`) to `state.live_uploads.register_for_worker(...)` — returns an isolated `Arc<LiveUploadEntry>` for this upload stream.
     - **CRITICAL (Security):** Do **NOT** call `state.record_worker_uploaded_digest` on `Registered`! BLAKE3 is not verified until `upload.commit(&hot_cache)`.
     - **CRITICAL (Commit-boundary race fix):** Inside the `spawn_blocking` closure right after `upload.commit(&hot_cache)` returns `Ok(resp)` (strictly post-BLAKE3 PoP!), immediately call `state.record_worker_uploaded_digest(&tid, &resp.digest)` (when `Worker`) BEFORE returning to the async task — eliminating the window where the blob is already in `CasStore` while `uploaded_digests` hasn't been updated yet!
     - Then in the async task on `Ok(Ok(UploadBlobResponse { digest, committed_bytes }))`:
       1. Call `let bound_namespaces = live_entry.begin_commit_namespaces();`.
       2. If `let Some(vis) = &state.cas_visibility`, for each non-empty `ns` in `&bound_namespaces`, call `vis.record_blob(ns, &digest, committed_bytes)` (on DB error: `abort_guard.set_reason_and_abort(...)` + send `Err(Status::internal(...))` + return).
       3. ONLY AFTER visibility is persisted, call `live_entry.mark_committed(&state.live_uploads)` and `abort_guard.disarm()`.
       4. Only call `state.pin_digests_for_session(&session_id, [digest.as_str()])` when `matches!(principal, AuthPrincipal::Legacy)`.
   - `download_blob`, `batch_download_blobs`, `prepare_blob_stream_source`, & `stream_blob_source`:
     - Update `prepare_blob_stream_source(state, principal, digest, preferred_zstd_level)` (also updating its single unit-test caller at `service.rs:11018` with `&AuthPrincipal::Legacy`):
       - `AuthPrincipal::Tenant` / `AuthPrincipal::Prewarmer`:
         1. If `is_digest_visible_to(state, ns, digest)` → try reading from `CasStore` / `HotChunkCache` (if `CasStore` returns `NotFound`, fall through to step 2 in case an authorized live re-upload is active during the eviction-hook window).
         2. Check `state.live_uploads.get_for_namespace(digest, ns)` → if `Some(live)`, return `Ok(Some(BlobStreamSource::Live(live)))`.
         3. Commit-boundary TOCTOU re-check: re-check `is_digest_visible_to(state, ns, digest)` → if now `true`, read from `CasStore` / `HotChunkCache`; otherwise return `Ok(None)` (uniform `NotFound`).
       - `AuthPrincipal::Worker { token_id, .. }`:
         - If `state.is_multi_tenant() && !state.can_worker_download_digest(token_id, digest)` → return `Ok(None)` (uniform `NotFound`).
         - Read from `CasStore` / `HotChunkCache` (only checking `live_uploads.get` when `!state.is_multi_tenant()`).
       - `AuthPrincipal::Legacy`: preserve existing `CasStore` → `live_uploads.get` → re-check `CasStore` behavior.
     - **CRITICAL (Security) in `stream_blob_source` `FailoverToDisk` (`service.rs:1410–1422`):**
       - When `File::open(&entry.tmp_path)` returns `NotFound`, **NEVER** call `stream_remaining_from_committed_cas` before `entry.terminal_state()` is `Some(LiveUploadTerminal::Committed)`! Remove the premature committed-CAS read at `L1411–1422` and fall directly into the `loop` checking `entry.terminal_state()` (`Committed` → `stream_remaining_from_committed_cas`, `Aborted(reason)` → return error, `None` → wait on `entry.notified()`).
   - `renew_session_lease` & `release_session_lease`:
     - Call `renew_session_lease_in(ns, &req.session_id, Instant::now())`, mapping `SessionLeaseError::TenantSessionLimitExceeded` to `Status::resource_exhausted("tenant session lease limit exceeded")` and `EmptySessionId` / `TooLongSessionId` / `InvalidControlChars` to `Status::invalid_argument("invalid session_id")`.
     - Call `release_session_lease_in(ns, &req.session_id)`.

3. **`ExecutionServiceImpl` (all 7 RPCs + background job tasks):**
   - **Partitioned Rust AC (`try_lookup_single_key` & `lookup_action_cache_entry`):**
     - Pass `caller_namespace: &str`.
     - Try `action_cache.get_in(caller_namespace, key)` first; if miss (including stale CAS deletion, `linked_glibc` incompatibility, or oversized binary skip) AND `state.is_multi_tenant() && caller_namespace != PUBLIC_NAMESPACE`, fall through to `action_cache.get_in(PUBLIC_NAMESPACE, key)`.
     - Verify EVERY output digest in the candidate `ActionResult` satisfies `is_digest_visible_to(state, hit_ns, &out.digest)` AND `cas.pin` succeeds; on stale output, call `action_cache.delete_in(hit_ns, key)` (never touching the other namespace!).
   - **`get_action_result` & `prepare_action`:**
     - Pass `caller_namespace` and `principal_max_pin_bytes(&principal)` to `lookup_action_cache_entry`, `find_missing_and_pin_blobs`, and `pin_digests_for_session_in`.
   - **`get_c_object_result` & `put_c_object_result`:**
     - Strictly use `get_c_object_in(ns, ...)` / `put_c_object_in(ns, ...)` / `delete_c_object_in(ns, ...)`.
     - In `get_c_object_result`: check `is_digest_visible_to(&self.state, ns, &obj.digest)` **BEFORE** `cas.pin`; if false, call `delete_c_object_in(ns, &req.cache_key)` and return `hit: false`.
     - In `put_c_object_result`:
       - If `req.inline_object` is `Some`: BLAKE3 check succeeds → `cas.put_bytes` + `vis.record_blob(ns, &digest, size)` (propagate DB error as `Status::internal`).
       - If `req.inline_object` is `None`: check `is_digest_visible_to(&self.state, ns, &obj.digest)` **BEFORE** `cas.pin_with_size`; if false, return `Status::failed_precondition("object blob missing from CAS")` (exact same status and message as missing blob — zero existence or size oracle!).
   - **Replace EVERY `pin_digests_for_session` call in `service.rs` (all 12 sites in `ExecutionServiceImpl`: `L1935, L1983, L2100, L2270, L2437, L2658, L2891, L3378, L3879, L3954, L4339, L4424`, plus `CasServiceImpl` except `upload_blob_live`'s `AuthPrincipal::Legacy` arm)** with `pin_digests_for_session_in(caller_namespace, &session_id, max_pin_bytes, ...)`. (At `L3378` and `L4424`, pin **only** the `committed_outputs` digests returned by `verify_and_pin_outputs_or_live`, never unverified live-only digests!)
   - **`ingest_inline_blobs_blocking` (all 8 call sites: `service.rs:2387, 2606, 2850, 3316, 3636, 3905, 4243, 4369`):**
     - Always returns `(pins, verified_bytes)` where `verified_bytes` contains EVERY verified `(digest, raw)` even when physical CAS already contained the blob.
     - At every call site:
       - Client-supplied inline input blobs (`2387`, `3905`): record `(caller_namespace, digest, raw.len() as u64)` via `vis.record_blobs_batch`!
       - Worker-supplied inline output blobs (`2606`, `2850`, `3316`, `3636`, `4243`, `4369`): call `state.record_worker_uploaded_digest(worker_tid, &digest)` (for the producing worker token) AND record `(caller_namespace, digest, raw.len() as u64)` via `vis.record_blobs_batch`!
   - **`pin_manifest_inputs_with_crates_io_fallback` (`service.rs:1862–1883`):**
     - Accept `caller_namespace: &str`.
     - Treat any manifest digest where `!is_digest_visible_to(state, caller_namespace, &digest)` as missing (never pinning another tenant's blob!).
     - Call `fetcher.fetch_missing_with_visibility(..., state.cas_visibility.as_ref())` (fixes `CratesIoHint` oracle on `Execute` / `ExecuteShards`!).
   - **Worker CAS download leases (`WorkerDigestLease`):**
     - Change `run_sharded_attempt` (`service.rs:3468`) parameter `state: &CoordinatorState` → `state: &Arc<CoordinatorState>` (caller already has `Arc<CoordinatorState>`).
     - Across ALL 5 assignment paths (standard `Execute`, nightly sharded `run_sharded_attempt`, `ExecuteShards` `run_execute_shards_task`, bitcode shard-0 `run_bitcode_sharded_attempt`, and peer `BitcodeCguTask`):
       - Look up `worker_token_id = state.worker_owner_token_id_for_session(session_id)` (or `assigned.owner_token_id` on `AssignedBitcodeCguTask`), and store a side map `shard_owner_tokens: HashMap<u32, Option<String>>` in `run_execute_shards_task` and `run_sharded_attempt` so `ShardCompleted` always knows the shard worker's token ID without changing `cancel_remaining_shards`!
       - Acquire `WorkerDigestLease` covering all manifest input digests (held until the task/job finishes).
       - In `run_sharded_attempt`: when shard `i >= 1` produces verified `.o` / `.dwo` / global-asm digests, acquire a `WorkerDigestLease` for shard-0's `owner_token_id` covering those digests (held until shard-0 finishes).
       - In `run_bitcode_sharded_attempt` (`service.rs:3097–3285`):
         - Maintain a shared `participating_peer_token_ids: Arc<Mutex<HashSet<String>>>` alongside `cgu_obj_pins` (and `cgu_obj_leases: Vec<WorkerDigestLease>`).
         - When shard-0 emits `BitcodeCguEmit { bc_digest }` **with `emit.bc_zstd_inline.is_empty()`**: verify `bc_digest` provenance against shard-0's `owner_token_id` FIRST (falling back locally if unverified); ONLY when `emit.bc_zstd_inline.is_empty()` and provenance passed, acquire a peer `WorkerDigestLease` for `assigned.owner_token_id` covering `bc_digest` **BEFORE** `assigned.worker_tx.send(Ok(task_msg))` (holding it until the peer attempt finishes; NEVER grant a lease when `bc_zstd_inline` is non-empty!).
         - When a peer worker returns `BitcodeCguDone` (`done.ok`):
           - If `done.obj_zstd_inline.is_empty()`, verify `done.obj_digest` provenance against the peer's `owner_token_id`, pin `done.obj_digest` with `pin_with_size`, and acquire a `WorkerDigestLease` for **shard-0's** `owner_token_id` covering `done.obj_digest` **BEFORE** `task_shard0_tx.send(Ok(res_msg))` (returning `(obj_pin, obj_lease)` from the broker task into `cgu_obj_pins`/`cgu_obj_leases` so it stays held until shard-0 finishes!).
           - Record the peer's `owner_token_id` into `participating_peer_token_ids` **BEFORE** `task_shard0_tx.send(Ok(res_msg))` (so `broker_tasks.abort_all()` at `L3283` can never drop a completed peer's token ID before `verify_and_pin_outputs_or_live` runs at `L3354`!).
   - **Output provenance & namespace visibility across ALL 6 completion paths:**
     - Exact helper contract (`src/coordinator/service.rs:149–186`; update the 5 unit-test callers at `service.rs:11065, 11070, 11077, 11094, 11118` inside `service.rs`):
       ```rust
       fn verify_and_pin_outputs_or_live(
           state: &CoordinatorState,
           caller_namespace: &str,
           worker_token_ids: &[&str],
           outputs: &[OutputFile],
           allow_live: bool,
       ) -> Result<(Vec<PinGuard>, Vec<(String, u64)>), CasError>
       ```
       Exact logic per `output` (handling both normal live uploads AND deduplicated live uploads where another tenant already committed `output.digest` to physical CAS!):
       1. If `state.verify_worker_output_provenance(worker_token_ids, caller_namespace, &output.digest)`:
          - Match `state.cas.pin_with_size(&key, CAS_PIN_GRACE)`:
            - `Ok((pin, actual_size))` → push `pin` + `(output.digest.clone(), actual_size)`, continue!
            - `Err(CasError::NotFound(_))` if `allow_live` → fall through to step 2!
            - `Err(err)` → return `Err(err)`.
       2. If `!allow_live` → return `Err(CasError::NotFound(output.digest.clone()))` (provenance check failed!).
       3. Live-upload authorization (`allow_live == true`):
          - If `state.live_uploads.verify_and_authorize_for_worker(&output.digest, output.size_bytes, worker_token_ids, caller_namespace, state.is_multi_tenant())`:
            - Do NOT push to `committed_outputs` (visibility will be persisted by `upload_blob_live` ONLY after BLAKE3 PoP succeeds!), continue!
          - Commit-boundary TOCTOU re-check: if `state.verify_worker_output_provenance(worker_token_ids, caller_namespace, &output.digest)`:
            - Match `state.cas.pin_with_size(&key, CAS_PIN_GRACE)`:
              - `Ok((pin, actual_size))` → push `pin` + `(output.digest.clone(), actual_size)`, continue!
              - `Err(err)` → return `Err(err)`.
          - Otherwise return `Err(CasError::NotFound(output.digest.clone()))`.
     - **CRITICAL (Security) — `collect_inline_outputs_blocking` & session pinning on `allow_live` completions (`run_execute_task` `L4422–4450` and `run_bitcode_sharded_attempt` `L3354–3400`):**
       - Build `committed_set: HashSet<&str>` from the `committed_outputs` returned by `verify_and_pin_outputs_or_live`:
         1. Pass **ONLY** `committed_outputs.iter().map(|(d, _)| d.as_str())` to `pin_digests_for_session_in` (never unverified live-only digests!).
         2. Clone `inline_skip_digests` from `pipelined_inlined_digests` in `run_execute_task` (or start with an empty `HashSet::new()` in `run_bitcode_sharded_attempt`, which disables pipelining; keep `mint_direct_blob_hints`'s `skip_digests` separate!) and insert every `o.digest` in `result.outputs` that is **NOT** in `committed_set` into `inline_skip_digests` BEFORE passing it to `collect_inline_outputs_blocking`! (Otherwise a rogue worker registering `supports_conditional_overlapped_upload = false` and holding open a garbage `UploadBlobLive` for a `<= 4 MiB` Tenant-A blob `D_secret` could trick `collect_inline_outputs_blocking` into reading Tenant A's physical blob from `CasStore`/`HotChunkCache` and sending plaintext bytes to Tenant B!)
     - Apply uniformly across **ALL 6 completion paths**:
       1. `run_execute_task` `JobEvent::Completed` (`service.rs:4365+`) → `action_cache.put_in(caller_namespace, ...)`, `committed_outputs`-only `pin_digests_for_session_in`, and `inline_skip_digests` excluding unverified live-only outputs!
       2. `run_execute_task` `JobEvent::PipelinedMetadata` (`service.rs:4286–4340`) → verify non-inline `metadata_digest` provenance against worker token, pin with authoritative size, record `(caller_namespace, metadata_digest, actual_size)` in `CasVisibilityStore` before forwarding!
       3. `handle_w0_terminal_event` (`service.rs:2810–2972`, nightly sharded W0 `JobCompleted`) → pass `[w0_token_id]` + all participating shard `worker_token_ids`, record committed outputs, `action_cache.put_in(caller_namespace, ...)`, `pin_digests_for_session_in`.
       4. `run_bitcode_sharded_attempt` inline `JobEvent::Completed` (`service.rs:3271–3422`, **separate from `handle_w0_terminal_event`!**) → pass `[shard0_token_id]` + snapshot of `participating_peer_token_ids`, record committed outputs into `CasVisibilityStore`, `action_cache.put_in(caller_namespace, bk, &result)`, `committed_outputs`-only `pin_digests_for_session_in`, and `inline_skip_digests` excluding unverified live-only outputs!
       5. `run_execute_shards_task` `JobEvent::ShardCompleted` (`service.rs:2595+`) → verify non-inline shard output provenance against shard worker's token, pin with authoritative size, record `(caller_namespace, digest, actual_size)` in `CasVisibilityStore` BEFORE `send_execute_shards_event(ShardObjects(...))`, and call `pin_digests_for_session_in`!
       6. `run_sharded_attempt` `JobEvent::ShardCompleted` (`service.rs:3625+`) → verify non-inline shard output provenance against shard worker's token before forwarding to shard-0!
     - For every verified committed output, record `(caller_namespace, digest, actual_size)` into `CasVisibilityStore` (using authoritative `actual_size` from `pin_with_size`, never worker-reported `out.size_bytes`!) BEFORE `action_cache.put_in(caller_namespace, ...)` and BEFORE sending `JobCompleted` / `ShardObjects` / `PipelinedMetadata` to the client!
     - On provenance failure: log a warning and fail the job attempt cleanly (do NOT write to `ActionCache`, do NOT record into `CasVisibilityStore`, do NOT send unverified digests to the client!).

4. **Update `tests/m9a1_multitenant_auth_e2e.rs` (`lines 948–964`):**
   - Fetch `admin_status` before the `<=` checks and assert:
     ```rust
     assert!(tenant_status.cas_blob_count > 0);
     assert!(tenant_status.cas_total_bytes > 0);
     assert!(tenant_status.action_cache_entries > 0);
     assert!(tenant_status.cas_blob_count <= admin_status.cas_blob_count);
     assert!(tenant_status.cas_total_bytes <= admin_status.cas_total_bytes);
     assert!(tenant_status.action_cache_entries <= admin_status.action_cache_entries);
     ```
     (keeping `action_cache_hits == 0` and `action_cache_misses == 0` unchanged until M9d).

**Steps:**
1. Update all CAS, AC, live-upload, session-lease, and all 6 job execution/completion paths in `src/coordinator/service.rs` (plus the 5 unit-test callers of `verify_and_pin_outputs*`).
2. Update `tests/m9a1_multitenant_auth_e2e.rs` lines `948–964`.
3. Add targeted unit tests in `src/coordinator/service.rs`.

**Tests:**
- `coordinator::service::tests::multitenant_cas_pop_c_ac_oracle_and_provenance`: unit-tests `FindMissingBlobs`, `DownloadBlob`, `BatchDownloadBlobs`, `PutCObjectResult` (identical error for missing vs Tenant-A blob, no size oracle), `GetCObjectResult` (stale/invisible eviction), `Execute` missing-blob enforcement, worker download scoping, and worker output provenance rejection (including aborted `UploadBlobLive`, concurrent W2 live-upload piggyback, AND `supports_conditional_overlapped_upload = false` open-garbage-live-upload attempting to exfiltrate a `<= 4 MiB` Tenant-A blob via `ExecuteEvent.inline_blobs`!).

**Done when:**
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --test m9a1_multitenant_auth_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9a2: enforce multi-tenant CAS visibility, PoP, output provenance, and partitioned AC in service`

---

## Phase 9a2.5 — End-to-End Multi-Tenant Storage Isolation & Security Tests

**Goal:** Add comprehensive HTTPS E2E tests proving zero cross-tenant data leakage, zero existence/size oracles across all blob-referencing RPCs, `CratesIoHint` anti-oracle, worker CAS scoping & output provenance enforcement (including `UploadBlobLive` abort & piggyback attacks), live-upload namespace binding, protected `"public"` CAS budget, and tenant-scoped session leases.

**Edit:**
- `tests/m9a2_multitenant_storage_isolation_e2e.rs` (new)

**Steps:**
1. Create `tests/m9a2_multitenant_storage_isolation_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`, reusing HTTPS multi-tenant Coordinator + worker harness patterns from `tests/m9a1_multitenant_auth_e2e.rs`.
2. Implement **4 concrete E2E tests:**
   - **`m9a2_e2e_zero_oracle_pop_cas_and_partitioned_action_cache`:**
     - Provision Tenant A (`acme`), Tenant B (`globex`), and a `Prewarmer` (`pw`) on one HTTPS multi-tenant Coordinator with a live `shared` worker.
     - Tenant A uploads private blob `D_secret` and runs a real remote build (populating Rust AC) + calls `PutCObjectResult` (populating C-AC).
     - Assert Tenant B receives uniform missing/not-found across ALL 7 blob-referencing RPCs + AC/C-AC RPCs:
       1. `FindMissingBlobs([D_secret])` reports `D_secret` missing.
       2. `DownloadBlob(D_secret)` returns `Code::NotFound`.
       3. `BatchDownloadBlobs([D_secret])` emits `NotFoundDigest(D_secret)`.
       4. `PrepareAction` referencing `D_secret` returns `hit = false` and lists `D_secret` in `missing_digests`.
       5. `Execute` referencing `D_secret` in manifest emits `MissingBlobsEvent([D_secret])` instead of compiling.
       6. `ExecuteShards` referencing `D_secret` (with `max_remote_shards = 2`, non-empty `rustc_commit_hash != "unknown"`, and `estimated_duration_ms >= cgu_shard_min_duration_ms` so it reaches `MissingBlobs` instead of `UnavailableReason`!) emits `MissingBlobsEvent([D_secret])`.
       7. `PutCObjectResult` referencing `D_secret` with wrong `size_bytes` AND with right `size_bytes` BOTH return identical `Code::FailedPrecondition` (`"object blob missing from CAS"`) — proving zero existence or size oracle.
       8. `GetActionResult` & `GetCObjectResult` with Tenant A's keys return `hit: false` for Tenant B.
     - Proof-of-Possession deduplication: Tenant B uploads the actual bytes of `D_secret` via `UploadBlob`; assert `DownloadBlob(D_secret)` now succeeds for Tenant B while `cas_blob_count` on disk did not duplicate the physical file.
     - `"public"` tier: `Prewarmer` uploads blob `D_pub` + writes Rust AC entry (via real `Execute`); assert BOTH Tenant A and Tenant B get `FindMissingBlobs([D_pub]) == []`, `DownloadBlob(D_pub)` succeeds, and `GetActionResult` hits `"public"` while `GetClusterStatus` reports strictly private counts for Tenant A/B.
   - **`m9a2_e2e_crates_io_hint_cannot_promote_private_blob_to_public`:**
     - Start Coordinator with `crates_io_fetch = true` pointing to a local mock HTTP server that returns `404` for forged paths.
     - Tenant A uploads private blob `D_priv` (not in `"public"`).
     - Tenant B calls `FindMissingBlobs([D_priv])` AND `Execute` with a forged `CratesIoHint` naming `D_priv`.
     - Assert `D_priv` stays missing for Tenant B (`DownloadBlob(D_priv)` still returns `NotFound`), and `cas_visibility.is_public(D_priv)` remains `false`.
   - **`m9a2_e2e_worker_cas_download_scoping_and_output_provenance_blocks_exfil`:**
     - Tenant A uploads secret blob `D_secret` (`<= 4 MiB`).
     - Connect a raw gRPC rogue worker (`Worker` role token, registering `supports_conditional_overlapped_upload = false`) on pool `shared`.
     - Assert rogue worker calling `DownloadBlob(D_secret)` while idle receives `Code::NotFound` (worker download scoping).
     - Rogue worker attempts BOTH: (a) **`UploadBlobLive` abort attack** (opens `UploadBlobLive(D_secret)`, sends 1 garbage byte, gets `Registered`, aborts, then sends `JobCompleted` for Tenant B), AND (b) **open-live `inline_blobs` exfil attack** (keeps a garbage `UploadBlobLive(D_secret)` open while sending `JobCompleted` for Tenant B's linked-binary job, asserting `ExecuteEvent.inline_blobs` does NOT contain `D_secret` and Tenant B receives zero bytes of `D_secret`; then abort/close the garbage `UploadBlobLive` stream before asserting `DownloadBlob(D_secret)` returns `Code::NotFound`!).
     - Assert Coordinator does NOT cache `D_secret` in Tenant B's AC and Tenant B's `DownloadBlob(D_secret)` STILL returns `Code::NotFound`!
   - **`m9a2_e2e_live_upload_namespace_binding_public_eviction_budget_and_scoped_leases`:**
     - **Live upload isolation & anti-piggyback:** Connect mock worker W1 (advertising `rustc_commit_hash = "commit-w1"`) and rogue worker W2 (`rustc_commit_hash = "commit-w2"`, guaranteeing deterministic job routing before M9b-1 pool enforcement!). W1 starts `UploadBlobLive` for `D_live` (sending chunk 0 and holding the stream open) and sends `JobCompleted` for Tenant A's oversized linked-binary job; W2 opens a concurrent `UploadBlobLive` for `D_live` with garbage and sends `JobCompleted` for Tenant B — assert Tenant B cannot read W1's live stream (`Code::NotFound` or aborted when W2 aborts), while Tenant A streams W1's `D_live` live to completion and receives exact bytes after commit.
     - **Protected `"public"` CAS budget:** Start a Coordinator with small `cas_max_bytes` (e.g. 256 KiB) and `cas_public_reserved_bytes` (e.g. 128 KiB); `Prewarmer` uploads 64 KiB `D_pub`; Tenant A uploads 300 KiB of private blobs; invoke `coord.state.cas.evict_to_bytes_at(cas_max_bytes, Instant::now() + Duration::from_secs(120))` (advancing past the 60s `CAS_PIN_GRACE`!); assert private blobs are evicted (and pruned from `CasVisibilityStore`) while `D_pub` remains present and downloadable!
     - **Scoped session leases:** Configure `max_sessions_per_tenant = 2`; assert Tenant A and Tenant B can both renew identical `session_id = "sess-1"` independently (releasing Tenant A's `"sess-1"` does NOT release Tenant B's `"sess-1"`), and Tenant A's 3rd active session returns `Code::ResourceExhausted` while Tenant B can still open its own sessions.

**Tests:**
- All 4 tests in `tests/m9a2_multitenant_storage_isolation_e2e.rs`.

**Done when:**
- `cargo test --test m9a2_multitenant_storage_isolation_e2e` passes (4/4) on `x86_64`.
- `cargo test --lib` and regression suites (`m7c2`, `m7c3`, `m8a`–`m8g`, `m9a1`, `m9a2`) pass on `x86_64`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9a2: add E2E tests for multi-tenant storage isolation, PoP CAS, output provenance, and leases`
