# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 3

## Summary

Milestone 3 adds the tenant-scoped **Cloud ThinLTO Object Cache** (with dedicated per-tenant 20,000 entries / 4 GiB quota isolation independent of standard crate AC and `max_private_cas_bytes`), Phase-1 zero-upload cache hits (with `dtlto_cas_visibility` verification, stale-row self-healing, and S3-only hit pinning), Phase-2 inline `.o` CAS ingest + S3 tiering + bounded LRU reclamation + `PurgeTenantCache` S3/local cleanup, Prometheus metrics, and end-to-end per-build DTLTO telemetry (`dtlto_jobs`, `dtlto_hits`, `dtlto_misses`, `dtlto_wall_ms`, `local_fallback_jobs`, `fallback_reason`) across Coordinator, `builds.db`, client JSONL traces, and `shardc cargo` summaries.

**Parallelism with Milestone 2b:** Phases 1 and 2 touch ONLY Coordinator storage/config/state/service/metrics files and are **100% disjoint** from Milestone 2b (`src/worker/*`, `src/cli.rs`, `src/main.rs`), so M3 Phases 1–2 can implement in parallel with M2b!

## Prerequisites
- Milestone 2a (`dtlto-m2a`, M2a-1 + M2a-2) complete and verified.
- User-resolved default quota (`docs/DESIGN_DISTRIBUTED_THINLTO.md` §5 Q2): **20,000 entries / 4 GiB per tenant** for the dedicated ThinLTO Object Cache quota class.
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.2.D, §4 D6, §5 Q2, §6 Milestone 3)
- `src/config.rs` (lines 20–260, 262–400, 1145–1165, 1650–1700, 6400–6465)
- `src/action_cache.rs` (lines 49–120, 150–290, 540–630, 950–1000)
- `src/coordinator/cas_visibility.rs` (lines 20–130, 190–360, 490–760)
- `src/coordinator/state.rs` (lines 770–840, 1210–1290, 1520–1740, 2080–2095, 3870–4645, 5075–5140, 5270–6100, 6545–6675, 8485–8845)
- `src/coordinator/service.rs` (lines 450–465, 590–700, 995–1070, 2695–2765, 4285–4310, 9310–9420, 9640–10035, 10505–10580)
- `src/coordinator/metrics.rs` (lines 40–265)
- `src/coordinator/builds.rs` (lines 35–165, 295–335, 475–525, 685–745, 850–1125, 1215–1260, 1400–1470)
- `src/coordinator/admin_cli.rs` (lines 170–190, 895–930)
- `proto/shardc.proto` (`JobCompleted`, `ExecuteEvent`, `PurgeTenantCacheResponse`, `CrateSpanProto`, `ReportBuildRequest`, `BuildSummaryProto`)
- `src/client/trace.rs` (lines 10–110, 555–605), `src/client/wrap_common.rs` (lines 715–860), `src/client/cc_wrap.rs` (line 1696), `src/client/daemon.rs` (lines 765–960, 1195, 2975–3415, 7890–7915, 12665–12870, 18325–18360, 41630–41645), `src/client/cargo_cmd.rs` (lines 2315–2350)

## What It Is, and What It Is Not
- **What works when done:**
  - `ActionCache` stores tenant-scoped `dtlto_object_cache` rows (independent of `action_cache` / `max_private_ac_entries_per_tenant`) with dedicated per-tenant entry (20,000) and byte (4 GiB) LRU caps, overwrite + shared-digest retention checks on eviction, and atomic inclusion in `purge_namespace_detailed` / `purge_namespace`.
  - `CasVisibilityStore` tracks a dedicated `dtlto_cas_visibility` quota class (preloaded on `open()`, reseeded into `last_ts_ns`, excluded from `is_visible` / `is_public` / `namespace_stats` so ThinLTO `.o` blobs never count against `max_private_cas_bytes` and are never directly readable by tenant tokens, while included in `is_referenced`, cross-class `is_now_unreferenced`, `remove_evicted_digests`, `reconcile_with_cas`, and deduplicated `purge_namespace`).
  - Phase-1 `ThinLtoBatchSubmit` checks `dtlto_object_cache` + `dtlto_cas_visibility` before requesting missing `.bc` blobs: verified hits send `ThinLtoRequestBlobs` FIRST and then emit `ThinLtoJobResult { from_cache: true, .. }` (pinning local CAS or S3-tier via `dtlto_s3_pins` for parent job lifetime) and restrict `missing_digests` + peer `unique_digests` to MISS jobs only; stale evicted rows self-heal transparently as misses; `"public"` (`Prewarmer`) bypasses the ThinLTO object cache cleanly; 100%-hit batches complete immediately with zero transient upload.
  - Phase-2 `ThinLtoBackendDone` ingests inline `.o` outputs (`obj_zstd_inline`) into persistent `state.cas`, verifies/pins CAS `.o` outputs (including S3-only `.o` outputs under `pin_evict_gate.read()` + `dtlto_s3_pins`), writes `dtlto_cas_visibility` + `dtlto_object_cache` BEFORE `enqueue_s3_spill`, and reclaims evicted unreferenced `.o` blobs (re-verifying `!action_cache.is_dtlto_digest_referenced` under `pin_evict_gate.write()`) from local SSD CAS, `hot_cache`, and S3 (`spawn_s3_delete_guards`).
  - `WorkerSession` offloads blocking DTLTO submit/done/ready/cancel operations to a dedicated per-session FIFO blocking task so heartbeats never starve and message order is strictly preserved.
  - `PurgeTenantCache` purges `dtlto_object_cache` + `dtlto_cas_visibility` (respecting `is_dtlto_s3_pinned` in both `spawn_s3_delete_guards` and `AdminServiceImpl::purge_tenant_cache`) and reports `dtlto_object_entries_deleted`.
  - Per-build DTLTO telemetry flows from Coordinator (`finish_job` merge with `scrub_secrets_and_paths`) + Worker through `ExecuteEvent`, client JSONL traces, `builds.db`, `shardc cargo` build summaries, and Coordinator Prometheus metrics.
- **What is out of scope:**
  - Link Leader worker-side `dtlto_wall_ms` / `local_fallback_jobs` / `fallback_reason` emission inside `executor.rs` (M3 wires `JobCompleted.dtlto_telemetry` and Coordinator-authoritative `dtlto_jobs`/`dtlto_hits`/`dtlto_misses` + merge logic; once M2b merges, a tiny bridge populates worker-side `dtlto_wall_ms` / `fallback_reason`).
  - Transparent `-C lto=thin` → `-C linker-plugin-lto` translation (Milestone 4) and KVM microVM DTLTO (Milestone 5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D6 | Tenant-scoped Cloud ThinLTO Object Cache keyed by `llvm_major` (NOT clang minor), in a dedicated bounded AC + CAS visibility quota class (20,000 entries / 4 GiB per tenant default) independent of crate AC and `max_private_cas_bytes`, with full LRU + `PurgeTenantCache` S3 reclamation and stale-row self-healing. |

## Versions
- No new external crate dependencies in `Cargo.toml`.

## Phase Dependency Graph

```
Phase 1: Storage & Quota Foundation (Config + ActionCache dtlto_object_cache + CasVisibility dtlto class + Canonical Key)
         - src/config.rs
         - src/dtlto_validate.rs
         - src/action_cache.rs
         - src/coordinator/cas_visibility.rs
   │
   ▼
Phase 2: Coordinator Two-Phase Cache Lookup, Inline .o CAS Ingest, S3 Hit Pinning, LRU Reclamation & Metrics
         - src/coordinator/state.rs
         - src/coordinator/service.rs
         - src/coordinator/metrics.rs
   │
   ▼
Phase 3: Per-Build DTLTO Telemetry Proto, Coordinator Builds Store, Admin CLI & Client Trace/Summary
         - proto/shardc.proto
         - src/coordinator/{state,service,builds,admin_cli}.rs
         - src/client/{trace,wrap_common,cc_wrap,daemon,cargo_cmd,shadow,wrap}.rs
         - src/worker/runner.rs (1-line JobCompleted field default) + integration test struct literal updates
   │
   ▼
Phase 4: Milestone 3 Cloud ThinLTO Cache & Telemetry E2E Tests
         - tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs (new)
```

---

## Phase 1: Config, `ActionCache` ThinLTO Table, `CasVisibilityStore` Quota Class & Canonical Key

**Goal:** Add per-tenant ThinLTO cache quota config defaults (20,000 entries / 4 GiB), canonical BLAKE3 cache key computation in `src/dtlto_validate.rs`, the dedicated `dtlto_object_cache` table + bounded LRU eviction + `purge_namespace_detailed` in `src/action_cache.rs`, and the restart-durable isolated `dtlto_cas_visibility` quota class in `src/coordinator/cas_visibility.rs`.

**Edit:**
- `src/config.rs`
- `src/dtlto_validate.rs`
- `src/action_cache.rs`
- `src/coordinator/cas_visibility.rs`

**Contracts:**

In `src/config.rs`:
- `pub const DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT: u64 = 20_000;`
- `pub const DEFAULT_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT: u64 = 4 * 1024 * 1024 * 1024;` (4 GiB)
- Add to `CoordinatorConfig` (with `Default` + env overrides alongside lines `1147–1158`):
  - `pub dtlto_cache_max_entries_per_tenant: u64` (`SHARDC_COORDINATOR_DTLTO_CACHE_MAX_ENTRIES_PER_TENANT`)
  - `pub dtlto_cache_max_bytes_per_tenant: u64` (`SHARDC_COORDINATOR_DTLTO_CACHE_MAX_BYTES_PER_TENANT`)

In `src/dtlto_validate.rs`:
- `pub const DTLTO_OBJECT_CACHE_KEY_DOMAIN: &[u8] = b"shardc-dtlto-obj-v1\0";`
- `pub fn compute_dtlto_object_cache_key(namespace: &str, llvm_major: u32, target_triple: &str, validated_common_args: &[String], job: &crate::proto::ThinLtoJobSpec) -> Result<String, String>`:
  - Rejects empty `namespace` or `namespace == "public"` (tenant-scoped only!).
  - Feeds BLAKE3 with unambiguous length-prefixed framing (`(slice.len() as u64).to_le_bytes()` for every slice AND `(s.len() as u64).to_le_bytes()` + `s.as_bytes()` for every string): `DTLTO_OBJECT_CACHE_KEY_DOMAIN`, `namespace`, `llvm_major.to_le_bytes()`, `target_triple`, `validated_common_args` (in validated order), `job.primary_bc_name`, `job.primary_bc_digest`, `job.index_bc_digest`, and deduplicated & lexicographically sorted `(imp.name, imp.digest)` pairs from `job.imports`. Returns 64-char lowercase hex.

In `src/action_cache.rs`:
- Add SQLite table on `open()` (AND include `SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM dtlto_object_cache` in `last_ts_ns` reseed query!):
  ```sql
  CREATE TABLE IF NOT EXISTS dtlto_object_cache (
      namespace TEXT NOT NULL,
      cache_key TEXT NOT NULL,
      obj_digest TEXT NOT NULL,
      obj_raw_size INTEGER NOT NULL,
      last_accessed_ns INTEGER NOT NULL,
      PRIMARY KEY (namespace, cache_key)
  );
  CREATE INDEX IF NOT EXISTS idx_dtlto_obj_ns_lru
      ON dtlto_object_cache(namespace, last_accessed_ns ASC);
  CREATE INDEX IF NOT EXISTS idx_dtlto_obj_ns_digest
      ON dtlto_object_cache(namespace, obj_digest);
  ```
- Structs & methods on `ActionCache`:
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct DtltoCachedObject {
      pub obj_digest: String,
      pub obj_raw_size: u64,
  }

  #[derive(Debug, Default, Clone)]
  pub struct DtltoPutOutcome {
      /// Deduplicated digests evicted/overwritten from `dtlto_object_cache` that are NO LONGER
      /// referenced by ANY remaining row in `dtlto_object_cache` for this `namespace`.
      pub unreferenced_evicted_digests: Vec<String>,
      pub evicted_entries: u64,
  }

  #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
  pub struct ActionCachePurgeOutcome {
      pub rust_entries_deleted: u64,
      pub c_entries_deleted: u64,
      pub dtlto_entries_deleted: u64,
  }

  /// Batch lookup & LRU touch in one SQLite transaction using a prepared per-key statement
  /// (safe for up to `MAX_DTLTO_JOBS_PER_LINK = 8_192`, never hitting `SQLITE_MAX_VARIABLE_NUMBER`).
  pub fn get_dtlto_objects_batch(&self, namespace: &str, cache_keys: &[String]) -> anyhow::Result<HashMap<String, DtltoCachedObject>>
  /// Self-healing deletion of stale rows (prepared per-key statement in one SQLite transaction).
  pub fn delete_dtlto_objects_batch(&self, namespace: &str, cache_keys: &[String]) -> anyhow::Result<u64>
  /// O(1) indexed reference check via `idx_dtlto_obj_ns_digest` (used under `pin_evict_gate.write()`
  /// in `reclaim_evicted_dtlto_blobs` to close the read->write TOCTOU window!).
  pub fn is_dtlto_digest_referenced(&self, namespace: &str, obj_digest: &str) -> anyhow::Result<bool>
  /// Insert/update `(namespace, cache_key) -> (obj_digest, obj_raw_size)` and enforce dedicated
  /// `max_entries_per_tenant` AND `max_bytes_per_tenant` (using row sum `SUM(obj_raw_size)` for `namespace`).
  /// - Rejects empty or `"public"` namespace, and `obj_raw_size > i64::MAX as u64`.
  /// - If `max_entries_per_tenant == 0 || max_bytes_per_tenant == 0 || obj_raw_size > max_bytes_per_tenant`,
  ///   skips insert and returns `Ok(DtltoPutOutcome::default())` (never wipes the tenant's cache for 1 oversized object!).
  /// - Reads any existing `old_digest` for `(namespace, cache_key)` before `INSERT OR REPLACE`; if overwritten with a
  ///   different digest, adds `old_digest` to `candidate_digests`.
  /// - Evicts oldest `last_accessed_ns` rows (excluding `cache_key`) until `count <= max_entries_per_tenant` AND
  ///   `SUM(obj_raw_size) <= max_bytes_per_tenant`, collecting their digests into `candidate_digests`.
  /// - After all deletions in the same transaction, deduplicates `candidate_digests` and checks
  ///   `EXISTS(SELECT 1 FROM dtlto_object_cache WHERE namespace = ?1 AND obj_digest = ?2)` for each,
  ///   returning only truly unreferenced digests in `unreferenced_evicted_digests`.
  pub fn put_dtlto_object(
      &self,
      namespace: &str,
      cache_key: &str,
      obj_digest: &str,
      obj_raw_size: u64,
      max_entries_per_tenant: u64,
      max_bytes_per_tenant: u64,
  ) -> anyhow::Result<DtltoPutOutcome>
  /// Atomic namespace purge across `action_cache`, `c_action_cache`, `build_script_manifests`,
  /// `build_script_action_cache`, AND `dtlto_object_cache` + `namespace_cache_epoch` rotation.
  pub fn purge_namespace_detailed(&self, namespace: &str) -> anyhow::Result<ActionCachePurgeOutcome>
  ```
- Keep existing `pub fn purge_namespace(&self, namespace: &str) -> anyhow::Result<(u64, u64)>` delegating directly to `self.purge_namespace_detailed(namespace)` and returning `(out.rust_entries_deleted, out.c_entries_deleted)` so all existing callers in Phase 1 compile unchanged (Phase 3 calls `purge_namespace_detailed` in `state.rs`!).

In `src/coordinator/cas_visibility.rs`:
- Add dedicated table alongside `cas_visibility`:
  ```sql
  CREATE TABLE IF NOT EXISTS dtlto_cas_visibility (
      namespace TEXT NOT NULL,
      digest TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      last_accessed_ns INTEGER NOT NULL,
      PRIMARY KEY (namespace, digest)
  );
  CREATE INDEX IF NOT EXISTS idx_dtlto_cas_vis_digest ON dtlto_cas_visibility(digest);
  CREATE INDEX IF NOT EXISTS idx_dtlto_cas_vis_ns_lru ON dtlto_cas_visibility(namespace, last_accessed_ns);
  ```
- **CRITICAL restart durability in `CasVisibilityStore::open()`:**
  - Preload `SELECT namespace, digest, size_bytes FROM dtlto_cas_visibility` into `cache.dtlto_*` maps right alongside the `cas_visibility` preload!
  - Reseed `last_ts_ns` using `SELECT MAX(ts) FROM (SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM cas_visibility UNION ALL SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM dtlto_cas_visibility)`!
- Add separate maps inside `VisibilityCache` (strict lock order `db -> cache.write()`, reads `cache.read()` only):
  - `dtlto_by_digest: HashMap<String, HashSet<String>>`
  - `dtlto_ns_stats: HashMap<String, (u64, u64)>` (`(blob_count, total_bytes)`)
  - `dtlto_ns_blob_sizes: HashMap<(String, String), u64>`
- **Strict isolation & cross-class invariants:**
  - `is_visible(ns, digest)`, `is_public(digest)`, `namespace_stats(ns)`, `all_namespace_stats()` MUST **NOT** read `dtlto_*` maps (ThinLTO `.o` blobs never count against `max_private_cas_bytes` and are never exposed via tenant CAS downloads!).
  - `is_referenced(digest)` MUST check `by_digest.contains_key(digest) || dtlto_by_digest.contains_key(digest)`.
  - **Cross-class `is_now_unreferenced`:** Update **BOTH** `VisibilityCache::remove_namespace_digest` (and `remove_namespace_digest_if_linked_binary`) AND `VisibilityCache::remove_dtlto_namespace_digest` to compute `is_now_unreferenced = !self.by_digest.contains_key(digest) && !self.dtlto_by_digest.contains_key(digest)`!
  - `remove_evicted_digests(&[String])` and `reconcile_with_cas(&HashSet<String>)` MUST update **both** `cas_visibility` and `dtlto_cas_visibility`.
  - **Deduplicated `CasVisibilityStore::purge_namespace(ns, is_pinned) -> anyhow::Result<CasVisibilityPurgeResult>`:** Collect deduplicated unique digests for `ns` across **both** `ns_blob_sizes` and `dtlto_ns_blob_sizes`, evaluate `is_pinned` ONCE per unique digest (no double-counting `skipped_pinned_blobs`), delete non-pinned rows from **both** SQLite tables in one transaction, remove from **both** in-memory map sets BEFORE checking cross-class `!cache.is_referenced(&digest)`, and emit each newly unreferenced digest at most once in `CasVisibilityPurgeResult.unreferenced_digests`!
- New dedicated methods on `CasVisibilityStore`:
  - `pub fn record_dtlto_blob(&self, namespace: &str, digest: &str, size_bytes: u64) -> anyhow::Result<()>` (rejects `namespace.is_empty() || namespace == PUBLIC_NAMESPACE` and validates `size_to_sql_i64(size_bytes)?`).
  - `pub fn has_dtlto_blob(&self, namespace: &str, digest: &str) -> bool` (O(1) `cache.read()` check on `dtlto_by_digest`).
  - `pub fn touch_dtlto_blobs(&self, namespace: &str, digests: &[String]) -> anyhow::Result<()>`
  - `pub fn remove_dtlto_namespace_digest(&self, namespace: &str, digest: &str) -> anyhow::Result<Option<(u64, bool)>>` (mirrors `remove_namespace_digest`: `None` if absent, `Some((removed_bytes, is_now_unreferenced_across_both_classes))` if removed).
  - `pub fn all_dtlto_namespace_stats(&self) -> HashMap<String, (u64, u64)>` (for Prometheus `shardc_tenant_dtlto_cas_bytes`).

**Steps:**
1. Add DTLTO cache quota config defaults & env overrides in `src/config.rs`.
2. Add `compute_dtlto_object_cache_key` in `src/dtlto_validate.rs`.
3. Add `dtlto_object_cache` table, prepared batch get/delete, `is_dtlto_digest_referenced`, bounded LRU `put_dtlto_object` (with overwrite + shared-digest retention checks), and `purge_namespace_detailed` in `src/action_cache.rs`.
4. Add `dtlto_cas_visibility` table, `open()` preload & `last_ts_ns` reseed, separate `VisibilityCache` maps, cross-class `is_referenced`/`is_now_unreferenced`/`remove_evicted_digests`/`reconcile_with_cas`/deduplicated `purge_namespace`, and dedicated `dtlto_*` methods in `src/coordinator/cas_visibility.rs`.
5. Add unit tests in all 4 files.

**Tests:**
- `dtlto_validate::tests::compute_dtlto_object_cache_key_is_deterministic_order_invariant_and_tenant_scoped`: verifies import order independence, sensitivity to `namespace`, `llvm_major`, `target_triple`, `common_backend_args`, `primary_bc_digest`, `index_bc_digest`, and rejection of empty/`"public"` namespace.
- `action_cache::tests::dtlto_object_cache_lru_caps_overwrite_shared_digest_and_purge`: verifies 20k/4GiB caps, entry & byte LRU eviction, oversized single object skipped without wiping cache, overwrite with different digest returns old digest when unreferenced, shared-digest retention (key K1 evicted while key K2 still references digest D does NOT return D as unreferenced), `is_dtlto_digest_referenced`, `delete_dtlto_objects_batch`, and `purge_namespace_detailed` returning exact `dtlto_entries_deleted`.
- `coordinator::cas_visibility::tests::dtlto_cas_visibility_restart_reload_quota_isolation_and_cross_class_purge`: verifies `record_dtlto_blob` rejects empty/`"public"`, does NOT affect `is_visible` or `namespace_stats`, DOES protect `is_referenced` and cross-class `remove_namespace_digest` (`is_now_unreferenced == false`), survives close + `CasVisibilityStore::open()` reload (stats, `has_dtlto_blob`, `is_referenced`, `purge_namespace`), and deduplicates a digest present in BOTH `cas_visibility` and `dtlto_cas_visibility` during `purge_namespace`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- config::tests::dtlto_ dtlto_validate::tests action_cache::tests::dtlto_ coordinator::cas_visibility::tests::dtlto_` passes.

**Commit:** `feat(coordinator): add Cloud ThinLTO Object Cache storage, dedicated visibility quota class, and canonical key`

---

## Phase 2: Coordinator Two-Phase Cache Lookup, Inline `.o` CAS Ingest, S3 Hit Pinning, LRU Reclamation & Metrics

**Goal:** Wire the Cloud ThinLTO Object Cache into `CoordinatorState`, `WorkerSession` (via a dedicated per-session FIFO blocking consumer so heartbeats never starve), and Prometheus metrics: Phase-1 digest-only cache hits (with `dtlto_cas_visibility` check, S3-only hit pinning, stale-row self-healing, `ThinLtoRequestBlobs`-before-hit-results ordering, and full rollback on every reject path), 100%-hit fast-path, Phase-2 inline `.o` CAS ingest + CAS S3-only pin protection + `enqueue_s3_spill` after visibility/cache commit + TOCTOU-safe LRU reclamation (`spawn_s3_delete_guards`), and Coordinator DTLTO cache counters.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/coordinator/metrics.rs`

**Contracts:**

In `src/coordinator/state.rs`:
1. **S3-only hit pinning (`dtlto_s3_pins`):**
   - Add `dtlto_s3_pins: Mutex<HashMap<String, usize>>` on `CoordinatorState` (locked strictly after `pin_evict_gate` or standalone, NEVER nested inside `self.inner.lock()`!).
   - `pub fn is_dtlto_s3_pinned(&self, digest: &str) -> bool`, `fn add_dtlto_s3_pins(&self, digests: &[String])`, `fn remove_dtlto_s3_pins(&self, digests: &[String])` (1:1 non-deduplicated refcounts!).
   - Check `self.is_dtlto_s3_pinned(digest)` alongside `is_session_s3_pinned(digest)` in EVERY eviction/purge/S3-delete guard: `enforce_tenant_private_cas_quota`, `purge_tenant_cache`, `reclaim_evicted_binary_blobs`, `reclaim_evicted_dtlto_blobs`, `spawn_s3_delete_guards` (`service.rs:631`), AND `AdminServiceImpl::purge_tenant_cache` (`service.rs:10540`)!
   - Add `dtlto_s3_pinned_digests: Vec<String>`, `dtlto_jobs: u64`, `dtlto_hits: u64`, `dtlto_misses: u64` to `InFlightJob` (all 5 construction sites at `state.rs:3875, 4092, 4236, 4396, 4634`) and push `dtlto_s3_pinned_digests` into `DtltoCleanupWork` so S3-only pins are released cleanly outside `self.inner.lock()` in `finish_job` / `cancel_job_sync` / `drain_worker_orphans_locked`!
   - Add atomic `dtlto_cache_hits_total: AtomicU64`, `dtlto_cache_misses_total: AtomicU64` on `CoordinatorState` for `CoordinatorMetricsSnapshot`.
2. **Per-job cache keys on `DtltoBatchState` / `QueuedDtltoTask` / `InFlightDtltoTask`:**
   - Store `cache_key: Option<String>` on `QueuedDtltoTask` and `InFlightDtltoTask` (populated from Phase-1 `compute_dtlto_object_cache_key` when caching is enabled and `cache_ns != PUBLIC_NAMESPACE`; `None` when cache is disabled or `cache_ns == PUBLIC_NAMESPACE`).
   - Use `let cache_ns = if batch_ns.is_empty() { LEGACY_NAMESPACE } else { batch_ns.as_str() };`. When `cache_ns == PUBLIC_NAMESPACE` (`Prewarmer`) or `dtlto_cache_max_entries_per_tenant == 0 || dtlto_cache_max_bytes_per_tenant == 0`, bypass the ThinLTO object cache cleanly (all jobs treated as misses, Phase-2 cache put skipped), while STILL incrementing `parent_job.dtlto_jobs` and `parent_job.dtlto_misses`!
3. **Phase-1 cache lookup in `submit_dtlto_batch` (returns `(ThinLtoRequestBlobs, Vec<ThinLtoJobResult>)` so `ThinLtoRequestBlobs` is ALWAYS sent BEFORE hit `ThinLtoJobResult`s!):**
   - Lock 1: validate `parent_job_id` owned by `(worker_id, session_id)`, snapshot `(ns, leader_token_id_from_parent_job, access fields)`.
   - Outside lock: check `is_tenant_suspended(&ns)`.
   - If caching active (`cache_ns != PUBLIC_NAMESPACE && max_entries > 0 && max_bytes > 0`):
     1. Compute `job_cache_keys` for all jobs in `submit`.
     2. Hold `let _gate = self.pin_evict_gate.read()` while calling `self.action_cache.get_dtlto_objects_batch(cache_ns, &job_cache_keys)`:
        - For each cached hit `(job_idx, cached_obj)`:
          - In multi-tenant mode (`self.cas_visibility` is `Some(vis)`), require `vis.has_dtlto_blob(cache_ns, &cached_obj.obj_digest)` first (prevents cross-tenant resurrection of locally evicted blobs!).
          - Verify `self.pin_or_verify_blob_any_tier(&cached_obj.obj_digest, Duration::ZERO)`:
            - If `Ok((maybe_local_pin, raw_size))` with `raw_size == cached_obj.obj_raw_size`: mark job as **HIT**! If `maybe_local_pin` is `None` (S3-only!), call `self.add_dtlto_s3_pins(&[cached_obj.obj_digest.clone()])` while still holding `pin_evict_gate.read()`! Collect `hit_authed_digests.push(cached_obj.obj_digest.clone())` and call `add_worker_digest_auth(leader_tok, &[cached_obj.obj_digest])` outside `self.inner.lock()`.
            - Otherwise (missing from CAS/S3, visibility absent, or size mismatch): push `cache_key` into `stale_keys` and treat job as **MISS**.
     3. Drop `pin_evict_gate.read()`. If `!stale_keys.is_empty()`, self-heal via `action_cache.delete_dtlto_objects_batch(cache_ns, &stale_keys)`. If `!hit_digests.is_empty()` and `cas_visibility` is `Some(vis)`, touch via `vis.touch_dtlto_blobs(cache_ns, &hit_digests)`.
   - Compute `miss_unique_digests` ONLY from **MISS** jobs (so hit-only `.bc`/`.thinlto.bc` inputs are NEVER requested for upload and NEVER authorized to peers!), and check `dtlto_transient.pin_present_for_owner` only for `miss_unique_digests`.
   - **Shared rollback closure/helper for EVERY post-lookup reject path** (`!missing_digests.is_empty() && dtlto_transient.max_bytes() == 0`, `!parent_ok`, `duplicate DTLTO batch_id`): releases `batch_pins` via `dtlto_transient.release_batch_pins`, drops `hit_local_pins`, calls `self.remove_dtlto_s3_pins(&hit_s3_pins)`, and calls `self.remove_worker_digest_auth(leader_tok, &hit_authed_digests)` strictly outside `self.inner.lock()`!
   - Lock 2 (on accept):
     - Attach `hit_local_pins`, `hit_s3_pins`, and `hit_authed_digests` to `parent_job`.
     - Update `parent_job.dtlto_jobs/hits/misses` and Coordinator atomic `dtlto_cache_hits_total` / `dtlto_cache_misses_total`.
     - Store `DtltoBatchState` with `unique_digests = miss_unique_digests`, `jobs = miss_jobs` (paired with their `cache_key: Option<String>`), `remaining_jobs = miss_jobs.len()`.
     - Build `hit_results: Vec<ThinLtoJobResult>` (`from_cache: true, compile_locally: false, obj_digest, obj_raw_size, obj_zstd_inline: Vec::new()`) and return `(ThinLtoRequestBlobs { missing_digests, .. }, hit_results)` so `service.rs` sends `ThinLtoRequestBlobs` on `reliable_tx` FIRST, followed immediately by every `hit_result`!
   - **100%-hit fast path:** When `mark_dtlto_batch_inputs_ready` runs on a batch with `remaining_jobs == 0` (and `remaining_missing_digests.is_empty()`), it immediately removes the batch cleanly (zero tasks enqueued, leaving `parent_job`'s `.o` pins/s3-pins/auths intact until `finish_job`!).
4. **Phase-2 inline `.o` CAS ingest, S3-only CAS pin protection, cache put, & TOCTOU-safe LRU reclamation in `complete_dtlto_backend_task`:**
   - Return `Vec<S3InflightGuard>` from `complete_dtlto_backend_task` so `service.rs` calls `spawn_s3_delete_guards(&state, s3_guards)`!
   - Lock 1: extract `(leader_token_id, cache_ns, cache_key)` from `task` / `batch`.
   - Outside lock (only when `done.ok`):
     - **Inline `.o` (`!done.obj_zstd_inline.is_empty()`):**
       - Validate size bounds + decompress via `crate::worker::bitcode::decompress_bitcode_inline(&done.obj_zstd_inline, done.obj_raw_size as usize)` + verify `blake3::hash(&raw) == done.obj_digest` and `raw.len() == done.obj_raw_size`. If decompression or digest/length check fails -> mark `effective_ok = false` (with descriptive `coord_error`) so corrupt peer output retries instead of poisoning Link Leader!
       - If caching active (`cache_key.is_some()`): commit into persistent `self.cas.put_bytes_and_pin(Some(&done.obj_digest), false, &raw, Duration::ZERO)` (on `CasError::Io` log warning and skip cache/visibility write while still delivering the verified inline `.o` to Link Leader!). While holding `_temp_pin` and `pin_evict_gate.read()`: call `vis.record_dtlto_blob(cache_ns, &done.obj_digest, done.obj_raw_size)` (if multi-tenant) and `action_cache.put_dtlto_object(...)`. **ONLY AFTER** both succeed (while `_temp_pin` is still held), call `self.enqueue_s3_spill(done.obj_digest.clone(), done.obj_raw_size)`! Then drop `_temp_pin` and `pin_evict_gate.read()`.
     - **CAS `.o` (`done.obj_zstd_inline.is_empty()`):**
       - Verify `verify_worker_output_provenance` (when multi-tenant).
       - Acquire `let _gate = self.pin_evict_gate.read()` **BEFORE** `self.pin_or_verify_blob_any_tier(&done.obj_digest, Duration::ZERO)`!
       - If verified (`raw_size == done.obj_raw_size`): if `maybe_pin.is_none()` (S3-only!), call `self.add_dtlto_s3_pins(&[done.obj_digest.clone()])` while still holding `pin_evict_gate.read()`. If caching active (`cache_key.is_some()`): record `vis.record_dtlto_blob` (if multi-tenant) + `action_cache.put_dtlto_object` while still holding `pin_evict_gate.read()`. Drop `pin_evict_gate.read()`.
       - Call `add_worker_digest_auth(leader_tok, &[done.obj_digest])` outside lock; attach `maybe_pin`, `cas_s3_pin`, and `done.obj_digest` to `parent_job` in Lock 2 (rolling back all pins/s3-pins/auths outside lock if `!parent_live || !batch_live`!).
     - **TOCTOU-safe LRU reclamation (`reclaim_evicted_dtlto_blobs`):**
       - If `put_outcome.unreferenced_evicted_digests` is non-empty and `self.cas_visibility.is_some()`: call `self.reclaim_evicted_dtlto_blobs(cache_ns, &put_outcome.unreferenced_evicted_digests)`:
         1. Acquires `let _gate = self.pin_evict_gate.write()`.
         2. For each evicted `digest`:
            - **TOCTOU closure:** Check `if self.action_cache.is_dtlto_digest_referenced(cache_ns, digest).unwrap_or(true) { continue; }` (fail-closed!) so a concurrently re-inserted `.o` with the same digest is NEVER deleted!
            - Skip if `self.cas.is_pinned(digest) || self.is_session_s3_pinned(digest) || self.is_dtlto_s3_pinned(digest)`.
            - Call `vis.remove_dtlto_namespace_digest(cache_ns, digest)`: if `Some((_, true))` (`is_now_unreferenced`): call `self.cas.delete_if_unpinned_if(digest, || !vis.is_referenced(digest))` -> if deleted, `self.hot_cache.remove(digest)`; and if in `s3_cas` && `!is_session_s3_pinned` && `!is_dtlto_s3_pinned` && `!cas.is_pinned` && `!vis.is_referenced`, claim `S3InflightGuard` + eagerly call `s3.remove_digest(digest)` (mirroring `reclaim_evicted_binary_blobs`).
5. **Prometheus metrics (`src/coordinator/metrics.rs` + `CoordinatorMetricsSnapshot`):**
   - Expose `shardc_dtlto_cache_hits_total` (counter), `shardc_dtlto_cache_misses_total` (counter), and `shardc_tenant_dtlto_cas_bytes{tenant=...}` (gauge from `cas_visibility.all_dtlto_namespace_stats()`).

In `src/coordinator/service.rs`:
- **Dedicated per-session FIFO blocking consumer in `WorkerSession`:**
  - Create an unbounded channel `(dtlto_work_tx, mut dtlto_work_rx)` per session and spawn a single consumer task that processes `ThinLtoBatchSubmit`, `ThinLtoBatchInputsReady`, `ThinLtoBatchCancel`, and `ThinLtoBackendDone` sequentially inside `tokio::task::spawn_blocking` (keeping `in_stream.message()` + `Heartbeat` reads 100% non-blocking while strictly preserving `Submit -> InputsReady -> Cancel` ordering!).
  - On `ThinLtoBatchSubmit`: sends `ThinLtoRequestBlobs` on `reliable_tx` FIRST, then sends each Phase-1 hit `ThinLtoJobResult` on `reliable_tx`.
  - On `ThinLtoBackendDone`: always passes returned `s3_guards` to `spawn_s3_delete_guards(&state, s3_guards)` even if the session closes mid-call!
- Update **both** `spawn_s3_delete_guards` (`service.rs:631`) AND `AdminServiceImpl::purge_tenant_cache` (`service.rs:10540`) to check `&& !state_bg.is_dtlto_s3_pinned(digest)`.

**Steps:**
1. Add `dtlto_s3_pins`, `InFlightJob` DTLTO fields, Phase-1 lookup + visibility check + stale self-heal + full reject rollback + `(ThinLtoRequestBlobs, Vec<ThinLtoJobResult>)`, 100%-hit fast path, Phase-2 inline `.o` ingest + CAS S3-only pinning + `reclaim_evicted_dtlto_blobs` (with `is_dtlto_digest_referenced` under `pin_evict_gate.write()`), and `CoordinatorMetricsSnapshot` fields in `src/coordinator/state.rs`.
2. Add Prometheus rendering in `src/coordinator/metrics.rs`.
3. Wire per-session FIFO blocking consumer, `ThinLtoRequestBlobs`-before-hit-results send order, `spawn_s3_delete_guards(&state, s3_guards)`, and both `is_dtlto_s3_pinned` guards in `src/coordinator/service.rs`.
4. Add unit tests in `state.rs`, `service.rs`, and `metrics.rs`.

**Tests:**
- `coordinator::state::tests::dtlto_cloud_cache_hit_miss_inline_ingest_self_heal_s3_pin_and_lru_reclaim`: verifies cold miss -> inline `.o` ingest into `state.cas` + `dtlto_cas_visibility` -> second batch Phase-1 100% hit with empty `missing_digests` and `ThinLtoRequestBlobs` preceding hit `ThinLtoJobResult { from_cache: true }` -> stale evicted row & cross-tenant missing visibility row self-heal as miss -> `"public"` namespace bypasses cache cleanly -> early reject rollback leaves `dtlto_s3_pins` & `worker_cas_auth` at 0 -> S3-only hit & CAS S3-only output acquire `dtlto_s3_pins` blocking premature S3 delete until `finish_job` -> LRU eviction reclaims unreferenced `.o` (while preserving a concurrently re-referenced digest) and leaves `cas_visibility` `.rlib` blobs untouched -> `purge_tenant_cache` reclaims all tenant ThinLTO blobs.
- `coordinator::metrics::tests::renders_dtlto_cache_and_tenant_cas_metrics`: verifies Prometheus output contains `shardc_dtlto_cache_hits_total`, `shardc_dtlto_cache_misses_total`, and `shardc_tenant_dtlto_cas_bytes`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- coordinator::state::tests::dtlto_ coordinator::service::tests::dtlto_ coordinator::metrics::tests::renders_dtlto` passes.

**Commit:** `feat(coordinator): integrate Cloud ThinLTO Object Cache lookup, inline ingest, S3 pinning, and metrics`

---

## Phase 3: Per-Build DTLTO Telemetry Proto, Coordinator Builds Store, Admin CLI & Client Trace/Summary

**Goal:** Propagate per-job and per-build DTLTO telemetry (`dtlto_jobs`, `dtlto_hits`, `dtlto_misses`, `dtlto_wall_ms`, `local_fallback_jobs`, `fallback_reason`) from Coordinator + Worker through `ExecuteEvent`, client JSONL traces, `builds.db`, and `shardc cargo` build summaries, plus expose `dtlto_object_entries_deleted` on `PurgeTenantCacheResponse` and `shardc admin purge-tenant-cache`.

**Edit:**
- `proto/shardc.proto`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/coordinator/builds.rs`
- `src/coordinator/admin_cli.rs`
- `src/client/trace.rs`
- `src/client/wrap_common.rs`
- `src/client/cc_wrap.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `src/client/shadow.rs` (test `ExecuteEvent` literal)
- `src/client/wrap.rs` (test `ExecuteEvent` literals)
- `src/worker/runner.rs` (only setting `dtlto_telemetry: None` on `JobCompleted`)
- Integration test files in `tests/` constructing `JobCompleted`, `ExecuteEvent`, `CrateSpanProto`, or `ReportBuildRequest` (mechanical `None` defaults).

**Contracts:**

In `proto/shardc.proto`:
```protobuf
message DtltoJobTelemetry {
  uint64 jobs = 1;
  uint64 hits = 2;
  uint64 misses = 3;
  uint64 wall_ms = 4;
  uint64 local_fallback_jobs = 5;
  string fallback_reason = 6;
}
```
- `JobCompleted`: add `optional DtltoJobTelemetry dtlto_telemetry = 5;`
- `ExecuteEvent`: add `optional DtltoJobTelemetry dtlto_telemetry = 17;` (NOT on `ActionResult`!)
- `CrateSpanProto`: add `optional DtltoJobTelemetry dtlto_telemetry = 20;`
- `ReportBuildRequest`: add `optional DtltoJobTelemetry dtlto_summary = 20;`
- `BuildSummaryProto`: add `optional DtltoJobTelemetry dtlto_summary = 20;`
- `PurgeTenantCacheResponse`: add `uint64 dtlto_object_entries_deleted = 9;` (plus `PurgeTenantCacheOutcome.dtlto_object_entries_deleted` via `action_cache.purge_namespace_detailed` in `state.rs` and `PurgeTenantCacheJson` + text output in `admin_cli.rs`).

Exact propagation & security contracts:
1. **Coordinator merge INSIDE `finish_job` BEFORE `event_tx.send(event)` (`state.rs:5077–5135`, `service.rs:9316, 9411, 9677`):**
   - Add `dtlto_telemetry: Option<DtltoJobTelemetry>` to `JobEvent::Completed`.
   - `service.rs` passes worker-reported `done.dtlto_telemetry` into `JobEvent::Completed` before calling `state.finish_job(...)`.
   - Inside `finish_job`, BEFORE calling `event_tx.send(event)`: merge Coordinator's authoritative `job.dtlto_jobs` / `job.dtlto_hits` / `job.dtlto_misses` with worker-reported `wall_ms` / `local_fallback_jobs` / `fallback_reason`, scrubbing `fallback_reason` via `crate::telemetry::scrub_secrets_and_paths(&raw, &[], crate::telemetry::MAX_REASON_STR_BYTES)` (never raw byte slicing!), and omitting as `None` when all counters are 0 and `fallback_reason` is empty.
   - In `service.rs`: forward `dtlto_telemetry` to `send_completed_event` on **both** `result.exit_code == 0` (`service.rs:9316`) AND `result.exit_code != 0` (`service.rs:9411`).
2. **Coordinator `builds.rs`:**
   - Add `#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)] pub struct StoredDtltoTelemetry { #[serde(default)] pub jobs: u64, #[serde(default)] pub hits: u64, #[serde(default)] pub misses: u64, #[serde(default)] pub wall_ms: u64, #[serde(default)] pub local_fallback_jobs: u64, #[serde(default)] pub fallback_reason: String }` on `StoredCrateSpan` (`#[serde(default, skip_serializing_if = "Option::is_none")] pub dtlto_telemetry: Option<StoredDtltoTelemetry>`).
   - Add `dtlto_summary_json TEXT NOT NULL DEFAULT ''` column via idempotent `migrate_builds_schema(conn)`.
   - Update ALL **four** `SELECT` queries (`LIST_ALL_TENANTS_SQL`, `LIST_ALL_TENANTS_BY_STATUS_SQL`, `list_builds`, `get_build`) to include `dtlto_summary_json` at column index 19 in `summary_from_row`, shifting `spans_json` and `build_script_events_json` in `get_build` from indices `19, 20` to `20, 21`!
   - In `record_build`: clamp `wall_ms` to `MAX_BUILD_WALL_MS`, scrub `fallback_reason` via `scrub_secrets_and_paths(..., &[], MAX_REASON_STR_BYTES)`, drop all-zero+empty telemetry to `None`, and synthesize `dtlto_summary` from `bounded_in` spans when `req.dtlto_summary` is `None` (mirroring `build_script_summary`).
3. **Client serde type, scrubbing, aggregation & backward-compat `FinishBuild` (`trace.rs`, `wrap_common.rs`, `cc_wrap.rs`, `daemon.rs`, `cargo_cmd.rs`):**
   - Define `#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)] pub struct DtltoTelemetry { #[serde(default)] pub jobs: u64, #[serde(default)] pub hits: u64, #[serde(default)] pub misses: u64, #[serde(default)] pub wall_ms: u64, #[serde(default)] pub local_fallback_jobs: u64, #[serde(default, skip_serializing_if = "String::is_empty")] pub fallback_reason: String }` in `src/client/trace.rs`, with `#[serde(default, skip_serializing_if = "Option::is_none")] pub dtlto_telemetry: Option<DtltoTelemetry>` on `RemoteTraceStats`, `TraceRecord`, and `CrateSpanWire` (`cc_wrap.rs` sets `None`).
   - `RemoteTraceStats::merge_from` / `TraceSession::merge_remote_stats`: replace `dtlto_telemetry` when the incoming stats carry `Some(t)` (so a retry reflects the final remote link execution); add `TraceSession::dtlto_telemetry(&self) -> Option<&DtltoTelemetry>`.
   - `daemon.rs::execute_remote_pipeline` (`daemon.rs:12685–12865`): copy `ev.dtlto_telemetry` into `stats.dtlto_telemetry` **before** `if result.exit_code == 0` so failed links preserve telemetry.
   - `wrap_common.rs::build_crate_span_wire` and `daemon.rs::build_report_request_from_spans`: scrub `dtlto_telemetry.fallback_reason` via `scrub_secrets_and_paths` (with `&prefixes` in `wrap_common.rs`). Aggregate `dtlto_summary` across **all** `&spans` (before `retain_bounded_spans` truncates to 512): sum `jobs`, `hits`, `misses`, `wall_ms`, `local_fallback_jobs`, take first non-empty scrubbed `fallback_reason`, emit `None` when all counters are 0 and `fallback_reason` is empty.
   - **Backward-compatible `FinishBuild` IPC:** Add `DaemonResponse::BuildFinished { dtlto_summary: Option<DtltoTelemetry> }`. In the `FinishBuild` handler (`daemon.rs:7890–7911`), extract `dtlto_summary` from the built report **before** moving `req` into `upload_build_report` (so LAN/unauthenticated builds still display the summary!), return `DaemonResponse::BuildFinished { dtlto_summary: Some(s) }` ONLY when `dtlto_summary.is_some()` and `DaemonResponse::Ack` when `None` (preserving existing `daemon.rs:41642` and older clients!). Update `DaemonClient::finish_build` to accept both `DaemonResponse::Ack => Ok(None)` and `DaemonResponse::BuildFinished { dtlto_summary } => Ok(dtlto_summary)`.
   - **`cargo_cmd.rs` summary line (`cargo_cmd.rs:2328–2343`):** Gated by `std::io::stderr().is_terminal() || force_summary` (NOT gated by `thin_target_enabled`!). Add `format_dtlto_summary_line(summary: &DtltoTelemetry) -> Option<String>`:
     - When `jobs > 0`: e.g. `shardc: ThinLTO distributed {jobs} modules ({hits} cache hits [{pct}%], {remote} remote{local_suffix}{wall_suffix})` (omitting `wall_suffix` if `wall_ms == 0`, including `, {local_fallback_jobs} local fallback` if `> 0`, appending ` [fallback: {reason}]` if `fallback_reason` non-empty).
     - When `jobs == 0 && !fallback_reason.is_empty()`: `shardc: ThinLTO fallback ({fallback_reason})`.
     - Otherwise `None`.

**Steps:**
1. Update `proto/shardc.proto` and update existing struct literals across `src/` (including `cc_wrap.rs`, `shadow.rs`, `wrap.rs`, `runner.rs`) and `tests/`.
2. Wire Coordinator `finish_job` merge (with `scrub_secrets_and_paths`), `send_completed_event` on both exit==0 and exit!=0, `purge_namespace_detailed` in `state.rs`, `admin_cli.rs`, and `builds.rs` migration/queries/scrubbing/synthesis.
3. Wire Client `DtltoTelemetry` across `trace.rs`, `wrap_common.rs`, `daemon.rs` (backward-compatible `BuildFinished`/`Ack`), and `cargo_cmd.rs` summary formatting.
4. Add unit tests in `builds.rs`, `trace.rs`, and `daemon.rs`.

**Tests:**
- `coordinator::builds::tests::record_and_query_build_persists_and_scrubs_dtlto_telemetry`: verifies `builds.db` migration, all 4 `SELECT` paths (`get_build`, `list_builds`, `list_all_tenants*`), `dtlto_summary` + per-span `dtlto_telemetry` round-trip, span synthesis when `dtlto_summary` is `None`, and secret/path scrubbing of `fallback_reason`.
- `client::trace::tests::trace_and_summary_format_dtlto_telemetry`: verifies `DtltoTelemetry` JSONL round-trip, `format_dtlto_summary_line` for full-hit / partial-hit / local-fallback / zero-job-fallback / zero-wall-ms cases, and `DaemonClient::finish_build` accepting both `Ack` and `BuildFinished`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- coordinator::builds::tests::record_and_query_build_persists_and_scrubs_dtlto client::trace::tests::trace_and_summary_format_dtlto client::daemon::tests::local_ac_fail_closed` passes.

**Commit:** `feat(telemetry): add DTLTO per-job and per-build cache telemetry across coordinator and client`

---

## Phase 4: Milestone 3 Cloud ThinLTO Cache & Telemetry E2E Tests

**Goal:** Verify Cloud ThinLTO Object Cache hits, PR-edit partial hits, quota isolation, cross-tenant isolation, stale-row self-healing, `PurgeTenantCache` reclamation, and telemetry end-to-end against real Coordinator + mock Peer Worker(s) (deterministic on every `linux-gnu` host).

**Edit:**
- `tests/m3_dtlto_cloud_cache_and_telemetry_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`.
2. Spin up a real multi-tenant Coordinator + mock peer worker(s) (mirroring `m2a2`'s `connect_mock_worker` so all 3 tests run deterministically on every `linux-gnu` host without skipping!).
3. **Important test invariants:**
   - Pass `no_cache: true` on Batch 2 / Batch 3 `ExecuteRequest`s so the Coordinator's final-binary Action Cache doesn't short-circuit before reaching the Link Leader!
   - Complete the producing parent job (`JobCompleted`) before testing LRU eviction reclamation, `PurgeTenantCache`, or manual CAS eviction so active parent-job `.o` pins are released first!

**Tests:**
- `m3_cloud_thinlto_cache_cold_miss_then_full_hit_zero_upload_and_pr_edit_partial_hit`: runs Batch 1 (2 modules -> 0 hits, 2 misses, both compiled by mock peer, `ExecuteEvent.dtlto_telemetry` reports `jobs=2, hits=0, misses=2`); runs Batch 2 (`no_cache: true`, identical inputs) -> `ThinLtoRequestBlobs` arrives FIRST with `missing_digests.is_empty()` followed by 2 `ThinLtoJobResult { from_cache: true }` with **0 bytes uploaded** to `UploadTransientBlobs`, Link Leader downloads both `.o` blobs via `CasService::DownloadBlob` verifying byte equality, `ExecuteEvent.dtlto_telemetry` reports `jobs=2, hits=2, misses=0`, and `metrics_snapshot()` reflects hits/misses; runs Batch 3 (`no_cache: true`, 1 module modified) -> 1 Phase-1 hit + 1 miss (only the missed module's `.bc`/`.thinlto.bc` requested in `missing_digests`!).
- `m3_tenant_isolation_quota_isolation_and_purge_tenant_cache`: verifies Tenant B misses Tenant A's cached ThinLTO objects; verifies Tenant A's tenant token CANNOT directly download its cached ThinLTO `.o` via `CasService::DownloadBlob` (`NotFound`) and `cas_visibility.namespace_stats("tenant_a")` is unchanged; after completing the parent job, verifies hitting a tight `dtlto_cache_max_bytes_per_tenant` evicts old `.o` objects without touching Tenant A's `cas_visibility` `.rlib` blobs or `max_private_cas_bytes`; verifies `PurgeTenantCache` reports `dtlto_object_entries_deleted > 0` and deletes unreferenced `.o` blobs from local CAS.
- `m3_stale_evicted_row_self_heals_as_miss`: after completing the producing parent job (releasing its `.o` pin), manually evicts the cached `.o` blob from local CAS via `cas.delete_if_unpinned_if(&digest, || true)` (with no S3), submits a matching batch (`no_cache: true`), and verifies Coordinator transparently self-heals the stale `dtlto_object_cache` row, requests the module's inputs in `missing_digests`, recompiles on mock peer, and succeeds!

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m3_dtlto_cloud_cache_and_telemetry_e2e` passes.
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 3 Cloud ThinLTO Object Cache and telemetry E2E tests`
