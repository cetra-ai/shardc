# Plan: M18b-2 — Client Persistent Local Action Cache (`local_ac.db`), FIFO Verify Runner & 0-RTT Hit Path

## Summary

Milestone M18b-2 implements the Client side of M18b (Zero-RTT Local Action Cache with 1-RTT Build-Start Verify & Pin) on top of M18b-1's Coordinator foundation (`VerifyAndPinOutputs`, `matched_action_key`, `RenewSessionLeaseResponse.lease_created`). It introduces a dedicated bounded SQLite WAL module (`src/client/local_ac.rs`, default `50,000` entries / `256 MiB` LRU) storing verified `ActionResult` metadata and small non-stub outputs (such as `.d` dep-info), wires `shardc cargo` to fire daemon-registered `StartBuild` before `prewarm_sysroot` with a canonical cross-worktree `workspace_key` derived once from `--manifest-path`/`cwd`, runs a strict-FIFO generation-ordered `VerifyAndPinOutputs` runner sharing serialized session-lease coordination with `ensure_session_lease`, and adds the sound 6-gate 0-RTT / 1-RTT local AC hit path (supporting both `thin_target = true` and `thin_target = false`) plus comprehensive unit and E2E tests.

---

## Prerequisites

- **M18b-1 merged into base branch** (providing `VerifyAndPinOutputs`, `matched_action_key` on `GetActionResultResponse`/`PrepareActionResponse`/`ExecuteEvent`, and `RenewSessionLeaseResponse.lease_created`).
- Design doc: `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (§3.2, §4 D3–D8, §5, §6 M18b-2).
- Existing crates already in `Cargo.toml`: `rusqlite = { version = "0.43.0", features = ["bundled"] }`, `blake3 = "1.8.9"`, `prost`.

---

## Read First

- `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (§3.2, §4 D3–D8, §5, §6 M18b-2)
- `src/config.rs` (`ClientConfig` L120–182, `Config::load_with_env` L815–825, `client_*_path` L1632–1650)
- `src/client/trace.rs` (`RemoteTraceStats` L8–50, `TraceRecord` L66–100, `TraceSession::start` L377–407, `merge_remote_stats` L553–593, tests L768–875)
- `src/transport.rs` (`CoordinatorClientTransport` L248–253, accessors L379–389)
- `src/client/mod.rs` (L1–26)
- `src/client/cargo_cmd.rs` (`extract_cargo_manifest_path` L502–530, `probe_git_rev_parse` / `collect_git_metadata` L1102–1133, `run_cargo` L1243–1675)
- `src/client/daemon.rs`:
  - `DaemonRequest` (`ExecuteRemote` L448–463, `ExecuteShards` L464–478, `HydrateStubs` L479–482, `PrewarmSysroot` L561–564, `StartBuild` L592–603, `FinishBuild` L611–615)
  - `CoordinatorSessionLease` (L1891–1896), `DaemonState` (L2864–2919 & 5 constructors L4374, L14042, L14157, L14346, L15429)
  - `evict_cas_pool` (L3120–3145), `evict_channel` (L3212–3264), `ensure_session_lease` (L3266–3417), `renew_due_session_leases` (L3419–3449)
  - `spawn_sysroot_prewarm` (L4000–4120), `idle_tick` / `lease_tick` (L4491–4558)
  - `HydrateStubs` handler (L5175–5194), `StartBuild` / `FinishBuild` handlers (L5743–5800)
  - `try_complete_from_ac_hit` (L7257–7353), `execute_remote_pipeline_with_options` (L7470–8611), `run_execute_shards_uds` (L8631–8965)
  - `download_outputs_for_pipeline` / `download_action_outputs_staged` (L10612–10819)
  - `DaemonClient` (L11442–11682, `execute_remote_streaming` L11875–11887, `open_execute_shards` L12045–12059, `start_build` L12529–12571)
- `src/stub.rs` (`is_stub_eligible_output` L82–87)
- `src/action_key.rs` (`should_skip_action_cache` L454–467)

---

## What It Is, and What It Is Not

**What works when done:**
- Clean rebuilds (`cargo clean && cargo build`) and parallel git worktrees launched via `shardc cargo` (including the passive `cargo` shim) resolve cached crates in **0 RTT** (`thin_target = true`) or **1 RTT direct CAS download** (`thin_target = false` and linked binaries, skipping `PrepareAction`), while paying 1 async `VerifyAndPinOutputs` RTT at build start that overlaps Cargo startup.
- Works identically across sibling git worktrees and `--manifest-path` builds via a canonical `git-common-dir` `workspace_key` derived once at `StartBuild`.
- Enforces every soundness, security, and billing invariant: fail-closed daemon build registration (`SHARDC_BUILD_ID` without registered `StartBuild` falls back to 1-RTT M18a), strict FIFO generation-ordered verification, pre-RPC `last_renewed` with safety margin + active-build `lease_tick` renewal, `RenewSessionLease.lease_created` pin-loss detection, pre-RPC `cache_epoch` snapshot + `matched_action_key`-required writes, `PurgeTenantCache` invalidation, `missing_digests`/`MissingStubs`/`HydrateStubs`/`NotFound` cleanup, `unpinned_digests` preservation, and graceful `Code::Unimplemented` fallback against legacy coordinators.

**Out of scope:**
- Raw `RUSTC_WRAPPER=shardc cargo` builds without `shardc cargo` (intentionally stay on 1-RTT M18a per D8).
- Storing `.rlib`, `.rmeta`, `.so`, `.dylib`, `*.rcgu.o`, or linked binary bytes locally.
- Caching `shardc-cc` C/C++ objects locally.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D3** | Strict-FIFO generation-ordered `VerifyAndPinOutputs` runner (1-shot transport reconnect, `channel_gen` check, `lease_created` adoption on both `VerifyAndPinOutputs` and `RenewSessionLease`, pre-RPC `last_renewed` + active-build `lease_tick` renewal). |
| **D4** | Pre-RPC `cache_epoch` snapshot before local AC writes; refresh `max_cached_binary_bytes` on every `VerifyAndPinOutputs` response; `missing_digests` deletes entries while `unpinned_digests` preserves them. |
| **D5** | Require coordinator-returned `matched_action_key` (validated against `{primary, secondary, bitcode}`), `!should_skip_action_cache(&req)`, `!embeds_canonical_src_path && !embeds_canonical_out_path`, glibc & binary-cap guards. |
| **D6** | `tenant_scope = BLAKE3(auth_token)` (or `"legacy"`) on `CoordinatorClientTransport`; canonical `git-common-dir` `workspace_key` derived once at `StartBuild`; many-to-many workspace membership in dedicated `src/client/local_ac.rs` SQLite module (`50,000` entries / `256 MiB`). |
| **D8** | Scope M18b strictly to daemon-registered `shardc cargo` builds (firing `StartBuild` before `prewarm_sysroot`, `local_ac_enabled = false` on `--no-cache`); raw `RUSTC_WRAPPER` stays on 1-RTT M18a. |
| **User Decisions 2A / 3** | Support both `thin_target = true` and `thin_target = false`; default `50,000` entries / `256 MiB` SQLite cap. |

---

## Versions

None — all dependencies (`rusqlite`, `blake3`, `prost`, `uuid`) are already in `Cargo.toml`.

---

## Dependency Graph & Parallelism

```
       ┌─────────────────────────────┐
       ▼                             ▼
Phase 1A [PARALLEL]           Phase 1B [PARALLEL]
(src/client/local_ac.rs +     (src/config.rs +
 src/client/mod.rs:            src/client/trace.rs +
 standalone SQLite store)      src/transport.rs:
                               config, trace, tenant_scope)
       │                             │
       └──────────────┬──────────────┘
                      ▼
Phase 2 (src/client/cargo_cmd.rs + src/client/daemon.rs:
         StartBuild ordering, build registry, FIFO verify runner,
         6-gate 0-RTT hit path, pre-RPC epoch writes, cleanup, unit tests)
                      │
                      ▼
Phase 3 (tests/m18b2_local_ac_e2e.rs + 12 existing Coordinator-AC-counter / legacy-lease E2E tests:
         full E2E suite across thin/non-thin, worktrees, purge, eviction, unpinned,
         caps, auth, legacy, plus disabling local AC / legacy proxy fixes in existing tests)
```

- **Phase 1A** (`src/client/local_ac.rs`, `src/client/mod.rs`) and **Phase 1B** (`src/config.rs`, `src/client/trace.rs`, `src/transport.rs`) have **zero overlapping files** and **zero cross-dependencies**, so they run **in parallel** in separate worktrees right away!

---

## Phase 1A [PARALLEL with Phase 1B]: Persistent SQLite Local Action Cache (`src/client/local_ac.rs`)

- **Goal:** Implement the standalone bounded SQLite WAL `LocalActionCache` module in `src/client/local_ac.rs` (exported from `src/client/mod.rs`) with full unit test coverage for storage, lookup priority, many-to-many workspace indexing, remote-referenced digest extraction, LRU eviction, epoch management, and stale-digest invalidation.
- **Edit:**
  - `src/client/local_ac.rs` (new)
  - `src/client/mod.rs`

### Contracts

1. **Constants (`src/client/local_ac.rs`):**
```rust
pub const DEFAULT_LOCAL_AC_MAX_ENTRIES: u64 = 50_000;
pub const DEFAULT_LOCAL_AC_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum raw byte size of a single small non-stub output blob (e.g. `.d`) stored locally.
pub const MAX_LOCAL_AC_INLINE_BLOB_BYTES: usize = crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES;
/// Maximum cumulative raw bytes of small non-stub output blobs stored per entry.
pub const MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES: usize = crate::proto::MAX_INLINE_OUTPUT_TOTAL_BYTES;
```

2. **SQLite schema (WAL mode, `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;`):**
```sql
CREATE TABLE IF NOT EXISTS local_ac_meta (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    cache_epoch TEXT NOT NULL,
    max_cached_binary_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (coordinator_url, tenant_scope)
);

CREATE TABLE IF NOT EXISTS local_ac_entries (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    action_key TEXT NOT NULL,
    result_proto BLOB NOT NULL,
    inline_blobs_bin BLOB NOT NULL,    -- deterministic little-endian binary map of digest -> raw bytes for small non-stub, non-executable outputs
    entry_bytes INTEGER NOT NULL,      -- result_proto.len() + inline_blobs_bin.len()
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, action_key)
);

CREATE INDEX IF NOT EXISTS idx_local_ac_entries_lru
    ON local_ac_entries(last_accessed_ns);

CREATE TABLE IF NOT EXISTS local_ac_workspace_keys (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    workspace_key TEXT NOT NULL,
    action_key TEXT NOT NULL,
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, workspace_key, action_key),
    FOREIGN KEY (coordinator_url, tenant_scope, action_key)
        REFERENCES local_ac_entries(coordinator_url, tenant_scope, action_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_local_ac_ws_lru
    ON local_ac_workspace_keys(coordinator_url, tenant_scope, workspace_key, last_accessed_ns DESC);

CREATE TABLE IF NOT EXISTS local_ac_output_digests (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    digest TEXT NOT NULL,
    action_key TEXT NOT NULL,
    is_remote_referenced INTEGER NOT NULL, -- 1 if stub-eligible OR is_executable OR NOT cached in inline_blobs_bin; 0 if non-stub, non-executable AND cached locally
    PRIMARY KEY (coordinator_url, tenant_scope, digest, action_key),
    FOREIGN KEY (coordinator_url, tenant_scope, action_key)
        REFERENCES local_ac_entries(coordinator_url, tenant_scope, action_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_local_ac_digest_lookup
    ON local_ac_output_digests(coordinator_url, tenant_scope, digest);
```
Binary encoding for `inline_blobs_bin` (little-endian, keys sorted lexicographically for determinism, zero extra crates): `[u32 count][u32 digest_len][digest utf8 bytes][u32 data_len][raw data bytes]...`. Decoder MUST validate bounds, exact trailing-byte exhaustion, and BLAKE3 digest match for every decoded entry so corrupt disk bytes fail cleanly rather than corrupting a build.

3. **Public structs & API (`src/client/local_ac.rs`):**
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeMeta {
    pub cache_epoch: String,
    pub max_cached_binary_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct LocalAcEntry {
    pub matched_action_key: String,
    pub result: crate::proto::ActionResult,
    /// Raw bytes for small non-stub outputs (e.g. `.d`) stored locally.
    pub cached_blobs: HashMap<String, Vec<u8>>,
}

pub struct LocalActionCache { ... } // Mutex<LocalAcInner> + max_entries + max_bytes

impl LocalActionCache {
    /// Opens (creating parent directories synchronously if needed) the SQLite WAL database.
    pub fn open(path: &Path, max_entries: u64, max_bytes: u64) -> anyhow::Result<Self>;

    /// Returns persisted `(cache_epoch, max_cached_binary_bytes)` for `(coordinator_url, tenant_scope)`.
    pub fn get_scope_meta(&self, coordinator_url: &str, tenant_scope: &str) -> anyhow::Result<Option<ScopeMeta>>;

    /// Persists `(cache_epoch, max_cached_binary_bytes)` for `(coordinator_url, tenant_scope)`.
    /// Rejects empty `cache_epoch`.
    pub fn set_scope_meta(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        cache_epoch: &str,
        max_cached_binary_bytes: u64,
    ) -> anyhow::Result<()>;

    /// Deletes all entries (and cascaded workspace/digest rows) for the given `(coordinator_url, tenant_scope)`
    /// when `local_ac_meta` has no row or an empty `cache_epoch` for that scope.
    pub fn purge_unepoched_entries(&self, coordinator_url: &str, tenant_scope: &str) -> anyhow::Result<u64>;

    /// Purges all entries for `(coordinator_url, tenant_scope)` and updates `local_ac_meta` to the
    /// new `(cache_epoch, max_cached_binary_bytes)` in a single transaction (used on `epoch_mismatch`).
    /// Rejects empty `new_cache_epoch`.
    pub fn purge_scope_and_set_meta(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        new_cache_epoch: &str,
        max_cached_binary_bytes: u64,
    ) -> anyhow::Result<u64>;

    /// Looks up the first matching entry in priority order `(primary_key, secondary_key, bitcode_key)`.
    /// Does NOT mutate LRU on lookup (caller calls `touch_hit` after all 6 gates pass!).
    pub fn get(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
        bitcode_key: Option<&str>,
    ) -> anyhow::Result<Option<LocalAcEntry>>;

    /// Refreshes `last_accessed_ns` on `local_ac_entries` and (ONLY if `updated_rows > 0`, so
    /// concurrent LRU eviction never trips `FOREIGN KEY constraint failed`) upserts
    /// `(workspace_key, action_key)` membership in `local_ac_workspace_keys` after a confirmed
    /// 0-RTT/1-RTT local AC hit.
    pub fn touch_hit(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        action_key: &str,
    ) -> anyhow::Result<()>;

    /// Atomically inserts/updates an entry ONLY IF `local_ac_meta.cache_epoch` currently equals
    /// `expected_epoch` AND `max_entries > 0 && max_bytes > 0` (returns `Ok(false)` without writing
    /// if epoch is absent/empty/changed or caps are 0!).
    /// Stores `result` proto, eligible small non-stub non-executable `cached_blobs` (strictly excluding
    /// stub-eligible outputs AND `out.is_executable` outputs, and enforcing
    /// `MAX_LOCAL_AC_INLINE_BLOB_BYTES` / `MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES`),
    /// upserts `local_ac_workspace_keys` membership (NEVER using `INSERT OR REPLACE` on
    /// `local_ac_entries`, which would trigger `ON DELETE CASCADE` and wipe sibling workspaces!),
    /// replaces `local_ac_output_digests` rows for `(coordinator_url, tenant_scope, action_key)`
    /// (deduplicated by `digest` with `is_remote_referenced = MAX(...)`, where an output is remote-
    /// referenced iff `is_stub_eligible_output(&out.rel_path) || out.is_executable || !cached_blobs.contains_key(&out.digest)`),
    /// then enforces global `(max_entries, max_bytes)` LRU eviction.
    #[allow(clippy::too_many_arguments)]
    pub fn put_if_epoch_matches(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        expected_epoch: &str,
        action_key: &str,
        result: &crate::proto::ActionResult,
        cached_blobs: &HashMap<String, Vec<u8>>,
    ) -> anyhow::Result<bool>;

    /// Returns up to `limit` unique `is_remote_referenced = 1` output digests belonging to
    /// `(coordinator_url, tenant_scope, workspace_key)` ordered deterministically via
    /// `GROUP BY d.digest ORDER BY MAX(w.last_accessed_ns) DESC LIMIT ?4`.
    pub fn recent_remote_digests_for_workspace(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<String>>;

    /// Deletes every entry in `(coordinator_url, tenant_scope)` referencing any digest in `digests`
    /// (cascading to `local_ac_workspace_keys` and `local_ac_output_digests`).
    pub fn delete_entries_referencing_digests(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        digests: &[String],
    ) -> anyhow::Result<u64>;
}

/// Pure helper: returns the deduplicated list of output digests in `result` that MUST be present in
/// `session_pinned_digests` for Gate 6:
/// every output where `crate::stub::is_stub_eligible_output(&out.rel_path) || out.is_executable || !cached_blobs.contains_key(&out.digest)`.
/// (Identical for both `thin_target = true` and `thin_target = false`, because `cached_blobs` NEVER
/// contains stub-eligible or executable outputs.)
pub fn required_remote_digests_for_entry(
    result: &crate::proto::ActionResult,
    cached_blobs: &HashMap<String, Vec<u8>>,
) -> Vec<String>
```

### Steps

1. Create `src/client/local_ac.rs` implementing:
   - Synchronous `if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) { std::fs::create_dir_all(parent)?; }` inside `LocalActionCache::open` BEFORE `rusqlite::Connection::open(path)` (prevents racing async `staging_dir_bg` on cold `data_dir` startup).
   - Schema (`inline_blobs_bin`), deterministic little-endian binary blob-map encoder/decoder (verifying BLAKE3 digest match on decode), monotonic `last_ts_ns` counter (matching `src/action_cache.rs:38-45, 223-234`), and every public method in Contract 3.
2. In `put_if_epoch_matches`:
   - Return `Ok(false)` immediately if `self.max_entries == 0 || self.max_bytes == 0 || expected_epoch.is_empty() || result.exit_code != 0`.
   - Collect eligible `filtered_blobs` strictly excluding any digest referenced by an output where `is_stub_eligible_output(&out.rel_path) || out.is_executable`, and enforcing `MAX_LOCAL_AC_INLINE_BLOB_BYTES` per blob and `MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES` cumulative per entry.
   - **NEVER use `INSERT OR REPLACE` on `local_ac_entries`** (under `PRAGMA foreign_keys = ON`, `INSERT OR REPLACE` executes `DELETE` + `INSERT`, firing `ON DELETE CASCADE` and silently wiping sibling workspaces in `local_ac_workspace_keys`!). Instead use:
     `INSERT INTO local_ac_entries (...) VALUES (...) ON CONFLICT(coordinator_url, tenant_scope, action_key) DO UPDATE SET result_proto = excluded.result_proto, inline_blobs_bin = excluded.inline_blobs_bin, entry_bytes = excluded.entry_bytes, last_accessed_ns = excluded.last_accessed_ns`.
   - Upsert `local_ac_workspace_keys` with `ON CONFLICT(coordinator_url, tenant_scope, workspace_key, action_key) DO UPDATE SET last_accessed_ns = excluded.last_accessed_ns`.
   - Replace digest rows cleanly: `DELETE FROM local_ac_output_digests WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = ?3`, then insert deduplicated `(digest, is_remote_referenced)` rows using `ON CONFLICT(coordinator_url, tenant_scope, digest, action_key) DO UPDATE SET is_remote_referenced = MAX(local_ac_output_digests.is_remote_referenced, excluded.is_remote_referenced)` (handles two outputs in one `ActionResult` sharing the same digest, e.g. two 0-byte files).
   - Compute `is_remote_referenced = i64::from(is_stub_eligible_output(&out.rel_path) || out.is_executable || !filtered_blobs.contains_key(&out.digest))`.
   - Run global LRU eviction (`max_entries`, `max_bytes`) inside the same transaction.
3. In `recent_remote_digests_for_workspace`: query `SELECT d.digest FROM local_ac_output_digests d JOIN local_ac_workspace_keys w ON w.coordinator_url = d.coordinator_url AND w.tenant_scope = d.tenant_scope AND w.action_key = d.action_key WHERE d.coordinator_url = ?1 AND d.tenant_scope = ?2 AND w.workspace_key = ?3 AND d.is_remote_referenced = 1 GROUP BY d.digest ORDER BY MAX(w.last_accessed_ns) DESC LIMIT ?4`.
4. Ensure `get` validates `result.exit_code == 0`, decodes `result_proto` and `inline_blobs_bin`, and deletes any corrupt row cleanly rather than failing the build.
5. Export `pub mod local_ac;` in `src/client/mod.rs` (alphabetical, between `linker_script` and `mcp`).
6. Add comprehensive unit tests in `src/client/local_ac.rs`.

### Tests

- `client::local_ac::tests::open_creates_missing_parent_dirs_and_epoch_guard_blocks_mismatched_writes`: opens `local_ac.db` inside a non-existent nested directory; verifies `put_if_epoch_matches` returns `Ok(false)` when meta missing, epoch differs, or `max_entries == 0`/`max_bytes == 0`, and `Ok(true)` when matching; `purge_unepoched_entries` removes orphaned rows only for the target scope; `purge_scope_and_set_meta` atomically wipes only the target `(coordinator_url, tenant_scope)`.
- `client::local_ac::tests::lookup_priority_tenant_isolation_and_blob_exclusions`: verifies `(primary, secondary, bitcode)` priority order, tenant/coordinator partitioning, corrupt `inline_blobs_bin` row auto-deletion, and that `.rlib`/`.rmeta` stub-eligible outputs AND small `is_executable == true` (`<= 256 KiB`) outputs are NEVER persisted in `cached_blobs` and are always marked `is_remote_referenced = 1`.
- `client::local_ac::tests::many_to_many_workspace_membership_and_recent_remote_digests_limit`: shared registry crate written by Repo A, then updated via `put_if_epoch_matches` by Repo B (proving `ON CONFLICT DO UPDATE` preserves Repo A's `local_ac_workspace_keys` row!), plus duplicate-digest outputs in one `ActionResult` (e.g. two 0-byte files) do not fail `UNIQUE`, appears in `recent_remote_digests_for_workspace` for BOTH Repo A and Repo B, excludes locally cached `.d` digests (`is_remote_referenced = 0`), includes stub-eligible, executable, and uncached `> MAX_LOCAL_AC_INLINE_BLOB_BYTES` (`256 KiB`) outputs (`is_remote_referenced = 1`), and respects `limit` ordered by `MAX(w.last_accessed_ns) DESC`.
- `client::local_ac::tests::lru_eviction_and_delete_entries_referencing_digests`: verifies `max_entries` and `max_bytes` LRU eviction cascades to `local_ac_workspace_keys` and `local_ac_output_digests`, and `delete_entries_referencing_digests` removes only entries referencing the evicted digest.

### Done When

```bash
/home/sebastien/.cargo/bin/cargo test --lib client::local_ac::tests
```

### Commit

`feat(m18b2): add persistent SQLite LocalActionCache module with epoch, workspace, and digest indexing`

---

## Phase 1B [PARALLEL with Phase 1A]: Client Config (`local_ac_*`), `TraceRecord.local_ac_hit` & `CoordinatorClientTransport::tenant_scope`

- **Goal:** Add `ClientConfig` local-AC fields and env overrides, `Config::client_local_ac_path()`, additive `local_ac_hit: bool` on `RemoteTraceStats` and `TraceRecord`, and deterministic 0-RTT `CoordinatorClientTransport::tenant_scope()`.
- **Edit:**
  - `src/config.rs`
  - `src/client/trace.rs`
  - `src/transport.rs`

### Contracts

1. **`src/config.rs` (`ClientConfig`):**
   - Fields (with defaults):
     ```rust
     pub local_ac_enabled: bool,      // true
     pub local_ac_max_entries: u64,   // 50_000
     pub local_ac_max_bytes: u64,     // 256 * 1024 * 1024
     ```
   - Env overrides in `Config::load_with_env` (right after `SHARDC_CLIENT_OPTIMISTIC_EXECUTE`):
     - `SHARDC_CLIENT_LOCAL_AC_ENABLED` (`parse_env_bool`)
     - `SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES` (`parse_env_int::<u64>`)
     - `SHARDC_CLIENT_LOCAL_AC_MAX_BYTES` (`parse_env_int::<u64>`)
   - Path helper (right after `client_learned_env_path` at L1649):
     ```rust
     pub fn client_local_ac_path(&self) -> PathBuf {
         self.resolved_data_dir().join("client").join("local_ac.db")
     }
     ```

2. **`src/client/trace.rs`:**
   - Add `pub local_ac_hit: bool,` to `RemoteTraceStats` (L24) and propagate `self.local_ac_hit = other.local_ac_hit;` in `RemoteTraceStats::merge_from` (L42).
   - Add `#[serde(default)] pub local_ac_hit: bool,` to `TraceRecord` (L99), initialize `local_ac_hit: false` in `TraceSession::start` (L406), propagate `self.record.local_ac_hit = stats.local_ac_hit;` in `TraceSession::merge_remote_stats` (L586), clear `self.record.local_ac_hit = false;` in `TraceSession::set_outcome` when `!matches!(outcome, "remote_hit" | "remote_miss" | "sharded")` (matching `orig_compile_ms` at L598-601), and reset `self.record.local_ac_hit = false;` in `TraceSession::set_fallback` (L604) so a post-hit local fallback (e.g. `EnvDepMismatch`) never emits `local_ac_hit: true` with `outcome: "local_fallback"`.
   - Update the 4 exhaustive test literals in `src/client/trace.rs` (`L797`, `L839`, `L855`, `L874`).

3. **`src/transport.rs` (`CoordinatorClientTransport`):**
   ```rust
   /// Deterministic 0-RTT tenant partition key for local client caches:
   /// `"legacy"` when no auth token is configured, or lowercase 64-char BLAKE3 hex
   /// of the configured bearer token (never returning or persisting the raw secret).
   pub fn tenant_scope(&self) -> String {
       match self.auth_token.as_ref() {
           Some(secret) => blake3::hash(secret.as_str().as_bytes()).to_hex().to_string(),
           None => "legacy".to_string(),
       }
   }
   ```

### Steps

1. Update `src/config.rs` per Contract 1 and add unit test `config::tests::client_local_ac_defaults_toml_and_env_overrides`.
2. Update `src/client/trace.rs` per Contract 2 and extend `remote_trace_stats_merge_and_serde_default` to assert `local_ac_hit` merging and backwards-compatible `#[serde(default)]` deserialization of older trace JSON lines without `"local_ac_hit"`.
3. Add `CoordinatorClientTransport::tenant_scope()` to `src/transport.rs` and add unit test `transport::tests::tenant_scope_is_legacy_without_token_and_blake3_with_token` (verifying raw token never appears in `tenant_scope`, two distinct tokens produce distinct 64-hex scopes, and `None` produces `"legacy"`).

### Tests

- `config::tests::client_local_ac_defaults_toml_and_env_overrides`
- `client::trace::tests::remote_trace_stats_merge_and_serde_default` (plus `write_trace_record_concurrent_append_produces_valid_jsonl`)
- `transport::tests::tenant_scope_is_legacy_without_token_and_blake3_with_token`

### Done When

```bash
/home/sebastien/.cargo/bin/cargo test --lib config::tests::client_local_ac
/home/sebastien/.cargo/bin/cargo test --lib client::trace::tests
/home/sebastien/.cargo/bin/cargo test --lib transport::tests::tenant_scope
```

### Commit

`feat(m18b2): add client local_ac config, TraceRecord.local_ac_hit, and transport tenant_scope`

---

## Phase 2 (after Phase 1A + Phase 1B merge): `StartBuild` Ordering, Build Registry, FIFO Verify Runner, 6-Gate 0-RTT Hit Path & Cleanup

- **Goal:** Wire `shardc cargo` to derive canonical `workspace_key` once and fire `StartBuild` before `prewarm_sysroot`, implement fail-closed daemon build registration, the strict-FIFO generation-ordered `VerifyAndPinOutputs` runner with shared serialized session-lease coordination, pre-RPC `last_renewed` + active-build `lease_tick` renewal, the 6-gate 0-RTT / 1-RTT local AC hit path, pre-RPC `cache_epoch` snapshot writes, and all stale-entry cleanup paths in `src/client/daemon.rs`.
- **Edit:**
  - `src/client/cargo_cmd.rs`
  - `src/client/daemon.rs`

### Contracts

1. **`src/client/cargo_cmd.rs` — Canonical `workspace_key` & startup ordering:**
   - Helper `async fn resolve_workspace_key(cwd: &Path, cargo_args: &[String]) -> String`:
     - Anchor dir = `extract_cargo_manifest_path(cargo_args)` resolved against `cwd` (taking `.parent()` if it ends in `Cargo.toml` or is a file), falling back to `cwd`.
     - Run `probe_git_rev_parse(&anchor_dir, &["rev-parse", "--git-common-dir"])` under a 500ms timeout. If non-empty, resolve relative paths against `anchor_dir`, canonicalize (falling back to `lexical_normalize`), and return `format!("git:{}", path.display())`.
     - Otherwise walk ancestors of `anchor_dir` for `Cargo.lock` — canonicalizing `lock_path` (falling back to `lexical_normalize`) and returning `format!("lock:{}", lock_path.display())` — and finally fall back to `format!("dir:{}", std::fs::canonicalize(&anchor_dir).unwrap_or_else(|_| lexical_normalize(&anchor_dir)).display())`.
   - In `run_cargo` (`L1243-1675`):
     - Move `StartBuild` to run **BEFORE** `prewarm_sysroot` (`L1561`) whenever `daemon.is_some() && !is_non_project && !config.client.disable`:
       - Compute `workspace_key = resolve_workspace_key(cwd, cargo_args).await`.
       - Compute `local_ac_enabled = config.client.local_ac_enabled && !effective_no_cache`.
       - Compute `upload_telemetry = config.client.upload_build_telemetry`.
       - Only run `collect_git_metadata` when `upload_telemetry` is true (otherwise pass empty `repo`/`branch`/`commit_sha` to avoid unnecessary git subprocesses).
       - Call `dc.start_build(...)` (timeout 200ms) passing `workspace_key`, `local_ac_enabled`, `upload_telemetry`.
       - Export `cmd.env("SHARDC_BUILD_ID", &build_id)` and set `active_build_id = Some(build_id); build_started = Some(Instant::now());`.
     - Keep `dc.finish_build(build_id, exit_code, wall_ms)` at `L1658-1669` unconditionally whenever `active_build_id` is `Some` (so registered builds are always deregistered even when `upload_telemetry == false`).

2. **`src/client/daemon.rs` — UDS wire additions, `DaemonClient` & `StartBuild`/`FinishBuild` handlers:**
   - `DaemonRequest::StartBuild`: add `#[serde(default)] workspace_key: String`, `#[serde(default)] local_ac_enabled: bool`, `#[serde(default = "default_true")] upload_telemetry: bool`.
   - `DaemonRequest::ExecuteRemote`: add `#[serde(default = "default_true")] local_ac_enabled: bool`, `#[serde(default)] build_id: Option<String>`.
   - `DaemonRequest::ExecuteShards`: add `#[serde(default)] build_id: Option<String>`.
   - `DaemonClient`: add `local_ac_enabled: bool` (default `true`) and `build_id: Option<String>` (default `None`), builder methods `with_local_ac_enabled` and `with_build_id`, update the 4 internal `Self { ... }` sites (`L11576`, `L11629`, `L11653`, `L11669`; there are 0 external test struct literals).
   - `DaemonClient::start_build` (`L12529-12571`): append parameters `workspace_key: String, local_ac_enabled: bool, upload_telemetry: bool` and forward them in `DaemonRequest::StartBuild`.
   - `DaemonClient::connect_or_spawn(config)`:
     - Forward `SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES` and `SHARDC_CLIENT_LOCAL_AC_MAX_BYTES` when spawning daemon.
     - Attach `.with_local_ac_enabled(config.client.local_ac_enabled)` and `.with_build_id(std::env::var("SHARDC_BUILD_ID").ok().filter(|s| !s.is_empty()))`.
   - **`DaemonRequest::StartBuild` handler (`L5743-5771`):**
     - Call `state.build_telemetry.lock().await.start_build(...)` **ONLY IF `upload_telemetry == true`** (preserves `SHARDC_TELEMETRY=0` opt-out in `tests/m10b_build_telemetry_e2e.rs:1204-1222`!).
     - Call `state.enqueue_verify_and_pin(build_id, coordinator_url, workspace_key)` **ONLY IF `local_ac_enabled && state.local_ac.is_some() && !build_id.is_empty() && !coordinator_url.is_empty()`**.
   - **`DaemonRequest::FinishBuild` handler (`L5787-5800`):**
     - Remove `&build_id` from `state.registered_builds` BEFORE calling `build_telemetry.finish_build(...)` so completed builds never leak or keep `lease_tick` renewing past build end.

3. **`src/client/daemon.rs` — Registered Builds, Session Lease & Strict-FIFO Verify Runner:**
   ```rust
   const SESSION_LEASE_LIVENESS_SAFETY_MARGIN: Duration = Duration::from_secs(5);
   const VERIFY_AND_PIN_AWAIT_TIMEOUT: Duration = Duration::from_secs(3);
   const VERIFY_AND_PIN_RPC_TIMEOUT: Duration = Duration::from_secs(5);

   struct RegisteredLocalAcBuild {
       coordinator_url: String,
       required_verify_generation: u64,
       workspace_key: String,
       last_activity_at: Instant,
   }

   struct CoordinatorLocalAcState {
       verify_generation: u64,
       completed_verify_generation: u64,
       verified: bool,
       verified_channel_gen: u64,
       verified_session_id: String,
       verified_cache_epoch: String,
       session_pinned_digests: HashSet<String>,
       pending_queue: VecDeque<(u64, String)>, // (gen, workspace_key) strictly FIFO
       runner_active: bool,
   }
   ```
   - Stored on `DaemonState`:
     - `local_ac: Option<Arc<crate::client::local_ac::LocalActionCache>>` (opened at `config.client_local_ac_path()` in `run_daemon` with `config.client.local_ac_max_entries` / `local_ac_max_bytes`; warning + `None` fail-open if SQLite open fails; opened in `dir.join("local_ac.db")` in test constructors!).
     - `registered_builds: std::sync::Mutex<HashMap<String, RegisteredLocalAcBuild>>`
     - `local_ac_verify: std::sync::Mutex<HashMap<String, CoordinatorLocalAcState>>`
     - `local_ac_verify_notify: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Notify>>>`
     - `verify_and_pin_unsupported: std::sync::Mutex<HashMap<String, u64>>` (maps `coordinator_url -> channel_gen`)
   - **Strict lock ordering (ZERO `!Send` guards across `.await` and ZERO deadlocks):**
     - `session_lease_in_flight` (`tokio::sync::Mutex`) -> `channels` (`tokio::sync::Mutex`, always dropped before next lock) -> `session_leases` (`tokio::sync::Mutex`) -> `local_ac_verify` (`std::sync::Mutex`, NEVER held across `.await`).
     - Small new helpers on `DaemonState` / module: `async fn is_channel_current(&self, coordinator_url: &str, channel_gen: u64) -> bool` (checks `self.channels.lock().await`), `async fn current_channel_gen(&self, coordinator_url: &str) -> Option<u64>`, and `fn total_output_bytes(outputs: &[crate::proto::OutputFile]) -> u64` (`outputs.iter().fold(0u64, |acc, o| acc.saturating_add(o.size_bytes))`).
   - **Pre-RPC `last_renewed`, short-TTL renewal & `lease_created` in `ensure_session_lease` (`L3266-3417`) and `renew_due_session_leases` (`L3419-3449`):**
     - Helpers:
       ```rust
       fn lease_effective_ttl(ttl_secs: u64) -> Duration {
           if ttl_secs <= 5 {
               Duration::from_secs(ttl_secs.max(1)) / 2
           } else {
               Duration::from_secs(ttl_secs)
                   .saturating_sub(SESSION_LEASE_LIVENESS_SAFETY_MARGIN)
                   .max(Duration::from_secs(1))
           }
       }
       fn lease_is_live(entry: &CoordinatorSessionLease) -> bool {
           entry.last_renewed.elapsed() < lease_effective_ttl(entry.ttl_secs)
       }
       fn lease_renew_interval(ttl_secs: u64) -> Duration {
           Duration::from_secs((ttl_secs / 3).max(1)).min(lease_effective_ttl(ttl_secs) / 2)
       }
       ```
     - At all 3 renewal-check sites (`daemon.rs:3286`, `L3330`, `L3426`): use `lease_is_live(&entry) && entry.last_renewed.elapsed() < lease_renew_interval(entry.ttl_secs)` for the fast path (`L3286`, `L3330`), and `!lease_is_live(&entry) || entry.last_renewed.elapsed() >= lease_renew_interval(entry.ttl_secs)` in `renew_due_session_leases` (`L3426`).
     - **Atomicity with Gate 3 + Gate 6 (`session_leases -> local_ac_verify`):** Perform ALL THREE `local_ac_verify` invalidations (`!lease_is_live`, `resp.lease_created == true`, and non-`Unimplemented` error/timeout) **while still holding `self.session_leases.lock().await`** (respecting the strict lock order `session_leases -> local_ac_verify` with zero `.await` under `local_ac_verify`) so no concurrent `ExecuteRemote` can observe a refreshed `last_renewed` with stale `verified == true` / stale `session_pinned_digests`:
       - When a local lease entry is found with `!lease_is_live(&entry)` inside `ensure_session_lease` (slow path): under `session_leases.lock().await`, remove it from `session_leases` and invalidate `local_ac_verify` (`verified = false`, clear `session_pinned_digests`) before renewing/minting.
       - Capture `let rpc_started = Instant::now();` BEFORE calling `cas_client.renew_session_lease(...)`, store `last_renewed: rpc_started`.
       - On `Ok(Ok(resp))`: under `session_leases.lock().await`, insert the updated `CoordinatorSessionLease` AND if `resp.lease_created == true` for a previously tracked session, invalidate `local_ac_verify` (`verified = false`, clear `session_pinned_digests`) inside the same `session_leases` critical section!
       - On non-`Unimplemented` error or timeout: under `session_leases.lock().await`, remove the local lease from `session_leases` and invalidate `local_ac_verify` (`verified = false`, clear `session_pinned_digests`).
   - **`lease_tick` (`L4532-4558`) & `idle_tick` (`L4491-4522`):**
     - `lease_tick`: also renew when `state.has_active_registered_builds()`.
     - `idle_tick`: reap `registered_builds` entries where `last_activity_at.elapsed() >= EXPLICIT_BUILD_STALE_TIMEOUT` **unconditionally** (outside the `state.active_conns == 0` guard) so a crashed `shardc cargo` build never keeps `has_active_registered_builds()` true while other connections are active.
   - **`evict_channel` (`L3212-3264`) & `evict_cas_pool` (`L3120-3145`):**
     - On eviction: clear `session_pinned_digests` and set `verified = false` for `coordinator_url` (and in `evict_channel`, remove `verify_and_pin_unsupported` if matching `expected_gen`).
   - **Strict-FIFO Verify Runner (`enqueue_verify_and_pin` + `run_fifo_verify_runner` + `run_single_verify_pass`):**
     - Called synchronously inside `StartBuild` handler when `local_ac_enabled == true && state.local_ac.is_some() && !build_id.is_empty() && !coordinator_url.is_empty()`:
       1. Increment `st.verify_generation += 1` (`let gen = st.verify_generation;`), set `st.verified = false;`.
       2. Register `build_id -> RegisteredLocalAcBuild { coordinator_url, required_verify_generation: gen, workspace_key, last_activity_at: Instant::now() }`.
       3. Push `(gen, workspace_key)` onto `st.pending_queue`. If `!st.runner_active`, set `st.runner_active = true` and `tokio::spawn(run_fifo_verify_runner(Arc::clone(state), coordinator_url))`.
     - Inside `run_fifo_verify_runner` (drains `pending_queue` strictly FIFO in ascending `gen` order):
       - Install an RAII `Drop` guard (`VerifyRunnerActiveGuard`) that on unexpected exit/panic acquires `local_ac_verify.lock()`, sets `st.runner_active = false`, advances `st.completed_verify_generation = st.completed_verify_generation.max(st.verify_generation)`, and calls `notify.notify_waiters()` so no waiter or future build can ever wedge!
       - In the normal loop: pop `(pass_gen, workspace_key)` from `pending_queue`; if `None`, disarm the RAII guard, set `st.runner_active = false` under `local_ac_verify.lock()`, and return.
       - Call `run_single_verify_pass(&state, &coordinator_url, pass_gen, &workspace_key).await` (returns `()`, never `?`s out of the loop!).
       - Unconditionally after `run_single_verify_pass` returns: update `st.completed_verify_generation = st.completed_verify_generation.max(pass_gen);` under `local_ac_verify.lock()`, drop lock, and call `notify.notify_waiters();` before popping the next item.
     - Inside `run_single_verify_pass`:
       - Acquire per-coordinator `session_lease_in_flight` lock (shared with `ensure_session_lease`!).
       - Up to 2 attempts (1-shot stale-channel reconnect on transport error OR mid-flight `channel_gen` eviction):
         1. `let (channel_gen, channel) = match state.get_or_connect_channel(&coordinator_url).await { Ok(v) => v, Err(_) => { invalidate_local_ac_verify; break; } };`
         2. Check `verify_and_pin_unsupported` for `(coordinator_url, channel_gen)` -> if unsupported, break cleanly (`verified` stays `false`).
         3. Purge unepoched rows via `local_ac.purge_unepoched_entries(&coordinator_url, &tenant_scope)`.
         4. Read latest `meta = local_ac.get_scope_meta(&coordinator_url, &tenant_scope)` (`known_cache_epoch = meta.map(|m| m.cache_epoch).unwrap_or_default()`).
         5. Read `digests = if known_cache_epoch.is_empty() { Vec::new() } else { local_ac.recent_remote_digests_for_workspace(&coordinator_url, &tenant_scope, &workspace_key, MAX_VERIFY_AND_PIN_DIGESTS) }`.
         6. Under `session_leases.lock().await`: if an entry exists for `coordinator_url` with `entry.channel_gen == channel_gen`: if `lease_is_live(&entry)`, reuse `entry.session_id.clone()`; else remove expired entry from `session_leases`, invalidate `local_ac_verify` (`verified = false`, clear `session_pinned_digests`), and mint fresh `mr-{pid}-{nanos}-{seq}`. Otherwise mint fresh `mr-{pid}-{nanos}-{seq}` (do NOT call `RenewSessionLease` — `VerifyAndPinOutputs` creates/renews it in 1 RTT!).
         7. Capture `let rpc_started = Instant::now();`, call `exec_client.verify_and_pin_outputs(VerifyAndPinOutputsRequest { session_id, known_cache_epoch, digests })` under `VERIFY_AND_PIN_RPC_TIMEOUT`.
         8. On `Err(status)` or timeout:
            - If `status.code() == Code::Unimplemented`: record `verify_and_pin_unsupported`, clear `session_pinned_digests`, `verified = false`, break.
            - If `is_transport_status(&status) && attempt == 0`: `state.evict_channel(&coordinator_url, channel_gen).await`, `continue` (1-shot reconnect!).
            - Else: remove `coordinator_url` from `session_leases` if `entry.channel_gen == channel_gen`, clear `session_pinned_digests`, `verified = false`, break.
         9. Verify `state.is_channel_current(&coordinator_url, channel_gen).await`: if evicted mid-flight and `attempt == 0`, `continue`; else leave `verified = false` and break.
         10. If `resp.cache_epoch.is_empty()`: clear `session_pinned_digests`, leave `verified = false`, and break (never persist an empty `cache_epoch`!).
         11. Adopt server lease (`session_leases.lock().await.insert(coordinator_url, CoordinatorSessionLease { session_id, channel_gen, ttl_secs: resp.ttl_secs.max(1), last_renewed: rpc_started })`).
         12. If `resp.epoch_mismatch`:
             - `local_ac.purge_scope_and_set_meta(&coordinator_url, &tenant_scope, &resp.cache_epoch, resp.max_cached_binary_bytes)`
             - `state.clear_remote_digests(&coordinator_url)`
             - Clear `session_pinned_digests`, `verified = false`, break.
         13. Otherwise (`!resp.epoch_mismatch`):
             - `local_ac.set_scope_meta(&coordinator_url, &tenant_scope, &resp.cache_epoch, resp.max_cached_binary_bytes)`
             - If `!resp.missing_digests.is_empty()`: `local_ac.delete_entries_referencing_digests(&coordinator_url, &tenant_scope, &resp.missing_digests)` + `state.forget_remote_digests(&coordinator_url, &resp.missing_digests)`.
             - Compute `newly_pinned = sent_digests \ (missing_digests ∪ unpinned_digests)`.
             - Under `local_ac_verify.lock()`:
               - If `resp.lease_created || st.verified_session_id != session_id || st.verified_channel_gen != channel_gen`: replace `st.session_pinned_digests = newly_pinned`.
               - Else: remove **both** `resp.missing_digests` AND `resp.unpinned_digests` from `st.session_pinned_digests`, then merge `st.session_pinned_digests.extend(newly_pinned)`.
               - Update `verified_channel_gen = channel_gen`, `verified_session_id = session_id`, `verified_cache_epoch = resp.cache_epoch`.
               - Set `st.verified = st.verify_generation == pass_gen;` (only `true` if no newer `StartBuild` arrived!).
               - Break.
   - **Await helper (`await_verify_generation(coordinator_url, min_required_gen: u64)`):**
     - Used **BEFORE `get_or_connect_channel` and `ensure_session_lease`** in:
       1. `spawn_sysroot_prewarm` (`L4045`, passing `min_required_gen = 0` so if a `StartBuild` verify pass is in flight, prewarm waits for it and reuses the session lease instead of racing a redundant `RenewSessionLease`).
       2. `run_execute_shards_uds` (`L8724`, when `build_id` is registered for `coordinator_url`: refresh `registered_builds[build_id].last_activity_at = Instant::now()` and pass `min_required_gen = reg.required_verify_generation`).
       3. `execute_remote_pipeline_with_options` (`L7485`, when `build_id` is registered for `coordinator_url`: pass `min_required_gen = reg.required_verify_generation`).
     - Wait loop MUST register `Notify` BEFORE checking `local_ac_verify.lock()` (matching `daemon.rs:2956-2962`) to prevent missed wakeups:
       ```rust
       let _ = tokio::time::timeout(VERIFY_AND_PIN_AWAIT_TIMEOUT, async {
           loop {
               let notified = notify.notified();
               tokio::pin!(notified);
               notified.as_mut().enable();
               {
                   let guard = self.local_ac_verify.lock().unwrap_or_else(|p| p.into_inner());
                   let done = match guard.get(coordinator_url) {
                       Some(st) => {
                           let target = st.verify_generation.max(min_required_gen);
                           st.completed_verify_generation >= target
                       }
                       None => min_required_gen == 0,
                   };
                   if done {
                       return;
                   }
               }
               notified.await;
           }
       })
       .await;
       ```

4. **`src/client/daemon.rs` — 6-Gate Local AC Hit Path & Pre-RPC `cache_epoch` Write Guard:**
   - **Hoisting & Ordering in `execute_remote_pipeline_with_options` (`L7483-7655`):**
     - Hoist `secondary_action_key`, `bitcode_action_key`, and `is_linked_binary` from inside the `ran_preflight` `else` branch (`L7646-7648`) to right after `let has_tree_bundles = ...;` so both the 6-gate local AC check AND `maybe_store_local_ac_entry` on the 1-RTT `Execute` fast path have them.
     - Run `await_verify_generation` (when `build_id` is registered) **BEFORE** the 6-gate check AND **BEFORE** `get_or_connect_channel`, `ensure_session_lease`, and `get_or_connect_cas_pool`!
     - Move `get_or_connect_channel`, `ensure_session_lease`, and `get_or_connect_cas_pool` **AFTER** the 6-gate local AC hit check so a true 0-RTT hit opens ZERO network channels, ZERO CAS pools, and issues ZERO `RenewSessionLease` RPCs!
   - **6-gate hit check** (runs right after `await_verify_generation` and BEFORE `get_or_connect_channel` / `collect_unique_input_sources` / `PrepareAction` / `Execute`):
     - Gate 1: `local_ac_enabled`, `state.local_ac.is_some()`, `build_id` matches a live `RegisteredLocalAcBuild` for `coordinator_url` (refreshing its `last_activity_at`), `!crate::action_key::should_skip_action_cache(&req)`, `let Some(current_channel_gen) = state.current_channel_gen(coordinator_url).await`, and `!state.is_verify_and_pin_unsupported(coordinator_url, current_channel_gen)`.
     - Gate 2: `local_ac.get(coordinator_url, &tenant_scope, action_key, secondary_action_key.as_deref(), bitcode_action_key.as_deref())` returns `Some(entry)` and `local_ac.get_scope_meta(coordinator_url, &tenant_scope)` returns `Some(scope_meta)`.
     - Gate 4: `linked_glibc_compatible_for_request(&req, &entry.result)`.
     - Gate 5: If `is_linked_binary`: `scope_meta.max_cached_binary_bytes > 0 && total_output_bytes(&entry.result.outputs) <= scope_meta.max_cached_binary_bytes`.
     - Gate 3 & Gate 6 (evaluated **atomically** respecting lock order `session_leases.lock().await` -> `local_ac_verify.lock()`, with NO `.await` while holding `local_ac_verify`):
       - `session_leases.get(coordinator_url)` has `lease.channel_gen == current_channel_gen && lease_is_live(lease)`.
       - `st.verified == true`, `st.verified_channel_gen == current_channel_gen`, `st.verified_session_id == lease.session_id`, `st.completed_verify_generation >= st.verify_generation.max(reg.required_verify_generation)`, and `st.verified_cache_epoch == scope_meta.cache_epoch`.
       - `let required_remote = required_remote_digests_for_entry(&entry.result, &entry.cached_blobs);` — EVERY digest in `required_remote` is in `st.session_pinned_digests`!
     - **Hit completion:**
       - Check if any non-stub output needs remote CAS download:
         `needs_cas_download = entry.result.outputs.iter().any(|o| !(req.omit_output_blobs && is_stub_eligible_output(&o.rel_path)) && !entry.cached_blobs.contains_key(&o.digest))`.
       - If `!needs_cas_download` (**true 0-RTT path!**): build `DownloadedActionOutputs` directly from `entry.cached_blobs` for only the needed non-stub outputs in `entry.result.outputs`, verifying `bytes.len() as u64 == out.size_bytes` for every included blob (if any size mismatches, invalidate that digest and fall through cleanly to the normal remote pipeline, matching `download_action_outputs_staged:10704-10711`); set `stats.bytes_downloaded = 0`, `stats.download_ms = 0`, and compute `thin_target_bytes_avoided` over skipped stub-eligible outputs without touching `cas_pool` or network!
       - If `needs_cas_download` (**1-RTT direct CAS download path** for linked binaries / `thin_target = false` / oversized `.d`): connect `cas_pool = match state.get_or_connect_cas_pool(coordinator_url).await { Ok(p) => p, Err(err) => return RemotePipelineOutcome::Fallback { ... } }` (matching `daemon.rs:7513-7522`) and call `download_outputs_with_transport_retry(..., &entry.result, &entry.cached_blobs, req.omit_output_blobs, staging_target, None, DOWNLOAD_TRANSPORT_RETRY_ATTEMPTS)`. Handle all 3 `OutputDownloadError` arms explicitly:
         - `Err(OutputDownloadError::NotFound(digest))`: call `state.invalidate_stale_digests(coordinator_url, &[digest])` and fall through transparently to the normal remote pipeline!
         - `Err(OutputDownloadError::Transport(reason))` / `Err(OutputDownloadError::Other(reason))`: emit `maybe_emit_trial_notice` and return `RemotePipelineOutcome::Fallback` (matching `try_complete_from_ac_hit` `L7329-7351`).
       - On success: set `stats.from_action_cache = true`, `stats.local_ac_hit = true`, `stats.ac_lookup_ms = 0`, `stats.bytes_downloaded`, `stats.download_ms`, `stats.thin_target_bytes_avoided`, `stats.output_files`, `stats.orig_compile_ms`, `stats.orig_worker_speed_score`; call `local_ac.touch_hit(coordinator_url, &tenant_scope, &reg.workspace_key, &entry.matched_action_key)`; call `state.mark_remote_digests_known(coordinator_url, required_remote.into_iter())`; drop `local_claim` and return `RemotePipelineOutcome::Completed`!
   - **Pre-RPC `cache_epoch` snapshot & write helper (`maybe_store_local_ac_entry`):**
     - Snapshot `let pre_rpc_epoch: Option<String>` from `local_ac.get_scope_meta(coordinator_url, &tenant_scope)` AFTER `await_verify_generation` (and after Gate 1–6 miss) and BEFORE issuing `PrepareAction`, `GetActionResult`, or `Execute`.
     - Call `maybe_store_local_ac_entry(...)` on all 3 remote **completed** success paths (`PrepareAction` hit inside `try_complete_from_ac_hit`'s `Ok(dl)` arm at `L7298`—NOT on `Fallback`!—, `GetActionResult` hit inside `try_complete_from_ac_hit`'s `Ok(dl)` arm, and `Execute` `Completed` with `result.exit_code == 0`), passing `matched_action_key: Option<&str>` and `&dl`:
       - Checks ALL write guards: `reg.is_some()` (registered build), `local_ac_enabled`, `!should_skip_action_cache(&req)`, `result.exit_code == 0`, `!result.embeds_canonical_src_path && !result.embeds_canonical_out_path`, `pre_rpc_epoch` is `Some(epoch)`, `matched_action_key` is `Some(mk)` matching one of `{action_key, secondary_action_key, bitcode_action_key}`, if `WorkerNativeLibc && request_is_proc_macro(&req)` then `result.linked_glibc.is_some()`, and if `is_linked_binary` then `scope_meta.max_cached_binary_bytes > 0 && total_output_bytes(&result.outputs) <= scope_meta.max_cached_binary_bytes`.
       - Collects small non-stub, non-executable outputs (where `!is_stub_eligible_output(&out.rel_path) && !out.is_executable && out.size_bytes <= MAX_LOCAL_AC_INLINE_BLOB_BYTES as u64`, up to `MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES`) from `dl.output_blobs.get(&out.digest)` OR (when `staging_target` staged an S3-spilled `.d` file to disk!) reading `dl.staged_output_files.get(&out.digest)`.
       - Calls `local_ac.put_if_epoch_matches(coordinator_url, &tenant_scope, &reg.workspace_key, &epoch, mk, &result, &small_blobs)`.
       - **DO NOT** insert `result.outputs` into `st.session_pinned_digests` here — only `VerifyAndPinOutputs` authoritatively populates `st.session_pinned_digests` (since `PrepareAction`/`GetActionResult`/`Execute` do not report pin-budget skips).
   - **Stale-entry cleanup helper (`invalidate_stale_digests`):**
     - Removes `digests` from `known_remote_digests`, `local_ac_verify[coordinator_url].session_pinned_digests`, and `local_ac.delete_entries_referencing_digests(coordinator_url, &tenant_scope, digests)`.
     - Invoked on ALL stale-blob signals: `VerifyAndPinOutputs` `missing_digests`, `PrepareAction`/`FindMissingBlobs` `MissingStubs` (`L7903`, passing only `missing_stubs` digests when `!missing_stubs.is_empty()`), `Execute` `MissingBlobs` -> `MissingStubs` (`L8279`, passing only `missing_stubs` digests when `!missing_stubs.is_empty()`), `Execute` `Completed` `NotFound` (`L8423`), `try_complete_from_ac_hit` `NotFound` (`L7321`), `run_execute_shards_uds` `MissingStubs`/`NotFound` (`L8852` passing only `missing_stubs`, `L8948`), and `HydrateStubs` `MissingBlobs`/`NotFound` (`L5175`, `L5186`).

### Steps

1. Update `src/client/cargo_cmd.rs` with `resolve_workspace_key`, `StartBuild` moved before `prewarm_sysroot` (decoupled from `upload_build_telemetry`, `local_ac_enabled = config.client.local_ac_enabled && !effective_no_cache`, always exporting `SHARDC_BUILD_ID` and running `FinishBuild`), and unit tests for `resolve_workspace_key` across git worktrees and `--manifest-path`.
2. Update `src/client/daemon.rs` with Contracts 2, 3, and 4 above (updating all 5 `DaemonState` constructors and 4 internal `DaemonClient` `Self { ... }` sites).
3. Add unit tests in `src/client/daemon.rs` covering:
   - Fail-closed build registration (unregistered/spoofed `build_id` and `StartBuild` with `local_ac_enabled = false` bypass local AC; `StartBuild` with `upload_telemetry = false` does NOT record into `build_telemetry`; `FinishBuild` removes `registered_builds` entry)
   - Strict-FIFO multi-workspace `StartBuild` ordering (Pass 1 + Pass 2 execute in ascending generation order, merge pins without eviction, remove BOTH `missing_digests` and `unpinned_digests` on warm-session merge, never regress `completed_verify_generation`, unconditional advance on `epoch_mismatch`/`Unimplemented`/error/empty `cache_epoch`)
   - `RenewSessionLease.lease_created == true` clears `session_pinned_digests` & `verified`, adopting the same `session_id`; short `ttl_secs = 1` renews consistently via `lease_renew_interval`
   - Pre-RPC `cache_epoch` snapshot blocks writing an in-flight pre-purge result after `epoch_mismatch`
   - 0-RTT hit (zero coordinator RPCs and zero `cas_pool` connects during crate execution, `stats.local_ac_hit == true`, `stats.ac_lookup_ms == 0`, `stats.bytes_downloaded == 0`), 1-RTT `thin_target = false` / linked-binary hit (skips `PrepareAction`, downloads directly from CAS, falls through & evicts on `NotFound`, falls back on `Transport`/`Other`), and write-guard parity (`matched_action_key == None`, `embeds_canonical_src_path`, `should_skip_action_cache`, `max_cached_binary_bytes == 0`, `out.is_executable` never stored inline).

### Tests

- `client::cargo_cmd::tests::resolve_workspace_key_matches_across_git_worktrees_and_manifest_path`
- `client::daemon::tests::local_ac_fail_closed_without_registered_start_build`
- `client::daemon::tests::local_ac_fifo_verify_runner_merges_pins_and_advances_on_error`
- `client::daemon::tests::local_ac_renew_lease_created_invalidates_pins_without_rotating_session`
- `client::daemon::tests::local_ac_pre_rpc_epoch_snapshot_blocks_pre_purge_resurrection`
- `client::daemon::tests::local_ac_zero_rtt_thin_hit_and_one_rtt_non_thin_hit_and_write_guards`

### Done When

```bash
/home/sebastien/.cargo/bin/cargo test --lib client::cargo_cmd::tests::resolve_workspace_key
/home/sebastien/.cargo/bin/cargo test --lib client::daemon::tests::local_ac_
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --lib
```

### Commit

`feat(m18b2): wire StartBuild FIFO verify runner and 6-gate 0-RTT local Action Cache hit path`

---

## Phase 3: End-to-End Test Suite (`tests/m18b2_local_ac_e2e.rs`) & Existing Remote-AC-Counter / Legacy-Lease E2E Compatibility

- **Goal:** Verify the entire M18b-1 + M18b-2 stack end-to-end against real coordinators, workers, and counting gRPC proxies across clean rebuilds, parallel git worktrees, `--manifest-path`, `thin_target = false`, `PurgeTenantCache`, CAS eviction (`missing_digests`), `unpinned_digests`, auth/suspension/binary-cap changes, raw `RUSTC_WRAPPER`, and legacy coordinators, and update the 12 existing E2E tests that assert remote Coordinator AC hit counters or legacy unimplemented session-lease behavior across `shardc cargo` builds in the same `data_dir`.
- **Edit:**
  - `tests/m18b2_local_ac_e2e.rs` (new)
  - `tests/m8a_wan_latency_and_prewarm_e2e.rs` (make `reject_prepare_action_unimplemented` also return `Status::unimplemented` on `verify_and_pin_outputs` to accurately model a pre-M8a legacy coordinator)
  - `tests/m6b1_thin_target_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on `clippy_out` at `L1379` asserting Coordinator AC lookups `lookups_after >= lookups_before + 2` at `L1391`)
  - `tests/m6b2_thin_target_durability_e2e.rs` (wire `legacy_unimplemented_leases: Arc<AtomicBool>` into `ProxyExecutionService` so `verify_and_pin_outputs` returns `Err(Status::unimplemented("legacy coordinator"))` when `legacy_unimplemented_leases` is true, preserving `e2e_m6b2_legacy_coordinator_unimplemented_session_lease_falls_back_cleanly`)
  - `tests/m8g_auto_env_discovery_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on the Run 2 `cmd2` build at `L1247-1251` that asserts `prepare_actions_for_linked_bin + execute_requests_for_app == 1`)
  - `tests/m3_cluster_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on warm builds asserting Coordinator `st2.action_cache_hits >= 7` at `L726-741`)
  - `tests/m4a_perf_pipelining_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on the `shardc cargo` warm build at `L1200` asserting Coordinator `st2.action_cache_hits >= 3` at `L1212`)
  - `tests/m4b_cross_compile_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on `out_dev2` at `L638` asserting Coordinator `st_dev2.action_cache_hits >= 2` at `L658`)
  - `tests/m5a2_remote_rlib_sharding_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on `build2` at `L1624` asserting Coordinator `st2.action_cache_hits > st1.action_cache_hits` at `L1639`)
  - `tests/m6a1_tree_bundles_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on warm build asserting Coordinator `st2.action_cache_hits >= 2` at `L942`)
  - `tests/m6c_remote_linking_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on `check_out2` at `L1609` asserting Coordinator `action_cache_hits` increment at `L1619`)
  - `tests/m9d_fair_share_quotas_and_metering_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on warm build asserting Coordinator `GetUsage.totals.private_ac_hits > 0` at `L1947`)
  - `tests/m14b3_remote_rustdoc_e2e.rs` (set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` on warm build asserting Coordinator `coord.state.cache_hits() > hits_before_warm` at `L950`)

### Tests (`tests/m18b2_local_ac_e2e.rs`)

*(Include `"SHARDC_CLIENT_LOCAL_AC_ENABLED"`, `"SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES"`, `"SHARDC_CLIENT_LOCAL_AC_MAX_BYTES"`, and `"SHARDC_CLIENT_OPTIMISTIC_EXECUTE"` in `SANITIZED_ENV_VARS`. Always call `coord.wait_for_worker_sysroot_lld_ready(...)` before building so `app_bin` uses `ClientVirtualSysroot` and is cacheable rather than `WorkerNativeLibc`.)*

1. `m18b2_clean_rebuild_and_sibling_worktree_zero_rtt_and_trace`:
   - Real coordinator + worker + counting gRPC proxy over a 3-crate git repo (`lib_a -> lib_b -> app_bin`) with a sibling `git worktree add` checkout (`wt2`).
   - Build 1 in `wt1` (`shardc cargo build`): populates `local_ac.db` (assert `VerifyAndPinOutputs` called once at build start with `digests = []` bootstrapping `cache_epoch`, zero extra `RenewSessionLease` race before `VerifyAndPinOutputs`).
   - Build 2 in `wt1` after `cargo clean` (`SHARDC_TRACE_FILE=...`): assert `VerifyAndPinOutputs` called once with `digests.len() > 0`, **0 `PrepareAction`**, **0 `GetActionResult`**, **0 `Execute`** calls! Assert `lib_a` and `lib_b` trace records have `local_ac_hit == true`, `ac_lookup_ms == 0`, `download_ms == 0`, `bytes_downloaded == 0`, and `app_bin` runs with expected output (1-RTT direct CAS download).
   - Build 3 in `wt2` (sibling worktree, empty `./target`, fresh daemon restart to prove SQLite persistence!): assert `VerifyAndPinOutputs` pre-pins `wt1`'s digests via shared `git-common-dir` `workspace_key`, **0 `PrepareAction`**, **0 `Execute`**, and `app_bin` runs cleanly.
   - Build 4 using `--manifest-path` from `/tmp` against `wt2/Cargo.toml`: assert **0 `PrepareAction`**, **0 `Execute`**.
2. `m18b2_non_thin_target_skips_prepare_action_and_raw_rustc_wrapper_stays_on_1rtt`:
   - Build with `thin_target = false`: Build 2 after `cargo clean` asserts **0 `PrepareAction`**, **0 `Execute`** (direct 1-RTT CAS downloads of `.rlib`s + binary).
   - Raw `RUSTC_WRAPPER=shardc cargo` build (even with a spoofed `SHARDC_BUILD_ID=fake-id`): asserts `VerifyAndPinOutputs` is NOT called and crates go through 1-RTT M18a `Execute` (fail-closed D8).
3. `m18b2_purge_tenant_cache_eviction_unpinned_suspension_and_binary_cap`:
   - Multi-tenant coordinator behind a counting gRPC proxy with:
     - a swappable `Arc<tokio::sync::RwLock<Channel>>` upstream so `proxy_url` stays identical across coordinator restarts, AND
     - explicit forwarding of incoming `authorization` and `x-shardc-client-version` request metadata to upstream on every proxied Execution/CAS RPC (with `allow_insecure_http_token = true` in client config when the proxy speaks plain HTTP):
     - **Cold build + `PurgeTenantCache`:** Build 1 populates `local_ac.db`. Admin calls `PurgeTenantCache` -> Build 2 receives `epoch_mismatch == true`, purges `local_ac.db`, recompiles cleanly, and Build 3 hits 0 RTT again under the new epoch!
     - **CAS eviction (`missing_digests`):** Shut down client daemon (releasing session pins), evict coordinator CAS (`coord.state.cas.evict_to_bytes_at(0, ...)`), run clean Build 4 -> assert `VerifyAndPinOutputs` returns non-empty `missing_digests`, deletes stale entries from `local_ac.db`, and Build 4 recompiles cleanly; Build 5 hits 0 RTT again.
     - **`unpinned_digests` preservation:** Restart coordinator (same `data_dir` & `action_cache.db`, swapping proxy upstream channel so `proxy_url` is unchanged, and spawning a fresh `RealWorkerHandle` against the restarted coordinator's URL with `wait_for_worker_sysroot_lld_ready(...)`) with tight `session_lease_max_fraction` (yielding tiny `max_pin_bytes` so outputs cannot be pinned); shut down client daemon and run clean Build 6 -> assert `VerifyAndPinOutputs` returns non-empty `unpinned_digests` and empty `missing_digests`, Gate 6 falls through to 1-RTT M18a (`Execute` or `PrepareAction` > 0), AND entries remain preserved in `local_ac.db` (verified by restarting coordinator with normal `session_lease_max_fraction`, swapping proxy upstream, spawning a fresh worker + `wait_for_worker_sysroot_lld_ready(...)`, and observing 0-RTT hits again!).
     - **Tenant suspension & unsuspend:** Suspend tenant -> `VerifyAndPinOutputs` returns `PermissionDenied` -> Build fails/falls back rather than serving 0-RTT hits; unsuspend tenant -> next `shardc cargo` build's `VerifyAndPinOutputs` returns `lease_created == true` and succeeds cleanly.
     - **Binary cap refresh (`max_cached_binary_bytes = 0`):** Restart coordinator (swapping proxy upstream channel, keeping `action_cache.db` & `cache_epoch` intact, AND spawning a fresh `RealWorkerHandle` against the restarted coordinator's URL + calling `wait_for_worker_sysroot_lld_ready(...)` so `app_bin` can compile remotely) with `max_cached_binary_bytes = 0` -> next clean build's `VerifyAndPinOutputs` refreshes `max_cached_binary_bytes = 0` so Gate 5 skips local binary hit (`app_bin` compiles remotely on the fresh worker) while `lib_a`/`lib_b` still hit 0 RTT!
4. `m18b2_legacy_coordinator_unimplemented_verify_and_pin_degrades_cleanly`:
   - Proxy returns `Status::unimplemented` for `VerifyAndPinOutputs`; builds succeed cleanly on 1-RTT M18a with zero stalls or errors.

### Done When

```bash
/home/sebastien/.cargo/bin/cargo test --test m18b2_local_ac_e2e
/home/sebastien/.cargo/bin/cargo test --test m18a_optimistic_execute_e2e
/home/sebastien/.cargo/bin/cargo test --test m18b1_coordinator_verify_pin_e2e
/home/sebastien/.cargo/bin/cargo test --test m8a_wan_latency_and_prewarm_e2e
/home/sebastien/.cargo/bin/cargo test --test m6b1_thin_target_e2e
/home/sebastien/.cargo/bin/cargo test --test m6b2_thin_target_durability_e2e
/home/sebastien/.cargo/bin/cargo test --test m8g_auto_env_discovery_e2e
/home/sebastien/.cargo/bin/cargo test --test m10b_build_telemetry_e2e
/home/sebastien/.cargo/bin/cargo test --test m3_cluster_e2e
/home/sebastien/.cargo/bin/cargo test --test m4a_perf_pipelining_e2e
/home/sebastien/.cargo/bin/cargo test --test m4b_cross_compile_e2e
/home/sebastien/.cargo/bin/cargo test --test m5a2_remote_rlib_sharding_e2e
/home/sebastien/.cargo/bin/cargo test --test m6a1_tree_bundles_e2e
/home/sebastien/.cargo/bin/cargo test --test m6c_remote_linking_e2e
/home/sebastien/.cargo/bin/cargo test --test m9d_fair_share_quotas_and_metering_e2e
/home/sebastien/.cargo/bin/cargo test --test m14b3_remote_rustdoc_e2e
```

### Commit

`test(m18b2): add E2E tests for 0-RTT local Action Cache, worktrees, purge, caps, and legacy fallback`
