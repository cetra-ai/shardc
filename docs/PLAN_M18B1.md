# Plan: M18b-1 — Coordinator `cache_epoch`, `matched_action_key`, `lease_created` & `VerifyAndPinOutputs`

## Summary

Milestone M18b-1 implements the complete Coordinator-side wire protocol and state foundation for M18b (Zero-RTT Local Action Cache with 1-RTT Build-Start Verify & Pin) under `PROTOCOL_VERSION = 1` with zero breaking changes for older clients or workers. It adds additive proto fields (`RenewSessionLeaseResponse.lease_created`, `matched_action_key` on AC hits/completions, and `ExecutionService/VerifyAndPinOutputs`), durable per-namespace random `cache_epoch` tokens in `ActionCache` (rotated atomically on `PurgeTenantCache`), unified local SSD + S3 per-namespace session-pin byte accounting and atomic eviction coordination (`pin_evict_gate`) in `CoordinatorState`, and full `VerifyAndPinOutputs` / `matched_action_key` / `lease_created` RPC handling in `CoordinatorService` backed by unit and E2E tests.

---

## Prerequisites

- Base commit: `main` at `f8b905b` (post-M18a) or later, clean working tree.
- Design doc: `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (§3.2, §4 D3–D8, §5, §6 M18b-1).
- Existing Rust toolchain and `protoc` installed.

---

## Read First

- `docs/DESIGN_M18_WAN_RTT_COLLAPSE.md` (§3.2, §4 D3–D8, §6 M18b-1)
- `proto/shardc.proto` (`RenewSessionLeaseResponse` L167–169, `GetActionResultResponse` L301–305, `PrepareActionResponse` L322–329, `ExecuteEvent` L388–406, `ExecutionService` L503–512)
- `src/action_cache.rs` (`ActionCache::open` L121–202, `purge_namespace` L708–727)
- `src/coordinator/state.rs` (`SessionLeaseInner` L486–516, `CoordinatorState` L1183–1209 & `with_auth_visibility_usage_builds_prewarm_and_s3_cas` L1427–1511, `renew_session_lease_in` L5051–5140, `pin_digests_for_session_in` L5254–5498, `enforce_tenant_private_cas_quota` L5572–5658, `purge_tenant_cache` L6032–6140, `reclaim_evicted_binary_blobs` L6256–6337, `ns_allows_pin_locked` / `record_ns_pin_locked` / `release_session_digests_locked` L6450–6566)
- `src/coordinator/service.rs` (`is_digest_visible_to` L328–333, `store_linked_binary_action_cache_entry` L649–687, `send_execute_event_with_blobs` / `send_completed_event` / `send_accepted_event` L993–1045, `lookup_action_cache_entry` L1233–1300, `renew_session_lease` L2015–2043, `get_action_result` / `prepare_action` L3683–3820, CGU-sharded AC write L5624–5636, bitcode-sharded AC write L6353–6367, unsharded AC write L7994–8034)
- `src/s3_cas.rs` (`S3BlobMeta` L118–125, `contains` L495, `get_meta` L502, `remove_digest` L571)
- `src/cas.rs` (lock ordering comment L505–521)

---

## What It Is, and What It Is Not

**What works when done:**
- Coordinator persists opaque random `cache_epoch` tokens per namespace (`legacy`, `public`, and per-tenant) in `action-cache.db`, rotating a tenant's epoch atomically inside `ActionCache::purge_namespace`. Multi-tenant effective epochs combine `<tenant_epoch>:<public_epoch>`.
- `CasService/RenewSessionLease` populates `RenewSessionLeaseResponse.lease_created = true` whenever a fresh empty server-side lease was created rather than extending an existing live lease.
- `GetActionResultResponse`, `PrepareActionResponse`, and `ExecuteEvent` populate `matched_action_key` whenever an AC entry was matched or written (and leave it `None`/omitted whenever coordinator skipped AC write or `put_in_preserving_lower_glibc` preserved an existing lower-glibc entry).
- `CoordinatorState` tracks per-namespace S3 pinned bytes uniformly alongside local SSD pinned bytes in `SessionLeaseInner`, and synchronizes `VerifyAndPinOutputs` pinning atomically against `enforce_tenant_private_cas_quota`, `reclaim_evicted_binary_blobs`, and `purge_tenant_cache` via outermost `pin_evict_gate: RwLock<()>` (preserving `cas.inner -> vis.cache.read()` lock ordering).
- `ExecutionService/VerifyAndPinOutputs` enforces the full client guard stack (auth, roles, suspension, min client version, trial limits), rejects empty `session_id`, `digests.len() > 4,096`, or malformed digests with `InvalidArgument`, creates/renews `session_id` first, checks `cache_epoch` pre- and post-pin (rolling back newly added pins on concurrent purge), checks `is_digest_visible_to` strictly before CAS/S3 probes or budget checks, pins under 50% speculative ceilings (with 0-cost already-pinned warm digests and tiered SSD-full S3 fallback), and distinguishes `missing_digests` from `unpinned_digests`.

**Out of scope (belongs to M18b-2 Client):**
- Client persistent SQLite `local_ac.db` (`src/client/local_ac.rs`), `ClientConfig.local_ac_*`, `local_ac_hit` trace field, client FIFO verify runner, `StartBuild` reordering, and 0-RTT local AC hit path.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D3** | `VerifyAndPinOutputs` creates/renews the session lease first, performs pre- and post-pin `cache_epoch` checks (rolling back newly added pins on concurrent purge), coordinates atomically with eviction, and adds `lease_created` to both `VerifyAndPinOutputsResponse` and `RenewSessionLeaseResponse`. |
| **D4** | Split `VerifyAndPinOutputsResponse` failures into `missing_digests` (absent/invisible) vs `unpinned_digests` (present/visible, skipped due to 50% speculative ceiling); enforce unified local SSD + S3 per-namespace pinned-byte tracking; 0 marginal bytes for digests already pinned in the caller's session; tiered SSD-full S3 fallback within 50% `max_session_pin_bytes`. |
| **D5** | Populate authoritative `matched_action_key` only when coordinator actually matched or wrote an AC entry (omit on `should_write_ac == false`, AC write failure, or `put_in_preserving_lower_glibc` returning `Ok(false)`). |
| **D7** | Strictly additive proto fields and RPC under `PROTOCOL_VERSION = 1`. |

---

## Versions

None — `uuid = { version = "1.29.3", features = ["v4"] }` is already in `Cargo.toml`.

---

## Dependency Graph & Parallelism

```
Phase 1 (Additive proto + mechanical struct literal / mock ExecutionService stubs)
   │
   ├───────────────────────────┐
   ▼                           ▼
Phase 2A [PARALLEL]         Phase 2B [PARALLEL]
(src/action_cache.rs:       (src/coordinator/state.rs:
 durable cache_epoch)        lease_created, unified S3 pin bytes,
                             pin_evict_gate, verify_and_pin_outputs_in)
   │                           │
   └───────────┬───────────────┘
               ▼
Phase 3 (src/coordinator/service.rs + tests/m18b1_coordinator_verify_pin_e2e.rs:
         VerifyAndPinOutputs RPC, matched_action_key, lease_created, E2E tests)
```

- **Phase 2A** (`src/action_cache.rs`) and **Phase 2B** (`src/coordinator/state.rs`) have **zero overlapping files** and **zero cross-dependencies**, so they run **in parallel** in separate worktrees cut from Phase 1's commit, then merge into the plan branch before Phase 3 starts!

---

## Phase 1: Additive Proto & Mechanical Exhaustive Literal / Mock Stubs

- **Goal:** Add `RenewSessionLeaseResponse.lease_created`, optional `matched_action_key` on AC responses/events, and `VerifyAndPinOutputs` RPC + messages to `proto/shardc.proto`, updating all exhaustive struct literals and `ExecutionService` impls mechanically so the entire workspace and test targets compile green.
- **Edit:**
  - `proto/shardc.proto`
  - `src/proto.rs`
  - `src/coordinator/service.rs` (mechanical field defaults + stub `verify_and_pin_outputs` returning `Status::unimplemented("VerifyAndPinOutputs not implemented")` ONLY)
  - `src/client/daemon.rs` (mechanical field defaults + 29 mock `verify_and_pin_outputs` stubs)
  - `src/client/shadow.rs` (mechanical field defaults + 1 mock stub)
  - `src/client/wrap.rs` (mechanical field defaults + 3 mock stubs)
  - `tests/m6b1_thin_target_e2e.rs`
  - `tests/m6b2_thin_target_durability_e2e.rs`
  - `tests/m6c_remote_linking_e2e.rs`
  - `tests/m6d1_sysroot_lld_e2e.rs`
  - `tests/m6d2_external_libs_e2e.rs`
  - `tests/m7a_out_dir_hygiene_e2e.rs`
  - `tests/m7c1_streaming_cas_e2e.rs`
  - `tests/m7c3_direct_lan_fetch_e2e.rs`
  - `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`
  - `tests/m8a_wan_latency_and_prewarm_e2e.rs`
  - `tests/m8b_binary_action_cache_e2e.rs`
  - `tests/m8c1_cc_action_cache_e2e.rs`
  - `tests/m8f_upload_priority_and_bin_exe_e2e.rs`
  - `tests/m8g_auto_env_discovery_e2e.rs`
  - `tests/m18a_optimistic_execute_e2e.rs`

### Contracts

1. **`proto/shardc.proto`:**
   - `RenewSessionLeaseResponse` (L167–169):
     ```protobuf
     message RenewSessionLeaseResponse {
       uint64 ttl_secs = 1;
       bool lease_created = 2;
     }
     ```
   - `GetActionResultResponse` (L301–305):
     ```protobuf
     message GetActionResultResponse {
       bool hit = 1;
       optional ActionResult result = 2;
       repeated InlineBlob inline_blobs = 3;
       optional string matched_action_key = 4;
     }
     ```
   - `PrepareActionResponse` (L322–329):
     ```protobuf
     message PrepareActionResponse {
       bool hit = 1;
       optional ActionResult result = 2;
       repeated InlineBlob inline_blobs = 3;
       repeated string missing_digests = 4;
       uint64 ac_lookup_ms = 5;
       uint64 find_missing_ms = 6;
       optional string matched_action_key = 7;
     }
     ```
   - `ExecuteEvent` (L388–406, after `repeated DirectBlobHint direct_blob_hints = 14;` and `installing_toolchain = 15` inside `oneof`):
     ```protobuf
       optional string matched_action_key = 16;
     ```
   - New messages (placed directly after `PrepareActionResponse` or before `service ExecutionService`):
     ```protobuf
     message VerifyAndPinOutputsRequest {
       string session_id = 1;
       string known_cache_epoch = 2;
       repeated string digests = 3;
     }

     message VerifyAndPinOutputsResponse {
       string cache_epoch = 1;
       bool epoch_mismatch = 2;
       uint64 ttl_secs = 3;
       bool lease_created = 4;
       uint64 max_cached_binary_bytes = 5;
       repeated string missing_digests = 6;
       repeated string unpinned_digests = 7;
       uint32 pinned_count = 8;
     }
     ```
   - `service ExecutionService` (L503–512):
     ```protobuf
       rpc VerifyAndPinOutputs(VerifyAndPinOutputsRequest) returns (VerifyAndPinOutputsResponse);
     ```

2. **`src/proto.rs`:**
   ```rust
   pub const MAX_VERIFY_AND_PIN_DIGESTS: usize = 4_096;
   ```

### Steps

1. Update `proto/shardc.proto` with the exact additive fields, messages, and `rpc VerifyAndPinOutputs` above.
2. Add `pub const MAX_VERIFY_AND_PIN_DIGESTS: usize = 4_096;` to `src/proto.rs`.
3. Update all exhaustive struct literals with mechanical defaults (`lease_created: false`, `matched_action_key: None`):
   - `RenewSessionLeaseResponse`: `src/coordinator/service.rs:2042` (1) and `src/client/daemon.rs` (5: L19079, L24130, L27394, L27910, L33021).
   - `GetActionResultResponse`: `src/coordinator/service.rs` (2), `src/client/daemon.rs` (19), `src/client/shadow.rs` (1), `src/client/wrap.rs` (3), `tests/m7c1_streaming_cas_e2e.rs` (1).
   - `PrepareActionResponse`: `src/coordinator/service.rs` (2), `src/client/daemon.rs` (4).
   - `ExecuteEvent`: `src/coordinator/service.rs` (3: L993, L1016, L1036), `src/client/daemon.rs` (25), `src/client/shadow.rs` (1), `src/client/wrap.rs` (3), `tests/m7c1_streaming_cas_e2e.rs` (1).
4. Add `async fn verify_and_pin_outputs(&self, _request: Request<VerifyAndPinOutputsRequest>) -> Result<Response<VerifyAndPinOutputsResponse>, Status>` to all 49 `impl ExecutionService` blocks:
   - In `src/coordinator/service.rs:3658` (`ExecutionServiceImpl`), `src/client/daemon.rs` (29 mocks), `src/client/shadow.rs` (1), `src/client/wrap.rs` (3), and `tests/m7c1_streaming_cas_e2e.rs:1114` (`StagedMockExec`): return `Err(Status::unimplemented("VerifyAndPinOutputs not implemented"))`.
   - In the 14 `ProxyExecutionService` E2E test proxies (`m6b1`, `m6b2`, `m6c`, `m6d1`, `m6d2`, `m7a`, `m7c3`, `m7e2`, `m8a`, `m8b`, `m8c1`, `m8f`, `m8g`, `m18a`): forward via `self.client().verify_and_pin_outputs(request.into_inner()).await` (matching their `prepare_action` / `get_action_result` forwarding pattern, or `Err(Status::unimplemented(...))` if `self.client()` is unavailable).
5. Run `cargo check --tests` to verify zero compile errors or warnings.

### Tests

- Compilation verification (`cargo check --tests`) covers all 49 `ExecutionService` impls and all 71 struct literals.

### Done When

```bash
cargo check --tests
```

### Commit

`feat(m18b1): add VerifyAndPinOutputs, matched_action_key, and lease_created proto definitions`

---

## Phase 2A [PARALLEL with Phase 2B]: Durable Per-Namespace `cache_epoch` in `ActionCache`

- **Goal:** Persist opaque random per-namespace `cache_epoch` tokens in `action-cache.db`, lazily created on first lookup, atomically rotated inside `purge_namespace`, and combined as `<tenant_epoch>:<public_epoch>` for multi-tenant callers.
- **Edit:**
  - `src/action_cache.rs`

### Contracts

1. **SQLite schema in `ActionCache::open` (`src/action_cache.rs:138-185`):**
```sql
CREATE TABLE IF NOT EXISTS namespace_cache_epoch (
    namespace TEXT PRIMARY KEY,
    cache_epoch TEXT NOT NULL
);
```
- On `ActionCache::open`, ensure rows for `LEGACY_NAMESPACE` (`"legacy"`) and `PUBLIC_NAMESPACE` (`"public"`) exist (`INSERT OR IGNORE INTO namespace_cache_epoch (namespace, cache_epoch) VALUES (?1, ?2)` with `uuid::Uuid::new_v4().simple().to_string()`), so wiping/recreating `action-cache.db` always generates fresh random epochs.

2. **Public methods on `ActionCache` (`src/action_cache.rs`):**
```rust
/// Returns the persisted random cache epoch for `namespace`, lazily inserting a fresh
/// random UUID token if no row exists yet.
pub fn namespace_epoch(&self, namespace: &str) -> anyhow::Result<String>

/// Returns the effective cache epoch for a caller in `namespace`:
/// - In single-tenant mode (`!multi_tenant`) or when `namespace == PUBLIC_NAMESPACE`
///   or `namespace == LEGACY_NAMESPACE`: returns `namespace_epoch(namespace)`.
/// - In multi-tenant mode for a private tenant namespace: returns
///   `format!("{tenant_epoch}:{public_epoch}")` computed under a single mutex lock
///   so both private and `"public"` namespace invalidations are detected in O(1).
pub fn effective_epoch_for_namespace(
    &self,
    namespace: &str,
    multi_tenant: bool,
) -> anyhow::Result<String>
```

3. **Atomic rotation in `ActionCache::purge_namespace` (`src/action_cache.rs:708-727`):**
- Inside the existing `tx = inner.conn.transaction()?` (before `tx.commit()?`), rotate `namespace`'s epoch atomically with `DELETE FROM action_cache` and `DELETE FROM c_action_cache`:
```rust
let new_epoch = uuid::Uuid::new_v4().simple().to_string();
tx.execute(
    "INSERT INTO namespace_cache_epoch (namespace, cache_epoch) VALUES (?1, ?2)
     ON CONFLICT(namespace) DO UPDATE SET cache_epoch = excluded.cache_epoch",
    params![namespace, new_epoch],
)?;
```
*(Guard against the astronomical UUID collision by looping while `new_epoch == old_epoch` if desired, or a simple `uuid::Uuid::new_v4().simple().to_string()`.)*

### Steps

1. Add `CREATE TABLE IF NOT EXISTS namespace_cache_epoch ...` and `INSERT OR IGNORE` seeding for `LEGACY_NAMESPACE` and `PUBLIC_NAMESPACE` inside `ActionCache::open` (`src/action_cache.rs:138-185`).
2. Add private helper `get_or_create_epoch_locked(conn: &Connection, namespace: &str) -> anyhow::Result<String>` that queries `SELECT cache_epoch FROM namespace_cache_epoch WHERE namespace = ?1` and on `QueryReturnedNoRows` inserts a fresh `uuid::Uuid::new_v4().simple().to_string()` with `INSERT OR IGNORE` then re-selects.
3. Implement `pub fn namespace_epoch(&self, namespace: &str) -> anyhow::Result<String>` and `pub fn effective_epoch_for_namespace(&self, namespace: &str, multi_tenant: bool) -> anyhow::Result<String>` (acquiring `self.inner.lock()` once so tenant + public epochs are read consistently). Reject empty `namespace` with `anyhow::ensure!(!namespace.is_empty(), ...)`.
4. Update `ActionCache::purge_namespace` (`src/action_cache.rs:708-727`) to rotate `namespace_cache_epoch` inside the same SQLite transaction before `tx.commit()`.
5. Add unit tests in `src/action_cache.rs`.

### Tests

- `action_cache::tests::namespace_epoch_persists_across_reopen_and_rotates_on_db_recreate`: opens DB, reads `legacy`, `public`, and `tenant_a` epochs, closes & reopens same DB -> epochs identical; deletes DB & recreates -> fresh distinct epochs.
- `action_cache::tests::purge_namespace_rotates_only_target_tenant_epoch`: verifies `effective_epoch_for_namespace("tenant_a", true)` changes after `purge_namespace("tenant_a")`, while `tenant_b` and `public` epochs stay unchanged, and `effective_epoch_for_namespace("tenant_a", true)` has `<tenant>:<public>` format (while single-tenant `legacy` has single token).

### Done When

```bash
cargo test --lib action_cache::tests
```

### Commit

`feat(m18b1): add durable per-namespace cache_epoch to ActionCache with atomic purge rotation`

---

## Phase 2B [PARALLEL with Phase 2A]: Coordinator `lease_created`, Unified S3 Pin Accounting, `pin_evict_gate` & `verify_and_pin_outputs_in`

- **Goal:** Return `(ttl_secs, lease_created)` via `renew_session_lease_in_with_status`, unify local SSD + S3 per-namespace pinned-byte tracking in `SessionLeaseInner`, synchronize `VerifyAndPinOutputs` pinning atomically with eviction via outermost `pin_evict_gate: RwLock<()>`, and implement `verify_and_pin_outputs_in` + `unpin_session_digests_in` on `CoordinatorState`.
- **Edit:**
  - `src/coordinator/state.rs`

### Contracts

1. **`CoordinatorState` field (`src/coordinator/state.rs:1202` + constructor `L1427-1511`):**
```rust
/// Outermost synchronization gate between `verify_and_pin_outputs_in` (shared read guard)
/// and CAS/visibility/S3 evictors (`enforce_tenant_private_cas_quota`,
/// `reclaim_evicted_binary_blobs`, `purge_tenant_cache`, exclusive write guard).
/// Lock order: ALWAYS acquired BEFORE `cas.inner`, `session_leases`, `vis.db`/`vis.cache`,
/// `s3_cas.db`/`s3_cas.cache`, `s3_spill_inflight`, and `hot_cache`. Never acquired nested.
pin_evict_gate: std::sync::RwLock<()>,
```

2. **`renew_session_lease_in_with_status` (`src/coordinator/state.rs:5051-5140`):**
```rust
/// Extends an existing live session lease or creates a new one.
/// Returns `(ttl_secs, lease_created)` where `lease_created == true` iff a brand-new
/// empty server-side lease was inserted rather than extending a live existing lease.
pub fn renew_session_lease_in_with_status(
    &self,
    namespace: &str,
    session_id: &str,
    now: Instant,
) -> Result<(u64, bool), SessionLeaseError>

/// Backward-compatible wrapper (delegates to `renew_session_lease_in_with_status`).
pub fn renew_session_lease_in(
    &self,
    namespace: &str,
    session_id: &str,
    now: Instant,
) -> Result<u64, SessionLeaseError> {
    self.renew_session_lease_in_with_status(namespace, session_id, now)
        .map(|(ttl, _)| ttl)
}
```

3. **Unified local SSD + S3 per-namespace pinned-byte accounting (`SessionLeaseInner`, `pin_digests_for_session_in`, `release_session_digests_locked`):**
- Keep `total_pinned_bytes` strictly for local SSD `pinned_blobs` (preserving `session_lease_pinned_bytes()`).
- Store S3 pins in `ns_pinned_blobs[namespace]` and `ns_pinned_bytes[namespace]` using `s3_meta.raw_size_bytes` alongside local SSD pins!
- **Invariant:** A single `ActiveSessionLease` MUST NEVER contain the same digest in both `lease.digests` and `lease.s3_digests` simultaneously (check `l.digests.contains(&d) || l.s3_digests.contains(&d)` at ALL three sites: **L5303**, **L5361–5366**, and **L5395**).
- In `pin_digests_for_session_in`:
  - At L5353 (S3-only when not on local SSD): query `let s3_meta = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d));` **before** acquiring `session_leases.lock()`. Under `session_leases.lock()`, follow the `leases.sessions.get(&key)` check pattern used at L5387–5459 (so `leases` can be borrowed for `ns_allows_pin_locked`/`record_ns_pin_locked`): verify `lease.expires_at > check_now` and `!l.digests.contains(&d) && !l.s3_digests.contains(&d)`, then check `ns_allows_pin_locked(leases, namespace, &d, meta.raw_size_bytes, max_ns_pin_bytes)` before inserting into `lease.s3_digests`, incrementing `leases.s3_pinned_digests`, and calling `record_ns_pin_locked(leases, namespace, &d, meta.raw_size_bytes)`.
  - At L5475 (tiered fallback when local SSD hit cap): NEVER fall back to S3 when `!ns_ok` — only when `!global_ok && ns_ok`. Query `let s3_meta = self.s3_cas.as_ref().and_then(|s3| s3.get_meta(&d));` **outside** `session_leases.lock()` (e.g., before taking the lock at L5382 or after releasing it), re-verify `lease.expires_at > check_now`, `!l.digests.contains(&d) && !l.s3_digests.contains(&d)`, and `ns_allows_pin_locked(leases, namespace, &d, meta.raw_size_bytes, max_ns_pin_bytes)`, then insert into `lease.s3_digests`, increment `leases.s3_pinned_digests`, and call `record_ns_pin_locked(leases, namespace, &d, meta.raw_size_bytes)`.
- In `release_session_digests_locked` (`src/coordinator/state.rs:6522-6566`):
  - Extract helper `release_ns_pin_locked(leases: &mut SessionLeaseInner, namespace: &str, digest: &str)` from L6537–6554 and call it for **both** `removed.s3_digests` AND `removed.digests` so releasing an S3-pinned session decrements `ns_pinned_blobs` and `ns_pinned_bytes` with zero drift/underflow!
  - *(Note: verify existing unit tests at `state.rs:13871-13886` where `max_ns_pin_bytes` is `None` or large enough — `session_lease_pinned_bytes()` remains `0` for S3-only blobs because `total_pinned_bytes` stays local-SSD-only!)*

4. **Public `VerifyAndPinOutcome`, `verify_and_pin_outputs_in`, and `unpin_session_digests_in` (`src/coordinator/state.rs`):**
```rust
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyAndPinOutcome {
    pub pinned_count: u32,
    pub missing_digests: Vec<String>,
    pub unpinned_digests: Vec<String>,
    pub newly_pinned_local: Vec<String>,
    pub newly_pinned_s3: Vec<String>,
}

/// Verifies tenant CAS visibility and pins up to 50% of local SSD / per-tenant pin budgets
/// into an active `(namespace, session_id)` lease while holding `pin_evict_gate.read()`.
///
/// Partition invariant (MUST ALWAYS hold across all deduplicated input digests):
/// `pinned_count as usize + missing_digests.len() + unpinned_digests.len() == unique_digests.len()`.
/// Never `return` or `break` early when the lease is missing/expired or `max_pin_bytes == 0`.
///
/// Per-digest strict order (prevents cross-tenant existence/size oracles):
/// 1. Pre-pin tenant visibility check (`is_digest_visible_local`): non-visible -> `missing_digests`
///    immediately without probing CAS/S3 or pin budgets.
/// 2. If `(namespace, session_id)` lease is live and already holds `d`:
///    - If in `lease.digests`: already pinned in local CAS -> increment `pinned_count` (0 marginal
///      bytes, NOT added to `newly_pinned_local`).
///    - If in `lease.s3_digests`: release `session_leases.lock()` first, then check `s3_cas.contains(d)`
///      outside the lock. If true -> increment `pinned_count` (0 marginal bytes, NOT added to
///      `newly_pinned_s3`). If false (e.g., 404'd S3 object removed from S3 index): re-acquire
///      `session_leases.lock()`, gate the `s3_pinned_digests` decrement + `release_ns_pin_locked` on
///      `lease.s3_digests.remove(&d)` returning `true`, and unconditionally fall through to Step 3.
/// 3. Otherwise attempt local SSD pin ONLY when `cas_max_bytes > 0` (never skip `cas.pin_with_size`
///    just because `max_pin_bytes == 0` with `cas_max_bytes > 0`, which would misclassify present
///    local blobs as `missing_digests`!). Any `Err(_)` from `cas.pin_with_size` (not just `NotFound`)
///    falls through to the S3 probe (and then `missing_digests` if absent from S3) so the partition
///    invariant always holds.
///    - Local SSD speculative cap: `speculative_local_cap = max_pin_bytes / 2` (and require
///      `max_pin_bytes > 0` to allow new local pins so `session_lease_max_fraction == 0.0` does not
///      pin 0-byte local blobs). Per-tenant speculative cap: `speculative_ns_cap = max_ns_pin_bytes.map(|c| c / 2)`.
///    - **Concurrent same-session re-check (ALL three commit paths below):** Every time `session_leases.lock()`
///      is re-acquired to commit a local SSD pin, S3-only pin, or tiered S3 fallback pin, first check
///      `lease.expires_at > check_now` (if missing/expired -> drop any local `PinGuard`, push `d` to
///      `unpinned_digests`, continue loop — never break!), AND immediately re-check
///      `lease.digests.contains(&d) || lease.s3_digests.contains(&d)` (if already present via a racing
///      concurrent RPC -> push any local `PinGuard` to `unused_guards`, increment `pinned_count` at 0
///      marginal bytes without adding to `newly_pinned_*`, and continue).
///    - If local SSD absent (or `cas.pin_with_size` returned `Err(_)`): check `s3_cas.get_meta(d)`
///      (outside `session_leases.lock()`) -> pin S3 if lease is live and `speculative_ns_cap` allows
///      (push `newly_pinned_s3`, `pinned_count += 1`), else if `Some(_)` -> `unpinned_digests`; if
///      absent from both local SSD and S3 -> `missing_digests`.
///    - If local SSD present: if `d` already in `leases.pinned_blobs` (marginal local bytes = 0),
///      require `max_pin_bytes > 0` and `speculative_ns_cap`; else require `max_pin_bytes > 0`,
///      `total_pinned_bytes + size_bytes <= speculative_local_cap`, and `speculative_ns_cap`.
///      If local budget fails (`!local_ok`) and `ns_ok` and `s3_cas.get_meta(d)` (queried outside
///      `session_leases.lock()`) is `Some(meta)`: drop unused local `PinGuard` and fall back to S3
///      pin under `speculative_ns_cap` using `meta.raw_size_bytes`. If budget exceeded -> drop unused
///      local `PinGuard` and push to `unpinned_digests`.
/// 4. Deduplicates input `digests` while preserving first-seen order.
pub fn verify_and_pin_outputs_in(
    &self,
    namespace: &str,
    session_id: &str,
    max_ns_pin_bytes: Option<u64>,
    digests: &[String],
) -> VerifyAndPinOutcome

/// Rolls back ONLY the `newly_pinned_local` and `newly_pinned_s3` digests added by a
/// `verify_and_pin_outputs_in` call when a post-pin `cache_epoch` check detects a
/// concurrent `PurgeTenantCache` (leaving any pre-existing session pins untouched).
/// Idempotent: no-op if the lease no longer exists, and every refcount/byte decrement
/// is gated on `lease.digests.remove(d)` / `lease.s3_digests.remove(d)` returning `true`.
pub fn unpin_session_digests_in(
    &self,
    namespace: &str,
    session_id: &str,
    local_digests: &[String],
    s3_digests: &[String],
)
```

### Steps

1. Add `pin_evict_gate: std::sync::RwLock<()>` to `CoordinatorState` (initialized in `with_auth_visibility_usage_builds_prewarm_and_s3_cas`).
2. Add `renew_session_lease_in_with_status` returning `Result<(u64, bool), SessionLeaseError>` (true when inserting a new `ActiveSessionLease`, false when extending an existing live lease), and delegate `renew_session_lease_in` to it.
3. Unify S3 per-namespace pinned-byte tracking in `SessionLeaseInner`:
   - Extract `release_ns_pin_locked(leases, namespace, digest)` from L6537–6554 and call it for both `removed.s3_digests` and `removed.digests` in `release_session_digests_locked`.
   - Update `pin_digests_for_session_in` so S3 pins at L5353–5375 and L5475 check `!l.digests.contains(&d) && !l.s3_digests.contains(&d)` (also checking `|| l.s3_digests.contains(&d)` at L5395), fetch `s3_meta` outside `session_leases.lock()`, check `ns_allows_pin_locked` using `s3_meta.raw_size_bytes`, call `record_ns_pin_locked`, and only fall back to S3 at L5475 when `!global_ok && ns_ok`.
4. Synchronize all three eviction paths with `pin_evict_gate.write()` (acquired OUTERMOST, never nested):
   - `enforce_tenant_private_cas_quota` (`L5621-5637`): acquire `let _evict_guard = self.pin_evict_gate.write().expect("pin_evict_gate poisoned");` per candidate digest around the `is_pinned || is_session_s3_pinned` check + `vis.remove_namespace_digest` + `cas.delete_if_unpinned_if` + `hot_cache.remove`.
   - `reclaim_evicted_binary_blobs` (`L6276-6315`): acquire `let _evict_guard = self.pin_evict_gate.write().expect("pin_evict_gate poisoned");` per output digest around the `is_pinned || is_session_s3_pinned` check + `vis.remove_namespace_digest_if_linked_binary` + `cas.delete_if_unpinned_if` + `hot_cache.remove` + `s3_spill_inflight` / `s3.remove_digest`.
   - `purge_tenant_cache` (`L6043-6116`): acquire `let _evict_guard = self.pin_evict_gate.write().expect("pin_evict_gate poisoned");` **before** `self.action_cache.purge_namespace(tenant_id)` covering L6043–6116 (released before spawning async S3 DELETEs; deadlock-free because no code acquires `pin_evict_gate` while holding `action_cache.inner`, and prevents a doomed concurrent `VerifyAndPinOutputs` from pinning between `action_cache.purge_namespace` and `vis.purge_namespace`).
5. Implement `VerifyAndPinOutcome`, `verify_and_pin_outputs_in`, and `unpin_session_digests_in`:
   - Helper `is_digest_visible_local(&self, namespace: &str, digest: &str) -> bool`: matches `service.rs:328` (`match &self.cas_visibility { Some(vis) => vis.is_visible(namespace, digest), None => !self.is_multi_tenant() }`).
   - Hold `let _pin_guard = self.pin_evict_gate.read().expect("pin_evict_gate poisoned");` across visibility check + pin acquisition inside `verify_and_pin_outputs_in` (so no evictor can remove visibility or S3 index between check and pin!), and drop any `unused_guards` cleanly.
   - Preserve the exact partition invariant `pinned_count as usize + missing_digests.len() + unpinned_digests.len() == unique_digests.len()` across all edge cases (missing/expired lease -> `unpinned_digests`, never early `return`/`break`; `max_pin_bytes == 0` with `cas_max_bytes > 0` -> still probes `cas.pin_with_size` so present local blobs report `unpinned_digests` rather than `missing_digests`; S3-only mode with `cas_max_bytes == 0` skips `cas.pin_with_size` and probes `s3_cas.get_meta`).
   - In `unpin_session_digests_in`: under `session_leases.lock()`, if `let Some(lease) = leases.sessions.get_mut(&key)` exists, gate every decrement on `lease.digests.remove(d)` / `lease.s3_digests.remove(d)` returning `true` (decrementing `pinned_blobs` / `total_pinned_bytes` or `s3_pinned_digests`, calling `release_ns_pin_locked`, and collecting freed `PinGuard`s); drop freed guards outside the lock and call `self.cas.evict_if_needed()` if any local guards were freed.
6. Add unit tests in `src/coordinator/state.rs`.

### Tests

- `coordinator::state::tests::renew_session_lease_reports_lease_created_accurately`: first call -> `(ttl, true)`, live renew -> `(ttl, false)`, after expiry or `release_all_session_leases_in` -> `(ttl, true)`.
- `coordinator::state::tests::unified_s3_session_pin_accounting_enforces_ns_cap_and_releases_cleanly`: S3-only blob pins increment `session_lease_pinned_bytes_in(ns)`, respect `max_ns_pin_bytes`, do not increment local `session_lease_pinned_bytes()`, and drop back to `0` on lease release/expiry without underflow.
- `coordinator::state::tests::verify_and_pin_outputs_visibility_oracle_warm_zero_cost_speculative_caps_and_rollback`:
  1. Invisible cross-tenant digest (even when present in CAS and exceeding remaining budget) returns in `missing_digests`, never `unpinned_digests`.
  2. Warm already-pinned digest in the same session returns in `pinned_count` even when session is already above the 50% speculative cap (0 marginal bytes) and is NOT in `newly_pinned_*`.
  3. New digest exceeding 50% `max_ns_pin_bytes` returns in `unpinned_digests` (not `missing_digests`); tiered local-SSD-full digest present in S3 falls back to S3 pin when `speculative_ns_cap` allows.
  4. `unpin_session_digests_in` rolls back ONLY `newly_pinned_*` while preserving pre-existing session pins and restoring `ns_pinned_bytes` / `total_pinned_bytes` accurately.
- `coordinator::state::tests::pin_evict_gate_prevents_visibility_loss_under_concurrent_quota_eviction`: concurrent `verify_and_pin_outputs_in` + `enforce_tenant_private_cas_quota` stress loop asserts every digest reported as pinned remains `is_visible` and present in CAS.

### Done When

```bash
cargo test --lib coordinator::state::tests
```

### Commit

`feat(m18b1): add lease_created, unified S3 pin accounting, pin_evict_gate, and verify_and_pin_outputs_in`

---

## Phase 3 (after Phase 2A + Phase 2B merge): Coordinator Service RPCs (`VerifyAndPinOutputs`, `matched_action_key`, `lease_created`) & Coordinator E2E Tests

- **Goal:** Wire `RenewSessionLeaseResponse.lease_created`, populate authoritative `matched_action_key` across all AC lookup and write paths, implement `ExecutionServiceImpl::verify_and_pin_outputs` (full guard stack, digest/count validation, implicit lease create/renew, pre/post-pin `cache_epoch` check with newly-pinned rollback), and add unit + E2E tests.
- **Edit:**
  - `src/coordinator/service.rs`
  - `tests/m18b1_coordinator_verify_pin_e2e.rs` (new)

### Contracts

1. **`lookup_action_cache_entry` (`src/coordinator/service.rs:1233-1300`):**
   - Change return type from `anyhow::Result<Option<(ActionResult, Vec<InlineBlob>)>>` to `anyhow::Result<Option<(ActionResult, Vec<InlineBlob>, String)>>` where the 3rd tuple element is the exact matched key (`primary_key`, `sec`, or `bc`).

2. **`store_linked_binary_action_cache_entry` (`src/coordinator/service.rs:649-687`):**
   - Change return type from `()` to `bool` (`true` when `put_in_linked_binary` returned `Ok(_)`, `false` on `Err(_)`).

3. **`send_completed_event` (`src/coordinator/service.rs:1007-1028`):**
   - Add `#[allow(clippy::too_many_arguments)]` and parameter `matched_action_key: Option<String>` and populate `ExecuteEvent.matched_action_key`.
   - Call-site policy across all 8 callers in `service.rs`:
     - Non-zero `exit_code` (L5510, L6206, L6916, L8156): `None`.
     - `Execute` AC hit (L7073): `Some(matched_key)` returned by `lookup_action_cache_entry`.
     - CGU-sharded success (L5667): `Some(cache_write_key.to_string())` iff `!no_cache` and `put_in` returned `Ok(())`; else `None`.
     - Bitcode-sharded success (L6426): `Some(bk.to_string())` iff `should_write_ac`, `bitcode_key == Some(bk)`, and (`store_linked_binary_action_cache_entry` returned `true` or `put_in` returned `Ok(())`); else `None`.
     - Unsharded success (L8093): `Some(action_key.clone())` iff `should_write_ac` and:
       - Branch A (`WorkerNativeLibc` proc-macro): `result.linked_glibc.is_some()` AND `put_in_preserving_lower_glibc` returned `Ok(true)` (specifically `None` on `Ok(false)` when an existing lower-glibc entry was preserved, per D5!).
       - Branch B (`is_linked_bin`): `store_linked_binary_action_cache_entry` returned `true`.
       - Branch C (default): `put_in` returned `Ok(())`.
       - Else `None`.

4. **`ExecutionServiceImpl::verify_and_pin_outputs` (`src/coordinator/service.rs`, importing `MAX_VERIFY_AND_PIN_DIGESTS` from `crate::proto`):**
   - Exact guard & execution order:
     1. `let principal = extract_principal(&request)?;`
     2. `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Prewarmer], "ExecutionService/VerifyAndPinOutputs")?;`
     3. `require_not_suspended(&principal)?;`
     4. `require_min_client_version(&self.state, &principal, request.metadata())?;`
     5. `require_trial_within_limits(&self.state, &principal)?;`
     6. Extract `let ns = principal_namespace(&principal).to_string();` (`service.rs:277`) and `let max_pin_bytes = principal_max_pin_bytes(&principal);` (`service.rs:286`).
     7. Validate request:
        - `if req.session_id.is_empty()` -> `Err(Status::invalid_argument("session_id must not be empty"))`.
        - `if req.digests.len() > MAX_VERIFY_AND_PIN_DIGESTS` -> `Err(Status::invalid_argument(format!("digests count {} exceeds MAX_VERIFY_AND_PIN_DIGESTS ({MAX_VERIFY_AND_PIN_DIGESTS})", req.digests.len())))`.
        - For each `d` in `&req.digests`: `CasStore::validate_digest(d).map_err(|e| Status::invalid_argument(format!("invalid digest {d:?}: {e}")))?;`.
     8. Run blocking work via `tokio::task::spawn_blocking` (mapping `JoinError` to `Status::internal(format!("verify_and_pin_outputs task failed: {e}"))` and `effective_epoch_for_namespace` errors to `Status::internal(e.to_string())`):
        - Create/renew lease FIRST: `let (ttl_secs, lease_created) = state.renew_session_lease_in_with_status(&ns, &req.session_id, Instant::now())` (mapping `SessionLeaseError::TenantSessionLimitExceeded` -> `Status::resource_exhausted`, others -> `Status::invalid_argument`).
        - Read `let max_cached_binary_bytes = state.config.max_cached_binary_bytes;`.
        - Read `let epoch_before = state.action_cache.effective_epoch_for_namespace(&ns, state.is_multi_tenant()).map_err(|e| Status::internal(e.to_string()))?;`.
        - Pre-pin epoch check: if `!req.known_cache_epoch.is_empty() && req.known_cache_epoch != epoch_before`:
          return `VerifyAndPinOutputsResponse { cache_epoch: epoch_before, epoch_mismatch: true, ttl_secs, lease_created, max_cached_binary_bytes, missing_digests: Vec::new(), unpinned_digests: Vec::new(), pinned_count: 0 }`.
        - If `req.digests.is_empty()`:
          return `VerifyAndPinOutputsResponse { cache_epoch: epoch_before, epoch_mismatch: false, ttl_secs, lease_created, max_cached_binary_bytes, missing_digests: Vec::new(), unpinned_digests: Vec::new(), pinned_count: 0 }`.
        - Call `let outcome = state.verify_and_pin_outputs_in(&ns, &req.session_id, max_pin_bytes, &req.digests);`.
        - Post-pin epoch check: `let epoch_after = state.action_cache.effective_epoch_for_namespace(&ns, state.is_multi_tenant()).map_err(|e| Status::internal(e.to_string()))?;`.
        - If `epoch_after != epoch_before`:
          call `state.unpin_session_digests_in(&ns, &req.session_id, &outcome.newly_pinned_local, &outcome.newly_pinned_s3);`
          and return `VerifyAndPinOutputsResponse { cache_epoch: epoch_after, epoch_mismatch: true, ttl_secs, lease_created, max_cached_binary_bytes, missing_digests: Vec::new(), unpinned_digests: Vec::new(), pinned_count: 0 }`.
        - Otherwise return `VerifyAndPinOutputsResponse { cache_epoch: epoch_after, epoch_mismatch: false, ttl_secs, lease_created, max_cached_binary_bytes, missing_digests: outcome.missing_digests, unpinned_digests: outcome.unpinned_digests, pinned_count: outcome.pinned_count }`.

### Steps

1. Update `CasServiceImpl::renew_session_lease` (`service.rs:2031-2043`) to call `renew_session_lease_in_with_status` and populate `RenewSessionLeaseResponse { ttl_secs, lease_created }`.
2. Update `lookup_action_cache_entry` (`service.rs:1233-1300`) to return `Option<(ActionResult, Vec<InlineBlob>, String)>` and populate `matched_action_key: Some(matched_key)` in `get_action_result` (`L3720`) and `prepare_action` (`L3777`), and `None` on misses.
3. Update `store_linked_binary_action_cache_entry` (`service.rs:649-687`) to return `bool`, add `matched_action_key: Option<String>` to `send_completed_event` (`L1007`), and wire all 8 callers per Contract 3 above.
4. Replace the Phase 1 `Unimplemented` stub in `ExecutionServiceImpl::verify_and_pin_outputs` with Contract 4 above.
5. Add unit tests in `src/coordinator/service.rs` and E2E tests in `tests/m18b1_coordinator_verify_pin_e2e.rs`.

### Tests

**Unit tests in `src/coordinator/service.rs`:**
- `renew_session_lease_rpc_returns_lease_created_on_new_and_dropped_leases`: verifies `lease_created == true` on initial call, `false` on live renewal, and `true` after `release_all_session_leases_in` (simulating suspend/unsuspend).
- `matched_action_key_populated_on_hits_and_writes_and_omitted_when_skipped`: verifies `GetActionResult`, `PrepareAction`, and `Execute` AC hit/completion return exact matched/written key (including `bitcode_key` / `secondary_key` vs `primary_key`), and omit `matched_action_key` when `no_cache = true`, `max_cached_binary_bytes = 0`, pre-M8b `UploadBlobLive` (`should_write_ac = false`), or `put_in_preserving_lower_glibc` returns `Ok(false)`.
- `verify_and_pin_outputs_validation_guards_and_empty_bootstrap`: verifies empty `session_id` -> `InvalidArgument`, `4097` digests -> `InvalidArgument`, bad hex digest -> `InvalidArgument`, `digests = []` -> returns `cache_epoch`, `ttl_secs`, `lease_created = true`, `max_cached_binary_bytes`, `epoch_mismatch = false`.

**E2E tests in `tests/m18b1_coordinator_verify_pin_e2e.rs`:**
- `m18b1_verify_and_pin_lifecycle_purge_epoch_and_auth_guards`: real multi-tenant coordinator gRPC server with two tenants (`tenant_a`, `tenant_b`) + admin:
  1. Cold `VerifyAndPinOutputs(digests=[])` creates lease (`lease_created = true`), returns `cache_epoch = E1` and `max_cached_binary_bytes`.
  2. Upload blobs for `tenant_a` and `tenant_b`; `tenant_a` calls `VerifyAndPinOutputs(known_cache_epoch=E1, digests=[a1, b1, missing_d])` -> `lease_created = false`, `epoch_mismatch = false`, `pinned_count = 1`, `missing_digests = [b1, missing_d]` (proving cross-tenant visibility isolation), `unpinned_digests = []`.
  3. Admin runs `PurgeTenantCache("tenant_a")` -> `tenant_a` calls `VerifyAndPinOutputs(known_cache_epoch=E1, digests=[a1])` -> `epoch_mismatch = true`, `cache_epoch = E2 != E1`, `pinned_count = 0`, live `ttl_secs > 0`; while `tenant_b`'s epoch is unaffected.
  4. Admin suspends `tenant_a` (`SetTenantSuspended(true)`) -> `VerifyAndPinOutputs` returns `PermissionDenied`; after unsuspend, `RenewSessionLease` returns `lease_created = true` (proving dropped-lease detection).
  5. Min client version header check (`FailedPrecondition`) and expired trial (`ResourceExhausted`) both reject `VerifyAndPinOutputs`.
- `m18b1_verify_and_pin_speculative_cap_and_warm_zero_cost`: multi-tenant coordinator with tight `max_session_pin_bytes`; verifies new blobs past 50% go to `unpinned_digests` (not `missing_digests`), while blobs already pinned in the active session stay counted in `pinned_count`.

### Done When

```bash
cargo test --lib coordinator::service::tests::renew_session_lease_rpc_returns_lease_created
cargo test --lib coordinator::service::tests::matched_action_key_populated
cargo test --lib coordinator::service::tests::verify_and_pin_outputs_validation
cargo test --test m18b1_coordinator_verify_pin_e2e
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir cargo test --lib
```

### Commit

`feat(m18b1): implement VerifyAndPinOutputs RPC, matched_action_key, and RenewSessionLease lease_created`
