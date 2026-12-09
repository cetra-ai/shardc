# Plan M10a — Coordinator Tenant Policies, Token Metadata, `c_ac_misses` & `orig_compile_ms` Plumbing

## Summary

Milestone M10a upgrades the Coordinator's multi-tenant control surface to support live SaaS billing and honest build-time savings:
1. Durable per-tenant policy storage (`tenant_policies` in `auth.db`) with live `AdminService::UpdateTenantQuotas` (atomically updating tenant policy, active tokens, and Coordinator's in-memory `tenant_cas_quotas`, seeded on startup) and `AdminService::SetTenantSuspended` (immediately canceling queued waiters, releasing session leases, rejecting `CasService`/`ExecutionService` compute RPCs while keeping `IdentityService::WhoAmI` returning `suspended: true` and `Admin` read access working).
2. Non-secret `token_hint` (`sc_live_xxxx••••yyyy`) and debounced per-token `last_used_unix_secs` (5-second reaper + `Drop` flush) on `auth_tokens` and `TokenRecordProto`.
3. `c_ac_misses` tracking in `UsageStore` (`tenant_usage_hourly` + `UsageBucketProto`) so `c_ac_hit_rate` is exact.
4. Single-core equivalent `orig_compile_ms` and `orig_worker_speed_score` recorded on `ActionResult` across all 3 Action Cache write paths (unsharded, nightly CGU sharded, bitcode sharded) so both cache hits and misses carry real original compile durations.
5. Operator `shardc tenant set-quotas` / `suspend` / `resume` CLI subcommands, `shardc doctor`/`login` suspended-account diagnostics, and 4 end-to-end HTTPS multi-tenant tests.

## Prerequisites

- Base: `main` (`eb24ed1`, post-M9e-2 + `shardc` rename + `DESIGN_M10_CONTROL_PLANE.md`).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M10_CONTROL_PLANE.md` §2.1, §3 (D20, D21), §5 (M10a)
- `proto/shardc.proto` (`ActionResult` lines 57–63, `WhoAmIResponse` lines 646–655, `TokenRecordProto` lines 661–672, `AdminService` lines 717–722, `UsageBucketProto` lines 736–749)
- `src/coordinator/auth.rs` (`TokenStore`, `AuthPrincipal`, `TokenRecord`, `open`, `authenticate`, `create_token`, `list_tokens`, `revoke_token`, `rotate_token`, `validate_tenant_id`)
- `src/coordinator/state.rs` (`QueuedWaiter`, `QueueWaiterGuard`, `AssignedShard`, `CoordinatorState::with_auth_visibility_and_usage`, `register_tenant_cas_quota`, `expire_stale_session_leases`, `worker_speed_score`)
- `src/coordinator/usage.rs` (`UsageCounters`, `USAGE_SCHEMA_SQL`, `UPSERT_USAGE_BUCKET_SQL`, `UsageStore::open`, `flush`, `query_usage`)
- `src/coordinator/service.rs` (`require_roles`, all `CasService`/`ExecutionService`/`IdentityService`/`AdminService`/`UsageService` handlers, 3 `action_cache.put_in` sites at lines 3721/4351/5740, `run_execute_task` wait loop lines 5210–5337, 5s reaper lines 6434–6471)
- `src/coordinator/admin_cli.rs` (`resolve_plan_quotas`, `resolve_token_backend`, `TokenRecordJson`, `UsageBucketJson`, `format_whoami_response`, `format_usage_response`)
- `src/client/onboard.rs` (`LoginResultJson`, `run_login`, `run_doctor` `coordinator_auth` check)
- `src/cli.rs` (`Command`, `TokenCommand`, `KNOWN_SUBCOMMANDS`) & `src/main.rs`

## What it is, and what it is not

**What works when done:**
- `AdminService::UpdateTenantQuotas` updates a tenant's durable policy, all active `Tenant` tokens, and in-memory `tenant_cas_quotas` live (even when the tenant has 0 active tokens), and survives Coordinator restarts.
- `AdminService::SetTenantSuspended(true)` durably suspends the tenant, cancels its queued waiters immediately with `PermissionDenied`, releases its active session leases, blocks subsequent `CasService`/`ExecutionService` RPCs, and surfaces `suspended: true` on `WhoAmIResponse` (actionable diagnostics in `shardc login` / `doctor`) while keeping `Admin` read RPCs (`UsageService`, `AdminService`) working; `SetTenantSuspended(false)` immediately restores access.
- `TokenRecordProto` exposes `token_hint` and debounced `last_used_unix_secs` (safe `ALTER TABLE` migration for existing `auth.db`).
- `UsageBucketProto` exposes `c_ac_misses` (safe `ALTER TABLE` migration for existing `usage.db`).
- `ActionResult` persists single-core equivalent `orig_compile_ms` and `orig_worker_speed_score` across unsharded, nightly CGU sharded, and bitcode sharded builds.
- `shardc tenant set-quotas` / `suspend` / `resume` work both against `--auth-db` and live over `--coordinator`.

**Out of scope:**
- `BuildTelemetryService` & `builds.db` client reporting (M10b).
- `shardc-portal` HTTP/OAuth/Stripe Control Plane (M10c–M10d).
- Live website frontend integration (M10e).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D20** | Persist single-core equivalent `orig_compile_ms` & `orig_worker_speed_score` on `ActionResult` across all 3 Action Cache write paths. |
| **D21** | Store durable tenant policies (`tenant_policies` in `auth.db`) so `UpdateTenantQuotas` and `SetTenantSuspended` work with 0 active tokens, apply to newly created/rotated tokens, seed `tenant_cas_quotas` at startup, and surface `suspended` on `WhoAmIResponse`. |

## Versions

No new crate dependencies are added in M10a.

## Phase dependency graph

```
Phase 10a.1 (proto/shardc.proto, UsageStore c_ac_misses, mechanical proto literal updates)
      │
      ▼
Phase 10a.2 (src/coordinator/auth.rs, src/transport.rs, src/coordinator/state.rs)
      │
      ▼
Phase 10a.3 (src/coordinator/service.rs, admin_cli.rs, cli.rs, main.rs, client/onboard.rs)
      │
      ▼
Phase 10a.4 (tests/m10a_tenant_policies_and_compile_ms_e2e.rs)
```

---

## Phase 10a.1 — Protobuf Extensions, Mechanical Literal Updates & `UsageStore` `c_ac_misses`

**Goal:** Extend `proto/shardc.proto` with all M10a fields/RPCs, update existing struct literals mechanically so the workspace compiles cleanly, and add `c_ac_misses` with safe SQLite migration in `src/coordinator/usage.rs`.

**Edit (exact 24 files):**
- `proto/shardc.proto`
- `src/coordinator/usage.rs`
- `src/coordinator/auth.rs` (only `TokenRecord::to_proto` mechanical field wiring for `token_hint: String::new()`, `last_used_unix_secs: None`)
- `src/coordinator/service.rs` (only mechanical `ActionResult` / `WhoAmIResponse` / `UsageBucketProto` literals + temporary `Status::unimplemented` stubs for `update_tenant_quotas` & `set_tenant_suspended` on `AdminServiceImpl`)
- `src/coordinator/admin_cli.rs` (only mechanical `WhoAmIResponse` / `UsageBucketProto` test literals)
- `src/action_cache.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/coordinator/state.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
- `tests/m9a2_multitenant_storage_isolation_e2e.rs`
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
- `tests/m9b2_bitcode_sandbox_e2e.rs`
- `tests/m9d_fair_share_quotas_and_metering_e2e.rs`

**Contracts:**

1. **`proto/shardc.proto`:**
   - `ActionResult` (lines 57–63): append:
     ```protobuf
     uint64 orig_compile_ms = 6;
     double orig_worker_speed_score = 7;
     ```
   - `WhoAmIResponse` (lines 646–655): append:
     ```protobuf
     bool suspended = 9;
     ```
   - `TokenRecordProto` (lines 661–672): append:
     ```protobuf
     string token_hint = 11;
     optional uint64 last_used_unix_secs = 12;
     ```
   - `AdminService` (lines 717–722): add messages & RPCs:
     ```protobuf
     message UpdateTenantQuotasRequest {
       string tenant_id = 1;
       TenantQuotasProto quotas = 2;
     }

     message UpdateTenantQuotasResponse {
       string tenant_id = 1;
       TenantQuotasProto quotas = 2;
       uint64 updated_active_tokens = 3;
       bool suspended = 4;
     }

     message SetTenantSuspendedRequest {
       string tenant_id = 1;
       bool suspended = 2;
     }

     message SetTenantSuspendedResponse {
       string tenant_id = 1;
       bool suspended = 2;
       uint64 canceled_waiters = 3;
       uint64 released_session_leases = 4;
     }

     service AdminService {
       rpc CreateToken(CreateTokenRequest) returns (CreateTokenResponse);
       rpc ListTokens(ListTokensRequest) returns (ListTokensResponse);
       rpc RevokeToken(RevokeTokenRequest) returns (RevokeTokenResponse);
       rpc RotateToken(RotateTokenRequest) returns (RotateTokenResponse);
       rpc UpdateTenantQuotas(UpdateTenantQuotasRequest) returns (UpdateTenantQuotasResponse);
       rpc SetTenantSuspended(SetTenantSuspendedRequest) returns (SetTenantSuspendedResponse);
     }
     ```
   - `UsageBucketProto` (lines 736–749): append:
     ```protobuf
     uint64 c_ac_misses = 13;
     ```

2. **`src/coordinator/usage.rs`:**
   - Add `pub c_ac_misses: u64` to `UsageCounters` and merge it in `UsageCounters::merge_from`.
   - Add `c_ac_misses INTEGER NOT NULL DEFAULT 0` to `USAGE_SCHEMA_SQL` (`tenant_usage_hourly`) and in `UsageStore::open` run a safe `PRAGMA table_info(tenant_usage_hourly)` migration adding `ALTER TABLE tenant_usage_hourly ADD COLUMN c_ac_misses INTEGER NOT NULL DEFAULT 0;` when absent (preserving backward compatibility with pre-M10a `usage.db` files!).
   - Update `UPSERT_USAGE_BUCKET_SQL` with the exact same `i64::MAX` saturating-addition guard used by `c_ac_hits`, update `flush_drained_to_db` and `query_usage`.
   - Add `pub fn record_c_ac_miss(&self, tenant_id: &str)` matching `record_c_ac_hit`.

3. **Mechanical struct-literal updates:**
   - Every existing `ActionResult { ... }` literal gets `orig_compile_ms: 0, orig_worker_speed_score: 0.0` (or `..Default::default()` where appropriate).
   - Every existing `WhoAmIResponse { ... }` gets `suspended: false`.
   - Every existing `TokenRecordProto { ... }` gets `token_hint: String::new(), last_used_unix_secs: None`.
   - `usage_counters_to_proto` in `src/coordinator/service.rs` maps `c_ac_misses: c.c_ac_misses`; existing test `UsageBucketProto { ... }` literals get `c_ac_misses: 0`.

**Steps:**
1. Update `proto/shardc.proto`.
2. Update `src/coordinator/usage.rs` (`c_ac_misses` + `PRAGMA table_info` migration + unit tests).
3. Mechanically update all proto struct literals across `src/` and `tests/` and add `Status::unimplemented` stubs on `AdminServiceImpl` for `update_tenant_quotas` & `set_tenant_suspended`.

**Tests:**
- `coordinator::usage::tests::c_ac_misses_persists_and_migrates_legacy_usage_db` (creates a pre-M10a `tenant_usage_hourly` table without `c_ac_misses`, reopens via `UsageStore::open`, records hits + misses, flushes, queries, and verifies totals).

**Done when:**
- `cargo test --lib coordinator::usage::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes (proving all 112+ proto literals across `src/` and `tests/` compile cleanly!).

**Commit:** `m10a: extend proto contracts and add UsageStore c_ac_misses with migration`

---

## Phase 10a.2 — `TokenStore` Tenant Policies, `token_hint`, Debounced `last_used` & `CoordinatorState` Hooks

**Goal:** Add durable `tenant_policies`, `token_hint`, and debounced `last_used_unix_secs` to `TokenStore`, carry `suspended` on `AuthPrincipal::Tenant`, seed `tenant_cas_quotas` on Coordinator startup, and add `CoordinatorState` hooks to cancel queued waiters and release tenant session leases.

**Edit:**
- `src/coordinator/auth.rs`
- `src/transport.rs` (unit test `AuthPrincipal::Tenant` literal only)
- `src/coordinator/state.rs`

**Contracts:**

1. **`src/coordinator/auth.rs`:**
   - **New struct:**
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq)]
     pub struct TenantPolicy {
         pub tenant_id: String,
         pub quotas: TenantQuotas,
         pub suspended: bool,
         pub updated_at_unix_secs: u64,
     }
     ```
   - **`AuthPrincipal::Tenant`:** add `suspended: bool` field and helper:
     ```rust
     impl AuthPrincipal {
         pub fn is_suspended(&self) -> bool {
             matches!(self, Self::Tenant { suspended: true, .. })
         }
     }
     ```
   - **`TokenRecord`:** add `pub token_hint: String` and `pub last_used_unix_secs: Option<u64>` (wired into `to_proto` / `from_proto` / `decode_token_row` / `insert_token_row`), and update `TokenRecord::to_principal(&self, suspended: bool)` (`auth.rs:324`) to pass `suspended` into `AuthPrincipal::Tenant`.
   - **`format_token_hint(plaintext: &str) -> String`:**
     - If `plaintext.is_ascii() && plaintext.len() >= 16`: `format!("{}••••{}", &plaintext[..12], &plaintext[plaintext.len() - 4..])` (e.g., `sc_live_8f3a••••9c12`). Else `String::new()`.
     - Computed at `create_token` and `rotate_token` from the fresh plaintext token (NEVER stored plaintext; safe non-secret display hint).
   - **SQLite schema & migration in `TokenStore::open`:**
     - Include `token_hint TEXT NOT NULL DEFAULT ''` and `last_used_unix_secs INTEGER` in `CREATE TABLE IF NOT EXISTS auth_tokens (...)` for brand-new DBs.
     - Create `tenant_policies`:
       ```sql
       CREATE TABLE IF NOT EXISTS tenant_policies (
           tenant_id TEXT PRIMARY KEY,
           suspended INTEGER NOT NULL DEFAULT 0,
           fair_share_weight INTEGER NOT NULL,
           max_concurrent_jobs INTEGER NOT NULL,
           max_private_cas_bytes INTEGER NOT NULL,
           max_session_pin_bytes INTEGER NOT NULL,
           updated_at_unix_secs INTEGER NOT NULL
       );
       ```
     - Run `PRAGMA table_info(auth_tokens)` migration BEFORE `SELECT` (for pre-M10a legacy DBs):
       - If `"token_hint"` absent: `ALTER TABLE auth_tokens ADD COLUMN token_hint TEXT NOT NULL DEFAULT '';`
       - If `"last_used_unix_secs"` absent: `ALTER TABLE auth_tokens ADD COLUMN last_used_unix_secs INTEGER;`
     - Load all rows from `tenant_policies` into `policies: RwLock<HashMap<String, TenantPolicy>>`.
     - When seeding `cache` from `auth_tokens`, pass `suspended = policies.get(&tenant_id).map(|p| p.suspended).unwrap_or(false)` into `record.to_principal(suspended)` while preserving each token's persisted `record.quotas` (since `update_tenant_quotas` atomically updates all active `auth_tokens` rows alongside `tenant_policies`, explicit per-token overrides remain consistent across restarts!).
   - **Debounced `last_used_unix_secs` tracking:**
     - Constant: `pub const LAST_USED_DEBOUNCE_SECS: u64 = 60;`
     - On `TokenStore`: add `last_used_state: Mutex<LastUsedState>` containing:
       - `recorded: HashMap<String, u64>` (seeded from `auth_tokens.last_used_unix_secs` on `open`)
       - `pending: HashMap<String, u64>` (dirty entries awaiting SQLite flush)
     - Inside `TokenStore::authenticate(presented_token, now_unix_secs)`:
       - Acquire `cache.read()`, find matching active non-expired non-revoked token, clone `principal`, capture `token_id`, **drop `cache.read()`** BEFORE locking `last_used_state`!
       - Under `last_used_state`: if `recorded.get(&token_id)` is `None` (first use ALWAYS records!) OR `now_unix_secs >= prev.saturating_add(LAST_USED_DEBOUNCE_SECS)`, set `recorded[token_id] = now_unix_secs` and `pending[token_id] = now_unix_secs`.
     - `pub fn flush_last_used(&self) -> anyhow::Result<usize>`:
       - Lock `db` FIRST, then briefly lock `last_used_state` and `std::mem::take(&mut state.pending)`, drop `last_used_state`.
       - If drained map is empty, return `Ok(0)`.
       - Execute a single `IMMEDIATE` transaction: `UPDATE auth_tokens SET last_used_unix_secs = MAX(COALESCE(last_used_unix_secs, 0), ?1) WHERE token_id = ?2`.
       - On SQLite error, re-lock `last_used_state` and merge drained entries back into `pending` using `max` (never losing updates!).
     - `impl Drop for TokenStore { fn drop(&mut self) { let _ = self.flush_last_used(); } }`.
     - In `list_tokens`: after querying `auth_tokens` under `db`, briefly lock `last_used_state` and merge `pending.get(&rec.token_id)` via `max` into `rec.last_used_unix_secs` so `ListTokens` immediately reflects recent auth activity without waiting 5s!
   - **Policy-aware mutations (strict lock order: `db` → `policies` → `cache`):**
     - `validate_create_params` (`auth.rs:581`): change `(AuthRole::Tenant, None)` to preserve `None` on `ValidatedCreateParams` (instead of eagerly substituting `Some(TenantQuotas::starter())`), so `create_token` can inherit `tenant_policies` when no explicit quotas were passed!
     - `create_token`: for `AuthRole::Tenant`, read `tenant_policies` for `tenant_id` inside the `db` transaction:
       - `suspended = policy.as_ref().map(|p| p.suspended).unwrap_or(false)`
       - `quotas = match (validated.quotas, &policy) { (Some(q), _) => q, (None, Some(p)) => p.quotas, (None, None) => TenantQuotas::starter() }`
       - Set `token_hint = format_token_hint(secret.plaintext_token.as_str())`, `last_used_unix_secs = None`.
     - `rotate_token`: for `AuthRole::Tenant`, read `tenant_policies` for `tenant_id` inside the `IMMEDIATE` transaction: inherit `policy.quotas` & `policy.suspended` if present (else old token's quotas & `suspended = false`); compute fresh `token_hint`, set `last_used_unix_secs = None`.
     - `pub fn update_tenant_quotas(&self, tenant_id: &str, quotas: TenantQuotas) -> Result<(TenantPolicy, u64), TokenStoreError>`:
       - Validate `validate_tenant_id(tenant_id)?` and `quotas.validate().map_err(|e| TokenStoreError::InvalidArgument(e.to_string()))?;` *(NEVER bare `quotas.validate()?`, which converts to `TokenStoreError::Internal`!)*.
       - Under `db` (`TransactionBehavior::Immediate`):
         - Upsert `tenant_policies` preserving existing `suspended` (`INSERT INTO tenant_policies ... ON CONFLICT(tenant_id) DO UPDATE SET fair_share_weight=excluded..., updated_at_unix_secs=excluded.updated_at_unix_secs`), reading back the resulting `suspended` flag.
         - `UPDATE auth_tokens SET fair_share_weight=?1, max_concurrent_jobs=?2, max_private_cas_bytes=?3, max_session_pin_bytes=?4 WHERE tenant_id=?5 AND role='tenant' AND revoked_at_unix_secs IS NULL` → `updated_active_tokens`.
         - Commit tx.
       - Update `policies.write()` entry and update `quotas` on every matching `AuthPrincipal::Tenant` in `cache.write()`.
       - Return `(policy, updated_active_tokens)`.
     - `pub fn set_tenant_suspended(&self, tenant_id: &str, suspended: bool) -> Result<TenantPolicy, TokenStoreError>`:
       - Validate `validate_tenant_id(tenant_id)?`.
       - Under `db` (`TransactionBehavior::Immediate`):
         - If `tenant_policies` row exists, update `suspended` + `updated_at_unix_secs`.
         - Else look up quotas from the tenant's most recent active non-revoked, non-expired `Tenant` token (`WHERE tenant_id=?1 AND role='tenant' AND revoked_at_unix_secs IS NULL AND (expires_at_unix_secs IS NULL OR expires_at_unix_secs > ?2) ORDER BY created_at_unix_secs DESC LIMIT 1`, falling back to `TenantQuotas::starter()`), and insert new `tenant_policies` row with `suspended`.
         - Commit tx.
       - Update `policies.write()` entry and update `suspended` on every matching `AuthPrincipal::Tenant` in `cache.write()`.
       - Return `policy`.
     - Read helpers:
       - `pub fn get_tenant_policy(&self, tenant_id: &str) -> Option<TenantPolicy>`
       - `pub fn is_tenant_suspended(&self, tenant_id: &str) -> bool`
       - `pub fn all_tenant_policies(&self) -> Vec<TenantPolicy>`
   - Keep `Debug for TokenStore` output `"TokenStore { cached_tokens: N }"` (or update the single test at `auth.rs:1151` consistently — keeping `"TokenStore { cached_tokens: N }"` preserves zero secret/noise output!).

2. **`src/coordinator/state.rs`:**
   - **Startup seeding of `tenant_cas_quotas`:** In `CoordinatorState::with_auth_visibility_and_usage`, seed `initial_quotas` from `auth_store.all_tenant_policies()` for every policy where `!tenant_id.is_empty() && tenant_id != PUBLIC_NAMESPACE && tenant_id != LEGACY_NAMESPACE && quotas.max_private_cas_bytes > 0`.
   - **Suspension check helper:**
     ```rust
     pub fn is_tenant_suspended(&self, tenant_id: &str) -> bool {
         self.auth_store
             .as_ref()
             .is_some_and(|store| store.is_tenant_suspended(tenant_id))
     }
     ```
   - **Waiter cancellation:**
     - Add `canceled: Arc<AtomicBool>` to `QueuedWaiter` and `QueueWaiterGuard`, plus `pub fn is_canceled(&self) -> bool { self.canceled.load(Ordering::Acquire) }`.
     - Add:
       ```rust
       pub fn cancel_tenant_queued_waiters(&self, tenant_id: &str) -> usize
       ```
       Under `self.inner`: collect all wait-queue keys with `w.access.namespace == tenant_id`, call `remove_waiter_locked` for each, set `w.canceled.store(true, Ordering::Release)`, call `w.notify.notify_one()`, track `any_woken |= w.woken`, and if `any_woken && !inner.wait_queue.is_empty()`, call `wake_eligible_waiters_locked(&mut inner)`.
   - **Session lease release for suspended tenant:**
     - Add:
       ```rust
       pub fn release_all_session_leases_in(&self, namespace: &str) -> usize
       ```
       Under `self.session_leases`: collect all `(ns, sid)` keys where `ns == namespace`, remove each lease and collect `freed_guards` via `release_session_digests_locked`; **drop `self.session_leases` lock BEFORE dropping `freed_guards`**, and if `!freed_guards.is_empty()` call `self.cas.evict_if_needed()`.
   - Update all `AuthPrincipal::Tenant` test literals in `src/coordinator/state.rs` (`suspended: false`).

**Steps:**
1. Implement `tenant_policies`, `token_hint`, debounced `last_used_unix_secs`, `update_tenant_quotas`, `set_tenant_suspended`, and migration in `src/coordinator/auth.rs` + unit tests (including deterministic `Drop` flush test).
2. Update `AuthPrincipal::Tenant` test literal in `src/transport.rs`.
3. Add `CoordinatorState` startup quota seeding, `is_tenant_suspended`, `cancel_tenant_queued_waiters`, and `release_all_session_leases_in` in `src/coordinator/state.rs` + unit tests.

**Tests:**
- `coordinator::auth::tests::tenant_policies_zero_tokens_quota_upgrade_suspension_and_reload`
- `coordinator::auth::tests::token_hint_debounced_last_used_and_legacy_auth_db_migration`
- `coordinator::state::tests::startup_seeds_tenant_cas_quotas_and_cancel_waiters_and_release_leases`

**Done when:**
- `cargo test --lib coordinator::auth::tests` passes.
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib transport::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m10a: add durable tenant policies, token_hint, debounced last_used, and state suspension hooks`

---

## Phase 10a.3 — Coordinator Enforcement, `orig_compile_ms` Plumbing, `shardc tenant` CLI & Onboarding Diagnostics

**Goal:** Enforce tenant suspension across Coordinator RPCs, wire `UpdateTenantQuotas`/`SetTenantSuspended`/`c_ac_misses`/`flush_last_used` and single-core `orig_compile_ms` across all 3 Action Cache write paths, add `shardc tenant` CLI subcommands, and surface suspended-account diagnostics in `shardc login` / `doctor`.

**Edit:**
- `src/coordinator/state.rs` (only adding `pub speed_score: f64` to `AssignedShard` at lines 451–459, 2114, 2245)
- `src/coordinator/service.rs`
- `src/coordinator/admin_cli.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/client/onboard.rs`

**Contracts:**

1. **`src/coordinator/service.rs`:**
   - **Suspension gate helper:**
     ```rust
     fn require_not_suspended(principal: &AuthPrincipal) -> Result<(), Status> {
         if principal.is_suspended() {
             Err(Status::permission_denied("tenant account suspended"))
         } else {
             Ok(())
         }
     }
     ```
     - Call `require_not_suspended(&principal)?` immediately after `require_roles(...)` in ALL Tenant-accessible `CasService` & `ExecutionService` RPCs:
       - `CasService`: `find_missing_blobs`, `upload_blob`, `download_blob`, `batch_upload_blobs`, `batch_download_blobs`, `renew_session_lease`, `release_session_lease`.
       - `ExecutionService`: `get_cluster_status`, `get_action_result`, `prepare_action`, `get_c_object_result`, `put_c_object_result`, `execute`, `execute_shards`.
     - **DO NOT** reject suspended tenants in `IdentityService::who_am_i` (set `suspended: principal.is_suspended()` on `WhoAmIResponse`!) or `UsageService::get_usage` (so both `Admin` and the suspended user's own `shardc usage` can inspect historical usage!).
     - In `run_execute_task` wait loop: check `waiter.as_ref().is_some_and(QueueWaiterGuard::is_canceled) || state.is_tenant_suspended(&caller_namespace)` at loop top, after `notified_fut` resolves, and right before `try_register_queue_waiter_with_access`: on true, drop `waiter`, send `Err(Status::permission_denied("tenant account suspended"))` on `tx`, and return immediately!
   - **Live `AdminServiceImpl` RPCs:**
     - `update_tenant_quotas`: `require_admin_store` → extract `req.quotas.ok_or_else(|| Status::invalid_argument("quotas is required"))?` → `TenantQuotas::from_proto` → `spawn_blocking` `store.update_tenant_quotas(&tenant_id, quotas)` → immediately call `self.state.register_tenant_cas_quota(&policy.tenant_id, policy.quotas.max_private_cas_bytes)` → return `UpdateTenantQuotasResponse`.
     - `set_tenant_suspended`: `require_admin_store` → `spawn_blocking` `store.set_tenant_suspended(&tenant_id, req.suspended)` → if `req.suspended`, call `canceled = self.state.cancel_tenant_queued_waiters(&policy.tenant_id) as u64` and `released = self.state.release_all_session_leases_in(&policy.tenant_id) as u64` → return `SetTenantSuspendedResponse`.
   - **`UsageServiceImpl::get_usage` & `get_c_object_result`:**
     - In `get_usage` for `Admin` callers: read quotas from `store.get_tenant_policy(&target_tenant).map(|p| p.quotas)` FIRST, falling back to active non-expired token lookup only when no `tenant_policies` row exists!
     - In `get_c_object_result`: inside the `miss` closure (after `CasStore::validate_digest(&req.cache_key)?`), call `self.state.usage.record_c_ac_miss(ns);`.
   - **5-second maintenance reaper (`serve_coordinator_on_listener`):**
     - Inside the existing 5s `spawn_blocking` block, call `if let Some(ref store) = maintenance_state.auth_store { if let Err(err) = store.flush_last_used() { tracing::warn!(error = %err, "failed to flush auth token last_used timestamps"); } }`.
   - **Single-core equivalent `orig_compile_ms` & `orig_worker_speed_score` on `ActionResult` at ALL 3 `action_cache.put_in` sites (plus `AssignedShard.speed_score: f64` in `src/coordinator/state.rs`):**
     1. **Unsharded `Execute` (around line 5740):** bind `mut result` in `JobEvent::Completed`, compute `cpu_ms = duration_ms.saturating_mul(u64::from(assigned_parallel_frontend_threads.max(1)))` and `exec_speed = state.worker_speed_score(&worker_id).unwrap_or(assigned_speed_score)` BEFORE `put_in`; set `result.orig_compile_ms = cpu_ms; result.orig_worker_speed_score = exec_speed;` BEFORE both `put_in` and `send_completed_event`.
     2. **Nightly CGU sharded (`handle_w0_terminal_event`, around line 3721):** add `pub speed_score: f64` to `AssignedShard` in `src/coordinator/state.rs` (populated from `effective_worker_speed(worker.last_speed_score)` at `state.rs:2114, 2245`), bind `speed_score: w0_speed_score` in `run_sharded_attempt` (`service.rs:4595`), pass `w0_speed_score: f64` into `handle_w0_terminal_event` at BOTH call sites (`service.rs:4833` and `service.rs:4949`), bind `mut result`, set `result.orig_compile_ms = total_cpu_ms;` (already `peer_shard_cpu_ms.saturating_add(duration_ms)`) and `result.orig_worker_speed_score = state.worker_speed_score(w0_worker_id).unwrap_or(w0_speed_score);` BEFORE `put_in` and `send_completed_event`.
     3. **Bitcode sharded (`run_bitcode_sharded_attempt`, around line 4351):** capture `speed_score: shard0_speed_score` from `shard0` (instead of `speed_score: _`), bind `mut result`, compute `peer_ms`, `shard0_cpu_ms = duration_ms.saturating_mul(u64::from(shard0_parallel_frontend_threads.max(1)))`, `total_cpu_ms = peer_ms.saturating_add(shard0_cpu_ms)`, and `exec_speed = state.worker_speed_score(&shard0_worker_id).unwrap_or(shard0_speed_score)` BEFORE `put_in`; set `result.orig_compile_ms = total_cpu_ms; result.orig_worker_speed_score = exec_speed;` BEFORE `put_in` and `send_completed_event`.

2. **`src/cli.rs`, `src/main.rs`, `src/coordinator/admin_cli.rs`:**
   - Add `"tenant"` to `KNOWN_SUBCOMMANDS` in `src/cli.rs`.
   - Add `Command::Tenant { #[command(subcommand)] action: TenantCommand }` with:
     ```rust
     #[derive(Debug, Clone, clap::Subcommand)]
     pub enum TenantCommand {
         SetQuotas {
             #[arg(long)]
             tenant_id: String,
             #[arg(long)]
             plan: Option<String>,
             #[arg(long)]
             fair_share_weight: Option<u32>,
             #[arg(long)]
             max_concurrent_jobs: Option<u32>,
             #[arg(long)]
             max_private_cas_bytes: Option<u64>,
             #[arg(long)]
             max_session_pin_bytes: Option<u64>,
             #[arg(long)]
             auth_db: Option<PathBuf>,
             #[arg(long)]
             coordinator: Option<String>,
             #[arg(long)]
             tls_ca_cert: Option<PathBuf>,
             #[arg(long)]
             auth_token_file: Option<PathBuf>,
             #[arg(long)]
             json: bool,
         },
         Suspend {
             #[arg(long)]
             tenant_id: String,
             #[arg(long)]
             auth_db: Option<PathBuf>,
             #[arg(long)]
             coordinator: Option<String>,
             #[arg(long)]
             tls_ca_cert: Option<PathBuf>,
             #[arg(long)]
             auth_token_file: Option<PathBuf>,
             #[arg(long)]
             json: bool,
         },
         Resume {
             #[arg(long)]
             tenant_id: String,
             #[arg(long)]
             auth_db: Option<PathBuf>,
             #[arg(long)]
             coordinator: Option<String>,
             #[arg(long)]
             tls_ca_cert: Option<PathBuf>,
             #[arg(long)]
             auth_token_file: Option<PathBuf>,
             #[arg(long)]
             json: bool,
         },
     }
     ```
   - In `src/main.rs`: add `| Command::Tenant { .. }` to `is_wrapper` (`"warn"` default tracing) and dispatch `Command::Tenant { action }` to `run_tenant_command(&config, action)`.
   - In `src/coordinator/admin_cli.rs`:
     - **Fix `TokenCommand::Create` policy inheritance:** when `role == AuthRole::Tenant` and `plan.is_none() && fair_share_weight.is_none() && max_concurrent_jobs.is_none() && max_private_cas_bytes.is_none() && max_session_pin_bytes.is_none()`, pass `quotas = None` (instead of calling `resolve_plan_quotas` which defaults to `Some(Starter)`), so `shardc token create --role tenant --tenant-id acme` inherits any `tenant_policies` row set by `shardc tenant set-quotas` (and falls back to Starter in `TokenStore::create_token` when no policy exists)! Keep `resolve_plan_quotas` and its existing unit tests untouched.
     - **JSON output structs for `run_tenant_command --json` (in full):**
       ```rust
       #[derive(Debug, serde::Serialize)]
       struct UpdateTenantQuotasJson {
           tenant_id: String,
           quotas: TenantQuotasJson,
           updated_active_tokens: u64,
           suspended: bool,
       }

       #[derive(Debug, serde::Serialize)]
       struct SetTenantSuspendedJson {
           tenant_id: String,
           suspended: bool,
           canceled_waiters: u64,
           released_session_leases: u64,
       }
       ```
       *(For local `--auth-db`, `canceled_waiters` and `released_session_leases` are `0`.)*
     - Implement `run_tenant_command` (supporting both local `--auth-db` and live `--coordinator` via `resolve_token_backend` and `resolve_plan_quotas(AuthRole::Tenant, ...)`).
     - Add `token_hint: String` and `last_used_unix_secs: Option<u64>` to private `TokenRecordJson`; add `c_ac_misses: u64` to private `UsageBucketJson`; update `format_usage_response` (`admin_cli.rs:722, 736`) to format C-AC hits/misses as `C-AC: {c_ac_hits} hits / {c_ac_misses} misses` (totals) and `c_ac_hits={} c_ac_misses={}` (per-bucket).
     - In `format_whoami_response`: append `"Suspended: true\n"` ONLY when `resp.suspended` is true (preserving existing human output verbatim for active accounts!).

3. **`src/client/onboard.rs`:**
   - Add `pub suspended: bool` to `LoginResultJson`; in `run_login` human output, print a clear warning `"WARNING: tenant account is currently suspended (check billing status)"` when `resp.suspended` is true.
   - In `run_doctor` `coordinator_auth` check: if `resp.suspended` is true, record `CheckStatus::Fail` with detail `"authenticated as tenant {tenant_id}, but account is suspended (check billing status)"` and set `channel_and_whoami = None` (so downstream `cluster_workers`/`cas_access` cleanly `Skip` instead of failing obscurely with `PermissionDenied`!).

**Steps:**
1. Update `src/coordinator/service.rs` (suspension enforcement, wait-queue cancellation check, `AdminServiceImpl` RPCs, `get_usage` policy lookup, `record_c_ac_miss`, 5s reaper `flush_last_used`, all 3 `orig_compile_ms` sites + unit tests).
2. Update `src/cli.rs`, `src/main.rs`, and `src/coordinator/admin_cli.rs` (`shardc tenant` subcommands + JSON/human formatting + unit tests).
3. Update `src/client/onboard.rs` (`suspended` diagnostics in `login` & `doctor`).

**Tests:**
- `cli::tests::cli_parses_tenant_set_quotas_suspend_and_resume`
- `coordinator::admin_cli::tests::format_whoami_suspended_and_usage_c_ac_misses`
- `coordinator::service::tests::suspended_tenant_rejected_on_compute_rpcs_but_whoami_succeeds`

**Done when:**
- `cargo test --lib cli::tests` passes.
- `cargo test --lib coordinator::admin_cli::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --lib client::onboard::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m10a: wire tenant suspension, live quota updates, orig_compile_ms, and tenant CLI`

---

## Phase 10a.4 — End-to-End Tests (`tests/m10a_tenant_policies_and_compile_ms_e2e.rs`)

**Goal:** Prove end-to-end over HTTPS multi-tenant gRPC (and with the real `shardc` binary) that live quota updates, tenant suspension/resumption, `token_hint` + `last_used_unix_secs`, `c_ac_misses`, and `orig_compile_ms` on Action Cache hits all work cleanly.

**Edit:**
- `tests/m10a_tenant_policies_and_compile_ms_e2e.rs` (new)

**Steps:**
1. Create `tests/m10a_tenant_policies_and_compile_ms_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (`require_sandboxed_workers: Some(false)`).
2. Implement **4 concrete E2E tests:**
   - **`m10a_e2e_live_update_tenant_quotas_zero_tokens_downgrade_and_cli`:**
     - Call `shardc tenant set-quotas --tenant-id acme --plan pro --json` BEFORE `acme` has any tokens → assert `updated_active_tokens == 0`, `quotas["max_concurrent_jobs"] == 128`.
     - Create a `Tenant` token for `acme` via `shardc token create --role tenant --tenant-id acme` (no `--plan`/quota flags) → verify `WhoAmI` immediately reports Pro quotas (`128`, `weight=4`)!
     - Downgrade `acme` via live `UpdateTenantQuotas` to `max_private_cas_bytes = 64 KiB`, confirm `WhoAmI` immediately reflects the new quota WITHOUT rotating the token, upload blobs exceeding `64 KiB` (or trigger eviction sweep), and verify persisted policy survives Coordinator restart (and seeds `tenant_cas_quotas` on restart)!
   - **`m10a_e2e_tenant_suspension_cancels_waiters_releases_leases_and_doctor_reports`:**
     - Start HTTPS multi-tenant Coordinator + controlled mock worker + `acme` Tenant token.
     - Enqueue a waiting `Execute` job (saturating worker slots) AND pin a CAS blob via `RenewSessionLease`.
     - Run `shardc tenant suspend --tenant-id acme --json` → assert `suspended == true`, `canceled_waiters >= 1`, `released_session_leases >= 1`, and the waiting `Execute` stream terminates immediately with `Code::PermissionDenied`!
     - Verify subsequent `FindMissingBlobs` / `GetActionResult` / `Execute` return `PermissionDenied` (`"tenant account suspended"`), while `WhoAmI` returns `Ok(suspended == true)`, `shardc doctor --json` exits `1` with `coordinator_auth == "fail"` mentioning `"suspended"`, and Admin `UsageService::GetUsage` still succeeds!
     - Run `shardc tenant resume --tenant-id acme --json` → verify `WhoAmI` reports `suspended == false` and subsequent builds succeed immediately!
   - **`m10a_e2e_token_hint_debounced_last_used_and_c_ac_misses`:**
     - Create a Tenant token → verify `ListTokens` returns non-empty `token_hint` matching `sc_live_<4hex>••••<4hex>` and `last_used_unix_secs == None`.
     - Authenticate via `WhoAmI` + call `GetCObjectResult` on an uncached key (recording a C-AC miss) + `PutCObjectResult` + `GetCObjectResult` (recording a C-AC hit).
     - Assert `ListTokens` immediately shows `last_used_unix_secs.is_some()`, `GetUsage` (and `shardc usage --json`) reports `c_ac_misses >= 1` and `c_ac_hits >= 1`, flush `auth_store.flush_last_used()` deterministically before shutting down and restarting Coordinator on the same `data_dir`, and assert both `token_hint` and `last_used_unix_secs` persisted cleanly!
   - **`m10a_e2e_action_result_persists_orig_compile_ms_across_cache_hits`:**
     - Run a real remote cold compile for `acme` on HTTPS multi-tenant Coordinator + real worker, then query `GetActionResult` (cache hit) for the exact action key (or capture `ExecuteEvent::Completed` on both cold miss and warm hit) → assert `orig_compile_ms > 0` and `orig_worker_speed_score > 0.0` on BOTH the live miss AND the subsequent Action Cache hit!

**Tests:**
- All 4 tests in `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`.

**Done when:**
- `cargo test --test m10a_tenant_policies_and_compile_ms_e2e` passes (4/4) on `precision-5770-vm`.
- `cargo test --lib` + M9a-1 + M9a-2 + M9d + M9e-1 E2E regression + `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `m10a: add E2E tests for tenant policies, suspension, token metadata, c_ac_misses, and orig_compile_ms`
