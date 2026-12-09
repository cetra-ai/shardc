# Plan M9a-1 — Role-Separated Auth, Token Registry & Identity/Admin Contracts

## Summary

Milestone M9a-1 introduces Coordinator multi-tenant authentication and role separation without breaking legacy single-token or unauthenticated LAN deployments. It adds a SQLite-backed hashed bearer token registry (`auth.db`, `0600`) with an in-memory `RwLock` lookup cache for sub-microsecond synchronous `tonic::service::Interceptor` auth; defines four distinct roles (`Tenant`, `Prewarmer`, `Worker`, `Admin`) plus `Legacy` LAN fallback; enforces exact role permissions across all RPCs in `CasService`, `ExecutionService`, and `WorkerService`; adds server-bound `allowed_pools` / `worker_id_prefix` validation and anti-hijack `(token_id, tenant_pool)` session ownership on `WorkerRegister`; suppresses `direct_fetch_hmac_secret` and `DirectBlobHint` minting in multi-tenant mode unless explicitly enabled; exposes dedicated `IdentityService` (`WhoAmI`) and `AdminService` (`CreateToken`, `ListTokens`, `RevokeToken`, `RotateToken`) gRPC services plus `many-rusts token` / `many-rusts whoami` CLI commands; and sanitizes `GetClusterStatus` for `Tenant` / `Prewarmer` callers into anonymized, quota-capped capability-grouped worker summaries.

## Prerequisites

- Base commit: `f221c55` (`main`, with `docs/DESIGN_M9_CLOUD_SERVICE.md` committed).
- Remote build/test hosts (`precision-5770-vm`, `macbook-m4-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M9_CLOUD_SERVICE.md` §1, §2, §3.1, §4 (D14, D15), §5, §6 (M9a-1)
- `proto/many_rusts.proto` (lines 158–201, 382–408, 579–620)
- `src/config.rs` (lines 109–222, 478–590, 606–616)
- `src/transport.rs` (entire file, lines 1–455)
- `src/coordinator/mod.rs` (lines 1–6)
- `src/coordinator/state.rs` (lines 557–645, 716–856, 1789–1842)
- `src/coordinator/service.rs` (lines 529–960, 1768–2175, 4436–4689)
- `src/worker/runner.rs` (lines 2019–2052)
- `src/cli.rs` (lines 45–122) & `src/main.rs` (lines 70–211)

## What it is, and what it is not

**What works when done:**
- Operators can enable `coordinator.multi_tenant = true` (CLI `--multi-tenant` / env `MANY_RUSTS_COORDINATOR_MULTI_TENANT=1`), bootstrap initial `admin`, `worker`, and `tenant` tokens via `many-rusts token create --auth-db <path> ...`, and manage/rotate/revoke tokens live via `many-rusts token create|list|revoke|rotate --coordinator https://...` without restarting the Coordinator.
- Every gRPC request resolves to an `AuthPrincipal` attached to `tonic::Request::extensions()`. Role enforcement blocks Tenants from `WorkerService`, `UploadBlobLive`, and `AdminService`; blocks Prewarmers from `PutCObjectResult`, `GetCObjectResult`, `ExecuteShards`, `WorkerService`, `UploadBlobLive`, and `AdminService`; blocks Workers from `ExecutionService`, `FindMissingBlobs`, `BatchUploadBlobs`, `RenewSessionLease`, `ReleaseSessionLease`, and `AdminService`; and restricts `AdminService` strictly to `Admin`.
- Workers pass `tenant_pool` on `WorkerRegister` (configured via `worker.tenant_pool` / `--tenant-pool` / `MANY_RUSTS_WORKER_TENANT_POOL`, normalized `""` → `"default"`). Coordinator validates `tenant_pool` and optional `worker_id_prefix` against the `Worker` token's server-bound grant, rejects cross-token/cross-pool `worker_id` hijacking while an active session exists, and suppresses `direct_fetch_hmac_secret` and `DirectBlobHint` minting in multi-tenant mode (unless `coordinator.allow_direct_fetch_in_multi_tenant = true`).
- `IdentityService::WhoAmI` returns the caller's role, tenant ID, pools, quotas, and server capabilities; `ExecutionService::GetClusterStatus` returns anonymized, quota-capped capability-grouped `WorkerSummary` entries with zeroed CAS/AC stats for `Tenant` / `Prewarmer` callers while preserving full client compatibility (TreeBundles, linking, glibc, concurrency).
- Legacy single-token (`coordinator.auth_token_file`) and unauthenticated LAN clusters continue working identically with zero breaking changes.

**Out of scope:**
- Namespace-partitioned `action_cache`, `c_action_cache`, Proof-of-Possession CAS visibility index, `LiveUploadRegistry` namespace binding, and tenant-scoped session leases (M9a-2).
- Worker `bwrap` OS sandboxing and server-side arg/env allowlist (M9b-1 / M9b-2).
- Public pre-warmer CLI & ActionKey canonicalization (M9c, currently deferred).
- Weighted fair-share wait-queue scheduling, per-tenant CAS quota enforcement, and SQLite usage rollups (M9d).
- `many-rusts login`, `init`, `doctor` (M9e-1).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D14** | Coordinator SQLite hashed bearer token registry with role/pool binding, worker session anti-hijack ownership, and live admin CRUD (plus legacy single-token LAN mode). |
| **D15** | Anonymized quota-capped capability-grouped `ClusterStatus` for `Tenant` callers preserving full client compatibility. |
| **User Decision #3** | Option A Elastic Burst + Weighted Fair-Share quota defaults: Starter (`fair_share_weight = 1`, `max_concurrent_jobs = 32`, `max_private_cas_bytes = 20 GiB`, `max_session_pin_bytes = 4 GiB`); Pro (`fair_share_weight = 4`, `max_concurrent_jobs = 128`, `max_private_cas_bytes = 100 GiB`, `max_session_pin_bytes = 8 GiB`); all overridable per tenant. |

## Versions

No new dependencies are added in M9a-1 (reuses existing `rusqlite`, `sha2`, `blake3`, `uuid`, `tonic`, `prost`, `clap`, `serde_json`, `anyhow`).

## Phase dependency graph

```
Phase 9a1.1 (proto, config, worker runner, WorkerRegister test literals)
      │
      ▼
Phase 9a1.2 (src/coordinator/auth.rs, src/coordinator/mod.rs, src/transport.rs)
      │
      ├──────────────────────────────────────────┐
      ▼                                          ▼
Phase 9a1.3 (state.rs, service.rs)        Phase 9a1.4 (admin_cli.rs, cli.rs, main.rs)
      │                                          │
      └────────────────────┬─────────────────────┘
                           ▼
             Phase 9a1.5 (tests/m9a1_multitenant_auth_e2e.rs)
```

Phases **9a1.3** and **9a1.4** have disjoint **Edit** lists (`state.rs`, `service.rs` vs `mod.rs`, `admin_cli.rs`, `cli.rs`, `main.rs`) and run in **parallel** in separate worktrees cut from Phase 9a1.2's commit.

---

## Phase 9a1.1 — Protocol Definitions, Config Fields & `WorkerRegister.tenant_pool`

**Goal:** Add `WorkerRegister.tenant_pool`, `IdentityService`, and `AdminService` to `proto/many_rusts.proto`, add multi-tenant Coordinator & Worker config fields/env overrides in `src/config.rs`, and wire `tenant_pool` in `src/worker/runner.rs` and existing `WorkerRegister` test literals.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/worker/runner.rs`
- Existing `WorkerRegister { ... }` test literals only (adding `..Default::default()`):
  - `src/client/daemon.rs`
  - `src/coordinator/service.rs`
  - `src/coordinator/state.rs`
  - `tests/m2b_daemon_cargo_e2e.rs`
  - `tests/m3_cluster_e2e.rs`
  - `tests/m4a_perf_pipelining_e2e.rs`
  - `tests/m4a2_sched_opt_e2e.rs`
  - `tests/m4b_cross_compile_e2e.rs`
  - `tests/m5a2_remote_rlib_sharding_e2e.rs`
  - `tests/m5b_client_assembler_e2e.rs`
  - `tests/m6a1_tree_bundles_e2e.rs`
  - `tests/m7b_speed_ranking_and_timings_e2e.rs`
  - `tests/m7c2_live_upload_relay_e2e.rs`
  - `tests/m7c3_direct_lan_fetch_e2e.rs`
  - `tests/m7e1_bitcode_sharding_e2e.rs`
  - `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
  - `tests/m8b_binary_action_cache_e2e.rs`
  - `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`

**Contracts:**

1. **`proto/many_rusts.proto` additions:**
   - Add field `13` to `WorkerRegister` (after `bool supports_conditional_overlapped_upload = 12;`):
     ```protobuf
     // Optional worker pool affinity (empty treated as "default").
     string tenant_pool = 13;
     ```
   - Append `IdentityService` and `AdminService` definitions at the end of `proto/many_rusts.proto`:
     ```protobuf
     // --- Identity & Admin Services (M9a-1) ---

     enum TokenRole {
       TOKEN_ROLE_UNSPECIFIED = 0;
       TOKEN_ROLE_LEGACY = 1;
       TOKEN_ROLE_TENANT = 2;
       TOKEN_ROLE_PREWARMER = 3;
       TOKEN_ROLE_WORKER = 4;
       TOKEN_ROLE_ADMIN = 5;
     }

     message TenantQuotasProto {
       uint32 fair_share_weight = 1;
       uint32 max_concurrent_jobs = 2;
       uint64 max_private_cas_bytes = 3;
       uint64 max_session_pin_bytes = 4;
     }

     message WhoAmIRequest {}

     message WhoAmIResponse {
       TokenRole role = 1;
       string token_id = 2;
       string tenant_id = 3;
       repeated string allowed_pools = 4;
       optional TenantQuotasProto quotas = 5;
       bool multi_tenant = 6;
       uint32 action_key_version = 7;
       bool supports_crates_io_fetch = 8;
     }

     service IdentityService {
       rpc WhoAmI(WhoAmIRequest) returns (WhoAmIResponse);
     }

     message TokenRecordProto {
       string token_id = 1;
       TokenRole role = 2;
       string tenant_id = 3;
       repeated string allowed_pools = 4;
       optional string worker_id_prefix = 5;
       optional TenantQuotasProto quotas = 6;
       uint64 created_at_unix_secs = 7;
       optional uint64 expires_at_unix_secs = 8;
       optional uint64 revoked_at_unix_secs = 9;
       string label = 10;
     }

     message CreateTokenRequest {
       TokenRole role = 1;
       string tenant_id = 2;
       repeated string allowed_pools = 3;
       optional string worker_id_prefix = 4;
       optional TenantQuotasProto quotas = 5;
       optional uint64 expires_at_unix_secs = 6;
       string label = 7;
     }

     message CreateTokenResponse {
       TokenRecordProto record = 1;
       string plaintext_token = 2;
     }

     message ListTokensRequest {
       bool include_revoked = 1;
       optional string tenant_id = 2;
       optional TokenRole role = 3;
     }

     message ListTokensResponse {
       repeated TokenRecordProto tokens = 1;
     }

     message RevokeTokenRequest {
       string token_id = 1;
     }

     message RevokeTokenResponse {
       bool revoked = 1;
     }

     message RotateTokenRequest {
       string token_id = 1;
       optional uint64 expires_at_unix_secs = 2;
     }

     message RotateTokenResponse {
       TokenRecordProto record = 1;
       string plaintext_token = 2;
     }

     service AdminService {
       rpc CreateToken(CreateTokenRequest) returns (CreateTokenResponse);
       rpc ListTokens(ListTokensRequest) returns (ListTokensResponse);
       rpc RevokeToken(RevokeTokenRequest) returns (RevokeTokenResponse);
       rpc RotateToken(RotateTokenRequest) returns (RotateTokenResponse);
     }
     ```
     *(Dedicated `IdentityService` and `AdminService` keep all 35+ existing `impl ExecutionService` test mocks completely untouched.)*

2. **`src/config.rs` additions:**
   - Constants:
     ```rust
     pub const DEFAULT_TENANT_POOL: &str = "default";
     ```
   - Add to `CoordinatorConfig` (with `Default`):
     ```rust
     pub multi_tenant: bool,                      // default: false
     pub auth_db_path: Option<PathBuf>,           // default: None
     pub allow_direct_fetch_in_multi_tenant: bool,// default: false
     ```
   - Add to `WorkerConfig` (with `Default`):
     ```rust
     pub tenant_pool: String,                     // default: String::new() (normalized to "default")
     ```
   - Env overrides in `Config::load_with_env`:
     - `MANY_RUSTS_COORDINATOR_MULTI_TENANT` (`parse_env_bool`)
     - `MANY_RUSTS_COORDINATOR_AUTH_DB` (`filter(|s| !s.is_empty()).map(PathBuf::from)`)
     - `MANY_RUSTS_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT` (`parse_env_bool`)
     - `MANY_RUSTS_WORKER_TENANT_POOL` (`config.worker.tenant_pool = val.trim().to_string()`)
   - Validation & normalization in `Config::load_with_env`:
     - Normalize empty `config.coordinator.auth_db_path` (`Some(p)` with `p.as_os_str().is_empty()`) to `None` (matching `trace_file` at `src/config.rs:525-532`).
     - Trim `config.worker.tenant_pool` (`config.worker.tenant_pool = config.worker.tenant_pool.trim().to_string()`) before checking `!is_empty()`.
     - `anyhow::ensure!(!(config.coordinator.multi_tenant && config.coordinator.auth_token_file.is_some()), "coordinator.auth_token_file cannot be combined with coordinator.multi_tenant = true; use the Coordinator token registry instead");`
     - If `!config.worker.tenant_pool.is_empty()`, call `validate_pool_name(&config.worker.tenant_pool)?`.
   - Path helper on `Config`:
     ```rust
     pub fn coordinator_auth_db_path(&self) -> PathBuf {
         self.coordinator.auth_db_path.clone().unwrap_or_else(|| {
             self.resolved_data_dir()
                 .join("coordinator")
                 .join("auth.db")
         })
     }
     ```
   - Export helper `pub fn normalize_tenant_pool(pool: &str) -> &str`: trims whitespace; returns `DEFAULT_TENANT_POOL` if empty, else trimmed `&str`.
   - Export helper `pub fn validate_pool_name(pool: &str) -> anyhow::Result<()>`: non-empty, `<= 64` bytes, ASCII `[A-Za-z0-9_-]`.

3. **`src/worker/runner.rs`:**
   - Set `tenant_pool: config.worker.tenant_pool.clone(),` in `WorkerRegister` at line `2029`.

**Steps:**
1. Update `proto/many_rusts.proto` with `WorkerRegister.tenant_pool = 13`, `IdentityService`, and `AdminService`.
2. Update `src/config.rs` with the new fields, defaults, env overrides, validation, `coordinator_auth_db_path()`, `normalize_tenant_pool()`, `validate_pool_name()`, and unit tests.
3. Update `src/worker/runner.rs` and all existing `WorkerRegister { ... }` literals in `src/` and `tests/` (adding `..Default::default()` on test literals so future additive fields like `sandbox_mode` in M9b-1 don't churn test files again).

**Tests:**
- `config::tests::multi_tenant_config_defaults_env_overrides_and_conflict_rejection`: checks defaults (`multi_tenant == false`, `allow_direct_fetch_in_multi_tenant == false`, `coordinator_auth_db_path()` ends with `coordinator/auth.db`), env overrides, rejection when `multi_tenant = true` + `auth_token_file` are both set, and valid/invalid `worker.tenant_pool` values.

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes (confirms all test targets compile cleanly with `WorkerRegister.tenant_pool`).

**Commit:** `m9a1: add multi-tenant auth protos, WorkerRegister.tenant_pool, and config fields`

---

## Phase 9a1.2 — SQLite `TokenStore`, `AuthPrincipal` & Multi-Role `ServerBearerAuthInterceptor`

**Goal:** Implement the durable SQLite hashed bearer token registry (`src/coordinator/auth.rs`) with an in-memory `RwLock` lookup cache and upgrade `ServerBearerAuthInterceptor` in `src/transport.rs` to resolve requests into `AuthPrincipal` extensions across Legacy and Multi-Tenant modes.

**Edit:**
- `src/coordinator/auth.rs` (new)
- `src/coordinator/mod.rs`
- `src/transport.rs`

**Contracts:**

1. **`src/coordinator/auth.rs` — Public Types & Constants:**
   ```rust
   pub const STARTER_FAIR_SHARE_WEIGHT: u32 = 1;
   pub const STARTER_MAX_CONCURRENT_JOBS: u32 = 32;
   pub const STARTER_MAX_PRIVATE_CAS_BYTES: u64 = 20 * 1024 * 1024 * 1024;
   pub const STARTER_MAX_SESSION_PIN_BYTES: u64 = 4 * 1024 * 1024 * 1024;

   pub const PRO_FAIR_SHARE_WEIGHT: u32 = 4;
   pub const PRO_MAX_CONCURRENT_JOBS: u32 = 128;
   pub const PRO_MAX_PRIVATE_CAS_BYTES: u64 = 100 * 1024 * 1024 * 1024;
   pub const PRO_MAX_SESSION_PIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

   #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
   pub enum AuthRole {
       Legacy,
       Tenant,
       Prewarmer,
       Worker,
       Admin,
   }

   impl AuthRole {
       pub fn as_str(self) -> &'static str; // "legacy", "tenant", "prewarmer", "worker", "admin"
       /// Trims and ASCII-lowercases input; accepts "legacy" | "tenant" | "prewarmer" | "worker" | "admin".
       pub fn parse(s: &str) -> anyhow::Result<Self>;
       pub fn token_prefix(self) -> Option<&'static str>;
       // Tenant -> Some("mr_live_"), Worker -> Some("mr_wrk_"),
       // Prewarmer -> Some("mr_pw_"), Admin -> Some("mr_adm_"), Legacy -> None
       pub fn to_proto(self) -> crate::proto::TokenRole;
       /// Maps all 5 valid `AuthRole` variants (`Legacy | Tenant | Prewarmer | Worker | Admin`)
       /// and rejects ONLY `TokenRole::Unspecified` (so `WhoAmI` works cleanly on Legacy LAN Coordinators,
       /// while `TokenStore::create_token`, `TokenStore::list_tokens`, and `TokenRecord::from_proto`
       /// explicitly reject `AuthRole::Legacy` for stored tokens).
       pub fn from_proto(role: crate::proto::TokenRole) -> anyhow::Result<Self>;
   }

   #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   pub struct TenantQuotas {
       pub fair_share_weight: u32,
       pub max_concurrent_jobs: u32,
       pub max_private_cas_bytes: u64,
       pub max_session_pin_bytes: u64,
   }

   impl Default for TenantQuotas {
       fn default() -> Self { Self::starter() }
   }

   impl TenantQuotas {
       pub const fn starter() -> Self { ... }
       pub const fn pro() -> Self { ... }
       /// Validates `fair_share_weight >= 1`, `max_concurrent_jobs >= 1`,
       /// and `max_private_cas_bytes <= i64::MAX as u64`, `max_session_pin_bytes <= i64::MAX as u64`
       /// (SQLite INTEGER compatibility).
       pub fn validate(&self) -> anyhow::Result<()>;
       pub fn to_proto(&self) -> crate::proto::TenantQuotasProto;
       pub fn from_proto(p: &crate::proto::TenantQuotasProto) -> anyhow::Result<Self>;
   }

   #[derive(Debug, Clone, PartialEq, Eq)]
   pub enum AuthPrincipal {
       Legacy,
       Tenant {
           tenant_id: String,
           token_id: String,
           allowed_pools: Vec<String>,
           quotas: TenantQuotas,
       },
       Prewarmer {
           token_id: String,
           allowed_pools: Vec<String>,
       },
       Worker {
           token_id: String,
           allowed_pools: Vec<String>,
           worker_id_prefix: Option<String>,
       },
       Admin {
           token_id: String,
       },
   }

   impl AuthPrincipal {
       pub fn role(&self) -> AuthRole;
       pub fn token_id(&self) -> Option<&str>;
       pub fn tenant_id(&self) -> Option<&str>;
       pub fn allowed_pools(&self) -> &[String];
       pub fn quotas(&self) -> Option<TenantQuotas>;
   }

   #[derive(Debug, Clone)]
   pub struct TokenRecord {
       pub token_id: String,
       pub role: AuthRole,
       pub tenant_id: Option<String>,
       pub allowed_pools: Vec<String>,
       pub worker_id_prefix: Option<String>,
       pub quotas: Option<TenantQuotas>,
       pub created_at_unix_secs: u64,
       pub expires_at_unix_secs: Option<u64>,
       pub revoked_at_unix_secs: Option<u64>,
       pub label: String,
   }

   impl TokenRecord {
       pub fn to_proto(&self) -> crate::proto::TokenRecordProto;
       /// Rejects `AuthRole::Legacy` / `TokenRole::Unspecified` (stored tokens never have role `Legacy`).
       pub fn from_proto(proto: &crate::proto::TokenRecordProto) -> anyhow::Result<Self>;
   }

   #[derive(Debug, Clone)]
   pub struct CreateTokenParams {
       pub role: AuthRole, // Tenant | Prewarmer | Worker | Admin (reject Legacy with InvalidArgument)
       pub tenant_id: Option<String>, // Required non-empty [A-Za-z0-9_-]{1,64} (reject `eq_ignore_ascii_case("public")`) iff role == Tenant; must be None/empty otherwise
       pub allowed_pools: Vec<String>, // Must be empty for Admin (reject non-empty); empty defaults to vec!["default"] for Tenant/Prewarmer/Worker; each entry validated with validate_pool_name and deduplicated preserving order
       pub worker_id_prefix: Option<String>, // Allowed only for Worker; reject Some(""); validated ASCII printable no whitespace len <= 64
       pub quotas: Option<TenantQuotas>, // Defaults to TenantQuotas::starter() for Tenant; must be None for non-Tenant
       pub expires_at_unix_secs: Option<u64>, // Must be <= i64::MAX as u64 when Some
       pub label: String, // len <= 128, no control chars
   }

   #[derive(Debug)]
   pub struct CreatedToken {
       pub record: TokenRecord,
       /// Returned ONCE on create/rotate; NEVER stored in SQLite or logged.
       pub plaintext_token: crate::transport::AuthTokenSecret,
   }

   #[derive(Debug, thiserror::Error)]
   pub enum TokenStoreError {
       #[error("{0}")]
       InvalidArgument(String),
       #[error("{0}")]
       NotFound(String),
       #[error("{0}")]
       AlreadyRevoked(String),
       #[error(transparent)]
       Internal(#[from] anyhow::Error),
   }

   impl TokenStoreError {
       pub fn into_status(self) -> tonic::Status {
           match self {
               Self::InvalidArgument(msg) => tonic::Status::invalid_argument(msg),
               Self::NotFound(msg) => tonic::Status::not_found(msg),
               Self::AlreadyRevoked(msg) => tonic::Status::failed_precondition(msg),
               Self::Internal(err) => tonic::Status::internal(format!("{err:#}")),
           }
       }
   }
   ```

2. **SQLite Schema in `src/coordinator/auth.rs`:**
   ```sql
   PRAGMA journal_mode = WAL;
   PRAGMA synchronous = NORMAL;
   PRAGMA busy_timeout = 5000;

   CREATE TABLE IF NOT EXISTS auth_tokens (
       token_id TEXT PRIMARY KEY,
       token_sha256 BLOB NOT NULL UNIQUE,
       role TEXT NOT NULL,
       tenant_id TEXT,
       allowed_pools_json TEXT NOT NULL,
       worker_id_prefix TEXT,
       fair_share_weight INTEGER,
       max_concurrent_jobs INTEGER,
       max_private_cas_bytes INTEGER,
       max_session_pin_bytes INTEGER,
       created_at_unix_secs INTEGER NOT NULL,
       expires_at_unix_secs INTEGER,
       revoked_at_unix_secs INTEGER,
       label TEXT NOT NULL
   );
   CREATE INDEX IF NOT EXISTS idx_auth_tokens_role ON auth_tokens(role);
   CREATE INDEX IF NOT EXISTS idx_auth_tokens_tenant ON auth_tokens(tenant_id);
   ```
   - Create parent dirs automatically; on Unix pre-create the file with `OpenOptions::new().create(true).write(true).mode(0o600)` before calling `rusqlite::Connection::open` and also enforce `set_permissions(0o600)` (avoiding any `0o644` creation race).
   - **`token_id` & plaintext token generation:** `token_id = format!("tok_{}", uuid::Uuid::new_v4().simple())`. Generate 32 high-entropy bytes by hashing 3 fresh `uuid::Uuid::new_v4()` values with `blake3::Hasher` (`366` bits of OS CSPRNG input → `256`-bit output), hex-encode to 64 lowercase hex chars, and prepend `role.token_prefix()` (`mr_live_<64hex>`, `mr_wrk_<64hex>`, `mr_pw_<64hex>`, `mr_adm_<64hex>`). Compute `Sha256::digest(plaintext.as_bytes())` and store ONLY the 32-byte digest in `token_sha256`.
   - **Redacted `Debug` (required by `#[derive(Debug)] pub struct CoordinatorState`):** Implement `impl std::fmt::Debug for TokenStore` printing only `TokenStore { cached_tokens: <len> }` (never raw SHA-256 hashes or secrets).
   - **In-memory cache & constant-time verification:**
     - `TokenStore` holds `db: Mutex<rusqlite::Connection>` and `cache: RwLock<HashMap<[u8; 32], CachedToken>>` (containing all non-revoked tokens loaded at `open()` and updated synchronously inside `create_token`, `revoke_token`, `rotate_token` while holding `db` lock so SQLite and memory never diverge!).
     - `pub fn authenticate(&self, presented_token: &str, now_unix_secs: u64) -> Option<AuthPrincipal>`:
       - Computes `actual: [u8; 32] = Sha256::digest(presented_token.as_bytes()).into()`.
       - Looks up `cache.read()` by `actual` (and verifies `constant_time_eq_32(&entry.token_sha256, &actual)`).
       - Rejects if `entry.expires_at_unix_secs.is_some_and(|exp| now_unix_secs >= exp)` or `entry.revoked_at_unix_secs.is_some()`.
       - Returns `Some(entry.principal.clone())`.
     - Methods on `TokenStore`:
       - `pub fn open(path: &Path) -> anyhow::Result<Arc<Self>>`
       - `pub fn authenticate(&self, presented_token: &str, now_unix_secs: u64) -> Option<AuthPrincipal>`
       - `pub fn create_token(&self, params: CreateTokenParams) -> Result<CreatedToken, TokenStoreError>`
       - `pub fn list_tokens(&self, include_revoked: bool, tenant_id: Option<&str>, role: Option<AuthRole>) -> Result<Vec<TokenRecord>, TokenStoreError>` (returns `InvalidArgument` if `role == Some(AuthRole::Legacy)`)
       - `pub fn revoke_token(&self, token_id: &str) -> Result<bool, TokenStoreError>` (returns `InvalidArgument` if `token_id.is_empty()`; sets `revoked_at_unix_secs` if not already revoked, returning `Ok(true)` if newly revoked or `Ok(false)` if not found/already revoked; removes from `cache`)
       - `pub fn rotate_token(&self, token_id: &str, expires_at_unix_secs: Option<u64>) -> Result<CreatedToken, TokenStoreError>` (validates `token_id` non-empty and `expires_at_unix_secs <= i64::MAX as u64`; in one SQLite transaction: returns `NotFound` if `token_id` does not exist, `AlreadyRevoked` if already revoked — rotating an expired non-revoked token is allowed; revokes old `token_id` and inserts a new token preserving `role`, `tenant_id`, `allowed_pools`, `worker_id_prefix`, `quotas`, `label`, with `expires_at_unix_secs: None` meaning non-expiring; updates `cache` atomically).

3. **`src/transport.rs` updates:**
   - Upgrade `ServerBearerAuthInterceptor` internally to:
     ```rust
     #[derive(Clone, Default)]
     enum ServerAuthMode {
         #[default]
         Unauthenticated,
         LegacySingleToken([u8; 32]),
         MultiTenant(Arc<crate::coordinator::auth::TokenStore>),
     }
     ```
   - Keep `#[derive(Clone, Default)]` on `ServerBearerAuthInterceptor` and keep existing `pub fn none() -> Self`, `pub fn from_token(secret: &AuthTokenSecret) -> Self`, `pub fn is_enabled(&self) -> bool` (returns `true` for both `LegacySingleToken` and `MultiTenant`) intact!
   - Add `pub fn from_token_store(store: Arc<crate::coordinator::auth::TokenStore>) -> Self` and `pub fn is_multi_tenant(&self) -> bool`.
   - In `Interceptor::call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status>`:
     - `Unauthenticated` → `req.extensions_mut().insert(AuthPrincipal::Legacy); Ok(req)`
     - `LegacySingleToken(expected)` → validate single `Bearer <token>` with `constant_time_eq_32`; on success `req.extensions_mut().insert(AuthPrincipal::Legacy); Ok(req)`
     - `MultiTenant(store)` → validate single `Bearer <token>` (same missing/duplicate/scheme/empty checks); call `store.authenticate(presented, now_unix_secs)`; on `Some(principal)` insert `req.extensions_mut().insert(principal)` and return `Ok(req)`; on `None` return `Err(Status::unauthenticated("invalid, expired, or revoked bearer token"))`.
   - Add `pub fn extract_principal<T>(req: &Request<T>) -> Result<AuthPrincipal, Status>`:
     - Reads `req.extensions().get::<AuthPrincipal>().cloned()`, returning `Err(Status::unauthenticated("missing authenticated principal"))` if absent (fail-closed!).
   - Add `CoordinatorServerTransport::from_coordinator_config_with_auth_store(cfg: &CoordinatorConfig, auth_store: Option<Arc<TokenStore>>) -> anyhow::Result<Self>` (strictly fail-closed):
     - Reject `(cfg.multi_tenant || auth_store.is_some()) && cfg.auth_token_file.is_some()` with `"coordinator.auth_token_file cannot be combined with coordinator.multi_tenant / token store"`.
     - Reject `cfg.multi_tenant && auth_store.is_none()` with `"coordinator.multi_tenant requires an initialized TokenStore"`.
     - Build `auth_interceptor`:
       - `Some(store)` => `ServerBearerAuthInterceptor::from_token_store(store)`
       - `None` => match `&cfg.auth_token_file` (`Some(path)` => `from_token(...)`, `None` => `none()`).
   - Keep `CoordinatorServerTransport::from_coordinator_config(cfg: &CoordinatorConfig)` as a thin wrapper delegating to `Self::from_coordinator_config_with_auth_store(cfg, None)` (strictly failing closed if `cfg.multi_tenant == true`). Both real server call sites (`CoordinatorState::open` and `serve_coordinator_on_listener`) call `from_coordinator_config_with_auth_store`.

**Steps:**
1. Create `src/coordinator/auth.rs` implementing `AuthRole`, `TenantQuotas`, `AuthPrincipal`, `TokenRecord`, `CreateTokenParams`, `CreatedToken`, and `TokenStore` (SQLite + `RwLock` cache, `0o600` file mode, validation).
2. Export `pub mod auth;` in `src/coordinator/mod.rs`.
3. Update `src/transport.rs` with `ServerAuthMode`, `from_token_store`, `extract_principal`, and `from_coordinator_config_with_auth_store`.
4. Add thorough unit tests in `src/coordinator/auth.rs` and `src/transport.rs`.

**Tests:**
- `coordinator::auth::tests::token_store_create_authenticate_list_revoke_rotate_and_reload`: tests all 4 roles (`mr_live_`, `mr_wrk_`, `mr_pw_`, `mr_adm_`), SHA-256-only persistence (asserting raw `auth.db` bytes do NOT contain the plaintext token!), `0o600` permissions, expiry rejection, instant revocation, atomic rotation (old token fails, new token inherits role/tenant/pools/quotas), persistence across `TokenStore::open` reload, and validation errors (e.g., `Tenant` without `tenant_id`, `tenant_id == "public"`, `worker_id_prefix` on non-`Worker`, `quotas` on non-`Tenant`).
- `transport::tests::server_bearer_interceptor_multi_tenant_attaches_principal_and_rejects_revoked`: verifies `MultiTenant` interceptor attaches exact `AuthPrincipal` to `Request::extensions()`, rejects missing/invalid/expired/revoked tokens with `Unauthenticated`, and `Unauthenticated`/`LegacySingleToken` attach `AuthPrincipal::Legacy`.

**Done when:**
- `cargo test --lib coordinator::auth::tests` passes.
- `cargo test --lib transport::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes.

**Commit:** `m9a1: add SQLite TokenStore, AuthPrincipal, and multi-role ServerBearerAuthInterceptor`

---

## Phase 9a1.3 — Coordinator State, Role Guards, Anti-Hijack Registration, `IdentityService` & `AdminService`

*(Runs in parallel with Phase 9a1.4 after Phase 9a1.2.)*

**Goal:** Wire `TokenStore` into `CoordinatorState`, enforce the complete M9a-1 role matrix across all RPCs, implement server-bound worker pool/prefix validation and anti-hijack session ownership, suppress direct-fetch secrets/hints in multi-tenant mode, anonymize `GetClusterStatus` for `Tenant`/`Prewarmer`, and serve `IdentityService` and `AdminService`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**

1. **`src/coordinator/state.rs` updates:**
   - Add `pub auth_store: Option<Arc<TokenStore>>` to `CoordinatorState`:
     - Exact constructor:
       ```rust
       pub fn with_auth_store(
           cas: Arc<CasStore>,
           action_cache: Arc<ActionCache>,
           config: CoordinatorConfig,
           auth_store: Option<Arc<TokenStore>>,
       ) -> Arc<Self>
       ```
       (builds `crates_io_fetcher` from `config` identically to `Self::new` and passes it alongside `auth_store` to an internal helper so `crates_io_fetcher` is NEVER dropped in multi-tenant mode; keep existing `CoordinatorState::new` and `with_crates_io_fetcher` intact setting `auth_store: None`).
     - In `CoordinatorState::open(config: &Config)`:
       1. First check `anyhow::ensure!(!(config.coordinator.multi_tenant && config.coordinator.auth_token_file.is_some()), ...)` BEFORE opening `auth.db` (so misconfigured startups never create an orphan `auth.db` file).
       2. If `config.coordinator.multi_tenant`, open `let auth_store = Some(TokenStore::open(&config.coordinator_auth_db_path())?);`, else `None`.
       3. Validate transport via `CoordinatorServerTransport::from_coordinator_config_with_auth_store(&config.coordinator, auth_store.clone())?;`.
       4. Open `cas` and `action_cache`, and return `Ok(Self::with_auth_store(cas, action_cache, config.coordinator.clone(), auth_store))`.
     - Add `pub fn is_multi_tenant(&self) -> bool { self.config.multi_tenant || self.auth_store.is_some() }`.
   - Extend `WorkerSessionEntry` (including the unit-test `make_worker` helper at `src/coordinator/state.rs:4199`):
     - `owner_token_id: Option<String>`
     - `tenant_pool: String` (normalized via `normalize_tenant_pool`)
   - Add `pub fn register_worker_for_principal(&self, principal: &AuthPrincipal, session_id: u64, reg: WorkerRegister, tx: mpsc::Sender<Result<CoordinatorToWorker, Status>>, shutdown_tx: oneshot::Sender<()>) -> Result<Option<DirectFetchSecret>, Status>`:
     - Validate `reg.worker_id` non-empty.
     - Validate & normalize `pool = normalize_tenant_pool(&reg.tenant_pool)` via `validate_pool_name(pool)` (`Status::invalid_argument` on error).
     - Match `principal`:
       - `AuthPrincipal::Legacy` => `(None, pool.to_string())`
       - `AuthPrincipal::Worker { token_id, allowed_pools, worker_id_prefix }` =>
         - Check `allowed_pools.iter().any(|p| p == pool)` else `Err(Status::permission_denied(format!("worker token is not authorized for tenant_pool {pool:?}")))`.
         - If `let Some(prefix) = worker_id_prefix`, check `reg.worker_id.starts_with(prefix.as_str())` else `Err(Status::permission_denied("worker_id does not match token worker_id_prefix"))`.
         - `(Some(token_id.clone()), pool.to_string())`
       - Any other role => `Err(Status::permission_denied("only Worker principals may register workers"))`.
     - Inside `self.inner.lock()`, **BEFORE** mutating `inner.auto_install_history` (line 757) or `inner.workers.insert(...)`:
       - If an active entry `existing` exists and `self.is_multi_tenant()`:
         - If `existing.owner_token_id != owner_token_id || existing.tenant_pool != pool`:
           - Return `Err(Status::permission_denied("worker_id is already owned by another worker token or tenant_pool"))` (anti-hijack! Mutate ZERO state and do NOT disconnect existing worker!).
     - Direct-fetch suppression:
       - If `self.is_multi_tenant() && !self.config.allow_direct_fetch_in_multi_tenant`: force `(cas_advertise_url, direct_fetch_hmac_secret) = (None, None)` even if `reg.cas_advertise_url` was non-empty!
     - Keep `pub fn register_worker(...) -> Option<DirectFetchSecret>` delegating to `register_worker_for_principal(&AuthPrincipal::Legacy, ...).expect("legacy worker registration cannot fail")`.
   - In `mint_direct_blob_hints`:
     - Return `Vec::new()` immediately if `self.is_multi_tenant() && !self.config.allow_direct_fetch_in_multi_tenant`.
   - Add `pub fn cluster_status_for_principal(&self, principal: &AuthPrincipal, host_triple: Option<&str>) -> anyhow::Result<ClusterStatus>`:
     - `AuthPrincipal::Legacy | AuthPrincipal::Admin { .. }` => call existing `self.cluster_status(host_triple)`.
     - `AuthPrincipal::Worker { .. }` => `anyhow::bail!("worker principals are not permitted to query cluster status")`.
     - `AuthPrincipal::Tenant { allowed_pools, .. } | AuthPrincipal::Prewarmer { allowed_pools, .. }` =>
       - Compute `slot_cap: Option<u32> = principal.quotas().map(|q| q.max_concurrent_jobs.max(1))`.
       - Under `self.inner.lock()`, filter workers to `allowed_pools.iter().any(|p| p == &w.tenant_pool)`.
       - Group matching workers in a `BTreeMap` keyed by canonical capability tuple: `(canonical_toolchains, glibc_version.map(|g| (g.major, g.minor)), supports_tree_bundles, supports_native_linking)` where `canonical_toolchains` sorts each toolchain's `target_triples`/`llvm_targets` and sorts the toolchain list deterministically (collapsing identical fleet nodes into one synthetic summary per capability group).
       - For each group (sorted deterministically, assigned `worker_id = format!("pool-{idx}")`):
         - `raw_slots = sum(w.max_concurrent_jobs).max(1)`
         - `raw_cpu_cores = sum(w.cpu_cores).max(1)`
         - `max_concurrent_jobs = match slot_cap { Some(cap) => raw_slots.min(cap).max(1), None => raw_slots }`
         - `speed_score = max(w.last_speed_score)` across group
         - `active_jobs = 0`, `auto_install_toolchains = false`, `last_heartbeat_ms_ago = 0`, `rtt_ms = 0.0`.
       - Deterministic host-aware budget scaling (when `slot_cap = Some(cap)`):
         - Identify indices of groups matching `host_triple` (all groups if `host_triple.is_none()`, else groups having a toolchain with `tc.host_triple == ht`).
         - Let `matching_sum: u64 = sum(groups[i].max_concurrent_jobs as u64)` over those indices.
         - If `matching_sum > cap as u64`: save `pre_scaled` per matching group, then proportionally scale each matching group `i` to `scaled = ((groups[i].max_concurrent_jobs as u64 * cap as u64) / matching_sum).max(1) as u32` (strict floor of `1` per group — NEVER `0`, so `daemon.rs:1034` never hides a capability group!). If `matching_indices.len() <= cap as usize`, distribute any remaining `cap - sum(scaled)` slots `+1` at a time in deterministic group order **only to groups where `groups[i].max_concurrent_jobs < pre_scaled[i]`** until sum equals `cap` (or if `sum(scaled) > cap`, reduce groups with `> 1` down by `1` in reverse order until sum equals `cap`).
       - After slot capping, set each group's `cpu_cores = raw_cpu_cores.min(group.max_concurrent_jobs).max(1)` (never leaks raw fleet core count, always `>= 1` for `daemon.rs:1040`).
       - Set `cluster_cores` to the matching groups' `sum(raw_slots)` capped by `slot_cap` (when `Some(cap)`).
       - Return `ClusterStatus` with `total_active_jobs = 0`, `cas_blob_count = 0`, `cas_total_bytes = 0`, `action_cache_entries = 0`, `action_cache_hits = 0`, `action_cache_misses = 0`, `supports_crates_io_fetch = self.crates_io_fetcher.is_some()`.

2. **`src/coordinator/service.rs` — Role Enforcement Matrix & New Services:**
   - Extract principal at the top of EVERY RPC using `let principal = crate::transport::extract_principal(&request)?;` (or `&req`).
   - Helper `fn require_roles(principal: &AuthPrincipal, allowed: &[AuthRole], rpc: &str) -> Result<(), Status>` returning `Err(Status::permission_denied(format!("role '{}' is not permitted to call {rpc}", principal.role().as_str())))`.
   - Exact role enforcement table:
     - `CasServiceImpl`:
       - `find_missing_blobs`: `[Legacy, Tenant, Prewarmer]`
       - `upload_blob`: `[Legacy, Tenant, Prewarmer, Worker]`
       - `upload_blob_live`: `[Legacy, Worker]`
       - `download_blob`: `[Legacy, Tenant, Prewarmer, Worker]`
       - `batch_upload_blobs`: `[Legacy, Tenant, Prewarmer]`
       - `batch_download_blobs`: `[Legacy, Tenant, Prewarmer, Worker]`
       - `renew_session_lease`: `[Legacy, Tenant, Prewarmer]`
       - `release_session_lease`: `[Legacy, Tenant, Prewarmer]`
     - `ExecutionServiceImpl`:
       - `get_cluster_status`: `[Legacy, Tenant, Prewarmer, Admin]` (calls `self.state.cluster_status_for_principal(&principal, req.host_triple.as_deref())`)
       - `get_action_result`: `[Legacy, Tenant, Prewarmer]`
       - `prepare_action`: `[Legacy, Tenant, Prewarmer]`
       - `execute`: `[Legacy, Tenant, Prewarmer]`
       - `execute_shards`: `[Legacy, Tenant]`
       - `get_c_object_result`: `[Legacy, Tenant]`
       - `put_c_object_result`: `[Legacy, Tenant]`
     - `WorkerServiceImpl`:
       - `worker_session`: `[Legacy, Worker]` (passes `&principal` to `self.state.register_worker_for_principal(&principal, session_id, reg, tx.clone(), shutdown_tx)?`)
   - Implement `IdentityServiceImpl { state: Arc<CoordinatorState> }`:
     - `who_am_i`: allows `[Legacy, Tenant, Prewarmer, Worker, Admin]`. Returns `WhoAmIResponse` with `role`, `token_id`, `tenant_id`, `allowed_pools`, `quotas`, `multi_tenant: self.state.is_multi_tenant()`, `action_key_version: 2`, `supports_crates_io_fetch: self.state.crates_io_fetcher.is_some()`.
   - Implement `AdminServiceImpl { state: Arc<CoordinatorState> }`:
     - All 4 RPCs (`create_token`, `list_tokens`, `revoke_token`, `rotate_token`):
       - Require `[Admin]` (return `PermissionDenied` for `Tenant`/`Prewarmer`/`Worker`; for `Legacy`, return `Status::failed_precondition("AdminService requires coordinator.multi_tenant = true")`).
       - Obtain `store = self.state.auth_store.as_ref().ok_or_else(|| Status::failed_precondition("token store not initialized"))?`.
       - Parse `TokenRole` fields via `TokenRole::try_from(raw_i32)` (rejecting unknown enum discriminants with `Status::invalid_argument`).
       - Delegate to `store.create_token` / `list_tokens` / `revoke_token` / `rotate_token` inside `tokio::task::spawn_blocking`, mapping `TokenStoreError` via `.map_err(TokenStoreError::into_status)`!
   - In `serve_coordinator_on_listener`:
     - Build `transport` with `CoordinatorServerTransport::from_coordinator_config_with_auth_store(&state.config, state.auth_store.clone())?`.
     - Register `IdentityServiceServer` and `AdminServiceServer` (both wrapped with `transport.auth_interceptor.clone()`) alongside `cas_svc`, `exec_svc`, `worker_svc`.
   - In `run_coordinator`: log `multi_tenant = config.coordinator.multi_tenant` in the `"coordinator listening"` info log.
   - All existing `CasServiceImpl` / `ExecutionServiceImpl` / `WorkerServiceImpl` unit tests go through `serve_coordinator_on_listener` (wrapped with `ServerBearerAuthInterceptor`), so no direct mock callers need adjustment.

**Steps:**
1. Update `src/coordinator/state.rs` with `auth_store`, `WorkerSessionEntry` ownership + `tenant_pool`, `register_worker_for_principal` (with pool/prefix validation, anti-hijack check, direct-fetch suppression), `mint_direct_blob_hints` suppression, and `cluster_status_for_principal`.
2. Update `src/coordinator/service.rs` with role checks on every RPC, `IdentityServiceImpl`, `AdminServiceImpl`, and wiring in `serve_coordinator_on_listener`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

**Tests:**
- `coordinator::state::tests::register_worker_for_principal_enforces_pool_prefix_anti_hijack_and_suppresses_direct_fetch`: validates allowed/disallowed `tenant_pool`, `worker_id_prefix`, rejection when a different token or pool tries to hijack an active `worker_id`, same-token same-pool reconnect succeeds cleanly, and `direct_fetch_hmac_secret` + `mint_direct_blob_hints` are suppressed in multi-tenant mode.
- `coordinator::state::tests::cluster_status_for_principal_anonymizes_and_caps_tenant_view`: registers 3 workers across `"default"` and `"enterprise"` pools; asserts `Admin` sees all 3 real worker IDs and global CAS stats while `Tenant` (`allowed_pools = ["default"]`, `max_concurrent_jobs = 16`) sees only anonymized `"pool-0"` capped to 16 slots, `auto_install_toolchains == false`, `rtt_ms == 0.0`, `active_jobs == 0`, and zeroed CAS/AC stats.
- `coordinator::service::tests::multitenant_role_matrix_and_admin_token_lifecycle`: starts an in-process multi-tenant coordinator with `Admin`, `Tenant`, `Prewarmer`, and `Worker` tokens; verifies `WhoAmI`, live `CreateToken`/`ListTokens`/`RotateToken`/`RevokeToken`, and exact `PermissionDenied` vs allowed responses across all RPCs in the matrix.

**Done when:**
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9a1: enforce multi-tenant role matrix, worker anti-hijack, anonymized status, and Identity/Admin RPCs`

---

## Phase 9a1.4 — CLI Admin Token Management (`many-rusts token`), `many-rusts whoami` & Flags

*(Runs in parallel with Phase 9a1.3 after Phase 9a1.2.)*

**Goal:** Add CLI flags (`--multi-tenant`, `--auth-db`, `--tenant-pool`), `many-rusts token create|list|revoke|rotate` (supporting both local offline `auth.db` bootstrap and live remote `AdminService` RPCs), and `many-rusts whoami`.

**Edit:**
- `src/coordinator/admin_cli.rs` (new)
- `src/coordinator/mod.rs`
- `src/cli.rs`
- `src/main.rs`

**Contracts:**

1. **`src/cli.rs` updates:**
   - Add to `Command::Coordinator`:
     ```rust
     #[arg(long)]
     multi_tenant: bool,
     #[arg(long)]
     auth_db: Option<PathBuf>,
     ```
   - Add to `Command::Worker`:
     ```rust
     #[arg(long)]
     tenant_pool: Option<String>,
     ```
   - Add `Command::Whoami`:
     ```rust
     Whoami {
         #[arg(long)]
         coordinator: Option<String>,
         #[arg(long)]
         tls_ca_cert: Option<PathBuf>,
         #[arg(long)]
         auth_token_file: Option<PathBuf>,
     },
     ```
   - Add `Command::Token`:
     ```rust
     Token {
         #[command(subcommand)]
         action: TokenCommand,
     },
     ```
     with `#[derive(Debug, Clone, clap::Subcommand)] pub enum TokenCommand`:
     - `Create { #[arg(long)] role: String, #[arg(long)] tenant_id: Option<String>, #[arg(long = "pool")] pools: Vec<String>, #[arg(long)] worker_id_prefix: Option<String>, #[arg(long)] plan: Option<String>, #[arg(long)] fair_share_weight: Option<u32>, #[arg(long)] max_concurrent_jobs: Option<u32>, #[arg(long)] max_private_cas_bytes: Option<u64>, #[arg(long)] max_session_pin_bytes: Option<u64>, #[arg(long)] expires_in_days: Option<u64>, #[arg(long, default_value = "")] label: String, #[arg(long)] auth_db: Option<PathBuf>, #[arg(long)] coordinator: Option<String>, #[arg(long)] tls_ca_cert: Option<PathBuf>, #[arg(long)] auth_token_file: Option<PathBuf>, #[arg(long)] json: bool }`
       - `--plan starter` uses `TenantQuotas::starter()` (`weight=1`, `32` slots, `20 GiB`, `4 GiB`); `--plan pro` uses `TenantQuotas::pro()` (`weight=4`, `128` slots, `100 GiB`, `8 GiB`); explicit `--fair-share-weight` / `--max-concurrent-jobs` / `--max-private-cas-bytes` / `--max-session-pin-bytes` override individual fields!
     - `List { #[arg(long)] include_revoked: bool, #[arg(long)] tenant_id: Option<String>, #[arg(long)] role: Option<String>, #[arg(long)] auth_db: Option<PathBuf>, #[arg(long)] coordinator: Option<String>, #[arg(long)] tls_ca_cert: Option<PathBuf>, #[arg(long)] auth_token_file: Option<PathBuf>, #[arg(long)] json: bool }`
     - `Revoke { token_id: String, #[arg(long)] auth_db: Option<PathBuf>, #[arg(long)] coordinator: Option<String>, #[arg(long)] tls_ca_cert: Option<PathBuf>, #[arg(long)] auth_token_file: Option<PathBuf>, #[arg(long)] json: bool }`
     - `Rotate { token_id: String, #[arg(long)] expires_in_days: Option<u64>, #[arg(long)] auth_db: Option<PathBuf>, #[arg(long)] coordinator: Option<String>, #[arg(long)] tls_ca_cert: Option<PathBuf>, #[arg(long)] auth_token_file: Option<PathBuf>, #[arg(long)] json: bool }`
   - Add `"token"` and `"whoami"` to `KNOWN_SUBCOMMANDS` (so `parse_invocation` never treats them as a `rustc` wrapper!).
   - Update the existing exhaustive destructuring tests at `src/cli.rs:408-420` (`Command::Worker`) and `src/cli.rs:597-603` (`Command::Coordinator`) to include the new fields.

2. **`src/coordinator/admin_cli.rs`:**
   - Exact quota-resolution helper:
     ```rust
     pub fn resolve_plan_quotas(
         role: AuthRole,
         plan: Option<&str>,
         fair_share_weight: Option<u32>,
         max_concurrent_jobs: Option<u32>,
         max_private_cas_bytes: Option<u64>,
         max_session_pin_bytes: Option<u64>,
     ) -> anyhow::Result<Option<TenantQuotas>>
     ```
     - If `role != AuthRole::Tenant`: reject with an error if `plan.is_some()` or any of the 4 quota override flags is `Some(...)`; otherwise return `Ok(None)`.
     - If `role == AuthRole::Tenant`: start from `match plan.map(|s| s.to_ascii_lowercase()).as_deref() { None | Some("starter") => TenantQuotas::starter(), Some("pro") => TenantQuotas::pro(), Some(other) => anyhow::bail!("unknown plan {other:?}; expected starter or pro") }`, apply any `Some(...)` field overrides, call `quotas.validate()?`, and return `Ok(Some(quotas))`.
   - Expiry helper: validate `expires_in_days >= 1`, compute `now_unix_secs.checked_add(days.checked_mul(86_400)...)` checking `<= i64::MAX as u64`.
   - Export `pub async fn run_token_command(config: &Config, action: TokenCommand) -> anyhow::Result<()>` and `pub async fn run_whoami(config: &Config) -> anyhow::Result<()>`.
   - Mode selection & token override handling in `run_token_command`:
     - If BOTH `--coordinator` and `--auth-db` are passed: return an error (`"--coordinator and --auth-db are mutually exclusive"`).
     - If `--coordinator` is specified: clone `config`, apply `--coordinator`, `--tls-ca-cert`, and if `--auth-token-file` is passed set BOTH `cfg.client.auth_token_file = Some(tf)` AND `cfg.client.auth_token_env = None` (so `MANY_RUSTS_AUTH_TOKEN` in env never silently overrides explicit `--auth-token-file`!). Connect via `CoordinatorClientTransport::from_client_config(&cfg.client)` (`10s` for `https://`, `5s` for `http://`) and call `AdminServiceClient::{create_token, list_tokens, revoke_token, rotate_token}`.
     - Otherwise: open local `TokenStore::open(&auth_db_path)` (using `--auth-db` or `config.coordinator_auth_db_path()`) directly for zero-downtime offline bootstrapping!
   - Exact `--json` output schemas (`serde::Serialize`):
     - `TokenRecordJson` fields: `token_id`, `role`, `tenant_id`, `allowed_pools`, `worker_id_prefix`, `quotas` (`Option<TenantQuotasJson>` with `fair_share_weight`, `max_concurrent_jobs`, `max_private_cas_bytes`, `max_session_pin_bytes`), `created_at_unix_secs`, `expires_at_unix_secs`, `revoked_at_unix_secs`, `label`.
     - `token create --json` & `token rotate --json`: `{"record": <TokenRecordJson>, "plaintext_token": "<secret>"}`
     - `token list --json`: `{"tokens": [<TokenRecordJson>, ...]}`
     - `token revoke --json`: `{"token_id": "<id>", "revoked": <bool>}`
   - `run_whoami`: connects via `CoordinatorClientTransport::from_client_config(&config.client)` (`10s` for `https://`, `5s` for `http://`), calls `IdentityServiceClient::who_am_i(WhoAmIRequest {})`, and prints deterministic lines:
     ```
     Role: <role>
     Token ID: <token_id or "(none)">
     Tenant ID: <tenant_id or "(none)">
     Allowed pools: <comma-separated or "(none)">
     Max concurrent jobs: <n>        (printed when quotas is Some)
     Fair-share weight: <w>          (printed when quotas is Some)
     Multi-tenant: <true|false>
     ActionKey version: <v>
     ```

3. **`src/main.rs`:**
   - Wire `--multi-tenant`, `--auth-db` in `Command::Coordinator`; wire `--tenant-pool` in `Command::Worker` (trim and call `many_rusts::config::validate_pool_name(&config.worker.tenant_pool)?` when non-empty); wire `Command::Whoami` (setting `config.client.auth_token_env = None` when `--auth-token-file` is passed!) to `run_whoami`; dispatch `Command::Token` to `run_token_command`.

**Steps:**
1. Create `src/coordinator/admin_cli.rs` and export `pub mod admin_cli;` in `src/coordinator/mod.rs`.
2. Update `src/cli.rs` with the new flags, `TokenCommand`, `Command::Token`, `Command::Whoami`, `KNOWN_SUBCOMMANDS`, and CLI parsing tests.
3. Update `src/main.rs` to wire all new flags and subcommands.

**Tests:**
- `cli::tests::cli_parses_multitenant_coordinator_worker_token_and_whoami_commands`: tests parsing `coordinator --multi-tenant --auth-db ...`, `worker --tenant-pool org-a`, `token create --role tenant --tenant-id acme --plan pro --pool org-a --json`, `token list`, `token revoke`, `token rotate`, and `whoami`.
- `coordinator::admin_cli::tests::resolve_plan_quotas_applies_starter_pro_and_overrides`: verifies `--plan starter` (32 slots, weight 1, 20 GiB, 4 GiB), `--plan pro` (128 slots, weight 4, 100 GiB, 8 GiB), field overrides, and invalid plan rejection.

**Done when:**
- `cargo test --lib cli::tests` passes.
- `cargo test --lib coordinator::admin_cli::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9a1: add many-rusts token admin CLI, whoami command, and multi-tenant/pool CLI flags`

---

## Phase 9a1.5 — End-to-End Multi-Tenant Auth, Role Isolation & Live Token Lifecycle Tests

**Goal:** Add comprehensive E2E tests proving full multi-tenant `many-rusts cargo build` over HTTPS TLS with separate `Admin`, `Worker`, `Tenant`, and `Prewarmer` tokens, live revocation/rotation without restart, worker anti-hijack, anonymized `GetClusterStatus`, and direct-fetch suppression.

**Edit:**
- `tests/m9a1_multitenant_auth_e2e.rs` (new)

**Steps:**
1. Create `tests/m9a1_multitenant_auth_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (reusing `generate_ephemeral_test_pki` + `ClientTestEnv` patterns from `tests/m8e_tls_and_auth_e2e.rs` and `tests/m8g_auto_env_discovery_e2e.rs`). Extend `SANITIZED_ENV_VARS` to also clear `MANY_RUSTS_COORDINATOR_MULTI_TENANT`, `MANY_RUSTS_COORDINATOR_AUTH_DB`, `MANY_RUSTS_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT`, `MANY_RUSTS_WORKER_TENANT_POOL`, `MANY_RUSTS_WORKER_CAS_LISTEN`, `MANY_RUSTS_WORKER_CAS_ADVERTISE`, `MANY_RUSTS_CLIENT_DIRECT_FETCH`, and `MANY_RUSTS_CLIENT_AUTO_ENV_DISCOVERY`. Use `https://` TLS across all 4 tests, hold an `Admin`-authenticated `ExecutionServiceClient` for `wait_for_worker_sysroot_lld_ready(real_worker_id)` (since `Tenant` only sees `"pool-0"`), set `worker.allow_root = true` + `Some(PathBuf::from(MANY_RUSTS_BIN))`, and bind `cas_listen = Some("127.0.0.1:0")` to avoid fixed-port collisions.
2. Implement **4 E2E tests:**
   - **Test 1 — `m9a1_e2e_multitenant_https_build_with_separate_worker_and_tenant_tokens`**:
     - Bootstrap an `Admin` token via `many-rusts token create --role admin --auth-db <db> --json`, start Coordinator over `https://` with `multi_tenant = true`.
     - Create `Worker` (`--pool default`) and `Tenant` (`--tenant-id acme --plan pro --pool default`) tokens **live** via `many-rusts token create --coordinator https://...` (proving live creation without restart!).
     - Run `many-rusts whoami` with the `Tenant` token and assert output reports `tenant`, `acme`, `128` max concurrent jobs.
     - Start a real worker using ONLY the `Worker` token (with `cas_listen`/`cas_advertise` set on the worker) and run a real `many-rusts --bwob cargo build` using ONLY the `Tenant` token: assert exit 0, trace shows `outcome == "remote_miss"` (remote compile succeeded!), and verify `GetClusterStatus` with the `Tenant` token returns anonymized `"pool-0"` (never the real `worker_id`) with zeroed CAS/AC stats, while `Admin` sees the real `worker_id` and non-zero CAS/AC stats.
   - **Test 2 — `m9a1_e2e_live_token_rotation_and_revocation_without_restart`**:
     - Start multi-tenant Coordinator, create a `Tenant` token, verify `WhoAmI` succeeds.
     - Rotate via `AdminService::rotate_token`: verify old token immediately fails with `Unauthenticated` and new token immediately succeeds with the same `tenant_id` and `quotas`.
     - Revoke the rotated token via `AdminService::revoke_token`: verify it immediately fails with `Unauthenticated` without restarting Coordinator.
   - **Test 3 — `m9a1_e2e_role_isolation_blocks_cross_role_rpcs`**:
     - Verify `Tenant` token gets `PermissionDenied` on `WorkerService::worker_session`, `CasService::upload_blob_live`, and `AdminService::list_tokens`.
     - Verify `Prewarmer` token gets `PermissionDenied` on `ExecutionService::put_c_object_result`, `get_c_object_result`, `execute_shards`, `WorkerService::worker_session`, and `AdminService::list_tokens`.
     - Verify `Worker` token gets `PermissionDenied` on `ExecutionService::get_cluster_status`, `execute`, `CasService::find_missing_blobs`, and `AdminService::list_tokens`.
   - **Test 4 — `m9a1_e2e_worker_pool_prefix_anti_hijack_and_direct_fetch_suppressed`**:
     - Create Worker Token A (`allowed_pools = ["enterprise"]`, `worker_id_prefix = Some("ent-")`) and Worker Token B (`allowed_pools = ["default"]`, no prefix).
     - Assert Token A cannot register with `worker_id = "bad-1"` (prefix mismatch) or `tenant_pool = "default"` (pool mismatch).
     - Register Worker A (`worker_id = "ent-1"`, `tenant_pool = "enterprise"`, `cas_advertise_url = "http://127.0.0.1:19999"`): assert `WorkerRegistered.direct_fetch_hmac_secret` is **empty** (suppressed in multi-tenant mode!).
     - Attempt to register with Token B using `worker_id = "ent-1"` and `tenant_pool = "default"`: assert `PermissionDenied` AND Worker A's active session stays alive!

**Tests:**
- All 4 tests in `tests/m9a1_multitenant_auth_e2e.rs`.

**Done when:**
- `cargo test --test m9a1_multitenant_auth_e2e` passes (4/4) on `x86_64` and `aarch64`.
- `cargo test --lib` and regression suites (`m8e_tls_and_auth_e2e`, `m8g_auto_env_discovery_e2e`, `m7c3_direct_lan_fetch_e2e`) pass on `x86_64`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m9a1: add E2E tests for multi-tenant auth, role matrix, live token rotation, and anti-hijack`
