# Plan M8e — Native gRPC Rustls TLS & Bearer-Token Auth for Direct Cloud WAN

## Summary

Milestone M8e implements `docs/DESIGN_M8_WAN_AND_CACHING.md` §3.5: optional native Rustls TLS (`https://`) and constant-time SHA-256 bearer-token authentication on Coordinator gRPC services (`CasService`, `ExecutionService`, `WorkerService`), allowing laptop clients and remote workers to connect directly to cloud Coordinators over native HTTP/2+TLS without SSH TCP-over-TCP single-socket bufferbloat. All Coordinator gRPC endpoints go through a single shared transport module (`src/transport.rs`) that produces a compile-time-distinct `CoordinatorChannel` type, enforces fail-closed token-over-HTTP rejection, separates cluster bearer tokens strictly from M7c-3 direct LAN HMAC tokens, blocks `http://` `DirectBlobHint` downgrades when the Coordinator uses `https://`, keys daemon channel pools by `(coordinator_url, tls_config_fingerprint)`, and strips `MANY_RUSTS_AUTH_TOKEN` from `cargo` child processes so untrusted `build.rs` scripts and proc-macros cannot read the cluster secret.

## Prerequisites

- Base commit: post-M8f `main`.
- `openssl` CLI available on build/test hosts (`/usr/bin/openssl` verified on `precision-5770-vm`, `big-server-vm`, `macbook-m4-vm`) for generating ephemeral 2-cert CA+leaf SAN test PKIs in E2E tests without adding dev-dependencies.
- Remote build/test hosts only — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M8_WAN_AND_CACHING.md` §3.5, §4 (D8), §5, §6
- `Cargo.toml` lines 1–40 (`tonic`, `reqwest`, `sha2`) and `Cargo.lock` (`tonic`, `rustls`)
- `src/direct_fetch.rs` lines 48–105 (`validate_direct_cas_url`) and lines 164–171 (`constant_time_eq_32`)
- `src/config.rs` lines 24–255, 440–510
- `src/cli.rs` lines 25–105, 380–415 (`cli_parses_worker_auto_install_and_worker_id`)
- `src/main.rs` lines 70–165
- `src/coordinator/state.rs` lines 625–650 (`CoordinatorState::open`)
- `src/coordinator/service.rs` lines 4599–4666 (`run_coordinator`, `serve_coordinator_on_listener`)
- `src/worker/runner.rs` lines 85–125 (`WorkerCasPool`), lines 1743–2020 (`run_worker_with_shutdown_with_driver_exe`), lines 4560–4570, 5350–5365, 5498–5510, and test helpers/sites (`6014`, `6666`, `6899`, `7132`, `7396`, `7565`, `7832`, `8152–8178`, `8565`, `9106`, `9320`; note `8829` is `DirectCasServiceImpl` and stays bare `Channel`)
- `src/client/daemon.rs`:
  - `CasChannelPool`, `DirectCasPool` (lines 1183–1265; plus test caller `DirectCasPool::new` at line 18826)
  - `DaemonState` channel maps, connect/evict, session lease lookups (lines 1401–1935; note `1713`, `1759`, `1820`, `1890`, `1920`)
  - `run_daemon_with_shutdown` (lines 2520–2625)
  - `build_validated_direct_hints` (lines 5158–5172, 6252–6284)
  - `open_download_blob_stream`, `download_verified_blob`, `download_verified_blob_with_options`, `download_verified_blob_to_file`, `download_verified_blob_to_file_with_options` (lines 6400–6505, 6725–6768, 7060–7085)
  - `DaemonClient::connect_or_spawn` (lines 7640–7700)
  - `DaemonClient::hydrate_stubs_direct` (lines 8179–8210)
  - Unit tests touching `state.channels` / `state.cas_channels` directly (`14165`, `17323`, `17338`, `17342`, `17359`, `17360`) and `DaemonState` initializers (`9203`, `9301`, `9473`, `10319`)
- `src/client/wrap.rs` lines 1–25, 2660–2686 (`run_status`), 3210–3220, 3735–3745, 4495–4505, 5245–5265 (`try_remote_execute_direct`), 5668–5740, 6170–6185, 6735–6750
- `src/client/hydrate.rs` lines 865–885, 1190–1205
- `src/client/cargo_cmd.rs` lines 221–248, 354–368, 481–706
- `src/client/env.rs` lines 8–14 (`is_hard_denied_env`)
- `src/client/trace.rs` lines 55–90 (`TraceRecord`: `outcome` is `"remote_miss" | "remote_hit" | "sharded"`)

## What it is, and what it is not

**What works when done:**
- Coordinator starts with optional `--tls-cert <pem> --tls-key <pem>` and `--auth-token-file <path>` (or config/env equivalents), serving gRPC over Rustls TLS (`https://`) and validating `authorization: Bearer <token>` in constant time across `CasService`, `ExecutionService`, and `WorkerService`.
- Workers and Clients (`many-rusts cargo`, `wrap`, `status`, `daemon`, `hydrate`, `many-rusts-rustdoc`, `many-rusts-cc`) connect to `https://` Coordinators using WebPKI roots plus optional `--tls-ca-cert <pem>` (for private/ephemeral CAs on cloud VMs) and `--auth-token-file <path>` / `MANY_RUSTS_AUTH_TOKEN`.
- Plaintext `http://` without a token continues to work with zero configuration changes.
- Sending a configured bearer token over plaintext `http://` fails closed unless `allow_insecure_http_token = true` (`MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN=1`) is explicitly set.
- `many-rusts cargo` forwards TLS/auth configuration to the spawned daemon and removes `MANY_RUSTS_AUTH_TOKEN` from `cargo` and helper child processes; `src/client/env.rs` hard-denies `MANY_RUSTS_AUTH_TOKEN` so `forward_env` can never leak it to workers.
- `DirectCasPool` uses bare `Channel` (compile-time separated from `CoordinatorChannel`) and never sends Coordinator bearer tokens; `http://` `DirectBlobHint`s are rejected when the Coordinator URL is `https://`.
- Daemon channel caches (`channels`, `cas_channels`, `control_channels`) key entries by `(coordinator_url, tls_config_fingerprint)`.

**Out of scope:**
- Mutual TLS (mTLS) client certificate authentication/rotation.
- OIDC/JWT/SSO identity providers or per-user RBAC.
- TLS on Worker direct LAN CAS (`DirectCasServiceImpl`).
- QUIC/HTTP3 transport.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D8** | Native gRPC Rustls TLS (`tonic` `tls-ring` + `tls-webpki-roots`, zero new crypto providers) + constant-time SHA-256 bearer-token auth, `MANY_RUSTS_AUTH_TOKEN` stripped from `cargo` child env, strict separation from M7c-3 direct LAN HMAC tokens, fail-closed token-over-HTTP guard, no plaintext `DirectBlobHint` downgrade over `https://`, transport-aware daemon channel pool keys. |

## Versions

| Dependency | Version | Where | Why |
|---|---|---|---|
| `tonic` | `0.14.9` (already in `Cargo.toml` & `Cargo.lock`) | `Cargo.toml` (`features = ["tls-ring", "tls-webpki-roots"]`) | Enables Rustls TLS using existing `rustls 0.23.48`, `ring 0.17.14`, `tokio-rustls 0.26.6`, `webpki-roots 1.0.12` already in `Cargo.lock` (zero new crypto providers or root crates). |

## Phase dependency graph

```
Phase 8e.1 (Cargo.toml, Cargo.lock, src/lib.rs, src/transport.rs, src/config.rs, src/cli.rs, src/main.rs)
         │
         ├──────────────────────────────────────────┐
         ▼                                          ▼
Phase 8e.2 (src/coordinator/state.rs,      Phase 8e.3 (src/client/daemon.rs,
  src/coordinator/service.rs,                src/client/wrap.rs,
  src/worker/runner.rs)                      src/client/hydrate.rs,
         │                                   src/client/cargo_cmd.rs,
         │                                   src/client/env.rs)
         └──────────────────┬───────────────────────┘
                            ▼
                 Phase 8e.4 (tests/m8e_tls_and_auth_e2e.rs)
```

After **Phase 8e.1** merges, **Phase 8e.2** and **Phase 8e.3** have completely disjoint **Edit** lists and MAY run in parallel in separate worktrees!

---

## Phase 8e.1 — Shared Transport Module, Config & CLI Plumbing

**Goal:** Enable `tonic` Rustls features, implement the shared `src/transport.rs` TLS + constant-time bearer-token module, and add TLS/auth configuration fields, env vars, and CLI flags.

**Edit:**
- `Cargo.toml`
- `Cargo.lock`
- `src/lib.rs`
- `src/transport.rs` (new)
- `src/config.rs`
- `src/cli.rs`
- `src/main.rs`

**Contracts:**

1. **`Cargo.toml`:**
   ```toml
   tonic = { version = "0.14.9", features = ["tls-ring", "tls-webpki-roots"] }
   ```
   Verify `git diff Cargo.lock` only adds feature edges to existing crates (`tokio-rustls`, `webpki-roots`, etc.) and does **not** pull `aws-lc-rs`.

2. **`src/transport.rs` (public API & core bodies in full):**
   ```rust
   use std::fmt;
   use std::os::unix::fs::PermissionsExt;
   use std::path::Path;
   use std::time::Duration;

   use anyhow::Context;
   use sha2::{Digest, Sha256};
   use tonic::metadata::{Ascii, MetadataValue};
   use tonic::service::Interceptor;
   use tonic::service::interceptor::InterceptedService;
   use tonic::transport::{
       Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig, Uri,
   };
   use tonic::{Request, Status};

   use crate::config::{ClientConfig, CoordinatorConfig, WorkerConfig};
   use crate::direct_fetch::constant_time_eq_32;

   /// Redacted secret wrapper so `Config` / `Debug` formatting never leaks cluster tokens.
   #[derive(Clone, PartialEq, Eq)]
   pub struct AuthTokenSecret(String);

   impl AuthTokenSecret {
       pub fn new(token: String) -> anyhow::Result<Self> {
           let trimmed = token.trim();
           anyhow::ensure!(!trimmed.is_empty(), "auth token must not be empty");
           anyhow::ensure!(
               trimmed.is_ascii() && !trimmed.bytes().any(|b| b < 0x21 || b == 0x7f),
               "auth token must contain only printable non-whitespace ASCII characters"
           );
           Ok(Self(trimmed.to_string()))
       }

       pub fn as_str(&self) -> &str {
           &self.0
       }
   }

   impl fmt::Debug for AuthTokenSecret {
       fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
           f.write_str("AuthTokenSecret(<redacted>)")
       }
   }

   /// Compile-time-distinct Coordinator gRPC channel type carrying optional bearer auth.
   /// `DirectCasPool` uses bare `tonic::transport::Channel`, making accidental token leakage
   /// to direct LAN worker connections a compile-time error.
   pub type CoordinatorChannel = InterceptedService<Channel, BearerAuthInterceptor>;

   #[derive(Clone, Default)]
   pub struct BearerAuthInterceptor {
       header_value: Option<MetadataValue<Ascii>>,
   }

   impl BearerAuthInterceptor {
       pub fn none() -> Self {
           Self { header_value: None }
       }

       pub fn from_optional_token(token: Option<&AuthTokenSecret>) -> anyhow::Result<Self> {
           match token {
               None => Ok(Self::none()),
               Some(secret) => {
                   let raw = format!("Bearer {}", secret.as_str());
                   let mut val = MetadataValue::try_from(raw)
                       .context("auth token is not a valid ASCII HTTP/2 metadata value")?;
                   val.set_sensitive(true);
                   Ok(Self { header_value: Some(val) })
               }
           }
       }
   }

   impl Interceptor for BearerAuthInterceptor {
       fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
           if let Some(ref val) = self.header_value {
               req.metadata_mut().insert("authorization", val.clone());
           }
           Ok(req)
       }
   }

   pub fn wrap_unauthenticated_channel(channel: Channel) -> CoordinatorChannel {
       InterceptedService::new(channel, BearerAuthInterceptor::none())
   }

   #[derive(Clone, Default)]
   pub struct ServerBearerAuthInterceptor {
       expected_sha256: Option<[u8; 32]>,
   }

   impl ServerBearerAuthInterceptor {
       pub fn none() -> Self {
           Self { expected_sha256: None }
       }

       pub fn from_token(secret: &AuthTokenSecret) -> Self {
           let digest: [u8; 32] = Sha256::digest(secret.as_str().as_bytes()).into();
           Self { expected_sha256: Some(digest) }
       }

       pub fn is_enabled(&self) -> bool {
           self.expected_sha256.is_some()
       }
   }

   impl Interceptor for ServerBearerAuthInterceptor {
       fn call(&mut self, req: Request<()>) -> Result<Request<()>, Status> {
           let Some(expected) = self.expected_sha256 else {
               return Ok(req);
           };
           let mut headers = req.metadata().get_all("authorization").iter();
           let Some(raw_header) = headers.next() else {
               return Err(Status::unauthenticated("missing authorization header"));
           };
           if headers.next().is_some() {
               return Err(Status::unauthenticated("duplicate authorization headers"));
           }
           let header_str = raw_header
               .to_str()
               .map_err(|_| Status::unauthenticated("invalid authorization header encoding"))?;
           let Some(presented) = header_str.strip_prefix("Bearer ") else {
               return Err(Status::unauthenticated("invalid authorization scheme"));
           };
           if presented.is_empty() {
               return Err(Status::unauthenticated("empty bearer token"));
           }
           let actual: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
           if !constant_time_eq_32(&expected, &actual) {
               return Err(Status::unauthenticated("invalid bearer token"));
           }
           Ok(req)
       }
   }

   fn compute_transport_fingerprint(
       ca_cert_pem: Option<&[u8]>,
       auth_token: Option<&AuthTokenSecret>,
       allow_insecure_http_token: bool,
   ) -> String {
       let mut hasher = blake3::Hasher::new();
       hasher.update(b"many-rusts-transport-v1\0");
       match ca_cert_pem {
           Some(pem) => {
               hasher.update(&[1]);
               hasher.update(&(pem.len() as u64).to_le_bytes());
               hasher.update(pem);
           }
           None => {
               hasher.update(&[0]);
           }
       }
       match auth_token {
           Some(secret) => {
               hasher.update(&[1]);
               let token_hash: [u8; 32] = Sha256::digest(secret.as_str().as_bytes()).into();
               hasher.update(&token_hash);
           }
           None => {
               hasher.update(&[0]);
           }
       }
       hasher.update(&[u8::from(allow_insecure_http_token)]);
       hasher.finalize().to_hex().to_string()
   }

   #[derive(Clone)]
   pub struct CoordinatorClientTransport {
       ca_cert_pem: Option<Vec<u8>>,
       auth_token: Option<AuthTokenSecret>,
       allow_insecure_http_token: bool,
       fingerprint: String,
   }

   impl Default for CoordinatorClientTransport {
       fn default() -> Self {
           Self {
               ca_cert_pem: None,
               auth_token: None,
               allow_insecure_http_token: false,
               fingerprint: compute_transport_fingerprint(None, None, false),
           }
       }
   }

   impl fmt::Debug for CoordinatorClientTransport {
       fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
           f.debug_struct("CoordinatorClientTransport")
               .field("has_ca_cert", &self.ca_cert_pem.is_some())
               .field("has_auth_token", &self.auth_token.is_some())
               .field("allow_insecure_http_token", &self.allow_insecure_http_token)
               .field("fingerprint", &self.fingerprint)
               .finish()
       }
   }

   pub struct CoordinatorServerTransport {
       pub tls_config: Option<ServerTlsConfig>,
       pub auth_interceptor: ServerBearerAuthInterceptor,
   }
   ```
   Required methods and free functions in `src/transport.rs`:
   - `pub fn is_https_url(url: &str) -> bool`: parses `Uri`, returns `uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("https"))`.
   - `pub fn load_auth_token_file(path: &Path) -> anyhow::Result<AuthTokenSecret>`:
     - Checks file metadata; if Unix mode has `mode & 0o077 != 0`, logs `tracing::warn!(path = %path.display(), mode = format!("{:04o}", mode & 0o7777), "auth token file is readable by group/others; recommend chmod 0600")`.
     - Reads file as UTF-8 and returns `AuthTokenSecret::new(contents)`.
   - `CoordinatorClientTransport::new(ca_cert_path: Option<&Path>, auth_token_file: Option<&Path>, auth_token_env: Option<&AuthTokenSecret>, allow_insecure_http_token: bool) -> anyhow::Result<Self>`:
     - If `ca_cert_path` is `Some(path)`: read PEM bytes via `std::fs::read(path)`, fail fast if the file is empty or does not contain `"-----BEGIN CERTIFICATE-----"`, AND eagerly validate PEM parsability via `Endpoint::from_static("https://localhost").tls_config(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem.clone()))).context("invalid TLS CA certificate PEM")?;`.
     - Resolve effective `auth_token`: `auth_token_env.cloned()` if `Some`, else `load_auth_token_file(path)?` if `auth_token_file` is `Some`, else `None`.
     - Compute `fingerprint = compute_transport_fingerprint(ca_cert_pem.as_deref(), auth_token.as_ref(), allow_insecure_http_token)`.
   - `CoordinatorClientTransport::from_client_config(cfg: &ClientConfig) -> anyhow::Result<Self>`
   - `CoordinatorClientTransport::from_worker_config(cfg: &WorkerConfig) -> anyhow::Result<Self>`
   - `pub fn fingerprint(&self) -> &str`
   - `pub fn has_auth_token(&self) -> bool`
   - `pub fn ca_cert_pem(&self) -> Option<&[u8]>`
   - `pub fn build_endpoint(&self, coordinator_url: &str, connect_timeout: Duration, http2_windows: Option<(u32, u32)>) -> anyhow::Result<(Endpoint, BearerAuthInterceptor)>`:
     1. Parse `coordinator_url` as `Uri`; ensure scheme is `http` or `https` (case-insensitive) and host is present.
     2. **Fail-closed token-over-HTTP guard:** if `!is_https && self.auth_token.is_some() && !self.allow_insecure_http_token`, bail with message containing `"refusing to send bearer auth token over plaintext http://"`.
     3. Build `Endpoint::from_shared(coordinator_url.to_string())?.connect_timeout(connect_timeout).tcp_nodelay(true)`.
     4. If `let Some((stream_win, conn_win)) = http2_windows`, apply `.initial_stream_window_size(stream_win).initial_connection_window_size(conn_win)`.
     5. If `is_https`: build `let mut tls = ClientTlsConfig::new().with_webpki_roots().timeout(connect_timeout);` (setting `.timeout(connect_timeout)` explicitly because `Endpoint::connect_timeout` only bounds TCP connect and not the Rustls handshake!), if `let Some(ref pem) = self.ca_cert_pem { tls = tls.ca_certificate(Certificate::from_pem(pem.clone())); }`, apply `endpoint = endpoint.tls_config(tls)?`.
     6. Build `interceptor = BearerAuthInterceptor::from_optional_token(self.auth_token.as_ref())?`.
     7. Return `Ok((endpoint, interceptor))`.
   - `pub async fn connect_channel(&self, coordinator_url: &str, connect_timeout: Duration, http2_windows: Option<(u32, u32)>) -> anyhow::Result<CoordinatorChannel>`: calls `build_endpoint`, awaits `endpoint.connect().await.with_context(|| format!("failed to connect to coordinator at {coordinator_url}"))?`, wraps in `InterceptedService::new(channel, interceptor)`.
   - `CoordinatorServerTransport::from_coordinator_config(cfg: &CoordinatorConfig) -> anyhow::Result<Self>`:
     1. Ensure `cfg.tls_cert.is_some() == cfg.tls_key.is_some()` (otherwise bail: `"both coordinator.tls_cert and coordinator.tls_key must be set together"`).
     2. If both set: read cert PEM and key PEM, build `let tls_cfg = ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem)).timeout(Duration::from_secs(10));`, and **immediately validate the PEM pair** via `tonic::transport::Server::builder().tls_config(tls_cfg.clone()).context("invalid coordinator TLS certificate or private key PEM")?;` so malformed/mismatched PEMs fail fast before binding any port!
     3. If `let Some(ref token_path) = cfg.auth_token_file`: load via `load_auth_token_file(token_path)?`, construct `ServerBearerAuthInterceptor::from_token(&secret)`; else `ServerBearerAuthInterceptor::none()`.

3. **`src/config.rs` additions:**
   - `CoordinatorConfig`:
     ```rust
     pub tls_cert: Option<PathBuf>,
     pub tls_key: Option<PathBuf>,
     pub auth_token_file: Option<PathBuf>,
     ```
     (all default `None`).
   - `ClientConfig`:
     ```rust
     pub tls_ca_cert: Option<PathBuf>,
     pub auth_token_file: Option<PathBuf>,
     #[serde(skip)]
     pub auth_token_env: Option<crate::transport::AuthTokenSecret>,
     pub allow_insecure_http_token: bool,
     ```
     (defaults: `None`, `None`, `None`, `false`).
   - `WorkerConfig`:
     ```rust
     pub tls_ca_cert: Option<PathBuf>,
     pub auth_token_file: Option<PathBuf>,
     #[serde(skip)]
     pub auth_token_env: Option<crate::transport::AuthTokenSecret>,
     pub allow_insecure_http_token: bool,
     ```
     (defaults: `None`, `None`, `None`, `false`).
   - Environment variable bindings in `Config::load_with_env` (filter `.filter(|s| !s.is_empty())` on all 9 path env vars and `MANY_RUSTS_AUTH_TOKEN`, matching existing path env vars):
     - `MANY_RUSTS_COORDINATOR_TLS_CERT` → `config.coordinator.tls_cert`
     - `MANY_RUSTS_COORDINATOR_TLS_KEY` → `config.coordinator.tls_key`
     - `MANY_RUSTS_COORDINATOR_AUTH_TOKEN_FILE` → `config.coordinator.auth_token_file`
     - `MANY_RUSTS_TLS_CA_CERT` → both `config.client.tls_ca_cert` and `config.worker.tls_ca_cert`
     - `MANY_RUSTS_CLIENT_TLS_CA_CERT` → `config.client.tls_ca_cert` (overrides shared)
     - `MANY_RUSTS_WORKER_TLS_CA_CERT` → `config.worker.tls_ca_cert` (overrides shared)
     - `MANY_RUSTS_AUTH_TOKEN_FILE` → both `config.client.auth_token_file` and `config.worker.auth_token_file`
     - `MANY_RUSTS_CLIENT_AUTH_TOKEN_FILE` → `config.client.auth_token_file`
     - `MANY_RUSTS_WORKER_AUTH_TOKEN_FILE` → `config.worker.auth_token_file`
     - `MANY_RUSTS_AUTH_TOKEN` (when non-empty) → validated via `AuthTokenSecret::new`, stored in both `config.client.auth_token_env` and `config.worker.auth_token_env`
     - `MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN` → parsed bool via `parse_env_bool`, stored in both `config.client.allow_insecure_http_token` and `config.worker.allow_insecure_http_token`
   - Do **not** reject half-configured `tls_cert`/`tls_key` inside `Config::load_with_env` (so CLI `--tls-key` can complement env `MANY_RUSTS_COORDINATOR_TLS_CERT`); `CoordinatorServerTransport::from_coordinator_config` enforces the pair after CLI overrides are applied.

4. **`src/cli.rs` & `src/main.rs` additions:**
   - On `Cli` (`global = false`):
     - `#[arg(long, global = false)] pub tls_ca_cert: Option<PathBuf>,`
     - `#[arg(long, global = false)] pub auth_token_file: Option<PathBuf>,`
   - On `Command::Coordinator`:
     - `#[arg(long)] tls_cert: Option<PathBuf>,`
     - `#[arg(long)] tls_key: Option<PathBuf>,`
     - `#[arg(long)] auth_token_file: Option<PathBuf>,`
   - On `Command::Worker`:
     - `#[arg(long)] tls_ca_cert: Option<PathBuf>,`
     - `#[arg(long)] auth_token_file: Option<PathBuf>,`
   - On `Command::Status`:
     - `#[arg(long)] tls_ca_cert: Option<PathBuf>,`
     - `#[arg(long)] auth_token_file: Option<PathBuf>,`
   - In `src/cli.rs` unit test `cli_parses_worker_auto_install_and_worker_id` (lines 389–399): update the exhaustive `Command::Worker { ... }` pattern to bind `tls_ca_cert` and `auth_token_file` and assert both are `None`.
   - In `src/main.rs`:
     - Apply `cli.tls_ca_cert` (when `Some`) to `config.client.tls_ca_cert` and `config.worker.tls_ca_cert`.
     - Apply `cli.auth_token_file` (when `Some`) to `config.client.auth_token_file` (clearing `config.client.auth_token_env = None`), `config.worker.auth_token_file` (clearing `config.worker.auth_token_env = None`), and `config.coordinator.auth_token_file` (overridable by `Command::Coordinator`'s own `--auth-token-file`).
     - In `Command::Coordinator`: apply `tls_cert`, `tls_key`, and `auth_token_file` (when `Some`) to `config.coordinator`.
     - In `Command::Worker`: apply `tls_ca_cert` and `auth_token_file` (clearing `config.worker.auth_token_env = None` when `Some`) to `config.worker`.
     - In `Command::Status`: apply `tls_ca_cert` and `auth_token_file` (clearing `config.client.auth_token_env = None` when `Some`) to `config.client`.

**Steps:**
1. Update `Cargo.toml` with `tonic = { version = "0.14.9", features = ["tls-ring", "tls-webpki-roots"] }` and refresh `Cargo.lock` during build.
2. Add `pub mod transport;` to `src/lib.rs`.
3. Create `src/transport.rs` implementing all contracts above plus unit tests.
4. Update `src/config.rs` with the new fields, defaults, env bindings, and unit tests.
5. Update `src/cli.rs` (including the exhaustive `Command::Worker` test match at line 389) and `src/main.rs` with the new CLI flags, precedence wiring, and CLI parse unit tests.

**Tests:**
- `transport::tests::auth_token_secret_redacts_debug_and_rejects_empty_or_whitespace`
- `transport::tests::server_bearer_interceptor_accepts_exact_and_rejects_missing_duplicate_wrong_scheme_or_mismatch`
- `transport::tests::client_transport_default_matches_new_none_fingerprint_and_changes_with_ca_cert_or_token`
- `transport::tests::client_transport_refuses_token_over_http_unless_override_enabled`
- `transport::tests::client_transport_rejects_corrupt_ca_cert_file` (test non-PEM garbage and malformed-base64 PEM such as `-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n`, since `tonic`'s `Endpoint::tls_config` rejects invalid PEM/base64 while discarding DER parse counts)
- `transport::tests::server_transport_rejects_half_configured_tls_and_corrupt_pem`
- `config::tests::tls_and_auth_env_overrides_and_token_not_serialized` (assert `toml::to_string(&config)` never contains `auth_token_env` value, and empty path env strings are ignored)
- `cli::tests::cli_parses_tls_and_auth_flags_for_coordinator_worker_status_and_cargo`

**Done when:**
- `cargo test --lib transport::tests` passes.
- `cargo test --lib config::tests` passes.
- `cargo test --lib cli::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.
- Confirm `git diff Cargo.lock` does not pull `aws-lc-rs`.

**Commit:** `m8e: add shared Rustls TLS and bearer-token transport module, config, and CLI flags`

---

## Phase 8e.2 — Coordinator Server TLS & Auth + Worker Client TLS & Auth

**Goal:** Wire `CoordinatorServerTransport` (Rustls TLS + constant-time `ServerBearerAuthInterceptor` on all 3 gRPC services) into Coordinator startup, and wire `CoordinatorClientTransport` (`CoordinatorChannel`) into Worker Coordinator connections while keeping `DirectCasServiceImpl` strictly separate.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`

**Steps:**
1. **`src/coordinator/state.rs`:**
   - In `CoordinatorState::open(config: &Config)` (line 629): call `let _ = crate::transport::CoordinatorServerTransport::from_coordinator_config(&config.coordinator)?;` as an upfront fail-fast validation so half-configured TLS, missing files, invalid PEMs, or invalid token files fail immediately before binding any port.
2. **`src/coordinator/service.rs`:**
   - In `serve_coordinator_on_listener(listener, state)` (lines 4613–4665):
     1. Build `let transport = crate::transport::CoordinatorServerTransport::from_coordinator_config(&state.config)?;`.
     2. Keep `.max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)` on `cas_svc`, `exec_svc`, and `worker_svc` **BEFORE** wrapping each with `tonic::service::interceptor::InterceptedService::new(svc, transport.auth_interceptor.clone())`.
     3. Build `let mut builder = tonic::transport::Server::builder().initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES).initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES);`.
     4. If `let Some(tls_cfg) = transport.tls_config { builder = builder.tls_config(tls_cfg).context("failed to configure coordinator server TLS")?; }`.
     5. Add all three intercepted services and serve with `incoming`.
     6. In `run_coordinator`, log at `info!` whether TLS and bearer auth are enabled (`tls = config.coordinator.tls_cert.is_some()`, `bearer_auth = config.coordinator.auth_token_file.is_some()`, never logging token bytes).
3. **`src/worker/runner.rs`:**
   - Change line 10 `use tonic::transport::{Channel, Endpoint};` to `use tonic::transport::Channel;` and import `tonic::transport::Endpoint` inside `#[cfg(test)] mod tests` (avoiding unused-import `-D warnings` error after removing line 1906).
   - Update `WorkerCasPool` (lines 85–120) to hold `clients: Vec<CasServiceClient<CoordinatorChannel>>` (update `from_single`, `new`, `next_client`).
   - Update the 3 internal helper signatures in `src/worker/runner.rs` that take `CasServiceClient<Channel>` (lines 4562, 5355, 5501) to take `CasServiceClient<CoordinatorChannel>`.
   - At the **top** of `run_worker_with_shutdown_with_driver_exe` (right after `validate_worker_direct_cas_config` at line 1751, before toolchain discovery, `measure_cpu_speed_score`, `SandboxManager::new`, or binding direct CAS):
     1. Build `let transport = CoordinatorClientTransport::from_worker_config(&config.worker)?;`.
     2. Build `let (endpoint, auth_interceptor) = transport.build_endpoint(&config.worker.coordinator_url, Duration::from_secs(5), Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)))?;`.
     3. Remove the old `Endpoint::from_shared(...)` construction at line 1906 and reuse `(endpoint, auth_interceptor)`.
     4. Wrap `control_channel` in `InterceptedService::new(control_channel, auth_interceptor.clone())` when creating `WorkerServiceClient::new(...)`.
     5. Wrap `first_cas_channel` and each extra pooled CAS channel in `InterceptedService::new(ch, auth_interceptor.clone())` inside `wrap_cas_client`.
     6. Leave `DirectCasServiceImpl` (lines 1868–1888) completely untouched — it continues serving read-only direct LAN fetches authenticated exclusively by per-session HMAC tokens.
   - Update the unit tests & test helpers in `src/worker/runner.rs` that construct `CasServiceClient<Channel>` for `WorkerCasPool` or the updated helpers (`6014`, `6666`, `6899`, `7132`, `7396`, `7565`, `7832`, `spawn_mock_live_cas` at `8152–8178` which also covers `8200`, `8291`, `8348`, `8404`, `9106`, `9320`, plus `8565`) to wrap their test channel with `crate::transport::wrap_unauthenticated_channel(ch)`. Leave line `8829` (`DirectCasServiceImpl` direct-fetch test) on bare `Channel`.

**Tests:**
- Unit test in `src/coordinator/service.rs`: `coordinator_enforces_bearer_token_on_all_three_services` — start `serve_coordinator_on_listener` with `auth_token_file`, assert `GetClusterStatus` (`ExecutionService`), `FindMissingBlobs` (`CasService`), and `WorkerSession` (`WorkerService`) all return `Code::Unauthenticated` with no token or wrong token, and succeed with the matching `BearerAuthInterceptor`.
- Unit test in `src/worker/runner.rs`: `worker_refuses_auth_token_over_http_without_override` — call `run_worker_with_shutdown` with `http://127.0.0.1:1` + `auth_token_env = Some(...)` + `allow_insecure_http_token = false`, assert immediate `Err` mentioning plaintext `http://`.

**Done when:**
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8e: wire Rustls TLS and bearer-token auth into Coordinator server and Worker client`

---

## Phase 8e.3 — Client Transport Unification, Channel Cache Keys, Direct-Fetch Guard & Child Env Scrubbing

**Goal:** Route all 6 client Coordinator gRPC sites through `CoordinatorClientTransport` / `CoordinatorChannel`, key daemon channel caches by `(coordinator_url, transport_fingerprint)`, keep shared CAS download helpers generic over `CoordinatorChannel` and direct `Channel`, reject `http://` `DirectBlobHint`s over `https://`, forward TLS/auth config cleanly to spawned daemons, and scrub `MANY_RUSTS_AUTH_TOKEN` from `cargo` child processes and remote env forwarding.

**Edit:**
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/client/hydrate.rs`
- `src/client/cargo_cmd.rs`
- `src/client/env.rs`

**Steps:**
1. **`src/client/env.rs`:**
   - Add `"MANY_RUSTS_AUTH_TOKEN"` to `is_hard_denied_env` (lines 8–13) so `client.forward_env` can never forward the cluster secret to workers.
2. **`src/client/daemon.rs`:**
   - Add `transport: CoordinatorClientTransport` field to `DaemonState`:
     - In `run_daemon_with_shutdown`: construct `let transport = CoordinatorClientTransport::from_client_config(&config.client)?;` at the **very top** of `run_daemon_with_shutdown` (before line 2487 `create_dir_all`, stale-socket removal, and `EpochJobserver::new`) so invalid TLS/auth config fails fast with zero filesystem side effects.
     - In the 4 unit-test `DaemonState` initializers (lines ~9203, 9301, 9473, 10319): initialize `transport: CoordinatorClientTransport::default()`.
   - Add `fn channel_cache_key(&self, coordinator_url: &str) -> (String, String)` returning `(coordinator_url.to_string(), self.transport.fingerprint().to_string())`.
   - Update `CasChannelPool` (lines 1183–1204) to store `channels: Vec<CoordinatorChannel>` (`from_single_channel` takes `CoordinatorChannel`) and return `CasServiceClient<CoordinatorChannel>` from `next_client()`.
   - Update `DirectCasPool` (lines 1209–1255) to store optional `ca_cert_pem: Option<Arc<Vec<u8>>>` with signature `fn new(enabled: bool, connect_timeout_ms: u64, ca_cert_pem: Option<Arc<Vec<u8>>>) -> Self` (passing `transport.ca_cert_pem().map(|b| Arc::new(b.to_vec()))` in `run_daemon_with_shutdown`, and `None` in `DirectCasPool::disabled()` and the unit-test caller at line 18826), and in `DirectCasPool::get_or_connect` (line 1244): if `crate::transport::is_https_url(canonical_url)`, attach `.tls_config(ClientTlsConfig::new().with_webpki_roots().timeout(self.connect_timeout) [+ optional ca_certificate])?` while keeping `DirectCasPool` strictly on bare `CasServiceClient<Channel>` with **zero** Coordinator `BearerAuthInterceptor`! (So `https://` worker direct CAS endpoints actually connect with TLS + per-session HMAC tokens instead of hitting `HttpsUriWithoutTlsSupport`.)
   - Update `DaemonState` channel maps (`channels`, `cas_channels`, `control_channels` at lines 1405–1409) to key by `(String, String)` and store `CoordinatorChannel` / `Arc<CasChannelPool>` (leaving `DirectCasPool` strictly on bare `CasServiceClient<Channel>`!).
   - Update **every** lookup/insert/remove on `channels`, `cas_channels`, and `control_channels` to use `self.channel_cache_key(coordinator_url)`:
     - `get_or_connect_channel`, `get_or_connect_cas_pool`, `get_or_connect_control_channel` (using `self.transport.build_endpoint(...)` / `self.transport.connect_channel(...)`)
     - `evict_cas_pool`, `evict_control_channel`, `evict_channel` (including `self.cas_channels.lock().await.remove(&key)` at line 1713)
     - `ensure_session_lease` (lines 1759 and 1820)
     - `renew_due_session_leases` (line 1890)
     - `release_all_session_leases` (line 1920)
     - Unit-test direct map lookups at lines `14165`, `17323`, `17338`, `17342`, `17359`, `17360` (use `state.channel_cache_key(&coord_url)`).
   - Update Coordinator CAS helper signatures while preserving compile-time separation from `DirectCasPool`:
     - Update `ensure_session_lease` (line 1721), `download_verified_blob` (line 6473), and `download_verified_blob_to_file` (line 6728) to accept `&CasServiceClient<CoordinatorChannel>`.
     - Make the 3 shared low-level download helpers — `open_download_blob_stream<T>` (line 6431), `download_verified_blob_with_options<T>` (line 6490), and `download_verified_blob_to_file_with_options<T>` (line 6750) — generic over `T` (so they serve both Coordinator `&CasServiceClient<CoordinatorChannel>` and `DirectCasPool`'s `&CasServiceClient<Channel>` without collapsing the two channel types!):
       ```rust
       where
           T: tonic::client::GrpcService<tonic::body::Body> + Clone,
           T::Error: Into<tonic::codegen::StdError>,
           T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
           <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
       ```
     - Keep `DirectCasPool` and `fetch_with_direct_fallback`'s `direct_fn` strictly on `CasServiceClient<Channel>`.
   - **No plaintext downgrade of `DirectBlobHint`s:**
     - Update `build_validated_direct_hints(hints: &[DirectBlobHint], require_https: bool) -> DirectBlobHintMap` (line 6254): when `require_https` is `true`, skip any hint whose `canonical_url` does not satisfy `crate::transport::is_https_url(&canonical_url)` (logging `tracing::debug!` `"ignoring plaintext http:// direct blob hint for https:// coordinator"`).
     - At the single production call site (line 5161): pass `crate::transport::is_https_url(coordinator_url)`.
   - **`DaemonClient::connect_or_spawn` (lines 7641–7699):**
     - Pass `.arg("--config").arg("/dev/null")` **before** `.arg("daemon")` (so `Config::load` in the spawned daemon NEVER falls back to `$XDG_CONFIG_HOME/many-rusts/config.toml` / `~/.config/many-rusts/config.toml` and leaks a default profile's `auth_token_file` when the caller passed `--config ./other.toml` without auth!). Also clear `MANY_RUSTS_DATA_DIR` and `MANY_RUSTS_MAX_LOCAL_JOBS` when `None`.
     - Clear shared parent TLS/auth env vars unconditionally and forward exact `config.client` TLS/auth values so stale parent env vars can never leak into a spawned daemon:
       ```rust
       cmd.arg("--config")
           .arg("/dev/null")
           .arg("daemon")
           ...
       if let Some(ref dd) = data_dir {
           cmd.env("MANY_RUSTS_DATA_DIR", dd);
       } else {
           cmd.env_remove("MANY_RUSTS_DATA_DIR");
       }
       if let Some(mj) = max_local_jobs {
           cmd.env("MANY_RUSTS_MAX_LOCAL_JOBS", mj.to_string());
       } else {
           cmd.env_remove("MANY_RUSTS_MAX_LOCAL_JOBS");
       }
       cmd.env_remove("MANY_RUSTS_TLS_CA_CERT")
           .env_remove("MANY_RUSTS_AUTH_TOKEN_FILE");
       if let Some(ref ca) = tls_ca_cert {
           cmd.env("MANY_RUSTS_CLIENT_TLS_CA_CERT", ca);
       } else {
           cmd.env_remove("MANY_RUSTS_CLIENT_TLS_CA_CERT");
       }
       if let Some(ref tf) = auth_token_file {
           cmd.env("MANY_RUSTS_CLIENT_AUTH_TOKEN_FILE", tf);
       } else {
           cmd.env_remove("MANY_RUSTS_CLIENT_AUTH_TOKEN_FILE");
       }
       if let Some(ref tok) = auth_token_env {
           cmd.env("MANY_RUSTS_AUTH_TOKEN", tok.as_str());
       } else {
           cmd.env_remove("MANY_RUSTS_AUTH_TOKEN");
       }
       cmd.env(
           "MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN",
           allow_insecure_http_token.to_string(),
       );
       ```
   - **`DaemonClient::hydrate_stubs_direct` (lines 8179–8209):**
     - Keep `pub async fn hydrate_stubs_direct(coordinator_url: &str, targets: &[HydrateTarget]) -> anyhow::Result<HydrateOutcome>` delegating to `pub async fn hydrate_stubs_direct_with_transport(coordinator_url: &str, targets: &[HydrateTarget], transport: &CoordinatorClientTransport) -> anyhow::Result<HydrateOutcome>` with `&CoordinatorClientTransport::default()`.
     - Implement `hydrate_stubs_direct_with_transport` using `transport.connect_channel(coordinator_url, CHANNEL_CONNECT_TIMEOUT, Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES))).await?`.
   - Update unit tests in `src/client/daemon.rs` that pass bare `Channel` to Coordinator helpers (`ensure_session_lease`, `CasChannelPool::from_single_channel`, `download_verified_blob`, etc.) to wrap with `crate::transport::wrap_unauthenticated_channel(ch)`.
3. **`src/client/hydrate.rs`:**
   - At lines 873 and 877, construct `let transport = crate::transport::CoordinatorClientTransport::from_client_config(&config.client)?;` and call `DaemonClient::hydrate_stubs_direct_with_transport(&config.client.coordinator_url, targets, &transport).await?`.
   - At line ~1196 (local `rustdoc` spawn): add `.env_remove("MANY_RUSTS_AUTH_TOKEN")` as defense-in-depth.
4. **`src/client/wrap.rs`:**
   - Remove `use tonic::transport::{Channel, Endpoint};` (line 15) and import only `use tonic::transport::Endpoint;` inside `#[cfg(test)] mod tests` (`Channel` is unused in `wrap.rs` tests, avoiding unused-import `-D warnings` error).
   - In `run_status` (lines 2660–2685): build `transport = CoordinatorClientTransport::from_client_config(&config.client)?`, connect via `transport.connect_channel(&config.client.coordinator_url, Duration::from_secs(5), Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES))).await?`, and construct `ExecutionServiceClient::new(channel)`.
   - In `try_remote_execute_direct` (lines 5248–5261): build `transport = CoordinatorClientTransport::from_client_config(&config.client)?`, connect via `transport.connect_channel(&config.client.coordinator_url, Duration::from_secs(2), Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES))).await?`, and update the 3 internal helper signatures (`L5670, 5732, 6176`) + unit test (`L6740`) to use `CasServiceClient<CoordinatorChannel>`.
   - On local `rustc` spawns (`L3213, 3737, 4498`) and driver probe spawns (`L5126, 5140` `v_cmd`/`vv_cmd`): add `.env_remove("MANY_RUSTS_AUTH_TOKEN")` **after** `if !inherit_os_env { cmd.env_clear().envs(client_env); }` as defense-in-depth for raw `RUSTC_WRAPPER=many-rusts` users (so `.envs(client_env)` cannot re-add it).
5. **`src/client/cargo_cmd.rs`:**
   - Explicitly call `.env_remove("MANY_RUSTS_AUTH_TOKEN")` on:
     1. The main `cargo` `Command` (`run_cargo`, line 501).
     2. The `config.client.disable` early-return `cargo` `Command` (line 489).
     3. `resolve_cargo_bwob_target_dir` (`cargo metadata`, line 238).
     4. `probe_host_triple_via_rustc` (`rustc -vV`, line 358).
   - When constructing `client_env` at line 592 (which is passed to `dc.probe_driver(..., &client_env)` and forwarded to `$RUSTC` via `.env_clear().envs(client_env)`), filter `.filter(|(k, _)| k != "MANY_RUSTS_AUTH_TOKEN")` so `$RUSTC` probe never sees the token.
   - Whenever `let Some(ref ca) = config.client.tls_ca_cert` (non-empty), normalize relative paths against `cwd` (`lexical_normalize(&cwd.join(ca))`) and set `cmd.env("MANY_RUSTS_CLIENT_TLS_CA_CERT", resolved)` so non-daemon fallback paths (`hydrate`, `wrap`) inherit the public CA cert path cleanly. Never forward `auth_token_file` or `MANY_RUSTS_AUTH_TOKEN` via env to `cargo` children.

**Tests:**
- `client::env::tests::hard_denies_many_rusts_auth_token`: verify even when `"MANY_RUSTS_AUTH_TOKEN"` is listed in `forward_env`, `collect_normalized_env` never includes it.
- `client::daemon::tests::direct_hints_reject_http_when_coordinator_is_https`: verify `build_validated_direct_hints(&hints, true)` drops `http://10.0.0.2:9880` while keeping valid `https://10.0.0.2:9880`, and `build_validated_direct_hints(&hints, false)` keeps `http://10.0.0.2:9880`.
- `client::daemon::tests::channel_cache_key_includes_transport_fingerprint`: verify `DaemonState::channel_cache_key` varies when `CoordinatorClientTransport` fingerprint changes for the same `coordinator_url`.

**Done when:**
- `cargo test --lib client::env::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --lib client::hydrate::tests` passes.
- `cargo test --lib client::cargo_cmd::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8e: wire client TLS/auth transport, channel cache keys, direct-fetch guard, and env scrubbing`

---

## Phase 8e.4 — End-to-End Tests for Native gRPC TLS & Bearer-Token Auth

**Goal:** Add a comprehensive E2E test suite validating real `https://` Rustls TLS + bearer-token compilation, unauthenticated/wrong-token rejection, fail-closed token-over-HTTP enforcement, `MANY_RUSTS_AUTH_TOKEN` scrubbing from `build.rs`, and `http://` `DirectBlobHint` rejection over `https://`.

**Edit:**
- `tests/m8e_tls_and_auth_e2e.rs` (new)

**Steps:**
1. Create `tests/m8e_tls_and_auth_e2e.rs` gated with `#![cfg(unix)]`, explicitly marking **Test 1** and **Test 5** with `#[cfg(all(target_os = "linux", target_env = "gnu"))]` (since they exercise Linux-glibc `ClientVirtualSysroot` binary remote linking; Tests 2, 3, and 4 run on all Unix hosts, and any Test 1/5-only helpers must carry matching `#[cfg(all(target_os = "linux", target_env = "gnu"))]` gates for zero-warning macOS clippy). Use `ClientTestEnv` with isolated per-test `daemon_socket`, `Drop` daemon shutdown, `MANY_RUSTS_COLOCATED_WORKER=1`, and `SANITIZED_ENV_VARS` clearing `XDG_CONFIG_HOME`, `MANY_RUSTS_TRACE_FILE`, `MANY_RUSTS_CLIENT_CACHE_C_COMPILES`, and all 11 new M8e env vars (`MANY_RUSTS_COORDINATOR_TLS_CERT`, `MANY_RUSTS_COORDINATOR_TLS_KEY`, `MANY_RUSTS_COORDINATOR_AUTH_TOKEN_FILE`, `MANY_RUSTS_TLS_CA_CERT`, `MANY_RUSTS_CLIENT_TLS_CA_CERT`, `MANY_RUSTS_WORKER_TLS_CA_CERT`, `MANY_RUSTS_AUTH_TOKEN_FILE`, `MANY_RUSTS_CLIENT_AUTH_TOKEN_FILE`, `MANY_RUSTS_WORKER_AUTH_TOKEN_FILE`, `MANY_RUSTS_AUTH_TOKEN`, `MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN`). Always pass `--config <cfg>` to `many-rusts status` and explicit `CARGO_TARGET_DIR` in Tests 1 and 5 so binary paths (`<target_dir>/debug/<bin>`) are deterministic and ambient `~/.config/many-rusts/config.toml` never interferes.
2. Implement helper `generate_ephemeral_test_pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf)` returning `(ca_pem, server_pem, server_key)` using `openssl` (generating a real CA + leaf cert with `basicConstraints=CA:FALSE`, because `rustls-webpki 0.103.17` rejects `CA:TRUE` end-entity certs with `CaUsedAsEndEntity`!):
   1. CA cert:
      ```
      openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout <dir>/ca.key -out <dir>/ca.pem -days 1 \
        -subj /CN=many-rusts-test-ca \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
      ```
   2. Server CSR:
      ```
      openssl req -newkey rsa:2048 -nodes \
        -keyout <dir>/server.key -out <dir>/server.csr \
        -subj /CN=localhost
      ```
   3. Write `<dir>/server.ext`:
      ```
      basicConstraints=CA:FALSE
      keyUsage=digitalSignature
      extendedKeyUsage=serverAuth
      subjectAltName=DNS:localhost,IP:127.0.0.1
      ```
   4. Sign server leaf cert:
      ```
      openssl x509 -req -in <dir>/server.csr \
        -CA <dir>/ca.pem -CAkey <dir>/ca.key -CAcreateserial \
        -out <dir>/server.pem -days 1 -extfile <dir>/server.ext
      ```
   Pass `(server_pem, server_key)` to Coordinator and `ca_pem` as `tls_ca_cert` to Worker and Client.
3. Implement **5 E2E tests** (parsing `MANY_RUSTS_TRACE_FILE` lines into `many_rusts::client::trace::TraceRecord` and asserting `matches!(rec.outcome.as_str(), "remote_miss" | "remote_hit" | "sharded")` and `rec.fallback_reason.is_none()`):
   - **Test 1 (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`) — `m8e_e2e_https_and_bearer_token_full_build_and_status`**:
     - Generate ephemeral PKI + `0600` token file (`"m8e-secret-token-0123456789"`).
     - Start Coordinator with `tls_cert = server_pem`, `tls_key = server_key`, `auth_token_file` on `127.0.0.1:<port>` (`https://127.0.0.1:<port>`).
     - Start Worker with `https://127.0.0.1:<port>`, `tls_ca_cert = ca_pem`, `auth_token_file`, `worker.allow_root = true`, calling `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(MANY_RUSTS_BIN)))` (required for `ClientVirtualSysroot` binary caching!) and awaiting worker readiness.
     - Run `many-rusts --config <cfg> status` → assert exit 0 and worker appears online.
     - Run `many-rusts --config <cfg> --bwob cargo build` with explicit `CARGO_TARGET_DIR=target1` on a 2-crate workspace (`lib` + `bin`) with `MANY_RUSTS_TRACE_FILE` → assert exit 0, both crates have `outcome == "remote_miss"`, and running `target1/debug/<bin>` prints expected output.
     - Run a 2nd build into a fresh `CARGO_TARGET_DIR=target2` → assert Warm AC hits (`outcome == "remote_hit"`) for both `lib` and `bin` over `https://`.
   - **Test 2 — `m8e_e2e_rejects_missing_or_wrong_bearer_token`**:
     - Against the same TLS + bearer-token Coordinator:
       1. Client with NO token (`many-rusts --config <no-auth-cfg> status` with `tls_ca_cert` and no auth token, plus direct `GetClusterStatus`/`FindMissingBlobs` RPCs) → rejected with `Code::Unauthenticated`.
       2. Client with wrong token file (`many-rusts --config <wrong-auth-cfg> status`) → rejected with `Code::Unauthenticated`.
       3. Worker with wrong token → fails to register (0 workers online in `CoordinatorState` after brief wait).
   - **Test 3 — `m8e_e2e_fail_closed_token_over_http_without_override`**:
     - Start a plaintext `http://127.0.0.1:<port>` Coordinator with `auth_token_file`.
     - Run `many-rusts --config <http-cfg> status` with `MANY_RUSTS_AUTH_TOKEN=<secret>` (without override) → assert non-zero exit and stderr mentions `"refusing to send bearer auth token over plaintext http://"`.
     - Run `many-rusts --config <http-cfg> status` with `MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN=1` → assert exit 0.
     - Also verify `connect_or_spawn` isolation (non-vacuous!): start an unauthenticated `http://` Coordinator, write a decoy `auth_token_file` in `$XDG_CONFIG_HOME/many-rusts/config.toml`, run `many-rusts --config <no-auth-http-cfg> cargo check` with `XDG_CONFIG_HOME` set so the daemon spawns on `sock`, and then assert `DaemonClient::for_socket(&sock).get_cluster_status(&unauth_http_url, None, Duration::from_secs(5)).await` returns `Ok(Some(_))` (proving the spawned daemon ignored `$XDG_CONFIG_HOME/many-rusts/config.toml` and connected cleanly over `http://` without tripping the token-over-HTTP guard!).
   - **Test 4 — `m8e_e2e_auth_token_stripped_from_build_rs_child_env`**:
     - Against the `https://` + bearer-token Coordinator + Worker, run `many-rusts --config <cfg> --bwob cargo build` passing `MANY_RUSTS_AUTH_TOKEN=<secret>` via environment (with NO `auth_token_file` in `config.toml`!) and `MANY_RUSTS_TRACE_FILE=<trace>` on a **`lib` crate** (so Test 4 runs on all Unix hosts) whose `build.rs` asserts `std::env::var_os("MANY_RUSTS_AUTH_TOKEN").is_none()` (panicking if present!).
     - Assert `cargo build` exits 0 **AND** the non-build-script trace records (`!rec.is_build_script`) show remote execution (`outcome == "remote_miss"`, `fallback_reason.is_none()`) — proving both that the daemon authenticated with the Coordinator using `MANY_RUSTS_AUTH_TOKEN` AND that `cargo`/`build.rs` never saw it.
   - **Test 5 (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`) — `m8e_e2e_https_coordinator_rejects_http_direct_blob_hint`**:
     - Bind a canary `TcpListener::bind("127.0.0.1:0")` in the test with an accept loop incrementing `canary_hits: Arc<AtomicUsize>`.
     - Start an `https://` + bearer-token Coordinator and a Worker (`run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(MANY_RUSTS_BIN)))`, `worker.allow_root = true`) with `cas_listen = Some("127.0.0.1:0".into())` and `cas_advertise = Some(format!("http://{canary_addr}"))`.
     - Run `many-rusts --config <cfg> --bwob cargo build` (cold, with explicit `CARGO_TARGET_DIR=target1` and `MANY_RUSTS_TRACE_FILE`) on a binary crate (whose linked ELF exceeds `MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB` so the Coordinator emits a non-inlined `DirectBlobHint` pointing at `http://{canary_addr}`).
     - Assert `cargo build` exits 0, `std::fs::metadata(&built_bin)?.len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64` (guaranteeing non-vacuous direct-hint emission), the binary crate trace shows remote execution (`outcome == "remote_miss"`, `fallback_reason.is_none()`), running the built binary succeeds, and `canary_hits.load(Ordering::SeqCst) == 0` (proving the client rejected the plaintext `http://` `DirectBlobHint` and downloaded via Coordinator `https://` CAS instead).

**Tests:**
- All 5 tests in `tests/m8e_tls_and_auth_e2e.rs`.

**Done when:**
- `cargo test --test m8e_tls_and_auth_e2e` passes (5/5) on `x86_64` and `aarch64`.
- Full regression suite: `cargo test --lib` + all E2E test suites pass on `x86_64`, and `m8e_tls_and_auth_e2e` + `m8f_upload_priority_and_bin_exe_e2e` pass on `aarch64`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8e: add E2E tests for Rustls TLS, bearer-token auth, env scrubbing, and direct-fetch downgrade guard`
