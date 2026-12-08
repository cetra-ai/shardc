# Plan: Milestone 7c-3 — Opt-In Direct LAN Worker-to-Client Fetch

## Summary

Milestone 7c-3 adds opt-in authenticated direct LAN worker-to-client artifact fetching (`--cas-listen` / `--cas-advertise`, default **off**) so clients on a trusted LAN or VPN download large outputs directly from the executing worker with zero coordinator store-and-forward latency while preserving transparent Coordinator CAS fallback. Workers opting into `--cas-listen` + `--cas-advertise` register their SSRF-validated advertise URL, receive a coordinator-generated per-session 32-byte HMAC secret on `WorkerRegistered`, persist large outputs to their local `CasStore` with a 60s grace TTL, and serve read-only `CasService::DownloadBlob` authenticated via constant-time RFC 2104 HMAC-SHA256 bearer tokens (`authorization: Bearer <expires>.<mac>`). The coordinator mints short-lived `DirectBlobHint`s (120s TTL) on a top-level non-cached field of `ExecuteEvent` (never polluting Action Cache), and the client daemon attempts direct fetch with a tight 200ms connect timeout + full incremental BLAKE3 verification, falling back cleanly to Coordinator CAS on any error without evicting its Coordinator CAS pool.

## Prerequisites

- Base commit: `main` at `8851d95` (includes M7a, M7b, Trace Profiler, M7c-1a/1b, M7c-2a/2b, and M7e-1a/1b).
- Remote build/test hosts: `big-server-vm` (`RUSTC_WRAPPER="" ~/.cargo/bin/cargo`) and `precision-5770-vm` (full `cargo test` + E2E + `clippy`). Never run `cargo` locally on `ragnarok`.
- **Zero new external crate dependencies** (uses existing `sha2 = "0.10.9"`, `uuid = "1.29.3"` v4 CSPRNG, `tonic::transport::Uri`, and `blake3 = "1.8.9"`).

## Read First

- [docs/DESIGN_COLD_BUILDS.md](DESIGN_COLD_BUILDS.md) — §3.3 (M7c-3), §4 (D4), §6 (Milestone 7c-3)
- [proto/many_rusts.proto](../proto/many_rusts.proto) — `ExecuteEvent`, `WorkerRegister`, `WorkerRegistered`, `CasService`
- [src/cas.rs](../src/cas.rs) — `CasStore::pin_with_size`, `CasStore::commit_temp_file_locked`, `spawn_stream_encode_file_chunks`
- [src/cli.rs](../src/cli.rs) & [src/main.rs](../src/main.rs) — `Command::Worker`
- [src/config.rs](../src/config.rs) — `WorkerConfig`, `ClientConfig`, `Config::load_with_env`
- [src/coordinator/state.rs](../src/coordinator/state.rs) & [src/coordinator/service.rs](../src/coordinator/service.rs) — `WorkerSessionEntry`, `register_worker`, `send_completed_event`, `WorkerServiceImpl::worker_session`, `run_execute_task`, `handle_w0_terminal_event`
- [src/worker/executor.rs](../src/worker/executor.rs) & [src/worker/runner.rs](../src/worker/runner.rs) — `OutputUploadEntry`, `GrpcOutputUploader`, `run_worker_with_shutdown_with_driver_exe`
- [src/client/daemon.rs](../src/client/daemon.rs) — `DaemonState`, `DaemonClient::connect_or_spawn`, `execute_remote_pipeline`, `download_outputs_for_pipeline`, `download_verified_blob_to_file`, `download_verified_blob`

## What It Is, and What It Is Not

**What works when done:**
- Opt-in worker `--cas-listen <bind_addr>` and `--cas-advertise <http(s)://host:port>` flags + TOML/env config (`MANY_RUSTS_WORKER_CAS_LISTEN`, `MANY_RUSTS_WORKER_CAS_ADVERTISE`), default **off** (outbound-only remains default).
- Strict SSRF URL validation (`http`/`https` + `host:port` only; rejects userinfo, non-root paths, queries, fragments) enforced independently at worker config/startup, coordinator registration, AND client hint consumption.
- Per-session 32-byte CSPRNG secret minted by coordinator on `WorkerRegistered` (rotated on every reconnect, cleared on disconnect), constant-time RFC 2104 HMAC-SHA256 bearer token auth scoped to `(digest, expires_at, worker_id)` with 120s TTL.
- Worker read-only gRPC `CasService` listener accepting ONLY `DownloadBlob` (all other `CasService` RPCs return `Status::permission_denied`), probing BOTH `is_executable = false` and `true` CAS keys, streaming chunks via `spawn_stream_encode_file_chunks`, and persisting outputs to worker local `CasStore` via O(1) `CasStore::put_verified_file` (60s grace TTL) before `UploadBlobLive`/`UploadBlob`.
- Non-cached top-level `ExecuteEvent.direct_blob_hints` (Action Cache stays 100% clean; AC hits emit zero hints).
- Client daemon fast-timeout direct fetch (`200ms` connect timeout, configurable via `direct_fetch` / `direct_fetch_connect_timeout_ms`, forwarded on daemon spawn) with full incremental BLAKE3 verification and transparent Coordinator CAS fallback on any error (never evicting Coordinator's `cas_pool`).

**What is out of scope:**
- TLS / mTLS transport encryption (trusted private LAN/VPN model per `DESIGN_COLD_BUILDS.md` §3.3).
- BwoB `ClientVirtualSysroot` bitcode sharding → **M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D4** | Opt-in HMAC-authenticated direct LAN gRPC fetch (`M7c-3`) with top-level non-cached `DirectBlobHint` on `ExecuteEvent` and 200ms client fallback to Coordinator CAS. |

## Versions

No new external crate dependencies are added in Milestone 7c-3.

## Phase Dependency Graph

```text
  Phase 7c3.1 (proto, src/direct_fetch.rs, src/lib.rs, src/cas.rs, src/cli.rs,
               src/config.rs, src/main.rs, struct literal updates across src/ & tests/)
         │
         ├───────────────────────────┬───────────────────────────┐
         ▼                           ▼                           ▼
  Phase 7c3.2                 Phase 7c3.3                 Phase 7c3.4
  (Coordinator:               (Worker:                    (Client Daemon:
   state.rs, service.rs)       executor.rs, runner.rs)     client/daemon.rs)
         │                           │                           │
         └───────────────────────────┴───────────────────────────┘
                                     │
                                     ▼
  Phase 7c3.5 (E2E Suite: tests/m7c3_direct_lan_fetch_e2e.rs)
```

- **Phases 7c3.2 (coordinator), 7c3.3 (worker), and 7c3.4 (client daemon)** have strictly disjoint **Edit** lists and run **3-WAY IN PARALLEL** after Phase 7c3.1!

---

## Phase 7c3.1 — Proto Additions, Shared `direct_fetch` URL/HMAC Module, `CasStore::put_verified_file` & CLI/Config

### Goal
Add `DirectBlobHint` / `ExecuteEvent.direct_blob_hints` / `WorkerRegister.cas_advertise_url` / `WorkerRegistered.direct_fetch_hmac_secret` to `proto/many_rusts.proto`, create `src/direct_fetch.rs` (SSRF URL validation + constant-time RFC 2104 HMAC-SHA256 token mint/verify), add `CasStore::put_verified_file` to `src/cas.rs`, wire `--cas-listen` / `--cas-advertise` & `ClientConfig` direct-fetch settings, and update all existing proto struct literals so the workspace compiles cleanly before parallel Phases 7c3.2–7c3.4.

### Edit
- `proto/many_rusts.proto`
- `src/direct_fetch.rs` (new)
- `src/lib.rs`
- `src/cas.rs`
- `src/cli.rs`
- `src/config.rs`
- `src/main.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`

### Contracts

In `proto/many_rusts.proto` (keeping `PROTOCOL_VERSION = 1`):
```protobuf
message DirectBlobHint {
  string digest = 1;
  string url = 2;
  string token = 3;
  uint64 expires_at_unix_secs = 4;
}
```
- On `ExecuteEvent`: add `repeated DirectBlobHint direct_blob_hints = 14;` (NEVER inside `ActionResult` or `OutputFile`).
- On `WorkerRegister`: add `string cas_advertise_url = 11;`
- On `WorkerRegistered`: add `bytes direct_fetch_hmac_secret = 3;`

In `src/direct_fetch.rs` (exported via `pub mod direct_fetch;` in `src/lib.rs`):
- Constants:
  - `pub const DIRECT_FETCH_SECRET_LEN: usize = 32;`
  - `pub const DIRECT_FETCH_TOKEN_TTL_SECS: u64 = 120;`
  - `pub const DIRECT_FETCH_MAX_CLOCK_SKEW_SECS: u64 = 300;`
  - `pub const DIRECT_FETCH_WORKER_CAS_GRACE_SECS: u64 = 60;`
  - `pub const DEFAULT_DIRECT_FETCH_CONNECT_TIMEOUT_MS: u64 = 200;`
- Functions:
  - `#[derive(Clone)] pub struct DirectFetchSecret([u8; DIRECT_FETCH_SECRET_LEN]);` with `pub fn new(bytes: [u8; 32]) -> Self`, `pub fn as_bytes(&self) -> &[u8; 32]`, and manual `std::fmt::Debug` printing `"DirectFetchSecret(<redacted>)"` (so `WorkerSessionEntry`/`CoordinatorState` debug formatting never leaks secrets!).
  - `pub fn generate_session_secret() -> DirectFetchSecret`: hashes two fresh `Uuid::new_v4().into_bytes()` through `sha2::Sha256` into a 32-byte secret.
  - `pub fn validate_direct_cas_url(raw: &str) -> anyhow::Result<String>`:
    - Rejects empty, whitespace, or control chars.
    - Parses via `raw.parse::<tonic::transport::Uri>()`.
    - Requires scheme `"http"` or `"https"`, `Some(authority)` with `!authority.as_str().contains('@')` (rejects userinfo), non-empty `host()` (without `'%'`), explicit `port_u16()` with **`port != 0`** (rejects missing or port-0), `uri.path()` is `""` or `"/"`, `uri.query().is_none()`, and `!raw.contains('#')` (rejects fragments).
    - Returns canonical `format!("{scheme}://{host}:{port}")` (wrapping IPv6 host in `[...]` if `host.contains(':') && !host.starts_with('[')`).
  - `pub fn validate_worker_direct_cas_config(cas_listen: &Option<String>, cas_advertise: &Option<String>) -> anyhow::Result<Option<(std::net::SocketAddr, String)>>`:
    - `(None, None)` → `Ok(None)`.
    - `(Some(_), None)` or `(None, Some(_))` → `Err(...)` (must set both `--cas-listen` and `--cas-advertise` together).
    - `(Some(listen), Some(advertise))` → parses `listen.parse::<std::net::SocketAddr>()`, calls `validate_direct_cas_url(advertise)?`, returns `Ok(Some((addr, canonical_url)))`.
  - `pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32]`: full RFC 2104 HMAC-SHA256 using `sha2::Sha256` (64-byte block size: if `key.len() > 64`, hash with `Sha256` first, then zero-pad to 64 bytes; `ipad = 0x36`, `opad = 0x5c`). Accepts `&[u8]` so both 32-byte session secrets (`&secret[..]`) and RFC 4231 test vectors (e.g., `b"Jefe"`) work cleanly!
  - `pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool`: XOR-accumulates all 32 bytes (`let mut diff = 0u8; for i in 0..32 { diff |= a[i] ^ b[i]; } std::hint::black_box(diff) == 0`).
  - `pub fn mint_direct_fetch_token(secret: &[u8; 32], worker_id: &str, digest: &str, expires_at_unix_secs: u64) -> String`:
    - Builds payload `format!("many-rusts-direct-fetch-v1\0{digest}\0{expires_at_unix_secs}\0{worker_id}")`, computes `mac = hmac_sha256(secret, payload.as_bytes())`, returns `format!("{expires_at_unix_secs}.{}", hex_encode_32(&mac))`.
  - `pub fn verify_direct_fetch_token(secret: &[u8; 32], worker_id: &str, digest: &str, token: &str, now_unix_secs: u64) -> bool`:
    - Splits `token` on `'.'` into `(exp_str, hex_mac)`; verifies `!exp_str.is_empty() && exp_str.bytes().all(|b| b.is_ascii_digit())` (rejecting `"+123"` / junk) and parses `expires_at: u64`; requires `expires_at >= now_unix_secs` and `expires_at <= now_unix_secs.saturating_add(DIRECT_FETCH_MAX_CLOCK_SKEW_SECS)`; decodes exact 64 lowercase hex chars to `[u8; 32]`; recomputes expected MAC and compares with `constant_time_eq_32`.
  - `pub fn current_unix_secs() -> u64`: `SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())`.

In `src/cas.rs`:
- Add `pub fn put_verified_file(&self, expected_digest: &str, is_executable: bool, src_path: &Path, grace: Duration) -> Result<u64, CasError>`:
  - Calls `Self::validate_digest(expected_digest)?;`, computes `key = self.normalize_key(&CasBlobKey::new(expected_digest.to_string(), is_executable))` and `final_path = Self::blob_path_in(&self.root, self.mode, &key)?`.
  - **Fast-path dedup (before touching `src_path`):** under `self.inner.lock()`, if `inner.entries.contains_key(&key) && final_path.is_file()`, refresh `grace_until = entry.grace_until.max(now + grace)` and `last_used_seq = seq`, returning `Ok(entry.size_bytes)` immediately!
  - Stats `src_path` via `fs::symlink_metadata(src_path)?` (so symlinks never satisfy `meta.is_file()`), verifies `meta.is_file()`, extracts `size_bytes = meta.len()`. (Note: hoist `std::os::unix::fs::MetadataExt` to top-level `src/cas.rs` imports and remove the duplicate `#[cfg(test)]` import at `src/cas.rs:1208` so `clippy --all-targets` stays warning-free!)
  - Creates unique `tmp_path = self.root.join("tmp").join(format!("put-{}.tmp", Uuid::new_v4()))` wrapped in existing **`TempFileGuard::new(tmp_path.clone())`**!
  - **CRITICAL separate-inode safety (`CasKeyMode::DigestAndExec`):** only call `fs::hard_link(src_path, &tmp_path)` when `meta.nlink() == 1` (`std::os::unix::fs::MetadataExt::nlink` on Unix); whenever `meta.nlink() > 1` (e.g., already hardlinked into CAS or `.upload-staging`) OR `hard_link` fails, fall back to `fs::copy(src_path, &tmp_path)`! This preserves O(1) zero-copy for fresh single-link outputs while guaranteeing `.r` (`0o444`) and `.x` (`0o555`) NEVER share an inode or mutate a sibling's mode bits!
  - Sets permissions via existing `self.file_mode_bits(key.is_executable)` (`0o644` for `DigestOnly`, `0o555`/`0o444` for `DigestAndExec`).
  - Creates shard parent directory (`if let Some(parent) = final_path.parent() { fs::create_dir_all(parent)?; }`) **BEFORE** acquiring `self.inner.lock()`!
  - Under `self.inner.lock()`: calls `self.commit_temp_file_locked(&mut inner, &tmp_path, &final_path, &key, size_bytes, grace)?`, calls `tmp_guard.disarm()`, and returns `Ok(size_bytes)`.

In `src/cli.rs`, `src/config.rs`, `src/main.rs`:
- `WorkerConfig`: add `pub cas_listen: Option<String>` (`None`, env `MANY_RUSTS_WORKER_CAS_LISTEN`, CLI `--cas-listen`) and `pub cas_advertise: Option<String>` (`None`, env `MANY_RUSTS_WORKER_CAS_ADVERTISE`, CLI `--cas-advertise`). In `Config::load_with_env`, validate individual syntax when present (so TOML/env + CLI split configuration works cleanly!), and in `src/main.rs` (avoiding `.filter(|s| !s.is_empty())` so `--cas-listen ""` errors!) call `validate_worker_direct_cas_config(&config.worker.cas_listen, &config.worker.cas_advertise)?` after CLI merge (and also enforce paired completeness inside `run_worker_with_shutdown_with_driver_exe`!). Update `cli_parses_worker_auto_install_and_worker_id` (`src/cli.rs:351–359`) for the new `Command::Worker` fields.
- `ClientConfig`: add `pub direct_fetch: bool` (initialized `true` in `ClientConfig::default()` — struct already has `#[serde(default)]`, do NOT use non-existent `default_true`!, env `MANY_RUSTS_CLIENT_DIRECT_FETCH`) and `pub direct_fetch_connect_timeout_ms: u64` (default `200`, bounds `10..=5000`, env `MANY_RUSTS_CLIENT_DIRECT_FETCH_TIMEOUT_MS`).
- Update all existing `ExecuteEvent { ... }`, `WorkerRegister { ... }`, and `WorkerRegistered { ... }` struct literals with empty defaults (`direct_blob_hints: Vec::new()`, `cas_advertise_url: String::new()`, `direct_fetch_hmac_secret: Vec::new()`).

### Steps
1. Update `proto/many_rusts.proto`.
2. Create `src/direct_fetch.rs` and export in `src/lib.rs`.
3. Add `CasStore::put_verified_file` in `src/cas.rs`.
4. Add CLI/Config fields and validation in `src/cli.rs`, `src/config.rs`, `src/main.rs`.
5. Update all existing proto struct literals across `src/` and `tests/`.

### Tests
- In `src/direct_fetch.rs`:
  - `direct_fetch_url_validation_rejects_ssrf_and_accepts_valid_http_https`: tests valid IPv4/IPv6/hostname `http`/`https` with port, and rejects userinfo (`http://u:p@h:80`), paths (`/cas`), queries (`?a=1`), fragments (`#x`), missing port, non-http schemes (`file://`, `ftp://`).
  - `direct_fetch_hmac_rfc2104_vector_and_token_verification`: verifies RFC 4231 Test Case 2 HMAC-SHA256 vector, valid token verification, expired token rejection, future skew rejection, wrong worker_id/digest rejection, and tampered MAC rejection.
- In `src/cas.rs`:
  - `cas_put_verified_file_hardlinks_sets_mode_and_dedups`: verifies `put_verified_file` stores both exec and non-exec keys with `pin_with_size` parity and deduplicates cleanly.
- In `src/config.rs` & `src/cli.rs`:
  - Verify `--cas-listen`/`--cas-advertise` CLI parsing, individual syntax validation in `Config::load_with_env` (paired completeness tested via `validate_worker_direct_cas_config` in `src/direct_fetch.rs`), and `MANY_RUSTS_CLIENT_DIRECT_FETCH` / `MANY_RUSTS_CLIENT_DIRECT_FETCH_TIMEOUT_MS` bounds.

### Done When
- `cargo test --lib direct_fetch::tests` passes.
- `cargo test --lib cas::tests` passes.
- `cargo test --lib config::tests` and `cargo test --lib cli::tests` pass.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-3): add direct fetch proto, SSRF/HMAC module, CasStore::put_verified_file, and config`

---

## Phase 7c3.2 — Coordinator Per-Session HMAC Negotiation & `DirectBlobHint` Minting

### Goal
Validate `WorkerRegister.cas_advertise_url` on worker registration, generate and return a rotated per-session 32-byte `direct_fetch_hmac_secret` in `WorkerRegistered`, and mint non-cached top-level `DirectBlobHint`s on `ExecuteEvent` for non-inlined materialized outputs from the exact worker session that ran the job.

### Edit
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Contracts

In `src/coordinator/state.rs`:
- Add `pub session_id: u64` to `AssignedJob` and `AssignedShard` (populating `session_id` in `try_assign_job_for_waiter`, `try_assign_sharded_job`, `try_assign_client_shards`, and `try_assign_bitcode_shard0` if M7e-1b is present — so `service.rs` verifies `worker.session_id == assigned.session_id` before minting hints and never signs hints with a reconnected session's rotated secret!).
- On `WorkerSessionEntry`: add `cas_advertise_url: Option<String>` and `direct_fetch_hmac_secret: Option<DirectFetchSecret>` (redacted in `Debug`!).
- Update `register_worker` signature (`-> Option<DirectFetchSecret>`): if `!reg.cas_advertise_url.is_empty()`, validate with `crate::direct_fetch::validate_direct_cas_url(&reg.cas_advertise_url)`: if `Ok(canonical_url)`, mint `secret = crate::direct_fetch::generate_session_secret()`, store both on `WorkerSessionEntry`, and return `Some(secret)`; if invalid, log `tracing::warn!` and disable direct fetch (`None`, `None`) without rejecting registration!
- Add `pub fn mint_direct_blob_hints(&self, worker_id: &str, session_id: u64, outputs: &[OutputFile], skip_digests: &HashSet<String>, omit_stub_eligible: bool) -> Vec<DirectBlobHint>`:
  - Under `self.inner.lock()`, look up `worker = inner.workers.get(worker_id)` with `worker.session_id == session_id` and both `cas_advertise_url` and `direct_fetch_hmac_secret` `Some`. Clone `(url, *secret.as_bytes())` and drop lock.
  - Compute `expires_at = current_unix_secs().saturating_add(DIRECT_FETCH_TOKEN_TTL_SECS)`.
  - Iterate `outputs`: check `if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) { continue; }` **BEFORE** inserting `output.digest` into the dedup `seen` set (matching `collect_inline_outputs_blocking`!), skip any digest in `skip_digests` (already inlined or pipelined), and emit `DirectBlobHint { digest, url, token: mint_direct_fetch_token(&secret, worker_id, &digest, expires_at), expires_at_unix_secs: expires_at }`.

In `src/coordinator/service.rs`:
- In `WorkerServiceImpl::worker_session`: capture `let direct_fetch_secret = self.state.register_worker(...);` and populate `WorkerRegistered { worker_id, heartbeat_interval_ms, direct_fetch_hmac_secret: direct_fetch_secret.map_or_else(Vec::new, |s| s.as_bytes().to_vec()) }`.
- Update `send_completed_event` to accept `direct_blob_hints: Vec<DirectBlobHint>` and attach it to top-level `ExecuteEvent.direct_blob_hints`. Update all 8 `send_completed_event` call sites (`:2241, :2319, :2645, :2732, :3061, :3166, :3689, :3722`):
  - Action Cache hits (`:3166`), non-zero exit codes (`:2241, :2645, :3722`), and `ShardCompileError` (`:3061`): pass `Vec::new()` (NEVER cached!).
  - Unsharded `JobEvent::Completed` (`:3689`, `exit_code == 0`): clone `pipelined_inlined_digests` before `spawn_blocking`, union with `out_inline_blobs` digests into `skip_digests`, and call `state.mint_direct_blob_hints(&worker_id, worker_session_id, &result.outputs, &skip_digests, req.omit_output_blobs)`.
  - Sharded `handle_w0_terminal_event` (`:2319`, `exit_code == 0`): extract `session_id: w0_session_id` in `run_sharded_attempt`, add `w0_session_id: u64` parameter to `handle_w0_terminal_event` (distinct from client lease `session_id: &str`!), pass it at both call sites, and call `state.mint_direct_blob_hints(w0_worker_id, w0_session_id, &result.outputs, &skip_digests, omit_output_blobs)`.
  - Bitcode sharded `run_bitcode_sharded_attempt` (`:2732`, `exit_code == 0`): compute `skip_digests` from `out_inline_blobs` digests and call `state.mint_direct_blob_hints(&shard0_worker_id, shard0_session_id, &result.outputs, &skip_digests, req.omit_output_blobs)`.

### Steps
1. Update `WorkerSessionEntry`, `AssignedJob`, `AssignedShard`, `register_worker`, and add `mint_direct_blob_hints` in `src/coordinator/state.rs`.
2. Wire `WorkerRegistered.direct_fetch_hmac_secret` and `send_completed_event` hints in `src/coordinator/service.rs`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

### Tests
- In `src/coordinator/state.rs`:
  - `register_worker_rotates_direct_fetch_secret_validates_url_and_mints_session_scoped_hints`: verifies valid advertise URL yields a 32-byte secret + valid HMAC hints; invalid SSRF URL disables direct fetch without failing registration; re-registration rotates the secret and invalidates stale `session_id` hint minting.
- In `src/coordinator/service.rs`:
  - `coordinator_execute_emits_direct_blob_hints_only_on_worker_exec_never_on_ac_hit`: verifies fresh execution emits verifiable `DirectBlobHint`s for non-inlined outputs while an Action Cache hit emits `direct_blob_hints.is_empty()`.

### Done When
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-3): negotiate per-session direct-fetch HMAC secret and emit DirectBlobHints`

---

## Phase 7c3.3 — Worker Read-Only Direct CAS gRPC Listener & Local CAS Output Persistence

### Goal
Add the opt-in read-only gRPC `CasService` listener on the worker (`--cas-listen`/`--cas-advertise`), enforce constant-time HMAC bearer authentication and dual-key (`DigestAndExec`) CAS probing, rotate/clear the session secret on connect/disconnect, and persist large job outputs to the worker's local `CasStore` with a 60s grace TTL before releasing the sandbox.

### Edit
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

In `src/worker/executor.rs`:
- Add `pub is_executable: bool` to `OutputUploadEntry` (setting `is_executable` at all construction sites in `executor.rs` and `runner.rs` — `false` for `.rmeta`/shard metadata/small bytes, real `is_executable` for emitted main outputs).

In `src/worker/runner.rs`:
- Define `DirectCasAuthState { worker_id: String, secret: Mutex<Option<DirectFetchSecret>> }` wrapped in `Arc<DirectCasAuthState>`, plus an RAII `SessionSecretGuard` whose `Drop` sets `auth.secret` to `None` (so every early `continue` / `return` path in the reconnect loop clears any stale secret automatically!).
- Define `struct DirectCasServiceImpl { cas: Arc<CasStore>, auth: Arc<DirectCasAuthState> }` implementing `CasService`:
  - `download_blob`:
    - Extracts `authorization` metadata header (`"Bearer <token>"`); returns `Status::unauthenticated("missing bearer token")` if absent/malformed.
    - Reads active `secret` from `auth.secret.lock()` (returning `Status::unauthenticated("direct fetch inactive")` if `None`), validates `CasStore::validate_digest(&digest)` (returning `Status::invalid_argument`), and verifies `verify_direct_fetch_token(secret.as_bytes(), &auth.worker_id, &digest, token, current_unix_secs())` (returning `Status::unauthenticated("invalid or expired token")` on failure).
    - Probes BOTH `CasBlobKey::new(digest.clone(), false)` and `CasBlobKey::new(digest.clone(), true)` via `cas.pin_with_size(&key, Duration::ZERO)` (remember worker `SandboxManager.cas` uses `CasKeyMode::DigestAndExec`!). Returns `Status::not_found(...)` if neither exists.
    - Spawns a bridge task (matching `src/coordinator/service.rs:1067–1102`) connecting `mpsc::channel::<Result<BlobChunk, CasError>>(8)` from `spawn_stream_encode_file_chunks(digest, blob_path, size_bytes, String::new(), Some(pin), enc_tx)` into `mpsc::channel::<Result<BlobChunk, Status>>(16)` returned as `ReceiverStream::new(out_rx)`, mapping `CasError` → `Status` (`NotFound` → `not_found`, `InvalidDigest` → `invalid_argument`, others → `internal`), and on downstream disconnect (`out_tx.send(...).await.is_err()`) dropping `enc_rx` and awaiting `enc_handle` so `PinGuard` is never leaked!
  - All other `CasService` RPCs (`find_missing_blobs`, `upload_blob`, `upload_blob_live`, `batch_upload_blobs`, `batch_download_blobs`, `renew_session_lease`, `release_session_lease`): return `Err(Status::permission_denied("worker CAS is read-only DownloadBlob"))`.
- In `run_worker_with_shutdown_with_driver_exe`:
  - If `validate_worker_direct_cas_config(&config.worker.cas_listen, &config.worker.cas_advertise)?` returns `Some((listen_addr, canonical_advertise_url))`:
    - Bind `let listener = tokio::net::TcpListener::bind(listen_addr).await?;` with `TcpIncoming::from(listener).with_nodelay(Some(true))` and spawn `tonic::transport::Server::builder().initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES).initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES).add_service(CasServiceServer::new(DirectCasServiceImpl { ... }).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)).serve_with_incoming_with_shutdown(incoming, async { let _ = listener_shutdown_rx.await; })` BEFORE the reconnect loop, wrapped in an RAII `DirectCasListenerGuard` (sending `listener_shutdown_tx` + aborting handle on `Drop` so ALL 17 early `return Ok(())` shutdown paths inside the reconnect loop cleanly stop the TCP listener!).
    - Pass `cas_advertise_url: canonical_advertise_url` in `WorkerRegister`.
    - On `WorkerRegistered`: if `registered.direct_fetch_hmac_secret.len() == 32`, install `DirectFetchSecret` into `auth.secret` guarded by `SessionSecretGuard`, AND explicitly `drop(_session_secret_guard)` immediately when the inner session loop exits (next to `*active_out_tx.lock() = None;`) so the secret is cleared before reconnect backoff sleep (while RAII drop still covers all early `continue`/`return` paths!).
- In `GrpcOutputUploader` & `run_assigned_job`:
  - Propagate `is_executable: bool` across `entry_map`, `live_files`, `staged`, `staged_to_upload_entries`, and all fallback paths in `src/worker/runner.rs` (and update all existing `OutputUploadEntry`, `GrpcOutputUploader`, and `run_assigned_job` unit test call sites!).
  - Add `local_cas_for_direct_fetch: Option<Arc<CasStore>>` on `GrpcOutputUploader`, threaded through `run_assigned_job` (populated with `Some(Arc::clone(&sandbox_mgr.cas))` ONLY when `--cas-listen` is active; `None` otherwise — zero overhead when disabled!).
  - **CRITICAL staging order:** when `let Some(local_cas) = &self.local_cas_for_direct_fetch`:
    - For `OutputUploadPayload::File { path, .. }`: persist via `spawn_blocking` `local_cas.put_verified_file(&digest, is_executable, &path, Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS))` **BEFORE** `BackgroundUploadSupervisor::stage_file` (since `stage_file` may `fs::rename` `src_path` away!), and in `upload_blob_entries` before opening the upload stream. (Best-effort: log warn and continue if local CAS persist fails, never failing the job!)
    - For `OutputUploadPayload::Bytes(data)` (e.g., `.d` files `> 256 KiB` or small outputs overflowing `MAX_INLINE_OUTPUT_TOTAL_BYTES`): persist best-effort via `spawn_blocking` `local_cas.put_bytes(Some(&digest), is_executable, &data, Duration::from_secs(DIRECT_FETCH_WORKER_CAS_GRACE_SECS))`.

### Steps
1. Add `is_executable: bool` to `OutputUploadEntry` in `src/worker/executor.rs`.
2. Implement `DirectCasServiceImpl`, listener startup/shutdown, `WorkerRegistered` secret rotation/clear, and `GrpcOutputUploader` local CAS persistence in `src/worker/runner.rs`.
3. Add unit tests in `src/worker/runner.rs`.

### Tests
- In `src/worker/runner.rs`:
  - `direct_cas_service_enforces_hmac_probes_exec_and_non_exec_and_rejects_writes`: starts `DirectCasServiceImpl` over loopback, persists both executable (`0o555`) and non-executable (`0o444`) blobs via `put_verified_file`, verifies valid HMAC token streams both blobs with BLAKE3 parity, missing/expired/wrong-digest tokens fail with `Code::Unauthenticated`, and `UploadBlob`/`FindMissingBlobs` fail with `Code::PermissionDenied`.

### Done When
- `cargo test --lib worker::executor::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-3): add opt-in worker read-only direct CAS gRPC listener and local output persistence`

---

## Phase 7c3.4 — Client Daemon Fast-Timeout Direct LAN Fetch & Transparent Fallback

### Goal
Forward `direct_fetch` and `direct_fetch_connect_timeout_ms` on daemon spawn, cache validated direct-fetch channels in `DaemonState`, attempt direct worker `DownloadBlob` (200ms connect timeout + bearer token + incremental BLAKE3 verification) when `ExecuteEvent.direct_blob_hints` is present, and fall back transparently to Coordinator CAS on any error without evicting Coordinator's `cas_pool`.

### Edit
- `src/client/daemon.rs`

### Contracts

In `src/client/daemon.rs`:
1. **Env forwarding in `DaemonClient::connect_or_spawn`:** forward `MANY_RUSTS_CLIENT_DIRECT_FETCH` and `MANY_RUSTS_CLIENT_DIRECT_FETCH_TIMEOUT_MS` (matching `MANY_RUSTS_CLIENT_CAS_POOL_SIZE`).
2. **`#[derive(Clone)] struct DirectCasPool` on `DaemonState` (required for `'static` `join_set.spawn`!):**
   - Define:
     ```rust
     #[derive(Clone)]
     struct DirectCasPool {
         enabled: bool,
         connect_timeout: Duration,
         channels: Arc<tokio::sync::Mutex<HashMap<String, CasServiceClient<Channel>>>>,
     }
     ```
   - Store `direct_cas_pool: DirectCasPool` on `DaemonState` (clamping `config.client.direct_fetch_connect_timeout_ms.clamp(10, 5000)` in `run_daemon_with_shutdown`, and updating all 4 test `DaemonState { ... }` literals in `src/client/daemon.rs` at `:7797, :7888, :8053, :8856` with `DirectCasPool::disabled()` or default).
   - Methods on `DirectCasPool`:
     - `get_or_connect(&self, canonical_url: &str) -> anyhow::Result<CasServiceClient<Channel>>`: checks `channels` cache first; on miss, configures `Endpoint::from_shared(canonical_url.to_string())?.connect_timeout(self.connect_timeout).tcp_nodelay(true).initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES).initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)`, connects with `tokio::time::timeout(self.connect_timeout, endpoint.connect())`, constructs `CasServiceClient::new(channel).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)`, and caches (evicting all on `>= 64` entries).
     - `evict(&self, canonical_url: &str)`: removes `canonical_url` from `channels` on any direct-fetch RPC error (and **NEVER** calls `state.evict_cas_pool(...)` so Coordinator's healthy CAS pool is preserved!).
3. **Bearer-authenticated download helpers & header timeout:**
   - Add optional `bearer_token: Option<&str>` and optional `header_timeout: Option<Duration>` parameters (or thin wrapper) on `download_verified_blob_to_file` and `download_verified_blob`:
     - When `bearer_token` is `Some(tok)`: parse `MetadataValue::try_from(format!("Bearer {tok}")).map_err(|e| OutputDownloadError::Other(anyhow::anyhow!("invalid direct-fetch bearer token: {e}")))?` (never `.unwrap()`!) and insert under `"authorization"`.
     - When `header_timeout` is `Some(t)` (e.g., `direct_pool.connect_timeout.max(Duration::from_secs(1))` for direct fetches): wrap `client.download_blob(req).await` in `tokio::time::timeout(t, ...)` so a stale cached channel to a crashed/suspended worker fails fast instead of hanging!
   - Build `direct_hints: HashMap<String, (String, String)>` (`digest -> (canonical_url, token)`) from `ev.direct_blob_hints` in `execute_remote_pipeline` (`ExecuteEvent::Completed`), validating each `hint.url` via `crate::direct_fetch::validate_direct_cas_url(&hint.url)` (SSRF defense-in-depth), requiring `!hint.token.is_empty()` and `hint.expires_at_unix_secs >= current_unix_secs()`.
   - Pass `Option<(&DirectCasPool, HashMap<String, (String, String)>)>` into `download_outputs_for_pipeline` → `download_action_outputs_staged` and `download_action_outputs` (cloning `DirectCasPool` and the per-digest `(canonical_url, token)` into each `join_set.spawn(async move { ... })`):
     - If a digest has a valid direct hint and `direct_pool.enabled`: attempt `direct_pool.get_or_connect(&canonical_url)` + `download_verified_blob[_to_file]` with `Some(&token)` + `Some(direct_pool.connect_timeout.max(Duration::from_secs(1)))` (verifying exact size + incremental BLAKE3 + automatic `UnlinkOnDrop` cleanup on error!).
     - On `Ok`: return verified output directly!
     - On `Err(err)`: `tracing::debug!(%digest, url = %canonical_url, error = ?err, "direct worker fetch failed; falling back to coordinator CAS")` (using `?err` since `OutputDownloadError` derives `Debug`!), call `direct_pool.evict(&canonical_url).await`, and immediately fall back to `cas_pool.next_client()` Coordinator CAS download!

### Steps
1. Forward `MANY_RUSTS_CLIENT_DIRECT_FETCH` / `MANY_RUSTS_CLIENT_DIRECT_FETCH_TIMEOUT_MS` in `DaemonClient::connect_or_spawn` and initialize `DaemonState::direct_cas_pool` in `run_daemon_with_shutdown`.
2. Add `DirectCasPool` (`get_or_connect` / `evict`) + optional bearer header & header timeout on `download_verified_blob[_to_file]`.
3. Wire `ev.direct_blob_hints` into `download_outputs_for_pipeline` with transparent fallback to Coordinator CAS.
4. Add unit tests in `src/client/daemon.rs`.

### Tests
- In `src/client/daemon.rs`:
  - `daemon_direct_fetch_uses_worker_hint_and_falls_back_on_error_without_evicting_coord_pool`: verifies (a) valid hint fetches directly from mock worker CAS with zero Coordinator `DownloadBlob` calls, (b) bad token / unreachable port falls back transparently to Coordinator CAS without evicting Coordinator's `cas_pool`, and (c) SSRF-invalid hint URL is ignored and fetched from Coordinator CAS.

### Done When
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-3): add client daemon fast-timeout direct LAN worker fetch with coordinator fallback`

---

## Phase 7c3.5 — Direct LAN Worker-to-Client Fetch E2E Suite

### Goal
Verify the complete M7c-3 opt-in direct LAN worker fetch pipeline end-to-end across coordinator, worker, and client daemon.

### Edit
- `tests/m7c3_direct_lan_fetch_e2e.rs` (new)

### Contracts & Tests

Create `tests/m7c3_direct_lan_fetch_e2e.rs` with 5 end-to-end tests:
1. **`m7c3_e2e_direct_lan_fetch_bypasses_coordinator_download_for_uncached_output`:**
   - Starts real coordinator, a counting `ProxyCasService` + `ProxyExecutionService` sitting **only** between the client daemon and coordinator (worker connects directly to coordinator so worker input pulls don't increment `DownloadBlob` counts!), real worker with `--cas-listen 127.0.0.1:<port>` + `--cas-advertise http://127.0.0.1:<port>`, and real client daemon (`direct_fetch = true`).
   - Executes an uncached (`no_cache = true`, `omit_output_blobs = false`, `--crate-type rlib`, omitting `--emit=metadata` so no pipelined `.rmeta` download hits Coordinator CAS) crate embedding `> 512 KiB` non-zero incompressible `pub static DATA: &[u8] = include_bytes!("blob.bin");`; asserts `ExecuteEvent.direct_blob_hints` is non-empty, client downloads the verified output directly from the worker with **zero** Coordinator `DownloadBlob` RPCs, and output BLAKE3 matches!
2. **`m7c3_e2e_tampered_or_expired_direct_hint_rejected_and_falls_back_to_coordinator`:**
   - Uses a status-recording proxy in front of the worker's direct CAS port (so worker `Code::Unauthenticated` responses are directly observed!) and tests all 3 rejection paths:
     - (a) Tampered MAC in `hint.token` (with future `expires_at_unix_secs`): client dials worker → worker rejects with `Code::Unauthenticated` → client falls back to Coordinator CAS with exact BLAKE3 parity.
     - (b) Expired `hint.expires_at_unix_secs` on `ExecuteEvent`: client skips worker locally (0 worker requests) → fetches cleanly from Coordinator CAS.
     - (c) Expired timestamp inside `hint.token` with future `hint.expires_at_unix_secs`: client dials worker → worker rejects with `Code::Unauthenticated` → client falls back to Coordinator CAS.
3. **`m7c3_e2e_unreachable_direct_worker_times_out_fast_and_preserves_coord_cas_pool`:**
   - Configures worker with `--cas-listen 127.0.0.1:<real_port>` and `--cas-advertise http://127.0.0.1:<closed_port>` (while `TcpCountingProxy` sits only between client daemon and coordinator, `direct_fetch_connect_timeout_ms = 150`); asserts fast fallback (`< 2s`), build succeeds via Coordinator CAS, and a subsequent download opens zero new Coordinator TCP connections.
4. **`m7c3_e2e_ssrf_invalid_advertise_url_rejected_across_layers`:**
   - Verifies worker config rejects `http://user:pass@127.0.0.1:9000` / `http://127.0.0.1:9000/path` / `http://127.0.0.1:0`, coordinator strips invalid `cas_advertise_url` on raw `WorkerRegister` (emitting zero `direct_blob_hints`), and client ignores an injected invalid hint URL.
5. **`m7c3_e2e_action_cache_hit_emits_zero_direct_blob_hints`:**
   - Uploads inputs and calls `ExecutionServiceClient::execute(req)` directly twice against the coordinator with direct-fetch worker enabled (bypassing daemon `GetActionResult` pre-check so Run 2 hits `run_execute_task`'s Action Cache branch and emits `ExecuteEvent::Completed`!): asserts Run 1 emits non-empty `DirectBlobHint`s (worker executed) and Run 2 (Action Cache hit) emits `direct_blob_hints.is_empty()` (proving SQLite Action Cache is never polluted with hints/tokens).

### Steps
1. Create `tests/m7c3_direct_lan_fetch_e2e.rs` implementing all 5 E2E tests.
2. Run `cargo test --test m7c3_direct_lan_fetch_e2e`, full `cargo test`, and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm`.

### Done When
- `cargo test --test m7c3_direct_lan_fetch_e2e` passes (5/5).
- Full `cargo test` passes across all unit and E2E suites.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7c-3): add end-to-end direct LAN worker fetch, HMAC auth, timeout, and SSRF tests`
