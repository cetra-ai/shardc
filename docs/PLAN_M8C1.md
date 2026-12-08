# Milestone 8c-1 Plan: `many-rusts-cc` Preprocessed C/C++ Action Cache for `build.rs` (`cc-rs`)

## Summary

Milestone 8c-1 adds transparent, content-addressed C/C++ compilation caching for `build.rs` (`cc-rs`) via single-token `argv[0]` shims (`many-rusts-cc` and `many-rusts-cxx`) injected safely for host builds by `many-rusts cargo`. Eligible single-translation-unit `-c` invocations preprocess locally with `-E -Wdate-time` (stripping `-w`/`-Wno-date-time` during `-E` so `__DATE__`/`__TIME__`/`__TIMESTAMP__` are reliably detected, preserving `#line` markers, and generating local depfiles), normalize workspace/`OUT_DIR`/`CARGO_HOME` paths, and look up / populate a server-enforced, isolated SQLite `c_action_cache` table backed by Coordinator CAS — cutting Warm AC C compilation in `libsqlite3-sys` and `zstd-sys` from ~26–29s to `<1s` without touching Rust `action_cache` entries or clobbering user `CC`/`CXX` or cross-compilers.

**Prerequisites:**
- `main` at `d4c2751` (after M8b, M8d, and M8a merged and approved [DESIGN_M8_WAN_AND_CACHING.md](DESIGN_M8_WAN_AND_CACHING.md)).
- Remote build/test host (`precision-5770-vm` or `big-server-vm` — **never** run `cargo`/`rustc` locally on `ragnarok`).

**Read first:**
- `docs/DESIGN_M8_WAN_AND_CACHING.md` (§3.3, §4 D2/D3/D4, §5 Q2, §6 Milestone 2)
- `proto/many_rusts.proto` (`OutputFile`, `InlineBlob`, `ExecutionService`)
- `src/action_cache.rs` (`ActionCache::open`, `ActionCacheInner`, `get`, `put`, LRU eviction)
- `src/config.rs` (`ClientConfig`, `CoordinatorConfig`, `Config::load_with_env`)
- `src/cas.rs` (`encode_inline_blob`, `decode_inline_blob`, `hash_file_streaming`, `CasStore::pin_with_size`)
- `src/coordinator/service.rs` (`is_safe_filename`, `ExecutionServiceImpl`, `collect_inline_outputs_blocking`)
- `src/client/daemon.rs` (`DaemonRequest`, `DaemonResponse`, `handle_connection`, `StagedFilesGuard`, `UdsClaimGuard`, `wait_for_uds_eof`, `maybe_sweep_staging_dir`, `STAGING_FILE_PREFIX`, `download_verified_blob_to_file`, `session_lease_unsupported`, `DaemonClient`)
- `src/cli.rs` (`Invocation`, `parse_invocation`) and `src/main.rs` (`run`, `is_wrapper`)
- `src/client/cargo_cmd.rs` (`ensure_rustdoc_wrapper_symlink`, `exit_code_from_status`, `is_non_project_cargo_invocation`, `run_cargo`)
- `src/client/hydrate.rs` (`is_executable_file`, `resolve_real_rustdoc_with_env`)

---

## What It Is, and What It Is Not

**What works when done:**
- `many-rusts cargo` creates atomic single-token `many-rusts-cc` and `many-rusts-cxx` symlinks in `config.client_bin_dir()` and injects `HOST_CC`/`CC_<host_triple_underscores>` (and `HOST_CXX`/`CXX_<host_triple_underscores>`) **only** when `client.cache_c_compiles = true`, `!client.disable`, `!effective_no_cache`, `!config.client.coordinator_url.trim().is_empty()`, `!is_non_project_cargo_invocation(cargo_args)`, and none of the user's `CC`/`HOST_CC`/`TARGET_CC`/`CC_<host-triple>`/`CC_<host_triple_underscores>` (symmetrically for `CXX`) is already set.
- `many-rusts-cc` / `many-rusts-cxx` intercepts eligible single-file `-c -o <obj>` C/C++ compiles (`.c`, `.cc`, `.cpp`, `.cxx`, `.C`), runs local `-E -Wdate-time` preprocessing (stripping `-w`/`-Wno-date-time` during `-E` and bypassing cache on `__DATE__`/`__TIME__`/`__TIMESTAMP__`), normalizes `# <line> "<path>"` / `#line <line> "<path>"` directives, generates local `-MD`/`-MMD -MF <depfile>` depfiles (`-MT <obj>`), hashes compiler identity + normalized compile flags + post-`-E` env vars + preprocessed source, and hits/writes the Coordinator's isolated `c_action_cache` via the local daemon (with inline fast path `<= 256 KiB` and streaming CAS for large `.o` files up to `64 MiB`).
- Ineligible invocations (`.S`/`.s` assembly, `--version`/`-v` probes, `-o /dev/null`, linking, `@response` files, `-save-temps`, driver overrides `-B`/`-specs=`/`--sysroot=`/`-isysroot`, stdin `-`, PCH / `-x` non-C/C++, coverage/profile/split-dwarf/modules, multi-file compiles) pass through directly to the real host compiler with zero caching interference and never acquire Rust jobserver permits.
- Coordinator stores C object cache entries in a completely separate SQLite table (`c_action_cache`), enforces `max_cached_c_object_bytes` (default `64 MiB`), `MAX_C_OBJECT_STDIO_BYTES` (`64 KiB`), single non-executable `.o` output verified via `cas.pin_with_size`, and `allow_client_c_cache_writes` (default `true`).
- Legacy coordinators returning `UNIMPLEMENTED` degrade cleanly to local C compilation with exit code `0`.

**Out of scope (deferred):**
- Remote execution of cold C/C++ compiles on workers (`CCompileJob` `.i/.ii → .o`) → **M8c-2** (evaluate after M8c-1).
- Assembly (`.S`/`.s`) caching or MSVC `cl.exe` support → **Non-Goal**.
- WAN `PrepareAction`, async sysroot pre-upload, WAN zstd hint → **M8a**.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D2** (`DESIGN_M8_WAN_AND_CACHING.md`) | Single-token `argv[0]` shims (`many-rusts-cc`/`many-rusts-cxx`) injected via host-scoped `HOST_CC`/`CC_<host_triple_underscores>` only when no user `CC`/`HOST_CC`/`TARGET_CC`/`CC_<host-triple>`/`CC_<host_triple_underscores>` is set (symmetrically for `CXX`). |
| **D3** (`DESIGN_M8_WAN_AND_CACHING.md`) | M8c-1 uses local `-E -Wdate-time` (stripping `-w`/`-Wno-date-time` during `-E`, preserving `#line` markers, never `-P`), excludes `.S`/`.s` assembly, generates `-MD`/`-MMD -MF` depfiles locally with `-MT <obj>`, and hashes compiler identity + normalized flags + post-`-E` env + preprocessed BLAKE3. |
| **D4** (`DESIGN_M8_WAN_AND_CACHING.md`) | Server-enforced isolated `c_action_cache` SQLite table accessed exclusively via `GetCObjectResult` / `PutCObjectResult` on `ExecutionService`, with `max_cached_c_object_bytes = 64 MiB`, `64 KiB` stdio cap, `cas.pin_with_size` verification, and `allow_client_c_cache_writes` toggle. |

---

## Versions

No new dependencies are added in Milestone 8c-1.

---

## Phase Dependency Graph

```
Phase 8c1.1 (proto + config + isolated c_action_cache + Coordinator RPCs + mock/proxy updates)
    │
    ▼
Phase 8c1.2 (client daemon UDS GetCObject / PutCObject + streaming staging)
    │
    ▼
Phase 8c1.3 (src/client/cc_wrap.rs + cli.rs + main.rs + cargo_cmd.rs shim injection)
    │
    ▼
Phase 8c1.4 (tests/m8c1_cc_action_cache_e2e.rs + full verification)
```

---

## Phase 8c1.1 — Proto, Config, Isolated `c_action_cache`, and Coordinator C-Object RPCs

**Goal:** Add `GetCObjectResult` and `PutCObjectResult` to `ExecutionService`, add M8c-1 config knobs and shared constants, add the isolated `c_action_cache` SQLite table in `src/action_cache.rs`, implement validated server handlers in `src/coordinator/service.rs`, and update all 32 existing mock/proxy `impl ExecutionService` sites.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/action_cache.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs` *(20 mock `ExecutionService` impls only)*
- `src/client/wrap.rs` *(mock `LegacyCoordExec` only)*
- `tests/m6b1_bwob_e2e.rs`
- `tests/m6b2_bwob_durability_e2e.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m7a_out_dir_hygiene_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- `tests/m8a_wan_latency_and_prewarm_e2e.rs`
- `tests/m8b_binary_action_cache_e2e.rs`

### Contracts

**`proto/many_rusts.proto`:**
```protobuf
message CObjectResult {
  int32 exit_code = 1;
  bytes stdout = 2;
  bytes stderr = 3;
  OutputFile object_file = 4;
}

message GetCObjectResultRequest {
  string cache_key = 1;
  string session_id = 2;
}

message GetCObjectResultResponse {
  bool hit = 1;
  optional CObjectResult result = 2;
  optional InlineBlob inline_object = 3;
}

message PutCObjectResultRequest {
  string cache_key = 1;
  CObjectResult result = 2;
  optional InlineBlob inline_object = 3;
  string session_id = 4;
}

message PutCObjectResultResponse {
  bool stored = 1;
}
```
Add to `service ExecutionService`:
```protobuf
  rpc GetCObjectResult(GetCObjectResultRequest) returns (GetCObjectResultResponse);
  rpc PutCObjectResult(PutCObjectResultRequest) returns (PutCObjectResultResponse);
```

**`src/config.rs`:**
- Exported constants (shared across `service.rs`, `daemon.rs`, and `cc_wrap.rs`):
  ```rust
  pub const DEFAULT_MAX_CACHED_C_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
  pub const MAX_C_OBJECT_STDIO_BYTES: usize = 64 * 1024;
  ```
- `ClientConfig`:
  - `pub cache_c_compiles: bool` (default `true`, env `MANY_RUSTS_CLIENT_CACHE_C_COMPILES` via `parse_env_bool`).
- `CoordinatorConfig`:
  - `pub max_cached_c_object_bytes: u64` (default `DEFAULT_MAX_CACHED_C_OBJECT_BYTES`, env `MANY_RUSTS_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES` via `parse_env_int`; `0` valid = disabled).
  - `pub allow_client_c_cache_writes: bool` (default `true`, env `MANY_RUSTS_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES` via `parse_env_bool`).

**`src/action_cache.rs`:**
- Schema added inside `ActionCache::open`:
  ```sql
  CREATE TABLE IF NOT EXISTS c_action_cache (
      cache_key TEXT PRIMARY KEY,
      result_proto BLOB NOT NULL,
      metadata_bytes INTEGER NOT NULL,
      last_accessed_ns INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_c_action_cache_lru ON c_action_cache(last_accessed_ns);
  ```
- Initialize `last_ts_ns` from:
  ```sql
  SELECT MAX(ts) FROM (
      SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM action_cache
      UNION ALL
      SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM c_action_cache
  )
  ```
- New methods on `ActionCache`:
  - `pub fn get_c_object(&self, cache_key: &str) -> anyhow::Result<Option<CObjectResult>>`
  - `pub fn put_c_object(&self, cache_key: &str, result: &CObjectResult) -> anyhow::Result<()>` (same LRU eviction loop on `c_action_cache` using `self.max_entries` / `self.max_bytes`)
  - `pub fn delete_c_object(&self, cache_key: &str) -> anyhow::Result<()>`
  - `pub fn c_entry_count(&self) -> anyhow::Result<u64>`

**`src/coordinator/service.rs`:**
- Reuse `crate::config::MAX_C_OBJECT_STDIO_BYTES` and existing `is_safe_filename(&obj.rel_path)`.
- **`get_c_object_result`** (note: does **not** call `record_cache_hit()` / `record_cache_miss()`, keeping Rust AC metrics isolated):
  1. Validate `cache_key` with `CasStore::validate_digest(&req.cache_key)` → `Status::invalid_argument` on error.
  2. If `self.state.config.max_cached_c_object_bytes == 0`: return `hit: false, result: None, inline_object: None`.
  3. Lookup `self.state.action_cache.get_c_object(&req.cache_key)`. If `None`: return `hit: false`.
  4. Validate row integrity:
     - Extract `obj = result.object_file.as_ref()`.
     - If `result.exit_code != 0 || result.stdout.len() > MAX_C_OBJECT_STDIO_BYTES || result.stderr.len() > MAX_C_OBJECT_STDIO_BYTES`, or `obj` is missing, `obj.is_executable`, `!is_safe_filename(&obj.rel_path)`, or `CasStore::validate_digest(&obj.digest).is_err()`: delete stale/corrupt row via `action_cache.delete_c_object(&req.cache_key)` and return `hit: false`.
     - If `obj.size_bytes > self.state.config.max_cached_c_object_bytes`: return `hit: false` (do **not** delete, since cap may be lowered temporarily).
  5. Verify CAS presence + exact byte length via `self.state.cas.pin_with_size(&CasBlobKey::new(obj.digest.clone(), false), CAS_PIN_GRACE)`: on `NotFound` or `actual_size != obj.size_bytes`, call `action_cache.delete_c_object(&req.cache_key)` and return `hit: false`. Hold the returned `PinGuard` until after steps 6 and 7 complete!
  6. If `!req.session_id.is_empty()`: call `self.state.pin_digests_for_session(&req.session_id, std::iter::once(obj.digest.as_str()))`.
  7. If `obj.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`: in `spawn_blocking`, call `collect_inline_outputs_blocking(cas, hot_cache, std::slice::from_ref(&obj_clone), HashMap::new(), &HashSet::new(), false).into_iter().next()` to build `Option<InlineBlob>`.
  8. Drop `PinGuard` and return `hit: true, result: Some(result), inline_object`.
- **`put_c_object_result`:**
  1. Validate `CasStore::validate_digest(&req.cache_key)` → `Status::invalid_argument`.
  2. If `!self.state.config.allow_client_c_cache_writes || self.state.config.max_cached_c_object_bytes == 0`: return `Ok(Response::new(PutCObjectResultResponse { stored: false }))`.
  3. Extract `result = req.result.ok_or_else(|| Status::invalid_argument("missing result"))?`.
  4. Validate (all failures return `Status::invalid_argument`): `result.exit_code == 0`, `result.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES`, `result.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES`.
  5. Extract `obj = result.object_file.as_ref().ok_or_else(|| Status::invalid_argument("missing object_file"))?`.
  6. Validate (all failures return `Status::invalid_argument`): `CasStore::validate_digest(&obj.digest)`, `!obj.is_executable`, `is_safe_filename(&obj.rel_path)`, and `obj.size_bytes <= self.state.config.max_cached_c_object_bytes`.
  7. If `let Some(inline) = req.inline_object`:
     - Validate (returning `Status::invalid_argument`): `inline.digest == obj.digest`, `obj.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`, and `let declared_len = if inline.is_zstd { inline.raw_len } else { inline.data.len() as u64 }; declared_len == obj.size_bytes`. *(Note: `encode_inline_blob` sets `raw_len: 0` whenever `is_zstd == false`.)*
     - In `spawn_blocking`: move `inline` by value into `let (_digest, bytes) = decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES).map_err(cas_err_to_status)?;` (which verifies BLAKE3 against `inline.digest`), verify `bytes.len() as u64 == obj.size_bytes` (`Status::invalid_argument` on mismatch), and store via `cas.put_bytes(Some(&obj.digest), false, &bytes, CAS_PIN_GRACE)`.
  8. Always verify blob presence and exact size in CAS via `cas.pin_with_size(&CasBlobKey::new(obj.digest.clone(), false), CAS_PIN_GRACE)`: on `NotFound`, return `Status::failed_precondition("object blob missing from CAS")`; on `actual_size != obj.size_bytes`, return `Status::invalid_argument("object size_bytes mismatch with CAS")`. Hold `PinGuard` through step 9.
  9. Store `self.state.action_cache.put_c_object(&req.cache_key, &result)?`, pin digest in `req.session_id` if non-empty, drop `PinGuard`, and return `PutCObjectResultResponse { stored: true }`.

### Steps

1. Update `proto/many_rusts.proto` with the 5 new messages and 2 `ExecutionService` RPCs.
2. Update `src/config.rs` with the 2 exported constants, 3 new fields, defaults, env overrides, and unit test.
3. Update `src/action_cache.rs` with `c_action_cache` schema, combined `last_ts_ns` init, CRUD + LRU methods, and isolation unit tests.
4. Implement `get_c_object_result` and `put_c_object_result` on `ExecutionServiceImpl` in `src/coordinator/service.rs`, plus comprehensive Coordinator unit tests.
5. Update all 32 mock/proxy `impl ExecutionService for` sites across `src/client/daemon.rs` (20 mocks → `Status::unimplemented`), `src/client/wrap.rs` (1 mock → `Status::unimplemented`), `tests/m7c1_streaming_cas_e2e.rs` (1 mock → `Status::unimplemented`), and the 10 `ProxyExecutionService` structs in `tests/` (forward `get_c_object_result` and `put_c_object_result` via `self.client()`).

### Tests
- `config::tests::config_m8c1_c_cache_defaults_toml_and_env`
- `action_cache::tests::c_action_cache_isolated_from_rust_action_cache_and_evicts_lru`
- `coordinator::service::tests::c_object_cache_roundtrip_inline_and_cas_validation_and_isolation`:
  1. Small uncompressed inline `PutCObjectResult` (`< 1024 B`, `is_zstd: false, raw_len: 0`) AND compressed inline `PutCObjectResult` (`4 KiB` compressible, `is_zstd: true`) → `GetCObjectResult` hits with `inline_object`, does NOT appear in Rust `GetActionResult` or `action_cache.entry_count()`.
  2. Large CAS-backed `PutCObjectResult` (`> 256 KiB` pre-uploaded to CAS) → `GetCObjectResult` hit with `inline_object == None` and pinned blob.
  3. Validation rejections: invalid digest, `is_executable == true`, `exit_code != 0`, `stdout > 64 KiB`, `size_bytes > max_cached_c_object_bytes`, missing CAS blob (`FailedPrecondition`), CAS size mismatch (`InvalidArgument`), unsafe `rel_path` (`"../foo.o"`).
  4. `allow_client_c_cache_writes == false` returns `stored: false` without writing; `max_cached_c_object_bytes == 0` disables both writes and hits.

### Done when
- `cargo test --lib config::tests`, `cargo test --lib action_cache::tests`, `cargo test --lib coordinator::service::tests` pass.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `feat(m8c-1): add isolated c_action_cache table, proto RPCs, config, and coordinator handlers`

---

## Phase 8c1.2 — Client Daemon UDS C-Object Cache RPCs (`GetCObject` / `PutCObject`)

**Goal:** Add `DaemonRequest::GetCObject` / `PutCObject` and `DaemonClient` methods with file-backed staging downloads (`download_verified_blob_to_file`), `UdsClaimGuard`/`StagedFilesGuard` ownership across UDS handoff, inline fast path (`<= 256 KiB`), streaming CAS uploads for large `.o` files, generation-keyed `UNIMPLEMENTED` caching, and zero Rust jobserver permit acquisition.

**Edit:**
- `src/client/daemon.rs`

### Contracts

Constant in `src/client/daemon.rs`:
```rust
const MAX_CLIENT_C_OBJECT_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;
```

Add to `DaemonRequest`:
```rust
GetCObject {
    coordinator_url: String,
    cache_key: String,
    staging_dir: PathBuf,
},
PutCObject {
    coordinator_url: String,
    cache_key: String,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    object_path: PathBuf,
    rel_path: String,
},
```
Add to `DaemonResponse`:
```rust
CObjectHit {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    staged_path: PathBuf,
    digest: String,
    size_bytes: u64,
},
CObjectMiss,
CObjectStored {
    stored: bool,
},
```
Public outcome struct returned by `DaemonClient::get_c_object`:
```rust
#[derive(Debug)]
pub struct CObjectHitOutcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub staged_path: PathBuf,
    pub digest: String,
    pub size_bytes: u64,
    pub uds_claim_guard: UdsClaimGuard,
}
```
Add to `DaemonState` (initialize at all 5 `DaemonState { ... }` sites: `L2508, 8575, 8672, 8843, 9670`):
- `c_object_cache_unsupported: std::sync::Mutex<HashMap<String, u64>>` (keyed `coordinator_url -> channel_gen`, matching `session_lease_unsupported`; cleared in `evict_channel` when `channel_gen == expected_gen`).

Add to `DaemonClient` (taking `&self`, matching all 20 existing `DaemonClient` RPC methods):
```rust
pub async fn get_c_object(
    &self,
    coordinator_url: &str,
    cache_key: &str,
    staging_dir: &Path,
) -> anyhow::Result<Option<CObjectHitOutcome>>

pub async fn put_c_object(
    &self,
    coordinator_url: &str,
    cache_key: &str,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    object_path: &Path,
    rel_path: &str,
) -> anyhow::Result<bool>
```

### Steps

1. Add `CObjectHitOutcome`, `DaemonRequest::{GetCObject, PutCObject}`, `DaemonResponse::{CObjectHit, CObjectMiss, CObjectStored}`, and `c_object_cache_unsupported` (with `is_c_object_cache_unsupported(url, channel_gen)` / `mark_c_object_cache_unsupported(url, channel_gen)` and cleanup in `evict_channel`) in `src/client/daemon.rs`.
2. In `handle_connection`, handle `DaemonRequest::GetCObject { coordinator_url, cache_key, staging_dir }`:
   - Never acquire any local jobserver permit.
   - Compute `effective_staging_dir`: if `staging_dir.is_absolute() && std::fs::create_dir_all(&staging_dir).is_ok()` use `staging_dir`, else fall back to `state.staging_dir.clone()`; call `maybe_sweep_staging_dir(&state, &effective_staging_dir)`.
   - Create `staged_tracker = SharedStagedTracker::new();` and `let _staged_guard = StagedFilesGuard { tracker: staged_tracker.clone() };` **inside `handle_connection`** so `_staged_guard` stays alive until after `wait_for_uds_eof(&mut read_half)`!
   - Call `handle_get_c_object(&state, &coordinator_url, &cache_key, &effective_staging_dir, &staged_tracker).await`:
     - Connect `(channel_gen, channel)` via `state.get_or_connect_channel(&coordinator_url).await` (on error return `CObjectMiss`).
     - If `state.is_c_object_cache_unsupported(&coordinator_url, channel_gen)`: return `CObjectMiss`.
     - Build `lease_cas_client` and `exec_client` from `channel`; call `let session_id = state.ensure_session_lease(&coordinator_url, channel_gen, &lease_cas_client).await;`.
     - Call `exec_client.get_c_object_result(GetCObjectResultRequest { cache_key, session_id })`.
     - On `Code::Unimplemented`: call `state.mark_c_object_cache_unsupported(&coordinator_url, channel_gen)` and return `CObjectMiss`.
     - On transport error: `state.evict_channel(&coordinator_url, channel_gen).await` and return `CObjectMiss`.
     - On non-transport RPC error or `!resp.hit`: return `CObjectMiss`.
     - On hit:
       - Validate `result.exit_code == 0`, `result.object_file` present, `CasStore::validate_digest(&obj.digest)`, `!obj.is_executable` (on any failure return `CObjectMiss`).
       - If `let Some(inline) = resp.inline_object`:
         - In `spawn_blocking`: verify `inline.digest == obj.digest`, move `inline` by value into `let (_digest, bytes) = decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES)?;` (which already verifies BLAKE3 against `inline.digest`), verify `bytes.len() as u64 == obj.size_bytes`, and write safely matching `spawn_staging_file_writer` (`src/client/daemon.rs:5705-5767`): create unique `effective_staging_dir.join(format!("{STAGING_FILE_PREFIX}{}-{}", std::process::id(), Uuid::new_v4()))` via `OpenOptions::new().write(true).create_new(true)`, wrap in `UnlinkOnDrop { path: Some(staged_path.clone()) }`, write + flush + set mode `0o644` on unix, check `if !staged_tracker.record(staged_path.clone()) { anyhow::bail!("staging guard already closed"); }`, and only then disarm `unlink_guard.path = None`. On any error return `CObjectMiss`.
       - Else:
         - Connect `cas_pool = state.get_or_connect_cas_pool(&coordinator_url).await` (on error return `CObjectMiss`).
         - Call `download_verified_blob_to_file(&cas_pool.next_client(), &obj.digest, obj.size_bytes, &effective_staging_dir, Some(&staged_tracker), state.preferred_download_zstd_level(&coordinator_url)).await`.
         - On `Err(OutputDownloadError::Transport(_))`: call `state.evict_cas_pool(&coordinator_url, cas_pool.channel_gen).await` and return `CObjectMiss`.
         - On any other error (`NotFound` / `Other`): return `CObjectMiss`.
       - Return `DaemonResponse::CObjectHit { exit_code: result.exit_code, stdout: result.stdout, stderr: result.stderr, staged_path, digest: obj.digest, size_bytes: obj.size_bytes }`.
   - Write response frame via `write_json_frame(&mut write_half, &resp).await`. If `matches!(resp, DaemonResponse::CObjectHit { .. })`, call `wait_for_uds_eof(&mut read_half).await` BEFORE dropping `_staged_guard`!
3. Implement `handle_put_c_object`:
   - Never acquire any local jobserver permit.
   - Early skip (`return DaemonResponse::CObjectStored { stored: false }`) if `exit_code != 0 || stdout.len() > crate::config::MAX_C_OBJECT_STDIO_BYTES || stderr.len() > crate::config::MAX_C_OBJECT_STDIO_BYTES`.
   - Connect `(channel_gen, channel)`; if `state.is_c_object_cache_unsupported(&coordinator_url, channel_gen)`, return `CObjectStored { stored: false }`.
   - In `spawn_blocking`: call `crate::cas::hash_file_streaming(&object_path)` to get `(digest, size_bytes)`. On error or `size_bytes > MAX_CLIENT_C_OBJECT_UPLOAD_BYTES`, return `CObjectStored { stored: false }`.
   - Build `lease_cas_client` and `exec_client`; call `let session_id = state.ensure_session_lease(&coordinator_url, channel_gen, &lease_cas_client).await;`.
   - If `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`:
     - Read `object_path` bytes in `spawn_blocking` (re-verifying `bytes.len() as u64 == size_bytes`), encode `Some(encode_inline_blob(digest.clone(), bytes))`, and skip CAS upload.
   - Else (`> 256 KiB`):
     - Call `lease_cas_client.find_missing_blobs(FindMissingBlobsRequest { digests: vec![digest.clone()], crates_io_hints: Vec::new(), session_id: session_id.clone() })` (using `mut lease_cas_client`; on `Err(status)`, call `state.evict_channel(&coordinator_url, channel_gen).await` if `is_transport_status(&status)` and fail open `stored: false`).
     - If `!missing.is_empty()`: acquire permit from `state.upload_sem`, connect `cas_pool`, and stream-upload `object_path` reusing the exact 2-channel bridge + `AbortOnDrop` + `enc_err` pattern from `src/client/daemon.rs:5102-5156`:
       1. Create `(res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8)` and `(chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8)`.
       2. Spawn `AbortOnDrop(spawn_stream_encode_file_chunks(digest.clone(), object_path.clone(), size_bytes, session_id.clone(), None, res_tx))` and an `AbortOnDrop` bridge task forwarding `Ok(chunk)` to `chunk_tx` and recording any `Err(e)` into `enc_err: Arc<std::sync::Mutex<Option<String>>>` before breaking/dropping `chunk_tx`.
       3. Call `cas_pool.next_client().upload_blob(ReceiverStream::new(chunk_rx)).await`; check `enc_err` before and after awaiting both `AbortOnDrop` tasks. On `Err(status)` with `is_transport_status(&status)`, call `state.evict_cas_pool(&coordinator_url, cas_pool.channel_gen).await`; on any error fail open `CObjectStored { stored: false }`.
     - Set `inline_object = None`.
   - Call `exec_client.put_c_object_result(PutCObjectResultRequest { cache_key, result: Some(CObjectResult { exit_code, stdout, stderr, object_file: Some(OutputFile { rel_path, digest, size_bytes, is_executable: false }) }), inline_object, session_id })`.
   - On `Code::Unimplemented`: call `state.mark_c_object_cache_unsupported(&coordinator_url, channel_gen)` and return `stored: false`.
   - On transport error: call `state.evict_channel(&coordinator_url, channel_gen).await` and return `stored: false`.
   - On any other error (`InvalidArgument`, `FailedPrecondition`, etc.): log debug and return `stored: false`.
   - Return `DaemonResponse::CObjectStored { stored: resp.into_inner().stored }`.
4. Implement `DaemonClient::get_c_object` (keeping UDS stream open inside `UdsClaimGuard` on `CObjectHit`, returning `Ok(None)` on `CObjectMiss`) and `DaemonClient::put_c_object` (returning `Ok(stored)`). Also in `DaemonClient::connect_or_spawn` (`src/client/daemon.rs:6666`), canonicalize `exe` (`let exe = std::fs::canonicalize(&exe).unwrap_or(exe);`) before `tokio::process::Command::new(exe)` so daemon auto-spawn from `many-rusts-cc`/`many-rusts-cxx` symlinks on macOS (`_NSGetExecutablePath`) launches the real `many-rusts` binary instead of re-entering `Invocation::CcWrapper`.
5. Add unit test in `src/client/daemon.rs` covering inline round-trip, large (`> 256 KiB`) CAS-streamed round-trip with `UdsClaimGuard` handoff, orphan cleanup on disconnect before claim, and generation-keyed `UNIMPLEMENTED` fallback.

### Tests
- `client::daemon::tests::daemon_c_object_inline_and_large_streaming_roundtrip_and_unimplemented_fallback`

### Done when
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `feat(m8c-1): add daemon UDS GetCObject and PutCObject with streaming staging handoff`

---

## Phase 8c1.3 — `src/client/cc_wrap.rs`, CLI `argv[0]` Dispatch, and `cargo_cmd.rs` Shim Injection

**Goal:** Implement the `many-rusts-cc` / `many-rusts-cxx` compiler wrapper in a dedicated `src/client/cc_wrap.rs` module, wire `argv[0]` dispatch in `cli.rs` / `main.rs`, and wire host-scoped shim injection in `cargo_cmd.rs` without clobbering user `CC`/`CXX` or cross-target builds.

**Edit:**
- `src/client/cc_wrap.rs` *(new)*
- `src/client/mod.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/client/cargo_cmd.rs`

### Contracts

**`src/cli.rs`:**
- Add variant to `Invocation`:
  ```rust
  CcWrapper {
      is_cxx: bool,
      args: Vec<String>,
  },
  ```
- In `parse_invocation` (strictly before `wrapper_mode_env`):
  - `Some("many-rusts-cc")` → `Ok(Invocation::CcWrapper { is_cxx: false, args: raw_args[1..].to_vec() })`
  - `Some("many-rusts-cxx")` → `Ok(Invocation::CcWrapper { is_cxx: true, args: raw_args[1..].to_vec() })`
- Update all 10 exhaustive `match` arms in `src/cli.rs` unit tests (`L174, 189, 216, 254, 271, 283, 297, 330, 382, 405`).

**`src/main.rs`:**
- Include `Invocation::CcWrapper { .. }` in `is_wrapper` (default tracing `"warn"`).
- Dispatch `Invocation::CcWrapper { is_cxx, args }` reusing existing `cwd` (`src/main.rs:48`) → `let config = Config::load(None)?; rt.block_on(many_rusts::client::cc_wrap::run_cc_wrapper(&config, is_cxx, &args, &cwd))`.

**`src/client/cargo_cmd.rs`:**
- Add `pub fn ensure_cc_wrapper_symlinks(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<(PathBuf, PathBuf)>`:
  - Matches `ensure_rustdoc_wrapper_symlink`: `std::fs::create_dir_all(bin_dir)?`, canonicalize `bin_dir` and `self_exe` (with lexical fallback), check existing `read_link`, and atomically install `many-rusts-cc` and `many-rusts-cxx` via unique `.many-rusts-{cc,cxx}.tmp.<pid>.<uuid>` + `fs::rename`.
- Add pure helper for env injection gating:
  ```rust
  pub fn should_inject_cc_wrapper_for_family(
      is_cxx: bool,
      host_triple: &str,
      env_lookup: &dyn Fn(&str) -> Option<String>,
  ) -> bool
  ```
  - Computes `prefix = if is_cxx { "CXX" } else { "CC" }`, `host_key = format!("HOST_{prefix}")`, `target_key = format!("TARGET_{prefix}")`, `hyphen_key = format!("{prefix}_{host_triple}")`, `underscore_key = format!("{prefix}_{}", host_triple.replace('-', "_"))`.
  - Returns `true` iff ALL FIVE of `prefix`, `host_key`, `target_key`, `hyphen_key`, `underscore_key` are `None` (or empty).
- In `run_cargo` (`cli_no_cache: bool` at `src/client/cargo_cmd.rs:369`):
  - Define `let effective_no_cache = cli_no_cache || config.client.no_cache;`.
  - Capture `host_triple: Option<String>` from `probe_res` **independently** of `status_res` (so a `get_cluster_status` timeout does not lose `host_triple`!), AND in the `else` branch (`!should_amplify_jobs`).
  - If `host_triple.is_none()` and C-cache injection is otherwise eligible: run a fast bounded fallback `Command::new(&rustc_bin).arg("-vV").current_dir(cwd).env_remove("RUSTC_WRAPPER").env_remove("RUSTC_WORKSPACE_WRAPPER").stdin(Stdio::null()).kill_on_drop(true)` with `CLUSTER_STATUS_TIMEOUT` and parse `host: <triple>`.
  - When `config.client.cache_c_compiles && !config.client.disable && !effective_no_cache && !config.client.coordinator_url.trim().is_empty() && !is_non_project_cargo_invocation(cargo_args)` and `host_triple` is `Some(triple)`:
    - Create `(cc_link, cxx_link) = ensure_cc_wrapper_symlinks(&config.client_bin_dir(), &exe)` (non-fatal warn on error).
    - If `should_inject_cc_wrapper_for_family(false, &triple, ...)`: set `HOST_CC` and `CC_<triple_underscores>` to `&cc_link`.
    - If `should_inject_cc_wrapper_for_family(true, &triple, ...)`: set `HOST_CXX` and `CXX_<triple_underscores>` to `&cxx_link`.

**`src/client/cc_wrap.rs`:**
- Domain constant: `const CC_CACHE_KEY_DOMAIN: &str = "many-rusts-cc-key-v1";`
- Tracked post-`-E` env vars (sorted, hashed with presence + value):
  `const POST_PREPROCESS_ENV_VARS: &[&str] = &["COMPILER_PATH", "GCC_EXEC_PREFIX", "IPHONEOS_DEPLOYMENT_TARGET", "MACOSX_DEPLOYMENT_TARGET", "SDKROOT", "SOURCE_DATE_EPOCH"];`
- **PATH resolution (`resolve_real_compiler(is_cxx: bool, cwd: &Path, client_bin_dir: &Path, self_exe: &Path, path_env: Option<&OsStr>) -> anyhow::Result<PathBuf>`):**
  - Candidate list in priority order: `["cc", "gcc", "clang"]` (`!is_cxx`) and `["c++", "g++", "clang++"]` (`is_cxx`).
  - For each candidate name in order, iterate `std::env::split_paths(path_env)`: resolve relative entries against `cwd`, check `candidate_path` is an executable file (`is_executable_file` logic matching `src/client/hydrate.rs:1065`), and skip if basename is `"many-rusts-cc"` / `"many-rusts-cxx"`, or `fs::canonicalize(&candidate_path)` matches `fs::canonicalize(self_exe)` or `client_bin_dir.join("many-rusts-cc")` / `client_bin_dir.join("many-rusts-cxx")`. Return the first valid executable.
- **Types (in full):**
  ```rust
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum CcClassification {
      Eligible(CcInvocation),
      PassThrough(&'static str),
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct CcInvocation {
      pub input_path: PathBuf,
      pub output_path: PathBuf,
      pub language_mode: String,        // "c" or "c++"
      pub depfile_path: Option<PathBuf>,
      pub has_mt_or_mq: bool,
      pub debuginfo_enabled: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  pub struct CompilerIdentity {
      pub version_banner: String,
      pub target_triple: String,
      pub default_defines_digest: String, // BLAKE3 hex of `-dM -E -x <lang> /dev/null`
      pub supports_debug_prefix_map: bool,
  }
  ```
- **Eligibility classifier (`classify_cc_args(args: &[String], is_cxx: bool, env: &HashMap<String, String>) -> CcClassification`):**
  - Reject immediately if env has non-empty `DEPENDENCIES_OUTPUT` or `SUNPRO_DEPENDENCIES`.
  - **Value-taking separate-token flags** (consume next arg without treating it as a positional source file):
    `"-I"`, `"-isystem"`, `"-iquote"`, `"-idirafter"`, `"-iprefix"`, `"-iwithprefix"`, `"-iwithprefixbefore"`, `"-D"`, `"-U"`, `"-include"`, `"-imacros"`, `"-F"`, `"-iframework"`, `"-o"`, `"-MF"`, `"-MT"`, `"-MQ"`, `"-x"`, `"-target"`, `"-arch"`, `"-Xclang"`, `"-mllvm"`, `"-param"`, `"--param"`, `"-G"`, `"-B"`, `"--sysroot"`, `"-isysroot"`.
    *(If any value-taking flag is the final arg with no following token, return `PassThrough("dangling flag value")`.)*
  - Must contain `-c`, exactly one `-o <obj_path>` (or `-o<obj_path>`, rejecting duplicate `-o`), and exactly one positional input file whose extension is one of `.c`, `.cc`, `.cpp`, `.cxx`, `.C`.
  - Reject (`PassThrough`) on any of:
    - Output path equal to `"-"`, `"/dev/null"`, or starting with `"/dev/"`
    - Positional input with assembly extension (`.s`, `.S`, `.sx`, `.asm`) or any other non-C/C++ extension
    - `-x <lang>` or `-x<lang>` where `<lang>` is NOT `"c"` and NOT `"c++"` (catches `c-header`, `c++-header`, `assembler*`, `objective-c*`, `cpp-output`, `none`)
    - Any arg starting with `@` (response file), equal to `"-"` (stdin), or equal to `"--"`
    - `"-E"`, `"-M"`, `"-MM"`, `"-fsyntax-only"`, `"-S"`, `"-save-temps"`, `"-save-temps=*"`, `"-emit-llvm"`, `"-ftime-trace"`, `"--coverage"`, `"-ftest-coverage"`, `"-fcoverage-*"`, `"-fprofile-*"`, `"-gsplit-dwarf"`, `"-gsplit-dwarf=*"`, `"-Wp,*"`, `"-Xpreprocessor"`, `"-include-pch"`, `"-include-pch*"`, `"-fmodules*"`, `"-fmodule-*"`, `"--version"`, `"-v"`, `"-###"`, `"-dumpmachine"`, `"-dumpversion"`
    - Driver-altering flags: `"-B"` / `"-B*"`, `"-specs=*"`, `"--sysroot"` / `"--sysroot=*"`, `"-isysroot"` / `"-isysroot*"`
    - `"-MD"` or `"-MMD"` without an explicit `"-MF <path>"` (or `"-MF<path>"`)
  - Set `inv.has_mt_or_mq = true` when either separate (`"-MT"`, `"-MQ"`) or attached (`arg.starts_with("-MT") && arg.len() > 3`, `arg.starts_with("-MQ") && arg.len() > 3`) forms are present.
  - `language_mode` derivation: explicit `-x <lang>` if present (`"c"` or `"c++"`), else `if is_cxx || ext != "c" { "c++" } else { "c" }`.
  - `debuginfo_enabled` derivation: scan `-g*` flags left-to-right (ignoring `-gz` and `-gz=*`); `-g0` or `-gnone` sets `false`, any other `-g*` (e.g., `-g`, `-g2`, `-gdwarf-4`, `-ggdb`) sets `true` — last flag wins.
- **Compiler identity & atomic probe cache (`probe_compiler_identity`):**
  - Runs `<real_compiler> --version`, `<real_compiler> -dumpmachine`, `<real_compiler> -dM -E -x <language_mode> /dev/null` (BLAKE3-hashed), and `<real_compiler> -fdebug-prefix-map=/a=/b -x <language_mode> -fsyntax-only /dev/null` (`status.success()` → `supports_debug_prefix_map`).
  - Cache on disk at `<data_dir>/client/cc_probe_cache.json` as `HashMap<String, CompilerIdentity>` with JSON-serializable string key `format!("{canonical_path}\t{language_mode}\t{mtime_ns}\t{file_size}")` (so `clang++` symlinked to `clang` never collides C vs C++!).
  - Write updates atomically: call `std::fs::create_dir_all(<data_dir>/client/)` first, write to a unique temp file + `fs::rename`, tolerating corrupt/unreadable JSON and treating any cache-file write/rename failure as a non-fatal debug/warn log while still returning the probed `CompilerIdentity`.
  - On any real compiler probe subprocess error, log `tracing::warn!` and fall back to local real compiler.
- **Canonical root table (`build_normalization_roots(cwd, env) -> Vec<(String, &'static str)>`):**
  - Priority order for identical paths: `OUT_DIR` (`"/__mr_out__"`), `CARGO_TARGET_DIR` (`"/__mr_target__"`), `CARGO_MANIFEST_DIR` (`"/__mr_manifest__"`), `CARGO_HOME` (`"/__mr_cargo_home__"`), `cwd` (`"/__mr_cwd__"`).
  - For each env root, join relative values against `cwd` before `lexical_normalize`, register both normalized path and `fs::canonicalize` alias if distinct, strip trailing `'/'`, skip any empty or `"/"` root (never rewrite system headers like `/usr/include/...`), deduplicate identical root strings (first/highest priority wins), then sort by descending root length (tie-breaking by priority order).
- **Preprocessing (`run_preprocess`):**
  - Scan original `args` respecting the value-taking separate-token flag table (so flag values are never misread or mutated): replace `-c` with `-E`, strip `-o <obj>` / `-o<obj>`, **strip `-w` and `-Wno-date-time`** (so GCC/Clang never suppress `-Wdate-time` when `cc-rs` uses `.warnings(false)`!), and append `-Wdate-time`.
  - If `-MD` or `-MMD` is present (with `-MF <depfile>`): keep `-MD`/`-MMD`/`-MF`, and if `!inv.has_mt_or_mq`, append `["-MT", obj_path_str]`.
  - Run real compiler in `cwd`; if exit != 0, fall back to local real compiler.
  - Scan stderr (case-insensitive) for `"__date__"`, `"__time__"`, `"__timestamp__"`, or `"-wdate-time"` / `"[wdate-time]"`: if found, bypass cache and run local real compiler.
- **Line-marker normalization (`normalize_preprocessed_lines(raw: &[u8], roots: &[(String, &str)]) -> Vec<u8>`):**
  - Match lines starting with `# ` (followed by digit) OR `#line ` whose first quoted string `"..."` has a path prefix matching a root at a **path boundary** (exact match, or immediately followed by `'/'` — handling GCC `-g -E`'s trailing `"//"` like `# 1 "/abs/cwd//"` as well!). Never match sibling prefixes like `/tmp/output` for root `/tmp/out`.
  - Keep all `# <line>` / `#line` numbers and trailing flags intact.
- **Normalized compile flags & key (`compute_cc_cache_key`):**
  - Scan `args` cleanly using three explicit categories (always checking exact separate-token matches **before** attached prefix matches so `-iwithprefixbefore <dir>` never matches `-iwithprefix*`!):
    1. **0-arg boolean stripped flags** (skip 1 token only — NEVER consume the next token!): `"-MD"`, `"-MMD"`, `"-MP"`, and prefix `"-fmacro-prefix-map="`.
    2. **Value-taking stripped flags** (exact separate-token match skips 2 tokens; attached `arg.starts_with(flag) && arg.len() > flag.len()` skips 1 token): `"-o"`, `"-I"`, `"-isystem"`, `"-iquote"`, `"-idirafter"`, `"-iprefix"`, `"-iwithprefix"`, `"-iwithprefixbefore"`, `"-D"`, `"-U"`, `"-include"`, `"-imacros"`, `"-F"`, `"-iframework"`, `"-MF"`, `"-MT"`, `"-MQ"`. *(Note: `-include-pch` was already rejected in `classify_cc_args`.)*
    3. **Non-stripped value-taking flags** (`"-x"`, `"-target"`, `"-arch"`, `"-Xclang"`, `"-mllvm"`, `"-param"`, `"--param"`, `"-G"`): emit both tokens verbatim so their values are never misidentified as the positional source input path. Also skip the single positional source input token itself.
  - For existing user `-fdebug-prefix-map=old=new` / `-ffile-prefix-map=old=new` flags, normalize `old` against the root table (boundary-aware).
  - When `inv.debuginfo_enabled`: if `identity.supports_debug_prefix_map`, append `-fdebug-prefix-map=<root>=<placeholder>` in **`roots.iter().rev()` order** (shortest root first, longest root last, since GCC applies the last matching `-fdebug-prefix-map` rule!) on local compile; for `cache_key`, collect active placeholder names (never real local root paths!) deduplicated and **sorted in fixed canonical order** (`["/__mr_out__", "/__mr_target__", "/__mr_manifest__", "/__mr_cargo_home__", "/__mr_cwd__"]` filtered to active placeholders, independent of local path lengths!). If `!identity.supports_debug_prefix_map`, bypass cache and run locally.
  - `compute_cc_cache_key`: BLAKE3 with length-prefixed framing (`u64` LE length + bytes, matching `src/action_key.rs`) over:
    1. `CC_CACHE_KEY_DOMAIN` (`"many-rusts-cc-key-v1"`)
    2. `identity.version_banner`, `identity.target_triple`, `identity.default_defines_digest`
    3. `inv.language_mode`
    4. `normalized_compile_flags` (count + each flag)
    5. `debug_prefix_placeholders` (count + each placeholder, in canonical fixed order)
    6. `POST_PREPROCESS_ENV_VARS` (for each key: presence byte `0`/`1` + value bytes if present)
    7. `blake3::hash(&normalized_preprocessed)` (32 bytes)
- **`run_cc_wrapper(config, is_cxx, args, cwd) -> anyhow::Result<i32>`:**
  1. Resolve `real_compiler` via `resolve_real_compiler` (if not found, return clear error).
  2. Helper `exec_local_passthrough` runs `real_compiler` with `args`, `current_dir(cwd)`, `Stdio::inherit()`, and returns `exit_code_from_status(status)` (`status.code().unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))`).
  3. Fast pass-through if `config.client.disable || config.client.no_cache || !config.client.cache_c_compiles || config.client.coordinator_url.trim().is_empty()` or `classify_cc_args` returns `PassThrough`.
  4. Probe `CompilerIdentity` (on error, warn & pass through locally).
  5. If `inv.debuginfo_enabled && !identity.supports_debug_prefix_map`: pass through locally.
  6. Run `-E -Wdate-time` (`run_preprocess`); on error or date-time warning, pass through locally.
  7. Normalize `#line` markers and compute `cache_key`.
  8. Absolutize `abs_obj_path = lexical_normalize(&cwd.join(&inv.output_path))`, `staging_dir = abs_obj_path.parent()` (fallback `cwd`), and `rel_path = abs_obj_path.file_name().and_then(|n| n.to_str())`; validate with `crate::worker::codegen_plugin::is_safe_filename(rel_path)` (pass through locally if missing/invalid).
  9. Connect `DaemonClient::connect_or_spawn(config)` (on error, run local compile).
  10. Call `dc.get_c_object(&config.client.coordinator_url, &cache_key, staging_dir)`:
      - **Hit (`Ok(Some(hit))`):** ensure `abs_obj_path.parent()` exists, move `hit.staged_path` → `abs_obj_path` (`fs::rename` with `EXDEV` copy+rename fallback), **keeping `hit.uds_claim_guard` alive until after the move completes**, then drop `hit.uds_claim_guard`, write `hit.stdout`/`hit.stderr`, return `Ok(hit.exit_code)`. On move error, drop guard and fall back to local compile!
      - **Miss (`Ok(None)`) or daemon error (`Err(_)`):** run `real_compiler` with `args` (+ `-fdebug-prefix-map=<root>=<placeholder>` if `inv.debuginfo_enabled`), capture `.output()`, replay `stdout`/`stderr` to caller regardless of exit code, compute `code = exit_code_from_status(out.status)`. If `code == 0 && std::fs::symlink_metadata(&abs_obj_path).is_ok_and(|m| m.is_file()) && out.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES && out.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES`, call `dc.put_c_object(&config.client.coordinator_url, &cache_key, 0, out.stdout, out.stderr, &abs_obj_path, rel_path)` (non-fatal debug/warn on error). Return `Ok(code)`.

### Steps

1. Add `pub mod cc_wrap;` to `src/client/mod.rs` and implement `src/client/cc_wrap.rs` with clean, testable pure helpers + full unit tests.
2. Wire `Invocation::CcWrapper` in `src/cli.rs` (including test matches) and `src/main.rs`.
3. Wire `ensure_cc_wrapper_symlinks`, `should_inject_cc_wrapper_for_family`, and host-triple capture in `src/client/cargo_cmd.rs`, plus unit tests verifying symlink atomicity, recursion guard, and user-`CC`/`CXX` non-clobbering (all 5 env var spellings!).

### Tests
- `cli::tests::cli_dispatches_many_rusts_cc_and_cxx_before_wrapper_mode`
- `client::cargo_cmd::tests::ensure_cc_wrapper_symlinks_and_env_gating_respects_all_user_cc_spellings`
- `client::cc_wrap::tests::classify_cc_args_accepts_c_cpp_and_rejects_asm_dev_null_probes_driver_flags_and_md_without_mf`
- `client::cc_wrap::tests::normalize_preprocessed_lines_rewrites_out_dir_respects_boundaries_and_preserves_line_numbers`
- `client::cc_wrap::tests::compute_cc_cache_key_stable_across_out_dir_and_sensitive_to_flags_and_env`
- `client::cc_wrap::tests::preprocess_detects_date_time_macros_even_with_dash_w_and_generates_depfile_with_mt`

### Done when
- `cargo test --lib cli::tests`, `cargo test --lib client::cargo_cmd::tests`, `cargo test --lib client::cc_wrap::tests` pass.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `feat(m8c-1): add many-rusts-cc/cxx C/C++ preprocessing wrapper and cargo shim injection`

---

## Phase 8c1.4 — Dedicated M8c-1 End-to-End Test Suite

**Goal:** Add `tests/m8c1_cc_action_cache_e2e.rs` verifying real `build.rs` Warm AC hits across clean target dirs, large streaming `.o` files (`> 256 KiB`), `__DATE__` (with `-w`)/`.S`/`-MD -MF` edge cases, coordinator policy toggles (`allow_client_c_cache_writes`, `max_cached_c_object_bytes`), client opt-out & user `CC` preservation, and legacy `UNIMPLEMENTED` fallback.

**Edit:**
- `tests/m8c1_cc_action_cache_e2e.rs`

### Steps

1. Create `tests/m8c1_cc_action_cache_e2e.rs` with a minimal real Cargo project whose `build.rs` invokes `HOST_CC`/`CC_<host_triple_underscores>`/`CC` (mirroring `cc-rs` precedence) via `std::process::Command` + `ar rcs` to link a static archive into a Rust binary — avoiding any network `crates.io` dependency.
2. In the test command builder helper, strip the standard Cargo/`MANY_RUSTS_*` sanitization list (matching `tests/m8b_binary_action_cache_e2e.rs:60-110`, e.g., `MANY_RUSTS_CONFIG`, `MANY_RUSTS_DISABLE`, `MANY_RUSTS_NO_CACHE`, `MANY_RUSTS_COORDINATOR`, `CARGO_TARGET_DIR`, `RUSTC_WRAPPER`, `OUT_DIR`, `CARGO_MANIFEST_DIR`) PLUS the 13 C-specific static vars (`CC`, `CXX`, `HOST_CC`, `HOST_CXX`, `TARGET_CC`, `TARGET_CXX`, `CFLAGS`, `CXXFLAGS`, `DEPENDENCIES_OUTPUT`, `SUNPRO_DEPENDENCIES`, `MANY_RUSTS_CLIENT_CACHE_C_COMPILES`, `MANY_RUSTS_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES`, `MANY_RUSTS_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES`) PLUS the 4 runtime-formatted host-triple env vars (`CC_<host-triple>`, `CC_<host_triple_underscores>`, `CXX_<host-triple>`, `CXX_<host_triple_underscores>`).
3. Implement all 5 E2E tests below.
4. Run `cargo test --test m8c1_cc_action_cache_e2e` and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm` (parent will run full regression suite across all 28+ suites + `aarch64`).

### Tests
1. `m8c1_e2e_cc_warm_ac_hit_across_clean_target_dirs_and_isolated_from_rust_ac`:
   - Cold build in `target1/` compiles a C file via `many-rusts-cc` (`PutCObjectResult` called, `c_entry_count == 1`, Rust `action_cache` unaffected).
   - Warm build in fresh `target2/` (different `OUT_DIR` & `CARGO_TARGET_DIR`) hits `GetCObjectResult` (`hit == true`, zero `PutCObjectResult`), links the cached `.o` into the Rust binary, and runs it cleanly with expected output.
2. `m8c1_e2e_large_c_object_over_256kib_streams_via_cas`:
   - C file defining a **non-zero-initialized** runtime-used static byte array (e.g., generated `const unsigned char BIG_BLOB[330000] = { 1, 2, ... };` so it lands in `.rodata`/`.data`, NOT `.bss`!), asserting the compiled `.o` file size is strictly `> MAX_INLINE_OUTPUT_FILE_BYTES` (`256 KiB`). Cold build uploads `.o` via CAS (`PutCObjectResult.inline_object == None`), warm build in `target2/` hits `GetCObjectResult` (`inline_object == None`, downloads via `DownloadBlob`), links and runs cleanly.
3. `m8c1_e2e_date_time_asm_and_depfile_edge_cases`:
   - C file compiled with **`-w`** and using `__DATE__` bypasses cache (`PutCObjectResult` not called for it).
   - Arch-independent `.S` assembly file (using `.section .rodata` data symbol or `#if defined(__x86_64__) ... #elif defined(__aarch64__) ...` so it passes on both `x86_64` and `aarch64`!) passes through locally without caching.
   - `-MD -MF <depfile>` C file writes accurate local paths in `<depfile>` with `<obj>:` target on both cold miss and warm AC hit!
4. `m8c1_e2e_policy_caps_client_opt_out_and_user_cc_preserved`:
   - `allow_client_c_cache_writes = false`: cold build succeeds, `PutCObjectResult` returns `stored: false`, `c_entry_count == 0`.
   - `max_cached_c_object_bytes = 64` (smaller than `.o`): `PutCObjectResult` rejects/skips cleanly, build still succeeds locally.
   - `MANY_RUSTS_CLIENT_CACHE_C_COMPILES=0`: `HOST_CC`/`CC_<triple>` not injected, zero C cache RPCs.
   - User-set `CC=<custom_wrapper>` (a tiny sentinel shell script invoking `cc`): `many-rusts cargo` does NOT inject `HOST_CC` or `CC_<triple>`, and the user's sentinel `CC` is actually invoked.
5. `m8c1_e2e_legacy_coordinator_unimplemented_falls_back_locally`:
   - Coordinator proxy returning `Status::unimplemented` for `GetCObjectResult` and `PutCObjectResult`: build succeeds cleanly with exit code `0`, and subsequent `.c` files in the same build short-circuit locally via `c_object_cache_unsupported`.

### Done when
- `cargo test --test m8c1_cc_action_cache_e2e` passes (5/5).
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `test(m8c-1): add end-to-end tests for many-rusts-cc C/C++ Action Cache`
