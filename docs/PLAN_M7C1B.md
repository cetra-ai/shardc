# Plan: Milestone 7c-1b — Client Daemon CAS Pool, Off-Executor Streaming Decompression & File-Backed UDS Handoff

## Summary

Milestone 7c-1b completes the end-to-end streaming CAS pipeline begun in Milestone 7c-1a (`a4a2ed1`) by eliminating full-blob RAM buffering and single-channel head-of-line blocking on the client daemon and `rustc` wrapper: the client daemon maintains a dedicated round-robin CAS gRPC channel pool (`cas_pool_size`, default `4`, env `MANY_RUSTS_CLIENT_CAS_POOL_SIZE`), streams large (`> 8 MiB`) file inputs via `spawn_stream_encode_file_chunks`, downloads CAS outputs through off-executor `spawn_blocking` decompression + incremental BLAKE3 directly into target-side staging files (`.mr-stage-<daemon_pid>-<uuid>`), hands verified file paths over the local UDS with a `UdsClaimGuard` for zero-copy atomic `rename(2)` (with `EXDEV` streaming copy fallback and duplicate-digest safe copying), cleans up unclaimed staging files on UDS disconnect/abort plus dead-PID orphans on daemon startup, and streams BwoB stub hydration via `hydrate_stub_from_file`.

## Prerequisites

- Base commit: `main` at `a4a2ed1` (includes Milestones 7a, 7b, `MANY_RUSTS_TRACE_FILE`, and Milestone 7c-1a).
- Remote build/test host: `precision-5770-vm` (never run `cargo` locally on `ragnarok`).
- No new external crate dependencies are required (`blake3`, `zstd`, `tempfile`, `tokio`, `tokio-stream`, `uuid`, `libc` are already in `Cargo.toml`).

## Read First

- [docs/DESIGN_COLD_BUILDS.md](../docs/DESIGN_COLD_BUILDS.md) — §3.3 (M7c-1), §4 (D4), §6 (Milestone 7c-1b)
- [src/config.rs](../src/config.rs) — `ClientConfig` (`:17–67`), `Config::load_with_env` (`:158–361`), `client_*` path helpers (`:399–437`)
- [src/stub.rs](../src/stub.rs) — `StubMetadata`, `decode_stub`, `hydrate_stub_atomic` (`:59–290`)
- [src/client/daemon.rs](../src/client/daemon.rs) — top-level imports (`:1–45`), `DaemonRequest::ExecuteRemote` (`:154–165`), `DaemonRequest::HydrateStubs` (`:181–184`), `RemoteDaemonOutcomeWire` (`:275–299`), `RemoteDaemonOutcome` (`:400–419`), `DaemonState` (`:1122–1153`, 5 construction sites at `:1958, :6885, :6972, :7133, :7908`), `get_or_connect_channel`/`evict_channel`/`ensure_session_lease` (`:1226–1488`), `handle_connection` (`:2286–2666`), `execute_remote_pipeline` (`:3239–4035`), `run_execute_shards_uds` (`:4054–4478`), `upload_missing_blobs_from_paths` (`:4539–4823`), `download_action_outputs`/`download_verified_blob` (`:4825–5038`), `finish_and_hydrate_blob`/`hydrate_targets_via_cas` (`:5040–5402`), `DaemonClient::connect_or_spawn` (`:5485–5526`), `DaemonClient::execute_remote_streaming` (`:5764–5917`), `DaemonClient::hydrate_stubs_direct` (`:5998–6028`)
- [src/client/wrap.rs](../src/client/wrap.rs) — `execute_remote_streaming` calls (`:1878`, `:2146`), `try_finalize_remote` (`:3478–3648`), `materialize_remote_outputs` (`:5832–6030`), `finalize_remote_success` (`:6033–6097`)

## What It Is, and What It Is Not

**What works when done:**
- Client daemon maintains a round-robin `CasChannelPool` (`ClientConfig.cas_pool_size`, default `4`, env `MANY_RUSTS_CLIENT_CAS_POOL_SIZE`, validated `1..=16`, forwarded through `DaemonClient::connect_or_spawn`) across all CAS RPCs (`FindMissingBlobs`, `UploadBlob`, `BatchUploadBlobs`, `DownloadBlob`, `BatchDownloadBlobs`), keeping `ensure_session_lease` bound to the main control/execute channel's `channel_gen`.
- Large standalone file inputs (`> 8 MiB`) stream directly from disk via `spawn_stream_encode_file_chunks` in `upload_missing_blobs_from_paths` instead of buffering into RAM.
- Non-inline CAS output downloads for `ExecuteRemote` (when `output_staging_dir` is `Some`) stream through off-executor `spawn_blocking` decompression + incremental BLAKE3 directly into `.mr-stage-<daemon_pid>-<uuid>` files, returning verified paths over UDS alongside `UdsClaimGuard`. `wrap.rs` atomically `rename(2)`s single-use files into `target/` (with `EXDEV` streaming copy fallback and duplicate-digest safe copying) and drops `UdsClaimGuard` immediately on both `Ok` and `Err`.
- Unclaimed staged files are unlinked immediately via `SharedStagedTracker` + `StagedFilesGuard` on UDS disconnect, cancellation, or error, and dead-PID orphans are swept once per staging dir on daemon startup / first use.
- BwoB `HydrateStubs` (daemon and direct `hydrate_stubs_direct`) streams decompression off-executor into staging files and atomically hydrates via `hydrate_stub_from_file` with `SharedStagedTracker` cancellation safety.
- `ExecuteRemote` callers passing `output_staging_dir: None` remain 100% wire- and behavior-compatible (in-memory `output_blobs`).

**What is out of scope:**
- Coordinator cut-through live upload relay (`UploadBlobLive` bidi RPC) → **M7c-2**.
- Opt-in direct LAN worker-to-client fetch (`--cas-listen`, HMAC tokens, `DirectBlobHint`) → **M7c-3**.
- Cross-arch LLVM bitcode CGU sharding → **M7e-0 / M7e-1 / M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D4** | Split CAS improvements into streaming worker/coordinator (`M7c-1a`), streaming client + file-backed UDS (`M7c-1b`), coordinator cut-through relay (`M7c-2`), and opt-in direct LAN fetch (`M7c-3`). |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5 (#2): CAS pipeline order `M7c-1 → M7c-2 → M7c-3` approved.

## Versions

No new dependencies are added in Milestone 7c-1b.

## Phase Dependency Graph

```text
  Phase 7c1b.1 (src/config.rs, src/client/daemon.rs)
         │
         ▼
  Phase 7c1b.2 (src/config.rs, src/client/daemon.rs, src/client/wrap.rs)
         │
         ▼
  Phase 7c1b.3 (src/stub.rs, src/client/daemon.rs)
         │
         ▼
  Phase 7c1b.4 (tests/m7c1_streaming_cas_e2e.rs)
```

All 4 phases run sequentially because Phases 7c1b.1–7c1b.3 build cleanly on successive slices of `src/client/daemon.rs`, keeping every phase small, focused, and free of uncalled helpers.

---

## Phase 7c1b.1 — Client CAS Channel Pool & Streaming Large-File Input Uploads

### Goal
Add `ClientConfig.cas_pool_size` (`MANY_RUSTS_CLIENT_CAS_POOL_SIZE`), a round-robin `CasChannelPool` on `DaemonState` wired across all 8 CAS transport-error handlers without breaking `ensure_session_lease`, and streaming file-backed uploads for `> 8 MiB` standalone input files in `upload_missing_blobs_from_paths`.

### Edit
- `src/config.rs`
- `src/client/daemon.rs`

### Contracts

In `src/config.rs`:
- Add `pub const DEFAULT_CLIENT_CAS_POOL_SIZE: usize = 4;`
- Add `pub cas_pool_size: usize` to `ClientConfig` (default `DEFAULT_CLIENT_CAS_POOL_SIZE`). All 3 external `ClientConfig` literals (`src/client/collect.rs:2420, :2726`, `src/client/daemon.rs:6335`) already use `..Default::default()`.
- In `Config::load_with_env`: parse `MANY_RUSTS_CLIENT_CAS_POOL_SIZE` via `parse_env_int`, and enforce `(1..=16).contains(&config.client.cas_pool_size)` via `anyhow::ensure!`.

In `src/client/daemon.rs`:
- Import `ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES`, `CasError`, `spawn_stream_encode_file_chunks` from `crate::cas` and `tokio_stream::wrappers::ReceiverStream` at top level. Import `crate::config::DEFAULT_CLIENT_CAS_POOL_SIZE` inside `#[cfg(test)] mod tests` (NOT at top level, where it would trigger `unused_imports` under `--lib` `-D warnings`).
- Add `CasChannelPool`:
```rust
struct CasChannelPool {
    channel_gen: u64,
    channels: Vec<Channel>,
    next_idx: AtomicUsize,
}

impl CasChannelPool {
    #[cfg(test)] // Remove `#[cfg(test)]` in Phase 7c1b.3 when `hydrate_stubs_direct` calls it
    fn from_single_channel(channel_gen: u64, channel: Channel) -> Self {
        Self {
            channel_gen,
            channels: vec![channel],
            next_idx: AtomicUsize::new(0),
        }
    }

    fn next_client(&self) -> CasServiceClient<Channel> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.channels.len();
        CasServiceClient::new(self.channels[idx].clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}
```
- Add a tiny local `struct AbortOnDrop<T>(tokio::task::JoinHandle<T>); impl<T> Drop for AbortOnDrop<T> { fn drop(&mut self) { self.0.abort(); } }` (matching `src/worker/runner.rs:238–244`) for streaming upload task cleanup.
- Add to `DaemonState` (`:1122–1153`):
  - `cas_channels: Mutex<HashMap<String, Arc<CasChannelPool>>>`
  - `cas_pool_size: usize`
  - Initialize `cas_channels: Mutex::new(HashMap::new())` and `cas_pool_size: config.client.cas_pool_size` in `run_daemon_with_shutdown` (`:1958`), and `cas_pool_size: DEFAULT_CLIENT_CAS_POOL_SIZE` in all 4 test construction sites (`:6885, :6972, :7133, :7908`).
- Add `DaemonState` methods:
  - `async fn get_or_connect_cas_pool(&self, coordinator_url: &str) -> anyhow::Result<Arc<CasChannelPool>>`:
    - Checks `self.cas_channels.lock().await`; returns `Arc::clone(pool)` if cached.
    - Connects `pool_size = self.cas_pool_size.max(1)` channels using `Endpoint::from_shared(coordinator_url.to_string())?` with `CHANNEL_CONNECT_TIMEOUT`, `HTTP2_STREAM_WINDOW_BYTES`, `HTTP2_CONN_WINDOW_BYTES`, and `tcp_nodelay(true)`.
    - Acquires `self.cas_channels.lock().await`, inserts via `.entry(coordinator_url.to_string()).or_insert_with(|| ...)` allocating `channel_gen = self.next_channel_gen.fetch_add(1, Ordering::Relaxed)` (no `+ 1`), and returns `Arc::clone(pool)`.
  - `async fn evict_cas_pool(&self, coordinator_url: &str, expected_gen: u64)`:
    - Removes `coordinator_url` from `self.cas_channels` if `pool.channel_gen == expected_gen`.
    - If evicted: removes `coordinator_url` from `self.batch_cas_unsupported` (if `map.get(coordinator_url).copied() == Some(expected_gen)`) and calls `self.clear_remote_digests(coordinator_url)`.
  - Update `DaemonState::evict_channel(&self, coordinator_url: &str, expected_gen: u64)` (`:1302–1337`):
    - After dropping `self.channels` lock, if `evicted`, also `self.cas_channels.lock().await.remove(coordinator_url);` (maintaining strict lock ordering: never hold `self.channels` while locking `self.cas_channels`).
- Update `DaemonClient::connect_or_spawn` (`:5485–5510`):
  - Follow the exact pattern of `data_dir` (`:5488, :5505–5507`) and `max_local_jobs` (`:5489, :5508–5510`): capture `let cas_pool_size = config.client.cas_pool_size;` before the closure and unconditionally pass `cmd.env("MANY_RUSTS_CLIENT_CAS_POOL_SIZE", cas_pool_size.to_string());` so both TOML-configured `[client] cas_pool_size` and env-configured `MANY_RUSTS_CLIENT_CAS_POOL_SIZE` propagate into the spawned daemon (despite `.env_remove("MANY_RUSTS_CONFIG")`).
- Wire `cas_pool` across ALL CAS callers and **all 8 CAS transport-error handlers** while preserving `ensure_session_lease`:
  - **`ensure_session_lease` invariant:** In both `execute_remote_pipeline` (`:3264–3274`) and `run_execute_shards_uds` (`:4150–4160`), keep `lease_cas_client = CasServiceClient::new(channel.clone()).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)` and call `state.ensure_session_lease(coordinator_url, channel_gen, &lease_cas_client).await` using `channel_gen` from `get_or_connect_channel` (NEVER `cas_pool.channel_gen`, because `ensure_session_lease` checks `self.channels`!).
  - Connect `let cas_pool = state.get_or_connect_cas_pool(coordinator_url).await` in:
    1. `handle_connection` `HydrateStubs` arm (`:2597–2625`): replace `get_or_connect_channel` with `get_or_connect_cas_pool`, key `batch_cas_unsupported` by `cas_pool.channel_gen`, pass `&cas_pool.next_client()` into `hydrate_targets_via_cas` (full pool migration happens in Phase 7c1b.3), and on `OutputDownloadError::Transport` call `state.evict_cas_pool(&coordinator_url, cas_pool.channel_gen).await` **(handler #1)**.
    2. `execute_remote_pipeline` (`:3252–4000`): connect `cas_pool` right after `ensure_session_lease` (returning `RemotePipelineOutcome::Fallback` on error). Use `&cas_pool` / `cas_pool.next_client()` for:
       - AC-hit `download_action_outputs` (`:3404`) → on `Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #2)**.
       - `find_missing_blobs` (`:3520–3535`) via `cas_pool.next_client()` → on `is_transport_status(&status)` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #3)** (do NOT evict main Execute `channel`).
       - Initial `upload_missing_blobs_from_paths` (`:3571`) → on `UploadError::Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #4)**.
       - Pipelined metadata `download_verified_blob` (`:3745`) via `&cas_pool.next_client()`.
       - Completed `download_action_outputs` (`:3858`) → on `Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #5)**.
       - Retry `upload_missing_blobs_from_paths` (`:3972`) → on `UploadError::Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #6)**.
    3. `run_execute_shards_uds` (`:4150–4440`): connect `cas_pool` right after `ensure_session_lease` (calling `send_shards_unavailable` on error). Use `&cas_pool` for:
       - `ShardObjects` `download_action_outputs` (`:4316`) → on `Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #7)**.
       - Retry `upload_missing_blobs_from_paths` (`:4412`) → on `UploadError::Transport` call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await` **(handler #8)**.
  - Keep all Execute-channel transport errors (`:3472`, `:3628`, `:3650`, `:4198`, `:4219`) calling `state.evict_channel(coordinator_url, channel_gen).await` as today.
- Update `download_action_outputs` signature (`:4825`) from `cas_client: &CasServiceClient<Channel>` to `cas_pool: &CasChannelPool` (using `cas_pool.next_client()` per spawned download task), updating its 3 production callers (`:3404, :3858, :4316`) and 3 test callers (`:6826, :6840, :6857` using `&CasChannelPool::from_single_channel(1, channel)` from the existing `channel` local and removing the unused `cas_client` local).
- Update `upload_missing_blobs_from_paths` signature (`:4539–4548`) keeping `state: &DaemonState` and the exact existing parameter order — ONLY replacing `(channel_gen: u64, cas_client: &CasServiceClient<Channel>)` with `cas_pool: &CasChannelPool`:
```rust
#[allow(clippy::too_many_arguments)]
async fn upload_missing_blobs_from_paths(
    state: &DaemonState,
    coordinator_url: &str,
    cas_pool: &CasChannelPool,
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    missing_digests: &[String],
    session_id: &str,
) -> Result<u64, UploadError>
```
  - Partition `owned` items (`:4651–4669`):
    - **Large standalone files** (`matches!(item.source, InputSource::File(_)) && item.est_bytes > ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES`): collect into `streaming_files: Vec<(String, PathBuf, u64, InFlightUploadGuard)>` (still pushing `(item.digest.clone(), item.rx)` into `all_receivers`).
    - **All other items** (small files `<= 8 MiB`, `InputSource::Bundle`, `InputSource::InMemory`): group into `batches` exactly as today, using `let mut client = cas_pool.next_client();` and `let pool_gen = cas_pool.channel_gen;` (for `batch_cas_unsupported` checks/inserts at `:4749, :4776`).
  - For each `(digest, path, est_bytes, guard)` in `streaming_files`, spawn a task acquiring `state.upload_sem` (`MAX_CONCURRENT_CAS_TRANSFERS`; if `acquire_owned().await` returns `Err(_)`, call `guard.complete(Err(UploadOutcome::Other("daemon CAS upload semaphore closed".to_string())))` and return, matching `src/client/daemon.rs:4681–4687`):
    - Creates `(res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8)`, `(chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8)`, `enc_err: Arc<std::sync::Mutex<Option<String>>>`.
    - Spawns `let mut enc_guard = AbortOnDrop(spawn_stream_encode_file_chunks(digest.clone(), path, est_bytes, sid, None, res_tx));` and `let mut bridge_guard = AbortOnDrop(tokio::spawn(async move { ... }));` storing `enc_err` strictly before breaking and dropping `chunk_tx`.
    - Calls `let rpc_res = client.upload_blob(ReceiverStream::new(chunk_rx)).await;` on `let mut client = cas_pool.next_client();`:
      1. Check `enc_err` first → if `Some(err)`, `guard.complete(Err(UploadOutcome::Other(format!("stream encode failed for {digest}: {err}"))))` and return.
      2. Check `rpc_res`: on `Err(status)` map `is_transport_status(&status)` to `UploadOutcome::Transport(status.to_string())` else `UploadOutcome::Other(format!("UploadBlob failed for {digest}: {status}"))`, call `guard.complete(Err(outcome))`, and return.
      3. On `Ok(_)`: await `let _ = (&mut bridge_guard.0).await; let _ = (&mut enc_guard.0).await;`; re-check `enc_err` — if `Some(err)`, call `guard.complete(Err(UploadOutcome::Other(format!("stream encode failed for {digest}: {err}"))))` and return; otherwise `uploaded_bytes.fetch_add(est_bytes, Ordering::Release); guard.complete(Ok(()));`.
  - Update all 10 unit-test call sites of `upload_missing_blobs_from_paths` (`:6763, :6788, :8702, :9162, :9210, :9230, :9258, :9275, :12664, :13050`) to pass `&CasChannelPool::from_single_channel(channel_gen, channel)` using the `channel` local already constructed in each test (dropping any unused `cas_client` local; note `CasChannelPool` is not `Clone`, so multi-task tests at `:8694–8714` and `:9202–9260` either clone `channel` per spawned task or wrap `Arc::new(CasChannelPool::from_single_channel(...))`).
  - **Update `daemon_batch_upload_and_unimplemented_fallback` (`:9151–9186`):** currently section 1 writes a single `33 MiB` file (`big.bin`) expecting `batch_calls == 2 && upload_calls == 0`, which now routes to streaming `UploadBlob` (`> 8 MiB`). Replace `big.bin` in section 1 with five `7 MiB` files with **distinct** contents (e.g., `vec![(i + 1) as u8; 7 * 1024 * 1024]` so BLAKE3 deduplication keeps all five separate; each `<= ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES`, `35 MiB > MAX_BATCH_UPLOAD_BYTES`) so section 1 continues verifying `MAX_BATCH_UPLOAD_BYTES` batch splitting (`batch_calls == 2 && upload_calls == 0`) while our new `upload_missing_blobs_streams_large_file_over_8mib_without_batch_buffering` test explicitly verifies the `> 8 MiB` streaming `UploadBlob` path.

### Steps
1. Add `DEFAULT_CLIENT_CAS_POOL_SIZE`, `ClientConfig.cas_pool_size`, `MANY_RUSTS_CLIENT_CAS_POOL_SIZE` env parsing, and `1..=16` validation in `src/config.rs`.
2. Add `CasChannelPool`, `AbortOnDrop`, `DaemonState::{cas_channels, cas_pool_size, get_or_connect_cas_pool, evict_cas_pool}`, `evict_channel` pool cleanup, and `DaemonClient::connect_or_spawn` env forwarding in `src/client/daemon.rs`.
3. Wire `cas_pool` across all CAS callers and all 8 CAS transport-error handlers while keeping `ensure_session_lease` bound to the main `channel_gen`.
4. Update `download_action_outputs` and `upload_missing_blobs_from_paths` (adding streaming `> 8 MiB` file uploads) and update existing unit-test call sites in `src/client/daemon.rs`.
5. Add unit tests in `src/config.rs` and `src/client/daemon.rs`.

### Tests
- In `src/config.rs`:
  - `config_client_cas_pool_size_bounds_and_env`: verifies default `4`, TOML override, `MANY_RUSTS_CLIENT_CAS_POOL_SIZE` override, and rejects `0` and `17` from both TOML and env.
- In `src/client/daemon.rs`:
  - `cas_channel_pool_round_robins_and_evicts_independently_of_main_channel`: verifies `get_or_connect_cas_pool` creates `cas_pool_size` channels, `next_client` round-robins across them, `evict_cas_pool` clears `batch_cas_unsupported` + `known_remote_digests` without evicting `self.channels` (preserving `ensure_session_lease`), and `evict_channel` evicts `self.cas_channels` too.
  - `upload_missing_blobs_streams_large_file_over_8mib_without_batch_buffering`: creates a `9 MiB` input file, uploads via `upload_missing_blobs_from_paths` to a mock coordinator, asserts single-blob `UploadBlob` receives valid ordered chunks with `session_id` on chunk 0 and exact BLAKE3 + byte count match.

### Done When
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1b): add client CAS channel pool and streaming large-file input uploads`

---

## Phase 7c1b.2 — Off-Executor Streaming Downloads, Staging Cleanup & File-Backed UDS Handoff

### Goal
Stream non-inline `ExecuteRemote` CAS output downloads through off-executor `spawn_blocking` decompression + incremental BLAKE3 directly into target-side staging files (`.mr-stage-<daemon_pid>-<uuid>`), hand verified paths over UDS with `UdsClaimGuard` for atomic `rename(2)` (`EXDEV` fallback + safe duplicate-digest copying) in `wrap.rs`, and clean up unclaimed/dead-PID staging files automatically.

### Edit
- `src/config.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

### Contracts

In `src/config.rs`:
- Add `pub fn client_staging_dir(&self) -> PathBuf` returning `self.resolved_data_dir().join("client").join("staging")`.

In `src/client/daemon.rs`:
- Add `CHUNK_SIZE_BYTES` to the top-level `use crate::proto::{ ... }` (`:33–42`), import `uuid::Uuid`, and import `std::io::{BufWriter, Write as _}` (or fully qualified `std::io::Write`).
- Add constants:
  - `const STAGING_FILE_PREFIX: &str = ".mr-stage-";`
  - `const MAX_TRACKED_SWEPT_STAGING_DIRS: usize = 1024;`
- Add `DaemonState` fields (update all 5 construction sites `:1958, :6885, :6972, :7133, :7908`):
  - `staging_dir: PathBuf` (set to `config.client_staging_dir()` in `run_daemon_with_shutdown`, and each test's own `dir.path().join("staging")` / `dir.join("staging")` in the 4 test construction sites `:6885, :6972, :7133, :7908` so parallel tests never share a staging directory)
  - `swept_staging_dirs: std::sync::Mutex<HashSet<PathBuf>>`
- On daemon startup in `run_daemon_with_shutdown` (alongside `prune_expired_dag_files` at `:1945`, BEFORE `DaemonState` construction at `:1958`):
  - Capture `let staging_dir = config.client_staging_dir();`, spawn `tokio::task::spawn_blocking(move || { let _ = std::fs::create_dir_all(&staging_dir_bg); let _ = sweep_stale_staging_files(&staging_dir_bg); })` (non-blocking and non-fatal, matching `prune_expired_dag_files`), and initialize `DaemonState` at `:1958` with `staging_dir: staging_dir.clone()` and `swept_staging_dirs: std::sync::Mutex::new(HashSet::from([staging_dir]))`.
- Add `pub fn sweep_stale_staging_files(dir: &Path) -> usize`:
  - Reads entries in `dir` (returns `0` if `dir` doesn't exist or cannot be read).
  - For each entry whose filename starts with `".mr-stage-"`: parses `<pid>` between `".mr-stage-"` and the next `'-'` as `i32`.
  - Requires `pid > 0 && (pid as u32) != std::process::id()`.
  - Checks `fs::symlink_metadata(&path)` is a regular file (`is_file()`).
  - Checks process liveness via `unsafe { libc::kill(pid, 0) } == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)`.
  - Only when `ESRCH` (confirmed dead PID): calls `fs::remove_file(&path)` and increments counter on `Ok(())`.
- Add helper `fn maybe_sweep_staging_dir(state: &DaemonState, dir: &Path)`:
  - Checks/inserts `dir.to_path_buf()` into `state.swept_staging_dirs` (if `set.len() >= MAX_TRACKED_SWEPT_STAGING_DIRS`, clears `set` first to bound memory; if newly inserted, spawns `spawn_blocking(move || { let _ = sweep_stale_staging_files(&d); })`).
- Add cancellation-safe staging tracker + guard + client UDS claim guard:
```rust
#[derive(Default)]
struct SharedStagedInner {
    closed: bool,
    paths: Vec<PathBuf>,
}

#[derive(Clone, Default)]
struct SharedStagedTracker(Arc<std::sync::Mutex<SharedStagedInner>>);

impl SharedStagedTracker {
    fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(SharedStagedInner {
            closed: false,
            paths: Vec::new(),
        })))
    }

    /// Records a finalized staged path. Returns `false` if `StagedFilesGuard` has already
    /// dropped (e.g. UDS disconnected while a blocking writer was finishing), signaling the
    /// writer to keep its local unlink guard armed and delete the file immediately.
    fn record(&self, path: PathBuf) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if guard.closed {
            return false;
        }
        guard.paths.push(path);
        true
    }
}

struct StagedFilesGuard {
    tracker: SharedStagedTracker,
}

impl Drop for StagedFilesGuard {
    fn drop(&mut self) {
        let paths = {
            let mut guard = self.tracker.0.lock().unwrap_or_else(|p| p.into_inner());
            guard.closed = true;
            std::mem::take(&mut guard.paths)
        };
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Debug)]
pub struct UdsClaimGuard {
    _stream: tokio::net::UnixStream,
}
```
- Add off-executor streaming file downloader:
```rust
enum DownloadWriterMsg {
    Chunk { zstd_data: Vec<u8>, raw_len: usize },
    Eof,
}

async fn download_verified_blob_to_file(
    cas_client: &CasServiceClient<Channel>,
    digest: &str,
    expected_size: u64,
    staging_dir: &Path,
    tracker: Option<&SharedStagedTracker>,
) -> Result<PathBuf, OutputDownloadError>
```
  Exact invariants of `download_verified_blob_to_file`:
  1. Validates digest via `CasStore::validate_digest(digest)`.
  2. Opens `DownloadBlob` gRPC stream (mapping `Code::NotFound` → `NotFound`, `is_transport_status` → `Transport`, other → `Other`).
  3. Extract a shared helper `fn spawn_staging_file_writer(staging_dir: PathBuf, expected_digest: String, expected_size: u64, tracker: Option<SharedStagedTracker>) -> (mpsc::Sender<DownloadWriterMsg>, tokio::task::JoinHandle<anyhow::Result<PathBuf>>)` (used here and reused in Phase 7c1b.3's `BatchDownloadBlobs` loop) that creates bounded `(msg_tx, mut msg_rx) = mpsc::channel::<DownloadWriterMsg>(8)` and spawns a `tokio::task::spawn_blocking` writer that:
     - Ensures `staging_dir` exists (`fs::create_dir_all(&dir)?`).
     - Creates unique staging file `path = dir.join(format!(".mr-stage-{}-{}", std::process::id(), Uuid::new_v4()))` via `OpenOptions::new().write(true).create_new(true).open(&path)?`.
     - Arms a local RAII `UnlinkOnDrop { path: Option<PathBuf> }` that removes `path` if dropped while armed.
     - Maintains `BufWriter::new(file)`, `blake3::Hasher::new()`, `written: u64 = 0`, `saw_eof = false`.
     - Loops `while let Some(msg) = msg_rx.blocking_recv()`:
       - `DownloadWriterMsg::Chunk { zstd_data, raw_len }`: calls `decompress_chunk(&zstd_data, raw_len)?`, checks `written.checked_add(raw.len() as u64)` does not exceed `expected_size`, updates `hasher.update(&raw)`, writes `writer.write_all(&raw)?`, advances `written`.
       - `DownloadWriterMsg::Eof`: sets `saw_eof = true; break;`.
     - Requires `saw_eof == true` (if channel closed without `Eof` due to stream error or cancellation, returns `Err` leaving `UnlinkOnDrop` armed!).
     - Verifies `written == expected_size`, flushes `writer`, drops `writer`, verifies `hasher.finalize().to_hex().as_str() == expected_digest`.
     - Checks `let accepted = tracker.as_ref().is_none_or(|t| t.record(path.clone()));`:
       - If `!accepted`: returns `Err(anyhow::anyhow!("staging guard already closed"))` (leaving `UnlinkOnDrop` armed so file is unlinked immediately!).
       - If `accepted`: disarms `UnlinkOnDrop` and returns `Ok(path)`.
  4. Async receiver loop: move `msg_tx` into an inner `async` block returning `Result<bool, OutputDownloadError>` (`Ok(true)` = stream reached clean EOF after sending `Eof`; `Ok(false)` = `msg_tx.send(...).await` failed because the blocking writer exited early; `Err(e)` = gRPC/validation error — dropping `msg_tx` automatically on every exit path!). Inside the inner block: validate chunk 0 / continuation headers (`digest`, `offset`, `total_size`, `raw_len <= CHUNK_SIZE_BYTES`, non-zero progress when `declared_total > 0 || chunk_idx > 0` so 0-byte blobs with `total_size == 0 && raw_len == 0` on chunk 0 succeed, contiguous `expected_offset <= declared_total`) identically to `download_verified_blob`, forwarding each `DownloadWriterMsg::Chunk { zstd_data: chunk.zstd_data, raw_len }` to `msg_tx` (returning `Ok(false)` immediately if `send` fails); after clean stream EOF verify `chunk_idx > 0 && expected_offset == expected_size`, call `let _ = msg_tx.send(DownloadWriterMsg::Eof).await;`, and return `Ok(true)`.
  5. Outside the inner block (`msg_tx` is now dropped): match the inner result:
     - `Err(err)` → `let _ = writer_handle.await; return Err(err);` (guarantees temp-file unlink completes synchronously before returning).
     - `Ok(false)` → await `writer_handle` and surface its real decompression/IO error (`Ok(Err(e)) => Err(OutputDownloadError::Other(e))`, `Err(je) => Err(OutputDownloadError::Other(anyhow::anyhow!(...)))`, `Ok(Ok(_)) => Err(OutputDownloadError::Other(anyhow::anyhow!("staging writer exited early")))`) — bypassing Step 4's post-EOF checks!
     - `Ok(true)` → await `writer_handle` and return `Ok(staged_path)` (surfacing any `anyhow::Error` as `OutputDownloadError::Other`).
- Add `download_action_outputs_staged`:
```rust
struct DownloadedActionOutputs {
    output_blobs: HashMap<String, Vec<u8>>,
    staged_output_files: HashMap<String, PathBuf>,
    bytes_downloaded: u64,
    bwob_bytes_avoided: u64,
}

async fn download_action_outputs_staged(
    cas_pool: &CasChannelPool,
    result: &ActionResult,
    mut preloaded: HashMap<String, Vec<u8>>,
    omit_stub_eligible: bool,
    staging_dir: &Path,
    tracker: &SharedStagedTracker,
) -> Result<DownloadedActionOutputs, OutputDownloadError>
```
  - Deduplicates `result.outputs` identically to `download_action_outputs` (respecting `omit_stub_eligible` and `bwob_bytes_avoided`).
  - Accumulates `bytes_downloaded` by summing `expected_size` once per unique non-stub output across both `output_blobs` (inline `preloaded`) and `staged_output_files` (CAS downloads).
  - Inline blobs found in `preloaded` (already `<= 256 KiB` in RAM) go into `output_blobs` after verifying `data.len() as u64 == expected_size`.
  - All remaining non-inline digests spawn up to `MAX_CONCURRENT_CAS_TRANSFERS` tasks in a `JoinSet` calling `download_verified_blob_to_file(&cas_pool.next_client(), &digest, expected_size, staging_dir, Some(tracker))`, collecting into `staged_output_files`.
- Wire UDS protocol & `execute_remote_pipeline` (preserving 100% backward compatibility when `output_staging_dir == None`):
  - `DaemonRequest::ExecuteRemote` (`:154`): add `#[serde(default)] output_staging_dir: Option<PathBuf>,`.
  - `RemoteDaemonOutcomeWire::Completed` (`:276`): add `#[serde(default)] staged_output_files: HashMap<String, PathBuf>,` (preserves legacy JSON test `:13724`).
  - `RemoteDaemonOutcome::Completed` (`:401`): add `staged_output_files: HashMap<String, PathBuf>,` and `uds_claim_guard: Option<UdsClaimGuard>,`.
  - `RemotePipelineOutcome::Completed` (`:2966`): add `staged_output_files: HashMap<String, PathBuf>,` (including `staged_output_files: HashMap::new()` on the non-zero `exit_code` return at `:3922`).
  - `execute_remote_pipeline` (`:3239`): append `staging_target: Option<(&Path, &SharedStagedTracker)>` **after** `event_tx`:
    - When `staging_target` is `Some((dir, tracker))`: calls `download_action_outputs_staged(&cas_pool, &result, preloaded, omit_stub_eligible, dir, tracker)` on both AC-hit (`:3404`) and Executed (`:3858`) paths, assigning `stats.bytes_downloaded = dl.bytes_downloaded;` (so `MANY_RUSTS_TRACE_FILE` accurately counts staged CAS bytes at `:3416` and `:3871`!).
    - When `staging_target` is `None`: calls existing in-memory `download_action_outputs(&cas_pool, ...)` with `staged_output_files: HashMap::new()` — NEVER coerces `None` to `state.staging_dir` (preserves wire backward compatibility and unit test `:10388`!).
    - Update the 15 unit-test callers of `execute_remote_pipeline` (`:7373, :7415, :7455, :8157, :9532, :11412, :11457, :11894, :11939, :11969, :12031, :12699, :14105, :14139, :14170`) to pass `None` as the new final argument.
  - `handle_connection` `ExecuteRemote` arm (`:2286–2512`):
    - If `let Some(req_dir) = output_staging_dir`: resolve effective staging dir (`if req_dir.is_absolute() && std::fs::create_dir_all(&req_dir).is_ok() { req_dir } else { state.staging_dir.clone() }`), call `maybe_sweep_staging_dir(&state, &effective_dir)`.
    - Declare `let staged_tracker = SharedStagedTracker::new();` and `let _staged_guard = StagedFilesGuard { tracker: staged_tracker.clone() };` **strictly BEFORE** `pipeline_fut` so on UDS disconnect/abort `pipeline_fut` drops first, then `_staged_guard` drops and marks `closed = true` + unlinks all recorded files!
    - On `RemotePipelineOutcome::Completed`: capture `let has_staged_files = !staged_output_files.is_empty();` BEFORE moving `staged_output_files` into `ExecuteRemoteResult`, send `ExecuteRemoteResult` and any inline `output_blobs`; if `has_staged_files`, call `wait_for_uds_eof(&mut read_half).await;` BEFORE returning (holding `_staged_guard` alive until client drops `UdsClaimGuard` or exits, then `_staged_guard` unlinks any unclaimed files!).
  - `DaemonClient::execute_remote_streaming` (`:5764–5917`):
    - Append `output_staging_dir: Option<&Path>` **after** `on_event`; send `output_staging_dir: output_staging_dir.map(Path::to_path_buf)` in `DaemonRequest::ExecuteRemote`.
    - On `RemoteDaemonOutcomeWire::Completed`: read `output_blobs` if `output_blob_count > 0`; set `uds_claim_guard = (!staged_output_files.is_empty()).then_some(UdsClaimGuard { _stream: stream })` (keeping the UDS connection open until `wrap.rs` drops `uds_claim_guard`).
    - Update `DaemonClient::execute_remote` (`:5750`) and the 9 unit-test callers in `src/client/daemon.rs` (`:8044, :8066, :8085, :9978, :10018, :10359, :11100, :11601, :11622`) to pass `None` as the new final argument.

In `src/client/wrap.rs`:
- Pass `Some(&mapping.emit_root)` as `output_staging_dir` at both `dc.execute_remote_streaming` call sites (`:1878`, `:2146`).
- In `try_finalize_remote` (`:3494–3560`): destructure `staged_output_files` and `uds_claim_guard` from `RemoteDaemonOutcome::Completed`. When `result.exit_code == 0`:
  ```rust
  let mat_res = materialize_remote_outputs(
      &result,
      &output_blobs,
      &staged_output_files,
      mapping,
      client_env,
      dag_store,
      direct_dep_entries,
      pipelined_emitted,
      stream_stdio,
      emit_stubs,
      is_proc_macro_crate,
      dag_native_libs,
  );
  drop(uds_claim_guard);
  match mat_res { ... }
  ```
  (And on `result.exit_code != 0`, `drop(uds_claim_guard);` immediately before error handling.)
- Add helper `fn copy_staged_to_dest_atomic(staged_path: &Path, dest: &Path, is_executable: bool, unlink_staged: bool) -> anyhow::Result<()>`:
  - Opens `staged_path`, creates `NamedTempFile::new_in(dest_parent)`, copies via `std::io::copy(&mut src, &mut tmp)?`, flushes `tmp`, calls `set_permissions(0o755 / 0o644)`, persists to `dest`, and if `unlink_staged` does `let _ = fs::remove_file(staged_path);`.
- Update `materialize_remote_outputs` (`:5832–6030`):
  - Add `staged_output_files: &HashMap<String, PathBuf>` parameter (update `finalize_remote_success` `:6084` and 5 unit tests `:7936, :7957, :8246, :8285, :8354` to pass `&HashMap::new()`).
  - Extend `StagedContent<'a>` with `StagedFile { path: &'a Path, is_executable: bool }`.
  - **Pass 1 (validation & staging):**
    - Initialize `let mut staged_digest_uses: HashMap<&str, usize> = HashMap::new();`.
    - Iterate ALL `result.outputs` (keeping `pipelined_emitted` pushed into `staged` for Pass 3's `record_emitted_rmeta_pairs`!).
    - For non-stub outputs: check `output_blobs.get(&output.digest)` first; if absent, look up `staged_output_files.get(&output.digest)` (returning `MaterializeError::NotFound` if in neither):
      - Verify `meta = fs::symlink_metadata(staged_path)?`, `meta.file_type().is_file()`, and `meta.len() == output.size_bytes` (returning size-mismatch error otherwise).
      - If `output.rel_path.ends_with(".d")`: read bytes from `staged_path`, run `rewrite_dep_info_and_verify_env`, store `StagedContent::Real { data: Cow::Owned(...), is_executable }`.
      - Else: store `StagedContent::StagedFile { path: staged_path.as_path(), is_executable: output.is_executable }`, and if this entry is NOT the `pipelined_emitted` entry, increment `*staged_digest_uses.entry(output.digest.as_str()).or_insert(0) += 1;` (guaranteeing `staged_digest_uses` stays strictly 1-to-1 with Pass 2 even if a digest appeared in both maps).
  - **Pass 2 (disk persistence):**
    - Preserve the `pipelined_emitted` skip check (`:5915–5920`).
    - For `StagedContent::StagedFile { path, is_executable }`:
      - Create `dest_parent` via `fs::create_dir_all(dest_parent)?`.
      - Look up remaining count `rem = staged_digest_uses.get_mut(entry.digest)`:
        - If `*rem > 1`: decrement `*rem -= 1;` and call `copy_staged_to_dest_atomic(path, &dest, *is_executable, false)` (NEVER mutate permissions or rename while another output shares the digest!).
        - Else (`*rem <= 1`): set permissions on `path` (`fs::set_permissions(path, Permissions::from_mode(mode))?`) and attempt `fs::rename(path, &dest)`:
          - On `Ok(())`: done.
          - On `Err(e)` where `e.raw_os_error() == Some(libc::EXDEV)`: fall back to `copy_staged_to_dest_atomic(path, &dest, *is_executable, true)`.
          - On any other `Err(e)`: return `Err(MaterializeError::Other(e.into()))`.

### Steps
1. Add `Config::client_staging_dir()` in `src/config.rs`.
2. Add `sweep_stale_staging_files`, `maybe_sweep_staging_dir`, `SharedStagedTracker`, `StagedFilesGuard`, `UdsClaimGuard`, `download_verified_blob_to_file`, and `download_action_outputs_staged` in `src/client/daemon.rs`.
3. Wire `output_staging_dir`, `staged_output_files`, and `uds_claim_guard` into `DaemonRequest::ExecuteRemote`, `RemoteDaemonOutcomeWire`, `RemoteDaemonOutcome`, `RemotePipelineOutcome`, `execute_remote_pipeline`, `handle_connection`, and `DaemonClient::execute_remote_streaming` (and update unit-test callers).
4. Update `src/client/wrap.rs` (`execute_remote_streaming` calls, `try_finalize_remote`, `copy_staged_to_dest_atomic`, `materialize_remote_outputs`, `finalize_remote_success`, and unit-test callers).
5. Add unit tests in `src/config.rs`, `src/client/daemon.rs`, and `src/client/wrap.rs`.

### Tests
- In `src/config.rs`:
  - `config_client_staging_dir_path`: verifies `client_staging_dir()` ends with `client/staging`.
- In `src/client/daemon.rs`:
  - `sweep_stale_staging_files_removes_dead_pid_and_preserves_live_pid`: creates `.mr-stage-99999999-dead`, `.mr-stage-<current_pid>-live`, and `unrelated.rlib`; verifies only dead-PID file is deleted.
  - `shared_staged_tracker_unlinks_late_recording_after_guard_drop`: drops `StagedFilesGuard`, verifies subsequent `tracker.record(...)` returns `false`.
  - `download_verified_blob_to_file_streams_and_cleans_up_on_digest_mismatch`: streams a valid blob to file (verifies exact bytes & `tracker` registration), and verifies corrupt/truncated streams unlink the temp staging file immediately.
  - `execute_remote_with_staging_dir_delivers_file_paths_and_cleans_unclaimed_on_guard_drop`: runs `execute_remote_streaming` with `Some(staging_dir)` on a `> 256 KiB` CAS output, verifies `staged_output_files` contains the verified path and `output_blobs` does NOT contain the large blob, leaves the file unclaimed, drops `uds_claim_guard`, and verifies the daemon unlinks the staged file.
- In `src/client/wrap.rs`:
  - `materialize_remote_outputs_renames_staged_file_and_handles_duplicate_digest_modes`: tests single-use staged file atomic rename (staged file consumed, mode applied), duplicate-digest outputs with differing `is_executable` (`0o755` vs `0o644` — both written cleanly without corrupting shared inode mode), and `.d` file staged path rewriting.

### Done When
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1b): stream client CAS downloads to staging files with file-backed UDS handoff`

---

## Phase 7c1b.3 — Streaming BwoB Stub Hydration (`hydrate_stub_from_file`)

### Goal
Replace in-memory BwoB stub hydration (`hydrate_stub_atomic` + full-blob `ActiveBlob.buf` + `finish_and_hydrate_blob`) with file-backed off-executor streaming decompression into staging files and zero-copy `hydrate_stub_from_file`, wired with `SharedStagedTracker` cancellation cleanup in `DaemonRequest::HydrateStubs`.

### Edit
- `src/stub.rs`
- `src/client/daemon.rs`

### Contracts

In `src/stub.rs`:
```rust
/// Atomically replaces an on-disk BwoB stub at `stub_path` using an already-downloaded,
/// digest-verified staged file at `staged_path` without loading the blob into RAM.
///
/// Returns `Ok(false)` without consuming `staged_path` if `stub_path` was already hydrated.
/// When `consume_staged` is `true`, prefers `fs::rename(staged_path, stub_path)` (setting
/// permissions + preserving `orig_mtime` first) and falls back to streaming copy + unlink on
/// `EXDEV`. When `consume_staged` is `false` (multiple stubs share the same digest), streams
/// via `std::io::copy` into a `NamedTempFile` in `stub_path`'s parent directory and leaves
/// `staged_path` intact.
pub fn hydrate_stub_from_file(
    stub_path: &Path,
    expected: &StubMetadata,
    staged_path: &Path,
    verified_digest: &str,
    consume_staged: bool,
) -> anyhow::Result<bool>;
```
Exact invariants of `hydrate_stub_from_file`:
1. Validates `verified_digest == expected.digest`, `staged_meta = fs::symlink_metadata(staged_path)?`, `staged_meta.file_type().is_file()`, and `staged_meta.len() == expected.size_bytes`.
2. Runs the exact same on-disk stub checks as `hydrate_stub_atomic` (`symlink_metadata`, `is_file`, `STUB_FILE_LEN`, `orig_mtime`, `read_bounded_stub_candidate`, `decode_stub`, `on_disk.digest == expected.digest`), returning `Ok(false)` without touching `staged_path` if `stub_path` is already hydrated.
3. When `consume_staged == true`:
   - Opens `staged_path` with `fs::OpenOptions::new().write(true).open(staged_path)?`, calls `set_permissions(0o755 / 0o644)` and `set_times(FileTimes::new().set_modified(orig_mtime))`, and **explicitly drops the file handle** before `fs::rename(staged_path, stub_path)`.
   - On `Err(e)` where `e.raw_os_error() == Some(libc::EXDEV)`: reopens `staged_path` for read, streams `std::io::copy` into `NamedTempFile::new_in(normalized_parent(stub_path))` → `flush` → `set_permissions` → `set_times` → `persist(stub_path)` → `let _ = fs::remove_file(staged_path);`.
4. When `consume_staged == false`: always opens `staged_path` for read, streams `std::io::copy` into `NamedTempFile::new_in(normalized_parent(stub_path))` → `flush` → `set_permissions` → `set_times` → `persist(stub_path)` without removing `staged_path`.

In `src/client/daemon.rs`:
- Remove `#[cfg(test)]` from `CasChannelPool::from_single_channel` (now called by live `DaemonClient::hydrate_stubs_direct`).
- Replace `hydrate_stub_atomic` in top-level `use crate::stub::{ ... }` (`:43`) with `hydrate_stub_from_file` (avoiding unused-import warnings).
- Delete dead `finish_and_hydrate_blob` (`:5040–5073`).
- Add helper `fn hydrate_targets_from_staged_file(digest: &str, staged_path: &Path, group_targets: &[HydrateTarget]) -> anyhow::Result<(usize, u64)>`:
  - Wrap the loop in a closure `(|| -> anyhow::Result<(usize, u64)> { ... })()` (or arm a local `UnlinkOnDrop` guard on `staged_path`) so `let _ = std::fs::remove_file(staged_path);` executes unconditionally on **both** `Ok` (e.g. when the last target returned `Ok(false)` already-hydrated) AND any `?` `Err`!
  - Inside the loop over `(idx, target)` in `group_targets.iter().enumerate()`: set `consume_staged = idx + 1 == group_targets.len()`, call `hydrate_stub_from_file(&target.path, &target.stub, staged_path, digest, consume_staged)?`, and tally `(count, bytes_total)`.
- Update `hydrate_targets_via_cas` (`:5075–5402`):
```rust
async fn hydrate_targets_via_cas(
    cas_pool: &CasChannelPool,
    batch_unsupported: bool,
    staging_dir: &Path,
    tracker: Option<&SharedStagedTracker>,
    targets: &[HydrateTarget],
) -> Result<(HydrateOutcome, bool), OutputDownloadError>
```
  - **Batch path (`batch_download_blobs`):**
    - Uses `let mut client = cas_pool.next_client();`.
    - Replaces `ActiveBlob.buf: Vec<u8>` with a per-blob off-executor writer task spawned via the shared `spawn_staging_file_writer` helper (`msg_tx: mpsc::Sender<DownloadWriterMsg>`, `writer_handle: JoinHandle<anyhow::Result<PathBuf>>`, `received_bytes: u64`, `digest`, `expected_size`, `targets`).
    - Before sending `DownloadWriterMsg::Chunk { zstd_data, raw_len }`: validate `raw_len <= CHUNK_SIZE_BYTES` and `blob.received_bytes.checked_add(raw_len as u64).is_some_and(|n| n <= blob.expected_size)` (replacing the old in-memory `decompress_chunk` + `blob.buf.len()` check).
    - Wrap the stream-processing loop in an inner `async` block (or helper) taking `&mut active: Option<ActiveBlob>` so on ANY early error or unexpected EOF while `active` is `Some`, a single cleanup block executes:
      ```rust
      if let Some(ActiveBlob { msg_tx, writer_handle, .. }) = active.take() {
          drop(msg_tx);
          let _ = writer_handle.await;
      }
      ```
    - Whenever `blob.msg_tx.send(DownloadWriterMsg::Chunk { .. }).await` returns `Err(_)` (the blocking writer exited early with a decompression/IO/digest error): destructure `let ActiveBlob { msg_tx, writer_handle, .. } = active.take().expect("active"); drop(msg_tx);` and await `writer_handle` to **surface** the underlying `anyhow::Error` (`Ok(Err(e)) => Err(OutputDownloadError::Other(e))`, `Err(je) => Err(OutputDownloadError::Other(anyhow::anyhow!(...)))`) instead of masking it!
    - When `received_bytes == blob.expected_size`: destructure `let ActiveBlob { digest, targets, msg_tx, writer_handle, .. } = active.take().expect("active");`, call `let _ = msg_tx.send(DownloadWriterMsg::Eof).await; drop(msg_tx);`, await `writer_handle` → `staged_path` (surfacing any `anyhow::Error` as `OutputDownloadError::Other`), then run `spawn_blocking(move || hydrate_targets_from_staged_file(&digest, &staged_path, &targets))` to hydrate all targets for that digest and tally `(hydrated_count, hydrated_bytes)`.
  - **Fallback path (`use_fallback == true`):**
    - Spawns up to `MAX_CONCURRENT_CAS_TRANSFERS` tasks using `cas_pool.next_client()`, calling `download_verified_blob_to_file(&client, &digest, expected_size, &staging_dir_c, tracker_c.as_ref()).await`, and on `Ok(staged_path)` runs `spawn_blocking(move || hydrate_targets_from_staged_file(&digest, &staged_path, &group_targets))`.
- Update `handle_connection` `HydrateStubs` arm (`:2578–2666`):
  - Declare `let staged_tracker = SharedStagedTracker::new();` and `let _staged_guard = StagedFilesGuard { tracker: staged_tracker.clone() };` **strictly BEFORE** `hydrate_fut` (so on UDS disconnect/cancellation `hydrate_fut` drops first, then `_staged_guard` marks `closed = true` and unlinks any recorded files!).
  - Pass `(&cas_pool, batch_unsupported, &state.staging_dir, Some(&staged_tracker), &targets)` into `hydrate_targets_via_cas`.
- Update `DaemonClient::hydrate_stubs_direct` (`:5998–6028`):
  - Wrap connected `channel` in `let cas_pool = CasChannelPool::from_single_channel(0, channel);` and create `let staging_tmp = tempfile::tempdir().context("failed to create direct hydrate staging dir")?;`.
  - Call `hydrate_targets_via_cas(&cas_pool, false, staging_tmp.path(), None, targets).await` (leaving `staging_tmp` alive through the call so `TempDir::drop` cleans up automatically).

### Steps
1. Implement `hydrate_stub_from_file` and its unit test in `src/stub.rs`.
2. Update imports, remove `finish_and_hydrate_blob`, add `hydrate_targets_from_staged_file`, and refactor `hydrate_targets_via_cas`, `handle_connection` (`HydrateStubs`), and `DaemonClient::hydrate_stubs_direct` in `src/client/daemon.rs`.
3. Add unit tests in `src/client/daemon.rs`.

### Tests
- In `src/stub.rs`:
  - `hydrate_stub_from_file_consumes_and_preserves_mtime_and_shared_copy`: tests `consume_staged = true` (staged file consumed, `orig_mtime` and `0o755` preserved), `consume_staged = false` (staged file retained for second target), already-hydrated `Ok(false)` (staged file retained), and digest/length mismatch errors.
- In `src/client/daemon.rs`:
  - `hydrate_targets_via_cas_streams_batch_and_fallback_with_zero_leaked_staging_files`: exercises both `BatchDownloadBlobs` and `DownloadBlob` fallback (`batch_unsupported = true`) across a `> 1 MiB` stub and two stubs sharing one digest; asserts exact hydrated bytes, preserved mtimes, and zero `.mr-stage-*` files remaining in `staging_dir`; also exercises a corrupt-chunk / mid-blob-EOF error on `BatchDownloadBlobs` asserting clean error surfacing and zero leaked `.mr-stage-*` files.

### Done When
- `cargo test --lib stub::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1b): stream BwoB stub hydration through staged files`

---

## Phase 7c1b.4 — End-to-End Streaming CAS Verification Suite

### Goal
Add a dedicated end-to-end integration test suite exercising the complete M7c-1a + M7c-1b streaming CAS pipeline across worker, coordinator, client daemon, and `rustc` wrapper.

### Edit
- `tests/m7c1_streaming_cas_e2e.rs`

### Contracts & Tests

Create `tests/m7c1_streaming_cas_e2e.rs` reusing the cluster test harness pattern from `tests/m7_trace_profiler_e2e.rs` (which already includes `"MANY_RUSTS_TRACE_FILE"` in `SANITIZED_ENV_VARS` and does NOT hardcode `MANY_RUSTS_BWOB=0` in `many_rusts_command`, adding `"MANY_RUSTS_CLIENT_CAS_POOL_SIZE"` to `SANITIZED_ENV_VARS`) with 6 end-to-end tests:
1. **`m7c1_e2e_large_rlib_over_8mib_streams_end_to_end_with_hot_cache_disabled`:**
   - Starts coordinator with `hot_cache_max_bytes: 0` (forcing coordinator disk-read streaming), a worker, and client daemon with `bwob = false`, `speculative_hedge_delay_ms = 0`, `cgu_sharding = false`, and `MANY_RUSTS_TRACE_FILE` set (proving remote execution rather than silent local fallback).
   - Builds a Cargo library crate embedding a `9.5 MiB` pseudo-random file via `pub static PAYLOAD: &[u8] = include_bytes!("payload.bin"); pub fn payload_len() -> usize { PAYLOAD.len() }` (ensuring the `9.5 MiB` payload lands in the `.rlib` object without duplicating into `.rmeta`).
   - Asserts remote compilation succeeds (`trace` record for the lib crate has `outcome == "remote_miss"` and `bytes_downloaded > 9 * 1024 * 1024`), the materialized `.rlib` exists in `target/debug/deps` and is `> 9 MiB`, a dependent binary compiles and prints `9961472`, and **zero** `.mr-stage-*` files remain in `target/debug/deps` or `client/staging`.
2. **`m7c1_e2e_bwob_large_stub_hydration_streams_and_preserves_mtime`:**
   - Builds the same `9.5 MiB` crate with BwoB enabled (`bwob = true`), locates the 108-byte `.rlib` stub under `target/bwob/debug/deps`, backdates its mtime (e.g. `-60s`, matching `tests/m6b1_bwob_e2e.rs:1411`), runs `many-rusts hydrate`, and asserts the hydrated `.rlib` is `> 9 MiB` with identical backdated mtime and zero leftover `.mr-stage-*` files.
3. **`m7c1_e2e_legacy_coordinator_download_blob_fallback_hydrates_large_stub`:**
   - Runs a mock `CasService` returning `Code::Unimplemented` on `BatchDownloadBlobs` while serving `DownloadBlob` chunks for a `> 2 MiB` blob; hydrates via daemon `HydrateStubs` and via `DaemonClient::hydrate_stubs_direct`, asserting both succeed with zero leftover `.mr-stage-*` files.
4. **`m7c1_e2e_uds_disconnect_unlinks_unclaimed_staged_files_immediately`:**
   - Starts a real daemon and a mock coordinator whose `Execute` RPC streams `Completed` with a `> 256 KiB` CAS output (served by `DownloadBlob`). Calls `pub` `DaemonClient::execute_remote_streaming(..., Some(tmp_dir))`, asserts `RemoteDaemonOutcome::Completed { staged_output_files, uds_claim_guard, .. }` returns an existing staged file in `tmp_dir` with `uds_claim_guard.is_some()`, then `drop(uds_claim_guard)` without renaming the file and polls up to 2s asserting the daemon unlinks the staged file immediately.
5. **`m7c1_e2e_daemon_startup_sweeps_dead_pid_staging_orphans`:**
   - Pre-populates `client/staging` with `.mr-stage-99999999-orphan` (dead PID) and `.mr-stage-<current_pid>-live` (live PID), starts a real daemon pointed at that data dir, and polls up to 2s (since startup sweep runs in `spawn_blocking`) asserting `!orphan.exists()` while `live.exists()` remains true.
6. **`m7c1_e2e_cas_pool_size_config_and_env_forwarded_on_daemon_spawn`:**
   - Runs a tiny TCP connection-counting proxy in front of the mock/real coordinator so the test directly observes how many CAS pool connections the spawned daemon opens (`2` vs default `4`):
     - Sub-case A: invokes `MANY_RUSTS_BIN` (`env!("CARGO_BIN_EXE_many-rusts")`) with `[client] cas_pool_size = 2` in `config.toml`, runs a Cargo build, asserts remote execution succeeds and total TCP connections opened by the daemon match `cas_pool_size = 2` (specifically `<= 4` total: control + main + 2 CAS channels, strictly `< 6` that default pool size `4` would open), then shuts down the daemon cleanly.
     - Sub-case B: with a fresh daemon socket/env (no `[client] cas_pool_size` in TOML), invokes `MANY_RUSTS_BIN` with `.env("MANY_RUSTS_CLIENT_CAS_POOL_SIZE", "2")`, runs a Cargo build, asserts remote execution succeeds cleanly, then shuts down the daemon.
     - Sub-case C: invokes a `MANY_RUSTS_BIN` subprocess with `.env("MANY_RUSTS_CLIENT_CAS_POOL_SIZE", "0")` (never mutating test-process env with `std::env::set_var`) and asserts non-zero exit with a config validation error.

### Steps
1. Create `tests/m7c1_streaming_cas_e2e.rs` implementing all 6 E2E tests.
2. Run `cargo test --test m7c1_streaming_cas_e2e`, full `cargo test`, and `cargo clippy --all-targets -- -D warnings` on `precision-5770-vm`.

### Done When
- `cargo test --test m7c1_streaming_cas_e2e` passes (6/6).
- Full `cargo test` passes across all unit and E2E suites.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7c-1b): add end-to-end streaming CAS, staging cleanup, and hydration tests`
