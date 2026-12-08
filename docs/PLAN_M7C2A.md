# Plan: Milestone 7c-2a — Coordinator Cut-Through Live Upload Relay (Proto, Coordinator & Worker)

## Summary

Milestone 7c-2a implements the complete production coordinator cut-through live upload relay across proto, coordinator, and worker: an additive bidirectional `CasService::UploadBlobLive` RPC (`REGISTERED` on chunk 0, `COMMITTED` on BLAKE3 commit), a coordinator in-flight `LiveUploadRegistry` that tees compressed chunks directly to awaiting `DownloadBlob`/`BatchDownloadBlobs` readers with bounded `8 MiB` ring buffering, slow-reader disk failover (`CasWriter::tmp_path()` + `ENOENT` committed-CAS fallback), sanitized `Status::data_loss` abort propagation, and bounded same-FS worker background staging (`work_dir/.upload-staging`) so uncached non-BwoB outputs emit overlapped `JobCompleted` right after chunk-0 `REGISTERED` ack while uploads finish asynchronously. Milestone 7c-2b adds the dedicated multi-process E2E integration suite (`tests/m7c2_live_upload_relay_e2e.rs`) directly against the compiled M7c-2a API.

## Prerequisites

- Base commit: `main` at `69a1ba4` (includes M7a, M7b, `MANY_RUSTS_TRACE_FILE`, M7c-1a, M7c-1b, and M7e-1a).
- Remote build/test host: `precision-5770-vm` (or `big-server-vm` with `RUSTC_WRAPPER="" ~/.cargo/bin/cargo`). Never run `cargo` locally on `ragnarok`.
- No new external crate dependencies are required.

## Read First

- [docs/DESIGN_COLD_BUILDS.md](DESIGN_COLD_BUILDS.md) — §3.3 (M7c-2), §4 (D4), §6 (Milestone 7c-2)
- [proto/many_rusts.proto](../proto/many_rusts.proto) — `BlobChunk`/`UploadBlobResponse` (`:91–104`), `CasService` (`:139–147`)
- [src/cas.rs](../src/cas.rs) — `CasWriter` (`:130–208`), `CasStore::pin_with_size` (`:334–370`), `adaptive_zstd_level`/`compress_chunk_level` (`:688–701`), `spawn_stream_encode_file_chunks` (`:817–980`)
- [src/action_key.rs](../src/action_key.rs) — `request_is_proc_macro` (`:81`)
- [src/coordinator/state.rs](../src/coordinator/state.rs) — `CoordinatorState` (`:190–247`)
- [src/coordinator/service.rs](../src/coordinator/service.rs) — `verify_and_pin_outputs` (`:82–92`), `should_skip_action_cache` (`:240–254`), `CasServiceImpl` (`:373–618`), `BlobStreamSource`/`BlobChunkSink`/`prepare_blob_stream_source`/`stream_blob_source` (`:620–746`), `ActiveBlobUpload` (`:748–899`), `run_execute_task` `JobEvent::Completed` (`:2600–2730`, `verify_and_pin_outputs` at `:2655`)
- [src/worker/executor.rs](../src/worker/executor.rs) — `OutputUploader` (`:27–63`), main output upload (`:1526–1545`)
- [src/worker/runner.rs](../src/worker/runner.rs) — `WorkerCasPool`/`GrpcOutputUploader` (`:75–245`), session shutdown (`while job_tasks.join_next` at `:1561`), `run_assigned_job` (`:2074`, `let manifest = req.input_manifest` at `:2212`, `GrpcOutputUploader` construction at `:2274`), unit tests (`:4401`, `:5644`, `:5813`)
- [src/worker/sandbox.rs](../src/worker/sandbox.rs) — `SandboxManager` (`:20–174`), `MaterializedSandbox::drop` (`:38–43`)

## What It Is, and What It Is Not

**What works when done:**
- Additive bidirectional `CasService::UploadBlobLive(stream BlobChunk) returns (stream UploadBlobLiveAck)` RPC (`REGISTERED` after chunk 0, `COMMITTED` on BLAKE3 commit), with transparent fallback to legacy `UploadBlob` on `Code::Unimplemented` (cached on `WorkerCasPool::live_upload_supported`).
- Coordinator in-flight `LiveUploadRegistry` on `CoordinatorState` (with `pub fn` inspection methods for integration tests) enforcing all 6 safety invariants from `DESIGN_COLD_BUILDS.md` §3.3:
  1. Committed CAS checked first (`prepare_blob_stream_source` pins committed CAS before consulting `live_uploads`, with a single CAS re-check on `live_uploads` miss to close the commit TOCTOU window).
  2. Overlapped `JobCompleted` emitted only after chunk-0 `REGISTERED` ack for every output.
  3. Overlapped completion strictly restricted to uncached, materialized actions (`should_skip_action_cache(&req) && !req.omit_output_blobs`); cached actions and BwoB stub actions always commit to CAS before `JobCompleted` and Action Cache write.
  4. Worker hardlinks/moves files from `sandbox.emit_dir` into a bounded same-FS staging area (`sandbox_mgr.work_dir.join(".upload-staging")`, capped by concurrency and total staged bytes) before releasing the compute slot and deleting `sandbox`, with awaited abort + unlink on session disconnect/shutdown.
  5. Bounded `8 MiB` in-memory compressed-chunk ring per active upload: fast LAN uploaders never block on slow WiFi readers; lagging readers fail over seamlessly to reading remaining chunks from `CasWriter::tmp_path()` on disk, handle `ENOENT` (re-opening committed CAS under a pin on `Committed` or returning sanitized `Status::data_loss` on `Aborted`), and never treat truncated EOF as completion.
  6. Client downloads remain 100% transparent (zero client code changes required) and still verify incremental BLAKE3 + clean EOF; sanitized `Status::data_loss` triggers clean local fallback without matching `is_transport_status` or evicting the client's healthy 4-channel CAS pool.
- Full unit test coverage across `action_key`, `coordinator::state`, `coordinator::service` (including cut-through, disk failover, deterministic `ENOENT` committed-CAS fallback, 0-byte blob, and sanitized abort), `worker::executor`, and `worker::runner`.

**What is out of scope:**
- Multi-process end-to-end integration suite (`tests/m7c2_live_upload_relay_e2e.rs`) → **M7c-2b** (drafted immediately against the compiled M7c-2a API).
- Opt-in direct LAN worker-to-client fetch (`--cas-listen`, HMAC tokens, `DirectBlobHint`) → **M7c-3**.
- Cross-arch LLVM bitcode CGU broker & execution → **M7e-1b / M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D4** | Split CAS improvements into streaming (`M7c-1a/1b`), coordinator cut-through relay via bidi `UploadBlobLive` (`M7c-2a/2b`), and opt-in direct LAN fetch (`M7c-3`). |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5 (#2): CAS pipeline order `M7c-1 → M7c-2 → M7c-3` approved.

## Versions

No new external crate dependencies are added in Milestone 7c-2a.

## Phase Dependency Graph

```text
  Phase 7c2a.1 (proto/many_rusts.proto, src/cas.rs, src/action_key.rs,
                src/coordinator/service.rs [stub], 33 mock CasService impls across 11 files)
         │
         ├──────────────────────────────────┐
         ▼                                  ▼
  Phase 7c2a.2                       Phase 7c2a.3
  (src/coordinator/state.rs,         (src/worker/executor.rs,
   src/coordinator/service.rs)        src/worker/runner.rs)
```

- **Phases 7c2a.2 (coordinator)** and **7c2a.3 (worker)** have strictly disjoint **Edit** lists and run **in parallel** after Phase 7c2a.1.

---

## Phase 7c2a.1 — Additive `UploadBlobLive` Proto RPC, Shared `should_skip_action_cache` & `CasWriter::tmp_path()`

### Goal
Add `CasService::UploadBlobLive` + `UploadBlobLiveAck` to `proto/many_rusts.proto`, expose `CasWriter::tmp_path()`, move `should_skip_action_cache` to `pub fn` in `src/action_key.rs`, and update all 34 `impl CasService` blocks (1 production + 33 test mocks across 12 files) so the workspace compiles and passes cleanly before parallel coordinator/worker implementation.

### Edit
- `proto/many_rusts.proto`
- `src/cas.rs`
- `src/action_key.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/client/hydrate.rs`
- `src/client/wrap.rs`
- `src/worker/runner.rs`
- `tests/m6b1_bwob_e2e.rs`
- `tests/m6b2_bwob_durability_e2e.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m7a_out_dir_hygiene_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`

### Contracts

In `proto/many_rusts.proto` (under `CasService` `:139–147`, keeping `PROTOCOL_VERSION = 1`):
```protobuf
enum UploadBlobLiveStage {
  UPLOAD_BLOB_LIVE_STAGE_UNSPECIFIED = 0;
  UPLOAD_BLOB_LIVE_STAGE_REGISTERED = 1;
  UPLOAD_BLOB_LIVE_STAGE_COMMITTED = 2;
}

message UploadBlobLiveAck {
  UploadBlobLiveStage stage = 1;
  string digest = 2;
  uint64 committed_bytes = 3; // populated on COMMITTED
}
```
And inside `service CasService`:
```protobuf
  rpc UploadBlobLive(stream BlobChunk) returns (stream UploadBlobLiveAck);
```

In `src/cas.rs`:
- Add getter on `CasWriter` (`:130–208`):
  ```rust
  pub fn tmp_path(&self) -> &Path {
      &self.tmp_path
  }
  ```

In `src/action_key.rs`:
- Move `should_skip_action_cache` from `src/coordinator/service.rs:240–254` to `pub fn should_skip_action_cache(req: &ExecuteRequest) -> bool` in `src/action_key.rs`, and import/call it from `src/coordinator/service.rs`.
- Add `pub fn should_allow_overlapped_upload(req: &ExecuteRequest) -> bool`:
  ```rust
  /// Overlapped live upload (`M7c-2`) is strictly restricted to uncached, materialized
  /// outputs (`!req.omit_output_blobs`): cached actions must commit to CAS before AC write,
  /// and BwoB stub actions (`omit_output_blobs = true`) are not downloaded by the client and
  /// could race downstream dependent crates' `FindMissingBlobs` if not yet committed.
  pub fn should_allow_overlapped_upload(req: &ExecuteRequest) -> bool {
      should_skip_action_cache(req) && !req.omit_output_blobs
  }
  ```

In all **34** `impl CasService` blocks (`src/coordinator/service.rs` + 33 test mocks across `daemon.rs` [19], `hydrate.rs` [1], `wrap.rs` [1], `runner.rs` [4], and the 7 E2E test files [8]):
- Add (using `crate::proto::...` inside `src/` and `many_rusts::proto::...` inside `tests/`):
  ```rust
  type UploadBlobLiveStream =
      tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

  async fn upload_blob_live(
      &self,
      _request: tonic::Request<tonic::Streaming<BlobChunk>>,
  ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
      Err(tonic::Status::unimplemented("UploadBlobLive not implemented"))
  }
  ```

### Steps
1. Add `UploadBlobLiveStage`, `UploadBlobLiveAck`, and `rpc UploadBlobLive` to `proto/many_rusts.proto`.
2. Add `CasWriter::tmp_path()` in `src/cas.rs`.
3. Move `should_skip_action_cache` and add `should_allow_overlapped_upload` (+ unit test) in `src/action_key.rs`, updating `src/coordinator/service.rs`.
4. Add `upload_blob_live` stub to `CasServiceImpl` and all 33 test mock `impl CasService` blocks.

### Tests
- In `src/action_key.rs`:
  - `should_allow_overlapped_upload_gates_on_uncached_and_non_bwob`: verifies `true` for `ClientVirtualSysroot` non-proc-macro binary (`omit_output_blobs = false`) and `no_cache = true` non-BwoB builds; verifies `false` for cached `.rlib`, cached proc-macro, and `no_cache = true` with `omit_output_blobs = true`.

### Done When
- `cargo test --lib cas::tests` passes.
- `cargo test --lib action_key::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes (verifying all 34 `impl CasService` blocks compile cleanly).

### Commit
`feat(m7c-2a): add UploadBlobLive proto RPC, CasWriter::tmp_path, and shared overlap predicate`

---

## Phase 7c2a.2 — Coordinator Live Upload Registry, `UploadBlobLive` RPC & Slow-Reader Disk Failover

### Goal
Implement the coordinator in-flight `LiveUploadRegistry`, bidirectional `CasServiceImpl::upload_blob_live`, cut-through `BlobStreamSource::Live` streaming across `download_blob` & `batch_download_blobs` (committed CAS first with TOCTOU re-check, `8 MiB` non-blocking chunk ring, slow-reader failover to `CasWriter::tmp_path()` + `ENOENT` committed-CAS fallback + sanitized `Status::data_loss` abort propagation), and live-aware output verification for uncached non-BwoB jobs.

### Edit
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Contracts

In `src/coordinator/state.rs`:
```rust
pub const LIVE_UPLOAD_RING_MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum LiveUploadTerminal {
    Committed,
    Aborted(String),
}

#[derive(Debug)]
pub enum LiveReadStep {
    /// Next chunk is available directly in the bounded in-memory ring.
    RingChunk(BlobChunk),
    /// Reader lagged behind `ring_start_offset` (or already entered disk failover); fail over
    /// to `tmp_path` up to `written_bytes`.
    FailoverToDisk {
        written_bytes: u64,
        terminal: Option<LiveUploadTerminal>,
    },
    /// Reader is caught up to `written_bytes` while upload is still running; wait on `notified`.
    WaitForMore,
    /// Upload committed and all bytes (including chunk 0 for 0-byte blobs) have been delivered.
    DoneCommitted,
    /// Upload aborted before delivering all bytes.
    Aborted(String),
}

struct LiveUploadInner {
    ring: VecDeque<BlobChunk>,
    ring_bytes: usize,
    ring_start_offset: u64,
    written_bytes: u64,
    terminal: Option<LiveUploadTerminal>,
}

pub struct LiveUploadEntry {
    pub upload_id: u64,
    pub digest: String,
    pub total_size: u64,
    pub tmp_path: PathBuf,
    inner: Mutex<LiveUploadInner>,
    notify: tokio::sync::Notify,
}

#[derive(Default)]
pub struct LiveUploadRegistry {
    next_id: AtomicU64,
    active: Mutex<HashMap<String, Arc<LiveUploadEntry>>>,
}
```
- Implement manual `std::fmt::Debug` for `LiveUploadEntry` and `LiveUploadRegistry` omitting `zstd_data` payload bytes (matching `CasWriter` at `src/cas.rs:140–149` and satisfying `#[derive(Debug)]` on `CoordinatorState`).
- Add `pub live_uploads: Arc<LiveUploadRegistry>` to `CoordinatorState` (initialized in `CoordinatorState::with_crates_io_fetcher`).
- Exact **`pub fn`** methods on `LiveUploadRegistry` & `LiveUploadEntry` (all `pub fn` so both `service.rs` and `tests/` integration tests can inspect them cleanly):
  - `pub fn register(&self, digest: String, total_size: u64, tmp_path: PathBuf, mut chunk0: BlobChunk) -> Arc<LiveUploadEntry>`:
    - Allocates `upload_id = self.next_id.fetch_add(1, Ordering::Relaxed)`.
    - Clears `chunk0.session_id`. Initializes `LiveUploadInner` with `ring = VecDeque::from([chunk0])`, `ring_bytes = chunk0_zstd_len`, `ring_start_offset = 0`, `written_bytes = chunk0_raw_len as u64`, `terminal = None`.
    - Inserts via `self.active.lock().expect("live_uploads lock").insert(digest, Arc::clone(&entry))` (latest registration wins so retries replace stalled uploads; existing readers still hold `Arc<LiveUploadEntry>` to the older upload, and `mark_committed`/`mark_aborted` checks `e.upload_id == self.upload_id` before removing).
  - `pub fn get(&self, digest: &str) -> Option<Arc<LiveUploadEntry>>`: returns `self.active.lock().expect("live_uploads lock").get(digest).cloned()`.
  - `pub fn verify_active(&self, digest: &str, expected_size: u64) -> bool`: returns `true` iff `self.get(digest)` is `Some(e)` with `e.total_size == expected_size` and `!matches!(e.terminal_state(), Some(LiveUploadTerminal::Aborted(_)))`.
  - `pub fn terminal_state(&self) -> Option<LiveUploadTerminal>` (on `LiveUploadEntry`): returns `self.inner.lock().expect("live_upload inner lock").terminal.clone()`.
  - `pub fn notified(&self) -> tokio::sync::futures::Notified<'_>` (on `LiveUploadEntry`): returns `self.notify.notified()`.
  - `pub fn push_chunk(&self, mut chunk: BlobChunk, new_written_bytes: u64)` (on `LiveUploadEntry`):
    - Clears `chunk.session_id`. Under `self.inner.lock()`: sets `written_bytes = new_written_bytes`, pushes `chunk` onto `ring` and adds `chunk.zstd_data.len()` to `ring_bytes`, then while `ring_bytes > LIVE_UPLOAD_RING_MAX_BYTES && ring.len() > 1` pops front chunk, subtracts its `zstd_data.len()` from `ring_bytes`, and updates `ring_start_offset = ring.front().map_or(new_written_bytes, |c| c.offset)`. Drops lock and calls `self.notify.notify_waiters()`.
  - `pub fn mark_committed(&self, registry: &LiveUploadRegistry)` (on `LiveUploadEntry`): under `self.inner.lock()` sets `terminal = Some(LiveUploadTerminal::Committed)`; drops inner lock; under `registry.active.lock()` removes `self.digest` iff `active.get(&self.digest).is_some_and(|e| e.upload_id == self.upload_id)`; calls `self.notify.notify_waiters()`.
  - `pub fn mark_aborted(&self, registry: &LiveUploadRegistry, reason: String)` (on `LiveUploadEntry`): under `self.inner.lock()` sets `terminal = Some(LiveUploadTerminal::Aborted(reason))` (only if `terminal.is_none()`); drops inner lock; under `registry.active.lock()` removes `self.digest` iff `active.get(&self.digest).is_some_and(|e| e.upload_id == self.upload_id)`; calls `self.notify.notify_waiters()`.
  - `pub fn poll_chunk_or_state(&self, next_offset: u64, chunk0_sent: bool, force_disk_failover: bool) -> LiveReadStep` (on `LiveUploadEntry`, exact precedence):
    1. If `let Some(LiveUploadTerminal::Aborted(ref reason)) = guard.terminal`: return `LiveReadStep::Aborted(reason.clone())`.
    2. If `self.total_size == 0`:
       - If `!chunk0_sent`: return `LiveReadStep::RingChunk(guard.ring.front().expect("0-byte chunk0").clone())`.
       - Else if `matches!(guard.terminal, Some(LiveUploadTerminal::Committed))`: return `LiveReadStep::DoneCommitted`.
       - Else: return `LiveReadStep::WaitForMore`.
    3. If `next_offset == self.total_size`:
       - If `matches!(guard.terminal, Some(LiveUploadTerminal::Committed))`: return `LiveReadStep::DoneCommitted`.
       - Else: return `LiveReadStep::WaitForMore`.
    4. If `force_disk_failover || next_offset < guard.ring_start_offset`:
       - Return `LiveReadStep::FailoverToDisk { written_bytes: guard.written_bytes, terminal: guard.terminal.clone() }`.
    5. Search `guard.ring` for a chunk with `c.offset == next_offset`:
       - If found: return `LiveReadStep::RingChunk(c.clone())`.
       - Else if `next_offset < guard.written_bytes`: return `LiveReadStep::FailoverToDisk { written_bytes: guard.written_bytes, terminal: guard.terminal.clone() }`.
       - Else if `matches!(guard.terminal, Some(LiveUploadTerminal::Committed))`: return `LiveReadStep::Aborted("live upload committed with truncated written_bytes".to_string())`.
       - Else: return `LiveReadStep::WaitForMore`.

In `src/coordinator/service.rs`:
1. **`CasServiceImpl::upload_blob_live`:**
   - Immediately creates `(out_tx, out_rx) = mpsc::channel::<Result<UploadBlobLiveAck, Status>>(4)`, spawns the upload driver task, and returns `Ok(Response::new(ReceiverStream::new(out_rx)))` **without awaiting chunk 0 first** (avoiding HTTP/2 response-header deadlocks and keeping Tokio threads non-blocking).
   - Inside the spawned driver task:
     - Awaits chunk 0 via `tokio::select! { biased; () = out_tx.closed() => return, msg = stream.message() => ... }`. Validates digest & `offset == 0` (matching `upload_blob`).
     - Spawns blocking `ActiveBlobUpload::start(&cas, &hot_cache, first_for_start)` + returns `(upload, tmp_path)` via `spawn_blocking` (no pre-CAS-check needed; `CasWriter::commit` deduplicates cleanly and Invariant #1 checks committed CAS first).
     - Registers `live_entry = state.live_uploads.register(digest.clone(), total_size, tmp_path, first_for_ring)` and arms a local RAII `LiveAbortOnDrop` guard (which calls `live_entry.mark_aborted(&state.live_uploads, reason)` on drop unless disarmed on commit).
     - Immediately sends `UploadBlobLiveAck { stage: UploadBlobLiveStage::Registered as i32, digest: digest.clone(), committed_bytes: 0 }` on `out_tx`.
     - Streams remaining chunks over bounded `mpsc::channel(4)` to a `spawn_blocking` worker driving `ActiveBlobUpload::push_chunk` + `live_entry.push_chunk(chunk_for_ring, upload.expected_offset)` and `upload.commit(&hot_cache)` on EOF — while the async pump uses `tokio::select! { biased; ... }` against `out_tx.closed()` and `chunk_tx.closed()` on **both** `stream.message()` and `chunk_tx.send(...)` so client disconnect, full channel + early worker exit, or chunk validation error immediately tears down `ActiveBlobUpload` and triggers `LiveAbortOnDrop` without stalling.
     - On `Ok(UploadBlobResponse { committed_bytes, .. })`: pins session digest if `session_id` non-empty, calls `live_entry.mark_committed(&state.live_uploads)` (disarming `LiveAbortOnDrop`), and sends `UploadBlobLiveAck { stage: UploadBlobLiveStage::Committed as i32, digest, committed_bytes }` on `out_tx`.
     - On any error: records reason on `LiveAbortOnDrop` (marking `Aborted` immediately) and sends `Err(status)` on `out_tx`.
2. **`prepare_blob_stream_source` (`:648–672`):**
   - Check `state.cas.pin_with_size(&key, Duration::ZERO)` **STRICTLY FIRST** (Invariant #1: committed CAS always wins over live uploads).
   - On `Err(CasError::NotFound(_))`:
     - Check `if let Some(live) = state.live_uploads.get(digest)` → return `Ok(Some(BlobStreamSource::Live(live)))`.
     - **Commit-boundary TOCTOU re-check:** if `live_uploads.get(digest)` is `None`, re-check `state.cas.pin_with_size(&key, Duration::ZERO)` once (closing the exact window where `upload.commit` ran before `mark_committed` removed `digest` from `live_uploads`).
     - Only if the re-check ALSO returns `Err(CasError::NotFound(_))`: call `state.hot_cache.remove(digest)` and return `Ok(None)`.
3. **`stream_blob_source` (`:674–746`) — `BlobStreamSource::Live(entry)` arm:**
   - Add `async fn closed(&self)` on `BlobChunkSink<'_>` delegating to `tx.closed().await` on both `Single` and `Batch` arms, and race `tokio::select! { biased; () = sink.closed() => return Ok(false), () = notified => {} }` at all three `notified.await` wait points (`FailoverToDisk`, `WaitForMore`, and the `ENOENT` wait-for-terminal loop) so a disconnected client exits immediately and releases `disk_file`.
   - Helper `fn live_abort_status(digest: &str, reason: &str) -> Status`: logs `tracing::warn!(%digest, %reason, "live upload aborted during streaming download")` server-side and returns a **sanitized** `Status::data_loss(format!("live upload aborted for {digest}"))` (NEVER echoing raw `{reason}` so client `is_transport_status` never misclassifies worker h2/IO strings as CAS transport errors).
   - Helper `async fn stream_remaining_from_committed_cas(state: &CoordinatorState, digest: &str, next_offset: u64, expected_total_size: u64, sink: &BlobChunkSink<'_>) -> Result<Option<bool>, Status>` (note: `BlobChunkSink<'_>` is an `enum` with `async fn send_chunk(&self, chunk: BlobChunk) -> bool`):
     - Calls `state.cas.pin_with_size(&key, Duration::ZERO)`: returns `Ok(None)` on `Err(CasError::NotFound(_))`, and `Err(Status::internal(...))` on any other `CasError`.
     - Verifies `cas_size == expected_total_size` (returning `Err(Status::internal(...))` on mismatch).
     - Opens the pinned CAS file once (`Arc<std::fs::File>`), keeps `pin` alive until the loop exits, streams `[next_offset..expected_total_size]` in `CHUNK_SIZE_BYTES` blocks via `spawn_blocking` `FileExt::read_exact_at` + `compress_chunk_level(&raw, adaptive_zstd_level(expected_total_size))` (setting `digest`/`total_size` when `next_offset == 0`), returns `Ok(Some(false))` if `sink.send_chunk(chunk).await` returns `false`, and `Ok(Some(true))` on completion.
   - Loop with `next_offset: u64 = 0`, `chunk0_sent = false`, `in_disk_failover = false`, `disk_file: Option<Arc<std::fs::File>> = None`:
     - Register + enable `notified` **BEFORE** calling `entry.poll_chunk_or_state(next_offset, chunk0_sent, in_disk_failover)`.
     - `RingChunk(chunk)`: verify `chunk.offset == next_offset`, capture `let raw_len = chunk.raw_len as u64;`, move `chunk` directly into `if !sink.send_chunk(chunk).await { return Ok(false); }`, set `chunk0_sent = true`, advance `next_offset += raw_len`.
     - `FailoverToDisk { written_bytes, terminal }`:
       - Set `in_disk_failover = true`.
       - If `next_offset < written_bytes`:
         - Open `disk_file` (`Arc<std::fs::File>`) if `None` via `spawn_blocking(File::open(&entry.tmp_path))`.
         - **On `ErrorKind::NotFound` (`ENOENT`) opening `entry.tmp_path`:**
           1. Call `stream_remaining_from_committed_cas(state, &digest, next_offset, entry.total_size, &sink).await?`. If `Some(delivered)`, return `Ok(delivered)`.
           2. Otherwise loop creating and `enable()`ing a **fresh** `notified` BEFORE checking `entry.terminal_state()` until `Some(Committed)` (then call `stream_remaining_from_committed_cas(state, &digest, next_offset, entry.total_size, &sink).await?`, mapping `Ok(None)` to `Err(live_abort_status(&digest, "committed blob missing after rename"))`) or `Some(Aborted(reason))` (return `Err(live_abort_status(&digest, &reason))`).
         - Read `[next_offset..written_bytes]` in `CHUNK_SIZE_BYTES` blocks via `spawn_blocking` `FileExt::read_exact_at` + `compress_chunk_level(&raw, adaptive_zstd_level(entry.total_size))`, setting `digest`/`total_size` when `next_offset == 0`, sending via `sink.send_chunk(chunk).await` (returning `Ok(false)` on receiver drop), setting `chunk0_sent = true`, and advancing `next_offset`.
       - Else (`next_offset == written_bytes`): match `terminal`:
         - `Some(LiveUploadTerminal::Committed)` if `next_offset == entry.total_size`: return `Ok(true)`.
         - `Some(LiveUploadTerminal::Committed)`: return `Err(live_abort_status(&digest, "live upload committed with truncated written_bytes"))` (exhaustive arm).
         - `Some(LiveUploadTerminal::Aborted(reason))`: return `Err(live_abort_status(&digest, &reason))`.
         - `None`: `notified.await`.
     - `WaitForMore`: `notified.await`.
     - `DoneCommitted`: return `Ok(true)`.
     - `Aborted(reason)`: return `Err(live_abort_status(&digest, &reason))`.
4. **`run_execute_task` (`:2655`) — Overlapped uncached output verification:**
   - Extract `verify_and_pin_outputs_or_live(state: &CoordinatorState, outputs: &[OutputFile], allow_live: bool) -> Result<Vec<PinGuard>, CasError>`:
     - For each `output`: try `state.cas.pin(&key, CAS_PIN_GRACE)` first; on `Err(CasError::NotFound(_))` when `allow_live`:
       - If `state.live_uploads.verify_active(&output.digest, output.size_bytes)`: accept without error (live upload holds it until commit's `CAS_PIN_GRACE`).
       - **Commit-boundary TOCTOU re-check:** else re-try `state.cas.pin(&key, CAS_PIN_GRACE)?` once before returning `Err(CasError::NotFound)`.
   - Call with `allow_live = crate::action_key::should_allow_overlapped_upload(&req)` at `:2655`. All other callers keep strict `verify_and_pin_outputs`.

### Steps
1. Implement `LiveUploadRegistry`, `LiveUploadEntry`, `LiveUploadTerminal`, `LiveReadStep`, and manual `Debug` impls on `CoordinatorState` in `src/coordinator/state.rs`.
2. Implement `CasServiceImpl::upload_blob_live`, `BlobStreamSource::Live` in `prepare_blob_stream_source` + `stream_blob_source`, and `verify_and_pin_outputs_or_live` in `src/coordinator/service.rs`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

### Tests
- In `src/coordinator/state.rs`:
  - `live_upload_registry_ring_eviction_retry_override_and_abort_notification`: pushes `>= 10 MiB` of **incompressible** pseudorandom chunks into `LiveUploadEntry`, verifies `ring_bytes <= LIVE_UPLOAD_RING_MAX_BYTES`, `ring_start_offset > 0`, `poll_chunk_or_state(0, false, false)` returns `FailoverToDisk`, latest `register` wins on duplicate digest, and `mark_aborted` wakes waiting readers with `Aborted`.
- In `src/coordinator/service.rs`:
  - `upload_blob_live_cut_through_disk_failover_zero_byte_and_abort_status`:
    - Test A (cut-through): pauses `UploadBlobLive` after chunk 0 (`REGISTERED` ack received), starts `DownloadBlob` concurrently, receives chunk 0 immediately BEFORE chunk 1 is sent, sends remaining chunks, verifies `COMMITTED` ack + exact BLAKE3 parity.
    - Test B1 (incompressible `10 MiB` disk failover across commit): generates `10 MiB` incompressible pseudorandom bytes (10 × `1 MiB` chunks), gates chunk 9 behind a barrier, uploads chunks `0..9` (`9 MiB > 8 MiB` ring → chunk 0 evicted, `ring_start_offset > 0`), awaits `entry.notified()` until `FailoverToDisk { written_bytes: 9 MiB, terminal: None }`, **then** starts `DownloadBlob` (deterministically opening `tmp_path` and reading `[0..9 MiB]` while `terminal == None`), releases chunk 9 so upload commits, and verifies the open-fd failover finishes chunk 9 with exact `10 MiB` BLAKE3 parity.
    - Test B2 (deterministic `ENOENT` committed-CAS fallback): starts a fresh `10 MiB` incompressible upload with chunk 9 gated, uploads chunks `0..9`, captures `entry = state.live_uploads.get(&digest).unwrap()` BEFORE any reader opens `disk_file`, releases chunk 9 and awaits `COMMITTED` + asserts `!entry.tmp_path.exists()`, then drives `stream_blob_source(&state, digest, BlobStreamSource::Live(entry), BlobChunkSink::Single(&tx))` directly — deterministically hitting `ErrorKind::NotFound` (`ENOENT`) on `File::open(&entry.tmp_path)` and streaming all `10 MiB` via `stream_remaining_from_committed_cas` with exact BLAKE3 parity.
    - Test C (mid-stream abort + sanitization): (a) drops the `UploadBlobLive` request stream mid-flight after chunk 0 while `DownloadBlob` is reading, asserting downloader receives `Code::DataLoss` with sanitized message and blob is absent from CAS; and (b) directly exercises `live_abort_status` (or `entry.mark_aborted`) with all 4 `is_transport_status` substrings (`"connection reset"`, `"broken pipe"`, `"transport error"`, `"h2 protocol error"`), asserting none leak into the returned `Status::message()`.
    - Test D (0-byte live blob): tests 0-byte live blob in-flight → committed (delivers exactly 1 empty chunk) and 0-byte live blob aborted (returns `Code::DataLoss`).
    - Test E (committed CAS first + `verify_and_pin_outputs_or_live`): verifies pre-committed CAS is never shadowed by a live entry, and tests `verify_and_pin_outputs_or_live` for `allow_live = true/false`, size mismatch, aborted live entry, and concurrent commit transition.

### Done When
- `cargo test --lib coordinator::state::tests` passes.
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-2a): implement coordinator live upload registry, UploadBlobLive RPC, and disk failover`

---

## Phase 7c2a.3 — Worker Overlapped `UploadBlobLive` Staging & Bounded Background Supervisor

### Goal
Implement bounded same-FS background upload staging (`work_dir/.upload-staging`), `BackgroundUploadSupervisor` (pruning finished tasks and awaiting abort + unlink after `job_tasks` drain on session disconnect/shutdown), and `GrpcOutputUploader::upload_blob_entries_live` (awaiting chunk-0 `REGISTERED` ack before releasing the job slot, with safe `StagedUploadFile` fallback on `Code::Unimplemented` or staging failure) for uncached non-BwoB jobs.

### Edit
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

In `src/worker/executor.rs`:
- Extend `OutputUploader` (`:27–63`) with two default methods (zero edits to any existing mock or `ExecutionContext` literal):
  ```rust
  fn supports_overlapped_upload(&self) -> bool {
      false
  }

  async fn upload_blob_entries_live(
      &self,
      entries: Vec<OutputUploadEntry>,
  ) -> anyhow::Result<()> {
      self.upload_blob_entries(entries).await
  }
  ```
- At main output upload (`src/worker/executor.rs:1526–1545`): if `cas_uploader.supports_overlapped_upload()`, call `cas_uploader.upload_blob_entries_live(to_upload)` inside the existing `tokio::select!` with `cancel_fut` and `sleep`; otherwise keep `cas_uploader.upload_blob_entries(to_upload)`. (Pipelined `.rmeta` and shard uploads keep calling synchronous `upload_blob_entries`.)

In `src/worker/runner.rs`:
- Import `MAX_INLINE_OUTPUT_FILE_BYTES` from `crate::proto`.
- Constants:
  - `const MAX_CONCURRENT_BG_UPLOADS: usize = 4;`
  - `const MAX_BG_UPLOAD_STAGED_BYTES: u64 = 1024 * 1024 * 1024;` (`1 GiB`)
  - `const UPLOAD_STAGING_DIR_NAME: &str = ".upload-staging";`
- Add `live_upload_supported: AtomicBool` (default `true`) on `WorkerCasPool` (`:75–109`, mirroring `batch_download_supported`).
- Add `BackgroundUploadSupervisor` (created per session inside `run_worker_with_shutdown_with_driver_exe` session locals and shut down via `bg_uploads.shutdown().await` strictly **AFTER** `while job_tasks.join_next().await.is_some() {}` at `:1561`, plus a `Drop` abort+unlink safety net):
  ```rust
  struct BackgroundUploadSupervisor {
      staging_dir: PathBuf,
      max_staged_bytes: u64,         // defaults to MAX_BG_UPLOAD_STAGED_BYTES
      slot_sem: Arc<Semaphore>,      // MAX_CONCURRENT_BG_UPLOADS
      staged_bytes: Arc<AtomicU64>,  // bounded by max_staged_bytes
      tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
      staged_paths: Arc<Mutex<HashSet<PathBuf>>>,
  }
  ```
  - `try_reserve(&self, bytes: u64) -> Option<BgUploadReservation>`: tries `slot_sem.clone().try_acquire_owned()` and atomically CAS-adds `bytes` to `staged_bytes` using `cur.checked_add(bytes).filter(|&next| next <= self.max_staged_bytes)` (overflow-safe); returns an RAII `BgUploadReservation` that decrements `staged_bytes` and releases the semaphore permit on drop.
  - `stage_file(&self, src_path: &Path, digest: &str) -> anyhow::Result<Arc<StagedUploadFile>>`: ensures `staging_dir` exists (`fs::create_dir_all`), creates unique target `staging_dir.join(format!("{}-{}.stage", Uuid::new_v4(), digest))`, prefers `fs::hard_link(src_path, &dst)` (or `fs::rename` if hardlink fails), tracks `dst` in `staged_paths`, returns `Arc<StagedUploadFile>` whose `Drop` removes `dst` from disk and `staged_paths`.
  - `#[cfg(test)]` hooks (avoiding `dead_code` warnings under `clippy --all-targets`): `with_limits(staging_dir, max_concurrent, max_staged_bytes)`, `staged_bytes(&self) -> u64`, and `force_rename` toggle (`AtomicBool` or `stage_file_inner(..., force_rename)`) so unit tests deterministically exercise both tight staging budget saturation and `rename`-based staging fallback.
  - `spawn_task(&self, fut: impl Future<Output = ()> + Send + 'static)` (`Future` is in Rust 2024 prelude): under `tasks.lock()`, calls `tasks.retain(|h| !h.is_finished())` (preventing handle leaks on long-running workers) and pushes `tokio::spawn(fut)`.
  - `async fn shutdown(&self)`: under `tasks.lock()`, drains handles into a local `Vec<JoinHandle<()>>` and **drops the `MutexGuard` before `.await`**, calls `h.abort()` on every handle, **awaits** every handle (`let _ = h.await`), and only then unlinks every remaining path in `staged_paths`.
- Add `bg_uploads: Option<Arc<BackgroundUploadSupervisor>>` and `allow_overlapped_upload: bool` to `GrpcOutputUploader` (updating the 2 existing unit-test literals at `src/worker/runner.rs:4401, :5813` with `bg_uploads: None, allow_overlapped_upload: false`, and updating `run_assigned_job` at `:2074` + its test call at `:5644` with `bg_uploads: None`):
  - **CRITICAL BORROW ORDERING in `run_assigned_job` (`:2210`):** compute `let allow_overlapped_upload = crate::action_key::should_allow_overlapped_upload(&req) && validated_shard.is_none();` **BEFORE** `let manifest = req.input_manifest;` at `:2212` (avoiding `E0382` partial-move borrow error).
  - `supports_overlapped_upload(&self) -> bool`: returns `self.allow_overlapped_upload && self.bg_uploads.is_some() && self.cas_pool.live_upload_supported.load(Ordering::Relaxed)`.
  - `upload_blob_entries_live(&self, entries: Vec<OutputUploadEntry>)`:
    1. If `!self.supports_overlapped_upload()`: immediately `return self.upload_blob_entries(entries).await;`.
    2. Deduplicate `entries` by `digest`, partitioning into:
       - `live_files`: `OutputUploadPayload::File { path, size_bytes }` with `size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64`.
       - `sync_entries`: all `OutputUploadPayload::Bytes` AND small `OutputUploadPayload::File` entries (`size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`).
    3. If `live_files.is_empty()`: `return self.upload_blob_entries(sync_entries).await;`.
    4. Upload `sync_entries` synchronously first (if non-empty) via `self.upload_blob_entries(sync_entries).await?;`.
    5. Compute `total_staged_bytes` via `checked_add`/`saturating_add`; call `supervisor.try_reserve(total_staged_bytes)`: if `None` (staging cap reached), fall back seamlessly to `self.upload_blob_entries(live_files).await`.
    6. Stage all `live_files` into `staged: Vec<(String, u64, Arc<StagedUploadFile>)>`: if staging fails partway through (where earlier files may have been `fs::rename`d out of `sandbox.emit_dir`), drop `reservation`, construct fallback `OutputUploadEntry`s pointing to `staged.path` for every already-staged file and original `src_path` for remaining unstaged files, await `self.upload_blob_entries(fallback_entries).await`, and only drop `staged` afterward.
    7. Spawn registration tasks (bounded by `MAX_CONCURRENT_CAS_TRANSFERS`) in a `JoinSet`: each starts `spawn_stream_encode_file_chunks` + bridge (`AbortOnDrop` + `enc_err`) into `task_client.upload_blob_live(ReceiverStream::new(chunk_rx)).await` and reads the FIRST message from the response stream:
       - Check `status.code() == Code::Unimplemented` on **BOTH** `upload_blob_live(...).await` AND the first `resp_stream.message().await` — checking `Code::Unimplemented` **BEFORE** inspecting `enc_err` so a legacy coordinator closing the stream before the encoder finishes never masquerades as a broken-pipe encoder error.
       - If `Code::Unimplemented`: abort/drain the registration `JoinSet`, drop all already-registered streams + `reservation`, flip `cas_pool.live_upload_supported.store(false, Ordering::Relaxed)`, construct fallback `OutputUploadEntry`s from **all** items in `&staged` (covering both aborted and already-registered files while holding every `Arc<StagedUploadFile>` alive through fallback upload), await `self.upload_blob_entries(fallback_entries).await`, and return its result.
       - Require first ack to be `UploadBlobLiveAck { stage == Registered, digest == entry.digest, .. }`; on any other pre-`REGISTERED` error, abort/drain the registration `JoinSet`, drop all streams/staged files/`reservation`, and return `Err(...)` (so `JobCompleted` is NEVER sent without `REGISTERED`).
    8. Once **every** staged file has received `REGISTERED`: wrap `reservation` in `let reservation = Arc::new(reservation);` and spawn ONE task **per** `RegisteredLiveUpload` directly into `supervisor.tasks` via `supervisor.spawn_task(...)` (NO nested local `JoinSet` — guaranteeing `supervisor.shutdown().await` directly aborts and awaits every individual upload task before unlinking `staged_paths`). Inside each spawned task, bind locals in strict drop-reverse order (`let _reservation = reservation; let _staged_file = staged_file; let (_enc_guard, _bridge_guard, mut resp_stream) = ...;`) so that BOTH normal completion AND `shutdown().await` task abort drop `bridge_guard`/`enc_guard`/`resp_stream` first, then `staged_file` (unlinking `.stage`), and only then `reservation` (returning `staged_bytes` to `0`)! Await `COMMITTED`, log any post-registration error cleanly, and return `Ok(())` immediately from `upload_blob_entries_live` so `LocalProcessExecutor::execute` emits overlapped `JobCompleted` and releases the job sandbox & compute slot.

### Steps
1. Add `supports_overlapped_upload` and `upload_blob_entries_live` default methods, call-site check, and unit test in `src/worker/executor.rs`.
2. Add `live_upload_supported` on `WorkerCasPool`, `BackgroundUploadSupervisor`, and `GrpcOutputUploader::upload_blob_entries_live` + session wiring/shutdown + existing test literal updates + new unit tests in `src/worker/runner.rs`.

### Tests
- In `src/worker/executor.rs`:
  - `executor_routes_main_outputs_to_live_uploader_only_when_supported`: verifies `upload_blob_entries_live` is called for main outputs when `supports_overlapped_upload() == true`, and `upload_blob_entries` is called when `false` (and for pipelined `.rmeta`).
- In `src/worker/runner.rs`:
  - `grpc_output_uploader_live_returns_on_registered_ack_and_cleans_staging_on_commit`: mocks `CasService::upload_blob_live` sending `REGISTERED` after chunk 0 while holding `COMMITTED` behind a gate; asserts `upload_blob_entries_live` returns `Ok(())` BEFORE `COMMITTED` is released, deletes the original sandbox file while the background upload finishes, releases `COMMITTED`, polls with a bounded timeout until `staged_bytes() == 0`, and asserts `.upload-staging` is empty.
  - `grpc_output_uploader_live_falls_back_on_unimplemented_and_staging_budget_full`: tests `Code::Unimplemented` (both immediate and on first stream message, including after `force_rename` staging) flipping `live_upload_supported = false` and falling back cleanly to `UploadBlob`; also tests tight `max_staged_bytes` saturation falling back to synchronous upload without failing.

### Done When
- `cargo test --lib worker::executor::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-2a): add worker UploadBlobLive background staging supervisor and legacy fallback`
