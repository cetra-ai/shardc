# Milestone 4a Plan: Low-Latency Data-Plane, Cargo `.rmeta` Pipelining & Adaptive Scheduling

## Summary

Milestone 4a optimizes cold distributed build latency and real-world Cargo multi-crate scaling across LAN and WAN/Tailscale links:
1. **Low-Latency Data-Plane (Phase 1):** Inline small inputs/outputs directly in gRPC execution messages (cutting cold round-trips from 8–9 RTTs to ~2–3 RTTs, and 1 RPC when all inputs fit inline), skip redundant worker `FindMissingBlobs` on freshly compiled outputs, add a bounded Coordinator RAM `HotChunkCache` for zstd-compressed `BlobChunk`s (eliminating double-compression and disk reads on hot blobs), and move Coordinator `UploadBlob` / Worker `DownloadBlob` decompression & disk writes to `spawn_blocking`.
2. **Cargo `.rmeta` Pipelining (Phase 2):** Intercept `rustc --json=artifacts` `"emit":"metadata"` lines on the Worker during compilation, stream `ExecuteEvent::PipelinedMetadata` back early while LLVM codegen continues, materialize `.rmeta` + DAG entry + flush the metadata JSON line to Cargo immediately (cancelling and draining any pending speculative local hedge), and deduplicate the `.rmeta` upload and final metadata JSON line on `Completed`.
3. **Continuous RTT & Real Compilation Throughput Scoring (Phase 3):** Echo `HeartbeatAck` on periodic worker heartbeats to update per-worker `rtt_ms` continuously via EWMA, and adjust per-worker `throughput_factor` from actual `JobCompleted.duration_ms` EWMA relative to cluster average (when `>= 2` workers have samples) so throttled VMs receive proportionally fewer crates.
4. **End-to-End Integration Tests (Phase 4):** Comprehensive `tests/m4a_perf_pipelining_e2e.rs` verifying inline blobs, RAM hot cache, Cargo `.rmeta` pipelining (including deterministic early-arrival verification, hedge cancellation, and non-duplication), continuous RTT updates, and throughput-based scheduler adaptation.

## Prerequisites

- Stage 1 + Speculative Local Hedging merged on `main` at `71bd02c`.
- Fresh worktree `/home/sebastien/travaux/many-rusts/.claude/worktrees/m4a` on branch `milestone/m4a`.
- Baseline green: `RUSTFLAGS="-D warnings" cargo test` (128/128 passed), `cargo clippy --all-targets -- -D warnings` (0 warnings), `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` (0 warnings).

## Read First

- [docs/DESIGN.md](../../docs/DESIGN.md) — §3.2.B (DAG & Cargo pipelining), §3.2.C (Coordinator CAS & streaming `Execute`), §5 (Milestone 4).
- [proto/many_rusts.proto](../../proto/many_rusts.proto) — lines 115–241.
- [src/cas.rs](../../src/cas.rs), [src/proto.rs](../../src/proto.rs), [src/config.rs](../../src/config.rs).
- [src/coordinator/state.rs](../../src/coordinator/state.rs), [src/coordinator/service.rs](../../src/coordinator/service.rs).
- [src/worker/executor.rs](../../src/worker/executor.rs), [src/worker/runner.rs](../../src/worker/runner.rs).
- [src/client/daemon.rs](../../src/client/daemon.rs), [src/client/wrap.rs](../../src/client/wrap.rs).

## What It Is, and What It Is Not

- **What works when done:**
  - Small input files (`<= 64 KiB`, up to `512 KiB` total) are inlined into `ExecuteRequest.inline_inputs` and forwarded to the Worker; when all inputs fit inline, the client skips `GetActionResult`, `FindMissingBlobs`, and `UploadBlob` and runs `Execute` directly in 1 RPC.
  - Small output files (`<= 256 KiB`, up to `1 MiB` total) are inlined into `JobCompleted.inline_outputs`, `ExecuteEvent.inline_blobs`, and `GetActionResultResponse.inline_blobs`; large outputs upload directly without a redundant worker `FindMissingBlobs` RTT.
  - Coordinator keeps a bounded RAM LRU `HotChunkCache` (default `256 MiB`, `[coordinator].hot_cache_max_bytes`) of zstd-compressed `BlobChunk`s synchronized with `CasStore` LRU so hot `DownloadBlob` requests stream directly from RAM with zero disk reads and zero re-compression; `UploadBlob` and Worker `DownloadBlob` run decompression/CAS writes in `spawn_blocking`.
  - Workers stream `JobPipelinedMetadata` → Coordinator `ExecuteEvent::PipelinedMetadata` → Daemon → Wrapper shim as soon as `rustc` emits `.rmeta` during `--emit=...,metadata,...,link --json=...artifacts...` builds; the wrapper writes `.rmeta`, records its DAG entry, cancels and drains any pending speculative hedge, and flushes the rewritten JSON artifact line to `stderr` immediately so Cargo launches downstream crates while LLVM finishes `.rlib`.
  - Workers send monotonic `ping_seq` in `WorkerHeartbeat` and receive `HeartbeatAck` to continuously update `rtt_ms` via EWMA; Coordinator updates per-worker `throughput_factor` from observed `JobCompleted.duration_ms` EWMA relative to cluster average when `>= 2` workers have samples.
- **Out of scope (future milestones):**
  - MacBook → Linux `aarch64-apple-darwin` cross-compilation (`Milestone 4b`).
  - Intra-crate nightly CGU sharding (`Milestone 5`).
  - Local client disk output cache (Tier 1 cache).
  - TLS / Auth / Firecracker (`Milestone 6`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| `DESIGN §3.2.C` | Server-streaming `Execute` RPC supports `PipelinedMetadata` without breaking the RPC contract; all CAS blobs are BLAKE3-verified on ingest; `ActionResult` in SQLite `ActionCache` stores metadata/digests only (never raw blob bytes). |
| `DESIGN §3.2.B` | DAG entries are persisted before emitting JSON `"artifact"` lines to Cargo; `ActionKey` hashes only canonical compilation inputs (never `inline_inputs`, `local_speed_score`, or `rustc_commit_date`). |
| `User request` | Implement #1+#2 (inline small blobs + skip worker `FindMissingBlobs` + Coordinator RAM hot-tier / zstd pass-through), #3 (Cargo `.rmeta` pipelining), and #4 (continuous RTT + real compilation throughput scoring) before adding a local disk cache. |

## Versions

No new Cargo dependencies are added.

## Phase Dependency Graph

```text
Phase 1 (Proto3 Additions, Inline Small Blobs, Direct Output Upload & Coordinator HotChunkCache)
   │
   ▼
Phase 2 (Cargo `.rmeta` Pipelining: Worker -> Coordinator -> Daemon -> Wrapper)
   │
   ▼
Phase 3 (Continuous HeartbeatAck RTT & Real Compilation Throughput EWMA Scoring)
   │
   ▼
Phase 4 (End-to-End Integration Tests: tests/m4a_perf_pipelining_e2e.rs)
```

---

## Phase 1: Proto3 Additions, Inline Small Blobs, Direct Output Upload & Coordinator `HotChunkCache`

**Goal:** Add all M4a additive proto3 fields/messages once, implement BLAKE3-verified inline small input/output blobs across Client/Coordinator/Worker, remove redundant worker `FindMissingBlobs` on output uploads, add Coordinator's bounded RAM `HotChunkCache` synchronized with `CasStore` LRU, and offload `UploadBlob`/Worker `DownloadBlob` decompression & CAS writes to `spawn_blocking`.

**Edit:**
- `proto/many_rusts.proto`
- `src/proto.rs`
- `src/config.rs`
- `src/cas.rs`
- `src/action_key.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs` (minimal compile-fix for `ExecuteRequest.inline_inputs: Vec::new()`, `ExecuteEvent.inline_blobs`, and `Some(execute_event::Event::PipelinedMetadata(_)) => {}` in `try_remote_execute`)
- `tests/m2b_daemon_cargo_e2e.rs` (minimal compile-fix for `WorkerHeartbeat.ping_seq: 0` + `CoordinatorToWorker::HeartbeatAck(_)`)
- `tests/m3_cluster_e2e.rs` (minimal compile-fix for `WorkerHeartbeat.ping_seq: 0`, `JobCompleted.inline_outputs: Vec::new()`, `ExecuteRequest.inline_inputs: Vec::new()`, `CoordinatorToWorker::HeartbeatAck(_)`, and skipping `PipelinedMetadata` in `recv_terminal_event`)

### Contracts

#### 1. `proto/many_rusts.proto` (additive proto3 changes — edited once for all of M4a)
- Shared type:
  ```protobuf
  message InlineBlob {
    string digest = 1; // 64-char lowercase BLAKE3 hex of uncompressed bytes
    bytes data = 2;    // raw uncompressed bytes
  }
  ```
- Extend `GetActionResultResponse`:
  ```protobuf
  message GetActionResultResponse {
    bool hit = 1;
    optional ActionResult result = 2;
    repeated InlineBlob inline_blobs = 3;
  }
  ```
- Extend `ExecuteRequest`:
  ```protobuf
  message ExecuteRequest {
    ...
    double local_speed_score = 15;
    repeated InlineBlob inline_inputs = 16; // non-keyed; verified against BLAKE3
  }
  ```
- Extend `ExecuteEvent` (keeping `Completed` as a single message — zero breakage for existing callers!):
  ```protobuf
  message PipelinedMetadataEvent {
    OutputFile metadata = 1;
    bytes json_artifact_line = 2;
  }

  message ExecuteEvent {
    oneof event {
      string accepted_job_id = 1;
      ActionResult completed = 2;
      MissingBlobsEvent missing_blobs = 3;
      string try_local_reason = 4;
      string unavailable_reason = 5;
      PipelinedMetadataEvent pipelined_metadata = 6;
    }
    repeated InlineBlob inline_blobs = 7;
  }
  ```
- Extend Worker messages:
  ```protobuf
  message WorkerHeartbeat {
    uint32 active_jobs = 1;
    double speed_score = 2;
    double rtt_ms = 3;
    uint64 ping_seq = 4;
  }

  message JobCompleted {
    string job_id = 1;
    ActionResult result = 2;
    uint64 duration_ms = 3;
    repeated InlineBlob inline_outputs = 4;
  }

  message JobPipelinedMetadata {
    string job_id = 1;
    OutputFile metadata = 2;
    bytes json_artifact_line = 3;
    optional InlineBlob inline_blob = 4;
  }

  message WorkerToCoordinator {
    oneof msg {
      WorkerRegister register = 1;
      WorkerHeartbeat heartbeat = 2;
      JobCompleted job_completed = 3;
      JobExecutionError job_error = 4;
      UpdateToolchains update_toolchains = 5;
      JobPipelinedMetadata job_pipelined_metadata = 6;
    }
  }

  message HeartbeatAck {
    uint64 ping_seq = 1;
  }

  message CoordinatorToWorker {
    oneof msg {
      WorkerRegistered registered = 1;
      AssignJob assign_job = 2;
      CancelJob cancel_job = 3;
      InstallToolchain install_toolchain = 4;
      HeartbeatAck heartbeat_ack = 5;
    }
  }
  ```

#### 2. `src/proto.rs` & `src/config.rs`
- In `src/proto.rs`, add constants:
  ```rust
  pub const MAX_INLINE_INPUT_FILE_BYTES: usize = 64 * 1024;
  pub const MAX_INLINE_INPUT_TOTAL_BYTES: usize = 512 * 1024;
  pub const MAX_INLINE_OUTPUT_FILE_BYTES: usize = 256 * 1024;
  pub const MAX_INLINE_OUTPUT_TOTAL_BYTES: usize = 1024 * 1024;
  ```
- In `src/config.rs`, add `pub hot_cache_max_bytes: u64` to `CoordinatorConfig` (default: `256 * 1024 * 1024`; `0` disables RAM hot-tier) and env override `MANY_RUSTS_COORDINATOR_HOT_CACHE_MAX_BYTES`.

#### 3. `src/cas.rs` — `CasStore::touch_if_present` & Bounded RAM `HotChunkCache`
- Add in-memory LRU touch method to `CasStore` (zero disk syscalls, safe on async threads):
  ```rust
  pub fn touch_if_present(&self, key: &CasBlobKey) -> bool {
      let norm = self.normalize_key(key);
      let mut inner = self.inner.lock().expect("cas mutex poisoned");
      if !inner.entries.contains_key(&norm) {
          return false;
      }
      let seq = inner.alloc_seq();
      if let Some(entry) = inner.entries.get_mut(&norm) {
          entry.last_used_seq = seq;
      }
      true
  }
  ```
- Add bounded RAM `HotChunkCache`:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct HotCacheStats {
      pub hits: u64,
      pub misses: u64,
      pub entries: usize,
      pub total_bytes: u64,
  }

  #[derive(Debug)]
  pub struct HotChunkCache { ... }

  impl HotChunkCache {
      pub fn new(max_bytes: u64) -> Arc<Self>
      pub fn max_bytes(&self) -> u64
      pub fn get(&self, digest: &str) -> Option<Arc<Vec<BlobChunk>>>
      pub fn insert(&self, digest: String, chunks: Arc<Vec<BlobChunk>>)
      pub fn remove(&self, digest: &str) -> bool
      pub fn stats(&self) -> HotCacheStats
  }
  ```
- `HotChunkCache` invariants:
  - Stores compressed `Arc<Vec<BlobChunk>>` with `entry_bytes = chunks.iter().map(|c| c.zstd_data.len() as u64).sum::<u64>().max(64)`.
  - Rejects single entries where `max_bytes == 0 || entry_bytes > max_bytes / 4` (never lets one huge blob wipe the whole hot cache).
  - Maintains exact O(log N) LRU order via `HashMap<String, HotEntry>` + `BTreeSet<(u64, String)>`.
  - **`insert` on duplicate digest:** if `digest` is already present in the map, first remove `(old_entry.last_used, digest.clone())` from the `BTreeSet` and subtract `old_entry.bytes` from `total_bytes` before inserting the updated entry and evicting oldest entries until `total_bytes <= max_bytes` (zero double-counting or orphaned LRU keys!).
  - **`remove(&self, digest: &str) -> bool`:** removes from map + `BTreeSet` and subtracts `entry.bytes` from `total_bytes`.
  - **`get`:** increments `hits` and bumps `(last_used, digest)` in `BTreeSet` on hit; increments `misses` on miss.

#### 4. `src/coordinator/state.rs` & `src/coordinator/service.rs`
- Add `pub hot_cache: Arc<HotChunkCache>` to `CoordinatorState` (created from `config.hot_cache_max_bytes` in `CoordinatorState::new`).
- Update `JobOutcome::Completed { result: ActionResult, inline_outputs: Vec<InlineBlob> }` (replacing tuple `Completed(ActionResult)`).
- Helper `ingest_inline_blobs_blocking(cas: Arc<CasStore>, blobs: Vec<InlineBlob>) -> anyhow::Result<(Vec<PinGuard>, HashMap<String, Vec<u8>>)>`:
  - Iterates `blobs`:
    - Validates `CasStore::validate_digest(&blob.digest)?`.
    - Computes `actual = blake3::hash(&blob.data).to_hex().to_string()` and verifies `actual == blob.digest` (ALWAYS verifies BLAKE3 even if digest already exists in CAS!).
    - If `verified_bytes` already contains `&blob.digest`: continue (bytes are cryptographically equal since both matched the BLAKE3 digest).
    - Calls `cas.pin(&CasBlobKey::new(&blob.digest, false), CAS_PIN_GRACE)` first (avoiding redundant temp-file write/unlink when already cached!), falling back to `cas.put_bytes(Some(&blob.digest), false, &blob.data, CAS_PIN_GRACE)?` + `cas.pin(&CasBlobKey::new(&blob.digest, false), CAS_PIN_GRACE)?` on miss.
    - Pushes `pin` to `pins` and inserts `(blob.digest, blob.data)` into `verified_bytes`.
  - Returns `Ok((pins, verified_bytes))`.
- Helper `collect_inline_outputs_blocking(cas: Arc<CasStore>, outputs: &[OutputFile], preloaded: HashMap<String, Vec<u8>>) -> Vec<InlineBlob>`:
  - Deduplicates digests, iterates `outputs` where `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`: takes bytes from `preloaded` if present else reads via `cas.read_bytes(&CasBlobKey::new(&out.digest, false))` (on read error, skips inlining that blob so client falls back to `DownloadBlob`); verifies `data.len() as u64 == out.size_bytes` and `running_total + data.len() <= MAX_INLINE_OUTPUT_TOTAL_BYTES` (accounting actual `data.len()` rather than trusting declared `size_bytes`), then appends `InlineBlob { digest, data }`.
- `CasServiceImpl::upload_blob` (bounded `mpsc::channel::<Option<BlobChunk>>(4)` → single `spawn_blocking` consumer):
  - Read the `first` chunk on the async task (validating `digest` non-empty and `first.offset == 0` as before), then create `let (chunk_tx, mut chunk_rx) = mpsc::channel::<Option<BlobChunk>>(4);`.
  - Spawn a single `tokio::task::spawn_blocking` consumer owning `cas`, `hot_cache`, `first`, and `chunk_rx`:
    - Runs `cas.begin_write(expected_digest.clone(), false)`.
    - Optionally tracks `let max_hot_entry = hot_cache.max_bytes() / 4; let mut hot_accum: Option<Vec<BlobChunk>> = (max_hot_entry > 0).then(Vec::new); let mut hot_bytes: u64 = 0;`.
    - Processes `first` and every subsequent `Some(Some(chunk))` through the **same** chunk-processing helper/loop body (so `first` is validated, decompressed, written to `writer`, AND pushed into `hot_accum` with `hot_bytes += chunk.zstd_data.len() as u64` just like later chunks — if `hot_bytes > max_hot_entry`, sets `hot_accum = None`!):
      - `Some(Some(chunk))`: validates `digest`/`offset`/`total_size`/`raw_len`, calls `decompress_chunk` + `writer.write_chunk(&raw)`, and appends to `hot_accum` while `hot_bytes <= max_hot_entry`.
      - `Some(None)`: clean EOF sentinel — breaks loop, checks `expected_offset == expected_total_size`, calls `let committed_bytes = writer.commit(CAS_PIN_GRACE)?;`, and ONLY AFTER commit succeeds, if `let Some(chunks) = hot_accum` calls `hot_cache.insert(expected_digest.clone(), Arc::new(chunks))`, then returns `Ok(UploadBlobResponse { digest: expected_digest, committed_bytes })`.
      - `None`: channel closed WITHOUT clean EOF sentinel (client/transport aborted!) — returns `Err(Status::cancelled("upload stream aborted"))` and drops `writer` uncommitted (removing temp file!).
  - Async producer loop:
    ```rust
    loop {
        match stream.message().await {
            Ok(Some(chunk)) => {
                if chunk_tx.send(Some(chunk)).await.is_err() {
                    // Consumer already returned an error (e.g. InvalidArgument);
                    // break and await blocking_handle to propagate exact Status!
                    break;
                }
            }
            Ok(None) => {
                let _ = chunk_tx.send(None).await; // explicit clean EOF sentinel
                break;
            }
            Err(status) => {
                drop(chunk_tx); // closes channel without EOF sentinel -> writer dropped uncommitted
                let _ = blocking_handle.await;
                return Err(status);
            }
        }
    }
    drop(chunk_tx);
    let resp = blocking_handle
        .await
        .map_err(|e| Status::internal(format!("upload_blob task failed: {e}")))??;
    Ok(Response::new(resp))
    ```
- `CasServiceImpl::download_blob`:
  - Check `self.state.hot_cache.get(&digest)` first!
  - On hit (`Some(chunks)`): check `self.state.cas.touch_if_present(&CasBlobKey::new(digest.clone(), false))`:
    - If `true`: stream cloned `BlobChunk`s straight from RAM (ZERO disk read, ZERO zstd compression, AND `CasStore` LRU updated!).
    - If `false`: the blob was evicted from disk CAS — call `self.state.hot_cache.remove(&digest)` and fall through to the normal miss path (which will return `NOT_FOUND`).
  - On miss: run `cas.read_bytes` + `encode_blob_chunks` inside `spawn_blocking`, wrap in `Arc::new(chunks)`, call `self.state.hot_cache.insert(digest, Arc::clone(&chunks))`, and stream!
- `ExecutionServiceImpl::get_action_result`:
  - On hit + `verify_and_pin_outputs`: hold `_pins` alive across `spawn_blocking(collect_inline_outputs_blocking)` to populate `GetActionResultResponse.inline_blobs`.
- `run_execute_task`:
  - On `Execute` Action Cache hit: hold `_pins` alive across `spawn_blocking(collect_inline_outputs_blocking)` and emit `ExecuteEvent { event: Some(Completed(cached)), inline_blobs }`.
  - Before pinning `req.input_manifest`: if `!req.inline_inputs.is_empty()`, call `spawn_blocking` `ingest_inline_blobs_blocking` and hold `_inline_input_pins` alive until `input_pins` are acquired! On invalid/mismatched inline blob, emit `UnavailableReason` and return! Keep `req.inline_inputs` on `AssignJob.request` so the Worker receives small inputs with 0 extra RTTs!
  - On `JobOutcome::Completed { result, inline_outputs }`:
    - If `result.exit_code == 0`:
      - If `!inline_outputs.is_empty()`: validate & ingest `inline_outputs` into CAS via `spawn_blocking` `ingest_inline_blobs_blocking`, holding `_inline_output_pins` and `verified_inline_map` (on invalid/mismatched digest, treat as worker failure and retry on another worker on attempt 0!).
      - Run `let _output_pins = verify_and_pin_outputs(&state.cas, &result.outputs)` (holding `_output_pins` alive across `collect_inline_outputs_blocking`!).
      - Put `result` (pure metadata!) into `action_cache` (unless `no_cache`).
      - Build `out_inline_blobs` via `spawn_blocking` `collect_inline_outputs_blocking(cas, &result.outputs, verified_inline_map)` (reusing already-verified bytes in RAM without re-reading disk!) and emit `ExecuteEvent { event: Some(Completed(result)), inline_blobs: out_inline_blobs }`.
- `WorkerServiceImpl::worker_session`:
  - Add placeholder arm `Some(worker_to_coordinator::Msg::JobPipelinedMetadata(_)) => {}` (wired in Phase 2).

#### 5. `src/worker/executor.rs` & `src/worker/runner.rs`
- In `src/worker/executor.rs`:
  - Update `ExecutionOutcome::Completed { result: ActionResult, inline_outputs: Vec<InlineBlob> }` (replacing `Completed(ActionResult)`).
  - In `LocalProcessExecutor::execute`: after reading, `.d`-normalizing, and BLAKE3-hashing all emitted outputs:
    - Partition unique digests into:
      - `inline_outputs: Vec<InlineBlob>`: outputs with `data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES` while cumulative inline bytes `<= MAX_INLINE_OUTPUT_TOTAL_BYTES`.
      - `to_upload: Vec<(String, Vec<u8>)>`: remaining large outputs.
    - Only call `cas_uploader.upload_blobs(to_upload).await` when `!to_upload.is_empty()`!
    - Note: keep `OutputUploader::upload_blob` & `upload_blobs` signatures unchanged (only `GrpcOutputUploader` changes its implementation below).
  - Update existing unit tests in `src/worker/executor.rs`:
    - `executor_compiles_real_rlib_and_normalizes_paths`: destructure `ExecutionOutcome::Completed { result, inline_outputs }` and look up `d_out.digest` in `inline_outputs` (falling back to `uploader.blobs`).
    - `executor_batches_and_deduplicates_output_uploads`: emit `a.rlib` and `b.rlib` with an identical payload `> MAX_INLINE_OUTPUT_FILE_BYTES` (e.g. 300 KiB via `dd if=/dev/zero bs=1024 count=300`) and keep `c.d` small (`<= MAX_INLINE_OUTPUT_FILE_BYTES`); assert `batches.len() == 1`, `batches[0].len() == 1` (containing `expected_dup_digest` deduplicated across `a.rlib`/`b.rlib`), and `c.d` is delivered in `inline_outputs` (normalized)!
- In `src/worker/runner.rs`:
  - `GrpcOutputUploader::upload_blobs`: **remove the redundant `find_missing_blobs` RPC** — upload all deduplicated `blobs` directly via `JoinSet` (`MAX_CONCURRENT_CAS_TRANSFERS = 16`, encoding chunks in `spawn_blocking`). (Also keep `upload_blob` uploading directly without `find_missing_blobs`.)
  - `pull_missing_inputs(&cas_client, &worker_cas, &manifest, &req.inline_inputs)`:
    - First inspect `inline_inputs`: build map `digest -> &InlineBlob` (checking `CasStore::validate_digest` and `blake3::hash(&blob.data) == blob.digest` in `spawn_blocking` before ingesting — returning error on any inline BLAKE3 mismatch!).
    - For every unique `(digest, is_executable)` requested in `manifest` matching an inline blob: check `cas.pin(&key, CAS_PIN_GRACE)` first (skipping redundant temp-file write+rename if already cached!), and on miss call `cas.put_bytes(Some(&digest), is_exec, &blob.data, CAS_PIN_GRACE)` then `cas.pin(&key, CAS_PIN_GRACE)`.
    - Then only download remaining missing `(digest, is_executable)` keys via `download_blob_into_cas`!
  - `download_blob_into_cas`: stream received `BlobChunk`s over `mpsc::channel::<Option<BlobChunk>>(4)` into a single `spawn_blocking` task using the exact same explicit-EOF sentinel (`Some(None)`) + break-and-await-error protocol as `upload_blob` above, so Tokio async threads are never blocked by decompression or disk I/O and aborted transfers drop `CasWriter` uncommitted!
  - On `ExecutionOutcome::Completed { result, inline_outputs }`: send `JobCompleted { job_id, result: Some(result), duration_ms, inline_outputs }`.
  - Send `ping_seq: 0` on both `WorkerHeartbeat` sites (post-registration line 441 and periodic tick line 510; Phase 3 wires `ping_seq` on periodic tick).
  - Add placeholder match arm `Some(coordinator_to_worker::Msg::HeartbeatAck(_)) => {}` (wired in Phase 3).
  - Update existing test call site at `src/worker/runner.rs:1324` (`pull_missing_inputs(..., &[])`) and comment at line 1337.

#### 6. `src/client/daemon.rs`
- Split input inlining into two small blocking helpers so Action Cache hits on large-input crates don't waste file reads:
  1. On the async task, collect unique regular `(digest, PathBuf)` pairs from `req.input_manifest` + `input_blob_paths` (returning `Fallback` if any digest path is missing), then pass that owned `Vec<(String, PathBuf)>` into `spawn_blocking` `classify_inline_inputs_blocking(entries: Vec<(String, PathBuf)>) -> Result<(Vec<(String, PathBuf)>, Vec<String>), String>`:
     - Uses ONLY `fs::metadata(&path)` (`len()`) for each entry (if `fs::metadata` fails, returns `Err(...)` so the daemon cleanly falls back locally).
     - If `size <= MAX_INLINE_INPUT_FILE_BYTES as u64` and `inline_total + size <= MAX_INLINE_INPUT_TOTAL_BYTES as u64`: pushes `(digest, path)` to `small_paths` and adds `size` to `inline_total`; else pushes `digest` to `non_inlined_digests`.
  2. `read_inline_inputs_blocking(small_paths: Vec<(String, PathBuf)>) -> Result<Vec<InlineBlob>, String>`:
     - Reads each file, verifies `blake3::hash(&data).to_hex().as_str() == digest` (TOCTOU check!), and returns `Vec<InlineBlob>`.
- Update `download_action_outputs(cas_client: &CasServiceClient<Channel>, result: &ActionResult, mut preloaded: HashMap<String, Vec<u8>>) -> Result<HashMap<String, Vec<u8>>, OutputDownloadError>`:
  - For each unique `(digest, expected_size)` in `result.outputs`: if `preloaded.remove(&digest)` yields `Some(data)`: verify `data.len() as u64 == expected_size` (else return `Err(OutputDownloadError::Other(...))`) and insert into `output_blobs`; otherwise enqueue `(digest, expected_size)` for `download_verified_blob`. (Only digests present in `result.outputs` enter `output_blobs`, so stray inline blobs never leak into `output_blobs`!)
  - Add helper `verify_inline_blobs(inline_blobs: Vec<InlineBlob>) -> Result<HashMap<String, Vec<u8>>, anyhow::Error>` that checks `blake3::hash(&b.data).to_hex().as_str() == b.digest` and returns `HashMap<String, Vec<u8>>`.
  - Update existing unit tests in `src/client/daemon.rs:2336-2378` to pass `HashMap::new()` as `preloaded`.
- In `execute_remote_pipeline`:
  - Call `spawn_blocking` `classify_inline_inputs_blocking` once.
  - **1-RTT fast path:** When `non_inlined_digests.is_empty()` (all inputs fit inline!):
    - Read `small_paths` via `spawn_blocking` `read_inline_inputs_blocking`, attach `inline_inputs` to `req.inline_inputs`, and **skip `GetActionResult`, skip `FindMissingBlobs`, and skip `UploadBlob`** — go straight to `Execute`! (`Execute` on Coordinator checks Action Cache first when `!req.no_cache` and returns `Completed` + `inline_blobs` in 1 single RPC!).
  - When `!non_inlined_digests.is_empty()`:
    - Run `GetActionResult` FIRST (if `!req.no_cache`): on hit, verify `resp.inline_blobs` via `verify_inline_blobs`, pass into `download_action_outputs(&cas_client, &result, preloaded)` — saving all small-input disk reads on cache hits!
    - On cache miss: read `small_paths` via `spawn_blocking` `read_inline_inputs_blocking` and attach to `req.inline_inputs`.
    - Run `FindMissingBlobs` + `upload_missing_blobs_from_paths` ONLY for `non_inlined_digests`!
  - On `ExecuteEvent`:
    - Add placeholder arm `Some(execute_event::Event::PipelinedMetadata(_)) => {}` (wired in Phase 2).
    - On `Some(execute_event::Event::Completed(result))`: verify `ev.inline_blobs` via `verify_inline_blobs` and pass into `download_action_outputs(&cas_client, &result, preloaded)`.
- In `src/client/wrap.rs`:
  - Add `inline_inputs: Vec::new()` to `ExecuteRequest` literal, handle `Some(execute_event::Event::PipelinedMetadata(_)) => {}` in `try_remote_execute` (`wrap.rs:1955`), and seed `finalize_remote_success` from `ev.inline_blobs` / `resp.inline_blobs` (optional/minimal compile-fix).

### Steps

1. Update `proto/many_rusts.proto`, `src/proto.rs`, and `src/config.rs`.
2. Add `CasStore::touch_if_present` and `HotChunkCache` (including `max_bytes`, `remove`, duplicate-key replacement) in `src/cas.rs` with unit tests (`hot_chunk_cache_lru_eviction_and_size_cap`).
3. Update `src/coordinator/state.rs` and `src/coordinator/service.rs` with `hot_cache`, streaming `spawn_blocking` `upload_blob` (explicit EOF sentinel), RAM-first `download_blob` (synchronized with `cas.touch_if_present`), inline input/output ingest & emission with proper pin lifetimes, and placeholder `JobPipelinedMetadata` arm.
4. Update `src/worker/executor.rs` and `src/worker/runner.rs` with `inline_outputs` partitioning, direct `GrpcOutputUploader` (no `FindMissingBlobs`), inline input ingestion in `pull_missing_inputs`, `spawn_blocking` chunk decompression/commit in `download_blob_into_cas`, and updated unit tests.
5. Update `src/client/daemon.rs` with `classify_inline_inputs_blocking` + `read_inline_inputs_blocking`, 1-RTT fast path when `non_inlined_digests.is_empty()`, and inline output consumption on both `GetActionResult` and `Execute`.
6. Apply minimal compile-fixes in `src/action_key.rs` (plus assert `inline_inputs` does not change `compute_action_key`), `src/client/wrap.rs`, `tests/m2b_daemon_cargo_e2e.rs`, and `tests/m3_cluster_e2e.rs`.

### Tests
- `hot_chunk_cache_lru_eviction_and_size_cap` (`src/cas.rs` — tests LRU eviction, size cap `> max_bytes / 4`, duplicate digest overwrite without byte leak, and `remove`)
- `action_key_ignores_non_keyed_fields` updated to verify `inline_inputs` is excluded (`src/action_key.rs`)
- `coordinator_inline_inputs_and_outputs_and_hot_cache_hit` (`src/coordinator/service.rs` — also tests eviction consistency: after CAS eviction, `download_blob` removes stale `hot_cache` entry and returns `NOT_FOUND`)
- `executor_inlines_small_outputs_and_uploads_large_only` (`src/worker/executor.rs`)

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` passes with 0 warnings.

### Commit
`perf(m4a): inline small CAS blobs, skip worker FindMissingBlobs, and add Coordinator HotChunkCache`

---

## Phase 2: Cargo `.rmeta` Pipelining (`ExecuteEvent::PipelinedMetadata`)

**Goal:** Stream `.rmeta` metadata artifacts from Worker → Coordinator → Client Daemon → Wrapper Shim as soon as `rustc` emits `"emit":"metadata"` during Cargo builds, writing `.rmeta` + DAG entry + flushing the JSON artifact line to Cargo immediately (cancelling and draining any pending speculative hedge) while LLVM codegen continues remotely.

**Edit:**
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

### Contracts

#### 1. `src/worker/executor.rs`
- Add:
  ```rust
  #[derive(Debug, Clone)]
  pub struct PipelinedMetadataEmit {
      pub metadata: OutputFile,
      pub json_artifact_line: Vec<u8>,
      pub inline_blob: Option<InlineBlob>,
  }
  ```
- Add `pub pipelined_tx: Option<tokio::sync::mpsc::Sender<PipelinedMetadataEmit>>` to `ExecutionContext` (set to `None` in existing unit tests).
- Add helper `pub fn should_pipeline_rmeta(normalized_args: &[String]) -> bool`:
  - Scans `normalized_args` only BEFORE `--`.
  - Supports BOTH `--json=<val>` and `--json <val>` (two-arg form), and BOTH `--emit=<val>` and `--emit <val>` (two-arg form).
  - Returns `true` iff `--json` includes token `artifacts` (comma-separated) AND `--emit` includes BOTH `metadata` AND `link` (comma-separated, stripping any `=path` suffix on each emit token, e.g. `metadata=foo.rmeta`).
- In `LocalProcessExecutor::execute`:
  - When `let Some(pipelined_tx) = ctx.pipelined_tx` and `should_pipeline_rmeta(&ctx.normalized_args)`:
    - Track `pipelined_uploaded_digests: Arc<std::sync::Mutex<HashSet<String>>>` shared between `stderr_task` and the post-exit output upload step.
    - In `stderr_task`: read `stderr_pipe` line-by-line via `tokio::io::BufReader::new(stderr_pipe).read_until(b'\n', &mut line_buf)` (appending every raw byte verbatim to `stderr_raw`!).
    - For each line, if `line` parses as JSON with `"$message_type" == "artifact"` and `"emit" == "metadata"` and `"artifact"` is a path inside `ctx.sandbox.emit_dir` ending in `.rmeta`:
      1. Compute `rel_path` relative to `ctx.sandbox.emit_dir` (normalized with `/`).
      2. Read file bytes via `tokio::fs::read(&artifact_path).await`; on `Err`, log debug and `continue` (do NOT send `PipelinedMetadataEmit`!). Compute BLAKE3 `digest`, `size_bytes = data.len() as u64`, `is_executable = false`.
      3. If `data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES`: wrap `inline_blob = Some(InlineBlob { digest: digest.clone(), data })` (**do NOT insert `digest` into `pipelined_uploaded_digests`** — keep small inline `.rmeta` blobs in `JobCompleted.inline_outputs` too so `Completed` stays completely self-contained even if best-effort `JobPipelinedMetadata` is dropped!).
      4. Else (`data.len() > MAX_INLINE_OUTPUT_FILE_BYTES`): upload via `cas_uploader.upload_blobs(vec![(digest.clone(), data)]).await` (`inline_blob = None`); on `Err`, log debug and `continue` (do NOT send `PipelinedMetadataEmit`!). ONLY on upload `Ok(())` insert `digest` into `pipelined_uploaded_digests` so the post-exit output upload skips re-uploading the same large `.rmeta` digest!
      5. Normalize the single JSON line via `normalize_worker_stderr(&line_bytes, sandbox_root_str)`.
      6. Send `PipelinedMetadataEmit { metadata: OutputFile { rel_path, digest, size_bytes, is_executable }, json_artifact_line, inline_blob }` on `pipelined_tx` (best-effort; any error logs debug and never fails compilation — `Completed` will still deliver all outputs!).
    - At post-exit output upload: skip uploading any large digest already in `pipelined_uploaded_digests` (still always including its `OutputFile` in `ActionResult.outputs`).

#### 2. `src/worker/runner.rs`
- In `run_assigned_job`:
  - Create `let (pipelined_tx, mut pipelined_rx) = mpsc::channel::<PipelinedMetadataEmit>(4);`.
  - Spawn a forwarder task reading `pm` from `pipelined_rx` and sending `WorkerToCoordinator::JobPipelinedMetadata(JobPipelinedMetadata { job_id: job_id_c.clone(), metadata: Some(pm.metadata), json_artifact_line: pm.json_artifact_line, inline_blob: pm.inline_blob })` on `out_tx_c`.
  - Pass `pipelined_tx: Some(pipelined_tx)` in `ExecutionContext`.
  - When `executor.execute(...)` returns (dropping `ExecutionContext` and therefore `pipelined_tx`):
    - On `ExecutionOutcome::Completed { .. }`: `let _ = forwarder_task.await;` BEFORE sending `JobCompleted` on `out_tx` (ensuring ordering: any buffered `JobPipelinedMetadata` is flushed before `JobCompleted`).
    - On `ExecutionOutcome::ExecutionError(_)` (including cancellation/timeout): `forwarder_task.abort();` before sending `JobError`.

#### 3. `src/coordinator/state.rs` & `src/coordinator/service.rs`
- Replace `JobOutcome` + `oneshot::Sender<JobOutcome>` with an **unbounded** mpsc channel so synchronous `CoordinatorState` methods (`register_worker`, `unregister_worker_session`, `expire_stale_workers`, `finish_job`) can NEVER drop terminal `Completed` / `Failed` events:
  ```rust
  #[derive(Debug)]
  pub enum JobEvent {
      PipelinedMetadata(JobPipelinedMetadata),
      Completed {
          result: ActionResult,
          inline_outputs: Vec<InlineBlob>,
          duration_ms: u64,
      },
      Failed(String),
  }
  ```
  - `InFlightJob` holds `event_tx: mpsc::UnboundedSender<JobEvent>` and `pipelined_sent: u8` (initialized to `0`).
  - `AssignedJob` holds `event_rx: mpsc::UnboundedReceiver<JobEvent>`.
  - `const MAX_PIPELINED_EVENTS_PER_JOB: u8 = 8;`
- Add `CoordinatorState::emit_pipelined_metadata(&self, session_id: u64, pm: JobPipelinedMetadata)`:
  - Under mutex: look up `in_flight_jobs.get_mut(&pm.job_id)` matching `session_id`; refresh `worker.last_heartbeat = Instant::now()`; if `job.pipelined_sent >= MAX_PIPELINED_EVENTS_PER_JOB`, return without sending; else increment `job.pipelined_sent += 1`, clone `event_tx`, drop mutex, and call `let _ = event_tx.send(JobEvent::PipelinedMetadata(pm));`.
- In `WorkerServiceImpl::worker_session`: wire `Some(worker_to_coordinator::Msg::JobPipelinedMetadata(pm))` to `state.emit_pipelined_metadata(session_id, pm)`, and pass `done.duration_ms` into `JobEvent::Completed`.
- In `run_execute_task`:
  - Maintain `let mut pipelined_emitted = false;` and `let mut pipelined_pins: Vec<PinGuard> = Vec::new();`.
  - Loop receiving events from `assigned.event_rx.recv()` selecting on `tx.closed()`:
    - `Some(JobEvent::PipelinedMetadata(pm))`:
      - Validate `let Some(meta) = pm.metadata` and `CasStore::validate_digest(&meta.digest).is_ok()`.
      - If `let Some(inline) = pm.inline_blob`:
        - Verify `inline.digest == meta.digest && inline.data.len() as u64 == meta.size_bytes` before calling `spawn_blocking` `ingest_inline_blobs_blocking`! On mismatch or ingest error, log warn and `continue`.
        - Push returned `PinGuard`s into `pipelined_pins` and keep `inline_bytes` for `out_inline`.
      - Else:
        - Pin `meta.digest` in `state.cas` (push `PinGuard` into `pipelined_pins`); if missing, log warn and `continue`.
        - If `meta.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`, read bytes in `spawn_blocking` and attach `InlineBlob` to `out_inline` only when `data.len() as u64 == meta.size_bytes && data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES`.
      - Send `ExecuteEvent { event: Some(PipelinedMetadata(PipelinedMetadataEvent { metadata: Some(meta), json_artifact_line: pm.json_artifact_line })), inline_blobs: out_inline }` on `tx`:
        - If `tx.send(Ok(ev)).await.is_err()` (client disconnected): call `state.cancel_job(&job_id, "client disconnected").await` and return!
        - Else set `pipelined_emitted = true`.
    - `Some(JobEvent::Completed { result, inline_outputs, .. })`:
      - Handle terminal completion as in Phase 1.
      - Guard BOTH `ingest_inline_blobs_blocking` failure AND `verify_and_pin_outputs` failure with: if `attempt == 0 && !pipelined_emitted` → retry on another worker; else emit `UnavailableReason` and return!
    - `Some(JobEvent::Failed(reason))` or `None`:
      - If `attempt == 0 && !pipelined_emitted` → retry on another worker; else emit `UnavailableReason(reason)` and return!

#### 4. `src/client/daemon.rs`
- Add `DaemonResponse::ExecuteRemotePipelinedMetadata { rel_path: String, digest: String, size_bytes: u64, json_artifact_line: Vec<u8> }` (always followed on the UDS stream by 1 binary blob frame via `write_binary_blobs` containing `(digest, bytes)`!).
- Add `pub struct PipelinedMetadataDelivery { pub rel_path: String, pub digest: String, pub data: Vec<u8>, pub json_artifact_line: Vec<u8> }`.
- In `handle_connection` (`DaemonRequest::ExecuteRemote`):
  - Create `let (pm_tx, mut pm_rx) = mpsc::channel::<PipelinedMetadataDelivery>(4);` and `let mut pm_closed = false;`.
  - Run a `loop { tokio::select! { biased; ... } }` polling in priority order:
    1. UDS disconnect on `read_half` (cancel as before),
    2. `res = &mut pipeline_fut => break SelectOutcome::Finished(res)` (do NOT drain `pm_rx` after `pipeline_fut` resolves — drop `pm_rx` immediately so `Fallback` never gets preceded by a stale pipelined frame and `Completed` doesn't duplicate `.rmeta` over UDS!),
    3. `msg = pm_rx.recv(), if !pm_closed => match msg`:
       - `Some(pm)`: write `DaemonResponse::ExecuteRemotePipelinedMetadata` + 1 binary blob frame on `write_half` immediately (on write error, return),
       - `None`: set `pm_closed = true`.
- In `execute_remote_pipeline`:
  - Maintain `let mut pipelined_blobs: HashMap<String, Vec<u8>> = HashMap::new();`.
  - On `Some(execute_event::Event::PipelinedMetadata(pm))`:
    - Drop `local_claim` (already accepted).
    - Obtain `.rmeta` bytes from `ev.inline_blobs` (BLAKE3 verified and matching `meta.digest` & `meta.size_bytes`) or via `download_verified_blob(&cas_client, &meta.digest, meta.size_bytes).await`.
    - Insert `(meta.digest.clone(), data.clone())` into `pipelined_blobs` so `Completed` skips re-downloading that `.rmeta` AND still returns it in `Completed.output_blobs`!
    - Best-effort send `PipelinedMetadataDelivery` on `pm_tx` (never abort the job if pipelining fails).
  - On `Some(execute_event::Event::Completed(result))`:
    - Verify `ev.inline_blobs` into `preloaded`, merge `pipelined_blobs` into `preloaded` (so `Completed.output_blobs` ALWAYS includes every output blob!), and call `download_action_outputs(&cas_client, &result, preloaded)`.
- Add `DaemonClient::execute_remote_streaming(..., on_pipelined: Option<mpsc::Sender<PipelinedMetadataDelivery>>) -> anyhow::Result<RemoteDaemonOutcome>` (keep existing `execute_remote(...)` as a thin wrapper passing `None` so all existing callers/tests compile unchanged!):
  - Reads UDS frames in a loop:
    - On `DaemonResponse::ExecuteRemotePipelinedMetadata { rel_path, digest, size_bytes, json_artifact_line }`:
      - **ALWAYS** call `let mut blobs = read_binary_blobs(&mut reader, 1).await?;` to keep the UDS byte stream aligned even when `on_pipelined` is `None`!
      - If `let Some(ref tx) = on_pipelined` and `let Some(data) = blobs.remove(&digest)` and `data.len() as u64 == size_bytes`: best-effort `let _ = tx.send(PipelinedMetadataDelivery { rel_path, digest, data, json_artifact_line }).await;`.
    - On `DaemonResponse::ExecuteRemoteResult { outcome }`: reads final binary blobs (if `Completed`) and returns `RemoteDaemonOutcome`.

#### 5. `src/client/wrap.rs`
- Add:
  ```rust
  #[derive(Debug, Clone)]
  struct EmittedPipelinedMetadata {
      rel_path: PathBuf,
      digest: String,
      rewritten_artifact_path: String,
  }
  ```
- Add helper `strip_emitted_metadata_json_line(stderr: &[u8], emitted_artifact_path: &str) -> Vec<u8>`:
  - Splits `stderr` by `\n` (preserving trailing newline behavior), removes the JSON line(s) where `"$message_type" == "artifact"`, `"emit" == "metadata"`, and `"artifact"` matches `emitted_artifact_path` (avoiding duplicate metadata notifications to Cargo on `Completed`).
- Add helper `handle_pipelined_metadata(delivery: PipelinedMetadataDelivery, mapping: &PathMapping, dag_store: &DagStore, direct_dep_entries: &[DepEntry], stream_stdio: bool) -> Option<EmittedPipelinedMetadata>`:
  1. Validates `rel_path = validate_output_rel_path(&delivery.rel_path).ok()?`.
  2. Rewrites `delivery.json_artifact_line` via `rewrite_stderr(&delivery.json_artifact_line, mapping)` and parses the rewritten JSON line as `serde_json::Value` to verify `"$message_type" == "artifact"` and `"emit" == "metadata"` and extract `rewritten_artifact_path = val.get("artifact")?.as_str()?.to_string()` BEFORE touching the filesystem (so an invalid JSON line never leaves a file written while returning `None`!).
  3. Computes `dest = mapping.emit_root.join(&rel_path)` and `dest_parent = dest.parent()?`; calls `fs::create_dir_all(dest_parent).ok()?`.
  4. Writes `delivery.data` atomically (`NamedTempFile::new_in(dest_parent)` + `write_all` + `flush` + `set_permissions(0o644)` + `persist(&dest)`).
  5. Persists DAG entry (`dag_store.record(&delivery.digest, direct_dep_entries)` — best-effort warn on error).
  6. If `stream_stdio`: immediately writes the rewritten line (+ `\n` if missing) to `std::io::stderr()` and flushes it so Cargo launches downstream crates right now!
  7. Returns `Some(EmittedPipelinedMetadata { rel_path, digest: delivery.digest, rewritten_artifact_path })`.
- Update `materialize_remote_outputs` & `try_finalize_remote`:
  - Accept `pipelined_emitted: Option<&EmittedPipelinedMetadata>` and `stream_stdio: bool`.
  - When writing staged outputs (`result.exit_code == 0`): if `pipelined_emitted` matches BOTH `entry.rel_path == pm.rel_path && entry.digest == pm.digest`, skip redundant file rewrite (file and DAG entry are already on disk!).
  - On BOTH `result.exit_code == 0` (inside `materialize_remote_outputs`) AND `result.exit_code != 0` non-fallback compile-error return (inside `try_finalize_remote`, e.g. when `rustc` emitted `.rmeta` and then failed in LLVM codegen or post-monomorphization `const` eval!): if `stream_stdio` and `let Some(pm) = pipelined_emitted`, run `stderr = strip_emitted_metadata_json_line(&stderr, &pm.rewritten_artifact_path)` so `run_wrap` (which writes `out.stderr` to `std::io::stderr()`) NEVER emits the `"emit":"metadata"` JSON line a second time!
- Update `run_local_with_dag`:
  - Add `suppress_emitted_metadata_path: Option<&str>` (all existing callers pass `None`; only the post-remote fallback in `run_wrap_inner` passes `pipelined_emitted.as_ref().map(|p| p.rewritten_artifact_path.as_str())` when `stream_stdio == true`).
  - Include `|| suppress_emitted_metadata_path.is_some()` in `intercept_json` (`wrap.rs:1574-1575`) so `stderr` is piped line-by-line whenever duplicate suppression is active.
  - Pre-compute `suppressed_norm = suppress_emitted_metadata_path.map(|p| lexical_normalize(&cwd.join(p)))`.
  - In `run_local_with_dag`'s `stderr` line loop: ALWAYS call `maybe_record_local_json_artifact(...)` first (so local DAG is updated for the locally compiled `.rmeta`), and if `stream_stdio == true` and `let Some(ref suppressed) = suppressed_norm`, check whether the line parses as JSON with `"$message_type" == "artifact" && "emit" == "metadata"` and `lexical_normalize(&cwd.join(artifact_str)) == *suppressed` (handling relative `--out-dir` paths from Cargo!) — if so, skip writing that duplicate line to `stderr`!
- Update `run_wrap_inner` (BOTH hedged and non-hedged daemon paths!):
  - Create `let (pm_tx, mut pm_rx) = mpsc::channel::<PipelinedMetadataDelivery>(4);` and `let mut pm_closed = false;` and `let mut pipelined_emitted: Option<EmittedPipelinedMetadata> = None;`.
  - Call `dc.execute_remote_streaming(..., Some(pm_tx))` as `remote_fut`.
  - **Hedged path** (`!config.client.colocated_worker && config.client.speculative_hedge_delay_ms > 0`):
    - Track `let mut hedge_cancel_tx = Some(hedge_cancel_tx);` and `let mut hedge_done = false;`.
    - Run `let winner_out: Option<WrapOutput> = loop { tokio::select! { ... } };`:
      - `msg = pm_rx.recv(), if !pm_closed =>`:
        - `Some(delivery)`: if `pipelined_emitted.is_none()` and `let Some(emitted) = handle_pipelined_metadata(...)`:
          - Set `pipelined_emitted = Some(emitted);`.
          - Immediately cancel AND drain `hedge_fut` so a racing local hedge can NEVER win or overwrite `.rmeta` after Cargo received remote `.rmeta`:
            ```rust
            if let Some(tx) = hedge_cancel_tx.take() {
                let _ = tx.send(());
            }
            if !hedge_done {
                let _ = (&mut hedge_fut).await;
                hedge_done = true;
            }
            ```
        - `None`: set `pm_closed = true;`.
      - `remote_res = &mut remote_fut =>`:
        - If `let Some(out) = try_finalize_remote(remote_res, ..., pipelined_emitted.as_ref(), stream_stdio)`:
          - Cancel & drain `hedge_fut` if `!hedge_done`.
          - `break Some(out);`
        - Else (remote fell back):
          - Drop `remote_fut` (or let it exit).
          - If `pipelined_emitted.is_none() && !hedge_done && hedge_started.load(Ordering::Acquire)`:
            - Set `hedge_done = true;` and promote `(&mut hedge_fut).await` as before (`break Some(out)` or `break None`).
          - Else:
            - Cancel & drain `hedge_fut` if `!hedge_done`, then `break None` (falls back to `run_local_with_dag(..., suppress_emitted_metadata_path)`).
      - `hedge_res = &mut hedge_fut, if !hedge_done =>`:
        - Set `hedge_done = true;`.
        - Note: `pipelined_emitted` is guaranteed `None` here because first pipelined metadata immediately drained `hedge_fut`.
        - On `Ok(spec_res)`: drop `remote_fut`, promote speculative result, and `break Some(out)` (or `break None` on promote error).
        - On `Err(err)`: log debug and continue the loop (keep polling `remote_fut` and `pm_rx`!).
  - **Non-hedged path** (`colocated_worker || speculative_hedge_delay_ms == 0`):
    - Run `let winner_out: Option<WrapOutput> = loop { tokio::select! { ... } };`:
      - `msg = pm_rx.recv(), if !pm_closed =>`: on `Some(delivery)`, guard `if pipelined_emitted.is_none()` before calling `handle_pipelined_metadata(...)` and setting `pipelined_emitted = Some(emitted)`; on `None`, set `pm_closed = true`.
      - `remote_res = &mut remote_fut =>`: `break try_finalize_remote(remote_res, ..., pipelined_emitted.as_ref(), stream_stdio);`.

### Steps

1. Update `src/worker/executor.rs`: add `PipelinedMetadataEmit`, `ExecutionContext.pipelined_tx`, `should_pipeline_rmeta` (handling `--flag=val` and `--flag val` before `--`), line-by-line `stderr` interception + early `.rmeta` upload/inline, and large-digest-only dedup on final output upload.
2. Update `src/worker/runner.rs`: wire `pipelined_tx` → `JobPipelinedMetadata` forwarder in `run_assigned_job` (awaiting flush before `JobCompleted`, aborting on `ExecutionError`).
3. Update `src/coordinator/state.rs` and `src/coordinator/service.rs`: switch in-flight job channel to `mpsc::unbounded_channel::<JobEvent>()` with per-job `pipelined_sent` cap (`8`), handle `JobPipelinedMetadata` with digest/size validation & pins, cancel job if client disconnects during `PipelinedMetadata` send, and guard retry on BOTH inline-output ingest failure and `verify_and_pin_outputs` failure when `pipelined_emitted == true`.
4. Update `src/client/daemon.rs`: stream `ExecuteRemotePipelinedMetadata` over UDS, cache pipelined `.rmeta` blobs so `Completed` skips re-downloading them while keeping `Completed.output_blobs` complete, and add `DaemonClient::execute_remote_streaming` (always consuming the 1 binary blob frame).
5. Update `src/client/wrap.rs`: implement `handle_pipelined_metadata`, `strip_emitted_metadata_json_line`, guarded `loop { select! { ... } }` for both hedged and non-hedged paths, immediate hedge cancel+drain on first pipelined metadata, `(rel_path, digest)` skip in `materialize_remote_outputs`, and `suppress_emitted_metadata_path` in `run_local_with_dag`.

### Tests
- `executor_should_pipeline_rmeta_detection` (`src/worker/executor.rs` — tests `--json=artifacts` & `--json artifacts`, `--emit=metadata,link` & `--emit metadata,link`, args after `--` ignored, missing `link` returns `false`)
- `executor_emits_pipelined_metadata_during_real_rustc_build` (`src/worker/executor.rs`)
- `wrap_strip_emitted_metadata_json_line_removes_only_matching_metadata` (`src/client/wrap.rs`)
- `coordinator_forwards_pipelined_metadata_before_completed` (`src/coordinator/service.rs`)

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` passes with 0 warnings.

### Commit
`feat(m4a): stream Cargo .rmeta pipelining metadata before remote LLVM finishes`

---

## Phase 3: Continuous `HeartbeatAck` RTT & Real Compilation Throughput EWMA Scoring

**Goal:** Continuously measure live worker RTT via `WorkerHeartbeat.ping_seq` ↔ `CoordinatorToWorker::HeartbeatAck` EWMA, and dynamically adjust per-worker effective speed from actual observed `JobCompleted.duration_ms` EWMA relative to cluster average (when `>= 2` workers have samples).

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`

### Contracts

#### 1. `src/coordinator/service.rs`
- In `WorkerServiceImpl::worker_session`:
  - On `Some(worker_to_coordinator::Msg::Heartbeat(hb))`:
    - Copy `let ping_seq = hb.ping_seq;` BEFORE moving `hb` into `state.update_heartbeat(&worker_id, session_id, hb)`.
    - If `ping_seq > 0`: immediately enqueue `CoordinatorToWorker { msg: Some(coordinator_to_worker::Msg::HeartbeatAck(HeartbeatAck { ping_seq })) }` via `let _ = tx.try_send(Ok(ack_msg));`.
  - `JobCompleted` already passes `done.duration_ms` into `JobEvent::Completed` (from Phase 2).

#### 2. `src/worker/runner.rs`
- Extract pure helper:
  ```rust
  fn update_rtt_ewma(prev_ms: f64, sample_ms: f64) -> f64 {
      let clamped = sample_ms.clamp(0.05, 60_000.0);
      if prev_ms.is_finite() && prev_ms > 0.0 {
          0.7 * prev_ms + 0.3 * clamped
      } else {
          clamped
      }
  }
  ```
- In `run_worker_with_shutdown` session loop (`src/worker/runner.rs`):
  - Change `let mut measured_rtt_ms = (reg_started.elapsed().as_secs_f64() * 1000.0).max(0.0);`.
  - Keep `ping_seq: 0` on the immediate post-registration `WorkerHeartbeat` (handshake already measured initial RTT).
  - Maintain `let mut next_ping_seq: u64 = 1;` and `let mut pending_pings: HashMap<u64, Instant> = HashMap::new();` per session.
  - On every `hb_interval.tick()`:
    - Prune entries in `pending_pings` older than `Duration::from_secs(30)`; if `pending_pings.len() >= 16`, remove the oldest key.
    - Allocate `let seq = next_ping_seq; next_ping_seq = next_ping_seq.wrapping_add(1).max(1);`.
    - Insert `(seq, Instant::now())` into `pending_pings`.
    - Send `WorkerHeartbeat { active_jobs, speed_score, rtt_ms: measured_rtt_ms, ping_seq: seq }`.
  - On `Some(coordinator_to_worker::Msg::HeartbeatAck(ack))`:
    - If `let Some(sent_at) = pending_pings.remove(&ack.ping_seq)`:
      - `measured_rtt_ms = update_rtt_ewma(measured_rtt_ms, sent_at.elapsed().as_secs_f64() * 1000.0);`

#### 3. `src/coordinator/state.rs`
- Add `job_ms_ewma: Option<f64>` and `throughput_factor: f64` (initial `1.0`) to `WorkerSessionEntry`, and `cluster_job_ms_ewma: Option<f64>` to `RegistryInner`.
- Add helper `fn recompute_throughput_factors(inner: &mut RegistryInner)`:
  - Count online workers in `inner.workers.values()` where `w.job_ms_ewma.is_some()`.
  - If count `< 2` (or `inner.cluster_job_ms_ewma` is `None` or `<= 0.0`): set `w.throughput_factor = 1.0` for EVERY worker in `inner.workers.values_mut()` (preventing single-worker `CLUSTER_ALPHA` vs `WORKER_ALPHA` drift from ever triggering spurious `PreferLocal`!).
  - Else (`count >= 2`, `cluster_ewma > 0.0`): for every worker in `inner.workers.values_mut()`, set `w.throughput_factor = match w.job_ms_ewma { Some(w_ewma) if w_ewma > 0.0 => (cluster_ewma / w_ewma).clamp(0.25, 2.0), _ => 1.0 };`.
- Call `recompute_throughput_factors(&mut inner)` in:
  - `finish_job`: when `event` is `JobEvent::Completed { result, duration_ms, .. }` with `result.exit_code == 0 && *duration_ms >= 50`:
    - Update `cluster_job_ms_ewma` (`const CLUSTER_ALPHA: f64 = 0.15;`) and `worker.job_ms_ewma` (`const WORKER_ALPHA: f64 = 0.30;`), then call `recompute_throughput_factors(&mut inner)`.
  - `register_worker` when `old_entry.is_some()` (a reconnecting worker replaces its previous entry with `job_ms_ewma: None`, which can drop the sampled-worker count from 2 to 1!).
  - `unregister_worker_session` (after removing worker) and `expire_stale_workers` (after removing expired workers), so dropping from 2 workers to 1 resets the remaining worker's `throughput_factor` cleanly to `1.0`.
- Update `worker_effective_speed(w)`:
  ```rust
  fn worker_effective_speed(w: &WorkerSessionEntry) -> f64 {
      let base = if w.last_speed_score.is_finite() && w.last_speed_score > 0.0 {
          w.last_speed_score
      } else {
          1.0
      };
      let tf = if w.throughput_factor.is_finite() && w.throughput_factor > 0.0 {
          w.throughput_factor
      } else {
          1.0
      };
      let rtt_ms = if w.last_rtt_ms.is_finite() && w.last_rtt_ms > 0.0 {
          w.last_rtt_ms
      } else {
          0.0
      };
      (base * tf) / (1.0 + rtt_ms / 100.0)
  }
  ```
- In `cluster_status`: report `speed_score: w.last_speed_score * w.throughput_factor` on `WorkerSummary` so `many-rusts status` shows real observed throughput-adjusted speed!

### Steps

1. Wire `HeartbeatAck` echo in `src/coordinator/service.rs` and `update_rtt_ewma` + `ping_seq` / `pending_pings` in `src/worker/runner.rs`.
2. Implement `job_ms_ewma`, `cluster_job_ms_ewma`, `throughput_factor`, and `recompute_throughput_factors` in `src/coordinator/state.rs` (called from `finish_job`, `register_worker` on replacement, `unregister_worker_session`, and `expire_stale_workers`) and incorporate into `worker_effective_speed` and `cluster_status`.
3. Add unit tests covering `HeartbeatAck` RTT EWMA, single-worker `throughput_factor == 1.0` invariant, and multi-worker throughput-factor routing adaptation.

### Tests
- `coordinator_heartbeat_ack_echoes_ping_seq` (`src/coordinator/service.rs`)
- `coordinator_throughput_ewma_shifts_routing_from_slow_worker_to_fast_worker` (`src/coordinator/service.rs` — also verifies single-worker cluster keeps `throughput_factor == 1.0` across varying job durations and resets to `1.0` when peer disconnects)
- `worker_rtt_ewma_update_smooths_samples` (`src/worker/runner.rs`)

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` passes with 0 warnings.

### Commit
`feat(m4a): add continuous HeartbeatAck RTT measurement and compilation throughput EWMA scoring`

---

## Phase 4: End-to-End Integration Tests (`tests/m4a_perf_pipelining_e2e.rs`)

**Goal:** Add a dedicated M4a E2E test suite verifying inline small blobs, Coordinator `HotChunkCache` hits, Cargo `.rmeta` pipelining end-to-end (including deterministic early-arrival verification, speculative hedge cancellation, and non-duplicate metadata JSON emission), continuous `HeartbeatAck` RTT updates, and throughput-based scheduler adaptation.

**Edit:**
- `tests/m4a_perf_pipelining_e2e.rs` (new)

### Tests (`tests/m4a_perf_pipelining_e2e.rs`)
All tests use `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`, isolate `CARGO_HOME`, `XDG_CONFIG_HOME`, `MANY_RUSTS_DAEMON_SOCKET`, `MANY_RUSTS_DATA_DIR`, and `MANY_RUSTS_HEDGE_DELAY_MS` in per-test `TempDir`s, set `RUSTUP_TOOLCHAIN=stable` when available, and clean up daemons/workers/coordinators cleanly.

1. `e2e_m4a_inline_small_blobs_and_hot_cache_hit`:
   - Compiles a small standalone `rlib` through the local daemon + Coordinator + real Worker, verifying `exit_code == 0`, valid `.rlib` + `.d` on disk, Action Cache populated, and `coord.state.hot_cache.stats()` populated on large-blob `UploadBlob` + `DownloadBlob` (verifying `hits >= 1` on repeated `DownloadBlob`).
2. `e2e_m4a_pipelined_metadata_arrives_before_completed_and_cancels_hedge`:
   - Uses a deterministic synchronization gate (`Arc<tokio::sync::Notify>` or `oneshot` channel `release_completed_tx` / `release_completed_rx`):
     - Mock worker (advertising `discover_toolchains()`, `speed_score = 0.0`) receives `AssignJob`, immediately emits `JobPipelinedMetadata` (with real pre-compiled `.rmeta` inline blob + `"emit":"metadata"` JSON line), and then **awaits `release_completed_rx`** before sending `JobCompleted` (with both `.rmeta` and `.rlib` outputs and stderr containing both `"emit":"metadata"` and `"emit":"link"`).
     - Uses a fake `rustc` script whose basename is literally `rustc` (e.g. `bin_dir.join("rustc")`, since `ProbeCache::probe_driver` rejects other basenames; handles `-V`/`-vV`/`--print sysroot`, writing a marker file if ever invoked as a compile/hedge), starts the daemon explicitly beforehand (so cold daemon spawn doesn't race the hedge timer), and runs `many-rusts wrap` (streaming stdio) with `--emit=dep-info,metadata,link --error-format=json --json=artifacts` and `MANY_RUSTS_HEDGE_DELAY_MS=300`.
     - Test polls for `.rmeta` appearing on disk (with 5s timeout); once observed on disk, sleeps 450ms (`> 300ms` hedge delay) while `JobCompleted` is STILL gated, verifies the hedge marker file does NOT exist (proving hedge was cancelled!), and then releases `release_completed_tx` so `JobCompleted` finishes!
     - Asserts:
       - `.rmeta` appeared on disk BEFORE `JobCompleted` was released (100% deterministic proof of live pipelining!).
       - Speculative local hedge never spawned.
       - Final `stderr` contains the `"emit":"metadata"` JSON line **exactly once** (not duplicated on `Completed`!), plus `"emit":"link"`.
       - Build exits `0` with both `.rmeta` and `.rlib` on disk and DAG entries recorded.
3. `e2e_m4a_cargo_multi_layer_workspace_pipelined_build`:
   - Builds a 3-layer Cargo workspace (`layer1 -> layer2 -> layer3 -> app`) with `many-rusts cargo build --release` against 1 Coordinator + 2 real Workers (`MANY_RUSTS_COLOCATED_WORKER=1`), verifying exit 0, exact binary output, `action_cache_entries >= 3`, and warm rebuild cache hits.
4. `e2e_m4a_continuous_rtt_and_throughput_ewma_adaptation`:
   - Connects 2 mock workers (`w-a`, `w-b`, identical initial `speed_score = 4.0`, `rtt_ms = 1.0`, `max_concurrent_jobs = 2`).
   - Sends `WorkerHeartbeat { ping_seq: 1, ... }` from `w-a` and asserts `HeartbeatAck { ping_seq: 1 }` is received immediately.
   - Completes 4 jobs on `w-a` with `duration_ms = 4000` and 4 jobs on `w-b` with `duration_ms = 500`, then submits a new job with both workers idle and asserts `w-b` is selected over `w-a` and `GetClusterStatus` reports `w-b.speed_score > w-a.speed_score`.

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes (all unit + M1 + M2a + M2b + M3 + M4a tests).
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` passes with 0 warnings.

### Commit
`test(m4a): add E2E tests for inline CAS blobs, HotChunkCache, .rmeta pipelining, and adaptive scheduling`
