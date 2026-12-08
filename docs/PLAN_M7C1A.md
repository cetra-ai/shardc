# Plan: Milestone 7c-1a — Worker & Coordinator Streaming CAS Pipeline

## Summary

Milestone 7c-1a eliminates full-blob RAM buffering and store-and-forward compression stalls on the worker and coordinator sides of the CAS pipeline: shared streaming primitives add adaptive zstd chunk compression (`level 3` for `<= 8 MiB`, `level 1` for `> 8 MiB`), lock-free `pread` bounded-parallel file-to-`BlobChunk` encoding, streaming file BLAKE3 hashing, and file-backed ELF `DT_NEEDED` validation; workers hash, ELF-inspect, and stream-upload large outputs directly from disk across main outputs, large pipelined `.rmeta`, and shard artifacts; and the coordinator streams hot-cache misses directly from pinned CAS files on disk across both `DownloadBlob` and `BatchDownloadBlobs`.

## Prerequisites

- Base commit: `main` at `4d6d0df` (includes Milestones 7a, 7b, and the `MANY_RUSTS_TRACE_FILE` profiler).
- Remote build/test host: `precision-5770-vm` (never run `cargo` locally on `ragnarok`).
- No new external crate dependencies are required (`blake3`, `zstd`, `tempfile`, `tokio`, `tokio-stream`, `anyhow`, `async-trait`, `thiserror` are already in `Cargo.toml`).

## Read First

- [docs/DESIGN_COLD_BUILDS.md](../docs/DESIGN_COLD_BUILDS.md) — §3.3 (M7c-1), §4 (D4), §6 (Milestone 7c-1a)
- [src/cas.rs](../src/cas.rs) — `CasStore::blob_path` (`:284`), `pin_with_size` (`:334`), `compress_chunk`/`encode_blob_chunks`/`encode_inline_blob` (`:683–772`), `HotChunkCache` (`:899–991`)
- [src/elf.rs](../src/elf.rs) — `ElfError` (`:1–11`), `is_elf_bytes`, `parse_dt_needed`, `map_vaddr_to_offset`, `is_allowed_native_dt_needed`, `check_native_elf_dt_needed` (`:95–330`)
- [src/worker/executor.rs](../src/worker/executor.rs) — `OutputUploader` (`:26–36`), `collect_shard_blob` (`:431–461`), pipelined `.rmeta` (`:759–791`), main output loop (`:1170–1295`)
- [src/worker/runner.rs](../src/worker/runner.rs) — `WorkerCasPool`, `GrpcOutputUploader`, `AbortOnDrop` (`:66–171`)
- [src/coordinator/service.rs](../src/coordinator/service.rs) — `download_blob` (`:472–493`), `batch_download_blobs` (`:545–586`), `load_blob_chunks_cached` (`:612–651`), `ActiveBlobUpload` (`:653–787`)

## What It Is, and What It Is Not

**What works when done:**
- Adaptive zstd chunk compression (`level 3` for `<= 8 MiB`, `level 1` for `> 8 MiB`) and bounded-parallel (`<= 4` tasks, lock-free `pread`) streaming file-to-`BlobChunk` encoding (`~8–10 MiB` peak RAM regardless of blob size, chunk 0 emitted immediately).
- File-backed worker output BLAKE3 hashing, file-backed ELF `DT_NEEDED` validation (`src/elf.rs`), and file-backed streaming `GrpcOutputUploader` across main outputs, large pipelined `.rmeta`, and shard artifacts.
- Coordinator `CasService::download_blob` and `batch_download_blobs` stream hot-cache misses directly from pinned CAS files on disk (`pin_with_size(&key, Duration::ZERO)`, accumulating into `HotChunkCache` only while compressed total `<= max_bytes / 4` and the encoder completes cleanly), eliminating full-blob coordinator RAM spikes and store-and-forward latency.

**What is out of scope:**
- Client daemon CAS channel pool, off-executor streaming client decompression, file-backed UDS staging/rename, and streaming BwoB stub hydration (`src/stub.rs`, `src/config.rs`, `src/client/daemon.rs`, `src/client/wrap.rs`) → **M7c-1b**.
- Coordinator cut-through live upload relay (`UploadBlobLive` bidi RPC) → **M7c-2**.
- Opt-in direct LAN worker-to-client fetch (`--cas-listen`, HMAC tokens, `DirectBlobHint`) → **M7c-3**.
- Cross-arch LLVM bitcode CGU sharding → **M7e-0 / M7e-1 / M7e-2**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D4** | Split CAS improvements into streaming worker/coordinator (`M7c-1a`), streaming client + file-backed UDS (`M7c-1b`), coordinator cut-through relay (`M7c-2`), and opt-in direct LAN fetch (`M7c-3`). |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5 (#2): CAS pipeline order `M7c-1 → M7c-2 → M7c-3` approved.

## Versions

No new dependencies are added in Milestone 7c-1a.

## Phase Dependency Graph

```text
  Phase 7c1a.1 (src/cas.rs, src/elf.rs)
         │
         ├────────────────────────────┐
         ▼                            ▼
  Phase 7c1a.2                 Phase 7c1a.3
  (src/worker/executor.rs,     (src/coordinator/service.rs)
   src/worker/runner.rs)
```

- **Sequential first:** Phase 7c1a.1 introduces the shared streaming CAS and file-backed ELF primitives.
- **Parallelizable after 7c1a.1:** Phases 7c1a.2 (worker) and 7c1a.3 (coordinator) have strictly disjoint **Edit** lists and run in parallel from the Phase 7c1a.1 commit.

---

## Phase 7c1a.1 — Shared Streaming CAS & File-Backed ELF Primitives

### Goal
Add adaptive zstd chunk compression, lock-free `pread` bounded-parallel streaming file-to-`BlobChunk` encoding, streaming file BLAKE3 hashing, and file-backed ELF `DT_NEEDED` validation.

### Edit
- `src/cas.rs`
- `src/elf.rs`

### Contracts

In `src/cas.rs`:
```rust
pub const ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
pub const ZSTD_LEVEL_DEFAULT: i32 = 3;
pub const ZSTD_LEVEL_FAST: i32 = 1;
pub const STREAM_ENCODE_MAX_PARALLEL: usize = 4;

pub fn adaptive_zstd_level(total_size: u64) -> i32 {
    if total_size <= ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES {
        ZSTD_LEVEL_DEFAULT
    } else {
        ZSTD_LEVEL_FAST
    }
}

pub fn compress_chunk_level(raw: &[u8], level: i32) -> Result<Vec<u8>, CasError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    zstd::bulk::compress(raw, level).map_err(|e| CasError::Codec(e.to_string()))
}

/// Streams a file in 64 KiB chunks (retrying `std::io::ErrorKind::Interrupted`) into a BLAKE3
/// hasher, returning `(hex_digest, size_bytes)`.
pub fn hash_file_streaming(path: &Path) -> Result<(String, u64), CasError>;

/// Spawns a bounded-parallel streaming file-chunk encoder (`<= STREAM_ENCODE_MAX_PARALLEL`
/// concurrent `pread` + adaptive-zstd blocking tasks) sending ordered `BlobChunk`s to `tx`.
///
/// If `keep_alive` is provided (e.g. a coordinator `CasStore` `PinGuard`), it is explicitly
/// dropped BEFORE sending any terminal `Err` and BEFORE dropping `tx` on every exit path so
/// callers observing `Err` or stream EOF never race pin release.
pub fn spawn_stream_encode_file_chunks(
    digest: String,
    path: PathBuf,
    expected_size: u64,
    session_id: String,
    keep_alive: Option<PinGuard>,
    tx: tokio::sync::mpsc::Sender<Result<BlobChunk, CasError>>,
) -> tokio::task::JoinHandle<()>;
```
- Replace `const ZSTD_LEVEL: i32 = 3;` (`src/cas.rs:683`) with `ZSTD_LEVEL_DEFAULT`, updating `compress_chunk` to delegate to `compress_chunk_level(raw, ZSTD_LEVEL_DEFAULT)` and `encode_inline_blob` (`:756`) to use `ZSTD_LEVEL_DEFAULT`.
- Update `encode_blob_chunks` to use `adaptive_zstd_level(total_size)` via `compress_chunk_level(slice, level)`.
- Exact teardown & error invariants inside `spawn_stream_encode_file_chunks`:
  - Open `std::fs::File::open(&path)` and call `file.metadata()` inside `tokio::task::spawn_blocking`:
    - `std::io::Error` from `File::open` or `metadata` maps to `CasError::Io(e)`.
    - `JoinError` from `spawn_blocking` maps to `CasError::Codec(format!("file open task failed: {e}"))`.
    - `actual_size != expected_size` maps to `CasError::Codec(format!("file size mismatch for {}: expected {expected_size}, got {actual_size}", path.display()))`.
    - On any of these open/stat/size errors: explicitly `drop(keep_alive);` **before** `let _ = tx.send(Err(err)).await; drop(tx);` and return.
  - If `expected_size == 0`: send the single empty `BlobChunk { digest, total_size: 0, offset: 0, zstd_data: Vec::new(), raw_len: 0, session_id }`, then explicitly `drop(file); drop(keep_alive); drop(tx);` and return.
  - Otherwise wrap `file` in `Arc<std::fs::File>`, compute `level = adaptive_zstd_level(expected_size)` and `parallelism = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, STREAM_ENCODE_MAX_PARALLEL)`.
  - Maintain `in_flight: VecDeque<tokio::task::JoinHandle<Result<BlobChunk, CasError>>>`:
    - Refill up to `parallelism` tasks in ascending `chunk_idx` / `offset` order (`chunk_len = (expected_size - offset).min(CHUNK_SIZE_BYTES as u64) as usize`).
    - Each `spawn_blocking` task allocates `vec![0u8; chunk_len]`, reads exact bytes via `std::os::unix::fs::FileExt::read_exact_at(&*file, &mut raw, offset)`, calls `compress_chunk_level(&raw, level)`, drops `raw`, and returns `BlobChunk` (setting `digest`, `total_size`, `session_id` on `chunk_idx == 0` only).
    - Pop the front `JoinHandle`, await it:
      - On `Ok(Ok(chunk))`: `if tx.send(Ok(chunk)).await.is_err() { abort all in_flight; break; }`
      - On `Ok(Err(err))`: abort all remaining `in_flight`, drop `in_flight` and `file`, explicitly `drop(keep_alive);`, then `let _ = tx.send(Err(err)).await; drop(tx); return;`
      - On `Err(join_err)`: abort all remaining `in_flight`, drop `in_flight` and `file`, explicitly `drop(keep_alive);`, then `let _ = tx.send(Err(CasError::Codec(format!("chunk encode task failed: {join_err}")))).await; drop(tx); return;`
  - On normal loop completion / receiver disconnect: drop `in_flight`, drop `file`, explicitly `drop(keep_alive);`, and ONLY THEN `drop(tx);` so any receiver observing `Err` or channel close is guaranteed `PinGuard` has already decremented `pin_count`.

In `src/elf.rs`:
- Add `Io` variant to `ElfError` (`src/elf.rs:1–11`):
  ```rust
  #[error("io error reading ELF file: {0}")]
  Io(#[from] std::io::Error),
  ```
- Widen internal `map_vaddr_to_offset(loads: &[PtLoad], vaddr: u64, file_len: u64) -> Result<u64, ElfError>` (converting to `usize` in the `&[u8]` caller `parse_dt_needed`) so `parse_dt_needed_file` handles `u64` file offsets cleanly without 32-bit `usize` truncation.
- Add `const MAX_ELF_TABLE_READ_BYTES: usize = 16 * 1024 * 1024;` and public helpers:
  - `pub fn is_elf_file(path: &Path) -> Result<bool, ElfError>`: opens `File::open(path)?`, loops `read` up to 4 bytes (retrying `ErrorKind::Interrupted`), returns `Ok(n == 4 && &buf[..4] == ELF_MAGIC)` (never returns `UnexpectedEof` on `< 4 B` files).
  - `pub fn parse_dt_needed_file(path: &Path) -> Result<Vec<String>, ElfError>`:
    - Opens `File::open(path)?`, gets `file_len = file.metadata()?.len()`.
    - Reads `hdr_len = usize::try_from(file_len.min(64)).unwrap_or(64)` bytes at offset `0` via `read_exact_at`. Validates `< 16` / magic / `ei_class` / `ei_data` / `min_ehdr` (`52` for ELF32, `64` for ELF64) returning `ElfError::InvalidHeader` / `ElfError::UnsupportedFormat` identically to `parse_dt_needed(&[u8])`.
    - Validates `ph_table_bytes <= MAX_ELF_TABLE_READ_BYTES` and `ph_table_end <= file_len` (returning `ElfError::OutOfBounds(...)` if exceeded), reads only `ph_table` via `read_exact_at`.
    - Validates `dyn_sz <= MAX_ELF_TABLE_READ_BYTES` and `dyn_end <= file_len`, reads only `PT_DYNAMIC` segment via `read_exact_at`.
    - For `DT_STRTAB`:
      - When `DT_STRSZ` is `Some(sz)`: requires `sz <= MAX_ELF_TABLE_READ_BYTES as u64` and `strtab_off.checked_add(sz).is_some_and(|end| end <= file_len)`, returning `ElfError::OutOfBounds(...)` if exceeded (strict bounded read, unlike the in-memory slice clamp in `parse_dt_needed`).
      - When `DT_STRSZ` is `None`: caps read length at `(file_len - strtab_off).min(MAX_ELF_TABLE_READ_BYTES as u64)` so `> 16 MiB` binaries without `DT_STRSZ` never fail spuriously.
    - Shares the core `PT_LOAD` / `PT_DYNAMIC` / `DT_STRTAB` slice parsing helpers with `parse_dt_needed(&[u8])` so all valid ELF binaries produce 100% identical `DT_NEEDED` outputs.
  - `pub fn check_native_elf_dt_needed_file(path: &Path) -> Result<Vec<String>, ElfError>`: calls `parse_dt_needed_file(path)?` and filters with `is_allowed_native_dt_needed` (`src/elf.rs:299`).

### Steps
1. Implement adaptive zstd (`ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES`, `ZSTD_LEVEL_DEFAULT`, `ZSTD_LEVEL_FAST`, `STREAM_ENCODE_MAX_PARALLEL`, `adaptive_zstd_level`, `compress_chunk_level`), `hash_file_streaming`, and `spawn_stream_encode_file_chunks` in `src/cas.rs`; update `compress_chunk`, `encode_blob_chunks`, and `encode_inline_blob`.
2. Add `ElfError::Io`, widen `map_vaddr_to_offset` to `u64`, and implement `is_elf_file`, `parse_dt_needed_file`, and `check_native_elf_dt_needed_file` in `src/elf.rs`.
3. Add unit tests in `src/cas.rs` and `src/elf.rs`.

### Tests
- In `src/cas.rs`:
  - `adaptive_zstd_level_and_stream_encode_file_chunks_roundtrip`: tests `adaptive_zstd_level(8 MiB) == 3`, `adaptive_zstd_level(8 MiB + 1) == 1`; stream-encodes `0 B`, `100 KiB`, and `9 MiB` files via `spawn_stream_encode_file_chunks`, decompresses every chunk, verifies contiguous offsets, chunk 0 metadata, exact byte + BLAKE3 parity with `hash_file_streaming`, missing-file `CasError::Io` + wrong-size `CasError::Codec` (both releasing `PinGuard` before sending `Err`), early receiver drop clean exit, and `PinGuard` release before channel close on normal EOF.
- In `src/elf.rs`:
  - `parse_dt_needed_file_matches_in_memory_parser`: tests `< 4 B` non-ELF file (`is_elf_file == Ok(false)`, `parse_dt_needed_file == Err(InvalidHeader)`), `#[cfg(target_os = "linux")]` real ELF binary (`std::env::current_exe()`), synthetic ELF32 (`52 B` header) + ELF64 fixtures, and a truncated-`DT_STRSZ` fixture returning `ElfError::OutOfBounds` — asserts exact parity with `parse_dt_needed` / `check_native_elf_dt_needed` on all valid ELFs.

### Done When
- `cargo test --lib cas::tests` passes.
- `cargo test --lib elf::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1a): add streaming CAS file encoder and file-backed ELF parser`

---

## Phase 7c1a.2 — Worker File-Backed Hashing, ELF Inspection & Streaming Upload

### Goal
Eliminate full-blob RAM allocations on workers by hashing, ELF-inspecting, and streaming large output files directly from disk via `spawn_stream_encode_file_chunks` in `GrpcOutputUploader` and `LocalProcessExecutor`.

### Edit
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

In `src/worker/executor.rs` (import `anyhow::Context`):
```rust
#[derive(Debug)]
pub enum OutputUploadPayload {
    Bytes(Vec<u8>),
    File { path: PathBuf, size_bytes: u64 },
}

#[derive(Debug)]
pub struct OutputUploadEntry {
    pub digest: String,
    pub payload: OutputUploadPayload,
}
```
Extend `OutputUploader` (`src/worker/executor.rs:26–36`) with a default-implemented method so all existing mocks (`MockUploader`, `BatchTrackingUploader`, `CoordCasUploader` in `tests/m6a1_tree_bundles_e2e.rs`) stay 100% compatible without changes:
```rust
#[async_trait::async_trait]
pub trait OutputUploader: Send + Sync {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()>;

    async fn upload_blobs(&self, blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
        for (digest, data) in blobs {
            self.upload_blob(&digest, data).await?;
        }
        Ok(())
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        let mut blobs = Vec::with_capacity(entries.len());
        for entry in entries {
            let data = match entry.payload {
                OutputUploadPayload::Bytes(b) => b,
                OutputUploadPayload::File { path, .. } => tokio::fs::read(&path)
                    .await
                    .with_context(|| format!("failed reading output file {}", path.display()))?,
            };
            blobs.push((entry.digest, data));
        }
        self.upload_blobs(blobs).await
    }
}
```

In `src/worker/runner.rs`:
- Implement `GrpcOutputUploader::upload_blob_entries` (and delegate `GrpcOutputUploader::upload_blobs` to `upload_blob_entries` to avoid duplicating the `JoinSet` logic):
  - Deduplicates by `digest` (preserving first `OutputUploadPayload`).
  - Spawns up to `MAX_CONCURRENT_CAS_TRANSFERS` (`16`) tasks in a `JoinSet`:
    - `OutputUploadPayload::Bytes(data)`: encodes via `spawn_blocking(encode_blob_chunks)` + `task_client.upload_blob(tokio_stream::iter(chunks))`.
    - `OutputUploadPayload::File { path, size_bytes }`:
      - Creates `(res_tx, mut res_rx) = mpsc::channel::<Result<BlobChunk, CasError>>(8)`, `(chunk_tx, chunk_rx) = mpsc::channel::<BlobChunk>(8)`, and `enc_err: Arc<std::sync::Mutex<Option<String>>>`.
      - Spawns `let mut enc_guard = AbortOnDrop(spawn_stream_encode_file_chunks(digest.clone(), path, size_bytes, String::new(), None, res_tx));` and a tiny bridge task `let mut bridge_guard = AbortOnDrop(tokio::spawn(async move { ... }))` that forwards `Ok(chunk)` into `chunk_tx` and on `Err(e)` stores `*enc_err.lock().unwrap_or_else(|p| p.into_inner()) = Some(e.to_string())` **strictly before** breaking and dropping `chunk_tx` (guaranteeing `enc_err` is already populated whenever `upload_blob` returns due to an encoder failure, and `AbortOnDrop` aborts both tasks cleanly on cancellation or early error).
      - Calls `let rpc_res = task_client.upload_blob(ReceiverStream::new(chunk_rx)).await;` **without** early `?`:
        1. Check `enc_err` **first** (`if let Some(err) = enc_err.lock().unwrap_or_else(|p| p.into_inner()).clone() { anyhow::bail!("stream encode failed for {digest}: {err}"); }`) — early return drops `bridge_guard` and `enc_guard`, aborting both immediately.
        2. Check `rpc_res.map_err(|status| anyhow::anyhow!("UploadBlob failed for {digest}: {status}"))?;` — early return on server/transport error aborts both immediately with zero hang or wasted disk I/O.
        3. Only on `Ok(_)` (stream reached clean EOF), await `let _ = (&mut bridge_guard.0).await; let _ = (&mut enc_guard.0).await;` and re-check `enc_err` before returning `Ok(())`.

In `src/worker/executor.rs` (`LocalProcessExecutor`):
1. **Main output loop (`:1185–1284`):**
   - Carry `size_bytes = meta.len()` from the existing `entry.metadata()` call at `:1158` in `emitted` (or map `tokio::fs::metadata(&full_path).await` errors to `ExecutionOutcome::ExecutionError(...)`, since `execute` returns `ExecutionOutcome`, not `Result`).
   - **Small/dep-info branch** (`rel_path.ends_with(".d")` OR `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`):
     - Read bytes, rewrite `.d` paths if `rel_path.ends_with(".d")`, run existing `is_elf_bytes` / `check_native_elf_dt_needed` / `parse_dt_needed`, compute `blake3::hash(&data)` and `size_bytes = data.len() as u64`.
     - Preserve the outer `if seen_digests.insert(digest.clone())` guard: inline if `data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES && inline_total_bytes.saturating_add(data.len()) <= MAX_INLINE_OUTPUT_TOTAL_BYTES`, else if `!already_uploaded.contains(&digest)` push `OutputUploadEntry { digest: digest.clone(), payload: OutputUploadPayload::Bytes(data) }`.
     - Push `OutputFile { rel_path, digest, size_bytes, is_executable }` to `outputs`.
   - **Large file-backed branch** (`!rel_path.ends_with(".d") && size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64`):
     - Run a single `tokio::task::spawn_blocking` closure returning `Result<(String, u64), ExecutionOutcome>` (with outer `spawn_blocking` `JoinError` mapped to `ExecutionOutcome::ExecutionError(format!("output inspection task failed for {rel_path}: {e}"))`):
       1. When `matches!(ctx.link_mode, LinkMode::WorkerNativeLibc | LinkMode::ClientVirtualSysroot)`:
          - Call `crate::elf::is_elf_file(&path)`:
            - `Err(ElfError::Io(e))` → return `Err(ExecutionOutcome::ExecutionError(format!("failed reading output {}: {e}", path.display())))`.
            - `Err(err)` → return `Err(ExecutionOutcome::LinkFallback { reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"), missing_native_libs: Vec::new() })`.
            - `Ok(true)`:
              - If `enforce_os_dt_needed` is `true`: call `crate::elf::check_native_elf_dt_needed_file(&path)`:
                - `Ok(disallowed)` if `!disallowed.is_empty()` → return `Err(ExecutionOutcome::LinkFallback { reason: format!("disallowed DT_NEEDED in {rel_path}: {}", disallowed.join(", ")), missing_native_libs: Vec::new() })`.
                - `Ok(_)` → continue.
                - `Err(ElfError::Io(e))` → return `Err(ExecutionOutcome::ExecutionError(format!("failed reading output {}: {e}", path.display())))`.
                - `Err(err)` → return `Err(ExecutionOutcome::LinkFallback { reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"), missing_native_libs: Vec::new() })`.
              - Else (`enforce_os_dt_needed` is `false`, e.g., `LinkMode::ClientVirtualSysroot` non-proc-macro binaries): call `crate::elf::parse_dt_needed_file(&path)`:
                - `Ok(_)` → valid ELF, **accept any returned `DT_NEEDED` list** (matches existing `executor.rs:1236–1241`).
                - `Err(ElfError::Io(e))` → return `Err(ExecutionOutcome::ExecutionError(format!("failed reading output {}: {e}", path.display())))`.
                - `Err(err)` → return `Err(ExecutionOutcome::LinkFallback { reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"), missing_native_libs: Vec::new() })`.
       2. Call `crate::cas::hash_file_streaming(&path)`, mapping any `CasError` to `Err(ExecutionOutcome::ExecutionError(format!("failed hashing output {}: {e}", path.display())))`, and return `Ok((digest, actual_size))`.
     - If `seen_digests.insert(digest.clone()) && !already_uploaded.contains(&digest)`: push `OutputUploadEntry { digest: digest.clone(), payload: OutputUploadPayload::File { path: full_path, size_bytes: actual_size } }` to `to_upload`.
     - Push `OutputFile { rel_path, digest, size_bytes: actual_size, is_executable }` to `outputs`.
   - Upload `to_upload` via `cas_uploader.upload_blob_entries(to_upload)` inside the existing `tokio::select!` with `cancel_fut` and `sleep`.
2. **Pipelined `.rmeta` (`:759–791`):**
   - Clone `let artifact_path_buf = artifact_path.to_path_buf();` and stat it.
   - If `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`: read + hash + inline as today.
   - Else: run `spawn_blocking(move || crate::cas::hash_file_streaming(&p))` → `(digest, actual_size)`, upload via `uploader_c.upload_blob_entries(vec![OutputUploadEntry { digest: digest.clone(), payload: OutputUploadPayload::File { path: artifact_path_buf, size_bytes: actual_size } }]).await`, and on `Ok(())` insert `digest` into `uploaded_digests_c`.
3. **Shard CGU artifacts (`collect_shard_blob`, `:431–461`, and `to_upload: Vec<OutputUploadEntry>` at `:1026`):**
   - Stat `full_path`; if `size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 && (*inline_total_bytes as u64).saturating_add(size_bytes) <= MAX_INLINE_OUTPUT_TOTAL_BYTES as u64`, read + hash and preserve `if seen_digests.insert(digest.clone())` (inline if `data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES && inline_total_bytes.saturating_add(data.len()) <= MAX_INLINE_OUTPUT_TOTAL_BYTES`, else push `OutputUploadEntry { digest: digest.clone(), payload: OutputUploadPayload::Bytes(data) }`); else hash via `spawn_blocking(hash_file_streaming)` and preserve `if seen_digests.insert(digest.clone()) { to_upload.push(OutputUploadEntry { digest: digest.clone(), payload: OutputUploadPayload::File { path: full_path, size_bytes: actual_size } }); }`, uploading via `cas_uploader.upload_blob_entries(to_upload)`.

### Steps
1. Add `anyhow::Context`, `OutputUploadPayload`, `OutputUploadEntry`, and `OutputUploader::upload_blob_entries` in `src/worker/executor.rs`.
2. Refactor `LocalProcessExecutor` main output loop, pipelined `.rmeta` upload, and `collect_shard_blob` in `src/worker/executor.rs`.
3. Implement streaming `GrpcOutputUploader::upload_blob_entries` (and delegate `upload_blobs`) in `src/worker/runner.rs` using `spawn_stream_encode_file_chunks` + `AbortOnDrop` + encoder-error-first checking.
4. Add unit tests in `src/worker/executor.rs` and `src/worker/runner.rs`.

### Tests
- In `src/worker/runner.rs`:
  - `grpc_output_uploader_streams_large_file_entry_without_buffering`: creates a `9 MiB` temp file, uploads via `GrpcOutputUploader::upload_blob_entries` (`OutputUploadPayload::File`) to an in-process mock `CasService`, verifies all chunks arrive in order with valid zstd decompression and exact BLAKE3 match; also verifies missing/wrong-size file surfaces encoder `Err`.
- In `src/worker/executor.rs`:
  - `executor_large_output_uses_file_backed_upload_entry`: runs a tiny shell script emitting a `300 KiB` file (`> 256 KiB`) and a small `.d` file, using a test `OutputUploader` overriding `upload_blob_entries` to assert the `.d` file is inlined while the `300 KiB` file arrives as `OutputUploadPayload::File` with exact digest & size.
  - `executor_large_client_virtual_sysroot_elf_allows_non_os_dt_needed`: emits a `> 256 KiB` synthetic ELF binary with non-OS `DT_NEEDED` (e.g. `libssl.so.3`) under `LinkMode::ClientVirtualSysroot` (non-proc-macro, `enforce_os_dt_needed == false`) and asserts `ExecutionOutcome::Completed` with `OutputUploadPayload::File`; also asserts the same `> 256 KiB` ELF under `LinkMode::WorkerNativeLibc` (`enforce_os_dt_needed == true`) returns `ExecutionOutcome::LinkFallback` citing `libssl.so.3`.

### Done When
- `cargo test --lib worker::executor::tests` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1a): stream worker output hashing, ELF checks, and CAS uploads from disk`

---

## Phase 7c1a.3 — Coordinator Streaming Disk-Read CAS Downloads

### Goal
Replace full-blob RAM buffering (`cas.read_bytes` + `encode_blob_chunks`) on coordinator hot-cache misses with streaming disk-read chunk encoding held under `CasStore::pin_with_size(&key, Duration::ZERO)`, across both `CasService::download_blob` and `CasService::batch_download_blobs`.

### Edit
- `src/coordinator/service.rs`

### Contracts

In `src/coordinator/service.rs`:
- Move `use crate::cas::encode_blob_chunks;` from top-level (`:16`) into `#[cfg(test)] mod tests` (avoiding `unused_imports` under `--lib` `-D warnings`); add top-level imports `std::path::PathBuf` and `crate::cas::spawn_stream_encode_file_chunks`.
- Replace `load_blob_chunks_cached` (`:612–651`) with concrete, borrowck-clean types:
```rust
enum BlobStreamSource {
    Hot(Arc<Vec<BlobChunk>>),
    Disk {
        path: PathBuf,
        total_size: u64,
        pin: crate::cas::PinGuard,
    },
}

enum BlobChunkSink<'a> {
    Single(&'a mpsc::Sender<Result<BlobChunk, Status>>),
    Batch(&'a mpsc::Sender<Result<BatchDownloadBlobEvent, Status>>),
}

impl BlobChunkSink<'_> {
    async fn send_chunk(&self, chunk: BlobChunk) -> bool {
        match self {
            Self::Single(tx) => tx.send(Ok(chunk)).await.is_ok(),
            Self::Batch(tx) => tx
                .send(Ok(BatchDownloadBlobEvent {
                    event: Some(batch_download_blob_event::Event::Chunk(chunk)),
                }))
                .await
                .is_ok(),
        }
    }
}

fn prepare_blob_stream_source(
    state: &CoordinatorState,
    digest: &str,
) -> Result<Option<BlobStreamSource>, Status>
```
Exact invariants of `prepare_blob_stream_source`:
1. Compute `key = CasBlobKey::new(digest.to_string(), false)`.
2. Call `state.cas.pin_with_size(&key, Duration::ZERO)` (MUST be `Duration::ZERO`, NOT `CAS_PIN_GRACE`, so `pin_count >= 1` protects the streaming disk read without artificially extending `grace_until` and breaking immediate eviction tests like `coordinator_inline_inputs_and_outputs_and_hot_cache_hit`).
   - On `Err(CasError::NotFound(_))`: call `state.hot_cache.remove(digest)` (do **NOT** call `state.hot_cache.get(digest)`) and return `Ok(None)`.
   - On `Err(err)`: return `Err(cas_err_to_status(err))`.
   - On `Ok((pin, total_size))`:
     - Check `state.hot_cache.get(digest)`:
       - On `Some(chunks)`: drop `pin` and return `Ok(Some(BlobStreamSource::Hot(chunks)))`.
       - On `None`: compute `path = state.cas.blob_path(&key).map_err(cas_err_to_status)?` and return `Ok(Some(BlobStreamSource::Disk { path, total_size, pin }))`.

Streaming forwarder helper:
```rust
async fn stream_blob_source(
    state: &CoordinatorState,
    digest: String,
    source: BlobStreamSource,
    sink: BlobChunkSink<'_>,
) -> Result<bool, Status>
```
- `BlobStreamSource::Hot(chunks)`: iterate `chunks.iter()`, `if !sink.send_chunk(chunk.clone()).await { return Ok(false); }`, return `Ok(true)`.
- `BlobStreamSource::Disk { path, total_size, pin }`:
  - Spawn `let (chunk_tx, mut chunk_rx) = mpsc::channel(8);` and `let enc_handle = spawn_stream_encode_file_chunks(digest.clone(), path, total_size, String::new(), Some(pin), chunk_tx);`.
  - Bounded hot-cache accumulator matching `ActiveBlobUpload` (`:687, 752–762`) exactly (`max_bytes()` already returns `u64`):
    - `let max_hot_entry = state.hot_cache.max_bytes() / 4;`
    - `let mut hot_accum: Option<Vec<BlobChunk>> = (max_hot_entry > 0).then(Vec::new);`
    - `let mut hot_bytes: u64 = 0;`
  - Loop `while let Some(res) = chunk_rx.recv().await`:
    - On `Err(err)`: `drop(chunk_rx); let _ = enc_handle.await; return Err(cas_err_to_status(err));`
    - On `Ok(chunk)`:
      - If `let Some(ref mut acc) = hot_accum`: `hot_bytes = hot_bytes.saturating_add(chunk.zstd_data.len() as u64);` if `hot_bytes <= max_hot_entry`, `acc.push(chunk.clone())`, else `hot_accum = None`.
      - If `!sink.send_chunk(chunk).await`: `drop(chunk_rx); let _ = enc_handle.await; return Ok(false);`
  - After clean loop exit: `drop(chunk_rx); enc_handle.await.map_err(|e| Status::internal(format!("download_blob encoder task failed: {e}")))?;` (guarantees `PinGuard` has released AND prevents caching a truncated stream if the encoder task ever panicked or was cancelled).
  - If `let Some(acc) = hot_accum` and `!acc.is_empty()`, call `state.hot_cache.insert(digest, Arc::new(acc))`. Return `Ok(true)`.

Wire into BOTH RPCs:
- `download_blob` (`:472–493`): calls `prepare_blob_stream_source(&self.state, &digest)?.ok_or_else(|| cas_err_to_status(CasError::NotFound(digest.clone())))?`, spawns task calling `if let Err(status) = stream_blob_source(&state, digest, source, BlobChunkSink::Single(&tx)).await { let _ = tx.send(Err(status)).await; }` (keeping outer `tx` alive until `stream_blob_source` returns so `hot_cache.insert` and `PinGuard` release complete BEFORE client observes stream EOF).
- `batch_download_blobs` (`:545–586`): inside `for digest in digests`, calls `prepare_blob_stream_source(&state, &digest)`:
  - `Ok(Some(source))` → `match stream_blob_source(&state, digest, source, BlobChunkSink::Batch(&tx)).await { Ok(true) => {}, Ok(false) => return, Err(status) => { let _ = tx.send(Err(status)).await; return; } }`.
  - `Ok(None)` → send `NotFoundDigest(digest)`; if send fails, `return`.
  - `Err(status)` → send `Err(status)` and `return`.

### Steps
1. Update imports and replace `load_blob_chunks_cached` in `src/coordinator/service.rs` with `BlobStreamSource`, `BlobChunkSink`, `prepare_blob_stream_source`, and `stream_blob_source`.
2. Update `CasService::download_blob` and `CasService::batch_download_blobs`.
3. Add unit test in `src/coordinator/service.rs`.

### Tests
- In `src/coordinator/service.rs`:
  - `coordinator_streaming_download_bypasses_hot_cache_for_oversized_blob_and_caches_small_blob`:
    - Configures `hot_cache_max_bytes: 2 * 1024 * 1024` (per-entry cap `512 KiB`).
    - Inserts a small blob (`64 KiB`) and a `9 MiB` incompressible pseudo-random blob (`> ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES`) directly via `coord.state.cas.put_bytes(..., Duration::ZERO)` (so `hot_cache` starts empty).
    - Downloads small blob twice via `download_blob`: asserts `misses == 1, hits == 0` after 1st download and `misses == 1, hits == 1` after 2nd download.
    - Downloads `9 MiB` blob via both `download_blob` and `batch_download_blobs`: asserts exact byte + BLAKE3 parity and that `hot_cache` `hits` stays `1` (never cached).
  - Existing `coordinator_inline_inputs_and_outputs_and_hot_cache_hit` passes unchanged.

### Done When
- `cargo test --lib coordinator::service::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7c-1a): stream coordinator CAS downloads from pinned disk files on hot-cache miss`
