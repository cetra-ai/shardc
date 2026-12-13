# Implementation Plan: Milestone B3b — Guest Streaming Pipelining, Bitcode CGU Sharding & Live Slot Control

## Summary

Milestone B3b completes full feature parity inside the unprivileged guest worker and across the multiplexed host↔guest `virtio-vsock` Data port: (1) per-job private jobserver FIFO and live idle-slot reclamation (`RustcSlotRelease`) plus in-guest `shardc-lld-driver` link-boost bridging (`RustcSlotBoostRequest` / `RustcSlotBoostGrant`) with host VM cgroup `cpu.max` coordination, (2) live `.rmeta` pipelining (`RustcPipelinedMetadataHeader` / `RustcPipelinedMetadataChunk*`) with immediate host BLAKE3 verification, host CAS upload confirmation, and forwarding, (3) bitcode CGU Shard 0 execution (`RustcBitcodeCguEmitHeader` / `RustcBitcodeCguEmitChunk*` guest→host and `RustcBitcodeCguResultHeader` / `RustcBitcodeCguResultChunk*` / `RustcBitcodeResultsClosed` host→guest) including in-guest `shardc-lld-driver` object swap, local `libLLVM.so` fallback, `.rlib` repacking, and streaming host-side `.rlib` bitcode-member verification, and (4) standalone `RunBitcodeCguJob` execution inside guest `bwrap --seccomp` + delegated cgroup v2. Everything runs and is verified end-to-end over `SimulatedFirecrackerVsockMux` on `big-server-vm` with zero new Cargo dependencies and zero file overlap with Milestone B4a.

## Prerequisites
- Milestone B3a merged on `origin/main` (`e51ac2b`).
- Isolated worktree `/home/sebastien/travaux/many-rusts/.claude/worktrees/phase-b3b` on branch `feat/phase-b3b-guest-streaming` (cut from `e51ac2b`).
- Warm remote build seed on `big-server-vm:~/phase-b-build/b3b-base`.

## Read First
- `docs/DESIGN_PHASE_B_MICROVM_ISOLATION.md` — Section 2.2C (L118–L142), Milestone B3b (L210–L213)
- `src/guest_proto.rs` — DataRequest/DataResponse enums and streaming constants (L17–L462)
- `src/guest/worker.rs` — `GuestWorkerConfig`, `WorkerSharedState`, `VsockOutputUploader`, `execute_rustc_job`, `execute_clang_job`, `handle_data_connection` (L1610–L1735), `run_internal_guest_worker_cli`
- `src/worker/guest_verify.rs` — `HostOutputBlobReceiver` (L104–L642), `validate_output_manifest_and_blobs` (L672–L766), `verify_guest_clang_outcome`
- `src/worker/guest_client.rs` — `GuestDataClient`, `run_rustc_job` (L860–L1009), `run_clang_job` (L1011–L1272), `recv_cancel` (L77–L81)
- `src/worker/executor.rs` — `OutputUploader` (L45–L108), `PipelinedMetadataEmit` / `BitcodeShardExecutionConfig` / `ExecutionContext` / `SlotControlMsg` (L152–L215), pipelining loop (L3085–L3135), bitcode Shard 0 (L1560–L1760, L3154–L3187), link-boost handler (L972–L1068)
- `src/worker/bitcode.rs` — constants (L10–L21), `BitcodeCodeGenSpec`, `is_llvm_bitcode_bytes` (L112–L125), `is_valid_bitcode_object_bytes` (L133–L144), `compress_bitcode_inline` (L151–L166), `decompress_bitcode_inline` (L172–L190), `linux_impl::probe_llvm_lib_for_toolchain` (L1117–L1147), `compile_bc_to_obj_in_sandbox` (L1729–L1782)
- `proto/shardc.proto` — `BitcodeCodeGenSpecProto`, `BitcodeShardSpec`, `BitcodeCguEmit`, `BitcodeCguResult` (L623–L680)
- `src/config.rs` — `MAX_ALLOWED_CPU_SLOTS_PER_JOB` (L55)

## What It Is, and What It Is Not
- **What works when done:**
  - `GuestDataClient::run_rustc_job_with_hooks` streams live `.rmeta` pipelining events (small inline and large chunked `<= 64 MiB`) with verified CAS upload confirmation before `Completed`, live `SlotControlMsg::Release` / `RequestBoost` events with host-side VM cgroup `cpu.max` raise-before-reply & guaranteed rollback semantics, and bidirectional bitcode Shard 0 `.rcgu.bc` emits (`<= 512 MiB`, bounded by `4 GiB`/job cumulative spill cap) + compiled `.o` deliveries (`<= 512 MiB`) + `compile_locally` fallbacks.
  - `GuestDataClient::run_bitcode_cgu_job` runs standalone LLVM bitcode CGU compilation inside the guest `bwrap --seccomp` sandbox with chunked input/output streaming, cancellation within `GUEST_CANCEL_GRACE`, host BLAKE3 + ELF/Mach-O verification, and zero `dlopen` pinning of `/run/shardc-tc/tcN` EROFS mounts.
  - Host verifies bitcode Shard 0 `.rlib` outputs using an O(1)-RAM streaming pure-Rust `!<arch>\n` member scanner (handling GNU/BSD extended names and Darwin bitcode wrappers) ensuring no raw LLVM bitcode `.rcgu.o` members remain.
  - Full E2E + adversarial malicious-guest test suite passes over `SimulatedFirecrackerVsockMux` on `big-server-vm`.
- **What is out of scope:**
  - Firecracker VMM, `jailer`, snapshot restore, and privileged VMM launcher (Milestone B4a, running in parallel).
  - Multi-tenant pool supervisor and `src/worker/runner.rs` KVM pool integration (Milestone B4b).

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| B2 | Warm per-tenant microVM pool + in-guest `bwrap --seccomp` + delegated cgroup v2 |
| B3 | Two-port Firecracker UDS `virtio-vsock`; unprivileged guest worker owns Data/Job port |
| B4 | `/run/shardc-tc/tc0..tc3` RO EROFS mounts — guest worker MUST NEVER `dlopen` `libLLVM.so` in its long-lived process (would pin EROFS superblock and cause `EBUSY` on `umount2`) |
| B7 | Host-side strict untrusted-guest boundary (all caps, BLAKE3, ELF/Mach-O/bitcode/rlib verification on host; framing/policy violations taint & trigger hard VM teardown) |

## Versions
Zero new Cargo dependencies. Uses existing `prost = "0.14.6"`, `tokio = "1.54.1"`, `blake3 = "1.8.9"`, `zstd`, `tempfile = "3.27.0"`, `anyhow = "1.0.105"`, `thiserror = "2.0.21"`, `async-trait = "0.1.92"`.

## Phase Dependency Graph & Parallelism
```text
Phase 1: Wire Protocol, Shared Helpers & Exhaustive Match / Struct Literal Updates
  Edits: src/guest_proto.rs, src/worker/bitcode.rs, src/worker/executor.rs,
         src/guest/worker.rs (stub match arms only),
         src/worker/guest_client.rs (2 test struct literals only),
         tests/phase_b3a_guest_agent_e2e.rs (2 helper struct literals only)
     │
     ├──────────────────────────────┐
     ▼                              ▼
Phase 2 (PARALLEL):            Phase 3 (PARALLEL):
Guest Worker Streaming,        Host Untrusted-Guest Verifier
Bitcode & Slot Control         & Bidirectional Host Client
  Edits: src/guest/worker.rs     Edits: src/worker/guest_verify.rs,
                                        src/worker/guest_client.rs
     │                              │
     └──────────────┬───────────────┘
                    ▼
Phase 4: End-to-End & Adversarial Tests
  Edits: tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs
```
- Phases 2 and 3 have **100% disjoint Edit lists** and run in parallel in separate worktrees (`phase-b3b-p2`, `phase-b3b-p3`) after Phase 1 commits and passes verification.
- Entire Milestone B3b has **0 overlapping files** with Milestone B4a.

---

## Phase 1: B3b Wire Protocol Messages, Shared Helpers & Compilable Stubs

### Goal
Extend `src/guest_proto.rs` with all B3b bidirectional streaming & standalone bitcode messages, add zero-`dlopen` `find_llvm_lib_path_for_toolchain` + `is_llvm_bitcode_reader` + `validate_bitcode_cgu_id` in `src/worker/bitcode.rs`, expose `upload_pipelined_blob` + pipelining constants in `src/worker/executor.rs`, and update existing struct literals and exhaustive match arms so `cargo clippy --all-targets -- -D warnings` is green.

### Edit
- `src/guest_proto.rs`
- `src/worker/bitcode.rs`
- `src/worker/executor.rs`
- `src/guest/worker.rs` (exhaustive `data_request::Payload` stub arms ONLY)
- `src/worker/guest_client.rs` (2 test `RunRustcJobRequest` literals ONLY: L1395, L1537)
- `tests/phase_b3a_guest_agent_e2e.rs` (2 helper `RunRustcJobRequest` literals ONLY: L494, L1467)

### Contracts

#### 1. `src/guest_proto.rs` — New Constants & Prost Messages
- New constants:
  ```rust
  /// Maximum in-memory buffer for a single chunked bitcode `.bc`/`.o` payload before spilling to temp file.
  pub const MAX_BITCODE_IN_MEMORY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
  /// Maximum `cgu_id` string length in bytes.
  pub const MAX_BITCODE_CGU_ID_BYTES: usize = 256;
  /// Maximum total `RustcSlotBoostRequest` messages allowed per `RunRustcJob`.
  pub const MAX_SLOT_BOOST_REQUESTS_PER_JOB: usize = 64;
  /// Maximum cumulative raw bytes across all `RustcBitcodeCguEmit` payloads for one `RunRustcJob`.
  pub const MAX_BITCODE_EMITS_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
  ```
- Extend `RunRustcJobRequest` (appending strictly after tag 14 so existing B3a tags 1..=14 are untouched):
  ```rust
  #[prost(bool, tag = "15")]
  pub enable_pipelining: bool,
  #[prost(bool, tag = "16")]
  pub enable_slot_control: bool,
  #[prost(message, optional, tag = "17")]
  pub bitcode_shard_spec: Option<crate::proto::BitcodeShardSpec>,
  ```
- Extend `DataRequest` `oneof` (`tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14"`):
  ```rust
  // Inside data_request::Payload (keep #[allow(clippy::large_enum_variant)]):
  #[prost(message, tag = "9")]
  RustcSlotBoostGrant(super::RustcSlotBoostGrant),
  #[prost(message, tag = "10")]
  RustcBitcodeCguResultHeader(super::RustcBitcodeCguResultHeader),
  #[prost(message, tag = "11")]
  RustcBitcodeCguResultChunk(super::RustcBitcodeCguResultChunk),
  #[prost(message, tag = "12")]
  RustcBitcodeResultsClosed(super::RustcBitcodeResultsClosed),
  #[prost(message, tag = "13")]
  RunBitcodeCguJob(super::RunBitcodeCguJobRequest),
  #[prost(message, tag = "14")]
  RunBitcodeCguInputChunk(super::RunBitcodeCguInputChunk),
  ```
- Extend `DataResponse` `oneof` (`tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18"`):
  ```rust
  // Inside data_response::Payload (keep #[allow(clippy::large_enum_variant)]):
  #[prost(message, tag = "11")]
  RustcSlotRelease(super::RustcSlotRelease),
  #[prost(message, tag = "12")]
  RustcSlotBoostRequest(super::RustcSlotBoostRequest),
  #[prost(message, tag = "13")]
  RustcPipelinedMetadataHeader(super::RustcPipelinedMetadataHeader),
  #[prost(message, tag = "14")]
  RustcPipelinedMetadataChunk(super::RustcPipelinedMetadataChunk),
  #[prost(message, tag = "15")]
  RustcBitcodeCguEmitHeader(super::RustcBitcodeCguEmitHeader),
  #[prost(message, tag = "16")]
  RustcBitcodeCguEmitChunk(super::RustcBitcodeCguEmitChunk),
  #[prost(message, tag = "17")]
  BitcodeCguObjectChunk(super::BitcodeCguObjectChunk),
  #[prost(message, tag = "18")]
  BitcodeCguJobDone(super::BitcodeCguJobDone),
  ```
- Exact new message definitions (`#[derive(Clone, PartialEq, prost::Message)]`):
  ```rust
  pub struct RustcSlotRelease {
      #[prost(uint32, tag = "1")]
      pub released_slots: u32,
  }

  pub struct RustcSlotBoostRequest {
      #[prost(uint32, tag = "1")]
      pub desired_extra_slots: u32,
  }

  pub struct RustcSlotBoostGrant {
      #[prost(uint32, tag = "1")]
      pub granted_extra_slots: u32,
  }

  /// Guest -> Host live pipelined `.rmeta` artifact header.
  /// Always followed by `RustcPipelinedMetadataChunk*` obeying the universal 0-byte/chunking rule
  /// for `total_size_bytes` (raw uncompressed `.rmeta` bytes; host NEVER decompresses untrusted zstd).
  pub struct RustcPipelinedMetadataHeader {
      #[prost(string, tag = "1")]
      pub rel_path: String,
      #[prost(string, tag = "2")]
      pub digest: String,
      #[prost(uint64, tag = "3")]
      pub total_size_bytes: u64,
      #[prost(bytes = "vec", tag = "4")]
      pub json_artifact_line: Vec<u8>,
  }

  pub struct RustcPipelinedMetadataChunk {
      #[prost(bytes = "vec", tag = "1")]
      pub data: Vec<u8>,
      #[prost(bool, tag = "2")]
      pub is_last: bool,
  }

  /// Guest -> Host bitcode `.rcgu.bc` emit header.
  /// Always followed by `RustcBitcodeCguEmitChunk*` obeying the universal chunking rule
  /// for `bc_raw_size` (`> 0` raw uncompressed `.bc` bytes; host compresses inline zstd itself
  /// if `<= BITCODE_INLINE_MAX_RAW_BYTES`, never decompressing untrusted guest zstd).
  pub struct RustcBitcodeCguEmitHeader {
      #[prost(string, tag = "1")]
      pub cgu_id: String,
      #[prost(string, tag = "2")]
      pub bc_digest: String,
      #[prost(uint64, tag = "3")]
      pub bc_raw_size: u64,
  }

  pub struct RustcBitcodeCguEmitChunk {
      #[prost(bytes = "vec", tag = "1")]
      pub data: Vec<u8>,
      #[prost(bool, tag = "2")]
      pub is_last: bool,
  }

  /// Host -> Guest compiled `.o` delivery (or `compile_locally = true` fallback) for a bitcode CGU.
  /// When `compile_locally == true`: `obj_raw_size` MUST be 0 and ZERO chunks follow.
  /// When `compile_locally == false`: `obj_raw_size > 0` raw `.o` bytes follow as
  /// `RustcBitcodeCguResultChunk*` obeying the universal chunking rule.
  pub struct RustcBitcodeCguResultHeader {
      #[prost(string, tag = "1")]
      pub cgu_id: String,
      #[prost(bool, tag = "2")]
      pub compile_locally: bool,
      #[prost(string, tag = "3")]
      pub obj_digest: String,
      #[prost(uint64, tag = "4")]
      pub obj_raw_size: u64,
  }

  pub struct RustcBitcodeCguResultChunk {
      #[prost(bytes = "vec", tag = "1")]
      pub data: Vec<u8>,
      #[prost(bool, tag = "2")]
      pub is_last: bool,
  }

  /// Host -> Guest signal that no further `RustcBitcodeCguResult*` frames will arrive for this
  /// `RunRustcJob` (e.g., coordinator channel closed), causing the guest to drop `result_tx` so
  /// `LocalProcessExecutor` triggers local fallback cleanly instead of hanging.
  pub struct RustcBitcodeResultsClosed {}

  /// Host -> Guest standalone `BitcodeCguTask` request.
  /// Followed by `RunBitcodeCguInputChunk*` obeying the universal chunking rule for `bc_raw_size > 0`.
  pub struct RunBitcodeCguJobRequest {
      #[prost(string, tag = "1")]
      pub task_id: String,
      #[prost(string, tag = "2")]
      pub parent_job_id: String,
      #[prost(string, tag = "3")]
      pub cgu_id: String,
      #[prost(uint32, tag = "4")]
      pub toolchain_slot: u32,
      #[prost(string, tag = "5")]
      pub toolchain_dir_override: String,
      #[prost(string, tag = "6")]
      pub target_triple: String,
      #[prost(message, optional, tag = "7")]
      pub codegen_spec: Option<crate::proto::BitcodeCodeGenSpecProto>,
      #[prost(string, tag = "8")]
      pub bc_digest: String,
      #[prost(uint64, tag = "9")]
      pub bc_raw_size: u64,
      #[prost(uint64, tag = "10")]
      pub timeout_ms: u64,
  }

  pub struct RunBitcodeCguInputChunk {
      #[prost(bytes = "vec", tag = "1")]
      pub data: Vec<u8>,
      #[prost(bool, tag = "2")]
      pub is_last: bool,
  }

  pub struct BitcodeCguObjectChunk {
      #[prost(bytes = "vec", tag = "1")]
      pub data: Vec<u8>,
      #[prost(bool, tag = "2")]
      pub is_last: bool,
  }

  /// Guest -> Host terminal response for `RunBitcodeCguJob`.
  /// ALL pre-exec, exec, timeout, and cancel failures MUST return `BitcodeCguJobDone { ok: false, error, .. }`
  /// (NEVER `StreamError`), matching `ClangJobDone` in the Data-Port Error-Frame Table.
  pub struct BitcodeCguJobDone {
      #[prost(bool, tag = "1")]
      pub ok: bool,
      #[prost(string, tag = "2")]
      pub error: String,
      #[prost(string, tag = "3")]
      pub obj_digest: String,
      #[prost(uint64, tag = "4")]
      pub obj_raw_size: u64,
      #[prost(uint64, tag = "5")]
      pub duration_ms: u64,
  }
  ```
- **Framing & Serialization Invariant (CRITICAL for Parallel Phases 2 & 3):**
  - On any single `stream_id` for `RunRustcJob`, chunked messages (`RustcOutputHeader`+`RustcOutputChunk*`, `RustcPipelinedMetadataHeader`+`RustcPipelinedMetadataChunk*`, `RustcBitcodeCguEmitHeader`+`RustcBitcodeCguEmitChunk*`) MUST NEVER be interleaved with each other. The guest serializes ALL chunked transfers for a given `stream_id` via a per-job `tokio::sync::Mutex<()>` (holding the lock from header enqueue through final `is_last == true` chunk enqueue). Non-chunked single-frame control messages (`RustcSlotRelease`, `RustcSlotBoostRequest`) MAY arrive at any time, even between chunks of an in-progress transfer.
  - Likewise on Host→Guest for `RunRustcJob`: `RustcBitcodeCguResultHeader`+`RustcBitcodeCguResultChunk*` are serialized per `stream_id` (single dedicated sender task; no interleaved result chunks), while `RustcSlotBoostGrant` may arrive at any time.
  - **Extended Data-Port Error-Frame Table:**
    - `RunBitcodeCguJob` pre-exec/exec/timeout/cancel failure -> **ALWAYS** `BitcodeCguJobDone { ok: false, error, .. }` (NEVER `StreamError`); host does **NOT** taint.
    - Any unexpected `StreamError` on `RunBitcodeCguJob` -> host taints + `Policy`.

#### 2. `src/worker/bitcode.rs` — Zero-`dlopen` LLVM Finder, Streaming Bitcode Magic Reader & `cgu_id` Validator
- Add `pub fn find_llvm_lib_path_for_toolchain(sysroot: &Path) -> Option<PathBuf>`:
  - On Linux (`linux_impl::find_llvm_lib_path_for_toolchain`, inside the existing `mod linux_impl` at L821): scans `sysroot.join("lib")` for regular files named `libLLVM.so.*`, sorts by filename (matching `probe_llvm_lib_for_toolchain` L1117–L1136), verifies `matches!(crate::elf::is_elf_file(&candidate), Ok(true))`, and returns `Some(std::fs::canonicalize(&candidate).unwrap_or(candidate))` **WITHOUT** calling `load_or_get_runtime` / `dlopen` (so `/run/shardc-tc/tcN` EROFS superblocks are never pinned by the long-lived guest worker).
  - On non-Linux (`#[cfg(not(target_os = "linux"))]`): returns `None`.
- Add `pub fn is_llvm_bitcode_reader<R: std::io::Read + std::io::Seek>(reader: &mut R, start_offset: u64, len: u64) -> std::io::Result<bool>`:
  - Returns `Ok(false)` immediately when `len < 4` (so a `< 4`-byte `.rcgu.o` archive member never reads into the next member header or hits `UnexpectedEof`).
  - Checks BOTH raw LLVM bitcode (`LLVM_BITCODE_MAGIC` at `start_offset`) AND Darwin/LLVM bitcode wrappers (`len >= 24`, `LLVM_BITCODE_WRAPPER_MAGIC` at `start_offset`, reads little-endian `u32` `offset` at `start_offset + 8`, validates `offset >= 20`, `(offset as u64).checked_add(4).is_some_and(|end| end <= len)`, and `let Some(target) = start_offset.checked_add(offset as u64) else { return Ok(false); }`, seeks to `target`, and verifies `LLVM_BITCODE_MAGIC`). Works in O(1) RAM on spilled files AND inside `.rlib` archive members!
- Add `pub fn validate_bitcode_cgu_id(cgu_id: &str) -> bool`:
  - Returns `true` iff `!cgu_id.is_empty() && cgu_id.len() <= crate::guest_proto::MAX_BITCODE_CGU_ID_BYTES && cgu_id != "." && cgu_id != ".." && !cgu_id.chars().any(|c| matches!(c, '/' | '\\' | '\0') || c.is_control())`.

#### 3. `src/worker/executor.rs` — Clean Pipelined Upload Hook & Visibility
- Change `const MAX_PIPELINED_RMETA_BYTES` (L31) and `const MAX_PIPELINED_METADATA_EVENTS` (L32) to `pub(crate) const`.
- On `pub trait OutputUploader` (L59): add default method:
  ```rust
  async fn upload_pipelined_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
      self.upload_blob_entries(vec![OutputUploadEntry {
          digest: digest.to_string(),
          is_executable: false,
          payload: OutputUploadPayload::Bytes(data),
      }])
      .await
  }
  ```
- At `src/worker/executor.rs:3100`, call `uploader_c.upload_pipelined_blob(&digest, data).await` instead of `uploader_c.upload_blob_entries(...)` (100% behavior-preserving for all existing uploaders; gives `VsockOutputUploader` a clean zero-ambiguity hook).

#### 4. Compilable Stubs in Existing Files
- `src/worker/guest_client.rs` (L1395, L1537) & `tests/phase_b3a_guest_agent_e2e.rs` (L494, L1467): add `enable_pipelining: false, enable_slot_control: false, bitcode_shard_spec: None` to the 4 `RunRustcJobRequest` literals.
- `src/guest/worker.rs` (`handle_data_connection` match at L1615): add temporary arms for the 6 new `data_request::Payload` variants (ignoring `RustcSlotBoostGrant` / `RustcBitcodeCguResult*` / `RustcBitcodeResultsClosed`, and returning `BitcodeCguJobDone { ok: false, error: "not implemented yet", .. }` for `RunBitcodeCguJob` / `RunBitcodeCguInputChunk`) until Phase 2 replaces them.

### Steps
1. Add the new B3b constants, fields on `RunRustcJobRequest`, and new `DataRequest`/`DataResponse` variants + structs in `src/guest_proto.rs`.
2. Add `find_llvm_lib_path_for_toolchain`, `is_llvm_bitcode_reader`, and `validate_bitcode_cgu_id` in `src/worker/bitcode.rs`.
3. Expose `MAX_PIPELINED_RMETA_BYTES` / `MAX_PIPELINED_METADATA_EVENTS` as `pub(crate)` and add `OutputUploader::upload_pipelined_blob` + call it at L3100 in `src/worker/executor.rs`.
4. Update the 4 existing `RunRustcJobRequest` literals (`src/worker/guest_client.rs`, `tests/phase_b3a_guest_agent_e2e.rs`) and add temporary match arms in `src/guest/worker.rs`.
5. Add unit tests in `src/guest_proto.rs` and `src/worker/bitcode.rs`.

### Tests
- `src/guest_proto.rs`: `b3b_streaming_and_bitcode_frames_roundtrip` (roundtrips all new `DataRequest`/`DataResponse` variants + `RunRustcJobRequest` tags 15–17).
- `src/worker/bitcode.rs`: `find_llvm_lib_path_bitcode_reader_and_cgu_id_validation` (verifies `find_llvm_lib_path_for_toolchain` finds a mock ELF `libLLVM.so.19` without calling `dlopen` and rejects non-ELF files; verifies `is_llvm_bitcode_reader` handles both raw LLVM bitcode and Darwin bitcode wrappers with arbitrary valid header offsets and rejects invalid offsets/non-bitcode; verifies `validate_bitcode_cgu_id` accepts normal CGU stems and rejects `""`, `".."`, `"a/b"`, `\0`, `> 256` bytes).

### Done When
On `big-server-vm` in `~/phase-b-build/b3b-p1`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib guest_proto::tests` passes.
- `cargo test --lib worker::bitcode::tests::find_llvm_lib_path_bitcode_reader_and_cgu_id_validation` passes.

### Commit
`feat(phase-b3b): add vsock streaming pipelining, bitcode, and slot-control wire protocol`

---

## Phase 2 (PARALLEL with Phase 3): Guest Worker Pipelining, Bitcode Sharding, Live Slot Control & Standalone Bitcode Execution

### Goal
Wire live `.rmeta` pipelining, per-job private jobserver FIFO + slot reclamation/link-boost bridging, bitcode Shard 0 bidirectional CGU streaming & swap/repack, and standalone `RunBitcodeCguJob` execution into `src/guest/worker.rs`, fixing `helper_exe` and lazy `llvm_ar_bin` discovery.

### Edit
- `src/guest/worker.rs`

### Contracts & Exact Invariants

#### 1. `GuestWorkerConfig`, CLI Fixes & Helper
- Add `pub llvm_ar_bin: Option<PathBuf>` to `GuestWorkerConfig`. Update ALL 3 struct constructions inside `src/guest/worker.rs` (CLI at L1977 and test literals at L2019, L2452; `tests/phase_b3a_guest_agent_e2e.rs` spawns the CLI binary and never constructs `GuestWorkerConfig`).
- Add lazy `llvm_ar_bin_cell: OnceCell<Option<PathBuf>>` + `resolve_llvm_ar_bin(&self)` (using `discover_darwin_llvm_ar(None)` via `spawn_blocking`, matching `dsymutil_bin`) in `WorkerSharedState`.
- In `run_internal_guest_worker_cli`:
  - Support optional `--helper-exe <path>` flag; populate `helper_exe` in `WorkerSandboxMode::LinuxNs` as `explicit_helper_exe.or_else(|| std::env::current_exe().ok()).or_else(|| { let p = PathBuf::from("/usr/local/bin/shardc"); p.is_file().then_some(p) })`.
- Note imports: `src/guest/worker.rs` already imports `std::sync::Mutex`; alias `tokio::sync::Mutex as TokioMutex` for async chunk serialization.
- Define `async fn recv_cancel(cancel_rx: oneshot::Receiver<()>)` in `src/guest/worker.rs` matching `src/worker/guest_client.rs:77-81` (`Ok(())` returns; `Err(_)` awaits `std::future::pending::<()>().await`).

#### 2. Per-Job `VsockOutputUploader` & Transfer Serialization
- `VsockOutputUploader` holds:
  - `stream_id: u64`, `resp_tx: mpsc::Sender<DataResponse>`, `chunk_tx_lock: Arc<TokioMutex<()>>` (serializes ALL chunked sends on `stream_id`: final outputs, `inline_outputs`, pipelined `.rmeta`, and bitcode `.rcgu.bc` so chunks NEVER interleave!)
  - `pipelined_stash: Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>>` (refcounted so duplicate digests never collide)
  - `bitcode_emit_stash: Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>>` (refcounted)
  - `bitcode_obj_downloads: Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>>` (refcounted)
- `upload_pipelined_blob(&self, digest, data)`: inserts/increments refcount in `pipelined_stash` and returns `Ok(())`.
- `upload_blob(&self, digest, data)` (called by `LocalProcessExecutor` for large bitcode CGUs): inserts/increments refcount in `bitcode_emit_stash` and returns `Ok(())`.
- `upload_blob_entries(&self, entries)` (final outputs): acquires `chunk_tx_lock.lock().await` per entry and streams `RustcOutputHeader` + `RustcOutputChunk*`.
- `download_blob_bytes(&self, digest, expected_size)`: pops/decrements refcount from `bitcode_obj_downloads` (cloning if refcount remains `> 0`, removing on `0`), verifies `bytes.len() as u64 == expected_size`, returns `Ok(bytes)` (or descriptive error if missing).

#### 3. Bidirectional `RunRustcJob` Routing in `handle_data_connection`
- Maintain `in_flight_rustc_inputs: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<RustcInboundEvent>>>>`:
  ```rust
  enum RustcInboundEvent {
      SlotBoostGrant(u32),
      BitcodeResultHeader(RustcBitcodeCguResultHeader),
      BitcodeResultChunk(RustcBitcodeCguResultChunk),
      BitcodeResultsClosed,
  }
  ```
- Why `UnboundedSender` on the guest: the host is trusted, and non-blocking `tx.send(ev)` inside `handle_data_connection` guarantees strict chunk ordering with zero risk of blocking `handle_data_connection` across the full-duplex vsock socket!
- Inbound `DataRequest` payloads `RustcSlotBoostGrant`, `RustcBitcodeCguResultHeader`, `RustcBitcodeCguResultChunk`, `RustcBitcodeResultsClosed`: look up `stream_id` in `in_flight_rustc_inputs`; if found, call `let _ = tx.send(ev);`; if absent (raced with `RustcJobDone`), silently ignore.
- Register `stream_id` in `in_flight_rustc_inputs` BEFORE spawning `execute_rustc_job`, remove via an RAII drop guard on exit, and clear `in_flight_rustc_inputs` on Data connection EOF (alongside `in_flight_cancels` and all pending input maps).

#### 4. Live Features & Exact Drain Ordering Inside `execute_rustc_job`
1. **Live Slot Control (`req.enable_slot_control`):**
   - Create `let (slot_tx, mut slot_rx) = mpsc::unbounded_channel::<SlotControlMsg>();` and pass `ctx.slot_control_tx = Some(slot_tx)`.
   - Track `pending_boost_reply: Arc<Mutex<Option<oneshot::Sender<u32>>>>`.
   - Extract helper `fn deliver_slot_boost_grant(pending_boost_reply: &Mutex<Option<oneshot::Sender<u32>>>, granted: u32) -> Option<u32>`: takes the stored `oneshot::Sender`, tries `reply_tx.send(granted)`, and returns `Some(granted)` (needing rollback `RustcSlotRelease`) iff `granted > 0` and either `pending_boost_reply` was `None` or `reply_tx.send` returned `Err(_)`.
   - Spawn `slot_forwarder` task:
     - `SlotControlMsg::Release(0)` -> ignore (never emit 0-slot wire frame!).
     - `SlotControlMsg::Release(n)` -> sends `DataResponse::RustcSlotRelease { released_slots: n }`.
     - `SlotControlMsg::RequestBoost { desired_extra: 0, reply_tx }` -> reply `let _ = reply_tx.send(0);` locally (never emit 0-slot wire frame!).
     - `SlotControlMsg::RequestBoost { desired_extra, reply_tx }` -> stores `reply_tx` in `pending_boost_reply` and sends `DataResponse::RustcSlotBoostRequest { desired_extra_slots: desired_extra }`.
   - Inside `in_rx` pump on `RustcInboundEvent::SlotBoostGrant(granted)`: call `deliver_slot_boost_grant`; if it returns `Some(rollback)`, spawn a tiny `tokio::spawn` task sending `DataResponse::RustcSlotRelease { released_slots: rollback }` on `resp_tx` (NEVER awaiting `resp_tx.send()` inline inside `in_rx` pump, eliminating any bidirectional deadlock!).
2. **Streaming `.rmeta` Pipelining (`req.enable_pipelining`):**
   - Create `let (pipe_tx, mut pipe_rx) = mpsc::channel::<PipelinedMetadataEmit>(32);` and pass `ctx.pipelined_tx = Some(pipe_tx)`.
   - Spawn `pipelined_forwarder` task reading `PipelinedMetadataEmit`:
     - Obtains raw `.rmeta` bytes either by decoding `emit.inline_blob` via `spawn_blocking(move || decode_inline_blob(blob, MAX_INLINE_OUTPUT_FILE_BYTES))` (`blob` passed by value!) OR popping `emit.metadata.digest` from `pipelined_stash`.
     - Acquires `chunk_tx_lock.lock().await` and emits `RustcPipelinedMetadataHeader { rel_path, digest, total_size_bytes: raw.len() as u64, json_artifact_line }` followed by `RustcPipelinedMetadataChunk*` (`DEFAULT_GUEST_BLOB_CHUNK_BYTES = 512 KiB`, obeying 0-byte zero-chunk rule).
3. **Bitcode CGU Shard 0 (`req.bitcode_shard_spec: Some(spec)`):**
   - Validate `spec.parent_job_id.is_empty() || spec.parent_job_id == req.job_id`, `let Some(cg_proto) = spec.codegen_spec.as_ref()`, `BitcodeCodeGenSpec::try_from_proto(cg_proto)`, and `find_llvm_lib_path_for_toolchain(&sysroot)` (failing cleanly with `RustcJobDone { outcome_kind: ExecutionError, .. }` if invalid or `libLLVM.so` missing).
   - Resolve `llvm_ar_bin` lazily via `state.resolve_llvm_ar_bin().await` when `is_darwin_target(&req.target_triple)`.
   - Create `(emit_tx, mut emit_rx) = mpsc::unbounded_channel::<BitcodeCguEmit>()` and `(result_tx, result_rx) = mpsc::unbounded_channel::<BitcodeCguResult>()`.
   - Pass `ctx.bitcode_shard = Some(BitcodeShardExecutionConfig { parent_job_id: req.job_id.clone(), target_triple, llvm_lib_path, llvm_ar_bin, codegen_spec, explicit_codegen_units: spec.explicit_codegen_units, emit_tx, result_rx })`.
   - Spawn `bc_emit_forwarder` reading `emit_rx`:
     - Obtains raw `.bc` bytes by decompressing `emit.bc_zstd_inline` via `spawn_blocking` calling `decompress_bitcode_inline(&emit.bc_zstd_inline, usize::try_from(emit.bc_raw_size)?)` (when non-empty — passing exact `emit.bc_raw_size`, NEVER `MAX_BITCODE_INPUT_BYTES`!) OR popping `emit.bc_digest` from `bitcode_emit_stash`.
     - Acquires `chunk_tx_lock.lock().await` and streams `RustcBitcodeCguEmitHeader { cgu_id, bc_digest, bc_raw_size: raw.len() as u64 }` + `RustcBitcodeCguEmitChunk*` (512 KiB chunks).
   - `in_rx` pump (`bc_result_pump`, spawned whenever `req.enable_slot_control || req.bitcode_shard_spec.is_some()`, holding `result_tx: Option<mpsc::UnboundedSender<BitcodeCguResult>>`):
     - Handles `RustcInboundEvent::SlotBoostGrant(granted)` as above even after `result_tx` is `None`.
     - Reassembles `RustcBitcodeCguResultHeader` + `RustcBitcodeCguResultChunk*` (ignoring silently if `result_tx` is `None`):
       - At the top of `BitcodeResultHeader(hdr)`, unconditionally reset any prior active/draining chunk state before branching on `hdr.compile_locally`.
       - If `hdr.compile_locally`: pushes `BitcodeCguResult { parent_job_id, cgu_id: hdr.cgu_id, compile_locally: true, obj_digest: String::new(), obj_raw_size: 0, obj_zstd_inline: Vec::new() }` into `result_tx`.
       - If `!hdr.compile_locally`: validates `0 < hdr.obj_raw_size <= MAX_BITCODE_OBJECT_BYTES as u64` and `CasStore::validate_digest(&hdr.obj_digest)`; preallocates at most `hdr.obj_raw_size.min(MAX_BITCODE_IN_MEMORY_BYTES as u64)`; accumulates raw `.o` chunks up to `hdr.obj_raw_size`; verifies BLAKE3 == `hdr.obj_digest`; inserts/increments refcount in `bitcode_obj_downloads`; pushes `BitcodeCguResult { parent_job_id, cgu_id: hdr.cgu_id, compile_locally: false, obj_digest: hdr.obj_digest, obj_raw_size: hdr.obj_raw_size, obj_zstd_inline: Vec::new() }` into `result_tx`. On any malformed/oversized header, immediately pushes `compile_locally: true` for that `cgu_id` into `result_tx` and enters chunk-draining mode ONLY if `hdr.obj_raw_size > 0`; on any malformed/digest-mismatched chunk, pushes `compile_locally: true` and enters chunk-draining mode ONLY if `!chunk.is_last` (draining remaining chunks until `is_last == true`) so `LocalProcessExecutor` falls back cleanly instead of hanging.
       - On `RustcBitcodeResultsClosed`: sets `result_tx = None` (dropping the sender so `LocalProcessExecutor` falls back locally for any remaining CGUs, while keeping the `in_rx` pump alive for any subsequent `SlotBoostGrant` during linking!). On `in_rx` closed, drops `result_tx` and exits.
4. **EXACT Post-Execution Drain Order (CRITICAL — prevents chunk interleaving!):**
   Immediately after `LocalProcessExecutor::execute(...)` returns (for ALL outcomes, **BEFORE** `match outcome` and **BEFORE** streaming `inline_outputs`!):
   1. Remove `stream_id` from `in_flight_rustc_inputs` (closing `in_rx`) and await `bc_result_pump`.
   2. Await `pipelined_forwarder`, `bc_emit_forwarder`, and `slot_forwarder` (since `LocalProcessExecutor::execute` dropped `pipe_tx`, `emit_tx`, and `slot_tx`, all three drain and terminate immediately).
   3. Now handle `match outcome`: stream `inline_outputs` (acquiring `chunk_tx_lock`), stream stdio chunks, and send `RustcJobDone`.

#### 5. Standalone `RunBitcodeCguJob` + `RunBitcodeCguInputChunk*`
- Track in `pending_bitcode_inputs: HashMap<u64, PendingBitcodeInput>` sharing the `MAX_PENDING_CHUNK_STREAMS = 64` cap across ALL three pending maps (`pending_stage_blobs`, `pending_clang_inputs`, `pending_bitcode_inputs`) AND include `pending_bitcode_inputs` in every duplicate-`stream_id` check (`handle_stage_blob_header`, `handle_run_clang_job`, `RunRustcJob`, `handle_run_bitcode_cgu_job`) and Data-connection EOF cleanup!
- `PendingBitcodeInput` has `Active(Box<ActiveBitcodeInput>)` and `DrainingRejected`:
  - Cap rejection (`>= MAX_PENDING_CHUNK_STREAMS`) sends `BitcodeCguJobDone { ok: false, error, .. }` and returns **without** inserting `DrainingRejected` (enforcing the cap strictly).
  - Non-cap header validation failure when `bc_raw_size > 0` sends `BitcodeCguJobDone { ok: false, error, .. }` and inserts `DrainingRejected` (draining remaining input chunks until `is_last == true`, mirroring `handle_run_clang_job`).
  - `CancelStream` calls `pending_bitcode_inputs.remove(&target)`; if removed entry was not `DrainingRejected`, sends `BitcodeCguJobDone { ok: false, error: "cancelled", .. }`.
- Header validation (ALL errors reply `BitcodeCguJobDone { ok: false, error, .. }`, NEVER `StreamError`):
  - Non-empty `task_id`, `parent_job_id`, `validate_bitcode_cgu_id(&req.cgu_id)`, `req.timeout_ms > 0`, `0 < req.bc_raw_size <= MAX_BITCODE_INPUT_BYTES as u64`, `CasStore::validate_digest(&req.bc_digest)`, `req.codegen_spec.as_ref()` valid via `BitcodeCodeGenSpec::try_from_proto`, valid sysroot (`toolchain_dir_override` iff `cfg.allow_toolchain_dir_override && !req.toolchain_dir_override.is_empty()`, else `<toolchain_mount_base>/tc{slot}` with `slot < 4`), and `find_llvm_lib_path_for_toolchain(&sysroot)` returns `Some(llvm_lib_path)`.
- Chunk accumulation:
  - Obeys universal chunking rule (`1..=DEFAULT_GUEST_BLOB_CHUNK_BYTES`, exact `bc_raw_size`, `is_last == true` on final chunk only).
  - Preallocates at most `req.bc_raw_size.min(MAX_BITCODE_IN_MEMORY_BYTES as u64)`.
  - Verifies `blake3::hash(&bc_bytes).to_hex() == req.bc_digest` and `is_llvm_bitcode_bytes(&bc_bytes)`.
- Execution (spawned concurrent task tracked in `in_flight_cancels`):
  - Calls `compile_bc_to_obj_in_sandbox(&cfg.sandbox_mode, llvm_lib_path, bc_bytes, codegen_spec, timeout, (!req.target_triple.is_empty()).then_some(req.target_triple.as_str()))` (note: `llvm_lib_path: PathBuf`, `bc_bytes: Vec<u8>`, `codegen_spec: BitcodeCodeGenSpec` are passed **by value** matching `src/worker/bitcode.rs:1729–1736`!) inside `tokio::select!` with `recv_cancel(cancel_rx)` (dropping the compile future on cancel kills the `bwrap` process group via `ProcessGroupKillGuard`).
  - On cancel -> `BitcodeCguJobDone { ok: false, error: "cancelled", .. }`.
  - On compile error -> `BitcodeCguJobDone { ok: false, error: format!("{e:#}"), .. }`.
  - On `Ok(obj_bytes)`: validates `1 <= obj_bytes.len() <= MAX_BITCODE_OBJECT_BYTES`, computes `obj_digest = blake3::hash(&obj_bytes).to_hex()`, streams `BitcodeCguObjectChunk*` in 512 KiB chunks, then sends `BitcodeCguJobDone { ok: true, obj_digest, obj_raw_size: obj_bytes.len() as u64, duration_ms, .. }`.

### Steps
1. Update `GuestWorkerConfig` (`llvm_ar_bin`, all 3 sites in `src/guest/worker.rs`), `WorkerSharedState` (lazy `llvm_ar_bin`), `run_internal_guest_worker_cli` (`helper_exe` + `--helper-exe`), and add `recv_cancel`.
2. Update `VsockOutputUploader` with refcounted stashes/downloads and `chunk_tx_lock`.
3. Wire `in_flight_rustc_inputs` (`UnboundedSender`), `deliver_slot_boost_grant`, `slot_forwarder`, `pipelined_forwarder`, `bc_emit_forwarder`, `bc_result_pump`, and the exact post-execution drain order in `execute_rustc_job` and `handle_data_connection`.
4. Implement `pending_bitcode_inputs`, `handle_run_bitcode_cgu_job`, `handle_run_bitcode_cgu_input_chunk`, `execute_bitcode_cgu_job`, and cross-map duplicate/cap/cancel/EOF handling.
5. Add unit tests in `src/guest/worker.rs`.

### Tests
- `src/guest/worker.rs`:
  - `guest_worker_standalone_bitcode_rejects_invalid_headers_and_cancel_frees_slot` (verifies `timeout_ms == 0`, `bc_raw_size == 0`, bad `cgu_id`, non-bitcode payload -> `BitcodeCguJobDone { ok: false }`, and `CancelStream` frees `pending_bitcode_inputs` slot cleanly across `MAX_PENDING_CHUNK_STREAMS + 5` iterations).
  - `guest_worker_slot_boost_late_grant_after_drop_sends_release` (exercises `deliver_slot_boost_grant` when `pending_boost_reply` is already dropped/timed out and verifies rollback grant `Some(3)` is returned, vs `None` when delivered or when `granted == 0`).

### Done When
On `big-server-vm` in `~/phase-b-build/b3b-p2`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib guest::` passes.

### Commit
`feat(phase-b3b): implement guest pipelining, bitcode sharding, slot control, and standalone bitcode execution`

---

## Phase 3 (PARALLEL with Phase 2): Host Untrusted-Guest Verifier & Bidirectional Host Client

### Goal
Extend `src/worker/guest_verify.rs` and `src/worker/guest_client.rs` to verify and drive live `.rmeta` pipelining (with verified CAS upload confirmation), slot reclamation / link-boost with guaranteed rollback and host VM cgroup `cpu.max` coordination, bidirectional bitcode Shard 0 CGU emit/result streaming (including O(1)-RAM host `.rlib` bitcode-member scanning), and standalone `run_bitcode_cgu_job`.

### Edit
- `src/worker/guest_verify.rs`
- `src/worker/guest_client.rs`

### Contracts

#### 1. `src/worker/guest_verify.rs`
- Keep `HostRustcVerifySpec` fields 100% UNCHANGED (zero breakage to `tests/phase_b3a_guest_agent_e2e.rs`!). Add `pub fn set_bitcode_shard(&mut self, enabled: bool)` and `pub fn has_received_blob(&self, digest: &str) -> bool` on `HostOutputBlobReceiver`.
- **Exact public types:**
  ```rust
  #[derive(Debug)]
  pub struct VerifiedPipelinedMetadata {
      pub metadata: crate::proto::OutputFile,
      pub json_artifact_line: Vec<u8>,
      pub raw_bytes: Vec<u8>,
  }

  #[derive(Debug)]
  pub enum VerifiedBitcodePayload {
      Bytes(Vec<u8>),
      /// Owned temp file (created in `staging_dir` when set) moved into the upload task so it
      /// auto-unlinks immediately after upload and never suffers TempDir use-after-delete!
      TempFile {
          file: tempfile::NamedTempFile,
          size_bytes: u64,
      },
  }

  #[derive(Debug)]
  pub struct VerifiedBitcodeEmit {
      pub cgu_id: String,
      pub bc_digest: String,
      pub bc_raw_size: u64,
      pub payload: VerifiedBitcodePayload,
  }

  #[derive(Debug, Clone)]
  pub struct VerifiedBitcodeObject {
      pub obj_digest: String,
      pub obj_raw_size: u64,
      pub obj_bytes: Vec<u8>,
      pub duration_ms: u64,
  }
  ```
- **Interleaving & incomplete-transfer invariant across ALL three chunked transfer kinds:**
  - Add private helper `fn has_active_transfer(&self) -> bool { self.active_blob.is_some() || self.active_pipelined.is_some() || self.active_bitcode_emit.is_some() }`.
  - Reject in `begin_blob`, `begin_pipelined_metadata`, and `begin_bitcode_emit` whenever `self.has_active_transfer()` is true (`Policy`).
  - Reject in `finish_and_verify_rustc` for `RustcOutcomeKind::Completed` and `RustcOutcomeKind::LinkFallback` whenever `self.has_active_transfer()` is true (`Policy`).
- **Pipelined `.rmeta` verification (`HostOutputBlobReceiver`):**
  - Track `pipelined_events_count: usize`, `pipelined_rel_paths: HashSet<String>`, `pipelined_uploaded_confirmed: HashMap<String, u64>` (ONLY populated via `pub fn confirm_pipelined_upload(&mut self, digest: String, size_bytes: u64)` AFTER the host `OutputUploader` task succeeds!), and `active_pipelined: Option<ActivePipelinedRmeta>`.
  - `pub fn begin_pipelined_metadata(&mut self, hdr: RustcPipelinedMetadataHeader) -> Result<Option<VerifiedPipelinedMetadata>, GuestProtocolViolation>`:
    - Reject if `self.has_active_transfer()` (`Policy`).
    - Enforce `pipelined_events_count < MAX_PIPELINED_METADATA_EVENTS` (32), `hdr.json_artifact_line.len() <= MAX_STDERR_LINE_BYTES` (1 MiB), `hdr.total_size_bytes <= MAX_PIPELINED_RMETA_BYTES as u64` (64 MiB), `CasStore::validate_digest(&hdr.digest)`, `validate_output_rel_path(&hdr.rel_path)`, `hdr.rel_path.ends_with(".rmeta")`, and unique `hdr.rel_path` (`Policy`).
    - If `hdr.total_size_bytes == 0`: verify `hdr.digest == crate::proto::EMPTY_BLAKE3_HEX` (`IntegrityMismatch`), increment `pipelined_events_count`, return `Ok(Some(VerifiedPipelinedMetadata { metadata: OutputFile { rel_path, digest, size_bytes: 0, is_executable: false }, json_artifact_line, raw_bytes: Vec::new() }))` immediately.
    - Else store `active_pipelined` (preallocating at most `hdr.total_size_bytes.min(MAX_BITCODE_IN_MEMORY_BYTES as u64)`).
  - `pub fn push_pipelined_chunk(&mut self, data: &[u8], is_last: bool) -> Result<Option<VerifiedPipelinedMetadata>, GuestProtocolViolation>`:
    - Enforce `active_pipelined.is_some()`, `1..=DEFAULT_GUEST_BLOB_CHUNK_BYTES`, `checked_add` against `total_size_bytes`, `is_last` exact size match, BLAKE3 digest match (`IntegrityMismatch`).
    - On `is_last`: increment `pipelined_events_count` and return `Ok(Some(VerifiedPipelinedMetadata { ... }))` (note: caller checks `verified.metadata.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64` to decide whether to upload via `OutputUploader` and call `confirm_pipelined_upload`!).
  - **CRITICAL fix in `validate_output_manifest_and_blobs` AND `finish_and_verify_rustc` (L521–524, L579–582):**
    - In `validate_output_manifest_and_blobs`: an `OutputFile` is satisfied if present in `received_blobs` (matching `size_bytes` and `is_executable`) **OR** (`!output.is_executable && output.rel_path.ends_with(".rmeta") && pipelined_uploaded_confirmed.get(&output.digest) == Some(&output.size_bytes)`). Track `referenced_from_received` separately so `referenced_from_received.len() == received_blobs.len()` still strictly rejects unreferenced output blobs!
    - In `finish_and_verify_rustc`: BOTH the binary/leak inspection loop (`L521`) AND the output-packing loop (`L579`) MUST use `let Some(blob) = self.received_blobs.get(&output.digest) else { continue; };` (for L521, `.rmeta` is already excluded from ELF/Mach-O/leak checks!) and `let Some(blob) = self.received_blobs.remove(&output.digest) else { continue; };` (for L579, already uploaded to CAS via confirmed pipelined upload!), eliminating any panic!
- **Bitcode CGU emit verification (`HostOutputBlobReceiver`):**
  - Track `bitcode_emits_count: usize`, `bitcode_emits_total_bytes: u64`, `bitcode_emitted_cgus: HashSet<String>`, `active_bitcode_emit: Option<ActiveBitcodeEmit>`.
  - `pub fn begin_bitcode_emit(&mut self, hdr: RustcBitcodeCguEmitHeader) -> Result<(), GuestProtocolViolation>`:
    - Reject if `self.has_active_transfer()` (`Policy`), if `bitcode_emits_count >= MAX_WATCHED_BITCODE_CGUS` (512), if `!validate_bitcode_cgu_id(&hdr.cgu_id)`, if `!bitcode_emitted_cgus.insert(hdr.cgu_id.clone())` (duplicate `cgu_id`), if `CasStore::validate_digest(&hdr.bc_digest).is_err()`, if `hdr.bc_raw_size == 0 || hdr.bc_raw_size > MAX_BITCODE_INPUT_BYTES as u64`, or if `bitcode_emits_total_bytes.checked_add(hdr.bc_raw_size)` overflows or exceeds `MAX_BITCODE_EMITS_TOTAL_BYTES` (4 GiB!).
    - If `hdr.bc_raw_size > MAX_BITCODE_IN_MEMORY_BYTES as u64` (4 MiB): create an owned `tempfile::NamedTempFile` in `self.staging_dir` (if `Some`) or default temp dir!
  - `pub fn push_bitcode_emit_chunk(&mut self, data: &[u8], is_last: bool) -> Result<Option<VerifiedBitcodeEmit>, GuestProtocolViolation>`:
    - Enforce `active_bitcode_emit.is_some()`, `1..=DEFAULT_GUEST_BLOB_CHUNK_BYTES`, `checked_add` against `bc_raw_size`, `is_last` exact match.
    - On `is_last`: verify `hasher.finalize().to_hex() == bc_digest` (`IntegrityMismatch`); verify bitcode magic using `is_llvm_bitcode_bytes(&buf)` (for in-memory) OR `is_llvm_bitcode_reader(temp_file.as_file_mut(), 0, bc_raw_size)` (for spilled `NamedTempFile` — handles BOTH raw LLVM bitcode AND Darwin bitcode wrappers accurately!); increment `bitcode_emits_count`, update `bitcode_emits_total_bytes`, flush `NamedTempFile`, return `Ok(Some(VerifiedBitcodeEmit { .. }))`.
- **O(1)-RAM Streaming Pure-Rust `.rlib` Bitcode-Member Scanner (`verify_rlib_has_no_bitcode_members`):**
  - `pub fn verify_rlib_has_no_bitcode_members<R: std::io::Read + std::io::Seek>(reader: &mut R, total_len: u64, rel_path: &str) -> Result<(), GuestProtocolViolation>`:
    - Reads first 8 bytes: rejects `b"!<thin>\n"` or anything != `b"!<arch>\n"` (`Policy`).
    - Loops while `offset < total_len` (capping member count at `MAX_RLIB_AR_MEMBERS = 65_536`, tracking `saw_gnu_long_names: bool`):
      1. Requires `offset.checked_add(60).is_some_and(|end| end <= total_len)` (NEVER `<= Some(total_len)`, since `None <= Some(_)` is `true` in Rust!) and `header[58..60] == *b"`\n"`.
      2. Parses ASCII decimal `member_size` from `header[48..58].trim()` (`checked_add` for `body_start = offset + 60`, `body_end = body_start + member_size <= total_len`, `next_offset = if (member_size & 1) == 1 && body_end < total_len { body_end.checked_add(1)? } else { body_end }` — tolerating valid archives whose odd-sized final member omits the trailing EOF pad byte!).
      3. Resolves member name & payload start from `raw_name = std::str::from_utf8(&header[0..16])?.trim_end_matches(' ')`:
         - GNU symbol tables `"/"` and `"/SYM64/"`: skip cleanly (every real Linux `.rlib` starts with `"/"`!).
         - GNU `"//"` long-name table: reject duplicate `saw_gnu_long_names` (`Policy`), enforce `member_size <= 16 * 1024 * 1024` (16 MiB cap against OOM!), read into `gnu_long_names: Vec<u8>`, set `saw_gnu_long_names = true`, and continue.
         - GNU `"/<decimal_offset>"`: parse offset into `gnu_long_names`, find the **first** `b'\n'` starting at `offset` (rejecting missing `b'\n'` as `Policy`), strip optional trailing `b'/'`, validate UTF-8, and reject any embedded `'\0'` (`Policy` — prevents NUL-byte smuggling!).
         - BSD `"#1/<decimal_len>"`: parse `name_len`, enforce `name_len <= MAX_OUTPUT_REL_PATH_BYTES` (4096 cap against OOM!) AND `name_len <= member_size`, read `name_len` bytes from `body_start`, trim trailing `'\0'` (`trim_end_matches('\0')`), reject any remaining interior `'\0'` (`Policy` — prevents NUL-byte smuggling!), set `payload_start = body_start + name_len`, `payload_len = member_size - name_len`.
         - Standard short name: trim trailing `'/'` and reject any `'\0'` (`Policy`).
      4. For any member whose resolved name ends with `".rcgu.o"`: calls `crate::worker::bitcode::is_llvm_bitcode_reader(reader, payload_start, payload_len)` — if `true`, returns `Err(GuestProtocolViolation::Policy(format!("bitcode shard .rlib {rel_path:?} contains uncompiled LLVM bitcode member {name:?}")))`!
    - Requires `offset == total_len` at EOF (no trailing truncated garbage).
  - In `finish_and_verify_rustc`: when `self.is_bitcode_shard && done.exit_code == 0`, runs `verify_rlib_has_no_bitcode_members` on every output where `rel_path.ends_with(".rlib")` (via `Cursor::new(&bytes)` or `std::fs::File::open(&path)`).
- **Standalone bitcode CGU verifier:**
  - `pub fn verify_guest_bitcode_outcome(target_triple: &str, done: BitcodeCguJobDone, object_bytes: Option<Vec<u8>>) -> Result<Result<VerifiedBitcodeObject, String>, GuestProtocolViolation>`:
    - Enforces `done.error.len() <= MAX_GUEST_ERROR_REASON_BYTES`.
    - If `!done.ok`: rejects `done.obj_raw_size > 0 || !done.obj_digest.is_empty() || object_bytes.is_some()` (`Policy`), returns `Ok(Err(done.error))`.
    - If `done.ok`: requires `Some(bytes) = object_bytes`, `1 <= bytes.len() <= MAX_BITCODE_OBJECT_BYTES`, `bytes.len() as u64 == done.obj_raw_size`, `CasStore::validate_digest(&done.obj_digest)`, `blake3::hash(&bytes).to_hex() == done.obj_digest` (`IntegrityMismatch`), and `is_valid_bitcode_object_bytes(&bytes, (!target_triple.is_empty()).then_some(target_triple))` (`Policy`).

#### 2. `src/worker/guest_client.rs` — Exact Signatures, Non-Blocking I/O & Guaranteed Rollback
```rust
#[async_trait::async_trait]
pub trait HostGuestSlotBridge: Send + Sync {
    async fn on_slots_released(&self, job_id: &str, released_slots: u32);
    async fn request_link_boost(&self, job_id: &str, desired_extra_slots: u32) -> u32;
}

#[derive(Default)]
pub struct RunRustcGuestHooks {
    pub pipelined_tx: Option<tokio::sync::mpsc::Sender<crate::worker::executor::PipelinedMetadataEmit>>,
    pub bitcode_emit_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>>,
    pub bitcode_result_rx: Option<tokio::sync::mpsc::UnboundedReceiver<crate::proto::BitcodeCguResult>>,
    pub slot_bridge: Option<Arc<dyn HostGuestSlotBridge>>,
}
```
- **Exact `GuestDataClient` signatures:**
  - Existing `pub async fn run_rustc_job(&self, req: RunRustcJobRequest, verify_spec: &HostRustcVerifySpec, host_uploader: &dyn OutputUploader, cancel_rx: oneshot::Receiver<()>, timeout: Duration) -> Result<ExecutionOutcome, GuestProtocolViolation>` stays **100% unchanged**! Before `register_stream` (without tainting), it rejects `if req.enable_pipelining || req.enable_slot_control || req.bitcode_shard_spec.is_some()` with `Err(GuestProtocolViolation::Policy("use run_rustc_job_with_hooks when pipelining, slot control, or bitcode sharding is enabled".into()))` — guaranteeing `bg_uploader` is always `Some` whenever any B3b streaming feature is active! Otherwise calls `run_rustc_job_inner(..., None, host_uploader, RunRustcGuestHooks::default(), ...)`.
  - New `pub async fn run_rustc_job_with_hooks(&self, req: RunRustcJobRequest, verify_spec: &HostRustcVerifySpec, host_uploader: Arc<dyn OutputUploader>, hooks: RunRustcGuestHooks, cancel_rx: oneshot::Receiver<()>, timeout: Duration) -> Result<ExecutionOutcome, GuestProtocolViolation>` (guard internal helper with `#[allow(clippy::too_many_arguments)]`).
  - New `pub async fn run_bitcode_cgu_job(&self, mut req: RunBitcodeCguJobRequest, bc_bytes: &[u8], cancel_rx: oneshot::Receiver<()>, timeout: Duration) -> Result<Result<VerifiedBitcodeObject, String>, GuestProtocolViolation>`.
- **`run_rustc_job_inner` exact invariants:**
  1. `let enable_pipelining = req.enable_pipelining; let enable_slot_control = req.enable_slot_control; let is_bitcode_shard = req.bitcode_shard_spec.is_some(); let mut held_slots = req.cpu_slots.max(1);` Call `receiver.set_bitcode_shard(is_bitcode_shard);`. Track `bg_tasks: JoinSet<()>` strictly for `VerifiedBitcodeEmit` upload tasks (so `rx.recv()` NEVER blocks on `spawn_blocking` or CAS uploads, and aborting `bg_tasks` on exit immediately unlinks any spilled `NamedTempFile`s).
  2. **Unrequested feature frame rejection (BEFORE touching receiver):**
     - `RustcPipelinedMetadataHeader` / `RustcPipelinedMetadataChunk`: reject if `!enable_pipelining || verify_spec.link_mode != LinkMode::None || is_bitcode_shard` -> taint + `Policy`.
     - `RustcBitcodeCguEmitHeader` / `RustcBitcodeCguEmitChunk`: reject if `!is_bitcode_shard` -> taint + `Policy`.
     - `RustcSlotRelease` / `RustcSlotBoostRequest`: reject if `!enable_slot_control` -> taint + `Policy`.
  3. **Pipelined `.rmeta` tasks (`pipelined_tasks: JoinSet<Result<Option<(String, u64)>, (String, String)>>`):**
     - When `VerifiedPipelinedMetadata` completes (skip spawning if `cancel_sent == true`):
       - If `verified.metadata.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64`: if `hooks.pipelined_tx.is_some()`, spawn into `pipelined_tasks` (NOT `bg_tasks`, so fast `RustcJobDone` never aborts/drops a small inline `.rmeta` emit!) to encode `InlineBlob` via `spawn_blocking`, send `PipelinedMetadataEmit` to `hooks.pipelined_tx`, and return `Ok(None)` (so `confirm_pipelined_upload` is only called for large `Ok(Some(..))` uploads).
       - If `verified.metadata.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64`: spawn into `pipelined_tasks` uploading via `bg_uploader.upload_blob_entries(...)` (EVEN IF `hooks.pipelined_tx` is `None`/closed!), returning `Ok(Some((digest, size_bytes)))` on success or `Err((digest, err_str))` on host upload failure, and forwarding `PipelinedMetadataEmit { inline_blob: None, .. }` to `hooks.pipelined_tx` on upload success.
     - Whenever a task finishes in `pipelined_tasks` (and draining ALL remaining `pipelined_tasks` inside a `tokio::select!` with `sleep` (`deadline`) and `cancel_fut` when `RustcJobDone { outcome_kind: Completed, exit_code: 0, .. }` arrives!): on `Ok(Some((d, sz)))` call `receiver.confirm_pipelined_upload(d, sz)`; on `Ok(None)` no-op (inline forward completed); on `Err((d, err))` record `failed_pipelined_uploads.insert(d, err)`. If draining hits `deadline` or `cancel_fut`, abort remaining `pipelined_tasks` and return **non-tainting** `Ok(ExecutionOutcome::ExecutionError(...))`! Before calling `finish_and_verify_rustc`, if any `o` in `done.outputs` is in `failed_pipelined_uploads` AND `!receiver.has_received_blob(&o.digest)`, return non-tainting `Ok(ExecutionOutcome::ExecutionError(format!("host pipelined .rmeta upload failed: {err}")))`!
  4. **Dedicated `bitcode_result_task` (prevents `reader_task` stall AND deadlocks!):**
     - When `is_bitcode_shard` is true: **AFTER** `self.send_request_at(data_req, deadline, timeout).await?` succeeds (CRITICAL: never spawn before `RunRustcJob` is enqueued on `writer_tx`, otherwise an immediate `RustcBitcodeResultsClosed {}` when `bitcode_result_rx` is `None` could arrive before `RunRustcJob`!), create an internal `(fallback_tx, mut fallback_rx) = mpsc::unbounded_channel::<BitcodeCguResult>()` and spawn ONE dedicated `bitcode_result_task` (wrapped in an RAII `AbortOnDrop` guard so every early `?` / return path aborts it automatically!) owning `hooks.bitcode_result_rx`, `fallback_rx`, `bg_uploader`, `writer_tx`, and `stream_id`:
       - **Exact close rule (NO deadlock & NO busy-spin!):** If `hooks.bitcode_result_rx` is `None` upfront, immediately send `RustcBitcodeResultsClosed {}` and exit! If `Some(mut res_rx)`, track `let mut fallback_closed = false;` and multiplex `res_rx.recv()` and `fallback_rx.recv(), if !fallback_closed` in `tokio::select!` (setting `fallback_closed = true` if `fallback_rx` returns `None`); the instant `res_rx.recv()` returns `None`, **immediately** send `RustcBitcodeResultsClosed {}` and exit (do NOT wait for `fallback_rx` to close!).
       - For `!res.compile_locally`: validate `0 < res.obj_raw_size <= MAX_BITCODE_OBJECT_BYTES as u64` and `CasStore::validate_digest(&res.obj_digest).is_ok()`, then obtain raw `.o` via `spawn_blocking(decompress_bitcode_inline(&res.obj_zstd_inline, usize::try_from(res.obj_raw_size)?))` (passing exact `res.obj_raw_size`!) OR `bg_uploader.download_blob_bytes(&res.obj_digest, res.obj_raw_size)`, verifying `raw.len() as u64 == res.obj_raw_size`. On any validation/decompress/CAS download error, degrade cleanly to `compile_locally: true` without tainting!
     - For `VerifiedBitcodeEmit` (skip spawning if `cancel_sent == true`; bounded by `Arc<Semaphore>::new(MAX_CONCURRENT_BITCODE_CGU_READS)`): spawn into `bg_tasks` a task that compresses inline via `spawn_blocking(compress_bitcode_inline)` (if `Bytes` and `<= BITCODE_INLINE_MAX_RAW_BYTES`) OR uploads via `bg_uploader.upload_blob_entries` (using `OutputUploadPayload::File` for `TempFile`, moving the `NamedTempFile` into the task so it auto-unlinks right after upload!), then sends `BitcodeCguEmit` to `hooks.bitcode_emit_tx`. If upload fails OR `hooks.bitcode_emit_tx` is `None`/closed, immediately pushes `BitcodeCguResult { parent_job_id, cgu_id, compile_locally: true, .. }` to `fallback_tx` so the guest compiles it locally instead of hanging!
  5. **Slot control with race-free RAII rollback (`BoostGrantRollbackGuard`):**
     - Define a small RAII struct `BoostGrantRollbackGuard { rx: Option<oneshot::Receiver<u32>>, bridge: Arc<dyn HostGuestSlotBridge>, job_id: String }` whose `Drop` calls `if let Some(mut rx) = self.rx.take() { rx.close(); if let Ok(g) = rx.try_recv() && g > 0 { tokio::spawn(async move { bridge.on_slots_released(&job_id, g).await; }); } }` — guaranteeing zero slot leaks even if `grant_tx.send(g)` races with `RustcJobDone` / cancel / error!
     - `RustcSlotRelease { released_slots }`: reject `released_slots == 0 || released_slots >= held_slots` -> taint + `Policy`. Decrement `held_slots`; if `Some(bridge) = hooks.slot_bridge.clone()`, `tokio::spawn(async move { bridge.on_slots_released(&job_id, released_slots).await; })`.
     - `RustcSlotBoostRequest { desired_extra_slots }`: reject `desired_extra_slots == 0 || desired_extra_slots > crate::config::MAX_ALLOWED_CPU_SLOTS_PER_JOB || boost_guard.is_some() || boost_count >= MAX_SLOT_BOOST_REQUESTS_PER_JOB` -> taint + `Policy`. Increment `boost_count`.
       - If `cancel_sent == true` OR `hooks.slot_bridge.is_none()`: immediately dispatch `RustcSlotBoostGrant { granted_extra_slots: 0 }` non-blockingly (`try_send` + `tokio::spawn` fallback) without calling `slot_bridge`.
       - Else (`Some(bridge)`): create `(grant_tx, grant_rx) = oneshot::channel::<u32>()`, wrap `grant_rx` in `boost_guard = Some(BoostGrantRollbackGuard { .. })`, and `tokio::spawn` a detached task that awaits `let g = bridge.request_link_boost(&job_id, desired_extra_slots).await;` and if `grant_tx.send(g).is_err() && g > 0 { bridge.on_slots_released(&job_id, g).await; }`!
       - In the main `select!`, poll `boost_guard.rx_mut()` when `Some`: clear `boost_guard` (disarming `Drop` since we received `g`); if `cancel_sent`: if `g > 0`, spawn `bridge.on_slots_released(&job_id, g)` and do NOT send grant; else add `g` to `held_slots` and dispatch `RustcSlotBoostGrant { granted_extra_slots: g }` non-blockingly!
  6. On `RustcJobDone` (or early error/cancel): abort `bitcode_result_task` and `bg_tasks` (and drop `boost_guard`, which atomically drains/rolls back any in-flight or racing boost grant!).
- **`run_bitcode_cgu_job` exact invariants:**
  - Upfront local validation (untainted `Policy` if caller passes invalid args): `bc_bytes.is_empty() || bc_bytes.len() > MAX_BITCODE_INPUT_BYTES`, set `req.bc_raw_size = bc_bytes.len() as u64`, auto-fill `req.bc_digest = blake3::hash(bc_bytes).to_hex()` if empty else validate via `CasStore::validate_digest(&req.bc_digest)`.
  - Streams `RunBitcodeCguJob` + `RunBitcodeCguInputChunk*` inside `tokio::select!` polling `cancel_fut`, `sleep`, `rx.recv()` (on early `BitcodeCguJobDone { ok: false, obj_raw_size: 0, .. }` validate via `verify_guest_bitcode_outcome`, send non-blocking `CancelStream`, return `Ok(Err(..))` without tainting; any other early frame or EOF/error taints!), and `writer_tx.send(chunk_req)`.
  - Receives `BitcodeCguObjectChunk*` enforcing `1..=DEFAULT_GUEST_BLOB_CHUNK_BYTES`, `checked_add <= MAX_BITCODE_OBJECT_BYTES`, `!saw_last_chunk`, and on `BitcodeCguJobDone`: FIRST require `(!saw_any_chunk || saw_last_chunk)` (matching `run_clang_job` at `src/worker/guest_client.rs:1223`, BEFORE the `cancel_sent` early return!), then if `cancel_sent`, verify `done.error.len() <= MAX_GUEST_ERROR_REASON_BYTES` and return `Ok(Err("bitcode job cancelled".into()))` without tainting; else run `verify_guest_bitcode_outcome` via `tokio::task::spawn_blocking` (tainting ONLY on `Err(GuestProtocolViolation)`).

### Steps
1. Extend `src/worker/guest_verify.rs` with `set_bitcode_shard`, `VerifiedPipelinedMetadata`, `VerifiedBitcodePayload` (`NamedTempFile`), `VerifiedBitcodeEmit`, `VerifiedBitcodeObject`, `confirm_pipelined_upload`, `has_active_transfer`, pipelined `.rmeta` & bitcode emit verification, O(1)-RAM `verify_rlib_has_no_bitcode_members`, and `verify_guest_bitcode_outcome`.
2. Extend `src/worker/guest_client.rs` with `HostGuestSlotBridge`, `RunRustcGuestHooks`, `run_rustc_job_with_hooks` (keeping `run_rustc_job` unchanged), and `run_bitcode_cgu_job`.
3. Add unit tests in `src/worker/guest_verify.rs` and `src/worker/guest_client.rs`.

### Tests
- `src/worker/guest_verify.rs`:
  - `pipelined_metadata_verifier_enforces_rmeta_extension_size_cap_confirmation_and_non_zero_exit` (verifies `> 64 MiB`, non-`.rmeta`, duplicate path, `> 32` events, BLAKE3 mismatch -> taint; confirmed large pipelined `.rmeta` passes `finish_and_verify_rustc` without panicking AND unconfirmed large `.rmeta` fails integrity; pipelined `.rmeta` tolerated on `exit_code != 0`).
  - `bitcode_emit_and_rlib_verifier_rejects_forged_non_bitcode_darwin_wrapper_and_unrepacked_rlib` (verifies non-LLVM-bitcode `.bc` -> `Policy`, valid Darwin bitcode wrapper accepted, `> 512` emits -> `Policy`, thin archive `!<thin>\n` -> `Policy`, GNU + BSD `#1/<len>` `.rlib` containing a raw or Darwin-wrapped bitcode `.rcgu.o` member -> `Policy`, clean repacked `.rlib` -> `Ok`, and `verify_guest_bitcode_outcome` checks BLAKE3 + ELF/Mach-O + `!done.ok` non-tainting).
- `src/worker/guest_client.rs`:
  - `slot_control_enforces_held_slot_bounds_and_boost_rollback_and_bitcode_job_handles_early_error` (verifies releasing down to `0` held slots -> taint, boost without `enable_slot_control` -> taint, valid release + boost invokes `HostGuestSlotBridge`, cancelled/finished job rolls back late boost grant, `slot_bridge: None` replies `0`, and `run_bitcode_cgu_job` handles early `BitcodeCguJobDone { ok: false }` without tainting and unsolicited flood with immediate taint).

### Done When
On `big-server-vm` in `~/phase-b-build/b3b-p3`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::guest_verify::tests` passes.
- `cargo test --lib worker::guest_client::tests` passes.

### Commit
`feat(phase-b3b): add host streaming pipelining, bitcode, and slot-control verifier and client`

---

## Phase 4 (depends on Phases 2 & 3 merged): End-to-End Integration & Adversarial Test Suite

### Goal
Verify all Milestone B3b features end-to-end over `SimulatedFirecrackerVsockMux` against the real `shardc __internal-guest-worker` subprocess inside `bwrap --seccomp` on `big-server-vm`.

### Edit
- `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs` (new file)

### Steps
1. Create `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs` reusing the `SimulatedFirecrackerVsockMux` + real `env!("CARGO_BIN_EXE_shardc") __internal-guest-worker --allow-toolchain-dir-override` harness pattern from `tests/phase_b3a_guest_agent_e2e.rs`.
2. Implement all 5 E2E tests below.
3. Run `clippy --all-targets -- -D warnings`, `phase_b3b_guest_streaming_and_bitcode_e2e`, and regressions (`phase_b3a`, `phase_b2`, `phase_b1`, `m9b1`) on `big-server-vm`.

### Tests
1. `b3b_e2e_live_rmeta_pipelining_streams_before_job_completion_and_dedups_final_output`:
   - Compiles a real Rust library crate with `--emit=dep-info,metadata,link`, `--error-format=json`, and **`--json=artifacts`** (required by `should_pipeline_rmeta`!) inside guest `bwrap --seccomp` with `enable_pipelining = true` (including a crate whose `.rmeta` exceeds `MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB` so final-output deduplication and `confirm_pipelined_upload` are exercised end-to-end!); asserts a `PipelinedMetadataEmit` arrives on `pipelined_tx` with valid `.rmeta` bytes/CAS digest, and the final `Completed` result passes host verification cleanly.
2. `b3b_e2e_bitcode_shard0_emits_cgus_runs_standalone_guest_bitcode_and_repacks_clean_rlib`:
   - Runs a real Rust library crate in bitcode Shard 0 mode inside guest `bwrap --seccomp`, receives real `.rcgu.bc` `BitcodeCguEmit`s over vsock, dispatches half of them to `GuestDataClient::run_bitcode_cgu_job` (real `compile_bc_to_obj_in_sandbox` inside guest `bwrap --seccomp`!) and returns `compile_locally = true` for the rest (exercising BOTH remote `.o` delivery AND in-guest local `libLLVM.so` fallback!), verifies the repacked `.rlib` passes host `verify_rlib_has_no_bitcode_members` (zero raw bitcode members), and links a downstream binary against that `.rlib` and executes it.
3. `b3b_e2e_live_slot_reclamation_and_link_boost_bridge_updates_host_slot_bridge`:
   - Part A (real in-guest slot reclamation): compiles a multi-CGU Rust crate (`-C codegen-units=4 -C opt-level=2`) with `cpu_slots = 4, enable_slot_control = true` where 3 lightweight CGUs finish quickly while 1 heavy CGU takes `> 1s` (arming `SlotReclaimTracker` at `in_use >= 2` during parallel LLVM codegen and reclaiming idle tokens during the tail!), asserting `HostGuestSlotBridge::on_slots_released` fires on the host without tainting.
   - Part B (link-boost bridge ordering): verifies `RustcSlotBoostRequest` -> `HostGuestSlotBridge::request_link_boost` (recording exact ordering that mock VM `cpu.max` rises BEFORE returning grant!) -> `RustcSlotBoostGrant` roundtrip over the multiplexed Data port (both via mock boost-requesting guest server verifying exact host-side ordering AND verifying `enable_slot_control = true` does not break `ClientVirtualSysroot` link setup).
4. `b3b_e2e_standalone_bitcode_cancel_stream_cleans_up_without_tainting`:
   - Dispatches a standalone `run_bitcode_cgu_job` alongside a sibling `run_rustc_job` on the same `GuestDataClient`, cancels the bitcode job via `cancel_rx`, verifies it returns cleanly within `GUEST_CANCEL_GRACE` without tainting `data_client`, and the sibling job completes cleanly.
5. `b3b_e2e_adversarial_malicious_guest_b3b_violations_trigger_taint`:
   - Connects `GuestDataClient` to an adversarial mock Data server across 5 B3b attacks: (a) forged non-bitcode bytes in `RustcBitcodeCguEmit`, (b) `RustcPipelinedMetadataHeader` with non-`.rmeta` `rel_path` (`"foo.rlib"`), (c) `RustcSlotRelease` attempting to release all `held_slots` down to `0`, (d) un-repacked `.rlib` containing a raw LLVM bitcode `.rcgu.o` member on a bitcode Shard 0 job, and (e) `BitcodeCguJobDone` with invalid object header on `ok == true` -> asserts EVERY attack returns `Err(GuestProtocolViolation)` and sets `data_client.is_tainted() == true`.

### Done When
On `big-server-vm` in `~/phase-b-build/b3b`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --test phase_b3b_guest_streaming_and_bitcode_e2e` passes (all 5 tests).
- `cargo test --lib guest_proto::tests && cargo test --lib guest:: && cargo test --lib worker::guest_verify::tests && cargo test --lib worker::guest_client::tests && cargo test --lib worker::bitcode::tests::find_llvm_lib_path_bitcode_reader_and_cgu_id_validation` pass.
- `cargo test --test phase_b3a_guest_agent_e2e && cargo test --test phase_b2_erofs_store_e2e && cargo test --test phase_b1_tenant_protocol_and_affinity_e2e && cargo test --test m9b1_worker_sandbox_and_validation_e2e` pass.

### Commit
`test(phase-b3b): add E2E and adversarial tests for guest streaming pipelining, bitcode, and slot control`
