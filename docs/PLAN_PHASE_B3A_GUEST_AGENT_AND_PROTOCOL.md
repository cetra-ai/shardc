# Plan: Phase B3a — Core Guest Agent, Two-Port Control/Data Protocol & Basic `rustc`/`clang` Execution

This plan implements Milestone B3a of [DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) in `many-rusts`: delivering (1) the length-prefixed, strictly bounded two-port Control/Data protobuf protocol and Firecracker UDS `virtio-vsock` (`CONNECT <port>\n` / `OK <host_port>\n`) + Linux `AF_VSOCK` / local UDS transport abstraction (`src/guest_proto.rs`), (2) the in-guest two-UID agent split between root PID 1 (`src/guest/init.rs` via multicall `shardc-guest-init` / `__internal-guest-init`: early pseudo-FS setup, safe zombie reaping, `ResetCheck` wall-clock + CRNG reseed + scratch `ext4` `nodev,nosuid` mount + delegated `/sys/fs/cgroup/{init,shardc/{worker,jobs}}` + post-reset UID 1000/GID 1000 `setgroups(&[])` worker spawn with `FD_CLOEXEC`-safe readiness pipe, `MountToolchain` with `BLKFLSBUF` + bounded `BLKGETSIZE64` sync, `UnmountToolchain`, `DropCaches`, `ProbeCapabilities`, and transport-reset reconnect) and the unprivileged guest worker (`src/guest/worker.rs` via `__internal-guest-worker`: 2 GiB scratch `SandboxManager`, `QueryPresentBlobs` with grace refresh, streaming `StageBlobs`, multiplexed `RunRustcJob` via `LocalProcessExecutor` + `bwrap --seccomp` + guest cgroup v2 streaming raw outputs and chunked stdio, `RunClangJob` via `run_bwrap_clang_compile_with_cgroup`, and `CancelStream`), and (3) the host-side untrusted-guest verifier (`src/worker/guest_verify.rs`) and multiplexed host client (`src/worker/guest_client.rs`) enforcing all Phase A caps, bounded host RAM spill (`<= 1 MiB`/job), host-side BLAKE3 re-hashing, ELF/Mach-O header validation, and host-side canonical path-leak scanning before writing to CAS or constructing `ActionResult`/`CObjectResult`.

## Prerequisites

- Base commit: `origin/main` at `85fa2fc` (includes Phase A `bwrap --seccomp`, M11d/M11e/M14a/M14b/M15a, Phase B1, and Phase B2).
- Isolated git worktree under `/home/sebastien/travaux/many-rusts/.claude/worktrees/phase-b3a` (`feat/phase-b3a-guest-agent`), with warm Cargo build seed `big-server-vm:~/phase-b-build/b3a-base`.
- All Rust compilation, `clippy`, and `cargo test` commands run on `big-server-vm` under isolated `~/phase-b-build/<name>` directories (never locally on `ragnarok`, never inside `~/many-rusts-build/`, never on `precision-5770-vm` or `macbook-m4-vm`).

## Read First

- [docs/DESIGN_PHASE_B_MICROVM_ISOLATION.md](DESIGN_PHASE_B_MICROVM_ISOLATION.md) — Sections 2.2B (L111–116), 2.2C (L118–142), 3 (`B3`, `B4`, `B5`, `B7`, `B8`), and Milestone B3a (L205–208).
- `src/lib.rs` (L1–21), `src/cli.rs` (`Invocation` L8–33, `parse_invocation` L505–565), `src/main.rs` (L30–130).
- `src/worker/executor.rs` — constants (L28–44), `OutputUploader` / `OutputUploadEntry` (L45–108), `ExecutionContext` / `ExecutionOutcome` (L133–205), `missing_native_libs` validation (L492–500), `validate_macho_arm64_executable_header` (L513), `inspect_opened_elf` (L2158–2206), Darwin Mach-O/path-leak/output assembly (L4373–4808).
- `src/worker/bwrap.rs` — `WorkerSandboxMode` (L7–17), `ClangCompileOutcome` (L51–59), `probe_bwrap_sandbox_with_seccomp` (L229), `run_bwrap_clang_compile_with_cgroup` (L1491–1516).
- `src/worker/clang.rs` — `MAX_C_OBJECT_STDIO_BYTES` (L19), `is_valid_object_for_target` (L70), `discover_clang` (L233), `run_direct_clang_compile` (L460).
- `src/worker/toolchain.rs` — `ProbedLldBins` (L168–173), `probe_lld_bins_for_toolchain` (L243), `is_darwin_target`, `detect_glibc_version`, `probe_native_linker_available`, `discover_darwin_dsymutil`, `discover_darwin_llvm_ar`.
- `src/worker/cgroup.rs` — `CgroupCpuController::probe_with_policy` (L1208–1273), `CgroupResourcePolicy`.
- `src/worker/sandbox.rs` — `SandboxManager::new` (L81–175), `materialize` (L177–544); `src/worker/tree_cache.rs` — `WorkerTreeCache::pin` / `put_bundle` (L174–215); `src/cas.rs` — `CasStore` (`find_missing` L418, `pin_with_size` L453, `begin_write` L708, `blob_path`, `encode_inline_blob`, `decode_inline_blob`); `src/tree_bundle.rs` — `MAX_TREE_BUNDLE_EXTRACT_BYTES` (L16).
- `src/path_leak.rs` — `PathLeakNeedles::canonical_bwrap`, `scan_bytes_for_canonical_path_leaks`, `scan_file_for_canonical_path_leaks`; `src/elf.rs` — `is_elf_bytes`, `check_native_elf_dt_needed`, `parse_dt_needed`.
- `src/proto.rs` — `MAX_INLINE_OUTPUT_FILE_BYTES`, `MAX_INLINE_OUTPUT_TOTAL_BYTES`, `CANONICAL_PREFIX`.
- `kvm/rootfs/Dockerfile` & `kvm/rootfs/build-rootfs.sh` — guest UID/GID `1000:1000` (`shardc-guest`), `/usr/local/bin/shardc`, `/usr/local/bin/shardc-lld-driver`, `/usr/local/bin/shardc-guest-init`, `/run/shardc-tc/tc0..tc3`, `/mnt/scratch`.

## What It Is, and What It Is Not

**What works when Milestone B3a is done:**
- Shared binary protobuf wire protocol (`src/guest_proto.rs`) with strict `MAX_VSOCK_FRAME_BYTES` (8 MiB) framing, chunked stdio & blob streaming (so 16 MiB stdout + 16 MiB stderr + 4 GiB outputs all stream cleanly under 8 MiB/frame), Firecracker UDS `CONNECT <port>\n` / `OK <host_port>\n` handshake, Linux `AF_VSOCK` + local `AF_UNIX` transport abstraction, and an in-process Firecracker UDS mux simulator so the entire stack runs on non-KVM hosts.
- Root PID 1 Control Agent (`src/guest/init.rs`, multicall `shardc-guest-init` / `__internal-guest-init`) with injectable `GuestInitOps` (real Linux syscalls + mock ops for non-root tests): handles early pseudo-FS setup, race-free zombie reaping, snapshot-restore transport-reset reconnect loop, `ResetCheck` (wall-clock sync, CRNG reseed via `RNDADDENTROPY`/`RNDRESEEDCRNG`, scratch `ext4` `nodev,nosuid` mount, delegated `/sys/fs/cgroup/{init,shardc/{worker,jobs}}` hierarchy, and post-reset UID 1000 / GID 1000 `setgroups(&[])` guest worker spawn with async-signal-safe `pre_exec` and `FD_CLOEXEC`-safe readiness pipe), `MountToolchain` (`slot 0..=3`, `BLKFLSBUF` + bounded `BLKGETSIZE64 == expected_size_bytes` retry + RO `erofs` mount at `/run/shardc-tc/tcN`), `UnmountToolchain`, `DropCaches` (`/proc/sys/vm/drop_caches`), and `ProbeCapabilities` (with separate `supports_gnu_lld` and `supports_darwin_lld`).
- Unprivileged Guest Worker Data Agent (`src/guest/worker.rs`, multicall `__internal-guest-worker`): owns 2 GiB per-tenant scratch `SandboxManager` (`/mnt/scratch/{cas,work}`, `TMPDIR=/mnt/scratch/tmp`), serves `QueryPresentBlobs` (Regular via `CasStore::find_missing` extending grace + TreeBundle via `WorkerTreeCache::contains_and_touch`), streaming `StageBlobs` (via `CasStore::begin_write` and `WorkerTreeCache::put_bundle`), concurrent multiplexed `RunRustcJob` (`rustc` and `clippy-driver` compile + link inside `bwrap --seccomp` + guest cgroup v2 via `LocalProcessExecutor`, caching `worker_glibc`, selecting GNU vs Darwin `lld_bin`, streaming raw outputs + chunked stdio), `RunClangJob` (via `run_bwrap_clang_compile_with_cgroup` or direct fallback in non-bwrap test mode), and `CancelStream`.
- Host-side Untrusted-Guest Boundary Verifier (`src/worker/guest_verify.rs`) & Multiplexed Client (`src/worker/guest_client.rs`): enforces all Phase A caps on every response, caps host in-memory output buffering at `1 MiB`/job (spilling larger blobs to temp files), independently recomputes BLAKE3 digests on raw output streams, validates relative paths, ancestor dir counts, `missing_native_libs`, ELF `DT_NEEDED`, Darwin ARM64 Mach-O headers / `.dSYM` presence, runs host-side canonical path-leak scanning (`PathLeakNeedles::canonical_bwrap()`), sets authoritative `linked_glibc`, distinguishes host/CAS/tool errors from `GuestProtocolViolation` (hard VM teardown), and taints the client only on real protocol/integrity violations or unkillable cancel-grace timeout.
- Full non-KVM E2E suite (`tests/phase_b3a_guest_agent_e2e.rs`) covering control RPCs, post-reset worker spawn + reconnect, scratch blob caching, real `rustc` compile+link & `clang` execution over simulated Firecracker UDS mux, concurrency + cancellation, and adversarial malicious-guest teardown checks.

**What is out of scope (deferred to later Phase B milestones):**
- Streaming `.rmeta` pipelining, `.rcgu.bc` inotify watching, host→guest `BitcodeCguResult` swap, standalone `RunBitcodeCguJob`, and live jobserver slot reclamation / link-boost bridging (Milestone B3b).
- Remote `rustdoc --test` execution inside microVMs (deferred until `shardc-doctest-capture` symlink is baked into guest rootfs).
- Privileged VMM launcher helper, `jailer`, `SCM_RIGHTS` FD handoff, Firecracker HTTP API, base snapshot creation, and real KVM boot (Milestone B4a).
- Per-tenant microVM pool supervisor, `free_page_reporting`, multi-VM spill, and `runner.rs` `kvm-microvm` dispatch wiring (Milestone B4b).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **B3** | Strict two-port Firecracker UDS `virtio-vsock` separation: Control port owned by PID 1 (UID 0 housekeeping only; never parses untrusted job payloads/blobs), Data/Job port owned by unprivileged `shardc-guest` (UID 1000, GID 1000, cleared supplementary groups). |
| **B4** | 4 RO toolchain slots `tc0..tc3` mounted at `/run/shardc-tc/tc0..tc3` outside `/usr`; before RO `erofs` mount, PID 1 flushes buffer cache (`BLKFLSBUF`) and polls `BLKGETSIZE64 == expected_size_bytes`. |
| **B5** | Post-restore `ResetCheck` sets `CLOCK_REALTIME`, mixes host entropy via `RNDADDENTROPY`/`RNDRESEEDCRNG`, mounts scratch `ext4` (`nodev,nosuid`), sets up delegated `/sys/fs/cgroup/{init,shardc/{worker,jobs}}`, and spawns the guest worker **after** reset (fresh PRNG / Tokio seeds). |
| **B7** | Host never trusts guest digests, ELF/Mach-O flags, or canonical path-leak booleans; host streams raw output bytes, independently recomputes BLAKE3, validates headers, and scans for path leaks before writing to CAS or constructing `ActionResult`/`CObjectResult`. Any framing/cap/digest violation triggers hard VM teardown. |

## Versions

No new Cargo dependencies (`prost`, `tokio`, `tokio-stream`, `libc`, `blake3`, `zstd`, `tempfile`, `thiserror`, `anyhow`, `async-trait` are already in `Cargo.toml`).

## Phase Dependency Graph

```text
Phase 1: Guest Wire Protocol, Firecracker UDS/Vsock Transport & Shared Helpers
  (`src/guest_proto.rs`, `src/lib.rs`, `src/worker/tree_cache.rs`, `src/worker/executor.rs`)
          │
          ├───────────────────────────────────────────┐
          ▼                                           ▼
Phase 2 (PARALLEL with Phase 3):              Phase 3 (PARALLEL with Phase 2):
  Guest PID 1 Control Agent,                    Host Untrusted-Guest Verifier &
  Unprivileged Guest Worker & Multicall CLI     Multiplexed Host Control/Data Client
  (`src/guest/mod.rs`, `src/guest/init.rs`,     (`src/worker/guest_verify.rs`,
   `src/guest/worker.rs`, `src/lib.rs`,          `src/worker/guest_client.rs`,
   `src/cli.rs`, `src/main.rs`)                  `src/worker/mod.rs`)
          │                                           │
          └─────────────────────┬─────────────────────┘
                                ▼
                    Merge Phase 2 + Phase 3
                                │
                                ▼
Phase 4: End-to-End Integration & Adversarial Malicious-Guest Test Suite
  (`tests/phase_b3a_guest_agent_e2e.rs`)
```

**Strictly Disjoint Edit Lists for Parallel Phases 2 & 3:**
- **Phase 2 Edit list:** `src/guest/mod.rs` (new), `src/guest/init.rs` (new), `src/guest/worker.rs` (new), `src/lib.rs`, `src/cli.rs`, `src/main.rs`.
- **Phase 3 Edit list:** `src/worker/guest_verify.rs` (new), `src/worker/guest_client.rs` (new), `src/worker/mod.rs`.
- Zero overlapping files between Phase 2 and Phase 3.

---

## Phase 1: Guest Wire Protocol, Firecracker UDS/Vsock Transport & Shared Helpers

### Goal
Define all Milestone B3a Control and Data protobuf wire messages, strict chunked streaming & 0-byte blob framing rules, bounded length-prefixed framing, Firecracker UDS `CONNECT <port>\n` handshake, Linux `AF_VSOCK` + UDS transport abstraction, in-process Firecracker UDS mux simulator, and the two small shared helpers (`WorkerTreeCache::contains_and_touch` and `pub(crate) inspect_opened_elf`).

### Edit
- `src/guest_proto.rs` (new file)
- `src/lib.rs`
- `src/worker/tree_cache.rs`
- `src/worker/executor.rs`

### Contracts

#### 1. `src/guest_proto.rs` constants & helpers
```rust
pub const GUEST_CONTROL_VSOCK_PORT: u32 = 5200;
pub const GUEST_DATA_VSOCK_PORT: u32 = 5201;
pub const GUEST_TOOLCHAIN_SLOT_COUNT: u8 = 4;
pub const GUEST_TOOLCHAIN_MOUNT_BASE: &str = "/run/shardc-tc";
pub const GUEST_SCRATCH_MOUNT_DIR: &str = "/mnt/scratch";
pub const GUEST_CGROUP_ROOT: &str = "/sys/fs/cgroup/shardc";
pub const GUEST_WORKER_UID: u32 = 1000;
pub const GUEST_WORKER_GID: u32 = 1000;
pub const DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MAX_VSOCK_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard cap per frame
pub const MAX_CONNECT_LINE_BYTES: usize = 128;
pub const DEFAULT_GUEST_BLOB_CHUNK_BYTES: usize = 512 * 1024; // 512 KiB streaming chunks
pub const MAX_QUERY_BLOBS_PER_REQUEST: usize = 8192;
pub const MAX_ENTROPY_BYTES: usize = 256;
pub const MIN_ENTROPY_BYTES: usize = 32;
pub const MAX_GUEST_ERROR_REASON_BYTES: usize = 64 * 1024;
pub const GUEST_CANCEL_GRACE: Duration = Duration::from_secs(5);
pub const GUEST_PROTOCOL_VERSION: u32 = 1;
pub const GUEST_SCRATCH_BLOCK_DEVICE: &str = "/dev/vdb";
pub const MAX_PENDING_CHUNK_STREAMS: usize = 64;

/// Returns `/run/shardc-tc/tc{slot}` for valid slots `0..4`.
pub fn guest_toolchain_mount_path(slot: u8) -> anyhow::Result<PathBuf> { ... }
/// Returns `/dev/vd{c,d,e,f}` for slots `0..4` (`/dev/vda`=rootfs, `/dev/vdb`=scratch).
pub fn guest_toolchain_block_device(slot: u8) -> anyhow::Result<PathBuf> { ... }
```

#### 2. Universal Streaming, 0-Byte Framing & Error-Frame/Taint Contract (CRITICAL for Parallel Phases 2 & 3)
Every chunked transfer on the Data port (`StageBlobHeader`+`StageBlobChunk*`, `RustcOutputHeader`+`RustcOutputChunk*`, `RunClangJob`+`RunClangInputChunk*`, and `ClangObjectChunk*`) obeys ONE exact invariant:
- **Zero-byte payload (`total_size_bytes == 0`):** The sender emits **ZERO** chunk frames. The header (or `ClangJobDone { has_object: true, object_total_bytes: 0, .. }` — rejected for Clang since valid objects are non-empty) completes the 0-byte blob immediately.
- **Non-empty payload (`total_size_bytes > 0`):** The sender emits `>= 1` non-empty chunk frames (`!chunk.data.is_empty()`, each `<= DEFAULT_GUEST_BLOB_CHUNK_BYTES`), whose cumulative length equals `total_size_bytes`. Every chunk except the final chunk has `is_last == false`; the final chunk has `is_last == true`. Any empty chunk, chunk `> DEFAULT_GUEST_BLOB_CHUNK_BYTES`, chunk after `is_last == true`, `is_last == true` before `total_size_bytes`, or cumulative bytes exceeding `total_size_bytes` is a protocol violation.
- **Rustc stdio streaming (`RustcStdioChunk`):** Prior to `RustcJobDone`, the guest streams non-empty `stdout` (`is_stderr = false`) and `stderr` (`is_stderr = true`) in chunks `1..=DEFAULT_GUEST_BLOB_CHUNK_BYTES` (0 chunks when empty). `RustcJobDone` carries NO `stdout`/`stderr` byte fields, so `RustcJobDone` always stays well below `MAX_VSOCK_FRAME_BYTES` (8 MiB) even when `stdout` and `stderr` are each 16 MiB!
- **Exact Data-Port Error-Frame & Taint Table (both Phase 2 guest and Phase 3 host MUST follow this verbatim):**
  | RPC / Event | Guest worker response frame | Host client handling & VM taint |
  |---|---|---|
  | `QueryPresentBlobs` validation/IO failure | `DataResponse::StreamError { message }` | Cap `message.len() <= MAX_GUEST_ERROR_REASON_BYTES`, mark `tainted = true`, return `Err(GuestProtocolViolation::Policy(..))` |
  | `StageBlobHeader`/`StageBlobChunk` failure (bad digest, size exceeded, scratch IO error) | `StageBlobAck { ok: false, error }` (NEVER `StreamError`) | Cap `error.len() <= MAX_GUEST_ERROR_REASON_BYTES`, mark `tainted = true`, return `Err(GuestProtocolViolation::Policy(..))` (unhealthy scratch requires VM teardown) |
  | `RunRustcJob` pre-exec error, exec error, timeout, or `CancelStream` | **ALWAYS** `RustcJobDone { outcome_kind: ExecutionError, error_or_fallback_reason, .. }` (NEVER `StreamError`) | Does **NOT** taint; returns `Ok(ExecutionOutcome::ExecutionError(..))` |
  | `RunClangJob` pre-exec error, exec error, timeout, or `CancelStream` | **ALWAYS** `ClangJobDone { ok: false, error, .. }` (NEVER `StreamError`) | Does **NOT** taint; returns `Ok(Err(error))` |
  | Any unexpected `DataResponse::StreamError` on any host RPC | N/A | Cap `message.len() <= MAX_GUEST_ERROR_REASON_BYTES`, mark `tainted = true`, return `Err(GuestProtocolViolation::Policy(..))` |

#### 3. Exact Control-Port & Data-Port Prost Messages (`src/guest_proto.rs`)
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum GuestRustDriver {
    Rustc = 0,
    ClippyDriver = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RustcOutcomeKind {
    Completed = 0,
    LinkFallback = 1,
    ExecutionError = 2,
}

// --- Control Port ---
#[derive(Clone, PartialEq, prost::Message)]
pub struct ControlRequest {
    #[prost(uint64, tag = "1")]
    pub req_id: u64,
    #[prost(oneof = "control_request::Payload", tags = "2, 3, 4, 5, 6")]
    pub payload: Option<control_request::Payload>,
}

pub mod control_request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "2")]
        ResetCheck(super::ResetCheckRequest),
        #[prost(message, tag = "3")]
        MountToolchain(super::MountToolchainRequest),
        #[prost(message, tag = "4")]
        UnmountToolchain(super::UnmountToolchainRequest),
        #[prost(message, tag = "5")]
        DropCaches(super::DropCachesRequest),
        #[prost(message, tag = "6")]
        ProbeCapabilities(super::ProbeCapabilitiesRequest),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ResetCheckRequest {
    #[prost(uint64, tag = "1")]
    pub wall_clock_unix_ns: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub host_entropy_bytes: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub scratch_cas_max_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MountToolchainRequest {
    #[prost(uint32, tag = "1")]
    pub slot: u32,
    #[prost(string, tag = "2")]
    pub expected_hash: String,
    #[prost(uint64, tag = "3")]
    pub expected_size_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UnmountToolchainRequest {
    #[prost(uint32, tag = "1")]
    pub slot: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DropCachesRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProbeCapabilitiesRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ControlResponse {
    #[prost(uint64, tag = "1")]
    pub req_id: u64,
    #[prost(bool, tag = "2")]
    pub ok: bool,
    #[prost(string, tag = "3")]
    pub error: String,
    #[prost(oneof = "control_response::Payload", tags = "4, 5, 6, 7, 8")]
    pub payload: Option<control_response::Payload>,
}

pub mod control_response {
    #[allow(clippy::large_enum_variant)]
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "4")]
        ResetCheckAck(super::ResetCheckAck),
        #[prost(message, tag = "5")]
        MountToolchainAck(super::MountToolchainAck),
        #[prost(message, tag = "6")]
        UnmountToolchainAck(super::UnmountToolchainAck),
        #[prost(message, tag = "7")]
        DropCachesAck(super::DropCachesAck),
        #[prost(message, tag = "8")]
        ProbeCapabilitiesAck(super::GuestCapabilities),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ResetCheckAck {
    #[prost(uint32, tag = "1")]
    pub worker_pid: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MountToolchainAck {
    #[prost(uint32, tag = "1")]
    pub slot: u32,
    #[prost(string, tag = "2")]
    pub mount_path: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UnmountToolchainAck {
    #[prost(uint32, tag = "1")]
    pub slot: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DropCachesAck {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GuestCapabilities {
    #[prost(string, tag = "1")]
    pub host_triple: String,
    #[prost(uint32, tag = "2")]
    pub glibc_major: u32,
    #[prost(uint32, tag = "3")]
    pub glibc_minor: u32,
    #[prost(bool, tag = "4")]
    pub has_glibc: bool,
    #[prost(bool, tag = "5")]
    pub supports_native_linking: bool,
    #[prost(message, optional, tag = "6")]
    pub clang: Option<crate::proto::ClangToolchainInfo>,
    #[prost(bool, tag = "7")]
    pub supports_darwin_dsymutil: bool,
    #[prost(bool, tag = "8")]
    pub supports_darwin_llvm_ar: bool,
    #[prost(bool, tag = "9")]
    pub supports_gnu_lld: bool,
    #[prost(bool, tag = "10")]
    pub supports_darwin_lld: bool,
}

// --- Data Port ---
#[derive(Clone, PartialEq, Eq, Hash, prost::Message)]
pub struct BlobKeySpec {
    #[prost(string, tag = "1")]
    pub digest: String,
    #[prost(bool, tag = "2")]
    pub is_executable: bool,
    #[prost(bool, tag = "3")]
    pub is_tree_bundle: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DataRequest {
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    #[prost(oneof = "data_request::Payload", tags = "2, 3, 4, 5, 6, 7, 8")]
    pub payload: Option<data_request::Payload>,
}

pub mod data_request {
    #[allow(clippy::large_enum_variant)]
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "2")]
        QueryPresentBlobs(super::QueryPresentBlobsRequest),
        #[prost(message, tag = "3")]
        StageBlobHeader(super::StageBlobHeader),
        #[prost(message, tag = "4")]
        StageBlobChunk(super::StageBlobChunk),
        #[prost(message, tag = "5")]
        RunRustcJob(super::RunRustcJobRequest),
        #[prost(message, tag = "6")]
        RunClangJob(super::RunClangJobRequest),
        #[prost(message, tag = "7")]
        RunClangInputChunk(super::RunClangInputChunk),
        #[prost(message, tag = "8")]
        CancelStream(super::CancelStreamRequest),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct QueryPresentBlobsRequest {
    #[prost(message, repeated, tag = "1")]
    pub blobs: Vec<BlobKeySpec>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StageBlobHeader {
    #[prost(message, optional, tag = "1")]
    pub blob: Option<BlobKeySpec>,
    #[prost(uint64, tag = "2")]
    pub total_size_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StageBlobChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RunRustcJobRequest {
    #[prost(string, tag = "1")]
    pub job_id: String,
    #[prost(uint32, tag = "2")]
    pub toolchain_slot: u32,
    #[prost(string, tag = "3")]
    pub toolchain_dir_override: String,
    #[prost(enumeration = "GuestRustDriver", tag = "4")]
    pub driver: i32,
    #[prost(string, repeated, tag = "5")]
    pub normalized_args: Vec<String>,
    #[prost(message, repeated, tag = "6")]
    pub normalized_env: Vec<crate::proto::EnvVar>,
    #[prost(message, repeated, tag = "7")]
    pub input_manifest: Vec<crate::proto::InputFile>,
    #[prost(uint64, tag = "8")]
    pub timeout_ms: u64,
    #[prost(int32, tag = "9")]
    pub link_mode: i32,
    #[prost(string, tag = "10")]
    pub target_triple: String,
    #[prost(string, tag = "11")]
    pub host_triple: String,
    #[prost(string, tag = "12")]
    pub rustc_release: String,
    #[prost(uint32, tag = "13")]
    pub parallel_frontend_threads: u32,
    #[prost(uint32, tag = "14")]
    pub cpu_slots: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RunClangJobRequest {
    #[prost(string, tag = "1")]
    pub job_id: String,
    #[prost(message, optional, tag = "2")]
    pub request: Option<crate::proto::ExecuteCRequest>,
    #[prost(uint64, tag = "3")]
    pub preprocessed_total_bytes: u64,
    #[prost(uint64, tag = "4")]
    pub timeout_ms: u64,
    #[prost(uint64, tag = "5")]
    pub max_object_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RunClangInputChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CancelStreamRequest {
    #[prost(uint64, tag = "1")]
    pub target_stream_id: u64,
    #[prost(string, tag = "2")]
    pub reason: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DataResponse {
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    #[prost(oneof = "data_response::Payload", tags = "2, 3, 4, 5, 6, 7, 8, 9, 10")]
    pub payload: Option<data_response::Payload>,
}

pub mod data_response {
    #[allow(clippy::large_enum_variant)]
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Payload {
        #[prost(message, tag = "2")]
        QueryPresentBlobsResp(super::QueryPresentBlobsResponse),
        #[prost(message, tag = "3")]
        StageBlobAck(super::StageBlobAck),
        #[prost(message, tag = "4")]
        RustcOutputHeader(super::RustcOutputHeader),
        #[prost(message, tag = "5")]
        RustcOutputChunk(super::RustcOutputChunk),
        #[prost(message, tag = "6")]
        RustcStdioChunk(super::RustcStdioChunk),
        #[prost(message, tag = "7")]
        RustcJobDone(super::RustcJobDone),
        #[prost(message, tag = "8")]
        ClangObjectChunk(super::ClangObjectChunk),
        #[prost(message, tag = "9")]
        ClangJobDone(super::ClangJobDone),
        #[prost(message, tag = "10")]
        StreamError(super::StreamError),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct QueryPresentBlobsResponse {
    #[prost(bool, repeated, tag = "1")]
    pub present: Vec<bool>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StageBlobAck {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub error: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcOutputHeader {
    #[prost(string, tag = "1")]
    pub digest: String,
    #[prost(bool, tag = "2")]
    pub is_executable: bool,
    #[prost(uint64, tag = "3")]
    pub total_size_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcOutputChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcStdioChunk {
    #[prost(bool, tag = "1")]
    pub is_stderr: bool,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcJobDone {
    #[prost(enumeration = "RustcOutcomeKind", tag = "1")]
    pub outcome_kind: i32,
    #[prost(int32, tag = "2")]
    pub exit_code: i32,
    #[prost(message, repeated, tag = "3")]
    pub outputs: Vec<crate::proto::OutputFile>,
    #[prost(string, tag = "4")]
    pub error_or_fallback_reason: String,
    #[prost(string, repeated, tag = "5")]
    pub missing_native_libs: Vec<String>,
    #[prost(uint64, tag = "6")]
    pub duration_ms: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ClangObjectChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ClangJobDone {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(int32, tag = "2")]
    pub exit_code: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub stdout: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub stderr: Vec<u8>,
    #[prost(bool, tag = "5")]
    pub has_object: bool,
    #[prost(uint64, tag = "6")]
    pub object_total_bytes: u64,
    #[prost(string, tag = "7")]
    pub object_blake3: String,
    #[prost(string, tag = "8")]
    pub error: String,
    #[prost(uint64, tag = "9")]
    pub duration_ms: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamError {
    #[prost(string, tag = "1")]
    pub message: String,
}
```

#### 4. Framing, Firecracker UDS Handshake & Transport (`src/guest_proto.rs`)
- `#[derive(Debug, thiserror::Error)] pub enum FrameError`: `Io(#[from] std::io::Error)`, `UnexpectedEof`, `FrameTooLarge { len: usize, max: usize }`, `EmptyFrame`, `Decode(#[from] prost::DecodeError)`, `Encode(#[from] prost::EncodeError)`, `HandshakeFailed(String)`.
- `pub async fn write_frame<W: AsyncWrite + Unpin, M: prost::Message>(writer: &mut W, msg: &M) -> Result<(), FrameError>` (enforces `1..=MAX_VSOCK_FRAME_BYTES`, writes 4-byte BE `u32` length + payload, flushes).
- `pub async fn read_frame<R: AsyncRead + Unpin, M: prost::Message + Default>(reader: &mut R) -> Result<Option<M>, FrameError>` (returns `Ok(None)` on clean EOF before the 4-byte header, `Err(UnexpectedEof)` on truncated header/body, `Err(FrameTooLarge)` BEFORE allocating if `len > MAX_VSOCK_FRAME_BYTES`, `Err(EmptyFrame)` if `len == 0`).
- `pub async fn firecracker_vsock_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, port: u32, timeout: Duration) -> Result<u32, FrameError>`: writes `format!("CONNECT {port}\n")`, flushes, reads byte-by-byte up to `MAX_CONNECT_LINE_BYTES` until `\n` under `timeout`, validates line starts with `"OK "` and parses the host port `u32`.
- `GuestListenAddr`:
  ```rust
  #[derive(Debug, Clone)]
  pub enum GuestListenAddr {
      #[cfg(target_os = "linux")]
      Vsock { port: u32 },
      Unix { path: PathBuf },
  }
  ```
- `GuestListener` (`bind(&GuestListenAddr) -> io::Result<Self>`, `accept(&self) -> io::Result<GuestStream>`) and `pub enum GuestStream` (`Unix(tokio::net::UnixStream)`, `#[cfg(target_os = "linux")] Vsock(LinuxVsockStream)`) implementing `AsyncRead + AsyncWrite + Unpin + Send`, plus `into_split() -> (GuestReadHalf, GuestWriteHalf)`!
  - `GuestListener::bind(&GuestListenAddr::Unix { path })` MUST first remove any stale socket file at `path` (`std::fs::remove_file(path)`, ignoring `ErrorKind::NotFound`) before calling `UnixListener::bind(path)` so worker restarts never hit `EADDRINUSE`.
  - `#[cfg(target_os = "linux")] pub struct LinuxVsockStream` MUST be `pub` (so `pub enum GuestStream` has no `E0446` private-in-public error); likewise wrap `GuestReadHalf`/`GuestWriteHalf` as opaque `pub struct`s around a private inner enum (or make `LinuxVsockReadHalf`/`LinuxVsockWriteHalf` `pub`) to avoid `E0446`. Linux `AF_VSOCK`: zero-init `libc::sockaddr_vm` (`std::mem::zeroed()`), `svm_family = libc::AF_VSOCK as libc::sa_family_t`, `svm_cid = libc::VMADDR_CID_ANY`, `svm_port = port`; `socket(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)`, `accept4(..., SOCK_NONBLOCK | SOCK_CLOEXEC)`, `AsyncFd<OwnedFd>` (split via `Arc<AsyncFd<OwnedFd>>`), using `guard.try_io(|fd| ...)` for readiness clearing on `WouldBlock`, `libc::send(..., libc::MSG_NOSIGNAL)` in `poll_write` to avoid `SIGPIPE`, and `libc::shutdown(fd, libc::SHUT_WR)` in `poll_shutdown`.
- `pub struct SimulatedFirecrackerVsockMux`:
  - Exact API: `pub async fn start(uds_path: PathBuf) -> std::io::Result<Self>`, `pub fn uds_path(&self) -> &Path`, `pub fn register_port(&self, port: u32, target_uds: PathBuf)`.
  - Unlinks stale `uds_path` (ignoring `NotFound`), binds `UnixListener`, accepts host connections, reads `CONNECT <port>\n` capped at `MAX_CONNECT_LINE_BYTES`, looks up `port` in `Arc<Mutex<HashMap<u32, PathBuf>>>`, connects to the target `UnixStream` (on unknown port or connect error, closes host connection immediately without `OK`), replies `"OK <assigned_host_port>\n"`, and bridges bidirectional traffic via `tokio::io::copy_bidirectional`. Tracks spawned accept & bridge task handles and aborts all of them cleanly on `Drop`.

#### 5. Shared helpers
- `src/worker/tree_cache.rs`:
  ```rust
  /// Returns true if `digest` is present on disk in the worker tree cache, refreshing its
  /// LRU position and extending `grace_until` by `grace` without holding a pin.
  pub fn contains_and_touch(&self, digest: &str, grace: Duration) -> bool { ... }
  ```
- `src/worker/executor.rs`: change `MAX_MISSING_NATIVE_LIBS` (L28), `MAX_MISSING_NATIVE_LIB_NAME_BYTES` (L29), `is_valid_missing_native_lib_component` (L492), and `inspect_opened_elf` (L2158) to `pub(crate)`.
- `src/lib.rs`: add `pub mod guest_proto;` (alphabetically after `pub mod elf_stub;`).

### Steps
1. Create `src/guest_proto.rs` implementing all constants, prost messages (with `#[allow(clippy::large_enum_variant)]` on the three `Oneof` enums — do NOT `Box` variants), `FrameError`, `read_frame`/`write_frame`, `firecracker_vsock_connect_handshake`, `GuestListenAddr`/`GuestListener`/`pub struct LinuxVsockStream`/`GuestStream`/`GuestReadHalf`/`GuestWriteHalf`, and `SimulatedFirecrackerVsockMux`.
2. Add `pub mod guest_proto;` in `src/lib.rs`.
3. Add `WorkerTreeCache::contains_and_touch` in `src/worker/tree_cache.rs` (handling missing-on-disk cleanup identically to `pin`, without incrementing `pin_count`).
4. Make `MAX_MISSING_NATIVE_LIBS`, `MAX_MISSING_NATIVE_LIB_NAME_BYTES`, `is_valid_missing_native_lib_component`, and `inspect_opened_elf` `pub(crate)` in `src/worker/executor.rs`.
5. Add unit tests in `src/guest_proto.rs` and `src/worker/tree_cache.rs`.

### Tests
- `src/guest_proto.rs`:
  - `frame_roundtrip_and_oversized_or_truncated_rejection`: verifies Control & Data prost roundtrip (including `RustcStdioChunk` and `GuestCapabilities`), `len == 0` -> `EmptyFrame`, `len > MAX_VSOCK_FRAME_BYTES` -> `FrameTooLarge`, truncated body -> `UnexpectedEof`, clean EOF -> `Ok(None)`.
  - `firecracker_uds_handshake_and_simulated_mux_routes_control_and_data_ports`: verifies `CONNECT 5200\n` -> `OK <port>\n` routing to control listener, `CONNECT 5201\n` -> data listener, unknown port rejected, oversized/malformed response line rejected.
  - `guest_toolchain_slot_paths_and_block_devices`: verifies slots `0..=3` map to `/run/shardc-tc/tc0..tc3` and `/dev/vd{c,d,e,f}`, and slot `>= 4` errors.
- `src/worker/tree_cache.rs`:
  - `contains_and_touch_refreshes_grace_and_detects_missing_dir`: verifies `false` before insert, `true` after `put_bundle`, refreshes grace without leaking `pin_count`, and returns `false` if deleted on disk.

### Done When
On `big-server-vm` in `~/phase-b-build/b3a-p1`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib guest_proto::tests` passes.
- `cargo test --lib worker::tree_cache::tests` passes.

### Commit
`feat(phase-b3a): add guest vsock wire protocol, framing, transport, and shared helpers`

---

## Phase 2 (PARALLEL with Phase 3): Guest PID 1 Control Agent, Unprivileged Guest Worker & Multicall CLI

### Goal
Implement the in-guest two-UID architecture (`src/guest/init.rs` root PID 1 Control agent and `src/guest/worker.rs` unprivileged Data/Job agent) plus multicall dispatch in `src/cli.rs` and `src/main.rs`.

### Edit
- `src/guest/mod.rs` (new file)
- `src/guest/init.rs` (new file)
- `src/guest/worker.rs` (new file)
- `src/lib.rs`
- `src/cli.rs`
- `src/main.rs`

### Contracts

#### 1. `src/guest/mod.rs`
```rust
pub mod init;
pub mod worker;

pub const GUEST_INIT_BIN_NAME: &str = "shardc-guest-init";
pub const INTERNAL_GUEST_INIT_SUBCOMMAND: &str = "__internal-guest-init";
pub const INTERNAL_GUEST_WORKER_SUBCOMMAND: &str = "__internal-guest-worker";

pub use init::{
    GuestInitConfig, GuestInitOps, SpawnedGuestWorker, run_guest_init_cli, run_guest_init_server,
};
pub use worker::{GuestWorkerConfig, run_guest_worker_server, run_internal_guest_worker_cli};
```

#### 2. `src/guest/init.rs` (PID 1 Control Agent — UID 0 housekeeping only)
```rust
#[derive(Debug, Clone)]
pub struct GuestInitConfig {
    pub control_listen: GuestListenAddr,
    pub data_listen: GuestListenAddr,
    pub worker_exe: PathBuf,
    pub scratch_device: PathBuf,
    pub scratch_mount_dir: PathBuf,
    pub toolchain_mount_base: PathBuf,
    pub cgroup_root: PathBuf,
    pub worker_uid: u32,
    pub worker_gid: u32,
    pub drop_privileges: bool,
    pub mount_early_fs: bool,
    pub worker_sandbox_mode: String,
    pub worker_ready_timeout: Duration,
}

/// Owned handle to the spawned unprivileged guest worker child; kills & reaps on `Drop`.
#[derive(Debug)]
pub struct SpawnedGuestWorker {
    child: std::process::Child,
    pid: u32,
}

impl SpawnedGuestWorker {
    pub fn new(child: std::process::Child) -> Self { ... }
    pub fn pid(&self) -> u32 { self.pid }
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> { ... }
    pub fn kill_and_reap(&mut self) { ... }
}

impl Drop for SpawnedGuestWorker {
    fn drop(&mut self) { self.kill_and_reap(); }
}

pub trait GuestInitOps: Send + Sync {
    fn mount_early_filesystems(&self, cfg: &GuestInitConfig) -> anyhow::Result<()>;
    fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()>;
    fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()>;
    fn mount_scratch(&self, device: &Path, mount_dir: &Path, uid: u32, gid: u32) -> anyhow::Result<()>;
    fn setup_delegated_cgroups(&self, cgroup_root: &Path, uid: u32, gid: u32) -> anyhow::Result<()>;
    fn mount_toolchain_slot(&self, slot: u8, device: &Path, mount_dir: &Path, expected_size_bytes: u64) -> anyhow::Result<()>;
    fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()>;
    fn drop_page_caches(&self) -> anyhow::Result<()>;
    fn probe_capabilities(&self) -> anyhow::Result<crate::guest_proto::GuestCapabilities>;
    fn spawn_guest_worker(&self, cfg: &GuestInitConfig, scratch_cas_max_bytes: u64) -> anyhow::Result<SpawnedGuestWorker>;
}

pub async fn run_guest_init_server(
    cfg: GuestInitConfig,
    ops: Arc<dyn GuestInitOps>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> { ... }

/// CLI entry for `shardc-guest-init` / `shardc __internal-guest-init`.
/// 0-arg production defaults (Linux PID 1):
/// - control_listen = Vsock { port: 5200 }, data_listen = Vsock { port: 5201 }
/// - worker_exe = /usr/local/bin/shardc (or current_exe), scratch_device = /dev/vdb
/// - scratch_mount_dir = /mnt/scratch, toolchain_mount_base = /run/shardc-tc
/// - cgroup_root = /sys/fs/cgroup/shardc, uid = 1000, gid = 1000
/// - drop_privileges = true, mount_early_fs = true, worker_sandbox_mode = "linux-ns"
/// Optional CLI flags for local testing: `--control-uds <path>`, `--data-uds <path>`,
/// `--scratch-dir <path>`, `--toolchain-mount-base <path>`, `--sandbox-mode <linux-ns|none>`,
/// `--no-sys-setup`.
/// Before constructing the single-threaded Tokio runtime, ensures `PATH` includes
/// `/usr/local/bin:/usr/bin:/bin` (safe pre-runtime single-threaded `unsafe { std::env::set_var(...) }`
/// in Rust 2024 so `detect_glibc_version()`'s `getconf`/`ldd` work when booted as Linux PID 1).
/// Uses `tokio::runtime::Builder::new_current_thread().enable_all().build()`.
/// On non-Linux targets, bails cleanly with an explicit unsupported-OS error.
pub fn run_guest_init_cli(args: &[String]) -> anyhow::Result<()> { ... }
```
- **Real Linux `RealGuestInitOps` (`#[cfg(target_os = "linux")]`) exact invariants:**
  - Construct via `RealGuestInitOps { no_sys_setup: bool }`: when `--no-sys-setup` is passed (for local non-root testing), `mount_early_filesystems` skips kernel mounts (still ensuring writable local dirs exist), `set_wall_clock` / `reseed_crng` / `setup_delegated_cgroups` / `drop_page_caches` are no-ops, and `mount_scratch` creates `{cas,work,tmp}` without calling `mount(2)` or `chown(2)`.
  1. `mount_early_filesystems`: mounts `proc` (`/proc`), `sysfs` (`/sys`), `cgroup2` (`/sys/fs/cgroup`), `tmpfs` (`/tmp` `1777`, `/run` `0755`), ignoring `EBUSY`; creates `<toolchain_mount_base>/tc0..tc3` (`0755`); only creates & `chmod 0755`s `<scratch_mount_dir>` when `!cfg.scratch_mount_dir.is_dir()` (since `/mnt/scratch` is already pre-created on the read-only EROFS rootfs and calling `chmod` on it would fail with `EROFS`).
  2. `set_wall_clock`: rejects `wall_clock_unix_ns == 0`; calls `libc::clock_settime(libc::CLOCK_REALTIME, &ts)`.
  3. `reseed_crng`: validates `MIN_ENTROPY_BYTES..=MAX_ENTROPY_BYTES`; opens `/dev/urandom`, calls `RNDADDENTROPY` (`0x4008_5203u32 as libc::Ioctl`, `#[repr(C)] struct RandPoolInfo { entropy_count: i32, buf_size: i32, buf: [u8; MAX_ENTROPY_BYTES] }`, `entropy_count = (entropy.len() * 8) as i32`) and `RNDRESEEDCRNG` (`0x5207u32 as libc::Ioctl`).
  4. `mount_scratch`: mounts `device` as `ext4` with `MS_NODEV | MS_NOSUID` (NEVER `MS_NOEXEC`!) at `mount_dir` (ignoring `EBUSY`), creates `{cas,work,tmp}` and `chown(uid, gid)` on `mount_dir` and subdirs.
  5. `setup_delegated_cgroups`: moves PID 1 into `/sys/fs/cgroup/init/cgroup.procs` FIRST; enables `+cpu +memory +pids` on `/sys/fs/cgroup/cgroup.subtree_control`; creates `<cgroup_root>`, enables `+cpu +memory +pids` on `<cgroup_root>/cgroup.subtree_control`; creates `<cgroup_root>/worker` and `<cgroup_root>/jobs`, enables `+cpu +memory +pids` on `<cgroup_root>/jobs/cgroup.subtree_control`; `chown(uid, gid)` on `<cgroup_root>`, `<cgroup_root>/cgroup.procs`, `<cgroup_root>/cgroup.subtree_control`, `worker`, `worker/cgroup.procs`, `jobs`, `jobs/cgroup.procs`, `jobs/cgroup.subtree_control`, `jobs/memory.max`, and `jobs/memory.swap.max` (if present).
  6. `mount_toolchain_slot`: validates `slot < 4` and `expected_size_bytes > 0`; opens `device` `O_RDONLY`, runs `ioctl(BLKFLSBUF = 0x1261u32 as libc::Ioctl)`, polls `ioctl(BLKGETSIZE64 = 0x8008_1272u32 as libc::Ioctl)` every 10ms up to 1s until `size == expected_size_bytes`, then runs `ioctl(BLKFLSBUF)` a **second** time immediately after resize confirmation (flushing any pages cached during the poll window) before calling `mount(..., "erofs", MS_RDONLY | MS_NODEV | MS_NOSUID, ...)`.
  7. `unmount_toolchain_slot`: validates `slot < 4`; calls `libc::umount2(mount_dir, 0)` (propagating `EBUSY`, never silent `MNT_DETACH`).
  8. `drop_page_caches`: calls `libc::sync()` then writes `b"3\n"` to `/proc/sys/vm/drop_caches`.
  9. `probe_capabilities`: derives `host_triple` from `std::env::consts::ARCH` (`"x86_64" => "x86_64-unknown-linux-gnu"`, `"aarch64" => "aarch64-unknown-linux-gnu"`), probes `detect_glibc_version()`, `probe_native_linker_available()`, `discover_clang(None)`, `discover_darwin_dsymutil(None)`, `discover_darwin_llvm_ar(None)`, `supports_gnu_lld = Path::new("/usr/bin/ld.lld").is_file() || Path::new("/bin/ld.lld").is_file()`, `supports_darwin_lld = Path::new("/usr/bin/ld64.lld").is_file() || Path::new("/bin/ld64.lld").is_file()`.
  10. `spawn_guest_worker`:
      - Creates readiness pipe via `libc::pipe2(&mut fds, libc::O_CLOEXEC)` and immediately wraps both `r_fd` and `w_fd` in `std::os::fd::OwnedFd` so no spawn error can leak FDs in PID 1.
      - Builds `std::process::Command::new(&cfg.worker_exe)` with `["__internal-guest-worker", ...]` passing `--listen-vsock <port>` or `--listen-uds <path>`, `--scratch-dir <dir>`, `--scratch-cas-max-bytes <n>`, `--toolchain-mount-base <dir>`, `--cgroup-root <dir>` (when `drop_privileges`), `--sandbox-mode &cfg.worker_sandbox_mode`, `--ready-fd <w_fd>`, `env_clear()`, `HOME=/home/shardc-guest`, `TMPDIR=<scratch>/tmp`, `PATH=/usr/local/bin:/usr/bin:/bin`.
      - Pre-allocates `CString` for `<cgroup_root>/worker/cgroup.procs` **before** `fork()`.
      - Inside `pre_exec` (strictly async-signal-safe — zero heap allocation! Check `< 0` returning `Err(std::io::Error::last_os_error())` on EVERY syscall!):
        1. Clear `FD_CLOEXEC` on `w_fd` (`libc::fcntl(w_fd, libc::F_SETFD, 0)`).
        2. If `cfg.drop_privileges`: open `cgroup_procs_cstr` (`libc::O_WRONLY | libc::O_CLOEXEC`), write literal `b"0\n"`, close; call `libc::setgroups(0, std::ptr::null())`, `libc::setgid(cfg.worker_gid)`, `libc::setuid(cfg.worker_uid)`.
      - Parent immediately drops `w_fd` (`OwnedFd`), polls `r_fd` (via `libc::poll`) up to `cfg.worker_ready_timeout` (5s) reading until `b"READY\n"` (failing and killing/reaping child on timeout or premature 0-byte EOF!).
  11. **Respawn & race-free zombie reaping:**
      - On `ResetCheck`, if `active_worker` is already `Some(_)`, MUST drop (`active_worker = None;`, which kills and reaps the old worker) **before** calling `ops.spawn_guest_worker(...)` so the old worker releases `data_listen` and never causes `EADDRINUSE`.
      - Never run a concurrent background `waitpid(-1)` task (which races `Command::output()` in `probe_capabilities`!). Instead, reap strictly on the Control loop between RPCs: first call `active_worker.try_wait()` if present, then (on Linux when `std::process::id() == 1`) drain stray zombies via `waitpid(-1, &mut status, WNOHANG)` until `<= 0`.
  12. **Control validation & defaults:** Reject `ResetCheck` with `wall_clock_unix_ns == 0` or entropy outside `MIN_ENTROPY_BYTES..=MAX_ENTROPY_BYTES`; if `req.scratch_cas_max_bytes == 0`, default to `DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES`; reject `MountToolchain` with `slot >= 4`, `expected_size_bytes == 0`, or invalid `CasStore::validate_digest(&expected_hash)`; reject `UnmountToolchain` with `slot >= 4`.

#### 3. `src/guest/worker.rs` (Unprivileged Guest Worker — Data/Job Port)
```rust
#[derive(Debug, Clone)]
pub struct GuestWorkerConfig {
    pub listen: GuestListenAddr,
    pub scratch_dir: PathBuf,
    pub scratch_cas_max_bytes: u64,
    pub toolchain_mount_base: PathBuf,
    pub sandbox_mode: crate::worker::bwrap::WorkerSandboxMode,
    pub driver_bin: Option<PathBuf>,
    pub clang_bin: Option<PathBuf>,
    pub dsymutil_bin: Option<PathBuf>,
    /// MUST be `false` in production `__internal-guest-worker`; only `true` in explicit test harnesses.
    pub allow_toolchain_dir_override: bool,
    pub ready_fd: Option<i32>,
}

pub async fn run_guest_worker_server(
    cfg: GuestWorkerConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> { ... }

/// CLI entry for `shardc __internal-guest-worker`.
/// Flags: `--listen-vsock <port>` | `--listen-uds <path>`, `--scratch-dir <dir>`,
/// `--scratch-cas-max-bytes <n>`, `--toolchain-mount-base <dir>`, `--cgroup-root <dir>`,
/// `--cgroup-cpu-mode <required|auto|off>` (default `required` when `--cgroup-root` is set, else `auto`),
/// `--sandbox-mode <linux-ns|none>` (default `linux-ns`), `--seccomp-mode <enforce|off>` (default `enforce`),
/// `--driver-bin <path>`, `--allow-toolchain-dir-override` (for non-KVM E2E tests), `--ready-fd <fd>`.
pub fn run_internal_guest_worker_cli(args: &[String]) -> anyhow::Result<()> { ... }
```
- **Guest worker exact execution invariants:**
  1. Startup: creates `<scratch_dir>/{cas,work,tmp}`, treats `scratch_cas_max_bytes == 0` as `DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES`, constructs `Arc<SandboxManager::new(cas_dir, work_dir, effective_cas_max_bytes, false)>`, caches `worker_glibc = detect_glibc_version()`, binds `GuestListener`, and if `cfg.ready_fd` is `Some(fd)` writes `b"READY\n"` and closes `fd`. **Latency invariant (Design Goal 3):** Do NOT call `discover_clang(None)` or `discover_darwin_dsymutil(None)` synchronously at startup before `READY\n` (spawning `clang` probes takes ~300–600ms per cold VM restore); lazily initialize `clang_bin: OnceCell<Option<PathBuf>>` (on first `RunClangJob`) and `dsymutil_bin: OnceCell<Option<PathBuf>>` (on first Darwin `ClientVirtualSysroot` job) via `tokio::sync::OnceCell::get_or_init` + `spawn_blocking` (returning `cfg.clang_bin`/`cfg.dsymutil_bin` directly when preconfigured). Note (Rust 2024): NEVER call `std::env::set_var` inside async `run_guest_worker_server`; `init.rs` already injects `TMPDIR=<scratch>/tmp` via `Command::env`, and `run_internal_guest_worker_cli` may set `TMPDIR=<scratch>/tmp` strictly single-threaded before constructing its Tokio runtime if `TMPDIR` is unset.
  2. Accepts Data connections in a loop until `shutdown_rx` fires (treating both `Ok(())` and `Err(_)` on `shutdown_rx` as clean shutdown, and supporting reconnects cleanly); splits `GuestStream` into reader/writer halves with a bounded outbound channel (`mpsc::channel::<DataResponse>(128)`).
  3. **`QueryPresentBlobs`:** validates `blobs.len() <= MAX_QUERY_BLOBS_PER_REQUEST` and `CasStore::validate_digest` on every entry (on validation error, sends `DataResponse::StreamError` per the Phase 1 error-frame table). Collects regular `CasBlobKey`s and calls `sandbox_mgr.cas.find_missing(&regular_keys)` (which refreshes `last_used_seq` AND extends `grace_until` by 60s so subsequent `StageBlobs` cannot LRU-evict them!), and calls `sandbox_mgr.tree_cache.contains_and_touch(&digest, Duration::from_secs(120))` for tree bundles.
  4. **`StageBlobHeader` + `StageBlobChunk*`:** obeys the exact 0-byte, chunking, and error-frame rules from Phase 1 (ALL failures return `StageBlobAck { ok: false, error }`, NEVER `StreamError`). Tracks per-`stream_id` state in `pending_stage_blobs: HashMap<u64, PendingStageBlob>` with `Active(...)` and `DrainingRejected` variants (total concurrent pending `pending_stage_blobs.len() + pending_clang_inputs.len() <= MAX_PENDING_CHUNK_STREAMS`). When header validation fails and `total_size_bytes > 0`, immediately sends `StageBlobAck { ok: false, error }` AND inserts `DrainingRejected` for `stream_id` so subsequent chunks are silently drained until `is_last == true` (then removed) without corrupting sibling streams! Validates digest; for Regular blobs enforces `total_size_bytes <= effective_cas_max_bytes`, streams chunks via `sandbox_mgr.cas.begin_write(digest, is_executable)` -> `CasWriter::write_chunk` -> `CasWriter::commit(Duration::from_secs(120))`; for TreeBundles enforces `total_size_bytes <= crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES`, buffers up to `total_size_bytes` and calls `sandbox_mgr.tree_cache.put_bundle(&digest, &buf, Duration::from_secs(120), &sandbox_mgr.cas)` in `spawn_blocking` (dropping the returned `TreePinGuard`). Sends `StageBlobAck { ok, error }`.
  5. **`RunRustcJob`:** spawns a concurrent Tokio task tracked in `in_flight_cancels` (ALL pre-exec errors, exec errors, timeouts, and cancellations MUST reply with `RustcJobDone { outcome_kind: ExecutionError, error_or_fallback_reason, .. }`, NEVER `StreamError`!):
     - Validates non-empty `job_id`, `req.timeout_ms > 0`, `GuestRustDriver::try_from(req.driver)`, `LinkMode::try_from(req.link_mode)`, and no NUL bytes in `normalized_args`/`normalized_env`.
     - Resolves sysroot: `toolchain_dir_override` iff `cfg.allow_toolchain_dir_override && !req.toolchain_dir_override.is_empty()`, else `<toolchain_mount_base>/tc{slot}` (`slot < 4`).
     - Resolves compiler bin strictly as `sysroot/bin/rustc` (`Rustc`) or `sysroot/bin/clippy-driver` (`ClippyDriver`).
     - Materializes sandbox via `sandbox_mgr.materialize(&req.job_id, &req.input_manifest)` in `spawn_blocking`.
     - Builds `SysrootLldConfig` when `link_mode == LinkMode::ClientVirtualSysroot`: calls `probe_lld_bins_for_toolchain(&sysroot, &req.host_triple)`, selects `darwin_lld_bin` when `is_darwin_target(&req.target_triple)` else `gnu_lld_bin` — if the selected `lld_bin` is `None`, leave `ctx.sysroot_lld = None` (matching `src/worker/runner.rs:6791–6806` so `LocalProcessExecutor` returns `ExecutionOutcome::LinkFallback` rather than `ExecutionError`) — otherwise sets `driver_bin` (from `cfg.driver_bin` or `/usr/local/bin/shardc-lld-driver` if file exists else `current_exe`; note under `WorkerSandboxMode::LinuxNs` `bwrap.rs` mounts it at `/__shardc__/bin/shardc-lld-driver`, while under `WorkerSandboxMode::None` tests requiring `ClientVirtualSysroot` should pass a `driver_bin` named `shardc-lld-driver`), and lazily resolves `dsymutil_bin` only for Darwin targets.
     - Builds `ExecutionContext` with `worker_glibc` (cached `detect_glibc_version()`), `cpu_slots: req.cpu_slots.max(1)`, `rustdoc_test: None`, `bitcode_shard: None`, `shard_execution: None`, `pipelined_tx: None`, `slot_control_tx: None`.
     - Runs `LocalProcessExecutor::with_sandbox_mode(cfg.sandbox_mode.clone()).execute(ctx, cancel_rx, uploader)` where **`VsockOutputUploader` explicitly overrides `upload_blob_entries`** to stream each `OutputUploadEntry` (`OutputUploadPayload::Bytes` or `OutputUploadPayload::File` read in `DEFAULT_GUEST_BLOB_CHUNK_BYTES` chunks — NEVER loading large files whole into guest RAM!) as `RustcOutputHeader` + `RustcOutputChunk*` (obeying the 0-byte rule!).
     - On `ExecutionOutcome::Completed { result, inline_outputs }`: for each `InlineBlob`, decodes raw bytes via `crate::cas::decode_inline_blob(&blob, crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES)`, derives `is_executable = result.outputs.iter().find(|o| o.digest == blob.digest).is_some_and(|o| o.is_executable)`, and streams as `RustcOutputHeader` + `RustcOutputChunk*`; then streams non-empty `result.stdout` and `result.stderr` via `RustcStdioChunk` (512 KiB chunks); then sends `RustcJobDone { outcome_kind: Completed, exit_code, outputs: result.outputs, duration_ms, .. }`.
     - On `LinkFallback` -> `RustcJobDone { outcome_kind: LinkFallback, error_or_fallback_reason, missing_native_libs, duration_ms, .. }`.
     - On `ExecutionError` -> `RustcJobDone { outcome_kind: ExecutionError, error_or_fallback_reason, duration_ms, .. }`.
  6. **`RunClangJob` + `RunClangInputChunk*`:** ALL pre-exec errors, exec errors, timeouts, and cancellations MUST reply with `ClangJobDone { ok: false, error, .. }`, NEVER `StreamError`! Tracks per-`stream_id` input accumulation in `pending_clang_inputs: HashMap<u64, PendingClangInput>` with `Active(...)` and `DrainingRejected` variants (mirroring `pending_stage_blobs` so header rejection with `preprocessed_total_bytes > 0` sends `ClangJobDone { ok: false, error, .. }` and drains remaining input chunks until `is_last == true`). Validates `req.timeout_ms > 0`, `ExecuteCRequest` via `crate::coordinator::validate::validate_execute_c_request`, `0 < preprocessed_total_bytes <= MAX_REMOTE_C_PREPROCESSED_BYTES`, and `preprocessed_total_bytes == req.preprocessed_size_bytes`; accumulates chunks obeying the exact chunking rule; verifies `blake3::hash(&preprocessed_bytes).to_hex() == req.preprocessed_digest`; computes `effective_max_object_bytes = if req.max_object_bytes == 0 { MAX_REMOTE_C_OBJECT_BYTES } else { req.max_object_bytes.min(MAX_REMOTE_C_OBJECT_BYTES) }`; spawns execution tracked in `in_flight_cancels` running `run_bwrap_clang_compile_with_cgroup` (`LinuxNs`) or `run_direct_clang_compile` (`None`), streams `object_bytes` in 512 KiB `ClangObjectChunk`s (0 chunks if `None`), and sends `ClangJobDone` with `ok: true`, `object_total_bytes`, `object_blake3`, `stdout`, `stderr`, `exit_code`, `duration_ms`.
  7. **`CancelStream`:**
     - If `target_stream_id` is in `in_flight_cancels`, remove and fire the oneshot.
     - Else if `target_stream_id` is in `pending_clang_inputs`: if `Active`, replace with `DrainingRejected` and immediately send `ClangJobDone { ok: false, error: "cancelled".into(), .. }` (draining any remaining input chunks until `is_last == true`).
     - Else if `target_stream_id` is in `pending_stage_blobs`: drop the active `CasWriter`/buffer immediately (freeing the temp file!) and replace with `DrainingRejected` (draining any remaining chunks until `is_last == true`; no `StageBlobAck` needed).
     - On Data stream EOF/error, cancel all `in_flight_cancels` and drop all `pending_stage_blobs`/`pending_clang_inputs` immediately.

#### 4. `src/lib.rs`, `src/cli.rs`, `src/main.rs`
- `src/lib.rs`: add `pub mod guest;` (alphabetically after `pub mod elf_stub;`).
- `src/cli.rs`:
  - Add `GuestInit { args: Vec<String> }` and `InternalGuestWorker { args: Vec<String> }` to `Invocation`.
  - Dispatch `argv0_name == Some(crate::guest::GUEST_INIT_BIN_NAME)` -> `Invocation::GuestInit`.
  - **Before** `if wrapper_mode_env` (L554): dispatch `raw_args.get(1) == Some(INTERNAL_GUEST_INIT_SUBCOMMAND)` -> `Invocation::GuestInit` and `raw_args.get(1) == Some(INTERNAL_GUEST_WORKER_SUBCOMMAND)` -> `Invocation::InternalGuestWorker`.
  - Update all exhaustive `Invocation` matches in `src/cli.rs` tests.
- `src/main.rs`:
  - Handle `Invocation::GuestInit { args }` and `Invocation::InternalGuestWorker { args }` synchronously **before** `init_tracing` / `Config::load` / main Tokio runtime (L37–53), AND add `unreachable!("handled synchronously before Tokio runtime")` arms in the exhaustive `match invocation` (L98–124).

### Steps
1. Create `src/guest/mod.rs`, `src/guest/init.rs`, and `src/guest/worker.rs` following all contracts above.
2. Add `pub mod guest;` to `src/lib.rs`.
3. Wire multicall `Invocation::GuestInit` and `Invocation::InternalGuestWorker` in `src/cli.rs` and `src/main.rs`.
4. Add unit tests in `src/guest/init.rs`, `src/guest/worker.rs`, and `src/cli.rs`.

### Tests
- `src/cli.rs`: `cli_parses_guest_init_and_internal_guest_worker_invocations` (`argv[0] = "/usr/local/bin/shardc-guest-init"`, `shardc __internal-guest-init ...`, `shardc __internal-guest-worker ...`, including when `wrapper_mode_env = true`).
- `src/guest/init.rs`: `guest_init_control_server_handles_reset_mount_unmount_drop_caches_probe_and_reconnect` (using mock `GuestInitOps` over local UDS, verifying `ResetCheck` entropy bounds rejection `< 32` / `> 256`, `wall_clock_unix_ns == 0` rejection, invalid slot `>= 4` / `expected_size_bytes == 0` / bad hash rejection, `MountToolchain`/`UnmountToolchain`/`DropCaches`/`ProbeCapabilities` dispatch, and clean reconnect after client disconnect).
- `src/guest/worker.rs`: `guest_worker_query_and_stage_blobs_handles_regular_exec_zero_byte_and_tree_bundles` (verifies Regular non-exec vs exec separation, 0-byte blob zero-chunk framing, TreeBundle staging, digest mismatch rejection, and `find_missing` / `contains_and_touch` hits).

### Done When
On `big-server-vm` in `~/phase-b-build/b3a-p2`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib cli::tests` passes.
- `cargo test --lib guest::` passes.

### Commit
`feat(phase-b3a): add guest PID 1 control agent, unprivileged guest worker, and multicall dispatch`

---

## Phase 3 (PARALLEL with Phase 2): Host Untrusted-Guest Verifier & Multiplexed Host Client

### Goal
Implement the host-side untrusted-guest boundary verifier (`src/worker/guest_verify.rs`) and the multiplexed host Control/Data client (`src/worker/guest_client.rs`) enforcing all Phase A caps, bounded host RAM spill, host-side BLAKE3/ELF/Mach-O/path-leak verification, per-RPC timeouts, clean fault classification, and hard-teardown tainting on any protocol or integrity violation.

### Edit
- `src/worker/guest_verify.rs` (new file)
- `src/worker/guest_client.rs` (new file)
- `src/worker/mod.rs`

### Contracts

#### 1. `src/worker/guest_verify.rs` (Host Untrusted-Guest Boundary)
```rust
/// Fatal violation across the untrusted-guest boundary; callers MUST hard-teardown the microVM.
#[derive(Debug, thiserror::Error)]
pub enum GuestProtocolViolation {
    #[error("guest transport/framing error: {0}")]
    Framing(#[from] crate::guest_proto::FrameError),
    #[error("guest RPC timed out after {0:?}")]
    Timeout(Duration),
    #[error("guest protocol violation: {0}")]
    Policy(String),
    #[error("guest output digest/size mismatch for {digest}: {detail}")]
    IntegrityMismatch { digest: String, detail: String },
}

/// Host-side expectation context for verifying an untrusted guest's `RunRustcJob` outputs.
#[derive(Debug, Clone)]
pub struct HostRustcVerifySpec {
    pub link_mode: crate::proto::LinkMode,
    pub target_triple: String,
    pub guest_glibc: Option<crate::proto::GlibcVersion>,
    pub client_sysroot_glibc: Option<crate::proto::GlibcVersion>,
    pub expects_darwin_dsym: bool,
    pub enforce_os_dt_needed: bool,
}

/// Host-side streaming receiver for raw guest output blobs and chunked stdio:
/// - Bounds `stdout` and `stderr` independently at `MAX_RUSTC_STDIO_BYTES` (16 MiB each).
/// - Bounds blob count at `MAX_EMIT_DIR_FILES` (4096) and cumulative bytes at
///   `MAX_EMIT_DIR_TOTAL_BYTES` (4 GiB).
/// - Bounds in-memory host RAM per job at `MAX_INLINE_OUTPUT_TOTAL_BYTES` (1 MiB):
///   spills to a lazily created `TempDir` under `staging_dir` (default `std::env::temp_dir()`)
///   whenever `declared_size > MAX_INLINE_OUTPUT_FILE_BYTES` (256 KiB) or
///   `in_memory_bytes + declared_size > MAX_INLINE_OUTPUT_TOTAL_BYTES` (1 MiB).
/// - Independently recomputes BLAKE3 digest and verifies `actual_size == declared_size` and
///   `actual_digest == declared_digest` (obeying the 0-byte zero-chunk rule!).
pub struct HostOutputBlobReceiver { ... }

impl HostOutputBlobReceiver {
    pub fn new(staging_dir: Option<PathBuf>) -> Self { ... }
    pub fn push_stdio_chunk(&mut self, is_stderr: bool, data: &[u8]) -> Result<(), GuestProtocolViolation> { ... }
    pub fn begin_blob(&mut self, digest: String, is_executable: bool, declared_size: u64) -> Result<(), GuestProtocolViolation> { ... }
    pub fn push_chunk(&mut self, data: &[u8], is_last: bool) -> Result<(), GuestProtocolViolation> { ... }
    pub fn finish_and_verify_rustc(
        self,
        done: crate::guest_proto::RustcJobDone,
        spec: &HostRustcVerifySpec,
    ) -> Result<VerifiedRustcOutputs, GuestProtocolViolation> { ... }
}

pub struct VerifiedRustcOutputs {
    pub outcome: crate::worker::executor::ExecutionOutcome,
    /// Large blobs to upload via host `OutputUploader` (with host-verified digests/files).
    pub blobs_to_upload: Vec<crate::worker::executor::OutputUploadEntry>,
    /// Keeps any spilled host staging temp files alive until upload completes.
    pub _staging_guard: Option<tempfile::TempDir>,
}

/// Host-side verifier for an untrusted guest's `RunClangJob` response:
/// - `Ok(Ok(outcome))`: verified `ClangCompileOutcome` (compile succeeded or returned non-zero compiler exit).
/// - `Ok(Err(reason))`: non-tainting semantic guest execution error (`!done.ok`, capped at `MAX_GUEST_ERROR_REASON_BYTES`).
/// - `Err(GuestProtocolViolation)`: hard VM teardown violation (oversized stdio/object, BLAKE3/size mismatch,
///   unexpected object on non-zero exit, missing/invalid ELF/Mach-O object header on exit 0).
pub fn verify_guest_clang_outcome(
    req: &crate::proto::ExecuteCRequest,
    done: crate::guest_proto::ClangJobDone,
    object_bytes: Option<Vec<u8>>,
) -> Result<Result<crate::worker::bwrap::ClangCompileOutcome, String>, GuestProtocolViolation> { ... }
```

**Exact Host-Side Verification Invariants in `guest_verify.rs`:**
1. **`push_stdio_chunk` / `begin_blob` / `push_chunk` (ALL untrusted `u64`/`usize` sums MUST use `checked_add`, returning `Policy` on overflow!):**
   - `push_stdio_chunk`: reject `data.is_empty()` or `data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES` (`Policy`); enforce `checked_add` against `MAX_RUSTC_STDIO_BYTES` (16 MiB independently for stdout and stderr).
   - `begin_blob`: reject if an active unclosed blob already exists, if `received_blobs.len() >= MAX_EMIT_DIR_FILES`, if `CasStore::validate_digest(&digest).is_err()`, if `received_blobs.contains_key(&digest)` (duplicate digest), or if `cumulative_bytes.checked_add(declared_size)` overflows or exceeds `MAX_EMIT_DIR_TOTAL_BYTES`.
   - Spill decision uses `in_memory_bytes.checked_add(declared_size)` (spilling to a lazy `TempDir` whenever `declared_size > MAX_INLINE_OUTPUT_FILE_BYTES as u64` or overflow/`> MAX_INLINE_OUTPUT_TOTAL_BYTES as u64`).
   - If `declared_size == 0`: immediately verify `digest == crate::proto::EMPTY_BLAKE3_HEX` and finalize in `received_blobs` without setting `active_blob` (matching the 0-byte zero-chunk rule!).
   - In `push_chunk`: reject if no `active_blob`, if `data.is_empty()` or `data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES`, if `written.checked_add(data.len() as u64)` overflows or exceeds `declared_size`, or if `is_last && next_written != declared_size`; when `is_last`, verify `hasher.finalize().to_hex() == digest` (mismatch -> `IntegrityMismatch`), flush & **drop** any spilled `std::fs::File` handle immediately (storing only `PathBuf` + `size_bytes` so 4096 spilled outputs never exhaust `RLIMIT_NOFILE`!), and record in `received_blobs`.
2. **`finish_and_verify_rustc`:**
   - Validate `done.error_or_fallback_reason.len() <= MAX_GUEST_ERROR_REASON_BYTES`.
   - Decode `RustcOutcomeKind::try_from(done.outcome_kind)` (unknown enum -> `Policy`).
   - On `RustcOutcomeKind::ExecutionError`: do NOT fail on `active_blob.is_some()` (allows clean mid-upload cancellation); return `Ok(VerifiedRustcOutputs { outcome: ExecutionOutcome::ExecutionError(done.error_or_fallback_reason), .. })`.
   - On `RustcOutcomeKind::LinkFallback`: require `active_blob.is_none() && received_blobs.is_empty() && done.outputs.is_empty()` (else `Policy`), validate `done.missing_native_libs.len() <= crate::worker::executor::MAX_MISSING_NATIVE_LIBS` and every entry using `crate::worker::executor::is_valid_missing_native_lib_component` after stripping an optional single leading `"framework:"` or `":"` prefix (matching `executor.rs:584–632`); return `ExecutionOutcome::LinkFallback`.
   - On `RustcOutcomeKind::Completed`:
     - Require `active_blob.is_none()`.
     - If `done.exit_code != 0`: require `done.outputs.is_empty()` and `received_blobs.is_empty()` (else `Policy`); return `Completed` with accumulated `stdout`/`stderr`, empty `outputs`, `embeds_canonical_* = false`, `linked_glibc = None`.
     - If `done.exit_code == 0`:
       - Enforce `done.outputs.len() <= MAX_EMIT_DIR_FILES` (4096), cumulative `size_bytes` via `checked_add <= MAX_EMIT_DIR_TOTAL_BYTES`, and strict `rel_path` validation matching `src/tree_bundle.rs:76–98,167–185`: `1..=4096` bytes, no `\0` or `\`, `rel_path.split('/').all(|s| !s.is_empty() && s != "." && s != "..")`, only `Component::Normal`, unique `rel_path`, ALL unique non-empty ancestor directory prefixes (`a`, `a/b`, ...) `<= MAX_EMIT_DIR_DIRS` (1024), AND reject any `rel_path` that equals an ancestor directory prefix of another output (file-vs-dir collision).
       - Track `referenced_digests`: for EVERY `OutputFile`, look up `received_blobs.get(&o.digest)` (missing or `blob.size_bytes != o.size_bytes` -> `IntegrityMismatch`). After checking all `outputs`, reject if `referenced_digests.len() != received_blobs.len()` (unreferenced extra blob -> `Policy`).
       - Parity with `executor.rs:4373–4378`: if `spec.link_mode == LinkMode::WorkerNativeLibc && spec.guest_glibc.is_none()`, return `Ok(VerifiedRustcOutputs { outcome: ExecutionOutcome::LinkFallback { reason: "guest glibc version unknown for native linking".to_string(), missing_native_libs: Vec::new() }, blobs_to_upload: Vec::new(), _staging_guard: None })`.
       - Host-side binary & path-leak inspection per output:
         - `is_darwin_sysroot = spec.link_mode == LinkMode::ClientVirtualSysroot && is_darwin_target(&spec.target_triple)`.
         - ELF (`WorkerNativeLibc` or non-Darwin `ClientVirtualSysroot`): inspect via `crate::worker::executor::inspect_opened_elf` (for spilled files) or `crate::elf::{is_elf_bytes, check_native_elf_dt_needed, parse_dt_needed}` (for in-memory blobs) -> disallowed `DT_NEEDED` or corrupt ELF returns `ExecutionOutcome::LinkFallback`.
         - Darwin `ClientVirtualSysroot`: matching `executor.rs:4465-4469`, check every candidate file where `!rel_path.ends_with(".d") && !rel_path.ends_with(".rmeta") && !rel_path.ends_with(".rlib") && !rel_path.contains(".dSYM/")` with `validate_macho_arm64_executable_header`; track `saw_valid_macho_exe` and `saw_dsym_dwarf` (`rel_path.contains(".dSYM/Contents/Resources/DWARF/")`); missing valid Mach-O exe or missing expected `.dSYM` returns `ExecutionOutcome::LinkFallback`.
         - Canonical path-leak scan: run `PathLeakNeedles::canonical_bwrap()` on every output EXCEPT `.d`, `.rmeta`, and (ONLY when `is_darwin_sysroot`!) `.dSYM/` paths -> sets authoritative `embeds_canonical_src_path` and `embeds_canonical_out_path`.
       - Set authoritative `linked_glibc`: `WorkerNativeLibc => spec.guest_glibc`, `ClientVirtualSysroot => spec.client_sysroot_glibc`, `None => None`.
       - Pack host-verified blobs: blobs `<= MAX_INLINE_OUTPUT_FILE_BYTES` fitting within `MAX_INLINE_OUTPUT_TOTAL_BYTES` are encoded on the host via `crate::cas::encode_inline_blob`; remaining unique blobs go into `blobs_to_upload: Vec<OutputUploadEntry>`.
3. **`verify_guest_clang_outcome`:**
   - Enforce `done.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES` (64 KiB), `done.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES` (64 KiB), `done.error.len() <= MAX_GUEST_ERROR_REASON_BYTES`.
   - If `!done.ok`: reject `done.has_object || object_bytes.is_some()` (`Policy`); return `Ok(Err(done.error))` (non-tainting semantic execution error).
   - If `done.exit_code != 0`: reject `done.has_object || object_bytes.is_some()` (`Policy`); return `Ok(Ok(ClangCompileOutcome { exit_code: done.exit_code, stdout: done.stdout, stderr: done.stderr, object_bytes: None, embeds_canonical_path: false, duration_ms: done.duration_ms }))`.
   - If `done.exit_code == 0`: require `done.has_object` and `Some(bytes) = object_bytes`, enforce `1 <= bytes.len() as u64 <= MAX_REMOTE_C_OBJECT_BYTES`, verify `bytes.len() as u64 == done.object_total_bytes` and `blake3::hash(&bytes).to_hex() == done.object_blake3` (`IntegrityMismatch`), verify `is_valid_object_for_target(&bytes, &req.target_triple)` (`Policy`), and compute authoritative `embeds_canonical_path` on the host via `scan_bytes_for_canonical_path_leaks(&bytes, &PathLeakNeedles { src_needles: vec![CANONICAL_PREFIX.as_bytes().to_vec()], out_needles: Vec::new() })`.

#### 2. `src/worker/guest_client.rs` (Host Control & Multiplexed Data Clients)
```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StageStats {
    pub queried: usize,
    pub staged: usize,
    pub reused: usize,
    pub staged_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StageInputsError {
    #[error("host CAS error while staging inputs: {0}")]
    HostCas(#[from] anyhow::Error),
    #[error(transparent)]
    Guest(#[from] GuestProtocolViolation),
}

pub struct GuestControlClient { ... }

impl GuestControlClient {
    pub async fn connect_uds_with_handshake(uds_path: &Path, port: u32, timeout: Duration) -> Result<Self, GuestProtocolViolation> { ... }
    pub fn from_stream(stream: crate::guest_proto::GuestStream) -> Self { ... }
    pub async fn reset_check(&mut self, req: ResetCheckRequest, timeout: Duration) -> Result<ResetCheckAck, GuestProtocolViolation> { ... }
    pub async fn mount_toolchain(&mut self, req: MountToolchainRequest, timeout: Duration) -> Result<MountToolchainAck, GuestProtocolViolation> { ... }
    pub async fn unmount_toolchain(&mut self, req: UnmountToolchainRequest, timeout: Duration) -> Result<UnmountToolchainAck, GuestProtocolViolation> { ... }
    pub async fn drop_caches(&mut self, timeout: Duration) -> Result<DropCachesAck, GuestProtocolViolation> { ... }
    pub async fn probe_capabilities(&mut self, timeout: Duration) -> Result<GuestCapabilities, GuestProtocolViolation> { ... }
}
```
- **`GuestControlClient` invariants:**
  - Sequential request/response with `req_id` starting at `1`, `req_id` matching, and per-RPC timeout.
  - Enforces `resp.error.len() <= MAX_GUEST_ERROR_REASON_BYTES` (if exceeded -> `Policy`). If `!resp.ok` -> `Err(GuestProtocolViolation::Policy(resp.error))`.
  - Validates response payloads: `MountToolchainAck` requires `ack.slot == req.slot && !ack.mount_path.is_empty() && ack.mount_path.len() <= 4096`; `UnmountToolchainAck` requires `ack.slot == req.slot`; `GuestCapabilities` requires `!caps.host_triple.is_empty() && caps.host_triple.len() <= 256` and if `Some(ref c) = caps.clang` validates the exact fields of `crate::proto::ClangToolchainInfo` (`proto/shardc.proto:236–241`): `c.clang_version.len() <= 128 && c.version_banner.len() <= 1024 && c.supported_targets.len() <= 128 && c.supported_targets.iter().all(|t| t.len() <= 256) && c.supported_languages.len() <= 32 && c.supported_languages.iter().all(|l| l.len() <= 64)`.
- **`GuestDataClient` (`Clone`able via `Arc<GuestDataClientInner>`):**
  - `connect_uds_with_handshake(uds_path: &Path, port: u32, timeout: Duration, staging_dir: Option<PathBuf>) -> Result<Self, GuestProtocolViolation>` and `from_stream(stream: GuestStream, staging_dir: Option<PathBuf>) -> Self`.
  - Allocates `stream_id` starting at `1`; every RPC fails fast with `Err(GuestProtocolViolation::Policy("guest data client is tainted".into()))` if `self.is_tainted()` is already `true`, and registers/unregisters `stream_id` via an RAII `StreamGuard` so timeouts/drops never leak pending entries. `Drop` on `GuestDataClientInner` aborts the background reader & writer tasks.
  - Background reader task demultiplexes `DataResponse` by `stream_id` into bounded per-stream channels (`mpsc::channel(64)`): rejects `stream_id == 0` (`Policy` -> taint), silently ignores late frames for already-removed `stream_id`s (normal cancel race!), marks `tainted = true` on any `FrameError` and closes all pending streams.
  - Background writer task serializes outbound `DataRequest` frames (bounded `mpsc::channel(128)`). **Full-duplex cancel deadlock prevention:** enqueueing `CancelStream` MUST NEVER block `stream_rx` draining — use `writer_tx.try_send(cancel_req)` with a `tokio::spawn` fallback (or a `select!` that keeps draining `stream_rx` while awaiting `writer_tx.send`) so a full writer channel + full guest outbound channel cannot deadlock!
  - `pub fn is_tainted(&self) -> bool` (set `true` on any `GuestProtocolViolation` or unexpected `DataResponse::StreamError`, NEVER on host `OutputUploader` error, `StageInputsError::HostCas`, or normal `CancelStream` completed within `GUEST_CANCEL_GRACE`).
  - `pub async fn query_present_blobs(&self, blobs: Vec<BlobKeySpec>, timeout: Duration) -> Result<Vec<bool>, GuestProtocolViolation>`: asserts `resp.present.len() == blobs.len()` (else taint + `Policy`). `StreamError` -> cap `message.len()`, taint + `Policy`.
  - `pub async fn stage_blob_from_reader<R: AsyncRead + Unpin>(&self, blob: BlobKeySpec, total_size_bytes: u64, reader: &mut R, timeout: Duration) -> Result<(), StageInputsError>` (plus `pub async fn stage_blob_bytes(&self, blob: BlobKeySpec, bytes: &[u8], timeout: Duration) -> Result<(), GuestProtocolViolation>` wrapper):
    - Obeys the exact 0-byte zero-chunk rule. Note: compute `is_last` **after** adding the actual `n` bytes returned by `reader.read(...)` (`sent_bytes == total_size_bytes`), NOT from `remaining <= DEFAULT_GUEST_BLOB_CHUNK_BYTES`, because `tokio::fs::File::read` can return short reads on the final chunk!
    - If `reader` hits a local I/O error or premature EOF **after** `StageBlobHeader` has been sent, sends `CancelStream` (non-blocking) for that `stream_id` (so the guest drops its open `CasWriter` temp file cleanly) and returns `Err(StageInputsError::HostCas(...))` **without** tainting the VM!
    - On `StageBlobAck { ok: false, error }` or `StreamError`: caps message length, marks `tainted = true`, returns `Err(StageInputsError::Guest(GuestProtocolViolation::Policy(...)))`.
  - `pub async fn stage_missing_inputs(&self, manifest: &[crate::proto::InputFile], host_cas: &Arc<crate::cas::CasStore>, timeout: Duration) -> Result<StageStats, StageInputsError>`:
    - Deduplicates unique `BlobKeySpec` entries from `manifest` (`InputKind::Regular` -> `(digest, is_executable, false)`; `InputKind::TreeBundle` -> `(digest, false, true)`; ignores `Symlink`).
    - Queries in chunks of `MAX_QUERY_BLOBS_PER_REQUEST` (8192).
    - For each missing blob: pins on host via `host_cas.pin_with_size(&CasBlobKey::new(&digest, is_exec_for_host_cas), Duration::from_secs(60))` (note: TreeBundles are raw `MRTB0001` bytes stored under `CasBlobKey::new(&digest, false)`!), opens `tokio::fs::File::open(host_cas.blob_path(&key)?)` (host errors return `StageInputsError::HostCas` without tainting!), and streams via `stage_blob_from_reader`.
  - **Cancel helper (`recv_cancel`):** Both `run_rustc_job` and `run_clang_job` MUST wrap `cancel_rx` with an async helper matching `src/worker/executor.rs:780–784` (`Ok(())` triggers cancellation; `Err(_)` pends forever via `std::future::pending::<()>().await`) so dropping the caller's `oneshot::Sender` never falsely cancels a job!
  - `pub async fn run_rustc_job(&self, req: RunRustcJobRequest, verify_spec: &HostRustcVerifySpec, host_uploader: &dyn crate::worker::executor::OutputUploader, cancel_rx: oneshot::Receiver<()>, timeout: Duration) -> Result<crate::worker::executor::ExecutionOutcome, GuestProtocolViolation>`:
    - Sends `RunRustcJob`, loops receiving `RustcOutputHeader`/`RustcOutputChunk`/`RustcStdioChunk`/`RustcJobDone` into `HostOutputBlobReceiver::new(self.staging_dir.clone())` (any `StreamError` or unexpected payload taints + returns `Policy`).
    - On `recv_cancel` (`Ok(())`): sets `cancel_sent = true`, dispatches `CancelStream` non-blockingly (`try_send` + `tokio::spawn` fallback), and continues reading + validating incoming frames against framing/cap rules (so protocol violations still taint!) until `RustcJobDone` arrives within `GUEST_CANCEL_GRACE` (5s). Once `RustcJobDone` arrives while `cancel_sent == true` (even if it raced with `Completed`), validates `done.error_or_fallback_reason.len() <= MAX_GUEST_ERROR_REASON_BYTES`, drops buffered outputs without invoking `host_uploader`, and returns `Ok(ExecutionOutcome::ExecutionError("job cancelled".into()))` **without** tainting. If `GUEST_CANCEL_GRACE` expires before `RustcJobDone`, marks `tainted = true` and returns `Err(GuestProtocolViolation::Timeout(GUEST_CANCEL_GRACE))`.
    - When not cancelled: runs `finish_and_verify_rustc` via `tokio::task::spawn_blocking` (since it inspects spilled files on disk); any `Err(v)` marks `tainted = true` and returns `Err(v)`.
    - Uploads `blobs_to_upload` via `host_uploader.upload_blob_entries`: if `host_uploader` returns `Err(e)`, returns `Ok(ExecutionOutcome::ExecutionError(format!("host output upload failed: {e}")))` **without** tainting the VM!
  - `pub async fn run_clang_job(&self, mut req: RunClangJobRequest, preprocessed_bytes: &[u8], cancel_rx: oneshot::Receiver<()>, timeout: Duration) -> Result<Result<crate::worker::bwrap::ClangCompileOutcome, String>, GuestProtocolViolation>`:
    - Sets `req.preprocessed_total_bytes = preprocessed_bytes.len() as u64`, clears `inline_preprocessed = None` on `req.request` before sending, and computes `effective_max_object_bytes = if req.max_object_bytes == 0 { MAX_REMOTE_C_OBJECT_BYTES } else { req.max_object_bytes.min(MAX_REMOTE_C_OBJECT_BYTES) }`.
    - Streams `RunClangJob` + `RunClangInputChunk*` (512 KiB chunks).
    - Collects `ClangObjectChunk*` enforcing: reject `chunk.data.is_empty()`, reject `chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES`, reject any chunk after `saw_last_chunk == true`, reject cumulative bytes overflow or `> effective_max_object_bytes` (using `checked_add`), and when `ClangJobDone` arrives, if any chunks were received require `saw_last_chunk == true` (else taint + `Policy`). Any `StreamError` taints + returns `Policy`.
    - Handles `recv_cancel` with non-blocking `CancelStream` + `GUEST_CANCEL_GRACE` identically to `run_rustc_job`: keeps validating frames during the grace window, and once `ClangJobDone` arrives returns `Ok(Err("clang job cancelled".into()))` without tainting (or taints + `Timeout(GUEST_CANCEL_GRACE)` on grace expiry).
    - When not cancelled: verifies via `verify_guest_clang_outcome` (tainting ONLY on `Err(GuestProtocolViolation)`).
- **`src/worker/mod.rs`:** export `pub mod guest_verify;` and `pub mod guest_client;`.

### Steps
1. Create `src/worker/guest_verify.rs` implementing all contracts above.
2. Create `src/worker/guest_client.rs` implementing `GuestControlClient`, `GuestDataClient`, `StageStats`, and `StageInputsError`.
3. Export `pub mod guest_verify;` and `pub mod guest_client;` in `src/worker/mod.rs`.
4. Add unit tests in `src/worker/guest_verify.rs` and `src/worker/guest_client.rs`.

### Tests
- `src/worker/guest_verify.rs`:
  - `rustc_verifier_rejects_digest_mismatch_oversized_stdio_path_traversal_unreferenced_blob_and_forged_leak_flag`: verifies tampered BLAKE3 -> `IntegrityMismatch`, `> 16 MiB` chunked stdout -> `Policy`, `../escape` `rel_path` -> `Policy`, `> 4096` outputs -> `Policy`, duplicate or unreferenced blob -> `Policy`, invalid `missing_native_libs` -> `Policy`, host RAM spill above 1 MiB, and output containing `/__shardc__/src` sets `embeds_canonical_src_path = true` (and fake `.dSYM/` on Linux does NOT bypass leak scan!).
  - `rustc_verifier_enforces_elf_dt_needed_and_darwin_macho_header_on_host`: verifies disallowed ELF `DT_NEEDED` and forged non-Mach-O Darwin executable (even with `is_executable = false`) trigger `ExecutionOutcome::LinkFallback` on the host.
  - `clang_verifier_rejects_oversized_stdio_forged_object_header_and_detects_canonical_leak`: verifies `> 64 KiB` stderr -> `Policy`, invalid ELF/Mach-O header on `exit_code == 0` -> `Policy`, object on `exit_code != 0` -> `Policy`, `!done.ok` -> `Ok(Err(...))` (non-tainting), BLAKE3 mismatch -> `IntegrityMismatch`, and valid ELF64 `ET_REL` containing `/__shardc__/` sets `embeds_canonical_path = true`.
- `src/worker/guest_client.rs`:
  - `control_client_enforces_req_id_and_timeout_and_data_client_taints_on_framing_error`: verifies mismatched `req_id` and unresponsive server timeout return `GuestProtocolViolation`, corrupt frame from mock server marks `data_client.is_tainted() == true`, and host `OutputUploader` failure does NOT taint `data_client`.

### Done When
On `big-server-vm` in `~/phase-b-build/b3a-p3`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --lib worker::guest_verify::tests` passes.
- `cargo test --lib worker::guest_client::tests` passes.

### Commit
`feat(phase-b3a): add host untrusted-guest output verifier and multiplexed vsock client`

---

## Phase 4 (depends on Phases 2 & 3 merged): End-to-End Integration & Adversarial Malicious-Guest Test Suite

### Goal
Verify the complete Milestone B3a two-port host↔PID-1↔guest-worker stack end-to-end over the simulated Firecracker UDS mux on `big-server-vm` (including real `rustc` compile+link inside `bwrap --seccomp`, real `clang` compile, scratch blob caching, concurrency + cancellation, and adversarial malicious-guest teardown checks).

### Edit
- `tests/phase_b3a_guest_agent_e2e.rs` (new file)

### Steps
1. Create `tests/phase_b3a_guest_agent_e2e.rs` using `SimulatedFirecrackerVsockMux` + `run_guest_init_server` (with mock `GuestInitOps` spawning the real `env!("CARGO_BIN_EXE_shardc") __internal-guest-worker` subprocess with `--allow-toolchain-dir-override`!) + `GuestControlClient` + `GuestDataClient`.
2. Implement all 6 E2E tests below.
3. Run `clippy --all-targets -- -D warnings`, `phase_b3a_guest_agent_e2e`, and regression suites (`phase_b1`, `phase_b2`, `m9b1`) on `big-server-vm`.

### Tests
1. `b3a_e2e_control_reset_check_spawns_worker_and_handles_mount_unmount_drop_caches_probe_and_reconnect`:
   - Starts `SimulatedFirecrackerVsockMux` + PID 1 control server; connects `GuestControlClient` over Firecracker `CONNECT 5200\n` handshake; invokes `ResetCheck` (verifying real `__internal-guest-worker` child spawns and binds Data port before `ResetCheckAck`), `ProbeCapabilities`, `MountToolchain(0..=3)`, `UnmountToolchain(0)`, `DropCaches`; disconnects and reconnects a fresh `GuestControlClient` (simulating snapshot restore transport reset) and verifies control RPCs succeed again.
2. `b3a_e2e_query_and_stage_blobs_dedups_regular_exec_zero_byte_and_tree_bundles`:
   - Stages Regular (non-exec, exec, and 0-byte empty file) and `MRTB0001` TreeBundle blobs from host `Arc<CasStore>` via `stage_missing_inputs`; verifies first call stages all blobs (`staged == N`), second call stages `0` (`reused == N`), and `QueryPresentBlobs` distinguishes executable vs non-executable keys cleanly.
3. `b3a_e2e_rustc_compile_and_link_inside_guest_bwrap_seccomp_with_host_verification`:
   - Runs a real Rust library + native binary compilation (`rustc`, inside `bwrap --seccomp` on Linux `big-server-vm`) over the two-port Firecracker UDS mux, verifies outputs are streamed and re-hashed on the host, uploaded to a host `OutputUploader`, `linked_glibc` is set authoritatively on the host, and the resulting binary executes cleanly; also verifies a crate embedding `file!()`/`/__shardc__/` has `embeds_canonical_src_path == true` computed authoritatively on the host.
4. `b3a_e2e_clang_compile_inside_guest_bwrap_seccomp_with_host_object_verification`:
   - Runs a real C file compile through `RunClangJob` over the Firecracker UDS mux (when `clang` 19+ is discovered on test host, or returns cleanly with explicit log if absent), verifying host-side ELF `ET_REL` validation and non-empty object output.
5. `b3a_e2e_multiplexed_concurrent_jobs_and_cancel_stream`:
   - Dispatches multiple concurrent `RunRustcJob`s over a single `GuestDataClient` connection, cancels a long-running job via `cancel_rx` (`CancelStream`), and verifies sibling jobs complete cleanly on the same multiplexed connection without tainting `data_client`.
6. `b3a_e2e_adversarial_malicious_guest_triggers_host_protocol_violation_and_taint`:
   - Connects `GuestDataClient` to an adversarial mock Data server across 5 attack cases: (a) forged BLAKE3 digest mismatch on output blob, (b) streamed `> 16 MiB` `RustcStdioChunk` stdout cap breach, (c) oversized `> MAX_VSOCK_FRAME_BYTES` frame header, (d) `../escape` output `rel_path`, and (e) forged `ClangJobDone` with invalid object header on `exit_code == 0` -> asserts every single case returns `Err(GuestProtocolViolation)` and sets `data_client.is_tainted() == true`!

### Done When
On `big-server-vm` in `~/phase-b-build/b3a`:
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo test --test phase_b3a_guest_agent_e2e` passes (all 6 tests).
- `cargo test --lib guest_proto::tests`, `cargo test --lib guest::`, `cargo test --lib worker::guest_verify::tests`, `cargo test --lib worker::guest_client::tests` pass.
- `cargo test --test phase_b2_erofs_store_e2e`, `cargo test --test phase_b1_tenant_protocol_and_affinity_e2e`, and `cargo test --test m9b1_worker_sandbox_and_validation_e2e` pass.

### Commit
`test(phase-b3a): add E2E and adversarial malicious-guest tests for guest agent and protocol`
