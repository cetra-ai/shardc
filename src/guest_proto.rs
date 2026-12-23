use std::collections::HashMap;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

#[cfg(target_os = "linux")]
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{UnixListener, UnixStream};

pub const GUEST_CONTROL_VSOCK_PORT: u32 = 5200;
pub const GUEST_DATA_VSOCK_PORT: u32 = 5201;
pub const GUEST_TOOLCHAIN_SLOT_COUNT: u8 = 4;
pub const GUEST_TOOLCHAIN_MOUNT_BASE: &str = "/run/shardc-tc";
pub const GUEST_SCRATCH_MOUNT_DIR: &str = "/mnt/scratch";
pub const GUEST_CGROUP_ROOT: &str = "/sys/fs/cgroup/shardc";
pub const GUEST_WORKER_UID: u32 = 1000;
pub const GUEST_WORKER_GID: u32 = 1000;
pub use crate::config::DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES;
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
/// Maximum in-memory buffer for a single chunked bitcode `.bc`/`.o` payload before spilling to temp file.
pub const MAX_BITCODE_IN_MEMORY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
/// Maximum `cgu_id` string length in bytes.
pub const MAX_BITCODE_CGU_ID_BYTES: usize = 256;
/// Maximum total `RustcSlotBoostRequest` messages allowed per `RunRustcJob`.
pub const MAX_SLOT_BOOST_REQUESTS_PER_JOB: usize = 64;
/// Maximum cumulative raw bytes across all `RustcBitcodeCguEmit` payloads for one `RunRustcJob`.
pub const MAX_BITCODE_EMITS_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB

/// Returns `/run/shardc-tc/tc{slot}` for valid slots `0..4`.
pub fn guest_toolchain_mount_path(slot: u8) -> anyhow::Result<PathBuf> {
    if slot >= GUEST_TOOLCHAIN_SLOT_COUNT {
        anyhow::bail!(
            "invalid guest toolchain slot {slot} (expected 0..{GUEST_TOOLCHAIN_SLOT_COUNT})"
        );
    }
    Ok(PathBuf::from(GUEST_TOOLCHAIN_MOUNT_BASE).join(format!("tc{slot}")))
}

/// Returns `/dev/vd{c,d,e,f}` for slots `0..4` (`/dev/vda`=rootfs, `/dev/vdb`=scratch).
pub fn guest_toolchain_block_device(slot: u8) -> anyhow::Result<PathBuf> {
    let letter = match slot {
        0 => 'c',
        1 => 'd',
        2 => 'e',
        3 => 'f',
        _ => {
            anyhow::bail!(
                "invalid guest toolchain slot {slot} (expected 0..{GUEST_TOOLCHAIN_SLOT_COUNT})"
            );
        }
    };
    Ok(PathBuf::from(format!("/dev/vd{letter}")))
}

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
    #[prost(bool, tag = "11")]
    pub supports_real_ws_manifest: bool,
    #[prost(bool, tag = "12")]
    pub supports_self_contained_linking: bool,
    #[prost(bool, tag = "13")]
    pub supports_msvc_lld: bool,
    #[prost(bool, tag = "14")]
    pub supports_ws_extra_files: bool,
    #[prost(message, repeated, tag = "15")]
    pub dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend>,
    #[prost(bool, tag = "16")]
    pub supports_dtlto_leader: bool,
    #[prost(bool, tag = "17")]
    pub supports_dtlto_peer: bool,
    #[prost(bool, tag = "18")]
    pub supports_dtlto_split_debuginfo: bool,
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
    #[prost(
        oneof = "data_request::Payload",
        tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20"
    )]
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
        #[prost(message, tag = "15")]
        RustcSlotParkAck(super::RustcSlotParkAck),
        #[prost(message, tag = "16")]
        RustcSlotResumeGrant(super::RustcSlotResumeGrant),
        #[prost(message, tag = "17")]
        RustcDtltoRequestBlobs(crate::proto::ThinLtoRequestBlobs),
        #[prost(message, tag = "18")]
        RustcDtltoResultHeader(super::RustcDtltoResultHeader),
        #[prost(message, tag = "19")]
        RustcDtltoResultChunk(super::RustcDtltoResultChunk),
        #[prost(message, tag = "20")]
        RunDtltoBackendJob(super::RunDtltoBackendJobRequest),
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
    #[prost(bool, tag = "15")]
    pub enable_pipelining: bool,
    #[prost(bool, tag = "16")]
    pub enable_slot_control: bool,
    #[prost(message, optional, tag = "17")]
    pub bitcode_shard_spec: Option<crate::proto::BitcodeShardSpec>,
    #[prost(uint64, tag = "18")]
    pub min_memory_bytes: u64,
    #[prost(string, tag = "19")]
    pub real_ws_manifest_root: String,
    #[prost(int32, tag = "20")]
    pub thinlto_mode: i32,
    #[prost(bool, tag = "21")]
    pub dtlto_enabled: bool,
    #[prost(uint32, tag = "22")]
    pub dtlto_llvm_major: u32,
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
    #[prost(
        oneof = "data_response::Payload",
        tags = "2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28"
    )]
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
        #[prost(message, tag = "19")]
        RustcSlotPark(super::RustcSlotPark),
        #[prost(message, tag = "20")]
        RustcSlotResumeRequest(super::RustcSlotResumeRequest),
        #[prost(message, tag = "21")]
        RustcDtltoBatchSubmitHeader(super::RustcDtltoBatchSubmitHeader),
        #[prost(message, tag = "22")]
        RustcDtltoBatchSubmitChunk(super::RustcDtltoBatchSubmitChunk),
        #[prost(message, tag = "23")]
        RustcDtltoBlobHeader(super::RustcDtltoBlobHeader),
        #[prost(message, tag = "24")]
        RustcDtltoBlobChunk(super::RustcDtltoBlobChunk),
        #[prost(message, tag = "25")]
        RustcDtltoBatchInputsReady(super::RustcDtltoBatchInputsReady),
        #[prost(message, tag = "26")]
        RustcDtltoBatchCancel(super::RustcDtltoBatchCancel),
        #[prost(message, tag = "27")]
        DtltoBackendObjectChunk(super::DtltoBackendObjectChunk),
        #[prost(message, tag = "28")]
        DtltoBackendJobDone(super::DtltoBackendJobDone),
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
    #[prost(bool, tag = "7")]
    pub dtlto_fallback: bool,
    #[prost(message, optional, tag = "8")]
    pub dtlto_telemetry: Option<crate::proto::DtltoJobTelemetry>,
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

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotRelease {
    #[prost(uint32, tag = "1")]
    pub released_slots: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotBoostRequest {
    #[prost(uint32, tag = "1")]
    pub desired_extra_slots: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotBoostGrant {
    #[prost(uint32, tag = "1")]
    pub granted_extra_slots: u32,
}

/// Guest -> Host live pipelined `.rmeta` artifact header.
/// Always followed by `RustcPipelinedMetadataChunk*` obeying the universal 0-byte/chunking rule
/// for `total_size_bytes` (raw uncompressed `.rmeta` bytes; host NEVER decompresses untrusted zstd).
#[derive(Clone, PartialEq, prost::Message)]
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

#[derive(Clone, PartialEq, prost::Message)]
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
#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcBitcodeCguEmitHeader {
    #[prost(string, tag = "1")]
    pub cgu_id: String,
    #[prost(string, tag = "2")]
    pub bc_digest: String,
    #[prost(uint64, tag = "3")]
    pub bc_raw_size: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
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
#[derive(Clone, PartialEq, prost::Message)]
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

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcBitcodeCguResultChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

/// Host -> Guest signal that no further `RustcBitcodeCguResult*` frames will arrive for this
/// `RunRustcJob` (e.g., coordinator channel closed), causing the guest to drop `result_tx` so
/// `LocalProcessExecutor` triggers local fallback cleanly instead of hanging.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcBitcodeResultsClosed {}

/// Host -> Guest standalone `BitcodeCguTask` request.
/// Followed by `RunBitcodeCguInputChunk*` obeying the universal chunking rule for `bc_raw_size > 0`.
#[derive(Clone, PartialEq, prost::Message)]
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

#[derive(Clone, PartialEq, prost::Message)]
pub struct RunBitcodeCguInputChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BitcodeCguObjectChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

/// Guest -> Host terminal response for `RunBitcodeCguJob`.
/// ALL pre-exec, exec, timeout, and cancel failures MUST return `BitcodeCguJobDone { ok: false, error, .. }`
/// (NEVER `StreamError`), matching `ClangJobDone` in the Data-Port Error-Frame Table.
#[derive(Clone, PartialEq, prost::Message)]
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

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotPark {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotParkAck {
    #[prost(bool, tag = "1")]
    pub parked: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotResumeRequest {
    #[prost(uint32, tag = "1")]
    pub desired_extra_slots: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcSlotResumeGrant {
    #[prost(uint32, tag = "1")]
    pub granted_slots: u32,
}

/// Guest -> Host chunked prost-encoded `crate::proto::ThinLtoBatchSubmit` (supports up to
/// `MAX_GRPC_MESSAGE_BYTES = 64 MiB` without exceeding `MAX_VSOCK_FRAME_BYTES = 8 MiB`).
/// Obeys universal chunking rule: `total_size_bytes == 0 => 0 chunks`; `> 0 => >= 1` chunks
/// of `RustcDtltoBatchSubmitChunk` ending with `is_last == true`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBatchSubmitHeader {
    #[prost(uint64, tag = "1")]
    pub total_size_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBatchSubmitChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

/// Guest -> Host miss `.bc`/`.thinlto.bc` upload. Obeys universal chunking rule on `total_size_bytes`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBlobHeader {
    #[prost(string, tag = "1")]
    pub batch_id: String,
    #[prost(string, tag = "2")]
    pub digest: String,
    #[prost(uint64, tag = "3")]
    pub total_size_bytes: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBlobChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBatchInputsReady {
    #[prost(string, tag = "1")]
    pub batch_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoBatchCancel {
    #[prost(string, tag = "1")]
    pub batch_id: String,
    #[prost(string, tag = "2")]
    pub reason: String,
}

/// Host -> Guest ThinLTO job result. When `!compile_locally && obj_raw_size > 0`, followed by
/// `RustcDtltoResultChunk*` obeying the universal chunking rule (0 chunks when `compile_locally`
/// or `obj_raw_size == 0`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoResultHeader {
    #[prost(string, tag = "1")]
    pub batch_id: String,
    #[prost(uint32, tag = "2")]
    pub job_index: u32,
    #[prost(bool, tag = "3")]
    pub compile_locally: bool,
    #[prost(string, tag = "4")]
    pub obj_digest: String,
    #[prost(uint64, tag = "5")]
    pub obj_raw_size: u64,
    #[prost(string, tag = "6")]
    pub error: String,
    #[prost(bool, tag = "7")]
    pub from_cache: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RustcDtltoResultChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

/// Host -> Guest standalone `ThinLtoBackendTask` request. Inputs are pre-staged into guest
/// `/mnt/scratch/cas` via `QueryPresentBlobs` + `StageBlobHeader`/`StageBlobChunk`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RunDtltoBackendJobRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub batch_id: String,
    #[prost(string, tag = "3")]
    pub parent_job_id: String,
    #[prost(uint32, tag = "4")]
    pub llvm_major: u32,
    #[prost(string, tag = "5")]
    pub target_triple: String,
    #[prost(string, repeated, tag = "6")]
    pub common_backend_args: Vec<String>,
    #[prost(string, tag = "7")]
    pub primary_bc_name: String,
    #[prost(string, tag = "8")]
    pub primary_bc_digest: String,
    #[prost(string, tag = "9")]
    pub index_bc_name: String,
    #[prost(string, tag = "10")]
    pub index_bc_digest: String,
    #[prost(message, repeated, tag = "11")]
    pub imports: Vec<crate::proto::ThinLtoImportInput>,
    #[prost(uint64, tag = "12")]
    pub min_memory_bytes: u64,
    #[prost(uint64, tag = "13")]
    pub timeout_secs: u64,
}

/// Obeys universal chunking rule on `obj_raw_size` when `DtltoBackendJobDone.ok == true`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DtltoBackendObjectChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub is_last: bool,
}

/// Guest -> Host terminal response for `RunDtltoBackendJob`.
/// ALL pre-exec, missing-blob, exec, OOM, timeout, and cancel failures MUST return
/// `DtltoBackendJobDone { ok: false, .. }` (NEVER `StreamError`), matching `BitcodeCguJobDone`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct DtltoBackendJobDone {
    #[prost(bool, tag = "1")]
    pub ok: bool,
    #[prost(string, tag = "2")]
    pub obj_digest: String,
    #[prost(uint64, tag = "3")]
    pub obj_raw_size: u64,
    #[prost(string, tag = "4")]
    pub error: String,
    #[prost(uint64, tag = "5")]
    pub duration_ms: u64,
    #[prost(bool, tag = "6")]
    pub oom_killed: bool,
    #[prost(uint64, tag = "7")]
    pub oom_limit_bytes: u64,
}

// --- Framing & Handshake ---

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("empty frame (length 0)")]
    EmptyFrame,
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("protobuf encode error: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("Firecracker vsock handshake failed: {0}")]
    HandshakeFailed(String),
}

pub async fn write_frame<W: AsyncWrite + Unpin, M: prost::Message>(
    writer: &mut W,
    msg: &M,
) -> Result<(), FrameError> {
    let encoded_len = msg.encoded_len();
    if encoded_len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if encoded_len > MAX_VSOCK_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            len: encoded_len,
            max: MAX_VSOCK_FRAME_BYTES,
        });
    }
    let mut payload = Vec::with_capacity(encoded_len);
    msg.encode(&mut payload)?;
    let header = (payload.len() as u32).to_be_bytes();
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, M: prost::Message + Default>(
    reader: &mut R,
) -> Result<Option<M>, FrameError> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(FrameError::UnexpectedEof);
        }
        read_so_far += n;
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > MAX_VSOCK_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge {
            len,
            max: MAX_VSOCK_FRAME_BYTES,
        });
    }

    let mut buf = vec![0u8; len];
    match reader.read_exact(&mut buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::UnexpectedEof);
        }
        Err(e) => return Err(FrameError::Io(e)),
    }
    let msg = M::decode(buf.as_slice())?;
    Ok(Some(msg))
}

async fn read_line_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, FrameError> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    let mut total_read = 0usize;
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            if total_read == 0 {
                return Ok(None);
            }
            return Err(FrameError::HandshakeFailed(
                "unexpected EOF during Firecracker vsock handshake".to_string(),
            ));
        }
        total_read += 1;
        if byte[0] == b'\n' {
            break;
        }
        if total_read >= max_bytes {
            return Err(FrameError::HandshakeFailed(format!(
                "handshake line exceeded {max_bytes} bytes"
            )));
        }
        line.push(byte[0]);
    }
    let s = std::str::from_utf8(&line).map_err(|_| {
        FrameError::HandshakeFailed("handshake line was not valid UTF-8".to_string())
    })?;
    Ok(Some(s.strip_suffix('\r').unwrap_or(s).to_string()))
}

pub async fn firecracker_vsock_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u32,
    timeout: Duration,
) -> Result<u32, FrameError> {
    tokio::time::timeout(timeout, async {
        let cmd = format!("CONNECT {port}\n");
        stream.write_all(cmd.as_bytes()).await?;
        stream.flush().await?;

        let Some(line) = read_line_capped(stream, MAX_CONNECT_LINE_BYTES).await? else {
            return Err(FrameError::HandshakeFailed(
                "remote closed connection before Firecracker vsock OK line".to_string(),
            ));
        };
        let Some(port_str) = line.strip_prefix("OK ") else {
            return Err(FrameError::HandshakeFailed(format!(
                "expected 'OK <host_port>', got {line:?}"
            )));
        };
        let host_port = port_str.parse::<u32>().map_err(|e| {
            FrameError::HandshakeFailed(format!(
                "invalid host port in Firecracker vsock handshake {line:?}: {e}"
            ))
        })?;
        Ok(host_port)
    })
    .await
    .map_err(|_| {
        FrameError::HandshakeFailed(format!(
            "timed out after {timeout:?} waiting for Firecracker vsock CONNECT {port} handshake"
        ))
    })?
}

// --- Transport Abstraction ---

#[derive(Debug, Clone)]
pub enum GuestListenAddr {
    #[cfg(target_os = "linux")]
    Vsock { port: u32 },
    Unix { path: PathBuf },
}

pub enum GuestListener {
    Unix(UnixListener),
    #[cfg(target_os = "linux")]
    Vsock(AsyncFd<OwnedFd>),
}

impl GuestListener {
    pub fn bind(addr: &GuestListenAddr) -> io::Result<Self> {
        match addr {
            GuestListenAddr::Unix { path } => {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                let listener = UnixListener::bind(path)?;
                Ok(Self::Unix(listener))
            }
            #[cfg(target_os = "linux")]
            GuestListenAddr::Vsock { port } => {
                let raw_fd = unsafe {
                    libc::socket(
                        libc::AF_VSOCK,
                        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        0,
                    )
                };
                if raw_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                let mut addr_vm: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
                addr_vm.svm_family = libc::AF_VSOCK as libc::sa_family_t;
                addr_vm.svm_cid = libc::VMADDR_CID_ANY;
                addr_vm.svm_port = *port;
                let bind_rc = unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        (&raw const addr_vm).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
                    )
                };
                if bind_rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                let listen_rc = unsafe { libc::listen(fd.as_raw_fd(), 128) };
                if listen_rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is a valid non-blocking AF_VSOCK listening socket owned
                // exclusively by `AsyncFd` for its entire lifetime.
                let async_fd = unsafe { AsyncFd::register(fd)? };
                Ok(Self::Vsock(async_fd))
            }
        }
    }

    pub async fn accept(&self) -> io::Result<GuestStream> {
        match self {
            Self::Unix(listener) => {
                let (stream, _) = listener.accept().await?;
                Ok(GuestStream::Unix(stream))
            }
            #[cfg(target_os = "linux")]
            Self::Vsock(async_fd) => loop {
                let mut guard = async_fd.readable().await?;
                match guard.try_io(|inner| {
                    let mut peer: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
                    let mut peer_len =
                        std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                    let client_fd = unsafe {
                        libc::accept4(
                            inner.as_raw_fd(),
                            (&raw mut peer).cast::<libc::sockaddr>(),
                            &raw mut peer_len,
                            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        )
                    };
                    if client_fd < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(unsafe { OwnedFd::from_raw_fd(client_fd) })
                    }
                }) {
                    Ok(Ok(client_fd)) => {
                        return Ok(GuestStream::Vsock(LinuxVsockStream::from_owned_fd(
                            client_fd,
                        )?));
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            },
        }
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxVsockStream {
    fd: Arc<AsyncFd<OwnedFd>>,
}

#[cfg(target_os = "linux")]
impl LinuxVsockStream {
    fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: `fd` is a valid non-blocking AF_VSOCK stream socket owned
        // exclusively by `AsyncFd` for its entire lifetime.
        let async_fd = unsafe { AsyncFd::register(fd)? };
        Ok(Self {
            fd: Arc::new(async_fd),
        })
    }
}

#[cfg(target_os = "linux")]
fn poll_read_vsock(
    fd: &AsyncFd<OwnedFd>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    loop {
        let mut guard = std::task::ready!(fd.poll_read_ready(cx))?;
        let unfilled = buf.initialize_unfilled();
        match guard.try_io(|inner| {
            let n = unsafe {
                libc::recv(
                    inner.as_raw_fd(),
                    unfilled.as_mut_ptr().cast::<libc::c_void>(),
                    unfilled.len(),
                    0,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(n)) => {
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Poll::Ready(Err(e)),
            Err(_would_block) => continue,
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_write_vsock(
    fd: &AsyncFd<OwnedFd>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    loop {
        let mut guard = std::task::ready!(fd.poll_write_ready(cx))?;
        match guard.try_io(|inner| {
            let n = unsafe {
                libc::send(
                    inner.as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(n)) => return Poll::Ready(Ok(n)),
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Poll::Ready(Err(e)),
            Err(_would_block) => continue,
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_shutdown_vsock(fd: &AsyncFd<OwnedFd>) -> Poll<io::Result<()>> {
    let rc = unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotConnected {
            return Poll::Ready(Ok(()));
        }
        return Poll::Ready(Err(err));
    }
    Poll::Ready(Ok(()))
}

#[cfg(target_os = "linux")]
impl AsyncRead for LinuxVsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_vsock(&self.fd, cx, buf)
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for LinuxVsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        poll_write_vsock(&self.fd, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_shutdown_vsock(&self.fd)
    }
}

pub enum GuestStream {
    Unix(UnixStream),
    #[cfg(target_os = "linux")]
    Vsock(LinuxVsockStream),
}

impl GuestStream {
    pub fn into_split(self) -> (GuestReadHalf, GuestWriteHalf) {
        match self {
            Self::Unix(stream) => {
                let (r, w) = stream.into_split();
                (
                    GuestReadHalf {
                        inner: GuestReadHalfInner::Unix(r),
                    },
                    GuestWriteHalf {
                        inner: GuestWriteHalfInner::Unix(w),
                    },
                )
            }
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => (
                GuestReadHalf {
                    inner: GuestReadHalfInner::Vsock(Arc::clone(&stream.fd)),
                },
                GuestWriteHalf {
                    inner: GuestWriteHalfInner::Vsock(stream.fd),
                },
            ),
        }
    }
}

impl AsyncRead for GuestStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GuestStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

enum GuestReadHalfInner {
    Unix(tokio::net::unix::OwnedReadHalf),
    #[cfg(target_os = "linux")]
    Vsock(Arc<AsyncFd<OwnedFd>>),
}

enum GuestWriteHalfInner {
    Unix(tokio::net::unix::OwnedWriteHalf),
    #[cfg(target_os = "linux")]
    Vsock(Arc<AsyncFd<OwnedFd>>),
}

pub struct GuestReadHalf {
    inner: GuestReadHalfInner,
}

pub struct GuestWriteHalf {
    inner: GuestWriteHalfInner,
}

impl AsyncRead for GuestReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            GuestReadHalfInner::Unix(r) => Pin::new(r).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            GuestReadHalfInner::Vsock(fd) => poll_read_vsock(fd, cx, buf),
        }
    }
}

impl AsyncWrite for GuestWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            GuestWriteHalfInner::Unix(w) => Pin::new(w).poll_write(cx, buf),
            #[cfg(target_os = "linux")]
            GuestWriteHalfInner::Vsock(fd) => poll_write_vsock(fd, cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            GuestWriteHalfInner::Unix(w) => Pin::new(w).poll_flush(cx),
            #[cfg(target_os = "linux")]
            GuestWriteHalfInner::Vsock(_) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            GuestWriteHalfInner::Unix(w) => Pin::new(w).poll_shutdown(cx),
            #[cfg(target_os = "linux")]
            GuestWriteHalfInner::Vsock(fd) => poll_shutdown_vsock(fd),
        }
    }
}

// --- In-Process Firecracker UDS Vsock Mux Simulator ---

pub struct SimulatedFirecrackerVsockMux {
    uds_path: PathBuf,
    ports: Arc<Mutex<HashMap<u32, PathBuf>>>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl SimulatedFirecrackerVsockMux {
    pub async fn start(uds_path: PathBuf) -> io::Result<Self> {
        match std::fs::remove_file(&uds_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&uds_path)?;
        let ports: Arc<Mutex<HashMap<u32, PathBuf>>> = Arc::new(Mutex::new(HashMap::new()));
        let tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let next_host_port = Arc::new(AtomicU32::new(10_000));

        let ports_clone = Arc::clone(&ports);
        let tasks_clone = Arc::clone(&tasks);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((mut host_stream, _)) = listener.accept().await else {
                    break;
                };
                let ports = Arc::clone(&ports_clone);
                let host_port_seq = Arc::clone(&next_host_port);
                let bridge_handle = tokio::spawn(async move {
                    let Ok(Some(line)) =
                        read_line_capped(&mut host_stream, MAX_CONNECT_LINE_BYTES).await
                    else {
                        return;
                    };
                    let Some(port_str) = line.strip_prefix("CONNECT ") else {
                        return;
                    };
                    let Ok(port) = port_str.parse::<u32>() else {
                        return;
                    };
                    let target_uds = {
                        let guard = ports.lock().expect("simulated vsock mux mutex poisoned");
                        guard.get(&port).cloned()
                    };
                    let Some(target_uds) = target_uds else {
                        return;
                    };
                    let Ok(mut target_stream) = UnixStream::connect(&target_uds).await else {
                        return;
                    };
                    let assigned_port = host_port_seq.fetch_add(1, Ordering::Relaxed);
                    let ack = format!("OK {assigned_port}\n");
                    if host_stream.write_all(ack.as_bytes()).await.is_err()
                        || host_stream.flush().await.is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut host_stream, &mut target_stream)
                        .await;
                });

                if let Ok(mut guard) = tasks_clone.lock() {
                    guard.retain(|h| !h.is_finished());
                    guard.push(bridge_handle);
                }
            }
        });

        Ok(Self {
            uds_path,
            ports,
            tasks,
            accept_task,
        })
    }

    pub fn uds_path(&self) -> &Path {
        &self.uds_path
    }

    pub fn register_port(&self, port: u32, target_uds: PathBuf) {
        let mut guard = self
            .ports
            .lock()
            .expect("simulated vsock mux mutex poisoned");
        guard.insert(port, target_uds);
    }
}

impl Drop for SimulatedFirecrackerVsockMux {
    fn drop(&mut self) {
        self.accept_task.abort();
        if let Ok(mut guard) = self.tasks.lock() {
            for handle in guard.drain(..) {
                handle.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn frame_roundtrip_and_oversized_or_truncated_rejection() {
        // 1. ControlRequest & ControlResponse roundtrip (including GuestCapabilities)
        let ctrl_req = ControlRequest {
            req_id: 7,
            payload: Some(control_request::Payload::ResetCheck(ResetCheckRequest {
                wall_clock_unix_ns: 1_700_000_000_000_000_000,
                host_entropy_bytes: vec![0xab; 32],
                scratch_cas_max_bytes: DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES,
            })),
        };
        let ctrl_resp = ControlResponse {
            req_id: 7,
            ok: true,
            error: String::new(),
            payload: Some(control_response::Payload::ProbeCapabilitiesAck(
                GuestCapabilities {
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    glibc_major: 2,
                    glibc_minor: 39,
                    has_glibc: true,
                    supports_native_linking: true,
                    clang: Some(crate::proto::ClangToolchainInfo {
                        clang_version: "19.1.7".to_string(),
                        version_banner: "clang version 19.1.7".to_string(),
                        supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                        supported_languages: vec!["c".to_string(), "c++".to_string()],
                        target_capabilities: Vec::new(),
                    }),
                    supports_darwin_dsymutil: true,
                    supports_darwin_llvm_ar: true,
                    supports_gnu_lld: true,
                    supports_darwin_lld: true,
                    supports_real_ws_manifest: true,
                    supports_self_contained_linking: true,
                    supports_msvc_lld: true,
                    supports_ws_extra_files: true,
                    dtlto_clang_backends: Vec::new(),
                    supports_dtlto_leader: false,
                    supports_dtlto_peer: false,
                    supports_dtlto_split_debuginfo: false,
                },
            )),
        };

        // 2. DataRequest & DataResponse roundtrip (including RustcStdioChunk)
        let data_req = DataRequest {
            stream_id: 42,
            payload: Some(data_request::Payload::QueryPresentBlobs(
                QueryPresentBlobsRequest {
                    blobs: vec![BlobKeySpec {
                        digest: "a".repeat(64),
                        is_executable: true,
                        is_tree_bundle: false,
                    }],
                },
            )),
        };
        let data_resp = DataResponse {
            stream_id: 42,
            payload: Some(data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                is_stderr: true,
                data: b"warning: unused variable\n".to_vec(),
            })),
        };

        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        write_frame(&mut writer, &ctrl_req).await.unwrap();
        write_frame(&mut writer, &ctrl_resp).await.unwrap();
        write_frame(&mut writer, &data_req).await.unwrap();
        write_frame(&mut writer, &data_resp).await.unwrap();
        drop(writer);

        assert_eq!(
            read_frame::<_, ControlRequest>(&mut reader)
                .await
                .unwrap()
                .unwrap(),
            ctrl_req
        );
        assert_eq!(
            read_frame::<_, ControlResponse>(&mut reader)
                .await
                .unwrap()
                .unwrap(),
            ctrl_resp
        );
        assert_eq!(
            read_frame::<_, DataRequest>(&mut reader)
                .await
                .unwrap()
                .unwrap(),
            data_req
        );
        assert_eq!(
            read_frame::<_, DataResponse>(&mut reader)
                .await
                .unwrap()
                .unwrap(),
            data_resp
        );
        // Clean EOF returns Ok(None)
        assert!(
            read_frame::<_, DataResponse>(&mut reader)
                .await
                .unwrap()
                .is_none()
        );

        // 3. len == 0 -> EmptyFrame
        let (mut w, mut r) = tokio::io::duplex(1024);
        w.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert!(matches!(
            read_frame::<_, ControlRequest>(&mut r).await,
            Err(FrameError::EmptyFrame)
        ));

        // 4. len > MAX_VSOCK_FRAME_BYTES -> FrameTooLarge (before allocation)
        let (mut w, mut r) = tokio::io::duplex(1024);
        let oversized = (MAX_VSOCK_FRAME_BYTES as u32) + 1;
        w.write_all(&oversized.to_be_bytes()).await.unwrap();
        assert!(matches!(
            read_frame::<_, DataResponse>(&mut r).await,
            Err(FrameError::FrameTooLarge { len, max })
                if len == MAX_VSOCK_FRAME_BYTES + 1 && max == MAX_VSOCK_FRAME_BYTES
        ));

        // 5. Truncated body -> UnexpectedEof
        let (mut w, mut r) = tokio::io::duplex(1024);
        w.write_all(&16u32.to_be_bytes()).await.unwrap();
        w.write_all(&[1, 2, 3, 4]).await.unwrap();
        drop(w);
        assert!(matches!(
            read_frame::<_, ControlRequest>(&mut r).await,
            Err(FrameError::UnexpectedEof)
        ));

        // 6. Truncated header -> UnexpectedEof
        let (mut w, mut r) = tokio::io::duplex(1024);
        w.write_all(&[0u8, 0u8]).await.unwrap();
        drop(w);
        assert!(matches!(
            read_frame::<_, ControlRequest>(&mut r).await,
            Err(FrameError::UnexpectedEof)
        ));
    }

    #[tokio::test]
    async fn firecracker_uds_handshake_and_simulated_mux_routes_control_and_data_ports() {
        let dir = TempDir::new().unwrap();
        let ctrl_uds = dir.path().join("ctrl.sock");
        let data_uds = dir.path().join("data.sock");
        let mux_uds = dir.path().join("vsock.sock");

        // Pre-create stale socket file to verify GuestListener::bind unlinks it.
        std::fs::write(&ctrl_uds, b"stale").unwrap();
        let ctrl_listener = GuestListener::bind(&GuestListenAddr::Unix {
            path: ctrl_uds.clone(),
        })
        .unwrap();
        let data_listener = GuestListener::bind(&GuestListenAddr::Unix {
            path: data_uds.clone(),
        })
        .unwrap();

        let mux = SimulatedFirecrackerVsockMux::start(mux_uds.clone())
            .await
            .unwrap();
        mux.register_port(GUEST_CONTROL_VSOCK_PORT, ctrl_uds);
        mux.register_port(GUEST_DATA_VSOCK_PORT, data_uds);

        // Control port routing
        let ctrl_accept = tokio::spawn(async move {
            let mut stream = ctrl_listener.accept().await.unwrap();
            let req: ControlRequest = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(req.req_id, 11);
            let resp = ControlResponse {
                req_id: 11,
                ok: true,
                error: String::new(),
                payload: Some(control_response::Payload::DropCachesAck(DropCachesAck {})),
            };
            write_frame(&mut stream, &resp).await.unwrap();
        });

        let mut client_ctrl = UnixStream::connect(mux.uds_path()).await.unwrap();
        let host_port = firecracker_vsock_connect_handshake(
            &mut client_ctrl,
            GUEST_CONTROL_VSOCK_PORT,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(host_port >= 10_000);
        write_frame(
            &mut client_ctrl,
            &ControlRequest {
                req_id: 11,
                payload: Some(control_request::Payload::DropCaches(DropCachesRequest {})),
            },
        )
        .await
        .unwrap();
        let resp: ControlResponse = read_frame(&mut client_ctrl).await.unwrap().unwrap();
        assert_eq!(resp.req_id, 11);
        assert!(resp.ok);
        ctrl_accept.await.unwrap();

        // Data port routing (using split halves)
        let data_accept = tokio::spawn(async move {
            let stream = data_listener.accept().await.unwrap();
            let (mut r, mut w) = stream.into_split();
            let req: DataRequest = read_frame(&mut r).await.unwrap().unwrap();
            assert_eq!(req.stream_id, 99);
            write_frame(
                &mut w,
                &DataResponse {
                    stream_id: 99,
                    payload: Some(data_response::Payload::StageBlobAck(StageBlobAck {
                        ok: true,
                        error: String::new(),
                    })),
                },
            )
            .await
            .unwrap();
        });

        let mut client_data = UnixStream::connect(mux.uds_path()).await.unwrap();
        firecracker_vsock_connect_handshake(
            &mut client_data,
            GUEST_DATA_VSOCK_PORT,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        write_frame(
            &mut client_data,
            &DataRequest {
                stream_id: 99,
                payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                    target_stream_id: 1,
                    reason: "test".to_string(),
                })),
            },
        )
        .await
        .unwrap();
        let data_resp: DataResponse = read_frame(&mut client_data).await.unwrap().unwrap();
        assert_eq!(data_resp.stream_id, 99);
        data_accept.await.unwrap();

        // Unknown port rejected (closed without OK)
        let mut unknown_stream = UnixStream::connect(mux.uds_path()).await.unwrap();
        assert!(matches!(
            firecracker_vsock_connect_handshake(&mut unknown_stream, 9999, Duration::from_secs(2))
                .await,
            Err(FrameError::HandshakeFailed(_))
        ));

        // Malformed response line rejected
        let (mut client_side, mut server_side) = tokio::io::duplex(1024);
        let bad_server = tokio::spawn(async move {
            let _ = read_line_capped(&mut server_side, MAX_CONNECT_LINE_BYTES).await;
            server_side.write_all(b"ERR invalid\n").await.unwrap();
        });
        assert!(matches!(
            firecracker_vsock_connect_handshake(&mut client_side, 5200, Duration::from_secs(2))
                .await,
            Err(FrameError::HandshakeFailed(_))
        ));
        bad_server.await.unwrap();

        // Oversized response line rejected
        let (mut client_side, mut server_side) = tokio::io::duplex(1024);
        let long_server = tokio::spawn(async move {
            let _ = read_line_capped(&mut server_side, MAX_CONNECT_LINE_BYTES).await;
            let junk = vec![b'x'; MAX_CONNECT_LINE_BYTES + 16];
            let _ = server_side.write_all(&junk).await;
        });
        assert!(matches!(
            firecracker_vsock_connect_handshake(&mut client_side, 5200, Duration::from_secs(2))
                .await,
            Err(FrameError::HandshakeFailed(_))
        ));
        let _ = long_server.await;
    }

    #[test]
    fn guest_toolchain_slot_paths_and_block_devices() {
        for slot in 0..GUEST_TOOLCHAIN_SLOT_COUNT {
            assert_eq!(
                guest_toolchain_mount_path(slot).unwrap(),
                PathBuf::from(format!("/run/shardc-tc/tc{slot}"))
            );
        }
        assert_eq!(
            guest_toolchain_block_device(0).unwrap(),
            PathBuf::from("/dev/vdc")
        );
        assert_eq!(
            guest_toolchain_block_device(1).unwrap(),
            PathBuf::from("/dev/vdd")
        );
        assert_eq!(
            guest_toolchain_block_device(2).unwrap(),
            PathBuf::from("/dev/vde")
        );
        assert_eq!(
            guest_toolchain_block_device(3).unwrap(),
            PathBuf::from("/dev/vdf")
        );

        assert!(guest_toolchain_mount_path(4).is_err());
        assert!(guest_toolchain_mount_path(255).is_err());
        assert!(guest_toolchain_block_device(4).is_err());
        assert!(guest_toolchain_block_device(255).is_err());
    }

    #[tokio::test]
    async fn b3b_streaming_and_bitcode_frames_roundtrip() {
        let cg_proto = crate::proto::BitcodeCodeGenSpecProto {
            opt_level: "2".to_string(),
            target_cpu: "generic".to_string(),
            target_features: "+aes".to_string(),
            reloc_model: 2,
            code_model: 3,
            embed_bitcode: true,
        };
        let requests = vec![
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::RunRustcJob(RunRustcJobRequest {
                    job_id: "job-b3b".to_string(),
                    toolchain_slot: 1,
                    toolchain_dir_override: String::new(),
                    driver: GuestRustDriver::Rustc as i32,
                    normalized_args: vec!["--crate-type".to_string(), "rlib".to_string()],
                    normalized_env: Vec::new(),
                    input_manifest: Vec::new(),
                    timeout_ms: 10_000,
                    link_mode: crate::proto::LinkMode::None as i32,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    rustc_release: "1.85.0".to_string(),
                    parallel_frontend_threads: 4,
                    cpu_slots: 4,
                    enable_pipelining: true,
                    enable_slot_control: true,
                    bitcode_shard_spec: Some(crate::proto::BitcodeShardSpec {
                        parent_job_id: "job-b3b".to_string(),
                        codegen_spec: Some(cg_proto.clone()),
                        explicit_codegen_units: 16,
                    }),
                    min_memory_bytes: 0,
                    real_ws_manifest_root: "/workspace".to_string(),
                    thinlto_mode: 0,
                    dtlto_enabled: false,
                    dtlto_llvm_major: 0,
                })),
            },
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::RustcSlotBoostGrant(
                    RustcSlotBoostGrant {
                        granted_extra_slots: 3,
                    },
                )),
            },
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::RustcBitcodeCguResultHeader(
                    RustcBitcodeCguResultHeader {
                        cgu_id: "cgu0.rcgu".to_string(),
                        compile_locally: false,
                        obj_digest: "b".repeat(64),
                        obj_raw_size: 4096,
                    },
                )),
            },
            DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::RustcBitcodeCguResultChunk(
                    RustcBitcodeCguResultChunk {
                        data: vec![0x7f, b'E', b'L', b'F'],
                        is_last: true,
                    },
                )),
            },
            DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::RustcBitcodeResultsClosed(
                    RustcBitcodeResultsClosed {},
                )),
            },
            DataRequest {
                stream_id: 6,
                payload: Some(data_request::Payload::RunBitcodeCguJob(
                    RunBitcodeCguJobRequest {
                        task_id: "task-1".to_string(),
                        parent_job_id: "job-b3b".to_string(),
                        cgu_id: "cgu0.rcgu".to_string(),
                        toolchain_slot: 2,
                        toolchain_dir_override: "/opt/tc".to_string(),
                        target_triple: "aarch64-apple-darwin".to_string(),
                        codegen_spec: Some(cg_proto),
                        bc_digest: "c".repeat(64),
                        bc_raw_size: 8192,
                        timeout_ms: 30_000,
                    },
                )),
            },
            DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                    RunBitcodeCguInputChunk {
                        data: vec![0x42, 0x43, 0xc0, 0xde],
                        is_last: true,
                    },
                )),
            },
        ];

        let responses = vec![
            DataResponse {
                stream_id: 1,
                payload: Some(data_response::Payload::RustcSlotRelease(
                    RustcSlotRelease { released_slots: 2 },
                )),
            },
            DataResponse {
                stream_id: 2,
                payload: Some(data_response::Payload::RustcSlotBoostRequest(
                    RustcSlotBoostRequest {
                        desired_extra_slots: 4,
                    },
                )),
            },
            DataResponse {
                stream_id: 3,
                payload: Some(data_response::Payload::RustcPipelinedMetadataHeader(
                    RustcPipelinedMetadataHeader {
                        rel_path: "target/debug/deps/libfoo.rmeta".to_string(),
                        digest: "d".repeat(64),
                        total_size_bytes: 1024,
                        json_artifact_line: br#"{"$message_type":"artifact"}"#.to_vec(),
                    },
                )),
            },
            DataResponse {
                stream_id: 4,
                payload: Some(data_response::Payload::RustcPipelinedMetadataChunk(
                    RustcPipelinedMetadataChunk {
                        data: vec![1, 2, 3, 4],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 5,
                payload: Some(data_response::Payload::RustcBitcodeCguEmitHeader(
                    RustcBitcodeCguEmitHeader {
                        cgu_id: "cgu0.rcgu".to_string(),
                        bc_digest: "e".repeat(64),
                        bc_raw_size: 2048,
                    },
                )),
            },
            DataResponse {
                stream_id: 6,
                payload: Some(data_response::Payload::RustcBitcodeCguEmitChunk(
                    RustcBitcodeCguEmitChunk {
                        data: vec![0x42, 0x43, 0xc0, 0xde],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 7,
                payload: Some(data_response::Payload::BitcodeCguObjectChunk(
                    BitcodeCguObjectChunk {
                        data: vec![0xcf, 0xfa, 0xed, 0xfe],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 8,
                payload: Some(data_response::Payload::BitcodeCguJobDone(
                    BitcodeCguJobDone {
                        ok: true,
                        error: String::new(),
                        obj_digest: "f".repeat(64),
                        obj_raw_size: 512,
                        duration_ms: 42,
                    },
                )),
            },
        ];

        let (mut writer, mut reader) = tokio::io::duplex(256 * 1024);
        for req in &requests {
            write_frame(&mut writer, req).await.unwrap();
        }
        for resp in &responses {
            write_frame(&mut writer, resp).await.unwrap();
        }
        drop(writer);

        for expected in &requests {
            let decoded: DataRequest = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        for expected in &responses {
            let decoded: DataResponse = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(
            read_frame::<_, DataResponse>(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn guest_capabilities_roundtrip_includes_dtlto_clang_backends() {
        use prost::Message;

        let caps = GuestCapabilities {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            glibc_major: 2,
            glibc_minor: 39,
            has_glibc: true,
            supports_native_linking: true,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            supports_gnu_lld: true,
            supports_darwin_lld: false,
            supports_real_ws_manifest: true,
            supports_self_contained_linking: true,
            supports_msvc_lld: false,
            supports_ws_extra_files: true,
            dtlto_clang_backends: vec![
                crate::proto::DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec![
                        "x86_64-unknown-linux-gnu".to_string(),
                        "aarch64-unknown-linux-gnu".to_string(),
                    ],
                },
                crate::proto::DtltoClangBackend {
                    llvm_major: 23,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
            ],
            supports_dtlto_leader: true,
            supports_dtlto_peer: true,
            supports_dtlto_split_debuginfo: false,
        };
        let encoded = caps.encode_to_vec();
        let decoded = GuestCapabilities::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, caps);
    }

    #[tokio::test]
    async fn dtlto_vsock_messages_and_capabilities_roundtrip() {
        use prost::Message;

        // 1. Legacy GuestCapabilities (without tags 16/17) decodes with supports_dtlto_leader/peer == false.
        let legacy_caps = GuestCapabilities {
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            glibc_major: 2,
            glibc_minor: 35,
            has_glibc: true,
            supports_native_linking: true,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            supports_gnu_lld: true,
            supports_darwin_lld: false,
            supports_real_ws_manifest: true,
            supports_self_contained_linking: true,
            supports_msvc_lld: false,
            supports_ws_extra_files: true,
            dtlto_clang_backends: Vec::new(),
            supports_dtlto_leader: false,
            supports_dtlto_peer: false,
            supports_dtlto_split_debuginfo: false,
        };
        let encoded_legacy = legacy_caps.encode_to_vec();
        let decoded_legacy = GuestCapabilities::decode(encoded_legacy.as_slice()).unwrap();
        assert!(!decoded_legacy.supports_dtlto_leader);
        assert!(!decoded_legacy.supports_dtlto_peer);

        // 2. Updated GuestCapabilities with DTLTO flags enabled round-trips.
        let mut modern_caps = legacy_caps;
        modern_caps.supports_dtlto_leader = true;
        modern_caps.supports_dtlto_peer = true;
        let decoded_modern = GuestCapabilities::decode(modern_caps.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_modern, modern_caps);

        // 3. All new DataRequest and DataResponse variants + RunRustcJobRequest / RustcJobDone fields.
        let telemetry = crate::proto::DtltoJobTelemetry {
            jobs: 4,
            hits: 1,
            misses: 2,
            wall_ms: 40,
            local_fallback_jobs: 1,
            fallback_reason: String::new(),
            ..Default::default()
        };

        let requests = vec![
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::RunRustcJob(RunRustcJobRequest {
                    job_id: "job-dtlto".to_string(),
                    toolchain_slot: 0,
                    toolchain_dir_override: String::new(),
                    driver: GuestRustDriver::Rustc as i32,
                    normalized_args: vec!["-C".to_string(), "lto=thin".to_string()],
                    normalized_env: Vec::new(),
                    input_manifest: Vec::new(),
                    timeout_ms: 15_000,
                    link_mode: crate::proto::LinkMode::None as i32,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    rustc_release: "1.90.0".to_string(),
                    parallel_frontend_threads: 4,
                    cpu_slots: 4,
                    enable_pipelining: true,
                    enable_slot_control: true,
                    bitcode_shard_spec: None,
                    min_memory_bytes: 512 * 1024 * 1024,
                    real_ws_manifest_root: String::new(),
                    thinlto_mode: 2,
                    dtlto_enabled: true,
                    dtlto_llvm_major: 22,
                })),
            },
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::RustcSlotParkAck(RustcSlotParkAck {
                    parked: true,
                })),
            },
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::RustcSlotResumeGrant(
                    RustcSlotResumeGrant { granted_slots: 4 },
                )),
            },
            DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::RustcDtltoRequestBlobs(
                    crate::proto::ThinLtoRequestBlobs {
                        batch_id: "batch-1".to_string(),
                        parent_job_id: "job-dtlto".to_string(),
                        missing_digests: vec!["a".repeat(64)],
                        rejected_reason: String::new(),
                        s3_upload_plans: Vec::new(),
                    },
                )),
            },
            DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::RustcDtltoResultHeader(
                    RustcDtltoResultHeader {
                        batch_id: "batch-1".to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: "b".repeat(64),
                        obj_raw_size: 4,
                        error: String::new(),
                        from_cache: true,
                    },
                )),
            },
            DataRequest {
                stream_id: 6,
                payload: Some(data_request::Payload::RustcDtltoResultChunk(
                    RustcDtltoResultChunk {
                        data: vec![0x7f, b'E', b'L', b'F'],
                        is_last: true,
                    },
                )),
            },
            DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::RunDtltoBackendJob(
                    RunDtltoBackendJobRequest {
                        task_id: "dtlto-task-1".to_string(),
                        batch_id: "batch-1".to_string(),
                        parent_job_id: "job-dtlto".to_string(),
                        llvm_major: 22,
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        common_backend_args: vec!["-O2".to_string()],
                        primary_bc_name: "a.bc".to_string(),
                        primary_bc_digest: "c".repeat(64),
                        index_bc_name: "a.thinlto.bc".to_string(),
                        index_bc_digest: "d".repeat(64),
                        imports: vec![crate::proto::ThinLtoImportInput {
                            name: "b.bc".to_string(),
                            digest: "e".repeat(64),
                        }],
                        min_memory_bytes: 256 * 1024 * 1024,
                        timeout_secs: 60,
                    },
                )),
            },
        ];

        let responses = vec![
            DataResponse {
                stream_id: 1,
                payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 100,
                    dtlto_fallback: true,
                    dtlto_telemetry: Some(telemetry),
                })),
            },
            DataResponse {
                stream_id: 2,
                payload: Some(data_response::Payload::RustcSlotPark(RustcSlotPark {})),
            },
            DataResponse {
                stream_id: 3,
                payload: Some(data_response::Payload::RustcSlotResumeRequest(
                    RustcSlotResumeRequest {
                        desired_extra_slots: 4,
                    },
                )),
            },
            DataResponse {
                stream_id: 4,
                payload: Some(data_response::Payload::RustcDtltoBatchSubmitHeader(
                    RustcDtltoBatchSubmitHeader {
                        total_size_bytes: 12,
                    },
                )),
            },
            DataResponse {
                stream_id: 5,
                payload: Some(data_response::Payload::RustcDtltoBatchSubmitChunk(
                    RustcDtltoBatchSubmitChunk {
                        data: vec![1, 2, 3, 4],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 6,
                payload: Some(data_response::Payload::RustcDtltoBlobHeader(
                    RustcDtltoBlobHeader {
                        batch_id: "batch-1".to_string(),
                        digest: "a".repeat(64),
                        total_size_bytes: 4,
                    },
                )),
            },
            DataResponse {
                stream_id: 7,
                payload: Some(data_response::Payload::RustcDtltoBlobChunk(
                    RustcDtltoBlobChunk {
                        data: vec![0x42, 0x43, 0xc0, 0xde],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 8,
                payload: Some(data_response::Payload::RustcDtltoBatchInputsReady(
                    RustcDtltoBatchInputsReady {
                        batch_id: "batch-1".to_string(),
                    },
                )),
            },
            DataResponse {
                stream_id: 9,
                payload: Some(data_response::Payload::RustcDtltoBatchCancel(
                    RustcDtltoBatchCancel {
                        batch_id: "batch-1".to_string(),
                        reason: "cancelled".to_string(),
                    },
                )),
            },
            DataResponse {
                stream_id: 10,
                payload: Some(data_response::Payload::DtltoBackendObjectChunk(
                    DtltoBackendObjectChunk {
                        data: vec![0x7f, b'E', b'L', b'F'],
                        is_last: true,
                    },
                )),
            },
            DataResponse {
                stream_id: 11,
                payload: Some(data_response::Payload::DtltoBackendJobDone(
                    DtltoBackendJobDone {
                        ok: false,
                        obj_digest: String::new(),
                        obj_raw_size: 0,
                        error: "oom killed".to_string(),
                        duration_ms: 55,
                        oom_killed: true,
                        oom_limit_bytes: 256 * 1024 * 1024,
                    },
                )),
            },
        ];

        let (mut writer, mut reader) = tokio::io::duplex(256 * 1024);
        for req in &requests {
            write_frame(&mut writer, req).await.unwrap();
        }
        for resp in &responses {
            write_frame(&mut writer, resp).await.unwrap();
        }
        drop(writer);

        for expected in &requests {
            let decoded: DataRequest = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        for expected in &responses {
            let decoded: DataResponse = read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(
            read_frame::<_, DataResponse>(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }
}
