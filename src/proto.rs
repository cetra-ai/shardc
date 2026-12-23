#[allow(warnings, clippy::all)]
mod generated {
    tonic::include_proto!("shardc.v1");
}
pub use generated::*;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
pub const CHUNK_SIZE_BYTES: usize = 1024 * 1024;
pub const HTTP2_STREAM_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
pub const HTTP2_CONN_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_CONCURRENT_CAS_TRANSFERS: usize = 16;
pub const CANONICAL_PREFIX: &str = "/__shardc__";
pub const EMPTY_BLAKE3_HEX: &str =
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
pub const MAX_INLINE_INPUT_FILE_BYTES: usize = 64 * 1024;
/// Maximum raw byte size of `ExecuteCRequest.inline_preprocessed` (1 MiB raw).
pub const MAX_INLINE_C_PREPROCESSED_RAW_BYTES: usize = 1024 * 1024;
/// Maximum wire byte size of `ExecuteCRequest.inline_preprocessed.data` (256 KiB zstd/raw).
pub const MAX_INLINE_C_PREPROCESSED_WIRE_BYTES: usize = 256 * 1024;
pub const MAX_INLINE_INPUT_TOTAL_BYTES: usize = 512 * 1024;
pub const MAX_INLINE_INPUT_BLOBS: usize = 256;
pub const MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES: usize = 512 * 1024;
pub const MAX_COORDINATOR_INLINE_INPUT_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_INLINE_OUTPUT_FILE_BYTES: usize = 256 * 1024;
pub const MAX_INLINE_OUTPUT_TOTAL_BYTES: usize = 1024 * 1024;
pub const MAX_INLINE_OUTPUT_BLOBS: usize = 256;
pub const MAX_VERIFY_AND_PIN_DIGESTS: usize = 4_096;
pub const MAX_PRESIGNED_RPC_ITEMS: usize = 256;
pub const MIN_BINARY_DELTA_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_INLINE_DELTA_BYTES: usize = 4 * 1024 * 1024; // 4 MiB (matches HTTP2_STREAM_WINDOW_BYTES)
pub const MAX_DELTA_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
/// Maximum number of `OutputFile` entries accepted in a single `JobCompleted` / `ActionResult`.
/// Sized to hold up to `MAX_DTLTO_JOBS_PER_LINK` (8,192) remote `.dwo` sidecars plus the linked
/// binary and Producer-A `.dwo` / metadata outputs.
pub const MAX_JOB_COMPLETED_OUTPUTS: usize = 16_384;
