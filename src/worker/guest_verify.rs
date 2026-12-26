use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::cas::{CasStore, encode_inline_blob};
use crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES;
use crate::elf::{
    check_native_elf_dt_needed, is_elf_bytes, parse_dt_needed, parse_max_glibc_version,
};
use crate::guest_proto::{
    BitcodeCguJobDone, ClangJobDone, DEFAULT_GUEST_BLOB_CHUNK_BYTES, MAX_BITCODE_EMITS_TOTAL_BYTES,
    MAX_BITCODE_IN_MEMORY_BYTES, MAX_GUEST_ERROR_REASON_BYTES, RustcBitcodeCguEmitHeader,
    RustcJobDone, RustcOutcomeKind, RustcPipelinedMetadataHeader,
};
use crate::path_leak::{
    CanonicalPathLeaks, PathLeakNeedles, scan_bytes_for_canonical_path_leaks,
    scan_file_for_canonical_path_leaks,
};
use crate::proto::{
    ActionResult, CANONICAL_PREFIX, EMPTY_BLAKE3_HEX, GlibcVersion, LinkMode,
    MAX_INLINE_OUTPUT_BLOBS, MAX_INLINE_OUTPUT_FILE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES,
    OutputFile,
};
use crate::worker::bitcode::{
    MAX_BITCODE_INPUT_BYTES, MAX_BITCODE_OBJECT_BYTES, MAX_WATCHED_BITCODE_CGUS,
    is_llvm_bitcode_bytes, is_llvm_bitcode_reader, is_valid_bitcode_object_bytes,
    validate_bitcode_cgu_id,
};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::clang::{MAX_C_OBJECT_STDIO_BYTES, is_valid_object_for_target};
use crate::worker::executor::{
    ElfGlibcTracker, ExecutionOutcome, MAX_EMIT_DIR_DIRS, MAX_EMIT_DIR_FILES,
    MAX_EMIT_DIR_TOTAL_BYTES, MAX_GUEST_PIPELINED_RMETA_BYTES, MAX_MISSING_NATIVE_LIBS,
    MAX_PIPELINED_METADATA_EVENTS, MAX_RUSTC_STDIO_BYTES, MAX_STDERR_LINE_BYTES, OutputUploadEntry,
    OutputUploadPayload, inspect_opened_elf, is_msvc_pe_image_candidate,
    is_msvc_skip_leak_scan_ext, is_valid_missing_native_lib_component,
    validate_macho_arm64_executable_header, validate_pe32plus_amd64_image_bytes,
    validate_pe32plus_amd64_image_file,
};
use crate::worker::toolchain::{is_darwin_target, is_windows_msvc_target};

const MAX_OUTPUT_REL_PATH_BYTES: usize = 4096;
const MACHO_HEADER_64_BYTES: usize = 32;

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
    pub link_mode: LinkMode,
    pub target_triple: String,
    pub guest_glibc: Option<GlibcVersion>,
    pub client_sysroot_glibc: Option<GlibcVersion>,
    pub expects_darwin_dsym: bool,
    pub enforce_os_dt_needed: bool,
}

enum ActiveBlobTarget {
    Memory(Vec<u8>),
    Spilled { path: PathBuf, file: File },
}

struct ActiveBlobState {
    digest: String,
    is_executable: bool,
    declared_size: u64,
    written_bytes: u64,
    hasher: blake3::Hasher,
    target: ActiveBlobTarget,
}

#[derive(Debug)]
enum ReceivedBlobPayload {
    Bytes(Vec<u8>),
    File { path: PathBuf, size_bytes: u64 },
}

#[derive(Debug)]
struct ReceivedBlob {
    is_executable: bool,
    payload: ReceivedBlobPayload,
}

impl ReceivedBlob {
    fn size_bytes(&self) -> u64 {
        match &self.payload {
            ReceivedBlobPayload::Bytes(b) => b.len() as u64,
            ReceivedBlobPayload::File { size_bytes, .. } => *size_bytes,
        }
    }
}

#[derive(Debug)]
pub struct VerifiedPipelinedMetadata {
    pub metadata: OutputFile,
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

struct ActivePipelinedRmeta {
    rel_path: String,
    digest: String,
    json_artifact_line: Vec<u8>,
    declared_size: u64,
    written_bytes: u64,
    hasher: blake3::Hasher,
    buf: Vec<u8>,
}

enum ActiveBitcodeTarget {
    Memory(Vec<u8>),
    Spilled(tempfile::NamedTempFile),
}

struct ActiveBitcodeEmit {
    cgu_id: String,
    bc_digest: String,
    declared_size: u64,
    written_bytes: u64,
    hasher: blake3::Hasher,
    target: ActiveBitcodeTarget,
}

/// Host-side streaming receiver for raw guest output blobs and chunked stdio:
/// - Bounds `stdout` and `stderr` independently at `MAX_RUSTC_STDIO_BYTES` (16 MiB each).
/// - Bounds blob count at `MAX_EMIT_DIR_FILES` (16384) and cumulative bytes at
///   `MAX_EMIT_DIR_TOTAL_BYTES` (4 GiB).
/// - Bounds in-memory host RAM per job at `MAX_INLINE_OUTPUT_TOTAL_BYTES` (1 MiB):
///   spills to a lazily created `TempDir` under `staging_dir` (default `std::env::temp_dir()`)
///   whenever `declared_size > MAX_INLINE_OUTPUT_FILE_BYTES` (256 KiB) or
///   `in_memory_bytes + declared_size > MAX_INLINE_OUTPUT_TOTAL_BYTES` (1 MiB).
/// - Independently recomputes BLAKE3 digest and verifies `actual_size == declared_size` and
///   `actual_digest == declared_digest` (obeying the 0-byte zero-chunk rule).
pub struct HostOutputBlobReceiver {
    staging_dir: Option<PathBuf>,
    staging_dir_guard: Option<tempfile::TempDir>,
    next_spill_id: u64,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    in_memory_bytes: u64,
    cumulative_bytes: u64,
    active_blob: Option<ActiveBlobState>,
    received_blobs: HashMap<String, ReceivedBlob>,
    is_bitcode_shard: bool,
    pipelined_events_count: usize,
    pipelined_rel_paths: HashSet<String>,
    pipelined_uploaded_confirmed: HashMap<String, u64>,
    active_pipelined: Option<ActivePipelinedRmeta>,
    bitcode_emits_count: usize,
    bitcode_emits_total_bytes: u64,
    bitcode_emitted_cgus: HashSet<String>,
    active_bitcode_emit: Option<ActiveBitcodeEmit>,
    transparent_dtlto: bool,
    dtlto_enabled: bool,
    active_dtlto_manifest: bool,
    active_dtlto_blob: bool,
}

pub struct VerifiedRustcOutputs {
    pub outcome: ExecutionOutcome,
    /// Large blobs to upload via host `OutputUploader` (with host-verified digests/files).
    pub blobs_to_upload: Vec<OutputUploadEntry>,
    /// Keeps any spilled host staging temp files alive until upload completes.
    pub _staging_guard: Option<tempfile::TempDir>,
}

impl HostOutputBlobReceiver {
    pub fn new(staging_dir: Option<PathBuf>) -> Self {
        Self {
            staging_dir,
            staging_dir_guard: None,
            next_spill_id: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            in_memory_bytes: 0,
            cumulative_bytes: 0,
            active_blob: None,
            received_blobs: HashMap::new(),
            is_bitcode_shard: false,
            pipelined_events_count: 0,
            pipelined_rel_paths: HashSet::new(),
            pipelined_uploaded_confirmed: HashMap::new(),
            active_pipelined: None,
            bitcode_emits_count: 0,
            bitcode_emits_total_bytes: 0,
            bitcode_emitted_cgus: HashSet::new(),
            active_bitcode_emit: None,
            transparent_dtlto: false,
            dtlto_enabled: false,
            active_dtlto_manifest: false,
            active_dtlto_blob: false,
        }
    }

    pub fn set_bitcode_shard(&mut self, enabled: bool) {
        self.is_bitcode_shard = enabled;
    }

    pub fn set_transparent_dtlto(&mut self, enabled: bool) {
        self.transparent_dtlto = enabled;
    }

    pub fn set_dtlto_enabled(&mut self, enabled: bool) {
        self.dtlto_enabled = enabled;
    }

    pub fn set_active_dtlto_manifest(&mut self, active: bool) {
        self.active_dtlto_manifest = active;
    }

    pub fn set_active_dtlto_blob(&mut self, active: bool) {
        self.active_dtlto_blob = active;
    }

    pub fn has_received_blob(&self, digest: &str) -> bool {
        self.received_blobs.contains_key(digest)
    }

    pub fn confirm_pipelined_upload(&mut self, digest: String, size_bytes: u64) {
        self.pipelined_uploaded_confirmed.insert(digest, size_bytes);
    }

    pub fn has_active_transfer(&self) -> bool {
        self.active_blob.is_some()
            || self.active_pipelined.is_some()
            || self.active_bitcode_emit.is_some()
            || self.active_dtlto_manifest
            || self.active_dtlto_blob
    }

    pub fn push_stdio_chunk(
        &mut self,
        is_stderr: bool,
        data: &[u8],
    ) -> Result<(), GuestProtocolViolation> {
        if data.is_empty() {
            return Err(GuestProtocolViolation::Policy(
                "guest sent empty RustcStdioChunk".to_string(),
            ));
        }
        if data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "guest RustcStdioChunk length {} exceeds max chunk size {}",
                data.len(),
                DEFAULT_GUEST_BLOB_CHUNK_BYTES
            )));
        }
        let target = if is_stderr {
            &mut self.stderr
        } else {
            &mut self.stdout
        };
        let next_len = target.len().checked_add(data.len()).ok_or_else(|| {
            GuestProtocolViolation::Policy("rustc stdio byte count overflow".to_string())
        })?;
        if next_len > MAX_RUSTC_STDIO_BYTES {
            let stream_name = if is_stderr { "stderr" } else { "stdout" };
            return Err(GuestProtocolViolation::Policy(format!(
                "rustc {stream_name} size {next_len} exceeds max {MAX_RUSTC_STDIO_BYTES} bytes"
            )));
        }
        target.extend_from_slice(data);
        Ok(())
    }

    pub fn begin_blob(
        &mut self,
        digest: String,
        is_executable: bool,
        declared_size: u64,
    ) -> Result<(), GuestProtocolViolation> {
        if self.has_active_transfer() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcOutputHeader before previous transfer finished".to_string(),
            ));
        }
        if self.received_blobs.len() >= MAX_EMIT_DIR_FILES {
            return Err(GuestProtocolViolation::Policy(format!(
                "guest output blob count exceeded max {MAX_EMIT_DIR_FILES}"
            )));
        }
        CasStore::validate_digest(&digest).map_err(|e| {
            GuestProtocolViolation::Policy(format!("invalid guest output blob digest: {e}"))
        })?;
        if self.received_blobs.contains_key(&digest) {
            return Err(GuestProtocolViolation::Policy(format!(
                "duplicate guest output blob digest {digest}"
            )));
        }
        let next_cumulative = self
            .cumulative_bytes
            .checked_add(declared_size)
            .ok_or_else(|| {
                GuestProtocolViolation::Policy(
                    "cumulative guest output byte count overflow".to_string(),
                )
            })?;
        if next_cumulative > MAX_EMIT_DIR_TOTAL_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "cumulative guest output size {next_cumulative} exceeds max {MAX_EMIT_DIR_TOTAL_BYTES} bytes"
            )));
        }

        if declared_size == 0 {
            if digest != EMPTY_BLAKE3_HEX {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest,
                    detail: format!(
                        "0-byte output blob must have empty BLAKE3 digest {EMPTY_BLAKE3_HEX}"
                    ),
                });
            }
            self.cumulative_bytes = next_cumulative;
            self.received_blobs.insert(
                digest,
                ReceivedBlob {
                    is_executable,
                    payload: ReceivedBlobPayload::Bytes(Vec::new()),
                },
            );
            return Ok(());
        }

        let next_in_memory = self.in_memory_bytes.checked_add(declared_size);
        let fits_inline = declared_size <= MAX_INLINE_OUTPUT_FILE_BYTES as u64
            && next_in_memory.is_some_and(|total| total <= MAX_INLINE_OUTPUT_TOTAL_BYTES as u64);

        let target = if fits_inline {
            self.in_memory_bytes = next_in_memory.expect("checked Some above");
            ActiveBlobTarget::Memory(Vec::with_capacity(declared_size as usize))
        } else {
            if self.staging_dir_guard.is_none() {
                let td = match &self.staging_dir {
                    Some(dir) => tempfile::TempDir::new_in(dir),
                    None => tempfile::TempDir::new(),
                }
                .map_err(|e| {
                    GuestProtocolViolation::Policy(format!(
                        "failed creating host output staging tempdir: {e}"
                    ))
                })?;
                self.staging_dir_guard = Some(td);
            }
            let spill_dir = self
                .staging_dir_guard
                .as_ref()
                .expect("initialized above")
                .path();
            let file_path = spill_dir.join(format!("blob-{}.bin", self.next_spill_id));
            self.next_spill_id = self.next_spill_id.saturating_add(1);
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&file_path)
                .map_err(|e| {
                    GuestProtocolViolation::Policy(format!(
                        "failed creating host staging file {}: {e}",
                        file_path.display()
                    ))
                })?;
            ActiveBlobTarget::Spilled {
                path: file_path,
                file,
            }
        };

        self.cumulative_bytes = next_cumulative;
        self.active_blob = Some(ActiveBlobState {
            digest,
            is_executable,
            declared_size,
            written_bytes: 0,
            hasher: blake3::Hasher::new(),
            target,
        });
        Ok(())
    }

    pub fn push_chunk(
        &mut self,
        data: &[u8],
        is_last: bool,
    ) -> Result<(), GuestProtocolViolation> {
        if self.active_blob.is_none() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcOutputChunk without active RustcOutputHeader".to_string(),
            ));
        }
        if data.is_empty() {
            self.active_blob = None;
            return Err(GuestProtocolViolation::Policy(
                "guest sent empty RustcOutputChunk".to_string(),
            ));
        }
        if data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
            self.active_blob = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "guest RustcOutputChunk length {} exceeds max chunk size {}",
                data.len(),
                DEFAULT_GUEST_BLOB_CHUNK_BYTES
            )));
        }

        let active = self.active_blob.as_mut().expect("checked Some above");
        let next_written = active
            .written_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                GuestProtocolViolation::Policy("output blob byte count overflow".to_string())
            })?;
        if next_written > active.declared_size {
            let declared = active.declared_size;
            self.active_blob = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "guest output blob bytes ({next_written}) exceeded declared size ({declared})"
            )));
        }
        if is_last && next_written != active.declared_size {
            let declared = active.declared_size;
            self.active_blob = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "guest output blob sent is_last=true at {next_written} bytes (declared {declared})"
            )));
        }

        match &mut active.target {
            ActiveBlobTarget::Memory(buf) => buf.extend_from_slice(data),
            ActiveBlobTarget::Spilled { path, file } => {
                if let Err(e) = file.write_all(data) {
                    let path_display = path.display().to_string();
                    self.active_blob = None;
                    return Err(GuestProtocolViolation::Policy(format!(
                        "failed writing host staging file {path_display}: {e}"
                    )));
                }
            }
        }
        active.hasher.update(data);
        active.written_bytes = next_written;

        if is_last {
            let active = self.active_blob.take().expect("checked Some above");
            let actual_digest = active.hasher.finalize().to_hex().to_string();
            if actual_digest != active.digest {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: active.digest,
                    detail: format!("host-computed BLAKE3 {actual_digest} does not match header"),
                });
            }
            let payload = match active.target {
                ActiveBlobTarget::Memory(buf) => ReceivedBlobPayload::Bytes(buf),
                ActiveBlobTarget::Spilled { path, mut file } => {
                    file.flush().map_err(|e| {
                        GuestProtocolViolation::Policy(format!(
                            "failed flushing host staging file {}: {e}",
                            path.display()
                        ))
                    })?;
                    // Drop the file descriptor immediately so up to 16384 spilled outputs never hit RLIMIT_NOFILE.
                    drop(file);
                    ReceivedBlobPayload::File {
                        path,
                        size_bytes: active.declared_size,
                    }
                }
            };
            self.received_blobs.insert(
                active.digest,
                ReceivedBlob {
                    is_executable: active.is_executable,
                    payload,
                },
            );
        }

        Ok(())
    }

    pub fn begin_pipelined_metadata(
        &mut self,
        hdr: RustcPipelinedMetadataHeader,
    ) -> Result<Option<VerifiedPipelinedMetadata>, GuestProtocolViolation> {
        if self.has_active_transfer() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcPipelinedMetadataHeader before previous transfer finished"
                    .to_string(),
            ));
        }
        if self.pipelined_events_count >= MAX_PIPELINED_METADATA_EVENTS {
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined metadata event count exceeded max {MAX_PIPELINED_METADATA_EVENTS}"
            )));
        }
        if hdr.json_artifact_line.len() > MAX_STDERR_LINE_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined json_artifact_line length {} exceeds max {MAX_STDERR_LINE_BYTES}",
                hdr.json_artifact_line.len()
            )));
        }
        if hdr.total_size_bytes > MAX_GUEST_PIPELINED_RMETA_BYTES as u64 {
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined .rmeta size {} exceeds max {MAX_GUEST_PIPELINED_RMETA_BYTES}",
                hdr.total_size_bytes
            )));
        }
        CasStore::validate_digest(&hdr.digest).map_err(|e| {
            GuestProtocolViolation::Policy(format!("invalid pipelined .rmeta digest: {e}"))
        })?;
        validate_output_rel_path(&hdr.rel_path)?;
        if !hdr.rel_path.ends_with(".rmeta") {
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined metadata rel_path {:?} must end with .rmeta",
                hdr.rel_path
            )));
        }
        if !self.pipelined_rel_paths.insert(hdr.rel_path.clone()) {
            return Err(GuestProtocolViolation::Policy(format!(
                "duplicate pipelined .rmeta rel_path {:?}",
                hdr.rel_path
            )));
        }

        if hdr.total_size_bytes == 0 {
            if hdr.digest != EMPTY_BLAKE3_HEX {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: hdr.digest,
                    detail: format!(
                        "0-byte pipelined .rmeta must have empty BLAKE3 digest {EMPTY_BLAKE3_HEX}"
                    ),
                });
            }
            self.pipelined_events_count += 1;
            return Ok(Some(VerifiedPipelinedMetadata {
                metadata: OutputFile {
                    rel_path: hdr.rel_path,
                    digest: hdr.digest,
                    size_bytes: 0,
                    is_executable: false,
                },
                json_artifact_line: hdr.json_artifact_line,
                raw_bytes: Vec::new(),
            }));
        }

        let prealloc = hdr
            .total_size_bytes
            .min(MAX_BITCODE_IN_MEMORY_BYTES as u64) as usize;
        self.active_pipelined = Some(ActivePipelinedRmeta {
            rel_path: hdr.rel_path,
            digest: hdr.digest,
            json_artifact_line: hdr.json_artifact_line,
            declared_size: hdr.total_size_bytes,
            written_bytes: 0,
            hasher: blake3::Hasher::new(),
            buf: Vec::with_capacity(prealloc),
        });
        Ok(None)
    }

    pub fn push_pipelined_chunk(
        &mut self,
        data: &[u8],
        is_last: bool,
    ) -> Result<Option<VerifiedPipelinedMetadata>, GuestProtocolViolation> {
        if self.active_pipelined.is_none() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcPipelinedMetadataChunk without active header".to_string(),
            ));
        }
        if data.is_empty() {
            self.active_pipelined = None;
            return Err(GuestProtocolViolation::Policy(
                "guest sent empty RustcPipelinedMetadataChunk".to_string(),
            ));
        }
        if data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
            self.active_pipelined = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "guest RustcPipelinedMetadataChunk length {} exceeds max chunk size {DEFAULT_GUEST_BLOB_CHUNK_BYTES}",
                data.len()
            )));
        }

        let active = self.active_pipelined.as_mut().expect("checked Some above");
        let next_written = active
            .written_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                GuestProtocolViolation::Policy("pipelined .rmeta byte count overflow".to_string())
            })?;
        if next_written > active.declared_size {
            let declared = active.declared_size;
            self.active_pipelined = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined .rmeta bytes ({next_written}) exceeded declared size ({declared})"
            )));
        }
        if is_last && next_written != active.declared_size {
            let declared = active.declared_size;
            self.active_pipelined = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "pipelined .rmeta sent is_last=true at {next_written} bytes (declared {declared})"
            )));
        }

        active.buf.extend_from_slice(data);
        active.hasher.update(data);
        active.written_bytes = next_written;

        if is_last {
            let active = self.active_pipelined.take().expect("checked Some above");
            let actual_digest = active.hasher.finalize().to_hex().to_string();
            if actual_digest != active.digest {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: active.digest,
                    detail: format!(
                        "host-computed BLAKE3 {actual_digest} does not match pipelined .rmeta header"
                    ),
                });
            }
            self.pipelined_events_count += 1;
            return Ok(Some(VerifiedPipelinedMetadata {
                metadata: OutputFile {
                    rel_path: active.rel_path,
                    digest: active.digest,
                    size_bytes: active.declared_size,
                    is_executable: false,
                },
                json_artifact_line: active.json_artifact_line,
                raw_bytes: active.buf,
            }));
        }

        Ok(None)
    }

    pub fn begin_bitcode_emit(
        &mut self,
        hdr: RustcBitcodeCguEmitHeader,
    ) -> Result<(), GuestProtocolViolation> {
        if self.has_active_transfer() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcBitcodeCguEmitHeader before previous transfer finished".to_string(),
            ));
        }
        if self.bitcode_emits_count >= MAX_WATCHED_BITCODE_CGUS {
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode emit count exceeded max {MAX_WATCHED_BITCODE_CGUS}"
            )));
        }
        if !validate_bitcode_cgu_id(&hdr.cgu_id) {
            return Err(GuestProtocolViolation::Policy(format!(
                "invalid bitcode emit cgu_id {:?}",
                hdr.cgu_id
            )));
        }
        if self.bitcode_emitted_cgus.contains(&hdr.cgu_id) {
            return Err(GuestProtocolViolation::Policy(format!(
                "duplicate bitcode emit cgu_id {:?}",
                hdr.cgu_id
            )));
        }
        CasStore::validate_digest(&hdr.bc_digest).map_err(|e| {
            GuestProtocolViolation::Policy(format!("invalid bitcode emit digest: {e}"))
        })?;
        if hdr.bc_raw_size == 0 || hdr.bc_raw_size > MAX_BITCODE_INPUT_BYTES as u64 {
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode emit size {} outside 1..={MAX_BITCODE_INPUT_BYTES}",
                hdr.bc_raw_size
            )));
        }
        let next_total = self
            .bitcode_emits_total_bytes
            .checked_add(hdr.bc_raw_size)
            .ok_or_else(|| {
                GuestProtocolViolation::Policy("bitcode emits cumulative byte overflow".to_string())
            })?;
        if next_total > MAX_BITCODE_EMITS_TOTAL_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode emits cumulative size {next_total} exceeds max {MAX_BITCODE_EMITS_TOTAL_BYTES} bytes"
            )));
        }

        let target = if hdr.bc_raw_size > MAX_BITCODE_IN_MEMORY_BYTES as u64 {
            let file = match &self.staging_dir {
                Some(dir) => tempfile::NamedTempFile::new_in(dir),
                None => tempfile::NamedTempFile::new(),
            }
            .map_err(|e| {
                GuestProtocolViolation::Policy(format!(
                    "failed creating host bitcode spill file: {e}"
                ))
            })?;
            ActiveBitcodeTarget::Spilled(file)
        } else {
            ActiveBitcodeTarget::Memory(Vec::with_capacity(hdr.bc_raw_size as usize))
        };

        self.bitcode_emitted_cgus.insert(hdr.cgu_id.clone());
        self.active_bitcode_emit = Some(ActiveBitcodeEmit {
            cgu_id: hdr.cgu_id,
            bc_digest: hdr.bc_digest,
            declared_size: hdr.bc_raw_size,
            written_bytes: 0,
            hasher: blake3::Hasher::new(),
            target,
        });
        Ok(())
    }

    pub fn push_bitcode_emit_chunk(
        &mut self,
        data: &[u8],
        is_last: bool,
    ) -> Result<Option<VerifiedBitcodeEmit>, GuestProtocolViolation> {
        if self.active_bitcode_emit.is_none() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcBitcodeCguEmitChunk without active header".to_string(),
            ));
        }
        if data.is_empty() {
            self.active_bitcode_emit = None;
            return Err(GuestProtocolViolation::Policy(
                "guest sent empty RustcBitcodeCguEmitChunk".to_string(),
            ));
        }
        if data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
            self.active_bitcode_emit = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "guest RustcBitcodeCguEmitChunk length {} exceeds max chunk size {DEFAULT_GUEST_BLOB_CHUNK_BYTES}",
                data.len()
            )));
        }

        let active = self
            .active_bitcode_emit
            .as_mut()
            .expect("checked Some above");
        let next_written = active
            .written_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                GuestProtocolViolation::Policy("bitcode emit byte count overflow".to_string())
            })?;
        if next_written > active.declared_size {
            let declared = active.declared_size;
            self.active_bitcode_emit = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode emit bytes ({next_written}) exceeded declared size ({declared})"
            )));
        }
        if is_last && next_written != active.declared_size {
            let declared = active.declared_size;
            self.active_bitcode_emit = None;
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode emit sent is_last=true at {next_written} bytes (declared {declared})"
            )));
        }

        match &mut active.target {
            ActiveBitcodeTarget::Memory(buf) => buf.extend_from_slice(data),
            ActiveBitcodeTarget::Spilled(file) => {
                if let Err(e) = file.write_all(data) {
                    self.active_bitcode_emit = None;
                    return Err(GuestProtocolViolation::Policy(format!(
                        "failed writing host bitcode spill file: {e}"
                    )));
                }
            }
        }
        active.hasher.update(data);
        active.written_bytes = next_written;

        if is_last {
            let active = self.active_bitcode_emit.take().expect("checked Some above");
            let actual_digest = active.hasher.finalize().to_hex().to_string();
            if actual_digest != active.bc_digest {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: active.bc_digest,
                    detail: format!(
                        "host-computed BLAKE3 {actual_digest} does not match bitcode emit header"
                    ),
                });
            }
            let payload = match active.target {
                ActiveBitcodeTarget::Memory(buf) => {
                    if !is_llvm_bitcode_bytes(&buf) {
                        return Err(GuestProtocolViolation::Policy(format!(
                            "bitcode emit for CGU {:?} is not valid LLVM bitcode",
                            active.cgu_id
                        )));
                    }
                    VerifiedBitcodePayload::Bytes(buf)
                }
                ActiveBitcodeTarget::Spilled(mut file) => {
                    file.flush().map_err(|e| {
                        GuestProtocolViolation::Policy(format!(
                            "failed flushing host bitcode spill file: {e}"
                        ))
                    })?;
                    let valid_magic =
                        is_llvm_bitcode_reader(file.as_file_mut(), 0, active.declared_size)
                            .map_err(|e| {
                                GuestProtocolViolation::Policy(format!(
                                    "failed checking spilled bitcode magic for CGU {:?}: {e}",
                                    active.cgu_id
                                ))
                            })?;
                    if !valid_magic {
                        return Err(GuestProtocolViolation::Policy(format!(
                            "spilled bitcode emit for CGU {:?} is not valid LLVM bitcode",
                            active.cgu_id
                        )));
                    }
                    VerifiedBitcodePayload::TempFile {
                        file,
                        size_bytes: active.declared_size,
                    }
                }
            };
            self.bitcode_emits_count += 1;
            self.bitcode_emits_total_bytes = self
                .bitcode_emits_total_bytes
                .checked_add(active.declared_size)
                .ok_or_else(|| {
                    GuestProtocolViolation::Policy(
                        "bitcode emits cumulative byte overflow".to_string(),
                    )
                })?;
            return Ok(Some(VerifiedBitcodeEmit {
                cgu_id: active.cgu_id,
                bc_digest: active.bc_digest,
                bc_raw_size: active.declared_size,
                payload,
            }));
        }

        Ok(None)
    }

    pub fn finish_and_verify_rustc(
        mut self,
        done: RustcJobDone,
        spec: &HostRustcVerifySpec,
    ) -> Result<VerifiedRustcOutputs, GuestProtocolViolation> {
        if done.error_or_fallback_reason.len() > MAX_GUEST_ERROR_REASON_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "guest error_or_fallback_reason length {} exceeds max {}",
                done.error_or_fallback_reason.len(),
                MAX_GUEST_ERROR_REASON_BYTES
            )));
        }
        if let Some(ref telem) = done.dtlto_telemetry
            && telem.fallback_reason.len() > MAX_GUEST_ERROR_REASON_BYTES
        {
            return Err(GuestProtocolViolation::Policy(format!(
                "guest dtlto_telemetry fallback_reason length {} exceeds max {}",
                telem.fallback_reason.len(),
                MAX_GUEST_ERROR_REASON_BYTES
            )));
        }

        let outcome_kind = RustcOutcomeKind::try_from(done.outcome_kind).map_err(|_| {
            GuestProtocolViolation::Policy(format!(
                "unknown RustcOutcomeKind value {}",
                done.outcome_kind
            ))
        })?;

        match outcome_kind {
            RustcOutcomeKind::ExecutionError => Ok(VerifiedRustcOutputs {
                outcome: ExecutionOutcome::ExecutionError(done.error_or_fallback_reason),
                blobs_to_upload: Vec::new(),
                _staging_guard: None,
            }),
            RustcOutcomeKind::LinkFallback => {
                if self.has_active_transfer()
                    || !self.received_blobs.is_empty()
                    || !done.outputs.is_empty()
                {
                    return Err(GuestProtocolViolation::Policy(
                        "LinkFallback must not include output blobs or manifest entries"
                            .to_string(),
                    ));
                }
                if done.missing_native_libs.len() > MAX_MISSING_NATIVE_LIBS {
                    return Err(GuestProtocolViolation::Policy(format!(
                        "missing_native_libs count {} exceeds max {}",
                        done.missing_native_libs.len(),
                        MAX_MISSING_NATIVE_LIBS
                    )));
                }
                for lib in &done.missing_native_libs {
                    let component = lib
                        .strip_prefix("framework:")
                        .or_else(|| lib.strip_prefix(':'))
                        .unwrap_or(lib.as_str());
                    if !is_valid_missing_native_lib_component(component) {
                        return Err(GuestProtocolViolation::Policy(format!(
                            "invalid missing_native_libs entry {lib:?}"
                        )));
                    }
                }
                Ok(VerifiedRustcOutputs {
                    outcome: ExecutionOutcome::LinkFallback {
                        reason: done.error_or_fallback_reason,
                        missing_native_libs: done.missing_native_libs,
                    },
                    blobs_to_upload: Vec::new(),
                    _staging_guard: None,
                })
            }
            RustcOutcomeKind::Completed => {
                if self.has_active_transfer() {
                    return Err(GuestProtocolViolation::Policy(
                        "incomplete output/pipelined/bitcode/dtlto stream at RustcJobDone"
                            .to_string(),
                    ));
                }
                let dtlto_fallback = self.transparent_dtlto && done.dtlto_fallback;
                let dtlto_telemetry = if self.dtlto_enabled {
                    done.dtlto_telemetry.map(|mut t| {
                        t.fallback_reason = crate::telemetry::scrub_secrets_and_paths(
                            &t.fallback_reason,
                            &[],
                            crate::telemetry::MAX_REASON_STR_BYTES,
                        );
                        t.prelink_miss_reason = scrub_dtlto_ascii_128(&t.prelink_miss_reason);
                        t.jobs = 0;
                        t.hits = 0;
                        t.misses = 0;
                        t.coord_head_ms = 0;
                        t.fleet_compute_ms = 0;
                        t.slowest_task_ms = 0;
                        t.slowest_bc_name.clear();
                        t
                    })
                } else {
                    None
                };
                if done.exit_code != 0 {
                    if !done.outputs.is_empty() || !self.received_blobs.is_empty() {
                        return Err(GuestProtocolViolation::Policy(
                            "non-zero rustc exit must not include output blobs or manifest entries"
                                .to_string(),
                        ));
                    }
                    return Ok(VerifiedRustcOutputs {
                        outcome: ExecutionOutcome::Completed {
                            result: ActionResult {
                                exit_code: done.exit_code,
                                stdout: self.stdout,
                                stderr: self.stderr,
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            },
                            inline_outputs: Vec::new(),
                            dtlto_fallback,
                            dtlto_telemetry,
                            fast_rmeta_mismatch: false,
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }

                validate_output_manifest_and_blobs(
                    &done.outputs,
                    &self.received_blobs,
                    &self.pipelined_uploaded_confirmed,
                )?;

                if spec.link_mode == LinkMode::WorkerNativeLibc && spec.guest_glibc.is_none() {
                    return Ok(VerifiedRustcOutputs {
                        outcome: ExecutionOutcome::LinkFallback {
                            reason: "guest glibc version unknown for native linking".to_string(),
                            missing_native_libs: Vec::new(),
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }

                let is_darwin_sysroot = spec.link_mode == LinkMode::ClientVirtualSysroot
                    && is_darwin_target(&spec.target_triple);
                let is_msvc_sysroot = spec.link_mode == LinkMode::ClientVirtualSysroot
                    && is_windows_msvc_target(&spec.target_triple);
                let leak_needles = PathLeakNeedles::canonical_bwrap();
                let mut path_leaks = CanonicalPathLeaks::default();
                let mut saw_valid_macho_exe = false;
                let mut saw_valid_pe_image = false;
                let mut saw_dsym_dwarf = false;
                let mut elf_glibc_tracker = ElfGlibcTracker::default();
                let mut output_delta_tags: HashMap<String, (bool, String)> =
                    HashMap::with_capacity(done.outputs.len());

                for output in &done.outputs {
                    let rel_path = &output.rel_path;
                    let is_depfile = rel_path.ends_with(".d");
                    if spec.expects_darwin_dsym
                        && rel_path.contains(".dSYM/Contents/Resources/DWARF/")
                    {
                        saw_dsym_dwarf = true;
                    }
                    let is_macho_exe_candidate = is_darwin_sysroot
                        && !is_depfile
                        && !rel_path.ends_with(".rmeta")
                        && !rel_path.ends_with(".rlib")
                        && !rel_path.contains(".dSYM/");
                    let is_pe_image_candidate =
                        is_msvc_sysroot && is_msvc_pe_image_candidate(rel_path);
                    let should_scan_leak = !is_depfile
                        && !rel_path.ends_with(".rmeta")
                        && !crate::stub::is_dwo_output(rel_path)
                        && !(is_darwin_sysroot && rel_path.contains(".dSYM/"))
                        && !(is_msvc_sysroot && is_msvc_skip_leak_scan_ext(rel_path))
                        && !path_leaks.both();

                    let Some(blob) = self.received_blobs.get(&output.digest) else {
                        continue;
                    };

                    if self.is_bitcode_shard && rel_path.ends_with(".rlib") {
                        match &blob.payload {
                            ReceivedBlobPayload::Bytes(data) => {
                                let mut cursor = std::io::Cursor::new(data);
                                verify_rlib_has_no_bitcode_members(
                                    &mut cursor,
                                    data.len() as u64,
                                    rel_path,
                                )?;
                            }
                            ReceivedBlobPayload::File { path, size_bytes } => {
                                let mut file = File::open(path).map_err(|e| {
                                    GuestProtocolViolation::Policy(format!(
                                        "failed reopening host staged .rlib {}: {e}",
                                        path.display()
                                    ))
                                })?;
                                verify_rlib_has_no_bitcode_members(&mut file, *size_bytes, rel_path)?;
                            }
                        }
                    }

                    let mut is_linked_binary = false;
                    if let Some(early_outcome) = inspect_output_binary_and_leaks(
                        rel_path,
                        blob,
                        spec,
                        is_darwin_sysroot,
                        is_msvc_sysroot,
                        is_macho_exe_candidate,
                        is_pe_image_candidate,
                        should_scan_leak,
                        &leak_needles,
                        &mut path_leaks,
                        &mut saw_valid_macho_exe,
                        &mut saw_valid_pe_image,
                        &mut elf_glibc_tracker,
                        &mut is_linked_binary,
                    )? {
                        return Ok(VerifiedRustcOutputs {
                            outcome: early_outcome,
                            blobs_to_upload: Vec::new(),
                            _staging_guard: None,
                        });
                    }
                    output_delta_tags
                        .entry(output.digest.clone())
                        .and_modify(|(existing_linked, existing_rel)| {
                            if !*existing_linked && is_linked_binary {
                                *existing_linked = true;
                                *existing_rel = rel_path.clone();
                            }
                        })
                        .or_insert_with(|| (is_linked_binary, rel_path.clone()));
                }

                if is_darwin_sysroot && !saw_valid_macho_exe {
                    return Ok(VerifiedRustcOutputs {
                        outcome: ExecutionOutcome::LinkFallback {
                            reason:
                                "Darwin ClientVirtualSysroot link produced no valid ARM64 Mach-O executable"
                                    .to_string(),
                            missing_native_libs: Vec::new(),
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }
                if is_msvc_sysroot && !saw_valid_pe_image {
                    return Ok(VerifiedRustcOutputs {
                        outcome: ExecutionOutcome::LinkFallback {
                            reason:
                                "Windows MSVC ClientVirtualSysroot link produced no valid PE32+ AMD64 image"
                                    .to_string(),
                            missing_native_libs: Vec::new(),
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }
                if spec.expects_darwin_dsym && !saw_dsym_dwarf {
                    return Ok(VerifiedRustcOutputs {
                        outcome: ExecutionOutcome::LinkFallback {
                            reason: "Darwin packed split-debuginfo link produced no .dSYM DWARF bundle"
                                .to_string(),
                            missing_native_libs: Vec::new(),
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }

                let mut seen_digests = HashSet::new();
                let mut inline_outputs = Vec::new();
                let mut inline_total_bytes = 0usize;
                let mut blobs_to_upload = Vec::new();
                let mut needs_staging_guard = false;

                for output in &done.outputs {
                    if !seen_digests.insert(output.digest.clone()) {
                        continue;
                    }
                    let Some(blob) = self.received_blobs.remove(&output.digest) else {
                        continue;
                    };
                    match blob.payload {
                        ReceivedBlobPayload::Bytes(data) => {
                            if inline_outputs.len() < MAX_INLINE_OUTPUT_BLOBS
                                && data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
                                && inline_total_bytes.saturating_add(data.len())
                                    <= MAX_INLINE_OUTPUT_TOTAL_BYTES
                            {
                                inline_total_bytes += data.len();
                                inline_outputs
                                    .push(encode_inline_blob(output.digest.clone(), data));
                            } else {
                                blobs_to_upload.push(OutputUploadEntry {
                                    digest: output.digest.clone(),
                                    is_executable: blob.is_executable,
                                    is_linked_binary: false,
                                    rel_path: String::new(),
                                    payload: OutputUploadPayload::Bytes(data),
                                });
                            }
                        }
                        ReceivedBlobPayload::File { path, size_bytes } => {
                            needs_staging_guard = true;
                            let (is_linked_binary, rel_path) = output_delta_tags
                                .remove(&output.digest)
                                .unwrap_or((false, output.rel_path.clone()));
                            blobs_to_upload.push(OutputUploadEntry {
                                digest: output.digest.clone(),
                                is_executable: blob.is_executable,
                                is_linked_binary,
                                rel_path,
                                payload: OutputUploadPayload::File { path, size_bytes },
                            });
                        }
                    }
                }

                let linked_glibc = match spec.link_mode {
                    LinkMode::WorkerNativeLibc => elf_glibc_tracker.resolve(spec.guest_glibc),
                    LinkMode::ClientVirtualSysroot => {
                        elf_glibc_tracker.resolve(spec.client_sysroot_glibc)
                    }
                    LinkMode::None | LinkMode::SelfContained => None,
                };

                Ok(VerifiedRustcOutputs {
                    outcome: ExecutionOutcome::Completed {
                        result: ActionResult {
                            exit_code: 0,
                            stdout: self.stdout,
                            stderr: self.stderr,
                            outputs: done.outputs,
                            linked_glibc,
                            orig_compile_ms: 0,
                            orig_worker_speed_score: 0.0,
                            embeds_canonical_src_path: path_leaks.embeds_src,
                            embeds_canonical_out_path: path_leaks.embeds_out,
                        },
                        inline_outputs,
                        dtlto_fallback,
                        dtlto_telemetry,
                        fast_rmeta_mismatch: false,
                    },
                    blobs_to_upload,
                    _staging_guard: if needs_staging_guard {
                        self.staging_dir_guard.take()
                    } else {
                        None
                    },
                })
            }
        }
    }
}

fn validate_output_rel_path(rel_path: &str) -> Result<(), GuestProtocolViolation> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_OUTPUT_REL_PATH_BYTES
        || rel_path.contains('\0')
        || rel_path.contains('\\')
    {
        return Err(GuestProtocolViolation::Policy(format!(
            "invalid output rel_path: {rel_path:?}"
        )));
    }
    if rel_path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(GuestProtocolViolation::Policy(format!(
            "output rel_path contains empty segment, '.', or '..': {rel_path:?}"
        )));
    }
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(GuestProtocolViolation::Policy(format!(
                "non-normal component in output rel_path: {rel_path:?}"
            )));
        }
    }
    Ok(())
}

fn validate_output_manifest_and_blobs(
    outputs: &[crate::proto::OutputFile],
    received_blobs: &HashMap<String, ReceivedBlob>,
    pipelined_uploaded_confirmed: &HashMap<String, u64>,
) -> Result<(), GuestProtocolViolation> {
    if outputs.len() > MAX_EMIT_DIR_FILES {
        return Err(GuestProtocolViolation::Policy(format!(
            "output manifest length {} exceeds max {MAX_EMIT_DIR_FILES}",
            outputs.len()
        )));
    }

    let mut seen_rel_paths = HashSet::with_capacity(outputs.len());
    let mut ancestor_dirs: HashSet<&str> = HashSet::new();
    let mut total_bytes: u64 = 0;

    for output in outputs {
        validate_output_rel_path(&output.rel_path)?;
        if !seen_rel_paths.insert(output.rel_path.as_str()) {
            return Err(GuestProtocolViolation::Policy(format!(
                "duplicate output rel_path {:?}",
                output.rel_path
            )));
        }
        for (idx, b) in output.rel_path.bytes().enumerate() {
            if b == b'/' {
                ancestor_dirs.insert(&output.rel_path[..idx]);
            }
        }
        if ancestor_dirs.len() > MAX_EMIT_DIR_DIRS {
            return Err(GuestProtocolViolation::Policy(format!(
                "output directory count exceeded max {MAX_EMIT_DIR_DIRS}"
            )));
        }
        total_bytes = total_bytes.checked_add(output.size_bytes).ok_or_else(|| {
            GuestProtocolViolation::Policy("output manifest size_bytes sum overflow".to_string())
        })?;
        if total_bytes > MAX_EMIT_DIR_TOTAL_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "output manifest total size {total_bytes} exceeds max {MAX_EMIT_DIR_TOTAL_BYTES} bytes"
            )));
        }
    }

    for output in outputs {
        if ancestor_dirs.contains(output.rel_path.as_str()) {
            return Err(GuestProtocolViolation::Policy(format!(
                "output path collision: {:?} is both a file and an ancestor directory",
                output.rel_path
            )));
        }
    }

    let mut referenced_from_received: HashSet<&str> = HashSet::new();
    for output in outputs {
        if let Some(blob) = received_blobs.get(&output.digest) {
            let actual_size = blob.size_bytes();
            if actual_size != output.size_bytes {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: output.digest.clone(),
                    detail: format!(
                        "output {:?} declares size {} bytes, but streamed blob is {} bytes",
                        output.rel_path, output.size_bytes, actual_size
                    ),
                });
            }
            if blob.is_executable != output.is_executable {
                return Err(GuestProtocolViolation::IntegrityMismatch {
                    digest: output.digest.clone(),
                    detail: format!(
                        "output {:?} declares is_executable={}, but streamed blob header had is_executable={}",
                        output.rel_path, output.is_executable, blob.is_executable
                    ),
                });
            }
            referenced_from_received.insert(output.digest.as_str());
        } else if !output.is_executable
            && output.rel_path.ends_with(".rmeta")
            && pipelined_uploaded_confirmed.get(&output.digest) == Some(&output.size_bytes)
        {
            // Satisfied via verified host pipelined .rmeta upload to CAS.
        } else {
            return Err(GuestProtocolViolation::IntegrityMismatch {
                digest: output.digest.clone(),
                detail: format!(
                    "output {:?} references blob that was not streamed by guest",
                    output.rel_path
                ),
            });
        }
    }

    if referenced_from_received.len() != received_blobs.len() {
        return Err(GuestProtocolViolation::Policy(format!(
            "guest streamed {} output blob(s), but manifest referenced only {}",
            received_blobs.len(),
            referenced_from_received.len()
        )));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn inspect_output_binary_and_leaks(
    rel_path: &str,
    blob: &ReceivedBlob,
    spec: &HostRustcVerifySpec,
    is_darwin_sysroot: bool,
    is_msvc_sysroot: bool,
    is_macho_exe_candidate: bool,
    is_pe_image_candidate: bool,
    should_scan_leak: bool,
    leak_needles: &PathLeakNeedles,
    path_leaks: &mut CanonicalPathLeaks,
    saw_valid_macho_exe: &mut bool,
    saw_valid_pe_image: &mut bool,
    elf_glibc_tracker: &mut ElfGlibcTracker,
    is_linked_binary_out: &mut bool,
) -> Result<Option<ExecutionOutcome>, GuestProtocolViolation> {
    *is_linked_binary_out = false;
    let check_elf = !is_darwin_sysroot
        && !is_msvc_sysroot
        && matches!(
            spec.link_mode,
            LinkMode::WorkerNativeLibc | LinkMode::ClientVirtualSysroot
        );

    match &blob.payload {
        ReceivedBlobPayload::Bytes(data) => {
            if is_macho_exe_candidate {
                if let Err(reason) = validate_macho_arm64_executable_header(data, data.len() as u64)
                {
                    return Ok(Some(ExecutionOutcome::LinkFallback {
                        reason: format!("invalid Darwin Mach-O output {rel_path}: {reason}"),
                        missing_native_libs: Vec::new(),
                    }));
                }
                *saw_valid_macho_exe = true;
            } else if is_pe_image_candidate {
                if let Err(reason) = validate_pe32plus_amd64_image_bytes(data) {
                    return Ok(Some(ExecutionOutcome::LinkFallback {
                        reason: format!("invalid Windows PE32+ output {rel_path}: {reason}"),
                        missing_native_libs: Vec::new(),
                    }));
                }
                *saw_valid_pe_image = true;
            } else if check_elf && is_elf_bytes(data) {
                if spec.enforce_os_dt_needed {
                    match check_native_elf_dt_needed(data) {
                        Ok(disallowed) if !disallowed.is_empty() => {
                            return Ok(Some(ExecutionOutcome::LinkFallback {
                                reason: format!(
                                    "disallowed DT_NEEDED in {rel_path}: {}",
                                    disallowed.join(", ")
                                ),
                                missing_native_libs: Vec::new(),
                            }));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            return Ok(Some(ExecutionOutcome::LinkFallback {
                                reason: format!(
                                    "failed to parse ELF DT_NEEDED in {rel_path}: {err}"
                                ),
                                missing_native_libs: Vec::new(),
                            }));
                        }
                    }
                } else if let Err(err) = parse_dt_needed(data) {
                    return Ok(Some(ExecutionOutcome::LinkFallback {
                        reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"),
                        missing_native_libs: Vec::new(),
                    }));
                }
                elf_glibc_tracker.record_result(&parse_max_glibc_version(data));
            }

            if should_scan_leak {
                path_leaks.merge(scan_bytes_for_canonical_path_leaks(data, leak_needles));
            }
        }
        ReceivedBlobPayload::File { path, size_bytes } => {
            let check_linked_binary_file = spec.link_mode != LinkMode::None
                && !crate::worker::executor::is_excluded_delta_artifact_path(rel_path);
            if !is_macho_exe_candidate
                && !is_pe_image_candidate
                && !check_elf
                && !check_linked_binary_file
                && !should_scan_leak
            {
                return Ok(None);
            }
            let mut file = File::open(path).map_err(|e| {
                GuestProtocolViolation::Policy(format!(
                    "failed reopening host staged output {}: {e}",
                    path.display()
                ))
            })?;

            let mut this_is_valid_macho_exe = false;
            let mut this_is_valid_pe_image = false;
            let mut this_is_elf_linked_image = false;
            if is_macho_exe_candidate {
                let mut header = [0u8; MACHO_HEADER_64_BYTES];
                let mut read = 0usize;
                while read < header.len() {
                    match file.read(&mut header[read..]) {
                        Ok(0) => break,
                        Ok(n) => read += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Ok(Some(ExecutionOutcome::ExecutionError(format!(
                                "failed reading output {}: {e}",
                                path.display()
                            ))));
                        }
                    }
                }
                if let Err(reason) =
                    validate_macho_arm64_executable_header(&header[..read], *size_bytes)
                {
                    return Ok(Some(ExecutionOutcome::LinkFallback {
                        reason: format!("invalid Darwin Mach-O output {rel_path}: {reason}"),
                        missing_native_libs: Vec::new(),
                    }));
                }
                *saw_valid_macho_exe = true;
                this_is_valid_macho_exe = true;
            } else if is_pe_image_candidate {
                if let Err(reason) = validate_pe32plus_amd64_image_file(&file, *size_bytes) {
                    return Ok(Some(ExecutionOutcome::LinkFallback {
                        reason: format!("invalid Windows PE32+ output {rel_path}: {reason}"),
                        missing_native_libs: Vec::new(),
                    }));
                }
                *saw_valid_pe_image = true;
                this_is_valid_pe_image = true;
            } else {
                if check_elf {
                    match inspect_opened_elf(&file, rel_path, path, spec.enforce_os_dt_needed) {
                        Ok(tracker) => elf_glibc_tracker.merge(tracker),
                        Err(outcome) => return Ok(Some(outcome)),
                    }
                }
                if !is_darwin_sysroot && !is_msvc_sysroot && check_linked_binary_file {
                    this_is_elf_linked_image =
                        crate::elf::is_elf_linked_image_from_file(&file).unwrap_or(false);
                }
            }
            *is_linked_binary_out = check_linked_binary_file
                && (this_is_valid_macho_exe || this_is_valid_pe_image || this_is_elf_linked_image);

            if should_scan_leak {
                path_leaks.merge(scan_file_for_canonical_path_leaks(
                    &file,
                    *size_bytes,
                    leak_needles,
                ));
            }
        }
    }

    Ok(None)
}

/// Host-side verifier for an untrusted guest's `RunClangJob` response:
/// - `Ok(Ok(outcome))`: verified `ClangCompileOutcome` (compile succeeded or returned non-zero compiler exit).
/// - `Ok(Err(reason))`: non-tainting semantic guest execution error (`!done.ok`, capped at `MAX_GUEST_ERROR_REASON_BYTES`).
/// - `Err(GuestProtocolViolation)`: hard VM teardown violation (oversized stdio/object, BLAKE3/size mismatch,
///   unexpected object on non-zero exit, missing/invalid ELF/Mach-O object header on exit 0).
pub fn verify_guest_clang_outcome(
    req: &crate::proto::ExecuteCRequest,
    done: ClangJobDone,
    object_bytes: Option<Vec<u8>>,
) -> Result<Result<ClangCompileOutcome, String>, GuestProtocolViolation> {
    if done.stdout.len() > MAX_C_OBJECT_STDIO_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "clang stdout length {} exceeds max {MAX_C_OBJECT_STDIO_BYTES}",
            done.stdout.len()
        )));
    }
    if done.stderr.len() > MAX_C_OBJECT_STDIO_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "clang stderr length {} exceeds max {MAX_C_OBJECT_STDIO_BYTES}",
            done.stderr.len()
        )));
    }
    if done.error.len() > MAX_GUEST_ERROR_REASON_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "clang error length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
            done.error.len()
        )));
    }

    if !done.ok {
        if done.has_object || object_bytes.is_some() {
            return Err(GuestProtocolViolation::Policy(
                "failed ClangJobDone (ok=false) must not carry an object payload".to_string(),
            ));
        }
        return Ok(Err(done.error));
    }

    if done.exit_code != 0 {
        if done.has_object || object_bytes.is_some() {
            return Err(GuestProtocolViolation::Policy(
                "non-zero ClangJobDone must not carry an object payload".to_string(),
            ));
        }
        return Ok(Ok(ClangCompileOutcome {
            exit_code: done.exit_code,
            stdout: done.stdout,
            stderr: done.stderr,
            object_bytes: None,
            embeds_canonical_path: false,
            duration_ms: done.duration_ms,
        }));
    }

    if !done.has_object {
        return Err(GuestProtocolViolation::Policy(
            "exit_code=0 ClangJobDone missing has_object=true".to_string(),
        ));
    }
    let Some(bytes) = object_bytes else {
        return Err(GuestProtocolViolation::Policy(
            "exit_code=0 ClangJobDone missing object bytes".to_string(),
        ));
    };
    let actual_len = bytes.len() as u64;
    if actual_len == 0 || actual_len > MAX_REMOTE_C_OBJECT_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "clang object size {actual_len} outside 1..={MAX_REMOTE_C_OBJECT_BYTES}"
        )));
    }
    if actual_len != done.object_total_bytes {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.object_blake3,
            detail: format!(
                "object byte length {actual_len} does not match declared {}",
                done.object_total_bytes
            ),
        });
    }
    let actual_digest = blake3::hash(&bytes).to_hex().to_string();
    if actual_digest != done.object_blake3 {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.object_blake3,
            detail: format!("host-computed BLAKE3 {actual_digest} does not match header"),
        });
    }
    if !is_valid_object_for_target(&bytes, &req.target_triple) {
        return Err(GuestProtocolViolation::Policy(format!(
            "guest clang output is not a valid object file for target {:?}",
            req.target_triple
        )));
    }

    let embeds_canonical_path = scan_bytes_for_canonical_path_leaks(
        &bytes,
        &PathLeakNeedles {
            src_needles: vec![CANONICAL_PREFIX.as_bytes().to_vec()],
            out_needles: Vec::new(),
        },
    )
    .embeds_src;

    Ok(Ok(ClangCompileOutcome {
        exit_code: 0,
        stdout: done.stdout,
        stderr: done.stderr,
        object_bytes: Some(bytes),
        embeds_canonical_path,
        duration_ms: done.duration_ms,
    }))
}

/// Streaming O(1)-RAM pure-Rust `!<arch>\n` member scanner ensuring no `.rcgu.o` member in a
/// bitcode Shard 0 `.rlib` still contains raw LLVM bitcode (or a Darwin bitcode wrapper).
pub fn verify_rlib_has_no_bitcode_members<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    total_len: u64,
    rel_path: &str,
) -> Result<(), GuestProtocolViolation> {
    use crate::worker::rlib_unpack::{ArScanError, scan_ar_members};

    scan_ar_members(reader, total_len, |r, member| {
        if member.name.ends_with(".rcgu.o") {
            let is_bc = is_llvm_bitcode_reader(r, member.payload_offset, member.payload_len)?;
            if is_bc {
                return Err(ArScanError::InvalidFormat(format!(
                    "bitcode shard .rlib {rel_path:?} contains uncompiled LLVM bitcode member {:?}",
                    member.name
                )));
            }
        }
        Ok(())
    })
    .map_err(|err| match err {
        ArScanError::ThinArchive => GuestProtocolViolation::Policy(format!(
            "thin archive not allowed for bitcode shard .rlib {rel_path:?}"
        )),
        ArScanError::InvalidFormat(msg) => {
            GuestProtocolViolation::Policy(format!("{msg} in .rlib {rel_path:?}"))
        }
        ArScanError::Io(e) => GuestProtocolViolation::Policy(format!(
            "failed reading .rlib {rel_path:?}: {e}"
        )),
    })
}

/// Host-side verifier for an untrusted guest's `RunBitcodeCguJob` response.
pub fn verify_guest_bitcode_outcome(
    target_triple: &str,
    done: BitcodeCguJobDone,
    object_bytes: Option<Vec<u8>>,
) -> Result<Result<VerifiedBitcodeObject, String>, GuestProtocolViolation> {
    if done.error.len() > MAX_GUEST_ERROR_REASON_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "bitcode error length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
            done.error.len()
        )));
    }

    if !done.ok {
        if done.obj_raw_size > 0 || !done.obj_digest.is_empty() || object_bytes.is_some() {
            return Err(GuestProtocolViolation::Policy(
                "failed BitcodeCguJobDone (ok=false) must not carry an object payload".to_string(),
            ));
        }
        return Ok(Err(done.error));
    }

    let Some(bytes) = object_bytes else {
        return Err(GuestProtocolViolation::Policy(
            "ok BitcodeCguJobDone missing object bytes".to_string(),
        ));
    };
    let actual_len = bytes.len() as u64;
    if actual_len == 0 || actual_len > MAX_BITCODE_OBJECT_BYTES as u64 {
        return Err(GuestProtocolViolation::Policy(format!(
            "bitcode object size {actual_len} outside 1..={MAX_BITCODE_OBJECT_BYTES}"
        )));
    }
    if actual_len != done.obj_raw_size {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.obj_digest,
            detail: format!(
                "object byte length {actual_len} does not match declared {}",
                done.obj_raw_size
            ),
        });
    }
    CasStore::validate_digest(&done.obj_digest).map_err(|e| {
        GuestProtocolViolation::Policy(format!("invalid bitcode object digest: {e}"))
    })?;
    let actual_digest = blake3::hash(&bytes).to_hex().to_string();
    if actual_digest != done.obj_digest {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.obj_digest,
            detail: format!("host-computed BLAKE3 {actual_digest} does not match header"),
        });
    }
    let target_opt = (!target_triple.is_empty()).then_some(target_triple);
    if !is_valid_bitcode_object_bytes(&bytes, target_opt) {
        return Err(GuestProtocolViolation::Policy(format!(
            "guest bitcode output is not a valid object file for target {target_triple:?}"
        )));
    }

    Ok(Ok(VerifiedBitcodeObject {
        obj_digest: done.obj_digest,
        obj_raw_size: done.obj_raw_size,
        obj_bytes: bytes,
        duration_ms: done.duration_ms,
    }))
}

/// Host-side verifier for an untrusted guest's `RunDtltoBackendJob` response.
pub fn verify_guest_dtlto_backend_outcome(
    done: &crate::guest_proto::DtltoBackendJobDone,
    obj_bytes: Vec<u8>,
    target_triple: &str,
) -> Result<
    Result<crate::worker::bwrap::BwrapDtltoOutput, crate::worker::bwrap::BwrapDtltoError>,
    GuestProtocolViolation,
> {
    if done.error.len() > MAX_GUEST_ERROR_REASON_BYTES {
        return Err(GuestProtocolViolation::Policy(format!(
            "dtlto backend error length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
            done.error.len()
        )));
    }
    if !done.ok && (done.obj_raw_size > 0 || !done.obj_digest.is_empty() || !obj_bytes.is_empty())
    {
        return Err(GuestProtocolViolation::Policy(
            "failed DtltoBackendJobDone (ok=false) must not carry an object payload".to_string(),
        ));
    }
    if done.ok && done.oom_killed {
        return Err(GuestProtocolViolation::Policy(
            "DtltoBackendJobDone cannot have both ok=true and oom_killed=true".to_string(),
        ));
    }

    if !done.ok {
        if done.oom_killed {
            return Ok(Err(crate::worker::bwrap::BwrapDtltoError::OomKilled {
                limit_bytes: done.oom_limit_bytes,
                stderr: done.error.clone(),
            }));
        }
        if done.error == "cancelled" {
            return Ok(Err(crate::worker::bwrap::BwrapDtltoError::Cancelled));
        }
        return Ok(Err(crate::worker::bwrap::BwrapDtltoError::Failed(
            anyhow::anyhow!("{}", done.error),
        )));
    }

    let actual_len = obj_bytes.len() as u64;
    if actual_len == 0 || actual_len > MAX_BITCODE_OBJECT_BYTES as u64 {
        return Err(GuestProtocolViolation::Policy(format!(
            "dtlto backend object size {actual_len} outside 1..={MAX_BITCODE_OBJECT_BYTES}"
        )));
    }
    if actual_len != done.obj_raw_size {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.obj_digest.clone(),
            detail: format!(
                "object byte length {actual_len} does not match declared {}",
                done.obj_raw_size
            ),
        });
    }
    CasStore::validate_digest(&done.obj_digest).map_err(|e| {
        GuestProtocolViolation::Policy(format!("invalid dtlto backend object digest: {e}"))
    })?;
    let actual_digest = blake3::hash(&obj_bytes).to_hex().to_string();
    if actual_digest != done.obj_digest {
        return Err(GuestProtocolViolation::IntegrityMismatch {
            digest: done.obj_digest.clone(),
            detail: format!("host-computed BLAKE3 {actual_digest} does not match header"),
        });
    }
    if !is_valid_object_for_target(&obj_bytes, target_triple) {
        return Err(GuestProtocolViolation::Policy(format!(
            "guest dtlto backend output is not a valid object file for target {target_triple:?}"
        )));
    }

    Ok(Ok(crate::worker::bwrap::BwrapDtltoOutput {
        obj_bytes,
        dwo_bytes: None,
        duration_ms: done.duration_ms,
    }))
}

fn scrub_dtlto_ascii_128(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let scrubbed =
        crate::telemetry::scrub_secrets_and_paths(raw, &[], crate::telemetry::MAX_REASON_STR_BYTES);
    scrubbed
        .chars()
        .filter(|&c| c.is_ascii_graphic() || c == ' ')
        .take(128)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{ExecuteCRequest, OutputFile};

    fn default_rustc_spec() -> HostRustcVerifySpec {
        HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: Some(GlibcVersion { major: 2, minor: 39 }),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        }
    }

    fn make_minimal_elf64_le_rel(e_machine: u16, rodata_payload: &[u8]) -> Vec<u8> {
        // Minimal valid ELF64 LE ET_REL with .shstrtab and .rodata so path_leak scanner inspects it.
        let shstrtab: &[u8] = b"\0.shstrtab\0.rodata\0";
        let ehdr_len = 64usize;
        let rodata_off = ehdr_len;
        let shstrtab_off = rodata_off + rodata_payload.len();
        let shdr_off = (shstrtab_off + shstrtab.len() + 7) & !7;
        let shnum = 3u16; // null, .rodata, .shstrtab
        let total_len = shdr_off + (shnum as usize) * 64;
        let mut buf = vec![0u8; total_len];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&shnum.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

        buf[rodata_off..rodata_off + rodata_payload.len()].copy_from_slice(rodata_payload);
        buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        // Section 1: .rodata (SHT_PROGBITS=1, SHF_ALLOC=2)
        let s1 = shdr_off + 64;
        buf[s1..s1 + 4].copy_from_slice(&11u32.to_le_bytes()); // ".rodata"
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s1 + 8..s1 + 16].copy_from_slice(&2u64.to_le_bytes()); // SHF_ALLOC
        buf[s1 + 24..s1 + 32].copy_from_slice(&(rodata_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(rodata_payload.len() as u64).to_le_bytes());

        // Section 2: .shstrtab (SHT_STRTAB=3)
        let s2 = shdr_off + 128;
        buf[s2..s2 + 4].copy_from_slice(&1u32.to_le_bytes()); // ".shstrtab"
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s2 + 24..s2 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        buf
    }

    fn make_minimal_elf64_le_exec_with_dt_needed(needed_lib: &str) -> Vec<u8> {
        // Minimal valid ELF64 LE ET_EXEC with PT_LOAD + PT_DYNAMIC + DT_NEEDED + DT_STRTAB.
        let mut dynstr = Vec::new();
        dynstr.push(0);
        let lib_off = dynstr.len() as u64;
        dynstr.extend_from_slice(needed_lib.as_bytes());
        dynstr.push(0);

        let ehdr_len = 64usize;
        let phdr_off = ehdr_len;
        let phnum = 2u16; // PT_LOAD, PT_DYNAMIC
        let phdr_total = (phnum as usize) * 56;
        let dyn_off = phdr_off + phdr_total;
        let dyn_entries = 4usize; // DT_STRTAB, DT_STRSZ, DT_NEEDED, DT_NULL
        let dyn_len = dyn_entries * 16;
        let dynstr_off = dyn_off + dyn_len;
        let total_len = dynstr_off + dynstr.len();
        let mut buf = vec![0u8; total_len];

        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&(phdr_off as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        // PT_LOAD covering [0..total_len] at vaddr 0
        let p0 = phdr_off;
        buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

        // PT_DYNAMIC
        let p1 = phdr_off + 56;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_len as u64).to_le_bytes());
        buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_len as u64).to_le_bytes());

        // Dynamic entries: DT_STRTAB(5), DT_STRSZ(10), DT_NEEDED(1), DT_NULL(0)
        let write_dyn = |buf: &mut [u8], idx: usize, tag: i64, val: u64| {
            let off = dyn_off + idx * 16;
            buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        };
        write_dyn(&mut buf, 0, 5, dynstr_off as u64);
        write_dyn(&mut buf, 1, 10, dynstr.len() as u64);
        write_dyn(&mut buf, 2, 1, lib_off);
        write_dyn(&mut buf, 3, 0, 0);
        buf[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);

        buf
    }

    #[test]
    fn rustc_verifier_rejects_digest_mismatch_oversized_stdio_path_traversal_unreferenced_blob_and_forged_leak_flag()
     {
        // 1. Tampered BLAKE3 digest -> IntegrityMismatch
        let mut r = HostOutputBlobReceiver::new(None);
        let payload = b"hello world".to_vec();
        let wrong_digest = "a".repeat(64);
        r.begin_blob(wrong_digest.clone(), false, payload.len() as u64)
            .unwrap();
        let err = r.push_chunk(&payload, true).unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::IntegrityMismatch { .. }));

        // 2. > 16 MiB chunked stdout -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let chunk = vec![b'x'; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
        let chunks_for_16mib = MAX_RUSTC_STDIO_BYTES / DEFAULT_GUEST_BLOB_CHUNK_BYTES;
        for _ in 0..chunks_for_16mib {
            r.push_stdio_chunk(false, &chunk).unwrap();
        }
        assert!(matches!(
            r.push_stdio_chunk(false, b"y"),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 3. ../escape rel_path -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let d = blake3::hash(b"ok").to_hex().to_string();
        r.begin_blob(d.clone(), false, 2).unwrap();
        r.push_chunk(b"ok", true).unwrap();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![OutputFile {
                rel_path: "../escape".to_string(),
                digest: d,
                size_bytes: 2,
                is_executable: false,
            }],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 1,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &default_rustc_spec()),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 4. > 16384 outputs -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(EMPTY_BLAKE3_HEX.to_string(), false, 0)
            .unwrap();
        let too_many: Vec<OutputFile> = (0..=MAX_EMIT_DIR_FILES)
            .map(|i| OutputFile {
                rel_path: format!("f_{i}.txt"),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                size_bytes: 0,
                is_executable: false,
            })
            .collect();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: too_many,
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 1,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &default_rustc_spec()),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 5. Duplicate blob -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(EMPTY_BLAKE3_HEX.to_string(), false, 0)
            .unwrap();
        assert!(matches!(
            r.begin_blob(EMPTY_BLAKE3_HEX.to_string(), false, 0),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 6. Unreferenced blob -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(EMPTY_BLAKE3_HEX.to_string(), false, 0)
            .unwrap();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: Vec::new(),
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 1,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &default_rustc_spec()),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 7. Invalid missing_native_libs -> Policy
        let r = HostOutputBlobReceiver::new(None);
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::LinkFallback as i32,
            exit_code: 1,
            outputs: Vec::new(),
            error_or_fallback_reason: "missing lib".to_string(),
            missing_native_libs: vec!["../bad".to_string()],
            duration_ms: 1,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &default_rustc_spec()),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 8. Host RAM spill above 1 MiB + fake .dSYM/ on Linux does NOT bypass leak scan
        let mut r = HostOutputBlobReceiver::new(None);
        // Create 5 blobs of 256 KiB each (1.25 MiB total > 1 MiB inline limit) -> 5th spills to disk!
        let mut outputs = Vec::new();
        for i in 0..5 {
            let mut data = vec![b'a' + i as u8; MAX_INLINE_OUTPUT_FILE_BYTES];
            if i == 4 {
                // Embed canonical src leak inside ELF .rodata under a fake .dSYM/ path on Linux!
                let elf = make_minimal_elf64_le_rel(62, b"/__shardc__/src/lib.rs\0");
                let mut padded = vec![0u8; MAX_INLINE_OUTPUT_FILE_BYTES + 16];
                padded[..elf.len()].copy_from_slice(&elf);
                data = padded;
            }
            let digest = blake3::hash(&data).to_hex().to_string();
            r.begin_blob(digest.clone(), false, data.len() as u64)
                .unwrap();
            r.push_chunk(&data, true).unwrap();
            outputs.push(OutputFile {
                rel_path: if i == 4 {
                    "foo.dSYM/Contents/Resources/DWARF/foo".to_string()
                } else {
                    format!("out_{i}.bin")
                },
                digest,
                size_bytes: data.len() as u64,
                is_executable: false,
            });
        }
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs,
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 12,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let verified = r
            .finish_and_verify_rustc(done, &default_rustc_spec())
            .unwrap();
        assert!(!verified.blobs_to_upload.is_empty());
        assert!(matches!(
            verified.blobs_to_upload[0].payload,
            OutputUploadPayload::File { .. }
        ));
        assert!(verified._staging_guard.is_some());
        match verified.outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert!(result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
                assert_eq!(inline_outputs.len(), 4);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn dwo_output_skips_canonical_path_leak_scan() {
        let mut r = HostOutputBlobReceiver::new(None);
        let small_dwo = b"DWO_LEAK:/__shardc__/src/lib.rs".to_vec();
        let small_digest = blake3::hash(&small_dwo).to_hex().to_string();
        r.begin_blob(small_digest.clone(), false, small_dwo.len() as u64)
            .unwrap();
        r.push_chunk(&small_dwo, true).unwrap();

        let mut large_dwo = vec![0u8; MAX_INLINE_OUTPUT_FILE_BYTES + 64];
        let leak_slice = b"/__shardc__/src/large.rs";
        large_dwo[..leak_slice.len()].copy_from_slice(leak_slice);
        let large_digest = blake3::hash(&large_dwo).to_hex().to_string();
        r.begin_blob(large_digest.clone(), false, large_dwo.len() as u64)
            .unwrap();
        r.push_chunk(&large_dwo, true).unwrap();

        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![
                OutputFile {
                    rel_path: "deps/demo.small.dwo".to_string(),
                    digest: small_digest,
                    size_bytes: small_dwo.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "deps/demo.large.dwo".to_string(),
                    digest: large_digest,
                    size_bytes: large_dwo.len() as u64,
                    is_executable: false,
                },
            ],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 4,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let verified = r
            .finish_and_verify_rustc(done, &default_rustc_spec())
            .unwrap();
        match verified.outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert!(!result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn rustc_verifier_enforces_elf_dt_needed_and_darwin_macho_header_on_host() {
        // 1. Disallowed ELF DT_NEEDED triggers LinkFallback on host
        let elf = make_minimal_elf64_le_exec_with_dt_needed("libcustom_disallowed.so.1");
        let digest = blake3::hash(&elf).to_hex().to_string();
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(digest.clone(), true, elf.len() as u64)
            .unwrap();
        r.push_chunk(&elf, true).unwrap();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![OutputFile {
                rel_path: "my_bin".to_string(),
                digest,
                size_bytes: elf.len() as u64,
                is_executable: true,
            }],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 5,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let spec = HostRustcVerifySpec {
            link_mode: LinkMode::WorkerNativeLibc,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: true,
        };
        let verified = r.finish_and_verify_rustc(done, &spec).unwrap();
        assert!(matches!(
            verified.outcome,
            ExecutionOutcome::LinkFallback { .. }
        ));

        // 2. Forged non-Mach-O Darwin executable (even with is_executable = false) triggers LinkFallback
        let fake_exe = b"#!/bin/sh\necho not macho\n".to_vec();
        let digest = blake3::hash(&fake_exe).to_hex().to_string();
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(digest.clone(), false, fake_exe.len() as u64)
            .unwrap();
        r.push_chunk(&fake_exe, true).unwrap();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![OutputFile {
                rel_path: "app".to_string(),
                digest,
                size_bytes: fake_exe.len() as u64,
                is_executable: false,
            }],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 5,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let darwin_spec = HostRustcVerifySpec {
            link_mode: LinkMode::ClientVirtualSysroot,
            target_triple: "aarch64-apple-darwin".to_string(),
            guest_glibc: None,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let verified = r.finish_and_verify_rustc(done, &darwin_spec).unwrap();
        assert!(matches!(
            verified.outcome,
            ExecutionOutcome::LinkFallback { .. }
        ));
    }

    #[test]
    fn clang_verifier_rejects_oversized_stdio_forged_object_header_and_detects_canonical_leak() {
        let req = ExecuteCRequest {
            protocol_version: 1,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: Vec::new(),
            preprocessed_digest: EMPTY_BLAKE3_HEX.to_string(),
            preprocessed_size_bytes: 0,
            inline_preprocessed: None,
            output_rel_path: "test.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        };

        // 1. > 64 KiB stderr -> Policy
        let oversized_done = ClangJobDone {
            ok: true,
            exit_code: 1,
            stdout: Vec::new(),
            stderr: vec![b'e'; MAX_C_OBJECT_STDIO_BYTES + 1],
            has_object: false,
            object_total_bytes: 0,
            object_blake3: String::new(),
            error: String::new(),
            duration_ms: 1,
        };
        assert!(matches!(
            verify_guest_clang_outcome(&req, oversized_done, None),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 2. Invalid ELF/Mach-O header on exit_code == 0 -> Policy
        let bad_obj = b"not an elf object at all".to_vec();
        let bad_digest = blake3::hash(&bad_obj).to_hex().to_string();
        let bad_obj_done = ClangJobDone {
            ok: true,
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: true,
            object_total_bytes: bad_obj.len() as u64,
            object_blake3: bad_digest,
            error: String::new(),
            duration_ms: 1,
        };
        assert!(matches!(
            verify_guest_clang_outcome(&req, bad_obj_done, Some(bad_obj)),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 3. Object on exit_code != 0 -> Policy
        let err_with_obj = ClangJobDone {
            ok: true,
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"syntax error".to_vec(),
            has_object: true,
            object_total_bytes: 4,
            object_blake3: "a".repeat(64),
            error: String::new(),
            duration_ms: 1,
        };
        assert!(matches!(
            verify_guest_clang_outcome(&req, err_with_obj, Some(vec![1, 2, 3, 4])),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 4. !done.ok -> Ok(Err(...)) (non-tainting)
        let semantic_err_done = ClangJobDone {
            ok: false,
            exit_code: -1,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: false,
            object_total_bytes: 0,
            object_blake3: String::new(),
            error: "bwrap spawn failed".to_string(),
            duration_ms: 1,
        };
        let res = verify_guest_clang_outcome(&req, semantic_err_done, None).unwrap();
        assert_eq!(res.unwrap_err(), "bwrap spawn failed");

        // 5. BLAKE3 mismatch -> IntegrityMismatch
        let valid_obj = make_minimal_elf64_le_rel(62, b"/__shardc__/foo.c\0");
        let mismatch_done = ClangJobDone {
            ok: true,
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: true,
            object_total_bytes: valid_obj.len() as u64,
            object_blake3: "f".repeat(64),
            error: String::new(),
            duration_ms: 1,
        };
        assert!(matches!(
            verify_guest_clang_outcome(&req, mismatch_done, Some(valid_obj.clone())),
            Err(GuestProtocolViolation::IntegrityMismatch { .. })
        ));

        // 6. Valid ELF64 ET_REL containing /__shardc__/ sets embeds_canonical_path = true
        let valid_digest = blake3::hash(&valid_obj).to_hex().to_string();
        let ok_done = ClangJobDone {
            ok: true,
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: true,
            object_total_bytes: valid_obj.len() as u64,
            object_blake3: valid_digest,
            error: String::new(),
            duration_ms: 9,
        };
        let outcome = verify_guest_clang_outcome(&req, ok_done, Some(valid_obj))
            .unwrap()
            .unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.embeds_canonical_path);
        assert!(outcome.object_bytes.is_some());
    }

    #[test]
    fn rustc_verifier_rejects_is_executable_mismatch_between_header_and_manifest() {
        let data = b"hello executable bit".to_vec();
        let digest = blake3::hash(&data).to_hex().to_string();
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_blob(digest.clone(), false, data.len() as u64)
            .unwrap();
        r.push_chunk(&data, true).unwrap();
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![OutputFile {
                rel_path: "tool".to_string(),
                digest,
                size_bytes: data.len() as u64,
                is_executable: true,
            }],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 1,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: None,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &spec),
            Err(GuestProtocolViolation::IntegrityMismatch { .. })
        ));
    }

    fn push_ar_member(archive: &mut Vec<u8>, name_field: &str, payload: &[u8]) {
        let mut hdr = [b' '; 60];
        let name_bytes = name_field.as_bytes();
        let copy_len = name_bytes.len().min(16);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        let size_str = format!("{}", payload.len());
        hdr[48..48 + size_str.len()].copy_from_slice(size_str.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(payload);
        if (payload.len() & 1) == 1 {
            archive.push(b'\n');
        }
    }

    fn make_darwin_bitcode_wrapper(offset: u32) -> Vec<u8> {
        let off = offset as usize;
        let mut buf = vec![0u8; off + 16];
        buf[0..4].copy_from_slice(&crate::worker::bitcode::LLVM_BITCODE_WRAPPER_MAGIC);
        buf[8..12].copy_from_slice(&offset.to_le_bytes());
        buf[off..off + 4].copy_from_slice(&crate::worker::bitcode::LLVM_BITCODE_MAGIC);
        buf
    }

    #[test]
    fn pipelined_metadata_verifier_enforces_rmeta_extension_size_cap_confirmation_and_non_zero_exit()
    {
        // 1. > MAX_GUEST_PIPELINED_RMETA_BYTES (64 MiB) -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let err = r
            .begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                rel_path: "libfoo.rmeta".to_string(),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                total_size_bytes: MAX_GUEST_PIPELINED_RMETA_BYTES as u64 + 1,
                json_artifact_line: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 2. Non-.rmeta -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let err = r
            .begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                rel_path: "libfoo.rlib".to_string(),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                total_size_bytes: 0,
                json_artifact_line: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 3. Duplicate path -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        assert!(
            r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                rel_path: "libfoo.rmeta".to_string(),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                total_size_bytes: 0,
                json_artifact_line: Vec::new(),
            })
            .unwrap()
            .is_some()
        );
        let err = r
            .begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                rel_path: "libfoo.rmeta".to_string(),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                total_size_bytes: 0,
                json_artifact_line: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 4. > 32 events -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        for i in 0..MAX_PIPELINED_METADATA_EVENTS {
            assert!(
                r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                    rel_path: format!("f_{i}.rmeta"),
                    digest: EMPTY_BLAKE3_HEX.to_string(),
                    total_size_bytes: 0,
                    json_artifact_line: Vec::new(),
                })
                .unwrap()
                .is_some()
            );
        }
        let err = r
            .begin_pipelined_metadata(RustcPipelinedMetadataHeader {
                rel_path: "overflow.rmeta".to_string(),
                digest: EMPTY_BLAKE3_HEX.to_string(),
                total_size_bytes: 0,
                json_artifact_line: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 5. BLAKE3 mismatch -> IntegrityMismatch
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
            rel_path: "bad.rmeta".to_string(),
            digest: "a".repeat(64),
            total_size_bytes: 5,
            json_artifact_line: Vec::new(),
        })
        .unwrap();
        let err = r.push_pipelined_chunk(b"hello", true).unwrap_err();
        assert!(matches!(
            err,
            GuestProtocolViolation::IntegrityMismatch { .. }
        ));

        // 6. Confirmed large pipelined .rmeta passes finish_and_verify_rustc without panicking
        let large_rmeta = vec![b'R'; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
        let large_digest = blake3::hash(&large_rmeta).to_hex().to_string();
        let large_len = large_rmeta.len() as u64;
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
            rel_path: "libcrate.rmeta".to_string(),
            digest: large_digest.clone(),
            total_size_bytes: large_len,
            json_artifact_line: br#"{"artifact":"libcrate.rmeta"}"#.to_vec(),
        })
        .unwrap();
        let verified_rmeta = r
            .push_pipelined_chunk(&large_rmeta, true)
            .unwrap()
            .expect("is_last should yield VerifiedPipelinedMetadata");
        assert_eq!(verified_rmeta.raw_bytes.len(), large_rmeta.len());
        r.confirm_pipelined_upload(large_digest.clone(), large_len);

        let rlib_bytes = b"not-empty-rlib".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        r.begin_blob(rlib_digest.clone(), false, rlib_bytes.len() as u64)
            .unwrap();
        r.push_chunk(&rlib_bytes, true).unwrap();

        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs: vec![
                OutputFile {
                    rel_path: "libcrate.rmeta".to_string(),
                    digest: large_digest.clone(),
                    size_bytes: large_len,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "libcrate.rlib".to_string(),
                    digest: rlib_digest,
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 10,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let verified = r
            .finish_and_verify_rustc(done.clone(), &default_rustc_spec())
            .unwrap();
        match verified.outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.outputs.len(), 2);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 7. Unconfirmed large .rmeta fails integrity
        let mut r = HostOutputBlobReceiver::new(None);
        r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
            rel_path: "libcrate.rmeta".to_string(),
            digest: large_digest.clone(),
            total_size_bytes: large_len,
            json_artifact_line: Vec::new(),
        })
        .unwrap();
        r.push_pipelined_chunk(&large_rmeta, true).unwrap();
        let err = r
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![OutputFile {
                        rel_path: "libcrate.rmeta".to_string(),
                        digest: large_digest,
                        size_bytes: large_len,
                        is_executable: false,
                    }],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 1,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &default_rustc_spec(),
            )
            .err()
            .expect("unconfirmed pipelined upload must fail");
        assert!(matches!(
            err,
            GuestProtocolViolation::IntegrityMismatch { .. }
        ));

        // 8. Pipelined .rmeta tolerated on exit_code != 0
        let mut r = HostOutputBlobReceiver::new(None);
        let small = b"rmeta-ok".to_vec();
        let small_digest = blake3::hash(&small).to_hex().to_string();
        r.begin_pipelined_metadata(RustcPipelinedMetadataHeader {
            rel_path: "liberr.rmeta".to_string(),
            digest: small_digest.clone(),
            total_size_bytes: small.len() as u64,
            json_artifact_line: Vec::new(),
        })
        .unwrap();
        r.push_pipelined_chunk(&small, true).unwrap();
        r.confirm_pipelined_upload(small_digest, small.len() as u64);
        let verified = r
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 1,
                    outputs: Vec::new(),
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 2,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &default_rustc_spec(),
            )
            .unwrap();
        assert!(matches!(
            verified.outcome,
            ExecutionOutcome::Completed {
                result: ActionResult { exit_code: 1, .. },
                ..
            }
        ));
    }

    #[test]
    fn bitcode_emit_and_rlib_verifier_rejects_forged_non_bitcode_darwin_wrapper_and_unrepacked_rlib()
    {
        // 1. Non-LLVM-bitcode .bc -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let not_bc = b"not llvm bitcode payload".to_vec();
        let not_bc_digest = blake3::hash(&not_bc).to_hex().to_string();
        r.begin_bitcode_emit(RustcBitcodeCguEmitHeader {
            cgu_id: "cgu0".to_string(),
            bc_digest: not_bc_digest,
            bc_raw_size: not_bc.len() as u64,
        })
        .unwrap();
        let err = r.push_bitcode_emit_chunk(&not_bc, true).unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 2. Valid Darwin bitcode wrapper accepted (both in-memory and spilled > 4 MiB TempFile)
        let mut r = HostOutputBlobReceiver::new(None);
        let darwin_small = make_darwin_bitcode_wrapper(20);
        let darwin_small_digest = blake3::hash(&darwin_small).to_hex().to_string();
        r.begin_bitcode_emit(RustcBitcodeCguEmitHeader {
            cgu_id: "darwin_small".to_string(),
            bc_digest: darwin_small_digest,
            bc_raw_size: darwin_small.len() as u64,
        })
        .unwrap();
        let emit_small = r
            .push_bitcode_emit_chunk(&darwin_small, true)
            .unwrap()
            .unwrap();
        assert!(matches!(
            emit_small.payload,
            VerifiedBitcodePayload::Bytes(_)
        ));

        let mut darwin_big = make_darwin_bitcode_wrapper(24);
        darwin_big.resize(MAX_BITCODE_IN_MEMORY_BYTES + 128, 0x55);
        let darwin_big_digest = blake3::hash(&darwin_big).to_hex().to_string();
        r.begin_bitcode_emit(RustcBitcodeCguEmitHeader {
            cgu_id: "darwin_big".to_string(),
            bc_digest: darwin_big_digest,
            bc_raw_size: darwin_big.len() as u64,
        })
        .unwrap();
        for chunk in darwin_big.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
            let is_last = std::ptr::eq(
                chunk.as_ptr().wrapping_add(chunk.len()),
                darwin_big.as_ptr().wrapping_add(darwin_big.len()),
            );
            if let Some(verified) = r.push_bitcode_emit_chunk(chunk, is_last).unwrap() {
                assert!(matches!(
                    verified.payload,
                    VerifiedBitcodePayload::TempFile { size_bytes, .. }
                        if size_bytes == darwin_big.len() as u64
                ));
            }
        }

        // 3. > 512 emits -> Policy
        let mut r = HostOutputBlobReceiver::new(None);
        let tiny_bc = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        let tiny_digest = blake3::hash(&tiny_bc).to_hex().to_string();
        for i in 0..MAX_WATCHED_BITCODE_CGUS {
            r.begin_bitcode_emit(RustcBitcodeCguEmitHeader {
                cgu_id: format!("cgu_{i}"),
                bc_digest: tiny_digest.clone(),
                bc_raw_size: tiny_bc.len() as u64,
            })
            .unwrap();
            assert!(r.push_bitcode_emit_chunk(&tiny_bc, true).unwrap().is_some());
        }
        let err = r
            .begin_bitcode_emit(RustcBitcodeCguEmitHeader {
                cgu_id: "cgu_overflow".to_string(),
                bc_digest: tiny_digest,
                bc_raw_size: tiny_bc.len() as u64,
            })
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        // 4. Thin archive !<thin>\n -> Policy
        let thin = b"!<thin>\n".to_vec();
        let mut cur = std::io::Cursor::new(&thin);
        assert!(matches!(
            verify_rlib_has_no_bitcode_members(&mut cur, thin.len() as u64, "libbad.rlib"),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 5. GNU long-name .rlib containing raw LLVM bitcode .rcgu.o -> Policy
        let mut gnu_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut gnu_rlib, "/", b"\0\0\0\0");
        push_ar_member(&mut gnu_rlib, "//", b"very_long_crate_name.rcgu.o/\n");
        push_ar_member(&mut gnu_rlib, "/0", &tiny_bc);
        let mut cur = std::io::Cursor::new(&gnu_rlib);
        assert!(matches!(
            verify_rlib_has_no_bitcode_members(&mut cur, gnu_rlib.len() as u64, "libgnu.rlib"),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 6. BSD #1/<len> .rlib containing Darwin bitcode wrapper .rcgu.o -> Policy
        let mut bsd_rlib = b"!<arch>\n".to_vec();
        let bsd_name = b"bsd_long_member_name.rcgu.o\0";
        let mut bsd_payload = bsd_name.to_vec();
        bsd_payload.extend_from_slice(&darwin_small);
        push_ar_member(
            &mut bsd_rlib,
            &format!("#1/{}", bsd_name.len()),
            &bsd_payload,
        );
        let mut cur = std::io::Cursor::new(&bsd_rlib);
        assert!(matches!(
            verify_rlib_has_no_bitcode_members(&mut cur, bsd_rlib.len() as u64, "libbsd.rlib"),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 7. Clean repacked .rlib (with odd-sized final ELF .rcgu.o without trailing EOF pad) -> Ok
        let elf_obj = make_minimal_elf64_le_rel(62, b"clean");
        let mut odd_elf_obj = elf_obj.clone();
        odd_elf_obj.push(0); // make length odd
        let mut clean_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut clean_rlib, "/", b"\0\0\0\0");
        // Manually append odd-sized final member WITHOUT trailing pad byte
        let mut hdr = [b' '; 60];
        hdr[..11].copy_from_slice(b"mod0.rcgu.o");
        let sz = format!("{}", odd_elf_obj.len());
        hdr[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        clean_rlib.extend_from_slice(&hdr);
        clean_rlib.extend_from_slice(&odd_elf_obj);
        let mut cur = std::io::Cursor::new(&clean_rlib);
        verify_rlib_has_no_bitcode_members(&mut cur, clean_rlib.len() as u64, "libclean.rlib")
            .unwrap();

        // Also verify finish_and_verify_rustc with set_bitcode_shard(true) rejects gnu_rlib and accepts clean_rlib
        let mut r_bad_rlib = HostOutputBlobReceiver::new(None);
        r_bad_rlib.set_bitcode_shard(true);
        let gnu_digest = blake3::hash(&gnu_rlib).to_hex().to_string();
        r_bad_rlib
            .begin_blob(gnu_digest.clone(), false, gnu_rlib.len() as u64)
            .unwrap();
        r_bad_rlib.push_chunk(&gnu_rlib, true).unwrap();
        let err = r_bad_rlib
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![OutputFile {
                        rel_path: "libgnu.rlib".to_string(),
                        digest: gnu_digest,
                        size_bytes: gnu_rlib.len() as u64,
                        is_executable: false,
                    }],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 1,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &default_rustc_spec(),
            )
            .err()
            .expect("unrepacked .rlib must fail finish_and_verify_rustc");
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));

        let mut r_clean_rlib = HostOutputBlobReceiver::new(None);
        r_clean_rlib.set_bitcode_shard(true);
        let clean_digest = blake3::hash(&clean_rlib).to_hex().to_string();
        r_clean_rlib
            .begin_blob(clean_digest.clone(), false, clean_rlib.len() as u64)
            .unwrap();
        r_clean_rlib.push_chunk(&clean_rlib, true).unwrap();
        let ok_rlib = r_clean_rlib
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![OutputFile {
                        rel_path: "libclean.rlib".to_string(),
                        digest: clean_digest,
                        size_bytes: clean_rlib.len() as u64,
                        is_executable: false,
                    }],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 1,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &default_rustc_spec(),
            )
            .unwrap();
        assert!(matches!(ok_rlib.outcome, ExecutionOutcome::Completed { .. }));

        // 8. verify_guest_bitcode_outcome checks BLAKE3, object validity, and !done.ok non-tainting
        let err_done = BitcodeCguJobDone {
            ok: false,
            error: "llvm failed".to_string(),
            obj_digest: String::new(),
            obj_raw_size: 0,
            duration_ms: 5,
        };
        assert_eq!(
            verify_guest_bitcode_outcome("x86_64-unknown-linux-gnu", err_done, None)
                .unwrap()
                .unwrap_err(),
            "llvm failed"
        );

        let elf_digest = blake3::hash(&elf_obj).to_hex().to_string();
        let bad_digest_done = BitcodeCguJobDone {
            ok: true,
            error: String::new(),
            obj_digest: "b".repeat(64),
            obj_raw_size: elf_obj.len() as u64,
            duration_ms: 5,
        };
        assert!(matches!(
            verify_guest_bitcode_outcome(
                "x86_64-unknown-linux-gnu",
                bad_digest_done,
                Some(elf_obj.clone())
            ),
            Err(GuestProtocolViolation::IntegrityMismatch { .. })
        ));

        let bad_obj = b"not-an-elf-object".to_vec();
        let bad_obj_digest = blake3::hash(&bad_obj).to_hex().to_string();
        let bad_obj_done = BitcodeCguJobDone {
            ok: true,
            error: String::new(),
            obj_digest: bad_obj_digest,
            obj_raw_size: bad_obj.len() as u64,
            duration_ms: 5,
        };
        assert!(matches!(
            verify_guest_bitcode_outcome("x86_64-unknown-linux-gnu", bad_obj_done, Some(bad_obj)),
            Err(GuestProtocolViolation::Policy(_))
        ));

        let ok_done = BitcodeCguJobDone {
            ok: true,
            error: String::new(),
            obj_digest: elf_digest.clone(),
            obj_raw_size: elf_obj.len() as u64,
            duration_ms: 7,
        };
        let verified_obj =
            verify_guest_bitcode_outcome("x86_64-unknown-linux-gnu", ok_done, Some(elf_obj))
                .unwrap()
                .unwrap();
        assert_eq!(verified_obj.obj_digest, elf_digest);
        assert_eq!(verified_obj.duration_ms, 7);
    }

    #[test]
    fn rustc_verifier_spills_excess_inline_outputs_past_max_inline_output_blobs() {
        let mut r = HostOutputBlobReceiver::new(None);
        let mut outputs = Vec::with_capacity(MAX_INLINE_OUTPUT_BLOBS + 1);
        for i in 0..=MAX_INLINE_OUTPUT_BLOBS {
            let bytes = format!("small-output-{i}").into_bytes();
            let digest = blake3::hash(&bytes).to_hex().to_string();
            r.begin_blob(digest.clone(), false, bytes.len() as u64)
                .unwrap();
            r.push_chunk(&bytes, true).unwrap();
            outputs.push(OutputFile {
                rel_path: format!("f{i}.d"),
                digest,
                size_bytes: bytes.len() as u64,
                is_executable: false,
            });
        }
        let done = RustcJobDone {
            outcome_kind: RustcOutcomeKind::Completed as i32,
            exit_code: 0,
            outputs,
            error_or_fallback_reason: String::new(),
            missing_native_libs: Vec::new(),
            duration_ms: 5,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        };
        let verified = r
            .finish_and_verify_rustc(done, &default_rustc_spec())
            .unwrap();
        assert_eq!(verified.blobs_to_upload.len(), 1);
        match verified.outcome {
            ExecutionOutcome::Completed { inline_outputs, .. } => {
                assert_eq!(inline_outputs.len(), MAX_INLINE_OUTPUT_BLOBS);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn verify_rlib_has_no_bitcode_members_handles_coff_nul_longnames_and_blocks_smuggling_and_gnu_nul()
    {
        let elf_obj = make_minimal_elf64_le_rel(62, b"clean");
        let bc = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();

        // 1. Valid COFF .rlib with \0-terminated `//` table (with and without trailing `\n` pad) -> Ok
        for coff_longnames in [
            b"very_long_crate_name.rcgu.o\0".as_slice(),
            b"very_long_crate_name.rcgu.o\0\n".as_slice(),
        ] {
            let mut coff_rlib = b"!<arch>\n".to_vec();
            push_ar_member(&mut coff_rlib, "/", b"\0\0\0\0");
            push_ar_member(&mut coff_rlib, "//", coff_longnames);
            push_ar_member(&mut coff_rlib, "/0", &elf_obj);
            let mut cur = std::io::Cursor::new(&coff_rlib);
            verify_rlib_has_no_bitcode_members(&mut cur, coff_rlib.len() as u64, "libcoff.rlib")
                .unwrap();
        }

        // 2. COFF .rlib whose long-named `.rcgu.o` contains LLVM_BITCODE_MAGIC -> Policy
        let mut coff_bc_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut coff_bc_rlib, "/", b"\0\0\0\0");
        push_ar_member(&mut coff_bc_rlib, "//", b"very_long_crate_name.rcgu.o\0");
        push_ar_member(&mut coff_bc_rlib, "/0", &bc);
        let mut cur = std::io::Cursor::new(&coff_bc_rlib);
        assert!(matches!(
            verify_rlib_has_no_bitcode_members(
                &mut cur,
                coff_bc_rlib.len() as u64,
                "libcoff_bc.rlib"
            ),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 3. COFF .rlib with `"evil.rcgu.o/\0"` -> Policy (blocks suffix/path-separator smuggling)
        let mut coff_smuggle = b"!<arch>\n".to_vec();
        push_ar_member(&mut coff_smuggle, "/", b"\0\0\0\0");
        push_ar_member(&mut coff_smuggle, "//", b"evil.rcgu.o/\0");
        push_ar_member(&mut coff_smuggle, "/0", &elf_obj);
        let mut cur = std::io::Cursor::new(&coff_smuggle);
        assert!(matches!(
            verify_rlib_has_no_bitcode_members(
                &mut cur,
                coff_smuggle.len() as u64,
                "libcoff_smuggle.rlib"
            ),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 4. GNU .rlib with embedded NUL `b"foo\0bar/\n"` -> Policy ("embedded NUL byte in GNU long member name")
        let mut gnu_nul = b"!<arch>\n".to_vec();
        push_ar_member(&mut gnu_nul, "/", b"\0\0\0\0");
        push_ar_member(&mut gnu_nul, "//", b"foo\0bar/\n");
        push_ar_member(&mut gnu_nul, "/0", &elf_obj);
        let mut cur = std::io::Cursor::new(&gnu_nul);
        let err = verify_rlib_has_no_bitcode_members(&mut cur, gnu_nul.len() as u64, "libgnu_nul.rlib")
            .unwrap_err();
        match err {
            GuestProtocolViolation::Policy(msg) => {
                assert!(
                    msg.contains("embedded NUL byte in GNU long member name"),
                    "unexpected message: {msg}"
                );
            }
            other => panic!("expected Policy error, got {other:?}"),
        }
    }

    fn make_synthetic_pe32plus_amd64(total_len: usize, sections: &[(&[u8; 8], u32, &[u8])]) -> Vec<u8> {
        let e_lfanew: usize = 0x80;
        let size_of_opt_header: usize = 240;
        let sec_table_off = e_lfanew + 24 + size_of_opt_header;
        let sec_table_len = sections.len().max(1) * 40;
        let mut cursor = sec_table_off + sec_table_len;
        let data_len: usize = sections.iter().map(|s| s.2.len()).sum();
        let mut buf = vec![0u8; total_len.max(cursor + data_len)];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        buf[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[e_lfanew + 6..e_lfanew + 8]
            .copy_from_slice(&(sections.len().max(1) as u16).to_le_bytes());
        buf[e_lfanew + 20..e_lfanew + 22]
            .copy_from_slice(&(size_of_opt_header as u16).to_le_bytes());
        buf[e_lfanew + 22..e_lfanew + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        buf[e_lfanew + 24..e_lfanew + 26].copy_from_slice(&0x020bu16.to_le_bytes());
        for (idx, (name, ch, data)) in sections.iter().enumerate() {
            let sh = sec_table_off + idx * 40;
            buf[sh..sh + 8].copy_from_slice(*name);
            buf[sh + 16..sh + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            buf[sh + 20..sh + 24].copy_from_slice(&(cursor as u32).to_le_bytes());
            buf[sh + 36..sh + 40].copy_from_slice(&ch.to_le_bytes());
            buf[cursor..cursor + data.len()].copy_from_slice(data);
            cursor += data.len();
        }
        buf
    }

    #[test]
    fn rustc_verifier_enforces_pe32plus_amd64_and_allows_pdb_lib_exp_auxiliary_outputs() {
        let msvc_spec = HostRustcVerifySpec {
            link_mode: LinkMode::ClientVirtualSysroot,
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            guest_glibc: None,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };

        // 1. Valid inline Bytes PE32+ DLL + .pdb/.dll.lib/.dll.exp/.d auxiliary outputs
        let ro_flags = 0x0000_0040 | 0x4000_0000;
        let small_pe = make_synthetic_pe32plus_amd64(512, &[(b".rdata\0\0", ro_flags, b"ok\0")]);
        let pdb_bytes = b"Microsoft C/C++ MSF 7.00 /__shardc__/src/ignored_pdb\0".to_vec();
        let implib_bytes = b"!<arch>\n".to_vec();
        let exp_bytes = b"export_table /__shardc__/out/ignored_exp\0".to_vec();
        let dep_bytes = b"foo.dll:\n".to_vec();

        let mut r = HostOutputBlobReceiver::new(None);
        let mut outputs = Vec::new();
        for (rel_path, bytes, is_exec) in [
            ("foo.dll", &small_pe, true),
            ("foo.pdb", &pdb_bytes, false),
            ("foo.dll.lib", &implib_bytes, false),
            ("foo.dll.exp", &exp_bytes, false),
            ("foo.d", &dep_bytes, false),
        ] {
            let digest = blake3::hash(bytes).to_hex().to_string();
            r.begin_blob(digest.clone(), is_exec, bytes.len() as u64)
                .unwrap();
            r.push_chunk(bytes, true).unwrap();
            outputs.push(OutputFile {
                rel_path: rel_path.to_string(),
                digest,
                size_bytes: bytes.len() as u64,
                is_executable: is_exec,
            });
        }
        let verified = r
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs,
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 5,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &msvc_spec,
            )
            .unwrap();
        match verified.outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.outputs.len(), 5);
                assert!(!result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. Spilled large File payload: first blob triggers path_leaks.both() == true,
        //    second blob (> MAX_INLINE_OUTPUT_FILE_BYTES -> ReceivedBlobPayload::File) is invalid PE
        //    and MUST STILL be validated (not skipped by early-return guard!).
        let leak_pe = make_synthetic_pe32plus_amd64(
            512,
            &[(
                b".rdata\0\0",
                ro_flags,
                b"/__shardc__/src/a.rs /__shardc__/out/b.exe\0",
            )],
        );
        let invalid_large_pe = vec![b'X'; MAX_INLINE_OUTPUT_FILE_BYTES + 1024];
        let mut r2 = HostOutputBlobReceiver::new(None);
        let leak_digest = blake3::hash(&leak_pe).to_hex().to_string();
        r2.begin_blob(leak_digest.clone(), true, leak_pe.len() as u64)
            .unwrap();
        r2.push_chunk(&leak_pe, true).unwrap();
        let bad_digest = blake3::hash(&invalid_large_pe).to_hex().to_string();
        r2.begin_blob(bad_digest.clone(), true, invalid_large_pe.len() as u64)
            .unwrap();
        for chunk in invalid_large_pe.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
            let is_last = std::ptr::eq(
                chunk.as_ptr().wrapping_add(chunk.len()),
                invalid_large_pe
                    .as_ptr()
                    .wrapping_add(invalid_large_pe.len()),
            );
            r2.push_chunk(chunk, is_last).unwrap();
        }
        let verified_bad = r2
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![
                        OutputFile {
                            rel_path: "good.exe".to_string(),
                            digest: leak_digest,
                            size_bytes: leak_pe.len() as u64,
                            is_executable: true,
                        },
                        OutputFile {
                            rel_path: "forged_large.exe".to_string(),
                            digest: bad_digest,
                            size_bytes: invalid_large_pe.len() as u64,
                            is_executable: true,
                        },
                    ],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 5,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &msvc_spec,
            )
            .unwrap();
        assert!(matches!(
            verified_bad.outcome,
            ExecutionOutcome::LinkFallback { .. }
        ));

        // 3. Valid staged large File payload (> MAX_INLINE_OUTPUT_FILE_BYTES) succeeds even when path_leaks.both() is set
        let valid_large_pe = make_synthetic_pe32plus_amd64(
            MAX_INLINE_OUTPUT_FILE_BYTES + 2048,
            &[(b".rdata\0\0", ro_flags, b"clean\0")],
        );
        let mut r3 = HostOutputBlobReceiver::new(None);
        let leak_digest3 = blake3::hash(&leak_pe).to_hex().to_string();
        r3.begin_blob(leak_digest3.clone(), true, leak_pe.len() as u64)
            .unwrap();
        r3.push_chunk(&leak_pe, true).unwrap();
        let valid_large_digest = blake3::hash(&valid_large_pe).to_hex().to_string();
        r3.begin_blob(
            valid_large_digest.clone(),
            true,
            valid_large_pe.len() as u64,
        )
        .unwrap();
        for chunk in valid_large_pe.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
            let is_last = std::ptr::eq(
                chunk.as_ptr().wrapping_add(chunk.len()),
                valid_large_pe.as_ptr().wrapping_add(valid_large_pe.len()),
            );
            r3.push_chunk(chunk, is_last).unwrap();
        }
        let verified_large = r3
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![
                        OutputFile {
                            rel_path: "leak.exe".to_string(),
                            digest: leak_digest3,
                            size_bytes: leak_pe.len() as u64,
                            is_executable: true,
                        },
                        OutputFile {
                            rel_path: "big.exe".to_string(),
                            digest: valid_large_digest,
                            size_bytes: valid_large_pe.len() as u64,
                            is_executable: true,
                        },
                    ],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 5,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &msvc_spec,
            )
            .unwrap();
        match verified_large.outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert!(result.embeds_canonical_src_path);
                assert!(result.embeds_canonical_out_path);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 4. Only auxiliary outputs (no PE image) -> LinkFallback
        let mut r4 = HostOutputBlobReceiver::new(None);
        let pdb_digest = blake3::hash(&pdb_bytes).to_hex().to_string();
        r4.begin_blob(pdb_digest.clone(), false, pdb_bytes.len() as u64)
            .unwrap();
        r4.push_chunk(&pdb_bytes, true).unwrap();
        let verified_missing_pe = r4
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: vec![OutputFile {
                        rel_path: "only.pdb".to_string(),
                        digest: pdb_digest,
                        size_bytes: pdb_bytes.len() as u64,
                        is_executable: false,
                    }],
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 2,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &msvc_spec,
            )
            .unwrap();
        assert!(matches!(
            verified_missing_pe.outcome,
            ExecutionOutcome::LinkFallback { .. }
        ));
    }

    #[test]
    fn verify_guest_dtlto_backend_outcome_handles_ok_oom_cancel_and_rejects_bad_elf() {
        use crate::guest_proto::DtltoBackendJobDone;
        use crate::worker::bwrap::BwrapDtltoError;

        let target = "x86_64-unknown-linux-gnu";
        let valid_elf = make_minimal_elf64_le_rel(62, b"clean\0");
        let valid_digest = blake3::hash(&valid_elf).to_hex().to_string();
        let valid_len = valid_elf.len() as u64;

        // 1. Valid ELF succeeds
        let ok_done = DtltoBackendJobDone {
            ok: true,
            obj_digest: valid_digest.clone(),
            obj_raw_size: valid_len,
            error: String::new(),
            duration_ms: 42,
            oom_killed: false,
            oom_limit_bytes: 0,
        };
        let ok_out = verify_guest_dtlto_backend_outcome(&ok_done, valid_elf.clone(), target)
            .expect("valid ELF must not violate protocol")
            .expect("valid ELF must return Ok");
        assert_eq!(ok_out.obj_bytes, valid_elf);
        assert_eq!(ok_out.duration_ms, 42);

        // 2. oom_killed: true returns Ok(Err(OomKilled)) without protocol violation
        let oom_done = DtltoBackendJobDone {
            ok: false,
            obj_digest: String::new(),
            obj_raw_size: 0,
            error: "cgroup OOM kill".to_string(),
            duration_ms: 15,
            oom_killed: true,
            oom_limit_bytes: 4 * 1024 * 1024 * 1024,
        };
        let oom_res = verify_guest_dtlto_backend_outcome(&oom_done, Vec::new(), target)
            .expect("OOM must not trigger GuestProtocolViolation");
        assert!(matches!(
            oom_res,
            Err(BwrapDtltoError::OomKilled {
                limit_bytes,
                ref stderr,
            }) if limit_bytes == 4 * 1024 * 1024 * 1024 && stderr == "cgroup OOM kill"
        ));

        // 3. cancelled returns Ok(Err(Cancelled))
        let cancel_done = DtltoBackendJobDone {
            ok: false,
            obj_digest: String::new(),
            obj_raw_size: 0,
            error: "cancelled".to_string(),
            duration_ms: 5,
            oom_killed: false,
            oom_limit_bytes: 0,
        };
        let cancel_res = verify_guest_dtlto_backend_outcome(&cancel_done, Vec::new(), target)
            .expect("cancel must not trigger GuestProtocolViolation");
        assert!(matches!(cancel_res, Err(BwrapDtltoError::Cancelled)));

        // 4. Digest mismatch returns Err(GuestProtocolViolation::IntegrityMismatch)
        let bad_digest_done = DtltoBackendJobDone {
            ok: true,
            obj_digest: "f".repeat(64),
            obj_raw_size: valid_len,
            error: String::new(),
            duration_ms: 10,
            oom_killed: false,
            oom_limit_bytes: 0,
        };
        assert!(matches!(
            verify_guest_dtlto_backend_outcome(&bad_digest_done, valid_elf.clone(), target),
            Err(GuestProtocolViolation::IntegrityMismatch { .. })
        ));

        // 5. Non-ELF bytes with valid digest returns Err(GuestProtocolViolation::Policy)
        let non_elf = b"not an elf object".to_vec();
        let non_elf_digest = blake3::hash(&non_elf).to_hex().to_string();
        let non_elf_done = DtltoBackendJobDone {
            ok: true,
            obj_digest: non_elf_digest,
            obj_raw_size: non_elf.len() as u64,
            error: String::new(),
            duration_ms: 10,
            oom_killed: false,
            oom_limit_bytes: 0,
        };
        assert!(matches!(
            verify_guest_dtlto_backend_outcome(&non_elf_done, non_elf, target),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 6. !done.ok with non-empty obj_bytes or ok && oom_killed returns Policy violation
        let bad_fail_done = DtltoBackendJobDone {
            ok: false,
            obj_digest: String::new(),
            obj_raw_size: 0,
            error: "boom".to_string(),
            duration_ms: 1,
            oom_killed: false,
            oom_limit_bytes: 0,
        };
        assert!(matches!(
            verify_guest_dtlto_backend_outcome(&bad_fail_done, vec![1, 2, 3], target),
            Err(GuestProtocolViolation::Policy(_))
        ));
        let bad_ok_oom_done = DtltoBackendJobDone {
            ok: true,
            obj_digest: valid_digest,
            obj_raw_size: valid_len,
            error: String::new(),
            duration_ms: 1,
            oom_killed: true,
            oom_limit_bytes: 1024,
        };
        assert!(matches!(
            verify_guest_dtlto_backend_outcome(&bad_ok_oom_done, valid_elf, target),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 7. HostOutputBlobReceiver clamps dtlto_fallback unless transparent_dtlto=true,
        //    scrubs/zeros dtlto_telemetry when dtlto_enabled=true, and drops dtlto_telemetry
        //    completely when dtlto_enabled=false.
        let mut r = HostOutputBlobReceiver::new(None);
        r.set_dtlto_enabled(true);
        r.set_transparent_dtlto(false);
        let verified_clamped = r
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 3,
                    dtlto_fallback: true,
                    dtlto_telemetry: Some(crate::proto::DtltoJobTelemetry {
                        jobs: 99,
                        hits: 88,
                        misses: 11,
                        wall_ms: 50,
                        local_fallback_jobs: 2,
                        fallback_reason: "Bearer secret_token_123 failed".to_string(),
                        stage_ms: 12,
                        thin_link_ms: 7,
                        parse_dist_ms: 2,
                        s3_upload_ms: 3,
                        materialize_ms: 9,
                        final_link_ms: 15,
                        prelink_hit: false,
                        prelink_miss_reason: "miss \x1b[31m\n\t\u{2603} Bearer secret_token_123 ".repeat(8),
                        used_mold: true,
                        coord_head_ms: 777,
                        fleet_compute_ms: 888,
                        slowest_task_ms: 999,
                        slowest_bc_name: "spoofed.bc".to_string(),
                        stage_breakdown: String::new(),
                    }),
                },
                &default_rustc_spec(),
            )
            .unwrap();
        match verified_clamped.outcome {
            ExecutionOutcome::Completed {
                dtlto_fallback,
                dtlto_telemetry,
                ..
            } => {
                assert!(!dtlto_fallback);
                let telem = dtlto_telemetry.expect("telemetry preserved");
                assert_eq!(telem.jobs, 0);
                assert_eq!(telem.hits, 0);
                assert_eq!(telem.misses, 0);
                assert_eq!(telem.wall_ms, 50);
                assert_eq!(telem.local_fallback_jobs, 2);
                assert!(!telem.fallback_reason.contains("secret_token_123"));
                assert_eq!(telem.stage_ms, 12);
                assert_eq!(telem.thin_link_ms, 7);
                assert_eq!(telem.parse_dist_ms, 2);
                assert_eq!(telem.s3_upload_ms, 3);
                assert_eq!(telem.materialize_ms, 9);
                assert_eq!(telem.final_link_ms, 15);
                assert!(!telem.prelink_hit);
                assert!(telem.used_mold);
                assert!(telem.prelink_miss_reason.len() <= 128);
                assert!(telem
                    .prelink_miss_reason
                    .chars()
                    .all(|c| c.is_ascii_graphic() || c == ' '));
                assert!(!telem.prelink_miss_reason.contains("secret_token_123"));
                assert_eq!(telem.coord_head_ms, 0);
                assert_eq!(telem.fleet_compute_ms, 0);
                assert_eq!(telem.slowest_task_ms, 0);
                assert!(telem.slowest_bc_name.is_empty());
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        let mut r_trans = HostOutputBlobReceiver::new(None);
        r_trans.set_dtlto_enabled(true);
        r_trans.set_transparent_dtlto(true);
        let verified_trans = r_trans
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 3,
                    dtlto_fallback: true,
                    dtlto_telemetry: None,
                },
                &default_rustc_spec(),
            )
            .unwrap();
        assert!(matches!(
            verified_trans.outcome,
            ExecutionOutcome::Completed {
                dtlto_fallback: true,
                ..
            }
        ));

        let mut r_disabled = HostOutputBlobReceiver::new(None);
        r_disabled.set_dtlto_enabled(false);
        r_disabled.set_transparent_dtlto(false);
        let verified_disabled = r_disabled
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 3,
                    dtlto_fallback: true,
                    dtlto_telemetry: Some(crate::proto::DtltoJobTelemetry {
                        jobs: 5,
                        hits: 4,
                        misses: 1,
                        wall_ms: 10,
                        local_fallback_jobs: 1,
                        fallback_reason: "smuggled telemetry".to_string(),
                        ..Default::default()
                    }),
                },
                &default_rustc_spec(),
            )
            .unwrap();
        assert!(matches!(
            verified_disabled.outcome,
            ExecutionOutcome::Completed {
                dtlto_fallback: false,
                dtlto_telemetry: None,
                ..
            }
        ));
    }

    #[test]
    fn guest_verify_client_virtual_sysroot_tightens_linked_glibc_from_verneed_and_fails_closed() {
        let staging_dir = tempfile::tempdir().unwrap();
        let client_glibc = GlibcVersion {
            major: 2,
            minor: 43,
        };
        let spec = HostRustcVerifySpec {
            link_mode: LinkMode::ClientVirtualSysroot,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            client_sysroot_glibc: Some(client_glibc),
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };

        let run_case = |so_bytes: Vec<u8>| -> ExecutionOutcome {
            let mut r = HostOutputBlobReceiver::new(Some(staging_dir.path().to_path_buf()));
            let digest = blake3::hash(&so_bytes).to_hex().to_string();
            r.begin_blob(digest.clone(), true, so_bytes.len() as u64)
                .unwrap();
            for chunk in so_bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                let is_last = std::ptr::eq(
                    chunk.as_ptr().wrapping_add(chunk.len()),
                    so_bytes.as_ptr().wrapping_add(so_bytes.len()),
                );
                r.push_chunk(chunk, is_last).unwrap();
            }
            let verified = r
                .finish_and_verify_rustc(
                    RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: vec![OutputFile {
                            rel_path: "libmacro.so".to_string(),
                            digest,
                            size_bytes: so_bytes.len() as u64,
                            is_executable: true,
                        }],
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 5,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    },
                    &spec,
                )
                .unwrap();
            verified.outcome
        };

        // 1a. Inline Bytes payload with GLIBC_2.35 tightens 2.43 -> 2.35.
        let small_235 =
            crate::elf::build_test_elf64_with_verneed(&["libc.so.6"], &[("libc.so.6", &["GLIBC_2.35"])]);
        assert!(small_235.len() <= MAX_INLINE_OUTPUT_FILE_BYTES);
        match run_case(small_235) {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.linked_glibc,
                    Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    })
                );
            }
            other => panic!("expected Completed for small 2.35 ELF, got {other:?}"),
        }

        // 1b. Staged File payload (> MAX_INLINE_OUTPUT_FILE_BYTES) with GLIBC_2.35 tightens 2.43 -> 2.35.
        let mut large_235 =
            crate::elf::build_test_elf64_with_verneed(&["libc.so.6"], &[("libc.so.6", &["GLIBC_2.35"])]);
        large_235.resize(MAX_INLINE_OUTPUT_FILE_BYTES + 4096, 0);
        match run_case(large_235) {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.linked_glibc,
                    Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    })
                );
            }
            other => panic!("expected Completed for large 2.35 ELF, got {other:?}"),
        }

        // 2a. Inline Bytes payload with GLIBC_PRIVATE still returns Completed (NOT LinkFallback) with fallback 2.43.
        let small_priv = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.35", "GLIBC_PRIVATE"])],
        );
        match run_case(small_priv) {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.linked_glibc, Some(client_glibc));
            }
            other => panic!("expected Completed (not LinkFallback) for small GLIBC_PRIVATE ELF, got {other:?}"),
        }

        // 2b. Staged File payload with GLIBC_PRIVATE still returns Completed (NOT LinkFallback) with fallback 2.43.
        let mut large_priv = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.35", "GLIBC_PRIVATE"])],
        );
        large_priv.resize(MAX_INLINE_OUTPUT_FILE_BYTES + 4096, 0);
        match run_case(large_priv) {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.linked_glibc, Some(client_glibc));
            }
            other => panic!("expected Completed (not LinkFallback) for large GLIBC_PRIVATE ELF, got {other:?}"),
        }
    }

    #[test]
    fn finish_and_verify_rustc_tags_linked_binary_outputs() {
        let staging_dir = tempfile::tempdir().unwrap();
        let spec = HostRustcVerifySpec {
            link_mode: LinkMode::SelfContained,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: None,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };

        let make_elf = |e_type: u16, fill: u8| -> Vec<u8> {
            let mut buf = vec![fill; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // ELFCLASS64
            buf[5] = 1; // ELFDATA2LSB
            buf[16..18].copy_from_slice(&e_type.to_le_bytes());
            buf
        };

        let exec_bytes = make_elf(2, 0x11);
        let dyn_bytes = make_elf(3, 0x22);
        let rel_obj_bytes = make_elf(1, 0x33);
        let dwp_bytes = make_elf(1, 0x44);
        let mut rlib_bytes = vec![0x55u8; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
        rlib_bytes[0..8].copy_from_slice(b"!<arch>\n");

        let mut r = HostOutputBlobReceiver::new(Some(staging_dir.path().to_path_buf()));
        let mut outputs = Vec::new();
        for (rel_path, bytes, is_exec) in [
            ("deps/app_bin", &exec_bytes, true),
            ("deps/libfoo.so", &dyn_bytes, true),
            ("deps/foo.o", &rel_obj_bytes, false),
            ("deps/app_bin.dwp", &dwp_bytes, false),
            ("deps/libfoo.rlib", &rlib_bytes, false),
        ] {
            let digest = blake3::hash(bytes).to_hex().to_string();
            r.begin_blob(digest.clone(), is_exec, bytes.len() as u64)
                .unwrap();
            for chunk in bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                let is_last = std::ptr::eq(
                    chunk.as_ptr().wrapping_add(chunk.len()),
                    bytes.as_ptr().wrapping_add(bytes.len()),
                );
                r.push_chunk(chunk, is_last).unwrap();
            }
            outputs.push(OutputFile {
                rel_path: rel_path.to_string(),
                digest,
                size_bytes: bytes.len() as u64,
                is_executable: is_exec,
            });
        }

        let verified = r
            .finish_and_verify_rustc(
                RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: 0,
                    outputs,
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms: 5,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                },
                &spec,
            )
            .unwrap();
        assert!(matches!(verified.outcome, ExecutionOutcome::Completed { .. }));
        assert_eq!(verified.blobs_to_upload.len(), 5);

        let by_rel: HashMap<&str, &OutputUploadEntry> = verified
            .blobs_to_upload
            .iter()
            .map(|e| (e.rel_path.as_str(), e))
            .collect();
        assert!(by_rel["deps/app_bin"].is_linked_binary);
        assert!(by_rel["deps/libfoo.so"].is_linked_binary);
        assert!(!by_rel["deps/foo.o"].is_linked_binary);
        assert!(!by_rel["deps/app_bin.dwp"].is_linked_binary);
        assert!(!by_rel["deps/libfoo.rlib"].is_linked_binary);
    }
}
