use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::cas::{CasStore, encode_inline_blob};
use crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES;
use crate::elf::{check_native_elf_dt_needed, is_elf_bytes, parse_dt_needed};
use crate::guest_proto::{
    ClangJobDone, DEFAULT_GUEST_BLOB_CHUNK_BYTES, MAX_GUEST_ERROR_REASON_BYTES, RustcJobDone,
    RustcOutcomeKind,
};
use crate::path_leak::{
    CanonicalPathLeaks, PathLeakNeedles, scan_bytes_for_canonical_path_leaks,
    scan_file_for_canonical_path_leaks,
};
use crate::proto::{
    ActionResult, CANONICAL_PREFIX, EMPTY_BLAKE3_HEX, GlibcVersion, LinkMode,
    MAX_INLINE_OUTPUT_FILE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES,
};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::clang::{MAX_C_OBJECT_STDIO_BYTES, is_valid_object_for_target};
use crate::worker::executor::{
    ExecutionOutcome, MAX_EMIT_DIR_DIRS, MAX_EMIT_DIR_FILES, MAX_EMIT_DIR_TOTAL_BYTES,
    MAX_MISSING_NATIVE_LIBS, MAX_RUSTC_STDIO_BYTES, OutputUploadEntry, OutputUploadPayload,
    inspect_opened_elf, is_valid_missing_native_lib_component,
    validate_macho_arm64_executable_header,
};
use crate::worker::toolchain::is_darwin_target;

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

/// Host-side streaming receiver for raw guest output blobs and chunked stdio:
/// - Bounds `stdout` and `stderr` independently at `MAX_RUSTC_STDIO_BYTES` (16 MiB each).
/// - Bounds blob count at `MAX_EMIT_DIR_FILES` (4096) and cumulative bytes at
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
        }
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
        if self.active_blob.is_some() {
            return Err(GuestProtocolViolation::Policy(
                "received RustcOutputHeader before previous output blob finished".to_string(),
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
                    // Drop the file descriptor immediately so up to 4096 spilled outputs never hit RLIMIT_NOFILE.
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
                if self.active_blob.is_some()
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
                if self.active_blob.is_some() {
                    return Err(GuestProtocolViolation::Policy(
                        "incomplete output blob stream at RustcJobDone".to_string(),
                    ));
                }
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
                        },
                        blobs_to_upload: Vec::new(),
                        _staging_guard: None,
                    });
                }

                validate_output_manifest_and_blobs(&done.outputs, &self.received_blobs)?;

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
                let leak_needles = PathLeakNeedles::canonical_bwrap();
                let mut path_leaks = CanonicalPathLeaks::default();
                let mut saw_valid_macho_exe = false;
                let mut saw_dsym_dwarf = false;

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
                    let should_scan_leak = !is_depfile
                        && !rel_path.ends_with(".rmeta")
                        && !(is_darwin_sysroot && rel_path.contains(".dSYM/"))
                        && !path_leaks.both();

                    let blob = self
                        .received_blobs
                        .get(&output.digest)
                        .expect("verified present in validate_output_manifest_and_blobs");

                    if let Some(early_outcome) = inspect_output_binary_and_leaks(
                        rel_path,
                        blob,
                        spec,
                        is_darwin_sysroot,
                        is_macho_exe_candidate,
                        should_scan_leak,
                        &leak_needles,
                        &mut path_leaks,
                        &mut saw_valid_macho_exe,
                    )? {
                        return Ok(VerifiedRustcOutputs {
                            outcome: early_outcome,
                            blobs_to_upload: Vec::new(),
                            _staging_guard: None,
                        });
                    }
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
                    let blob = self
                        .received_blobs
                        .remove(&output.digest)
                        .expect("verified present in validate_output_manifest_and_blobs");
                    match blob.payload {
                        ReceivedBlobPayload::Bytes(data) => {
                            if data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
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
                                    payload: OutputUploadPayload::Bytes(data),
                                });
                            }
                        }
                        ReceivedBlobPayload::File { path, size_bytes } => {
                            needs_staging_guard = true;
                            blobs_to_upload.push(OutputUploadEntry {
                                digest: output.digest.clone(),
                                is_executable: blob.is_executable,
                                payload: OutputUploadPayload::File { path, size_bytes },
                            });
                        }
                    }
                }

                let linked_glibc = match spec.link_mode {
                    LinkMode::WorkerNativeLibc => spec.guest_glibc,
                    LinkMode::ClientVirtualSysroot => spec.client_sysroot_glibc,
                    LinkMode::None => None,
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

    let mut referenced_digests: HashSet<&str> = HashSet::new();
    for output in outputs {
        let Some(blob) = received_blobs.get(&output.digest) else {
            return Err(GuestProtocolViolation::IntegrityMismatch {
                digest: output.digest.clone(),
                detail: format!(
                    "output {:?} references blob that was not streamed by guest",
                    output.rel_path
                ),
            });
        };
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
        referenced_digests.insert(output.digest.as_str());
    }

    if referenced_digests.len() != received_blobs.len() {
        return Err(GuestProtocolViolation::Policy(format!(
            "guest streamed {} output blob(s), but manifest referenced only {}",
            received_blobs.len(),
            referenced_digests.len()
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
    is_macho_exe_candidate: bool,
    should_scan_leak: bool,
    leak_needles: &PathLeakNeedles,
    path_leaks: &mut CanonicalPathLeaks,
    saw_valid_macho_exe: &mut bool,
) -> Result<Option<ExecutionOutcome>, GuestProtocolViolation> {
    let check_elf = !is_darwin_sysroot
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
            }

            if should_scan_leak {
                path_leaks.merge(scan_bytes_for_canonical_path_leaks(data, leak_needles));
            }
        }
        ReceivedBlobPayload::File { path, size_bytes } => {
            if !is_macho_exe_candidate && !check_elf && !should_scan_leak {
                return Ok(None);
            }
            let mut file = File::open(path).map_err(|e| {
                GuestProtocolViolation::Policy(format!(
                    "failed reopening host staged output {}: {e}",
                    path.display()
                ))
            })?;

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
            } else if check_elf
                && let Err(outcome) =
                    inspect_opened_elf(&file, rel_path, path, spec.enforce_os_dt_needed)
            {
                return Ok(Some(outcome));
            }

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
        };
        assert!(matches!(
            r.finish_and_verify_rustc(done, &default_rustc_spec()),
            Err(GuestProtocolViolation::Policy(_))
        ));

        // 4. > 4096 outputs -> Policy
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
            } => {
                assert!(result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
                assert_eq!(inline_outputs.len(), 4);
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
}
