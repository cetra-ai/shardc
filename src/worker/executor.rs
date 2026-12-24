use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use walkdir::WalkDir;

use crate::cas::encode_inline_blob;
use crate::proto::{
    ActionResult, CANONICAL_PREFIX, EnvVar, GlibcVersion, InlineBlob, LinkMode,
    MAX_INLINE_OUTPUT_BLOBS, MAX_INLINE_OUTPUT_FILE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES,
    OutputFile, ShardCguArtifact,
};
use crate::worker::bwrap::{BwrapMountSpec, WorkerSandboxMode, build_bwrap_rustc_command};
use crate::worker::codegen_plugin::{
    ENV_CGU_IPC_SOCKET, ENV_CGU_MODE, ENV_CGU_SENTINEL, ENV_CGU_SHARD, ENV_CGU_SHARD_DIR,
    SHARD_MANIFEST_FILENAME, parse_shard_manifest,
};
use crate::worker::safe_fs;
use crate::worker::sandbox::MaterializedSandbox;

const RSP_ARG_THRESHOLD_BYTES: usize = 128 * 1024;
pub(crate) const MAX_MISSING_NATIVE_LIBS: usize = 64;
pub(crate) const MAX_MISSING_NATIVE_LIB_NAME_BYTES: usize = 128;
const MAX_DEPFILE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PIPELINED_RMETA_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const MAX_GUEST_PIPELINED_RMETA_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_PIPELINED_METADATA_EVENTS: usize = 32;
const MAX_SENTINEL_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RUSTC_STDIO_BYTES: usize = 16 * 1024 * 1024; // 16 MiB per stream
pub(crate) const MAX_STDERR_LINE_BYTES: usize = 1024 * 1024; // 1 MiB max buffered line for JSON artifact scanning
pub(crate) const MAX_BITCODE_SWAP_OBJECTS: usize = 512;
pub(crate) const MAX_BITCODE_SWAP_SHIM_COMPILES: usize = 64;
pub(crate) const BITCODE_IPC_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BITCODE_IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CONCURRENT_BITCODE_CGU_READS: usize = 8;
pub(crate) const MAX_EMIT_DIR_FILES: usize = 16_384;
pub(crate) const MAX_EMIT_DIR_DIRS: usize = 1024;
pub(crate) const MAX_EMIT_DIR_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
pub(crate) const DTLTO_IPC_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DTLTO_IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_DTLTO_IPC_REQUEST_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_DTLTO_IPC_ACCEPTS_PER_JOB: usize = 6;
pub(crate) const MAX_DIST_FILE_JSON_BYTES: usize = 64 * 1024 * 1024;
const DTLTO_MATERIALIZE_CONCURRENCY: usize = 32;
const DTLTO_RESULT_CHANNEL_CAP: usize = 64;

#[derive(Debug)]
pub enum OutputUploadPayload {
    Bytes(Vec<u8>),
    File { path: PathBuf, size_bytes: u64 },
}

#[derive(Debug)]
pub struct OutputUploadEntry {
    pub digest: String,
    pub is_executable: bool,
    pub is_linked_binary: bool,
    pub rel_path: String,
    pub payload: OutputUploadPayload,
}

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

    fn supports_overlapped_upload(&self) -> bool {
        false
    }

    /// Whether outputs of combined size `total_output_bytes` should use overlapped
    /// live upload (`upload_blob_entries_live`). Default delegates to
    /// `supports_overlapped_upload()`.
    fn should_use_overlapped_upload(&self, _total_output_bytes: u64) -> bool {
        self.supports_overlapped_upload()
    }

    async fn upload_blob_entries_live(
        &self,
        entries: Vec<OutputUploadEntry>,
    ) -> anyhow::Result<()> {
        self.upload_blob_entries(entries).await
    }

    async fn upload_pipelined_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        self.upload_blob_entries(vec![OutputUploadEntry {
            digest: digest.to_string(),
            is_executable: false,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::Bytes(data),
        }])
        .await
    }

    async fn upload_pipelined_file(
        &self,
        digest: &str,
        path: PathBuf,
        size_bytes: u64,
    ) -> anyhow::Result<()> {
        self.upload_blob_entries(vec![OutputUploadEntry {
            digest: digest.to_string(),
            is_executable: false,
            is_linked_binary: false,
            rel_path: String::new(),
            payload: OutputUploadPayload::File { path, size_bytes },
        }])
        .await
    }

    async fn download_blob_bytes(
        &self,
        _digest: &str,
        _expected_size: u64,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("download_blob_bytes not supported by this OutputUploader")
    }

    fn record_large_output_subtree_cvs(&self, _digest: &str, _cvs: Arc<[[u8; 32]]>) {}
}

#[derive(Debug, Clone)]
pub enum ShardExecutionRole {
    Shard {
        shard_dir: PathBuf,
    },
    Assemble {
        shard_dir: PathBuf,
        ipc_socket_path: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct ShardExecutionConfig {
    pub plugin_path: PathBuf,
    pub shard_index: u32,
    pub shard_total: u32,
    pub inject_lto_off: bool,
    pub sentinel_path: PathBuf,
    pub remap_overrides: Vec<(String, String)>,
    pub collect_env_deps: bool,
    pub role: ShardExecutionRole,
}

#[derive(Debug)]
pub enum ExecutionOutcome {
    Completed {
        result: ActionResult,
        inline_outputs: Vec<InlineBlob>,
        dtlto_fallback: bool,
        dtlto_telemetry: Option<crate::proto::DtltoJobTelemetry>,
    },
    ShardCompleted {
        all_cgu_names: Vec<String>,
        artifacts: Vec<ShardCguArtifact>,
        inline_outputs: Vec<InlineBlob>,
        env_dep_lines: Vec<String>,
    },
    LinkFallback {
        reason: String,
        missing_native_libs: Vec<String>,
    },
    ExecutionError(String),
}

#[derive(Debug, Clone)]
pub struct PipelinedMetadataEmit {
    pub metadata: OutputFile,
    pub json_artifact_line: Vec<u8>,
    pub inline_blob: Option<InlineBlob>,
}

#[derive(Debug, Clone)]
pub struct SysrootLldConfig {
    pub lld_bin: PathBuf,
    pub driver_bin: PathBuf,
    pub target_triple: String,
    pub dsymutil_bin: Option<PathBuf>,
}

pub struct BitcodeShardExecutionConfig {
    pub parent_job_id: String,
    pub target_triple: String,
    pub llvm_lib_path: PathBuf,
    pub llvm_ar_bin: Option<PathBuf>,
    pub codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec,
    pub explicit_codegen_units: u32,
    pub emit_tx: tokio::sync::mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>,
    pub result_rx: tokio::sync::mpsc::UnboundedReceiver<crate::proto::BitcodeCguResult>,
}

#[derive(Debug, Clone)]
pub struct RustdocTestExecConfig {
    pub merge_mode: crate::proto::RustdocMergeMode,
    pub rustc_release: String,
    pub target_triple: String,
    pub capture_bin: PathBuf,
}

/// Confined handle opened via `safe_fs::open_confined_regular_file` /
/// `safe_fs::hardlink_confined_regular_file` (NEVER raw `fs::File::open` on a PathBuf!).
#[derive(Debug, Clone)]
pub struct ConfinedHostFile {
    pub root_dir: PathBuf,
    pub rel_path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug)]
pub struct DtltoBatchExecutionOutcome {
    pub results: Vec<crate::proto::ThinLtoJobResult>,
}

fn verify_and_write_dtlto_object_atomic(
    bytes: &[u8],
    expected_size: u64,
    expected_digest: &str,
    target_triple: &str,
    emit_dir: &Path,
    out_rel: &Path,
    label: &str,
) -> Result<(), String> {
    if bytes.len() as u64 != expected_size {
        return Err(format!(
            "{label} output size mismatch: expected {expected_size}, got {}",
            bytes.len()
        ));
    }
    let actual_digest = blake3::hash(bytes).to_hex().to_string();
    if actual_digest != expected_digest {
        return Err(format!(
            "{label} output digest mismatch: expected {expected_digest}, got {actual_digest}"
        ));
    }
    if !crate::worker::clang::is_valid_object_for_target(bytes, target_triple) {
        return Err(format!(
            "{label} output is not a valid object for target {target_triple}"
        ));
    }
    safe_fs::write_confined_regular_file_atomic(emit_dir, out_rel, bytes, 0o644).map_err(|e| {
        format!(
            "{label} failed atomic write to {}: {e}",
            out_rel.display()
        )
    })
}

/// Streams bytes from `reader` into a worker-private `cas.temp_dir()` file, verifying exact
/// `expected_size`, target object header, and BLAKE3 `expected_digest`, closes the writable fd,
/// and ingests + pins the verified file in `cas`.
pub(crate) fn verify_and_put_dtlto_object_reader_to_cas<R: std::io::Read>(
    cas: &Arc<crate::cas::CasStore>,
    reader: &mut R,
    expected_size: u64,
    expected_digest: &str,
    target_triple: &str,
    label: &str,
) -> Result<crate::cas::PinGuard, String> {
    if !crate::dtlto_validate::is_valid_blake3_hex(expected_digest) {
        return Err(format!("{label} invalid output digest {expected_digest:?}"));
    }
    if expected_size == 0
        || expected_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
    {
        return Err(format!("{label} invalid expected_raw_size {expected_size}"));
    }
    if !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple) {
        return Err(format!(
            "{label} unsupported DTLTO target triple for CAS materialization: {target_triple:?}"
        ));
    }
    let cas_tmp_dir = cas.temp_dir();
    std::fs::create_dir_all(&cas_tmp_dir).map_err(|e| {
        format!(
            "{label} failed creating CAS temp dir {}: {e}",
            cas_tmp_dir.display()
        )
    })?;
    let mut tmp = tempfile::NamedTempFile::new_in(&cas_tmp_dir).map_err(|e| {
        format!(
            "{label} failed creating CAS temp file in {}: {e}",
            cas_tmp_dir.display()
        )
    })?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut header_prefix = [0u8; 64];
    let mut header_len = 0usize;
    let mut hasher = blake3::Hasher::new();
    let mut written: u64 = 0;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("{label} stream read failed: {e}")),
        };
        if written
            .checked_add(n as u64)
            .is_none_or(|next| next > expected_size)
        {
            return Err(format!(
                "{label} output exceeded expected size {expected_size} (got at least {})",
                written.saturating_add(n as u64)
            ));
        }
        if header_len < header_prefix.len() {
            let take = (header_prefix.len() - header_len).min(n);
            header_prefix[header_len..header_len + take].copy_from_slice(&buf[..take]);
            header_len += take;
        }
        hasher.update(&buf[..n]);
        tmp.write_all(&buf[..n])
            .map_err(|e| format!("{label} failed writing CAS temp file: {e}"))?;
        written += n as u64;
    }
    if written != expected_size {
        return Err(format!(
            "{label} output size mismatch: expected {expected_size}, got {written}"
        ));
    }
    if !crate::worker::clang::is_valid_object_for_target(
        &header_prefix[..header_len],
        target_triple,
    ) {
        return Err(format!(
            "{label} output is not a valid object for target {target_triple}"
        ));
    }
    let actual_digest = hasher.finalize().to_hex().to_string();
    if actual_digest != expected_digest {
        return Err(format!(
            "{label} output digest mismatch: expected {expected_digest}, got {actual_digest}"
        ));
    }
    tmp.flush()
        .map_err(|e| format!("{label} failed flushing CAS temp file: {e}"))?;
    let tmp_path = tmp.into_temp_path();
    let (pin, _, _) = cas
        .put_verified_file_and_pin(
            expected_digest,
            false,
            &tmp_path,
            Duration::from_secs(3600),
        )
        .map_err(|e| format!("{label} failed ingesting object into CAS: {e}"))?;
    Ok(pin)
}

pub(crate) fn verify_cas_object_size_and_target(
    cas: &crate::cas::CasStore,
    digest: &str,
    expected_size: u64,
    target_triple: &str,
) -> Result<(), String> {
    use std::io::Read as _;
    let key = crate::cas::CasBlobKey::new(digest, false);
    let path = cas
        .blob_path(&key)
        .map_err(|e| format!("missing CAS blob path for DTLTO output {digest}: {e}"))?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid CAS blob path for {digest}"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid CAS blob filename for {digest}"))?;
    let mut file = safe_fs::open_confined_regular_file(parent, Path::new(file_name))
        .map_err(|e| format!("failed opening confined CAS blob for {digest}: {e}"))?;
    let observed_len = file
        .metadata()
        .map_err(|e| format!("failed reading CAS blob metadata for {digest}: {e}"))?
        .len();
    if observed_len != expected_size {
        return Err(format!(
            "DTLTO output {digest} size mismatch: expected {expected_size}, got {observed_len}"
        ));
    }
    let mut hdr = [0u8; 64];
    let mut read_len = 0usize;
    while read_len < hdr.len() {
        match file.read(&mut hdr[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!("failed reading CAS blob header for {digest}: {e}"));
            }
        }
    }
    if !crate::worker::clang::is_valid_object_for_target(&hdr[..read_len], target_triple) {
        return Err(format!(
            "DTLTO output {digest} is not a valid object for target {target_triple}"
        ));
    }
    Ok(())
}

fn copy_cas_objects_to_emit_dir_parallel(
    cas: &Arc<crate::cas::CasStore>,
    emit_dir: &Path,
    target_triple: &str,
    items: Vec<(String, u64, PathBuf)>,
) -> Result<(), String> {
    if items.is_empty() {
        return Ok(());
    }
    let num_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(items.len())
        .max(1);
    let chunk_size = items.len().div_ceil(num_threads);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_threads);
        for chunk in items.chunks(chunk_size) {
            let cas_c = Arc::clone(cas);
            handles.push(scope.spawn(move || -> Result<(), String> {
                for (digest, expected_size, out_rel) in chunk {
                    let key = crate::cas::CasBlobKey::new(digest, false);
                    let path = cas_c.blob_path(&key).map_err(|e| {
                        format!("missing CAS blob path for DTLTO output {digest}: {e}")
                    })?;
                    let parent = path
                        .parent()
                        .ok_or_else(|| format!("invalid CAS blob path for {digest}"))?;
                    let file_name = path
                        .file_name()
                        .ok_or_else(|| format!("invalid CAS blob filename for {digest}"))?;
                    let mut file =
                        safe_fs::open_confined_regular_file(parent, Path::new(file_name)).map_err(
                            |e| format!("failed opening confined CAS blob for {digest}: {e}"),
                        )?;
                    if let Some(out_parent) = out_rel.parent()
                        && !out_parent.as_os_str().is_empty()
                    {
                        safe_fs::ensure_confined_dir_all(emit_dir, out_parent).map_err(|e| {
                            format!(
                                "failed creating emit parent dir {}: {e}",
                                out_parent.display()
                            )
                        })?;
                    }
                    safe_fs::write_confined_regular_file_atomic_from_reader(
                        emit_dir,
                        out_rel,
                        &mut file,
                        *expected_size,
                        digest,
                        0o644,
                        |hdr| {
                            if crate::worker::clang::is_valid_object_for_target(hdr, target_triple)
                            {
                                Ok(())
                            } else {
                                Err(format!(
                                    "DTLTO output {digest} is not a valid object for target {target_triple}"
                                ))
                            }
                        },
                    )
                    .map_err(|e| {
                        format!(
                            "DTLTO failed confined copy of CAS blob {} to {}: {e}",
                            digest,
                            out_rel.display()
                        )
                    })?;
                }
                Ok(())
            }));
        }
        for h in handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err("DTLTO CAS-to-emit copy thread panicked".to_string()),
            }
        }
        Ok(())
    })
}

#[derive(Clone, Default)]
pub struct DtltoCancelToken {
    flag: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl DtltoCancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

#[async_trait::async_trait]
pub trait DtltoHostBridge: Send + Sync {
    /// Two-phase Coordinator batch submit -> upload missing transient blobs via `safe_fs` -> Ok(()).
    /// MUST cancel the batch and remove mailbox on any upload/count failure after Phase-1 accept!
    async fn submit_and_upload_missing(
        &self,
        submit: crate::proto::ThinLtoBatchSubmit,
        digest_to_host_file: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String>;

    /// Signal inputs ready and collect all `job_count` `ThinLtoJobResult` frames (also handling late
    /// `ThinLtoRequestBlobs { rejected_reason }` rejections from `mark_dtlto_batch_inputs_ready`!).
    async fn run_batch_and_collect_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
    ) -> Result<DtltoBatchExecutionOutcome, String>;

    /// Signal inputs ready and stream each `ThinLtoJobResult` into `result_tx` as it arrives.
    /// Default implementation delegates to `run_batch_and_collect_results` and forwards results.
    async fn run_batch_and_stream_job_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
        result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
    ) -> Result<(), String> {
        let outcome = self
            .run_batch_and_collect_results(batch_id, parent_job_id, job_count)
            .await?;
        for res in outcome.results {
            if result_tx.send(res).await.is_err() {
                return Err("DTLTO result receiver dropped".to_string());
            }
        }
        Ok(())
    }

    /// Download a CAS-backed `.o` output (when `obj_zstd_inline` is empty) into raw bytes.
    async fn download_output_object(
        &self,
        digest: &str,
        expected_raw_size: u64,
    ) -> Result<Vec<u8>, String>;

    /// Materializes a CAS-backed `.o` directly to `emit_dir/out_rel`, verifying exact size,
    /// BLAKE3 digest, and target object header before atomic rename.
    async fn materialize_output_object_to_file(
        &self,
        digest: &str,
        expected_raw_size: u64,
        emit_dir: &Path,
        out_rel: &Path,
        target_triple: &str,
        cancel: DtltoCancelToken,
    ) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Err("DTLTO materialization cancelled".to_string());
        }
        let bytes = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err("DTLTO materialization cancelled".to_string());
            }
            res = self.download_output_object(digest, expected_raw_size) => res?,
        };
        if cancel.is_cancelled() {
            return Err("DTLTO materialization cancelled".to_string());
        }
        let expected_digest = digest.to_string();
        let emit_dir_c = emit_dir.to_path_buf();
        let out_rel_c = out_rel.to_path_buf();
        let target_c = target_triple.to_string();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            if cancel.is_cancelled() {
                return Err("DTLTO materialization cancelled".to_string());
            }
            verify_and_write_dtlto_object_atomic(
                &bytes,
                expected_raw_size,
                &expected_digest,
                &target_c,
                &emit_dir_c,
                &out_rel_c,
                "DTLTO",
            )
        })
        .await
        .map_err(|e| format!("DTLTO materialize task panicked: {e}"))?
    }

    /// Materializes a transient-S3 `.o` output directly from `presigned_url` to
    /// `emit_dir/out_rel`, verifying exact size, BLAKE3 digest, and target object header
    /// before atomic rename.
    async fn materialize_transient_s3_object_to_file(
        &self,
        presigned_url: &str,
        digest: &str,
        expected_raw_size: u64,
        emit_dir: &Path,
        out_rel: &Path,
        target_triple: &str,
        cancel: DtltoCancelToken,
    ) -> Result<(), String> {
        let _ = (
            presigned_url,
            digest,
            expected_raw_size,
            emit_dir,
            out_rel,
            target_triple,
            cancel,
        );
        Err("transient S3 DTLTO output download not supported by bridge".to_string())
    }

    /// Materializes a CAS-backed `.o` directly into worker CAS and returns a `PinGuard`,
    /// verifying exact size and target object header.
    async fn materialize_output_object_to_cas(
        &self,
        _digest: &str,
        _expected_size: u64,
        _target_triple: &str,
        _cancel: DtltoCancelToken,
    ) -> Result<crate::cas::PinGuard, String> {
        Err("direct-to-CAS materialization not supported".to_string())
    }

    /// Materializes a transient-S3 `.o` directly into worker CAS and returns a `PinGuard`,
    /// verifying exact size, BLAKE3 digest, and target object header.
    async fn materialize_transient_s3_object_to_cas(
        &self,
        _presigned_get_url: &str,
        _expected_digest: &str,
        _expected_size: u64,
        _target_triple: &str,
        _cancel: DtltoCancelToken,
    ) -> Result<crate::cas::PinGuard, String> {
        Err("direct-to-CAS materialization not supported".to_string())
    }

    /// Best-effort cancel of an active batch and mailbox cleanup on timeout/error/fallback.
    async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str);

    /// Verifies and pins cached Split-DWARF `.dwo` blobs onto the parent job's coordinator lease
    /// before accepting a `thinlto_prelink_v5` cache hit. Returns `Ok(true)` iff every requested
    /// `(dwo_digest, dwo_raw_size)` exists, is tenant-authorized, and is pinned on the coordinator;
    /// `Ok(false)` on any miss; `Err(msg)` on transport/RPC error or unsupported bridge.
    async fn verify_and_pin_job_dwo_outputs(
        &self,
        parent_job_id: &str,
        dwos: &[(String, u64)],
    ) -> Result<bool, String> {
        let _ = (parent_job_id, dwos);
        Err("verify_and_pin_job_dwo_outputs not supported by bridge".to_string())
    }
}

/// Armed DTLTO Split DWARF configuration for a `linux-ns` link leader.
/// Always `None` on KVM link leaders (v1 non-goal) and whenever the request does not
/// enable Linux `-C split-debuginfo=unpacked` + debuginfo with a valid emit-dir remap target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtltoSplitDwarfConfig {
    /// Canonical absolute client `out_dir` with trailing `/` stripped (e.g. `/ws/target/release/deps`).
    pub target_out_dir: String,
    /// Per-binary isolated subdirectory under `dwo/` (e.g. `databend_query-a1b2c3d4`).
    pub scope_dir: String,
}

/// Derives `Some(DtltoSplitDwarfConfig)` when `target_triple` is Linux, `args` enable debuginfo
/// and `-C split-debuginfo=unpacked`, an emit-dir remap target and valid scope directory are
/// present, and a probe path `<target_out_dir>/dwo/<scope_dir>/probe.dwo` passes
/// `crate::dtlto_validate::validate_dtlto_dwo_file_name`.
/// Returns `None` otherwise (graceful fallback to embedded DWARF for DTLTO modules).
pub fn resolve_dtlto_split_dwarf_config(
    target_triple: &str,
    args: &[String],
) -> Option<DtltoSplitDwarfConfig> {
    if !target_triple.contains("linux")
        || !crate::action_key::args_enable_debuginfo(args)
        || !crate::action_key::args_request_unpacked_split_debuginfo(args)
    {
        return None;
    }
    let raw_target = crate::action_key::extract_emit_dir_remap_target(args)?;
    let scope_dir = crate::action_key::extract_dtlto_dwo_scope_dir(args)?;
    let target_out_dir = raw_target.trim_end_matches('/').to_string();
    if !target_out_dir.starts_with('/') || target_out_dir.len() <= 1 {
        return None;
    }
    let probe = format!("{target_out_dir}/dwo/{scope_dir}/probe.dwo");
    if let Err(err) = crate::dtlto_validate::validate_dtlto_dwo_file_name(&probe) {
        tracing::warn!(
            probe = %probe,
            error = %err,
            "disabling DTLTO Split DWARF after probe path validation failure"
        );
        return None;
    }
    Some(DtltoSplitDwarfConfig {
        target_out_dir,
        scope_dir,
    })
}

#[derive(Clone)]
pub struct DtltoLinkLeaderConfig {
    pub llvm_major: u32,
    pub target_triple: String,
    pub tenant_id: String,
    pub bridge: Arc<dyn DtltoHostBridge>,
    pub local_clang_bin: Option<PathBuf>,
    pub work_dir: PathBuf,
    pub transparent_dtlto: bool,
    pub scoped_rlib_dtlto: bool,
    pub rlib_unpack_cache: Option<Arc<crate::worker::rlib_unpack::RlibUnpackCache>>,
    pub prelink_cache: Option<Arc<crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache>>,
    pub cas: Option<Arc<crate::cas::CasStore>>,
    pub mold_bin: Option<PathBuf>,
    pub input_rlib_digests: Arc<HashMap<String, String>>,
    pub split_dwarf: Option<DtltoSplitDwarfConfig>,
    pub rlib_split_fetcher: Option<Arc<dyn crate::worker::rlib_unpack::RlibSplitRemoteFetcher>>,
    pub rlib_split_publisher: Option<Arc<dyn crate::worker::rlib_unpack::RlibSplitPublisher>>,
}

pub struct ExecutionContext {
    pub job_id: String,
    pub rustc_bin: PathBuf,
    pub sandbox: MaterializedSandbox,
    pub normalized_args: Vec<String>,
    pub normalized_env: Vec<EnvVar>,
    pub timeout: Duration,
    pub jobserver_fifo: Option<PathBuf>,
    pub pipelined_tx: Option<tokio::sync::mpsc::Sender<PipelinedMetadataEmit>>,
    pub shard_execution: Option<ShardExecutionConfig>,
    pub link_mode: LinkMode,
    pub worker_glibc: Option<GlibcVersion>,
    pub sysroot_lld: Option<SysrootLldConfig>,
    pub bitcode_shard: Option<BitcodeShardExecutionConfig>,
    pub parallel_frontend_threads: u32,
    pub cpu_slots: u32,
    pub min_memory_bytes: u64,
    pub slot_control_tx: Option<tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>,
    pub rustdoc_test: Option<RustdocTestExecConfig>,
    pub dtlto_config: Option<DtltoLinkLeaderConfig>,
    pub real_ws_manifest_root: Option<String>,
    pub post_link_bg_tx: Option<tokio::sync::oneshot::Sender<Box<dyn FnOnce() + Send>>>,
}

#[derive(Debug)]
pub enum SlotControlMsg {
    /// Permanently release `n` reclaimed CPU slots (drop worker permits + send `JobSlotsReleased`).
    Release(u32),
    /// Request up to `desired_extra` additional CPU slots for link-time boost (`rust-lld`).
    RequestBoost {
        desired_extra: u32,
        reply_tx: tokio::sync::oneshot::Sender<u32>,
    },
    /// Park Link Leader at 0 compute slots while peers execute DTLTO modules.
    /// Returns `true` iff Coordinator acknowledged parking and all worker permits were released.
    ParkDtlto {
        reply_tx: tokio::sync::oneshot::Sender<bool>,
    },
    /// Resume Link Leader with priority (1 base + 0..=desired_extra_slots).
    /// Returns total granted slots (`0` iff cancelled/rejected/disconnected).
    ResumeDtlto {
        desired_extra: u32,
        reply_tx: tokio::sync::oneshot::Sender<u32>,
    },
}

pub(crate) struct SlotReclaimTracker {
    armed: bool,
    stable_ticks: u32,
    stable_min_idle: u32,
    required_stable_ticks: u32,
}

impl SlotReclaimTracker {
    pub(crate) fn new(required_stable_ticks: u32) -> Self {
        Self {
            armed: false,
            stable_ticks: 0,
            stable_min_idle: 0,
            required_stable_ticks: required_stable_ticks.max(1),
        }
    }

    /// Uses `in_use = current_capacity.saturating_sub(idle_tokens)` (safe against adversarial
    /// sandbox writes making `idle_tokens > current_capacity`).
    /// Arms once `in_use >= 2`. Once armed, after `required_stable_ticks` consecutive ticks with
    /// `idle_tokens > 0`, returns `stable_min_idle.min(current_capacity.saturating_sub(1))` and
    /// resets the window.
    pub(crate) fn observe(&mut self, current_capacity: u32, idle_tokens: u32) -> u32 {
        let in_use = current_capacity.saturating_sub(idle_tokens);
        if !self.armed {
            if in_use >= 2 {
                self.armed = true;
            } else {
                return 0;
            }
        }
        if idle_tokens == 0 || current_capacity <= 1 {
            self.stable_ticks = 0;
            self.stable_min_idle = 0;
            return 0;
        }
        if self.stable_ticks == 0 {
            self.stable_min_idle = idle_tokens;
        } else {
            self.stable_min_idle = self.stable_min_idle.min(idle_tokens);
        }
        self.stable_ticks += 1;
        if self.stable_ticks >= self.required_stable_ticks {
            let reclaim = self
                .stable_min_idle
                .min(current_capacity.saturating_sub(1));
            self.stable_ticks = 0;
            self.stable_min_idle = 0;
            reclaim
        } else {
            0
        }
    }
}

pub(crate) fn should_enable_slot_reclaim(
    is_linux_ns: bool,
    current_held_slots: u32,
    is_bitcode_shard: bool,
    has_shard_execution: bool,
    has_slot_control_tx: bool,
    normalized_args: &[String],
) -> bool {
    is_linux_ns
        && current_held_slots >= 2
        && !is_bitcode_shard
        && !has_shard_execution
        && has_slot_control_tx
        && crate::coordinator::state::effective_codegen_slot_cap(normalized_args) > 1
        && !crate::action_key::args_have_lto_enabled(normalized_args)
}

pub fn is_plugin_loader_error(stderr: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(stderr).to_lowercase();
    lower.contains("couldn't load codegen backend")
        || lower.contains("error loading codegen backend")
        || (lower.contains("shardc_codegen")
            && (lower.contains("cannot open shared object file")
                || lower.contains("dlopen")
                || lower.contains("image not found")
                || lower.contains("symbol not found")
                || lower.contains("undefined symbol")))
}

pub fn should_pipeline_rmeta(normalized_args: &[String]) -> bool {
    let mut has_json_artifacts = false;
    let mut has_emit_metadata = false;
    let mut has_emit_link = false;

    let mut i = 0;
    while i < normalized_args.len() {
        let arg = &normalized_args[i];
        if arg == "--" {
            break;
        }
        if let Some(val) = arg.strip_prefix("--json=") {
            if val.split(',').any(|t| t == "artifacts") {
                has_json_artifacts = true;
            }
        } else if arg == "--json" {
            if let Some(val) = normalized_args.get(i + 1)
                && val != "--"
            {
                if val.split(',').any(|t| t == "artifacts") {
                    has_json_artifacts = true;
                }
                i += 1;
            }
        } else if let Some(val) = arg.strip_prefix("--emit=") {
            for tok in val.split(',') {
                let kind = tok.split('=').next().unwrap_or(tok);
                if kind == "metadata" {
                    has_emit_metadata = true;
                } else if kind == "link" {
                    has_emit_link = true;
                }
            }
        } else if arg == "--emit"
            && let Some(val) = normalized_args.get(i + 1)
            && val != "--"
        {
            for tok in val.split(',') {
                let kind = tok.split('=').next().unwrap_or(tok);
                if kind == "metadata" {
                    has_emit_metadata = true;
                } else if kind == "link" {
                    has_emit_link = true;
                }
            }
            i += 1;
        }
        i += 1;
    }

    has_json_artifacts && has_emit_metadata && has_emit_link
}

#[async_trait::async_trait]
pub trait Executor: Send + Sync {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        cancel: tokio::sync::oneshot::Receiver<()>,
        cas_uploader: Arc<dyn OutputUploader>,
    ) -> ExecutionOutcome;
}

#[derive(Debug, Clone)]
pub struct LocalProcessExecutor {
    sandbox_mode: WorkerSandboxMode,
    helper_exe: Option<PathBuf>,
}

impl LocalProcessExecutor {
    pub fn new() -> Self {
        Self {
            sandbox_mode: WorkerSandboxMode::None,
            helper_exe: None,
        }
    }

    pub fn with_sandbox_mode(sandbox_mode: WorkerSandboxMode) -> Self {
        Self {
            sandbox_mode,
            helper_exe: None,
        }
    }

    pub fn with_helper_exe(mut self, helper_exe: Option<PathBuf>) -> Self {
        self.helper_exe = helper_exe;
        self
    }
}

impl Default for LocalProcessExecutor {
    fn default() -> Self {
        Self::new()
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn split_line_and_ending(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(without_lf) = line.strip_suffix(b"\n") {
        if let Some(without_crlf) = without_lf.strip_suffix(b"\r") {
            (without_crlf, b"\r\n")
        } else {
            (without_lf, b"\n")
        }
    } else {
        (line, b"")
    }
}

fn normalize_json_value(val: &mut serde_json::Value, sandbox_root_str: &str) {
    match val {
        serde_json::Value::String(s) => {
            if s.contains(sandbox_root_str) {
                *s = s.replace(sandbox_root_str, CANONICAL_PREFIX);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                normalize_json_value(item, sandbox_root_str);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                normalize_json_value(v, sandbox_root_str);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

pub(crate) fn normalize_worker_stderr(stderr_raw: &[u8], sandbox_root_str: &str) -> Vec<u8> {
    if sandbox_root_str.is_empty() {
        return stderr_raw.to_vec();
    }

    let mut out = Vec::with_capacity(stderr_raw.len());
    for line in stderr_raw.split_inclusive(|&b| b == b'\n') {
        let (body, ending) = split_line_and_ending(line);
        let trimmed = body.trim_ascii();
        if trimmed.starts_with(b"{")
            && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(trimmed)
        {
            normalize_json_value(&mut val, sandbox_root_str);
            if let Ok(serialized) = serde_json::to_vec(&val) {
                out.extend_from_slice(&serialized);
                out.extend_from_slice(ending);
                continue;
            }
        }
        let replaced = replace_bytes(
            body,
            sandbox_root_str.as_bytes(),
            CANONICAL_PREFIX.as_bytes(),
        );
        out.extend_from_slice(&replaced);
        out.extend_from_slice(ending);
    }
    out
}

fn strip_ansi_csi(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
                j += 1;
            }
            while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX: &str = "virtual sysroot lld linking failed";
const MAX_LINK_FALLBACK_EXCERPT_BYTES: usize = 384;
const MAX_LINK_FALLBACK_WARN_STDERR_BYTES: usize = 4096;

fn truncate_utf8_with_ellipsis(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        let end = s.floor_char_boundary(max_bytes);
        return s[..end].to_string();
    }
    let end = s.floor_char_boundary(max_bytes - 3);
    format!("{}...", &s[..end])
}

pub(crate) fn format_virtual_sysroot_link_fallback_reason(
    stderr: &str,
    stdout: Option<&str>,
) -> String {
    const ACTIONABLE_TOKENS: &[&str] = &[
        "ld.lld",
        "rust-lld",
        "shardc-lld-driver",
        "dtlto",
        "undefined symbol",
        "cannot find",
        "unable to find",
        "relocation",
        "out of memory",
        "no space left",
        "file too large",
        "permission denied",
        "error:",
        "failed",
    ];

    let mut texts: Vec<String> = Vec::new();
    for raw_line in stderr.lines().chain(stdout.into_iter().flat_map(str::lines)) {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            collect_diagnostic_texts_from_json(&val, &mut texts);
            continue;
        }
        texts.push(strip_ansi_csi(raw_line));
    }

    let mut actionable_line: Option<String> = None;
    let mut fallback_line: Option<String> = None;

    for text in &texts {
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            let normalized = trimmed
                .strip_prefix("= note:")
                .or_else(|| trimmed.strip_prefix("note:"))
                .unwrap_or(trimmed)
                .trim();

            if normalized.is_empty()
                || normalized.chars().all(|c| c == '|' || c.is_whitespace())
                || normalized.starts_with('"')
                || normalized.starts_with("LC_ALL=")
            {
                continue;
            }

            let lower = normalized.to_ascii_lowercase();
            if (lower.contains("linking with ") && lower.contains("failed"))
                || lower.contains("aborting due to")
                || lower.contains("some arguments are omitted")
                || lower.contains("for more information")
                || lower.contains("use --verbose")
            {
                continue;
            }

            if ACTIONABLE_TOKENS.iter().any(|tok| lower.contains(tok)) {
                actionable_line = Some(normalized.to_string());
                break;
            }
            if fallback_line.is_none() {
                fallback_line = Some(normalized.to_string());
            }
        }
        if actionable_line.is_some() {
            break;
        }
    }

    let Some(selected) = actionable_line.or(fallback_line) else {
        return VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX.to_string();
    };

    let mut cleaned = String::with_capacity(selected.len());
    for c in selected.chars() {
        if matches!(c, '\t' | '\r' | '\n') {
            cleaned.push(' ');
        } else if !c.is_control() {
            cleaned.push(c);
        }
    }

    let mut redacted = String::with_capacity(cleaned.len());
    let mut i = 0;
    let mut prev_char: Option<char> = None;
    while i < cleaned.len() {
        let ch = cleaned[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        let trigger_ok = match prev_char {
            None => true,
            Some(p) => p.is_whitespace() || matches!(p, '(' | '"' | '\'' | '`' | '='),
        };
        if ch == '/' && trigger_ok {
            let start = i;
            let mut end = i + ch_len;
            while end < cleaned.len() {
                let next_ch = cleaned[end..].chars().next().unwrap();
                if next_ch.is_whitespace()
                    || matches!(next_ch, ')' | '"' | '\'' | '`' | ',' | ';' | ':')
                {
                    break;
                }
                end += next_ch.len_utf8();
            }
            let seg = &cleaned[start..end];
            let keep_virtual_shardc_path =
                seg.starts_with("/__shardc__/") && !seg.contains("/../") && !seg.ends_with("/..");
            if seg.len() > 1 && !keep_virtual_shardc_path {
                redacted.push_str("<path>");
            } else {
                redacted.push_str(seg);
            }
            prev_char = cleaned[..end].chars().next_back();
            i = end;
        } else {
            redacted.push(ch);
            prev_char = Some(ch);
            i += ch_len;
        }
    }

    let mut collapsed = String::with_capacity(redacted.len());
    let mut prev_space = false;
    for c in redacted.trim().chars() {
        if c == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(c);
            prev_space = false;
        }
    }
    let excerpt_trimmed = collapsed.trim();
    if excerpt_trimmed.is_empty() {
        return VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX.to_string();
    }

    let excerpt = truncate_utf8_with_ellipsis(excerpt_trimmed, MAX_LINK_FALLBACK_EXCERPT_BYTES);
    format!("{VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX}: {excerpt}")
}

fn collect_diagnostic_texts_from_json(val: &serde_json::Value, out: &mut Vec<String>) {
    let Some(obj) = val.as_object() else {
        return;
    };
    if let Some(serde_json::Value::String(msg)) = obj.get("message") {
        out.push(strip_ansi_csi(msg));
    }
    if let Some(serde_json::Value::String(rendered)) = obj.get("rendered") {
        out.push(strip_ansi_csi(rendered));
    }
    if let Some(serde_json::Value::Array(children)) = obj.get("children") {
        for child in children {
            collect_diagnostic_texts_from_json(child, out);
        }
    }
}

pub(crate) fn is_valid_missing_native_lib_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MISSING_NATIVE_LIB_NAME_BYTES
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '\0' | '"') || c.is_control())
}

// Single-arch 64-bit little-endian ARM64 Mach-O executable header constants.
const MACHO_MAGIC_64_LE: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe]; // 0xfeedfacf LE
const MACHO_CPU_TYPE_ARM64: u32 = 0x0100_000c; // CPU_TYPE_ARM64
const MACHO_FILETYPE_EXECUTE: u32 = 2; // MH_EXECUTE
const MACHO_HEADER_64_BYTES: usize = 32;

/// Validates that `header` (at least 32 bytes from offset 0 of a file of length `file_size`)
/// is a single-arch 64-bit little-endian ARM64 Mach-O executable (`MH_EXECUTE`), rejecting
/// fat/universal binaries (`0xcafebabe`/`0xbebafeca`/`0xcafebabf`/`0xbfbafeca`), ELF,
/// truncated load commands (`32 + sizeofcmds > file_size`), and non-ARM64 / non-executable Mach-O.
/// Exported `pub` so integration tests under `tests/` can assert directly on linked outputs.
pub fn validate_macho_arm64_executable_header(
    header: &[u8],
    file_size: u64,
) -> Result<(), String> {
    if header.len() < MACHO_HEADER_64_BYTES || file_size < MACHO_HEADER_64_BYTES as u64 {
        return Err(format!("Mach-O output too small ({file_size} bytes)"));
    }
    let magic = &header[0..4];
    if matches!(
        magic,
        [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    ) {
        return Err("fat/universal Mach-O executable is unsupported".to_string());
    }
    if magic != MACHO_MAGIC_64_LE {
        return Err(format!("unexpected Mach-O magic {:02x?}", magic));
    }
    let cputype = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if cputype != MACHO_CPU_TYPE_ARM64 {
        return Err(format!(
            "unexpected Mach-O cputype 0x{cputype:08x} (expected arm64)"
        ));
    }
    let filetype = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if filetype != MACHO_FILETYPE_EXECUTE {
        return Err(format!(
            "unexpected Mach-O filetype {filetype} (expected MH_EXECUTE=2)"
        ));
    }
    let sizeofcmds = u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as u64;
    if (MACHO_HEADER_64_BYTES as u64).saturating_add(sizeofcmds) > file_size {
        return Err(format!(
            "Mach-O load commands (32 + {sizeofcmds}) exceed file size {file_size}"
        ));
    }
    Ok(())
}

const PE_DOS_HEADER_BYTES: usize = 64;
const PE_HEADER_PREFIX_BYTES: usize = 26;
const PE_MACHINE_AMD64: u16 = 0x8664;
const PE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const PE_OPT_HEADER_MAGIC_PE32PLUS: u16 = 0x020b;
const PE_SECTION_HEADER_BYTES: u64 = 40;

fn validate_pe32plus_amd64_headers(
    dos_hdr: &[u8; PE_DOS_HEADER_BYTES],
    file_size: u64,
    read_pe_hdr: impl FnOnce(u64) -> Result<[u8; PE_HEADER_PREFIX_BYTES], String>,
) -> Result<(), String> {
    if file_size < PE_DOS_HEADER_BYTES as u64 {
        return Err(format!("PE32+ output too small ({file_size} bytes)"));
    }
    if &dos_hdr[0..2] != b"MZ" {
        return Err(format!("unexpected DOS magic {:02x?}", &dos_hdr[0..2]));
    }
    let e_lfanew = u64::from(u32::from_le_bytes([
        dos_hdr[0x3c],
        dos_hdr[0x3d],
        dos_hdr[0x3e],
        dos_hdr[0x3f],
    ]));
    if e_lfanew < PE_DOS_HEADER_BYTES as u64 {
        return Err(format!("invalid PE e_lfanew {e_lfanew} (< 64)"));
    }
    if e_lfanew
        .checked_add(PE_HEADER_PREFIX_BYTES as u64)
        .is_none_or(|end| end > file_size)
    {
        return Err(format!(
            "PE header at {e_lfanew} exceeds file size {file_size}"
        ));
    }
    let hdr = read_pe_hdr(e_lfanew)?;
    if &hdr[0..4] != b"PE\0\0" {
        return Err(format!("unexpected PE signature {:02x?}", &hdr[0..4]));
    }
    let machine = u16::from_le_bytes([hdr[4], hdr[5]]);
    if machine != PE_MACHINE_AMD64 {
        return Err(format!(
            "unexpected PE machine 0x{machine:04x} (expected AMD64 0x8664)"
        ));
    }
    let num_sections = u64::from(u16::from_le_bytes([hdr[6], hdr[7]]));
    if num_sections == 0 {
        return Err("PE image has zero sections".to_string());
    }
    let size_of_opt_header = u64::from(u16::from_le_bytes([hdr[20], hdr[21]]));
    if size_of_opt_header < 2 {
        return Err(format!(
            "PE SizeOfOptionalHeader {size_of_opt_header} too small"
        ));
    }
    let characteristics = u16::from_le_bytes([hdr[22], hdr[23]]);
    if (characteristics & PE_FILE_EXECUTABLE_IMAGE) == 0 {
        return Err(format!(
            "PE characteristics 0x{characteristics:04x} missing IMAGE_FILE_EXECUTABLE_IMAGE"
        ));
    }
    let opt_magic = u16::from_le_bytes([hdr[24], hdr[25]]);
    if opt_magic != PE_OPT_HEADER_MAGIC_PE32PLUS {
        return Err(format!(
            "unexpected PE optional header magic 0x{opt_magic:04x} (expected PE32+ 0x020b)"
        ));
    }
    let sec_table_end = e_lfanew
        .checked_add(24)
        .and_then(|o| o.checked_add(size_of_opt_header))
        .and_then(|o| {
            num_sections
                .checked_mul(PE_SECTION_HEADER_BYTES)
                .and_then(|bytes| o.checked_add(bytes))
        })
        .ok_or_else(|| "PE section table offset overflow".to_string())?;
    if sec_table_end > file_size {
        return Err(format!(
            "PE section table end {sec_table_end} exceeds file size {file_size}"
        ));
    }
    Ok(())
}

/// Validates that `data` is a PE32+ AMD64 image (`MZ`, `e_lfanew >= 64`, `PE\0\0`,
/// `Machine == 0x8664`, `IMAGE_FILE_EXECUTABLE_IMAGE`, `NumberOfSections >= 1`,
/// `SizeOfOptionalHeader >= 2`, optional magic `0x020b`, and section table within bounds).
pub fn validate_pe32plus_amd64_image_bytes(data: &[u8]) -> Result<(), String> {
    let file_size = data.len() as u64;
    if data.len() < PE_DOS_HEADER_BYTES {
        return Err(format!("PE32+ output too small ({file_size} bytes)"));
    }
    let mut dos_hdr = [0u8; PE_DOS_HEADER_BYTES];
    dos_hdr.copy_from_slice(&data[..PE_DOS_HEADER_BYTES]);
    validate_pe32plus_amd64_headers(&dos_hdr, file_size, |e_lfanew| {
        let start = usize::try_from(e_lfanew)
            .map_err(|_| "PE e_lfanew exceeds address space".to_string())?;
        let end = start
            .checked_add(PE_HEADER_PREFIX_BYTES)
            .ok_or_else(|| "PE header offset overflow".to_string())?;
        let slice = data
            .get(start..end)
            .ok_or_else(|| format!("PE header at {e_lfanew} exceeds file size {file_size}"))?;
        let mut hdr = [0u8; PE_HEADER_PREFIX_BYTES];
        hdr.copy_from_slice(slice);
        Ok(hdr)
    })
}

/// Validates an already-opened PE32+ AMD64 image file using positioned `read_at` calls
/// so the caller's file cursor is never mutated.
pub fn validate_pe32plus_amd64_image_file(
    file: &std::fs::File,
    file_size: u64,
) -> Result<(), String> {
    fn read_exact_at_file(
        file: &std::fs::File,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<(), String> {
        let mut read = 0usize;
        while read < buf.len() {
            let pos = offset
                .checked_add(read as u64)
                .ok_or_else(|| "PE file offset overflow".to_string())?;
            match std::os::unix::fs::FileExt::read_at(file, &mut buf[read..], pos) {
                Ok(0) => {
                    return Err("unexpected EOF reading PE header".to_string());
                }
                Ok(n) => read += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("I/O error reading PE header: {e}")),
            }
        }
        Ok(())
    }

    if file_size < PE_DOS_HEADER_BYTES as u64 {
        return Err(format!("PE32+ output too small ({file_size} bytes)"));
    }
    let mut dos_hdr = [0u8; PE_DOS_HEADER_BYTES];
    read_exact_at_file(file, 0, &mut dos_hdr)?;
    validate_pe32plus_amd64_headers(&dos_hdr, file_size, |e_lfanew| {
        let mut hdr = [0u8; PE_HEADER_PREFIX_BYTES];
        read_exact_at_file(file, e_lfanew, &mut hdr)?;
        Ok(hdr)
    })
}

pub(crate) fn is_msvc_pe_image_candidate(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    !lower.ends_with(".d")
        && !lower.ends_with(".rmeta")
        && !lower.ends_with(".rlib")
        && !lower.ends_with(".pdb")
        && !lower.ends_with(".lib")
        && !lower.ends_with(".exp")
}

pub(crate) fn is_msvc_skip_leak_scan_ext(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".pdb") || lower.ends_with(".exp")
}

/// Shared non-binary artifact path exclusion used by both `executor.rs` and `guest_verify.rs`.
/// Matches case-insensitively (`let lower = rel_path.to_ascii_lowercase();`, mirroring
/// `is_msvc_pe_image_candidate`) and returns `true` if `rel_path` has a non-linked-binary
/// extension/path component (`.d`, `.rlib`, `.rmeta`, `.rcgu.bc`, `.bc`, `.dwp`, `.dwo`, `.o`,
/// `.a`, `.pdb`, `.lib`, `.exp`, or `.dsym/` / ends with `.dsym`).
pub(crate) fn is_excluded_delta_artifact_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".d")
        || lower.ends_with(".rlib")
        || lower.ends_with(".rmeta")
        || lower.ends_with(".rcgu.bc")
        || lower.ends_with(".bc")
        || lower.ends_with(".dwp")
        || lower.ends_with(".dwo")
        || lower.ends_with(".o")
        || lower.ends_with(".a")
        || lower.ends_with(".pdb")
        || lower.ends_with(".lib")
        || lower.ends_with(".exp")
        || lower.contains(".dsym/")
        || lower.ends_with(".dsym")
}

pub(crate) fn parse_lld_missing_native_libs(stderr: &[u8]) -> Vec<String> {
    const GNU_NEEDLE: &str = "unable to find library -l";
    const DARWIN_LIB_NEEDLE: &str = "library not found for -l";
    const DARWIN_FW_NEEDLE: &str = "framework not found ";
    const MSVC_MISSING_NEEDLE: &str = "could not open '";

    let lossy = String::from_utf8_lossy(stderr);
    let mut texts = Vec::new();
    for line in lossy.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            collect_diagnostic_texts_from_json(&val, &mut texts);
            continue;
        }
        texts.push(strip_ansi_csi(line));
    }

    let mut libs = Vec::new();
    let mut seen = HashSet::new();
    for text in &texts {
        for diag_line in text.lines() {
            let mut offset = 0;
            while let Some(pos) = diag_line[offset..].find(GNU_NEEDLE) {
                let start = offset + pos + GNU_NEEDLE.len();
                let rest = &diag_line[start..];
                let token_end = rest
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(rest.len());
                let token = rest[..token_end].trim_end_matches(['\r', ',', ';', ')', '"', '\'']);
                let valid = match token.strip_prefix(':') {
                    Some(verbatim_name) => is_valid_missing_native_lib_component(verbatim_name),
                    None => is_valid_missing_native_lib_component(token),
                };
                if valid && seen.insert(token.to_string()) {
                    libs.push(token.to_string());
                    if libs.len() >= MAX_MISSING_NATIVE_LIBS {
                        return libs;
                    }
                }
                offset = start + token_end;
            }

            let mut offset = 0;
            while let Some(pos) = diag_line[offset..].find(DARWIN_LIB_NEEDLE) {
                let start = offset + pos + DARWIN_LIB_NEEDLE.len();
                let rest = &diag_line[start..];
                let token_end = rest
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(rest.len());
                let token = rest[..token_end].trim_end_matches(['\r', ',', ';', ')', '"', '\'']);
                if !token.starts_with(':')
                    && is_valid_missing_native_lib_component(token)
                    && seen.insert(token.to_string())
                {
                    libs.push(token.to_string());
                    if libs.len() >= MAX_MISSING_NATIVE_LIBS {
                        return libs;
                    }
                }
                offset = start + token_end;
            }

            let mut offset = 0;
            while let Some(pos) = diag_line[offset..].find(DARWIN_FW_NEEDLE) {
                let start = offset + pos + DARWIN_FW_NEEDLE.len();
                let rest = &diag_line[start..];
                let after_prefix = rest
                    .strip_prefix("for -framework ")
                    .or_else(|| rest.strip_prefix("for -weak_framework "))
                    .unwrap_or(rest);
                let consumed_prefix = rest.len() - after_prefix.len();
                let token_end = after_prefix
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(after_prefix.len());
                let name = after_prefix[..token_end]
                    .trim_end_matches(['\r', ',', ';', ')', '"', '\'']);
                if is_valid_missing_native_lib_component(name) {
                    let emit = format!("framework:{name}");
                    if seen.insert(emit.clone()) {
                        libs.push(emit);
                        if libs.len() >= MAX_MISSING_NATIVE_LIBS {
                            return libs;
                        }
                    }
                }
                offset = start + consumed_prefix + token_end;
            }

            let mut offset = 0;
            while let Some(pos) = diag_line[offset..].find(MSVC_MISSING_NEEDLE) {
                let start = offset + pos + MSVC_MISSING_NEEDLE.len();
                let rest = &diag_line[start..];
                let Some(end_rel) = rest.find('\'') else {
                    break;
                };
                let lib_name = &rest[..end_rel];
                if !lib_name.starts_with(':')
                    && lib_name.len() > 4
                    && lib_name.as_bytes()[lib_name.len() - 4..].eq_ignore_ascii_case(b".lib")
                    && is_valid_missing_native_lib_component(lib_name)
                {
                    let emit = format!(":{lib_name}");
                    if seen.insert(emit.clone()) {
                        libs.push(emit);
                        if libs.len() >= MAX_MISSING_NATIVE_LIBS {
                            return libs;
                        }
                    }
                }
                offset = start + end_rel + 1;
            }
        }
    }

    libs
}

fn collect_shard_env_dep_lines(
    emit_dir: &Path,
    sandbox_root_str: &str,
) -> Result<Vec<String>, String> {
    let mut d_files: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(emit_dir).follow_links(false) {
        let entry = entry.map_err(|e| format!("failed walking emit_dir: {e}"))?;
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            return Err(format!(
                "non-regular entry rejected in emit_dir: {}",
                entry.path().display()
            ));
        }
        if entry.path().to_string_lossy().ends_with(".d") {
            let rel = entry
                .path()
                .strip_prefix(emit_dir)
                .map_err(|e| format!("failed computing shard dep rel_path: {e}"))?;
            d_files.push(rel.to_path_buf());
        }
    }
    d_files.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    if d_files.is_empty() {
        return Err(
            "shard missing expected .d dep-info file for env-dep verification".to_string(),
        );
    }

    let escaped_sandbox = sandbox_root_str.replace(' ', "\\ ");
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for rel_path in d_files {
        let data = safe_fs::read_confined_bytes(emit_dir, &rel_path, MAX_DEPFILE_BYTES)
            .map_err(|e| format!("failed reading shard dep-info {}: {e}", rel_path.display()))?;
        for raw_line in data.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if !line.starts_with(b"# env-dep:") {
                continue;
            }
            let mut normalized = replace_bytes(
                line,
                escaped_sandbox.as_bytes(),
                CANONICAL_PREFIX.as_bytes(),
            );
            normalized = replace_bytes(
                &normalized,
                sandbox_root_str.as_bytes(),
                CANONICAL_PREFIX.as_bytes(),
            );
            let line_str = String::from_utf8(normalized).map_err(|e| {
                format!("non-UTF-8 # env-dep: line in {}: {e}", rel_path.display())
            })?;
            if seen.insert(line_str.clone()) {
                lines.push(line_str);
            }
        }
    }
    Ok(lines)
}

async fn collect_shard_blob(
    shard_dir: &Path,
    filename: &str,
    seen_digests: &mut HashSet<String>,
    inline_total_bytes: &mut usize,
    inline_outputs: &mut Vec<InlineBlob>,
    to_upload: &mut Vec<OutputUploadEntry>,
) -> Result<OutputFile, String> {
    let full_path = shard_dir.join(filename);
    let shard_dir_c = shard_dir.to_path_buf();
    let filename_c = filename.to_string();
    let inline_budget = MAX_INLINE_OUTPUT_TOTAL_BYTES.saturating_sub(*inline_total_bytes);
    let can_inline_more = inline_outputs.len() < MAX_INLINE_OUTPUT_BLOBS;

    let (maybe_inline_data, digest, actual_size) = tokio::task::spawn_blocking(move || {
        let mut file = safe_fs::open_confined_regular_file(&shard_dir_c, Path::new(&filename_c))
            .map_err(|e| format!("failed opening shard artifact {filename_c}: {e}"))?;
        let size_bytes = file
            .metadata()
            .map_err(|e| format!("failed stating shard artifact {filename_c}: {e}"))?
            .len();
        if can_inline_more
            && size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64
            && size_bytes <= inline_budget as u64
        {
            let data = safe_fs::read_opened_file_bounded(&mut file, MAX_INLINE_OUTPUT_FILE_BYTES)
                .map_err(|e| format!("failed reading shard artifact {filename_c}: {e}"))?;
            let digest = blake3::hash(&data).to_hex().to_string();
            let actual_size = data.len() as u64;
            Ok::<(Option<Vec<u8>>, String, u64), String>((Some(data), digest, actual_size))
        } else {
            let (digest, actual_size) = safe_fs::hash_opened_file_streaming(&mut file)
                .map_err(|e| format!("failed hashing shard artifact {filename_c}: {e}"))?;
            Ok((None, digest, actual_size))
        }
    })
    .await
    .map_err(|e| format!("shard artifact task failed {filename}: {e}"))??;

    if seen_digests.insert(digest.clone()) {
        if let Some(data) = maybe_inline_data {
            if inline_outputs.len() < MAX_INLINE_OUTPUT_BLOBS
                && data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
                && inline_total_bytes.saturating_add(data.len()) <= MAX_INLINE_OUTPUT_TOTAL_BYTES
            {
                *inline_total_bytes += data.len();
                inline_outputs.push(encode_inline_blob(digest.clone(), data));
            } else {
                to_upload.push(OutputUploadEntry {
                    digest: digest.clone(),
                    is_executable: false,
                    is_linked_binary: false,
                    rel_path: String::new(),
                    payload: OutputUploadPayload::Bytes(data),
                });
            }
        } else {
            to_upload.push(OutputUploadEntry {
                digest: digest.clone(),
                is_executable: false,
                is_linked_binary: false,
                rel_path: String::new(),
                payload: OutputUploadPayload::File {
                    path: full_path,
                    size_bytes: actual_size,
                },
            });
        }
    }

    Ok(OutputFile {
        rel_path: filename.to_string(),
        digest,
        size_bytes: actual_size,
        is_executable: false,
    })
}

async fn recv_cancel(cancel: tokio::sync::oneshot::Receiver<()>) {
    if cancel.await.is_err() {
        std::future::pending::<()>().await;
    }
}

struct ProcessGroupGuard {
    pid: Option<u32>,
    stdout_abort: Option<tokio::task::AbortHandle>,
    stderr_abort: Option<tokio::task::AbortHandle>,
}

impl ProcessGroupGuard {
    fn new(
        pid: Option<u32>,
        stdout_abort: tokio::task::AbortHandle,
        stderr_abort: tokio::task::AbortHandle,
    ) -> Self {
        Self {
            pid,
            stdout_abort: Some(stdout_abort),
            stderr_abort: Some(stderr_abort),
        }
    }

    fn disarm_process(&mut self) {
        self.pid = None;
    }

    fn disarm_readers(&mut self) {
        self.stdout_abort = None;
        self.stderr_abort = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        if let Some(h) = self.stdout_abort.take() {
            h.abort();
        }
        if let Some(h) = self.stderr_abort.take() {
            h.abort();
        }
    }
}

async fn kill_child_pg_and_wait(
    pid: Option<u32>,
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
) {
    if let Some(pid) = pid {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    let _ = child.wait().await;
    pg_guard.disarm_process();
}

async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut pipe: R,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        let n = pipe.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        let rem = max_bytes.saturating_sub(kept.len());
        if rem > 0 {
            kept.extend_from_slice(&scratch[..n.min(rem)]);
        }
    }
    Ok(kept)
}

struct BoundedStderrLineReader<R> {
    reader: BufReader<R>,
    captured: Vec<u8>,
    max_stderr_bytes: usize,
    max_line_bytes: usize,
}

impl<R: tokio::io::AsyncRead + Unpin> BoundedStderrLineReader<R> {
    fn new(pipe: R, max_stderr_bytes: usize, max_line_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(pipe),
            captured: Vec::new(),
            max_stderr_bytes,
            max_line_bytes,
        }
    }

    /// Reads the next complete line whose byte length is `<= max_line_bytes` when
    /// `scan_lines` is true. Lines exceeding `max_line_bytes` are discarded from the
    /// line buffer (without OOM) while still being drained to EOF and captured up to
    /// `max_stderr_bytes`. When `scan_lines` is false, drains the remaining stream
    /// to EOF (capturing up to `max_stderr_bytes`) and returns `Ok(None)`.
    async fn next_line(&mut self, scan_lines: bool) -> std::io::Result<Option<Vec<u8>>> {
        let mut line_buf = Vec::new();
        let mut line_overflowed = false;
        loop {
            let buf = self.reader.fill_buf().await?;
            if buf.is_empty() {
                if scan_lines && !line_overflowed && !line_buf.is_empty() {
                    return Ok(Some(line_buf));
                }
                return Ok(None);
            }
            if !scan_lines {
                let n = buf.len();
                let rem = self.max_stderr_bytes.saturating_sub(self.captured.len());
                if rem > 0 {
                    self.captured.extend_from_slice(&buf[..n.min(rem)]);
                }
                self.reader.consume(n);
                continue;
            }
            let newline_pos = buf.iter().position(|&b| b == b'\n');
            let take = newline_pos.map_or(buf.len(), |idx| idx + 1);
            let seg = &buf[..take];
            let rem = self.max_stderr_bytes.saturating_sub(self.captured.len());
            if rem > 0 {
                self.captured.extend_from_slice(&seg[..seg.len().min(rem)]);
            }
            if !line_overflowed {
                if line_buf.len().saturating_add(seg.len()) <= self.max_line_bytes {
                    line_buf.extend_from_slice(seg);
                } else {
                    line_overflowed = true;
                    line_buf.clear();
                    line_buf.shrink_to(0);
                }
            }
            self.reader.consume(take);
            if newline_pos.is_some() {
                if !line_overflowed {
                    return Ok(Some(line_buf));
                }
                line_buf.clear();
                line_overflowed = false;
            }
        }
    }

    fn into_captured(self) -> Vec<u8> {
        self.captured
    }
}

async fn send_bitcode_swap_response_with_timeout(
    stream: &mut tokio::net::UnixStream,
    resp: &crate::worker::lld_driver::LldBitcodeSwapResponse,
    timeout: Duration,
) -> Result<(), String> {
    let mut payload = serde_json::to_string(resp)
        .map_err(|e| format!("failed serializing bitcode lld IPC response: {e}"))?;
    payload.push('\n');
    match tokio::time::timeout(timeout, async {
        stream
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| format!("bitcode lld IPC write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("bitcode lld IPC flush failed: {e}"))?;
        let _ = stream.shutdown().await;
        Ok::<(), String>(())
    })
    .await
    {
        Ok(res) => res,
        Err(_elapsed) => Err(format!("bitcode lld IPC write timed out after {timeout:?}")),
    }
}

async fn send_bitcode_swap_response(
    stream: &mut tokio::net::UnixStream,
    resp: &crate::worker::lld_driver::LldBitcodeSwapResponse,
) -> Result<(), String> {
    send_bitcode_swap_response_with_timeout(stream, resp, BITCODE_IPC_WRITE_TIMEOUT).await
}

async fn handle_lld_boost_connection(
    mut stream: tokio::net::UnixStream,
    slot_control_tx: Option<&tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>,
    cgroup_guard: Option<&crate::worker::cgroup::JobCgroupGuard>,
    current_held_slots: &mut u32,
    last_cgroup_slots: &mut u32,
) {
    const MAX_BOOST_REQ_BYTES: usize = 4096;
    let mut req_line = String::new();
    let read_res = {
        let mut reader = BufReader::new((&mut stream).take(MAX_BOOST_REQ_BYTES as u64 + 1));
        tokio::time::timeout(Duration::from_millis(500), reader.read_line(&mut req_line)).await
    };
    let parsed_req: Option<crate::worker::lld_driver::LldLinkBoostRequest> = match read_res {
        Ok(Ok(n)) if n > 0 && req_line.len() <= MAX_BOOST_REQ_BYTES => {
            serde_json::from_str(req_line.trim_end_matches(['\r', '\n'])).ok()
        }
        _ => None,
    };

    let Some(req) = parsed_req else {
        if let Some(cg) = cgroup_guard
            && *last_cgroup_slots != *current_held_slots
            && matches!(cg.update_cpu_slots(*current_held_slots).await, Ok(true))
        {
            *last_cgroup_slots = *current_held_slots;
        }
        return;
    };

    let target = req
        .desired_threads
        .clamp(1, crate::worker::lld_driver::DEFAULT_LINK_BOOST_SLOTS);
    let desired_extra = target.saturating_sub(*current_held_slots);
    if desired_extra > 0
        && let Some(tx) = slot_control_tx
    {
        let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
        if tx
            .send(SlotControlMsg::RequestBoost {
                desired_extra,
                reply_tx,
            })
            .is_ok()
        {
            let granted = match tokio::time::timeout(Duration::from_millis(750), &mut reply_rx)
                .await
            {
                Ok(Ok(g)) => g,
                Ok(Err(_)) => 0,
                Err(_elapsed) => {
                    reply_rx.close();
                    if let Ok(late_g) = reply_rx.try_recv()
                        && late_g > 0
                    {
                        let _ = tx.send(SlotControlMsg::Release(late_g));
                    }
                    0
                }
            };
            if granted > 0 {
                let new_slots = current_held_slots.saturating_add(granted);
                if let Some(cg) = cgroup_guard {
                    if matches!(cg.update_cpu_slots(new_slots).await, Ok(true)) {
                        *current_held_slots = new_slots;
                        *last_cgroup_slots = new_slots;
                    } else {
                        let _ = tx.send(SlotControlMsg::Release(granted));
                    }
                } else {
                    *current_held_slots = new_slots;
                }
            }
        }
    }

    if let Some(cg) = cgroup_guard
        && *last_cgroup_slots != *current_held_slots
        && matches!(cg.update_cpu_slots(*current_held_slots).await, Ok(true))
    {
        *last_cgroup_slots = *current_held_slots;
    }

    let resp = crate::worker::lld_driver::LldLinkBoostResponse {
        threads: (*current_held_slots).max(1),
    };
    if let Ok(mut payload) = serde_json::to_string(&resp) {
        payload.push('\n');
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            stream.write_all(payload.as_bytes()).await?;
            stream.flush().await?;
            let _ = stream.shutdown().await;
            Ok::<(), std::io::Error>(())
        })
        .await;
    }
}

#[derive(Debug, serde::Deserialize)]
struct DistFileJson {
    common: DistFileCommon,
    jobs: Vec<DistFileJob>,
}

#[derive(Debug, serde::Deserialize)]
struct DistFileCommon {
    args: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
struct DistFileJob {
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
    #[serde(default)]
    outputs: Vec<String>,
}

struct ParsedDistFile {
    submit: crate::proto::ThinLtoBatchSubmit,
    validated_common_args: Vec<String>,
    digest_to_host_file: HashMap<String, ConfinedHostFile>,
    job_out_rels: Vec<PathBuf>,
    job_dwo_rel_paths: Vec<Option<String>>,
}

#[derive(Clone)]
struct DtltoHostStageContext {
    roots: crate::worker::rlib_unpack::HostStagePathRoots,
    tenant_id: String,
    input_rlib_digests: Arc<HashMap<String, String>>,
    cache: Arc<crate::worker::rlib_unpack::RlibUnpackCache>,
    split_tools: Option<crate::worker::clang::LlvmSplitTools>,
    lld_bin: PathBuf,
    prelink_cache: Option<Arc<crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache>>,
    cas: Option<Arc<crate::cas::CasStore>>,
    rlib_split_fetcher: Option<Arc<dyn crate::worker::rlib_unpack::RlibSplitRemoteFetcher>>,
    rlib_split_publisher: Option<Arc<dyn crate::worker::rlib_unpack::RlibSplitPublisher>>,
    force_extract_embedded_llvmbc: bool,
}

#[derive(Debug, Clone, Default)]
struct DtltoPhaseTelemetry {
    stage_ms: u64,
    thin_link_ms: u64,
    thin_link_backend: String,
    parse_dist_ms: u64,
    s3_upload_ms: u64,
    materialize_ms: u64,
    prelink_hit: bool,
    prelink_miss_reason: String,
    used_mold: bool,
}

#[derive(Debug, Clone)]
struct DtltoMoldHandoffState {
    capable: bool,
    rewritten_args: Vec<String>,
    all_bc_names: Vec<String>,
    unconditional_bc_names: Vec<String>,
}

#[derive(Default)]
struct DtltoAbortState {
    active_batch_id: std::sync::Mutex<Option<String>>,
    tier1_cancels: std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<()>>>,
    tier1_tasks: tokio::sync::Mutex<tokio::task::JoinSet<Result<(), String>>>,
    stage_dirs: std::sync::Mutex<Vec<tempfile::TempDir>>,
    host_stage_cancel: std::sync::Mutex<Option<Arc<AtomicBool>>>,
    host_stage_done: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    pending_prelink:
        std::sync::Mutex<Option<crate::worker::thinlto_prelink_cache::PrelinkCandidate>>,
    completed_prelink: std::sync::Mutex<
        Option<(
            crate::worker::thinlto_prelink_cache::PrelinkCandidate,
            Vec<crate::worker::thinlto_prelink_cache::PrelinkCachedObject>,
        )>,
    >,
    prelink_cas_pins: std::sync::Mutex<Vec<crate::cas::PinGuard>>,
    mold_handoff: std::sync::Mutex<Option<DtltoMoldHandoffState>>,
    /// Zero-touch remote `.dwo` output descriptors returned by DTLTO peer workers / cache hits.
    /// Cleared on fallback/error/retry/abort; attached directly to `ActionResult.outputs` on link
    /// success WITHOUT downloading or re-uploading through `to_upload`.
    remote_dwo_outputs: std::sync::Mutex<Vec<crate::proto::OutputFile>>,
    /// Relative paths under `emit_dir` of `.dwo` files written locally by Tier-1 fallback.
    /// NOT added to `tracked_emit_intermediates` (so `cleanup_dtlto_intermediates_async` on success
    /// preserves them for `collect_emit_dir_entries`), and cleaned up asynchronously on
    /// `CleanupForFallback`, `Distribute` error, or transparent DTLTO retry.
    tier1_dwo_rels: std::sync::Mutex<Vec<PathBuf>>,
    staged_bc_digests: std::sync::Mutex<HashMap<String, (String, u64)>>,
    telemetry: std::sync::Mutex<DtltoPhaseTelemetry>,
}

fn scan_rewritten_args_for_mold_handoff(
    rewritten_args: &[String],
    canonical_dtlto_dir: &str,
) -> (bool, Vec<String>, Vec<String>) {
    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let bc_prefix = format!("{canonical_base}/");
    let mut in_start_lib = false;
    let mut all_bc_names = Vec::new();
    let mut unconditional_bc_names = Vec::new();
    for arg in rewritten_args {
        if matches!(arg.as_str(), "--start-lib" | "-start-lib") {
            if in_start_lib {
                return (false, Vec::new(), Vec::new());
            }
            in_start_lib = true;
            continue;
        }
        if matches!(arg.as_str(), "--end-lib" | "-end-lib") {
            if !in_start_lib {
                return (false, Vec::new(), Vec::new());
            }
            in_start_lib = false;
            continue;
        }
        if let Some(bc_name) = arg.strip_prefix(&bc_prefix)
            && bc_name.ends_with(".bc")
            && !bc_name.contains('/')
        {
            all_bc_names.push(bc_name.to_string());
            if !in_start_lib {
                unconditional_bc_names.push(bc_name.to_string());
            }
        }
    }
    if in_start_lib {
        return (false, Vec::new(), Vec::new());
    }
    (true, all_bc_names, unconditional_bc_names)
}

fn build_prelink_cached_objects(
    parsed: &ParsedDistFile,
    job_obj_digests: &[Option<(String, u64)>],
    job_remote_dwos: &[Option<crate::proto::OutputFile>],
) -> Option<Vec<crate::worker::thinlto_prelink_cache::PrelinkCachedObject>> {
    let job_count = parsed.submit.jobs.len();
    let mut out = Vec::with_capacity(job_count);
    for idx in 0..job_count {
        let (digest, raw_size) = job_obj_digests[idx].clone()?;
        out.push(crate::worker::thinlto_prelink_cache::PrelinkCachedObject {
            bc_name: parsed.submit.jobs[idx].primary_bc_name.clone(),
            obj_digest: digest,
            obj_raw_size: raw_size,
            dwo: job_remote_dwos[idx].as_ref().map(|o| {
                crate::worker::thinlto_prelink_cache::PrelinkCachedDwo {
                    rel_path: o.rel_path.clone(),
                    digest: o.digest.clone(),
                    raw_size: o.size_bytes,
                }
            }),
        });
    }
    (!out.is_empty()).then_some(out)
}

enum DtltoConnOutcome {
    Done {
        resumed_slots: Option<(u32, bool)>,
        stage_handled: bool,
        distribute_handled: bool,
        wall_ms: u64,
        local_fallback_jobs: u64,
        fallback_reason: Option<String>,
        acquired_rlib_pins: Vec<crate::worker::rlib_unpack::RlibUnpackPinGuard>,
    },
    Fatal(ExecutionOutcome),
}

pub(crate) fn parse_single_dtlto_job_args<'a>(args: &'a [String]) -> Result<(&'a str, &'a str, &'a str), String> {
    let mut primary: Option<&'a str> = None;
    let mut index: Option<&'a str> = None;
    let mut out: Option<&'a str> = None;
    let mut k = 0usize;
    while k < args.len() {
        let tok = args[k].as_str();
        if tok == "-o" {
            let Some(val) = args.get(k + 1).map(String::as_str) else {
                return Err("DTLTO job.args has trailing -o without output path".to_string());
            };
            if val.is_empty() || out.is_some() {
                return Err("DTLTO job.args has invalid or duplicate -o".to_string());
            }
            out = Some(val);
            k += 2;
        } else if let Some(val) = tok.strip_prefix("-o") {
            if val.is_empty() || out.is_some() {
                return Err("DTLTO job.args has invalid or duplicate -o<out>".to_string());
            }
            out = Some(val);
            k += 1;
        } else if let Some(val) = tok.strip_prefix("-fthinlto-index=") {
            if val.is_empty() || index.is_some() {
                return Err("DTLTO job.args has invalid or duplicate -fthinlto-index=".to_string());
            }
            index = Some(val);
            k += 1;
        } else if !tok.is_empty() && !tok.starts_with('-') && !tok.starts_with('@') {
            if primary.is_some() {
                return Err(format!("DTLTO job.args has duplicate positional input {tok:?}"));
            }
            primary = Some(tok);
            k += 1;
        } else {
            return Err(format!("DTLTO job.args contains disallowed token {tok:?}"));
        }
    }
    match (primary, index, out) {
        (Some(p), Some(i), Some(o)) => Ok((p, i, o)),
        _ => Err("DTLTO job.args missing required primary, -fthinlto-index=, or -o".to_string()),
    }
}

fn hash_confined_dtlto_input_bounded(
    root_dir: &Path,
    rel_path: &Path,
) -> Result<(String, u64), String> {
    use std::io::Read as _;

    let mut file = safe_fs::open_confined_regular_file(root_dir, rel_path).map_err(|e| {
        format!(
            "failed opening confined DTLTO input {}: {e}",
            rel_path.display()
        )
    })?;
    let meta_len = file
        .metadata()
        .map_err(|e| {
            format!(
                "failed stat on confined DTLTO input {}: {e}",
                rel_path.display()
            )
        })?
        .len();
    if meta_len > crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES {
        return Err(format!(
            "DTLTO input {} size ({meta_len}) exceeds cap ({})",
            rel_path.display(),
            crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES
        ));
    }

    let limit = crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES.saturating_add(1);
    let mut limited = std::io::Read::by_ref(&mut file).take(limit);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n as u64);
                if total_bytes > crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES {
                    return Err(format!(
                        "DTLTO input {} streamed bytes exceed cap ({})",
                        rel_path.display(),
                        crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES
                    ));
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "failed reading confined DTLTO input {}: {e}",
                    rel_path.display()
                ));
            }
        }
    }
    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

/// Computes the canonical semantic BLAKE3 digest for a confined `.thinlto.bc` index file,
/// failing open to an empty string on any confinement, size-cap, I/O, or bitstream error.
pub(crate) fn compute_confined_canonical_thinlto_index_digest(
    root_dir: &Path,
    rel_path: &Path,
) -> String {
    let Ok(mut file) = safe_fs::open_confined_regular_file(root_dir, rel_path) else {
        return String::new();
    };
    let within_cap = file.metadata().ok().is_some_and(|m| {
        m.len() <= crate::thinlto_index_hash::MAX_CANONICAL_INDEX_BC_BYTES as u64
    });
    if !within_cap {
        return String::new();
    }
    let Ok(bytes) = safe_fs::read_opened_file_bounded(
        &mut file,
        crate::thinlto_index_hash::MAX_CANONICAL_INDEX_BC_BYTES,
    ) else {
        return String::new();
    };
    crate::thinlto_index_hash::compute_canonical_thinlto_index_digest(&bytes).unwrap_or_default()
}

type ParallelSlot<T> = std::sync::Mutex<Option<Result<T, String>>>;

struct ParsedDistJobPaths {
    primary_rel: PathBuf,
    primary_bc_name: String,
    idx_root: PathBuf,
    idx_rel: PathBuf,
    imp_rels: Vec<(PathBuf, String)>,
    dwo_file_name: String,
}

fn resolve_or_hash_confined_dtlto_input(
    root_dir: &Path,
    rel_path: &Path,
    dtlto_dir: &Path,
    precomputed_bc_digests: &HashMap<String, (String, u64)>,
) -> Result<(String, u64), String> {
    if root_dir == dtlto_dir
        && rel_path.components().count() == 1
        && let Some(file_name) = rel_path.to_str()
        && let Some((digest, expected_size)) = precomputed_bc_digests.get(file_name)
        && crate::dtlto_validate::is_valid_blake3_hex(digest)
        && *expected_size <= crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES
    {
        let file = safe_fs::open_confined_regular_file(dtlto_dir, rel_path).map_err(|e| {
            format!(
                "failed opening confined DTLTO input {}: {e}",
                rel_path.display()
            )
        })?;
        let meta_len = file
            .metadata()
            .map_err(|e| {
                format!(
                    "failed stat on confined DTLTO input {}: {e}",
                    rel_path.display()
                )
            })?
            .len();
        if meta_len == *expected_size {
            return Ok((digest.clone(), *expected_size));
        }
    }
    hash_confined_dtlto_input_bounded(root_dir, rel_path)
}

#[allow(clippy::too_many_arguments)]
fn parse_and_validate_dist_file(
    dist_file_path: &str,
    emit_dir: &Path,
    dtlto_dir: &Path,
    target_triple: &str,
    llvm_major: u32,
    parent_job_id: &str,
    tracked_emit_intermediates: &std::sync::Mutex<HashSet<PathBuf>>,
    split_dwarf: Option<&DtltoSplitDwarfConfig>,
    precomputed_bc_digests: &HashMap<String, (String, u64)>,
) -> Result<ParsedDistFile, String> {
    let raw_path = Path::new(dist_file_path);
    let (dist_root, dist_rel) = if let Some(rel) =
        safe_fs::resolve_rel_under_root(emit_dir, "/__shardc__/emit", raw_path)
    {
        tracked_emit_intermediates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rel.clone());
        (emit_dir, rel)
    } else if let Some(rel) = safe_fs::resolve_rel_under_root(
        dtlto_dir,
        crate::dtlto_validate::DTLTO_CANONICAL_DIR,
        raw_path,
    ) {
        (dtlto_dir, rel)
    } else {
        return Err(format!(
            "dist-file.json path {dist_file_path:?} escapes emit/dtlto roots"
        ));
    };

    let bytes = safe_fs::read_confined_bytes(dist_root, &dist_rel, MAX_DIST_FILE_JSON_BYTES)
        .map_err(|e| format!("failed reading confined dist-file.json {dist_file_path:?}: {e}"))?;
    let dist: DistFileJson = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed parsing dist-file.json {dist_file_path:?}: {e}"))?;

    if !dist.common.inputs.is_empty() {
        return Err("dist-file.json common.inputs must be empty".to_string());
    }
    if dist.jobs.is_empty() {
        return Err("dist-file.json jobs must not be empty".to_string());
    }
    if dist.jobs.len() > crate::dtlto_validate::MAX_DTLTO_JOBS_PER_LINK {
        return Err(format!(
            "dist-file.json jobs count ({}) exceeds max ({})",
            dist.jobs.len(),
            crate::dtlto_validate::MAX_DTLTO_JOBS_PER_LINK
        ));
    }
    if dist.common.args.len() < 2
        || dist.common.args[0] != crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER
        || dist.common.args[1] != "-c"
    {
        return Err(
            "dist-file.json common.args must start with [\"/__shardc__/dtlto-clang\", \"-c\", ...]"
                .to_string(),
        );
    }
    let validated_common_args = crate::dtlto_validate::validate_dtlto_common_backend_args(
        &dist.common.args[2..],
        target_triple,
    )?;

    // Pass 1: structural validation and deterministic unique input collection.
    let mut parsed_jobs = Vec::with_capacity(dist.jobs.len());
    let mut job_out_rels = Vec::with_capacity(dist.jobs.len());
    let mut seen_dwo_rels: HashSet<String> = HashSet::new();
    let mut job_dwo_rel_paths: Vec<Option<String>> = Vec::with_capacity(dist.jobs.len());
    let mut unique_inputs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen_inputs: HashSet<(PathBuf, PathBuf)> = HashSet::new();
    let mut seen_indexes: HashSet<(PathBuf, PathBuf)> = HashSet::new();

    for (idx, job) in dist.jobs.iter().enumerate() {
        let (primary, idx_path, out_path) = parse_single_dtlto_job_args(&job.args)?;
        if job.outputs.len() != 1 || job.outputs[0] != out_path {
            return Err(format!(
                "DTLTO job {idx} outputs {:?} do not match -o {out_path:?}",
                job.outputs
            ));
        }
        let out_rel =
            safe_fs::resolve_rel_under_root(emit_dir, "/__shardc__/emit", Path::new(out_path))
                .ok_or_else(|| {
                    format!("DTLTO job {idx} output {out_path:?} escapes emit_dir")
                })?;
        tracked_emit_intermediates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(out_rel.clone());
        job_out_rels.push(out_rel);

        if job.inputs.len() < 2 || job.inputs[0] != primary || job.inputs[1] != idx_path {
            return Err(format!(
                "DTLTO job {idx} inputs must start with [primary, index]"
            ));
        }
        if job.inputs.len() - 2 > crate::dtlto_validate::MAX_DTLTO_IMPORTS_PER_JOB {
            return Err(format!(
                "DTLTO job {idx} imports count ({}) exceeds max ({})",
                job.inputs.len() - 2,
                crate::dtlto_validate::MAX_DTLTO_IMPORTS_PER_JOB
            ));
        }

        let primary_rel = safe_fs::resolve_rel_under_root(
            dtlto_dir,
            crate::dtlto_validate::DTLTO_CANONICAL_DIR,
            Path::new(primary),
        )
        .ok_or_else(|| {
            format!("DTLTO job {idx} primary {primary:?} must reside under /__shardc__/dtlto")
        })?;
        if primary_rel.components().count() != 1 {
            return Err(format!(
                "DTLTO job {idx} primary {primary:?} must be a single-component filename under /__shardc__/dtlto"
            ));
        }
        let primary_bc_name = primary_rel
            .to_str()
            .ok_or_else(|| format!("DTLTO job {idx} primary filename is not UTF-8"))?
            .to_string();
        let dwo_file_name = if let Some(sd) = split_dwarf {
            let stem = primary_bc_name
                .strip_suffix(".bc")
                .unwrap_or(&primary_bc_name);
            if stem.is_empty() || stem.len().saturating_add(4) > 255 {
                return Err(format!(
                    "DTLTO job {idx} primary_bc_name {primary_bc_name:?} produces invalid .dwo stem"
                ));
            }
            let dwo_rel_path = format!("dwo/{}/{stem}.dwo", sd.scope_dir);
            if !seen_dwo_rels.insert(dwo_rel_path.clone()) {
                return Err(format!(
                    "DTLTO job {idx} duplicate .dwo rel_path {dwo_rel_path:?}"
                ));
            }
            let dwo_file_name = format!("{}/{dwo_rel_path}", sd.target_out_dir);
            crate::dtlto_validate::validate_dtlto_dwo_file_name(&dwo_file_name)?;
            job_dwo_rel_paths.push(Some(dwo_rel_path));
            dwo_file_name
        } else {
            job_dwo_rel_paths.push(None);
            String::new()
        };
        let primary_key = (dtlto_dir.to_path_buf(), primary_rel.clone());
        if seen_inputs.insert(primary_key.clone()) {
            unique_inputs.push(primary_key);
        }

        let (idx_root, idx_rel) = if let Some(rel) =
            safe_fs::resolve_rel_under_root(emit_dir, "/__shardc__/emit", Path::new(idx_path))
        {
            {
                let mut guard = tracked_emit_intermediates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(rel.clone());
                if let Some(rel_str) = rel.to_str() {
                    guard.insert(PathBuf::from(format!("{rel_str}.imports")));
                }
            }
            (emit_dir, rel)
        } else if let Some(rel) = safe_fs::resolve_rel_under_root(
            dtlto_dir,
            crate::dtlto_validate::DTLTO_CANONICAL_DIR,
            Path::new(idx_path),
        ) {
            (dtlto_dir, rel)
        } else {
            return Err(format!(
                "DTLTO job {idx} index {idx_path:?} escapes emit/dtlto roots"
            ));
        };
        let idx_key = (idx_root.to_path_buf(), idx_rel.clone());
        seen_indexes.insert(idx_key.clone());
        if seen_inputs.insert(idx_key.clone()) {
            unique_inputs.push(idx_key);
        }

        let mut imp_rels = Vec::with_capacity(job.inputs.len() - 2);
        for imp_path in &job.inputs[2..] {
            let imp_rel = safe_fs::resolve_rel_under_root(
                dtlto_dir,
                crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                Path::new(imp_path),
            )
            .ok_or_else(|| {
                format!("DTLTO job {idx} import {imp_path:?} must reside under /__shardc__/dtlto")
            })?;
            if imp_rel.components().count() != 1 {
                return Err(format!(
                    "DTLTO job {idx} import {imp_path:?} must be a single-component filename under /__shardc__/dtlto"
                ));
            }
            let imp_name = imp_rel
                .to_str()
                .ok_or_else(|| format!("DTLTO job {idx} import filename is not UTF-8"))?
                .to_string();
            let imp_key = (dtlto_dir.to_path_buf(), imp_rel.clone());
            if seen_inputs.insert(imp_key.clone()) {
                unique_inputs.push(imp_key);
            }
            imp_rels.push((imp_rel, imp_name));
        }

        parsed_jobs.push(ParsedDistJobPaths {
            primary_rel,
            primary_bc_name,
            idx_root: idx_root.to_path_buf(),
            idx_rel,
            imp_rels,
            dwo_file_name,
        });
    }

    // Pass 2: parallel resolve/hash + .thinlto.bc index canonicalization.
    let resolve_hash_and_canon =
        |root_dir: &Path, rel_path: &Path| -> Result<(String, u64, Option<String>), String> {
            let (digest, size_bytes) = resolve_or_hash_confined_dtlto_input(
                root_dir,
                rel_path,
                dtlto_dir,
                precomputed_bc_digests,
            )?;
            let canonical_index_digest =
                if seen_indexes.contains(&(root_dir.to_path_buf(), rel_path.to_path_buf())) {
                    Some(compute_confined_canonical_thinlto_index_digest(
                        root_dir, rel_path,
                    ))
                } else {
                    None
                };
            Ok((digest, size_bytes, canonical_index_digest))
        };

    let mut resolved_slots: Vec<Result<(String, u64, Option<String>), String>> =
        Vec::with_capacity(unique_inputs.len());
    if unique_inputs.len() < 2 {
        for (root_dir, rel_path) in &unique_inputs {
            resolved_slots.push(resolve_hash_and_canon(root_dir, rel_path));
        }
    } else {
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(unique_inputs.len());
        let next_idx = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let slots: Vec<ParallelSlot<(String, u64, Option<String>)>> = (0..unique_inputs.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| {
                    loop {
                        if abort.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= unique_inputs.len() {
                            break;
                        }
                        let (root_dir, rel_path) = &unique_inputs[idx];
                        let res = resolve_hash_and_canon(root_dir, rel_path);
                        if res.is_err() {
                            abort.store(true, Ordering::Release);
                        }
                        *slots[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                    }
                });
            }
        });

        for slot in &slots {
            let slot_res = slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_else(|| Err("parallel DTLTO input hashing aborted".to_string()));
            resolved_slots.push(slot_res);
        }
    }

    // Pass 3: deterministic assembly (first-appearance order & error selection).
    let mut hashed_cache: HashMap<(PathBuf, PathBuf), (String, u64)> =
        HashMap::with_capacity(unique_inputs.len());
    let mut canonical_index_cache: HashMap<(PathBuf, PathBuf), String> =
        HashMap::with_capacity(seen_indexes.len());
    let mut digest_to_host_file: HashMap<String, ConfinedHostFile> =
        HashMap::with_capacity(unique_inputs.len());

    for (key, slot_res) in unique_inputs.into_iter().zip(resolved_slots) {
        let (digest, size_bytes, canonical_opt) = slot_res?;
        if !digest_to_host_file.contains_key(&digest) {
            if digest_to_host_file.len() >= crate::dtlto_validate::MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH
            {
                return Err(format!(
                    "DTLTO unique inputs exceed max ({})",
                    crate::dtlto_validate::MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH
                ));
            }
            digest_to_host_file.insert(
                digest.clone(),
                ConfinedHostFile {
                    root_dir: key.0.clone(),
                    rel_path: key.1.clone(),
                    size_bytes,
                },
            );
        }
        if let Some(canon_digest) = canonical_opt {
            canonical_index_cache.insert(key.clone(), canon_digest);
        }
        hashed_cache.insert(key, (digest, size_bytes));
    }

    let mut job_specs = Vec::with_capacity(parsed_jobs.len());
    for (idx, job) in parsed_jobs.into_iter().enumerate() {
        let (primary_bc_digest, primary_bc_raw_size) =
            hashed_cache[&(dtlto_dir.to_path_buf(), job.primary_rel)].clone();
        let idx_key = (job.idx_root, job.idx_rel);
        let (index_bc_digest, _index_bc_raw_size) = hashed_cache[&idx_key].clone();
        let index_bc_name = format!("{index_bc_digest}.thinlto.bc");
        let canonical_index_digest = canonical_index_cache
            .get(&idx_key)
            .cloned()
            .unwrap_or_default();

        let mut imports = Vec::with_capacity(job.imp_rels.len());
        let mut heaviest_import: Option<(u64, String)> = None;
        for (imp_rel, imp_name) in job.imp_rels {
            let (imp_digest, imp_size) =
                hashed_cache[&(dtlto_dir.to_path_buf(), imp_rel)].clone();
            let replace_heaviest = match &heaviest_import {
                None => true,
                Some((best_size, best_digest)) => {
                    imp_size > *best_size || (imp_size == *best_size && imp_digest < *best_digest)
                }
            };
            if replace_heaviest {
                heaviest_import = Some((imp_size, imp_digest.clone()));
            }
            imports.push(crate::proto::ThinLtoImportInput {
                name: imp_name,
                digest: imp_digest,
            });
        }
        let cluster_affinity_digest = heaviest_import.map(|(_, d)| d).unwrap_or_default();

        job_specs.push(crate::proto::ThinLtoJobSpec {
            job_index: idx as u32,
            primary_bc_name: job.primary_bc_name,
            primary_bc_digest,
            index_bc_name,
            index_bc_digest,
            imports,
            primary_bc_raw_size,
            cluster_affinity_digest,
            dwo_file_name: job.dwo_file_name,
            canonical_index_digest,
        });
    }

    let batch_id = format!("dtlto-{}", uuid::Uuid::new_v4().simple());
    let mut input_sizes: Vec<crate::proto::DtltoInputSize> = digest_to_host_file
        .iter()
        .map(|(digest, host_file)| crate::proto::DtltoInputSize {
            digest: digest.clone(),
            raw_size: host_file.size_bytes,
        })
        .collect();
    input_sizes.sort_by(|a, b| a.digest.cmp(&b.digest));
    let submit = crate::proto::ThinLtoBatchSubmit {
        batch_id,
        parent_job_id: parent_job_id.to_string(),
        llvm_major,
        target_triple: target_triple.to_string(),
        common_backend_args: validated_common_args.clone(),
        jobs: job_specs,
        input_sizes,
    };
    crate::dtlto_validate::validate_dtlto_batch_submit(&submit)?;

    Ok(ParsedDistFile {
        submit,
        validated_common_args,
        digest_to_host_file,
        job_out_rels,
        job_dwo_rel_paths,
    })
}

fn wipe_confined_dir_children(dir: &Path) -> Result<(), String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|e| format!("failed reading dir entry: {e}"))?;
                let name = entry.file_name();
                safe_fs::remove_dir_all_confined(dir, Path::new(&name)).map_err(|e| {
                    format!(
                        "failed removing confined child {:?}: {e}",
                        name.to_string_lossy()
                    )
                })?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("failed reading dir {}: {e}", dir.display()));
        }
    }
    Ok(())
}

fn cleanup_dtlto_emit_intermediates(
    emit_dir: &Path,
    tracked_emit_intermediates: &std::sync::Mutex<HashSet<PathBuf>>,
) -> Result<(), String> {
    let tracked: Vec<PathBuf> = {
        let mut guard = tracked_emit_intermediates
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.drain().collect()
    };
    for rel in tracked {
        safe_fs::unlink_confined_file(emit_dir, &rel).map_err(|e| {
            format!(
                "failed unlinking tracked emit intermediate {}: {e}",
                rel.display()
            )
        })?;
    }

    for entry in WalkDir::new(emit_dir).follow_links(false) {
        let entry =
            entry.map_err(|e| format!("failed walking emit_dir for DTLTO cleanup: {e}"))?;
        if entry.file_type().is_file()
            && entry.file_name().to_str().is_some_and(|n| {
                n.ends_with(".dist-file.json")
                    || n.ends_with(".thinlto.bc")
                    || n.ends_with(".imports")
                    || n.ends_with(".native.o")
                    || (entry.depth() == 1 && n.starts_with(".tmp.write."))
            })
        {
            let rel = entry
                .path()
                .strip_prefix(emit_dir)
                .map_err(|e| format!("failed computing emit intermediate rel path: {e}"))?;
            safe_fs::unlink_confined_file(emit_dir, rel).map_err(|e| {
                format!(
                    "failed unlinking DTLTO intermediate {}: {e}",
                    rel.display()
                )
            })?;
        }
    }

    safe_fs::remove_dir_all_confined(
        emit_dir,
        Path::new(crate::worker::thin_link::THIN_LINK_EMIT_SUBDIR),
    )
    .map_err(|e| format!("failed removing thin-link emit subdir: {e}"))?;

    Ok(())
}

fn cleanup_dtlto_intermediates(
    dtlto_dir: &Path,
    emit_dir: &Path,
    tracked_emit_intermediates: &std::sync::Mutex<HashSet<PathBuf>>,
) -> Result<(), String> {
    wipe_confined_dir_children(dtlto_dir)?;
    cleanup_dtlto_emit_intermediates(emit_dir, tracked_emit_intermediates)
}

async fn cleanup_dtlto_emit_intermediates_async(
    emit_dir: &Path,
    tracked_emit_intermediates: &Arc<std::sync::Mutex<HashSet<PathBuf>>>,
) -> Result<(), String> {
    let emit_dir_c = emit_dir.to_path_buf();
    let tracked_c = Arc::clone(tracked_emit_intermediates);
    tokio::task::spawn_blocking(move || cleanup_dtlto_emit_intermediates(&emit_dir_c, &tracked_c))
        .await
        .map_err(|e| format!("DTLTO emit cleanup task failed: {e}"))?
}

async fn cleanup_dtlto_intermediates_async(
    dtlto_dir: &Path,
    emit_dir: &Path,
    tracked_emit_intermediates: &Arc<std::sync::Mutex<HashSet<PathBuf>>>,
) -> Result<(), String> {
    let dtlto_dir_c = dtlto_dir.to_path_buf();
    let emit_dir_c = emit_dir.to_path_buf();
    let tracked_c = Arc::clone(tracked_emit_intermediates);
    tokio::task::spawn_blocking(move || {
        cleanup_dtlto_intermediates(&dtlto_dir_c, &emit_dir_c, &tracked_c)
    })
    .await
    .map_err(|e| format!("DTLTO cleanup task failed: {e}"))?
}

async fn cleanup_tier1_dwo_files_async(
    emit_dir: &Path,
    abort_state: &Arc<DtltoAbortState>,
) -> Result<(), String> {
    abort_state
        .remote_dwo_outputs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let rels: Vec<PathBuf> = {
        let mut guard = abort_state
            .tier1_dwo_rels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    if rels.is_empty() {
        return Ok(());
    }
    let emit_dir_c = emit_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut parent_dirs: HashSet<PathBuf> = HashSet::new();
        for rel in &rels {
            if let Err(e) = safe_fs::unlink_confined_file(&emit_dir_c, rel)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!(
                    "failed unlinking Tier-1 DTLTO .dwo {}: {e}",
                    rel.display()
                ));
            }
            if let Some(parent) = rel.parent()
                && !parent.as_os_str().is_empty()
            {
                parent_dirs.insert(parent.to_path_buf());
            }
        }
        for parent in parent_dirs {
            safe_fs::remove_empty_confined_dir(&emit_dir_c, &parent).map_err(|e| {
                format!(
                    "failed removing Tier-1 DTLTO .dwo dir {}: {e}",
                    parent.display()
                )
            })?;
        }
        safe_fs::remove_empty_confined_dir(&emit_dir_c, Path::new("dwo"))
            .map_err(|e| format!("failed removing Tier-1 DTLTO dwo root dir: {e}"))?;
        Ok(())
    })
    .await
    .map_err(|e| format!("Tier-1 DTLTO .dwo cleanup task panicked: {e}"))?
}

async fn cleanup_dtlto_abort_state(
    state: &DtltoAbortState,
    bridge: &Arc<dyn DtltoHostBridge>,
    job_id: &str,
    reason: &str,
) {
    if let Some(cancel) = state
        .host_stage_cancel
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        cancel.store(true, Ordering::Release);
    }
    {
        let mut done_guard = state.host_stage_done.lock().await;
        if let Some(rx) = done_guard.as_mut() {
            let _ = rx.await;
        }
        *done_guard = None;
    }
    let cancels: Vec<_> = {
        let mut guard = state
            .tier1_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    for tx in cancels {
        let _ = tx.send(());
    }
    {
        let mut tasks = state.tier1_tasks.lock().await;
        while tasks.join_next().await.is_some() {}
    }
    let dirs: Vec<_> = {
        let mut guard = state.stage_dirs.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    if !dirs.is_empty() {
        let _ = tokio::task::spawn_blocking(move || drop(dirs)).await;
    }
    state
        .remote_dwo_outputs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    state
        .tier1_dwo_rels
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    state
        .staged_bc_digests
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    *state
        .mold_handoff
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    let batch_id = {
        let mut guard = state
            .active_batch_id
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(batch_id) = batch_id {
        bridge.cancel_batch(&batch_id, job_id, reason).await;
    }
}

async fn send_dtlto_ipc_response(
    stream: &mut tokio::net::UnixStream,
    resp: &crate::worker::lld_driver::LldDtltoIpcResponse,
) {
    if let Ok(mut payload) = serde_json::to_string(resp) {
        payload.push('\n');
        let _ = tokio::time::timeout(DTLTO_IPC_WRITE_TIMEOUT, async {
            stream.write_all(payload.as_bytes()).await?;
            stream.flush().await?;
            let _ = stream.shutdown().await;
            Ok::<(), std::io::Error>(())
        })
        .await;
    }
}

async fn resume_dtlto_slots(
    slot_control_tx: Option<&tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>,
    cgroup_guard: Option<&crate::worker::cgroup::JobCgroupGuard>,
) -> Option<(u32, bool)> {
    let tx = slot_control_tx?;
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let desired_extra = crate::worker::lld_driver::DEFAULT_LINK_BOOST_SLOTS.saturating_sub(1);
    if tx
        .send(SlotControlMsg::ResumeDtlto {
            desired_extra,
            reply_tx,
        })
        .is_err()
    {
        return None;
    }
    let granted = reply_rx.await.unwrap_or(0);
    if granted == 0 {
        return None;
    }
    let cgroup_updated = if let Some(cg) = cgroup_guard {
        matches!(cg.update_cpu_slots(granted).await, Ok(true))
    } else {
        false
    };
    Some((granted, cgroup_updated))
}

#[allow(clippy::too_many_arguments)]
async fn handle_dtlto_ipc_connection(
    mut stream: tokio::net::UnixStream,
    job_id: String,
    emit_dir: PathBuf,
    dtlto_dir: PathBuf,
    dtlto_cfg: DtltoLinkLeaderConfig,
    sandbox_mode: WorkerSandboxMode,
    min_memory_bytes: u64,
    remaining_timeout: Duration,
    slot_control_tx: Option<tokio::sync::mpsc::UnboundedSender<SlotControlMsg>>,
    cgroup_guard: Option<&crate::worker::cgroup::JobCgroupGuard>,
    tracked_emit_intermediates: Arc<std::sync::Mutex<HashSet<PathBuf>>>,
    abort_state: Arc<DtltoAbortState>,
    host_stage_ctx: Option<DtltoHostStageContext>,
    stage_already_handled: bool,
    distribute_already_handled: bool,
) -> DtltoConnOutcome {
    let mut req_line = String::new();
    let read_res = {
        let mut reader = BufReader::new((&mut stream).take(MAX_DTLTO_IPC_REQUEST_BYTES as u64 + 1));
        tokio::time::timeout(DTLTO_IPC_READ_TIMEOUT, reader.read_line(&mut req_line)).await
    };
    let parsed_req: Result<crate::worker::lld_driver::LldDtltoIpcRequest, String> = match read_res {
        Ok(Ok(0)) => Err("DTLTO IPC socket closed before request".to_string()),
        Ok(Ok(_)) if req_line.len() > MAX_DTLTO_IPC_REQUEST_BYTES => Err(format!(
            "DTLTO IPC request exceeded {MAX_DTLTO_IPC_REQUEST_BYTES} byte limit"
        )),
        Ok(Ok(_)) => serde_json::from_str(req_line.trim_end_matches(['\r', '\n']))
            .map_err(|e| format!("invalid DTLTO IPC request JSON: {e}")),
        Ok(Err(e)) => Err(format!("DTLTO IPC read failed: {e}")),
        Err(_elapsed) => Err(format!(
            "DTLTO IPC read timed out after {DTLTO_IPC_READ_TIMEOUT:?}"
        )),
    };

    let req = match parsed_req {
        Ok(r) => r,
        Err(err) => {
            send_dtlto_ipc_response(
                &mut stream,
                &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
            )
            .await;
            return DtltoConnOutcome::Done {
                resumed_slots: None,
                stage_handled: stage_already_handled,
                distribute_handled: distribute_already_handled,
                wall_ms: 0,
                local_fallback_jobs: 0,
                fallback_reason: Some(err),
                acquired_rlib_pins: Vec::new(),
            };
        }
    };

    let dist_file_path = match req {
        crate::worker::lld_driver::LldDtltoIpcRequest::CleanupForFallback { reason } => {
            abort_state
                .staged_bc_digests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            *abort_state
                .mold_handoff
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            let cleanup_res =
                cleanup_dtlto_intermediates_async(&dtlto_dir, &emit_dir, &tracked_emit_intermediates)
                    .await;
            let dwo_cleanup_res = cleanup_tier1_dwo_files_async(&emit_dir, &abort_state).await;
            let resp = match (cleanup_res, dwo_cleanup_res) {
                (Ok(()), Ok(())) => crate::worker::lld_driver::LldDtltoIpcResponse::ok_empty(),
                (Err(err), Ok(())) | (Ok(()), Err(err)) => {
                    crate::worker::lld_driver::LldDtltoIpcResponse::err(false, err)
                }
                (Err(e1), Err(e2)) => crate::worker::lld_driver::LldDtltoIpcResponse::err(
                    false,
                    format!("{e1}; {e2}"),
                ),
            };
            send_dtlto_ipc_response(&mut stream, &resp).await;
            let trimmed = reason.trim();
            return DtltoConnOutcome::Done {
                resumed_slots: None,
                stage_handled: stage_already_handled,
                distribute_handled: distribute_already_handled,
                wall_ms: 0,
                local_fallback_jobs: 0,
                fallback_reason: (!trimmed.is_empty()).then(|| trimmed.to_string()),
                acquired_rlib_pins: Vec::new(),
            };
        }
        crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
            lld_args,
            cwd,
            extract_embedded_llvmbc,
            mold_handoff_capable,
        } => {
            if stage_already_handled || distribute_already_handled {
                let err = if stage_already_handled {
                    "duplicate DTLTO stage request".to_string()
                } else {
                    "DTLTO stage request after distribute".to_string()
                };
                send_dtlto_ipc_response(
                    &mut stream,
                    &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
                )
                .await;
                return DtltoConnOutcome::Done {
                    resumed_slots: None,
                    stage_handled: true,
                    distribute_handled: distribute_already_handled,
                    wall_ms: 0,
                    local_fallback_jobs: 0,
                    fallback_reason: Some(err),
                    acquired_rlib_pins: Vec::new(),
                };
            }
            let Some(ctx) = host_stage_ctx else {
                let err = "DTLTO host staging requested without host stage context".to_string();
                send_dtlto_ipc_response(
                    &mut stream,
                    &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
                )
                .await;
                return DtltoConnOutcome::Done {
                    resumed_slots: None,
                    stage_handled: true,
                    distribute_handled: false,
                    wall_ms: 0,
                    local_fallback_jobs: 0,
                    fallback_reason: Some(err),
                    acquired_rlib_pins: Vec::new(),
                };
            };

            let stage_start = std::time::Instant::now();
            let cancel = Arc::new(AtomicBool::new(false));
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            *abort_state
                .host_stage_cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&cancel));
            {
                let mut done_guard = abort_state.host_stage_done.lock().await;
                *done_guard = Some(done_rx);
            }

            struct DoneOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
            impl Drop for DoneOnDrop {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }

            let dtlto_dir_c = dtlto_dir.clone();
            let cancel_c = Arc::clone(&cancel);
            let llvm_major_c = dtlto_cfg.llvm_major;
            let target_triple_c = dtlto_cfg.target_triple.clone();
            let cas_for_rewrite = ctx.cas.clone();
            let split_dwarf_c = dtlto_cfg.split_dwarf.clone();
            let stage_handle = tokio::task::spawn_blocking(move || {
                let _done_guard = DoneOnDrop(Some(done_tx));
                let staged = crate::worker::rlib_unpack::stage_dtlto_inputs_with_cache_and_remote(
                    &lld_args,
                    &cwd,
                    &dtlto_dir_c,
                    crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                    crate::worker::rlib_unpack::DEFAULT_MAX_DTLTO_STAGED_BYTES,
                    extract_embedded_llvmbc || ctx.force_extract_embedded_llvmbc,
                    &ctx.roots,
                    &ctx.input_rlib_digests,
                    &ctx.cache,
                    &cancel_c,
                    ctx.split_tools.as_ref(),
                    ctx.rlib_split_fetcher.as_ref(),
                    ctx.rlib_split_publisher.as_ref(),
                )?;
                let mut cand_opt = None;
                let mut hit_opt = None;
                let mut prelink_miss_reason: Option<
                    crate::worker::thinlto_prelink_cache::PrelinkLookupMissReason,
                > = None;
                let mut prelink_ineligible_reason: Option<&'static str> = None;
                let prelink_enabled = ctx.prelink_cache.is_some() && ctx.cas.is_some();
                if staged.outcome.staged_bitcode_count > 0
                    && let (Some(prelink_cache), Some(cas)) =
                        (ctx.prelink_cache.as_ref(), ctx.cas.as_ref())
                {
                    match crate::worker::thinlto_prelink_cache::analyze_prelink_candidate(
                        &staged.outcome.rewritten_args,
                        &cwd,
                        crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                        &dtlto_dir_c,
                        llvm_major_c,
                        &target_triple_c,
                        &ctx.tenant_id,
                        &ctx.lld_bin,
                        &ctx.roots,
                        &ctx.input_rlib_digests,
                        &staged.staged_bc_digests,
                        prelink_cache,
                        split_dwarf_c.as_ref(),
                    ) {
                        Ok(cand) => {
                            match prelink_cache.lookup_and_pin(&cand, cas) {
                                Ok(hit) => hit_opt = Some(hit),
                                Err(reason) => prelink_miss_reason = Some(reason),
                            }
                            cand_opt = Some(cand);
                        }
                        Err(reason) => {
                            prelink_ineligible_reason = Some(reason);
                        }
                    }
                }
                Ok::<_, crate::worker::rlib_unpack::UnpackRlibsError>((
                    staged,
                    cand_opt,
                    hit_opt,
                    prelink_miss_reason,
                    prelink_ineligible_reason,
                    prelink_enabled,
                ))
            });

            let stage_res: Result<(String, Vec<crate::worker::rlib_unpack::RlibUnpackPinGuard>), String> =
                match tokio::time::timeout(remaining_timeout, stage_handle).await {
                    Err(_elapsed) => {
                        cancel.store(true, Ordering::Release);
                        {
                            let mut done_guard = abort_state.host_stage_done.lock().await;
                            if let Some(rx) = done_guard.as_mut() {
                                let _ = rx.await;
                            }
                            *done_guard = None;
                        }
                        *abort_state
                            .host_stage_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
                        Err("DTLTO host staging timed out".to_string())
                    }
                    Ok(join_res) => {
                        {
                            let mut done_guard = abort_state.host_stage_done.lock().await;
                            *done_guard = None;
                        }
                        *abort_state
                            .host_stage_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
                        match join_res {
                            Ok(Ok((
                                mut staged,
                                cand_opt,
                                hit_opt,
                                prelink_miss_reason,
                                prelink_ineligible_reason,
                                prelink_enabled,
                            ))) => {
                                async {
                                    let had_bitcode = staged.outcome.staged_bitcode_count > 0;
                                    let had_cand = cand_opt.is_some();
                                    let mut prelink_cache_hit = false;
                                    let mut pending_cas_pins = Vec::new();
                                    let mut pending_remote_dwos = Vec::new();
                                    if let Some(hit) = hit_opt {
                                        let mut remote_dwo_outputs = Vec::new();
                                        let mut dwo_specs: Vec<(String, u64)> = Vec::new();
                                        let mut seen_dwo_digests: HashSet<String> = HashSet::new();
                                        for entry in &hit.entries {
                                            if let Some(ref dwo) = entry.dwo {
                                                remote_dwo_outputs.push(crate::proto::OutputFile {
                                                    rel_path: dwo.rel_path.clone(),
                                                    digest: dwo.digest.clone(),
                                                    size_bytes: dwo.raw_size,
                                                    is_executable: false,
                                                });
                                                if seen_dwo_digests.insert(dwo.digest.clone()) {
                                                    dwo_specs.push((dwo.digest.clone(), dwo.raw_size));
                                                }
                                            }
                                        }
                                        let mut dwo_verified = true;
                                        if !dwo_specs.is_empty() {
                                            let rpc_rem = remaining_timeout
                                                .saturating_sub(stage_start.elapsed());
                                            if rpc_rem.is_zero() {
                                                drop(hit);
                                                drop(staged.pins);
                                                return Err("DTLTO host staging timed out".to_string());
                                            }
                                            match tokio::time::timeout(
                                                rpc_rem.min(Duration::from_secs(30)),
                                                dtlto_cfg.bridge.verify_and_pin_job_dwo_outputs(
                                                    &job_id,
                                                    &dwo_specs,
                                                ),
                                            )
                                            .await
                                            {
                                                Ok(Ok(true)) => {
                                                    dwo_verified = true;
                                                }
                                                Ok(Ok(false)) => {
                                                    tracing::info!(
                                                        job_id = %job_id,
                                                        dwo_count = dwo_specs.len(),
                                                        "dtlto prelink v7 hit rejected: cached .dwo missing/evicted on coordinator; falling back to DTLTO"
                                                    );
                                                    dwo_verified = false;
                                                }
                                                Ok(Err(err)) => {
                                                    tracing::warn!(
                                                        job_id = %job_id,
                                                        error = %err,
                                                        "dtlto prelink v7 .dwo verification failed (non-fatal fail-open); falling back to DTLTO"
                                                    );
                                                    dwo_verified = false;
                                                }
                                                Err(_elapsed) => {
                                                    tracing::warn!(
                                                        job_id = %job_id,
                                                        "dtlto prelink v7 .dwo verification timed out (non-fatal fail-open); falling back to DTLTO"
                                                    );
                                                    dwo_verified = false;
                                                }
                                            }
                                        }
                                        if dwo_verified
                                            && let Some(cas_rw) = cas_for_rewrite
                                        {
                                            let rw_rem = remaining_timeout
                                                .saturating_sub(stage_start.elapsed());
                                            if rw_rem.is_zero() {
                                                drop(hit);
                                                drop(staged.pins);
                                                return Err("DTLTO host staging timed out".to_string());
                                            }
                                            let (rw_done_tx, rw_done_rx) =
                                                tokio::sync::oneshot::channel();
                                            {
                                                let mut done_guard =
                                                    abort_state.host_stage_done.lock().await;
                                                *done_guard = Some(rw_done_rx);
                                            }
                                            let args_c = staged.outcome.rewritten_args.clone();
                                            let dtlto_dir_c = dtlto_dir.clone();
                                            let entries_c = hit.entries.clone();
                                            let rw_handle = tokio::task::spawn_blocking(move || {
                                                let _done_guard = DoneOnDrop(Some(rw_done_tx));
                                                crate::worker::thinlto_prelink_cache::rewrite_args_for_prelink_hit(
                                                    &args_c,
                                                    crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                                                    &dtlto_dir_c,
                                                    &entries_c,
                                                    &cas_rw,
                                                )
                                            });
                                            match tokio::time::timeout(rw_rem, rw_handle).await {
                                                Err(_elapsed) => {
                                                    {
                                                        let mut done_guard = abort_state
                                                            .host_stage_done
                                                            .lock()
                                                            .await;
                                                        if let Some(rx) = done_guard.as_mut() {
                                                            let _ = rx.await;
                                                        }
                                                        *done_guard = None;
                                                    }
                                                    drop(hit);
                                                    drop(staged.pins);
                                                    return Err("DTLTO host staging timed out".to_string());
                                                }
                                                Ok(rw_join_res) => {
                                                    {
                                                        let mut done_guard = abort_state
                                                            .host_stage_done
                                                            .lock()
                                                            .await;
                                                        *done_guard = None;
                                                    }
                                                    match rw_join_res {
                                                        Ok(Ok(native_args)) => {
                                                            tracing::debug!(
                                                                job_id = %job_id,
                                                                cached_objs = hit.entries.len(),
                                                                cached_dwos = remote_dwo_outputs.len(),
                                                                "dtlto thinlto prelink cache HIT"
                                                            );
                                                            staged.outcome.rewritten_args = native_args;
                                                            staged.outcome.staged_bitcode_count = 0;
                                                            prelink_cache_hit = true;
                                                            pending_cas_pins = hit.cas_pins;
                                                            pending_remote_dwos = remote_dwo_outputs;
                                                        }
                                                        Ok(Err(err)) => {
                                                            tracing::warn!(
                                                                job_id = %job_id,
                                                                error = %err,
                                                                "dtlto prelink cache rewrite failed; falling back to normal DTLTO"
                                                            );
                                                            drop(hit);
                                                        }
                                                        Err(join_err) => {
                                                            tracing::warn!(
                                                                job_id = %job_id,
                                                                error = %join_err,
                                                                "dtlto prelink cache rewrite task panicked; falling back to normal DTLTO"
                                                            );
                                                            drop(hit);
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            drop(hit);
                                        }
                                    }
                                    let mut mold_handoff_state: Option<DtltoMoldHandoffState> = None;
                                    if !prelink_cache_hit {
                                        if let Some(cand) = cand_opt {
                                            tracing::debug!(
                                                job_id = %job_id,
                                                upstream_key = %cand.upstream_key,
                                                miss_reason = prelink_miss_reason
                                                    .map(|r| r.as_str())
                                                    .unwrap_or("miss_fallback"),
                                                "dtlto thinlto prelink cache MISS"
                                            );
                                            *abort_state
                                                .pending_prelink
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner()) = Some(cand);
                                        } else if let Some(ineligible_reason) =
                                            prelink_ineligible_reason
                                        {
                                            tracing::debug!(
                                                job_id = %job_id,
                                                ineligible_reason,
                                                "dtlto thinlto prelink cache INELIGIBLE"
                                            );
                                        }
                                        if staged.outcome.staged_bitcode_count > 0 {
                                            crate::worker::thinlto_prelink_cache::stabilize_link_layout(
                                                &mut staged.outcome.rewritten_args,
                                            );
                                            let (
                                                args_balanced,
                                                all_bc_names,
                                                unconditional_bc_names,
                                            ) = scan_rewritten_args_for_mold_handoff(
                                                &staged.outcome.rewritten_args,
                                                crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                                            );
                                            let capable = mold_handoff_capable
                                                && dtlto_cfg.mold_bin.is_some()
                                                && dtlto_cfg.cas.is_some()
                                                && args_balanced
                                                && !all_bc_names.is_empty();
                                            mold_handoff_state = Some(DtltoMoldHandoffState {
                                                capable,
                                                rewritten_args: staged
                                                    .outcome
                                                    .rewritten_args
                                                    .clone(),
                                                all_bc_names,
                                                unconditional_bc_names,
                                            });
                                        }
                                    }
                                    let resp = crate::worker::lld_driver::LldDtltoIpcResponse {
                                        ok: true,
                                        fallback_whole_link: false,
                                        error: String::new(),
                                        rewritten_args: staged.outcome.rewritten_args,
                                        staged_bitcode_count: staged.outcome.staged_bitcode_count,
                                        staged_native_count: staged.outcome.staged_native_count,
                                        staged_total_bytes: staged.outcome.staged_total_bytes,
                                        prelink_cache_hit,
                                        handoff_to_mold: false,
                                        resumed_threads: 0,
                                        dist_file_path: String::new(),
                                    };
                                    match serde_json::to_string(&resp) {
                                        Ok(mut serialized)
                                            if serialized.len() + 1
                                                <= crate::worker::lld_driver::MAX_DTLTO_IPC_RESPONSE_BYTES =>
                                        {
                                            if prelink_cache_hit {
                                                abort_state
                                                    .prelink_cas_pins
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .extend(pending_cas_pins);
                                                *abort_state
                                                    .remote_dwo_outputs
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner()) =
                                                    pending_remote_dwos;
                                                abort_state
                                                    .staged_bc_digests
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .clear();
                                                *abort_state
                                                    .mold_handoff
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner()) = None;
                                            } else {
                                                *abort_state
                                                    .staged_bc_digests
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner()) =
                                                    staged.staged_bc_digests;
                                                *abort_state
                                                    .mold_handoff
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner()) =
                                                    mold_handoff_state;
                                            }
                                            let miss_reason = if prelink_cache_hit {
                                                "hit"
                                            } else if !prelink_enabled {
                                                "disabled"
                                            } else if let Some(reason) = prelink_ineligible_reason {
                                                reason
                                            } else if !had_bitcode || !had_cand {
                                                "ineligible"
                                            } else if let Some(reason) = prelink_miss_reason {
                                                reason.as_str()
                                            } else {
                                                "miss_fallback"
                                            };
                                            let used_mold =
                                                prelink_cache_hit && dtlto_cfg.mold_bin.is_some();
                                            {
                                                let mut tel = abort_state
                                                    .telemetry
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                tel.prelink_hit = prelink_cache_hit;
                                                tel.prelink_miss_reason = miss_reason.to_string();
                                                tel.used_mold = used_mold;
                                            }
                                            serialized.push('\n');
                                            Ok((serialized, staged.pins))
                                        }
                                        Ok(serialized) => {
                                            drop(staged.pins);
                                            Err(format!(
                                                "DTLTO StageInputs response size {} exceeds {} byte limit",
                                                serialized.len() + 1,
                                                crate::worker::lld_driver::MAX_DTLTO_IPC_RESPONSE_BYTES
                                            ))
                                        }
                                        Err(e) => {
                                            drop(staged.pins);
                                            Err(format!(
                                                "failed serializing DTLTO StageInputs response: {e}"
                                            ))
                                        }
                                    }
                                }
                                .await
                            }
                            Ok(Err(crate::worker::rlib_unpack::UnpackRlibsError::Fallback(
                                reason,
                            ))) => Err(reason),
                            Err(join_err) => {
                                Err(format!("DTLTO host staging task panicked: {join_err}"))
                            }
                        }
                    }
                };

            let wall_ms = u64::try_from(stage_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            {
                let mut tel = abort_state
                    .telemetry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                tel.stage_ms = tel.stage_ms.saturating_add(wall_ms);
            }
            tracing::debug!(
                job_id = %job_id,
                stage_wall_ms = wall_ms,
                ok = stage_res.is_ok(),
                "dtlto host StageInputs timing"
            );
            match stage_res {
                Ok((serialized, pins)) => {
                    let _ = tokio::time::timeout(DTLTO_IPC_WRITE_TIMEOUT, async {
                        stream.write_all(serialized.as_bytes()).await?;
                        stream.flush().await?;
                        let _ = stream.shutdown().await;
                        Ok::<(), std::io::Error>(())
                    })
                    .await;
                    return DtltoConnOutcome::Done {
                        resumed_slots: None,
                        stage_handled: true,
                        distribute_handled: false,
                        wall_ms,
                        local_fallback_jobs: 0,
                        fallback_reason: None,
                        acquired_rlib_pins: pins,
                    };
                }
                Err(err) => {
                    let _ = cleanup_dtlto_intermediates_async(
                        &dtlto_dir,
                        &emit_dir,
                        &tracked_emit_intermediates,
                    )
                    .await;
                    send_dtlto_ipc_response(
                        &mut stream,
                        &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
                    )
                    .await;
                    return DtltoConnOutcome::Done {
                        resumed_slots: None,
                        stage_handled: true,
                        distribute_handled: false,
                        wall_ms,
                        local_fallback_jobs: 0,
                        fallback_reason: Some(err),
                        acquired_rlib_pins: Vec::new(),
                    };
                }
            }
        }
        crate::worker::lld_driver::LldDtltoIpcRequest::ThinLink { lld_args, cwd } => {
            let preflight = (|| -> Result<(DtltoHostStageContext, PathBuf, PathBuf), String> {
                if std::env::var("SHARDC_DISABLE_THIN_LINK").ok().as_deref() == Some("1") {
                    return Err("SHARDC_DISABLE_THIN_LINK=1".to_string());
                }
                if !stage_already_handled || distribute_already_handled {
                    return Err(if !stage_already_handled {
                        "ThinLink requires prior StageInputs".to_string()
                    } else {
                        "ThinLink request after distribute".to_string()
                    });
                }
                let ctx = host_stage_ctx
                    .ok_or_else(|| "ThinLink requires host_stage context".to_string())?;
                let thin_link_bin = ctx
                    .split_tools
                    .as_ref()
                    .and_then(|t| t.thin_link_bin.clone())
                    .ok_or_else(|| "shardc-thin-link binary unavailable".to_string())?;
                let WorkerSandboxMode::LinuxNs { bwrap_bin, .. } = sandbox_mode else {
                    return Err("ThinLink requires LinuxNs sandbox mode".to_string());
                };
                Ok((ctx, thin_link_bin, bwrap_bin))
            })();

            let (ctx, thin_link_bin, bwrap_bin) = match preflight {
                Ok(ok) => ok,
                Err(reason) => {
                    tracing::info!(
                        job_id = %job_id,
                        reason = %reason,
                        "dtlto host ThinLink unavailable; failing open to rust-lld"
                    );
                    send_dtlto_ipc_response(
                        &mut stream,
                        &crate::worker::lld_driver::LldDtltoIpcResponse::err(false, reason),
                    )
                    .await;
                    return DtltoConnOutcome::Done {
                        resumed_slots: None,
                        stage_handled: stage_already_handled,
                        distribute_handled: distribute_already_handled,
                        wall_ms: 0,
                        local_fallback_jobs: 0,
                        fallback_reason: None,
                        acquired_rlib_pins: Vec::new(),
                    };
                }
            };

            let staged_bc_digests = abort_state
                .staged_bc_digests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let target_triple_c = dtlto_cfg.target_triple.clone();
            let dtlto_dir_c = dtlto_dir.clone();
            let emit_dir_c = emit_dir.clone();
            let outcome = match tokio::task::spawn_blocking(move || {
                let manifest = match crate::worker::thin_link::build_thin_link_manifest(
                    &lld_args,
                    &cwd,
                    &target_triple_c,
                    crate::worker::thin_link::THIN_LINK_EMIT_SUBDIR,
                    &ctx.roots,
                    &staged_bc_digests,
                ) {
                    Ok(m) => m,
                    Err(reason) => {
                        return crate::worker::thin_link::ThinLinkOutcome::Ineligible(reason);
                    }
                };
                let threads = std::thread::available_parallelism()
                    .map(|n| n.get() as u32)
                    .unwrap_or(4)
                    .clamp(1, 64);
                let timeout = remaining_timeout.min(Duration::from_secs(
                    crate::worker::thin_link::THIN_LINK_TIMEOUT_SECS,
                ));
                crate::worker::thin_link::run_thin_link_in_bwrap(
                    &crate::worker::thin_link::ThinLinkBwrapSpec {
                        bwrap_bin: &bwrap_bin,
                        thin_link_bin: &thin_link_bin,
                        roots: &ctx.roots,
                        dtlto_host_dir: &dtlto_dir_c,
                        emit_host_dir: &emit_dir_c,
                        emit_subdir_name: crate::worker::thin_link::THIN_LINK_EMIT_SUBDIR,
                        manifest: &manifest,
                        threads,
                        timeout,
                        summary_cache_host_dir: None,
                    },
                )
            })
            .await
            {
                Ok(out) => out,
                Err(join_err) => crate::worker::thin_link::ThinLinkOutcome::Failed(format!(
                    "host ThinLink task panicked: {join_err}"
                )),
            };

            let resp = match outcome {
                crate::worker::thin_link::ThinLinkOutcome::Success {
                    dist_file_canonical,
                    duration_ms,
                    stats_line,
                } => {
                    {
                        let mut tel = abort_state
                            .telemetry
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        tel.thin_link_ms = duration_ms;
                        tel.thin_link_backend = "shardc-thin-link".to_string();
                    }
                    tracing::info!(
                        job_id = %job_id,
                        thin_link_backend = "shardc-thin-link",
                        duration_ms,
                        stats = stats_line.as_deref().unwrap_or(""),
                        "dtlto host ThinLink completed"
                    );
                    crate::worker::lld_driver::LldDtltoIpcResponse {
                        dist_file_path: dist_file_canonical,
                        ..crate::worker::lld_driver::LldDtltoIpcResponse::ok_empty()
                    }
                }
                crate::worker::thin_link::ThinLinkOutcome::Ineligible(reason) => {
                    tracing::info!(
                        job_id = %job_id,
                        reason = %reason,
                        "dtlto host ThinLink ineligible; failing open to rust-lld"
                    );
                    crate::worker::lld_driver::LldDtltoIpcResponse::err(false, reason)
                }
                crate::worker::thin_link::ThinLinkOutcome::Failed(reason) => {
                    tracing::warn!(
                        job_id = %job_id,
                        reason = %reason,
                        "dtlto host ThinLink failed; failing open to rust-lld"
                    );
                    crate::worker::lld_driver::LldDtltoIpcResponse::err(false, reason)
                }
            };
            send_dtlto_ipc_response(&mut stream, &resp).await;
            return DtltoConnOutcome::Done {
                resumed_slots: None,
                stage_handled: stage_already_handled,
                distribute_handled: distribute_already_handled,
                wall_ms: 0,
                local_fallback_jobs: 0,
                fallback_reason: None,
                acquired_rlib_pins: Vec::new(),
            };
        }
        crate::worker::lld_driver::LldDtltoIpcRequest::Distribute { dist_file_path } => {
            dist_file_path
        }
    };

    if distribute_already_handled {
        let err = "duplicate DTLTO distribute request".to_string();
        send_dtlto_ipc_response(
            &mut stream,
            &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
        )
        .await;
        return DtltoConnOutcome::Done {
            resumed_slots: None,
            stage_handled: stage_already_handled,
            distribute_handled: true,
            wall_ms: 0,
            local_fallback_jobs: 0,
            fallback_reason: Some(err),
            acquired_rlib_pins: Vec::new(),
        };
    }

    let distribute_start = std::time::Instant::now();
    let precomputed_bc_digests = std::mem::take(
        &mut *abort_state
            .staged_bc_digests
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    let parse_start = std::time::Instant::now();
    let parse_res = {
        let emit_dir_c = emit_dir.clone();
        let dtlto_dir_c = dtlto_dir.clone();
        let target_triple_c = dtlto_cfg.target_triple.clone();
        let llvm_major = dtlto_cfg.llvm_major;
        let job_id_c = job_id.clone();
        let tracked_c = Arc::clone(&tracked_emit_intermediates);
        let split_dwarf_c = dtlto_cfg.split_dwarf.clone();
        tokio::task::spawn_blocking(move || {
            parse_and_validate_dist_file(
                &dist_file_path,
                &emit_dir_c,
                &dtlto_dir_c,
                &target_triple_c,
                llvm_major,
                &job_id_c,
                &tracked_c,
                split_dwarf_c.as_ref(),
                &precomputed_bc_digests,
            )
        })
        .await
    };
    let parse_dist_ms = u64::try_from(parse_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    {
        let mut tel = abort_state
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        tel.parse_dist_ms = tel.parse_dist_ms.saturating_add(parse_dist_ms);
    }

    let parsed = match parse_res {
        Ok(Ok(p)) => p,
        Ok(Err(err)) => {
            let _ = cleanup_dtlto_intermediates_async(
                &dtlto_dir,
                &emit_dir,
                &tracked_emit_intermediates,
            )
            .await;
            send_dtlto_ipc_response(
                &mut stream,
                &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
            )
            .await;
            return DtltoConnOutcome::Done {
                resumed_slots: None,
                stage_handled: stage_already_handled,
                distribute_handled: true,
                wall_ms: u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                local_fallback_jobs: 0,
                fallback_reason: Some(err),
                acquired_rlib_pins: Vec::new(),
            };
        }
        Err(err) => {
            let err_msg = format!("dist-file.json validation task panicked: {err}");
            let _ = cleanup_dtlto_intermediates_async(
                &dtlto_dir,
                &emit_dir,
                &tracked_emit_intermediates,
            )
            .await;
            send_dtlto_ipc_response(
                &mut stream,
                &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err_msg.clone()),
            )
            .await;
            return DtltoConnOutcome::Done {
                resumed_slots: None,
                stage_handled: stage_already_handled,
                distribute_handled: true,
                wall_ms: u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                local_fallback_jobs: 0,
                fallback_reason: Some(err_msg),
                acquired_rlib_pins: Vec::new(),
            };
        }
    };

    let batch_id = parsed.submit.batch_id.clone();
    let job_count = parsed.submit.jobs.len();

    *abort_state
        .active_batch_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(batch_id.clone());

    let s3_upload_start = std::time::Instant::now();
    let submit_res = dtlto_cfg
        .bridge
        .submit_and_upload_missing(parsed.submit.clone(), parsed.digest_to_host_file.clone())
        .await;
    let s3_upload_ms = u64::try_from(s3_upload_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    {
        let mut tel = abort_state
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        tel.s3_upload_ms = tel.s3_upload_ms.saturating_add(s3_upload_ms);
    }
    if let Err(err) = submit_res {
        *abort_state
            .active_batch_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let _ = cleanup_dtlto_intermediates_async(
            &dtlto_dir,
            &emit_dir,
            &tracked_emit_intermediates,
        )
        .await;
        let _ = cleanup_tier1_dwo_files_async(&emit_dir, &abort_state).await;
        send_dtlto_ipc_response(
            &mut stream,
            &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
        )
        .await;
        return DtltoConnOutcome::Done {
            resumed_slots: None,
            stage_handled: stage_already_handled,
            distribute_handled: true,
            wall_ms: u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            local_fallback_jobs: 0,
            fallback_reason: Some(err),
            acquired_rlib_pins: Vec::new(),
        };
    }

    let parked = if let Some(ref tx) = slot_control_tx {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if tx.send(SlotControlMsg::ParkDtlto { reply_tx }).is_ok() {
            reply_rx.await.unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    if !parked {
        *abort_state
            .active_batch_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        dtlto_cfg
            .bridge
            .cancel_batch(&batch_id, &job_id, "park rejected")
            .await;
        let _ = cleanup_dtlto_intermediates_async(
            &dtlto_dir,
            &emit_dir,
            &tracked_emit_intermediates,
        )
        .await;
        let err_msg = "DTLTO leader zero-slot park rejected".to_string();
        send_dtlto_ipc_response(
            &mut stream,
            &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err_msg.clone()),
        )
        .await;
        return DtltoConnOutcome::Done {
            resumed_slots: None,
            stage_handled: stage_already_handled,
            distribute_handled: true,
            wall_ms: u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            local_fallback_jobs: 0,
            fallback_reason: Some(err_msg),
            acquired_rlib_pins: Vec::new(),
        };
    }

    let mold_handoff_state = abort_state
        .mold_handoff
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let all_thinlto_only = if let Some(ref mh) = mold_handoff_state
        && mh.capable
        && !mh.all_bc_names.is_empty()
        && !parsed.submit.jobs.is_empty()
    {
        let all_bc_set: HashSet<&str> = mh.all_bc_names.iter().map(String::as_str).collect();
        let mut job_bc_set: HashSet<&str> = HashSet::with_capacity(parsed.submit.jobs.len());
        let mut jobs_ok = true;
        for job in &parsed.submit.jobs {
            let name = job.primary_bc_name.as_str();
            if !all_bc_set.contains(name) || !job_bc_set.insert(name) {
                jobs_ok = false;
                break;
            }
        }
        let unconditional_ok = jobs_ok
            && mh
                .unconditional_bc_names
                .iter()
                .all(|n| job_bc_set.contains(n.as_str()));
        if unconditional_ok {
            let unique_bcs: Vec<String> = all_bc_set.into_iter().map(str::to_string).collect();
            let dtlto_dir_c = dtlto_dir.clone();
            tokio::task::spawn_blocking(move || {
                let num_threads = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .min(8)
                    .min(unique_bcs.len())
                    .max(1);
                let chunk_size = unique_bcs.len().div_ceil(num_threads);
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(num_threads);
                    for chunk in unique_bcs.chunks(chunk_size) {
                        let dir_ref = &dtlto_dir_c;
                        handles.push(scope.spawn(move || {
                            chunk.iter().all(|bc_name| {
                                crate::worker::thinlto_prelink_cache::bc_file_has_thinlto_summary(
                                    &dir_ref.join(bc_name),
                                )
                            })
                        }));
                    }
                    handles.into_iter().all(|h| h.join().unwrap_or(false))
                })
            })
            .await
            .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };
    let direct_to_cas = all_thinlto_only && dtlto_cfg.cas.is_some();

    let (result_tx, mut result_rx) = tokio::sync::mpsc::channel(DTLTO_RESULT_CHANNEL_CAP);
    let mut seen: Vec<bool> = vec![false; job_count];
    let mut job_obj_digests: Vec<Option<(String, u64)>> = vec![None; job_count];
    let mut job_remote_dwos: Vec<Option<crate::proto::OutputFile>> = vec![None; job_count];
    let mut job_cas_pins: Vec<Option<crate::cas::PinGuard>> = Vec::new();
    if direct_to_cas {
        job_cas_pins.resize_with(job_count, || None);
    }
    let mut received_count: usize = 0;
    let mut local_jobs: Vec<usize> = Vec::new();
    let mut remote_tasks: tokio::task::JoinSet<Result<(usize, Option<crate::cas::PinGuard>), String>> =
        tokio::task::JoinSet::new();
    let mat_cancel = DtltoCancelToken::new();
    let mut rx_closed = false;
    let mut first_err: Option<String> = None;
    let mut last_result_at: Option<std::time::Instant> = None;

    {
        let mut producer_fut = Box::pin(dtlto_cfg.bridge.run_batch_and_stream_job_results(
            &batch_id,
            &job_id,
            job_count,
            result_tx,
        ));
        let mut producer_res: Option<Result<(), String>> = None;

        while first_err.is_none()
            && (producer_res.is_none() || !rx_closed || !remote_tasks.is_empty())
        {
            tokio::select! {
                biased;
                Some(joined) = remote_tasks.join_next(), if !remote_tasks.is_empty() => {
                    match joined {
                        Ok(Ok((idx, pin_opt))) => {
                            if let Some(pin) = pin_opt
                                && idx < job_cas_pins.len()
                            {
                                job_cas_pins[idx] = Some(pin);
                            }
                        }
                        Ok(Err(e)) => {
                            first_err = Some(e);
                        }
                        Err(e) => {
                            first_err = Some(format!("DTLTO remote materialize task panicked: {e}"));
                        }
                    }
                }
                res = &mut producer_fut, if producer_res.is_none() => {
                    match res {
                        Ok(()) => {
                            producer_res = Some(Ok(()));
                        }
                        Err(e) => {
                            producer_res = Some(Err(e.clone()));
                            first_err = Some(e);
                        }
                    }
                }
                maybe_res = result_rx.recv(), if !rx_closed && remote_tasks.len() < DTLTO_MATERIALIZE_CONCURRENCY => {
                    match maybe_res {
                        Some(res) => {
                            if res.batch_id != batch_id || res.parent_job_id != job_id {
                                first_err = Some(format!(
                                    "DTLTO result batch/job mismatch: got ({}, {}), expected ({batch_id}, {job_id})",
                                    res.batch_id, res.parent_job_id
                                ));
                                continue;
                            }
                            let idx = res.job_index as usize;
                            if idx >= job_count {
                                first_err = Some(format!(
                                    "DTLTO result job_index {idx} out of range (job_count={job_count})"
                                ));
                                continue;
                            }
                            if seen[idx] {
                                first_err = Some(format!("duplicate DTLTO result for job_index {idx}"));
                                continue;
                            }
                            seen[idx] = true;
                            received_count += 1;
                            last_result_at = Some(std::time::Instant::now());

                            if res.compile_locally {
                                local_jobs.push(idx);
                                continue;
                            }
                            if res.obj_raw_size == 0
                                || res.obj_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
                            {
                                first_err = Some(format!(
                                    "DTLTO job {idx} returned invalid obj_raw_size {}",
                                    res.obj_raw_size
                                ));
                                continue;
                            }
                            if !crate::dtlto_validate::is_valid_blake3_hex(&res.obj_digest) {
                                first_err = Some(format!(
                                    "DTLTO job {idx} returned invalid obj_digest {:?}",
                                    res.obj_digest
                                ));
                                continue;
                            }
                            job_obj_digests[idx] = Some((res.obj_digest.clone(), res.obj_raw_size));
                            match parsed.job_dwo_rel_paths[idx].as_ref() {
                                None => {
                                    if !res.dwo_digest.is_empty() || res.dwo_raw_size != 0 {
                                        first_err = Some(format!(
                                            "DTLTO job {idx} returned unexpected .dwo output when Split DWARF is disabled"
                                        ));
                                        continue;
                                    }
                                }
                                Some(dwo_rel_path) => {
                                    if res.dwo_digest.is_empty() {
                                        if res.dwo_raw_size != 0 {
                                            first_err = Some(format!(
                                                "DTLTO job {idx} returned empty dwo_digest with non-zero dwo_raw_size {}",
                                                res.dwo_raw_size
                                            ));
                                            continue;
                                        }
                                    } else {
                                        if !crate::dtlto_validate::is_valid_blake3_hex(
                                            &res.dwo_digest,
                                        ) {
                                            first_err = Some(format!(
                                                "DTLTO job {idx} returned invalid dwo_digest {:?}",
                                                res.dwo_digest
                                            ));
                                            continue;
                                        }
                                        if res.dwo_raw_size == 0
                                            || res.dwo_raw_size
                                                > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES
                                                    as u64
                                        {
                                            first_err = Some(format!(
                                                "DTLTO job {idx} returned invalid dwo_raw_size {}",
                                                res.dwo_raw_size
                                            ));
                                            continue;
                                        }
                                        job_remote_dwos[idx] = Some(crate::proto::OutputFile {
                                            rel_path: dwo_rel_path.clone(),
                                            digest: res.dwo_digest.clone(),
                                            size_bytes: res.dwo_raw_size,
                                            is_executable: false,
                                        });
                                    }
                                }
                            }

                            let bridge_c = Arc::clone(&dtlto_cfg.bridge);
                            let target_c = dtlto_cfg.target_triple.clone();
                            let emit_dir_c = emit_dir.clone();
                            let out_rel_c = parsed.job_out_rels[idx].clone();
                            let cas_opt_c = direct_to_cas.then(|| dtlto_cfg.cas.clone()).flatten();
                            let cancel_c = mat_cancel.clone();
                            remote_tasks.spawn(async move {
                                if let Some(cas_c) = cas_opt_c {
                                    let pin = if !res.obj_zstd_inline.is_empty() {
                                        if cancel_c.is_cancelled() {
                                            return Err(
                                                "DTLTO materialization cancelled".to_string()
                                            );
                                        }
                                        let zstd = res.obj_zstd_inline;
                                        let raw_len = res.obj_raw_size as usize;
                                        let expected_digest = res.obj_digest;
                                        let expected_size = res.obj_raw_size;
                                        tokio::task::spawn_blocking(
                                            move || -> Result<crate::cas::PinGuard, String> {
                                                if cancel_c.is_cancelled() {
                                                    return Err(
                                                        "DTLTO materialization cancelled"
                                                            .to_string(),
                                                    );
                                                }
                                                let bytes =
                                                    crate::worker::bitcode::decompress_bitcode_inline(
                                                        &zstd, raw_len,
                                                    )
                                                    .map_err(|e| {
                                                        format!(
                                                            "DTLTO inline .o decompress failed: {e:#}"
                                                        )
                                                    })?;
                                                if cancel_c.is_cancelled() {
                                                    return Err(
                                                        "DTLTO materialization cancelled"
                                                            .to_string(),
                                                    );
                                                }
                                                let mut cursor = std::io::Cursor::new(&bytes);
                                                verify_and_put_dtlto_object_reader_to_cas(
                                                    &cas_c,
                                                    &mut cursor,
                                                    expected_size,
                                                    &expected_digest,
                                                    &target_c,
                                                    &format!("DTLTO job {idx}"),
                                                )
                                            },
                                        )
                                        .await
                                        .map_err(|e| {
                                            format!("DTLTO remote materialize task panicked: {e}")
                                        })??
                                    } else if !res.transient_obj_presigned_get_url.is_empty() {
                                        bridge_c
                                            .materialize_transient_s3_object_to_cas(
                                                &res.transient_obj_presigned_get_url,
                                                &res.obj_digest,
                                                res.obj_raw_size,
                                                &target_c,
                                                cancel_c,
                                            )
                                            .await?
                                    } else {
                                        bridge_c
                                            .materialize_output_object_to_cas(
                                                &res.obj_digest,
                                                res.obj_raw_size,
                                                &target_c,
                                                cancel_c,
                                            )
                                            .await?
                                    };
                                    Ok((idx, Some(pin)))
                                } else {
                                    if !res.obj_zstd_inline.is_empty() {
                                        if cancel_c.is_cancelled() {
                                            return Err(
                                                "DTLTO materialization cancelled".to_string()
                                            );
                                        }
                                        let zstd = res.obj_zstd_inline;
                                        let raw_len = res.obj_raw_size as usize;
                                        let expected_digest = res.obj_digest;
                                        let expected_size = res.obj_raw_size;
                                        tokio::task::spawn_blocking(move || -> Result<(), String> {
                                            if cancel_c.is_cancelled() {
                                                return Err(
                                                    "DTLTO materialization cancelled".to_string(),
                                                );
                                            }
                                            let bytes =
                                                crate::worker::bitcode::decompress_bitcode_inline(
                                                    &zstd, raw_len,
                                                )
                                                .map_err(|e| {
                                                    format!(
                                                        "DTLTO inline .o decompress failed: {e:#}"
                                                    )
                                                })?;
                                            if cancel_c.is_cancelled() {
                                                return Err(
                                                    "DTLTO materialization cancelled".to_string(),
                                                );
                                            }
                                            verify_and_write_dtlto_object_atomic(
                                                &bytes,
                                                expected_size,
                                                &expected_digest,
                                                &target_c,
                                                &emit_dir_c,
                                                &out_rel_c,
                                                &format!("DTLTO job {idx}"),
                                            )
                                        })
                                        .await
                                        .map_err(|e| {
                                            format!("DTLTO remote materialize task panicked: {e}")
                                        })??;
                                    } else if !res.transient_obj_presigned_get_url.is_empty() {
                                        bridge_c
                                            .materialize_transient_s3_object_to_file(
                                                &res.transient_obj_presigned_get_url,
                                                &res.obj_digest,
                                                res.obj_raw_size,
                                                &emit_dir_c,
                                                &out_rel_c,
                                                &target_c,
                                                cancel_c,
                                            )
                                            .await?;
                                    } else {
                                        bridge_c
                                            .materialize_output_object_to_file(
                                                &res.obj_digest,
                                                res.obj_raw_size,
                                                &emit_dir_c,
                                                &out_rel_c,
                                                &target_c,
                                                cancel_c,
                                            )
                                            .await?;
                                    }
                                    Ok((idx, None))
                                }
                            });
                        }
                        None => {
                            rx_closed = true;
                        }
                    }
                }
            }
        }
    }
    drop(result_rx);

    if first_err.is_some() {
        mat_cancel.cancel();
        while remote_tasks.join_next().await.is_some() {}
    } else if received_count != job_count {
        first_err = Some(format!(
            "DTLTO batch {batch_id} returned {received_count} results, expected {job_count}"
        ));
    }

    if let Some(err) = first_err {
        dtlto_cfg.bridge.cancel_batch(&batch_id, &job_id, &err).await;
        *abort_state
            .active_batch_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let Some((granted_slots, cgroup_updated)) =
            resume_dtlto_slots(slot_control_tx.as_ref(), cgroup_guard).await
        else {
            return DtltoConnOutcome::Fatal(ExecutionOutcome::ExecutionError(format!(
                "DTLTO leader resume failed after batch error for job {job_id}: {err}"
            )));
        };
        let _ = cleanup_dtlto_intermediates_async(
            &dtlto_dir,
            &emit_dir,
            &tracked_emit_intermediates,
        )
        .await;
        let _ = cleanup_tier1_dwo_files_async(&emit_dir, &abort_state).await;
        send_dtlto_ipc_response(
            &mut stream,
            &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
        )
        .await;
        return DtltoConnOutcome::Done {
            resumed_slots: Some((granted_slots, cgroup_updated)),
            stage_handled: stage_already_handled,
            distribute_handled: true,
            wall_ms: u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            local_fallback_jobs: 0,
            fallback_reason: Some(err),
            acquired_rlib_pins: Vec::new(),
        };
    }

    *abort_state
        .active_batch_id
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;

    let Some((granted_slots, cgroup_updated)) =
        resume_dtlto_slots(slot_control_tx.as_ref(), cgroup_guard).await
    else {
        return DtltoConnOutcome::Fatal(ExecutionOutcome::ExecutionError(format!(
            "DTLTO leader resume rejected/cancelled for job {job_id}"
        )));
    };

    let validate_and_materialize: Result<u64, String> = async {
        let local_job_count = local_jobs.len() as u64;
        if !local_jobs.is_empty() {
            let Some(clang_bin) = dtlto_cfg.local_clang_bin.as_ref() else {
                return Err("Tier-1 DTLTO fallback requested but no local clang binary configured".to_string());
            };
            let (bwrap_bin, max_job_fsize_bytes, cgroup_cpu, seccomp_mode) = match &sandbox_mode {
                WorkerSandboxMode::LinuxNs {
                    bwrap_bin,
                    max_job_fsize_bytes,
                    cgroup_cpu,
                    seccomp_mode,
                    ..
                } => (
                    bwrap_bin.clone(),
                    *max_job_fsize_bytes,
                    cgroup_cpu.clone(),
                    *seccomp_mode,
                ),
                WorkerSandboxMode::None => {
                    return Err("Tier-1 DTLTO fallback requires linux-ns sandbox mode".to_string());
                }
            };

            let mut dedup_entries: Vec<(String, ConfinedHostFile)> = Vec::new();
            let mut staged_names: HashMap<String, String> = HashMap::new();
            for &idx in &local_jobs {
                let job = &parsed.submit.jobs[idx];
                let mut job_inputs = Vec::with_capacity(2 + job.imports.len());
                job_inputs.push((&job.primary_bc_name, &job.primary_bc_digest));
                job_inputs.push((&job.index_bc_name, &job.index_bc_digest));
                for imp in &job.imports {
                    job_inputs.push((&imp.name, &imp.digest));
                }
                for (name, digest) in job_inputs {
                    if let Some(prev) = staged_names.get(name) {
                        if prev != digest {
                            return Err(format!(
                                "Tier-1 DTLTO stage name collision on {name:?}: {prev} vs {digest}"
                            ));
                        }
                        continue;
                    }
                    let host_file = parsed
                        .digest_to_host_file
                        .get(digest)
                        .cloned()
                        .ok_or_else(|| {
                            format!("missing ConfinedHostFile for Tier-1 digest {digest}")
                        })?;
                    staged_names.insert(name.clone(), digest.clone());
                    dedup_entries.push((name.clone(), host_file));
                }
            }

            let work_dir_c = dtlto_cfg.work_dir.clone();
            let stage_dir = tokio::task::spawn_blocking(move || -> Result<tempfile::TempDir, String> {
                let dir = tempfile::Builder::new()
                    .prefix("dtlto-leader-stage-")
                    .tempdir_in(&work_dir_c)
                    .map_err(|e| {
                        format!(
                            "failed creating Tier-1 DTLTO stage_dir in {}: {e}",
                            work_dir_c.display()
                        )
                    })?;
                for (name, host_file) in dedup_entries {
                    let dst_rel = Path::new(&name);
                    match safe_fs::hardlink_confined_regular_file(
                        &host_file.root_dir,
                        &host_file.rel_path,
                        dir.path(),
                        dst_rel,
                        false,
                        false,
                    ) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                            let mut file = safe_fs::open_confined_regular_file(
                                &host_file.root_dir,
                                &host_file.rel_path,
                            )
                            .map_err(|oe| {
                                format!(
                                    "failed opening Tier-1 input {}: {oe}",
                                    host_file.rel_path.display()
                                )
                            })?;
                            let bytes = safe_fs::read_opened_file_bounded(
                                &mut file,
                                crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES as usize,
                            )
                            .map_err(|re| {
                                format!(
                                    "failed reading Tier-1 input {}: {re}",
                                    host_file.rel_path.display()
                                )
                            })?;
                            safe_fs::write_confined_regular_file_atomic(
                                dir.path(),
                                dst_rel,
                                &bytes,
                                0o444,
                            )
                            .map_err(|we| {
                                format!("failed writing Tier-1 staged input {name}: {we}")
                            })?;
                        }
                        Err(e) => {
                            return Err(format!(
                                "failed hardlinking Tier-1 input {} -> {name}: {e}",
                                host_file.rel_path.display()
                            ));
                        }
                    }
                }
                Ok(dir)
            })
            .await
            .map_err(|e| format!("Tier-1 DTLTO staging task panicked: {e}"))??;

            let stage_dir_path = stage_dir.path().to_path_buf();
            abort_state
                .stage_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(stage_dir);

            let tier1_sem = Arc::new(tokio::sync::Semaphore::new((granted_slots as usize).max(1)));
            {
                let mut tasks = abort_state.tier1_tasks.lock().await;
                let mut cancels = abort_state
                    .tier1_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for idx in local_jobs {
                    let job = parsed.submit.jobs[idx].clone();
                    let out_rel = parsed.job_out_rels[idx].clone();
                    let dwo_rel_opt: Option<PathBuf> = parsed.job_dwo_rel_paths[idx]
                        .as_deref()
                        .map(PathBuf::from);
                    let abort_state_c = Arc::clone(&abort_state);
                    let sem_c = Arc::clone(&tier1_sem);
                    let bwrap_bin_c = bwrap_bin.clone();
                    let clang_bin_c = clang_bin.clone();
                    let stage_dir_c = stage_dir_path.clone();
                    let target_c = dtlto_cfg.target_triple.clone();
                    let common_args_c = parsed.validated_common_args.clone();
                    let cgroup_cpu_c = cgroup_cpu.clone();
                    let emit_dir_c = emit_dir.clone();
                    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel();
                    cancels.push(cancel_tx);
                    tasks.spawn(async move {
                        let _permit = tokio::select! {
                            biased;
                            res = &mut cancel_rx => {
                                if res.is_ok() {
                                    return Err(format!("Tier-1 DTLTO job {idx} cancelled"));
                                }
                                let (_dummy_tx, dummy_rx) = tokio::sync::oneshot::channel();
                                cancel_rx = dummy_rx;
                                sem_c
                                    .acquire_owned()
                                    .await
                                    .map_err(|_| "Tier-1 DTLTO semaphore closed".to_string())?
                            }
                            res = Arc::clone(&sem_c).acquire_owned() => {
                                res.map_err(|_| "Tier-1 DTLTO semaphore closed".to_string())?
                            }
                        };
                        let compile_res = crate::worker::bwrap::run_bwrap_dtlto_compile_with_cgroup(
                            &bwrap_bin_c,
                            max_job_fsize_bytes,
                            &clang_bin_c,
                            &stage_dir_c,
                            &job.primary_bc_name,
                            &job.index_bc_name,
                            &target_c,
                            &common_args_c,
                            (!job.dwo_file_name.is_empty()).then_some(job.dwo_file_name.as_str()),
                            min_memory_bytes,
                            remaining_timeout,
                            &cgroup_cpu_c,
                            seccomp_mode,
                            cancel_rx,
                        )
                        .await;
                        match compile_res {
                            Ok(out) => {
                                let target_check = target_c;
                                tokio::task::spawn_blocking(move || -> Result<(), String> {
                                    if !crate::worker::clang::is_valid_object_for_target(
                                        &out.obj_bytes,
                                        &target_check,
                                    ) {
                                        return Err(format!(
                                            "Tier-1 DTLTO job {idx} output is not a valid object for {target_check}"
                                        ));
                                    }
                                    safe_fs::write_confined_regular_file_atomic(
                                        &emit_dir_c,
                                        &out_rel,
                                        &out.obj_bytes,
                                        0o644,
                                    )
                                    .map_err(|e| {
                                        format!(
                                            "Tier-1 DTLTO job {idx} failed atomic write to {}: {e}",
                                            out_rel.display()
                                        )
                                    })?;
                                    if let (Some(dwo_bytes), Some(dwo_rel)) =
                                        (out.dwo_bytes, dwo_rel_opt)
                                    {
                                        if !crate::worker::clang::is_valid_object_for_target(
                                            &dwo_bytes,
                                            &target_check,
                                        ) {
                                            return Err(format!(
                                                "Tier-1 DTLTO job {idx} .dwo output is not a valid object for {target_check}"
                                            ));
                                        }
                                        abort_state_c
                                            .tier1_dwo_rels
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .push(dwo_rel.clone());
                                        if let Some(parent) = dwo_rel.parent()
                                            && !parent.as_os_str().is_empty()
                                        {
                                            safe_fs::ensure_confined_dir_all(&emit_dir_c, parent)
                                                .map_err(|e| {
                                                    format!(
                                                        "Tier-1 DTLTO job {idx} failed creating .dwo dir {}: {e}",
                                                        parent.display()
                                                    )
                                                })?;
                                        }
                                        safe_fs::write_confined_regular_file_atomic(
                                            &emit_dir_c,
                                            &dwo_rel,
                                            &dwo_bytes,
                                            0o644,
                                        )
                                        .map_err(|e| {
                                            format!(
                                                "Tier-1 DTLTO job {idx} failed atomic write to {}: {e}",
                                                dwo_rel.display()
                                            )
                                        })?;
                                    }
                                    Ok(())
                                })
                                .await
                                .map_err(|e| {
                                    format!("Tier-1 DTLTO job {idx} write task panicked: {e}")
                                })?
                            }
                            Err(crate::worker::bwrap::BwrapDtltoError::Cancelled) => {
                                Err(format!("Tier-1 DTLTO job {idx} cancelled"))
                            }
                            Err(crate::worker::bwrap::BwrapDtltoError::OomKilled {
                                stderr, ..
                            }) => Err(format!("Tier-1 DTLTO job {idx} OOM killed: {stderr}")),
                            Err(crate::worker::bwrap::BwrapDtltoError::Failed(e)) => {
                                Err(format!("Tier-1 DTLTO job {idx} failed: {e:#}"))
                            }
                        }
                    });
                }
            }

            let mut first_err: Option<String> = None;
            {
                let mut tasks = abort_state.tier1_tasks.lock().await;
                while let Some(joined) = tasks.join_next().await {
                    let task_err = match joined {
                        Ok(Ok(())) => None,
                        Ok(Err(e)) => Some(e),
                        Err(e) => Some(format!("Tier-1 DTLTO compile task panicked: {e}")),
                    };
                    if let Some(err) = task_err
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                        let cancels = {
                            let mut guard = abort_state
                                .tier1_cancels
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            std::mem::take(&mut *guard)
                        };
                        for tx in cancels {
                            let _ = tx.send(());
                        }
                    }
                }
            }
            abort_state
                .tier1_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let dirs: Vec<_> = {
                let mut guard = abort_state
                    .stage_dirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            if !dirs.is_empty() {
                let _ = tokio::task::spawn_blocking(move || drop(dirs)).await;
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }

        Ok(local_job_count)
    }
    .await;

    let wall_ms = u64::try_from(distribute_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let finalize_res: Result<(u64, crate::worker::lld_driver::LldDtltoIpcResponse), String> =
        async {
            let local_fallback_jobs = validate_and_materialize?;
            let pending_cand = abort_state
                .pending_prelink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if direct_to_cas {
                let cas = dtlto_cfg
                    .cas
                    .clone()
                    .ok_or_else(|| "direct-to-CAS requires worker CasStore".to_string())?;
                let pins: Vec<crate::cas::PinGuard> = job_cas_pins.into_iter().flatten().collect();
                if local_fallback_jobs == 0 {
                    let mh_args = mold_handoff_state
                        .map(|mh| mh.rewritten_args)
                        .ok_or_else(|| "missing mold handoff rewritten_args".to_string())?;
                    let bc_name_to_obj =
                        build_prelink_cached_objects(&parsed, &job_obj_digests, &job_remote_dwos);
                    let handoff_attempt: Result<
                        crate::worker::lld_driver::LldDtltoIpcResponse,
                        String,
                    > = if let Some(ref entries) = bc_name_to_obj {
                        let dtlto_dir_c = dtlto_dir.clone();
                        let entries_c = entries.clone();
                        let cas_c = Arc::clone(&cas);
                        let rw_res = tokio::task::spawn_blocking(move || {
                            crate::worker::thinlto_prelink_cache::rewrite_args_for_prelink_hit(
                                &mh_args,
                                crate::dtlto_validate::DTLTO_CANONICAL_DIR,
                                &dtlto_dir_c,
                                &entries_c,
                                &cas_c,
                            )
                        })
                        .await
                        .map_err(|e| format!("mold handoff rewrite task panicked: {e}"))?;
                        match rw_res {
                            Ok(mold_rewritten_args) => {
                                let resp = crate::worker::lld_driver::LldDtltoIpcResponse {
                                    ok: true,
                                    fallback_whole_link: false,
                                    error: String::new(),
                                    rewritten_args: mold_rewritten_args,
                                    staged_bitcode_count: 0,
                                    staged_native_count: 0,
                                    staged_total_bytes: 0,
                                    prelink_cache_hit: false,
                                    handoff_to_mold: true,
                                    resumed_threads: granted_slots,
                                    dist_file_path: String::new(),
                                };
                                match serde_json::to_string(&resp) {
                                    Ok(s)
                                        if s.len() + 1
                                            <= crate::worker::lld_driver::MAX_DTLTO_IPC_RESPONSE_BYTES =>
                                    {
                                        Ok(resp)
                                    }
                                    Ok(s) => Err(format!(
                                        "mold handoff IPC response size {} exceeds {} byte limit",
                                        s.len() + 1,
                                        crate::worker::lld_driver::MAX_DTLTO_IPC_RESPONSE_BYTES
                                    )),
                                    Err(e) => Err(format!(
                                        "failed serializing mold handoff IPC response: {e}"
                                    )),
                                }
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Err("missing remote object digests for mold handoff".to_string())
                    };

                    match handoff_attempt {
                        Ok(handoff_resp) => {
                            abort_state
                                .prelink_cas_pins
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .extend(pins);
                            if let (Some(cand), Some(entries)) = (pending_cand, bc_name_to_obj) {
                                let unchanged = tokio::task::spawn_blocking(move || {
                                    cand.verify_mutable_inputs_unchanged()
                                        .then_some((cand, entries))
                                })
                                .await
                                .unwrap_or(None);
                                if let Some((cand, entries)) = unchanged {
                                    *abort_state
                                        .completed_prelink
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner()) =
                                        Some((cand, entries));
                                }
                            }
                            {
                                let mut tel = abort_state
                                    .telemetry
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                tel.used_mold = true;
                            }
                            return Ok((0, handoff_resp));
                        }
                        Err(err) => {
                            tracing::warn!(
                                job_id = %job_id,
                                error = %err,
                                "mold handoff arg rewrite/overflow fell back to copying CAS objects into emit_dir"
                            );
                            let mut copy_items = Vec::with_capacity(job_count);
                            for idx in 0..job_count {
                                if let Some((digest, raw_size)) = job_obj_digests[idx].clone() {
                                    copy_items.push((
                                        digest,
                                        raw_size,
                                        parsed.job_out_rels[idx].clone(),
                                    ));
                                }
                            }
                            let cas_c = Arc::clone(&cas);
                            let emit_dir_c = emit_dir.clone();
                            let target_c = dtlto_cfg.target_triple.clone();
                            tokio::task::spawn_blocking(move || {
                                copy_cas_objects_to_emit_dir_parallel(
                                    &cas_c,
                                    &emit_dir_c,
                                    &target_c,
                                    copy_items,
                                )
                            })
                            .await
                            .map_err(|e| format!("DTLTO CAS-to-emit copy task panicked: {e}"))??;
                            abort_state
                                .prelink_cas_pins
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .extend(pins);
                            return Ok((
                                0,
                                crate::worker::lld_driver::LldDtltoIpcResponse::ok_empty(),
                            ));
                        }
                    }
                } else {
                    let mut copy_items = Vec::with_capacity(job_count);
                    for idx in 0..job_count {
                        if let Some((digest, raw_size)) = job_obj_digests[idx].clone() {
                            copy_items.push((
                                digest,
                                raw_size,
                                parsed.job_out_rels[idx].clone(),
                            ));
                        }
                    }
                    let cas_c = Arc::clone(&cas);
                    let emit_dir_c = emit_dir.clone();
                    let target_c = dtlto_cfg.target_triple.clone();
                    tokio::task::spawn_blocking(move || {
                        copy_cas_objects_to_emit_dir_parallel(
                            &cas_c,
                            &emit_dir_c,
                            &target_c,
                            copy_items,
                        )
                    })
                    .await
                    .map_err(|e| format!("DTLTO CAS-to-emit copy task panicked: {e}"))??;
                    drop(pins);
                    return Ok((
                        local_fallback_jobs,
                        crate::worker::lld_driver::LldDtltoIpcResponse::ok_empty(),
                    ));
                }
            }

            if local_fallback_jobs == 0
                && let Some(cas) = dtlto_cfg.cas.clone()
                && let Some(cand) = pending_cand
                && let Some(bc_name_to_obj) =
                    build_prelink_cached_objects(&parsed, &job_obj_digests, &job_remote_dwos)
            {
                let mut dedup_plan: Vec<(String, u64, PathBuf)> =
                    Vec::with_capacity(bc_name_to_obj.len());
                let mut seen_digests = HashSet::with_capacity(bc_name_to_obj.len());
                for idx in 0..job_count {
                    if let Some((digest, raw_size)) = job_obj_digests[idx].clone()
                        && seen_digests.insert(digest.clone())
                    {
                        dedup_plan.push((digest, raw_size, parsed.job_out_rels[idx].clone()));
                    }
                }
                // Persist & pin all DTLTO `.native.o` files in worker CAS AND re-verify
                // mutable local `.o`s + ephemeral empty `-L` dirs BEFORE replying to rust-lld,
                // because rust-lld unlinks its temp `.native.o` files and rustc unlinks its
                // temp `symbols.o` / `*.rcgu.o` files before exiting.
                // Never hardlink directly from sandbox-writable `emit_dir`: open confined,
                // enforce exact `raw_size` cap, stream-copy into a worker-private CAS temp
                // file while verifying BLAKE3, close the writable fd, and ingest the verified
                // private temp file.
                let emit_dir_persist = emit_dir.clone();
                let cand_for_verify = cand.clone();
                let persist_res = tokio::task::spawn_blocking(move || {
                    use std::io::{Read, Write};

                    if !cand_for_verify.verify_mutable_inputs_unchanged() {
                        anyhow::bail!(
                            "mutable prelink inputs changed before Distribute completion"
                        );
                    }
                    let grace = Duration::from_secs(3600);
                    let cas_tmp_dir = cas.temp_dir();
                    std::fs::create_dir_all(&cas_tmp_dir)?;
                    if dedup_plan.is_empty() {
                        return Ok::<Vec<crate::cas::PinGuard>, anyhow::Error>(Vec::new());
                    }
                    let num_threads = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1)
                        .min(8)
                        .min(dedup_plan.len())
                        .max(1);
                    let chunk_size = dedup_plan.len().div_ceil(num_threads);
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(num_threads);
                        for chunk in dedup_plan.chunks(chunk_size) {
                            let cas_c = Arc::clone(&cas);
                            let cas_tmp_c = &cas_tmp_dir;
                            let emit_dir_c = &emit_dir_persist;
                            handles.push(scope.spawn(
                                move || -> anyhow::Result<Vec<crate::cas::PinGuard>> {
                                    let mut thread_pins = Vec::with_capacity(chunk.len());
                                    let mut buf = vec![0u8; 64 * 1024];
                                    for (digest, expected_raw_size, out_rel) in chunk {
                                        let key = crate::cas::CasBlobKey::new(digest, false);
                                        match cas_c.pin(&key, grace) {
                                            Ok(pin) => thread_pins.push(pin),
                                            Err(_) => {
                                                let mut src = safe_fs::open_confined_regular_file(
                                                    emit_dir_c,
                                                    out_rel,
                                                )?;
                                                let observed_len = src.metadata()?.len();
                                                if observed_len != *expected_raw_size {
                                                    anyhow::bail!(
                                                        "DTLTO output {} size changed in emit_dir (expected {}, got {})",
                                                        out_rel.display(),
                                                        expected_raw_size,
                                                        observed_len
                                                    );
                                                }
                                                let mut tmp =
                                                    tempfile::NamedTempFile::new_in(cas_tmp_c)?;
                                                let mut hasher = blake3::Hasher::new();
                                                let mut copied: u64 = 0;
                                                loop {
                                                    let n = match src.read(&mut buf) {
                                                        Ok(0) => break,
                                                        Ok(n) => n,
                                                        Err(e)
                                                            if e.kind()
                                                                == std::io::ErrorKind::Interrupted =>
                                                        {
                                                            continue;
                                                        }
                                                        Err(e) => return Err(e.into()),
                                                    };
                                                    copied = copied.saturating_add(n as u64);
                                                    if copied > *expected_raw_size {
                                                        anyhow::bail!(
                                                            "DTLTO output {} grew beyond expected size {} while reading",
                                                            out_rel.display(),
                                                            expected_raw_size
                                                        );
                                                    }
                                                    hasher.update(&buf[..n]);
                                                    tmp.write_all(&buf[..n])?;
                                                }
                                                if copied != *expected_raw_size {
                                                    anyhow::bail!(
                                                        "DTLTO output {} truncated while reading (expected {}, read {})",
                                                        out_rel.display(),
                                                        expected_raw_size,
                                                        copied
                                                    );
                                                }
                                                tmp.flush()?;
                                                let actual_digest =
                                                    hasher.finalize().to_hex().to_string();
                                                if &actual_digest != digest {
                                                    anyhow::bail!(
                                                        "DTLTO output {} modified in emit_dir (expected {}, got {})",
                                                        out_rel.display(),
                                                        digest,
                                                        actual_digest
                                                    );
                                                }
                                                // Close writable fd before ingesting into CAS.
                                                let tmp_path = tmp.into_temp_path();
                                                let (pin, _, _) = cas_c
                                                    .put_verified_file_and_pin(
                                                        digest,
                                                        false,
                                                        &tmp_path,
                                                        grace,
                                                    )?;
                                                thread_pins.push(pin);
                                            }
                                        }
                                    }
                                    Ok(thread_pins)
                                },
                            ));
                        }
                        let mut all_pins = Vec::with_capacity(dedup_plan.len());
                        for h in handles {
                            match h.join() {
                                Ok(Ok(tp)) => all_pins.extend(tp),
                                Ok(Err(e)) => return Err(e),
                                Err(_) => {
                                    anyhow::bail!("DTLTO CAS prelink persist thread panicked");
                                }
                            }
                        }
                        Ok(all_pins)
                    })
                })
                .await;
                match persist_res {
                    Ok(Ok(pins)) => {
                        abort_state
                            .prelink_cas_pins
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .extend(pins);
                        *abort_state
                            .completed_prelink
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some((cand, bc_name_to_obj));
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(
                            job_id = %job_id,
                            error = %err,
                            "failed persisting DTLTO outputs into CAS for prelink cache (non-fatal)"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            job_id = %job_id,
                            error = %err,
                            "DTLTO CAS prelink persist task panicked (non-fatal)"
                        );
                    }
                }
            }
            Ok((
                local_fallback_jobs,
                crate::worker::lld_driver::LldDtltoIpcResponse::ok_empty(),
            ))
        }
        .await;

    let (local_fallback_jobs, fallback_reason) = match finalize_res {
        Ok((local_fallback_jobs, resp)) => {
            let materialize_ms = last_result_at
                .map(|t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            {
                let mut tel = abort_state
                    .telemetry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                tel.materialize_ms = tel.materialize_ms.saturating_add(materialize_ms);
            }
            *abort_state
                .remote_dwo_outputs
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                job_remote_dwos.into_iter().flatten().collect();
            send_dtlto_ipc_response(&mut stream, &resp).await;
            (local_fallback_jobs, None)
        }
        Err(err) => {
            let _ = cleanup_dtlto_intermediates_async(
                &dtlto_dir,
                &emit_dir,
                &tracked_emit_intermediates,
            )
            .await;
            let _ = cleanup_tier1_dwo_files_async(&emit_dir, &abort_state).await;
            send_dtlto_ipc_response(
                &mut stream,
                &crate::worker::lld_driver::LldDtltoIpcResponse::err(true, err.clone()),
            )
            .await;
            (0, Some(err))
        }
    };

    DtltoConnOutcome::Done {
        resumed_slots: Some((granted_slots, cgroup_updated)),
        stage_handled: stage_already_handled,
        distribute_handled: true,
        wall_ms,
        local_fallback_jobs,
        fallback_reason,
        acquired_rlib_pins: Vec::new(),
    }
}

fn resolve_emit_or_tmp_root_and_rel<'a>(
    emit_dir: &'a Path,
    tmp_dir: &'a Path,
    raw_path: &Path,
) -> Option<(&'a Path, PathBuf)> {
    if let Some(rel) =
        safe_fs::resolve_rel_under_root(emit_dir, "/__shardc__/emit", raw_path)
    {
        return Some((emit_dir, rel));
    }
    if let Some(rel) = safe_fs::resolve_rel_under_root(tmp_dir, "/__shardc__/tmp", raw_path) {
        return Some((tmp_dir, rel));
    }
    None
}

enum ConfinedBitcodeRead {
    Ok(Vec<u8>),
    Vanished,
    SecurityOrFatal(anyhow::Error),
}

fn read_confined_bitcode_file(emit_dir: &Path, bc_path: &Path) -> ConfinedBitcodeRead {
    let Some(rel_path) = safe_fs::resolve_rel_under_root(emit_dir, "/__shardc__/emit", bc_path)
    else {
        return ConfinedBitcodeRead::SecurityOrFatal(anyhow::anyhow!(
            "bitcode path {} escapes emit_dir {}",
            bc_path.display(),
            emit_dir.display()
        ));
    };
    match safe_fs::open_confined_regular_file(emit_dir, &rel_path) {
        Ok(mut file) => match safe_fs::read_opened_file_bounded(
            &mut file,
            crate::worker::bitcode::MAX_BITCODE_INPUT_BYTES,
        ) {
            Ok(bytes) => ConfinedBitcodeRead::Ok(bytes),
            Err(e) => ConfinedBitcodeRead::SecurityOrFatal(
                anyhow::Error::new(e)
                    .context(format!("failed bounded read of {}", bc_path.display())),
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfinedBitcodeRead::Vanished,
        Err(e) => ConfinedBitcodeRead::SecurityOrFatal(
            anyhow::Error::new(e)
                .context(format!("rejected unsafe bitcode file {}", bc_path.display())),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_bitcode_lld_swap_replacements(
    bitcode_objects: Vec<String>,
    compiled_objs: &HashMap<String, PathBuf>,
    emit_dir: &Path,
    tmp_dir: &Path,
    bc_obj_dir: &Path,
    llvm_lib_path: &Path,
    codegen_spec: &crate::worker::bitcode::BitcodeCodeGenSpec,
    is_linux_ns: bool,
    sandbox_mode: &WorkerSandboxMode,
    timeout: Duration,
    target_triple: Option<&str>,
) -> anyhow::Result<HashMap<String, String>> {
    build_bitcode_lld_swap_replacements_with_limits(
        bitcode_objects,
        compiled_objs,
        emit_dir,
        tmp_dir,
        bc_obj_dir,
        llvm_lib_path,
        codegen_spec,
        is_linux_ns,
        sandbox_mode,
        timeout,
        target_triple,
        MAX_BITCODE_SWAP_OBJECTS,
        MAX_BITCODE_SWAP_SHIM_COMPILES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn build_bitcode_lld_swap_replacements_with_limits(
    bitcode_objects: Vec<String>,
    compiled_objs: &HashMap<String, PathBuf>,
    emit_dir: &Path,
    tmp_dir: &Path,
    bc_obj_dir: &Path,
    llvm_lib_path: &Path,
    codegen_spec: &crate::worker::bitcode::BitcodeCodeGenSpec,
    is_linux_ns: bool,
    sandbox_mode: &WorkerSandboxMode,
    timeout: Duration,
    target_triple: Option<&str>,
    max_objects: usize,
    max_shims: usize,
) -> anyhow::Result<HashMap<String, String>> {
    anyhow::ensure!(
        bitcode_objects.len() <= max_objects,
        "bitcode swap request has {} objects, exceeding limit of {max_objects}",
        bitcode_objects.len()
    );
    let mut replacements = HashMap::with_capacity(bitcode_objects.len());
    let mut shim_idx = 0usize;
    for obj_path_str in bitcode_objects {
        if replacements.contains_key(&obj_path_str) {
            continue;
        }
        let (root, rel) =
            resolve_emit_or_tmp_root_and_rel(emit_dir, tmp_dir, Path::new(&obj_path_str))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "bitcode swap object path escapes emit/tmp roots: {obj_path_str}"
                    )
                })?;
        let file_name = rel
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid bitcode object path {obj_path_str}"))?;
        if let Some(elf_path) = match_rlib_member_to_cgu(file_name, compiled_objs) {
            let replacement = if is_linux_ns {
                let elf_file_name = elf_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "compiled CGU object path has invalid file name: {}",
                            elf_path.display()
                        )
                    })?;
                format!("{CANONICAL_PREFIX}/bc_objs/{elf_file_name}")
            } else {
                elf_path.to_string_lossy().into_owned()
            };
            replacements.insert(obj_path_str, replacement);
        } else {
            anyhow::ensure!(
                shim_idx < max_shims,
                "bitcode swap exceeded maximum of {max_shims} on-demand shim compiles"
            );
            let root_c = root.to_path_buf();
            let rel_c = rel.clone();
            let obj_path_err = obj_path_str.clone();
            let bc_bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
                let mut file = safe_fs::open_confined_regular_file(&root_c, &rel_c)
                    .with_context(|| format!("failed reading bitcode object {obj_path_err}"))?;
                safe_fs::read_opened_file_bounded(
                    &mut file,
                    crate::worker::bitcode::MAX_BITCODE_INPUT_BYTES,
                )
                .with_context(|| format!("failed reading bitcode object {obj_path_err}"))
            })
            .await
            .context("bitcode swap object read task failed")??;
            anyhow::ensure!(
                crate::worker::bitcode::is_llvm_bitcode_bytes(&bc_bytes),
                "bitcode swap object {obj_path_str} is not valid LLVM bitcode"
            );
            let obj_bytes = crate::worker::bitcode::compile_bc_to_obj_in_sandbox(
                sandbox_mode,
                llvm_lib_path.to_path_buf(),
                bc_bytes,
                codegen_spec.clone(),
                timeout,
                target_triple,
            )
            .await?;
            let shim_file_name = format!("shim-{shim_idx}.o");
            shim_idx += 1;
            let out_path = bc_obj_dir.join(&shim_file_name);
            let bc_obj_dir_c = bc_obj_dir.to_path_buf();
            let out_path_c = out_path.clone();
            tokio::task::spawn_blocking(move || {
                atomic_write_file(&bc_obj_dir_c, &out_path_c, &obj_bytes)
            })
            .await
            .context("bitcode swap shim write task failed")??;
            let replacement = if is_linux_ns {
                format!("{CANONICAL_PREFIX}/bc_objs/{shim_file_name}")
            } else {
                out_path.to_string_lossy().into_owned()
            };
            replacements.insert(obj_path_str, replacement);
        }
    }
    Ok(replacements)
}

pub(crate) fn rewrite_args_for_bitcode_shard0(
    expanded_args: &[String],
    explicit_codegen_units: u32,
) -> (Vec<String>, bool) {
    let dash_dash_pos = expanded_args
        .iter()
        .position(|a| a == "--")
        .unwrap_or(expanded_args.len());
    let mut prefix = expanded_args[..dash_dash_pos].to_vec();
    let suffix = &expanded_args[dash_dash_pos..];

    let mut original_requested_llvm_bc = false;
    let mut last_emit_val_idx: Option<(usize, bool)> = None;
    let mut i = 0;
    while i < prefix.len() {
        if let Some(val) = prefix[i].strip_prefix("--emit=") {
            if val
                .split(',')
                .any(|tok| tok.split('=').next() == Some("llvm-bc"))
            {
                original_requested_llvm_bc = true;
            }
            last_emit_val_idx = Some((i, true));
        } else if prefix[i] == "--emit"
            && let Some(val) = prefix.get(i + 1)
        {
            if val
                .split(',')
                .any(|tok| tok.split('=').next() == Some("llvm-bc"))
            {
                original_requested_llvm_bc = true;
            }
            last_emit_val_idx = Some((i + 1, false));
            i += 1;
        }
        i += 1;
    }

    match last_emit_val_idx {
        Some((idx, is_eq)) => {
            if !original_requested_llvm_bc {
                let is_empty_val = if is_eq {
                    prefix[idx] == "--emit="
                } else {
                    prefix[idx].is_empty()
                };
                if is_empty_val {
                    prefix[idx].push_str("llvm-bc");
                } else {
                    prefix[idx].push_str(",llvm-bc");
                }
            }
        }
        None => {
            prefix.push("--emit=llvm-bc,link".to_string());
        }
    }

    prefix.extend([
        "-C".to_string(),
        "linker-plugin-lto".to_string(),
        "-C".to_string(),
        "no-prepopulate-passes".to_string(),
        "-C".to_string(),
        "lto=no".to_string(),
        "-C".to_string(),
        "embed-bitcode=yes".to_string(),
    ]);
    if explicit_codegen_units == 0 {
        prefix.extend(["-C".to_string(), "codegen-units=16".to_string()]);
    }

    prefix.extend_from_slice(suffix);
    (prefix, original_requested_llvm_bc)
}

fn format_oom_diagnostic_line(limit_bytes: u64) -> String {
    if limit_bytes > 0 {
        let limit_mib = limit_bytes.div_ceil(1024 * 1024);
        format!("shardc: compilation exceeded worker memory limit ({limit_mib} MiB)\n")
    } else {
        "shardc: compilation exceeded worker memory limit\n".to_string()
    }
}

fn filter_synthetic_llvm_bc_stderr(stderr: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(stderr.len());
    for line in stderr.split_inclusive(|&b| b == b'\n') {
        if let Ok(line_str) = std::str::from_utf8(line)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(line_str.trim())
            && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
            && val.get("emit").and_then(|v| v.as_str()) == Some("llvm-bc")
        {
            continue;
        }
        out.extend_from_slice(line);
    }
    out
}

fn match_rlib_member_to_cgu<'a>(
    member_name: &str,
    compiled: &'a HashMap<String, PathBuf>,
) -> Option<&'a PathBuf> {
    let stem = member_name.strip_suffix(".o")?;
    if let Some(p) = compiled.get(stem) {
        return Some(p);
    }
    if let Some(p) = stem.strip_prefix("lib").and_then(|s| compiled.get(s)) {
        return Some(p);
    }
    if let Some((_, suffix)) = stem.split_once('.') {
        if let Some(p) = compiled.get(suffix) {
            return Some(p);
        }
        let mut unique: Option<&'a PathBuf> = None;
        for (k, v) in compiled {
            if k.split_once('.').is_some_and(|(_, ks)| ks == suffix) {
                if unique.is_some() {
                    return None;
                }
                unique = Some(v);
            }
        }
        if unique.is_some() {
            return unique;
        }
    }
    None
}

enum CguBgOutcome {
    EmitSent,
    EmitFailed(String),
    Vanished(String),
    LocalCompiled { cgu_id: String, obj_path: PathBuf },
    LocalFailed { cgu_id: String, err: String },
    RemoteSaved { cgu_id: String, obj_path: PathBuf },
    RemoteFailed { cgu_id: String, err: String },
}

struct WatcherStopGuard(Arc<AtomicBool>);

impl Drop for WatcherStopGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct BitcodeDriverState {
    bc_cfg: BitcodeShardExecutionConfig,
    bc_obj_dir: PathBuf,
    emit_dir: PathBuf,
    sandbox_mode: WorkerSandboxMode,
    timeout: Duration,
    watcher_stop: Arc<AtomicBool>,
    _watcher_stop_guard: WatcherStopGuard,
    watcher_handle: Option<tokio::task::JoinHandle<()>>,
    bc_path_rx: tokio::sync::mpsc::UnboundedReceiver<PathBuf>,
    pending_remote: HashSet<String>,
    bc_paths_by_cgu: HashMap<String, PathBuf>,
    compiled_objs: HashMap<String, PathBuf>,
    bg_tasks: tokio::task::JoinSet<CguBgOutcome>,
    bc_rx_closed: bool,
    result_rx_closed: bool,
    emitted_any: Arc<AtomicBool>,
    cgu_read_sem: Arc<tokio::sync::Semaphore>,
}

fn atomic_write_file(dir: &Path, dest: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("failed creating temp file in {}", dir.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("failed writing temp file for {}", dest.display()))?;
    tmp.persist(dest)
        .map_err(|e| anyhow::anyhow!("failed persisting {}: {}", dest.display(), e.error))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_local_compile(
    bg_tasks: &mut tokio::task::JoinSet<CguBgOutcome>,
    cgu_id: String,
    bc_path: PathBuf,
    emit_dir: PathBuf,
    llvm_lib_path: PathBuf,
    codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec,
    bc_obj_dir: PathBuf,
    sandbox_mode: WorkerSandboxMode,
    timeout: Duration,
    cgu_read_sem: Arc<tokio::sync::Semaphore>,
    target_triple: String,
) {
    bg_tasks.spawn(async move {
        let Ok(_permit) = cgu_read_sem.acquire_owned().await else {
            return CguBgOutcome::LocalFailed {
                cgu_id,
                err: "bitcode CGU read semaphore closed".to_string(),
            };
        };
        let read_res = tokio::task::spawn_blocking(move || {
            read_confined_bitcode_file(&emit_dir, &bc_path)
        })
        .await;
        let bc_bytes = match read_res {
            Ok(ConfinedBitcodeRead::Ok(b)) => b,
            Ok(ConfinedBitcodeRead::Vanished) => return CguBgOutcome::Vanished(cgu_id),
            Ok(ConfinedBitcodeRead::SecurityOrFatal(e)) => {
                return CguBgOutcome::LocalFailed {
                    cgu_id,
                    err: format!("{e:#}"),
                };
            }
            Err(e) => {
                return CguBgOutcome::LocalFailed {
                    cgu_id,
                    err: format!("local compile read task join error: {e}"),
                };
            }
        };

        let obj_bytes = match crate::worker::bitcode::compile_bc_to_obj_in_sandbox(
            &sandbox_mode,
            llvm_lib_path,
            bc_bytes,
            codegen_spec,
            timeout,
            Some(target_triple.as_str()),
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                return CguBgOutcome::LocalFailed {
                    cgu_id,
                    err: format!("{e:#}"),
                };
            }
        };

        let cgu_id_c = cgu_id.clone();
        let write_res = tokio::task::spawn_blocking(move || -> anyhow::Result<PathBuf> {
            let obj_path = bc_obj_dir.join(format!("{cgu_id_c}.o"));
            atomic_write_file(&bc_obj_dir, &obj_path, &obj_bytes)?;
            Ok(obj_path)
        })
        .await;
        match write_res {
            Ok(Ok(obj_path)) => CguBgOutcome::LocalCompiled { cgu_id, obj_path },
            Ok(Err(e)) => CguBgOutcome::LocalFailed {
                cgu_id,
                err: format!("{e:#}"),
            },
            Err(e) => CguBgOutcome::LocalFailed {
                cgu_id,
                err: format!("local compile write task join error: {e}"),
            },
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_emit_cgu(
    bg_tasks: &mut tokio::task::JoinSet<CguBgOutcome>,
    parent_job_id: String,
    cgu_id: String,
    bc_path: PathBuf,
    emit_dir: PathBuf,
    emit_tx: tokio::sync::mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>,
    cas_uploader: Arc<dyn OutputUploader>,
    emitted_any: Arc<AtomicBool>,
    cgu_read_sem: Arc<tokio::sync::Semaphore>,
) {
    enum EmitPrepOutcome {
        Ready(String, u64, Vec<u8>, Option<Vec<u8>>),
        Vanished,
        SecurityOrFatal(anyhow::Error),
        EmitFailed(anyhow::Error),
    }

    bg_tasks.spawn(async move {
        let Ok(_permit) = cgu_read_sem.acquire_owned().await else {
            return CguBgOutcome::EmitFailed(cgu_id);
        };
        let bc_path_c = bc_path.clone();
        let prep_res = tokio::task::spawn_blocking(move || -> EmitPrepOutcome {
            let raw = match read_confined_bitcode_file(&emit_dir, &bc_path_c) {
                ConfinedBitcodeRead::Ok(b) => b,
                ConfinedBitcodeRead::Vanished => return EmitPrepOutcome::Vanished,
                ConfinedBitcodeRead::SecurityOrFatal(e) => {
                    return EmitPrepOutcome::SecurityOrFatal(e);
                }
            };
            if !crate::worker::bitcode::is_llvm_bitcode_bytes(&raw) {
                return EmitPrepOutcome::EmitFailed(anyhow::anyhow!(
                    "emitted file {} is not valid LLVM bitcode",
                    bc_path_c.display()
                ));
            }
            let bc_raw_size = raw.len() as u64;
            let bc_digest = blake3::hash(&raw).to_hex().to_string();
            let maybe_inline = match crate::worker::bitcode::compress_bitcode_inline(&raw) {
                Ok(v) => v,
                Err(e) => return EmitPrepOutcome::EmitFailed(e),
            };
            let (bc_zstd_inline, upload_raw) = match maybe_inline {
                Some(zstd) => (zstd, None),
                None => (Vec::new(), Some(raw)),
            };
            EmitPrepOutcome::Ready(bc_digest, bc_raw_size, bc_zstd_inline, upload_raw)
        })
        .await;

        let (bc_digest, bc_raw_size, bc_zstd_inline, upload_raw) = match prep_res {
            Ok(EmitPrepOutcome::Ready(d, sz, z, u)) => (d, sz, z, u),
            Ok(EmitPrepOutcome::Vanished) => return CguBgOutcome::Vanished(cgu_id),
            Ok(EmitPrepOutcome::SecurityOrFatal(err)) => {
                return CguBgOutcome::LocalFailed {
                    cgu_id,
                    err: format!("{err:#}"),
                };
            }
            Ok(EmitPrepOutcome::EmitFailed(err)) => {
                tracing::debug!(%cgu_id, error = %err, "failed preparing bitcode CGU emit");
                return CguBgOutcome::EmitFailed(cgu_id);
            }
            Err(err) => {
                tracing::debug!(%cgu_id, error = %err, "bitcode CGU prepare task failed");
                return CguBgOutcome::EmitFailed(cgu_id);
            }
        };

        if let Some(raw) = upload_raw
            && let Err(err) = cas_uploader.upload_blob(&bc_digest, raw).await
        {
            tracing::debug!(%cgu_id, %bc_digest, error = %err, "failed uploading bitcode CGU to CAS");
            return CguBgOutcome::EmitFailed(cgu_id);
        }

        let emit = crate::proto::BitcodeCguEmit {
            parent_job_id,
            cgu_id: cgu_id.clone(),
            bc_digest,
            bc_raw_size,
            bc_zstd_inline,
        };
        if emit_tx.send(emit).is_err() {
            return CguBgOutcome::EmitFailed(cgu_id);
        }
        emitted_any.store(true, Ordering::Release);
        CguBgOutcome::EmitSent
    });
}

fn spawn_remote_obj_save(
    bg_tasks: &mut tokio::task::JoinSet<CguBgOutcome>,
    res: crate::proto::BitcodeCguResult,
    bc_obj_dir: PathBuf,
    cas_uploader: Arc<dyn OutputUploader>,
    target_triple: String,
) {
    bg_tasks.spawn(async move {
        let cgu_id = res.cgu_id.clone();
        let obj_bytes = if !res.obj_zstd_inline.is_empty() {
            let raw_len = match usize::try_from(res.obj_raw_size) {
                Ok(n) => n,
                Err(_) => {
                    return CguBgOutcome::RemoteFailed {
                        cgu_id,
                        err: format!("obj_raw_size {} overflows usize", res.obj_raw_size),
                    };
                }
            };
            let zstd = res.obj_zstd_inline;
            match tokio::task::spawn_blocking(move || {
                crate::worker::bitcode::decompress_bitcode_inline(&zstd, raw_len)
            })
            .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    return CguBgOutcome::RemoteFailed {
                        cgu_id,
                        err: format!("decompress remote .o failed: {e:#}"),
                    };
                }
                Err(e) => {
                    return CguBgOutcome::RemoteFailed {
                        cgu_id,
                        err: format!("decompress remote .o task failed: {e}"),
                    };
                }
            }
        } else {
            match cas_uploader
                .download_blob_bytes(&res.obj_digest, res.obj_raw_size)
                .await
            {
                Ok(bytes) => bytes,
                Err(e) => {
                    return CguBgOutcome::RemoteFailed {
                        cgu_id,
                        err: format!("download remote .o failed: {e:#}"),
                    };
                }
            }
        };

        let expected_digest = res.obj_digest;
        let expected_size = res.obj_raw_size;
        let cgu_id_c = cgu_id.clone();
        let verify_write_res = tokio::task::spawn_blocking(move || -> anyhow::Result<PathBuf> {
            anyhow::ensure!(
                obj_bytes.len() as u64 == expected_size,
                "remote .o length {} != expected {expected_size}",
                obj_bytes.len()
            );
            let actual_digest = blake3::hash(&obj_bytes).to_hex().to_string();
            anyhow::ensure!(
                actual_digest == expected_digest,
                "remote .o digest {actual_digest} != expected {expected_digest}"
            );
            anyhow::ensure!(
                crate::worker::bitcode::is_valid_bitcode_object_bytes(
                    &obj_bytes,
                    Some(&target_triple),
                ),
                "remote .o for {cgu_id_c} is not valid ELF/Mach-O/COFF object for {target_triple}"
            );
            let obj_path = bc_obj_dir.join(format!("{cgu_id_c}.o"));
            atomic_write_file(&bc_obj_dir, &obj_path, &obj_bytes)?;
            Ok(obj_path)
        })
        .await;

        match verify_write_res {
            Ok(Ok(obj_path)) => CguBgOutcome::RemoteSaved { cgu_id, obj_path },
            Ok(Err(e)) => CguBgOutcome::RemoteFailed {
                cgu_id,
                err: format!("{e:#}"),
            },
            Err(e) => CguBgOutcome::RemoteFailed {
                cgu_id,
                err: format!("remote .o verify/write task failed: {e}"),
            },
        }
    });
}

fn handle_bc_path(
    drv: &mut BitcodeDriverState,
    bc_path: PathBuf,
    cas_uploader: &Arc<dyn OutputUploader>,
) {
    let Some(cgu_id) = bc_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_string)
    else {
        return;
    };
    if drv.bc_paths_by_cgu.contains_key(&cgu_id) {
        return;
    }
    if drv.bc_paths_by_cgu.len() >= crate::worker::bitcode::MAX_WATCHED_BITCODE_CGUS {
        tracing::warn!(
            limit = crate::worker::bitcode::MAX_WATCHED_BITCODE_CGUS,
            cgu_id = %cgu_id,
            "ignoring bitcode CGU beyond per-job watched limit"
        );
        return;
    }
    drv.bc_paths_by_cgu.insert(cgu_id.clone(), bc_path.clone());
    if drv.result_rx_closed {
        spawn_local_compile(
            &mut drv.bg_tasks,
            cgu_id,
            bc_path,
            drv.emit_dir.clone(),
            drv.bc_cfg.llvm_lib_path.clone(),
            drv.bc_cfg.codegen_spec.clone(),
            drv.bc_obj_dir.clone(),
            drv.sandbox_mode.clone(),
            drv.timeout,
            Arc::clone(&drv.cgu_read_sem),
            drv.bc_cfg.target_triple.clone(),
        );
    } else {
        drv.pending_remote.insert(cgu_id.clone());
        spawn_emit_cgu(
            &mut drv.bg_tasks,
            drv.bc_cfg.parent_job_id.clone(),
            cgu_id,
            bc_path,
            drv.emit_dir.clone(),
            drv.bc_cfg.emit_tx.clone(),
            Arc::clone(cas_uploader),
            Arc::clone(&drv.emitted_any),
            Arc::clone(&drv.cgu_read_sem),
        );
    }
}

fn drain_pending_remote_locally(drv: &mut BitcodeDriverState) {
    for cgu_id in drv.pending_remote.drain() {
        if let Some(bc_path) = drv.bc_paths_by_cgu.get(&cgu_id).cloned() {
            spawn_local_compile(
                &mut drv.bg_tasks,
                cgu_id,
                bc_path,
                drv.emit_dir.clone(),
                drv.bc_cfg.llvm_lib_path.clone(),
                drv.bc_cfg.codegen_spec.clone(),
                drv.bc_obj_dir.clone(),
                drv.sandbox_mode.clone(),
                drv.timeout,
                Arc::clone(&drv.cgu_read_sem),
                drv.bc_cfg.target_triple.clone(),
            );
        }
    }
}

fn handle_bitcode_cgu_result(
    drv: &mut BitcodeDriverState,
    res: crate::proto::BitcodeCguResult,
    cas_uploader: &Arc<dyn OutputUploader>,
) {
    if !drv.pending_remote.remove(&res.cgu_id) {
        return;
    }
    if res.compile_locally {
        if let Some(bc_path) = drv.bc_paths_by_cgu.get(&res.cgu_id).cloned() {
            spawn_local_compile(
                &mut drv.bg_tasks,
                res.cgu_id,
                bc_path,
                drv.emit_dir.clone(),
                drv.bc_cfg.llvm_lib_path.clone(),
                drv.bc_cfg.codegen_spec.clone(),
                drv.bc_obj_dir.clone(),
                drv.sandbox_mode.clone(),
                drv.timeout,
                Arc::clone(&drv.cgu_read_sem),
                drv.bc_cfg.target_triple.clone(),
            );
        }
    } else {
        spawn_remote_obj_save(
            &mut drv.bg_tasks,
            res,
            drv.bc_obj_dir.clone(),
            Arc::clone(cas_uploader),
            drv.bc_cfg.target_triple.clone(),
        );
    }
}

#[allow(clippy::result_large_err)]
fn handle_cgu_bg_outcome(
    drv: &mut BitcodeDriverState,
    outcome: CguBgOutcome,
) -> Result<(), ExecutionOutcome> {
    match outcome {
        CguBgOutcome::EmitSent => Ok(()),
        CguBgOutcome::Vanished(cgu_id) => {
            drv.pending_remote.remove(&cgu_id);
            drv.bc_paths_by_cgu.remove(&cgu_id);
            tracing::debug!(%cgu_id, "transient .rcgu.bc vanished before read; skipping");
            Ok(())
        }
        CguBgOutcome::EmitFailed(cgu_id) => {
            if drv.pending_remote.remove(&cgu_id)
                && let Some(bc_path) = drv.bc_paths_by_cgu.get(&cgu_id).cloned()
            {
                spawn_local_compile(
                    &mut drv.bg_tasks,
                    cgu_id,
                    bc_path,
                    drv.emit_dir.clone(),
                    drv.bc_cfg.llvm_lib_path.clone(),
                    drv.bc_cfg.codegen_spec.clone(),
                    drv.bc_obj_dir.clone(),
                    drv.sandbox_mode.clone(),
                    drv.timeout,
                    Arc::clone(&drv.cgu_read_sem),
                    drv.bc_cfg.target_triple.clone(),
                );
            }
            Ok(())
        }
        CguBgOutcome::RemoteFailed { cgu_id, err } => {
            tracing::debug!(
                %cgu_id,
                %err,
                "remote bitcode CGU decode/download failed; falling back to local compile"
            );
            if let Some(bc_path) = drv.bc_paths_by_cgu.get(&cgu_id).cloned() {
                spawn_local_compile(
                    &mut drv.bg_tasks,
                    cgu_id,
                    bc_path,
                    drv.emit_dir.clone(),
                    drv.bc_cfg.llvm_lib_path.clone(),
                    drv.bc_cfg.codegen_spec.clone(),
                    drv.bc_obj_dir.clone(),
                    drv.sandbox_mode.clone(),
                    drv.timeout,
                    Arc::clone(&drv.cgu_read_sem),
                    drv.bc_cfg.target_triple.clone(),
                );
            }
            Ok(())
        }
        CguBgOutcome::RemoteSaved { cgu_id, obj_path }
        | CguBgOutcome::LocalCompiled { cgu_id, obj_path } => {
            drv.compiled_objs.insert(cgu_id, obj_path);
            Ok(())
        }
        CguBgOutcome::LocalFailed { cgu_id, err } => Err(ExecutionOutcome::ExecutionError(
            format!("local bitcode compile failed for {cgu_id}: {err}"),
        )),
    }
}

fn max_bitcode_rlib_repack_bytes(sandbox_mode: &WorkerSandboxMode) -> u64 {
    match sandbox_mode {
        WorkerSandboxMode::LinuxNs {
            max_job_fsize_bytes,
            ..
        } if *max_job_fsize_bytes > 0 => (*max_job_fsize_bytes).min(MAX_EMIT_DIR_TOTAL_BYTES),
        _ => MAX_EMIT_DIR_TOTAL_BYTES,
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_and_repack_bitcode_rlibs(
    emit_dir: &Path,
    bc_obj_dir: &Path,
    llvm_lib_path: &Path,
    codegen_spec: &crate::worker::bitcode::BitcodeCodeGenSpec,
    compiled_objs: &HashMap<String, PathBuf>,
    sandbox_mode: &WorkerSandboxMode,
    timeout: Duration,
    target_triple: &str,
    llvm_ar_bin: Option<&Path>,
) -> anyhow::Result<()> {
    let archive_format = crate::worker::bitcode::RlibArchiveFormat::from_target_triple(target_triple);
    anyhow::ensure!(
        !archive_format.requires_llvm_ar() || llvm_ar_bin.is_some(),
        "{archive_format:?} .rlib repacking requires llvm-ar binary (fail-closed)"
    );
    let ar_bin: Option<PathBuf> = if archive_format.requires_llvm_ar() {
        llvm_ar_bin.map(Path::to_path_buf)
    } else {
        None
    };

    let emit_dir_c = emit_dir.to_path_buf();
    let ar_bin_scan = ar_bin.clone();
    let max_rlib_bytes = max_bitcode_rlib_repack_bytes(sandbox_mode);
    let rlib_entries: Vec<(PathBuf, Vec<String>)> =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<(PathBuf, Vec<String>)>> {
            let mut rlib_rels: Vec<PathBuf> = Vec::new();
            for entry in WalkDir::new(&emit_dir_c).follow_links(false) {
                let entry = entry.context("failed walking emit_dir for .rlib repack")?;
                let ft = entry.file_type();
                if !ft.is_dir() && !ft.is_file() {
                    anyhow::bail!(
                        "non-regular entry rejected in emit_dir during .rlib repack: {}",
                        entry.path().display()
                    );
                }
                if ft.is_file()
                    && entry.path().extension().and_then(|e| e.to_str()) == Some("rlib")
                {
                    let rel = entry
                        .path()
                        .strip_prefix(&emit_dir_c)
                        .with_context(|| {
                            format!(
                                "rlib {} not under emit_dir {}",
                                entry.path().display(),
                                emit_dir_c.display()
                            )
                        })?
                        .to_path_buf();
                    rlib_rels.push(rel);
                }
            }
            rlib_rels.sort();

            let mut out = Vec::with_capacity(rlib_rels.len());
            for rel in rlib_rels {
                let mut file = safe_fs::open_confined_regular_file(&emit_dir_c, &rel)
                    .with_context(|| format!("failed opening confined rlib {}", rel.display()))?;
                let len = file
                    .metadata()
                    .with_context(|| format!("failed stating rlib {}", rel.display()))?
                    .len();
                anyhow::ensure!(
                    len <= max_rlib_bytes,
                    "rlib {} ({len} bytes) exceeds max size of {max_rlib_bytes} bytes",
                    rel.display(),
                );
                crate::worker::bitcode::verify_standard_ar_magic(&mut file)
                    .with_context(|| format!("invalid archive magic for {}", rel.display()))?;
                drop(file);
                let rlib_path = emit_dir_c.join(&rel);
                let members = crate::worker::bitcode::list_rlib_members_with_ar(
                    &rlib_path,
                    ar_bin_scan.as_deref(),
                )?;
                out.push((rlib_path, members));
            }
            Ok(out)
        })
        .await
        .context("rlib scan/list task failed")??;

    let mut reconciled_idx = 0usize;
    for (rlib_path, members) in rlib_entries {
        let mut replacements: HashMap<String, PathBuf> = HashMap::new();
        for member in members {
            if !member.ends_with(".rcgu.o") {
                continue;
            }
            if let Some(obj_path) = match_rlib_member_to_cgu(&member, compiled_objs) {
                replacements.insert(member, obj_path.clone());
            } else {
                let rlib_c = rlib_path.clone();
                let member_c = member.clone();
                let ar_bin_ext = ar_bin.clone();
                let member_bytes = tokio::task::spawn_blocking(move || {
                    crate::worker::bitcode::extract_rlib_member_with_ar(
                        &rlib_c,
                        &member_c,
                        ar_bin_ext.as_deref(),
                    )
                })
                .await
                .context("rlib member extract task failed")??;
                if crate::worker::bitcode::is_llvm_bitcode_bytes(&member_bytes) {
                    let obj_bytes = crate::worker::bitcode::compile_bc_to_obj_in_sandbox(
                        sandbox_mode,
                        llvm_lib_path.to_path_buf(),
                        member_bytes,
                        codegen_spec.clone(),
                        timeout,
                        Some(target_triple),
                    )
                    .await?;
                    let obj_path = bc_obj_dir.join(format!("reconciled-{reconciled_idx}.o"));
                    reconciled_idx += 1;
                    let bc_obj_dir_c = bc_obj_dir.to_path_buf();
                    let obj_path_c = obj_path.clone();
                    tokio::task::spawn_blocking(move || {
                        atomic_write_file(&bc_obj_dir_c, &obj_path_c, &obj_bytes)
                    })
                    .await
                    .context("reconciled object write task failed")??;
                    replacements.insert(member, obj_path);
                }
            }
        }
        let rlib_c = rlib_path;
        let ar_bin_repack = ar_bin.clone();
        tokio::task::spawn_blocking(move || {
            crate::worker::bitcode::repack_rlib_with_objects_for_format(
                &rlib_c,
                &replacements,
                ar_bin_repack.as_deref(),
                archive_format,
            )
        })
        .await
        .context("rlib repack task failed")??;
    }
    Ok(())
}

fn stage_hardlink_or_copy(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if let Err(link_err) = std::fs::hard_link(src, dst) {
        // Fall back to copy if hard links are unsupported across mounts,
        // keeping `canonicalize` at `dst` (matching bwrap's `--ro-bind`).
        if let Err(copy_err) = std::fs::copy(src, dst) {
            return Err(copy_err).with_context(|| {
                format!(
                    "failed staging {} into {} (hard_link failed with: {link_err})",
                    src.display(),
                    dst.display()
                )
            });
        }
    }
    Ok(())
}

/// Prepares `<job_dir>/ws[/<rel>]` for non-ns workers when `canonical_ws_rel_dir` is `Some(rel)`:
/// - `rel == ""`: fails closed if `ws_extra` exists, then renames `<job_dir>/src` -> `<job_dir>/ws`
///   and symlinks `<job_dir>/src -> ws` (so `<job_dir>/ws` is a real directory and
///   `getcwd() == CARGO_MANIFEST_DIR == <job_dir>/ws`).
/// - `rel == "a/b"`: creates `<job_dir>/ws/a` real directories, moves `<job_dir>/src` ->
///   `<job_dir>/ws/a/b` so `<job_dir>/ws/a/b` is a real directory (ensuring `..` paths
///   resolve inside `<job_dir>/ws`), symlinks `<job_dir>/src -> ws/a/b`, and stages any
///   `ws_manifest/Cargo.toml` and `ws_extra/<extra_rel>` files into `<job_dir>/ws/`.
///
/// Returns `<job_dir>/ws` as the child working directory.
fn setup_non_ns_workspace_layout(job_dir: &Path, rel: &str) -> anyhow::Result<PathBuf> {
    let ws_dest = if rel.is_empty() {
        crate::action_key::CANONICAL_WS_DIR.to_string()
    } else {
        format!("{}/{rel}", crate::action_key::CANONICAL_WS_DIR)
    };
    crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest)
        .map_err(|e| anyhow::anyhow!("invalid canonical_ws_rel_dir: {e}"))?;

    let ws_dir = job_dir.join("ws");
    if rel.is_empty() {
        if std::fs::symlink_metadata(job_dir.join("ws_extra")).is_ok() {
            anyhow::bail!("ws_extra requires non-empty canonical_ws_rel_dir");
        }
        std::fs::rename(job_dir.join("src"), &ws_dir).with_context(|| {
            format!(
                "failed renaming {} to {}",
                job_dir.join("src").display(),
                ws_dir.display()
            )
        })?;
        std::os::unix::fs::symlink("ws", job_dir.join("src")).with_context(|| {
            format!("failed symlinking {} -> ws", job_dir.join("src").display())
        })?;
    } else {
        let ws_extras = crate::worker::sandbox::collect_staged_ws_extra_files(job_dir, rel)?;
        let member_dir = ws_dir.join(rel);
        if let Some(parent) = member_dir.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating workspace member parent dir {}",
                    parent.display()
                )
            })?;
        }
        std::fs::rename(job_dir.join("src"), &member_dir).with_context(|| {
            format!(
                "failed renaming {} to {}",
                job_dir.join("src").display(),
                member_dir.display()
            )
        })?;
        let src_target = format!("ws/{rel}");
        std::os::unix::fs::symlink(&src_target, job_dir.join("src")).with_context(|| {
            format!(
                "failed symlinking {} -> {src_target}",
                job_dir.join("src").display()
            )
        })?;
        if crate::action_key::can_stage_ws_manifest_for_rel(rel) {
            let ws_manifest_src = job_dir.join("ws_manifest").join("Cargo.toml");
            if ws_manifest_src.is_file() {
                stage_hardlink_or_copy(&ws_manifest_src, &ws_dir.join("Cargo.toml"))?;
            }
        }
        for (extra_rel, src_path) in ws_extras {
            let dst_path = ws_dir.join(&extra_rel);
            if let Some(parent) = dst_path.parent() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed creating ws_extra parent dir {}",
                        parent.display()
                    )
                })?;
            }
            stage_hardlink_or_copy(&src_path, &dst_path)?;
        }
    }
    Ok(ws_dir)
}

fn collect_emit_dir_entries(
    emit_dir: &Path,
    max_files: usize,
    max_dirs: usize,
) -> Result<Vec<(String, PathBuf, PathBuf)>, String> {
    let mut emitted: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    let mut dir_count: usize = 0;
    for entry in WalkDir::new(emit_dir).follow_links(false) {
        let entry = entry.map_err(|e| format!("failed walking emit_dir: {e}"))?;
        if entry.file_type().is_dir() {
            if entry.depth() > 0 {
                if dir_count >= max_dirs {
                    return Err(format!(
                        "emit_dir exceeded maximum of {max_dirs} directories"
                    ));
                }
                dir_count += 1;
            }
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(emit_dir)
            .map_err(|e| format!("failed computing output rel_path: {e}"))?;
        let Some(rel_str) = rel.to_str() else {
            return Err("non-UTF8 output path in emit_dir".to_string());
        };
        if !entry.file_type().is_file() {
            return Err(format!(
                "non-regular output entry rejected in emit_dir: {rel_str}"
            ));
        }
        if emitted.len() >= max_files {
            return Err(format!(
                "emit_dir exceeded maximum of {max_files} output files"
            ));
        }
        emitted.push((
            rel_str.to_string(),
            rel.to_path_buf(),
            entry.path().to_path_buf(),
        ));
    }
    emitted.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(emitted)
}

fn check_emit_total_bytes(acc: &mut u64, next_bytes: u64, limit: u64) -> Result<(), String> {
    *acc = acc.saturating_add(next_bytes);
    if *acc > limit {
        return Err(format!(
            "emit_dir total output size exceeded limit of {limit} bytes"
        ));
    }
    Ok(())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ElfGlibcTracker {
    saw_elf: bool,
    failed_closed: bool,
    max_ver: Option<(u32, u32)>,
}

impl ElfGlibcTracker {
    pub(crate) fn record_result(
        &mut self,
        res: &Result<Option<(u32, u32)>, crate::elf::ElfError>,
    ) {
        self.saw_elf = true;
        match res {
            Ok(Some(ver)) => {
                self.max_ver = Some(self.max_ver.map_or(*ver, |cur| cur.max(*ver)));
            }
            Ok(None) => {}
            Err(_) => {
                self.failed_closed = true;
            }
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        if !other.saw_elf {
            return;
        }
        self.saw_elf = true;
        self.failed_closed |= other.failed_closed;
        if let Some(ver) = other.max_ver {
            self.max_ver = Some(self.max_ver.map_or(ver, |cur| cur.max(ver)));
        }
    }

    pub(crate) fn resolve(self, fallback: Option<GlibcVersion>) -> Option<GlibcVersion> {
        let fallback = fallback?;
        if !self.saw_elf {
            return Some(fallback);
        }
        if self.failed_closed {
            let fb = (fallback.major, fallback.minor);
            let (major, minor) = self.max_ver.map_or(fb, |v| fb.max(v));
            return Some(GlibcVersion { major, minor });
        }
        match self.max_ver {
            Some((major, minor)) => Some(GlibcVersion { major, minor }),
            None => Some(fallback),
        }
    }
}

enum CollectedEmitFile {
    Small {
        is_executable: bool,
        data: Vec<u8>,
        leaks: crate::path_leak::CanonicalPathLeaks,
    },
    Large {
        is_executable: bool,
        is_linked_binary: bool,
        digest: String,
        size_bytes: u64,
        leaks: crate::path_leak::CanonicalPathLeaks,
        is_valid_macho_exe: bool,
        is_valid_pe_image: bool,
        elf_glibc: ElfGlibcTracker,
        subtree_cvs: Option<Arc<[[u8; 32]]>>,
    },
}

fn should_filter_worker_env_key(key: &str, is_rustdoc_test: bool) -> bool {
    let upper = key.to_ascii_uppercase();
    upper == crate::doctest::ENV_DOCTEST_CAPTURE_DIR
        || upper == "RUSTDOC"
        || upper == "RUSTDOCFLAGS"
        || upper.starts_with("RUSTDOC_")
        || (is_rustdoc_test && upper == "RUSTC_BOOTSTRAP")
}

fn should_strip_dtlto_env_key(key: &str) -> bool {
    key == crate::worker::lld_driver::ENV_LLD_DTLTO_IPC_SOCKET
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_DIR
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_HELPER
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_FALLBACK_SENTINEL
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_TRANSPARENT
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_EXTRACT_EMBEDDED
        || key == crate::worker::lld_driver::ENV_LLD_DTLTO_HOST_STAGE
        || key == crate::worker::lld_driver::ENV_LLD_MOLD_BIN
}

fn rewrite_args_for_scoped_rlib_dtlto(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 4);
    let mut i = 0usize;
    let mut saw_dashdash = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out.push("-C".to_string());
            out.push("lto=off".to_string());
            out.push("-C".to_string());
            out.push("embed-bitcode=no".to_string());
            out.extend(args[i..].iter().cloned());
            saw_dashdash = true;
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                let raw_key = val.split_once('=').map_or(val.as_str(), |(k, _)| k);
                let norm_key = raw_key.replace('_', "-");
                if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto" | "embed-bitcode") {
                    out.push(arg.clone());
                    out.push(val.clone());
                }
                i += 2;
                continue;
            }
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            let raw_key = val.split_once('=').map_or(val, |(k, _)| k);
            let norm_key = raw_key.replace('_', "-");
            if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto" | "embed-bitcode") {
                out.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            let raw_key = val.split_once('=').map_or(val, |(k, _)| k);
            let norm_key = raw_key.replace('_', "-");
            if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto" | "embed-bitcode") {
                out.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if crate::action_key::is_non_codegen_two_arg_flag(arg) {
            out.push(arg.clone());
            if let Some(next) = args.get(i + 1) {
                out.push(next.clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    if !saw_dashdash {
        out.push("-C".to_string());
        out.push("lto=off".to_string());
        out.push("-C".to_string());
        out.push("embed-bitcode=no".to_string());
    }
    out
}

fn rewrite_args_for_transparent_dtlto(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 2);
    let mut i = 0usize;
    let mut saw_dashdash = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out.push("-C".to_string());
            out.push("linker-plugin-lto".to_string());
            out.extend(args[i..].iter().cloned());
            saw_dashdash = true;
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && val != "--"
            {
                let raw_key = val.split_once('=').map_or(val.as_str(), |(k, _)| k);
                let norm_key = raw_key.replace('_', "-");
                if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto") {
                    out.push(arg.clone());
                    out.push(val.clone());
                }
                i += 2;
                continue;
            }
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            let raw_key = val.split_once('=').map_or(val, |(k, _)| k);
            let norm_key = raw_key.replace('_', "-");
            if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto") {
                out.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            let raw_key = val.split_once('=').map_or(val, |(k, _)| k);
            let norm_key = raw_key.replace('_', "-");
            if !matches!(norm_key.as_str(), "lto" | "linker-plugin-lto") {
                out.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if crate::action_key::is_non_codegen_two_arg_flag(arg) {
            out.push(arg.clone());
            if let Some(next) = args.get(i + 1)
                && next != "--"
            {
                out.push(next.clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    if !saw_dashdash {
        out.push("-C".to_string());
        out.push("linker-plugin-lto".to_string());
    }
    out
}

fn record_dtlto_fallback_reason(slot: &mut Option<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || slot.is_some() {
        return;
    }
    let max_bytes = crate::telemetry::MAX_REASON_STR_BYTES;
    let bounded = if trimmed.len() <= max_bytes {
        trimmed.to_string()
    } else {
        let mut end = max_bytes;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_string()
    };
    *slot = Some(bounded);
}

fn build_dtlto_job_telemetry(
    wall_ms: u64,
    local_fallback_jobs: u64,
    fallback_reason: Option<&str>,
    thin_link_ms: u64,
    final_link_ms: u64,
    abort_state: &DtltoAbortState,
) -> Option<crate::proto::DtltoJobTelemetry> {
    let phase = abort_state
        .telemetry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let effective_thin_link_ms =
        if phase.thin_link_backend == "shardc-thin-link" && phase.thin_link_ms > 0 {
            phase.thin_link_ms
        } else {
            thin_link_ms
        };
    if wall_ms == 0
        && local_fallback_jobs == 0
        && fallback_reason.is_none()
        && phase.stage_ms == 0
        && effective_thin_link_ms == 0
        && phase.parse_dist_ms == 0
        && phase.s3_upload_ms == 0
        && phase.materialize_ms == 0
        && final_link_ms == 0
        && !phase.prelink_hit
        && phase.prelink_miss_reason.is_empty()
        && !phase.used_mold
    {
        None
    } else {
        Some(crate::proto::DtltoJobTelemetry {
            jobs: 0,
            hits: 0,
            misses: 0,
            wall_ms,
            local_fallback_jobs,
            fallback_reason: fallback_reason.unwrap_or_default().to_string(),
            stage_ms: phase.stage_ms,
            thin_link_ms: effective_thin_link_ms,
            parse_dist_ms: phase.parse_dist_ms,
            s3_upload_ms: phase.s3_upload_ms,
            materialize_ms: phase.materialize_ms,
            final_link_ms,
            prelink_hit: phase.prelink_hit,
            prelink_miss_reason: phase.prelink_miss_reason,
            used_mold: phase.used_mold,
            coord_head_ms: 0,
            fleet_compute_ms: 0,
            slowest_task_ms: 0,
            slowest_bc_name: String::new(),
        })
    }
}

fn log_dtlto_worker_telemetry(
    job_id: &str,
    exit_code: i32,
    telemetry: Option<&crate::proto::DtltoJobTelemetry>,
) {
    if let Some(t) = telemetry {
        tracing::info!(
            %job_id,
            exit_code,
            wall_ms = t.wall_ms,
            stage_ms = t.stage_ms,
            thin_link_ms = t.thin_link_ms,
            parse_dist_ms = t.parse_dist_ms,
            s3_upload_ms = t.s3_upload_ms,
            materialize_ms = t.materialize_ms,
            final_link_ms = t.final_link_ms,
            prelink_hit = t.prelink_hit,
            prelink_miss_reason = %t.prelink_miss_reason,
            used_mold = t.used_mold,
            local_fallback_jobs = t.local_fallback_jobs,
            "dtlto worker link telemetry"
        );
    }
}

#[allow(clippy::result_large_err)]
pub(crate) fn inspect_opened_elf(
    file: &std::fs::File,
    rel_path: &str,
    full_path: &Path,
    enforce_os_dt_needed: bool,
) -> Result<ElfGlibcTracker, ExecutionOutcome> {
    match crate::elf::is_elf_from_file(file) {
        Err(crate::elf::ElfError::Io(e)) => Err(ExecutionOutcome::ExecutionError(format!(
            "failed reading output {}: {e}",
            full_path.display()
        ))),
        Err(err) => Err(ExecutionOutcome::LinkFallback {
            reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"),
            missing_native_libs: Vec::new(),
        }),
        Ok(false) => Ok(ElfGlibcTracker::default()),
        Ok(true) => {
            let res = if enforce_os_dt_needed {
                crate::elf::check_native_elf_dt_needed_from_file(file).map(|disallowed| {
                    if disallowed.is_empty() {
                        Ok(())
                    } else {
                        Err(ExecutionOutcome::LinkFallback {
                            reason: format!(
                                "disallowed DT_NEEDED in {rel_path}: {}",
                                disallowed.join(", ")
                            ),
                            missing_native_libs: Vec::new(),
                        })
                    }
                })
            } else {
                crate::elf::parse_dt_needed_from_file(file).map(|_| Ok(()))
            };
            match res {
                Ok(Ok(())) => {
                    let mut tracker = ElfGlibcTracker::default();
                    let ver_res = crate::elf::parse_max_glibc_version_from_file(file);
                    if let Err(crate::elf::ElfError::Io(e)) = ver_res {
                        return Err(ExecutionOutcome::ExecutionError(format!(
                            "failed reading output {}: {e}",
                            full_path.display()
                        )));
                    }
                    tracker.record_result(&ver_res);
                    Ok(tracker)
                }
                Ok(Err(outcome)) => Err(outcome),
                Err(crate::elf::ElfError::Io(e)) => Err(ExecutionOutcome::ExecutionError(format!(
                    "failed reading output {}: {e}",
                    full_path.display()
                ))),
                Err(err) => Err(ExecutionOutcome::LinkFallback {
                    reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"),
                    missing_native_libs: Vec::new(),
                }),
            }
        }
    }
}

#[async_trait::async_trait]
impl Executor for LocalProcessExecutor {
    async fn execute(
        &self,
        mut ctx: ExecutionContext,
        mut cancel: tokio::sync::oneshot::Receiver<()>,
        cas_uploader: Arc<dyn OutputUploader>,
    ) -> ExecutionOutcome {
        let Some(sandbox_root_str) = ctx.sandbox.job_dir.to_str() else {
            return ExecutionOutcome::ExecutionError(
                "sandbox job_dir is not valid UTF-8".to_string(),
            );
        };

        if matches!(cancel.try_recv(), Ok(())) {
            return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
        }

        let (bwrap_cfg, is_linux_ns, has_bitcode_helper) = match &self.sandbox_mode {
            WorkerSandboxMode::None => (None, false, false),
            WorkerSandboxMode::LinuxNs {
                bwrap_bin,
                max_job_fsize_bytes,
                helper_exe,
                cgroup_cpu,
                seccomp_mode,
            } => (
                Some((
                    bwrap_bin.as_path(),
                    *max_job_fsize_bytes,
                    helper_exe.as_deref(),
                    cgroup_cpu,
                    *seccomp_mode,
                )),
                true,
                helper_exe.is_some(),
            ),
        };

        let is_bitcode_shard = ctx.bitcode_shard.is_some();
        if is_bitcode_shard && ctx.shard_execution.is_some() {
            return ExecutionOutcome::ExecutionError(
                "bitcode_shard and shard_execution cannot both be set".to_string(),
            );
        }
        if is_linux_ns && ctx.shard_execution.is_some() {
            return ExecutionOutcome::ExecutionError(
                "sharding is disabled in linux-ns sandbox mode".to_string(),
            );
        }
        if is_linux_ns && is_bitcode_shard && !has_bitcode_helper {
            return ExecutionOutcome::ExecutionError(
                "bitcode sharding in linux-ns sandbox mode requires a valid helper executable"
                    .to_string(),
            );
        }
        let mut bc_cfg_opt = ctx.bitcode_shard.take();
        let mut pipelined_tx_opt = ctx.pipelined_tx.take();

        struct SysrootLldEnv {
            driver_arg: String,
            lld_bin: PathBuf,
            env_sysroot_dir: String,
            rustc_sysroot: PathBuf,
            env_fallback_file: String,
            host_driver_exe: Option<PathBuf>,
            dsymutil_bin: Option<PathBuf>,
            flavor: crate::client::sysroot::SysrootFlavor,
        }

        let is_transparent_dtlto_req = ctx
            .dtlto_config
            .as_ref()
            .is_some_and(|c| c.transparent_dtlto);
        let is_scoped_rlib_dtlto_req = ctx
            .dtlto_config
            .as_ref()
            .is_some_and(|c| c.scoped_rlib_dtlto);
        let (sysroot_lld_env, sysroot_client_glibc, has_lld_fallback_sentinel) =
            if ctx.link_mode == LinkMode::ClientVirtualSysroot {
                let Some(ref lld_cfg) = ctx.sysroot_lld else {
                    return ExecutionOutcome::LinkFallback {
                        reason: "worker missing sysroot lld driver configuration".to_string(),
                        missing_native_libs: Vec::new(),
                    };
                };
                let Some(rustc_sysroot) = ctx.rustc_bin.parent().and_then(Path::parent) else {
                    return ExecutionOutcome::LinkFallback {
                        reason: format!(
                            "failed to derive rustc sysroot from {}",
                            ctx.rustc_bin.display()
                        ),
                        missing_native_libs: Vec::new(),
                    };
                };
                let sysroot_dir = ctx.sandbox.job_dir.join("sysroot");
                let sysroot_meta = match crate::client::sysroot::load_sysroot_metadata(&sysroot_dir)
                {
                    Ok(meta) => meta,
                    Err(e) => {
                        return ExecutionOutcome::LinkFallback {
                            reason: format!("invalid client virtual sysroot: {e}"),
                            missing_native_libs: Vec::new(),
                        };
                    }
                };
                if let Err(e) = crate::client::sysroot::validate_sysroot_flavor_matches_target(
                    &sysroot_meta,
                    &lld_cfg.target_triple,
                ) {
                    return ExecutionOutcome::LinkFallback {
                        reason: format!("sysroot flavor/target mismatch: {e}"),
                        missing_native_libs: Vec::new(),
                    };
                }
                let flavor = sysroot_meta.flavor;
                if (crate::action_key::args_have_linker_plugin_lto(&ctx.normalized_args)
                    || is_transparent_dtlto_req
                    || is_scoped_rlib_dtlto_req)
                    && (flavor != crate::client::sysroot::SysrootFlavor::Linux
                        || !crate::worker::toolchain::is_lld_bin_inside_sysroot(
                            &lld_cfg.lld_bin,
                            rustc_sysroot,
                        ))
                {
                    return ExecutionOutcome::LinkFallback {
                        reason: "linker-plugin-lto requires toolchain-bundled Linux rust-lld"
                            .to_string(),
                        missing_native_libs: Vec::new(),
                    };
                }
                let sysroot_client_glibc = sysroot_meta
                    .linux_client_glibc()
                    .map(|(major, minor)| GlibcVersion { major, minor });
                let env_cfg = if is_linux_ns {
                    let canon_driver = match std::fs::canonicalize(&lld_cfg.driver_bin) {
                        Ok(p) => p,
                        Err(e) => {
                            return ExecutionOutcome::LinkFallback {
                                reason: format!(
                                    "failed to canonicalize lld driver {}: {e}",
                                    lld_cfg.driver_bin.display()
                                ),
                                missing_native_libs: Vec::new(),
                            };
                        }
                    };
                    SysrootLldEnv {
                        driver_arg: format!("{CANONICAL_PREFIX}/bin/shardc-lld-driver"),
                        lld_bin: lld_cfg.lld_bin.clone(),
                        env_sysroot_dir: format!("{CANONICAL_PREFIX}/sysroot"),
                        rustc_sysroot: rustc_sysroot.to_path_buf(),
                        env_fallback_file: format!("{CANONICAL_PREFIX}/ctl/lld_fallback.txt"),
                        host_driver_exe: Some(canon_driver),
                        dsymutil_bin: lld_cfg.dsymutil_bin.clone(),
                        flavor,
                    }
                } else {
                    SysrootLldEnv {
                        driver_arg: lld_cfg.driver_bin.to_string_lossy().into_owned(),
                        lld_bin: lld_cfg.lld_bin.clone(),
                        env_sysroot_dir: sysroot_dir.to_string_lossy().into_owned(),
                        rustc_sysroot: rustc_sysroot.to_path_buf(),
                        env_fallback_file: ctx
                            .sandbox
                            .ctl_dir
                            .join("lld_fallback.txt")
                            .to_string_lossy()
                            .into_owned(),
                        host_driver_exe: None,
                        dsymutil_bin: lld_cfg.dsymutil_bin.clone(),
                        flavor,
                    }
                };
                (Some(env_cfg), sysroot_client_glibc, true)
            } else {
                (None, None, false)
            };

        let expanded_args: Vec<String> = if is_linux_ns {
            ctx.normalized_args.clone()
        } else {
            ctx.normalized_args
                .iter()
                .map(|arg| arg.replace(CANONICAL_PREFIX, sandbox_root_str))
                .collect()
        };
        let (expanded_args, original_requested_llvm_bc) = match bc_cfg_opt.as_ref() {
            Some(bc_cfg) => {
                rewrite_args_for_bitcode_shard0(&expanded_args, bc_cfg.explicit_codegen_units)
            }
            None => (expanded_args, false),
        };

        let bc_obj_dir_opt = if is_bitcode_shard {
            let dir = ctx.sandbox.job_dir.join("bc_objs");
            if let Err(e) = std::fs::create_dir_all(&dir) {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed creating bitcode obj dir {}: {e}",
                    dir.display()
                ));
            }
            Some(dir)
        } else {
            None
        };

        let (bc_lld_sock_path, bc_lld_err_path, _bc_lld_sock_guard, mut bc_lld_listener) =
            if is_bitcode_shard && ctx.link_mode == LinkMode::ClientVirtualSysroot {
                let sock_dir = match tempfile::Builder::new().prefix("mr-bc-").tempdir() {
                    Ok(d) => d,
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed creating bitcode lld IPC socket dir: {e}"
                        ));
                    }
                };
                let sock_path = sock_dir.path().join("s");
                let listener = match tokio::net::UnixListener::bind(&sock_path) {
                    Ok(l) => l,
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed binding bitcode lld IPC socket {}: {e}",
                            sock_path.display()
                        ));
                    }
                };
                #[cfg(unix)]
                if let Err(e) =
                    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed setting permissions on bitcode lld IPC socket {}: {e}",
                        sock_path.display()
                    ));
                }
                let err_path = ctx.sandbox.ctl_dir.join("bc_lld_err.txt");
                (
                    Some(sock_path),
                    Some(err_path),
                    Some(sock_dir),
                    Some(listener),
                )
            } else {
                (None, None, None, None)
            };

        let (lld_boost_sock_path, _lld_boost_sock_guard, mut lld_boost_listener) =
            if is_linux_ns
                && ctx.link_mode == LinkMode::ClientVirtualSysroot
                && ctx.slot_control_tx.is_some()
            {
                let sock_dir = match tempfile::Builder::new().prefix("mr-lb-").tempdir() {
                    Ok(d) => d,
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed creating lld boost IPC socket dir: {e}"
                        ));
                    }
                };
                let sock_path = sock_dir.path().join("s");
                let listener = match tokio::net::UnixListener::bind(&sock_path) {
                    Ok(l) => l,
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed binding lld boost IPC socket {}: {e}",
                            sock_path.display()
                        ));
                    }
                };
                #[cfg(unix)]
                if let Err(e) =
                    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed setting permissions on lld boost IPC socket {}: {e}",
                        sock_path.display()
                    ));
                }
                (Some(sock_path), Some(sock_dir), Some(listener))
            } else {
                (None, None, None)
            };

        let mut dtlto_cfg_armed = if is_linux_ns
            && ctx.link_mode == LinkMode::ClientVirtualSysroot
            && sysroot_lld_env.is_some()
            && ((!is_transparent_dtlto_req
                && crate::action_key::args_have_linker_plugin_lto(&ctx.normalized_args))
                || (is_transparent_dtlto_req
                    && crate::action_key::args_have_effective_thin_lto_only(&ctx.normalized_args))
                || is_scoped_rlib_dtlto_req)
        {
            ctx.dtlto_config.as_ref()
        } else {
            None
        };
        let mut dtlto_fallback = is_transparent_dtlto_req && dtlto_cfg_armed.is_none();
        let (
            mut dtlto_dir_opt,
            mut dtlto_sock_path,
            _dtlto_sock_guard,
            mut dtlto_listener,
            tracked_emit_intermediates,
            dtlto_abort_state,
        ) = if dtlto_cfg_armed.is_some() {
            let dtlto_dir = ctx.sandbox.job_dir.join("dtlto");
            if let Err(e) = std::fs::create_dir_all(&dtlto_dir) {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed creating DTLTO stage dir {}: {e}",
                    dtlto_dir.display()
                ));
            }
            #[cfg(unix)]
            if let Err(e) =
                std::fs::set_permissions(&dtlto_dir, std::fs::Permissions::from_mode(0o700))
            {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed setting permissions on DTLTO stage dir {}: {e}",
                    dtlto_dir.display()
                ));
            }
            let sock_dir = match tempfile::Builder::new().prefix("mr-dt-").tempdir() {
                Ok(d) => d,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed creating DTLTO IPC socket dir: {e}"
                    ));
                }
            };
            let sock_path = sock_dir.path().join("s");
            let listener = match tokio::net::UnixListener::bind(&sock_path) {
                Ok(l) => l,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed binding DTLTO IPC socket {}: {e}",
                        sock_path.display()
                    ));
                }
            };
            #[cfg(unix)]
            if let Err(e) =
                std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed setting permissions on DTLTO IPC socket {}: {e}",
                    sock_path.display()
                ));
            }
            (
                Some(dtlto_dir),
                Some(sock_path),
                Some(sock_dir),
                Some(listener),
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::new(DtltoAbortState::default()),
            )
        } else {
            (
                None,
                None,
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::new(DtltoAbortState::default()),
            )
        };

        let real_manifest_dir_mount =
            crate::action_key::requested_manifest_dir_mount_from_env(&ctx.normalized_env);
        let real_out_dir_mount =
            crate::action_key::requested_out_dir_mount_from_env(&ctx.normalized_env);
        let canonical_ws_rel_dir =
            crate::action_key::canonical_ws_rel_dir_from_env(&ctx.normalized_env);
        let real_ws_manifest_root = ctx
            .real_ws_manifest_root
            .as_deref()
            .filter(|s| !s.is_empty());
        if real_manifest_dir_mount.is_some() && canonical_ws_rel_dir.is_some() {
            return ExecutionOutcome::ExecutionError(
                "real manifest dir mount and canonical workspace layout cannot both be set"
                    .to_string(),
            );
        }
        if real_ws_manifest_root.is_some()
            && (canonical_ws_rel_dir.is_some() || real_manifest_dir_mount.is_none())
        {
            return ExecutionOutcome::ExecutionError(
                "real_ws_manifest_root requires real_manifest_dir_mount and cannot be combined with canonical workspace layout"
                    .to_string(),
            );
        }
        let mut non_ns_ws_manifest_staged = false;
        let non_ns_child_cwd = if !is_linux_ns {
            if real_ws_manifest_root.is_some() {
                return ExecutionOutcome::ExecutionError(
                    "real ws manifest root requires linux-ns sandbox mode".to_string(),
                );
            }
            if real_manifest_dir_mount.is_some() {
                return ExecutionOutcome::ExecutionError(
                    "real manifest dir mount requires linux-ns sandbox mode".to_string(),
                );
            }
            if real_out_dir_mount.is_some() {
                return ExecutionOutcome::ExecutionError(
                    "real out dir mount requires linux-ns sandbox mode".to_string(),
                );
            }
            if let Some(ws_rel) = canonical_ws_rel_dir {
                match setup_non_ns_workspace_layout(&ctx.sandbox.job_dir, ws_rel) {
                    Ok(ws_dir) => {
                        if crate::action_key::can_stage_ws_manifest_for_rel(ws_rel)
                            && ws_dir.join("Cargo.toml").is_file()
                        {
                            non_ns_ws_manifest_staged = true;
                        }
                        Some(ws_dir)
                    }
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed setting up non-ns workspace layout: {e:#}"
                        ));
                    }
                }
            } else {
                if std::fs::symlink_metadata(ctx.sandbox.job_dir.join("ws_extra")).is_ok() {
                    return ExecutionOutcome::ExecutionError(
                        "ws_extra requires non-empty canonical_ws_rel_dir".to_string(),
                    );
                }
                Some(ctx.sandbox.src_dir.clone())
            }
        } else {
            None
        };
        let capture_dir = ctx.sandbox.job_dir.join("capture");
        let effective_cpu_slots = ctx.cpu_slots.max(1);
        let sleep = tokio::time::sleep(ctx.timeout);
        tokio::pin!(sleep);
        let cancel_fut = recv_cancel(cancel);
        tokio::pin!(cancel_fut);

        let mut current_held_slots: u32 = effective_cpu_slots;
        let mut lld_boost_handled = false;
        let mut lld_boost_accepts: usize = 0;
        let mut lld_swap_handled = false;
        let mut dtlto_accepts: usize = 0;
        let mut dtlto_stage_handled = false;
        let mut dtlto_distribute_handled = false;
        let mut dtlto_rlib_pins: Vec<crate::worker::rlib_unpack::RlibUnpackPinGuard> = Vec::new();
        let mut dtlto_wall_ms: u64 = 0;
        let mut dtlto_local_fallback_jobs: u64 = 0;
        let mut dtlto_fallback_reason: Option<String> = None;
        let mut dtlto_thin_link_ms: u64 = 0;
        let mut dtlto_final_link_ms: u64 = 0;
        let mut attempt = 0u8;

        let (stdout, stderr, mut bc_driver, pipelined_uploaded_digests) = 'attempt_loop: loop {
            if ctx.rustdoc_test.is_some() {
                if let Ok(meta) = std::fs::symlink_metadata(&capture_dir) {
                    let rm_res = if meta.file_type().is_symlink() || !meta.is_dir() {
                        std::fs::remove_file(&capture_dir)
                    } else {
                        std::fs::remove_dir_all(&capture_dir)
                    };
                    if let Err(e) = rm_res {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed wiping doctest capture dir {}: {e}",
                            capture_dir.display()
                        ));
                    }
                }
                if let Err(e) = std::fs::create_dir_all(&capture_dir) {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed creating doctest capture dir {}: {e}",
                        capture_dir.display()
                    ));
                }
                #[cfg(unix)]
                if let Err(e) =
                    std::fs::set_permissions(&capture_dir, std::fs::Permissions::from_mode(0o700))
                {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed setting permissions on doctest capture dir {}: {e}",
                        capture_dir.display()
                    ));
                }
                let lld_fallback_path = ctx.sandbox.ctl_dir.join("lld_fallback.txt");
                if let Err(e) = std::fs::remove_file(&lld_fallback_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed clearing {}: {e}",
                        lld_fallback_path.display()
                    ));
                }
            }

            let override_args = ctx
                .shard_execution
                .as_ref()
                .map_or(0, |s| s.remap_overrides.len() * 2);
            let parallel_frontend_args =
                usize::from(ctx.parallel_frontend_threads >= 2 && ctx.shard_execution.is_none())
                    * 2;
            let mut final_args = Vec::with_capacity(
                expanded_args.len() + 12 + override_args + parallel_frontend_args,
            );
            if !is_linux_ns && ctx.rustdoc_test.is_none() {
                final_args.push("--remap-path-prefix".to_string());
                final_args.push(format!("{sandbox_root_str}={CANONICAL_PREFIX}"));
            }
            if let Some(ref shard_cfg) = ctx.shard_execution {
                for (from_canonical, to) in &shard_cfg.remap_overrides {
                    let expanded_from = from_canonical.replace(CANONICAL_PREFIX, sandbox_root_str);
                    final_args.push("--remap-path-prefix".to_string());
                    final_args.push(format!("{expanded_from}={to}"));
                }
                final_args.push("-Z".to_string());
                final_args.push(format!("codegen-backend={}", shard_cfg.plugin_path.display()));
                if shard_cfg.inject_lto_off {
                    final_args.push("-C".to_string());
                    final_args.push("lto=off".to_string());
                }
            }
            if ctx.parallel_frontend_threads >= 2
                && ctx.shard_execution.is_none()
                && ctx.rustdoc_test.is_none()
            {
                final_args.push("-Z".to_string());
                final_args.push(format!("threads={}", ctx.parallel_frontend_threads));
            }
            if dtlto_cfg_armed
                .as_ref()
                .is_some_and(|c| c.transparent_dtlto)
            {
                final_args.extend(rewrite_args_for_transparent_dtlto(&expanded_args));
            } else if dtlto_cfg_armed.as_ref().is_some_and(|c| {
                c.scoped_rlib_dtlto
                    && crate::action_key::args_have_effective_thin_lto_only(&expanded_args)
            }) {
                final_args.extend(rewrite_args_for_scoped_rlib_dtlto(&expanded_args));
            } else {
                final_args.extend(expanded_args.iter().cloned());
            }
            if let Some(ref lld_env) = sysroot_lld_env {
                let pos = final_args
                    .iter()
                    .position(|a| a == "--")
                    .unwrap_or(final_args.len());
                final_args.splice(
                    pos..pos,
                    [
                        "-C".to_string(),
                        format!("linker={}", lld_env.driver_arg),
                    ],
                );
            }
            let inject_force_merged = if let Some(ref rustdoc_cfg) = ctx.rustdoc_test {
                let capture_bin_arg = if is_linux_ns {
                    format!(
                        "{CANONICAL_PREFIX}/bin/{}",
                        crate::doctest::DOCTEST_CAPTURE_BIN_NAME
                    )
                } else {
                    rustdoc_cfg.capture_bin.to_string_lossy().into_owned()
                };
                let mut extra_rustdoc_args =
                    vec!["--test-runtool".to_string(), capture_bin_arg];
                let force_merged = attempt == 0
                    && rustdoc_cfg.merge_mode
                        == crate::proto::RustdocMergeMode::RustdocMergeForceMerged;
                if force_merged {
                    extra_rustdoc_args.push("-Z".to_string());
                    extra_rustdoc_args.push("unstable-options".to_string());
                    extra_rustdoc_args.push("--merge-doctests=yes".to_string());
                }
                let pos = final_args
                    .iter()
                    .position(|a| a == "--")
                    .unwrap_or(final_args.len());
                final_args.splice(pos..pos, extra_rustdoc_args);
                force_merged
            } else {
                false
            };

            let total_arg_bytes: usize = final_args.iter().map(String::len).sum();
            let spawn_args = if total_arg_bytes > RSP_ARG_THRESHOLD_BYTES
                && final_args
                    .iter()
                    .all(|arg| !arg.contains('\n') && !arg.contains('\r'))
            {
                let rsp_path = ctx.sandbox.ctl_dir.join("args.rsp");
                let rsp_body = final_args.join("\n");
                if let Err(e) = tokio::fs::write(&rsp_path, rsp_body).await {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed to write args.rsp {}: {e}",
                        rsp_path.display()
                    ));
                }
                if is_linux_ns {
                    vec![format!("@{CANONICAL_PREFIX}/ctl/args.rsp")]
                } else {
                    vec![format!("@{}", rsp_path.display())]
                }
            } else {
                final_args
            };

            let (mut cmd, private_fifo, cgroup_guard, seccomp_guard, dtlto_host_stage_ctx) =
                if let Some((
                bwrap_bin,
                max_job_fsize_bytes,
                helper_exe,
                cgroup_cpu,
                seccomp_mode,
            )) = bwrap_cfg
            {
                let private_fifo = match crate::jobserver::PrivateJobserverFifo::create(
                    ctx.sandbox.ctl_dir.join("jobserver.fifo"),
                    current_held_slots,
                ) {
                    Ok(f) => f,
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed creating private jobserver FIFO: {e:#}"
                        ));
                    }
                };
                let in_sandbox_fifo = format!("{CANONICAL_PREFIX}/ctl/jobserver.fifo");
                let derived_sysroot = sysroot_lld_env
                    .as_ref()
                    .map(|e| e.rustc_sysroot.clone())
                    .or_else(|| {
                        let bin_dir = ctx.rustc_bin.parent()?;
                        if bin_dir.file_name() == Some(std::ffi::OsStr::new("bin")) {
                            bin_dir
                                .parent()
                                .filter(|p| *p != Path::new("/"))
                                .map(Path::to_path_buf)
                        } else {
                            Some(bin_dir.to_path_buf())
                        }
                    })
                    .unwrap_or_else(|| {
                        ctx.rustc_bin
                            .parent()
                            .unwrap_or(Path::new("/usr"))
                            .to_path_buf()
                    });
                let is_darwin_sysroot = sysroot_lld_env
                    .as_ref()
                    .is_some_and(|e| e.flavor == crate::client::sysroot::SysrootFlavor::Darwin);
                let is_rustdoc_test = ctx.rustdoc_test.is_some();
                let mut env_vars: Vec<(String, String)> = ctx
                    .normalized_env
                    .iter()
                    .filter(|e| {
                        e.key != crate::worker::lld_driver::ENV_LLD_THREADS
                            && e.key != crate::worker::lld_driver::ENV_LLD_BOOST_IPC_SOCKET
                            && !should_strip_dtlto_env_key(&e.key)
                            && (!is_darwin_sysroot || e.key != "SDKROOT")
                            && !should_filter_worker_env_key(&e.key, is_rustdoc_test)
                    })
                    .map(|e| (e.key.clone(), e.value.clone()))
                    .collect();
                if let Some(ref rustdoc_cfg) = ctx.rustdoc_test {
                    env_vars.push((
                        crate::doctest::ENV_DOCTEST_CAPTURE_DIR.to_string(),
                        format!("{CANONICAL_PREFIX}/capture"),
                    ));
                    if inject_force_merged && !rustdoc_cfg.rustc_release.contains("-nightly") {
                        env_vars.push(("RUSTC_BOOTSTRAP".to_string(), "1".to_string()));
                    }
                }
                if let Some(ref lld_env) = sysroot_lld_env {
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_BIN.to_string(),
                        lld_env.lld_bin.to_string_lossy().into_owned(),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_SYSROOT_DIR.to_string(),
                        lld_env.env_sysroot_dir.clone(),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_RUSTC_SYSROOT.to_string(),
                        lld_env.rustc_sysroot.to_string_lossy().into_owned(),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_FALLBACK_FILE.to_string(),
                        lld_env.env_fallback_file.clone(),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_THREADS.to_string(),
                        current_held_slots.to_string(),
                    ));
                    if lld_env.flavor == crate::client::sysroot::SysrootFlavor::Darwin {
                        env_vars.push((
                            "SDKROOT".to_string(),
                            format!("{}/sdk", lld_env.env_sysroot_dir),
                        ));
                    }
                }
                if bc_lld_sock_path.is_some() && bc_lld_err_path.is_some() {
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_BITCODE_IPC_SOCKET.to_string(),
                        format!("{CANONICAL_PREFIX}/bc_lld.sock"),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_BITCODE_ERROR_FILE.to_string(),
                        format!("{CANONICAL_PREFIX}/ctl/bc_lld_err.txt"),
                    ));
                }
                if lld_boost_sock_path.is_some() && lld_boost_listener.is_some() {
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_BOOST_IPC_SOCKET.to_string(),
                        format!("{CANONICAL_PREFIX}/lld_boost.sock"),
                    ));
                }
                let mut dtlto_host_stage_ctx: Option<DtltoHostStageContext> = None;
                if let Some(dtlto_cfg) = dtlto_cfg_armed
                    && dtlto_dir_opt.is_some()
                    && dtlto_sock_path.is_some()
                {
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_DTLTO_IPC_SOCKET.to_string(),
                        format!("{CANONICAL_PREFIX}/dtlto.sock"),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_DTLTO_DIR.to_string(),
                        crate::dtlto_validate::DTLTO_CANONICAL_DIR.to_string(),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_DTLTO_HELPER.to_string(),
                        format!("{CANONICAL_PREFIX}/bin/shardc"),
                    ));
                    env_vars.push((
                        crate::worker::lld_driver::ENV_LLD_DTLTO_FALLBACK_SENTINEL.to_string(),
                        format!("{CANONICAL_PREFIX}/ctl/dtlto_fallback"),
                    ));
                    let extract_embedded_llvmbc = dtlto_cfg.transparent_dtlto
                        || (dtlto_cfg.scoped_rlib_dtlto
                            && crate::action_key::args_have_effective_thin_lto_only(
                                &expanded_args,
                            ));
                    if dtlto_cfg.transparent_dtlto {
                        env_vars.push((
                            crate::worker::lld_driver::ENV_LLD_DTLTO_TRANSPARENT.to_string(),
                            "1".to_string(),
                        ));
                    }
                    if extract_embedded_llvmbc && !dtlto_cfg.transparent_dtlto {
                        env_vars.push((
                            crate::worker::lld_driver::ENV_LLD_DTLTO_EXTRACT_EMBEDDED.to_string(),
                            "1".to_string(),
                        ));
                    }
                    if let Some(ref mold_bin) = dtlto_cfg.mold_bin {
                        env_vars.push((
                            crate::worker::lld_driver::ENV_LLD_MOLD_BIN.to_string(),
                            mold_bin.to_string_lossy().into_owned(),
                        ));
                    }
                    if let Some(ref cache) = dtlto_cfg.rlib_unpack_cache {
                        env_vars.push((
                            crate::worker::lld_driver::ENV_LLD_DTLTO_HOST_STAGE.to_string(),
                            "1".to_string(),
                        ));
                        dtlto_host_stage_ctx = Some(DtltoHostStageContext {
                            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                                job_dir: ctx.sandbox.job_dir.clone(),
                                rustc_sysroot: derived_sysroot.clone(),
                                canonical_ws_rel_dir: canonical_ws_rel_dir.map(str::to_string),
                                real_manifest_dir_mount: real_manifest_dir_mount
                                    .map(str::to_string),
                                real_out_dir_mount: real_out_dir_mount.map(str::to_string),
                            },
                            tenant_id: dtlto_cfg.tenant_id.clone(),
                            input_rlib_digests: Arc::clone(&dtlto_cfg.input_rlib_digests),
                            cache: Arc::clone(cache),
                            split_tools: crate::worker::clang::discover_llvm_split_tools(
                                dtlto_cfg.llvm_major,
                                dtlto_cfg.local_clang_bin.as_deref(),
                            ),
                            lld_bin: sysroot_lld_env
                                .as_ref()
                                .map(|e| e.lld_bin.clone())
                                .unwrap_or_default(),
                            prelink_cache: dtlto_cfg.prelink_cache.clone(),
                            cas: dtlto_cfg.cas.clone(),
                            rlib_split_fetcher: dtlto_cfg.rlib_split_fetcher.clone(),
                            rlib_split_publisher: dtlto_cfg.rlib_split_publisher.clone(),
                            force_extract_embedded_llvmbc: extract_embedded_llvmbc,
                        });
                    }
                }
                let in_sandbox_cwd = if canonical_ws_rel_dir.is_some() {
                    format!("{CANONICAL_PREFIX}/ws")
                } else {
                    format!("{CANONICAL_PREFIX}/src")
                };
                let spec = BwrapMountSpec {
                    bwrap_bin,
                    job_dir: &ctx.sandbox.job_dir,
                    ctl_dir: &ctx.sandbox.ctl_dir,
                    rustc_bin: &ctx.rustc_bin,
                    rustc_sysroot: &derived_sysroot,
                    lld_driver_host_exe: sysroot_lld_env
                        .as_ref()
                        .and_then(|e| e.host_driver_exe.as_deref()),
                    lld_bin_host: sysroot_lld_env.as_ref().map(|e| e.lld_bin.as_path()),
                    dsymutil_bin_host: sysroot_lld_env
                        .as_ref()
                        .and_then(|e| e.dsymutil_bin.as_deref()),
                    bc_objs_host_dir: bc_obj_dir_opt.as_deref(),
                    bc_lld_sock_host_path: bc_lld_sock_path.as_deref(),
                    lld_boost_sock_host_path: lld_boost_sock_path
                        .as_deref()
                        .filter(|_| lld_boost_listener.is_some()),
                    dtlto_host_dir: dtlto_dir_opt.as_deref(),
                    dtlto_read_only: dtlto_host_stage_ctx.is_some(),
                    dtlto_sock_host_path: dtlto_sock_path.as_deref(),
                    mount_emit_dir: ctx.rustdoc_test.is_none(),
                    doctest_capture_host_exe: ctx
                        .rustdoc_test
                        .as_ref()
                        .map(|c| c.capture_bin.as_path()),
                    doctest_capture_host_dir: ctx
                        .rustdoc_test
                        .as_ref()
                        .map(|_| capture_dir.as_path()),
                    cargo_locate_host_exe: helper_exe.or(self.helper_exe.as_deref()),
                    env_vars: &env_vars,
                    jobserver_fifo_in_sandbox: Some(&in_sandbox_fifo),
                    in_sandbox_cwd: &in_sandbox_cwd,
                    in_sandbox_args: &spawn_args,
                    max_job_fsize_bytes,
                    real_manifest_dir_mount,
                    real_out_dir_mount,
                    real_ws_manifest_root,
                    canonical_ws_rel_dir,
                    cpu_slots: current_held_slots,
                    min_memory_bytes: ctx.min_memory_bytes,
                    cgroup_cpu,
                    seccomp_mode,
                };
                match build_bwrap_rustc_command(&spec) {
                    Ok((c, cg_guard, seccomp_guard)) => (
                        c,
                        Some(private_fifo),
                        cg_guard,
                        seccomp_guard,
                        dtlto_host_stage_ctx,
                    ),
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed constructing bwrap command: {e}"
                        ));
                    }
                }
            } else {
                let child_cwd = non_ns_child_cwd
                    .as_deref()
                    .expect("non_ns_child_cwd initialized when !is_linux_ns");
                let mut cmd = tokio::process::Command::new(&ctx.rustc_bin);
                cmd.args(&spawn_args).env_clear().current_dir(child_cwd);
                let is_darwin_sysroot = sysroot_lld_env
                    .as_ref()
                    .is_some_and(|e| e.flavor == crate::client::sysroot::SysrootFlavor::Darwin);
                let is_rustdoc_test = ctx.rustdoc_test.is_some();
                for env in &ctx.normalized_env {
                    if (is_darwin_sysroot && env.key == "SDKROOT")
                        || should_filter_worker_env_key(&env.key, is_rustdoc_test)
                        || should_strip_dtlto_env_key(&env.key)
                    {
                        continue;
                    }
                    cmd.env(&env.key, env.value.replace(CANONICAL_PREFIX, sandbox_root_str));
                }
                let non_ns_path = if let Some(dsym_bin) = sysroot_lld_env
                    .as_ref()
                    .and_then(|e| e.dsymutil_bin.as_deref())
                {
                    let bin_dir = ctx.sandbox.tmp_dir.join("bin");
                    if let Err(e) = std::fs::create_dir_all(&bin_dir) {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed creating non-ns dsymutil bin dir {}: {e}",
                            bin_dir.display()
                        ));
                    }
                    let link_path = bin_dir.join("dsymutil");
                    let _ = std::fs::remove_file(&link_path);
                    #[cfg(unix)]
                    if let Err(e) = std::os::unix::fs::symlink(dsym_bin, &link_path) {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed symlinking non-ns dsymutil {} -> {}: {e}",
                            link_path.display(),
                            dsym_bin.display()
                        ));
                    }
                    format!("{}:/usr/bin:/bin", bin_dir.display())
                } else {
                    "/usr/bin:/bin".to_string()
                };
                cmd.env("TMPDIR", &ctx.sandbox.tmp_dir)
                    .env("PATH", non_ns_path)
                    .env_remove("LD_LIBRARY_PATH")
                    .env_remove("MAKEFLAGS")
                    .env_remove("MFLAGS")
                    .env_remove("CARGO_MAKEFLAGS")
                    .env_remove("CARGO")
                    .env_remove(crate::worker::lld_driver::ENV_LLD_THREADS)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_BOOST_IPC_SOCKET)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_IPC_SOCKET)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_DIR)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_HELPER)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_FALLBACK_SENTINEL)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_TRANSPARENT)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_EXTRACT_EMBEDDED)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_DTLTO_HOST_STAGE)
                    .env_remove(crate::worker::lld_driver::ENV_LLD_MOLD_BIN);
                if non_ns_ws_manifest_staged
                    && let Some(exe) = self.helper_exe.as_deref()
                {
                    let shim_path = match crate::worker::cargo_locate::ensure_cargo_locate_symlink(
                        &ctx.sandbox.job_dir.join("bin"),
                        exe,
                    ) {
                        Ok(path) => path,
                        Err(e) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "failed creating shardc-cargo-locate symlink: {e:#}"
                            ));
                        }
                    };
                    cmd.env("CARGO", &shim_path);
                }
                if let Some(ref rustdoc_cfg) = ctx.rustdoc_test {
                    cmd.env(crate::doctest::ENV_DOCTEST_CAPTURE_DIR, &capture_dir);
                    if inject_force_merged && !rustdoc_cfg.rustc_release.contains("-nightly") {
                        cmd.env("RUSTC_BOOTSTRAP", "1");
                    }
                }
                if let Some(sysroot_lib) = sysroot_lld_env
                    .as_ref()
                    .map(|e| e.rustc_sysroot.join("lib"))
                    .or_else(|| {
                        let bin_dir = ctx.rustc_bin.parent()?;
                        if bin_dir.file_name() == Some(std::ffi::OsStr::new("bin")) {
                            bin_dir
                                .parent()
                                .filter(|p| *p != Path::new("/"))
                                .map(|p| p.join("lib"))
                        } else {
                            None
                        }
                    })
                    .filter(|p| p.is_dir())
                {
                    cmd.env("LD_LIBRARY_PATH", sysroot_lib);
                }
                if let Some(fifo) = &ctx.jobserver_fifo {
                    let mut makeflags = std::ffi::OsString::from("--jobserver-auth=fifo:");
                    makeflags.push(fifo);
                    cmd.env("CARGO_MAKEFLAGS", makeflags);
                }
                if let Some(ref shard_cfg) = ctx.shard_execution {
                    let (mode, shard_dir, ipc_socket_path) = match &shard_cfg.role {
                        ShardExecutionRole::Shard { shard_dir } => ("shard", shard_dir.as_path(), None),
                        ShardExecutionRole::Assemble {
                            shard_dir,
                            ipc_socket_path,
                        } => ("assemble", shard_dir.as_path(), Some(ipc_socket_path.as_path())),
                    };
                    cmd.env(ENV_CGU_MODE, mode)
                        .env(
                            ENV_CGU_SHARD,
                            format!("{}/{}", shard_cfg.shard_index, shard_cfg.shard_total),
                        )
                        .env(ENV_CGU_SHARD_DIR, shard_dir)
                        .env(ENV_CGU_SENTINEL, &shard_cfg.sentinel_path);
                    if let Some(socket_path) = ipc_socket_path {
                        cmd.env(ENV_CGU_IPC_SOCKET, socket_path);
                    }
                }
                if let Some(ref lld_env) = sysroot_lld_env {
                    cmd.env(crate::worker::lld_driver::ENV_LLD_BIN, &lld_env.lld_bin)
                        .env(
                            crate::worker::lld_driver::ENV_SYSROOT_DIR,
                            &lld_env.env_sysroot_dir,
                        )
                        .env(
                            crate::worker::lld_driver::ENV_RUSTC_SYSROOT,
                            &lld_env.rustc_sysroot,
                        )
                        .env(
                            crate::worker::lld_driver::ENV_LLD_FALLBACK_FILE,
                            &lld_env.env_fallback_file,
                        )
                        .env(
                            crate::worker::lld_driver::ENV_LLD_THREADS,
                            current_held_slots.to_string(),
                        );
                    if lld_env.flavor == crate::client::sysroot::SysrootFlavor::Darwin {
                        cmd.env("SDKROOT", format!("{}/sdk", lld_env.env_sysroot_dir));
                    }
                }
                if let (Some(sock_path), Some(err_path)) = (&bc_lld_sock_path, &bc_lld_err_path) {
                    cmd.env(
                        crate::worker::lld_driver::ENV_LLD_BITCODE_IPC_SOCKET,
                        sock_path,
                    )
                    .env(
                        crate::worker::lld_driver::ENV_LLD_BITCODE_ERROR_FILE,
                        err_path,
                    );
                }
                (cmd, None, None, None, None)
            };
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);

            let mut bc_driver = if let Some(bc_cfg) = bc_cfg_opt.take() {
            let bc_obj_dir = bc_obj_dir_opt
                .clone()
                .expect("created above when is_bitcode_shard");
            let watcher_stop = Arc::new(AtomicBool::new(false));
            let watcher_stop_guard = WatcherStopGuard(Arc::clone(&watcher_stop));
            let (bc_path_tx, bc_path_rx) = tokio::sync::mpsc::unbounded_channel();
            let watcher_handle = match crate::worker::bitcode::spawn_rcgu_bc_watcher(
                ctx.sandbox.emit_dir.clone(),
                Arc::clone(&watcher_stop),
                bc_path_tx,
            ) {
                Ok(h) => h,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed starting bitcode CGU watcher: {e:#}"
                    ));
                }
            };
            Some(BitcodeDriverState {
                bc_cfg,
                bc_obj_dir,
                emit_dir: ctx.sandbox.emit_dir.clone(),
                sandbox_mode: self.sandbox_mode.clone(),
                timeout: ctx.timeout,
                watcher_stop,
                _watcher_stop_guard: watcher_stop_guard,
                watcher_handle: Some(watcher_handle),
                bc_path_rx,
                pending_remote: HashSet::new(),
                bc_paths_by_cgu: HashMap::new(),
                compiled_objs: HashMap::new(),
                bg_tasks: tokio::task::JoinSet::new(),
                bc_rx_closed: false,
                result_rx_closed: false,
                emitted_any: Arc::new(AtomicBool::new(false)),
                cgu_read_sem: Arc::new(tokio::sync::Semaphore::new(
                    MAX_CONCURRENT_BITCODE_CGU_READS,
                )),
            })
        } else {
            None
        };

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed to spawn {}: {e}",
                    ctx.rustc_bin.display()
                ));
            }
        };
        drop(seccomp_guard);

        let pid = child.id();
        let stdout_pipe = child.stdout.take().expect("stdout piped");
        let stderr_pipe = child.stderr.take().expect("stderr piped");

        let stdout_task =
            tokio::spawn(async move { read_pipe_bounded(stdout_pipe, MAX_RUSTC_STDIO_BYTES).await });
        let pipelined_tx = if ctx.link_mode == LinkMode::None
            && ctx.shard_execution.is_none()
            && !is_bitcode_shard
            && ctx.rustdoc_test.is_none()
            && should_pipeline_rmeta(&ctx.normalized_args)
        {
            pipelined_tx_opt.take()
        } else {
            drop(pipelined_tx_opt.take());
            None
        };
        let pipelined_uploaded_digests: Arc<std::sync::Mutex<HashSet<String>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
        let stderr_task = if let Some(pipelined_tx) = pipelined_tx {
            let emit_dir = ctx.sandbox.emit_dir.clone();
            let job_dir = ctx.sandbox.job_dir.clone();
            let sandbox_root = sandbox_root_str.to_string();
            let uploader_c = Arc::clone(&cas_uploader);
            let uploaded_digests_c = Arc::clone(&pipelined_uploaded_digests);
            tokio::spawn(async move {
                enum PipelinedReadResult {
                    Inline {
                        digest: String,
                        data: Vec<u8>,
                    },
                    File {
                        digest: String,
                        size_bytes: u64,
                        temp_path: tempfile::TempPath,
                    },
                }

                let mut reader = BoundedStderrLineReader::new(
                    stderr_pipe,
                    MAX_RUSTC_STDIO_BYTES,
                    MAX_STDERR_LINE_BYTES,
                );
                let mut seen_rel_paths: HashSet<PathBuf> = HashSet::new();
                let mut pipelined_events: usize = 0;
                while let Some(line_buf) = reader
                    .next_line(pipelined_events < MAX_PIPELINED_METADATA_EVENTS)
                    .await?
                {
                    let trimmed = line_buf.trim_ascii();
                    if !trimmed.starts_with(b"{") {
                        continue;
                    }
                    let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
                        continue;
                    };
                    if val.get("$message_type").and_then(|v| v.as_str()) != Some("artifact")
                        || val.get("emit").and_then(|v| v.as_str()) != Some("metadata")
                    {
                        continue;
                    }
                    let Some(artifact_str) = val.get("artifact").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if !artifact_str.ends_with(".rmeta") {
                        continue;
                    }
                    let Some(rel_buf) = safe_fs::resolve_rel_under_root(
                        &emit_dir,
                        "/__shardc__/emit",
                        Path::new(artifact_str),
                    ) else {
                        continue;
                    };
                    let Some(rel_path) = rel_buf.to_str().map(str::to_string) else {
                        continue;
                    };
                    if !seen_rel_paths.insert(rel_buf.clone()) {
                        continue;
                    }
                    pipelined_events += 1;
                    let emit_dir_c = emit_dir.clone();
                    let rel_buf_c = rel_buf.clone();
                    let job_dir_c = job_dir.clone();
                    let read_res = tokio::task::spawn_blocking(
                        move || -> anyhow::Result<PipelinedReadResult> {
                            use std::io::Read as _;
                            let mut file =
                                safe_fs::open_confined_regular_file(&emit_dir_c, &rel_buf_c)?;
                            let size_bytes = file.metadata()?.len();
                            if size_bytes > MAX_PIPELINED_RMETA_BYTES as u64 {
                                anyhow::bail!(
                                    "pipelined .rmeta {} size {} exceeds max {} bytes",
                                    rel_buf_c.display(),
                                    size_bytes,
                                    MAX_PIPELINED_RMETA_BYTES
                                );
                            }
                            if size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
                                let data = safe_fs::read_opened_file_bounded(
                                    &mut file,
                                    MAX_INLINE_OUTPUT_FILE_BYTES,
                                )?;
                                if data.len() as u64 != size_bytes {
                                    anyhow::bail!(
                                        "pipelined .rmeta {} changed size while reading (metadata {}, read {})",
                                        rel_buf_c.display(),
                                        size_bytes,
                                        data.len()
                                    );
                                }
                                let digest = blake3::hash(&data).to_hex().to_string();
                                Ok(PipelinedReadResult::Inline { digest, data })
                            } else {
                                let mut tmp = tempfile::NamedTempFile::new_in(&job_dir_c)?;
                                let mut hasher = blake3::Hasher::new();
                                let mut total_read: u64 = 0;
                                let mut buf = vec![0u8; 64 * 1024];
                                loop {
                                    let n = match file.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => n,
                                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                                            continue;
                                        }
                                        Err(e) => return Err(e.into()),
                                    };
                                    total_read = total_read
                                        .checked_add(n as u64)
                                        .ok_or_else(|| {
                                            anyhow::anyhow!("pipelined .rmeta size overflow")
                                        })?;
                                    if total_read > MAX_PIPELINED_RMETA_BYTES as u64 {
                                        anyhow::bail!(
                                            "pipelined .rmeta {} exceeded max {} bytes while streaming",
                                            rel_buf_c.display(),
                                            MAX_PIPELINED_RMETA_BYTES
                                        );
                                    }
                                    hasher.update(&buf[..n]);
                                    tmp.write_all(&buf[..n])?;
                                }
                                tmp.flush()?;
                                let digest = hasher.finalize().to_hex().to_string();
                                let temp_path = tmp.into_temp_path();
                                Ok(PipelinedReadResult::File {
                                    digest,
                                    size_bytes: total_read,
                                    temp_path,
                                })
                            }
                        },
                    )
                    .await;
                    let read_item = match read_res {
                        Ok(Ok(item)) => item,
                        Ok(Err(e)) => {
                            tracing::warn!(
                                rel_path = %rel_path,
                                max_bytes = MAX_PIPELINED_RMETA_BYTES,
                                error = %e,
                                "skipping pipelined .rmeta artifact"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::debug!(
                                rel_path = %rel_path,
                                error = %e,
                                "pipelined .rmeta read task failed"
                            );
                            continue;
                        }
                    };
                    let (digest, size_bytes, inline_blob) = match read_item {
                        PipelinedReadResult::Inline { digest, data } => {
                            let size_bytes = data.len() as u64;
                            (digest.clone(), size_bytes, Some(encode_inline_blob(digest, data)))
                        }
                        PipelinedReadResult::File {
                            digest,
                            size_bytes,
                            temp_path,
                        } => {
                            let upload_res = uploader_c
                                .upload_pipelined_file(&digest, temp_path.to_path_buf(), size_bytes)
                                .await;
                            drop(temp_path);
                            if let Err(e) = upload_res {
                                tracing::warn!(
                                    %digest,
                                    max_bytes = MAX_PIPELINED_RMETA_BYTES,
                                    error = %e,
                                    "failed uploading pipelined .rmeta artifact"
                                );
                                continue;
                            }
                            uploaded_digests_c
                                .lock()
                                .expect("pipelined_uploaded_digests mutex poisoned")
                                .insert(digest.clone());
                            (digest, size_bytes, None)
                        }
                    };
                    let json_artifact_line = normalize_worker_stderr(&line_buf, &sandbox_root);
                    if let Err(e) = pipelined_tx
                        .send(PipelinedMetadataEmit {
                            metadata: OutputFile {
                                rel_path,
                                digest,
                                size_bytes,
                                is_executable: false,
                            },
                            json_artifact_line,
                            inline_blob,
                        })
                        .await
                    {
                        tracing::debug!(error = %e, "failed sending pipelined metadata event");
                    }
                }
                Ok::<Vec<u8>, std::io::Error>(reader.into_captured())
            })
        } else {
            tokio::spawn(async move { read_pipe_bounded(stderr_pipe, MAX_RUSTC_STDIO_BYTES).await })
        };
        let mut pg_guard = ProcessGroupGuard::new(
            pid,
            stdout_task.abort_handle(),
            stderr_task.abort_handle(),
        );

        let mut bc_lld_swap_err: Option<String> = None;
        let mut last_cgroup_slots: u32 = current_held_slots;

        let (status, had_inflight_dtlto) = if let Some(ref mut drv) = bc_driver {
            'rustc_wait: loop {
                if !lld_boost_handled
                    && current_held_slots > 1
                    && drv.emitted_any.load(Ordering::Acquire)
                {
                    current_held_slots = 1;
                    if let Some(ref cg) = cgroup_guard {
                        if last_cgroup_slots != 1 {
                            let update_res = tokio::select! {
                                biased;
                                _ = &mut cancel_fut => {
                                    drv.watcher_stop.store(true, Ordering::Release);
                                    drv.bg_tasks.abort_all();
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                }
                                _ = &mut sleep => {
                                    drv.watcher_stop.store(true, Ordering::Release);
                                    drv.bg_tasks.abort_all();
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!(
                                        "job {} timed out after {:?}",
                                        ctx.job_id, ctx.timeout
                                    ));
                                }
                                res = cg.update_cpu_slots(1) => res,
                            };
                            if matches!(update_res, Ok(true)) {
                                last_cgroup_slots = 1;
                            }
                        }
                    } else {
                        last_cgroup_slots = 1;
                    }
                }
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        drv.watcher_stop.store(true, Ordering::Release);
                        drv.bg_tasks.abort_all();
                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        drv.watcher_stop.store(true, Ordering::Release);
                        drv.bg_tasks.abort_all();
                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    res = child.wait() => {
                        pg_guard.disarm_process();
                        match res {
                            Ok(status) => break (status, false),
                            Err(e) => {
                                drv.watcher_stop.store(true, Ordering::Release);
                                drv.bg_tasks.abort_all();
                                return ExecutionOutcome::ExecutionError(format!(
                                    "failed waiting on child process: {e}"
                                ));
                            }
                        }
                    }
                    maybe_path = drv.bc_path_rx.recv(), if !drv.bc_rx_closed => {
                        match maybe_path {
                            Some(bc_path) => handle_bc_path(drv, bc_path, &cas_uploader),
                            None => drv.bc_rx_closed = true,
                        }
                    }
                    maybe_res = drv.bc_cfg.result_rx.recv(), if !drv.result_rx_closed => {
                        match maybe_res {
                            Some(res) => handle_bitcode_cgu_result(drv, res, &cas_uploader),
                            None => {
                                drv.result_rx_closed = true;
                                drain_pending_remote_locally(drv);
                            }
                        }
                    }
                    Some(joined) = drv.bg_tasks.join_next(), if !drv.bg_tasks.is_empty() => {
                        match joined {
                            Ok(outcome) => {
                                if let Err(exec_err) = handle_cgu_bg_outcome(drv, outcome) {
                                    drv.watcher_stop.store(true, Ordering::Release);
                                    drv.bg_tasks.abort_all();
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return exec_err;
                                }
                            }
                            Err(join_err) => {
                                drv.watcher_stop.store(true, Ordering::Release);
                                drv.bg_tasks.abort_all();
                                kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                return ExecutionOutcome::ExecutionError(format!(
                                    "bitcode background task panicked: {join_err}"
                                ));
                            }
                        }
                    }
                    accept_res = async { bc_lld_listener.as_ref().expect("checked").accept().await }, if bc_lld_listener.is_some() && !lld_swap_handled => {
                        lld_swap_handled = true;
                        let _ = bc_lld_listener.take();
                        match accept_res {
                            Err(e) => {
                                bc_lld_swap_err = Some(format!("bitcode lld IPC accept failed: {e}"));
                            }
                            Ok((mut stream, _)) => {
                                const MAX_BITCODE_IPC_BYTES: u64 = 4 * 1024 * 1024;
                                let mut req_line = String::new();
                                let read_res = {
                                    let mut reader =
                                        BufReader::new((&mut stream).take(MAX_BITCODE_IPC_BYTES + 1));
                                    tokio::select! {
                                        biased;
                                        _ = &mut cancel_fut => {
                                            drv.watcher_stop.store(true, Ordering::Release);
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                        }
                                        _ = &mut sleep => {
                                            drv.watcher_stop.store(true, Ordering::Release);
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!(
                                                "job {} timed out after {:?}",
                                                ctx.job_id, ctx.timeout
                                            ));
                                        }
                                        res = child.wait() => {
                                            pg_guard.disarm_process();
                                            match res {
                                                Ok(status) => {
                                                    bc_lld_swap_err.get_or_insert_with(|| {
                                                        "rustc exited prematurely during bitcode lld swap".to_string()
                                                    });
                                                    break 'rustc_wait (status, false);
                                                }
                                                Err(e) => {
                                                    drv.watcher_stop.store(true, Ordering::Release);
                                                    drv.bg_tasks.abort_all();
                                                    return ExecutionOutcome::ExecutionError(format!(
                                                        "failed waiting on child process: {e}"
                                                    ));
                                                }
                                            }
                                        }
                                        res = tokio::time::timeout(
                                            BITCODE_IPC_READ_TIMEOUT,
                                            reader.read_line(&mut req_line),
                                        ) => res,
                                    }
                                };

                                let parsed_req: Result<
                                    crate::worker::lld_driver::LldBitcodeSwapRequest,
                                    String,
                                > = match read_res {
                                    Ok(Ok(0)) => Err("bitcode lld IPC stream closed before request".to_string()),
                                    Ok(Ok(_)) if req_line.len() > MAX_BITCODE_IPC_BYTES as usize => {
                                        Err("bitcode lld IPC request exceeded 4 MiB limit".to_string())
                                    }
                                    Ok(Ok(_)) => serde_json::from_str(
                                        req_line.trim_end_matches(['\r', '\n']),
                                    )
                                    .map_err(|e| format!("invalid bitcode lld IPC request JSON: {e}")),
                                    Ok(Err(e)) => Err(format!("bitcode lld IPC read failed: {e}")),
                                    Err(_elapsed) => Err(format!(
                                        "bitcode lld IPC read timed out after {BITCODE_IPC_READ_TIMEOUT:?}"
                                    )),
                                };

                                let swap_req = match parsed_req {
                                    Ok(req) => req,
                                    Err(err_msg) => {
                                        bc_lld_swap_err = Some(err_msg.clone());
                                        let resp = crate::worker::lld_driver::LldBitcodeSwapResponse {
                                            ok: false,
                                            replacements: HashMap::new(),
                                            error: Some(err_msg),
                                        };
                                        tokio::select! {
                                            biased;
                                            _ = &mut cancel_fut => {
                                                drv.watcher_stop.store(true, Ordering::Release);
                                                drv.bg_tasks.abort_all();
                                                kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                            }
                                            _ = &mut sleep => {
                                                drv.watcher_stop.store(true, Ordering::Release);
                                                drv.bg_tasks.abort_all();
                                                kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                return ExecutionOutcome::ExecutionError(format!(
                                                    "job {} timed out after {:?}",
                                                    ctx.job_id, ctx.timeout
                                                ));
                                            }
                                            res = child.wait() => {
                                                pg_guard.disarm_process();
                                                match res {
                                                    Ok(status) => {
                                                        bc_lld_swap_err.get_or_insert_with(|| {
                                                            "rustc exited prematurely during bitcode lld swap".to_string()
                                                        });
                                                        break 'rustc_wait (status, false);
                                                    }
                                                    Err(e) => {
                                                        drv.watcher_stop.store(true, Ordering::Release);
                                                        drv.bg_tasks.abort_all();
                                                        return ExecutionOutcome::ExecutionError(format!(
                                                            "failed waiting on child process: {e}"
                                                        ));
                                                    }
                                                }
                                            }
                                            _ = send_bitcode_swap_response(&mut stream, &resp) => {}
                                        }
                                        continue;
                                    }
                                };

                                drv.watcher_stop.store(true, Ordering::Release);
                                if let Some(watcher_handle) = drv.watcher_handle.take() {
                                    let watcher_res = tokio::select! {
                                        biased;
                                        _ = &mut cancel_fut => {
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                        }
                                        _ = &mut sleep => {
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!(
                                                "job {} timed out after {:?}",
                                                ctx.job_id, ctx.timeout
                                            ));
                                        }
                                        res = child.wait() => {
                                            pg_guard.disarm_process();
                                            match res {
                                                Ok(status) => {
                                                    bc_lld_swap_err.get_or_insert_with(|| {
                                                        "rustc exited prematurely during bitcode lld swap".to_string()
                                                    });
                                                    break 'rustc_wait (status, false);
                                                }
                                                Err(e) => {
                                                    drv.bg_tasks.abort_all();
                                                    return ExecutionOutcome::ExecutionError(format!(
                                                        "failed waiting on child process: {e}"
                                                    ));
                                                }
                                            }
                                        }
                                        res = watcher_handle => res,
                                    };
                                    if let Err(e) = watcher_res {
                                        drv.bg_tasks.abort_all();
                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                        return ExecutionOutcome::ExecutionError(format!(
                                            "bitcode CGU watcher task failed: {e}"
                                        ));
                                    }
                                }
                                while let Ok(bc_path) = drv.bc_path_rx.try_recv() {
                                    handle_bc_path(drv, bc_path, &cas_uploader);
                                }
                                drv.bc_rx_closed = true;

                                while !drv.pending_remote.is_empty() || !drv.bg_tasks.is_empty() {
                                    tokio::select! {
                                        biased;
                                        _ = &mut cancel_fut => {
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                        }
                                        _ = &mut sleep => {
                                            drv.bg_tasks.abort_all();
                                            kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                            return ExecutionOutcome::ExecutionError(format!(
                                                "job {} timed out after {:?}",
                                                ctx.job_id, ctx.timeout
                                            ));
                                        }
                                        res = child.wait() => {
                                            pg_guard.disarm_process();
                                            match res {
                                                Ok(status) => {
                                                    bc_lld_swap_err.get_or_insert_with(|| {
                                                        "rustc exited prematurely during bitcode lld swap".to_string()
                                                    });
                                                    break 'rustc_wait (status, false);
                                                }
                                                Err(e) => {
                                                    drv.bg_tasks.abort_all();
                                                    return ExecutionOutcome::ExecutionError(format!(
                                                        "failed waiting on child process: {e}"
                                                    ));
                                                }
                                            }
                                        }
                                        maybe_res = drv.bc_cfg.result_rx.recv(), if !drv.result_rx_closed && !drv.pending_remote.is_empty() => {
                                            match maybe_res {
                                                Some(res) => handle_bitcode_cgu_result(drv, res, &cas_uploader),
                                                None => {
                                                    drv.result_rx_closed = true;
                                                    drain_pending_remote_locally(drv);
                                                }
                                            }
                                        }
                                        Some(joined) = drv.bg_tasks.join_next(), if !drv.bg_tasks.is_empty() => {
                                            match joined {
                                                Ok(outcome) => {
                                                    if let Err(exec_err) = handle_cgu_bg_outcome(drv, outcome) {
                                                        drv.bg_tasks.abort_all();
                                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                        return exec_err;
                                                    }
                                                }
                                                Err(join_err) => {
                                                    drv.bg_tasks.abort_all();
                                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                    return ExecutionOutcome::ExecutionError(format!(
                                                        "bitcode background task panicked: {join_err}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }

                                let bitcode_objects = swap_req.bitcode_objects;
                                let compiled_objs = drv.compiled_objs.clone();
                                let bc_obj_dir = drv.bc_obj_dir.clone();
                                let llvm_lib_path = drv.bc_cfg.llvm_lib_path.clone();
                                let codegen_spec = drv.bc_cfg.codegen_spec.clone();
                                let target_triple = drv.bc_cfg.target_triple.clone();
                                let swap_res = tokio::select! {
                                    biased;
                                    _ = &mut cancel_fut => {
                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                    }
                                    _ = &mut sleep => {
                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                        return ExecutionOutcome::ExecutionError(format!(
                                            "job {} timed out after {:?}",
                                            ctx.job_id, ctx.timeout
                                        ));
                                    }
                                    res = child.wait() => {
                                        pg_guard.disarm_process();
                                        match res {
                                            Ok(status) => {
                                                bc_lld_swap_err.get_or_insert_with(|| {
                                                    "rustc exited prematurely during bitcode lld swap".to_string()
                                                });
                                                break 'rustc_wait (status, false);
                                            }
                                            Err(e) => {
                                                return ExecutionOutcome::ExecutionError(format!(
                                                    "failed waiting on child process: {e}"
                                                ));
                                            }
                                        }
                                    }
                                    res = build_bitcode_lld_swap_replacements(
                                        bitcode_objects,
                                        &compiled_objs,
                                        &ctx.sandbox.emit_dir,
                                        &ctx.sandbox.tmp_dir,
                                        &bc_obj_dir,
                                        &llvm_lib_path,
                                        &codegen_spec,
                                        is_linux_ns,
                                        &self.sandbox_mode,
                                        ctx.timeout,
                                        Some(target_triple.as_str()),
                                    ) => res,
                                };

                                let resp = match swap_res {
                                    Ok(replacements) => {
                                        crate::worker::lld_driver::LldBitcodeSwapResponse {
                                            ok: true,
                                            replacements,
                                            error: None,
                                        }
                                    }
                                    Err(e) => {
                                        let msg = format!("{e:#}");
                                        bc_lld_swap_err = Some(msg.clone());
                                        crate::worker::lld_driver::LldBitcodeSwapResponse {
                                            ok: false,
                                            replacements: HashMap::new(),
                                            error: Some(msg),
                                        }
                                    }
                                };

                                let write_res = tokio::select! {
                                    biased;
                                    _ = &mut cancel_fut => {
                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                    }
                                    _ = &mut sleep => {
                                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                        return ExecutionOutcome::ExecutionError(format!(
                                            "job {} timed out after {:?}",
                                            ctx.job_id, ctx.timeout
                                        ));
                                    }
                                    res = child.wait() => {
                                        pg_guard.disarm_process();
                                        match res {
                                            Ok(status) => {
                                                bc_lld_swap_err.get_or_insert_with(|| {
                                                    "rustc exited prematurely during bitcode lld swap".to_string()
                                                });
                                                break 'rustc_wait (status, false);
                                            }
                                            Err(e) => {
                                                return ExecutionOutcome::ExecutionError(format!(
                                                    "failed waiting on child process: {e}"
                                                ));
                                            }
                                        }
                                    }
                                    res = send_bitcode_swap_response(&mut stream, &resp) => res,
                                };
                                if let Err(e) = write_res
                                    && bc_lld_swap_err.is_none()
                                {
                                    bc_lld_swap_err = Some(e);
                                }
                            }
                        }
                    }
                    boost_accept_res = async { lld_boost_listener.as_ref().expect("checked").accept().await }, if lld_boost_listener.is_some() && !lld_boost_handled => {
                        lld_boost_handled = true;
                        let _ = lld_boost_listener.take();
                        if current_held_slots > 1 && drv.emitted_any.load(Ordering::Acquire) {
                            current_held_slots = 1;
                        }
                        if let Ok((stream, _)) = boost_accept_res {
                            tokio::select! {
                                biased;
                                _ = &mut cancel_fut => {
                                    drv.watcher_stop.store(true, Ordering::Release);
                                    drv.bg_tasks.abort_all();
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                }
                                _ = &mut sleep => {
                                    drv.watcher_stop.store(true, Ordering::Release);
                                    drv.bg_tasks.abort_all();
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!(
                                        "job {} timed out after {:?}",
                                        ctx.job_id, ctx.timeout
                                    ));
                                }
                                _ = handle_lld_boost_connection(
                                    stream,
                                    ctx.slot_control_tx.as_ref(),
                                    cgroup_guard.as_ref(),
                                    &mut current_held_slots,
                                    &mut last_cgroup_slots,
                                ) => {}
                            }
                        }
                    }
                }
            }
        } else {
            let reclaim_enabled = should_enable_slot_reclaim(
                is_linux_ns,
                current_held_slots,
                is_bitcode_shard,
                ctx.shard_execution.is_some(),
                ctx.slot_control_tx.is_some(),
                &ctx.normalized_args,
            );
            let mut reclaim_interval = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_millis(250),
                Duration::from_millis(250),
            );
            reclaim_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let required_stable_ticks = if ctx.parallel_frontend_threads >= 2 {
                8
            } else {
                3
            };
            let mut reclaim_tracker = SlotReclaimTracker::new(required_stable_ticks);
            let child_spawned_at = std::time::Instant::now();
            let mut stage_done_at: Option<std::time::Instant> = None;
            let mut dist_start_at: Option<std::time::Instant> = None;
            let mut dist_done_at: Option<std::time::Instant> = None;
            let mut dtlto_conn_fut: Option<
                std::pin::Pin<Box<dyn std::future::Future<Output = DtltoConnOutcome> + Send + '_>>,
            > = None;

            loop {
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        drop(dtlto_conn_fut.take());
                        if let Some(dtlto_cfg) = dtlto_cfg_armed {
                            cleanup_dtlto_abort_state(
                                &dtlto_abort_state,
                                &dtlto_cfg.bridge,
                                &ctx.job_id,
                                "job cancelled",
                            )
                            .await;
                        }
                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        drop(dtlto_conn_fut.take());
                        if let Some(dtlto_cfg) = dtlto_cfg_armed {
                            cleanup_dtlto_abort_state(
                                &dtlto_abort_state,
                                &dtlto_cfg.bridge,
                                &ctx.job_id,
                                "job timed out",
                            )
                            .await;
                        }
                        kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    outcome = async { dtlto_conn_fut.as_mut().expect("checked").await }, if dtlto_conn_fut.is_some() => {
                        dtlto_conn_fut = None;
                        match outcome {
                            DtltoConnOutcome::Done {
                                resumed_slots,
                                stage_handled,
                                distribute_handled,
                                wall_ms,
                                local_fallback_jobs,
                                fallback_reason,
                                acquired_rlib_pins,
                            } => {
                                dtlto_wall_ms = dtlto_wall_ms.saturating_add(wall_ms);
                                dtlto_local_fallback_jobs =
                                    dtlto_local_fallback_jobs.saturating_add(local_fallback_jobs);
                                if let Some(reason) = fallback_reason {
                                    record_dtlto_fallback_reason(&mut dtlto_fallback_reason, &reason);
                                }
                                if stage_handled && !dtlto_stage_handled {
                                    dtlto_stage_handled = true;
                                    stage_done_at = Some(std::time::Instant::now());
                                }
                                if distribute_handled && !dtlto_distribute_handled {
                                    dtlto_distribute_handled = true;
                                    dist_done_at = Some(std::time::Instant::now());
                                    if let Some(st) = dist_start_at {
                                        let thin_link_ms = stage_done_at
                                            .map(|sd| st.saturating_duration_since(sd).as_millis() as u64)
                                            .unwrap_or(0);
                                        dtlto_thin_link_ms =
                                            dtlto_thin_link_ms.saturating_add(thin_link_ms);
                                        tracing::debug!(
                                            job_id = %ctx.job_id,
                                            thin_link_ms,
                                            distribute_wall_ms = st.elapsed().as_millis() as u64,
                                            elapsed_since_spawn_ms = child_spawned_at.elapsed().as_millis() as u64,
                                            "dtlto Distribute completed timing"
                                        );
                                    }
                                }
                                if !acquired_rlib_pins.is_empty() {
                                    dtlto_rlib_pins.extend(acquired_rlib_pins);
                                }
                                if let Some((slots, cgroup_updated)) = resumed_slots {
                                    current_held_slots = slots;
                                    if cgroup_updated {
                                        last_cgroup_slots = slots;
                                    }
                                }
                            }
                            DtltoConnOutcome::Fatal(exec_err) => {
                                if let Some(dtlto_cfg) = dtlto_cfg_armed {
                                    cleanup_dtlto_abort_state(
                                        &dtlto_abort_state,
                                        &dtlto_cfg.bridge,
                                        &ctx.job_id,
                                        "DTLTO fatal abort",
                                    )
                                    .await;
                                }
                                kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                return exec_err;
                            }
                        }
                    }
                    res = child.wait() => {
                        pg_guard.disarm_process();
                        let had_inflight_dtlto = dtlto_conn_fut.take().is_some();
                        if had_inflight_dtlto
                            && let Some(dtlto_cfg) = dtlto_cfg_armed
                        {
                            cleanup_dtlto_abort_state(
                                &dtlto_abort_state,
                                &dtlto_cfg.bridge,
                                &ctx.job_id,
                                "rustc exited prematurely during DTLTO IPC",
                            )
                            .await;
                        }
                        match res {
                            Ok(status) => {
                                if dtlto_cfg_armed.is_some() {
                                    let final_link_ms = dist_done_at
                                        .or(stage_done_at)
                                        .map(|t| {
                                            u64::try_from(t.elapsed().as_millis())
                                                .unwrap_or(u64::MAX)
                                        })
                                        .unwrap_or(0);
                                    dtlto_final_link_ms =
                                        dtlto_final_link_ms.saturating_add(final_link_ms);
                                    tracing::debug!(
                                        job_id = %ctx.job_id,
                                        total_rustc_wall_ms = child_spawned_at.elapsed().as_millis() as u64,
                                        final_link_ms,
                                        dtlto_wall_ms,
                                        "dtlto rustc+lld child exited timing"
                                    );
                                }
                                break (status, had_inflight_dtlto);
                            }
                            Err(e) => {
                                return ExecutionOutcome::ExecutionError(format!(
                                    "failed waiting on child process: {e}"
                                ));
                            }
                        }
                    }
                    dtlto_accept_res = async { dtlto_listener.as_ref().expect("checked").accept().await }, if dtlto_listener.is_some() && dtlto_conn_fut.is_none() => {
                        dtlto_accepts = dtlto_accepts.saturating_add(1);
                        if dtlto_accepts >= MAX_DTLTO_IPC_ACCEPTS_PER_JOB || dtlto_accept_res.is_err() {
                            let _ = dtlto_listener.take();
                        }
                        if let Ok((stream, _)) = dtlto_accept_res
                            && let Some(dtlto_cfg) = dtlto_cfg_armed
                            && let Some(ref dtlto_dir) = dtlto_dir_opt
                        {
                            if !dtlto_stage_handled {
                                tracing::debug!(
                                    job_id = %ctx.job_id,
                                    pre_link_rustc_ms = child_spawned_at.elapsed().as_millis() as u64,
                                    "dtlto StageInputs IPC accepted"
                                );
                            } else if !dtlto_distribute_handled {
                                dist_start_at = Some(std::time::Instant::now());
                            }
                            let remaining_timeout = sleep
                                .as_ref()
                                .deadline()
                                .saturating_duration_since(tokio::time::Instant::now())
                                .max(Duration::from_secs(1));
                            dtlto_conn_fut = Some(Box::pin(handle_dtlto_ipc_connection(
                                stream,
                                ctx.job_id.clone(),
                                ctx.sandbox.emit_dir.clone(),
                                dtlto_dir.clone(),
                                dtlto_cfg.clone(),
                                self.sandbox_mode.clone(),
                                ctx.min_memory_bytes,
                                remaining_timeout,
                                ctx.slot_control_tx.clone(),
                                cgroup_guard.as_ref(),
                                Arc::clone(&tracked_emit_intermediates),
                                Arc::clone(&dtlto_abort_state),
                                dtlto_host_stage_ctx.clone(),
                                dtlto_stage_handled,
                                dtlto_distribute_handled,
                            )));
                        }
                    }
                    _ = reclaim_interval.tick(), if reclaim_enabled && !lld_boost_handled && dtlto_conn_fut.is_none() => {
                        if let Some(ref fifo) = private_fifo {
                            let cap = fifo.current_capacity();
                            if cap > 1
                                && let Ok(idle) = fifo.idle_tokens()
                            {
                                let reclaim = reclaim_tracker.observe(cap, idle);
                                if reclaim > 0 {
                                    let drained = fifo.try_reclaim_tokens(reclaim, 1).unwrap_or(0);
                                    if drained > 0 {
                                        let new_slots = fifo.current_capacity();
                                        let cgroup_ok = if let Some(ref cg) = cgroup_guard {
                                            let update_res = tokio::select! {
                                                biased;
                                                _ = &mut cancel_fut => {
                                                    let _ = fifo.restore_tokens(drained);
                                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                                }
                                                _ = &mut sleep => {
                                                    let _ = fifo.restore_tokens(drained);
                                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                                    return ExecutionOutcome::ExecutionError(format!(
                                                        "job {} timed out after {:?}",
                                                        ctx.job_id, ctx.timeout
                                                    ));
                                                }
                                                res = cg.update_cpu_slots(new_slots) => res,
                                            };
                                            matches!(update_res, Ok(true))
                                        } else {
                                            true
                                        };
                                        if cgroup_ok {
                                            current_held_slots = new_slots;
                                            if cgroup_guard.is_some() {
                                                last_cgroup_slots = new_slots;
                                            }
                                            if let Some(ref tx) = ctx.slot_control_tx {
                                                let _ = tx.send(SlotControlMsg::Release(drained));
                                            }
                                        } else {
                                            let _ = fifo.restore_tokens(drained);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    boost_accept_res = async { lld_boost_listener.as_ref().expect("checked").accept().await }, if lld_boost_listener.is_some() && dtlto_conn_fut.is_none() => {
                        lld_boost_handled = true;
                        lld_boost_accepts = lld_boost_accepts.saturating_add(1);
                        let max_boost_accepts = if ctx.rustdoc_test.is_some() {
                            1024
                        } else if is_transparent_dtlto_req {
                            3
                        } else if dtlto_cfg_armed.is_some() {
                            2
                        } else {
                            1
                        };
                        if lld_boost_accepts >= max_boost_accepts || boost_accept_res.is_err() {
                            let _ = lld_boost_listener.take();
                        }
                        if let Ok((stream, _)) = boost_accept_res {
                            tokio::select! {
                                biased;
                                _ = &mut cancel_fut => {
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                                }
                                _ = &mut sleep => {
                                    kill_child_pg_and_wait(pid, &mut child, &mut pg_guard).await;
                                    return ExecutionOutcome::ExecutionError(format!(
                                        "job {} timed out after {:?}",
                                        ctx.job_id, ctx.timeout
                                    ));
                                }
                                _ = handle_lld_boost_connection(
                                    stream,
                                    ctx.slot_control_tx.as_ref(),
                                    cgroup_guard.as_ref(),
                                    &mut current_held_slots,
                                    &mut last_cgroup_slots,
                                ) => {}
                            }
                        }
                    }
                }
            }
        };

        let stdout_res = tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
            }
            _ = &mut sleep => {
                return ExecutionOutcome::ExecutionError(format!(
                    "job {} timed out after {:?}",
                    ctx.job_id, ctx.timeout
                ));
            }
            res = stdout_task => res,
        };
        let stdout = match stdout_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                return ExecutionOutcome::ExecutionError(format!("failed reading stdout: {e}"));
            }
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!("stdout reader failed: {e}"));
            }
        };

        let stderr_res = tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
            }
            _ = &mut sleep => {
                return ExecutionOutcome::ExecutionError(format!(
                    "job {} timed out after {:?}",
                    ctx.job_id, ctx.timeout
                ));
            }
            res = stderr_task => res,
        };
        pg_guard.disarm_readers();
        let stderr_raw = match stderr_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                return ExecutionOutcome::ExecutionError(format!("failed reading stderr: {e}"));
            }
            Err(e) => {
                return ExecutionOutcome::ExecutionError(format!("stderr reader failed: {e}"));
            }
        };

        if !status.success()
            && let Some(limit_bytes) = cgroup_guard
                .as_ref()
                .and_then(|cg| cg.oom_kill_limit_bytes(status))
        {
            if let Some(mut drv) = bc_driver.take() {
                drv.watcher_stop.store(true, Ordering::Release);
                drv.bg_tasks.abort_all();
                while drv.bg_tasks.join_next().await.is_some() {}
            }
            let stdout = if ctx.rustdoc_test.is_some() {
                normalize_worker_stderr(&stdout, sandbox_root_str)
            } else {
                stdout
            };
            let mut stderr = normalize_worker_stderr(&stderr_raw, sandbox_root_str);
            if is_bitcode_shard && !original_requested_llvm_bc {
                stderr = filter_synthetic_llvm_bc_stderr(&stderr);
            }
            if !stderr.is_empty() && !stderr.ends_with(b"\n") {
                stderr.push(b'\n');
            }
            stderr.extend_from_slice(format_oom_diagnostic_line(limit_bytes).as_bytes());
            let dtlto_telemetry = build_dtlto_job_telemetry(
                dtlto_wall_ms,
                dtlto_local_fallback_jobs,
                dtlto_fallback_reason.as_deref(),
                dtlto_thin_link_ms,
                dtlto_final_link_ms,
                &dtlto_abort_state,
            );
            log_dtlto_worker_telemetry(&ctx.job_id, 137, dtlto_telemetry.as_ref());
            return ExecutionOutcome::Completed {
                result: ActionResult {
                    exit_code: 137,
                    stdout,
                    stderr,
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
            };
        }

        let Some(exit_code) = status.code() else {
            return ExecutionOutcome::ExecutionError(
                "child process terminated by signal".to_string(),
            );
        };

        let bc_lld_file_msg = if bc_lld_err_path.is_some() {
            let ctl_dir = ctx.sandbox.ctl_dir.clone();
            match tokio::task::spawn_blocking(move || {
                safe_fs::read_confined_string_capped(
                    &ctl_dir,
                    Path::new("bc_lld_err.txt"),
                    MAX_SENTINEL_BYTES,
                )
            })
            .await
            {
                Ok(Ok(s)) => Some(s),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Ok(Err(e)) => {
                    if let Some(mut drv) = bc_driver.take() {
                        drv.watcher_stop.store(true, Ordering::Release);
                        drv.bg_tasks.abort_all();
                        while drv.bg_tasks.join_next().await.is_some() {}
                    }
                    return ExecutionOutcome::ExecutionError(format!(
                        "rejected unsafe bitcode lld error sentinel: {e}"
                    ));
                }
                Err(e) => {
                    if let Some(mut drv) = bc_driver.take() {
                        drv.watcher_stop.store(true, Ordering::Release);
                        drv.bg_tasks.abort_all();
                        while drv.bg_tasks.join_next().await.is_some() {}
                    }
                    return ExecutionOutcome::ExecutionError(format!(
                        "bitcode lld error sentinel read task failed: {e}"
                    ));
                }
            }
        } else {
            None
        };

        if bc_lld_file_msg.is_some() || bc_lld_swap_err.is_some() {
            if let Some(mut drv) = bc_driver.take() {
                drv.watcher_stop.store(true, Ordering::Release);
                drv.bg_tasks.abort_all();
                while drv.bg_tasks.join_next().await.is_some() {}
            }
            let file_msg = bc_lld_file_msg
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let msg = match (bc_lld_swap_err, file_msg) {
                (Some(a), Some(b)) if a != b => format!("{a}; driver: {b}"),
                (Some(a), _) => a,
                (None, Some(b)) => b,
                (None, None) => "bitcode lld swap error sentinel present".to_string(),
            };
            return ExecutionOutcome::ExecutionError(format!("bitcode lld swap failed: {msg}"));
        }

        let stdout = if ctx.rustdoc_test.is_some() {
            normalize_worker_stderr(&stdout, sandbox_root_str)
        } else {
            stdout
        };
        let mut stderr = normalize_worker_stderr(&stderr_raw, sandbox_root_str);
        if is_bitcode_shard && !original_requested_llvm_bc {
            stderr = filter_synthetic_llvm_bc_stderr(&stderr);
        }

        if exit_code != 0 {
            if let Some(mut drv) = bc_driver.take() {
                drv.watcher_stop.store(true, Ordering::Release);
                drv.bg_tasks.abort_all();
                while drv.bg_tasks.join_next().await.is_some() {}
            }
            if attempt == 0
                && let Some(ref rustdoc_cfg) = ctx.rustdoc_test
                && rustdoc_cfg.merge_mode == crate::proto::RustdocMergeMode::RustdocMergeForceMerged
                && crate::doctest::output_indicates_merge_doctests_error(&stdout, &stderr)
            {
                attempt = 1;
                continue 'attempt_loop;
            }
            if attempt == 0
                && !had_inflight_dtlto
                && dtlto_cfg_armed
                    .as_ref()
                    .is_some_and(|c| c.transparent_dtlto)
            {
                let ctl_dir = ctx.sandbox.ctl_dir.clone();
                let sentinel_res = tokio::task::spawn_blocking(move || {
                    safe_fs::read_confined_string_capped(
                        &ctl_dir,
                        Path::new("dtlto_fallback"),
                        MAX_SENTINEL_BYTES,
                    )
                })
                .await;
                match sentinel_res {
                    Ok(Ok(raw)) => {
                        dtlto_fallback = true;
                        let trimmed = raw.trim();
                        let reason = if trimmed.is_empty() {
                            "transparent DTLTO whole-link fallback".to_string()
                        } else {
                            trimmed.to_string()
                        };
                        record_dtlto_fallback_reason(&mut dtlto_fallback_reason, &reason);

                        let ctl_dir = ctx.sandbox.ctl_dir.clone();
                        let dtlto_dir_c = dtlto_dir_opt.clone();
                        let emit_dir_c = ctx.sandbox.emit_dir.clone();
                        let tracked_c = Arc::clone(&tracked_emit_intermediates);
                        let cleanup_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                            safe_fs::unlink_confined_file(&ctl_dir, Path::new("dtlto_fallback"))
                                .map_err(|e| format!("failed unlinking ctl/dtlto_fallback: {e}"))?;
                            safe_fs::unlink_confined_file(&ctl_dir, Path::new("lld_fallback.txt"))
                                .map_err(|e| {
                                    format!("failed unlinking ctl/lld_fallback.txt: {e}")
                                })?;
                            if let Some(ref dtlto_dir) = dtlto_dir_c {
                                cleanup_dtlto_intermediates(dtlto_dir, &emit_dir_c, &tracked_c)?;
                            }
                            wipe_confined_dir_children(&emit_dir_c)?;
                            Ok(())
                        })
                        .await;
                        match cleanup_res {
                            Ok(Ok(())) => {}
                            Ok(Err(msg)) => {
                                return ExecutionOutcome::ExecutionError(format!(
                                    "failed cleaning transparent DTLTO fallback state: {msg}"
                                ));
                            }
                            Err(e) => {
                                return ExecutionOutcome::ExecutionError(format!(
                                    "transparent DTLTO fallback cleanup task panicked: {e}"
                                ));
                            }
                        }

                        dtlto_abort_state
                            .remote_dwo_outputs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                        dtlto_abort_state
                            .tier1_dwo_rels
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                        dtlto_abort_state
                            .staged_bc_digests
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                        *dtlto_abort_state
                            .mold_handoff
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = None;
                        dtlto_abort_state
                            .prelink_cas_pins
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clear();
                        dtlto_rlib_pins.clear();
                        dtlto_cfg_armed = None;
                        dtlto_dir_opt = None;
                        dtlto_sock_path = None;
                        dtlto_listener = None;
                        current_held_slots = current_held_slots.max(1);
                        attempt = 1;
                        continue 'attempt_loop;
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Ok(Err(e)) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "rejected unsafe dtlto_fallback sentinel: {e}"
                        ));
                    }
                    Err(e) => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "dtlto_fallback sentinel read task failed: {e}"
                        ));
                    }
                }
            }
            if ctx.link_mode == LinkMode::ClientVirtualSysroot {
                if has_lld_fallback_sentinel {
                    let ctl_dir = ctx.sandbox.ctl_dir.clone();
                    match tokio::task::spawn_blocking(move || {
                        safe_fs::read_confined_string_capped(
                            &ctl_dir,
                            Path::new("lld_fallback.txt"),
                            MAX_SENTINEL_BYTES,
                        )
                    })
                    .await
                    {
                        Ok(Ok(raw)) => {
                            let trimmed = raw.trim();
                            let reason = if trimmed.is_empty() {
                                "virtual sysroot lld driver fallback".to_string()
                            } else {
                                trimmed.to_string()
                            };
                            return ExecutionOutcome::LinkFallback {
                                reason,
                                missing_native_libs: Vec::new(),
                            };
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(Err(e)) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "rejected unsafe lld_fallback sentinel: {e}"
                            ));
                        }
                        Err(e) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "lld_fallback sentinel read task failed: {e}"
                            ));
                        }
                    }
                }
                let stderr_lossy = String::from_utf8_lossy(&stderr);
                let stdout_lossy = String::from_utf8_lossy(&stdout);
                let linking_failed = stderr_lossy
                    .lines()
                    .any(|line| line.contains("linking with ") && line.contains("failed"))
                    || (ctx.rustdoc_test.is_some()
                        && stdout_lossy
                            .lines()
                            .any(|line| line.contains("linking with ") && line.contains("failed")));
                if linking_failed {
                    let mut missing_native_libs = parse_lld_missing_native_libs(&stderr);
                    if ctx.rustdoc_test.is_some() {
                        for lib in parse_lld_missing_native_libs(&stdout) {
                            if !missing_native_libs.contains(&lib) {
                                missing_native_libs.push(lib);
                            }
                        }
                    }
                    let rustdoc_stdout = ctx.rustdoc_test.as_ref().map(|_| stdout_lossy.as_ref());
                    let reason =
                        format_virtual_sysroot_link_fallback_reason(&stderr_lossy, rustdoc_stdout);
                    let warn_stderr = truncate_utf8_with_ellipsis(
                        stderr_lossy.trim(),
                        MAX_LINK_FALLBACK_WARN_STDERR_BYTES,
                    );
                    let warn_stdout = rustdoc_stdout.map(|s| {
                        truncate_utf8_with_ellipsis(
                            s.trim(),
                            MAX_LINK_FALLBACK_WARN_STDERR_BYTES,
                        )
                    });
                    tracing::warn!(
                        job_id = %ctx.job_id,
                        missing_native_libs = ?missing_native_libs,
                        reason = %reason,
                        stderr = %warn_stderr,
                        stdout = ?warn_stdout,
                        "virtual sysroot lld linking failed; advising local fallback"
                    );
                    return ExecutionOutcome::LinkFallback {
                        reason,
                        missing_native_libs,
                    };
                }
            }
            if ctx.rustdoc_test.is_some()
                && crate::doctest::output_indicates_unmerged_should_panic(&stdout, &stderr)
            {
                return ExecutionOutcome::LinkFallback {
                    reason: crate::doctest::UNMERGED_SHOULD_PANIC_FALLBACK_REASON.to_string(),
                    missing_native_libs: Vec::new(),
                };
            }
            if let Some(ref shard_cfg) = ctx.shard_execution {
                if let (Some(parent), Some(file_name)) = (
                    shard_cfg.sentinel_path.parent(),
                    shard_cfg.sentinel_path.file_name(),
                ) {
                    let parent_c = parent.to_path_buf();
                    let name_c = PathBuf::from(file_name);
                    match tokio::task::spawn_blocking(move || {
                        safe_fs::read_confined_string_capped(&parent_c, &name_c, MAX_SENTINEL_BYTES)
                    })
                    .await
                    {
                        Ok(Ok(text)) => {
                            let reason = text.trim();
                            if !reason.is_empty() {
                                return ExecutionOutcome::ExecutionError(format!(
                                    "CGU plugin error: {reason}"
                                ));
                            }
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(Err(e)) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "rejected unsafe CGU plugin sentinel: {e}"
                            ));
                        }
                        Err(e) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "CGU plugin sentinel read task failed: {e}"
                            ));
                        }
                    }
                }
                if is_plugin_loader_error(&stderr) {
                    return ExecutionOutcome::ExecutionError(format!(
                        "CGU plugin load error: {}",
                        String::from_utf8_lossy(&stderr).trim()
                    ));
                }
            }
            let dtlto_telemetry = build_dtlto_job_telemetry(
                dtlto_wall_ms,
                dtlto_local_fallback_jobs,
                dtlto_fallback_reason.as_deref(),
                dtlto_thin_link_ms,
                dtlto_final_link_ms,
                &dtlto_abort_state,
            );
            log_dtlto_worker_telemetry(&ctx.job_id, exit_code, dtlto_telemetry.as_ref());
            return ExecutionOutcome::Completed {
                result: ActionResult {
                    exit_code,
                    stdout,
                    stderr,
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
            };
        }

        break 'attempt_loop (stdout, stderr, bc_driver, pipelined_uploaded_digests);
        };

        if let Some(mut drv) = bc_driver.take() {
            drv.watcher_stop.store(true, Ordering::Release);
            if let Some(watcher_handle) = drv.watcher_handle.take() {
                let watcher_res = tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        drv.bg_tasks.abort_all();
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        drv.bg_tasks.abort_all();
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    res = watcher_handle => res,
                };
                if let Err(e) = watcher_res {
                    drv.bg_tasks.abort_all();
                    return ExecutionOutcome::ExecutionError(format!(
                        "bitcode CGU watcher task failed: {e}"
                    ));
                }
            }

            while let Ok(bc_path) = drv.bc_path_rx.try_recv() {
                handle_bc_path(&mut drv, bc_path, &cas_uploader);
            }

            while !drv.pending_remote.is_empty() || !drv.bg_tasks.is_empty() {
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        drv.bg_tasks.abort_all();
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        drv.bg_tasks.abort_all();
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    maybe_res = drv.bc_cfg.result_rx.recv(), if !drv.result_rx_closed && !drv.pending_remote.is_empty() => {
                        match maybe_res {
                            Some(res) => handle_bitcode_cgu_result(&mut drv, res, &cas_uploader),
                            None => {
                                drv.result_rx_closed = true;
                                drain_pending_remote_locally(&mut drv);
                            }
                        }
                    }
                    Some(joined) = drv.bg_tasks.join_next(), if !drv.bg_tasks.is_empty() => {
                        match joined {
                            Ok(outcome) => {
                                if let Err(exec_err) = handle_cgu_bg_outcome(&mut drv, outcome) {
                                    drv.bg_tasks.abort_all();
                                    return exec_err;
                                }
                            }
                            Err(join_err) => {
                                drv.bg_tasks.abort_all();
                                return ExecutionOutcome::ExecutionError(format!(
                                    "bitcode background task panicked: {join_err}"
                                ));
                            }
                        }
                    }
                }
            }

            if ctx.link_mode != LinkMode::ClientVirtualSysroot {
                let emit_dir = ctx.sandbox.emit_dir.clone();
                let bc_obj_dir = drv.bc_obj_dir.clone();
                let llvm_lib_path = drv.bc_cfg.llvm_lib_path.clone();
                let codegen_spec = drv.bc_cfg.codegen_spec.clone();
                let target_triple = drv.bc_cfg.target_triple.clone();
                let llvm_ar_bin = drv.bc_cfg.llvm_ar_bin.clone();
                let compiled_objs = std::mem::take(&mut drv.compiled_objs);
                let repack_res = tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    res = reconcile_and_repack_bitcode_rlibs(
                        &emit_dir,
                        &bc_obj_dir,
                        &llvm_lib_path,
                        &codegen_spec,
                        &compiled_objs,
                        &self.sandbox_mode,
                        ctx.timeout,
                        &target_triple,
                        llvm_ar_bin.as_deref(),
                    ) => res,
                };
                if let Err(e) = repack_res {
                    return ExecutionOutcome::ExecutionError(format!(
                        "bitcode rlib repack failed: {e:#}"
                    ));
                }
            }

            if !original_requested_llvm_bc {
                let mut bc_files = Vec::new();
                for entry in WalkDir::new(&ctx.sandbox.emit_dir).follow_links(false) {
                    let entry = match entry {
                        Ok(e) => e,
                        Err(e) => {
                            return ExecutionOutcome::ExecutionError(format!(
                                "failed walking emit_dir for bitcode cleanup: {e}"
                            ));
                        }
                    };
                    if entry.file_type().is_file()
                        && entry
                            .file_name()
                            .to_str()
                            .is_some_and(|n| n.ends_with(".bc"))
                    {
                        bc_files.push(entry.path().to_path_buf());
                    }
                }
                for path in bc_files {
                    if let Err(e) = tokio::fs::remove_file(&path).await {
                        return ExecutionOutcome::ExecutionError(format!(
                            "failed removing synthetic bitcode file {}: {e}",
                            path.display()
                        ));
                    }
                }
            }
        }

        if let Some(ShardExecutionConfig {
            shard_index,
            shard_total,
            collect_env_deps,
            role: ShardExecutionRole::Shard { ref shard_dir },
            ..
        }) = ctx.shard_execution
        {
            let manifest_path = shard_dir.join(SHARD_MANIFEST_FILENAME);
            let shard_dir_c = shard_dir.clone();
            let manifest_bytes = match tokio::task::spawn_blocking(move || {
                safe_fs::read_confined_bytes(
                    &shard_dir_c,
                    Path::new(SHARD_MANIFEST_FILENAME),
                    MAX_DEPFILE_BYTES,
                )
            })
            .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed reading shard manifest {}: {e}",
                        manifest_path.display()
                    ));
                }
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "shard manifest read task failed {}: {e}",
                        manifest_path.display()
                    ));
                }
            };
            let manifest_contents = match String::from_utf8(manifest_bytes) {
                Ok(s) => s,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "non-UTF-8 shard manifest {}: {e}",
                        manifest_path.display()
                    ));
                }
            };
            let manifest = match parse_shard_manifest(&manifest_contents) {
                Ok(m) => m,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "invalid shard manifest {}: {e:#}",
                        manifest_path.display()
                    ));
                }
            };
            if manifest.shard_index != shard_index as usize
                || manifest.shard_total != shard_total as usize
            {
                return ExecutionOutcome::ExecutionError(format!(
                    "shard manifest mismatch: expected {shard_index}/{shard_total}, got {}/{}",
                    manifest.shard_index, manifest.shard_total
                ));
            }

            let mut seen_digests = HashSet::new();
            let mut inline_outputs: Vec<InlineBlob> = Vec::new();
            let mut inline_total_bytes = 0usize;
            let mut to_upload: Vec<OutputUploadEntry> = Vec::new();
            let mut artifacts: Vec<ShardCguArtifact> =
                Vec::with_capacity(manifest.modules.len());

            for module in manifest.modules {
                let object = match collect_shard_blob(
                    shard_dir,
                    &module.object_filename,
                    &mut seen_digests,
                    &mut inline_total_bytes,
                    &mut inline_outputs,
                    &mut to_upload,
                )
                .await
                {
                    Ok(out) => out,
                    Err(msg) => return ExecutionOutcome::ExecutionError(msg),
                };

                let global_asm_object = match module.global_asm_filename {
                    Some(ref name) => match collect_shard_blob(
                        shard_dir,
                        name,
                        &mut seen_digests,
                        &mut inline_total_bytes,
                        &mut inline_outputs,
                        &mut to_upload,
                    )
                    .await
                    {
                        Ok(out) => Some(out),
                        Err(msg) => return ExecutionOutcome::ExecutionError(msg),
                    },
                    None => None,
                };

                let dwarf_object = match module.dwarf_filename {
                    Some(ref name) => match collect_shard_blob(
                        shard_dir,
                        name,
                        &mut seen_digests,
                        &mut inline_total_bytes,
                        &mut inline_outputs,
                        &mut to_upload,
                    )
                    .await
                    {
                        Ok(out) => Some(out),
                        Err(msg) => return ExecutionOutcome::ExecutionError(msg),
                    },
                    None => None,
                };

                artifacts.push(ShardCguArtifact {
                    cgu_name: module.cgu_name,
                    object: Some(object),
                    global_asm_object,
                    dwarf_object,
                });
            }

            if !to_upload.is_empty() {
                let upload_res = tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                    }
                    _ = &mut sleep => {
                        return ExecutionOutcome::ExecutionError(format!(
                            "job {} timed out after {:?}",
                            ctx.job_id, ctx.timeout
                        ));
                    }
                    res = cas_uploader.upload_blob_entries(to_upload) => res,
                };
                if let Err(e) = upload_res {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed uploading shard blobs: {e}"
                    ));
                }
            }

            let env_dep_lines = if collect_env_deps {
                match collect_shard_env_dep_lines(&ctx.sandbox.emit_dir, sandbox_root_str) {
                    Ok(lines) => lines,
                    Err(err) => return ExecutionOutcome::ExecutionError(err),
                }
            } else {
                Vec::new()
            };

            return ExecutionOutcome::ShardCompleted {
                all_cgu_names: manifest.all_cgu_names,
                artifacts,
                inline_outputs,
                env_dep_lines,
            };
        }

        if ctx.link_mode == LinkMode::WorkerNativeLibc && ctx.worker_glibc.is_none() {
            return ExecutionOutcome::LinkFallback {
                reason: "worker glibc version unknown for native linking".to_string(),
                missing_native_libs: Vec::new(),
            };
        }

        let mut doctest_expected_exe_count: Option<usize> = None;
        if let Some(ref rustdoc_cfg) = ctx.rustdoc_test {
            let cap_dir = capture_dir.clone();
            let emit_dir = ctx.sandbox.emit_dir.clone();
            let target_triple = rustdoc_cfg.target_triple.clone();
            let consolidate_fut = tokio::task::spawn_blocking(move || {
                crate::worker::doctest_capture::consolidate_captured_doctests(
                    &cap_dir,
                    &emit_dir,
                    &target_triple,
                )
            });
            let consolidate_res = tokio::select! {
                biased;
                _ = &mut cancel_fut => {
                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                }
                _ = &mut sleep => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "job {} timed out after {:?}",
                        ctx.job_id, ctx.timeout
                    ));
                }
                res = consolidate_fut => res,
            };
            match consolidate_res {
                Ok(Ok(manifest)) => {
                    doctest_expected_exe_count = Some(manifest.executables.len());
                }
                Ok(Err(e)) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "failed consolidating captured doctests: {e:#}"
                    ));
                }
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "doctest consolidation task failed: {e}"
                    ));
                }
            }
        }

        if dtlto_dir_opt.is_some()
            && let Err(msg) = cleanup_dtlto_emit_intermediates_async(
                &ctx.sandbox.emit_dir,
                &tracked_emit_intermediates,
            )
            .await
        {
            return ExecutionOutcome::ExecutionError(format!(
                "failed cleaning DTLTO emit intermediates: {msg}"
            ));
        }

        let emitted = match collect_emit_dir_entries(
            &ctx.sandbox.emit_dir,
            MAX_EMIT_DIR_FILES,
            MAX_EMIT_DIR_DIRS,
        ) {
            Ok(v) => v,
            Err(msg) => return ExecutionOutcome::ExecutionError(msg),
        };

        let already_uploaded = pipelined_uploaded_digests
            .lock()
            .expect("pipelined_uploaded_digests mutex poisoned")
            .clone();
        let escaped_sandbox = sandbox_root_str.replace(' ', "\\ ");
        let mut seen_digests = HashSet::new();
        let mut inline_outputs: Vec<InlineBlob> = Vec::new();
        let mut inline_total_bytes = 0usize;
        let is_proc_macro = crate::action_key::args_are_proc_macro(&ctx.normalized_args);
        let enforce_os_dt_needed = ctx.link_mode == LinkMode::WorkerNativeLibc
            || (ctx.link_mode == LinkMode::ClientVirtualSysroot
                && ctx.rustdoc_test.is_none()
                && is_proc_macro);
        let leak_needles = Arc::new(if is_linux_ns {
            crate::path_leak::PathLeakNeedles::canonical_bwrap()
        } else {
            crate::path_leak::PathLeakNeedles::for_non_ns_sandbox(sandbox_root_str)
        });
        let mut path_leaks = crate::path_leak::CanonicalPathLeaks::default();
        let is_darwin_sysroot = sysroot_lld_env
            .as_ref()
            .is_some_and(|e| e.flavor == crate::client::sysroot::SysrootFlavor::Darwin);
        let is_msvc_sysroot = sysroot_lld_env
            .as_ref()
            .is_some_and(|e| e.flavor == crate::client::sysroot::SysrootFlavor::WindowsMsvc);
        let expects_darwin_dsym = is_darwin_sysroot
            && crate::action_key::args_request_packed_split_debuginfo(&ctx.normalized_args)
            && crate::action_key::args_enable_debuginfo(&ctx.normalized_args);
        let mut saw_valid_macho_exe = false;
        let mut valid_macho_exe_count: usize = 0;
        let mut saw_valid_pe_image = false;
        let mut saw_dsym_dwarf = false;
        let mut elf_glibc_tracker = ElfGlibcTracker::default();
        let mut to_upload: Vec<OutputUploadEntry> = Vec::with_capacity(emitted.len());
        let mut outputs = Vec::with_capacity(emitted.len());
        let mut emit_total_bytes: u64 = 0;
        for (rel_path, rel_buf, full_path) in emitted {
            let emit_dir_c = ctx.sandbox.emit_dir.clone();
            let rel_buf_c = rel_buf;
            let rel_c = rel_path.clone();
            let full_c = full_path.clone();
            let link_mode = ctx.link_mode;
            let is_depfile = rel_path.ends_with(".d");
            if expects_darwin_dsym && rel_path.contains(".dSYM/Contents/Resources/DWARF/") {
                saw_dsym_dwarf = true;
            }
            let is_macho_exe_candidate = is_darwin_sysroot
                && !is_depfile
                && !rel_path.ends_with(".rmeta")
                && !rel_path.ends_with(".rlib")
                && !rel_path.contains(".dSYM/")
                && !(ctx.rustdoc_test.is_some()
                    && rel_path == crate::doctest::DOCTEST_MANIFEST_FILENAME);
            let is_pe_image_candidate = is_msvc_sysroot
                && is_msvc_pe_image_candidate(&rel_path)
                && !(ctx.rustdoc_test.is_some()
                    && rel_path == crate::doctest::DOCTEST_MANIFEST_FILENAME);
            let should_scan_leak = !is_depfile
                && !rel_path.ends_with(".rmeta")
                && !crate::stub::is_dwo_output(&rel_path)
                && !(is_darwin_sysroot && rel_path.contains(".dSYM/"))
                && !(is_msvc_sysroot && is_msvc_skip_leak_scan_ext(&rel_path))
                && !path_leaks.both();
            let needles_c = Arc::clone(&leak_needles);
            let remaining_emit_bytes = MAX_EMIT_DIR_TOTAL_BYTES.saturating_sub(emit_total_bytes);

            #[allow(clippy::result_large_err)]
            let collected_res = tokio::task::spawn_blocking(
                move || -> Result<CollectedEmitFile, ExecutionOutcome> {
                    let mut file =
                        safe_fs::open_confined_regular_file(&emit_dir_c, &rel_buf_c).map_err(
                            |e| {
                                ExecutionOutcome::ExecutionError(format!(
                                    "failed opening output {}: {e}",
                                    full_c.display()
                                ))
                            },
                        )?;
                    let meta = file.metadata().map_err(|e| {
                        ExecutionOutcome::ExecutionError(format!(
                            "failed reading output metadata for {}: {e}",
                            full_c.display()
                        ))
                    })?;
                    let size_bytes = meta.len();
                    if size_bytes > remaining_emit_bytes {
                        return Err(ExecutionOutcome::ExecutionError(format!(
                            "emit_dir total output size exceeded limit of {MAX_EMIT_DIR_TOTAL_BYTES} bytes"
                        )));
                    }
                    let is_executable = (meta.permissions().mode() & 0o111) != 0;

                    if is_depfile || size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
                        let max_bytes = if is_depfile {
                            MAX_DEPFILE_BYTES
                        } else {
                            MAX_INLINE_OUTPUT_FILE_BYTES
                        };
                        let data =
                            safe_fs::read_opened_file_bounded(&mut file, max_bytes).map_err(|e| {
                                ExecutionOutcome::ExecutionError(format!(
                                    "failed reading output {}: {e}",
                                    full_c.display()
                                ))
                            })?;
                        let leaks = if should_scan_leak {
                            crate::path_leak::scan_bytes_for_canonical_path_leaks(&data, &needles_c)
                        } else {
                            crate::path_leak::CanonicalPathLeaks::default()
                        };
                        Ok(CollectedEmitFile::Small {
                            is_executable,
                            data,
                            leaks,
                        })
                    } else {
                        let (is_valid_macho_exe, is_valid_pe_image, elf_glibc) = if is_macho_exe_candidate {
                            let mut header = [0u8; MACHO_HEADER_64_BYTES];
                            let mut read = 0usize;
                            while read < header.len() {
                                match std::os::unix::fs::FileExt::read_at(
                                    &file,
                                    &mut header[read..],
                                    read as u64,
                                ) {
                                    Ok(0) => break,
                                    Ok(n) => read += n,
                                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                                        continue;
                                    }
                                    Err(e) => {
                                        return Err(ExecutionOutcome::ExecutionError(format!(
                                            "failed reading output {}: {e}",
                                            full_c.display()
                                        )));
                                    }
                                }
                            }
                            if let Err(reason) =
                                validate_macho_arm64_executable_header(&header[..read], size_bytes)
                            {
                                return Err(ExecutionOutcome::LinkFallback {
                                    reason: format!(
                                        "invalid Darwin Mach-O output {rel_c}: {reason}"
                                    ),
                                    missing_native_libs: Vec::new(),
                                });
                            }
                            (true, false, ElfGlibcTracker::default())
                        } else if is_pe_image_candidate {
                            if let Err(reason) = validate_pe32plus_amd64_image_file(&file, size_bytes)
                            {
                                return Err(ExecutionOutcome::LinkFallback {
                                    reason: format!(
                                        "invalid Windows PE32+ output {rel_c}: {reason}"
                                    ),
                                    missing_native_libs: Vec::new(),
                                });
                            }
                            (false, true, ElfGlibcTracker::default())
                        } else {
                            let elf_glibc = if !is_darwin_sysroot
                                && !is_msvc_sysroot
                                && matches!(
                                    link_mode,
                                    LinkMode::WorkerNativeLibc | LinkMode::ClientVirtualSysroot
                                )
                            {
                                inspect_opened_elf(&file, &rel_c, &full_c, enforce_os_dt_needed)?
                            } else {
                                ElfGlibcTracker::default()
                            };
                            (false, false, elf_glibc)
                        };
                        let is_linked_binary = !is_excluded_delta_artifact_path(&rel_c)
                            && link_mode != LinkMode::None
                            && !is_proc_macro
                            && (is_valid_macho_exe
                                || is_valid_pe_image
                                || crate::elf::is_elf_linked_image_from_file(&file)
                                    .unwrap_or(false));
                        let hash_started = std::time::Instant::now();
                        let hint_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                        let (digest, actual_size, leaks, hash_ms, leak_ms, subtree_cvs) =
                            if (should_scan_leak || is_linked_binary)
                                && hint_len > crate::binary_delta::PARALLEL_FILE_HASH_SUBTREE_BYTES
                            {
                                // Overlap parallel BLAKE3 `pread` hashing and `read_at`-based path
                                // leak scanning on the same immutable `&File` fd (neither touches
                                // the file offset), eliminating sequential leak-scan wall time on
                                // multi-hundred-MiB `.rlib`s and multi-GiB linked binaries.
                                let max_threads = std::thread::available_parallelism()
                                    .map(|n| n.get())
                                    .unwrap_or(1)
                                    .min(16);
                                let (hash_res, hash_elapsed_ms, leaks, leak_elapsed_ms) =
                                    std::thread::scope(|scope| {
                                        let file_ref = &file;
                                        let needles_ref = &needles_c;
                                        let leak_handle = should_scan_leak.then(|| {
                                            scope.spawn(move || {
                                                let t = std::time::Instant::now();
                                                let l = crate::path_leak::scan_file_for_canonical_path_leaks(
                                                    file_ref,
                                                    hint_len,
                                                    needles_ref,
                                                );
                                                (l, t.elapsed().as_millis() as u64)
                                            })
                                        });
                                        let h_res = crate::binary_delta::hash_file_parallel_pread_with_subtrees(
                                            file_ref,
                                            hint_len,
                                            max_threads,
                                        );
                                        let h_ms = hash_started.elapsed().as_millis() as u64;
                                        let (l, l_ms) = match leak_handle {
                                            Some(handle) => handle.join().unwrap_or((
                                                crate::path_leak::CanonicalPathLeaks {
                                                    embeds_src: true,
                                                    embeds_out: true,
                                                },
                                                0,
                                            )),
                                            None => {
                                                (crate::path_leak::CanonicalPathLeaks::default(), 0)
                                            }
                                        };
                                        (h_res, h_ms, l, l_ms)
                                    });
                                if let Ok((h, cvs)) = hash_res
                                    && file.metadata().map(|m| m.len()).unwrap_or(0) == hint_len
                                {
                                    let subtree_cvs = (is_linked_binary && cvs.len() >= 2)
                                        .then(|| Arc::<[[u8; 32]]>::from(cvs));
                                    (
                                        h.to_hex().to_string(),
                                        hint_len,
                                        leaks,
                                        hash_elapsed_ms,
                                        leak_elapsed_ms,
                                        subtree_cvs,
                                    )
                                } else {
                                    let (d, sz) =
                                        safe_fs::hash_opened_file_streaming(&mut file).map_err(
                                            |e| {
                                                ExecutionOutcome::ExecutionError(format!(
                                                    "failed hashing output {}: {e}",
                                                    full_c.display()
                                                ))
                                            },
                                        )?;
                                    let h_ms = hash_started.elapsed().as_millis() as u64;
                                    let lt = std::time::Instant::now();
                                    let l = if should_scan_leak {
                                        crate::path_leak::scan_file_for_canonical_path_leaks(
                                            &file,
                                            sz,
                                            &needles_c,
                                        )
                                    } else {
                                        crate::path_leak::CanonicalPathLeaks::default()
                                    };
                                    (d, sz, l, h_ms, lt.elapsed().as_millis() as u64, None)
                                }
                            } else {
                                let (d, sz) =
                                    safe_fs::hash_opened_file_streaming(&mut file).map_err(|e| {
                                        ExecutionOutcome::ExecutionError(format!(
                                            "failed hashing output {}: {e}",
                                            full_c.display()
                                        ))
                                    })?;
                                let h_ms = hash_started.elapsed().as_millis() as u64;
                                let leak_started = std::time::Instant::now();
                                let l = if should_scan_leak {
                                    crate::path_leak::scan_file_for_canonical_path_leaks(
                                        &file,
                                        sz,
                                        &needles_c,
                                    )
                                } else {
                                    crate::path_leak::CanonicalPathLeaks::default()
                                };
                                (d, sz, l, h_ms, leak_started.elapsed().as_millis() as u64, None)
                            };
                        if actual_size >= 10 * 1024 * 1024 {
                            tracing::debug!(
                                rel = %rel_c,
                                size_bytes = actual_size,
                                hash_ms,
                                leak_ms,
                                is_linked_binary,
                                "worker large output hash and leak scan timing"
                            );
                        }
                        Ok(CollectedEmitFile::Large {
                            is_executable,
                            is_linked_binary,
                            digest,
                            size_bytes: actual_size,
                            leaks,
                            is_valid_macho_exe,
                            is_valid_pe_image,
                            elf_glibc,
                            subtree_cvs,
                        })
                    }
                },
            )
            .await;

            let collected = match collected_res {
                Ok(Ok(item)) => item,
                Ok(Err(outcome)) => return outcome,
                Err(e) => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "output collection task failed for {rel_path}: {e}"
                    ));
                }
            };

            let file_size = match &collected {
                CollectedEmitFile::Small { data, .. } => data.len() as u64,
                CollectedEmitFile::Large { size_bytes, .. } => *size_bytes,
            };
            if let Err(msg) =
                check_emit_total_bytes(&mut emit_total_bytes, file_size, MAX_EMIT_DIR_TOTAL_BYTES)
            {
                return ExecutionOutcome::ExecutionError(msg);
            }

            match collected {
                CollectedEmitFile::Small {
                    is_executable,
                    mut data,
                    leaks,
                } => {
                    path_leaks.merge(leaks);
                    if is_depfile {
                        data = replace_bytes(
                            &data,
                            escaped_sandbox.as_bytes(),
                            CANONICAL_PREFIX.as_bytes(),
                        );
                        data = replace_bytes(
                            &data,
                            sandbox_root_str.as_bytes(),
                            CANONICAL_PREFIX.as_bytes(),
                        );
                    }

                    if is_macho_exe_candidate {
                        if let Err(reason) =
                            validate_macho_arm64_executable_header(&data, data.len() as u64)
                        {
                            return ExecutionOutcome::LinkFallback {
                                reason: format!("invalid Darwin Mach-O output {rel_path}: {reason}"),
                                missing_native_libs: Vec::new(),
                            };
                        }
                        saw_valid_macho_exe = true;
                        valid_macho_exe_count += 1;
                    } else if is_pe_image_candidate {
                        if let Err(reason) = validate_pe32plus_amd64_image_bytes(&data) {
                            return ExecutionOutcome::LinkFallback {
                                reason: format!(
                                    "invalid Windows PE32+ output {rel_path}: {reason}"
                                ),
                                missing_native_libs: Vec::new(),
                            };
                        }
                        saw_valid_pe_image = true;
                    } else if !is_darwin_sysroot
                        && !is_msvc_sysroot
                        && matches!(
                            ctx.link_mode,
                            LinkMode::WorkerNativeLibc | LinkMode::ClientVirtualSysroot
                        )
                        && crate::elf::is_elf_bytes(&data)
                    {
                        if enforce_os_dt_needed {
                            match crate::elf::check_native_elf_dt_needed(&data) {
                                Ok(disallowed) if !disallowed.is_empty() => {
                                    return ExecutionOutcome::LinkFallback {
                                        reason: format!(
                                            "disallowed DT_NEEDED in {}: {}",
                                            rel_path,
                                            disallowed.join(", ")
                                        ),
                                        missing_native_libs: Vec::new(),
                                    };
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    return ExecutionOutcome::LinkFallback {
                                        reason: format!(
                                            "failed to parse ELF DT_NEEDED in {rel_path}: {err}"
                                        ),
                                        missing_native_libs: Vec::new(),
                                    };
                                }
                            }
                        } else if let Err(err) = crate::elf::parse_dt_needed(&data) {
                            return ExecutionOutcome::LinkFallback {
                                reason: format!(
                                    "failed to parse ELF DT_NEEDED in {rel_path}: {err}"
                                ),
                                missing_native_libs: Vec::new(),
                            };
                        }
                        elf_glibc_tracker
                            .record_result(&crate::elf::parse_max_glibc_version(&data));
                    }

                    let digest = blake3::hash(&data).to_hex().to_string();
                    let size_bytes = data.len() as u64;
                    if seen_digests.insert(digest.clone()) {
                        if inline_outputs.len() < MAX_INLINE_OUTPUT_BLOBS
                            && data.len() <= MAX_INLINE_OUTPUT_FILE_BYTES
                            && inline_total_bytes.saturating_add(data.len())
                                <= MAX_INLINE_OUTPUT_TOTAL_BYTES
                        {
                            inline_total_bytes += data.len();
                            inline_outputs.push(encode_inline_blob(digest.clone(), data));
                        } else if !already_uploaded.contains(&digest) {
                            to_upload.push(OutputUploadEntry {
                                digest: digest.clone(),
                                is_executable,
                                is_linked_binary: false,
                                rel_path: String::new(),
                                payload: OutputUploadPayload::Bytes(data),
                            });
                        }
                    }

                    outputs.push(OutputFile {
                        rel_path,
                        digest,
                        size_bytes,
                        is_executable,
                    });
                }
                CollectedEmitFile::Large {
                    is_executable,
                    is_linked_binary,
                    digest,
                    size_bytes,
                    leaks,
                    is_valid_macho_exe,
                    is_valid_pe_image,
                    elf_glibc,
                    subtree_cvs,
                } => {
                    elf_glibc_tracker.merge(elf_glibc);
                    if is_valid_macho_exe {
                        saw_valid_macho_exe = true;
                        valid_macho_exe_count += 1;
                    }
                    if is_valid_pe_image {
                        saw_valid_pe_image = true;
                    }
                    path_leaks.merge(leaks);
                    if is_linked_binary
                        && let Some(cvs) = subtree_cvs
                    {
                        cas_uploader.record_large_output_subtree_cvs(&digest, cvs);
                    }
                    if seen_digests.insert(digest.clone()) && !already_uploaded.contains(&digest) {
                        to_upload.push(OutputUploadEntry {
                            digest: digest.clone(),
                            is_executable,
                            is_linked_binary,
                            rel_path: rel_path.clone(),
                            payload: OutputUploadPayload::File {
                                path: full_path,
                                size_bytes,
                            },
                        });
                    }
                    outputs.push(OutputFile {
                        rel_path,
                        digest,
                        size_bytes,
                        is_executable,
                    });
                }
            }
        }

        let remote_dwos: Vec<OutputFile> = dtlto_abort_state
            .remote_dwo_outputs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        if !remote_dwos.is_empty() {
            if outputs.len().saturating_add(remote_dwos.len())
                > crate::proto::MAX_JOB_COMPLETED_OUTPUTS
            {
                return ExecutionOutcome::ExecutionError(format!(
                    "DTLTO output count ({}) exceeds max ({})",
                    outputs.len().saturating_add(remote_dwos.len()),
                    crate::proto::MAX_JOB_COMPLETED_OUTPUTS
                ));
            }
            let mut seen_rel_paths: HashSet<String> =
                outputs.iter().map(|o| o.rel_path.clone()).collect();
            for dwo in &remote_dwos {
                if !seen_rel_paths.insert(dwo.rel_path.clone()) {
                    return ExecutionOutcome::ExecutionError(format!(
                        "DTLTO remote .dwo rel_path collision: {}",
                        dwo.rel_path
                    ));
                }
            }
            outputs.extend(remote_dwos);
            outputs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        }

        if is_darwin_sysroot {
            let missing_macho_exe = match doctest_expected_exe_count {
                Some(expected) => valid_macho_exe_count != expected,
                None => !saw_valid_macho_exe,
            };
            if missing_macho_exe {
                return ExecutionOutcome::LinkFallback {
                    reason: "Darwin ClientVirtualSysroot link produced no valid ARM64 Mach-O executable"
                        .to_string(),
                    missing_native_libs: Vec::new(),
                };
            }
        }
        if expects_darwin_dsym && !saw_dsym_dwarf {
            return ExecutionOutcome::LinkFallback {
                reason: "Darwin packed split-debuginfo link produced no .dSYM DWARF bundle"
                    .to_string(),
                missing_native_libs: Vec::new(),
            };
        }
        if is_msvc_sysroot && !saw_valid_pe_image {
            return ExecutionOutcome::LinkFallback {
                reason: "Windows MSVC ClientVirtualSysroot link produced no valid PE32+ AMD64 image"
                    .to_string(),
                missing_native_libs: Vec::new(),
            };
        }

        let total_output_bytes: u64 = outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
        let policy_output_bytes = crate::stub::binary_cache_policy_output_bytes(&outputs);
        if !to_upload.is_empty() {
            let upload_started = std::time::Instant::now();
            let used_overlapped = cas_uploader.should_use_overlapped_upload(policy_output_bytes);
            let upload_fut = async {
                if used_overlapped {
                    cas_uploader.upload_blob_entries_live(to_upload).await
                } else {
                    cas_uploader.upload_blob_entries(to_upload).await
                }
            };
            let upload_res = tokio::select! {
                biased;
                _ = &mut cancel_fut => {
                    return ExecutionOutcome::ExecutionError(format!("job {} cancelled", ctx.job_id));
                }
                _ = &mut sleep => {
                    return ExecutionOutcome::ExecutionError(format!(
                        "job {} timed out after {:?}",
                        ctx.job_id, ctx.timeout
                    ));
                }
                res = upload_fut => res,
            };
            if let Err(e) = upload_res {
                return ExecutionOutcome::ExecutionError(format!(
                    "failed uploading output blobs: {e}"
                ));
            }
            if total_output_bytes >= 10 * 1024 * 1024 {
                tracing::debug!(
                    job_id = %ctx.job_id,
                    total_output_bytes,
                    used_overlapped,
                    upload_phase_ms = upload_started.elapsed().as_millis() as u64,
                    dtlto_wall_ms,
                    "worker large output upload phase timing"
                );
            }
        }

        let dtlto_telemetry = build_dtlto_job_telemetry(
            dtlto_wall_ms,
            dtlto_local_fallback_jobs,
            dtlto_fallback_reason.as_deref(),
            dtlto_thin_link_ms,
            dtlto_final_link_ms,
            &dtlto_abort_state,
        );
        log_dtlto_worker_telemetry(&ctx.job_id, 0, dtlto_telemetry.as_ref());
        let linked_glibc = match ctx.link_mode {
            LinkMode::WorkerNativeLibc => elf_glibc_tracker.resolve(ctx.worker_glibc),
            LinkMode::ClientVirtualSysroot => elf_glibc_tracker.resolve(sysroot_client_glibc),
            LinkMode::None | LinkMode::SelfContained => None,
        };
        let prelink_cas_pins: Vec<crate::cas::PinGuard> = std::mem::take(
            &mut *dtlto_abort_state
                .prelink_cas_pins
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let completed_prelink_work = if let Some(dtlto_cfg) = dtlto_cfg_armed
            && let (Some(prelink_cache), Some(cas)) =
                (dtlto_cfg.prelink_cache.clone(), dtlto_cfg.cas.clone())
        {
            dtlto_abort_state
                .completed_prelink
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .map(|(cand, bc_name_to_obj)| (prelink_cache, cas, cand, bc_name_to_obj))
        } else {
            None
        };
        let job_id_c = ctx.job_id.clone();
        let post_link_bg_tx = ctx.post_link_bg_tx.take();
        let sandbox = ctx.sandbox;
        let post_link_work: Box<dyn FnOnce() + Send> = Box::new(move || {
            if let Some((prelink_cache, cas, cand, bc_name_to_obj)) = completed_prelink_work {
                let obj_count = bc_name_to_obj.len();
                let dtlto_host_dir = sandbox.job_dir.join("dtlto");
                let insert_started = std::time::Instant::now();
                match prelink_cache.insert_from_completed_in_cas(
                    &cand,
                    bc_name_to_obj,
                    &dtlto_host_dir,
                    &cas,
                ) {
                    Ok(true) => {
                        tracing::debug!(
                            job_id = %job_id_c,
                            obj_count,
                            prelink_insert_ms = insert_started.elapsed().as_millis() as u64,
                            "dtlto thinlto prelink cache populated"
                        );
                    }
                    Ok(false) => {
                        tracing::debug!(
                            job_id = %job_id_c,
                            obj_count,
                            "dtlto thinlto prelink cache insert skipped (ineligible bitcode)"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            job_id = %job_id_c,
                            error = %err,
                            "failed populating dtlto thinlto prelink cache (non-fatal)"
                        );
                    }
                }
            }
            // Drop sandbox BEFORE pins so all `dtlto/` hardlinks are unlinked while
            // the underlying CAS / unpacked-rlib blobs remain pinned.
            drop(sandbox);
            drop(prelink_cas_pins);
            drop(dtlto_rlib_pins);
        });
        match post_link_bg_tx {
            Some(tx) => {
                if let Err(work) = tx.send(post_link_work) {
                    let _ = tokio::task::spawn_blocking(work).await;
                }
            }
            None => {
                let _ = tokio::task::spawn_blocking(post_link_work).await;
            }
        }
        ExecutionOutcome::Completed {
            result: ActionResult {
                exit_code: 0,
                stdout,
                stderr,
                outputs,
                linked_glibc,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: path_leaks.embeds_src,
                embeds_canonical_out_path: path_leaks.embeds_out,
            },
            inline_outputs,
            dtlto_fallback,
            dtlto_telemetry,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::decode_inline_blob;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Instant;
    use tempfile::TempDir;

    use crate::proto::{InputFile, InputKind};
    use crate::worker::sandbox::SandboxManager;
    use crate::worker::toolchain::discover_toolchains;

    #[derive(Default)]
    struct MockUploader {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for MockUploader {
        async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
            self.blobs
                .lock()
                .unwrap()
                .insert(digest.to_string(), data);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_compiles_real_rlib_and_normalizes_paths() {
        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        // 1. Successful rlib + dep-info compilation
        let valid_src = b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n";
        let valid_digest = mgr
            .cas
            .put_bytes(None, false, valid_src, Duration::from_secs(30))
            .unwrap();
        let sb_ok = mgr
            .materialize(
                "job_ok",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: valid_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let ok_sandbox_str = sb_ok.job_dir.to_string_lossy().to_string();

        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_ok".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_ok,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_lib".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        assert!(
            res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
            "expected .rlib output, got {:?}",
            res.outputs
        );
        let d_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path.ends_with(".d"))
            .expect("expected .d output");
        let d_bytes = inline_outputs
            .iter()
            .find(|b| b.digest == d_out.digest)
            .map(|b| {
                decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                    .expect("valid inline .d blob")
                    .1
            })
            .or_else(|| uploader.blobs.lock().unwrap().get(&d_out.digest).cloned())
            .expect("inlined or uploaded .d bytes");
        let d_text = String::from_utf8(d_bytes).unwrap();
        assert!(
            d_text.contains("/__shardc__/src/lib.rs"),
            ".d must contain canonical path, got:\n{d_text}"
        );
        assert!(
            !d_text.contains(&ok_sandbox_str),
            ".d must not leak sandbox root {ok_sandbox_str}, got:\n{d_text}"
        );

        // 2. Compile error returns Completed(exit_code != 0) with empty outputs and normalized stderr
        let bad_src = b"pub fn broken() -> i32 { \"not_an_int\" }\n";
        let bad_digest = mgr
            .cas
            .put_bytes(None, false, bad_src, Duration::from_secs(30))
            .unwrap();
        let sb_err = mgr
            .materialize(
                "job_err",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: bad_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let err_sandbox_str = sb_err.job_dir.to_string_lossy().to_string();

        let err_uploader = Arc::new(MockUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let err_outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_err".to_string(),
                    rustc_bin: tc.rustc_bin,
                    sandbox: sb_err,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "broken_lib".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx2,
                err_uploader.clone(),
            )
            .await;

        let (err_res, _) = match err_outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_ne!(err_res.exit_code, 0);
        assert!(err_res.outputs.is_empty());
        assert!(err_uploader.blobs.lock().unwrap().is_empty());
        let stderr_str = String::from_utf8_lossy(&err_res.stderr);
        assert!(
            stderr_str.contains("/__shardc__/src/lib.rs"),
            "stderr must contain canonical path, got:\n{stderr_str}"
        );
        assert!(
            !stderr_str.contains(&err_sandbox_str),
            "stderr must not leak sandbox root, got:\n{stderr_str}"
        );
    }

    #[tokio::test]
    async fn executor_timeout_returns_execution_error_and_kills_process() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("slow.sh");
        std::fs::write(&script_path, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_timeout", &[]).unwrap();
        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let started = Instant::now();
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_timeout".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_millis(150),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "timeout kill took too long: {elapsed:?}"
        );
        assert!(
            matches!(outcome, ExecutionOutcome::ExecutionError(ref msg) if msg.contains("timed out")),
            "expected ExecutionError(timed out), got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn executor_injects_jobserver_makeflags() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("print_env.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nprintf 'CARGO_MAKEFLAGS=%s\\nMAKEFLAGS=%s\\nMFLAGS=%s\\n' \"${CARGO_MAKEFLAGS:-unset}\" \"${MAKEFLAGS:-unset}\" \"${MFLAGS:-unset}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_makeflags", &[]).unwrap();
        let uploader = Arc::new(MockUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let fifo_path = dir.path().join("worker-epoch-0.fifo");

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_makeflags".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: vec![
                        EnvVar {
                            key: "MAKEFLAGS".to_string(),
                            value: "-j99".to_string(),
                        },
                        EnvVar {
                            key: "MFLAGS".to_string(),
                            value: "-j99".to_string(),
                        },
                        EnvVar {
                            key: "CARGO_MAKEFLAGS".to_string(),
                            value: "--jobserver-auth=3,4".to_string(),
                        },
                    ],
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: Some(fifo_path.clone()),
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        let (res, _) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs: _,
                ..
            } => (result, ()),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        let stdout = String::from_utf8(res.stdout).unwrap();
        assert_eq!(
            stdout,
            format!(
                "CARGO_MAKEFLAGS=--jobserver-auth=fifo:{}\nMAKEFLAGS=unset\nMFLAGS=unset\n",
                fifo_path.display()
            )
        );
    }

    #[test]
    fn executor_normalize_worker_stderr_handles_json_and_plain() {
        let sandbox_root = "/var/tmp/shardc/work/job-42";
        let json_diag = serde_json::json!({
            "$message_type": "diagnostic",
            "message": format!("error in {sandbox_root}/src/lib.rs"),
            "spans": [
                {"file_name": format!("{sandbox_root}/src/lib.rs"), "line_start": 3}
            ],
            "children": [
                {
                    "message": format!("see {sandbox_root}/out/gen.rs"),
                    "spans": [{"file_name": format!("{sandbox_root}/deps/0/libfoo.rlib")}]
                }
            ],
            "rendered": format!("error: bad\n --> {sandbox_root}/src/lib.rs:3:1\n")
        });

        let mut raw = serde_json::to_vec(&json_diag).unwrap();
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(
            format!("plain note: {sandbox_root}/emit/libdemo.rlib\n").as_bytes(),
        );
        raw.extend_from_slice(format!("tail {sandbox_root}/src/main.rs").as_bytes());

        let normalized = normalize_worker_stderr(&raw, sandbox_root);
        let text = String::from_utf8(normalized).unwrap();
        assert!(!text.contains(sandbox_root));

        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("\r\n"));
        assert!(lines[1].ends_with('\n') && !lines[1].ends_with("\r\n"));
        assert!(!lines[2].ends_with('\n'));

        let parsed: serde_json::Value = serde_json::from_str(lines[0].trim_end()).unwrap();
        assert_eq!(
            parsed["spans"][0]["file_name"].as_str(),
            Some("/__shardc__/src/lib.rs")
        );
        assert_eq!(
            parsed["children"][0]["message"].as_str(),
            Some("see /__shardc__/out/gen.rs")
        );
        assert_eq!(
            parsed["children"][0]["spans"][0]["file_name"].as_str(),
            Some("/__shardc__/deps/0/libfoo.rlib")
        );
        assert!(
            parsed["rendered"]
                .as_str()
                .unwrap()
                .contains("/__shardc__/src/lib.rs:3:1")
        );
        assert_eq!(lines[1], "plain note: /__shardc__/emit/libdemo.rlib\n");
        assert_eq!(lines[2], "tail /__shardc__/src/main.rs");
    }

    type UploadedBatch = Vec<(String, Vec<u8>)>;

    #[derive(Default)]
    struct BatchTrackingUploader {
        batches: Mutex<Vec<UploadedBatch>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for BatchTrackingUploader {
        async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
            panic!("LocalProcessExecutor should call upload_blobs instead of upload_blob");
        }

        async fn upload_blobs(&self, blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
            self.batches.lock().unwrap().push(blobs);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_batches_and_deduplicates_output_uploads() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("fake-rustc.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/a.rlib\" 2>/dev/null\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/b.rlib\" 2>/dev/null\nprintf 'dep: %s/src/lib.rs\\n' \"$(dirname \"$out_dir\")\" > \"$out_dir/c.d\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_batch_dedup", &[]).unwrap();
        let emit_arg = sb.emit_dir.to_string_lossy().into_owned();
        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_batch_dedup".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: vec![emit_arg],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.outputs.len(), 3);

        let batches = uploader.batches.lock().unwrap();
        assert_eq!(batches.len(), 1, "expected exactly one batched upload_blobs call");
        assert_eq!(batches[0].len(), 1, "expected deduplicated large blobs (a/b share digest)");

        let expected_dup_digest = blake3::hash(&vec![0u8; 300 * 1024]).to_hex().to_string();
        let expected_d_digest = blake3::hash(b"dep: /__shardc__/src/lib.rs\n")
            .to_hex()
            .to_string();
        assert_eq!(batches[0][0].0, expected_dup_digest);
        assert_eq!(inline_outputs.len(), 1);
        assert_eq!(inline_outputs[0].digest, expected_d_digest);
        let (_, decoded_d) =
            decode_inline_blob(inline_outputs[0].clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .expect("valid inline .d blob");
        assert_eq!(decoded_d, b"dep: /__shardc__/src/lib.rs\n");
    }

    #[tokio::test]
    async fn executor_inlines_small_outputs_and_uploads_large_only() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        // 1. When all outputs fit inline, upload_blobs is NOT called at all.
        let small_script = dir.path().join("small-rustc.sh");
        std::fs::write(
            &small_script,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\nprintf 'small-rlib' > \"$out_dir/lib.rlib\"\nprintf 'small-rmeta' > \"$out_dir/lib.rmeta\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&small_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_small = mgr.materialize("job_small_only", &[]).unwrap();
        let emit_small = sb_small.emit_dir.to_string_lossy().into_owned();
        let uploader_small = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx1, cancel_rx1) = tokio::sync::oneshot::channel();
        let out_small = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_small_only".to_string(),
                    rustc_bin: small_script,
                    sandbox: sb_small,
                    normalized_args: vec![emit_small],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx1,
                uploader_small.clone(),
            )
            .await;
        let (res_small, inlines_small) = match out_small {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res_small.outputs.len(), 2);
        assert_eq!(inlines_small.len(), 2);
        for blob in &inlines_small {
            decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .expect("small inline output must decode");
        }
        assert!(
            uploader_small.batches.lock().unwrap().is_empty(),
            "upload_blobs must not be called when all outputs fit inline"
        );

        // 2. When total small outputs exceed MAX_INLINE_OUTPUT_TOTAL_BYTES, overflow goes to upload_blobs.
        let mixed_script = dir.path().join("mixed-rustc.sh");
        std::fs::write(
            &mixed_script,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\nfor i in 1 2 3 4 5; do dd if=/dev/zero bs=1024 count=250 of=\"$out_dir/part_$i.rlib\" 2>/dev/null; printf \"$i\" >> \"$out_dir/part_$i.rlib\"; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&mixed_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_mixed = mgr.materialize("job_mixed", &[]).unwrap();
        let emit_mixed = sb_mixed.emit_dir.to_string_lossy().into_owned();
        let uploader_mixed = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let out_mixed = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_mixed".to_string(),
                    rustc_bin: mixed_script,
                    sandbox: sb_mixed,
                    normalized_args: vec![emit_mixed],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx2,
                uploader_mixed.clone(),
            )
            .await;
        let (res_mixed, inlines_mixed) = match out_mixed {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res_mixed.outputs.len(), 5);
        // Each file is 250 KiB + 1 byte <= 256 KiB; 4 fit in 1 MiB (1000 KiB + 4 <= 1024 KiB), 5th overflows.
        assert_eq!(inlines_mixed.len(), 4);
        for blob in &inlines_mixed {
            let (_, decoded) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .expect("mixed inline output must decode");
            assert_eq!(decoded.len(), 250 * 1024 + 1);
        }
        let batches = uploader_mixed.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
    }

    #[test]
    fn executor_should_pipeline_rmeta_detection() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert!(should_pipeline_rmeta(&s(&[
            "--json=diagnostic-rendered-ansi,artifacts",
            "--emit=dep-info,metadata,link",
        ])));
        assert!(should_pipeline_rmeta(&s(&[
            "--json",
            "artifacts",
            "--emit",
            "dep-info,metadata=foo.rmeta,link",
        ])));
        assert!(!should_pipeline_rmeta(&s(&[
            "--json=artifacts",
            "--emit=dep-info,metadata",
        ])));
        assert!(!should_pipeline_rmeta(&s(&[
            "--emit=dep-info,metadata,link",
            "--",
            "--json=artifacts",
        ])));
        assert!(!should_pipeline_rmeta(&s(&[
            "--json=artifacts",
            "--",
            "--emit=metadata,link",
        ])));
        assert!(should_pipeline_rmeta(&s(&[
            "--json=diagnostic-rendered-ansi,artifacts",
            "--emit=dep-info,metadata,link",
            "-Z",
            "embed-metadata=no",
        ])));
        assert!(should_pipeline_rmeta(&s(&[
            "--json=artifacts",
            "--emit=dep-info,metadata,link",
            "-Zembed_metadata=false",
        ])));
        assert!(!should_pipeline_rmeta(&s(&[
            "--json=diagnostic-short",
            "--emit=metadata,link",
        ])));
    }

    #[tokio::test]
    async fn executor_emits_pipelined_metadata_during_real_rustc_build() {
        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let src = b"pub fn mul(a: i32, b: i32) -> i32 { a * b }\n";
        let src_digest = mgr
            .cas
            .put_bytes(None, false, src, Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "job_pipe",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let sandbox_str = sb.job_dir.to_string_lossy().to_string();

        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let (pm_tx, mut pm_rx) = tokio::sync::mpsc::channel(4);

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_pipe".to_string(),
                    rustc_bin: tc.rustc_bin,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "pipe_lib".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--emit=dep-info,metadata,link".to_string(),
                        "--error-format=json".to_string(),
                        "--json=artifacts".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: Some(pm_tx),
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);

        let pm = pm_rx
            .recv()
            .await
            .expect("expected PipelinedMetadataEmit for real rustc build");
        assert!(pm.metadata.rel_path.ends_with(".rmeta"));
        let line_str = String::from_utf8(pm.json_artifact_line).unwrap();
        assert!(!line_str.contains(&sandbox_str));
        let parsed: serde_json::Value = serde_json::from_str(line_str.trim()).unwrap();
        assert_eq!(parsed["$message_type"].as_str(), Some("artifact"));
        assert_eq!(parsed["emit"].as_str(), Some("metadata"));
        assert_eq!(
            parsed["artifact"].as_str(),
            Some(format!("{CANONICAL_PREFIX}/emit/{}", pm.metadata.rel_path).as_str())
        );

        let inline = pm.inline_blob.expect("small .rmeta should be inlined");
        assert_eq!(inline.digest, pm.metadata.digest);
        let (decoded_digest, decoded_bytes) =
            decode_inline_blob(inline, MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .expect("valid pipelined inline .rmeta");
        assert_eq!(decoded_digest, pm.metadata.digest);
        assert_eq!(decoded_bytes.len() as u64, pm.metadata.size_bytes);
        assert_eq!(
            blake3::hash(&decoded_bytes).to_hex().to_string(),
            pm.metadata.digest
        );
        assert!(
            res.outputs
                .iter()
                .any(|o| o.rel_path == pm.metadata.rel_path && o.digest == pm.metadata.digest)
        );
        let completed_rmeta = inline_outputs
            .iter()
            .find(|b| b.digest == pm.metadata.digest)
            .expect("Completed.inline_outputs must remain self-contained");
        let (_, completed_decoded) =
            decode_inline_blob(completed_rmeta.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                .expect("valid Completed inline .rmeta");
        assert_eq!(completed_decoded, decoded_bytes);
    }

    #[tokio::test]
    async fn executor_deduplicates_large_pipelined_rmeta_upload() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("fake-rustc-large-rmeta.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/libbig.rmeta\" 2>/dev/null\ndd if=/dev/urandom bs=1024 count=300 of=\"$out_dir/libbig.rlib\" 2>/dev/null\nprintf '{\"$message_type\":\"artifact\",\"artifact\":\"%s/libbig.rmeta\",\"emit\":\"metadata\"}\\n' \"$out_dir\" >&2\nprintf '{\"$message_type\":\"artifact\",\"artifact\":\"%s/libbig.rlib\",\"emit\":\"link\"}\\n' \"$out_dir\" >&2\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_pipe_large", &[]).unwrap();
        let emit_arg = sb.emit_dir.to_string_lossy().into_owned();
        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let (pm_tx, mut pm_rx) = tokio::sync::mpsc::channel(4);

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_pipe_large".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: vec![
                        "--emit=metadata,link".to_string(),
                        "--json=artifacts".to_string(),
                        emit_arg,
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: Some(pm_tx),
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, _) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            ExecutionOutcome::ShardCompleted { .. } => {
                panic!("expected Completed, got ShardCompleted")
            }
            ExecutionOutcome::LinkFallback { reason, .. } => {
                panic!("expected Completed, got LinkFallback: {reason}")
            }
            ExecutionOutcome::ExecutionError(e) => panic!("expected Completed, got error: {e}"),
        };
        assert_eq!(res.exit_code, 0);
        let pm = pm_rx.recv().await.expect("expected pipelined large .rmeta");
        assert!(pm.inline_blob.is_none());

        let rmeta_digest = pm.metadata.digest;
        let rlib_digest = res
            .outputs
            .iter()
            .find(|o| o.rel_path == "libbig.rlib")
            .unwrap()
            .digest
            .clone();

        let batches = uploader.batches.lock().unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].0, rmeta_digest);
        assert_eq!(batches[1].len(), 1);
        assert_eq!(batches[1][0].0, rlib_digest);
    }

    #[tokio::test]
    async fn pipelined_rmeta_above_inline_cap_streams_via_upload_pipelined_file() {
        struct PipelinedFileTrackingUploader {
            job_dir: PathBuf,
            emit_dir: PathBuf,
            pipelined_files: Mutex<Vec<(String, PathBuf, u64, Vec<u8>)>>,
        }

        #[async_trait::async_trait]
        impl OutputUploader for PipelinedFileTrackingUploader {
            async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
                panic!("unexpected upload_blob");
            }

            async fn upload_blob_entries(
                &self,
                _entries: Vec<OutputUploadEntry>,
            ) -> anyhow::Result<()> {
                Ok(())
            }

            async fn upload_pipelined_file(
                &self,
                digest: &str,
                path: PathBuf,
                size_bytes: u64,
            ) -> anyhow::Result<()> {
                assert!(
                    path.starts_with(&self.job_dir),
                    "temp pipelined file {} must live in worker-private job_dir {}",
                    path.display(),
                    self.job_dir.display()
                );
                assert!(
                    !path.starts_with(&self.emit_dir),
                    "temp pipelined file {} must not live in bwrap-mounted emit_dir {}",
                    path.display(),
                    self.emit_dir.display()
                );
                let bytes = tokio::fs::read(&path).await?;
                assert_eq!(bytes.len() as u64, size_bytes);
                let actual_digest = blake3::hash(&bytes).to_hex().to_string();
                assert_eq!(actual_digest, digest);
                self.pipelined_files.lock().unwrap().push((
                    digest.to_string(),
                    path,
                    size_bytes,
                    bytes,
                ));
                Ok(())
            }
        }

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let expected_copy_path = dir.path().join("expected-stream.rmeta");
        let script_path = dir.path().join("fake-rustc-stream-rmeta.sh");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ndd if=/dev/urandom bs=1024 count=320 of=\"$out_dir/libstream.rmeta\" 2>/dev/null\ncp \"$out_dir/libstream.rmeta\" \"{}\"\ntruncate -s $((256 * 1024 * 1024 + 1)) \"$out_dir/liboversize.rmeta\"\nprintf '{{\"$message_type\":\"artifact\",\"artifact\":\"%s/libstream.rmeta\",\"emit\":\"metadata\"}}\\n' \"$out_dir\" >&2\nprintf '{{\"$message_type\":\"artifact\",\"artifact\":\"%s/liboversize.rmeta\",\"emit\":\"metadata\"}}\\n' \"$out_dir\" >&2\n",
                expected_copy_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_pipe_stream", &[]).unwrap();
        let job_dir = sb.job_dir.clone();
        let emit_dir = sb.emit_dir.clone();
        let emit_arg = emit_dir.to_string_lossy().into_owned();
        let expected_rmeta_size = 320 * 1024u64;

        let uploader = Arc::new(PipelinedFileTrackingUploader {
            job_dir: job_dir.clone(),
            emit_dir: emit_dir.clone(),
            pipelined_files: Mutex::new(Vec::new()),
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let (pm_tx, mut pm_rx) = tokio::sync::mpsc::channel(4);

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_pipe_stream".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: vec![
                        "--emit=metadata,link".to_string(),
                        "--json=artifacts".to_string(),
                        emit_arg,
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: Some(pm_tx),
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                    post_link_bg_tx: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let res = match outcome {
            ExecutionOutcome::Completed { result, .. } => result,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(res.exit_code, 0);

        let pm = pm_rx
            .recv()
            .await
            .expect("expected pipelined event for >256 KiB .rmeta");
        assert!(pm.inline_blob.is_none());
        assert_eq!(pm.metadata.rel_path, "libstream.rmeta");
        assert_eq!(pm.metadata.size_bytes, expected_rmeta_size);
        let expected_bytes = std::fs::read(&expected_copy_path).unwrap();
        let expected_digest = blake3::hash(&expected_bytes).to_hex().to_string();
        assert_eq!(pm.metadata.digest, expected_digest);

        // Oversized (> 256 MiB) .rmeta must be rejected, so no second pipelined event arrives.
        assert!(pm_rx.recv().await.is_none());

        let recorded = uploader.pipelined_files.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, expected_digest);
        assert_eq!(recorded[0].2, expected_rmeta_size);
        assert_eq!(recorded[0].3, expected_bytes);
        assert!(
            !recorded[0].1.exists(),
            "private temp file {} must be cleaned up immediately after upload",
            recorded[0].1.display()
        );
    }

    #[test]
    fn executor_is_plugin_loader_error_detects_loader_and_ignores_compile_errors() {
        assert!(is_plugin_loader_error(
            b"error: couldn't load codegen backend /tmp/libshardc_codegen.so: file not found"
        ));
        assert!(is_plugin_loader_error(
            b"error loading codegen backend `/tmp/libshardc_codegen.dylib`"
        ));
        assert!(is_plugin_loader_error(
            b"dlopen(/tmp/libshardc_codegen.dylib, 0x0005): image not found"
        ));
        assert!(is_plugin_loader_error(
            b"libshardc_codegen.so: cannot open shared object file: No such file or directory"
        ));
        assert!(is_plugin_loader_error(
            b"undefined symbol: _ZN... in libshardc_codegen.so"
        ));
        assert!(!is_plugin_loader_error(
            b"error[E0425]: cannot find value `x` in this scope\n --> src/lib.rs:1:1\n"
        ));
        assert!(!is_plugin_loader_error(
            b"note: crate `shardc_codegen` failed type check"
        ));
    }

    #[tokio::test]
    async fn executor_sharded_sentinel_loader_compile_error_and_manifest_collection() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let plugin_path = dir.path().join("libshardc_codegen.so");
        std::fs::write(&plugin_path, b"stub").unwrap();

        // 1. Sentinel takes precedence over non-zero exit code -> ExecutionError("CGU plugin error: ...")
        let sentinel_script = dir.path().join("sentinel.sh");
        std::fs::write(
            &sentinel_script,
            "#!/bin/sh\nprintf 'ipc barrier aborted\\n' > \"$SHARDC_CGU_SENTINEL\"\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&sentinel_script, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let shard_dir_1 = TempDir::new_in(&mgr.work_dir).unwrap();
        let sb_1 = mgr.materialize("job_shard_sentinel", &[]).unwrap();
        let sentinel_1 = sb_1.job_dir.join("cgu_plugin.sentinel");
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let out_1 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_sentinel".to_string(),
                    rustc_bin: sentinel_script,
                    sandbox: sb_1,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path: plugin_path.clone(),
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: true,
                        sentinel_path: sentinel_1,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir_1.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx1,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(
            matches!(out_1, ExecutionOutcome::ExecutionError(ref msg) if msg.contains("CGU plugin error: ipc barrier aborted")),
            "expected CGU plugin error, got {out_1:?}"
        );

        // 2. Loader error on stderr -> ExecutionError("CGU plugin load error: ...")
        let loader_script = dir.path().join("loader_err.sh");
        std::fs::write(
            &loader_script,
            "#!/bin/sh\nprintf \"error: couldn't load codegen backend\\n\" >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&loader_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shard_dir_2 = TempDir::new_in(&mgr.work_dir).unwrap();
        let sb_2 = mgr.materialize("job_shard_loader", &[]).unwrap();
        let sentinel_2 = sb_2.job_dir.join("cgu_plugin.sentinel");
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let out_2 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_loader".to_string(),
                    rustc_bin: loader_script,
                    sandbox: sb_2,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path: plugin_path.clone(),
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: false,
                        sentinel_path: sentinel_2,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir_2.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx2,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(
            matches!(out_2, ExecutionOutcome::ExecutionError(ref msg) if msg.contains("CGU plugin load error:")),
            "expected CGU plugin load error, got {out_2:?}"
        );

        // 3. Genuine compile error (no sentinel, no loader error) -> Completed(exit_code != 0)
        let compile_err_script = dir.path().join("compile_err.sh");
        std::fs::write(
            &compile_err_script,
            "#!/bin/sh\nprintf 'error[E0425]: cannot find value `x`\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&compile_err_script, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let shard_dir_3 = TempDir::new_in(&mgr.work_dir).unwrap();
        let sb_3 = mgr.materialize("job_shard_compile_err", &[]).unwrap();
        let sentinel_3 = sb_3.job_dir.join("cgu_plugin.sentinel");
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let out_3 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_compile_err".to_string(),
                    rustc_bin: compile_err_script,
                    sandbox: sb_3,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path: plugin_path.clone(),
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: false,
                        sentinel_path: sentinel_3,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir_3.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx3,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(
            matches!(out_3, ExecutionOutcome::Completed { ref result, .. } if result.exit_code == 1),
            "expected Completed(exit_code=1), got {out_3:?}"
        );

        // 4. SHARD success collects shard_manifest.tsv, dedups identical blobs, and verifies -Z/-C before `--`
        let shard_ok_script = dir.path().join("shard_ok.sh");
        std::fs::write(
            &shard_ok_script,
            concat!(
                "#!/bin/sh\nset -e\n",
                "printf 'args:%s\\n' \"$*\"\n",
                "printf 'same-obj-bytes' > \"$SHARDC_CGU_SHARD_DIR/cgu_a.o\"\n",
                "printf 'same-obj-bytes' > \"$SHARDC_CGU_SHARD_DIR/cgu_b.o\"\n",
                "dd if=/dev/zero bs=1024 count=300 of=\"$SHARDC_CGU_SHARD_DIR/cgu_a.dwo\" 2>/dev/null\n",
                "printf 'VERSION\\t1\\nSHARD\\t1\\t2\\nALL_CGU\\tcgu_0\\nALL_CGU\\tcgu_a\\nALL_CGU\\tcgu_b\\n",
                "MODULE\\tcgu_a\\tcgu_a.o\\t\\tcgu_a.dwo\\n",
                "MODULE\\tcgu_b\\tcgu_b.o\\t\\t\\n' > \"$SHARDC_CGU_SHARD_DIR/shard_manifest.tsv\"\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shard_ok_script, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let shard_dir_4 = TempDir::new_in(&mgr.work_dir).unwrap();
        let sb_4 = mgr.materialize("job_shard_ok", &[]).unwrap();
        let sentinel_4 = sb_4.job_dir.join("cgu_plugin.sentinel");
        let uploader_4 = Arc::new(BatchTrackingUploader::default());
        let (_tx4, rx4) = tokio::sync::oneshot::channel();
        let out_4 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_ok".to_string(),
                    rustc_bin: shard_ok_script,
                    sandbox: sb_4,
                    normalized_args: vec!["--".to_string(), "src/lib.rs".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path,
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: true,
                        sentinel_path: sentinel_4,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir_4.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx4,
                uploader_4.clone(),
            )
            .await;
        match out_4 {
            ExecutionOutcome::ShardCompleted {
                all_cgu_names,
                artifacts,
                inline_outputs,
                env_dep_lines,
            } => {
                assert!(env_dep_lines.is_empty());
                assert_eq!(all_cgu_names, vec!["cgu_0", "cgu_a", "cgu_b"]);
                assert_eq!(artifacts.len(), 2);
                assert_eq!(artifacts[0].cgu_name, "cgu_a");
                assert!(artifacts[0].dwarf_object.is_some());
                assert_eq!(artifacts[1].cgu_name, "cgu_b");
                assert_eq!(inline_outputs.len(), 1, "identical .o blobs must dedup inline");
                let batches = uploader_4.batches.lock().unwrap();
                assert_eq!(batches.len(), 1);
                assert_eq!(batches[0].len(), 1, "large .dwo uploaded once");
            }
            other => panic!("expected ShardCompleted, got {other:?}"),
        }
    }

    #[test]
    fn executor_shard_collect_env_dep_lines_normalizes_paths_and_requires_d_file() {
        let dir = TempDir::new().unwrap();
        let emit_dir = dir.path().join("emit");
        std::fs::create_dir_all(&emit_dir).unwrap();
        let sandbox_root = "/tmp/my sandbox/job_1";

        // 1. Missing .d file -> Err
        let err = collect_shard_env_dep_lines(&emit_dir, sandbox_root).unwrap_err();
        assert!(
            err.contains("missing expected .d dep-info file"),
            "unexpected error: {err}"
        );

        // 2. Multiple .d files (sorted), space-escaped + raw sandbox paths, CRLF, and dedup
        std::fs::write(
            emit_dir.join("a.d"),
            concat!(
                "/tmp/my\\ sandbox/job_1/emit/foo.d: /tmp/my\\ sandbox/job_1/src/main.rs\n",
                "# env-dep:FOO=/tmp/my\\ sandbox/job_1/out/gen\r\n",
                "# env-dep:ABSENT\n",
                "# env-dep:RAW=/tmp/my sandbox/job_1/src/asset.txt\n",
            ),
        )
        .unwrap();
        std::fs::write(
            emit_dir.join("b.d"),
            concat!(
                "# env-dep:ABSENT\n",
                "# env-dep:SECOND=val\n",
            ),
        )
        .unwrap();
        // Non-.d files are ignored.
        std::fs::write(emit_dir.join("other.txt"), "# env-dep:IGNORED=1\n").unwrap();

        let lines = collect_shard_env_dep_lines(&emit_dir, sandbox_root).unwrap();
        assert_eq!(
            lines,
            vec![
                format!("# env-dep:FOO={CANONICAL_PREFIX}/out/gen"),
                "# env-dep:ABSENT".to_string(),
                format!("# env-dep:RAW={CANONICAL_PREFIX}/src/asset.txt"),
                "# env-dep:SECOND=val".to_string(),
            ]
        );

        // 3. Invalid UTF-8 in # env-dep: line -> Err
        std::fs::write(emit_dir.join("c.d"), b"# env-dep:BAD=\xff\xfe\n").unwrap();
        let utf8_err = collect_shard_env_dep_lines(&emit_dir, sandbox_root).unwrap_err();
        assert!(
            utf8_err.contains("non-UTF-8 # env-dep: line"),
            "unexpected utf8 error: {utf8_err}"
        );
    }

    #[tokio::test]
    async fn executor_shard_applies_remap_overrides_before_user_args_and_collects_env_deps() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let plugin_path = dir.path().join("libshardc_codegen.so");
        std::fs::write(&plugin_path, b"stub").unwrap();

        let args_record = dir.path().join("recorded_args.txt");
        let fake_rustc = dir.path().join("fake_rustc.sh");
        std::fs::write(
            &fake_rustc,
            format!(
                concat!(
                    "#!/bin/sh\nset -e\n",
                    ": > \"{args_record}\"\n",
                    "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{args_record}\"; done\n",
                    "printf 'obj-bytes' > \"$SHARDC_CGU_SHARD_DIR/cgu_1.o\"\n",
                    "printf 'VERSION\\t1\\nSHARD\\t1\\t2\\nALL_CGU\\tcgu_0\\nALL_CGU\\tcgu_1\\n",
                    "MODULE\\tcgu_1\\tcgu_1.o\\t\\t\\n' > \"$SHARDC_CGU_SHARD_DIR/shard_manifest.tsv\"\n",
                    "printf '# env-dep:OUT_DIR='\"$PWD\"'/../out/build\\n# env-dep:ONLY_LOCAL\\n' > \"$PWD/../emit/app.d\"\n",
                ),
                args_record = args_record.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_shard_remap", &[]).unwrap();
        let sb_root = sb.job_dir.to_string_lossy().to_string();
        let shard_dir = TempDir::new_in(&mgr.work_dir).unwrap();
        let sentinel_path = sb.job_dir.join("cgu_plugin.sentinel");
        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_tx, rx) = tokio::sync::oneshot::channel();

        let out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_remap".to_string(),
                    rustc_bin: fake_rustc.clone(),
                    sandbox: sb,
                    normalized_args: vec![
                        "--remap-path-prefix".to_string(),
                        "/user/from=/user/to".to_string(),
                        "--".to_string(),
                        "src/main.rs".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path: plugin_path.clone(),
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: true,
                        sentinel_path,
                        remap_overrides: vec![
                            (format!("{CANONICAL_PREFIX}/src"), "/client/src".to_string()),
                            (format!("{CANONICAL_PREFIX}/out"), "/client/out".to_string()),
                        ],
                        collect_env_deps: true,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx,
                uploader,
            )
            .await;

        match out {
            ExecutionOutcome::ShardCompleted { env_dep_lines, .. } => {
                assert_eq!(
                    env_dep_lines,
                    vec![
                        format!("# env-dep:OUT_DIR={CANONICAL_PREFIX}/src/../out/build"),
                        "# env-dep:ONLY_LOCAL".to_string(),
                    ]
                );
            }
            other => panic!("expected ShardCompleted, got {other:?}"),
        }

        let recorded: Vec<String> = std::fs::read_to_string(&args_record)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            recorded,
            vec![
                "--remap-path-prefix".to_string(),
                format!("{sb_root}={CANONICAL_PREFIX}"),
                "--remap-path-prefix".to_string(),
                format!("{sb_root}/src=/client/src"),
                "--remap-path-prefix".to_string(),
                format!("{sb_root}/out=/client/out"),
                "-Z".to_string(),
                format!("codegen-backend={}", plugin_path.display()),
                "-C".to_string(),
                "lto=off".to_string(),
                "--remap-path-prefix".to_string(),
                "/user/from=/user/to".to_string(),
                "--".to_string(),
                "src/main.rs".to_string(),
            ]
        );

        // Missing .d when collect_env_deps = true -> ExecutionError
        let fake_rustc_no_d = dir.path().join("fake_rustc_no_d.sh");
        std::fs::write(
            &fake_rustc_no_d,
            concat!(
                "#!/bin/sh\nset -e\n",
                "printf 'obj-bytes' > \"$SHARDC_CGU_SHARD_DIR/cgu_1.o\"\n",
                "printf 'VERSION\\t1\\nSHARD\\t1\\t2\\nALL_CGU\\tcgu_0\\nALL_CGU\\tcgu_1\\n",
                "MODULE\\tcgu_1\\tcgu_1.o\\t\\t\\n' > \"$SHARDC_CGU_SHARD_DIR/shard_manifest.tsv\"\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc_no_d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sb2 = mgr.materialize("job_shard_no_d", &[]).unwrap();
        let shard_dir2 = TempDir::new_in(&mgr.work_dir).unwrap();
        let sentinel2 = sb2.job_dir.join("cgu_plugin.sentinel");
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let out2 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_shard_no_d".to_string(),
                    rustc_bin: fake_rustc_no_d,
                    sandbox: sb2,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path,
                        shard_index: 1,
                        shard_total: 2,
                        inject_lto_off: false,
                        sentinel_path: sentinel2,
                        remap_overrides: Vec::new(),
                        collect_env_deps: true,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir2.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx2,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(
            matches!(out2, ExecutionOutcome::ExecutionError(ref msg) if msg.contains("missing expected .d dep-info file")),
            "expected ExecutionError for missing .d, got {out2:?}"
        );
    }

    fn build_synthetic_elf64_with_dt_needed(names: &[&str], min_size: usize) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut name_offs = Vec::with_capacity(names.len());
        for name in names {
            name_offs.push(strtab.len() as u64);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }

        let ehdr_size = 64usize;
        let phdr_size = 56usize;
        let phnum = 2usize;
        let ph_off = ehdr_size;
        let strtab_off = ph_off + phnum * phdr_size;
        let dyn_off = strtab_off + strtab.len();
        let dyn_entries = name_offs.len() + 3; // DT_STRTAB, DT_STRSZ, DT_NEEDED..., DT_NULL
        let dyn_size = dyn_entries * 16;
        let total_len = (dyn_off + dyn_size).max(min_size);

        let load_vaddr = 0x40_0000u64;
        let strtab_vaddr = load_vaddr + strtab_off as u64;

        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

        // Phdr 0: PT_LOAD covering whole buffer
        buf[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph_off + 4..ph_off + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[ph_off + 8..ph_off + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[ph_off + 16..ph_off + 24].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph_off + 24..ph_off + 32].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph_off + 32..ph_off + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph_off + 40..ph_off + 48].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph_off + 48..ph_off + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        // Phdr 1: PT_DYNAMIC
        let p1 = ph_off + phdr_size;
        let dyn_vaddr = load_vaddr + dyn_off as u64;
        buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[p1 + 4..p1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&dyn_vaddr.to_le_bytes());
        buf[p1 + 24..p1 + 32].copy_from_slice(&dyn_vaddr.to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        buf[p1 + 48..p1 + 56].copy_from_slice(&8u64.to_le_bytes());

        buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

        let mut pos = dyn_off;
        let mut write_dyn = |tag: i64, val: u64| {
            buf[pos..pos + 8].copy_from_slice(&tag.to_le_bytes());
            buf[pos + 8..pos + 16].copy_from_slice(&val.to_le_bytes());
            pos += 16;
        };
        write_dyn(5, strtab_vaddr); // DT_STRTAB
        write_dyn(10, strtab.len() as u64); // DT_STRSZ
        for off in name_offs {
            write_dyn(1, off); // DT_NEEDED
        }
        write_dyn(0, 0); // DT_NULL
        buf
    }

    #[tokio::test]
    async fn executor_worker_native_libc_verifies_dt_needed_and_records_linked_glibc() {
        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        // 1. Real tiny Rust binary compiled with LinkMode::WorkerNativeLibc:
        //    - returns Completed with DT_VERNEED-tightened linked_glibc (falling back to worker_glibc)
        //    - executable OutputFile has is_executable == true
        //    - .rmeta pipelining is suppressed (pm_rx stays empty / disconnected)
        let main_src = b"fn main() { println!(\"hello native\"); }\n";
        let main_digest = mgr
            .cas
            .put_bytes(None, false, main_src, Duration::from_secs(30))
            .unwrap();
        let sb_real = mgr
            .materialize(
                "job_native_bin",
                &[InputFile {
                    canonical_path: "src/main.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: main_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();

        let real_uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx1, cancel_rx1) = tokio::sync::oneshot::channel();
        let (pm_tx, mut pm_rx) = tokio::sync::mpsc::channel(4);
        let worker_glibc = GlibcVersion {
            major: 2,
            minor: 35,
        };
        let real_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_native_bin".to_string(),
                    rustc_bin: tc.rustc_bin,
                    sandbox: sb_real,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_bin".to_string(),
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--emit=dep-info,metadata,link".to_string(),
                        "--error-format=json".to_string(),
                        "--json=artifacts".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/main.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(60),
                    jobserver_fifo: None,
                    pipelined_tx: Some(pm_tx),
                    shard_execution: None,
                    link_mode: LinkMode::WorkerNativeLibc,
                    worker_glibc: Some(worker_glibc),
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx1,
                real_uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match real_out {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("expected Completed for real bin, got {other:?}"),
        };
        assert_eq!(res.exit_code, 0);
        let bin_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path == "demo_bin" && o.is_executable)
            .expect("expected executable demo_bin output");
        let bin_bytes = inline_outputs
            .iter()
            .find(|b| b.digest == bin_out.digest)
            .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_FILE_BYTES).unwrap().1)
            .unwrap_or_else(|| {
                real_uploader
                    .batches
                    .lock()
                    .unwrap()
                    .iter()
                    .flatten()
                    .find(|(d, _)| d == &bin_out.digest)
                    .map(|(_, data)| data.clone())
                    .expect("demo_bin blob in inline_outputs or real_uploader")
            });
        let expected_linked_glibc = crate::elf::parse_max_glibc_version(&bin_bytes)
            .ok()
            .flatten()
            .map(|(major, minor)| GlibcVersion { major, minor })
            .unwrap_or(worker_glibc);
        assert_eq!(res.linked_glibc, Some(expected_linked_glibc));
        assert!(
            matches!(
                pm_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            ".rmeta pipelining must be disabled when link_mode != None"
        );

        // 2. Synthetic large ELF (> MAX_INLINE_OUTPUT_FILE_BYTES) with disallowed DT_NEEDED
        //    returns LinkFallback and performs 0 CAS blob uploads.
        let bad_elf = build_synthetic_elf64_with_dt_needed(
            &["libc.so.6", "libssl.so.3"],
            MAX_INLINE_OUTPUT_FILE_BYTES + 1024,
        );
        let elf_src = dir.path().join("bad_elf_bin");
        std::fs::write(&elf_src, &bad_elf).unwrap();

        let fake_rustc = dir.path().join("emit_bad_elf.sh");
        std::fs::write(
            &fake_rustc,
            format!(
                "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ncp \"{}\" \"$out_dir/bad_bin\"\nchmod +x \"$out_dir/bad_bin\"\n",
                elf_src.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_bad = mgr.materialize("job_bad_elf", &[]).unwrap();
        let emit_bad = sb_bad.emit_dir.to_string_lossy().into_owned();
        let bad_uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let bad_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_bad_elf".to_string(),
                    rustc_bin: fake_rustc.clone(),
                    sandbox: sb_bad,
                    normalized_args: vec![emit_bad],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::WorkerNativeLibc,
                    worker_glibc: Some(worker_glibc),
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx2,
                bad_uploader.clone(),
            )
            .await;

        match bad_out {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(
                    reason.contains("libssl.so.3"),
                    "expected libssl.so.3 in LinkFallback reason, got {reason}"
                );
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback for disallowed DT_NEEDED, got {other:?}"),
        }
        assert!(
            bad_uploader.batches.lock().unwrap().is_empty(),
            "0 blobs must be uploaded when DT_NEEDED check rejects ELF"
        );

        // 3. Unknown worker_glibc under WorkerNativeLibc fails closed to LinkFallback with 0 uploads.
        let sb_no_glibc = mgr.materialize("job_no_glibc", &[]).unwrap();
        let emit_no_glibc = sb_no_glibc.emit_dir.to_string_lossy().into_owned();
        let no_glibc_uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx3, cancel_rx3) = tokio::sync::oneshot::channel();
        let no_glibc_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_no_glibc".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb_no_glibc,
                    normalized_args: vec![emit_no_glibc],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::WorkerNativeLibc,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx3,
                no_glibc_uploader.clone(),
            )
            .await;
        assert!(matches!(
            no_glibc_out,
            ExecutionOutcome::LinkFallback { ref reason, .. } if reason.contains("glibc")
        ));
        assert!(no_glibc_uploader.batches.lock().unwrap().is_empty());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[tokio::test]
    async fn execute_client_virtual_sysroot_links_runnable_bin_and_records_client_glibc() {
        let toolchains = discover_toolchains();
        let tc = toolchains
            .into_iter()
            .find(|t| t.lld_bin.is_some())
            .expect("at least one local rustc toolchain with lld_bin required");
        let lld_bin = tc.lld_bin.clone().unwrap();
        let lld_is_rust_lld = lld_bin.file_name().and_then(|n| n.to_str()) == Some("rust-lld");

        let bundle = crate::client::sysroot::build_client_base_sysroot(&tc.info.host_triple)
            .expect("build_client_base_sysroot");
        let linux_glibc = bundle
            .metadata
            .linux_client_glibc()
            .expect("Linux base sysroot must record client_glibc");
        let expected_client_glibc = GlibcVersion {
            major: linux_glibc.0,
            minor: linux_glibc.1,
        };

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            32 * 1024 * 1024,
            true,
        )
        .unwrap();
        let _sysroot_pin = mgr
            .tree_cache
            .put_bundle(&bundle.digest, &bundle.bytes, Duration::from_secs(60), &mgr.cas)
            .unwrap();

        let main_digest = mgr
            .cas
            .put_bytes(
                None,
                false,
                b"fn main() { println!(\"virtual-sysroot-exec-ok\"); }\n",
                Duration::from_secs(60),
            )
            .unwrap();

        let driver_sh = dir.path().join("mock-lld-driver.sh");
        let flavor_flag = if lld_is_rust_lld { "-flavor gnu" } else { "" };
        std::fs::write(
            &driver_sh,
            format!(
                r#"#!/bin/sh
set -eu
[ -n "${{SHARDC_LLD_BIN:-}}" ]
[ -n "${{SHARDC_SYSROOT_DIR:-}}" ]
[ -n "${{SHARDC_RUSTC_SYSROOT:-}}" ]
[ -n "${{SHARDC_LLD_FALLBACK_FILE:-}}" ]
case "$SHARDC_SYSROOT_DIR" in
  /evil/*) exit 99 ;;
esac
tmp_args="$SHARDC_SYSROOT_DIR/../driver_args.txt"
: > "$tmp_args"
is_pie=0
for a in "$@"; do
  case "$a" in
    -m64|-m32|-nodefaultlibs|-static-libgcc|-shared-libgcc|-fuse-ld=*|-B*) ;;
    -pie) is_pie=1 ;;
    -no-pie|-nopie|--no-pie) is_pie=0 ;;
    -Wl,*)
      rest="${{a#-Wl,}}"
      old_ifs="$IFS"
      IFS=,
      for tok in $rest; do
        if [ "$tok" = "-pie" ]; then
          is_pie=1
        else
          printf '%s\n' "$tok" >> "$tmp_args"
        fi
      done
      IFS="$old_ifs"
      ;;
    *) printf '%s\n' "$a" >> "$tmp_args" ;;
  esac
done
set -- {flavor_flag} "--sysroot=$SHARDC_SYSROOT_DIR"
if [ "$is_pie" = "1" ]; then
  set -- "$@" -pie "--dynamic-linker={pt_interp}" "$SHARDC_SYSROOT_DIR/crt/Scrt1.o" "$SHARDC_SYSROOT_DIR/crt/crti.o" "$SHARDC_SYSROOT_DIR/crt/crtbeginS.o"
else
  set -- "$@" "--dynamic-linker={pt_interp}" "$SHARDC_SYSROOT_DIR/crt/crt1.o" "$SHARDC_SYSROOT_DIR/crt/crti.o" "$SHARDC_SYSROOT_DIR/crt/crtbegin.o"
fi
while IFS= read -r line; do
  set -- "$@" "$line"
done < "$tmp_args"
set -- "$@" -L "$SHARDC_SYSROOT_DIR/lib"
if [ "$is_pie" = "1" ]; then
  set -- "$@" "$SHARDC_SYSROOT_DIR/crt/crtendS.o" "$SHARDC_SYSROOT_DIR/crt/crtn.o"
else
  set -- "$@" "$SHARDC_SYSROOT_DIR/crt/crtend.o" "$SHARDC_SYSROOT_DIR/crt/crtn.o"
fi
exec "$SHARDC_LLD_BIN" "$@"
"#,
                pt_interp = bundle
                    .metadata
                    .pt_interp
                    .as_deref()
                    .expect("Linux base sysroot must record pt_interp"),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&driver_sh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb_ok = mgr
            .materialize(
                "job_vsys_ok",
                &[
                    InputFile {
                        canonical_path: "src/main.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: main_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: bundle.digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();

        let uploader = Arc::new(BatchTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_ok".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_ok,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_vsys".to_string(),
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--emit=dep-info,metadata,link".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        "--".to_string(),
                        format!("{CANONICAL_PREFIX}/src/main.rs"),
                    ],
                    normalized_env: vec![EnvVar {
                        key: crate::worker::lld_driver::ENV_SYSROOT_DIR.to_string(),
                        value: "/evil/sysroot".to_string(),
                    }],
                    timeout: Duration::from_secs(60),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: Some(GlibcVersion {
                        major: 9,
                        minor: 99,
                    }),
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: lld_bin.clone(),
                        driver_bin: driver_sh.clone(),
                        target_triple: tc.info.host_triple.clone(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match out {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            res.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let bin_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path == "demo_vsys" && o.is_executable)
            .expect("expected executable demo_vsys output");
        let bin_bytes = inline_outputs
            .iter()
            .find(|b| b.digest == bin_out.digest)
            .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_FILE_BYTES).unwrap().1)
            .unwrap_or_else(|| {
                uploader
                    .batches
                    .lock()
                    .unwrap()
                    .iter()
                    .flatten()
                    .find(|(d, _)| d == &bin_out.digest)
                    .map(|(_, data)| data.clone())
                    .expect("demo_vsys blob in inline_outputs or uploader")
            });
        let expected_linked_glibc = crate::elf::parse_max_glibc_version(&bin_bytes)
            .ok()
            .flatten()
            .map(|(major, minor)| GlibcVersion { major, minor })
            .unwrap_or(expected_client_glibc);
        assert_eq!(res.linked_glibc, Some(expected_linked_glibc));
        assert!(
            (expected_linked_glibc.major, expected_linked_glibc.minor)
                <= (expected_client_glibc.major, expected_client_glibc.minor)
        );
        let run_bin_path = dir.path().join("demo_vsys_runnable");
        std::fs::write(&run_bin_path, bin_bytes).unwrap();
        std::fs::set_permissions(&run_bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run_out = std::process::Command::new(&run_bin_path)
            .output()
            .expect("execute linked demo_vsys");
        assert!(run_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout),
            "virtual-sysroot-exec-ok\n"
        );

        // 2. Fallback sentinel from driver turns non-zero exit into ExecutionOutcome::LinkFallback.
        let sentinel_driver = dir.path().join("sentinel-driver.sh");
        std::fs::write(
            &sentinel_driver,
            "#!/bin/sh\nprintf 'unsupported flag -static\\n' > \"$SHARDC_LLD_FALLBACK_FILE\"\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&sentinel_driver, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let sb_fb = mgr
            .materialize(
                "job_vsys_fb",
                &[
                    InputFile {
                        canonical_path: "src/main.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: main_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: bundle.digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();
        let fb_uploader = Arc::new(BatchTrackingUploader::default());
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let fb_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_fb".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_fb,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_fb".to_string(),
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/main.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(60),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: lld_bin.clone(),
                        driver_bin: sentinel_driver,
                        target_triple: tc.info.host_triple.clone(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx2,
                fb_uploader.clone(),
            )
            .await;
        match fb_out {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert_eq!(reason, "unsupported flag -static");
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback from sentinel, got {other:?}"),
        }
        assert!(fb_uploader.batches.lock().unwrap().is_empty());

        // 3. Genuine Rust compile error still returns Completed { exit_code != 0 }.
        let err_digest = mgr
            .cas
            .put_bytes(
                None,
                false,
                b"fn main() { let x: i32 = \"bad\"; }\n",
                Duration::from_secs(60),
            )
            .unwrap();
        let sb_compile_err = mgr
            .materialize(
                "job_vsys_compile_err",
                &[
                    InputFile {
                        canonical_path: "src/main.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: err_digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: bundle.digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let compile_err_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_compile_err".to_string(),
                    rustc_bin: tc.rustc_bin.clone(),
                    sandbox: sb_compile_err,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "demo_err".to_string(),
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                        format!("{CANONICAL_PREFIX}/src/main.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(60),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin,
                        driver_bin: driver_sh,
                        target_triple: tc.info.host_triple.clone(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx3,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(matches!(
            compile_err_out,
            ExecutionOutcome::Completed { ref result, .. } if result.exit_code != 0
        ));

        // 4. Missing sysroot/metadata.json returns LinkFallback before spawning rustc.
        let sb_no_meta = mgr.materialize("job_vsys_no_meta", &[]).unwrap();
        let (_tx4, rx4) = tokio::sync::oneshot::channel();
        let no_meta_out = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_no_meta".to_string(),
                    rustc_bin: tc.rustc_bin,
                    sandbox: sb_no_meta,
                    normalized_args: Vec::new(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: PathBuf::from("/usr/bin/ld.lld"),
                        driver_bin: PathBuf::from("/usr/bin/false"),
                        target_triple: tc.info.host_triple,
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx4,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        assert!(matches!(
            no_meta_out,
            ExecutionOutcome::LinkFallback { ref reason, .. }
                if reason.contains("invalid client virtual sysroot")
        ));
    }

    fn make_minimal_sysroot_bundle(
        mgr: &SandboxManager,
    ) -> (String, crate::worker::tree_cache::TreePinGuard) {
        let meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 35)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: false,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let meta_bytes = serde_json::to_vec(&meta).unwrap();
        let mut entries = vec![crate::tree_bundle::TreeEntry {
            rel_path: crate::client::sysroot::SYSROOT_METADATA_REL_PATH.to_string(),
            kind: crate::tree_bundle::TreeEntryKind::Regular {
                is_executable: false,
                data: meta_bytes,
            },
        }];
        let bundle_bytes = crate::tree_bundle::encode_tree_bundle(&mut entries).unwrap();
        let digest = blake3::hash(&bundle_bytes).to_hex().to_string();
        let pin = mgr
            .tree_cache
            .put_bundle(&digest, &bundle_bytes, Duration::from_secs(60), &mgr.cas)
            .unwrap();
        (digest, pin)
    }

    #[test]
    fn parse_lld_missing_native_libs_extracts_standard_verbatim_and_rejects_unsafe() {
        // 1. Plain stderr with trailing punctuation, duplicates, unsafe paths, and verbatim libs.
        let plain = b"\
rust-lld: error: unable to find library -lssl\n\
ld.lld: error: unable to find library -l:libcustom.so.1,\n\
ld.lld: error: unable to find library -lssl; unable to find library -lcrypto)\n\
rust-lld: error: unable to find library -l../evil\n\
rust-lld: error: unable to find library -l:dir/libbad.so\n\
rust-lld: error: unable to find library -lfoo\\bar\n\
rust-lld: error: unable to find library -l:\n\
rust-lld: error: unable to find library -l..\n\
rust-lld: error: unable to find library -l.\n\
rust-lld: error: unable to find library -l\"quoted\n\
";
        assert_eq!(
            parse_lld_missing_native_libs(plain),
            vec![
                "ssl".to_string(),
                ":libcustom.so.1".to_string(),
                "crypto".to_string(),
            ]
        );

        // 2. Cargo --error-format=json & --json=diagnostic-rendered-ansi single-line JSON with escaped \n,
        //    children diagnostics, and ANSI CSI sequences.
        let json_line = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "linking with `cc` failed: exit status: 1",
            "rendered": "\u{001b}[1;31merror\u{001b}[0m: linking with `cc` failed\n  = note: rust-lld: error: unable to find library -l\u{001b}[33mfoo\u{001b}[0m\n          rust-lld: error: unable to find library -l:libbar.so.1\r\n          rust-lld: error: unable to find library -lfoo\n",
            "children": [
                {
                    "message": "rust-lld: error: unable to find library -lbaz'",
                    "rendered": null,
                    "children": []
                },
                {
                    "message": "rust-lld: error: unable to find library -l/abs/libbad.a",
                    "rendered": null,
                    "children": []
                }
            ]
        });
        let json_stderr = format!("{json_line}\n{{malformed json\n");
        assert_eq!(
            parse_lld_missing_native_libs(json_stderr.as_bytes()),
            vec![
                "foo".to_string(),
                ":libbar.so.1".to_string(),
                "baz".to_string(),
            ]
        );

        // 3. Rejects >128-byte names and caps results at 64 entries.
        let too_long = format!("unable to find library -l{}\n", "a".repeat(129));
        let ok_128 = format!("unable to find library -l:{}\n", "b".repeat(128));
        assert!(parse_lld_missing_native_libs(too_long.as_bytes()).is_empty());
        assert_eq!(
            parse_lld_missing_native_libs(ok_128.as_bytes()),
            vec![format!(":{}", "b".repeat(128))]
        );

        let mut many = String::new();
        for i in 0..80 {
            many.push_str(&format!("rust-lld: error: unable to find library -llib{i}\n"));
        }
        let parsed_many = parse_lld_missing_native_libs(many.as_bytes());
        assert_eq!(parsed_many.len(), 64);
        assert_eq!(parsed_many[0], "lib0");
        assert_eq!(parsed_many[63], "lib63");
    }

    #[tokio::test]
    async fn executor_virtual_sysroot_missing_lib_returns_link_fallback_with_hints() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();
        let (sysroot_digest, _sysroot_pin) = make_minimal_sysroot_bundle(&mgr);

        let tc_bin = dir.path().join("tc/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();

        // 1. Cargo JSON linker failure without sentinel yields LinkFallback + missing_native_libs hints.
        let missing_lib_rustc = tc_bin.join("missing-lib-rustc.sh");
        let json_diag = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "linking with `lld-driver` failed: exit status: 1",
            "rendered": "error: linking with `lld-driver` failed: exit status: 1\n  = note: rust-lld: error: unable to find library -lfoo\n          rust-lld: error: unable to find library -l:libbar.so.1\n",
            "children": []
        })
        .to_string();
        std::fs::write(
            &missing_lib_rustc,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{}' >&2\nexit 1\n",
                json_diag.replace('\'', "'\\''")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&missing_lib_rustc, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let sb1 = mgr
            .materialize(
                "job_vsys_missing_lib",
                &[InputFile {
                    canonical_path: "sysroot".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: sysroot_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let uploader1 = Arc::new(BatchTrackingUploader::default());
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let out1 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_missing_lib".to_string(),
                    rustc_bin: missing_lib_rustc,
                    sandbox: sb1,
                    normalized_args: vec!["--crate-type".to_string(), "bin".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: PathBuf::from("/usr/bin/ld.lld"),
                        driver_bin: PathBuf::from("/usr/bin/false"),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx1,
                uploader1.clone(),
            )
            .await;
        match out1 {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(reason.contains("linking failed"), "got {reason}");
                assert_eq!(
                    missing_native_libs,
                    vec!["foo".to_string(), ":libbar.so.1".to_string()]
                );
            }
            other => panic!("expected LinkFallback with missing_native_libs, got {other:?}"),
        }
        assert!(uploader1.batches.lock().unwrap().is_empty());

        // 2. When fallback sentinel file exists, it takes precedence with empty missing_native_libs.
        let sentinel_rustc = tc_bin.join("sentinel-rustc.sh");
        std::fs::write(
            &sentinel_rustc,
            "#!/bin/sh\nprintf 'unsupported flag -static\\n' > \"$SHARDC_LLD_FALLBACK_FILE\"\nprintf 'error: linking with `cc` failed\\nrust-lld: error: unable to find library -lfoo\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&sentinel_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb2 = mgr
            .materialize(
                "job_vsys_sentinel_wins",
                &[InputFile {
                    canonical_path: "sysroot".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: sysroot_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let out2 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_vsys_sentinel_wins".to_string(),
                    rustc_bin: sentinel_rustc,
                    sandbox: sb2,
                    normalized_args: vec!["--crate-type".to_string(), "bin".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: PathBuf::from("/usr/bin/ld.lld"),
                        driver_bin: PathBuf::from("/usr/bin/false"),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx2,
                Arc::new(BatchTrackingUploader::default()),
            )
            .await;
        match out2 {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert_eq!(reason, "unsupported flag -static");
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected sentinel LinkFallback, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn executor_virtual_sysroot_dt_needed_strict_for_proc_macro_and_open_for_bin() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();
        let (sysroot_digest, _sysroot_pin) = make_minimal_sysroot_bundle(&mgr);

        let tc_bin = dir.path().join("tc/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();

        let ext_elf = build_synthetic_elf64_with_dt_needed(
            &["libc.so.6", "libssl.so.3", "libm6d2ext.so.1"],
            4096,
        );
        let os_only_elf = build_synthetic_elf64_with_dt_needed(
            &["libc.so.6", "libdl.so.2", "libpthread.so.0"],
            4096,
        );
        let corrupt_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();

        let ext_elf_path = dir.path().join("ext_elf");
        let os_elf_path = dir.path().join("os_elf");
        let corrupt_elf_path = dir.path().join("corrupt_elf");
        std::fs::write(&ext_elf_path, &ext_elf).unwrap();
        std::fs::write(&os_elf_path, &os_only_elf).unwrap();
        std::fs::write(&corrupt_elf_path, &corrupt_elf).unwrap();

        let make_emit_script = |name: &str, src_file: &Path, out_name: &str| {
            let script = tc_bin.join(name);
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\nset -e\nout_dir=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--out-dir\" ]; then out_dir=\"$a\"; break; fi\n  prev=\"$a\"\ndone\ncp \"{}\" \"$out_dir/{}\"\nchmod +x \"$out_dir/{}\"\n",
                    src_file.display(),
                    out_name,
                    out_name
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            script
        };

        let emit_ext_bin = make_emit_script("emit_ext_bin.sh", &ext_elf_path, "demo_bin");
        let emit_ext_pm = make_emit_script("emit_ext_pm.sh", &ext_elf_path, "libdemo_pm.so");
        let emit_os_pm = make_emit_script("emit_os_pm.sh", &os_elf_path, "libdemo_pm.so");
        let emit_corrupt_bin =
            make_emit_script("emit_corrupt_bin.sh", &corrupt_elf_path, "bad_bin");

        let run_case = |job_id: &str, script: PathBuf, crate_args: Vec<&str>| {
            let mgr = &mgr;
            let sysroot_digest = sysroot_digest.clone();
            let job_id = job_id.to_string();
            let mut args: Vec<String> = crate_args.into_iter().map(String::from).collect();
            args.push("--out-dir".to_string());
            args.push(format!("{CANONICAL_PREFIX}/emit"));
            async move {
                let sb = mgr
                    .materialize(
                        &job_id,
                        &[InputFile {
                            canonical_path: "sysroot".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: sysroot_digest,
                            symlink_target: String::new(),
                        }],
                    )
                    .unwrap();
                let uploader = Arc::new(BatchTrackingUploader::default());
                let (_tx, rx) = tokio::sync::oneshot::channel();
                let out = LocalProcessExecutor::new()
                    .execute(
                        ExecutionContext {
                            job_id,
                            rustc_bin: script,
                            sandbox: sb,
                            normalized_args: args,
                            normalized_env: Vec::new(),
                            timeout: Duration::from_secs(10),
                            jobserver_fifo: None,
                            pipelined_tx: None,
                            shard_execution: None,
                            link_mode: LinkMode::ClientVirtualSysroot,
                            worker_glibc: None,
                            sysroot_lld: Some(SysrootLldConfig {
                                lld_bin: PathBuf::from("/usr/bin/ld.lld"),
                                driver_bin: PathBuf::from("/usr/bin/true"),
                                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                                dsymutil_bin: None,
                            }),
                            bitcode_shard: None,
                            parallel_frontend_threads: 0,
                            cpu_slots: 1,
                            min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                            slot_control_tx: None,
                            rustdoc_test: None,
                        },
                        rx,
                        uploader.clone(),
                    )
                    .await;
                (out, uploader)
            }
        };

        // 1. bin allows external DT_NEEDED (libssl.so.3, libm6d2ext.so.1) -> Completed.
        let (out_bin, _) = run_case(
            "job_dt_bin",
            emit_ext_bin.clone(),
            vec!["--crate-type", "bin"],
        )
        .await;
        match out_bin {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert_eq!(
                    result.linked_glibc,
                    Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    })
                );
                assert!(result.outputs.iter().any(|o| o.rel_path == "demo_bin"));
            }
            other => panic!("expected Completed for bin with external DT_NEEDED, got {other:?}"),
        }

        // 2. proc-macro rejects external DT_NEEDED -> LinkFallback with 0 uploads.
        let (out_pm_ext, up_pm_ext) = run_case(
            "job_dt_pm_ext",
            emit_ext_pm,
            vec!["--crate-type", "proc-macro"],
        )
        .await;
        match out_pm_ext {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(reason.contains("disallowed DT_NEEDED"), "got {reason}");
                assert!(reason.contains("libssl.so.3"), "got {reason}");
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback for proc-macro external DT_NEEDED, got {other:?}"),
        }
        assert!(up_pm_ext.batches.lock().unwrap().is_empty());

        // 3. proc-macro allows standard OS runtime DT_NEEDED -> Completed.
        let (out_pm_os, _) = run_case(
            "job_dt_pm_os",
            emit_os_pm,
            vec!["--crate-type=proc-macro"],
        )
        .await;
        assert!(
            matches!(out_pm_os, ExecutionOutcome::Completed { ref result, .. } if result.exit_code == 0),
            "expected Completed for proc-macro with OS runtime DT_NEEDED, got {out_pm_os:?}"
        );

        // 4. --crate-type proc-macro --test is a test binary, so external DT_NEEDED is allowed.
        let (out_pm_test, _) = run_case(
            "job_dt_pm_test",
            emit_ext_bin,
            vec!["--crate-type", "proc-macro", "--test"],
        )
        .await;
        assert!(
            matches!(out_pm_test, ExecutionOutcome::Completed { ref result, .. } if result.exit_code == 0),
            "expected Completed for proc-macro --test harness, got {out_pm_test:?}"
        );

        // 5. Corrupt ELF in bin still fails sanity check -> LinkFallback with 0 uploads.
        let (out_corrupt, up_corrupt) = run_case(
            "job_dt_corrupt_bin",
            emit_corrupt_bin,
            vec!["--crate-type", "bin"],
        )
        .await;
        match out_corrupt {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(
                    reason.contains("failed to parse ELF DT_NEEDED"),
                    "got {reason}"
                );
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback for corrupt ELF bin, got {other:?}"),
        }
        assert!(up_corrupt.batches.lock().unwrap().is_empty());
    }

    #[derive(Default)]
    struct EntryTrackingUploader {
        batches: Mutex<Vec<Vec<OutputUploadEntry>>>,
    }

    #[async_trait::async_trait]
    impl OutputUploader for EntryTrackingUploader {
        async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
            panic!("LocalProcessExecutor should call upload_blob_entries instead of upload_blob");
        }

        async fn upload_blobs(&self, _blobs: Vec<(String, Vec<u8>)>) -> anyhow::Result<()> {
            panic!("LocalProcessExecutor should call upload_blob_entries instead of upload_blobs");
        }

        async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
            self.batches.lock().unwrap().push(entries);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_large_output_uses_file_backed_upload_entry() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("emit-large-and-dep.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nset -e\nfor a in \"$@\"; do out_dir=\"$a\"; done\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/big.rlib\" 2>/dev/null\nprintf 'dep: %s/src/lib.rs\\n' \"$(dirname \"$out_dir\")\" > \"$out_dir/big.d\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_large_file_entry", &[]).unwrap();
        let emit_arg = sb.emit_dir.to_string_lossy().into_owned();
        let expected_big_path = sb.emit_dir.join("big.rlib");
        let uploader = Arc::new(EntryTrackingUploader::default());
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_large_file_entry".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb,
                    normalized_args: vec![emit_arg],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader.clone(),
            )
            .await;

        let (res, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.outputs.len(), 2);

        let expected_d_digest = blake3::hash(b"dep: /__shardc__/src/lib.rs\n")
            .to_hex()
            .to_string();
        assert_eq!(inline_outputs.len(), 1);
        assert_eq!(inline_outputs[0].digest, expected_d_digest);

        let expected_big_size = 300 * 1024u64;
        let expected_big_digest = blake3::hash(&vec![0u8; expected_big_size as usize])
            .to_hex()
            .to_string();

        let batches = uploader.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].digest, expected_big_digest);
        match &batches[0][0].payload {
            OutputUploadPayload::File { path, size_bytes } => {
                assert_eq!(path, &expected_big_path);
                assert_eq!(*size_bytes, expected_big_size);
            }
            other => panic!("expected OutputUploadPayload::File, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn executor_large_client_virtual_sysroot_elf_allows_non_os_dt_needed() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();
        let (sysroot_digest, _sysroot_pin) = make_minimal_sysroot_bundle(&mgr);

        let ext_elf = build_synthetic_elf64_with_dt_needed(
            &["libc.so.6", "libssl.so.3"],
            MAX_INLINE_OUTPUT_FILE_BYTES + 4096,
        );
        let expected_digest = blake3::hash(&ext_elf).to_hex().to_string();
        let expected_size = ext_elf.len() as u64;

        let ext_elf_path = dir.path().join("large_ext_elf");
        std::fs::write(&ext_elf_path, &ext_elf).unwrap();

        let script_path = dir.path().join("emit_large_elf.sh");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nset -e\nout_dir=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--out-dir\" ]; then out_dir=\"$a\"; break; fi\n  prev=\"$a\"\ndone\ncp \"{}\" \"$out_dir/large_bin\"\nchmod +x \"$out_dir/large_bin\"\n",
                ext_elf_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 1. ClientVirtualSysroot non-proc-macro bin allows non-OS DT_NEEDED and streams via File.
        let sb_vsys = mgr
            .materialize(
                "job_large_elf_vsys",
                &[InputFile {
                    canonical_path: "sysroot".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: sysroot_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let expected_out_path = sb_vsys.emit_dir.join("large_bin");
        let uploader_vsys = Arc::new(EntryTrackingUploader::default());
        let (_cancel_tx1, cancel_rx1) = tokio::sync::oneshot::channel();
        let out_vsys = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_large_elf_vsys".to_string(),
                    rustc_bin: script_path.clone(),
                    sandbox: sb_vsys,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: PathBuf::from("/usr/bin/ld.lld"),
                        driver_bin: PathBuf::from("/usr/bin/true"),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx1,
                uploader_vsys.clone(),
            )
            .await;

        match out_vsys {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                assert!(inline_outputs.is_empty());
                assert_eq!(result.outputs.len(), 1);
                assert_eq!(result.outputs[0].digest, expected_digest);
                assert_eq!(result.outputs[0].size_bytes, expected_size);
                assert!(result.outputs[0].is_executable);
            }
            other => panic!("expected Completed under ClientVirtualSysroot, got {other:?}"),
        }
        {
            let batches = uploader_vsys.batches.lock().unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].len(), 1);
            assert_eq!(batches[0][0].digest, expected_digest);
            match &batches[0][0].payload {
                OutputUploadPayload::File { path, size_bytes } => {
                    assert_eq!(path, &expected_out_path);
                    assert_eq!(*size_bytes, expected_size);
                }
                other => panic!("expected OutputUploadPayload::File, got {other:?}"),
            }
        }

        // 2. WorkerNativeLibc rejects the same large ELF citing libssl.so.3 with 0 uploads.
        let sb_native = mgr.materialize("job_large_elf_native", &[]).unwrap();
        let uploader_native = Arc::new(EntryTrackingUploader::default());
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let out_native = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_large_elf_native".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb_native,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::WorkerNativeLibc,
                    worker_glibc: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx2,
                uploader_native.clone(),
            )
            .await;

        match out_native {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(
                    reason.contains("libssl.so.3"),
                    "expected libssl.so.3 in LinkFallback reason, got {reason}"
                );
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback under WorkerNativeLibc, got {other:?}"),
        }
        assert!(uploader_native.batches.lock().unwrap().is_empty());
    }

    struct TrackingLiveUploader {
        overlapped: bool,
        sync_batches: Mutex<Vec<Vec<OutputUploadEntry>>>,
        live_batches: Mutex<Vec<Vec<OutputUploadEntry>>>,
    }

    impl TrackingLiveUploader {
        fn new(overlapped: bool) -> Self {
            Self {
                overlapped,
                sync_batches: Mutex::new(Vec::new()),
                live_batches: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl OutputUploader for TrackingLiveUploader {
        async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
            panic!("LocalProcessExecutor should not call upload_blob directly");
        }

        async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
            self.sync_batches.lock().unwrap().push(entries);
            Ok(())
        }

        fn supports_overlapped_upload(&self) -> bool {
            self.overlapped
        }

        async fn upload_blob_entries_live(
            &self,
            entries: Vec<OutputUploadEntry>,
        ) -> anyhow::Result<()> {
            self.live_batches.lock().unwrap().push(entries);
            Ok(())
        }
    }

    #[tokio::test]
    async fn executor_routes_main_outputs_to_live_uploader_only_when_supported() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("emit-rmeta-and-rlib.sh");
        std::fs::write(
            &script_path,
            "#!/bin/sh\nset -e\nout_dir=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--out-dir\" ]; then out_dir=\"$a\"; break; fi\n  prev=\"$a\"\ndone\ndd if=/dev/zero bs=1024 count=300 of=\"$out_dir/libfoo.rmeta\" 2>/dev/null\nprintf '{\"$message_type\":\"artifact\",\"artifact\":\"%s/libfoo.rmeta\",\"emit\":\"metadata\"}\\n' \"$out_dir\" >&2\ndd if=/dev/zero bs=1024 count=310 of=\"$out_dir/libfoo.rlib\" 2>/dev/null\n",
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let expected_rmeta_digest = blake3::hash(&vec![0u8; 300 * 1024]).to_hex().to_string();
        let expected_rlib_digest = blake3::hash(&vec![0u8; 310 * 1024]).to_hex().to_string();

        // 1. supports_overlapped_upload() == true: pipelined .rmeta uses upload_blob_entries,
        //    while main outputs use upload_blob_entries_live.
        let sb_live = mgr.materialize("job_live_route_true", &[]).unwrap();
        let emit_live = sb_live.emit_dir.to_string_lossy().into_owned();
        let (pipe_tx, mut pipe_rx) = tokio::sync::mpsc::channel(4);
        let up_live = Arc::new(TrackingLiveUploader::new(true));
        let (_cancel_tx1, cancel_rx1) = tokio::sync::oneshot::channel();
        let out_live = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_live_route_true".to_string(),
                    rustc_bin: script_path.clone(),
                    sandbox: sb_live,
                    normalized_args: vec![
                        "--json=artifacts".to_string(),
                        "--emit=metadata,link".to_string(),
                        "--out-dir".to_string(),
                        emit_live,
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: Some(pipe_tx),
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx1,
                up_live.clone(),
            )
            .await;

        assert!(matches!(out_live, ExecutionOutcome::Completed { .. }));
        let pm = pipe_rx
            .recv()
            .await
            .expect("expected pipelined metadata emit");
        assert_eq!(pm.metadata.digest, expected_rmeta_digest);

        {
            let sync = up_live.sync_batches.lock().unwrap();
            assert_eq!(sync.len(), 1);
            assert_eq!(sync[0].len(), 1);
            assert_eq!(sync[0][0].digest, expected_rmeta_digest);

            let live = up_live.live_batches.lock().unwrap();
            assert_eq!(live.len(), 1);
            assert_eq!(live[0].len(), 1);
            assert_eq!(live[0][0].digest, expected_rlib_digest);
        }

        // 2. supports_overlapped_upload() == false: main outputs use upload_blob_entries.
        let sb_sync = mgr.materialize("job_live_route_false", &[]).unwrap();
        let emit_sync = sb_sync.emit_dir.to_string_lossy().into_owned();
        let up_sync = Arc::new(TrackingLiveUploader::new(false));
        let (_cancel_tx2, cancel_rx2) = tokio::sync::oneshot::channel();
        let out_sync = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_live_route_false".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb_sync,
                    normalized_args: vec![
                        "--emit=metadata,link".to_string(),
                        "--out-dir".to_string(),
                        emit_sync,
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx2,
                up_sync.clone(),
            )
            .await;

        assert!(matches!(out_sync, ExecutionOutcome::Completed { .. }));
        assert!(up_sync.live_batches.lock().unwrap().is_empty());
        let sync_batches = up_sync.sync_batches.lock().unwrap();
        assert_eq!(sync_batches.len(), 1);
        let digests: HashSet<&str> = sync_batches[0].iter().map(|e| e.digest.as_str()).collect();
        assert!(digests.contains(expected_rmeta_digest.as_str()));
        assert!(digests.contains(expected_rlib_digest.as_str()));
    }

    #[test]
    fn rewrite_args_for_bitcode_shard0_and_stderr_filter_and_member_matching() {
        // 1a. --emit= append + default codegen-units=16 spliced before "--".
        let args_with_emit = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--".to_string(),
            "src/lib.rs".to_string(),
        ];
        let (rewritten, orig_bc) = rewrite_args_for_bitcode_shard0(&args_with_emit, 0);
        assert!(!orig_bc);
        assert_eq!(
            rewritten,
            vec![
                "--crate-type",
                "rlib",
                "--emit=dep-info,metadata,link,llvm-bc",
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
                "-C",
                "codegen-units=16",
                "--",
                "src/lib.rs",
            ]
        );

        // 1b. No --emit token injects --emit=llvm-bc,link; explicit codegen_units omits codegen-units=16.
        let args_no_emit = vec!["--crate-type".to_string(), "rlib".to_string()];
        let (rewritten_no_emit, orig_bc_no_emit) =
            rewrite_args_for_bitcode_shard0(&args_no_emit, 4);
        assert!(!orig_bc_no_emit);
        assert_eq!(
            rewritten_no_emit,
            vec![
                "--crate-type",
                "rlib",
                "--emit=llvm-bc,link",
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
            ]
        );

        // 1c. Space-separated --emit with llvm-bc=path sets original_requested_llvm_bc = true.
        let args_orig_bc = vec![
            "--emit".to_string(),
            "llvm-bc=custom.bc,link".to_string(),
            "src/lib.rs".to_string(),
        ];
        let (rewritten_orig_bc, orig_bc_true) = rewrite_args_for_bitcode_shard0(&args_orig_bc, 8);
        assert!(orig_bc_true);
        assert_eq!(rewritten_orig_bc[1], "llvm-bc=custom.bc,link");

        // 2. filter_synthetic_llvm_bc_stderr drops only $message_type=="artifact" && emit=="llvm-bc",
        // preserving real diagnostics, non-llvm-bc artifacts, trailing newlines, and non-UTF-8 bytes.
        let mut raw_stderr = Vec::new();
        raw_stderr.extend_from_slice(
            br#"{"$message_type":"artifact","artifact":"/__shardc__/emit/libfoo.rmeta","emit":"metadata"}
{"$message_type":"artifact","artifact":"/__shardc__/emit/foo.cgu.0.rcgu.bc","emit":"llvm-bc"}
{"$message_type":"diagnostic","message":"unused variable","level":"warning"}
"#,
        );
        raw_stderr.extend_from_slice(b"non-utf8-\xff-line\n");
        raw_stderr.extend_from_slice(
            br#"{"$message_type":"artifact","artifact":"/__shardc__/emit/libfoo.rlib","emit":"link"}"#,
        );
        let filtered = filter_synthetic_llvm_bc_stderr(&raw_stderr);
        let mut expected = Vec::new();
        expected.extend_from_slice(
            br#"{"$message_type":"artifact","artifact":"/__shardc__/emit/libfoo.rmeta","emit":"metadata"}
{"$message_type":"diagnostic","message":"unused variable","level":"warning"}
"#,
        );
        expected.extend_from_slice(b"non-utf8-\xff-line\n");
        expected.extend_from_slice(
            br#"{"$message_type":"artifact","artifact":"/__shardc__/emit/libfoo.rlib","emit":"link"}"#,
        );
        assert_eq!(filtered, expected);

        // 3. match_rlib_member_to_cgu exact / lib-stripped / suffix-without-crate / unique-suffix.
        let mut compiled = HashMap::new();
        let exact_p = PathBuf::from("/tmp/exact.o");
        let libstrip_p = PathBuf::from("/tmp/libstrip.o");
        let no_extra_p = PathBuf::from("/tmp/no_extra.o");
        let unique_suffix_p = PathBuf::from("/tmp/unique_suffix.o");
        let ambig_a_p = PathBuf::from("/tmp/ambig_a.o");
        let ambig_b_p = PathBuf::from("/tmp/ambig_b.o");
        compiled.insert("exact_mod.exact_mod.111-cgu.0.rcgu".to_string(), exact_p.clone());
        compiled.insert("rich.rich.222-cgu.0.rcgu".to_string(), libstrip_p.clone());
        compiled.insert("foo.333-cgu.0.rcgu".to_string(), no_extra_p.clone());
        compiled.insert("other.444-cgu.0.rcgu".to_string(), unique_suffix_p.clone());
        compiled.insert("a.555-cgu.0.rcgu".to_string(), ambig_a_p);
        compiled.insert("b.555-cgu.0.rcgu".to_string(), ambig_b_p);

        assert_eq!(
            match_rlib_member_to_cgu("exact_mod.exact_mod.111-cgu.0.rcgu.o", &compiled),
            Some(&exact_p)
        );
        assert_eq!(
            match_rlib_member_to_cgu("librich.rich.222-cgu.0.rcgu.o", &compiled),
            Some(&libstrip_p)
        );
        assert_eq!(
            match_rlib_member_to_cgu("libfoo.foo.333-cgu.0.rcgu.o", &compiled),
            Some(&no_extra_p)
        );
        assert_eq!(
            match_rlib_member_to_cgu("renamed.444-cgu.0.rcgu.o", &compiled),
            Some(&unique_suffix_p)
        );
        assert_eq!(
            match_rlib_member_to_cgu("missing.555-cgu.0.rcgu.o", &compiled),
            None
        );
        assert_eq!(
            match_rlib_member_to_cgu("lib.rmeta", &compiled),
            None
        );
    }

    #[tokio::test]
    async fn executor_bitcode_lld_error_sentinel_returns_execution_error_not_link_fallback() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();

        let tc_bin_dir = dir.path().join("toolchain").join("bin");
        std::fs::create_dir_all(&tc_bin_dir).unwrap();
        let fake_rustc = tc_bin_dir.join("rustc");
        std::fs::write(
            &fake_rustc,
            concat!(
                "#!/bin/sh\n",
                "printf 'swap IPC failed\\n' > \"$SHARDC_LLD_BITCODE_ERROR_FILE\"\n",
                "printf 'fallback sentinel should be ignored\\n' > \"$SHARDC_LLD_FALLBACK_FILE\"\n",
                "printf 'error: linking with `shardc-lld-driver` failed: exit status: 3\\n' >&2\n",
                "exit 1\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_bc_lld_err_sentinel", &[]).unwrap();
        let sysroot_dir = sb.job_dir.join("sysroot");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        let meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 31)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: true,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let (emit_tx, _emit_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_result_tx, result_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let uploader = Arc::new(MockUploader::default());

        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_bc_lld_err_sentinel".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "src/main.rs".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: dir.path().join("rust-lld"),
                        driver_bin: dir.path().join("shardc-lld-driver"),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: Some(BitcodeShardExecutionConfig {
                        parent_job_id: "job_bc_lld_err_sentinel".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_lib_path: dir.path().join("libLLVM.so"),
                        llvm_ar_bin: None,
                        codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec {
                            embed_bitcode: false,
                            ..Default::default()
                        },
                        explicit_codegen_units: 4,
                        emit_tx,
                        result_rx,
                    }),
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        match outcome {
            ExecutionOutcome::ExecutionError(msg) => {
                assert!(
                    msg.contains("bitcode lld swap failed") && msg.contains("swap IPC failed"),
                    "unexpected ExecutionError message: {msg}"
                );
            }
            other => panic!("expected ExecutionError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn vanished_transient_rcgu_bc_is_ignored_cleanly() {
        let dir = TempDir::new().unwrap();
        let missing_bc = dir.path().join("bin.allocator_shim.rcgu.bc");
        let (emit_tx, _emit_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_result_tx, result_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_bc_path_tx, bc_path_rx) = tokio::sync::mpsc::unbounded_channel();
        let watcher_stop = Arc::new(AtomicBool::new(false));
        let mut drv = BitcodeDriverState {
            bc_cfg: BitcodeShardExecutionConfig {
                parent_job_id: "job_vanished".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_lib_path: dir.path().join("libLLVM.so"),
                llvm_ar_bin: None,
                codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec {
                    embed_bitcode: false,
                    ..Default::default()
                },
                explicit_codegen_units: 4,
                emit_tx,
                result_rx,
            },
            bc_obj_dir: dir.path().join("objs"),
            emit_dir: dir.path().to_path_buf(),
            sandbox_mode: WorkerSandboxMode::None,
            timeout: Duration::from_secs(30),
            watcher_stop: Arc::clone(&watcher_stop),
            _watcher_stop_guard: WatcherStopGuard(watcher_stop),
            watcher_handle: None,
            bc_path_rx,
            pending_remote: HashSet::new(),
            bc_paths_by_cgu: HashMap::new(),
            compiled_objs: HashMap::new(),
            bg_tasks: tokio::task::JoinSet::new(),
            bc_rx_closed: false,
            result_rx_closed: false,
            emitted_any: Arc::new(AtomicBool::new(false)),
            cgu_read_sem: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_BITCODE_CGU_READS,
            )),
        };

        let cgu_emit = "bin.allocator_shim.rcgu".to_string();
        drv.pending_remote.insert(cgu_emit.clone());
        drv.bc_paths_by_cgu
            .insert(cgu_emit.clone(), missing_bc.clone());
        let uploader: Arc<dyn OutputUploader> = Arc::new(MockUploader::default());
        spawn_emit_cgu(
            &mut drv.bg_tasks,
            drv.bc_cfg.parent_job_id.clone(),
            cgu_emit.clone(),
            missing_bc.clone(),
            drv.emit_dir.clone(),
            drv.bc_cfg.emit_tx.clone(),
            Arc::clone(&uploader),
            Arc::clone(&drv.emitted_any),
            Arc::clone(&drv.cgu_read_sem),
        );
        let outcome = drv
            .bg_tasks
            .join_next()
            .await
            .expect("emit task")
            .expect("join ok");
        assert!(
            matches!(&outcome, CguBgOutcome::Vanished(id) if id == &cgu_emit),
            "expected Vanished from spawn_emit_cgu"
        );
        handle_cgu_bg_outcome(&mut drv, outcome).expect("Vanished should return Ok");
        assert!(!drv.pending_remote.contains(&cgu_emit));
        assert!(!drv.bc_paths_by_cgu.contains_key(&cgu_emit));

        let cgu_local = "bin.allocator_shim_local.rcgu".to_string();
        drv.pending_remote.insert(cgu_local.clone());
        drv.bc_paths_by_cgu
            .insert(cgu_local.clone(), missing_bc.clone());
        spawn_local_compile(
            &mut drv.bg_tasks,
            cgu_local.clone(),
            missing_bc,
            drv.emit_dir.clone(),
            drv.bc_cfg.llvm_lib_path.clone(),
            drv.bc_cfg.codegen_spec.clone(),
            drv.bc_obj_dir.clone(),
            drv.sandbox_mode.clone(),
            drv.timeout,
            Arc::clone(&drv.cgu_read_sem),
            drv.bc_cfg.target_triple.clone(),
        );
        let outcome = drv
            .bg_tasks
            .join_next()
            .await
            .expect("local task")
            .expect("join ok");
        assert!(
            matches!(&outcome, CguBgOutcome::Vanished(id) if id == &cgu_local),
            "expected Vanished from spawn_local_compile"
        );
        handle_cgu_bg_outcome(&mut drv, outcome).expect("Vanished should return Ok");
        assert!(!drv.pending_remote.contains(&cgu_local));
        assert!(!drv.bc_paths_by_cgu.contains_key(&cgu_local));
    }

    #[tokio::test]
    async fn execute_injects_z_threads_when_enabled_and_skips_when_zero_or_cgu_sharded() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            8 * 1024 * 1024,
            true,
        )
        .unwrap();

        let script_path = dir.path().join("print_argv.sh");
        std::fs::write(
            &script_path,
            concat!(
                "#!/bin/sh\n",
                "for a in \"$@\"; do printf 'ARG:%s\\n' \"$a\" >&2; done\n",
                "if [ -n \"${SHARDC_CGU_MODE:-}\" ]; then exit 1; fi\n",
                "exit 0\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let extract_argv = |stderr: &[u8]| -> Vec<String> {
            String::from_utf8_lossy(stderr)
                .lines()
                .filter_map(|line| line.strip_prefix("ARG:").map(ToString::to_string))
                .collect()
        };
        let has_z_threads = |argv: &[String], threads: u32| -> bool {
            let expected = format!("threads={threads}");
            argv.windows(2)
                .any(|pair| pair[0] == "-Z" && pair[1] == expected)
        };

        let original_args = vec![
            "--crate-name".to_string(),
            "demo".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--".to_string(),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ];

        // 1. Normal execution with parallel_frontend_threads == 4 injects `-Z threads=4` before expanded_args.
        let sb_normal = mgr.materialize("job_z_threads_normal", &[]).unwrap();
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let out_normal = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_z_threads_normal".to_string(),
                    rustc_bin: script_path.clone(),
                    sandbox: sb_normal,
                    normalized_args: original_args.clone(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 4,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx1,
                Arc::new(MockUploader::default()),
            )
            .await;
        let argv_normal = match out_normal {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                extract_argv(&result.stderr)
            }
            other => panic!("expected Completed for normal job, got {other:?}"),
        };
        assert!(
            has_z_threads(&argv_normal, 4),
            "expected `-Z threads=4` in normal argv: {argv_normal:?}"
        );
        let z_pos = argv_normal
            .windows(2)
            .position(|pair| pair[0] == "-Z" && pair[1] == "threads=4")
            .unwrap();
        let crate_pos = argv_normal
            .iter()
            .position(|arg| arg == "--crate-name")
            .unwrap();
        assert!(z_pos < crate_pos);

        // 2. Bitcode Shard 0 with parallel_frontend_threads == 4 also injects `-Z threads=4`.
        let sb_bc = mgr.materialize("job_z_threads_bitcode", &[]).unwrap();
        let (emit_tx, _emit_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_res_tx, result_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let out_bc = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_z_threads_bitcode".to_string(),
                    rustc_bin: script_path.clone(),
                    sandbox: sb_bc,
                    normalized_args: original_args.clone(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: Some(BitcodeShardExecutionConfig {
                        parent_job_id: "job_z_threads_bitcode".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_lib_path: dir.path().join("libLLVM.so"),
                        llvm_ar_bin: None,
                        codegen_spec: crate::worker::bitcode::BitcodeCodeGenSpec {
                            embed_bitcode: false,
                            ..Default::default()
                        },
                        explicit_codegen_units: 4,
                        emit_tx,
                        result_rx,
                    }),
                    parallel_frontend_threads: 4,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx2,
                Arc::new(MockUploader::default()),
            )
            .await;
        let argv_bc = match out_bc {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                extract_argv(&result.stderr)
            }
            other => panic!("expected Completed for bitcode Shard 0 job, got {other:?}"),
        };
        assert!(
            has_z_threads(&argv_bc, 4),
            "expected `-Z threads=4` in bitcode Shard 0 argv: {argv_bc:?}"
        );

        // 3. parallel_frontend_threads == 0 omits `-Z threads`.
        let sb_zero = mgr.materialize("job_z_threads_zero", &[]).unwrap();
        let (_tx3, rx3) = tokio::sync::oneshot::channel();
        let out_zero = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_z_threads_zero".to_string(),
                    rustc_bin: script_path.clone(),
                    sandbox: sb_zero,
                    normalized_args: original_args.clone(),
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx3,
                Arc::new(MockUploader::default()),
            )
            .await;
        let argv_zero = match out_zero {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                extract_argv(&result.stderr)
            }
            other => panic!("expected Completed for zero threads job, got {other:?}"),
        };
        assert!(
            !argv_zero.iter().any(|arg| arg.contains("threads=")),
            "did not expect `-Z threads` when parallel_frontend_threads == 0: {argv_zero:?}"
        );

        // 4. shard_execution.is_some() omits `-Z threads` even when parallel_frontend_threads == 4.
        let sb_shard = mgr.materialize("job_z_threads_cgu_shard", &[]).unwrap();
        let shard_dir = TempDir::new_in(&mgr.work_dir).unwrap();
        let sentinel = sb_shard.job_dir.join("cgu_plugin.sentinel");
        let (_tx4, rx4) = tokio::sync::oneshot::channel();
        let out_shard = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_z_threads_cgu_shard".to_string(),
                    rustc_bin: script_path,
                    sandbox: sb_shard,
                    normalized_args: original_args,
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: Some(ShardExecutionConfig {
                        plugin_path: dir.path().join("libshardc_codegen.so"),
                        shard_index: 0,
                        shard_total: 2,
                        inject_lto_off: true,
                        sentinel_path: sentinel,
                        remap_overrides: Vec::new(),
                        collect_env_deps: false,
                        role: ShardExecutionRole::Shard {
                            shard_dir: shard_dir.path().to_path_buf(),
                        },
                    }),
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 4,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx4,
                Arc::new(MockUploader::default()),
            )
            .await;
        let argv_shard = match out_shard {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 1);
                extract_argv(&result.stderr)
            }
            other => panic!("expected Completed for CGU shard job, got {other:?}"),
        };
        assert!(
            !argv_shard.iter().any(|arg| arg.contains("threads=")),
            "did not expect `-Z threads` when shard_execution is Some: {argv_shard:?}"
        );
    }

    #[tokio::test]
    async fn bitcode_lld_swap_rejects_escaping_paths_and_symlinks_and_rewrites_linux_ns_paths() {
        let dir = TempDir::new().unwrap();
        let emit_dir = dir.path().join("emit");
        let tmp_dir = dir.path().join("tmp");
        let bc_obj_dir = dir.path().join("bc_objs");
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::create_dir_all(&bc_obj_dir).unwrap();

        let llvm_lib_path = dir.path().join("libLLVM.so");
        let spec = crate::worker::bitcode::BitcodeCodeGenSpec {
            embed_bitcode: false,
            ..Default::default()
        };

        // 1. Paths outside emit/tmp roots are rejected.
        for bad_path in [
            "/etc/passwd".to_string(),
            format!("{CANONICAL_PREFIX}/emit/../etc/passwd"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ] {
            let err = build_bitcode_lld_swap_replacements(
                vec![bad_path],
                &HashMap::new(),
                &emit_dir,
                &tmp_dir,
                &bc_obj_dir,
                &llvm_lib_path,
                &spec,
                true,
                &WorkerSandboxMode::None,
                Duration::from_secs(10),
                Some("x86_64-unknown-linux-gnu"),
            )
            .await
            .unwrap_err();
            assert!(
                err.to_string().contains("escapes emit/tmp roots"),
                "expected escape rejection, got {err:#}"
            );
        }

        // 2. Symlink inside emit_dir is rejected by safe_fs::open_confined_regular_file.
        #[cfg(unix)]
        {
            let sym_path = emit_dir.join("sym.rcgu.o");
            std::os::unix::fs::symlink("/etc/passwd", &sym_path).unwrap();
            let err = build_bitcode_lld_swap_replacements(
                vec![format!("{CANONICAL_PREFIX}/emit/sym.rcgu.o")],
                &HashMap::new(),
                &emit_dir,
                &tmp_dir,
                &bc_obj_dir,
                &llvm_lib_path,
                &spec,
                true,
                &WorkerSandboxMode::None,
                Duration::from_secs(10),
                Some("x86_64-unknown-linux-gnu"),
            )
            .await
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("failed reading bitcode object"),
                "expected confined read rejection on symlink, got {err:#}"
            );
        }

        // 3. Matched CGU uses elf_path.file_name() without re-reading matched .o from disk.
        let mut compiled_objs = HashMap::new();
        compiled_objs.insert(
            "matched_crate.11111111-cgu.0.rcgu".to_string(),
            bc_obj_dir.join("matched_cgu_compiled.o"), // intentionally absent on disk
        );
        let matched_key = format!("{CANONICAL_PREFIX}/emit/matched_crate.11111111-cgu.0.rcgu.o");
        let matched_rep = build_bitcode_lld_swap_replacements(
            vec![matched_key.clone()],
            &compiled_objs,
            &emit_dir,
            &tmp_dir,
            &bc_obj_dir,
            &llvm_lib_path,
            &spec,
            true,
            &WorkerSandboxMode::None,
            Duration::from_secs(10),
            Some("x86_64-unknown-linux-gnu"),
        )
        .await
        .expect("matched CGU should succeed without reading .o from disk");
        assert_eq!(
            matched_rep.get(&matched_key).map(String::as_str),
            Some("/__shardc__/bc_objs/matched_cgu_compiled.o")
        );

        // 4. Unmatched shim in tmp_dir compiles to /__shardc__/bc_objs/shim-0.o on Linux.
        #[cfg(target_os = "linux")]
        {
            let tc = crate::worker::toolchain::discover_toolchains()
                .into_iter()
                .find(|t| t.llvm_lib_path.is_some())
                .expect("expected at least one toolchain with libLLVM.so on Linux");
            let real_llvm = tc.llvm_lib_path.unwrap();
            let lib_rs = dir.path().join("shim_src.rs");
            std::fs::write(
                &lib_rs,
                "#[inline(never)]\npub fn shim_fn(x: i32) -> i32 { x.wrapping_add(7) }\n",
            )
            .unwrap();
            let rustc_bc_out = std::process::Command::new(&tc.rustc_bin)
                .args([
                    "--crate-name",
                    "shim_crate",
                    "--crate-type",
                    "rlib",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "codegen-units=1",
                    "--emit=llvm-bc",
                    "-C",
                    "linker-plugin-lto",
                    "-C",
                    "no-prepopulate-passes",
                    "-C",
                    "lto=no",
                    "-C",
                    "embed-bitcode=yes",
                    "--out-dir",
                ])
                .arg(&tmp_dir)
                .arg(&lib_rs)
                .output()
                .unwrap();
            assert!(
                rustc_bc_out.status.success(),
                "rustc --emit=llvm-bc failed: {}",
                String::from_utf8_lossy(&rustc_bc_out.stderr)
            );
            let bc_file = std::fs::read_dir(&tmp_dir)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
                .expect("expected emitted .bc in tmp_dir");
            let shim_bc = tmp_dir.join("other_crate.22222222-cgu.0.rcgu.o");
            std::fs::rename(&bc_file, &shim_bc).unwrap();

            let shim_key = format!("{CANONICAL_PREFIX}/tmp/other_crate.22222222-cgu.0.rcgu.o");
            let reps = build_bitcode_lld_swap_replacements(
                vec![matched_key.clone(), shim_key.clone()],
                &compiled_objs,
                &emit_dir,
                &tmp_dir,
                &bc_obj_dir,
                &real_llvm,
                &spec,
                true,
                &WorkerSandboxMode::None,
                Duration::from_secs(30),
                Some("x86_64-unknown-linux-gnu"),
            )
            .await
            .expect("swap replacements with matched CGU + unmatched shim must succeed");
            assert_eq!(
                reps.get(&matched_key).map(String::as_str),
                Some("/__shardc__/bc_objs/matched_cgu_compiled.o")
            );
            assert_eq!(
                reps.get(&shim_key).map(String::as_str),
                Some("/__shardc__/bc_objs/shim-0.o")
            );
            let shim_obj_bytes = std::fs::read(bc_obj_dir.join("shim-0.o")).unwrap();
            assert!(crate::elf::is_elf_bytes(&shim_obj_bytes));
        }
    }

    #[tokio::test]
    async fn non_ns_executor_rejects_real_manifest_dir_mount() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();
        let sb = mgr.materialize("non_ns_manifest_mount_reject", &[]).unwrap();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "non_ns_manifest_mount_reject".to_string(),
                    rustc_bin: PathBuf::from("/usr/bin/false"),
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: vec![EnvVar {
                        key: "CARGO_MANIFEST_DIR".to_string(),
                        value: "/home/user/repo/crates/foo".to_string(),
                    }],
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;
        match outcome {
            ExecutionOutcome::ExecutionError(msg) => {
                assert!(
                    msg.contains("real manifest dir mount requires linux-ns sandbox mode"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected ExecutionError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_ns_executor_rejects_real_out_dir_mount() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();
        let sb = mgr.materialize("non_ns_out_mount_reject", &[]).unwrap();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "non_ns_out_mount_reject".to_string(),
                    rustc_bin: PathBuf::from("/usr/bin/false"),
                    sandbox: sb,
                    normalized_args: Vec::new(),
                    normalized_env: vec![EnvVar {
                        key: "OUT_DIR".to_string(),
                        value: "/scratch/target/debug/build/foo/out".to_string(),
                    }],
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;
        match outcome {
            ExecutionOutcome::ExecutionError(msg) => {
                assert!(
                    msg.contains("real out dir mount requires linux-ns sandbox mode"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected ExecutionError, got {other:?}"),
        }
    }

    #[test]
    fn slot_reclaim_tracker_ignores_frontend_and_reclaims_after_taper() {
        let mut zero_clamped = SlotReclaimTracker::new(0);
        assert_eq!(zero_clamped.observe(4, 2), 2);

        let mut tracker = SlotReclaimTracker::new(3);
        // Frontend phase: only 1 implicit slot in use (3 idle out of 4) -> never arms.
        for _ in 0..5 {
            assert_eq!(tracker.observe(4, 3), 0);
        }
        // Adversarial FIFO write making idle_tokens > current_capacity must not panic or arm.
        assert_eq!(tracker.observe(4, 10), 0);

        // Codegen draws 2 tokens (in_use=2, idle=2) -> arms, tick 1.
        assert_eq!(tracker.observe(4, 2), 0);
        // All tokens briefly busy -> resets stable window.
        assert_eq!(tracker.observe(4, 0), 0);

        // Taper: 3 consecutive ticks with idle > 0 (2, 1, 2) -> returns min idle (1) and resets.
        assert_eq!(tracker.observe(4, 2), 0);
        assert_eq!(tracker.observe(4, 1), 0);
        assert_eq!(tracker.observe(4, 2), 1);

        // Next 3 consecutive ticks with idle=2 on capacity=3 -> reclaims 2, leaving 1.
        assert_eq!(tracker.observe(3, 2), 0);
        assert_eq!(tracker.observe(3, 2), 0);
        assert_eq!(tracker.observe(3, 2), 2);

        // At capacity=1, never reclaims further (even with adversarial idle > cap).
        assert_eq!(tracker.observe(1, 1), 0);
        assert_eq!(tracker.observe(1, 5), 0);
    }

    #[test]
    fn should_enable_slot_reclaim_disables_for_lto_and_allows_non_lto() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // Normal multi-CGU release -> enabled
        assert!(should_enable_slot_reclaim(
            true,
            16,
            false,
            false,
            true,
            &s(&["-C", "opt-level=3", "-C", "codegen-units=16"]),
        ));

        // ThinLTO -> disabled
        assert!(!should_enable_slot_reclaim(
            true,
            16,
            false,
            false,
            true,
            &s(&["-C", "opt-level=3", "-C", "lto=thin", "-C", "codegen-units=16"]),
        ));

        // Explicit -C lto=off after -C lto=thin -> enabled
        assert!(should_enable_slot_reclaim(
            true,
            16,
            false,
            false,
            true,
            &s(&["-C", "lto=thin", "-C", "lto=off", "-C", "codegen-units=16"]),
        ));

        // -C linker-plugin-lto -> disabled
        assert!(!should_enable_slot_reclaim(
            true,
            16,
            false,
            false,
            true,
            &s(&["-C", "linker-plugin-lto", "-C", "codegen-units=16"]),
        ));

        // codegen-units=1 -> disabled
        assert!(!should_enable_slot_reclaim(
            true,
            16,
            false,
            false,
            true,
            &s(&["-C", "opt-level=3", "-C", "codegen-units=1"]),
        ));

        // current_held_slots=1, !is_linux_ns, or is_bitcode_shard=true -> disabled
        let multi_cgu = s(&["-C", "opt-level=3", "-C", "codegen-units=16"]);
        assert!(!should_enable_slot_reclaim(
            true, 1, false, false, true, &multi_cgu,
        ));
        assert!(!should_enable_slot_reclaim(
            false, 16, false, false, true, &multi_cgu,
        ));
        assert!(!should_enable_slot_reclaim(
            true, 16, true, false, true, &multi_cgu,
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_reclamation_releases_idle_slots_mid_job_in_bwrap() {
        use std::os::unix::fs::PermissionsExt as _;

        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");
        let cgroup_cpu = crate::worker::cgroup::CgroupCpuController::probe("auto", None)
            .expect("CgroupCpuController::probe(auto, None)");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();
        let src_digest = mgr
            .cas
            .put_bytes(None, false, b"pub fn x() {}\n", Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "live_reclaim_bwrap",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();

        let fake_rustc = dir.path().join("fake_rustc.sh");
        std::fs::write(
            &fake_rustc,
            r#"#!/bin/sh
set -eu
FIFO=/__shardc__/ctl/jobserver.fifo
dd if="$FIFO" bs=1 count=3 of=/dev/null 2>/dev/null
sleep 0.4
printf '++' > "$FIFO"
sleep 1.5
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });
        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let uploader = Arc::new(MockUploader::default());
        let exec_task = tokio::spawn(async move {
            executor
                .execute(
                    ExecutionContext {
                        job_id: "live_reclaim_bwrap".to_string(),
                        rustc_bin: fake_rustc,
                        sandbox: sb,
                        normalized_args: vec![
                            "--crate-name".to_string(),
                            "demo".to_string(),
                            "--crate-type".to_string(),
                            "rlib".to_string(),
                        ],
                        normalized_env: Vec::new(),
                        timeout: Duration::from_secs(15),
                        jobserver_fifo: None,
                        pipelined_tx: None,
                        shard_execution: None,
                        link_mode: LinkMode::None,
                        worker_glibc: None,
                        sysroot_lld: None,
                        bitcode_shard: None,
                        parallel_frontend_threads: 0,
                        cpu_slots: 4,
                        min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                        slot_control_tx: Some(slot_tx),
                        rustdoc_test: None,
                    },
                    cancel_rx,
                    uploader,
                )
                .await
        });

        let msg = tokio::time::timeout(Duration::from_secs(5), slot_rx.recv())
            .await
            .expect("timed out waiting for mid-job SlotControlMsg::Release")
            .expect("slot_control channel closed before releasing");
        match msg {
            SlotControlMsg::Release(n) => assert_eq!(n, 2),
            other => panic!("expected SlotControlMsg::Release(2), got {other:?}"),
        }
        assert!(
            !exec_task.is_finished(),
            "SlotControlMsg::Release(2) must arrive mid-job BEFORE rustc exits"
        );

        let outcome = exec_task.await.unwrap();
        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.exit_code,
                    0,
                    "fake rustc failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn lld_boost_ipc_raises_cgroup_pauses_reclaim_and_rolls_back_on_error() {
        use std::os::unix::fs::PermissionsExt as _;

        // Part 1: Direct handle_lld_boost_connection tests (success + cgroup-error rollback).
        {
            let dir = TempDir::new().unwrap();
            let cg_dir = dir.path().join("cg_ok");
            std::fs::create_dir_all(&cg_dir).unwrap();
            let policy = crate::worker::cgroup::CgroupResourcePolicy::default();
            let init_limits = policy.compute_rustc_limits(2, None);
            let cg_ok = crate::worker::cgroup::JobCgroupGuard::Direct {
                dir: cg_dir.clone(),
                procs_fd: None,
                policy,
                jobs_memory_max_bytes: None,
                applied_memory_max_bytes: std::sync::atomic::AtomicU64::new(
                    init_limits.memory_max_bytes,
                ),
                applied_pids_max: std::sync::atomic::AtomicU32::new(init_limits.pids_max),
            };
            let sock_ok = dir.path().join("boost_ok.sock");
            let listener_ok = tokio::net::UnixListener::bind(&sock_ok).unwrap();
            let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();

            let client_ok = tokio::spawn(async move {
                let mut stream = tokio::net::UnixStream::connect(&sock_ok).await.unwrap();
                stream
                    .write_all(b"{\"desired_threads\":8}\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                let mut resp = String::new();
                BufReader::new(stream).read_line(&mut resp).await.unwrap();
                serde_json::from_str::<crate::worker::lld_driver::LldLinkBoostResponse>(resp.trim())
                    .unwrap()
            });

            let (server_stream, _) = listener_ok.accept().await.unwrap();
            let responder = tokio::spawn(async move {
                match slot_rx.recv().await.unwrap() {
                    SlotControlMsg::RequestBoost {
                        desired_extra,
                        reply_tx,
                    } => {
                        assert_eq!(desired_extra, 6);
                        let _ = reply_tx.send(4);
                    }
                    other => panic!("expected RequestBoost, got {other:?}"),
                }
            });

            let mut current_held = 2;
            let mut last_cgroup = 2;
            handle_lld_boost_connection(
                server_stream,
                Some(&slot_tx),
                Some(&cg_ok),
                &mut current_held,
                &mut last_cgroup,
            )
            .await;
            responder.await.unwrap();
            let resp = client_ok.await.unwrap();
            assert_eq!(resp.threads, 6);
            assert_eq!(current_held, 6);
            assert_eq!(last_cgroup, 6);
            assert_eq!(
                std::fs::read_to_string(cg_dir.join("cpu.max")).unwrap(),
                "600000 100000\n"
            );
            let boosted_limits = policy.compute_rustc_limits(6, None);
            assert!(boosted_limits.memory_max_bytes > init_limits.memory_max_bytes);
            assert!(boosted_limits.pids_max > init_limits.pids_max);
            assert_eq!(
                std::fs::read_to_string(cg_dir.join("memory.max")).unwrap(),
                format!("{}\n", boosted_limits.memory_max_bytes)
            );
            assert_eq!(
                std::fs::read_to_string(cg_dir.join("pids.max")).unwrap(),
                format!("{}\n", boosted_limits.pids_max)
            );

            // Cgroup error rolls back via SlotControlMsg::Release(granted).
            let cg_missing = crate::worker::cgroup::JobCgroupGuard::Direct {
                dir: dir.path().join("does_not_exist"),
                procs_fd: None,
                policy,
                jobs_memory_max_bytes: None,
                applied_memory_max_bytes: std::sync::atomic::AtomicU64::new(
                    init_limits.memory_max_bytes,
                ),
                applied_pids_max: std::sync::atomic::AtomicU32::new(init_limits.pids_max),
            };
            let sock_err = dir.path().join("boost_err.sock");
            let listener_err = tokio::net::UnixListener::bind(&sock_err).unwrap();
            let (slot_tx2, mut slot_rx2) = tokio::sync::mpsc::unbounded_channel();

            let client_err = tokio::spawn(async move {
                let mut stream = tokio::net::UnixStream::connect(&sock_err).await.unwrap();
                stream
                    .write_all(b"{\"desired_threads\":8}\n")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                let mut resp = String::new();
                BufReader::new(stream).read_line(&mut resp).await.unwrap();
                serde_json::from_str::<crate::worker::lld_driver::LldLinkBoostResponse>(resp.trim())
                    .unwrap()
            });
            let (server_stream2, _) = listener_err.accept().await.unwrap();
            let responder2 = tokio::spawn(async move {
                match slot_rx2.recv().await.unwrap() {
                    SlotControlMsg::RequestBoost {
                        desired_extra,
                        reply_tx,
                    } => {
                        assert_eq!(desired_extra, 6);
                        let _ = reply_tx.send(4);
                    }
                    other => panic!("expected RequestBoost, got {other:?}"),
                }
                match slot_rx2.recv().await.unwrap() {
                    SlotControlMsg::Release(n) => assert_eq!(n, 4),
                    other => panic!("expected Release(4) rollback, got {other:?}"),
                }
            });

            let mut current_held2 = 2;
            let mut last_cgroup2 = 2;
            handle_lld_boost_connection(
                server_stream2,
                Some(&slot_tx2),
                Some(&cg_missing),
                &mut current_held2,
                &mut last_cgroup2,
            )
            .await;
            responder2.await.unwrap();
            let resp2 = client_err.await.unwrap();
            assert_eq!(resp2.threads, 2);
            assert_eq!(current_held2, 2);
            assert_eq!(last_cgroup2, 2);
        }

        // Part 2: Real bwrap execution with ClientVirtualSysroot + sysroot/metadata.json +
        // SysrootLldConfig verifying reclaim -> UDS boost -> reclaim pause -> single-accept cap.
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");
        let tc = crate::worker::toolchain::discover_toolchains()
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");
        let cgroup_cpu = crate::worker::cgroup::CgroupCpuController::probe("auto", None)
            .expect("CgroupCpuController::probe(auto, None)");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();

        let probe_dir = dir.path().join("probe");
        std::fs::create_dir_all(&probe_dir).unwrap();
        let probe_rs = dir.path().join("boost_probe.rs");
        let probe_bin = probe_dir.join("boost_probe");
        std::fs::write(
            &probe_rs,
            r#"use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn main() {
    let sock_env = std::env::var("SHARDC_LLD_BOOST_IPC_SOCKET")
        .expect("SHARDC_LLD_BOOST_IPC_SOCKET must be set");
    assert_eq!(sock_env, "/__shardc__/lld_boost.sock");
    let threads_env = std::env::var("SHARDC_LLD_THREADS")
        .expect("SHARDC_LLD_THREADS must be set");
    assert_eq!(threads_env, "4");

    // Take 3 tokens, wait briefly, return 2 tokens so live reclaim drains 2 -> current=2.
    let mut fifo = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/__shardc__/ctl/jobserver.fifo")
        .expect("open jobserver.fifo");
    let mut buf = [0u8; 3];
    fifo.read_exact(&mut buf).expect("read 3 tokens");
    std::thread::sleep(Duration::from_millis(350));
    fifo.write_all(b"++").expect("return 2 tokens");
    fifo.flush().expect("flush fifo");
    std::thread::sleep(Duration::from_millis(1200));

    // Request link boost over UDS; expect current(2) + granted(4) = 6.
    let mut stream = UnixStream::connect(&sock_env).expect("connect lld_boost.sock");
    stream
        .write_all(b"{\"desired_threads\":8}\n")
        .expect("write boost req");
    stream.flush().expect("flush boost req");
    let mut resp_line = String::new();
    BufReader::new(stream)
        .read_line(&mut resp_line)
        .expect("read boost resp");
    assert_eq!(resp_line.trim(), "{\"threads\":6}");

    // Single-accept cap: a second connection must fail/refuse/EOF without response.
    if let Ok(mut s2) = UnixStream::connect(&sock_env) {
        let _ = s2.write_all(b"{\"desired_threads\":8}\n");
        let mut resp2 = String::new();
        let n = BufReader::new(s2).read_line(&mut resp2).unwrap_or(0);
        assert_eq!(n, 0, "second boost connection must not receive response");
    }

    // Wait > 1s with 1 idle token remaining in FIFO (since we held 1, returned 2, worker drained 2;
    // actually let's leave 1 idle by returning our 1 held token too -> no further reclaim must fire!).
    fifo.write_all(b"+").expect("return final token");
    fifo.flush().expect("flush fifo");
    std::thread::sleep(Duration::from_millis(1000));
}
"#,
        )
        .unwrap();
        let compile_status = std::process::Command::new(&tc.rustc_bin)
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_bin)
            .status()
            .unwrap();
        assert!(compile_status.success(), "host compile of boost_probe failed");

        let meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Linux,
            target_triple: tc.info.host_triple.clone(),
            client_glibc: Some((2, 35)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: false,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let meta_digest = mgr
            .cas
            .put_bytes(
                None,
                false,
                &serde_json::to_vec(&meta).unwrap(),
                Duration::from_secs(30),
            )
            .unwrap();
        let src_digest = mgr
            .cas
            .put_bytes(None, false, b"fn main() {}\n", Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "lld_boost_bwrap",
                &[
                    InputFile {
                        canonical_path: "src/main.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: src_digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/metadata.json".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: meta_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();

        let fake_driver = dir.path().join("fake_driver");
        std::fs::write(&fake_driver, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_driver, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake_lld = dir.path().join("fake_lld");
        std::fs::write(&fake_lld, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_lld, std::fs::Permissions::from_mode(0o755)).unwrap();

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });
        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let uploader = Arc::new(MockUploader::default());

        let exec_task = tokio::spawn(async move {
            executor
                .execute(
                    ExecutionContext {
                        job_id: "lld_boost_bwrap".to_string(),
                        rustc_bin: probe_bin,
                        sandbox: sb,
                        normalized_args: vec![
                            "--crate-name".to_string(),
                            "demo".to_string(),
                            "--crate-type".to_string(),
                            "bin".to_string(),
                        ],
                        normalized_env: vec![EnvVar {
                            key: crate::worker::lld_driver::ENV_LLD_BOOST_IPC_SOCKET.to_string(),
                            value: "/evil/spoof_boost.sock".to_string(),
                        }],
                        timeout: Duration::from_secs(15),
                        jobserver_fifo: None,
                        pipelined_tx: None,
                        shard_execution: None,
                        link_mode: LinkMode::ClientVirtualSysroot,
                        worker_glibc: None,
                        sysroot_lld: Some(SysrootLldConfig {
                            lld_bin: fake_lld,
                            driver_bin: fake_driver,
                            target_triple: tc.info.host_triple.clone(),
                            dsymutil_bin: None,
                        }),
                        bitcode_shard: None,
                        parallel_frontend_threads: 0,
                        cpu_slots: 4,
                        min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                        slot_control_tx: Some(slot_tx),
                        rustdoc_test: None,
                    },
                    cancel_rx,
                    uploader,
                )
                .await
        });

        let mut released_before_boost = Vec::new();
        let mut boost_granted = false;
        while let Some(msg) = tokio::time::timeout(Duration::from_secs(8), slot_rx.recv())
            .await
            .expect("timed out waiting on slot_rx")
        {
            match msg {
                SlotControlMsg::Release(n) => {
                    assert!(
                        !boost_granted,
                        "reclaim must stay paused after lld boost accepted (got Release({n}))"
                    );
                    released_before_boost.push(n);
                }
                SlotControlMsg::RequestBoost {
                    desired_extra,
                    reply_tx,
                } => {
                    assert_eq!(
                        desired_extra, 6,
                        "after reclaiming 2 from 4, desired_extra for target 8 must be 6"
                    );
                    let _ = reply_tx.send(4);
                    boost_granted = true;
                }
                SlotControlMsg::ParkDtlto { reply_tx } => {
                    let _ = reply_tx.send(false);
                }
                SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                    let _ = reply_tx.send(0);
                }
            }
        }
        assert_eq!(released_before_boost, vec![2]);
        assert!(boost_granted);

        let outcome = exec_task.await.unwrap();
        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.exit_code,
                    0,
                    "boost_probe failed: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_ns_executor_oom_kill_returns_completed_137_with_clean_diagnostic() {
        use std::os::unix::fs::PermissionsExt as _;

        const MIB: u64 = 1024 * 1024;
        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");
        let policy = crate::worker::cgroup::CgroupResourcePolicy {
            max_job_memory_bytes: 32 * MIB,
            job_memory_base_bytes: 32 * MIB,
            job_memory_per_slot_bytes: 0,
            ..crate::worker::cgroup::CgroupResourcePolicy::default()
        };
        let cgroup_cpu =
            crate::worker::cgroup::CgroupCpuController::probe_with_policy("required", None, policy)
                .expect("probe_with_policy(required) must succeed");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();
        let src_digest = mgr
            .cas
            .put_bytes(None, false, b"pub fn x() {}\n", Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "executor_oom_kill",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();

        let fake_rustc = dir.path().join("fake_rustc_oom.sh");
        std::fs::write(
            &fake_rustc,
            "#!/bin/sh\nexec /usr/bin/python3 -c 'import sys; sys.stderr.write(\"compiling huge_crate...\\n\"); sys.stderr.flush(); b = bytearray(96 * 1024 * 1024); b[::4096] = b\"\\x01\" * (len(b) // 4096)'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "executor_oom_kill".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "huge_crate".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;

        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 137);
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(
                    stderr.contains("compiling huge_crate..."),
                    "expected preserved pre-OOM stderr, got: {stderr:?}"
                );
                assert!(
                    stderr.contains("shardc: compilation exceeded worker memory limit (32 MiB)"),
                    "expected clean OOM diagnostic line, got: {stderr:?}"
                );
            }
            other => panic!("expected Completed(137), got {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_ns_executor_pids_max_contains_fork_bomb_without_crashing_executor() {
        use std::os::unix::fs::PermissionsExt as _;

        let bwrap_bin = crate::worker::bwrap::probe_bwrap_sandbox(None)
            .expect("probe_bwrap_sandbox(None) must succeed on Linux");
        let policy = crate::worker::cgroup::CgroupResourcePolicy {
            max_job_pids: 16,
            ..crate::worker::cgroup::CgroupResourcePolicy::default()
        };
        let cgroup_cpu =
            crate::worker::cgroup::CgroupCpuController::probe_with_policy("required", None, policy)
                .expect("probe_with_policy(required) must succeed");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            10 * 1024 * 1024,
            true,
        )
        .unwrap();
        let src_digest = mgr
            .cas
            .put_bytes(None, false, b"pub fn x() {}\n", Duration::from_secs(30))
            .unwrap();
        let sb = mgr
            .materialize(
                "executor_pids_max",
                &[InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_digest,
                    symlink_target: String::new(),
                }],
            )
            .unwrap();

        let fake_rustc = dir.path().join("fake_rustc_fork.sh");
        std::fs::write(
            &fake_rustc,
            r#"#!/bin/sh
exec /usr/bin/python3 -c '
import os
r, w = os.pipe()
pids = []
hit_eagain = False
for _ in range(40):
    try:
        pid = os.fork()
        if pid == 0:
            os.close(w)
            os.read(r, 1)
            os._exit(0)
        pids.append(pid)
    except BlockingIOError:
        hit_eagain = True
        break
    except OSError as e:
        if e.errno in (11, 12):
            hit_eagain = True
            break
        raise
os.close(w)
os.close(r)
for p in pids:
    os.waitpid(p, 0)
assert hit_eagain and len(pids) < 40, f"hit_eagain={hit_eagain} count={len(pids)}"
print("FORK_CONTAINED")
'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "executor_pids_max".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-name".to_string(),
                        "fork_crate".to_string(),
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(30),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                Arc::new(MockUploader::default()),
            )
            .await;

        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.exit_code,
                    0,
                    "fork containment failed: stderr={}",
                    String::from_utf8_lossy(&result.stderr)
                );
                let stdout = String::from_utf8_lossy(&result.stdout);
                assert!(
                    stdout.contains("FORK_CONTAINED"),
                    "expected FORK_CONTAINED in stdout, got: {stdout:?}"
                );
            }
            other => panic!("expected Completed(0), got {other:?}"),
        }
    }

    #[test]
    fn setup_non_ns_workspace_layout_root_and_nested_member() {
        let dir = TempDir::new().unwrap();

        let job_root = dir.path().join("job_root");
        std::fs::create_dir_all(job_root.join("src")).unwrap();
        std::fs::write(job_root.join("src/lib.rs"), b"root").unwrap();
        let ws_root = setup_non_ns_workspace_layout(&job_root, "").unwrap();
        assert_eq!(ws_root, job_root.join("ws"));
        assert!(
            std::fs::symlink_metadata(&ws_root)
                .unwrap()
                .file_type()
                .is_dir()
        );
        let src_link = job_root.join("src");
        assert!(
            std::fs::symlink_metadata(&src_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_link(&src_link).unwrap(), Path::new("ws"));
        assert_eq!(std::fs::read(ws_root.join("lib.rs")).unwrap(), b"root");
        assert_eq!(std::fs::read(src_link.join("lib.rs")).unwrap(), b"root");

        let job_member = dir.path().join("job_member");
        std::fs::create_dir_all(job_member.join("src")).unwrap();
        std::fs::write(job_member.join("src/lib.rs"), b"member").unwrap();
        let ws_member = setup_non_ns_workspace_layout(&job_member, "a/b").unwrap();
        assert_eq!(ws_member, job_member.join("ws"));
        let member_src_link = job_member.join("src");
        assert!(
            std::fs::symlink_metadata(&member_src_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_link(&member_src_link).unwrap(),
            Path::new("ws/a/b")
        );
        assert!(
            std::fs::symlink_metadata(ws_member.join("a"))
                .unwrap()
                .file_type()
                .is_dir()
        );
        let member_dir = ws_member.join("a/b");
        assert!(
            std::fs::symlink_metadata(&member_dir)
                .unwrap()
                .file_type()
                .is_dir()
        );
        assert_eq!(
            std::fs::read(member_dir.join("lib.rs")).unwrap(),
            b"member"
        );
        assert_eq!(
            std::fs::read(member_src_link.join("lib.rs")).unwrap(),
            b"member"
        );
        std::fs::write(ws_member.join("README.md"), b"ws-readme").unwrap();
        assert_eq!(
            std::fs::read(member_dir.join("../../README.md")).unwrap(),
            b"ws-readme"
        );
        assert_eq!(
            std::fs::canonicalize(member_dir.join("../../README.md")).unwrap(),
            std::fs::canonicalize(ws_member.join("README.md")).unwrap()
        );

        assert!(setup_non_ns_workspace_layout(&job_member, "../escape").is_err());
        assert!(setup_non_ns_workspace_layout(&job_member, "a/").is_err());

        // Staging ws_manifest/Cargo.toml for nested member puts readable, canonical Cargo.toml at <job_dir>/ws/Cargo.toml.
        let job_ws_manifest = dir.path().join("job_ws_manifest");
        std::fs::create_dir_all(job_ws_manifest.join("src")).unwrap();
        std::fs::create_dir_all(job_ws_manifest.join("ws_manifest")).unwrap();
        let ws_bytes = b"[workspace]\nmembers = [\"a/b\"]\n";
        std::fs::write(job_ws_manifest.join("ws_manifest/Cargo.toml"), ws_bytes).unwrap();
        let ws_staged = setup_non_ns_workspace_layout(&job_ws_manifest, "a/b").unwrap();
        let staged_cargo_toml = ws_staged.join("Cargo.toml");
        assert_eq!(std::fs::read(&staged_cargo_toml).unwrap(), ws_bytes);
        assert_eq!(
            std::fs::canonicalize(&staged_cargo_toml).unwrap(),
            std::fs::canonicalize(&ws_staged).unwrap().join("Cargo.toml")
        );
    }

    #[test]
    fn setup_non_ns_workspace_layout_stages_ws_extra_files_and_rejects_root_ws_extra() {
        let dir = TempDir::new().unwrap();

        let job_ok = dir.path().join("job_ok");
        std::fs::create_dir_all(job_ok.join("src")).unwrap();
        std::fs::create_dir_all(job_ok.join("ws_extra/docs")).unwrap();
        std::fs::write(job_ok.join("src/lib.rs"), b"member").unwrap();
        std::fs::write(job_ok.join("ws_extra/README.md"), b"readme-bytes").unwrap();
        std::fs::write(job_ok.join("ws_extra/docs/spec.txt"), b"spec-bytes").unwrap();

        let ws_dir = setup_non_ns_workspace_layout(&job_ok, "src/cmd").unwrap();
        assert_eq!(
            std::fs::read(ws_dir.join("README.md")).unwrap(),
            b"readme-bytes"
        );
        assert_eq!(
            std::fs::read(ws_dir.join("docs/spec.txt")).unwrap(),
            b"spec-bytes"
        );
        assert!(
            std::fs::symlink_metadata(ws_dir.join("README.md"))
                .unwrap()
                .file_type()
                .is_file()
        );
        assert!(
            std::fs::symlink_metadata(ws_dir.join("docs/spec.txt"))
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(
            std::fs::read(ws_dir.join("src/cmd/../../README.md")).unwrap(),
            b"readme-bytes"
        );
        assert_eq!(
            std::fs::canonicalize(ws_dir.join("src/cmd/../../README.md")).unwrap(),
            std::fs::canonicalize(ws_dir.join("README.md")).unwrap()
        );

        // Rejects ws_extra/ when rel == ""
        let job_root_extra = dir.path().join("job_root_extra");
        std::fs::create_dir_all(job_root_extra.join("src")).unwrap();
        std::fs::create_dir_all(job_root_extra.join("ws_extra")).unwrap();
        std::fs::write(job_root_extra.join("ws_extra/README.md"), b"x").unwrap();
        assert!(setup_non_ns_workspace_layout(&job_root_extra, "").is_err());

        // Rejects dangling ws_extra symlink when rel == "" or nested
        let job_dangling_root = dir.path().join("job_dangling_root");
        std::fs::create_dir_all(job_dangling_root.join("src")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", job_dangling_root.join("ws_extra"))
            .unwrap();
        assert!(setup_non_ns_workspace_layout(&job_dangling_root, "").is_err());
        assert!(setup_non_ns_workspace_layout(&job_dangling_root, "src/cmd").is_err());
    }

    #[tokio::test]
    async fn executor_real_rustc_sets_embeds_canonical_src_and_out_path_flags_and_ws_layout() {
        let tc = discover_toolchains()
            .into_iter()
            .next()
            .expect("at least one local rustc toolchain required");

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            20 * 1024 * 1024,
            true,
        )
        .unwrap();

        let src_leak_code = b"pub fn s() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n";
        let large_src_leak_code =
            b"pub static PAD: [u8; 300 * 1024] = [0x42; 300 * 1024];\npub fn s() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n";
        let out_leak_code = b"pub fn o() -> &'static str { env!(\"OUT_DIR\") }\n";
        let include_code =
            b"pub fn d() -> &'static str { include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data.txt\")) }\n";
        let data_bytes = b"hello_included_data\n";
        let ws_member_code = b"pub fn w() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n";

        let src_leak_digest = mgr
            .cas
            .put_bytes(None, false, src_leak_code, Duration::from_secs(30))
            .unwrap();
        let large_src_leak_digest = mgr
            .cas
            .put_bytes(None, false, large_src_leak_code, Duration::from_secs(30))
            .unwrap();
        let out_leak_digest = mgr
            .cas
            .put_bytes(None, false, out_leak_code, Duration::from_secs(30))
            .unwrap();
        let include_digest = mgr
            .cas
            .put_bytes(None, false, include_code, Duration::from_secs(30))
            .unwrap();
        let data_digest = mgr
            .cas
            .put_bytes(None, false, data_bytes, Duration::from_secs(30))
            .unwrap();
        let ws_member_digest = mgr
            .cas
            .put_bytes(None, false, ws_member_code, Duration::from_secs(30))
            .unwrap();

        async fn run_case(
            mgr: &SandboxManager,
            rustc_bin: &Path,
            executor: &LocalProcessExecutor,
            job_id: String,
            files: Vec<InputFile>,
            normalized_args: Vec<String>,
            normalized_env: Vec<EnvVar>,
        ) -> (ActionResult, Vec<InlineBlob>, Arc<MockUploader>) {
            let sb = mgr.materialize(&job_id, &files).unwrap();
            let uploader = Arc::new(MockUploader::default());
            let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
            let outcome = executor
                .execute(
                    ExecutionContext {
                        job_id,
                        rustc_bin: rustc_bin.to_path_buf(),
                        sandbox: sb,
                        normalized_args,
                        normalized_env,
                        timeout: Duration::from_secs(30),
                        jobserver_fifo: None,
                        pipelined_tx: None,
                        shard_execution: None,
                        link_mode: LinkMode::None,
                        worker_glibc: None,
                        sysroot_lld: None,
                        bitcode_shard: None,
                        parallel_frontend_threads: 0,
                        cpu_slots: 1,
                        min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                        slot_control_tx: None,
                        rustdoc_test: None,
                    },
                    cancel_rx,
                    uploader.clone(),
                )
                .await;
            match outcome {
                ExecutionOutcome::Completed {
                    result,
                    inline_outputs,
                    ..
                } => (result, inline_outputs, uploader),
                other => panic!("expected Completed, got {other:?}"),
            }
        }

        let mut modes: Vec<(&str, LocalProcessExecutor)> =
            vec![("non_ns", LocalProcessExecutor::new())];
        if let Ok(bwrap_bin) = crate::worker::bwrap::probe_bwrap_sandbox(None) {
            modes.push((
                "bwrap",
                LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
                    bwrap_bin,
                    max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                    helper_exe: None,
                    cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
                    seccomp_mode: crate::worker::seccomp::SeccompMode::Enforce,
                }),
            ));
        }

        for (mode_name, executor) in modes {
            // 1. env!("CARGO_MANIFEST_DIR") embeds src path (small + large rlib).
            let (res1, _, _) = run_case(
                &mgr,
                &tc.rustc_bin,
                &executor,
                format!("scan_src_{mode_name}"),
                vec![InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: src_leak_digest.clone(),
                    symlink_target: String::new(),
                }],
                vec![
                    "--crate-name".to_string(),
                    "src_leak".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--emit=link".to_string(),
                    "--out-dir".to_string(),
                    format!("{CANONICAL_PREFIX}/emit"),
                    format!("{CANONICAL_PREFIX}/src/lib.rs"),
                ],
                vec![EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: format!("{CANONICAL_PREFIX}/src"),
                }],
            )
            .await;
            assert_eq!(res1.exit_code, 0, "{mode_name} case 1 failed");
            assert!(
                res1.embeds_canonical_src_path && !res1.embeds_canonical_out_path,
                "{mode_name} case 1 expected src=true out=false, got src={} out={}",
                res1.embeds_canonical_src_path,
                res1.embeds_canonical_out_path
            );

            let (res1_large, _, _) = run_case(
                &mgr,
                &tc.rustc_bin,
                &executor,
                format!("scan_src_large_{mode_name}"),
                vec![InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: large_src_leak_digest.clone(),
                    symlink_target: String::new(),
                }],
                vec![
                    "--crate-name".to_string(),
                    "src_leak_large".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--emit=link".to_string(),
                    "--out-dir".to_string(),
                    format!("{CANONICAL_PREFIX}/emit"),
                    format!("{CANONICAL_PREFIX}/src/lib.rs"),
                ],
                vec![EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: format!("{CANONICAL_PREFIX}/src"),
                }],
            )
            .await;
            assert_eq!(res1_large.exit_code, 0, "{mode_name} case 1_large failed");
            assert!(
                res1_large
                    .outputs
                    .iter()
                    .any(|o| o.rel_path.ends_with(".rlib")
                        && o.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64),
                "{mode_name} expected large .rlib > MAX_INLINE_OUTPUT_FILE_BYTES, got {:?}",
                res1_large.outputs
            );
            assert!(
                res1_large.embeds_canonical_src_path && !res1_large.embeds_canonical_out_path,
                "{mode_name} case 1_large expected src=true out=false, got src={} out={}",
                res1_large.embeds_canonical_src_path,
                res1_large.embeds_canonical_out_path
            );

            // 2. env!("OUT_DIR") embeds out path.
            let (res2, _, _) = run_case(
                &mgr,
                &tc.rustc_bin,
                &executor,
                format!("scan_out_{mode_name}"),
                vec![InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: out_leak_digest.clone(),
                    symlink_target: String::new(),
                }],
                vec![
                    "--crate-name".to_string(),
                    "out_leak".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--emit=link".to_string(),
                    "--out-dir".to_string(),
                    format!("{CANONICAL_PREFIX}/emit"),
                    format!("{CANONICAL_PREFIX}/src/lib.rs"),
                ],
                vec![
                    EnvVar {
                        key: "CARGO_MANIFEST_DIR".to_string(),
                        value: format!("{CANONICAL_PREFIX}/src"),
                    },
                    EnvVar {
                        key: "OUT_DIR".to_string(),
                        value: format!("{CANONICAL_PREFIX}/out"),
                    },
                ],
            )
            .await;
            assert_eq!(res2.exit_code, 0, "{mode_name} case 2 failed");
            assert!(
                res2.embeds_canonical_out_path && !res2.embeds_canonical_src_path,
                "{mode_name} case 2 expected src=false out=true, got src={} out={}",
                res2.embeds_canonical_src_path,
                res2.embeds_canonical_out_path
            );

            // 3. include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt")) with --remap-path-prefix
            // does NOT leak canonical src or out paths into .rodata.
            let (res3, _, _) = run_case(
                &mgr,
                &tc.rustc_bin,
                &executor,
                format!("scan_inc_{mode_name}"),
                vec![
                    InputFile {
                        canonical_path: "src/lib.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: include_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "src/data.txt".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: data_digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
                vec![
                    "--remap-path-prefix".to_string(),
                    format!("{CANONICAL_PREFIX}/src=crate"),
                    "--crate-name".to_string(),
                    "inc_ok".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--emit=link".to_string(),
                    "--out-dir".to_string(),
                    format!("{CANONICAL_PREFIX}/emit"),
                    format!("{CANONICAL_PREFIX}/src/lib.rs"),
                ],
                vec![EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: format!("{CANONICAL_PREFIX}/src"),
                }],
            )
            .await;
            assert_eq!(res3.exit_code, 0, "{mode_name} case 3 failed");
            assert!(
                !res3.embeds_canonical_src_path && !res3.embeds_canonical_out_path,
                "{mode_name} case 3 expected src=false out=false, got src={} out={}",
                res3.embeds_canonical_src_path,
                res3.embeds_canonical_out_path
            );

            // 4. Workspace-member crate compiled with CARGO_MANIFEST_DIR=/__shardc__/ws/testing
            // and relative testing/src/lib.rs keeps testing/src/lib.rs in .d.
            let (res4, inline4, uploader4) = run_case(
                &mgr,
                &tc.rustc_bin,
                &executor,
                format!("scan_ws_{mode_name}"),
                vec![InputFile {
                    canonical_path: "src/src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: ws_member_digest.clone(),
                    symlink_target: String::new(),
                }],
                vec![
                    "--crate-name".to_string(),
                    "ws_member".to_string(),
                    "--crate-type".to_string(),
                    "rlib".to_string(),
                    "--emit=dep-info,link".to_string(),
                    "--out-dir".to_string(),
                    format!("{CANONICAL_PREFIX}/emit"),
                    "testing/src/lib.rs".to_string(),
                ],
                vec![EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: format!("{CANONICAL_PREFIX}/ws/testing"),
                }],
            )
            .await;
            assert_eq!(
                res4.exit_code,
                0,
                "{mode_name} case 4 failed: {}",
                String::from_utf8_lossy(&res4.stderr)
            );
            assert!(
                res4.embeds_canonical_src_path && !res4.embeds_canonical_out_path,
                "{mode_name} case 4 expected src=true out=false for ws env!, got src={} out={}",
                res4.embeds_canonical_src_path,
                res4.embeds_canonical_out_path
            );
            let d_out = res4
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".d"))
                .expect("expected .d output in case 4");
            let d_bytes = inline4
                .iter()
                .find(|b| b.digest == d_out.digest)
                .map(|b| {
                    decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
                        .unwrap()
                        .1
                })
                .or_else(|| uploader4.blobs.lock().unwrap().get(&d_out.digest).cloned())
                .expect(".d bytes");
            let d_text = String::from_utf8(d_bytes).unwrap();
            assert!(
                d_text.contains("testing/src/lib.rs"),
                "{mode_name} case 4 .d must contain testing/src/lib.rs, got:\n{d_text}"
            );
        }
    }

    #[test]
    fn parse_lld_missing_native_libs_parses_darwin_libs_and_frameworks() {
        let stderr = b"\
rust-lld: error: unable to find library -lfoo\n\
rust-lld: error: library not found for -lbar\n\
rust-lld: error: framework not found for -framework CoreAudio\n\
rust-lld: error: framework not found for -weak_framework Metal\n\
ld64.lld: error: framework not found Security\n\
rust-lld: error: library not found for -lbar\n\
rust-lld: error: framework not found for -framework CoreAudio,\n\
rust-lld: error: library not found for -l:libbad.tbd\n\
rust-lld: error: library not found for -l../evil\n\
rust-lld: error: framework not found for -framework ../Evil\n\
";
        let parsed = parse_lld_missing_native_libs(stderr);
        assert_eq!(
            parsed,
            vec![
                "foo".to_string(),
                "bar".to_string(),
                "framework:CoreAudio".to_string(),
                "framework:Metal".to_string(),
                "framework:Security".to_string(),
            ]
        );
        assert!(!parsed.contains(&"framework:for".to_string()));

        let json_line = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "linking with `shardc-lld-driver` failed: exit status: 1",
            "rendered": "error: linking failed\n  = note: rust-lld: error: library not found for -lzstd'\n          rust-lld: error: framework not found for -framework IOKit\r\n",
            "children": [
                {
                    "message": "ld64.lld: error: framework not found for -weak_framework AppKit",
                    "rendered": null,
                    "children": []
                }
            ]
        });
        assert_eq!(
            parse_lld_missing_native_libs(format!("{json_line}\n").as_bytes()),
            vec![
                "zstd".to_string(),
                "framework:IOKit".to_string(),
                "framework:AppKit".to_string(),
            ]
        );
    }

    fn make_test_macho_arm64_header(cputype: u32, filetype: u32, sizeofcmds: u32) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&MACHO_MAGIC_64_LE);
        h[4..8].copy_from_slice(&cputype.to_le_bytes());
        h[12..16].copy_from_slice(&filetype.to_le_bytes());
        h[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        h
    }

    #[test]
    fn validate_macho_arm64_executable_header_accepts_arm64_exe_and_rejects_fat_elf_and_corrupt() {
        let valid = make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 64);
        assert!(validate_macho_arm64_executable_header(&valid, 96).is_ok());

        // Too small (< 32 bytes)
        assert!(validate_macho_arm64_executable_header(&valid[..16], 16).is_err());
        assert!(validate_macho_arm64_executable_header(&valid, 16).is_err());

        // Fat / universal Mach-O magic variants
        for fat_magic in [
            [0xca, 0xfe, 0xba, 0xbe],
            [0xbe, 0xba, 0xfe, 0xca],
            [0xca, 0xfe, 0xba, 0xbf],
            [0xbf, 0xba, 0xfe, 0xca],
        ] {
            let mut fat = valid;
            fat[0..4].copy_from_slice(&fat_magic);
            let err = validate_macho_arm64_executable_header(&fat, 256).unwrap_err();
            assert!(err.contains("fat/universal"), "unexpected err: {err}");
        }

        // ELF
        let mut elf = valid;
        elf[0..4].copy_from_slice(b"\x7fELF");
        assert!(validate_macho_arm64_executable_header(&elf, 256).is_err());

        // x86_64 Mach-O
        let x86 = make_test_macho_arm64_header(0x0100_0007, MACHO_FILETYPE_EXECUTE, 0);
        assert!(validate_macho_arm64_executable_header(&x86, 256).is_err());

        // MH_DYLIB (6) and MH_OBJECT (1)
        let dylib = make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, 6, 0);
        assert!(validate_macho_arm64_executable_header(&dylib, 256).is_err());
        let obj = make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, 1, 0);
        assert!(validate_macho_arm64_executable_header(&obj, 256).is_err());

        // Truncated load commands (32 + sizeofcmds > file_size)
        let trunc = make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 100);
        assert!(validate_macho_arm64_executable_header(&trunc, 128).is_err());
    }

    fn make_test_pe32plus_amd64_image(
        e_lfanew: u32,
        machine: u16,
        characteristics: u16,
        num_sections: u16,
        size_of_opt_header: u16,
        opt_magic: u16,
    ) -> Vec<u8> {
        let total = (e_lfanew as usize)
            + 24
            + (size_of_opt_header as usize)
            + (num_sections as usize) * 40;
        let mut buf = vec![0u8; total.max(64)];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        let off = e_lfanew as usize;
        if off + 26 <= buf.len() {
            buf[off..off + 4].copy_from_slice(b"PE\0\0");
            buf[off + 4..off + 6].copy_from_slice(&machine.to_le_bytes());
            buf[off + 6..off + 8].copy_from_slice(&num_sections.to_le_bytes());
            buf[off + 20..off + 22].copy_from_slice(&size_of_opt_header.to_le_bytes());
            buf[off + 22..off + 24].copy_from_slice(&characteristics.to_le_bytes());
            buf[off + 24..off + 26].copy_from_slice(&opt_magic.to_le_bytes());
        }
        buf
    }

    #[test]
    fn validate_pe32plus_amd64_image_accepts_valid_pe_and_rejects_elf_coff_and_truncated() {
        let valid = make_test_pe32plus_amd64_image(0x80, 0x8664, 0x0022, 2, 240, 0x020b);
        assert!(validate_pe32plus_amd64_image_bytes(&valid).is_ok());
        // DLL also has IMAGE_FILE_EXECUTABLE_IMAGE (0x2002)
        let dll = make_test_pe32plus_amd64_image(0x80, 0x8664, 0x2022, 2, 240, 0x020b);
        assert!(validate_pe32plus_amd64_image_bytes(&dll).is_ok());

        // File-backed validation (using read_at)
        let mut tmp = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut tmp, &valid).unwrap();
        assert!(validate_pe32plus_amd64_image_file(&tmp, valid.len() as u64).is_ok());
        assert!(validate_pe32plus_amd64_image_file(&tmp, (valid.len() - 1) as u64).is_err());

        // Reject ELF, raw COFF object, truncated DOS/PE, PE32 (0x010b), ARM64, missing EXECUTABLE_IMAGE
        assert!(validate_pe32plus_amd64_image_bytes(b"\x7fELF\x02\x01\x01\x00").is_err());
        let mut coff_obj = vec![0u8; 128];
        coff_obj[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(validate_pe32plus_amd64_image_bytes(&coff_obj).is_err());
        assert!(validate_pe32plus_amd64_image_bytes(&valid[..32]).is_err());
        assert!(validate_pe32plus_amd64_image_bytes(&valid[..valid.len() - 4]).is_err());

        let pe32 = make_test_pe32plus_amd64_image(0x80, 0x8664, 0x0022, 1, 224, 0x010b);
        assert!(validate_pe32plus_amd64_image_bytes(&pe32).is_err());
        let arm64 = make_test_pe32plus_amd64_image(0x80, 0xaa64, 0x0022, 1, 240, 0x020b);
        assert!(validate_pe32plus_amd64_image_bytes(&arm64).is_err());
        let no_exec = make_test_pe32plus_amd64_image(0x80, 0x8664, 0x0020, 1, 240, 0x020b);
        assert!(validate_pe32plus_amd64_image_bytes(&no_exec).is_err());
        let bad_lfanew = make_test_pe32plus_amd64_image(32, 0x8664, 0x0022, 1, 240, 0x020b);
        assert!(validate_pe32plus_amd64_image_bytes(&bad_lfanew).is_err());
    }

    #[test]
    fn excluded_delta_artifact_path_filters_non_binaries() {
        for excluded in [
            "deps/libfoo.rlib",
            "deps/libfoo.rmeta",
            "deps/foo.rcgu.bc",
            "deps/foo.bc",
            "deps/foo.d",
            "deps/foo.dwp",
            "deps/foo.dwo",
            "deps/foo.o",
            "deps/libfoo.a",
            "deps/foo.pdb",
            "deps/foo.lib",
            "deps/foo.exp",
            "foo.dSYM",
            "foo.dSYM/Contents/DWARF/foo",
            "FOO.RLIB",
        ] {
            assert!(
                is_excluded_delta_artifact_path(excluded),
                "expected excluded path: {excluded}"
            );
        }

        for kept in [
            "deps/databend_query-abc",
            "deps/libfoo.so",
            "deps/libfoo.dylib",
            "deps/foo.exe",
            "deps/foo.dll",
        ] {
            assert!(
                !is_excluded_delta_artifact_path(kept),
                "expected non-excluded path: {kept}"
            );
        }
    }

    #[test]
    fn parse_lld_missing_native_libs_extracts_msvc_could_not_open_lib_only() {
        let stderr = b"\
lld-link: error: could not open 'foo.lib': No such file or directory\n\
lld-link: error: could not open 'Kernel32.LIB': No such file or directory\n\
lld-link: error: could not open 'foo.lib': No such file or directory\n\
lld-link: error: could not open 'bar.obj': No such file or directory\n\
lld-link: error: could not open '/etc/evil.lib': No such file or directory\n\
lld-link: error: could not open '../escape.lib': No such file or directory\n\
lld-link: error: could not open ':already_colon.lib': No such file or directory\n\
lld-link: error: could not open '.lib': No such file or directory\n\
";
        let parsed = parse_lld_missing_native_libs(stderr);
        assert_eq!(
            parsed,
            vec![":foo.lib".to_string(), ":Kernel32.LIB".to_string()]
        );
    }

    #[tokio::test]
    async fn executor_darwin_sysroot_injects_sdkroot_and_validates_small_and_large_macho_outputs() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            32 * 1024 * 1024,
            true,
        )
        .unwrap();

        let darwin_meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("14.5".to_string()),
            min_macos_version: Some("13.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let meta_digest = mgr
            .cas
            .put_bytes(
                None,
                false,
                &serde_json::to_vec(&darwin_meta).unwrap(),
                Duration::from_secs(60),
            )
            .unwrap();
        let mut sdk_entries = vec![crate::tree_bundle::TreeEntry {
            rel_path: "usr/lib/libSystem.tbd".to_string(),
            kind: crate::tree_bundle::TreeEntryKind::Regular {
                is_executable: false,
                data: b"--- !tapi-tbd\n".to_vec(),
            },
        }];
        let sdk_bundle_bytes = crate::tree_bundle::encode_tree_bundle(&mut sdk_entries).unwrap();
        let sdk_digest = blake3::hash(&sdk_bundle_bytes).to_hex().to_string();
        let _sdk_pin = mgr
            .tree_cache
            .put_bundle(&sdk_digest, &sdk_bundle_bytes, Duration::from_secs(60), &mgr.cas)
            .unwrap();

        let tc_bin = dir.path().join("tc/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();
        let sdkroot_record = dir.path().join("recorded_sdkroot.txt");
        let payload_src = dir.path().join("payload.bin");
        let mock_rustc = tc_bin.join("mock-darwin-rustc.sh");
        let script = format!(
            "#!/bin/sh\nset -e\nprintf '%s' \"$SDKROOT\" > '{}'\nout_dir=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--out-dir' ]; then out_dir=\"$a\"; fi\n  prev=\"$a\"\ndone\nmkdir -p \"$out_dir/demo_darwin.dSYM/Contents\"\nprintf 'dep: src/main.rs\\n' > \"$out_dir/demo_darwin.d\"\nprintf 'rmeta' > \"$out_dir/libdemo_darwin.rmeta\"\nprintf 'plist' > \"$out_dir/demo_darwin.dSYM/Contents/Info.plist\"\ncp '{}' \"$out_dir/demo_darwin\"\nchmod +x \"$out_dir/demo_darwin\"\n",
            sdkroot_record.display(),
            payload_src.display(),
        );
        std::fs::write(&mock_rustc, script).unwrap();
        std::fs::set_permissions(&mock_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let valid_header =
            make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 0);
        let mut fat_header = valid_header;
        fat_header[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        let mut elf_header = valid_header;
        elf_header[0..4].copy_from_slice(b"\x7fELF");

        let large_size = MAX_INLINE_OUTPUT_FILE_BYTES + 1024;
        let run_case = |job_id: &str, header: &[u8], total_len: usize| {
            let mgr = &mgr;
            let sdk_digest = sdk_digest.clone();
            let meta_digest = meta_digest.clone();
            let mock_rustc = mock_rustc.clone();
            let payload_src = payload_src.clone();
            let sdkroot_record = sdkroot_record.clone();
            let mut data = vec![0u8; total_len];
            data[..header.len()].copy_from_slice(header);
            std::fs::write(&payload_src, &data).unwrap();
            let job_id = job_id.to_string();
            async move {
                let sb = mgr
                    .materialize(
                        &job_id,
                        &[
                            InputFile {
                                canonical_path: "sysroot/sdk".to_string(),
                                kind: InputKind::TreeBundle as i32,
                                is_executable: false,
                                digest: sdk_digest,
                                symlink_target: String::new(),
                            },
                            InputFile {
                                canonical_path: "sysroot/metadata.json".to_string(),
                                kind: InputKind::Regular as i32,
                                is_executable: false,
                                digest: meta_digest,
                                symlink_target: String::new(),
                            },
                        ],
                    )
                    .unwrap();
                let expected_sdkroot = sb.job_dir.join("sysroot/sdk");
                let uploader = Arc::new(MockUploader::default());
                let (_tx, rx) = tokio::sync::oneshot::channel();
                let outcome = LocalProcessExecutor::new()
                    .execute(
                        ExecutionContext {
                            job_id,
                            rustc_bin: mock_rustc,
                            sandbox: sb,
                            normalized_args: vec![
                                "--crate-type".to_string(),
                                "bin".to_string(),
                                "--out-dir".to_string(),
                                format!("{CANONICAL_PREFIX}/emit"),
                            ],
                            normalized_env: vec![EnvVar {
                                key: "SDKROOT".to_string(),
                                value: "/Applications/Xcode.app/bogus".to_string(),
                            }],
                            timeout: Duration::from_secs(10),
                            jobserver_fifo: None,
                            pipelined_tx: None,
                            shard_execution: None,
                            link_mode: LinkMode::ClientVirtualSysroot,
                            worker_glibc: Some(GlibcVersion {
                                major: 2,
                                minor: 39,
                            }),
                            sysroot_lld: Some(SysrootLldConfig {
                                lld_bin: PathBuf::from("/usr/bin/rust-lld"),
                                driver_bin: PathBuf::from("/usr/bin/false"),
                                target_triple: "aarch64-apple-darwin".to_string(),
                                dsymutil_bin: None,
                            }),
                            bitcode_shard: None,
                            parallel_frontend_threads: 0,
                            cpu_slots: 1,
                            min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                            slot_control_tx: None,
                            rustdoc_test: None,
                        },
                        rx,
                        uploader,
                    )
                    .await;
                let seen_sdkroot = std::fs::read_to_string(&sdkroot_record).unwrap();
                assert_eq!(seen_sdkroot, expected_sdkroot.to_string_lossy());
                outcome
            }
        };

        // 1. Small valid ARM64 Mach-O succeeds with linked_glibc == None.
        match run_case("job_darwin_small_ok", &valid_header, 128).await {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert_eq!(result.linked_glibc, None);
                assert!(result.outputs.iter().any(|o| o.rel_path == "demo_darwin"));
            }
            other => panic!("expected Completed for small Mach-O, got {other:?}"),
        }

        // 2. Large valid ARM64 Mach-O (> MAX_INLINE_OUTPUT_FILE_BYTES) succeeds with linked_glibc == None.
        match run_case("job_darwin_large_ok", &valid_header, large_size).await {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert_eq!(result.linked_glibc, None);
                assert!(result.outputs.iter().any(|o| o.rel_path == "demo_darwin"));
            }
            other => panic!("expected Completed for large Mach-O, got {other:?}"),
        }

        // 3. Small and Large fat Mach-O and ELF return LinkFallback.
        for (job_id, hdr, len) in [
            ("job_darwin_small_fat", &fat_header[..], 128),
            ("job_darwin_large_fat", &fat_header[..], large_size),
            ("job_darwin_small_elf", &elf_header[..], 128),
            ("job_darwin_large_elf", &elf_header[..], large_size),
        ] {
            match run_case(job_id, hdr, len).await {
                ExecutionOutcome::LinkFallback {
                    reason,
                    missing_native_libs,
                } => {
                    assert!(
                        reason.contains("invalid Darwin Mach-O output"),
                        "unexpected reason for {job_id}: {reason}"
                    );
                    assert!(missing_native_libs.is_empty());
                }
                other => panic!("expected LinkFallback for {job_id}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn read_pipe_bounded_caps_output_and_drains_writer_without_sigpipe() {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let cap = 16 * 1024;
        let total_write = 256 * 1024;
        let payload: Vec<u8> = (0..total_write).map(|i| (i % 251) as u8).collect();
        let expected_prefix = payload[..cap].to_vec();

        let writer_task = tokio::spawn(async move {
            writer.write_all(&payload).await?;
            writer.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let captured = read_pipe_bounded(reader, cap)
            .await
            .expect("read_pipe_bounded should succeed");
        writer_task
            .await
            .expect("writer task panicked")
            .expect("writer should complete without BrokenPipe");

        assert_eq!(captured.len(), cap);
        assert_eq!(captured, expected_prefix);
    }

    #[tokio::test]
    async fn bounded_stderr_line_reader_caps_long_line_and_total_bytes_while_parsing_valid_lines() {
        let max_line_bytes = 256;
        let max_stderr_bytes = 512;
        let json1 = b"{\"$message_type\":\"artifact\",\"emit\":\"metadata\",\"artifact\":\"a.rmeta\"}\n";
        let mut spam_line = vec![b'x'; max_line_bytes * 2];
        spam_line.push(b'\n');
        let json2 = b"{\"$message_type\":\"artifact\",\"emit\":\"metadata\",\"artifact\":\"b.rmeta\"}\n";
        let mut trailing_spam = vec![b'z'; max_stderr_bytes * 2];
        trailing_spam.push(b'\n');

        let mut raw_stream = Vec::new();
        raw_stream.extend_from_slice(json1);
        raw_stream.extend_from_slice(&spam_line);
        raw_stream.extend_from_slice(json2);
        raw_stream.extend_from_slice(&trailing_spam);

        let (mut writer, reader) = tokio::io::duplex(1024);
        let writer_task = tokio::spawn(async move {
            writer.write_all(&raw_stream).await?;
            writer.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let mut line_reader = BoundedStderrLineReader::new(reader, max_stderr_bytes, max_line_bytes);
        let first = line_reader
            .next_line(true)
            .await
            .expect("first line ok")
            .expect("expected json1");
        assert_eq!(first, json1);

        let second = line_reader
            .next_line(true)
            .await
            .expect("second line ok")
            .expect("expected json2 after skipping oversized line");
        assert_eq!(second, json2);

        assert!(
            line_reader
                .next_line(false)
                .await
                .expect("drain ok")
                .is_none()
        );

        writer_task
            .await
            .expect("writer task panicked")
            .expect("writer should drain cleanly to EOF");

        let captured = line_reader.into_captured();
        assert_eq!(captured.len(), max_stderr_bytes);
        assert!(captured.starts_with(json1));
    }

    #[tokio::test]
    async fn build_bitcode_lld_swap_replacements_rejects_excess_objects_and_excess_shims() {
        let dir = TempDir::new().unwrap();
        let emit_dir = dir.path().join("emit");
        let tmp_dir = dir.path().join("tmp");
        let bc_obj_dir = dir.path().join("bc_objs");
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::create_dir_all(&bc_obj_dir).unwrap();
        let llvm_lib_path = dir.path().join("libLLVM.so");
        let spec = crate::worker::bitcode::BitcodeCodeGenSpec {
            embed_bitcode: false,
            ..Default::default()
        };

        let too_many_objs: Vec<String> = (0..=MAX_BITCODE_SWAP_OBJECTS)
            .map(|i| format!("{CANONICAL_PREFIX}/emit/obj_{i}.rcgu.o"))
            .collect();
        let err_objs = build_bitcode_lld_swap_replacements(
            too_many_objs,
            &HashMap::new(),
            &emit_dir,
            &tmp_dir,
            &bc_obj_dir,
            &llvm_lib_path,
            &spec,
            true,
            &WorkerSandboxMode::None,
            Duration::from_secs(5),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err_objs.to_string().contains("exceeding limit"),
            "expected object cap error, got {err_objs:#}"
        );

        let err_shims = build_bitcode_lld_swap_replacements_with_limits(
            vec![format!("{CANONICAL_PREFIX}/tmp/unmatched_shim.rcgu.o")],
            &HashMap::new(),
            &emit_dir,
            &tmp_dir,
            &bc_obj_dir,
            &llvm_lib_path,
            &spec,
            true,
            &WorkerSandboxMode::None,
            Duration::from_secs(5),
            None,
            10,
            0,
        )
        .await
        .unwrap_err();
        assert!(
            err_shims.to_string().contains("on-demand shim compiles"),
            "expected shim cap error, got {err_shims:#}"
        );
    }

    #[tokio::test]
    async fn send_bitcode_swap_response_respects_write_timeout() {
        let (mut writer, _reader) = tokio::net::UnixStream::pair().unwrap();
        let big_chunk = [0u8; 4096];
        loop {
            match writer.try_write(&big_chunk) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected try_write error: {e}"),
            }
        }
        let one_byte = [0u8; 1];
        loop {
            match writer.try_write(&one_byte) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected 1-byte try_write error: {e}"),
            }
        }

        let resp = crate::worker::lld_driver::LldBitcodeSwapResponse {
            ok: true,
            replacements: HashMap::new(),
            error: None,
        };
        let err = send_bitcode_swap_response_with_timeout(
            &mut writer,
            &resp,
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("timed out"),
            "expected write timeout error, got {err}"
        );
    }

    #[tokio::test]
    async fn bitcode_cgu_read_semaphore_bounds_concurrency() {
        use std::sync::atomic::AtomicUsize;

        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BITCODE_CGU_READS));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut join_set = tokio::task::JoinSet::new();

        for _ in 0..32 {
            let sem_c = Arc::clone(&sem);
            let active_c = Arc::clone(&active);
            let max_active_c = Arc::clone(&max_active);
            join_set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.unwrap();
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                max_active_c.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                active_c.fetch_sub(1, Ordering::SeqCst);
            });
        }

        while let Some(res) = join_set.join_next().await {
            res.expect("task should not panic");
        }
        let observed_max = max_active.load(Ordering::SeqCst);
        assert!(observed_max <= MAX_CONCURRENT_BITCODE_CGU_READS);
        assert!(observed_max > 1);
    }

    #[test]
    fn collect_emit_dir_entries_enforces_file_and_dir_limits_and_total_bytes_check() {
        let dir = TempDir::new().unwrap();
        let sub_a = dir.path().join("sub_a");
        let sub_b = dir.path().join("sub_b");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        std::fs::write(dir.path().join("root.rmeta"), b"1").unwrap();
        std::fs::write(sub_a.join("a.o"), b"2").unwrap();
        std::fs::write(sub_b.join("b.o"), b"3").unwrap();

        let ok = collect_emit_dir_entries(dir.path(), 3, 2).expect("within limits");
        assert_eq!(ok.len(), 3);
        assert_eq!(ok[0].0, "root.rmeta");
        assert_eq!(ok[1].0, "sub_a/a.o");
        assert_eq!(ok[2].0, "sub_b/b.o");

        let file_err = collect_emit_dir_entries(dir.path(), 2, 2).unwrap_err();
        assert!(
            file_err.contains("output files"),
            "expected file limit error, got {file_err}"
        );

        let dir_err = collect_emit_dir_entries(dir.path(), 3, 1).unwrap_err();
        assert!(
            dir_err.contains("directories"),
            "expected dir limit error, got {dir_err}"
        );

        let mut acc = 0u64;
        assert!(check_emit_total_bytes(&mut acc, 100, 150).is_ok());
        assert_eq!(acc, 100);
        assert!(check_emit_total_bytes(&mut acc, 50, 150).is_ok());
        assert_eq!(acc, 150);
        let bytes_err = check_emit_total_bytes(&mut acc, 1, 150).unwrap_err();
        assert!(bytes_err.contains("total output size exceeded limit"));

        let mut overflow_acc = u64::MAX - 10;
        let overflow_err =
            check_emit_total_bytes(&mut overflow_acc, 20, MAX_EMIT_DIR_TOTAL_BYTES).unwrap_err();
        assert!(overflow_err.contains("total output size exceeded limit"));
    }

    #[tokio::test]
    async fn darwin_dsymutil_non_ns_symlinks_dsymutil_skips_dsym_leak_scan_and_validates_dwarf() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();

        let meta_bytes = serde_json::to_vec(&crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("15.2".to_string()),
            min_macos_version: Some("11.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        })
        .unwrap();
        let meta_digest = mgr
            .cas
            .put_bytes(None, false, &meta_bytes, Duration::from_secs(60))
            .unwrap();
        let mut sdk_entries = vec![crate::tree_bundle::TreeEntry {
            rel_path: "usr/lib/libSystem.tbd".to_string(),
            kind: crate::tree_bundle::TreeEntryKind::Regular {
                is_executable: false,
                data: b"--- !tapi-tbd\n".to_vec(),
            },
        }];
        let sdk_bundle_bytes = crate::tree_bundle::encode_tree_bundle(&mut sdk_entries).unwrap();
        let sdk_digest = blake3::hash(&sdk_bundle_bytes).to_hex().to_string();
        let _sdk_pin = mgr
            .tree_cache
            .put_bundle(&sdk_digest, &sdk_bundle_bytes, Duration::from_secs(60), &mgr.cas)
            .unwrap();

        let fake_dsymutil = dir.path().join("fake-dsymutil.sh");
        std::fs::write(&fake_dsymutil, "#!/bin/sh\necho fake-dsymutil\n").unwrap();
        std::fs::set_permissions(&fake_dsymutil, std::fs::Permissions::from_mode(0o755)).unwrap();

        let valid_header =
            make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 0);
        let mut exe_bytes = vec![0u8; 128];
        exe_bytes[..valid_header.len()].copy_from_slice(&valid_header);
        let exe_src = dir.path().join("exe.bin");
        std::fs::write(&exe_src, &exe_bytes).unwrap();

        let tc_bin = dir.path().join("tc/bin");
        std::fs::create_dir_all(&tc_bin).unwrap();
        let mock_rustc_with_dsym = tc_bin.join("mock-rustc-dsym.sh");
        std::fs::write(
            &mock_rustc_with_dsym,
            format!(
                "#!/bin/sh\nset -e\nout_dir=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--out-dir' ]; then out_dir=\"$a\"; fi\n  prev=\"$a\"\ndone\nresolved_dsym=$(command -v dsymutil)\ntest -x \"$resolved_dsym\"\ncp '{}' \"$out_dir/demo_dbg\"\nchmod +x \"$out_dir/demo_dbg\"\nmkdir -p \"$out_dir/demo_dbg.dSYM/Contents/Resources/DWARF\"\nprintf 'plist' > \"$out_dir/demo_dbg.dSYM/Contents/Info.plist\"\nprintf 'DWARF_LEAK_%s' \"$TMPDIR\" > \"$out_dir/demo_dbg.dSYM/Contents/Resources/DWARF/demo_dbg\"\n",
                exe_src.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &mock_rustc_with_dsym,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let mock_rustc_no_dsym = tc_bin.join("mock-rustc-no-dsym.sh");
        std::fs::write(
            &mock_rustc_no_dsym,
            format!(
                "#!/bin/sh\nset -e\nout_dir=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--out-dir' ]; then out_dir=\"$a\"; fi\n  prev=\"$a\"\ndone\ncp '{}' \"$out_dir/demo_dbg\"\nchmod +x \"$out_dir/demo_dbg\"\n",
                exe_src.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_rustc_no_dsym, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let run_dsym = |job_id: &str, rustc_bin: PathBuf| {
            let mgr = &mgr;
            let sdk_digest = sdk_digest.clone();
            let meta_digest = meta_digest.clone();
            let fake_dsymutil = fake_dsymutil.clone();
            let job_id = job_id.to_string();
            async move {
                let sb = mgr
                    .materialize(
                        &job_id,
                        &[
                            InputFile {
                                canonical_path: "sysroot/sdk".to_string(),
                                kind: InputKind::TreeBundle as i32,
                                is_executable: false,
                                digest: sdk_digest,
                                symlink_target: String::new(),
                            },
                            InputFile {
                                canonical_path: "sysroot/metadata.json".to_string(),
                                kind: InputKind::Regular as i32,
                                is_executable: false,
                                digest: meta_digest,
                                symlink_target: String::new(),
                            },
                        ],
                    )
                    .unwrap();
                let (_tx, rx) = tokio::sync::oneshot::channel();
                LocalProcessExecutor::new()
                    .execute(
                        ExecutionContext {
                            job_id,
                            rustc_bin,
                            sandbox: sb,
                            normalized_args: vec![
                                "--crate-type".to_string(),
                                "bin".to_string(),
                                "-C".to_string(),
                                "debuginfo=2".to_string(),
                                "-C".to_string(),
                                "split-debuginfo=packed".to_string(),
                                "--out-dir".to_string(),
                                format!("{CANONICAL_PREFIX}/emit"),
                            ],
                            normalized_env: Vec::new(),
                            timeout: Duration::from_secs(10),
                            jobserver_fifo: None,
                            pipelined_tx: None,
                            shard_execution: None,
                            link_mode: LinkMode::ClientVirtualSysroot,
                            worker_glibc: None,
                            sysroot_lld: Some(SysrootLldConfig {
                                lld_bin: PathBuf::from("/usr/bin/rust-lld"),
                                driver_bin: PathBuf::from("/usr/bin/false"),
                                target_triple: "aarch64-apple-darwin".to_string(),
                                dsymutil_bin: Some(fake_dsymutil),
                            }),
                            bitcode_shard: None,
                            parallel_frontend_threads: 0,
                            cpu_slots: 1,
                            min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                            slot_control_tx: None,
                            rustdoc_test: None,
                        },
                        rx,
                        Arc::new(MockUploader::default()),
                    )
                    .await
            }
        };

        // 1. Valid exe + .dSYM DWARF bundle succeeds, and leak inside .dSYM/ is ignored.
        match run_dsym("job_dsym_ok", mock_rustc_with_dsym).await {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert!(!result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
                assert!(result
                    .outputs
                    .iter()
                    .any(|o| o.rel_path == "demo_dbg.dSYM/Contents/Resources/DWARF/demo_dbg"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. Missing .dSYM DWARF bundle returns LinkFallback.
        match run_dsym("job_dsym_missing", mock_rustc_no_dsym).await {
            ExecutionOutcome::LinkFallback { reason, .. } => {
                assert!(
                    reason.contains("no .dSYM DWARF bundle"),
                    "unexpected LinkFallback reason: {reason}"
                );
            }
            other => panic!("expected LinkFallback, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dwo_output_skips_canonical_path_leak_scan() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();

        let mock_rustc_dwo = dir.path().join("mock-rustc-dwo.sh");
        let large_pad_len = MAX_INLINE_OUTPUT_FILE_BYTES + 64;
        std::fs::write(
            &mock_rustc_dwo,
            format!(
                "#!/bin/sh\nset -e\nout_dir=''\nprev=''\nfor a in \"$@\"; do\n  if [ \"$prev\" = '--out-dir' ]; then out_dir=\"$a\"; fi\n  prev=\"$a\"\ndone\nprintf '!<arch>\\n' > \"$out_dir/libdemo.rlib\"\nprintf 'DWO_SRC_LEAK:{CANONICAL_PREFIX}/src/lib.rs' > \"$out_dir/demo.small.dwo\"\ndd if=/dev/zero bs={large_pad_len} count=1 2>/dev/null > \"$out_dir/demo.large.dwo\"\nprintf '{CANONICAL_PREFIX}/src/lib.rs' >> \"$out_dir/demo.large.dwo\"\n",
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_rustc_dwo, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sb = mgr.materialize("job_dwo_leak_skip", &[]).unwrap();
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_dwo_leak_skip".to_string(),
                    rustc_bin: mock_rustc_dwo,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "rlib".to_string(),
                        "--out-dir".to_string(),
                        format!("{CANONICAL_PREFIX}/emit"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx,
                Arc::new(MockUploader::default()),
            )
            .await;

        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert!(!result.embeds_canonical_src_path);
                assert!(!result.embeds_canonical_out_path);
                assert!(result.outputs.iter().any(|o| o.rel_path == "demo.small.dwo"));
                assert!(result.outputs.iter().any(|o| o.rel_path == "demo.large.dwo"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_rustdoc_test_arg_splicing_force_merge_retry_should_panic_and_stdout_missing_libs()
    {
        use crate::cas::decode_inline_blob;
        use crate::doctest::{
            DOCTEST_MANIFEST_FILENAME, DoctestManifest, ENV_DOCTEST_CAPTURE_DIR,
            UNMERGED_SHOULD_PANIC_FALLBACK_REASON,
        };
        use crate::proto::RustdocMergeMode;

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();

        let elf_bytes = build_synthetic_elf64_with_dt_needed(&["libc.so.6"], 0);
        let elf_fixture = dir.path().join("synthetic_rust_out");
        std::fs::write(&elf_fixture, &elf_bytes).unwrap();
        std::fs::set_permissions(&elf_fixture, std::fs::Permissions::from_mode(0o755)).unwrap();

        let capture_script = dir.path().join("fake-doctest-capture.sh");
        std::fs::write(
            &capture_script,
            "#!/bin/sh\nset -e\ncp \"$1\" \"$SHARDC_DOCTEST_CAPTURE_DIR/bin-captured-$$\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&capture_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let make_sysroot = |sb: &crate::worker::sandbox::MaterializedSandbox| {
            let sysroot_dir = sb.job_dir.join("sysroot");
            std::fs::create_dir_all(&sysroot_dir).unwrap();
            let meta = crate::client::sysroot::SysrootMetadata {
                version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
                flavor: crate::client::sysroot::SysrootFlavor::Linux,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                client_glibc: Some((2, 35)),
                pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
                has_pie_crt: true,
                has_non_pie_crt: false,
                sdk_version: None,
                min_macos_version: None,
                arch: None,
                ext_dirs: Vec::new(),
                framework_dirs: Vec::new(),
                msvc_version: None,
                sdk_lib_dirs: Vec::new(),
            };
            std::fs::write(
                sysroot_dir.join("metadata.json"),
                serde_json::to_vec(&meta).unwrap(),
            )
            .unwrap();
        };

        let make_vsys = || SysrootLldConfig {
            lld_bin: PathBuf::from("/usr/bin/rust-lld"),
            driver_bin: PathBuf::from("/usr/bin/false"),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            dsymutil_bin: None,
        };

        // 1. Default mode: verifies no --remap-path-prefix, no -Z threads, env stripping of
        //    RUSTDOC*/RUSTC_BOOTSTRAP/SHARDC_DOCTEST_CAPTURE_DIR, non-ns stdout normalization,
        //    and host-side consolidation into emit/doctest-manifest.json + emit/doctests/0/rust_out.
        let env_log_1 = dir.path().join("env1.log");
        let args_log_1 = dir.path().join("args1.log");
        let fake_rustdoc_ok = dir.path().join("fake-rustdoc-ok.sh");
        std::fs::write(
            &fake_rustdoc_ok,
            format!(
                r#"#!/bin/sh
set -e
printf '%s\n' "$@" > "{args_log}"
{{
  echo "RUSTDOC=${{RUSTDOC-<unset>}}"
  echo "RUSTDOCFLAGS=${{RUSTDOCFLAGS-<unset>}}"
  echo "RUSTDOC_CUSTOM=${{RUSTDOC_CUSTOM-<unset>}}"
  echo "RUSTC_BOOTSTRAP=${{RUSTC_BOOTSTRAP-<unset>}}"
  echo "CAPTURE_DIR=${{{cap_env}-<unset>}}"
}} > "{env_log}"
runtool=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--test-runtool" ]; then
    runtool="$a"
    break
  fi
  prev="$a"
done
"$runtool" "{elf}"
echo "running 1 test from $PWD/lib.rs"
"#,
                args_log = args_log_1.display(),
                env_log = env_log_1.display(),
                cap_env = ENV_DOCTEST_CAPTURE_DIR,
                elf = elf_fixture.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustdoc_ok, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let sb1 = mgr.materialize("job_rd_ok", &[]).unwrap();
        let sb1_root = sb1.job_dir.to_string_lossy().into_owned();
        make_sysroot(&sb1);
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let out1 = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rd_ok".to_string(),
                    rustc_bin: fake_rustdoc_ok,
                    sandbox: sb1,
                    normalized_args: vec![
                        "--test".to_string(),
                        "--".to_string(),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: vec![
                        EnvVar {
                            key: "RUSTDOC".to_string(),
                            value: "/evil/rustdoc".to_string(),
                        },
                        EnvVar {
                            key: "RUSTDOCFLAGS".to_string(),
                            value: "--evil".to_string(),
                        },
                        EnvVar {
                            key: "RUSTDOC_CUSTOM".to_string(),
                            value: "evil".to_string(),
                        },
                        EnvVar {
                            key: "RUSTC_BOOTSTRAP".to_string(),
                            value: "1".to_string(),
                        },
                        EnvVar {
                            key: ENV_DOCTEST_CAPTURE_DIR.to_string(),
                            value: "/tmp/spoof-cap".to_string(),
                        },
                    ],
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(make_vsys()),
                    bitcode_shard: None,
                    parallel_frontend_threads: 4,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: Some(RustdocTestExecConfig {
                        merge_mode: RustdocMergeMode::RustdocMergeDefault,
                        rustc_release: "1.99.1".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        capture_bin: capture_script.clone(),
                    }),
                },
                rx1,
                Arc::new(MockUploader::default()),
            )
            .await;
        match out1 {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                let stdout_str = String::from_utf8_lossy(&result.stdout);
                assert!(
                    stdout_str.contains("/__shardc__/src/lib.rs")
                        && !stdout_str.contains(&sb1_root),
                    "expected normalized stdout, got: {stdout_str:?}"
                );
                let args_logged = std::fs::read_to_string(&args_log_1).unwrap();
                assert!(!args_logged.contains("--remap-path-prefix"), "args: {args_logged}");
                assert!(!args_logged.contains("threads="), "args: {args_logged}");
                let pos_runtool = args_logged.find("--test-runtool").unwrap();
                let pos_dd = args_logged.find("\n--\n").unwrap();
                assert!(pos_runtool < pos_dd, "runtool must be spliced before --");
                let env_logged = std::fs::read_to_string(&env_log_1).unwrap();
                assert!(env_logged.contains("RUSTDOC=<unset>\n"), "{env_logged}");
                assert!(env_logged.contains("RUSTDOCFLAGS=<unset>\n"), "{env_logged}");
                assert!(env_logged.contains("RUSTDOC_CUSTOM=<unset>\n"), "{env_logged}");
                assert!(env_logged.contains("RUSTC_BOOTSTRAP=<unset>\n"), "{env_logged}");
                assert!(!env_logged.contains("/tmp/spoof-cap"), "{env_logged}");

                let manifest_out = result
                    .outputs
                    .iter()
                    .find(|o| o.rel_path == DOCTEST_MANIFEST_FILENAME)
                    .expect("doctest-manifest.json output");
                let bin_out = result
                    .outputs
                    .iter()
                    .find(|o| o.rel_path == "doctests/0/rust_out")
                    .expect("doctests/0/rust_out output");
                let (_, manifest_bytes) = inline_outputs
                    .iter()
                    .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap())
                    .find(|(d, _)| d == &manifest_out.digest)
                    .unwrap();
                let manifest: DoctestManifest =
                    serde_json::from_slice(&manifest_bytes).unwrap();
                assert_eq!(manifest.executables.len(), 1);
                assert_eq!(manifest.executables[0].digest, bin_out.digest);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. DriverKind::Rustc keeps RUSTC_BOOTSTRAP in env.
        let env_log_rustc = dir.path().join("env_rustc.log");
        let fake_rustc_env = dir.path().join("fake-rustc-env.sh");
        std::fs::write(
            &fake_rustc_env,
            format!(
                "#!/bin/sh\necho \"RUSTC_BOOTSTRAP=${{RUSTC_BOOTSTRAP-<unset>}}\" > \"{}\"\n",
                env_log_rustc.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustc_env, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sb_rustc = mgr.materialize("job_rustc_bootstrap_ok", &[]).unwrap();
        let (_tx_r, rx_r) = tokio::sync::oneshot::channel();
        let out_r = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rustc_bootstrap_ok".to_string(),
                    rustc_bin: fake_rustc_env,
                    sandbox: sb_rustc,
                    normalized_args: Vec::new(),
                    normalized_env: vec![EnvVar {
                        key: "RUSTC_BOOTSTRAP".to_string(),
                        value: "1".to_string(),
                    }],
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                rx_r,
                Arc::new(MockUploader::default()),
            )
            .await;
        assert!(matches!(
            out_r,
            ExecutionOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));
        assert_eq!(
            std::fs::read_to_string(&env_log_rustc).unwrap().trim(),
            "RUSTC_BOOTSTRAP=1"
        );

        // 3. ForceMerged: stable injects RUSTC_BOOTSTRAP=1 & --merge-doctests=yes on attempt 0,
        //    then retries once in default mode on merge error while wiping capture/ & lld_fallback.txt;
        //    nightly omits RUSTC_BOOTSTRAP=1 even on attempt 0.
        let attempt_log_stable = dir.path().join("force_stable.log");
        let sb_force_stable = mgr.materialize("job_rd_force_stable", &[]).unwrap();
        make_sysroot(&sb_force_stable);
        let fallback_file_stable = sb_force_stable.ctl_dir.join("lld_fallback.txt");
        let fake_rustdoc_force_stable = dir.path().join("fake-rustdoc-force-stable.sh");
        std::fs::write(
            &fake_rustdoc_force_stable,
            format!(
                r#"#!/bin/sh
set -e
echo "ARGS=$* BOOTSTRAP=${{RUSTC_BOOTSTRAP-<unset>}}" >> "{attempt_log}"
case " $* " in
  *" --merge-doctests=yes "*)
    cp "{elf}" "${cap_env}/bin-stale"
    echo "stale fallback" > "{fb_file}"
    echo "error: Unrecognized option: 'merge-doctests'" >&2
    exit 1
    ;;
esac
if [ -e "{fb_file}" ]; then
  echo "lld_fallback.txt was not wiped!" >&2
  exit 2
fi
if ls "${cap_env}"/bin-* >/dev/null 2>&1; then
  echo "capture_dir was not wiped!" >&2
  exit 3
fi
runtool=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--test-runtool" ]; then
    runtool="$a"
    break
  fi
  prev="$a"
done
"$runtool" "{elf}"
"#,
                attempt_log = attempt_log_stable.display(),
                elf = elf_fixture.display(),
                cap_env = ENV_DOCTEST_CAPTURE_DIR,
                fb_file = fallback_file_stable.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &fake_rustdoc_force_stable,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let (_tx_fs, rx_fs) = tokio::sync::oneshot::channel();
        let out_fs = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rd_force_stable".to_string(),
                    rustc_bin: fake_rustdoc_force_stable,
                    sandbox: sb_force_stable,
                    normalized_args: vec![
                        "--test".to_string(),
                        "--".to_string(),
                        format!("{CANONICAL_PREFIX}/src/lib.rs"),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(make_vsys()),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: Some(RustdocTestExecConfig {
                        merge_mode: RustdocMergeMode::RustdocMergeForceMerged,
                        rustc_release: "1.94.0".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        capture_bin: capture_script.clone(),
                    }),
                },
                rx_fs,
                Arc::new(MockUploader::default()),
            )
            .await;
        match out_fs {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0);
                assert!(result
                    .outputs
                    .iter()
                    .any(|o| o.rel_path == "doctests/0/rust_out"));
                assert!(!result.outputs.iter().any(|o| o.rel_path.contains("stale")));
            }
            other => panic!("expected Completed after retry, got {other:?}"),
        }
        let log_lines: Vec<String> = std::fs::read_to_string(&attempt_log_stable)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert_eq!(log_lines.len(), 2, "expected 2 attempts: {log_lines:?}");
        assert!(log_lines[0].contains("--merge-doctests=yes"));
        assert!(log_lines[0].contains("BOOTSTRAP=1"));
        assert!(!log_lines[1].contains("--merge-doctests=yes"));
        assert!(log_lines[1].contains("BOOTSTRAP=<unset>"));

        // ForceMerged on nightly omits RUSTC_BOOTSTRAP=1.
        let attempt_log_nightly = dir.path().join("force_nightly.log");
        let fake_rustdoc_nightly = dir.path().join("fake-rustdoc-force-nightly.sh");
        std::fs::write(
            &fake_rustdoc_nightly,
            format!(
                "#!/bin/sh\necho \"BOOTSTRAP=${{RUSTC_BOOTSTRAP-<unset>}} ARGS=$*\" > \"{}\"\n",
                attempt_log_nightly.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &fake_rustdoc_nightly,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let sb_nightly = mgr.materialize("job_rd_force_nightly", &[]).unwrap();
        let (_tx_fn, rx_fn) = tokio::sync::oneshot::channel();
        let out_fn = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rd_force_nightly".to_string(),
                    rustc_bin: fake_rustdoc_nightly,
                    sandbox: sb_nightly,
                    normalized_args: vec!["--test".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::None,
                    worker_glibc: None,
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: Some(RustdocTestExecConfig {
                        merge_mode: RustdocMergeMode::RustdocMergeForceMerged,
                        rustc_release: "1.100.0-nightly".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        capture_bin: capture_script.clone(),
                    }),
                },
                rx_fn,
                Arc::new(MockUploader::default()),
            )
            .await;
        assert!(matches!(
            out_fn,
            ExecutionOutcome::Completed { ref result, .. } if result.exit_code == 0
        ));
        let nightly_log = std::fs::read_to_string(&attempt_log_nightly).unwrap();
        assert!(nightly_log.contains("BOOTSTRAP=<unset>"), "{nightly_log}");
        assert!(nightly_log.contains("--merge-doctests=yes"), "{nightly_log}");

        // 4. Unmerged should_panic returns non-retryable LinkFallback across LinkModes.
        let fake_rustdoc_panic = dir.path().join("fake-rustdoc-panic.sh");
        std::fs::write(
            &fake_rustdoc_panic,
            "#!/bin/sh\nprintf '%s\\n' \"Test executable succeeded, but it's marked \\`should_panic\\`\"\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_rustdoc_panic, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let sb_panic = mgr.materialize("job_rd_should_panic", &[]).unwrap();
        let (_tx_sp, rx_sp) = tokio::sync::oneshot::channel();
        let out_sp = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rd_should_panic".to_string(),
                    rustc_bin: fake_rustdoc_panic,
                    sandbox: sb_panic,
                    normalized_args: vec!["--test".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::WorkerNativeLibc,
                    worker_glibc: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    sysroot_lld: None,
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: Some(RustdocTestExecConfig {
                        merge_mode: RustdocMergeMode::RustdocMergeDefault,
                        rustc_release: "1.99.1".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        capture_bin: capture_script.clone(),
                    }),
                },
                rx_sp,
                Arc::new(MockUploader::default()),
            )
            .await;
        match out_sp {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert_eq!(reason, UNMERGED_SHOULD_PANIC_FALLBACK_REASON);
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback, got {other:?}"),
        }

        // 5. Missing native lib emitted to stdout (rustdoc doctest compile output) triggers
        //    LinkFallback with deduplicated missing_native_libs under ClientVirtualSysroot.
        let fake_rustdoc_missing_lib = dir.path().join("fake-rustdoc-missing-lib.sh");
        std::fs::write(
            &fake_rustdoc_missing_lib,
            "#!/bin/sh\necho \"error: linking with \\`shardc-lld-driver\\` failed: exit status: 1\"\necho \"  = note: rust-lld: error: unable to find library -lfoo\"\necho \"  = note: rust-lld: error: unable to find library -lbar\" >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(
            &fake_rustdoc_missing_lib,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let sb_ml = mgr.materialize("job_rd_missing_lib", &[]).unwrap();
        make_sysroot(&sb_ml);
        let (_tx_ml, rx_ml) = tokio::sync::oneshot::channel();
        let out_ml = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_rd_missing_lib".to_string(),
                    rustc_bin: fake_rustdoc_missing_lib,
                    sandbox: sb_ml,
                    normalized_args: vec!["--test".to_string()],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(make_vsys()),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: Some(RustdocTestExecConfig {
                        merge_mode: RustdocMergeMode::RustdocMergeDefault,
                        rustc_release: "1.99.1".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        capture_bin: capture_script,
                    }),
                },
                rx_ml,
                Arc::new(MockUploader::default()),
            )
            .await;
        match out_ml {
            ExecutionOutcome::LinkFallback {
                missing_native_libs,
                ..
            } => {
                assert_eq!(missing_native_libs, vec!["bar".to_string(), "foo".to_string()]);
            }
            other => panic!("expected LinkFallback with missing libs, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_rustdoc_test_darwin_macho_manifest_exemption_zero_exe_and_corrupt_rejection() {
        use crate::cas::decode_inline_blob;
        use crate::doctest::{DOCTEST_MANIFEST_FILENAME, DoctestManifest};
        use crate::proto::RustdocMergeMode;

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            32 * 1024 * 1024,
            true,
        )
        .unwrap();

        let capture_script = dir.path().join("fake-doctest-capture.sh");
        std::fs::write(
            &capture_script,
            "#!/bin/sh\nset -e\ncp \"$1\" \"$SHARDC_DOCTEST_CAPTURE_DIR/bin-captured-$$\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&capture_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let darwin_meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("14.5".to_string()),
            min_macos_version: Some("13.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let meta_bytes = serde_json::to_vec(&darwin_meta).unwrap();

        let payload_path = dir.path().join("doctest_payload.bin");
        let fake_rustdoc_with_exe = dir.path().join("fake-rustdoc-darwin-exe.sh");
        std::fs::write(
            &fake_rustdoc_with_exe,
            format!(
                r#"#!/bin/sh
set -e
runtool=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--test-runtool" ]; then
    runtool="$a"
    break
  fi
  prev="$a"
done
"$runtool" "{payload}"
"#,
                payload = payload_path.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &fake_rustdoc_with_exe,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let fake_rustdoc_zero_exe = dir.path().join("fake-rustdoc-darwin-zero.sh");
        std::fs::write(&fake_rustdoc_zero_exe, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(
            &fake_rustdoc_zero_exe,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let run_case = |job_id: &str, payload: Option<Vec<u8>>| {
            let mgr = &mgr;
            let meta_bytes = &meta_bytes;
            let payload_path = &payload_path;
            let capture_script = capture_script.clone();
            let rustc_bin = if let Some(bytes) = payload {
                std::fs::write(payload_path, bytes).unwrap();
                fake_rustdoc_with_exe.clone()
            } else {
                fake_rustdoc_zero_exe.clone()
            };
            let job_id = job_id.to_string();
            async move {
                let sb = mgr.materialize(&job_id, &[]).unwrap();
                let sysroot_dir = sb.job_dir.join("sysroot");
                std::fs::create_dir_all(&sysroot_dir).unwrap();
                std::fs::write(sysroot_dir.join("metadata.json"), meta_bytes).unwrap();
                let (_tx, rx) = tokio::sync::oneshot::channel();
                LocalProcessExecutor::new()
                    .execute(
                        ExecutionContext {
                            job_id,
                            rustc_bin,
                            sandbox: sb,
                            normalized_args: vec![
                                "--test".to_string(),
                                "--".to_string(),
                                format!("{CANONICAL_PREFIX}/src/lib.rs"),
                            ],
                            normalized_env: Vec::new(),
                            timeout: Duration::from_secs(10),
                            jobserver_fifo: None,
                            pipelined_tx: None,
                            shard_execution: None,
                            link_mode: LinkMode::ClientVirtualSysroot,
                            worker_glibc: None,
                            sysroot_lld: Some(SysrootLldConfig {
                                lld_bin: PathBuf::from("/usr/bin/rust-lld"),
                                driver_bin: PathBuf::from("/usr/bin/false"),
                                target_triple: "aarch64-apple-darwin".to_string(),
                                dsymutil_bin: None,
                            }),
                            bitcode_shard: None,
                            parallel_frontend_threads: 0,
                            cpu_slots: 1,
                            min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                            slot_control_tx: None,
                            rustdoc_test: Some(RustdocTestExecConfig {
                                merge_mode: RustdocMergeMode::RustdocMergeDefault,
                                rustc_release: "1.99.1".to_string(),
                                target_triple: "aarch64-apple-darwin".to_string(),
                                capture_bin: capture_script,
                            }),
                        },
                        rx,
                        Arc::new(MockUploader::default()),
                    )
                    .await
            }
        };

        let valid_hdr =
            make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 0);

        // 1. Small 1-exe case (<= MAX_INLINE_OUTPUT_FILE_BYTES)
        match run_case("job_rd_darwin_small", Some(valid_hdr.to_vec())).await {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                let manifest_out = result
                    .outputs
                    .iter()
                    .find(|o| o.rel_path == DOCTEST_MANIFEST_FILENAME)
                    .expect("doctest-manifest.json output");
                assert!(
                    result
                        .outputs
                        .iter()
                        .any(|o| o.rel_path == "doctests/0/rust_out"),
                    "expected doctests/0/rust_out in {:?}",
                    result.outputs
                );
                let (_, manifest_bytes) = inline_outputs
                    .iter()
                    .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap())
                    .find(|(d, _)| d == &manifest_out.digest)
                    .unwrap();
                let manifest: DoctestManifest = serde_json::from_slice(&manifest_bytes).unwrap();
                assert_eq!(manifest.executables.len(), 1);
            }
            other => panic!("expected Completed for small Darwin doctest, got {other:?}"),
        }

        // 2. Large 1-exe case (> MAX_INLINE_OUTPUT_FILE_BYTES)
        let mut large_payload = vec![0u8; MAX_INLINE_OUTPUT_FILE_BYTES + 4096];
        large_payload[..valid_hdr.len()].copy_from_slice(&valid_hdr);
        match run_case("job_rd_darwin_large", Some(large_payload)).await {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                let manifest_out = result
                    .outputs
                    .iter()
                    .find(|o| o.rel_path == DOCTEST_MANIFEST_FILENAME)
                    .expect("doctest-manifest.json output");
                let bin_out = result
                    .outputs
                    .iter()
                    .find(|o| o.rel_path == "doctests/0/rust_out")
                    .expect("doctests/0/rust_out output");
                assert!(bin_out.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64);
                let (_, manifest_bytes) = inline_outputs
                    .iter()
                    .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap())
                    .find(|(d, _)| d == &manifest_out.digest)
                    .unwrap();
                let manifest: DoctestManifest = serde_json::from_slice(&manifest_bytes).unwrap();
                assert_eq!(manifest.executables.len(), 1);
                assert_eq!(manifest.executables[0].digest, bin_out.digest);
            }
            other => panic!("expected Completed for large Darwin doctest, got {other:?}"),
        }

        // 3. 0-exe case: fake rustdoc exits 0 without calling --test-runtool
        match run_case("job_rd_darwin_zero_exe", None).await {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => {
                assert_eq!(result.exit_code, 0);
                assert_eq!(
                    result.outputs.len(),
                    1,
                    "expected only doctest-manifest.json, got {:?}",
                    result.outputs
                );
                assert_eq!(result.outputs[0].rel_path, DOCTEST_MANIFEST_FILENAME);
                let (_, manifest_bytes) = inline_outputs
                    .iter()
                    .map(|b| decode_inline_blob(b.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES).unwrap())
                    .find(|(d, _)| d == &result.outputs[0].digest)
                    .unwrap();
                let manifest: DoctestManifest = serde_json::from_slice(&manifest_bytes).unwrap();
                assert!(manifest.executables.is_empty());
            }
            other => panic!("expected Completed for 0-exe Darwin doctest, got {other:?}"),
        }

        // 4. Corrupt-exe case: valid MH_MAGIC_64 + invalid filetype = 6 (MH_DYLIB)
        let corrupt_hdr = make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, 6, 0);
        match run_case("job_rd_darwin_corrupt", Some(corrupt_hdr.to_vec())).await {
            ExecutionOutcome::LinkFallback {
                reason,
                missing_native_libs,
            } => {
                assert!(
                    reason.contains("invalid Darwin Mach-O output doctests/0/rust_out"),
                    "unexpected LinkFallback reason: {reason}"
                );
                assert!(missing_native_libs.is_empty());
            }
            other => panic!("expected LinkFallback for corrupt Darwin doctest, got {other:?}"),
        }
    }

    #[test]
    fn max_bitcode_rlib_repack_bytes_uses_fsize_and_emit_ceiling() {
        assert_eq!(
            max_bitcode_rlib_repack_bytes(&WorkerSandboxMode::None),
            MAX_EMIT_DIR_TOTAL_BYTES
        );
        let linux_ns = |max_job_fsize_bytes| WorkerSandboxMode::LinuxNs {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            max_job_fsize_bytes,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
        };
        let default_cap = max_bitcode_rlib_repack_bytes(&linux_ns(
            crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
        ));
        assert_eq!(default_cap, crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES);
        assert!(default_cap >= 850 * 1024 * 1024);
        assert_eq!(
            max_bitcode_rlib_repack_bytes(&linux_ns(0)),
            MAX_EMIT_DIR_TOTAL_BYTES
        );
        assert_eq!(
            max_bitcode_rlib_repack_bytes(&linux_ns(MAX_EMIT_DIR_TOTAL_BYTES * 2)),
            MAX_EMIT_DIR_TOTAL_BYTES
        );
    }

    #[tokio::test]
    async fn linker_plugin_lto_fails_closed_when_lld_outside_sysroot() {
        let dir = TempDir::new().unwrap();
        let rustc_sysroot = dir.path().join("toolchain");
        let fake_rustc = rustc_sysroot.join("bin").join("rustc");
        std::fs::create_dir_all(fake_rustc.parent().unwrap()).unwrap();
        std::fs::write(&fake_rustc, b"#!/bin/sh\nexit 0\n").unwrap();

        let outside_lld = dir.path().join("usr_bin").join("ld.lld");
        std::fs::create_dir_all(outside_lld.parent().unwrap()).unwrap();
        std::fs::write(&outside_lld, b"system-lld").unwrap();

        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            32 * 1024 * 1024,
            true,
        )
        .unwrap();
        let sb = mgr.materialize("job_lto_outside_lld", &[]).unwrap();
        let sysroot_dir = sb.job_dir.join("sysroot");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        let meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 31)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: true,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();

        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let uploader = Arc::new(MockUploader::default());
        let outcome = LocalProcessExecutor::new()
            .execute(
                ExecutionContext {
                    job_id: "job_lto_outside_lld".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "-C".to_string(),
                        "linker-plugin-lto".to_string(),
                        "src/main.rs".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(5),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: outside_lld,
                        driver_bin: dir.path().join("shardc-lld-driver"),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    dtlto_config: None,
                    real_ws_manifest_root: None,
                    post_link_bg_tx: None,
                    slot_control_tx: None,
                    rustdoc_test: None,
                },
                cancel_rx,
                uploader,
            )
            .await;

        assert!(
            matches!(
                outcome,
                ExecutionOutcome::LinkFallback { ref reason, ref missing_native_libs }
                if reason == "linker-plugin-lto requires toolchain-bundled Linux rust-lld"
                    && missing_native_libs.is_empty()
            ),
            "expected LinkFallback for out-of-sysroot lld, got {outcome:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_dist_file_validation_confinement_and_emit_dir_cleanup() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct MockDtltoBridge {
            compile_locally: bool,
            submitted: std::sync::Mutex<Vec<crate::proto::ThinLtoBatchSubmit>>,
            cancelled: std::sync::Mutex<Vec<(String, String, String)>>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for MockDtltoBridge {
            async fn submit_and_upload_missing(
                &self,
                submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                self.submitted.lock().unwrap().push(submit);
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                let mut results = Vec::with_capacity(job_count);
                for idx in 0..job_count {
                    results.push(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: idx as u32,
                        compile_locally: self.compile_locally,
                        obj_digest: String::new(),
                        obj_raw_size: 0,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    });
                }
                Ok(DtltoBatchExecutionOutcome { results })
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("not expected in local fallback test".to_string())
            }

            async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str) {
                self.cancelled.lock().unwrap().push((
                    batch_id.to_string(),
                    parent_job_id.to_string(),
                    reason.to_string(),
                ));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let dtlto_dir = dir.path().join("dtlto");
        let emit_dir = dir.path().join("emit");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(dtlto_dir.join("native")).unwrap();
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary";
        let imp_bytes = b"BC\xc0\xdeimport";
        let idx_bytes = b"thinlto-index-payload";
        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        let imp_digest = blake3::hash(imp_bytes).to_hex().to_string();
        let idx_digest = blake3::hash(idx_bytes).to_hex().to_string();

        let primary_name = format!("{primary_digest}.bc");
        let imp_name = format!("{imp_digest}.bc");
        std::fs::write(dtlto_dir.join(&primary_name), primary_bytes).unwrap();
        std::fs::write(dtlto_dir.join(&imp_name), imp_bytes).unwrap();
        std::fs::write(dtlto_dir.join("native/0_0_abc.o"), b"native").unwrap();
        std::fs::write(emit_dir.join("bin.0.thinlto.bc"), idx_bytes).unwrap();
        std::fs::write(emit_dir.join("bin.0.thinlto.bc.imports"), b"").unwrap();
        std::fs::write(emit_dir.join("final_bin"), b"keep-me").unwrap();

        let valid_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2",
                    "-fPIC"
                ],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    format!("/__shardc__/dtlto/{primary_name}"),
                    "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc",
                    "-o",
                    "/__shardc__/emit/bin.0.native.o"
                ],
                "inputs": [
                    format!("/__shardc__/dtlto/{primary_name}"),
                    "/__shardc__/emit/bin.0.thinlto.bc",
                    format!("/__shardc__/dtlto/{imp_name}")
                ],
                "outputs": ["/__shardc__/emit/bin.0.native.o"]
            }]
        });
        let dist_path = emit_dir.join("bin.dist-file.json");
        std::fs::write(&dist_path, serde_json::to_vec(&valid_json).unwrap()).unwrap();

        // 1. Valid dist-file.json parsing & flag stripping.
        let tracked = std::sync::Mutex::new(HashSet::new());
        let empty_digests = HashMap::new();
        let parsed = parse_and_validate_dist_file(
            "/__shardc__/emit/bin.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-1",
            &tracked,
            None,
            &empty_digests,
        )
        .expect("valid dist-file.json must parse");
        assert_eq!(
            parsed.validated_common_args,
            vec!["--target=x86_64-unknown-linux-gnu", "-O2", "-fPIC"]
        );
        assert_eq!(parsed.submit.jobs.len(), 1);
        assert_eq!(parsed.submit.jobs[0].primary_bc_name, primary_name);
        assert_eq!(
            parsed.submit.jobs[0].index_bc_name,
            format!("{idx_digest}.thinlto.bc")
        );
        assert_eq!(parsed.submit.jobs[0].imports[0].name, imp_name);
        assert_eq!(parsed.digest_to_host_file.len(), 3);
        {
            let t = tracked.lock().unwrap();
            assert!(t.contains(Path::new("bin.dist-file.json")));
            assert!(t.contains(Path::new("bin.0.thinlto.bc")));
            assert!(t.contains(Path::new("bin.0.thinlto.bc.imports")));
            assert!(t.contains(Path::new("bin.0.native.o")));
        }

        // 2. Reject non-single-component or emit-rooted primary/imports.
        std::fs::create_dir_all(dtlto_dir.join("sub")).unwrap();
        std::fs::write(dtlto_dir.join("sub/nested.bc"), primary_bytes).unwrap();
        std::fs::write(emit_dir.join("bad_imp.bc"), imp_bytes).unwrap();
        for bad_json in [
            serde_json::json!({
                "common": { "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"], "inputs": [] },
                "jobs": [{
                    "args": ["/__shardc__/dtlto/sub/nested.bc", "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc", "-o/__shardc__/emit/bin.0.native.o"],
                    "inputs": ["/__shardc__/dtlto/sub/nested.bc", "/__shardc__/emit/bin.0.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/bin.0.native.o"]
                }]
            }),
            serde_json::json!({
                "common": { "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"], "inputs": [] },
                "jobs": [{
                    "args": [format!("/__shardc__/dtlto/{primary_name}"), "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc", "-o", "/__shardc__/emit/bin.0.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_name}"), "/__shardc__/emit/bin.0.thinlto.bc", "/__shardc__/emit/bad_imp.bc"],
                    "outputs": ["/__shardc__/emit/bin.0.native.o"]
                }]
            }),
            // 3. Reject unexpected job.args tokens.
            serde_json::json!({
                "common": { "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"], "inputs": [] },
                "jobs": [{
                    "args": [format!("/__shardc__/dtlto/{primary_name}"), "-Xclang", "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc", "-o", "/__shardc__/emit/bin.0.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_name}"), "/__shardc__/emit/bin.0.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/bin.0.native.o"]
                }]
            }),
        ] {
            let bad_path = emit_dir.join("bad.dist-file.json");
            std::fs::write(&bad_path, serde_json::to_vec(&bad_json).unwrap()).unwrap();
            assert!(
                parse_and_validate_dist_file(
                    "/__shardc__/emit/bad.dist-file.json",
                    &emit_dir,
                    &dtlto_dir,
                    "x86_64-unknown-linux-gnu",
                    22,
                    "job-1",
                    &tracked,
                    None,
                    &empty_digests,
                )
                .is_err()
            );
        }

        // 4. Reject symlink replacement on ConfinedHostFile.
        let outside_file = dir.path().join("outside.bc");
        std::fs::write(&outside_file, b"outside").unwrap();
        let sym_name = "sym.bc";
        symlink(&outside_file, dtlto_dir.join(sym_name)).unwrap();
        let sym_json = serde_json::json!({
            "common": { "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"], "inputs": [] },
            "jobs": [{
                "args": [format!("/__shardc__/dtlto/{sym_name}"), "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc", "-o", "/__shardc__/emit/bin.0.native.o"],
                "inputs": [format!("/__shardc__/dtlto/{sym_name}"), "/__shardc__/emit/bin.0.thinlto.bc"],
                "outputs": ["/__shardc__/emit/bin.0.native.o"]
            }]
        });
        std::fs::write(emit_dir.join("sym.dist-file.json"), serde_json::to_vec(&sym_json).unwrap()).unwrap();
        assert!(
            parse_and_validate_dist_file(
                "/__shardc__/emit/sym.dist-file.json",
                &emit_dir,
                &dtlto_dir,
                "x86_64-unknown-linux-gnu",
                22,
                "job-1",
                &tracked,
                None,
                &empty_digests,
            )
            .is_err()
        );
        let _ = std::fs::remove_file(dtlto_dir.join(sym_name));

        // 5. Reject >cap sparse input.
        let sparse_name = "sparse.bc";
        {
            let f = std::fs::File::create(dtlto_dir.join(sparse_name)).unwrap();
            f.set_len(crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES + 1)
                .unwrap();
        }
        let sparse_json = serde_json::json!({
            "common": { "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"], "inputs": [] },
            "jobs": [{
                "args": [format!("/__shardc__/dtlto/{sparse_name}"), "-fthinlto-index=/__shardc__/emit/bin.0.thinlto.bc", "-o", "/__shardc__/emit/bin.0.native.o"],
                "inputs": [format!("/__shardc__/dtlto/{sparse_name}"), "/__shardc__/emit/bin.0.thinlto.bc"],
                "outputs": ["/__shardc__/emit/bin.0.native.o"]
            }]
        });
        std::fs::write(emit_dir.join("sparse.dist-file.json"), serde_json::to_vec(&sparse_json).unwrap()).unwrap();
        assert!(
            parse_and_validate_dist_file(
                "/__shardc__/emit/sparse.dist-file.json",
                &emit_dir,
                &dtlto_dir,
                "x86_64-unknown-linux-gnu",
                22,
                "job-1",
                &tracked,
                None,
                &empty_digests,
            )
            .is_err()
        );
        let _ = std::fs::remove_file(dtlto_dir.join(sparse_name));

        // 6. ParkDtlto == false fails closed, calls cancel_batch, cleans intermediates, and returns fallback_whole_link = true.
        let bridge_park_reject = Arc::new(MockDtltoBridge {
            compile_locally: false,
            submitted: std::sync::Mutex::new(Vec::new()),
            cancelled: std::sync::Mutex::new(Vec::new()),
        });
        let (slot_tx_rej, mut slot_rx_rej) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx_rej.recv().await {
                if let SlotControlMsg::ParkDtlto { reply_tx } = msg {
                    let _ = reply_tx.send(false);
                }
            }
        });
        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        let leader_cfg_rej = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: bridge_park_reject.clone(),
            local_clang_bin: None,
            work_dir: work_dir.clone(),
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-park-rej".to_string(),
            emit_dir.clone(),
            dtlto_dir.clone(),
            leader_cfg_rej,
            WorkerSandboxMode::None,
            0,
            Duration::from_secs(10),
            Some(slot_tx_rej),
            None,
            Arc::clone(&tracked_arc),
            Arc::clone(&abort_state),
            None,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/bin.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };
        let (_, resp_rej) = tokio::join!(srv_fut, cli_fut);
        assert!(!resp_rej.ok);
        assert!(resp_rej.fallback_whole_link);
        assert_eq!(bridge_park_reject.cancelled.lock().unwrap().len(), 1);
        assert!(dtlto_dir.is_dir(), "dtlto mountpoint must remain intact");
        assert!(
            std::fs::read_dir(&dtlto_dir).unwrap().next().is_none(),
            "dtlto children must be cleaned on park-rejected fallback"
        );
        assert!(!emit_dir.join("bin.dist-file.json").exists());
        assert!(!emit_dir.join("bin.0.thinlto.bc").exists());
        assert!(!emit_dir.join("bin.0.thinlto.bc.imports").exists());
        assert!(emit_dir.join("final_bin").is_file());

        // 7. Tier-1 local fallback via fake bwrap + fake clang + atomic .native.o + cleanup.
        std::fs::write(dtlto_dir.join(&primary_name), primary_bytes).unwrap();
        std::fs::write(dtlto_dir.join(&imp_name), imp_bytes).unwrap();
        std::fs::create_dir_all(dtlto_dir.join("native")).unwrap();
        std::fs::write(dtlto_dir.join("native/0_0_abc.o"), b"native").unwrap();
        std::fs::write(emit_dir.join("bin.0.thinlto.bc"), idx_bytes).unwrap();
        std::fs::write(emit_dir.join("bin.0.thinlto.bc.imports"), b"").unwrap();
        std::fs::write(&dist_path, serde_json::to_vec(&valid_json).unwrap()).unwrap();

        let fake_clang = dir.path().join("clang-22");
        std::fs::write(&fake_clang, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_clang, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_bwrap = dir.path().join("fake_bwrap.sh");
        std::fs::write(
            &fake_bwrap,
            r#"#!/bin/sh
OUT_DIR=""
STAGE_DIR=""
PREV=""
PREV2=""
for arg in "$@"; do
  if [ "$PREV2" = "--bind" ] && [ "$arg" = "/__shardc__/emit" ]; then
    OUT_DIR="$PREV"
  fi
  if [ "$PREV2" = "--ro-bind" ] && [ "$arg" = "/__shardc__/dtlto" ]; then
    STAGE_DIR="$PREV"
  fi
  PREV2="$PREV"
  PREV="$arg"
done
[ -n "$OUT_DIR" ] && [ -n "$STAGE_DIR" ] || exit 2
/usr/bin/python3 -c '
import sys
out_dir = sys.argv[1]
buf = bytearray(64)
buf[0:4] = b"\x7fELF"
buf[4] = 2
buf[5] = 1
buf[6] = 1
buf[16:18] = (1).to_bytes(2, "little")
buf[18:20] = (62).to_bytes(2, "little")
buf[20:24] = (1).to_bytes(4, "little")
with open(out_dir + "/output.o", "wb") as f:
    f.write(buf)
' "$OUT_DIR"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bridge_tier1 = Arc::new(MockDtltoBridge {
            compile_locally: true,
            submitted: std::sync::Mutex::new(Vec::new()),
            cancelled: std::sync::Mutex::new(Vec::new()),
        });
        let (slot_tx_ok, mut slot_rx_ok) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx_ok.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        let _ = reply_tx.send(2);
                    }
                    _ => {}
                }
            }
        });
        let (mut client_stream2, server_stream2) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc2 = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state2 = Arc::new(DtltoAbortState::default());
        let leader_cfg_tier1 = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: bridge_tier1.clone(),
            local_clang_bin: Some(fake_clang),
            work_dir: work_dir.clone(),
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut2 = handle_dtlto_ipc_connection(
            server_stream2,
            "job-tier1".to_string(),
            emit_dir.clone(),
            dtlto_dir.clone(),
            leader_cfg_tier1,
            WorkerSandboxMode::LinuxNs {
                bwrap_bin: fake_bwrap,
                max_job_fsize_bytes: 0,
                helper_exe: None,
                cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            },
            0,
            Duration::from_secs(10),
            Some(slot_tx_ok),
            None,
            Arc::clone(&tracked_arc2),
            Arc::clone(&abort_state2),
            None,
            false,
            false,
        );
        let cli_fut2 = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/bin.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream2
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream2.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream2);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };
        let (conn_out2, resp_tier1) = tokio::join!(srv_fut2, cli_fut2);
        assert!(resp_tier1.ok, "Tier-1 fallback failed: {}", resp_tier1.error);
        assert!(matches!(
            conn_out2,
            DtltoConnOutcome::Done {
                resumed_slots: Some((2, false)),
                distribute_handled: true,
                local_fallback_jobs: 1,
                fallback_reason: None,
                ..
            }
        ));
        let native_o_bytes = std::fs::read(emit_dir.join("bin.0.native.o")).unwrap();
        assert!(crate::worker::clang::is_valid_object_for_target(
            &native_o_bytes,
            "x86_64-unknown-linux-gnu"
        ));

        // 8. cleanup_dtlto_intermediates removes <job_dir>/dtlto/native/ + emit_dir intermediates while keeping <job_dir>/dtlto intact.
        std::fs::write(emit_dir.join(".tmp.write.99999.0"), b"stale").unwrap();
        cleanup_dtlto_intermediates(&dtlto_dir, &emit_dir, &tracked_arc2)
            .expect("cleanup_dtlto_intermediates must succeed");
        assert!(dtlto_dir.is_dir(), "dtlto mountpoint must stay intact");
        assert!(std::fs::read_dir(&dtlto_dir).unwrap().next().is_none());
        assert!(!emit_dir.join("bin.dist-file.json").exists());
        assert!(!emit_dir.join("bin.0.thinlto.bc").exists());
        assert!(!emit_dir.join("bin.0.thinlto.bc.imports").exists());
        assert!(!emit_dir.join("bin.0.native.o").exists());
        assert!(!emit_dir.join(".tmp.write.99999.0").exists());
        assert!(emit_dir.join("final_bin").is_file());
    }

    #[test]
    fn rewrite_args_for_transparent_dtlto_strips_all_lto_variants_and_preserves_rest() {
        let args: Vec<String> = vec![
            "--crate-name",
            "demo",
            "-C",
            "opt-level=2",
            "-C",
            "lto=thin",
            "-Clto=fat",
            "--codegen=lto=thin",
            "--codegen",
            "lto=yes",
            "-C",
            "linker_plugin_lto=off",
            "--codegen=linker-plugin-lto=no",
            "-C",
            "lto_foo=1",
            "--cfg",
            "-Clto=thin",
            "-Z",
            "threads=4",
            "--",
            "-C",
            "lto=thin",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let rewritten = rewrite_args_for_transparent_dtlto(&args);
        assert_eq!(
            rewritten,
            vec![
                "--crate-name",
                "demo",
                "-C",
                "opt-level=2",
                "-C",
                "lto_foo=1",
                "--cfg",
                "-Clto=thin",
                "-Z",
                "threads=4",
                "-C",
                "linker-plugin-lto",
                "--",
                "-C",
                "lto=thin",
            ]
        );

        let without_dashdash: Vec<String> = vec!["--crate-type", "bin", "-C", "lto=thin"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            rewrite_args_for_transparent_dtlto(&without_dashdash),
            vec!["--crate-type", "bin", "-C", "linker-plugin-lto"]
        );

        let scoped_rewritten = rewrite_args_for_scoped_rlib_dtlto(&args);
        assert_eq!(
            scoped_rewritten,
            vec![
                "--crate-name",
                "demo",
                "-C",
                "opt-level=2",
                "-C",
                "lto_foo=1",
                "--cfg",
                "-Clto=thin",
                "-Z",
                "threads=4",
                "-C",
                "lto=off",
                "-C",
                "embed-bitcode=no",
                "--",
                "-C",
                "lto=thin",
            ]
        );
        assert_eq!(
            rewrite_args_for_scoped_rlib_dtlto(&without_dashdash),
            vec![
                "--crate-type",
                "bin",
                "-C",
                "lto=off",
                "-C",
                "embed-bitcode=no",
            ]
        );
    }

    #[test]
    fn elf_glibc_tracker_tightens_merges_and_fails_closed() {
        let gv = |major, minor| GlibcVersion { major, minor };

        // 1. Tightens fallback (2, 43) -> (2, 35) when ELF requires 2.35.
        let mut t1 = ElfGlibcTracker::default();
        t1.record_result(&Ok(Some((2, 35))));
        assert_eq!(t1.resolve(Some(gv(2, 43))), Some(gv(2, 35)));

        // 2. Multi-ELF merge: (2, 34) + (2, 35) + relocatable Ok(None) -> (2, 35).
        let mut t2 = ElfGlibcTracker::default();
        t2.record_result(&Ok(Some((2, 34))));
        let mut t2_other = ElfGlibcTracker::default();
        t2_other.record_result(&Ok(Some((2, 35))));
        let mut t2_rel = ElfGlibcTracker::default();
        t2_rel.record_result(&Ok(None));
        t2.merge(t2_other);
        t2.merge(t2_rel);
        assert_eq!(t2.resolve(Some(gv(2, 43))), Some(gv(2, 35)));

        // 3. Fail-closed on UnsupportedGlibcVersion -> (2, 43).
        let mut t3 = ElfGlibcTracker::default();
        t3.record_result(&Ok(Some((2, 35))));
        t3.record_result(&Err(crate::elf::ElfError::UnsupportedGlibcVersion(
            "GLIBC_PRIVATE".to_string(),
        )));
        assert_eq!(t3.resolve(Some(gv(2, 43))), Some(gv(2, 43)));

        // 4. Multi-ELF never under-report: (2, 40) + Err(UnsupportedGlibcVersion) with fallback (2, 39) -> (2, 40).
        let mut t4 = ElfGlibcTracker::default();
        t4.record_result(&Ok(Some((2, 40))));
        t4.record_result(&Err(crate::elf::ElfError::UnsupportedGlibcVersion(
            "GLIBC_ABI_UNKNOWN".to_string(),
        )));
        assert_eq!(t4.resolve(Some(gv(2, 39))), Some(gv(2, 40)));

        // 5. Fail-closed when only Ok(None) -> fallback (2, 43).
        let mut t5 = ElfGlibcTracker::default();
        t5.record_result(&Ok(None));
        assert_eq!(t5.resolve(Some(gv(2, 43))), Some(gv(2, 43)));

        // 6. None fallback -> None.
        assert_eq!(t1.resolve(None), None);
        assert_eq!(t3.resolve(None), None);
        assert_eq!(ElfGlibcTracker::default().resolve(None), None);
    }

    #[test]
    fn format_virtual_sysroot_link_fallback_reason_extracts_sanitizes_and_bounds() {
        // (a) + (b) Realistic multi-line rustc stderr skips gutter, cmdline echo, and boilerplate.
        let realistic = concat!(
            "\x1b[1;31merror\x1b[0m: linking with `/__shardc__/bin/shardc-lld-driver` failed: exit status: 1\n",
            "  |\n",
            "  = note:  \"/__shardc__/bin/shardc-lld-driver\" \"-m64\" \"-flavor\" \"gnu\"\n",
            "  = note: some arguments are omitted. use `--verbose` to show all linker arguments\n",
            "  = note: rust-lld: error: undefined symbol: foo\n",
            "  = note: referenced by main.rs\n",
        );
        let reason_b = format_virtual_sysroot_link_fallback_reason(realistic, None);
        assert!(
            reason_b.starts_with(VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX),
            "got {reason_b}"
        );
        assert_eq!(
            reason_b,
            "virtual sysroot lld linking failed: rust-lld: error: undefined symbol: foo"
        );
        assert!(reason_b.len() <= 512);

        // (c) Extracts shardc-lld-driver (dtlto) messages.
        let dtlto_err = concat!(
            "error: linking with `/__shardc__/bin/shardc-lld-driver` failed: exit status: 1\n",
            "  = note: shardc-lld-driver (dtlto): failed uploading transient blob\n",
        );
        let reason_c = format_virtual_sysroot_link_fallback_reason(dtlto_err, None);
        assert_eq!(
            reason_c,
            "virtual sysroot lld linking failed: shardc-lld-driver (dtlto): failed uploading transient blob"
        );

        // (d) + (e) Strips ANSI/control chars and redacts host paths while preserving /__shardc__/dtlto/...
        let path_err = "  = note: \x1b[31merror:\x1b[0m\x07 bad input /home/ubuntu/work/a.o (/home/ubuntu/src/main.rs:10) \"/home/ubuntu/a.o\" --sysroot=/home/ubuntu/sys with /__shardc__/dtlto/abc.bc /__shardc__/../etc/passwd /__shardc__/.. and /\n";
        let reason_e = format_virtual_sysroot_link_fallback_reason(path_err, None);
        assert_eq!(
            reason_e,
            "virtual sysroot lld linking failed: error: bad input <path> (<path>:10) \"<path>\" --sysroot=<path> with /__shardc__/dtlto/abc.bc <path> <path> and /"
        );
        assert!(!reason_e.contains('\x1b'));
        assert!(!reason_e.contains('\x07'));

        // (f) Enforces <= 512 B UTF-8-safe truncation on multi-byte input.
        let multibyte = format!("rust-lld: error: {}", "é".repeat(300));
        let reason_f = format_virtual_sysroot_link_fallback_reason(&multibyte, None);
        assert!(reason_f.len() <= 512, "len = {}", reason_f.len());
        assert!(reason_f.ends_with("..."), "got {reason_f}");
        assert!(
            reason_f.len()
                <= VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX.len() + 2 + MAX_LINK_FALLBACK_EXCERPT_BYTES
        );

        // (g) Falls back to exact prefix when stderr has only boilerplate or control-only lines.
        let boilerplate = concat!(
            "error: linking with `/__shardc__/bin/shardc-lld-driver` failed: exit status: 1\n",
            "  |\n",
            "  = note: \"/__shardc__/bin/shardc-lld-driver\" \"-m64\"\n",
            "  = note: some arguments are omitted\n",
            "note: for more information, run with --verbose\n",
            "error: aborting due to 1 previous error\n",
        );
        assert_eq!(
            format_virtual_sysroot_link_fallback_reason(boilerplate, None),
            VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX
        );
        assert_eq!(
            format_virtual_sysroot_link_fallback_reason("\x01\x02\x07\n", None),
            VIRTUAL_SYSROOT_LINK_FALLBACK_PREFIX
        );

        // Also checks rustdoc stdout when provided.
        let reason_stdout = format_virtual_sysroot_link_fallback_reason(
            "",
            Some("note: ld.lld: error: cannot find -lfoo\n"),
        );
        assert_eq!(
            reason_stdout,
            "virtual sysroot lld linking failed: ld.lld: error: cannot find -lfoo"
        );

        // (h) Unpacks Cargo --error-format=json --json=artifacts stderr, skipping artifact JSON
        //     lines and extracting the actionable linker line from rendered diagnostics.
        let cargo_json = concat!(
            "{\"$message_type\":\"artifact\",\"artifact\":\"/__shardc__/emit/databend_query.d\",\"emit\":\"dep-info\"}\n",
            "{\"$message_type\":\"diagnostic\",\"message\":\"linking with `/__shardc__/bin/shardc-lld-driver` failed: exit status: 1\",\"rendered\":\"error: linking with `/__shardc__/bin/shardc-lld-driver` failed: exit status: 1\\n  |\\n  = note: \\\"/__shardc__/bin/shardc-lld-driver\\\" \\\"-m64\\\"\\n  = note: rust-lld: error: failed to write output '/__shardc__/emit/databend_query': File too large\\n\"}\n",
        );
        let reason_json = format_virtual_sysroot_link_fallback_reason(cargo_json, None);
        assert_eq!(
            reason_json,
            "virtual sysroot lld linking failed: rust-lld: error: failed to write output '/__shardc__/emit/databend_query': File too large"
        );
    }

    #[test]
    fn parse_dist_file_populates_primary_size_and_heaviest_import_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let dtlto_dir = dir.path().join("dtlto");
        let emit_dir = dir.path().join("emit");
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        std::fs::create_dir_all(&emit_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary-module-payload";
        let small_imp_bytes = b"small-imp";
        let eq_imp_1_bytes = b"equal-imp-1-payload";
        let eq_imp_2_bytes = b"equal-imp-2-payload";
        let idx_bytes = b"thinlto-idx";

        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        let small_digest = blake3::hash(small_imp_bytes).to_hex().to_string();
        let eq_1_digest = blake3::hash(eq_imp_1_bytes).to_hex().to_string();
        let eq_2_digest = blake3::hash(eq_imp_2_bytes).to_hex().to_string();
        let expected_tie_digest = std::cmp::min(eq_1_digest.clone(), eq_2_digest.clone());

        let primary_name = format!("{primary_digest}.bc");
        let small_name = format!("{small_digest}.bc");
        let eq_1_name = format!("{eq_1_digest}.bc");
        let eq_2_name = format!("{eq_2_digest}.bc");

        std::fs::write(dtlto_dir.join(&primary_name), primary_bytes).unwrap();
        std::fs::write(dtlto_dir.join(&small_name), small_imp_bytes).unwrap();
        std::fs::write(dtlto_dir.join(&eq_1_name), eq_imp_1_bytes).unwrap();
        std::fs::write(dtlto_dir.join(&eq_2_name), eq_imp_2_bytes).unwrap();
        std::fs::write(emit_dir.join("m0.thinlto.bc"), idx_bytes).unwrap();
        std::fs::write(emit_dir.join("m1.thinlto.bc"), idx_bytes).unwrap();

        let dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m0.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "/__shardc__/emit/m0.thinlto.bc",
                        format!("/__shardc__/dtlto/{small_name}"),
                        format!("/__shardc__/dtlto/{eq_1_name}"),
                        format!("/__shardc__/dtlto/{eq_2_name}")
                    ],
                    "outputs": ["/__shardc__/emit/m0.native.o"]
                },
                {
                    "args": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "-fthinlto-index=/__shardc__/emit/m1.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m1.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "/__shardc__/emit/m1.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/m1.native.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir.join("out.dist-file.json"),
            serde_json::to_vec(&dist_json).unwrap(),
        )
        .unwrap();

        let tracked = std::sync::Mutex::new(HashSet::new());
        let empty_digests = HashMap::new();
        let parsed = parse_and_validate_dist_file(
            "/__shardc__/emit/out.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-dist-hints",
            &tracked,
            None,
            &empty_digests,
        )
        .expect("dist-file.json must parse");

        assert_eq!(parsed.submit.jobs.len(), 2);
        assert_eq!(
            parsed.submit.jobs[0].primary_bc_raw_size,
            primary_bytes.len() as u64
        );
        assert_eq!(
            parsed.submit.jobs[0].cluster_affinity_digest,
            expected_tie_digest
        );
        assert_eq!(
            parsed.submit.jobs[1].primary_bc_raw_size,
            primary_bytes.len() as u64
        );
        assert_eq!(parsed.submit.jobs[1].cluster_affinity_digest, "");
    }

    #[cfg(target_os = "linux")]
    fn make_valid_elf64_x86_64_obj_for_test(fill: u8, len: usize) -> Vec<u8> {
        let mut buf = vec![fill; len.max(64)];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&1u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf
    }

    #[cfg(target_os = "linux")]
    fn write_two_job_dist_fixture(
        root: &Path,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let dtlto_dir = root.join("dtlto");
        let emit_dir = root.join("emit");
        let work_dir = root.join("work");
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary";
        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        let primary_name = format!("{primary_digest}.bc");
        std::fs::write(dtlto_dir.join(&primary_name), primary_bytes).unwrap();
        std::fs::write(emit_dir.join("m0.thinlto.bc"), b"idx-0").unwrap();
        std::fs::write(emit_dir.join("m1.thinlto.bc"), b"idx-1").unwrap();

        let dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m0.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "/__shardc__/emit/m0.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/m0.native.o"]
                },
                {
                    "args": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "-fthinlto-index=/__shardc__/emit/m1.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m1.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{primary_name}"),
                        "/__shardc__/emit/m1.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/m1.native.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir.join("out.dist-file.json"),
            serde_json::to_vec(&dist_json).unwrap(),
        )
        .unwrap();
        (dtlto_dir, emit_dir, work_dir)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_pipelined_materialization_starts_before_batch_completes() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct StreamingOrderBridge {
            obj0: Vec<u8>,
            obj0_digest: String,
            obj1: Vec<u8>,
            obj1_digest: String,
            job0_on_disk: Arc<tokio::sync::Notify>,
            job1_sent: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for StreamingOrderBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Err("expected run_batch_and_stream_job_results".to_string())
            }

            async fn run_batch_and_stream_job_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                _job_count: usize,
                result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
            ) -> Result<(), String> {
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: self.obj0_digest.clone(),
                        obj_raw_size: self.obj0.len() as u64,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped before job 0".to_string())?;

                tokio::time::timeout(Duration::from_secs(5), self.job0_on_disk.notified())
                    .await
                    .map_err(|_| "timed out waiting for job 0 materialization on disk".to_string())?;

                self.job1_sent.store(true, Ordering::SeqCst);
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 1,
                        compile_locally: false,
                        obj_digest: self.obj1_digest.clone(),
                        obj_raw_size: self.obj1.len() as u64,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped before job 1".to_string())?;
                Ok(())
            }

            async fn download_output_object(
                &self,
                digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                if digest == self.obj0_digest {
                    Ok(self.obj0.clone())
                } else if digest == self.obj1_digest {
                    Ok(self.obj1.clone())
                } else {
                    Err(format!("unexpected digest {digest}"))
                }
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let (dtlto_dir, emit_dir, work_dir) = write_two_job_dist_fixture(dir.path());
        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x11, 256);
        let obj1 = make_valid_elf64_x86_64_obj_for_test(0x22, 512);
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
        let obj1_digest = blake3::hash(&obj1).to_hex().to_string();

        let job0_on_disk = Arc::new(tokio::sync::Notify::new());
        let job1_sent = Arc::new(AtomicBool::new(false));
        let bridge = Arc::new(StreamingOrderBridge {
            obj0: obj0.clone(),
            obj0_digest,
            obj1: obj1.clone(),
            obj1_digest,
            job0_on_disk: Arc::clone(&job0_on_disk),
            job1_sent: Arc::clone(&job1_sent),
        });

        let emit_watch = emit_dir.join("m0.native.o");
        let notify_c = Arc::clone(&job0_on_disk);
        let job1_sent_c = Arc::clone(&job1_sent);
        let watcher = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if emit_watch.is_file() {
                    assert!(
                        !job1_sent_c.load(Ordering::SeqCst),
                        "job 0 must materialize on disk before job 1 is sent"
                    );
                    notify_c.notify_one();
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for m0.native.o on disk"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        let _ = reply_tx.send(2);
                    }
                    _ => {}
                }
            }
        });

        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-stream-order".to_string(),
            emit_dir.clone(),
            dtlto_dir,
            leader_cfg,
            WorkerSandboxMode::None,
            0,
            Duration::from_secs(10),
            Some(slot_tx),
            None,
            tracked_arc,
            abort_state,
            None,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };

        let (conn_out, resp) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(srv_fut, cli_fut)
        })
        .await
        .expect("pipelined test must not deadlock");
        watcher.await.unwrap();

        assert!(resp.ok, "unexpected error: {}", resp.error);
        assert!(job1_sent.load(Ordering::SeqCst));
        assert!(matches!(
            conn_out,
            DtltoConnOutcome::Done {
                resumed_slots: Some((2, false)),
                distribute_handled: true,
                local_fallback_jobs: 0,
                fallback_reason: None,
                ..
            }
        ));
        assert_eq!(std::fs::read(emit_dir.join("m0.native.o")).unwrap(), obj0);
        assert_eq!(std::fs::read(emit_dir.join("m1.native.o")).unwrap(), obj1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_pipelined_materialization_aborts_and_cancels_on_corrupt_object() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        struct CorruptAbortBridge {
            expected_digest: String,
            corrupt_bytes: Vec<u8>,
            events: Arc<std::sync::Mutex<Vec<String>>>,
            producer_dropped: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for CorruptAbortBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Err("expected run_batch_and_stream_job_results".to_string())
            }

            async fn run_batch_and_stream_job_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                _job_count: usize,
                result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
            ) -> Result<(), String> {
                let _drop_flag = DropFlag(Arc::clone(&self.producer_dropped));
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: self.expected_digest.clone(),
                        obj_raw_size: self.corrupt_bytes.len() as u64,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped".to_string())?;
                // Job 1 is intentionally never sent; consumer error must drop this future immediately.
                std::future::pending::<()>().await;
                Ok(())
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Ok(self.corrupt_bytes.clone())
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {
                self.events
                    .lock()
                    .unwrap()
                    .push("cancel_batch".to_string());
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (dtlto_dir, emit_dir, work_dir) = write_two_job_dist_fixture(dir.path());
        let expected_obj = make_valid_elf64_x86_64_obj_for_test(0x33, 128);
        let expected_digest = blake3::hash(&expected_obj).to_hex().to_string();
        let corrupt_bytes = vec![0xFFu8; expected_obj.len()];

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let producer_dropped = Arc::new(AtomicBool::new(false));
        let bridge = Arc::new(CorruptAbortBridge {
            expected_digest,
            corrupt_bytes,
            events: Arc::clone(&events),
            producer_dropped: Arc::clone(&producer_dropped),
        });

        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        let events_c = Arc::clone(&events);
        tokio::spawn(async move {
            while let Some(msg) = slot_rx.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        events_c
                            .lock()
                            .unwrap()
                            .push("resume_dtlto_slots".to_string());
                        let _ = reply_tx.send(2);
                    }
                    _ => {}
                }
            }
        });

        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-corrupt-abort".to_string(),
            emit_dir.clone(),
            dtlto_dir.clone(),
            leader_cfg,
            WorkerSandboxMode::None,
            0,
            Duration::from_secs(10),
            Some(slot_tx),
            None,
            tracked_arc,
            Arc::clone(&abort_state),
            None,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };

        let (conn_out, resp) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(srv_fut, cli_fut)
        })
        .await
        .expect("corrupt abort must not hang waiting for job 1");

        assert!(!resp.ok);
        assert!(resp.fallback_whole_link);
        assert!(producer_dropped.load(Ordering::SeqCst));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["cancel_batch".to_string(), "resume_dtlto_slots".to_string()]
        );
        assert!(abort_state.active_batch_id.lock().unwrap().is_none());
        assert!(matches!(
            conn_out,
            DtltoConnOutcome::Done {
                resumed_slots: Some((2, false)),
                distribute_handled: true,
                local_fallback_jobs: 0,
                fallback_reason: Some(_),
                ..
            }
        ));
        assert!(std::fs::read_dir(&dtlto_dir).unwrap().next().is_none());
        assert!(!emit_dir.join("out.dist-file.json").exists());
        assert!(!emit_dir.join("m0.thinlto.bc").exists());
        assert!(!emit_dir.join("m0.native.o").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_pipelined_defers_local_fallback_jobs_until_after_resume() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct MixedRemoteAndLocalBridge {
            obj0: Vec<u8>,
            obj0_digest: String,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for MixedRemoteAndLocalBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Err("expected run_batch_and_stream_job_results".to_string())
            }

            async fn run_batch_and_stream_job_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                _job_count: usize,
                result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
            ) -> Result<(), String> {
                // Job 0: remote object materialized while parked.
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: self.obj0_digest.clone(),
                        obj_raw_size: self.obj0.len() as u64,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped".to_string())?;
                // Job 1: local Tier-1 fallback, deferred until after resume_dtlto_slots.
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 1,
                        compile_locally: true,
                        obj_digest: String::new(),
                        obj_raw_size: 0,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped".to_string())?;
                Ok(())
            }

            async fn download_output_object(
                &self,
                digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                if digest == self.obj0_digest {
                    Ok(self.obj0.clone())
                } else {
                    Err(format!("unexpected digest {digest}"))
                }
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let (dtlto_dir, emit_dir, work_dir) = write_two_job_dist_fixture(dir.path());
        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x44, 192);
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();

        let resumed_flag = work_dir.join("resumed.flag");
        let fake_clang = dir.path().join("clang-22");
        std::fs::write(&fake_clang, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_clang, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_bwrap = dir.path().join("fake_bwrap.sh");
        let script = format!(
            r#"#!/bin/sh
[ -f "{}" ] || exit 3
OUT_DIR=""
PREV=""
PREV2=""
for arg in "$@"; do
  if [ "$PREV2" = "--bind" ] && [ "$arg" = "/__shardc__/emit" ]; then
    OUT_DIR="$PREV"
  fi
  PREV2="$PREV"
  PREV="$arg"
done
[ -n "$OUT_DIR" ] || exit 2
/usr/bin/python3 -c '
import sys
out_dir = sys.argv[1]
buf = bytearray(64)
buf[0:4] = b"\x7fELF"
buf[4] = 2
buf[5] = 1
buf[6] = 1
buf[16:18] = (1).to_bytes(2, "little")
buf[18:20] = (62).to_bytes(2, "little")
buf[20:24] = (1).to_bytes(4, "little")
with open(out_dir + "/output.o", "wb") as f:
    f.write(buf)
' "$OUT_DIR"
"#,
            resumed_flag.display()
        );
        std::fs::write(&fake_bwrap, script).unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bridge = Arc::new(MixedRemoteAndLocalBridge { obj0: obj0.clone(), obj0_digest });
        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        let emit_dir_watch = emit_dir.clone();
        let resumed_flag_c = resumed_flag.clone();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        assert!(
                            emit_dir_watch.join("m0.native.o").is_file(),
                            "remote job 0 must already be materialized before resume"
                        );
                        assert!(
                            !emit_dir_watch.join("m1.native.o").exists(),
                            "local Tier-1 job 1 must NOT execute before resume"
                        );
                        std::fs::write(&resumed_flag_c, b"1").unwrap();
                        let _ = reply_tx.send(2);
                    }
                    _ => {}
                }
            }
        });

        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin: Some(fake_clang),
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-defer-local".to_string(),
            emit_dir.clone(),
            dtlto_dir,
            leader_cfg,
            WorkerSandboxMode::LinuxNs {
                bwrap_bin: fake_bwrap,
                max_job_fsize_bytes: 0,
                helper_exe: None,
                cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
                seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
            },
            0,
            Duration::from_secs(10),
            Some(slot_tx),
            None,
            tracked_arc,
            abort_state,
            None,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };

        let (conn_out, resp) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(srv_fut, cli_fut)
        })
        .await
        .expect("mixed remote+local test must complete");

        assert!(resp.ok, "unexpected error: {}", resp.error);
        assert!(matches!(
            conn_out,
            DtltoConnOutcome::Done {
                resumed_slots: Some((2, false)),
                distribute_handled: true,
                local_fallback_jobs: 1,
                fallback_reason: None,
                ..
            }
        ));
        assert_eq!(std::fs::read(emit_dir.join("m0.native.o")).unwrap(), obj0);
        let local_o = std::fs::read(emit_dir.join("m1.native.o")).unwrap();
        assert!(crate::worker::clang::is_valid_object_for_target(
            &local_o,
            "x86_64-unknown-linux-gnu"
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_pipelined_abort_awaits_cancelled_materialization_before_cleanup() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct BlockingCancelBridge {
            job0_entered: Arc<tokio::sync::Notify>,
            job0_exited: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for BlockingCancelBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Err("expected run_batch_and_stream_job_results".to_string())
            }

            async fn run_batch_and_stream_job_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                _job_count: usize,
                result_tx: tokio::sync::mpsc::Sender<crate::proto::ThinLtoJobResult>,
            ) -> Result<(), String> {
                let dummy_digest = blake3::hash(b"dummy").to_hex().to_string();
                result_tx
                    .send(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: dummy_digest,
                        obj_raw_size: 128,
                        obj_zstd_inline: Vec::new(),
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    })
                    .await
                    .map_err(|_| "receiver dropped".to_string())?;
                self.job0_entered.notified().await;
                Err("simulated coordinator batch error".to_string())
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                unreachable!("materialize_output_object_to_file is overridden")
            }

            async fn materialize_output_object_to_file(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
                _emit_dir: &Path,
                _out_rel: &Path,
                _target_triple: &str,
                cancel: DtltoCancelToken,
            ) -> Result<(), String> {
                self.job0_entered.notify_one();
                cancel.cancelled().await;
                // Yield briefly on blocking pool to verify handle_dtlto_ipc_connection awaits completion
                // instead of detaching/aborting the task before cleanup runs.
                let exited = Arc::clone(&self.job0_exited);
                tokio::task::spawn_blocking(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    exited.store(true, Ordering::SeqCst);
                })
                .await
                .unwrap();
                Err("DTLTO materialization cancelled".to_string())
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let (dtlto_dir, emit_dir, work_dir) = write_two_job_dist_fixture(dir.path());
        let job0_entered = Arc::new(tokio::sync::Notify::new());
        let job0_exited = Arc::new(AtomicBool::new(false));
        let bridge = Arc::new(BlockingCancelBridge {
            job0_entered,
            job0_exited: Arc::clone(&job0_exited),
        });

        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        let _ = reply_tx.send(2);
                    }
                    _ => {}
                }
            }
        });

        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-cancel-await".to_string(),
            emit_dir.clone(),
            dtlto_dir.clone(),
            leader_cfg,
            WorkerSandboxMode::None,
            0,
            Duration::from_secs(10),
            Some(slot_tx),
            None,
            tracked_arc,
            abort_state,
            None,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
            })
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
        };

        let (_, resp) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(srv_fut, cli_fut)
        })
        .await
        .expect("cancel await test must complete");

        assert!(!resp.ok);
        assert!(resp.fallback_whole_link);
        assert!(
            job0_exited.load(Ordering::SeqCst),
            "in-flight materialization must finish cleanly before IPC response/cleanup"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_ipc_stage_inputs_uses_rlib_unpack_cache_and_rejects_duplicate_stage() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct NoopBridge;
        #[async_trait::async_trait]
        impl DtltoHostBridge for NoopBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }
            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Ok(DtltoBatchExecutionOutcome {
                    results: Vec::new(),
                })
            }
            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("unused".to_string())
            }
            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        fn build_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = b"!<arch>\n".to_vec();
            for (name, data) in members {
                let hdr = format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                out.extend_from_slice(hdr.as_bytes());
                out.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        }

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let cache = crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024)
            .unwrap();
        let sysroot = dir.path().join("sysroot");
        std::fs::create_dir_all(&sysroot).unwrap();

        let mut bc_bytes = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc_bytes.extend_from_slice(b"bitcode-member-body");
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        let native_bytes = make_valid_elf64_x86_64_obj_for_test(0x55, 64);
        let rlib_bytes = build_ar(&[("cgu.rcgu.o/", &bc_bytes), ("nat.o/", &native_bytes)]);
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();

        let job1 = dir.path().join("job1");
        let job2 = dir.path().join("job2");
        for job in [&job1, &job2] {
            for sub in ["src", "deps", "emit", "tmp", "dtlto"] {
                std::fs::create_dir_all(job.join(sub)).unwrap();
            }
            std::fs::write(job.join("deps/libdep.rlib"), &rlib_bytes).unwrap();
        }

        let mut digests = HashMap::new();
        digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
            rlib_digest.clone(),
        );
        let digests = Arc::new(digests);
        let bridge: Arc<dyn DtltoHostBridge> = Arc::new(NoopBridge);

        let run_stage = |job_dir: &Path, stage_already_handled: bool| {
            let cache_c = Arc::clone(&cache);
            let digests_c = Arc::clone(&digests);
            let bridge_c = Arc::clone(&bridge);
            let work_c = work_dir.clone();
            let sysroot_c = sysroot.clone();
            let job_c = job_dir.to_path_buf();
            async move {
                let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
                let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
                let abort_state = Arc::new(DtltoAbortState::default());
                let leader_cfg = DtltoLinkLeaderConfig {
                    llvm_major: 22,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    tenant_id: String::new(),
                    bridge: bridge_c,
                    local_clang_bin: None,
                    work_dir: work_c,
                    transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
                    rlib_unpack_cache: Some(Arc::clone(&cache_c)),
                    input_rlib_digests: Arc::clone(&digests_c),
                    split_dwarf: None,
                    rlib_split_fetcher: None,
                    rlib_split_publisher: None,
                };
                let host_ctx = Some(DtltoHostStageContext {
                    roots: crate::worker::rlib_unpack::HostStagePathRoots {
                        job_dir: job_c.clone(),
                        rustc_sysroot: sysroot_c,
                        canonical_ws_rel_dir: None,
                        real_manifest_dir_mount: None,
                        real_out_dir_mount: None,
                    },
                    tenant_id: String::new(),
                    input_rlib_digests: digests_c,
                    cache: cache_c,
                    split_tools: None,
                    lld_bin: PathBuf::new(),
                    prelink_cache: None,
                    cas: None,
                    rlib_split_fetcher: None,
                    rlib_split_publisher: None,
                    force_extract_embedded_llvmbc: false,
                });
                let srv_fut = handle_dtlto_ipc_connection(
                    server_stream,
                    "job-stage".to_string(),
                    job_c.join("emit"),
                    job_c.join("dtlto"),
                    leader_cfg,
                    WorkerSandboxMode::None,
                    0,
                    Duration::from_secs(10),
                    None,
                    None,
                    Arc::clone(&tracked_arc),
                    abort_state,
                    host_ctx,
                    stage_already_handled,
                    false,
                );
                let cli_fut = async move {
                    let req = serde_json::to_string(
                        &crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                            lld_args: vec![
                                "-pie".to_string(),
                                format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
                            ],
                            cwd: format!("{CANONICAL_PREFIX}/src"),
                            extract_embedded_llvmbc: false,
                            mold_handoff_capable: false,
                        },
                    )
                    .unwrap();
                    client_stream
                        .write_all(format!("{req}\n").as_bytes())
                        .await
                        .unwrap();
                    client_stream.flush().await.unwrap();
                    let mut reader = TokioBufReader::new(client_stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(
                        line.trim(),
                    )
                    .unwrap()
                };
                let (conn_out, resp) = tokio::join!(srv_fut, cli_fut);
                (conn_out, resp, tracked_arc)
            }
        };

        // 1. Cold miss on job1 populates cache and returns pin.
        let (out1, resp1, tracked1) = run_stage(&job1, false).await;
        assert!(resp1.ok, "stage1 failed: {}", resp1.error);
        assert_eq!(resp1.staged_bitcode_count, 1);
        assert_eq!(resp1.staged_native_count, 1);
        let expected_bc_arg =
            format!("{}/{bc_digest}.bc", crate::dtlto_validate::DTLTO_CANONICAL_DIR);
        assert!(resp1.rewritten_args.contains(&expected_bc_arg));
        let pins1 = match out1 {
            DtltoConnOutcome::Done {
                stage_handled: true,
                distribute_handled: false,
                acquired_rlib_pins,
                ..
            } => {
                assert_eq!(acquired_rlib_pins.len(), 1);
                acquired_rlib_pins
            }
            _ => panic!("unexpected DtltoConnOutcome for stage1"),
        };
        let staged1 = job1.join("dtlto").join(format!("{bc_digest}.bc"));
        let meta1 = std::fs::metadata(&staged1).unwrap();
        assert_eq!(meta1.permissions().mode() & 0o777, 0o444);
        assert!(meta1.nlink() >= 2);

        // 2. Duplicate StageInputs on the same job is rejected cleanly.
        let (out_dup, resp_dup, _) = run_stage(&job1, true).await;
        assert!(!resp_dup.ok);
        assert!(resp_dup.fallback_whole_link);
        assert!(resp_dup.error.contains("duplicate"));
        assert!(matches!(
            out_dup,
            DtltoConnOutcome::Done {
                stage_handled: true,
                ..
            }
        ));

        // 3. Second job hits cache with matching hardlinked inode.
        let (_out2, resp2, _tracked2) = run_stage(&job2, false).await;
        assert!(resp2.ok, "stage2 failed: {}", resp2.error);
        let staged2 = job2.join("dtlto").join(format!("{bc_digest}.bc"));
        let meta2 = std::fs::metadata(&staged2).unwrap();
        assert_eq!(meta1.ino(), meta2.ino(), "job2 must hardlink same cache inode");

        // 4. cleanup_dtlto_intermediates_async unlinks job1's 0o444 hardlinks without altering job2 or cache.
        cleanup_dtlto_intermediates_async(&job1.join("dtlto"), &job1.join("emit"), &tracked1)
            .await
            .unwrap();
        assert!(std::fs::read_dir(job1.join("dtlto")).unwrap().next().is_none());
        assert_eq!(std::fs::read(&staged2).unwrap(), bc_bytes);
        assert_eq!(
            std::fs::metadata(&staged2).unwrap().permissions().mode() & 0o777,
            0o444
        );
        drop(pins1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_ipc_stage_inputs_cancellation_awaits_blocking_task_before_cleanup() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct NoopBridge;
        #[async_trait::async_trait]
        impl DtltoHostBridge for NoopBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }
            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Ok(DtltoBatchExecutionOutcome {
                    results: Vec::new(),
                })
            }
            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("unused".to_string())
            }
            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let bridge: Arc<dyn DtltoHostBridge> = Arc::new(NoopBridge);

        // 1. Verify cleanup_dtlto_abort_state signals host_stage_cancel and awaits host_stage_done
        //    until the blocking task finishes cleanly (zero detached OS threads).
        let abort_state = Arc::new(DtltoAbortState::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        *abort_state.host_stage_cancel.lock().unwrap() = Some(Arc::clone(&cancel));
        *abort_state.host_stage_done.lock().await = Some(done_rx);

        let blocking_exited = Arc::new(AtomicBool::new(false));
        let cancel_c = Arc::clone(&cancel);
        let exited_c = Arc::clone(&blocking_exited);
        let blocking_handle = tokio::task::spawn_blocking(move || {
            struct DoneOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
            impl Drop for DoneOnDrop {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let _guard = DoneOnDrop(Some(done_tx));
            while !cancel_c.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(Duration::from_millis(25));
            exited_c.store(true, Ordering::SeqCst);
        });

        cleanup_dtlto_abort_state(&abort_state, &bridge, "job-stage-cancel", "job cancelled").await;
        assert!(
            blocking_exited.load(Ordering::SeqCst),
            "cleanup_dtlto_abort_state must await blocking host stage completion"
        );
        assert!(abort_state.host_stage_cancel.lock().unwrap().is_none());
        assert!(abort_state.host_stage_done.lock().await.is_none());
        blocking_handle.await.unwrap();

        // 2. Verify inner StageInputs timeout path cleans intermediates and clears abort_state.
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        let job_dir = dir.path().join("job");
        let sysroot = dir.path().join("sysroot");
        for p in [
            &work_dir,
            &sysroot,
            &job_dir.join("src"),
            &job_dir.join("deps"),
            &job_dir.join("emit"),
            &job_dir.join("tmp"),
            &job_dir.join("dtlto"),
        ] {
            std::fs::create_dir_all(p).unwrap();
        }
        let cache = crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024)
            .unwrap();
        let mut ar = b"!<arch>\n".to_vec();
        let mut bc = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc.extend_from_slice(b"body");
        let hdr = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "a.rcgu.o/",
            0,
            0,
            0,
            "100644",
            bc.len()
        );
        ar.extend_from_slice(hdr.as_bytes());
        ar.extend_from_slice(&bc);
        std::fs::write(job_dir.join("deps/liba.rlib"), &ar).unwrap();

        let (mut client_stream, server_stream) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state2 = Arc::new(DtltoAbortState::default());
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: Some(Arc::clone(&cache)),
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let host_ctx = Some(DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job_dir.clone(),
                rustc_sysroot: sysroot,
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests: Arc::new(HashMap::new()),
            cache,
            split_tools: None,
            lld_bin: PathBuf::new(),
            prelink_cache: None,
            cas: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        });
        let srv_fut = handle_dtlto_ipc_connection(
            server_stream,
            "job-stage-timeout".to_string(),
            job_dir.join("emit"),
            job_dir.join("dtlto"),
            leader_cfg,
            WorkerSandboxMode::None,
            0,
            Duration::ZERO,
            None,
            None,
            tracked_arc,
            Arc::clone(&abort_state2),
            host_ctx,
            false,
            false,
        );
        let cli_fut = async move {
            let req = serde_json::to_string(
                &crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                    lld_args: vec![format!("{CANONICAL_PREFIX}/deps/liba.rlib")],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                    extract_embedded_llvmbc: false,
                    mold_handoff_capable: false,
                },
            )
            .unwrap();
            client_stream
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                .unwrap()
        };
        let (_conn_out, resp) = tokio::join!(srv_fut, cli_fut);
        assert!(abort_state2.host_stage_cancel.lock().unwrap().is_none());
        assert!(abort_state2.host_stage_done.lock().await.is_none());
        if !resp.ok {
            assert!(resp.fallback_whole_link);
            assert!(std::fs::read_dir(job_dir.join("dtlto")).unwrap().next().is_none());
        }
    }

    #[test]
    fn resolve_dtlto_split_dwarf_config_validates_target_flags_and_paths() {
        let base_args: Vec<String> = vec![
            "--crate-name",
            "app_bin",
            "-C",
            "extra-filename=-abc123",
            "-C",
            "debuginfo=2",
            "-C",
            "split-debuginfo=unpacked",
            "--remap-path-prefix",
            "/__shardc__/emit=/ws/target/release/deps/",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        assert_eq!(
            resolve_dtlto_split_dwarf_config("x86_64-unknown-linux-gnu", &base_args),
            Some(DtltoSplitDwarfConfig {
                target_out_dir: "/ws/target/release/deps".to_string(),
                scope_dir: "app_bin-abc123".to_string(),
            })
        );

        // Non-Linux target -> None.
        assert_eq!(
            resolve_dtlto_split_dwarf_config("aarch64-apple-darwin", &base_args),
            None
        );

        // -C debuginfo=0 -> None.
        let mut no_dbg = base_args.clone();
        no_dbg.extend(["-C".to_string(), "debuginfo=0".to_string()]);
        assert_eq!(
            resolve_dtlto_split_dwarf_config("x86_64-unknown-linux-gnu", &no_dbg),
            None
        );

        // -C split-debuginfo=off -> None.
        let mut split_off = base_args.clone();
        split_off.extend(["-C".to_string(), "split-debuginfo=off".to_string()]);
        assert_eq!(
            resolve_dtlto_split_dwarf_config("x86_64-unknown-linux-gnu", &split_off),
            None
        );

        // Missing /__shardc__/emit= remap -> None.
        let no_remap: Vec<String> = base_args[..base_args.len() - 2].to_vec();
        assert_eq!(
            resolve_dtlto_split_dwarf_config("x86_64-unknown-linux-gnu", &no_remap),
            None
        );

        // Whitespace in target_out_dir fails validate_dtlto_dwo_file_name probe -> None.
        let mut space_remap = base_args;
        *space_remap.last_mut().unwrap() = "/__shardc__/emit=/ws/my target/deps".to_string();
        assert_eq!(
            resolve_dtlto_split_dwarf_config("x86_64-unknown-linux-gnu", &space_remap),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_ipc_split_dwarf_sets_dwo_names_bypasses_prelink_v4_records_zero_touch_dwos_and_cleans_tier1_fallback() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct SplitDwarfMockBridge {
            compile_locally: bool,
            obj0: Vec<u8>,
            obj0_digest: String,
            obj1: Vec<u8>,
            obj1_digest: String,
            dwo0_digest: String,
            dwo0_raw_size: u64,
            send_unexpected_dwo: bool,
            submitted: std::sync::Mutex<Vec<crate::proto::ThinLtoBatchSubmit>>,
            downloaded_digests: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for SplitDwarfMockBridge {
            async fn submit_and_upload_missing(
                &self,
                submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                self.submitted.lock().unwrap().push(submit);
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                let mut results = Vec::with_capacity(job_count);
                for idx in 0..job_count {
                    if self.compile_locally {
                        results.push(crate::proto::ThinLtoJobResult {
                            batch_id: batch_id.to_string(),
                            parent_job_id: parent_job_id.to_string(),
                            job_index: idx as u32,
                            compile_locally: true,
                            obj_digest: String::new(),
                            obj_raw_size: 0,
                            obj_zstd_inline: Vec::new(),
                            error: String::new(),
                            from_cache: false,
                            transient_obj_presigned_get_url: String::new(),
                            dwo_digest: String::new(),
                            dwo_raw_size: 0,
                        });
                    } else if idx == 0 {
                        results.push(crate::proto::ThinLtoJobResult {
                            batch_id: batch_id.to_string(),
                            parent_job_id: parent_job_id.to_string(),
                            job_index: 0,
                            compile_locally: false,
                            obj_digest: self.obj0_digest.clone(),
                            obj_raw_size: self.obj0.len() as u64,
                            obj_zstd_inline: Vec::new(),
                            error: String::new(),
                            from_cache: false,
                            transient_obj_presigned_get_url: String::new(),
                            dwo_digest: if self.send_unexpected_dwo || self.dwo0_raw_size > 0 {
                                self.dwo0_digest.clone()
                            } else {
                                String::new()
                            },
                            dwo_raw_size: self.dwo0_raw_size,
                        });
                    } else {
                        // Job 1: valid debuginfo-free module (empty dwo_digest, dwo_raw_size=0).
                        results.push(crate::proto::ThinLtoJobResult {
                            batch_id: batch_id.to_string(),
                            parent_job_id: parent_job_id.to_string(),
                            job_index: idx as u32,
                            compile_locally: false,
                            obj_digest: self.obj1_digest.clone(),
                            obj_raw_size: self.obj1.len() as u64,
                            obj_zstd_inline: Vec::new(),
                            error: String::new(),
                            from_cache: false,
                            transient_obj_presigned_get_url: String::new(),
                            dwo_digest: String::new(),
                            dwo_raw_size: 0,
                        });
                    }
                }
                Ok(DtltoBatchExecutionOutcome { results })
            }

            async fn download_output_object(
                &self,
                digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                self.downloaded_digests
                    .lock()
                    .unwrap()
                    .push(digest.to_string());
                if digest == self.obj0_digest {
                    Ok(self.obj0.clone())
                } else if digest == self.obj1_digest {
                    Ok(self.obj1.clone())
                } else {
                    Err(format!("unexpected download for digest {digest}"))
                }
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        fn build_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = b"!<arch>\n".to_vec();
            for (name, data) in members {
                let hdr = format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                out.extend_from_slice(hdr.as_bytes());
                out.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        }

        let spawn_slot_mgr = || {
            let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(msg) = slot_rx.recv().await {
                    match msg {
                        SlotControlMsg::ParkDtlto { reply_tx } => {
                            let _ = reply_tx.send(true);
                        }
                        SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                            let _ = reply_tx.send(2);
                        }
                        _ => {}
                    }
                }
            });
            slot_tx
        };

        let send_ipc_req = |stream: tokio::net::UnixStream,
                            req: crate::worker::lld_driver::LldDtltoIpcRequest| async move {
            let (mut client_stream, mut _unused) = (stream, ());
            let json = serde_json::to_string(&req).unwrap();
            client_stream
                .write_all(format!("{json}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                .unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        let job_dir = dir.path().join("job");
        let sysroot = dir.path().join("sysroot");
        let dummy_lld = dir.path().join("rust-lld");
        for p in [
            &work_dir,
            &sysroot,
            &job_dir.join("src"),
            &job_dir.join("deps"),
            &job_dir.join("emit"),
            &job_dir.join("tmp"),
            &job_dir.join("dtlto"),
        ] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&dummy_lld, b"#!/bin/sh\nexit 0\n").unwrap();

        let cas = Arc::new(
            crate::cas::CasStore::open(
                cas_dir.clone(),
                crate::cas::CasKeyMode::DigestAndExec,
                64 * 1024 * 1024,
            )
            .unwrap(),
        );
        let prelink_cache =
            crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache::open(&cas_dir).unwrap();
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let mut bc0 = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc0.extend_from_slice(b"primary-0-bitcode");
        let mut bc1 = crate::worker::bitcode::LLVM_BITCODE_MAGIC.to_vec();
        bc1.extend_from_slice(b"primary-1-bitcode");
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc1_digest = blake3::hash(&bc1).to_hex().to_string();

        let rlib_bytes = build_ar(&[("cgu0.rcgu.o/", &bc0)]);
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        std::fs::write(job_dir.join("deps/libdep.rlib"), &rlib_bytes).unwrap();
        let mut rlib_digests = HashMap::new();
        rlib_digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
            rlib_digest,
        );
        let rlib_digests = Arc::new(rlib_digests);

        let split_cfg = DtltoSplitDwarfConfig {
            target_out_dir: "/ws/target/release/deps".to_string(),
            scope_dir: "app_bin-1234".to_string(),
        };

        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x11, 128);
        let obj1 = make_valid_elf64_x86_64_obj_for_test(0x22, 160);
        let dwo0 = make_valid_elf64_x86_64_obj_for_test(0x33, 256);
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
        let obj1_digest = blake3::hash(&obj1).to_hex().to_string();
        let dwo0_digest = blake3::hash(&dwo0).to_hex().to_string();

        // 1. StageInputs with split_dwarf armed populates thinlto_prelink_v5 pending_prelink with scope_dir.
        let remote_bridge = Arc::new(SplitDwarfMockBridge {
            compile_locally: false,
            obj0: obj0.clone(),
            obj0_digest: obj0_digest.clone(),
            obj1: obj1.clone(),
            obj1_digest: obj1_digest.clone(),
            dwo0_digest: dwo0_digest.clone(),
            dwo0_raw_size: dwo0.len() as u64,
            send_unexpected_dwo: false,
            submitted: std::sync::Mutex::new(Vec::new()),
            downloaded_digests: std::sync::Mutex::new(Vec::new()),
        });
        let tracked_remote = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_remote = Arc::new(DtltoAbortState::default());
        let leader_cfg_remote = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: remote_bridge.clone(),
            local_clang_bin: None,
            work_dir: work_dir.clone(),
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas)),
            mold_bin: None,
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            input_rlib_digests: Arc::clone(&rlib_digests),
            split_dwarf: Some(split_cfg.clone()),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let host_ctx = Some(DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job_dir.clone(),
                rustc_sysroot: sysroot.clone(),
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests: Arc::clone(&rlib_digests),
            cache: Arc::clone(&rlib_cache),
            split_tools: None,
            lld_bin: dummy_lld.clone(),
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas)),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        });

        let (cli_stage, srv_stage) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_stage) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_stage,
                "job-sd-remote".to_string(),
                job_dir.join("emit"),
                job_dir.join("dtlto"),
                leader_cfg_remote.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked_remote),
                Arc::clone(&abort_remote),
                host_ctx,
                false,
                false,
            ),
            send_ipc_req(
                cli_stage,
                crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                    lld_args: vec![
                        format!("--sysroot={CANONICAL_PREFIX}/sysroot"),
                        "-pie".to_string(),
                        format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
                    ],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                    extract_embedded_llvmbc: false,
                    mold_handoff_capable: false,
                },
            ),
        );
        assert!(resp_stage.ok, "StageInputs failed: {}", resp_stage.error);
        assert_eq!(resp_stage.staged_bitcode_count, 1);
        {
            let pending_guard = abort_remote.pending_prelink.lock().unwrap();
            let pending_cand = pending_guard
                .as_ref()
                .expect("thinlto_prelink_v5 must record pending_prelink when split_dwarf is armed");
            assert_eq!(
                pending_cand.split_dwarf_scope_dir.as_deref(),
                Some("app_bin-1234")
            );
        }

        // 2. Distribute with split_dwarf armed:
        //    - sets ThinLtoJobSpec.dwo_file_name = <target_out_dir>/dwo/<scope>/<primary_bc_stem>.dwo
        //    - records remote dwo_digest in abort_state.remote_dwo_outputs WITHOUT downloading dwo_digest
        let dtlto_dir = job_dir.join("dtlto");
        let emit_dir = job_dir.join("emit");
        let p0_name = format!("{bc0_digest}.bc");
        let p1_name = format!("{bc1_digest}.bc");
        assert!(
            dtlto_dir.join(&p0_name).is_file(),
            "StageInputs must have staged {p0_name}"
        );
        std::fs::write(dtlto_dir.join(&p1_name), &bc1).unwrap();
        std::fs::write(emit_dir.join("m0.thinlto.bc"), b"idx-0").unwrap();
        std::fs::write(emit_dir.join("m1.thinlto.bc"), b"idx-1").unwrap();
        let dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [
                        format!("/__shardc__/dtlto/{p0_name}"),
                        "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m0.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{p0_name}"),
                        "/__shardc__/emit/m0.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/m0.native.o"]
                },
                {
                    "args": [
                        format!("/__shardc__/dtlto/{p1_name}"),
                        "-fthinlto-index=/__shardc__/emit/m1.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/m1.native.o"
                    ],
                    "inputs": [
                        format!("/__shardc__/dtlto/{p1_name}"),
                        "/__shardc__/emit/m1.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/m1.native.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir.join("out.dist-file.json"),
            serde_json::to_vec(&dist_json).unwrap(),
        )
        .unwrap();

        let (cli_dist, srv_dist) = tokio::net::UnixStream::pair().unwrap();
        let (conn_dist, resp_dist) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_dist,
                "job-sd-remote".to_string(),
                emit_dir.clone(),
                dtlto_dir.clone(),
                leader_cfg_remote,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                Some(spawn_slot_mgr()),
                None,
                Arc::clone(&tracked_remote),
                Arc::clone(&abort_remote),
                None,
                true,
                false,
            ),
            send_ipc_req(
                cli_dist,
                crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                    dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
                },
            ),
        );
        assert!(resp_dist.ok, "Distribute failed: {}", resp_dist.error);
        assert!(matches!(
            conn_dist,
            DtltoConnOutcome::Done {
                distribute_handled: true,
                local_fallback_jobs: 0,
                fallback_reason: None,
                ..
            }
        ));

        let submitted_batches = remote_bridge.submitted.lock().unwrap();
        assert_eq!(submitted_batches.len(), 1);
        assert_eq!(
            submitted_batches[0].jobs[0].dwo_file_name,
            format!("/ws/target/release/deps/dwo/app_bin-1234/{bc0_digest}.dwo")
        );
        assert_eq!(
            submitted_batches[0].jobs[1].dwo_file_name,
            format!("/ws/target/release/deps/dwo/app_bin-1234/{bc1_digest}.dwo")
        );
        drop(submitted_batches);

        let downloaded = remote_bridge.downloaded_digests.lock().unwrap();
        assert!(downloaded.contains(&obj0_digest));
        assert!(downloaded.contains(&obj1_digest));
        assert!(
            !downloaded.contains(&dwo0_digest),
            "zero-touch link leader must NEVER download remote dwo_digest: {downloaded:?}"
        );
        drop(downloaded);

        let recorded_dwos = abort_remote.remote_dwo_outputs.lock().unwrap();
        assert_eq!(recorded_dwos.len(), 1);
        assert_eq!(
            recorded_dwos[0],
            crate::proto::OutputFile {
                rel_path: format!("dwo/app_bin-1234/{bc0_digest}.dwo"),
                digest: dwo0_digest.clone(),
                size_bytes: dwo0.len() as u64,
                is_executable: false,
            }
        );
        drop(recorded_dwos);
        {
            let completed_guard = abort_remote.completed_prelink.lock().unwrap();
            let (_cand, entries) = completed_guard
                .as_ref()
                .expect("Distribute must populate completed_prelink for v5 Split DWARF");
            assert_eq!(
                entries,
                &vec![
                    crate::worker::thinlto_prelink_cache::PrelinkCachedObject {
                        bc_name: p0_name.clone(),
                        obj_digest: obj0_digest.clone(),
                        obj_raw_size: obj0.len() as u64,
                        dwo: Some(crate::worker::thinlto_prelink_cache::PrelinkCachedDwo {
                            rel_path: format!("dwo/app_bin-1234/{bc0_digest}.dwo"),
                            digest: dwo0_digest.clone(),
                            raw_size: dwo0.len() as u64,
                        }),
                    },
                    crate::worker::thinlto_prelink_cache::PrelinkCachedObject {
                        bc_name: p1_name.clone(),
                        obj_digest: obj1_digest.clone(),
                        obj_raw_size: obj1.len() as u64,
                        dwo: None,
                    },
                ]
            );
        }
        assert!(emit_dir.join("m0.native.o").is_file());
        assert!(emit_dir.join("m1.native.o").is_file());
        assert!(!emit_dir.join("dwo").exists());

        // 3. Tier-1 local fallback writes .dwo to emit_dir/dwo/<scope>/<stem>.dwo,
        //    preserves it across cleanup_dtlto_intermediates_async, and deletes it + prunes
        //    empty dwo/<scope> & dwo/ dirs on CleanupForFallback.
        let t1_dtlto = dir.path().join("t1_dtlto");
        let t1_emit = dir.path().join("t1_emit");
        std::fs::create_dir_all(&t1_dtlto).unwrap();
        std::fs::create_dir_all(&t1_emit).unwrap();
        std::fs::write(t1_dtlto.join(&p0_name), &bc0).unwrap();
        std::fs::write(t1_emit.join("m0.thinlto.bc"), b"idx-t1").unwrap();
        let t1_dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    format!("/__shardc__/dtlto/{p0_name}"),
                    "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc",
                    "-o",
                    "/__shardc__/emit/m0.native.o"
                ],
                "inputs": [
                    format!("/__shardc__/dtlto/{p0_name}"),
                    "/__shardc__/emit/m0.thinlto.bc"
                ],
                "outputs": ["/__shardc__/emit/m0.native.o"]
            }]
        });
        std::fs::write(
            t1_emit.join("t1.dist-file.json"),
            serde_json::to_vec(&t1_dist_json).unwrap(),
        )
        .unwrap();

        let fake_clang = dir.path().join("clang-22");
        std::fs::write(&fake_clang, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_clang, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake_bwrap = dir.path().join("fake_bwrap_sd.sh");
        std::fs::write(
            &fake_bwrap,
            r#"#!/bin/sh
OUT_DIR=""
PREV=""
PREV2=""
HAS_GSPLIT=0
HAS_FILE=0
HAS_OUTPUT=0
for arg in "$@"; do
  if [ "$PREV2" = "--bind" ] && [ "$arg" = "/__shardc__/emit" ]; then
    OUT_DIR="$PREV"
  fi
  [ "$arg" = "-gsplit-dwarf" ] && HAS_GSPLIT=1
  [ "$arg" = "-split-dwarf-file" ] && HAS_FILE=1
  [ "$arg" = "-split-dwarf-output" ] && HAS_OUTPUT=1
  PREV2="$PREV"
  PREV="$arg"
done
[ -n "$OUT_DIR" ] && [ "$HAS_GSPLIT" = 1 ] && [ "$HAS_FILE" = 1 ] && [ "$HAS_OUTPUT" = 1 ] || exit 2
/usr/bin/python3 -c '
import sys
out_dir = sys.argv[1]
buf = bytearray(64)
buf[0:4] = b"\x7fELF"
buf[4] = 2
buf[5] = 1
buf[6] = 1
buf[16:18] = (1).to_bytes(2, "little")
buf[18:20] = (62).to_bytes(2, "little")
buf[20:24] = (1).to_bytes(4, "little")
with open(out_dir + "/output.o", "wb") as f:
    f.write(buf)
with open(out_dir + "/output.dwo", "wb") as f:
    f.write(buf)
' "$OUT_DIR"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let t1_bridge = Arc::new(SplitDwarfMockBridge {
            compile_locally: true,
            obj0: Vec::new(),
            obj0_digest: String::new(),
            obj1: Vec::new(),
            obj1_digest: String::new(),
            dwo0_digest: String::new(),
            dwo0_raw_size: 0,
            send_unexpected_dwo: false,
            submitted: std::sync::Mutex::new(Vec::new()),
            downloaded_digests: std::sync::Mutex::new(Vec::new()),
        });
        let tracked_t1 = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_t1 = Arc::new(DtltoAbortState::default());
        let leader_cfg_t1 = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: t1_bridge,
            local_clang_bin: Some(fake_clang),
            work_dir: work_dir.clone(),
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: Some(split_cfg),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let sandbox_t1 = WorkerSandboxMode::LinuxNs {
            bwrap_bin: fake_bwrap,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
        };

        let (cli_t1, srv_t1) = tokio::net::UnixStream::pair().unwrap();
        let (conn_t1, resp_t1) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_t1,
                "job-sd-t1".to_string(),
                t1_emit.clone(),
                t1_dtlto.clone(),
                leader_cfg_t1.clone(),
                sandbox_t1.clone(),
                0,
                Duration::from_secs(10),
                Some(spawn_slot_mgr()),
                None,
                Arc::clone(&tracked_t1),
                Arc::clone(&abort_t1),
                None,
                false,
                false,
            ),
            send_ipc_req(
                cli_t1,
                crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                    dist_file_path: "/__shardc__/emit/t1.dist-file.json".to_string(),
                },
            ),
        );
        assert!(resp_t1.ok, "Tier-1 Distribute failed: {}", resp_t1.error);
        assert!(matches!(
            conn_t1,
            DtltoConnOutcome::Done {
                local_fallback_jobs: 1,
                fallback_reason: None,
                ..
            }
        ));

        let t1_dwo_rel = PathBuf::from(format!("dwo/app_bin-1234/{bc0_digest}.dwo"));
        let t1_dwo_abs = t1_emit.join(&t1_dwo_rel);
        assert!(
            t1_dwo_abs.is_file(),
            "expected Tier-1 fallback .dwo at {}",
            t1_dwo_abs.display()
        );
        assert!(crate::worker::clang::is_valid_object_for_target(
            &std::fs::read(&t1_dwo_abs).unwrap(),
            "x86_64-unknown-linux-gnu"
        ));

        // cleanup_dtlto_intermediates_async on success preserves Tier-1 .dwo files.
        cleanup_dtlto_intermediates_async(&t1_dtlto, &t1_emit, &tracked_t1)
            .await
            .unwrap();
        assert!(
            t1_dwo_abs.is_file(),
            "cleanup_dtlto_intermediates_async must preserve Tier-1 .dwo"
        );
        assert!(!t1_emit.join("m0.native.o").exists());

        // CleanupForFallback removes Tier-1 .dwo files and prunes empty dwo/<scope> and dwo/.
        let (cli_fb, srv_fb) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_fb) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_fb,
                "job-sd-t1".to_string(),
                t1_emit.clone(),
                t1_dtlto.clone(),
                leader_cfg_t1,
                sandbox_t1,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked_t1),
                Arc::clone(&abort_t1),
                None,
                true,
                true,
            ),
            send_ipc_req(
                cli_fb,
                crate::worker::lld_driver::LldDtltoIpcRequest::CleanupForFallback {
                    reason: "test tier-2 fallback".to_string(),
                },
            ),
        );
        assert!(resp_fb.ok, "CleanupForFallback failed: {}", resp_fb.error);
        assert!(!t1_dwo_abs.exists());
        assert!(!t1_emit.join("dwo/app_bin-1234").exists());
        assert!(!t1_emit.join("dwo").exists());
        assert!(abort_t1.tier1_dwo_rels.lock().unwrap().is_empty());

        // 4. split_dwarf: None (KVM parity) leaves dwo_file_name == "" and rejects unexpected dwo_digest.
        let kvm_dtlto = dir.path().join("kvm_dtlto");
        let kvm_emit = dir.path().join("kvm_emit");
        std::fs::create_dir_all(&kvm_dtlto).unwrap();
        std::fs::create_dir_all(&kvm_emit).unwrap();
        std::fs::write(kvm_dtlto.join(&p0_name), &bc0).unwrap();
        std::fs::write(kvm_emit.join("m0.thinlto.bc"), b"idx-kvm").unwrap();
        std::fs::write(
            kvm_emit.join("kvm.dist-file.json"),
            serde_json::to_vec(&t1_dist_json).unwrap(),
        )
        .unwrap();

        let kvm_bridge = Arc::new(SplitDwarfMockBridge {
            compile_locally: false,
            obj0: obj0.clone(),
            obj0_digest,
            obj1: Vec::new(),
            obj1_digest: String::new(),
            dwo0_digest,
            dwo0_raw_size: dwo0.len() as u64,
            send_unexpected_dwo: true,
            submitted: std::sync::Mutex::new(Vec::new()),
            downloaded_digests: std::sync::Mutex::new(Vec::new()),
        });
        let tracked_kvm = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_kvm = Arc::new(DtltoAbortState::default());
        let leader_cfg_kvm = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: kvm_bridge.clone(),
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let (cli_kvm, srv_kvm) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_kvm) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_kvm,
                "job-sd-kvm".to_string(),
                kvm_emit,
                kvm_dtlto,
                leader_cfg_kvm,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                Some(spawn_slot_mgr()),
                None,
                tracked_kvm,
                abort_kvm,
                None,
                false,
                false,
            ),
            send_ipc_req(
                cli_kvm,
                crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                    dist_file_path: "/__shardc__/emit/kvm.dist-file.json".to_string(),
                },
            ),
        );
        assert!(!resp_kvm.ok);
        assert!(resp_kvm.fallback_whole_link);
        assert!(
            resp_kvm.error.contains("unexpected .dwo"),
            "expected unexpected .dwo rejection, got: {}",
            resp_kvm.error
        );
        let kvm_sub = kvm_bridge.submitted.lock().unwrap();
        assert_eq!(kvm_sub.len(), 1);
        assert_eq!(kvm_sub[0].jobs[0].dwo_file_name, "");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dtlto_stage_inputs_prelink_v5_verifies_dwo_sets_remote_outputs_and_falls_back_on_miss_or_error() {
        use crate::worker::thinlto_prelink_cache::{PrelinkCachedDwo, PrelinkCachedObject};
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct VerifyDwoMockBridge {
            verify_result: std::sync::Mutex<Result<bool, String>>,
            verify_calls: std::sync::Mutex<Vec<(String, Vec<(String, u64)>)>>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for VerifyDwoMockBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Err("unexpected submit_and_upload_missing during StageInputs test".to_string())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Err("unexpected run_batch_and_collect_results during StageInputs test".to_string())
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("unexpected download_output_object during StageInputs test".to_string())
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}

            async fn verify_and_pin_job_dwo_outputs(
                &self,
                parent_job_id: &str,
                dwos: &[(String, u64)],
            ) -> Result<bool, String> {
                self.verify_calls
                    .lock()
                    .unwrap()
                    .push((parent_job_id.to_string(), dwos.to_vec()));
                self.verify_result.lock().unwrap().clone()
            }
        }

        fn build_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = b"!<arch>\n".to_vec();
            for (name, data) in members {
                let hdr = format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                out.extend_from_slice(hdr.as_bytes());
                out.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        }

        let send_ipc_req = |stream: tokio::net::UnixStream,
                            req: crate::worker::lld_driver::LldDtltoIpcRequest| async move {
            let mut client_stream = stream;
            let json = serde_json::to_string(&req).unwrap();
            client_stream
                .write_all(format!("{json}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                .unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        let sysroot = dir.path().join("sysroot");
        let dummy_lld = dir.path().join("rust-lld");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&sysroot).unwrap();
        std::fs::write(&dummy_lld, b"#!/bin/sh\nexit 0\n").unwrap();

        let cas = Arc::new(
            crate::cas::CasStore::open(
                cas_dir.clone(),
                crate::cas::CasKeyMode::DigestAndExec,
                64 * 1024 * 1024,
            )
            .unwrap(),
        );
        let prelink_cache =
            crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache::open(&cas_dir).unwrap();
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let bc0 = crate::worker::thinlto_prelink_cache::make_synthetic_bc_with_irsymtab(
            true,
            &["dep_sym"],
            &[],
        );
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc0_name = format!("{bc0_digest}.bc");

        let rlib_bytes = build_ar(&[("cgu0.rcgu.o/", &bc0)]);
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let mut rlib_digests = HashMap::new();
        rlib_digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
            rlib_digest,
        );
        let rlib_digests = Arc::new(rlib_digests);

        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x41, 128);
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
        let _obj0_pin = cas
            .put_bytes_and_pin(
                Some(&obj0_digest),
                false,
                &obj0,
                Duration::from_secs(600),
            )
            .unwrap();

        // Paired .dwo is intentionally NOT stored in local worker CAS (zero-touch leader).
        let dwo0 = make_valid_elf64_x86_64_obj_for_test(0x42, 256);
        let dwo0_digest = blake3::hash(&dwo0).to_hex().to_string();
        let dwo0_rel_path = format!("dwo/app_bin-1234/{bc0_digest}.dwo");
        assert!(!cas.contains_and_touch(&crate::cas::CasBlobKey::new(&dwo0_digest, false)));

        let split_cfg = DtltoSplitDwarfConfig {
            target_out_dir: "/ws/target/release/deps".to_string(),
            scope_dir: "app_bin-1234".to_string(),
        };

        let make_job_dir = |name: &str| {
            let job_dir = dir.path().join(name);
            for sub in ["src", "deps", "emit", "tmp", "dtlto"] {
                std::fs::create_dir_all(job_dir.join(sub)).unwrap();
            }
            std::fs::write(job_dir.join("deps/libdep.rlib"), &rlib_bytes).unwrap();
            job_dir
        };

        let make_host_ctx = |job_dir: &Path| {
            Some(DtltoHostStageContext {
                roots: crate::worker::rlib_unpack::HostStagePathRoots {
                    job_dir: job_dir.to_path_buf(),
                    rustc_sysroot: sysroot.clone(),
                    canonical_ws_rel_dir: None,
                    real_manifest_dir_mount: None,
                    real_out_dir_mount: None,
                },
                tenant_id: String::new(),
                input_rlib_digests: Arc::clone(&rlib_digests),
                cache: Arc::clone(&rlib_cache),
                split_tools: None,
                lld_bin: dummy_lld.clone(),
                prelink_cache: Some(Arc::clone(&prelink_cache)),
                cas: Some(Arc::clone(&cas)),
                rlib_split_fetcher: None,
                rlib_split_publisher: None,
                force_extract_embedded_llvmbc: false,
            })
        };

        let bridge = Arc::new(VerifyDwoMockBridge {
            verify_result: std::sync::Mutex::new(Ok(true)),
            verify_calls: std::sync::Mutex::new(Vec::new()),
        });
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: bridge.clone(),
            local_clang_bin: None,
            work_dir: work_dir.clone(),
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas)),
            mold_bin: None,
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            input_rlib_digests: Arc::clone(&rlib_digests),
            split_dwarf: Some(split_cfg),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };

        let stage_req = || crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
            lld_args: vec![
                format!("--sysroot={CANONICAL_PREFIX}/sysroot"),
                "-pie".to_string(),
                format!("{CANONICAL_PREFIX}/deps/libdep.rlib"),
            ],
            cwd: format!("{CANONICAL_PREFIX}/src"),
            extract_embedded_llvmbc: false,
            mold_handoff_capable: false,
        };

        // Seed thinlto_prelink_v5 with a cold StageInputs miss -> insert_from_completed_in_cas.
        let seed_dir = make_job_dir("seed");
        let abort_seed = Arc::new(DtltoAbortState::default());
        let (cli_seed, srv_seed) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_seed) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_seed,
                "job-v5-seed".to_string(),
                seed_dir.join("emit"),
                seed_dir.join("dtlto"),
                leader_cfg.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::clone(&abort_seed),
                make_host_ctx(&seed_dir),
                false,
                false,
            ),
            send_ipc_req(cli_seed, stage_req()),
        );
        assert!(resp_seed.ok);
        assert!(!resp_seed.prelink_cache_hit);
        let cand = abort_seed
            .pending_prelink
            .lock()
            .unwrap()
            .take()
            .expect("cold StageInputs must produce PrelinkCandidate");
        assert!(
            prelink_cache
                .insert_from_completed_in_cas(
                    &cand,
                    vec![PrelinkCachedObject {
                        bc_name: bc0_name,
                        obj_digest: obj0_digest,
                        obj_raw_size: obj0.len() as u64,
                        dwo: Some(PrelinkCachedDwo {
                            rel_path: dwo0_rel_path.clone(),
                            digest: dwo0_digest.clone(),
                            raw_size: dwo0.len() as u64,
                        }),
                    }],
                    &seed_dir.join("dtlto"),
                    &cas,
                )
                .unwrap(),
            "thinlto_prelink_v5 insert must succeed with .o in local CAS and .dwo absent from local CAS"
        );

        // Case 1: verify_and_pin_job_dwo_outputs returns Ok(true) -> prelink hit + remote_dwo_outputs,
        // and CleanupForFallback clears remote_dwo_outputs.
        *bridge.verify_result.lock().unwrap() = Ok(true);
        bridge.verify_calls.lock().unwrap().clear();
        let job1_dir = make_job_dir("case1");
        let tracked1 = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort1 = Arc::new(DtltoAbortState::default());
        let (cli1, srv1) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp1) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv1,
                "job-v5-hit".to_string(),
                job1_dir.join("emit"),
                job1_dir.join("dtlto"),
                leader_cfg.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked1),
                Arc::clone(&abort1),
                make_host_ctx(&job1_dir),
                false,
                false,
            ),
            send_ipc_req(cli1, stage_req()),
        );
        assert!(resp1.ok, "Case 1 StageInputs failed: {}", resp1.error);
        assert!(resp1.prelink_cache_hit);
        assert_eq!(resp1.staged_bitcode_count, 0);
        assert_eq!(
            bridge.verify_calls.lock().unwrap().as_slice(),
            &[(
                "job-v5-hit".to_string(),
                vec![(dwo0_digest.clone(), dwo0.len() as u64)],
            )]
        );
        assert!(!abort1.prelink_cas_pins.lock().unwrap().is_empty());
        assert_eq!(
            abort1.remote_dwo_outputs.lock().unwrap().as_slice(),
            &[crate::proto::OutputFile {
                rel_path: dwo0_rel_path,
                digest: dwo0_digest,
                size_bytes: dwo0.len() as u64,
                is_executable: false,
            }]
        );

        let (cli1_fb, srv1_fb) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp1_fb) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv1_fb,
                "job-v5-hit".to_string(),
                job1_dir.join("emit"),
                job1_dir.join("dtlto"),
                leader_cfg.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked1),
                Arc::clone(&abort1),
                None,
                true,
                true,
            ),
            send_ipc_req(
                cli1_fb,
                crate::worker::lld_driver::LldDtltoIpcRequest::CleanupForFallback {
                    reason: "test mold fallback".to_string(),
                },
            ),
        );
        assert!(resp1_fb.ok);
        assert!(
            abort1.remote_dwo_outputs.lock().unwrap().is_empty(),
            "CleanupForFallback must clear remote_dwo_outputs"
        );

        // Case 2: verify_and_pin_job_dwo_outputs returns Ok(false) -> clean fallback to normal DTLTO.
        *bridge.verify_result.lock().unwrap() = Ok(false);
        let job2_dir = make_job_dir("case2");
        let abort2 = Arc::new(DtltoAbortState::default());
        let (cli2, srv2) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp2) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv2,
                "job-v5-miss".to_string(),
                job2_dir.join("emit"),
                job2_dir.join("dtlto"),
                leader_cfg.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::clone(&abort2),
                make_host_ctx(&job2_dir),
                false,
                false,
            ),
            send_ipc_req(cli2, stage_req()),
        );
        assert!(resp2.ok, "Case 2 StageInputs failed: {}", resp2.error);
        assert!(!resp2.prelink_cache_hit);
        assert_eq!(resp2.staged_bitcode_count, 1);
        assert!(abort2.remote_dwo_outputs.lock().unwrap().is_empty());
        assert!(abort2.prelink_cas_pins.lock().unwrap().is_empty());
        assert!(abort2.pending_prelink.lock().unwrap().is_some());

        // Case 3: verify_and_pin_job_dwo_outputs returns Err(...) -> fails open to normal DTLTO.
        *bridge.verify_result.lock().unwrap() = Err("rpc transport error".to_string());
        let job3_dir = make_job_dir("case3");
        let abort3 = Arc::new(DtltoAbortState::default());
        let (cli3, srv3) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp3) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv3,
                "job-v5-err".to_string(),
                job3_dir.join("emit"),
                job3_dir.join("dtlto"),
                leader_cfg,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::clone(&abort3),
                make_host_ctx(&job3_dir),
                false,
                false,
            ),
            send_ipc_req(cli3, stage_req()),
        );
        assert!(resp3.ok, "Case 3 StageInputs failed: {}", resp3.error);
        assert!(!resp3.prelink_cache_hit);
        assert_eq!(resp3.staged_bitcode_count, 1);
        assert!(abort3.remote_dwo_outputs.lock().unwrap().is_empty());
        assert!(abort3.prelink_cas_pins.lock().unwrap().is_empty());
        assert!(abort3.pending_prelink.lock().unwrap().is_some());
    }

    #[test]
    fn should_strip_dtlto_env_key_includes_extract_embedded() {
        assert!(should_strip_dtlto_env_key(
            crate::worker::lld_driver::ENV_LLD_DTLTO_EXTRACT_EMBEDDED
        ));
        assert!(should_strip_dtlto_env_key(
            crate::worker::lld_driver::ENV_LLD_DTLTO_TRANSPARENT
        ));
        assert!(should_strip_dtlto_env_key(
            crate::worker::lld_driver::ENV_LLD_DTLTO_HOST_STAGE
        ));
        assert!(!should_strip_dtlto_env_key("CARGO_PKG_NAME"));
    }

    #[test]
    fn parse_and_validate_dist_file_populates_canonical_index_digest_and_fails_open() {
        struct MiniBitWriter {
            bytes: Vec<u8>,
            cur_byte: u8,
            cur_bits: u32,
        }
        impl MiniBitWriter {
            fn new() -> Self {
                Self {
                    bytes: b"BC\xc0\xde".to_vec(),
                    cur_byte: 0,
                    cur_bits: 0,
                }
            }
            fn write_bits(&mut self, val: u64, n: u32) {
                for i in 0..n {
                    let bit = ((val >> i) & 1) as u8;
                    self.cur_byte |= bit << self.cur_bits;
                    self.cur_bits += 1;
                    if self.cur_bits == 8 {
                        self.bytes.push(self.cur_byte);
                        self.cur_byte = 0;
                        self.cur_bits = 0;
                    }
                }
            }
            fn write_vbr(&mut self, mut val: u64, width: u32) {
                let cont = 1u64 << (width - 1);
                let mask = cont - 1;
                loop {
                    let chunk = val & mask;
                    val >>= width - 1;
                    if val == 0 {
                        self.write_bits(chunk, width);
                        break;
                    }
                    self.write_bits(chunk | cont, width);
                }
            }
            fn align32(&mut self) {
                let bit_pos = self.bytes.len() * 8 + self.cur_bits as usize;
                let rem = bit_pos % 32;
                if rem != 0 {
                    self.write_bits(0, (32 - rem) as u32);
                }
            }
            fn enter_subblock(&mut self, cur_w: u32, id: u64, child_w: u32) -> usize {
                self.write_bits(1, cur_w);
                self.write_vbr(id, 8);
                self.write_vbr(u64::from(child_w), 4);
                self.align32();
                let pos = self.bytes.len();
                self.write_bits(0, 32);
                pos
            }
            fn end_block(&mut self, cur_w: u32, word_pos: usize) {
                self.write_bits(0, cur_w);
                self.align32();
                let words = ((self.bytes.len() - (word_pos + 4)) / 4) as u32;
                self.bytes[word_pos..word_pos + 4].copy_from_slice(&words.to_le_bytes());
            }
            fn write_unabbrev(&mut self, cur_w: u32, code: u64, ops: &[u64]) {
                self.write_bits(3, cur_w);
                self.write_vbr(code, 6);
                self.write_vbr(ops.len() as u64, 6);
                for &op in ops {
                    self.write_vbr(op, 6);
                }
            }
        }
        let make_index = |swap_value_ids: bool| -> Vec<u8> {
            let (vid_a, vid_b) = if swap_value_ids { (2u64, 1u64) } else { (1u64, 2u64) };
            let guid_a = 0x1111_2222_3333_4444u64;
            let guid_b = 0xaaaa_bbbb_cccc_ddddu64;
            let mut w = MiniBitWriter::new();
            let mb = w.enter_subblock(2, 8, 4);
            w.write_unabbrev(4, 1, &[2]);
            let mst = w.enter_subblock(4, 19, 4);
            w.write_unabbrev(4, 1, &[0, b'a' as u64, b'.' as u64, b'b' as u64, b'c' as u64]);
            w.write_unabbrev(4, 2, &[1, 2, 3, 4, 5]);
            w.end_block(4, mst);
            let gs = w.enter_subblock(4, 20, 5);
            w.write_unabbrev(5, 10, &[13]);
            w.write_unabbrev(5, 20, &[0]);
            w.write_unabbrev(5, 24, &[12]);
            w.write_unabbrev(5, 16, &[vid_a, guid_a >> 32, guid_a & 0xffff_ffff]);
            w.write_unabbrev(5, 16, &[vid_b, guid_b >> 32, guid_b & 0xffff_ffff]);
            w.write_unabbrev(5, 4, &[vid_a, 0, 0x42, 15, 0x10, 0, 1, 0, 0, vid_b, vid_b]);
            w.end_block(5, gs);
            w.end_block(4, mb);
            w.align32();
            w.bytes
        };

        let dir = tempfile::tempdir().unwrap();
        let emit_dir = dir.path().join("emit");
        let dtlto_dir = dir.path().join("dtlto");
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();

        let primary_bytes = b"BC\xc0\xdeprimary";
        let primary_digest = blake3::hash(primary_bytes).to_hex().to_string();
        let primary_name = format!("{primary_digest}.bc");
        std::fs::write(dtlto_dir.join(&primary_name), primary_bytes).unwrap();

        let idx_orig = make_index(false);
        let idx_perm = make_index(true);
        let idx_dummy = b"BC\xc0\xdedummy-index";
        assert_ne!(idx_orig, idx_perm);
        std::fs::write(emit_dir.join("j0.thinlto.bc"), &idx_orig).unwrap();
        std::fs::write(emit_dir.join("j1.thinlto.bc"), &idx_perm).unwrap();
        std::fs::write(emit_dir.join("j2.thinlto.bc"), idx_dummy).unwrap();

        let dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [format!("/__shardc__/dtlto/{primary_name}"), "-fthinlto-index=/__shardc__/emit/j0.thinlto.bc", "-o", "/__shardc__/emit/j0.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_name}"), "/__shardc__/emit/j0.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/j0.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{primary_name}"), "-fthinlto-index=/__shardc__/emit/j1.thinlto.bc", "-o", "/__shardc__/emit/j1.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_name}"), "/__shardc__/emit/j1.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/j1.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{primary_name}"), "-fthinlto-index=/__shardc__/emit/j2.thinlto.bc", "-o", "/__shardc__/emit/j2.o"],
                    "inputs": [format!("/__shardc__/dtlto/{primary_name}"), "/__shardc__/emit/j2.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/j2.o"]
                }
            ]
        });
        std::fs::write(emit_dir.join("bin.dist-file.json"), serde_json::to_vec(&dist_json).unwrap()).unwrap();

        let tracked = std::sync::Mutex::new(HashSet::new());
        let empty_digests = HashMap::new();
        let parsed = parse_and_validate_dist_file(
            "/__shardc__/emit/bin.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-canon",
            &tracked,
            None,
            &empty_digests,
        )
        .expect("dist-file with valid and dummy indexes must parse");

        let j0 = &parsed.submit.jobs[0];
        let j1 = &parsed.submit.jobs[1];
        let j2 = &parsed.submit.jobs[2];
        assert_ne!(j0.index_bc_digest, j1.index_bc_digest);
        assert!(!j0.canonical_index_digest.is_empty());
        assert_eq!(j0.canonical_index_digest, j1.canonical_index_digest);
        assert_eq!(
            j0.canonical_index_digest,
            crate::thinlto_index_hash::compute_canonical_thinlto_index_digest(&idx_orig).unwrap()
        );
        assert!(j2.canonical_index_digest.is_empty(), "dummy index must fail open to empty");

        let args = vec!["--target=x86_64-unknown-linux-gnu".to_string(), "-O2".to_string()];
        let k0 = crate::dtlto_validate::compute_dtlto_object_cache_key(
            "acme", 22, "x86_64-unknown-linux-gnu", &args, j0,
        )
        .unwrap();
        let k1 = crate::dtlto_validate::compute_dtlto_object_cache_key(
            "acme", 22, "x86_64-unknown-linux-gnu", &args, j1,
        )
        .unwrap();
        assert_eq!(k0, k1, "ValueID-permuted index must yield identical DTLTO cache key");

        let mut j0_raw = j0.clone();
        j0_raw.canonical_index_digest.clear();
        let k_raw = crate::dtlto_validate::compute_dtlto_object_cache_key(
            "acme", 22, "x86_64-unknown-linux-gnu", &args, &j0_raw,
        )
        .unwrap();
        assert_ne!(k0, k_raw, "canonical cache key must be domain-separated from raw key");

        // Helper fail-open checks: missing file, symlink, and oversize file.
        assert_eq!(
            compute_confined_canonical_thinlto_index_digest(&emit_dir, Path::new("missing.thinlto.bc")),
            ""
        );
        let outside = dir.path().join("outside.thinlto.bc");
        std::fs::write(&outside, &idx_orig).unwrap();
        std::os::unix::fs::symlink(&outside, emit_dir.join("sym.thinlto.bc")).unwrap();
        assert_eq!(
            compute_confined_canonical_thinlto_index_digest(&emit_dir, Path::new("sym.thinlto.bc")),
            ""
        );
        let oversize = std::fs::File::create(emit_dir.join("oversize.thinlto.bc")).unwrap();
        oversize
            .set_len(crate::thinlto_index_hash::MAX_CANONICAL_INDEX_BC_BYTES as u64 + 1)
            .unwrap();
        assert_eq!(
            compute_confined_canonical_thinlto_index_digest(&emit_dir, Path::new("oversize.thinlto.bc")),
            ""
        );
    }

    #[tokio::test]
    async fn parse_and_validate_dist_file_reuses_precomputed_bc_digests_and_falls_back_on_size_mismatch() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        struct NoopDtltoBridge;

        #[async_trait::async_trait]
        impl DtltoHostBridge for NoopDtltoBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                _batch_id: &str,
                _parent_job_id: &str,
                _job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                Ok(DtltoBatchExecutionOutcome {
                    results: Vec::new(),
                })
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("not used".to_string())
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let emit_dir = dir.path().join("emit");
        let dtlto_dir = dir.path().join("dtlto");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::create_dir_all(&dtlto_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        let matched_bytes = b"BC\xc0\xde-matched-bitcode";
        let mismatch_bytes = b"BC\xc0\xde-mismatched-bitcode";
        let import_bytes = b"BC\xc0\xde-imported-bitcode";
        let idx0_bytes = b"BC\xc0\xde-index-zero";
        let idx1_bytes = b"BC\xc0\xde-index-one";

        let matched_real_digest = blake3::hash(matched_bytes).to_hex().to_string();
        let mismatch_real_digest = blake3::hash(mismatch_bytes).to_hex().to_string();
        let import_real_digest = blake3::hash(import_bytes).to_hex().to_string();

        std::fs::write(dtlto_dir.join("matched.bc"), matched_bytes).unwrap();
        std::fs::write(dtlto_dir.join("mismatch.bc"), mismatch_bytes).unwrap();
        std::fs::write(dtlto_dir.join("import.bc"), import_bytes).unwrap();
        std::fs::write(emit_dir.join("j0.thinlto.bc"), idx0_bytes).unwrap();
        std::fs::write(emit_dir.join("j1.thinlto.bc"), idx1_bytes).unwrap();

        let dist_json = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [
                        "/__shardc__/dtlto/matched.bc",
                        "-fthinlto-index=/__shardc__/emit/j0.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/j0.o"
                    ],
                    "inputs": [
                        "/__shardc__/dtlto/matched.bc",
                        "/__shardc__/emit/j0.thinlto.bc",
                        "/__shardc__/dtlto/import.bc"
                    ],
                    "outputs": ["/__shardc__/emit/j0.o"]
                },
                {
                    "args": [
                        "/__shardc__/dtlto/mismatch.bc",
                        "-fthinlto-index=/__shardc__/emit/j1.thinlto.bc",
                        "-o",
                        "/__shardc__/emit/j1.o"
                    ],
                    "inputs": [
                        "/__shardc__/dtlto/mismatch.bc",
                        "/__shardc__/emit/j1.thinlto.bc"
                    ],
                    "outputs": ["/__shardc__/emit/j1.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir.join("bin.dist-file.json"),
            serde_json::to_vec(&dist_json).unwrap(),
        )
        .unwrap();

        // 1. Sentinel valid digest on matched.bc proves precomputed digest is reused without
        //    reading file contents; size mismatch on mismatch.bc falls back to real BLAKE3 hash.
        let sentinel_digest = "a".repeat(64);
        let stale_digest = "b".repeat(64);
        let mut precomputed_sentinel = HashMap::new();
        precomputed_sentinel.insert(
            "matched.bc".to_string(),
            (sentinel_digest.clone(), matched_bytes.len() as u64),
        );
        precomputed_sentinel.insert(
            "mismatch.bc".to_string(),
            (stale_digest, mismatch_bytes.len() as u64 + 7),
        );

        let tracked = std::sync::Mutex::new(HashSet::new());
        let parsed_sentinel = parse_and_validate_dist_file(
            "/__shardc__/emit/bin.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-precomputed",
            &tracked,
            None,
            &precomputed_sentinel,
        )
        .expect("dist-file with precomputed and mismatched entries must parse");
        assert_eq!(parsed_sentinel.submit.jobs[0].primary_bc_digest, sentinel_digest);
        assert_eq!(
            parsed_sentinel.submit.jobs[0].primary_bc_raw_size,
            matched_bytes.len() as u64
        );
        assert_eq!(
            parsed_sentinel.submit.jobs[1].primary_bc_digest,
            mismatch_real_digest
        );
        assert_eq!(
            parsed_sentinel.submit.jobs[1].primary_bc_raw_size,
            mismatch_bytes.len() as u64
        );

        // 2. Real precomputed digests + parallel index canonicalization produce identical
        //    ThinLtoBatchSubmit (ignoring random batch_id) as an empty precomputed map.
        let mut precomputed_real = HashMap::new();
        precomputed_real.insert(
            "matched.bc".to_string(),
            (matched_real_digest, matched_bytes.len() as u64),
        );
        precomputed_real.insert(
            "import.bc".to_string(),
            (import_real_digest, import_bytes.len() as u64),
        );
        precomputed_real.insert(
            "mismatch.bc".to_string(),
            ("c".repeat(64), mismatch_bytes.len() as u64 + 1),
        );
        let parsed_precomputed = parse_and_validate_dist_file(
            "/__shardc__/emit/bin.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-compare",
            &tracked,
            None,
            &precomputed_real,
        )
        .expect("real precomputed map must parse");
        let empty_digests = HashMap::new();
        let mut parsed_empty = parse_and_validate_dist_file(
            "/__shardc__/emit/bin.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-compare",
            &tracked,
            None,
            &empty_digests,
        )
        .expect("empty precomputed map must parse");
        parsed_empty.submit.batch_id = parsed_precomputed.submit.batch_id.clone();
        assert_eq!(parsed_precomputed.submit, parsed_empty.submit);

        // 3. Oversized (> MAX_DTLTO_SINGLE_INPUT_BYTES) precomputed entry falls through to
        //    hash_confined_dtlto_input_bounded and fails cleanly.
        let oversize_len = crate::dtlto_validate::MAX_DTLTO_SINGLE_INPUT_BYTES + 1;
        {
            let f = std::fs::File::create(dtlto_dir.join("oversize.bc")).unwrap();
            f.set_len(oversize_len).unwrap();
        }
        let oversize_json = serde_json::json!({
            "common": {
                "args": [crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER, "-c", "-O2"],
                "inputs": []
            },
            "jobs": [{
                "args": [
                    "/__shardc__/dtlto/oversize.bc",
                    "-fthinlto-index=/__shardc__/emit/j0.thinlto.bc",
                    "-o",
                    "/__shardc__/emit/oversize.o"
                ],
                "inputs": [
                    "/__shardc__/dtlto/oversize.bc",
                    "/__shardc__/emit/j0.thinlto.bc"
                ],
                "outputs": ["/__shardc__/emit/oversize.o"]
            }]
        });
        std::fs::write(
            emit_dir.join("oversize.dist-file.json"),
            serde_json::to_vec(&oversize_json).unwrap(),
        )
        .unwrap();
        let mut precomputed_oversize = HashMap::new();
        precomputed_oversize.insert("oversize.bc".to_string(), ("d".repeat(64), oversize_len));
        let oversize_err = parse_and_validate_dist_file(
            "/__shardc__/emit/oversize.dist-file.json",
            &emit_dir,
            &dtlto_dir,
            "x86_64-unknown-linux-gnu",
            22,
            "job-oversize",
            &tracked,
            None,
            &precomputed_oversize,
        )
        .err()
        .expect("oversize precomputed entry must fall back to bounded hashing and fail");
        assert!(
            oversize_err.contains("exceeds cap"),
            "unexpected oversize error: {oversize_err}"
        );

        // 4. CleanupForFallback clears abort_state.staged_bc_digests.
        let abort_state = Arc::new(DtltoAbortState::default());
        abort_state.staged_bc_digests.lock().unwrap().insert(
            "matched.bc".to_string(),
            ("e".repeat(64), matched_bytes.len() as u64),
        );
        let leader_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: Arc::new(NoopDtltoBridge),
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            rlib_unpack_cache: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let (cli, srv) = tokio::net::UnixStream::pair().unwrap();
        let tracked_arc = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let (_, resp_fb) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv,
                "job-fb".to_string(),
                emit_dir,
                dtlto_dir,
                leader_cfg,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                tracked_arc,
                Arc::clone(&abort_state),
                None,
                true,
                false,
            ),
            async move {
                let mut client_stream = cli;
                let req = crate::worker::lld_driver::LldDtltoIpcRequest::CleanupForFallback {
                    reason: "test cleanup".to_string(),
                };
                let json = serde_json::to_string(&req).unwrap();
                client_stream
                    .write_all(format!("{json}\n").as_bytes())
                    .await
                    .unwrap();
                client_stream.flush().await.unwrap();
                let mut reader = TokioBufReader::new(client_stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                    .unwrap()
            }
        );
        assert!(resp_fb.ok, "CleanupForFallback failed: {}", resp_fb.error);
        assert!(
            abort_state.staged_bc_digests.lock().unwrap().is_empty(),
            "CleanupForFallback must clear staged_bc_digests"
        );
    }

    #[tokio::test]
    async fn distribute_mold_handoff_materializes_direct_to_cas_and_handles_late_local_fallback() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        fn make_valid_thinlto_bc(seed: u64) -> Vec<u8> {
            struct BitWriter {
                bytes: Vec<u8>,
                cur: u8,
                bit_pos: u32,
                bit_len: usize,
            }
            impl BitWriter {
                fn new() -> Self {
                    Self {
                        bytes: Vec::new(),
                        cur: 0,
                        bit_pos: 0,
                        bit_len: 0,
                    }
                }
                fn push_bits(&mut self, val: u64, width: u32) {
                    for i in 0..width {
                        let bit = ((val >> i) & 1) as u8;
                        self.cur |= bit << self.bit_pos;
                        self.bit_pos += 1;
                        self.bit_len += 1;
                        if self.bit_pos == 8 {
                            self.bytes.push(self.cur);
                            self.cur = 0;
                            self.bit_pos = 0;
                        }
                    }
                }
                fn push_vbr(&mut self, mut val: u64, width: u32) {
                    let data_bits = width - 1;
                    let mask = (1u64 << data_bits) - 1;
                    let cont = 1u64 << data_bits;
                    loop {
                        let chunk = val & mask;
                        val >>= data_bits;
                        if val == 0 {
                            self.push_bits(chunk, width);
                            break;
                        } else {
                            self.push_bits(chunk | cont, width);
                        }
                    }
                }
                fn align32(&mut self) {
                    while !self.bit_len.is_multiple_of(32) {
                        self.push_bits(0, 1);
                    }
                }
            }
            let mut inner = BitWriter::new();
            for &cid in &[21u64, 20u64] {
                inner.push_bits(1, 3);
                inner.push_vbr(cid, 8);
                inner.push_vbr(3, 4);
                inner.align32();
                inner.push_bits(1, 32);
                inner.push_bits(seed, 32);
            }
            inner.push_bits(0, 3);
            inner.align32();
            let inner_words = (inner.bytes.len() / 4) as u64;

            let mut outer = BitWriter::new();
            outer.push_bits(1, 2);
            outer.push_vbr(8, 8);
            outer.push_vbr(3, 4);
            outer.align32();
            outer.push_bits(inner_words, 32);
            let mut out = b"BC\xc0\xde".to_vec();
            out.extend_from_slice(&outer.bytes);
            out.extend_from_slice(&inner.bytes);
            out
        }

        struct DirectToCasMockBridge {
            cas: Arc<crate::cas::CasStore>,
            inline_obj: Vec<u8>,
            s3_obj: Vec<u8>,
            cas_obj: Vec<u8>,
            late_local_on_idx1: bool,
            s3_cas_calls: std::sync::Mutex<Vec<String>>,
            cas_calls: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for DirectToCasMockBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                let mut results = Vec::with_capacity(job_count);
                for idx in 0..job_count {
                    if self.late_local_on_idx1 && idx == 1 {
                        results.push(crate::proto::ThinLtoJobResult {
                            batch_id: batch_id.to_string(),
                            parent_job_id: parent_job_id.to_string(),
                            job_index: idx as u32,
                            compile_locally: true,
                            obj_digest: String::new(),
                            obj_raw_size: 0,
                            obj_zstd_inline: Vec::new(),
                            error: String::new(),
                            from_cache: false,
                            transient_obj_presigned_get_url: String::new(),
                            dwo_digest: String::new(),
                            dwo_raw_size: 0,
                        });
                        continue;
                    }
                    let (obj_bytes, inline_zstd, s3_url) = match idx % 3 {
                        0 => (
                            &self.inline_obj,
                            zstd::bulk::compress(
                                &self.inline_obj,
                                crate::worker::bitcode::BITCODE_ZSTD_LEVEL,
                            )
                            .unwrap(),
                            String::new(),
                        ),
                        1 => (
                            &self.s3_obj,
                            Vec::new(),
                            format!("https://s3.example.invalid/obj-{idx}.o.zst"),
                        ),
                        _ => (&self.cas_obj, Vec::new(), String::new()),
                    };
                    let digest = blake3::hash(obj_bytes).to_hex().to_string();
                    results.push(crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: idx as u32,
                        compile_locally: false,
                        obj_digest: digest,
                        obj_raw_size: obj_bytes.len() as u64,
                        obj_zstd_inline: inline_zstd,
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: s3_url,
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    });
                }
                Ok(DtltoBatchExecutionOutcome { results })
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("direct-to-CAS path must not call download_output_object".to_string())
            }

            async fn materialize_output_object_to_cas(
                &self,
                digest: &str,
                expected_size: u64,
                target_triple: &str,
                _cancel: DtltoCancelToken,
            ) -> Result<crate::cas::PinGuard, String> {
                self.cas_calls.lock().unwrap().push(digest.to_string());
                let mut cursor = std::io::Cursor::new(&self.cas_obj);
                verify_and_put_dtlto_object_reader_to_cas(
                    &self.cas,
                    &mut cursor,
                    expected_size,
                    digest,
                    target_triple,
                    "mock-cas",
                )
            }

            async fn materialize_transient_s3_object_to_cas(
                &self,
                presigned_get_url: &str,
                expected_digest: &str,
                expected_size: u64,
                target_triple: &str,
                _cancel: DtltoCancelToken,
            ) -> Result<crate::cas::PinGuard, String> {
                self.s3_cas_calls
                    .lock()
                    .unwrap()
                    .push(presigned_get_url.to_string());
                let mut cursor = std::io::Cursor::new(&self.s3_obj);
                verify_and_put_dtlto_object_reader_to_cas(
                    &self.cas,
                    &mut cursor,
                    expected_size,
                    expected_digest,
                    target_triple,
                    "mock-s3",
                )
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        fn build_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = b"!<arch>\n".to_vec();
            for (name, data) in members {
                let hdr = format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                out.extend_from_slice(hdr.as_bytes());
                out.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        }

        let spawn_slot_mgr = || {
            let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(msg) = slot_rx.recv().await {
                    match msg {
                        SlotControlMsg::ParkDtlto { reply_tx } => {
                            let _ = reply_tx.send(true);
                        }
                        SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                            let _ = reply_tx.send(4);
                        }
                        _ => {}
                    }
                }
            });
            slot_tx
        };

        let send_ipc_req = |stream: tokio::net::UnixStream,
                            req: crate::worker::lld_driver::LldDtltoIpcRequest| async move {
            let mut client_stream = stream;
            let json = serde_json::to_string(&req).unwrap();
            client_stream
                .write_all(format!("{json}\n").as_bytes())
                .await
                .unwrap();
            client_stream.flush().await.unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                .unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        let sysroot = dir.path().join("sysroot");
        let dummy_lld = dir.path().join("rust-lld");
        let dummy_mold = dir.path().join("mold");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&sysroot).unwrap();
        std::fs::write(&dummy_lld, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&dummy_mold, b"#!/bin/sh\nexit 0\n").unwrap();

        let cas = Arc::new(
            crate::cas::CasStore::open(
                cas_dir.clone(),
                crate::cas::CasKeyMode::DigestAndExec,
                64 * 1024 * 1024,
            )
            .unwrap(),
        );
        let prelink_cache =
            crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache::open(&cas_dir).unwrap();
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let bc0 = make_valid_thinlto_bc(1);
        let bc1 = make_valid_thinlto_bc(2);
        let bc2 = make_valid_thinlto_bc(3);
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc1_digest = blake3::hash(&bc1).to_hex().to_string();
        let bc2_digest = blake3::hash(&bc2).to_hex().to_string();
        let p0_name = format!("{bc0_digest}.bc");
        let p1_name = format!("{bc1_digest}.bc");
        let p2_name = format!("{bc2_digest}.bc");

        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x11, 256);
        let obj1 = make_valid_elf64_x86_64_obj_for_test(0x22, 320);
        let obj2 = make_valid_elf64_x86_64_obj_for_test(0x33, 384);
        let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
        let obj1_digest = blake3::hash(&obj1).to_hex().to_string();
        let obj2_digest = blake3::hash(&obj2).to_hex().to_string();

        // Case 1: All 3 remote paths materialize direct-to-CAS -> handoff_to_mold = true,
        // rewritten args point into /__shardc__/dtlto/prelink/, and 0 .native.o in emit_dir.
        let job1_dir = dir.path().join("job1");
        for sub in ["src", "deps", "emit", "tmp", "dtlto"] {
            std::fs::create_dir_all(job1_dir.join(sub)).unwrap();
        }
        let rlib1 = build_ar(&[
            ("c0.rcgu.o/", &bc0),
            ("c1.rcgu.o/", &bc1),
            ("c2.rcgu.o/", &bc2),
        ]);
        let rlib1_digest = blake3::hash(&rlib1).to_hex().to_string();
        std::fs::write(job1_dir.join("deps/libdep1.rlib"), &rlib1).unwrap();
        let mut rlib_digests1 = HashMap::new();
        rlib_digests1.insert(format!("{CANONICAL_PREFIX}/deps/libdep1.rlib"), rlib1_digest);
        let rlib_digests1 = Arc::new(rlib_digests1);

        let bridge1 = Arc::new(DirectToCasMockBridge {
            cas: Arc::clone(&cas),
            inline_obj: obj0.clone(),
            s3_obj: obj1.clone(),
            cas_obj: obj2.clone(),
            late_local_on_idx1: false,
            s3_cas_calls: std::sync::Mutex::new(Vec::new()),
            cas_calls: std::sync::Mutex::new(Vec::new()),
        });
        let leader_cfg1 = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: bridge1.clone(),
            local_clang_bin: None,
            work_dir: work_dir.clone(),
            transparent_dtlto: true,
            scoped_rlib_dtlto: false,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas)),
            mold_bin: Some(dummy_mold.clone()),
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            input_rlib_digests: Arc::clone(&rlib_digests1),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let host_ctx1 = Some(DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job1_dir.clone(),
                rustc_sysroot: sysroot.clone(),
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests: Arc::clone(&rlib_digests1),
            cache: Arc::clone(&rlib_cache),
            split_tools: None,
            lld_bin: dummy_lld.clone(),
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas)),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        });
        let tracked1 = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort1 = Arc::new(DtltoAbortState::default());

        let (cli_s1, srv_s1) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_s1) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_s1,
                "job-mold-1".to_string(),
                job1_dir.join("emit"),
                job1_dir.join("dtlto"),
                leader_cfg1.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked1),
                Arc::clone(&abort1),
                host_ctx1,
                false,
                false,
            ),
            send_ipc_req(
                cli_s1,
                crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                    lld_args: vec![
                        format!("--sysroot={CANONICAL_PREFIX}/sysroot"),
                        "-pie".to_string(),
                        format!("{CANONICAL_PREFIX}/deps/libdep1.rlib"),
                    ],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                    extract_embedded_llvmbc: false,
                    mold_handoff_capable: true,
                },
            ),
        );
        assert!(resp_s1.ok, "StageInputs failed: {}", resp_s1.error);
        assert_eq!(resp_s1.staged_bitcode_count, 3);

        let emit_dir1 = job1_dir.join("emit");
        let dtlto_dir1 = job1_dir.join("dtlto");
        for i in 0..3 {
            std::fs::write(emit_dir1.join(format!("m{i}.thinlto.bc")), format!("idx-{i}")).unwrap();
        }
        let dist_json1 = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [format!("/__shardc__/dtlto/{p0_name}"), "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc", "-o", "/__shardc__/emit/m0.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{p0_name}"), "/__shardc__/emit/m0.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/m0.native.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{p1_name}"), "-fthinlto-index=/__shardc__/emit/m1.thinlto.bc", "-o", "/__shardc__/emit/m1.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{p1_name}"), "/__shardc__/emit/m1.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/m1.native.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{p2_name}"), "-fthinlto-index=/__shardc__/emit/m2.thinlto.bc", "-o", "/__shardc__/emit/m2.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{p2_name}"), "/__shardc__/emit/m2.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/m2.native.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir1.join("out.dist-file.json"),
            serde_json::to_vec(&dist_json1).unwrap(),
        )
        .unwrap();

        let (cli_d1, srv_d1) = tokio::net::UnixStream::pair().unwrap();
        let (conn_d1, resp_d1) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_d1,
                "job-mold-1".to_string(),
                emit_dir1.clone(),
                dtlto_dir1.clone(),
                leader_cfg1,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                Some(spawn_slot_mgr()),
                None,
                Arc::clone(&tracked1),
                Arc::clone(&abort1),
                None,
                true,
                false,
            ),
            send_ipc_req(
                cli_d1,
                crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                    dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
                },
            ),
        );
        assert!(resp_d1.ok, "Distribute failed: {}", resp_d1.error);
        assert!(resp_d1.handoff_to_mold, "expected handoff_to_mold=true");
        assert_eq!(resp_d1.resumed_threads, 4);
        assert!(matches!(
            conn_d1,
            DtltoConnOutcome::Done {
                local_fallback_jobs: 0,
                fallback_reason: None,
                ..
            }
        ));
        assert_eq!(bridge1.s3_cas_calls.lock().unwrap().len(), 1);
        assert_eq!(bridge1.cas_calls.lock().unwrap().len(), 1);
        assert!(
            resp_d1
                .rewritten_args
                .iter()
                .any(|a| a.starts_with("/__shardc__/dtlto/prelink/") && a.ends_with(".o")),
            "expected prelink .o args: {:?}",
            resp_d1.rewritten_args
        );
        assert!(
            !resp_d1.rewritten_args.iter().any(|a| a.ends_with(".bc")),
            "expected zero .bc args in mold handoff: {:?}",
            resp_d1.rewritten_args
        );
        for i in 0..3 {
            assert!(
                !emit_dir1.join(format!("m{i}.native.o")).exists(),
                "emit_dir must have 0 .native.o files on direct-to-CAS mold handoff"
            );
        }
        assert!(cas.is_pinned(&obj0_digest));
        assert!(cas.is_pinned(&obj1_digest));
        assert!(cas.is_pinned(&obj2_digest));
        assert!(abort1.telemetry.lock().unwrap().used_mold);

        // Case 2: Late compile_locally == true after earlier job materialized to CAS:
        // must copy CAS .o to emit_dir WITHOUT hardlinking, run Tier-1 local compile, and return handoff_to_mold=false.
        let cas2_dir = dir.path().join("cas2");
        let cas2 = Arc::new(
            crate::cas::CasStore::open(
                cas2_dir,
                crate::cas::CasKeyMode::DigestAndExec,
                64 * 1024 * 1024,
            )
            .unwrap(),
        );
        let job2_dir = dir.path().join("job2");
        for sub in ["src", "deps", "emit", "tmp", "dtlto"] {
            std::fs::create_dir_all(job2_dir.join(sub)).unwrap();
        }
        let rlib2 = build_ar(&[("c0.rcgu.o/", &bc0), ("c1.rcgu.o/", &bc1)]);
        let rlib2_digest = blake3::hash(&rlib2).to_hex().to_string();
        std::fs::write(job2_dir.join("deps/libdep2.rlib"), &rlib2).unwrap();
        let mut rlib_digests2 = HashMap::new();
        rlib_digests2.insert(format!("{CANONICAL_PREFIX}/deps/libdep2.rlib"), rlib2_digest);
        let rlib_digests2 = Arc::new(rlib_digests2);

        let fake_clang = dir.path().join("clang-22");
        std::fs::write(&fake_clang, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_clang, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake_bwrap = dir.path().join("fake_bwrap_mold_fb.sh");
        std::fs::write(
            &fake_bwrap,
            r#"#!/bin/sh
OUT_DIR=""
PREV=""
PREV2=""
for arg in "$@"; do
  if [ "$PREV2" = "--bind" ] && [ "$arg" = "/__shardc__/emit" ]; then
    OUT_DIR="$PREV"
  fi
  PREV2="$PREV"
  PREV="$arg"
done
[ -n "$OUT_DIR" ] || exit 2
/usr/bin/python3 -c '
import sys
out_dir = sys.argv[1]
buf = bytearray(64)
buf[0:4] = b"\x7fELF"
buf[4] = 2
buf[5] = 1
buf[6] = 1
buf[16:18] = (1).to_bytes(2, "little")
buf[18:20] = (62).to_bytes(2, "little")
buf[20:24] = (1).to_bytes(4, "little")
with open(out_dir + "/output.o", "wb") as f:
    f.write(buf)
' "$OUT_DIR"
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bridge2 = Arc::new(DirectToCasMockBridge {
            cas: Arc::clone(&cas2),
            inline_obj: obj0.clone(),
            s3_obj: obj1.clone(),
            cas_obj: obj2.clone(),
            late_local_on_idx1: true,
            s3_cas_calls: std::sync::Mutex::new(Vec::new()),
            cas_calls: std::sync::Mutex::new(Vec::new()),
        });
        let leader_cfg2 = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: bridge2,
            local_clang_bin: Some(fake_clang),
            work_dir,
            transparent_dtlto: true,
            scoped_rlib_dtlto: false,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas2)),
            mold_bin: Some(dummy_mold),
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            input_rlib_digests: Arc::clone(&rlib_digests2),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let host_ctx2 = Some(DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job2_dir.clone(),
                rustc_sysroot: sysroot,
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests: Arc::clone(&rlib_digests2),
            cache: Arc::clone(&rlib_cache),
            split_tools: None,
            lld_bin: dummy_lld,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&cas2)),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        });
        let tracked2 = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort2 = Arc::new(DtltoAbortState::default());

        let (cli_s2, srv_s2) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_s2) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_s2,
                "job-mold-2".to_string(),
                job2_dir.join("emit"),
                job2_dir.join("dtlto"),
                leader_cfg2.clone(),
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked2),
                Arc::clone(&abort2),
                host_ctx2,
                false,
                false,
            ),
            send_ipc_req(
                cli_s2,
                crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                    lld_args: vec![
                        format!("--sysroot={CANONICAL_PREFIX}/sysroot"),
                        "-pie".to_string(),
                        format!("{CANONICAL_PREFIX}/deps/libdep2.rlib"),
                    ],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                    extract_embedded_llvmbc: false,
                    mold_handoff_capable: true,
                },
            ),
        );
        assert!(resp_s2.ok, "StageInputs2 failed: {}", resp_s2.error);

        let emit_dir2 = job2_dir.join("emit");
        let dtlto_dir2 = job2_dir.join("dtlto");
        std::fs::write(emit_dir2.join("m0.thinlto.bc"), b"idx-0").unwrap();
        std::fs::write(emit_dir2.join("m1.thinlto.bc"), b"idx-1").unwrap();
        let dist_json2 = serde_json::json!({
            "common": {
                "args": [
                    crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
                    "-c",
                    "--target=x86_64-unknown-linux-gnu",
                    "-O2"
                ],
                "inputs": []
            },
            "jobs": [
                {
                    "args": [format!("/__shardc__/dtlto/{p0_name}"), "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc", "-o", "/__shardc__/emit/m0.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{p0_name}"), "/__shardc__/emit/m0.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/m0.native.o"]
                },
                {
                    "args": [format!("/__shardc__/dtlto/{p1_name}"), "-fthinlto-index=/__shardc__/emit/m1.thinlto.bc", "-o", "/__shardc__/emit/m1.native.o"],
                    "inputs": [format!("/__shardc__/dtlto/{p1_name}"), "/__shardc__/emit/m1.thinlto.bc"],
                    "outputs": ["/__shardc__/emit/m1.native.o"]
                }
            ]
        });
        std::fs::write(
            emit_dir2.join("out.dist-file.json"),
            serde_json::to_vec(&dist_json2).unwrap(),
        )
        .unwrap();

        let (cli_d2, srv_d2) = tokio::net::UnixStream::pair().unwrap();
        let (conn_d2, resp_d2) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_d2,
                "job-mold-2".to_string(),
                emit_dir2.clone(),
                dtlto_dir2.clone(),
                leader_cfg2,
                WorkerSandboxMode::LinuxNs {
                    bwrap_bin: fake_bwrap,
                    max_job_fsize_bytes: 16 * 1024 * 1024,
                    helper_exe: None,
                    cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
                    seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
                },
                0,
                Duration::from_secs(10),
                Some(spawn_slot_mgr()),
                None,
                Arc::clone(&tracked2),
                Arc::clone(&abort2),
                None,
                true,
                false,
            ),
            send_ipc_req(
                cli_d2,
                crate::worker::lld_driver::LldDtltoIpcRequest::Distribute {
                    dist_file_path: "/__shardc__/emit/out.dist-file.json".to_string(),
                },
            ),
        );
        assert!(resp_d2.ok, "Distribute2 failed: {}", resp_d2.error);
        assert!(!resp_d2.handoff_to_mold);
        assert!(matches!(
            conn_d2,
            DtltoConnOutcome::Done {
                local_fallback_jobs: 1,
                fallback_reason: None,
                ..
            }
        ));
        assert!(!dtlto_dir2.join("prelink").exists());
        assert!(!abort2.telemetry.lock().unwrap().used_mold);
        let copied_path = emit_dir2.join("m0.native.o");
        assert_eq!(std::fs::read(&copied_path).unwrap(), obj0);
        let cas_blob_path = cas2
            .blob_path(&crate::cas::CasBlobKey::new(&obj0_digest, false))
            .unwrap();
        let copied_meta = std::fs::symlink_metadata(&copied_path).unwrap();
        let cas_meta = std::fs::symlink_metadata(&cas_blob_path).unwrap();
        assert_eq!(copied_meta.nlink(), 1);
        assert_ne!(
            (copied_meta.dev(), copied_meta.ino()),
            (cas_meta.dev(), cas_meta.ino()),
            "late local fallback must copy CAS blob to emit_dir, NEVER hardlink"
        );
        assert!(emit_dir2.join("m1.native.o").is_file());
    }

    #[tokio::test]
    async fn post_link_bg_tx_defers_prelink_insert_and_sandbox_drop_until_invoked() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};

        fn build_ar(members: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = b"!<arch>\n".to_vec();
            for (name, data) in members {
                let hdr = format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    name,
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                out.extend_from_slice(hdr.as_bytes());
                out.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    out.push(b'\n');
                }
            }
            out
        }

        struct InlineOnlyMockBridge {
            inline_obj: Vec<u8>,
        }

        #[async_trait::async_trait]
        impl DtltoHostBridge for InlineOnlyMockBridge {
            async fn submit_and_upload_missing(
                &self,
                _submit: crate::proto::ThinLtoBatchSubmit,
                _digest_to_host_file: HashMap<String, ConfinedHostFile>,
            ) -> Result<(), String> {
                Ok(())
            }

            async fn run_batch_and_collect_results(
                &self,
                batch_id: &str,
                parent_job_id: &str,
                job_count: usize,
            ) -> Result<DtltoBatchExecutionOutcome, String> {
                assert_eq!(job_count, 1);
                let digest = blake3::hash(&self.inline_obj).to_hex().to_string();
                let inline_zstd = zstd::bulk::compress(
                    &self.inline_obj,
                    crate::worker::bitcode::BITCODE_ZSTD_LEVEL,
                )
                .unwrap();
                Ok(DtltoBatchExecutionOutcome {
                    results: vec![crate::proto::ThinLtoJobResult {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        job_index: 0,
                        compile_locally: false,
                        obj_digest: digest,
                        obj_raw_size: self.inline_obj.len() as u64,
                        obj_zstd_inline: inline_zstd,
                        error: String::new(),
                        from_cache: false,
                        transient_obj_presigned_get_url: String::new(),
                        dwo_digest: String::new(),
                        dwo_raw_size: 0,
                    }],
                })
            }

            async fn download_output_object(
                &self,
                _digest: &str,
                _expected_raw_size: u64,
            ) -> Result<Vec<u8>, String> {
                Err("unexpected download_output_object".to_string())
            }

            async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
        }

        let dir = TempDir::new().unwrap();
        let cas_dir = dir.path().join("cas");
        let work_dir = dir.path().join("work");
        let mgr = SandboxManager::new(cas_dir.clone(), work_dir.clone(), 64 * 1024 * 1024, true)
            .unwrap();
        let prelink_cache =
            crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache::open(&cas_dir).unwrap();
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let tc_root = dir.path().join("toolchain");
        let fake_rustc = tc_root.join("bin").join("rustc");
        let fake_lld = tc_root
            .join("lib/rustlib/x86_64-unknown-linux-gnu/bin")
            .join("rust-lld");
        let fake_driver = dir.path().join("shardc-lld-driver");
        let fake_mold = dir.path().join("mold");
        std::fs::create_dir_all(fake_rustc.parent().unwrap()).unwrap();
        std::fs::create_dir_all(fake_lld.parent().unwrap()).unwrap();
        std::fs::write(&fake_rustc, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&fake_lld, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&fake_driver, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&fake_mold, b"#!/bin/sh\nexit 0\n").unwrap();
        for p in [&fake_rustc, &fake_lld, &fake_driver, &fake_mold] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let bc0 = crate::worker::thinlto_prelink_cache::make_synthetic_bc_with_irsymtab(
            true,
            &["dep_sym"],
            &[],
        );
        let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
        let bc0_name = format!("{bc0_digest}.bc");
        let rlib1 = build_ar(&[("c0.rcgu.o/", &bc0)]);
        let rlib1_digest = mgr
            .cas
            .put_bytes(None, false, &rlib1, Duration::from_secs(30))
            .unwrap();
        let obj0 = make_valid_elf64_x86_64_obj_for_test(0x44, 256);

        let sb = mgr
            .materialize(
                "job_post_link_bg",
                &[InputFile {
                    canonical_path: "deps/libdep1.rlib".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: rlib1_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let job_dir = sb.job_dir.clone();
        let emit_dir = sb.emit_dir.clone();
        let sysroot_dir = job_dir.join("sysroot");
        std::fs::create_dir_all(&sysroot_dir).unwrap();
        let sysroot_meta = crate::client::sysroot::SysrootMetadata {
            version: crate::client::sysroot::SYSROOT_METADATA_VERSION,
            flavor: crate::client::sysroot::SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 31)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: true,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        std::fs::write(
            sysroot_dir.join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&sysroot_meta).unwrap(),
        )
        .unwrap();
        let fake_lld_for_hit = fake_lld.clone();

        let fake_bwrap = dir.path().join("fake_bwrap_bg.py");
        let bwrap_script = format!(
            r#"#!/usr/bin/env python3
import json, os, socket, sys

args = sys.argv[1:]
emit_dir = None
sock_path = None
i = 0
while i + 2 < len(args):
    if args[i] == "--bind" and args[i + 2] == "/__shardc__/emit":
        emit_dir = args[i + 1]
    elif args[i] == "--bind" and args[i + 2] == "/__shardc__/dtlto.sock":
        sock_path = args[i + 1]
    i += 1
assert emit_dir and sock_path

def ipc(req):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(sock_path)
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            assert chunk
            buf += chunk
        return json.loads(buf.split(b"\n", 1)[0].decode())

stage_resp = ipc({{
    "kind": "stage_inputs",
    "lld_args": ["--sysroot=/__shardc__/sysroot", "-pie", "/__shardc__/deps/libdep1.rlib"],
    "cwd": "/__shardc__/src",
    "extract_embedded_llvmbc": False,
    "mold_handoff_capable": True,
}})
assert stage_resp["ok"] and not stage_resp["prelink_cache_hit"], stage_resp

with open(os.path.join(emit_dir, "m0.thinlto.bc"), "wb") as f:
    f.write(b"thinlto-index")
with open(os.path.join(emit_dir, "m0.thinlto.bc.imports"), "wb") as f:
    f.write(b"")
dist = {{
    "common": {{
        "args": [{marker:?}, "-c", "--target=x86_64-unknown-linux-gnu", "-O2"],
        "inputs": [],
    }},
    "jobs": [{{
        "args": ["/__shardc__/dtlto/{bc0_name}", "-fthinlto-index=/__shardc__/emit/m0.thinlto.bc", "-o", "/__shardc__/emit/m0.native.o"],
        "inputs": ["/__shardc__/dtlto/{bc0_name}", "/__shardc__/emit/m0.thinlto.bc"],
        "outputs": ["/__shardc__/emit/m0.native.o"],
    }}],
}}
with open(os.path.join(emit_dir, "out.dist-file.json"), "w") as f:
    json.dump(dist, f)

dist_resp = ipc({{
    "kind": "distribute",
    "dist_file_path": "/__shardc__/emit/out.dist-file.json",
}})
assert dist_resp["ok"] and dist_resp["handoff_to_mold"], dist_resp

with open(os.path.join(emit_dir, "app"), "wb") as f:
    f.write(b"linked-app")
"#,
            marker = crate::worker::lld_driver::DTLTO_REMOTE_COMPILER_MARKER,
        );
        std::fs::write(&fake_bwrap, bwrap_script).unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut input_rlib_digests = HashMap::new();
        input_rlib_digests.insert(format!("{CANONICAL_PREFIX}/deps/libdep1.rlib"), rlib1_digest);
        let input_rlib_digests = Arc::new(input_rlib_digests);

        let dtlto_cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: Arc::new(InlineOnlyMockBridge { inline_obj: obj0 }),
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            prelink_cache: Some(Arc::clone(&prelink_cache)),
            cas: Some(Arc::clone(&mgr.cas)),
            mold_bin: Some(fake_mold),
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            input_rlib_digests: Arc::clone(&input_rlib_digests),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };

        let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
            bwrap_bin: fake_bwrap,
            max_job_fsize_bytes: 16 * 1024 * 1024,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
        });
        let (slot_tx, mut slot_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = slot_rx.recv().await {
                match msg {
                    SlotControlMsg::ParkDtlto { reply_tx } => {
                        let _ = reply_tx.send(true);
                    }
                    SlotControlMsg::ResumeDtlto { reply_tx, .. } => {
                        let _ = reply_tx.send(4);
                    }
                    _ => {}
                }
            }
        });
        let (bg_tx, mut bg_rx) = tokio::sync::oneshot::channel();
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let uploader = Arc::new(MockUploader::default());
        let outcome = executor
            .execute(
                ExecutionContext {
                    job_id: "job_post_link_bg".to_string(),
                    rustc_bin: fake_rustc,
                    sandbox: sb,
                    normalized_args: vec![
                        "--crate-type".to_string(),
                        "bin".to_string(),
                        "-C".to_string(),
                        "linker-plugin-lto".to_string(),
                        "src/main.rs".to_string(),
                    ],
                    normalized_env: Vec::new(),
                    timeout: Duration::from_secs(10),
                    jobserver_fifo: None,
                    pipelined_tx: None,
                    shard_execution: None,
                    link_mode: LinkMode::ClientVirtualSysroot,
                    worker_glibc: None,
                    sysroot_lld: Some(SysrootLldConfig {
                        lld_bin: fake_lld,
                        driver_bin: fake_driver,
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        dsymutil_bin: None,
                    }),
                    bitcode_shard: None,
                    parallel_frontend_threads: 0,
                    cpu_slots: 1,
                    min_memory_bytes: 0,
                    slot_control_tx: Some(slot_tx),
                    rustdoc_test: None,
                    dtlto_config: Some(dtlto_cfg.clone()),
                    real_ws_manifest_root: None,
                    post_link_bg_tx: Some(bg_tx),
                },
                cancel_rx,
                uploader,
            )
            .await;

        let result = match outcome {
            ExecutionOutcome::Completed { result, .. } => result,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            result.exit_code,
            0,
            "fake_bwrap failed: stderr={}, stdout={}",
            String::from_utf8_lossy(&result.stderr),
            String::from_utf8_lossy(&result.stdout),
        );
        assert!(
            result.outputs.iter().any(|o| o.rel_path == "app"),
            "expected app output, got {:?}",
            result.outputs
        );
        assert!(
            !result
                .outputs
                .iter()
                .any(|o| o.rel_path.ends_with(".imports")),
            "emit_dir .imports files must be cleaned before output collection: {:?}",
            result.outputs
        );
        assert!(
            !emit_dir.join("m0.thinlto.bc.imports").exists(),
            "m0.thinlto.bc.imports must be deleted synchronously before collect_emit_dir_entries"
        );
        assert!(
            job_dir.exists(),
            "job_dir must still exist until post_link_work closure runs"
        );

        let prelink_cache_dir = cas_dir.join("thinlto_prelink");
        let count_prelink_entries = || {
            std::fs::read_dir(&prelink_cache_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json.zst"))
                .count()
        };
        assert_eq!(
            count_prelink_entries(),
            0,
            "prelink_cache must NOT be populated until post_link_work runs"
        );

        let post_link_work = bg_rx
            .try_recv()
            .expect("execute must send post_link_work over post_link_bg_tx");
        tokio::task::spawn_blocking(post_link_work).await.unwrap();

        assert_eq!(
            count_prelink_entries(),
            1,
            "invoking post_link_work must populate prelink_cache"
        );
        assert!(
            !job_dir.exists(),
            "invoking post_link_work must drop MaterializedSandbox and remove job_dir"
        );

        // Also confirm a subsequent StageInputs hits the newly populated prelink_cache.
        let job2_dir = dir.path().join("job2");
        for sub in ["src", "deps", "emit", "tmp", "dtlto", "sysroot"] {
            std::fs::create_dir_all(job2_dir.join(sub)).unwrap();
        }
        std::fs::write(job2_dir.join("deps/libdep1.rlib"), &rlib1).unwrap();
        std::fs::write(
            job2_dir
                .join("sysroot")
                .join(crate::client::sysroot::SYSROOT_METADATA_REL_PATH),
            serde_json::to_vec(&sysroot_meta).unwrap(),
        )
        .unwrap();
        let host_ctx2 = Some(DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job2_dir.clone(),
                rustc_sysroot: tc_root,
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests,
            cache: rlib_cache,
            split_tools: None,
            lld_bin: fake_lld_for_hit,
            prelink_cache: Some(prelink_cache),
            cas: Some(mgr.cas),
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        });
        let (cli2, srv2) = tokio::net::UnixStream::pair().unwrap();
        let send_stage2 = async {
            let mut client_stream = cli2;
            let json = serde_json::to_string(&crate::worker::lld_driver::LldDtltoIpcRequest::StageInputs {
                lld_args: vec![
                    format!("--sysroot={CANONICAL_PREFIX}/sysroot"),
                    "-pie".to_string(),
                    format!("{CANONICAL_PREFIX}/deps/libdep1.rlib"),
                ],
                cwd: format!("{CANONICAL_PREFIX}/src"),
                extract_embedded_llvmbc: false,
                mold_handoff_capable: true,
            })
            .unwrap();
            client_stream
                .write_all(format!("{json}\n").as_bytes())
                .await
                .unwrap();
            let mut reader = TokioBufReader::new(client_stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim())
                .unwrap()
        };
        let (_, resp2) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv2,
                "job_post_link_bg_hit".to_string(),
                job2_dir.join("emit"),
                job2_dir.join("dtlto"),
                dtlto_cfg,
                WorkerSandboxMode::None,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::new(DtltoAbortState::default()),
                host_ctx2,
                false,
                false,
            ),
            send_stage2,
        );
        assert!(resp2.ok, "follow-up StageInputs failed: {}", resp2.error);
        assert!(
            resp2.prelink_cache_hit,
            "follow-up StageInputs must hit prelink_cache after post_link_work runs"
        );
    }

    #[cfg(target_os = "linux")]
    struct NoopThinLinkBridge;

    #[cfg(target_os = "linux")]
    #[async_trait::async_trait]
    impl DtltoHostBridge for NoopThinLinkBridge {
        async fn submit_and_upload_missing(
            &self,
            _submit: crate::proto::ThinLtoBatchSubmit,
            _digest_to_host_file: HashMap<String, ConfinedHostFile>,
        ) -> Result<(), String> {
            Ok(())
        }

        async fn run_batch_and_collect_results(
            &self,
            _batch_id: &str,
            _parent_job_id: &str,
            _job_count: usize,
        ) -> Result<DtltoBatchExecutionOutcome, String> {
            Ok(DtltoBatchExecutionOutcome {
                results: Vec::new(),
            })
        }

        async fn download_output_object(
            &self,
            _digest: &str,
            _expected_raw_size: u64,
        ) -> Result<Vec<u8>, String> {
            Err("unexpected download".to_string())
        }

        async fn cancel_batch(&self, _batch_id: &str, _parent_job_id: &str, _reason: &str) {}
    }

    #[cfg(target_os = "linux")]
    async fn send_thin_link_test_ipc(
        mut client_stream: tokio::net::UnixStream,
        req: crate::worker::lld_driver::LldDtltoIpcRequest,
    ) -> crate::worker::lld_driver::LldDtltoIpcResponse {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};
        let json = serde_json::to_string(&req).unwrap();
        client_stream
            .write_all(format!("{json}\n").as_bytes())
            .await
            .unwrap();
        client_stream.flush().await.unwrap();
        let mut reader = TokioBufReader::new(client_stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str::<crate::worker::lld_driver::LldDtltoIpcResponse>(line.trim()).unwrap()
    }

    #[cfg(target_os = "linux")]
    fn make_thin_link_test_contexts(
        root: &Path,
        thin_link_bin: Option<PathBuf>,
    ) -> (DtltoLinkLeaderConfig, DtltoHostStageContext) {
        let job_dir = root.join("job");
        for sub in ["src", "deps", "emit", "tmp", "dtlto", "sysroot"] {
            std::fs::create_dir_all(job_dir.join(sub)).unwrap();
        }
        let work_dir = root.join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let rlib_cache_dir = root.join("rlib_cache");
        let rlib_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&rlib_cache_dir, 64 * 1024 * 1024)
                .unwrap();
        let digests = Arc::new(HashMap::new());
        let split_tools = thin_link_bin.map(|tl_bin| crate::worker::clang::LlvmSplitTools {
            llvm_major: 22,
            llvm_split_bin: root.join("llvm-split-22"),
            opt_bin: root.join("opt-22"),
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: Some(tl_bin),
        });
        let cfg = DtltoLinkLeaderConfig {
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            tenant_id: String::new(),
            bridge: Arc::new(NoopThinLinkBridge),
            local_clang_bin: None,
            work_dir,
            transparent_dtlto: false,
            scoped_rlib_dtlto: false,
            rlib_unpack_cache: Some(Arc::clone(&rlib_cache)),
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            input_rlib_digests: Arc::clone(&digests),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        };
        let host_ctx = DtltoHostStageContext {
            roots: crate::worker::rlib_unpack::HostStagePathRoots {
                job_dir: job_dir.clone(),
                rustc_sysroot: job_dir.join("sysroot"),
                canonical_ws_rel_dir: None,
                real_manifest_dir_mount: None,
                real_out_dir_mount: None,
            },
            tenant_id: String::new(),
            input_rlib_digests: digests,
            cache: rlib_cache,
            split_tools,
            lld_bin: PathBuf::new(),
            prelink_cache: None,
            cas: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
            force_extract_embedded_llvmbc: false,
        };
        (cfg, host_ctx)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn handle_dtlto_ipc_thin_link_fails_open_when_unavailable_or_ineligible() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fake_bwrap = dir.path().join("fake_bwrap.sh");
        std::fs::write(&fake_bwrap, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sandbox_mode = WorkerSandboxMode::LinuxNs {
            bwrap_bin: fake_bwrap,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
        };

        // 1. thin_link_bin == None -> ok: false, fallback_whole_link: false.
        let root_a = dir.path().join("case_none");
        let (cfg_a, host_ctx_a) = make_thin_link_test_contexts(&root_a, None);
        let job_a = root_a.join("job");
        let abort_a = Arc::new(DtltoAbortState::default());
        let (cli_a, srv_a) = tokio::net::UnixStream::pair().unwrap();
        let (out_a, resp_a) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_a,
                "job-tl-none".to_string(),
                job_a.join("emit"),
                job_a.join("dtlto"),
                cfg_a,
                sandbox_mode.clone(),
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::clone(&abort_a),
                Some(host_ctx_a),
                true,
                false,
            ),
            send_thin_link_test_ipc(
                cli_a,
                crate::worker::lld_driver::LldDtltoIpcRequest::ThinLink {
                    lld_args: vec![format!("{}/a.bc", crate::dtlto_validate::DTLTO_CANONICAL_DIR)],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                },
            ),
        );
        assert!(!resp_a.ok);
        assert!(!resp_a.fallback_whole_link);
        assert!(resp_a.dist_file_path.is_empty());
        assert!(matches!(
            out_a,
            DtltoConnOutcome::Done {
                stage_handled: true,
                distribute_handled: false,
                fallback_reason: None,
                ..
            }
        ));

        // 2. Linker script `-T script.ld` -> build_thin_link_manifest rejects -> fail-open.
        let root_b = dir.path().join("case_script");
        let tl_bin = dir.path().join("shardc-thin-link-22");
        std::fs::write(&tl_bin, b"stub").unwrap();
        let (cfg_b, host_ctx_b) = make_thin_link_test_contexts(&root_b, Some(tl_bin));
        let job_b = root_b.join("job");
        let abort_b = Arc::new(DtltoAbortState::default());
        let (cli_b, srv_b) = tokio::net::UnixStream::pair().unwrap();
        let (out_b, resp_b) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_b,
                "job-tl-script".to_string(),
                job_b.join("emit"),
                job_b.join("dtlto"),
                cfg_b,
                sandbox_mode,
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::new(std::sync::Mutex::new(HashSet::new())),
                Arc::clone(&abort_b),
                Some(host_ctx_b),
                true,
                false,
            ),
            send_thin_link_test_ipc(
                cli_b,
                crate::worker::lld_driver::LldDtltoIpcRequest::ThinLink {
                    lld_args: vec![
                        "-T".to_string(),
                        "script.ld".to_string(),
                        format!("{}/a.bc", crate::dtlto_validate::DTLTO_CANONICAL_DIR),
                    ],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                },
            ),
        );
        assert!(!resp_b.ok);
        assert!(!resp_b.fallback_whole_link);
        assert!(resp_b.dist_file_path.is_empty());
        assert!(
            resp_b.error.contains("unsupported linker flag") && resp_b.error.contains("-T"),
            "unexpected error: {}",
            resp_b.error
        );
        assert!(matches!(
            out_b,
            DtltoConnOutcome::Done {
                stage_handled: true,
                distribute_handled: false,
                fallback_reason: None,
                ..
            }
        ));
        assert!(build_dtlto_job_telemetry(0, 0, None, 0, 0, &abort_b).is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn handle_dtlto_ipc_thin_link_succeeds_with_mock_bwrap_and_cleans_tl_on_cleanup() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let mock_bwrap = dir.path().join("mock_bwrap_tl.sh");
        std::fs::write(
            &mock_bwrap,
            r#"#!/bin/sh
set -eu
bind_host=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--bind" ]; then
    bind_host="$2"
    shift 3
    continue
  fi
  shift
done
sleep 0.01
echo '{"common":{"args":[],"inputs":[]},"jobs":[]}' > "$bind_host/dist-file.json"
echo 'bc-idx' > "$bind_host/0.thinlto.bc"
echo 'shardc-thin-link: stats modules=1 scan_ms=0.10' >&2
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&mock_bwrap, std::fs::Permissions::from_mode(0o755)).unwrap();

        let tl_bin = dir.path().join("shardc-thin-link-22");
        std::fs::write(&tl_bin, b"stub").unwrap();

        let root = dir.path().join("case_ok");
        let (cfg, host_ctx) = make_thin_link_test_contexts(&root, Some(tl_bin));
        let job_dir = root.join("job");
        let emit_dir = job_dir.join("emit");
        let dtlto_dir = job_dir.join("dtlto");
        let tracked = Arc::new(std::sync::Mutex::new(HashSet::new()));
        let abort_state = Arc::new(DtltoAbortState::default());
        abort_state
            .staged_bc_digests
            .lock()
            .unwrap()
            .insert("deadbeef.bc".to_string(), ("e".repeat(64), 64));

        let sandbox_mode = WorkerSandboxMode::LinuxNs {
            bwrap_bin: mock_bwrap,
            max_job_fsize_bytes: 0,
            helper_exe: None,
            cgroup_cpu: crate::worker::cgroup::CgroupCpuController::Disabled,
            seccomp_mode: crate::worker::seccomp::SeccompMode::Off,
        };

        let (cli, srv) = tokio::net::UnixStream::pair().unwrap();
        let (out, resp) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv,
                "job-tl-ok".to_string(),
                emit_dir.clone(),
                dtlto_dir.clone(),
                cfg.clone(),
                sandbox_mode.clone(),
                0,
                Duration::from_secs(10),
                None,
                None,
                Arc::clone(&tracked),
                Arc::clone(&abort_state),
                Some(host_ctx),
                true,
                false,
            ),
            send_thin_link_test_ipc(
                cli,
                crate::worker::lld_driver::LldDtltoIpcRequest::ThinLink {
                    lld_args: vec![
                        "-pie".to_string(),
                        format!(
                            "{}/deadbeef.bc",
                            crate::dtlto_validate::DTLTO_CANONICAL_DIR
                        ),
                        "-o".to_string(),
                        format!("{CANONICAL_PREFIX}/emit/app"),
                    ],
                    cwd: format!("{CANONICAL_PREFIX}/src"),
                },
            ),
        );
        assert!(resp.ok, "ThinLink failed: {}", resp.error);
        assert!(!resp.fallback_whole_link);
        assert_eq!(
            resp.dist_file_path,
            format!(
                "{CANONICAL_PREFIX}/emit/{}/{}",
                crate::worker::thin_link::THIN_LINK_EMIT_SUBDIR,
                crate::worker::thin_link::THIN_LINK_DIST_FILE_NAME
            )
        );
        assert!(matches!(
            out,
            DtltoConnOutcome::Done {
                stage_handled: true,
                distribute_handled: false,
                fallback_reason: None,
                ..
            }
        ));
        assert!(emit_dir.join("tl/dist-file.json").is_file());

        let tel_phase = abort_state.telemetry.lock().unwrap().clone();
        assert_eq!(tel_phase.thin_link_backend, "shardc-thin-link");
        assert!(tel_phase.thin_link_ms > 0);
        let built_tel = build_dtlto_job_telemetry(0, 0, None, 999, 0, &abort_state).unwrap();
        assert_eq!(built_tel.thin_link_ms, tel_phase.thin_link_ms);

        // CleanupForFallback must remove <emit_dir>/tl cleanly.
        let (cli_clean, srv_clean) = tokio::net::UnixStream::pair().unwrap();
        let (_, resp_clean) = tokio::join!(
            handle_dtlto_ipc_connection(
                srv_clean,
                "job-tl-ok".to_string(),
                emit_dir.clone(),
                dtlto_dir,
                cfg,
                sandbox_mode,
                0,
                Duration::from_secs(10),
                None,
                None,
                tracked,
                abort_state,
                None,
                true,
                false,
            ),
            send_thin_link_test_ipc(
                cli_clean,
                crate::worker::lld_driver::LldDtltoIpcRequest::CleanupForFallback {
                    reason: "test cleanup".to_string(),
                },
            ),
        );
        assert!(resp_clean.ok, "CleanupForFallback failed: {}", resp_clean.error);
        assert!(
            !emit_dir.join("tl").exists(),
            "CleanupForFallback must remove <emit_dir>/tl"
        );
    }
}
