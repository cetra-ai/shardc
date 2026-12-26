use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use prost::Message as _;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex as TokioMutex, OnceCell, mpsc, oneshot};

use crate::cas::{CasBlobKey, CasStore, CasWriter, decode_inline_blob};
use crate::coordinator::validate::{
    MAX_REMOTE_C_OBJECT_BYTES, MAX_REMOTE_C_PREPROCESSED_BYTES, validate_execute_c_request,
};
use crate::guest_proto::{
    BitcodeCguJobDone, BitcodeCguObjectChunk, ClangJobDone, ClangObjectChunk,
    DEFAULT_GUEST_BLOB_CHUNK_BYTES, DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES, DataRequest, DataResponse,
    DtltoBackendJobDone, DtltoBackendObjectChunk, GUEST_SCRATCH_MOUNT_DIR,
    GUEST_TOOLCHAIN_MOUNT_BASE, GUEST_TOOLCHAIN_SLOT_COUNT, GuestListenAddr, GuestListener,
    GuestRustDriver, MAX_BITCODE_IN_MEMORY_BYTES, MAX_GUEST_ERROR_REASON_BYTES,
    MAX_PENDING_CHUNK_STREAMS, MAX_QUERY_BLOBS_PER_REQUEST, QueryPresentBlobsResponse,
    RunBitcodeCguInputChunk, RunBitcodeCguJobRequest, RunClangJobRequest,
    RunDtltoBackendJobRequest, RunRustcJobRequest, RustcBitcodeCguEmitChunk,
    RustcBitcodeCguEmitHeader, RustcBitcodeCguResultChunk, RustcBitcodeCguResultHeader,
    RustcDtltoBatchCancel, RustcDtltoBatchInputsReady, RustcDtltoBatchSubmitChunk,
    RustcDtltoBatchSubmitHeader, RustcDtltoBlobChunk, RustcDtltoBlobHeader,
    RustcDtltoResultChunk, RustcDtltoResultHeader, RustcJobDone, RustcOutcomeKind,
    RustcOutputChunk, RustcOutputHeader, RustcPipelinedMetadataChunk,
    RustcPipelinedMetadataHeader, RustcSlotBoostRequest, RustcSlotPark, RustcSlotRelease,
    RustcSlotResumeRequest, RustcStdioChunk, StageBlobAck, StreamError, data_request,
    data_response, read_frame, write_frame,
};
use crate::proto::{
    BitcodeCguEmit, BitcodeCguResult, GlibcVersion, LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES,
    ThinLtoMode,
};
use crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES;
use crate::worker::bitcode::{
    BitcodeCodeGenSpec, MAX_BITCODE_INPUT_BYTES, MAX_BITCODE_OBJECT_BYTES,
    compile_bc_to_obj_in_sandbox, decompress_bitcode_inline, find_llvm_lib_path_for_toolchain,
    is_llvm_bitcode_bytes, validate_bitcode_cgu_id,
};
use crate::worker::bwrap::{
    BwrapDtltoError, WorkerSandboxMode, run_bwrap_clang_compile_with_cgroup,
    run_bwrap_dtlto_compile_with_cgroup,
};
use crate::worker::cgroup::{CgroupCpuController, CgroupResourcePolicy};
use crate::worker::clang::{
    DiscoveredDtltoClang, discover_clang, discover_dtlto_clang_backends, run_direct_clang_compile,
};
use crate::worker::executor::{
    BitcodeShardExecutionConfig, ConfinedHostFile, DtltoBatchExecutionOutcome, DtltoHostBridge,
    DtltoLinkLeaderConfig, ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor,
    MAX_GUEST_PIPELINED_RMETA_BYTES, OutputUploadEntry, OutputUploadPayload, OutputUploader,
    PipelinedMetadataEmit, SlotControlMsg, SysrootLldConfig,
};
use crate::worker::sandbox::SandboxManager;
use crate::worker::seccomp::SeccompMode;
use crate::worker::toolchain::{
    detect_glibc_version, discover_darwin_dsymutil, discover_darwin_llvm_ar, is_darwin_target,
    is_windows_msvc_target, probe_msvc_lld_for_toolchain, probe_non_msvc_lld_bins_for_toolchain,
};

#[derive(Debug, Clone)]
pub struct GuestWorkerConfig {
    pub listen: GuestListenAddr,
    pub scratch_dir: PathBuf,
    pub scratch_cas_max_bytes: u64,
    pub toolchain_mount_base: PathBuf,
    pub sandbox_mode: WorkerSandboxMode,
    pub driver_bin: Option<PathBuf>,
    pub clang_bin: Option<PathBuf>,
    pub dsymutil_bin: Option<PathBuf>,
    pub llvm_ar_bin: Option<PathBuf>,
    /// MUST be `false` in production `__internal-guest-worker`; only `true` in explicit test harnesses.
    pub allow_toolchain_dir_override: bool,
    pub ready_fd: Option<i32>,
}

enum PendingStageBlob {
    Active(Box<ActiveStageBlob>),
    DrainingRejected,
}

enum ActiveStageBlob {
    Regular {
        writer: Option<Box<CasWriter>>,
        total_size_bytes: u64,
        received_bytes: u64,
    },
    TreeBundle {
        digest: String,
        total_size_bytes: u64,
        buf: Vec<u8>,
    },
}

struct ActiveClangInput {
    req: RunClangJobRequest,
    exec_req: crate::proto::ExecuteCRequest,
    effective_max_object_bytes: u64,
    buf: Vec<u8>,
}

enum PendingClangInput {
    Active(Box<ActiveClangInput>),
    DrainingRejected,
}

struct ActiveBitcodeInput {
    req: RunBitcodeCguJobRequest,
    codegen_spec: BitcodeCodeGenSpec,
    llvm_lib_path: PathBuf,
    buf: Vec<u8>,
}

enum PendingBitcodeInput {
    Active(Box<ActiveBitcodeInput>),
    DrainingRejected,
}

enum RustcInboundEvent {
    SlotBoostGrant(u32),
    SlotParkAck(bool),
    SlotResumeGrant(u32),
    BitcodeResultHeader(RustcBitcodeCguResultHeader),
    BitcodeResultChunk(RustcBitcodeCguResultChunk),
    BitcodeResultsClosed,
    DtltoRequestBlobs(crate::proto::ThinLtoRequestBlobs),
    DtltoResultHeader(RustcDtltoResultHeader),
    DtltoResultChunk(RustcDtltoResultChunk),
}

enum DtltoInboundEvent {
    RequestBlobs(crate::proto::ThinLtoRequestBlobs),
    ResultHeader(RustcDtltoResultHeader),
    ResultChunk(RustcDtltoResultChunk),
}

#[derive(Default)]
struct SlotPendingReplies {
    closed: bool,
    boost: Option<oneshot::Sender<u32>>,
    park: Option<oneshot::Sender<bool>>,
    resume: Option<oneshot::Sender<u32>>,
}

struct MapRemoveGuard<V> {
    stream_id: u64,
    map: Arc<Mutex<HashMap<u64, V>>>,
}

impl<V> Drop for MapRemoveGuard<V> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.stream_id);
        }
    }
}

#[derive(Clone)]
struct WorkerSharedState {
    cfg: Arc<GuestWorkerConfig>,
    sandbox_mgr: Arc<SandboxManager>,
    effective_cas_max_bytes: u64,
    worker_glibc: Option<GlibcVersion>,
    clang_bin_cell: Arc<OnceCell<Option<PathBuf>>>,
    dsymutil_bin_cell: Arc<OnceCell<Option<PathBuf>>>,
    llvm_ar_bin_cell: Arc<OnceCell<Option<PathBuf>>>,
    dtlto_clangs_cell: Arc<OnceCell<Vec<DiscoveredDtltoClang>>>,
}

impl WorkerSharedState {
    async fn resolve_llvm_ar_bin(&self) -> Option<PathBuf> {
        if let Some(ref pre) = self.cfg.llvm_ar_bin {
            return Some(pre.clone());
        }
        self.llvm_ar_bin_cell
            .get_or_init(|| async {
                tokio::task::spawn_blocking(|| discover_darwin_llvm_ar(None))
                    .await
                    .ok()
                    .flatten()
            })
            .await
            .clone()
    }
}

async fn recv_cancel(cancel_rx: oneshot::Receiver<()>) {
    if cancel_rx.await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn recv_cancel_opt(cancel_rx: &mut Option<oneshot::Receiver<()>>) {
    let Some(rx) = cancel_rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    let res = rx.await;
    *cancel_rx = None;
    if res.is_err() {
        std::future::pending::<()>().await;
    }
}

fn truncate_error(msg: &str) -> String {
    if msg.len() <= MAX_GUEST_ERROR_REASON_BYTES {
        return msg.to_string();
    }
    let mut end = MAX_GUEST_ERROR_REASON_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_string()
}

async fn send_resp(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    payload: data_response::Payload,
) -> bool {
    resp_tx
        .send(DataResponse {
            stream_id,
            payload: Some(payload),
        })
        .await
        .is_ok()
}

async fn send_stream_error(resp_tx: &mpsc::Sender<DataResponse>, stream_id: u64, msg: &str) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::StreamError(StreamError {
            message: truncate_error(msg),
        }),
    )
    .await;
}

async fn send_stage_ack(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    ok: bool,
    error: String,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::StageBlobAck(StageBlobAck {
            ok,
            error: if ok {
                String::new()
            } else {
                truncate_error(&error)
            },
        }),
    )
    .await;
}

async fn send_rustc_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcJobDone(RustcJobDone {
            outcome_kind: RustcOutcomeKind::ExecutionError as i32,
            exit_code: 0,
            outputs: Vec::new(),
            error_or_fallback_reason: truncate_error(reason),
            missing_native_libs: Vec::new(),
            duration_ms,
            dtlto_fallback: false,
            dtlto_telemetry: None,
        }),
    )
    .await;
}

async fn send_bitcode_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::BitcodeCguJobDone(BitcodeCguJobDone {
            ok: false,
            error: truncate_error(reason),
            obj_digest: String::new(),
            obj_raw_size: 0,
            duration_ms,
        }),
    )
    .await;
}

async fn send_dtlto_backend_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    oom_killed: bool,
    oom_limit_bytes: u64,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::DtltoBackendJobDone(DtltoBackendJobDone {
            ok: false,
            obj_digest: String::new(),
            obj_raw_size: 0,
            error: truncate_error(reason),
            duration_ms,
            oom_killed,
            oom_limit_bytes,
        }),
    )
    .await;
}

async fn send_chunked_payload<F>(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    bytes: &[u8],
    mut make_chunk: F,
) -> anyhow::Result<()>
where
    F: FnMut(Vec<u8>, bool) -> data_response::Payload,
{
    if bytes.is_empty() {
        return Ok(());
    }
    let chunks = bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        if !send_resp(
            resp_tx,
            stream_id,
            make_chunk(chunk.to_vec(), idx + 1 == total_chunks),
        )
        .await
        {
            anyhow::bail!("data response channel closed");
        }
    }
    Ok(())
}

async fn send_clang_error(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    reason: &str,
    duration_ms: u64,
) {
    let _ = send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::ClangJobDone(ClangJobDone {
            ok: false,
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            has_object: false,
            object_total_bytes: 0,
            object_blake3: String::new(),
            error: truncate_error(reason),
            duration_ms,
        }),
    )
    .await;
}

async fn stream_rustc_output_bytes(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    digest: String,
    is_executable: bool,
    bytes: &[u8],
) -> anyhow::Result<()> {
    let total_size_bytes = bytes.len() as u64;
    if !send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcOutputHeader(RustcOutputHeader {
            digest,
            is_executable,
            total_size_bytes,
        }),
    )
    .await
    {
        anyhow::bail!("data response channel closed");
    }

    send_chunked_payload(resp_tx, stream_id, bytes, |data, is_last| {
        data_response::Payload::RustcOutputChunk(RustcOutputChunk { data, is_last })
    })
    .await
}

async fn stream_rustc_output_file(
    resp_tx: &mpsc::Sender<DataResponse>,
    stream_id: u64,
    digest: String,
    is_executable: bool,
    path: &Path,
    size_bytes: u64,
) -> anyhow::Result<()> {
    if !send_resp(
        resp_tx,
        stream_id,
        data_response::Payload::RustcOutputHeader(RustcOutputHeader {
            digest,
            is_executable,
            total_size_bytes: size_bytes,
        }),
    )
    .await
    {
        anyhow::bail!("data response channel closed");
    }

    if size_bytes == 0 {
        return Ok(());
    }

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed opening output file {}", path.display()))?;
    let mut buf = vec![0u8; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
    let mut sent = 0u64;
    loop {
        let remaining = size_bytes - sent;
        if remaining == 0 {
            break;
        }
        let to_read = (remaining as usize).min(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .await
            .with_context(|| format!("failed reading output file {}", path.display()))?;
        if n == 0 {
            anyhow::bail!(
                "unexpected EOF reading output file {} ({sent} of {size_bytes} bytes)",
                path.display()
            );
        }
        sent += n as u64;
        let is_last = sent == size_bytes;
        if !send_resp(
            resp_tx,
            stream_id,
            data_response::Payload::RustcOutputChunk(RustcOutputChunk {
                data: buf[..n].to_vec(),
                is_last,
            }),
        )
        .await
        {
            anyhow::bail!("data response channel closed");
        }
        if is_last {
            break;
        }
    }
    Ok(())
}

fn refcount_insert(
    map: &Mutex<HashMap<String, (usize, Vec<u8>)>>,
    digest: String,
    data: Vec<u8>,
) {
    let mut guard = map.lock().unwrap();
    match guard.get_mut(&digest) {
        Some((count, _)) => {
            *count = count.saturating_add(1);
        }
        None => {
            guard.insert(digest, (1, data));
        }
    }
}

fn refcount_take(
    map: &Mutex<HashMap<String, (usize, Vec<u8>)>>,
    digest: &str,
) -> Option<Vec<u8>> {
    let mut guard = map.lock().unwrap();
    let entry = guard.get_mut(digest)?;
    if entry.0 > 1 {
        entry.0 -= 1;
        Some(entry.1.clone())
    } else {
        guard.remove(digest).map(|(_, data)| data)
    }
}

type RefcountedBlobStash = Arc<Mutex<HashMap<String, (usize, Vec<u8>)>>>;

struct DataConnState {
    pending_stage_blobs: HashMap<u64, PendingStageBlob>,
    pending_clang_inputs: HashMap<u64, PendingClangInput>,
    pending_bitcode_inputs: HashMap<u64, PendingBitcodeInput>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    in_flight_rustc_inputs: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<RustcInboundEvent>>>>,
}

impl DataConnState {
    fn new() -> Self {
        Self {
            pending_stage_blobs: HashMap::new(),
            pending_clang_inputs: HashMap::new(),
            pending_bitcode_inputs: HashMap::new(),
            in_flight_cancels: Arc::new(Mutex::new(HashMap::new())),
            in_flight_rustc_inputs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn pending_chunk_stream_count(&self) -> usize {
        self.pending_stage_blobs.len()
            + self.pending_clang_inputs.len()
            + self.pending_bitcode_inputs.len()
    }

    fn is_in_flight(&self, stream_id: u64) -> bool {
        self.in_flight_cancels
            .lock()
            .map(|g| g.contains_key(&stream_id))
            .unwrap_or(false)
            || self
                .in_flight_rustc_inputs
                .lock()
                .map(|g| g.contains_key(&stream_id))
                .unwrap_or(false)
    }

    fn is_duplicate_stream(&self, stream_id: u64) -> bool {
        self.pending_stage_blobs.contains_key(&stream_id)
            || self.pending_clang_inputs.contains_key(&stream_id)
            || self.pending_bitcode_inputs.contains_key(&stream_id)
            || self.is_in_flight(stream_id)
    }
}

struct VsockOutputUploader {
    stream_id: u64,
    resp_tx: mpsc::Sender<DataResponse>,
    chunk_tx_lock: Arc<TokioMutex<()>>,
    pipelined_stash: RefcountedBlobStash,
    bitcode_emit_stash: RefcountedBlobStash,
    bitcode_obj_downloads: RefcountedBlobStash,
}

#[async_trait::async_trait]
impl OutputUploader for VsockOutputUploader {
    async fn upload_pipelined_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        refcount_insert(&self.pipelined_stash, digest.to_string(), data);
        Ok(())
    }

    async fn upload_pipelined_file(
        &self,
        digest: &str,
        path: PathBuf,
        size_bytes: u64,
    ) -> anyhow::Result<()> {
        if size_bytes > MAX_GUEST_PIPELINED_RMETA_BYTES as u64 {
            anyhow::bail!(
                "guest pipelined .rmeta size {size_bytes} exceeds max {MAX_GUEST_PIPELINED_RMETA_BYTES}"
            );
        }
        let data = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            use std::io::Read as _;
            let file = std::fs::File::open(&path)
                .with_context(|| format!("failed opening pipelined .rmeta {}", path.display()))?;
            let mut data = Vec::new();
            file.take(MAX_GUEST_PIPELINED_RMETA_BYTES as u64 + 1)
                .read_to_end(&mut data)?;
            anyhow::ensure!(
                data.len() <= MAX_GUEST_PIPELINED_RMETA_BYTES,
                "guest pipelined .rmeta exceeds max {MAX_GUEST_PIPELINED_RMETA_BYTES}"
            );
            anyhow::ensure!(
                data.len() as u64 == size_bytes,
                "guest pipelined .rmeta size {} != expected {size_bytes}",
                data.len()
            );
            Ok(data)
        })
        .await
        .map_err(|e| anyhow::anyhow!("guest pipelined .rmeta read task failed: {e}"))??;
        refcount_insert(&self.pipelined_stash, digest.to_string(), data);
        Ok(())
    }

    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        refcount_insert(&self.bitcode_emit_stash, digest.to_string(), data);
        Ok(())
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        for entry in entries {
            let _tx_guard = self.chunk_tx_lock.lock().await;
            match entry.payload {
                OutputUploadPayload::Bytes(bytes) => {
                    stream_rustc_output_bytes(
                        &self.resp_tx,
                        self.stream_id,
                        entry.digest,
                        entry.is_executable,
                        &bytes,
                    )
                    .await?;
                }
                OutputUploadPayload::File { path, size_bytes } => {
                    stream_rustc_output_file(
                        &self.resp_tx,
                        self.stream_id,
                        entry.digest,
                        entry.is_executable,
                        &path,
                        size_bytes,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn download_blob_bytes(
        &self,
        digest: &str,
        expected_size: u64,
    ) -> anyhow::Result<Vec<u8>> {
        let bytes = refcount_take(&self.bitcode_obj_downloads, digest).ok_or_else(|| {
            anyhow::anyhow!("bitcode object blob {digest} not found in guest download cache")
        })?;
        anyhow::ensure!(
            bytes.len() as u64 == expected_size,
            "bitcode object blob {digest} length {} != expected {expected_size}",
            bytes.len()
        );
        Ok(bytes)
    }
}

async fn resolve_clang_bin(state: &WorkerSharedState) -> Option<PathBuf> {
    if let Some(ref pre) = state.cfg.clang_bin {
        return Some(pre.clone());
    }
    state
        .clang_bin_cell
        .get_or_init(|| async {
            tokio::task::spawn_blocking(|| discover_clang(None).map(|d| d.clang_bin))
                .await
                .ok()
                .flatten()
        })
        .await
        .clone()
}

async fn resolve_dsymutil_bin(state: &WorkerSharedState) -> Option<PathBuf> {
    if let Some(ref pre) = state.cfg.dsymutil_bin {
        return Some(pre.clone());
    }
    state
        .dsymutil_bin_cell
        .get_or_init(|| async {
            tokio::task::spawn_blocking(|| discover_darwin_dsymutil(None))
                .await
                .ok()
                .flatten()
        })
        .await
        .clone()
}

fn resolve_toolchain_sysroot(
    cfg: &GuestWorkerConfig,
    toolchain_slot: u32,
    toolchain_dir_override: &str,
) -> Result<PathBuf, String> {
    if cfg.allow_toolchain_dir_override && !toolchain_dir_override.is_empty() {
        return Ok(PathBuf::from(toolchain_dir_override));
    }
    let slot = u8::try_from(toolchain_slot)
        .map_err(|_| format!("invalid toolchain_slot {toolchain_slot}"))?;
    if slot >= GUEST_TOOLCHAIN_SLOT_COUNT {
        return Err(format!("invalid toolchain_slot {slot}"));
    }
    Ok(cfg.toolchain_mount_base.join(format!("tc{slot}")))
}

async fn resolve_dtlto_clangs(state: &WorkerSharedState) -> &[DiscoveredDtltoClang] {
    state
        .dtlto_clangs_cell
        .get_or_init(|| async {
            tokio::task::spawn_blocking(discover_dtlto_clang_backends)
                .await
                .unwrap_or_default()
        })
        .await
}

async fn resolve_dtlto_clang_bin(
    state: &WorkerSharedState,
    llvm_major: u32,
    target_triple: &str,
) -> Option<PathBuf> {
    resolve_dtlto_clangs(state)
        .await
        .iter()
        .find(|d| {
            d.info.llvm_major == llvm_major
                && d.info.supported_targets.iter().any(|t| t == target_triple)
        })
        .map(|d| d.clang_bin.clone())
}

struct VsockDtltoHostBridge {
    stream_id: u64,
    resp_tx: mpsc::Sender<DataResponse>,
    chunk_tx_lock: Arc<TokioMutex<()>>,
    in_rx: TokioMutex<mpsc::UnboundedReceiver<DtltoInboundEvent>>,
    work_dir: PathBuf,
    batch_dirs: Mutex<HashMap<String, Arc<tempfile::TempDir>>>,
    active_batch_id: Mutex<Option<String>>,
}

impl VsockDtltoHostBridge {
    fn new(
        stream_id: u64,
        resp_tx: mpsc::Sender<DataResponse>,
        chunk_tx_lock: Arc<TokioMutex<()>>,
        in_rx: mpsc::UnboundedReceiver<DtltoInboundEvent>,
        work_dir: PathBuf,
    ) -> Self {
        Self {
            stream_id,
            resp_tx,
            chunk_tx_lock,
            in_rx: TokioMutex::new(in_rx),
            work_dir,
            batch_dirs: Mutex::new(HashMap::new()),
            active_batch_id: Mutex::new(None),
        }
    }

    async fn stream_missing_blob(
        &self,
        batch_id: &str,
        digest: &str,
        host_file: &ConfinedHostFile,
    ) -> Result<(), String> {
        let host_file_c = host_file.clone();
        let digest_c = digest.to_string();
        let mut file = tokio::task::spawn_blocking(move || -> Result<std::fs::File, String> {
            use std::io::Read as _;
            let mut f = crate::worker::safe_fs::open_confined_regular_file(
                &host_file_c.root_dir,
                &host_file_c.rel_path,
            )
            .map_err(|e| format!("failed opening confined DTLTO blob {digest_c}: {e}"))?;
            let meta_len = f
                .metadata()
                .map_err(|e| format!("failed stat on confined DTLTO blob {digest_c}: {e}"))?
                .len();
            if meta_len != host_file_c.size_bytes {
                return Err(format!(
                    "DTLTO blob {digest_c} size changed: expected {}, got {meta_len}",
                    host_file_c.size_bytes
                ));
            }
            if host_file_c.size_bytes == 0 {
                let mut extra = [0u8; 1];
                let n = f
                    .read(&mut extra)
                    .map_err(|e| format!("failed verifying empty DTLTO blob {digest_c} EOF: {e}"))?;
                if n != 0 {
                    return Err(format!("DTLTO blob {digest_c} grew past 0 bytes"));
                }
            }
            Ok(f)
        })
        .await
        .map_err(|e| format!("DTLTO blob open task panicked: {e}"))??;

        let _tx_guard = self.chunk_tx_lock.lock().await;
        if !send_resp(
            &self.resp_tx,
            self.stream_id,
            data_response::Payload::RustcDtltoBlobHeader(RustcDtltoBlobHeader {
                batch_id: batch_id.to_string(),
                digest: digest.to_string(),
                total_size_bytes: host_file.size_bytes,
            }),
        )
        .await
        {
            return Err("vsock response channel closed sending RustcDtltoBlobHeader".to_string());
        }

        if host_file.size_bytes == 0 {
            return Ok(());
        }

        let mut sent = 0u64;
        let mut buf = vec![0u8; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
        while sent < host_file.size_bytes {
            let expected_size = host_file.size_bytes;
            let digest_c = digest.to_string();
            let (f_back, buf_back, n) = tokio::task::spawn_blocking(
                move || -> Result<(std::fs::File, Vec<u8>, usize), String> {
                    use std::io::Read as _;
                    let want = (expected_size - sent).min(buf.len() as u64) as usize;
                    let mut filled = 0usize;
                    while filled < want {
                        match file.read(&mut buf[filled..want]) {
                            Ok(0) => {
                                return Err(format!(
                                    "DTLTO blob {digest_c} truncated before expected {expected_size} bytes (got {})",
                                    sent + filled as u64
                                ));
                            }
                            Ok(n) => filled += n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                return Err(format!(
                                    "failed reading confined DTLTO blob {digest_c}: {e}"
                                ));
                            }
                        }
                    }
                    if sent + (filled as u64) == expected_size {
                        let mut extra = [0u8; 1];
                        loop {
                            match file.read(&mut extra) {
                                Ok(0) => break,
                                Ok(_) => {
                                    return Err(format!(
                                        "DTLTO blob {digest_c} grew past {expected_size}"
                                    ));
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    return Err(format!(
                                        "failed verifying DTLTO blob {digest_c} EOF: {e}"
                                    ));
                                }
                            }
                        }
                    }
                    Ok((file, buf, filled))
                },
            )
            .await
            .map_err(|e| format!("DTLTO blob read task panicked: {e}"))??;

            file = f_back;
            buf = buf_back;
            sent += n as u64;
            let is_last = sent == host_file.size_bytes;
            if !send_resp(
                &self.resp_tx,
                self.stream_id,
                data_response::Payload::RustcDtltoBlobChunk(RustcDtltoBlobChunk {
                    data: buf[..n].to_vec(),
                    is_last,
                }),
            )
            .await
            {
                return Err("vsock response channel closed sending RustcDtltoBlobChunk".to_string());
            }
        }
        Ok(())
    }
}

impl Drop for VsockDtltoHostBridge {
    fn drop(&mut self) {
        let dirs: Vec<Arc<tempfile::TempDir>> = self
            .batch_dirs
            .lock()
            .map(|mut g| g.drain().map(|(_, d)| d).collect())
            .unwrap_or_default();
        if dirs.is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || drop(dirs));
        } else {
            drop(dirs);
        }
    }
}

#[async_trait::async_trait]
impl DtltoHostBridge for VsockDtltoHostBridge {
    async fn submit_and_upload_missing(
        &self,
        submit: crate::proto::ThinLtoBatchSubmit,
        digest_to_host_file: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String> {
        let batch_id = submit.batch_id.clone();
        let parent_job_id = submit.parent_job_id.clone();
        let encoded = submit.encode_to_vec();
        if encoded.len() > crate::proto::MAX_GRPC_MESSAGE_BYTES {
            return Err(format!(
                "ThinLtoBatchSubmit encoded size {} exceeds MAX_GRPC_MESSAGE_BYTES ({})",
                encoded.len(),
                crate::proto::MAX_GRPC_MESSAGE_BYTES
            ));
        }

        {
            let _tx_guard = self.chunk_tx_lock.lock().await;
            if !send_resp(
                &self.resp_tx,
                self.stream_id,
                data_response::Payload::RustcDtltoBatchSubmitHeader(
                    RustcDtltoBatchSubmitHeader {
                        total_size_bytes: encoded.len() as u64,
                    },
                ),
            )
            .await
            {
                return Err(
                    "vsock response channel closed sending RustcDtltoBatchSubmitHeader".to_string(),
                );
            }
            send_chunked_payload(&self.resp_tx, self.stream_id, &encoded, |data, is_last| {
                data_response::Payload::RustcDtltoBatchSubmitChunk(RustcDtltoBatchSubmitChunk {
                    data,
                    is_last,
                })
            })
            .await
            .map_err(|e| format!("failed sending RustcDtltoBatchSubmitChunk: {e}"))?;
        }

        let req_blobs = {
            let mut rx = self.in_rx.lock().await;
            match rx.recv().await {
                Some(DtltoInboundEvent::RequestBlobs(req)) => req,
                Some(DtltoInboundEvent::ResultHeader(_))
                | Some(DtltoInboundEvent::ResultChunk(_)) => {
                    return Err(
                        "unexpected RustcDtltoResult* before RustcDtltoRequestBlobs".to_string(),
                    );
                }
                None => {
                    return Err(
                        "vsock inbound channel closed waiting for RustcDtltoRequestBlobs"
                            .to_string(),
                    );
                }
            }
        };

        if req_blobs.batch_id != batch_id || req_blobs.parent_job_id != parent_job_id {
            return Err(format!(
                "RustcDtltoRequestBlobs mismatch: got ({}, {}), expected ({batch_id}, {parent_job_id})",
                req_blobs.batch_id, req_blobs.parent_job_id
            ));
        }
        if !req_blobs.rejected_reason.is_empty() {
            return Err(req_blobs.rejected_reason);
        }

        for digest in req_blobs.missing_digests {
            let Some(host_file) = digest_to_host_file.get(&digest) else {
                self.cancel_batch(
                    &batch_id,
                    &parent_job_id,
                    "missing ConfinedHostFile for requested DTLTO digest",
                )
                .await;
                return Err(format!(
                    "missing ConfinedHostFile for requested DTLTO digest {digest}"
                ));
            };
            if let Err(err) = self.stream_missing_blob(&batch_id, &digest, host_file).await {
                self.cancel_batch(&batch_id, &parent_job_id, "DTLTO miss blob upload failed")
                    .await;
                return Err(err);
            }
        }

        Ok(())
    }

    async fn run_batch_and_collect_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
    ) -> Result<DtltoBatchExecutionOutcome, String> {
        let work_dir_c = self.work_dir.clone();
        let batch_dir = tokio::task::spawn_blocking(move || {
            tempfile::Builder::new()
                .prefix("dtlto-leader-obj-")
                .tempdir_in(&work_dir_c)
                .map_err(|e| {
                    format!(
                        "failed creating DTLTO leader object dir in {}: {e}",
                        work_dir_c.display()
                    )
                })
        })
        .await
        .map_err(|e| format!("DTLTO leader object dir creation panicked: {e}"))??;
        let batch_dir = Arc::new(batch_dir);
        {
            self.batch_dirs
                .lock()
                .unwrap()
                .insert(batch_id.to_string(), Arc::clone(&batch_dir));
            *self.active_batch_id.lock().unwrap() = Some(batch_id.to_string());
        }

        let sent_ready = {
            let _tx_guard = self.chunk_tx_lock.lock().await;
            send_resp(
                &self.resp_tx,
                self.stream_id,
                data_response::Payload::RustcDtltoBatchInputsReady(RustcDtltoBatchInputsReady {
                    batch_id: batch_id.to_string(),
                }),
            )
            .await
        };
        if !sent_ready {
            let msg = "vsock response channel closed sending RustcDtltoBatchInputsReady".to_string();
            self.cancel_batch(batch_id, parent_job_id, &msg).await;
            return Err(msg);
        }

        let mut rx = self.in_rx.lock().await;
        let mut results = Vec::with_capacity(job_count);
        while results.len() < job_count {
            let hdr = match rx.recv().await {
                Some(DtltoInboundEvent::ResultHeader(hdr)) => hdr,
                Some(DtltoInboundEvent::RequestBlobs(late)) => {
                    let reason = if late.rejected_reason.is_empty() {
                        "DTLTO batch rejected at inputs-ready".to_string()
                    } else {
                        late.rejected_reason
                    };
                    self.cancel_batch(batch_id, parent_job_id, &reason).await;
                    return Err(reason);
                }
                Some(DtltoInboundEvent::ResultChunk(_)) => {
                    let msg = "unexpected RustcDtltoResultChunk without RustcDtltoResultHeader"
                        .to_string();
                    self.cancel_batch(batch_id, parent_job_id, &msg).await;
                    return Err(msg);
                }
                None => {
                    let msg = "vsock inbound channel closed during DTLTO batch".to_string();
                    self.cancel_batch(batch_id, parent_job_id, &msg).await;
                    return Err(msg);
                }
            };

            if hdr.batch_id != batch_id {
                let msg = format!(
                    "RustcDtltoResultHeader batch_id mismatch: got {:?}, expected {batch_id:?}",
                    hdr.batch_id
                );
                self.cancel_batch(batch_id, parent_job_id, &msg).await;
                return Err(msg);
            }

            if hdr.compile_locally {
                if hdr.obj_raw_size != 0 {
                    let msg = format!(
                        "RustcDtltoResultHeader with compile_locally=true must have obj_raw_size=0 (got {})",
                        hdr.obj_raw_size
                    );
                    self.cancel_batch(batch_id, parent_job_id, &msg).await;
                    return Err(msg);
                }
                results.push(crate::proto::ThinLtoJobResult {
                    batch_id: hdr.batch_id,
                    parent_job_id: parent_job_id.to_string(),
                    job_index: hdr.job_index,
                    compile_locally: true,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    obj_zstd_inline: Vec::new(),
                    error: hdr.error,
                    from_cache: hdr.from_cache,
                    transient_obj_presigned_get_url: String::new(),
                    dwo_digest: String::new(),
                    dwo_raw_size: 0,
                });
                continue;
            }

            if hdr.obj_raw_size == 0 || hdr.obj_raw_size > MAX_BITCODE_OBJECT_BYTES as u64 {
                let msg = format!(
                    "DTLTO job {} invalid obj_raw_size {}",
                    hdr.job_index, hdr.obj_raw_size
                );
                self.cancel_batch(batch_id, parent_job_id, &msg).await;
                return Err(msg);
            }
            if !crate::dtlto_validate::is_valid_blake3_hex(&hdr.obj_digest) {
                let msg = format!(
                    "DTLTO job {} invalid obj_digest {:?}",
                    hdr.job_index, hdr.obj_digest
                );
                self.cancel_batch(batch_id, parent_job_id, &msg).await;
                return Err(msg);
            }

            let mut state_opt: Option<(tempfile::NamedTempFile, blake3::Hasher, u64)> = None;
            loop {
                match rx.recv().await {
                    Some(DtltoInboundEvent::ResultChunk(chunk)) => {
                        if chunk.data.is_empty()
                            || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES
                        {
                            if let Some((tmp, _, _)) = state_opt.take() {
                                let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
                            }
                            let msg = format!(
                                "invalid RustcDtltoResultChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                                chunk.data.len()
                            );
                            self.cancel_batch(batch_id, parent_job_id, &msg).await;
                            return Err(msg);
                        }
                        let is_last = chunk.is_last;
                        let data = chunk.data;
                        let expected_size = hdr.obj_raw_size;
                        let expected_digest = hdr.obj_digest.clone();
                        let batch_dir_c = Arc::clone(&batch_dir);
                        let prev_state = state_opt.take();
                        let step_res = tokio::task::spawn_blocking(
                            move || -> Result<Option<(tempfile::NamedTempFile, blake3::Hasher, u64)>, String> {
                                use std::io::Write as _;
                                let (mut tmp, mut hasher, mut received) = match prev_state {
                                    Some(s) => s,
                                    None => {
                                        let tmp = tempfile::NamedTempFile::new_in(batch_dir_c.path())
                                            .map_err(|e| {
                                                format!("failed creating DTLTO object spill temp file: {e}")
                                            })?;
                                        (tmp, blake3::Hasher::new(), 0u64)
                                    }
                                };
                                let next = received
                                    .checked_add(data.len() as u64)
                                    .ok_or_else(|| "DTLTO result size overflow".to_string())?;
                                if next > expected_size || (is_last && next != expected_size) {
                                    return Err(format!(
                                        "DTLTO result size mismatch for {expected_digest}: got {next} bytes (is_last={is_last}), expected {expected_size}"
                                    ));
                                }
                                tmp.write_all(&data).map_err(|e| {
                                    format!("failed writing DTLTO object spill chunk: {e}")
                                })?;
                                hasher.update(&data);
                                received = next;
                                if !is_last {
                                    return Ok(Some((tmp, hasher, received)));
                                }
                                tmp.flush().map_err(|e| {
                                    format!("failed flushing DTLTO object spill file: {e}")
                                })?;
                                let actual_digest = hasher.finalize().to_hex().to_string();
                                if actual_digest != expected_digest {
                                    return Err(format!(
                                        "DTLTO result BLAKE3 mismatch: expected {expected_digest}, got {actual_digest}"
                                    ));
                                }
                                let target_path =
                                    batch_dir_c.path().join(format!("{expected_digest}.o"));
                                match tmp.persist_noclobber(&target_path) {
                                    Ok(_) => {}
                                    Err(err)
                                        if err.error.kind() == std::io::ErrorKind::AlreadyExists =>
                                    {
                                        drop(err.file);
                                    }
                                    Err(err) => {
                                        return Err(format!(
                                            "failed persisting spilled DTLTO object {}: {}",
                                            target_path.display(),
                                            err.error
                                        ));
                                    }
                                }
                                Ok(None)
                            },
                        )
                        .await;

                        match step_res {
                            Ok(Ok(Some(next_state))) => {
                                state_opt = Some(next_state);
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(err)) => {
                                self.cancel_batch(batch_id, parent_job_id, &err).await;
                                return Err(err);
                            }
                            Err(err) => {
                                let msg = format!("DTLTO object spill task panicked: {err}");
                                self.cancel_batch(batch_id, parent_job_id, &msg).await;
                                return Err(msg);
                            }
                        }
                    }
                    Some(DtltoInboundEvent::RequestBlobs(late)) => {
                        if let Some((tmp, _, _)) = state_opt.take() {
                            let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
                        }
                        let reason = if late.rejected_reason.is_empty() {
                            "DTLTO batch rejected mid-stream".to_string()
                        } else {
                            late.rejected_reason
                        };
                        self.cancel_batch(batch_id, parent_job_id, &reason).await;
                        return Err(reason);
                    }
                    Some(DtltoInboundEvent::ResultHeader(_)) => {
                        if let Some((tmp, _, _)) = state_opt.take() {
                            let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
                        }
                        let msg =
                            "unexpected RustcDtltoResultHeader before previous ResultChunk is_last"
                                .to_string();
                        self.cancel_batch(batch_id, parent_job_id, &msg).await;
                        return Err(msg);
                    }
                    None => {
                        if let Some((tmp, _, _)) = state_opt.take() {
                            let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
                        }
                        let msg = "vsock inbound channel closed mid-DTLTO object stream".to_string();
                        self.cancel_batch(batch_id, parent_job_id, &msg).await;
                        return Err(msg);
                    }
                }
            }

            results.push(crate::proto::ThinLtoJobResult {
                batch_id: hdr.batch_id,
                parent_job_id: parent_job_id.to_string(),
                job_index: hdr.job_index,
                compile_locally: false,
                obj_digest: hdr.obj_digest,
                obj_raw_size: hdr.obj_raw_size,
                obj_zstd_inline: Vec::new(),
                error: hdr.error,
                from_cache: hdr.from_cache,
                transient_obj_presigned_get_url: String::new(),
                dwo_digest: String::new(),
                dwo_raw_size: 0,
            });
        }

        Ok(DtltoBatchExecutionOutcome { results })
    }

    async fn download_output_object(
        &self,
        digest: &str,
        expected_raw_size: u64,
    ) -> Result<Vec<u8>, String> {
        if !crate::dtlto_validate::is_valid_blake3_hex(digest) {
            return Err(format!("invalid DTLTO output digest {digest:?}"));
        }
        if expected_raw_size == 0 || expected_raw_size > MAX_BITCODE_OBJECT_BYTES as u64 {
            return Err(format!(
                "invalid DTLTO output expected_raw_size {expected_raw_size}"
            ));
        }
        let batch_dir = {
            let active_id = self.active_batch_id.lock().unwrap().clone();
            let Some(id) = active_id else {
                return Err(format!("no active DTLTO batch dir for output {digest}"));
            };
            self.batch_dirs
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .ok_or_else(|| {
                    format!("DTLTO batch dir {id} already cleaned up for output {digest}")
                })?
        };
        let digest_owned = digest.to_string();
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
            let rel = format!("{digest_owned}.o");
            let mut file = crate::worker::safe_fs::open_confined_regular_file(
                batch_dir.path(),
                Path::new(&rel),
            )
            .map_err(|e| format!("failed opening spilled DTLTO output {digest_owned}: {e}"))?;
            let bytes = crate::worker::safe_fs::read_opened_file_bounded(
                &mut file,
                MAX_BITCODE_OBJECT_BYTES,
            )
            .map_err(|e| format!("failed reading spilled DTLTO output {digest_owned}: {e}"))?;
            if bytes.len() as u64 != expected_raw_size {
                return Err(format!(
                    "DTLTO output {digest_owned} size mismatch: expected {expected_raw_size}, got {}",
                    bytes.len()
                ));
            }
            Ok(bytes)
        })
        .await
        .map_err(|e| format!("DTLTO output read task panicked: {e}"))?
    }

    async fn cancel_batch(&self, batch_id: &str, _parent_job_id: &str, reason: &str) {
        let removed_dir = self.batch_dirs.lock().unwrap().remove(batch_id);
        {
            let mut active = self.active_batch_id.lock().unwrap();
            if active.as_deref() == Some(batch_id) {
                *active = None;
            }
        }
        if let Some(dir) = removed_dir {
            let _ = tokio::task::spawn_blocking(move || drop(dir)).await;
        }
        let _ = send_resp(
            &self.resp_tx,
            self.stream_id,
            data_response::Payload::RustcDtltoBatchCancel(RustcDtltoBatchCancel {
                batch_id: batch_id.to_string(),
                reason: reason.to_string(),
            }),
        )
        .await;
    }
}

#[cfg(test)]
fn deliver_slot_boost_grant(
    pending_boost_reply: &Mutex<Option<oneshot::Sender<u32>>>,
    granted: u32,
) -> Option<u32> {
    let maybe_tx = pending_boost_reply.lock().unwrap().take();
    match maybe_tx {
        Some(reply_tx) => {
            if reply_tx.send(granted).is_err() && granted > 0 {
                Some(granted)
            } else {
                None
            }
        }
        None => (granted > 0).then_some(granted),
    }
}

fn deliver_slot_boost_grant_replies(
    slot_replies: &Mutex<SlotPendingReplies>,
    granted: u32,
) -> Option<u32> {
    let maybe_tx = slot_replies.lock().unwrap().boost.take();
    match maybe_tx {
        Some(reply_tx) => {
            if reply_tx.send(granted).is_err() && granted > 0 {
                Some(granted)
            } else {
                None
            }
        }
        None => (granted > 0).then_some(granted),
    }
}

fn spawn_slot_forwarder(
    stream_id: u64,
    mut slot_rx: mpsc::UnboundedReceiver<SlotControlMsg>,
    slot_replies: Arc<Mutex<SlotPendingReplies>>,
    resp_tx: mpsc::Sender<DataResponse>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(msg) = slot_rx.recv().await {
            match msg {
                SlotControlMsg::Release(0) => {}
                SlotControlMsg::Release(n) => {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcSlotRelease(RustcSlotRelease {
                            released_slots: n,
                        }),
                    )
                    .await
                    {
                        break;
                    }
                }
                SlotControlMsg::RequestBoost {
                    desired_extra: 0,
                    reply_tx,
                } => {
                    let _ = reply_tx.send(0);
                }
                SlotControlMsg::RequestBoost {
                    desired_extra,
                    reply_tx,
                } => {
                    let prev = {
                        let mut guard = slot_replies.lock().unwrap();
                        if guard.closed {
                            drop(guard);
                            let _ = reply_tx.send(0);
                            continue;
                        }
                        guard.boost.replace(reply_tx)
                    };
                    if let Some(old_tx) = prev {
                        let _ = old_tx.send(0);
                    }
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcSlotBoostRequest(RustcSlotBoostRequest {
                            desired_extra_slots: desired_extra,
                        }),
                    )
                    .await
                    {
                        if let Some(tx) = slot_replies.lock().unwrap().boost.take() {
                            let _ = tx.send(0);
                        }
                        break;
                    }
                }
                SlotControlMsg::ParkDtlto { reply_tx } => {
                    let prev = {
                        let mut guard = slot_replies.lock().unwrap();
                        if guard.closed {
                            drop(guard);
                            let _ = reply_tx.send(false);
                            continue;
                        }
                        guard.park.replace(reply_tx)
                    };
                    if let Some(old_tx) = prev {
                        let _ = old_tx.send(false);
                    }
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcSlotPark(RustcSlotPark {}),
                    )
                    .await
                    {
                        if let Some(tx) = slot_replies.lock().unwrap().park.take() {
                            let _ = tx.send(false);
                        }
                        break;
                    }
                }
                SlotControlMsg::ResumeDtlto {
                    desired_extra,
                    reply_tx,
                } => {
                    let prev = {
                        let mut guard = slot_replies.lock().unwrap();
                        if guard.closed {
                            drop(guard);
                            let _ = reply_tx.send(0);
                            continue;
                        }
                        guard.resume.replace(reply_tx)
                    };
                    if let Some(old_tx) = prev {
                        let _ = old_tx.send(0);
                    }
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcSlotResumeRequest(RustcSlotResumeRequest {
                            desired_extra_slots: desired_extra,
                        }),
                    )
                    .await
                    {
                        if let Some(tx) = slot_replies.lock().unwrap().resume.take() {
                            let _ = tx.send(0);
                        }
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_pipelined_forwarder(
    stream_id: u64,
    mut pipe_rx: mpsc::Receiver<PipelinedMetadataEmit>,
    pipelined_stash: RefcountedBlobStash,
    chunk_tx_lock: Arc<TokioMutex<()>>,
    resp_tx: mpsc::Sender<DataResponse>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(emit) = pipe_rx.recv().await {
            let raw = match emit.inline_blob {
                Some(blob) => {
                    match tokio::task::spawn_blocking(move || {
                        decode_inline_blob(blob, MAX_INLINE_OUTPUT_FILE_BYTES)
                    })
                    .await
                    {
                        Ok(Ok((_digest, bytes))) => bytes,
                        Ok(Err(e)) => {
                            tracing::warn!(
                                rel_path = %emit.metadata.rel_path,
                                error = %e,
                                "failed decoding pipelined inline .rmeta blob"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(
                                rel_path = %emit.metadata.rel_path,
                                error = %e,
                                "decode_inline_blob task panicked for pipelined .rmeta"
                            );
                            continue;
                        }
                    }
                }
                None => match refcount_take(&pipelined_stash, &emit.metadata.digest) {
                    Some(bytes) => bytes,
                    None => {
                        tracing::warn!(
                            rel_path = %emit.metadata.rel_path,
                            digest = %emit.metadata.digest,
                            "pipelined .rmeta blob missing from stash"
                        );
                        continue;
                    }
                },
            };
            if raw.len() > MAX_GUEST_PIPELINED_RMETA_BYTES {
                tracing::warn!(
                    rel_path = %emit.metadata.rel_path,
                    size = raw.len(),
                    "pipelined .rmeta exceeds MAX_GUEST_PIPELINED_RMETA_BYTES"
                );
                continue;
            }
            let total_size_bytes = raw.len() as u64;
            let _tx_guard = chunk_tx_lock.lock().await;
            if !send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcPipelinedMetadataHeader(
                    RustcPipelinedMetadataHeader {
                        rel_path: emit.metadata.rel_path,
                        digest: emit.metadata.digest,
                        total_size_bytes,
                        json_artifact_line: emit.json_artifact_line,
                    },
                ),
            )
            .await
            {
                break;
            }
            if send_chunked_payload(&resp_tx, stream_id, &raw, |data, is_last| {
                data_response::Payload::RustcPipelinedMetadataChunk(RustcPipelinedMetadataChunk {
                    data,
                    is_last,
                })
            })
            .await
            .is_err()
            {
                break;
            }
        }
    })
}

fn spawn_bc_emit_forwarder(
    stream_id: u64,
    mut emit_rx: mpsc::UnboundedReceiver<BitcodeCguEmit>,
    bitcode_emit_stash: RefcountedBlobStash,
    chunk_tx_lock: Arc<TokioMutex<()>>,
    resp_tx: mpsc::Sender<DataResponse>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(emit) = emit_rx.recv().await {
            let raw = if !emit.bc_zstd_inline.is_empty() {
                let Ok(raw_len) = usize::try_from(emit.bc_raw_size) else {
                    tracing::warn!(cgu_id = %emit.cgu_id, "bc_raw_size overflows usize");
                    continue;
                };
                let zstd = emit.bc_zstd_inline;
                match tokio::task::spawn_blocking(move || decompress_bitcode_inline(&zstd, raw_len))
                    .await
                {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(e)) => {
                        tracing::warn!(
                            cgu_id = %emit.cgu_id,
                            error = %e,
                            "failed decompressing inline bitcode emit"
                        );
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            cgu_id = %emit.cgu_id,
                            error = %e,
                            "decompress_bitcode_inline task panicked"
                        );
                        continue;
                    }
                }
            } else {
                match refcount_take(&bitcode_emit_stash, &emit.bc_digest) {
                    Some(bytes) => bytes,
                    None => {
                        tracing::warn!(
                            cgu_id = %emit.cgu_id,
                            digest = %emit.bc_digest,
                            "bitcode emit blob missing from stash"
                        );
                        continue;
                    }
                }
            };
            let _tx_guard = chunk_tx_lock.lock().await;
            if !send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcBitcodeCguEmitHeader(RustcBitcodeCguEmitHeader {
                    cgu_id: emit.cgu_id,
                    bc_digest: emit.bc_digest,
                    bc_raw_size: raw.len() as u64,
                }),
            )
            .await
            {
                break;
            }
            if send_chunked_payload(&resp_tx, stream_id, &raw, |data, is_last| {
                data_response::Payload::RustcBitcodeCguEmitChunk(RustcBitcodeCguEmitChunk {
                    data,
                    is_last,
                })
            })
            .await
            .is_err()
            {
                break;
            }
        }
    })
}

fn push_compile_locally(
    tx: &mpsc::UnboundedSender<BitcodeCguResult>,
    parent_job_id: &str,
    cgu_id: String,
) {
    let _ = tx.send(BitcodeCguResult {
        parent_job_id: parent_job_id.to_string(),
        cgu_id,
        compile_locally: true,
        obj_digest: String::new(),
        obj_raw_size: 0,
        obj_zstd_inline: Vec::new(),
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_bc_result_pump(
    stream_id: u64,
    job_id: String,
    mut in_rx: mpsc::UnboundedReceiver<RustcInboundEvent>,
    mut result_tx: Option<mpsc::UnboundedSender<BitcodeCguResult>>,
    slot_replies: Arc<Mutex<SlotPendingReplies>>,
    bitcode_obj_downloads: RefcountedBlobStash,
    mut dtlto_in_tx: Option<mpsc::UnboundedSender<DtltoInboundEvent>>,
    resp_tx: mpsc::Sender<DataResponse>,
) -> tokio::task::JoinHandle<()> {
    enum ActiveBitcodeResult {
        Accumulating {
            cgu_id: String,
            obj_digest: String,
            obj_raw_size: u64,
            buf: Vec<u8>,
        },
        DrainingMalformed,
    }

    tokio::spawn(async move {
        let mut active_result: Option<ActiveBitcodeResult> = None;
        while let Some(ev) = in_rx.recv().await {
            match ev {
                RustcInboundEvent::SlotBoostGrant(granted) => {
                    if let Some(rollback) =
                        deliver_slot_boost_grant_replies(&slot_replies, granted)
                    {
                        let resp_tx_c = resp_tx.clone();
                        tokio::spawn(async move {
                            let _ = send_resp(
                                &resp_tx_c,
                                stream_id,
                                data_response::Payload::RustcSlotRelease(RustcSlotRelease {
                                    released_slots: rollback,
                                }),
                            )
                            .await;
                        });
                    }
                }
                RustcInboundEvent::SlotParkAck(parked) => {
                    if let Some(tx) = slot_replies.lock().unwrap().park.take() {
                        let _ = tx.send(parked);
                    }
                }
                RustcInboundEvent::SlotResumeGrant(granted) => {
                    if let Some(tx) = slot_replies.lock().unwrap().resume.take() {
                        let _ = tx.send(granted);
                    }
                }
                RustcInboundEvent::DtltoRequestBlobs(req) => {
                    if let Some(ref tx) = dtlto_in_tx {
                        let _ = tx.send(DtltoInboundEvent::RequestBlobs(req));
                    }
                }
                RustcInboundEvent::DtltoResultHeader(hdr) => {
                    if let Some(ref tx) = dtlto_in_tx {
                        let _ = tx.send(DtltoInboundEvent::ResultHeader(hdr));
                    }
                }
                RustcInboundEvent::DtltoResultChunk(chunk) => {
                    if let Some(ref tx) = dtlto_in_tx {
                        let _ = tx.send(DtltoInboundEvent::ResultChunk(chunk));
                    }
                }
                RustcInboundEvent::BitcodeResultHeader(hdr) => {
                    active_result = None;
                    let Some(ref tx) = result_tx else {
                        continue;
                    };
                    if hdr.compile_locally {
                        push_compile_locally(tx, &job_id, hdr.cgu_id);
                        continue;
                    }
                    let valid_hdr = validate_bitcode_cgu_id(&hdr.cgu_id)
                        && hdr.obj_raw_size > 0
                        && hdr.obj_raw_size <= MAX_BITCODE_OBJECT_BYTES as u64
                        && CasStore::validate_digest(&hdr.obj_digest).is_ok();
                    if !valid_hdr {
                        push_compile_locally(tx, &job_id, hdr.cgu_id);
                        if hdr.obj_raw_size > 0 {
                            active_result = Some(ActiveBitcodeResult::DrainingMalformed);
                        }
                        continue;
                    }
                    let prealloc =
                        usize::try_from(hdr.obj_raw_size.min(MAX_BITCODE_IN_MEMORY_BYTES as u64))
                            .unwrap_or(0);
                    active_result = Some(ActiveBitcodeResult::Accumulating {
                        cgu_id: hdr.cgu_id,
                        obj_digest: hdr.obj_digest,
                        obj_raw_size: hdr.obj_raw_size,
                        buf: Vec::with_capacity(prealloc),
                    });
                }
                RustcInboundEvent::BitcodeResultChunk(chunk) => {
                    let Some(ref tx) = result_tx else {
                        active_result = None;
                        continue;
                    };
                    match active_result.take() {
                        None => {}
                        Some(ActiveBitcodeResult::DrainingMalformed) => {
                            if !chunk.is_last {
                                active_result = Some(ActiveBitcodeResult::DrainingMalformed);
                            }
                        }
                        Some(ActiveBitcodeResult::Accumulating {
                            cgu_id,
                            obj_digest,
                            obj_raw_size,
                            mut buf,
                        }) => {
                            let chunk_len_ok = !chunk.data.is_empty()
                                && chunk.data.len() <= DEFAULT_GUEST_BLOB_CHUNK_BYTES;
                            let size_ok = (buf.len() as u64)
                                .checked_add(chunk.data.len() as u64)
                                .is_some_and(|next| {
                                    next <= obj_raw_size && (!chunk.is_last || next == obj_raw_size)
                                });
                            if !chunk_len_ok || !size_ok {
                                push_compile_locally(tx, &job_id, cgu_id);
                                if !chunk.is_last {
                                    active_result = Some(ActiveBitcodeResult::DrainingMalformed);
                                }
                                continue;
                            }
                            buf.extend_from_slice(&chunk.data);
                            if !chunk.is_last {
                                active_result = Some(ActiveBitcodeResult::Accumulating {
                                    cgu_id,
                                    obj_digest,
                                    obj_raw_size,
                                    buf,
                                });
                                continue;
                            }
                            let hash_res = tokio::task::spawn_blocking(move || {
                                let actual = blake3::hash(&buf).to_hex().to_string();
                                (actual, buf)
                            })
                            .await;
                            let Ok((actual_digest, buf)) = hash_res else {
                                push_compile_locally(tx, &job_id, cgu_id);
                                continue;
                            };
                            if actual_digest != obj_digest {
                                push_compile_locally(tx, &job_id, cgu_id);
                                continue;
                            }
                            refcount_insert(&bitcode_obj_downloads, obj_digest.clone(), buf);
                            let _ = tx.send(BitcodeCguResult {
                                parent_job_id: job_id.clone(),
                                cgu_id,
                                compile_locally: false,
                                obj_digest,
                                obj_raw_size,
                                obj_zstd_inline: Vec::new(),
                            });
                        }
                    }
                }
                RustcInboundEvent::BitcodeResultsClosed => {
                    active_result = None;
                    result_tx = None;
                }
            }
        }
        {
            let mut guard = slot_replies.lock().unwrap();
            guard.closed = true;
            drop(guard.boost.take());
            drop(guard.park.take());
            drop(guard.resume.take());
        }
        drop(dtlto_in_tx.take());
        drop(result_tx.take());
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_rustc_job(
    state: WorkerSharedState,
    stream_id: u64,
    req: RunRustcJobRequest,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    rustc_in_rx: mpsc::UnboundedReceiver<RustcInboundEvent>,
    in_flight_rustc_inputs: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<RustcInboundEvent>>>>,
) {
    let _guard = MapRemoveGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let _rustc_input_guard = MapRemoveGuard {
        stream_id,
        map: Arc::clone(&in_flight_rustc_inputs),
    };
    let start = Instant::now();

    if req.job_id.is_empty() {
        send_rustc_error(&resp_tx, stream_id, "job_id must not be empty", 0).await;
        return;
    }
    if req.timeout_ms == 0 {
        send_rustc_error(&resp_tx, stream_id, "timeout_ms must be > 0", 0).await;
        return;
    }
    let Ok(driver) = GuestRustDriver::try_from(req.driver) else {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("invalid driver enum value {}", req.driver),
            0,
        )
        .await;
        return;
    };
    let Ok(link_mode) = LinkMode::try_from(req.link_mode) else {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("invalid link_mode enum value {}", req.link_mode),
            0,
        )
        .await;
        return;
    };
    let Ok(thinlto_mode) = ThinLtoMode::try_from(req.thinlto_mode) else {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("invalid thinlto_mode enum value {}", req.thinlto_mode),
            0,
        )
        .await;
        return;
    };
    if req.normalized_args.iter().any(|a| a.contains('\0'))
        || req
            .normalized_env
            .iter()
            .any(|e| e.key.contains('\0') || e.value.contains('\0'))
        || req.real_ws_manifest_root.contains('\0')
    {
        send_rustc_error(
            &resp_tx,
            stream_id,
            "NUL byte in normalized_args, normalized_env, or real_ws_manifest_root",
            0,
        )
        .await;
        return;
    }

    let sysroot = match resolve_toolchain_sysroot(
        &state.cfg,
        req.toolchain_slot,
        &req.toolchain_dir_override,
    ) {
        Ok(p) => p,
        Err(msg) => {
            send_rustc_error(&resp_tx, stream_id, &msg, 0).await;
            return;
        }
    };

    let bitcode_setup = if let Some(ref spec) = req.bitcode_shard_spec {
        if !spec.parent_job_id.is_empty() && spec.parent_job_id != req.job_id {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!(
                    "bitcode_shard_spec parent_job_id {:?} does not match job_id {:?}",
                    spec.parent_job_id, req.job_id
                ),
                0,
            )
            .await;
            return;
        }
        let Some(cg_proto) = spec.codegen_spec.as_ref() else {
            send_rustc_error(
                &resp_tx,
                stream_id,
                "bitcode_shard_spec missing codegen_spec",
                0,
            )
            .await;
            return;
        };
        let codegen_spec = match BitcodeCodeGenSpec::try_from_proto(cg_proto) {
            Ok(s) => s,
            Err(e) => {
                send_rustc_error(
                    &resp_tx,
                    stream_id,
                    &format!("invalid bitcode_shard_spec codegen_spec: {e}"),
                    0,
                )
                .await;
                return;
            }
        };
        let sysroot_c = sysroot.clone();
        let llvm_lib_path = match tokio::task::spawn_blocking(move || {
            find_llvm_lib_path_for_toolchain(&sysroot_c)
        })
        .await
        {
            Ok(Some(p)) => p,
            Ok(None) => {
                send_rustc_error(
                    &resp_tx,
                    stream_id,
                    &format!(
                        "libLLVM.so not found in toolchain sysroot {}",
                        sysroot.display()
                    ),
                    0,
                )
                .await;
                return;
            }
            Err(e) => {
                send_rustc_error(
                    &resp_tx,
                    stream_id,
                    &format!("libLLVM.so lookup task panicked: {e}"),
                    0,
                )
                .await;
                return;
            }
        };
        let llvm_ar_bin = if is_darwin_target(&req.target_triple)
            || req.target_triple.ends_with("-windows-msvc")
        {
            state.resolve_llvm_ar_bin().await
        } else {
            None
        };
        Some((
            codegen_spec,
            llvm_lib_path,
            llvm_ar_bin,
            spec.explicit_codegen_units,
        ))
    } else {
        None
    };

    let rustc_bin = match driver {
        GuestRustDriver::Rustc => sysroot.join("bin").join("rustc"),
        GuestRustDriver::ClippyDriver => sysroot.join("bin").join("clippy-driver"),
    };
    if !rustc_bin.is_file() {
        send_rustc_error(
            &resp_tx,
            stream_id,
            &format!("compiler binary not found at {}", rustc_bin.display()),
            start.elapsed().as_millis() as u64,
        )
        .await;
        return;
    }

    let sandbox = match tokio::task::spawn_blocking({
        let mgr = Arc::clone(&state.sandbox_mgr);
        let job_id = req.job_id.clone();
        let manifest = req.input_manifest.clone();
        move || mgr.materialize(&job_id, &manifest)
    })
    .await
    {
        Ok(Ok(sb)) => sb,
        Ok(Err(e)) => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("sandbox materialize failed: {e:#}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        Err(e) => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                &format!("sandbox materialize task panicked: {e}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let sysroot_lld = if link_mode == LinkMode::ClientVirtualSysroot {
        let lld_bin = if is_windows_msvc_target(&req.target_triple) {
            let sysroot_c = sysroot.clone();
            let host_triple_c = req.host_triple.clone();
            tokio::task::spawn_blocking(move || {
                probe_msvc_lld_for_toolchain(&sysroot_c, &host_triple_c)
            })
            .await
            .ok()
            .flatten()
        } else {
            let (gnu_lld_bin, darwin_lld_bin) =
                probe_non_msvc_lld_bins_for_toolchain(&sysroot, &req.host_triple);
            if is_darwin_target(&req.target_triple) {
                darwin_lld_bin
            } else {
                gnu_lld_bin
            }
        };
        match lld_bin {
            None => None,
            Some(lld_bin) => {
                let driver_bin = state.cfg.driver_bin.clone().or_else(|| {
                    let prod = PathBuf::from("/usr/local/bin/shardc-lld-driver");
                    if prod.is_file() {
                        Some(prod)
                    } else {
                        std::env::current_exe().ok()
                    }
                });
                match driver_bin {
                    None => None,
                    Some(driver_bin) => {
                        let dsymutil_bin = if is_darwin_target(&req.target_triple) {
                            resolve_dsymutil_bin(&state).await
                        } else {
                            None
                        };
                        Some(SysrootLldConfig {
                            lld_bin,
                            driver_bin,
                            target_triple: req.target_triple.clone(),
                            dsymutil_bin,
                        })
                    }
                }
            }
        }
    } else {
        None
    };

    let chunk_tx_lock = Arc::new(TokioMutex::new(()));
    let pipelined_stash: RefcountedBlobStash = Arc::new(Mutex::new(HashMap::new()));
    let bitcode_emit_stash: RefcountedBlobStash = Arc::new(Mutex::new(HashMap::new()));
    let bitcode_obj_downloads: RefcountedBlobStash = Arc::new(Mutex::new(HashMap::new()));

    let slot_replies = Arc::new(Mutex::new(SlotPendingReplies::default()));
    let (slot_control_tx, slot_forwarder) = if req.enable_slot_control {
        let (slot_tx, slot_rx) = mpsc::unbounded_channel::<SlotControlMsg>();
        let handle = spawn_slot_forwarder(
            stream_id,
            slot_rx,
            Arc::clone(&slot_replies),
            resp_tx.clone(),
        );
        (Some(slot_tx), Some(handle))
    } else {
        (None, None)
    };

    let (pipelined_tx, pipelined_forwarder) = if req.enable_pipelining {
        let (pipe_tx, pipe_rx) = mpsc::channel::<PipelinedMetadataEmit>(32);
        let handle = spawn_pipelined_forwarder(
            stream_id,
            pipe_rx,
            Arc::clone(&pipelined_stash),
            Arc::clone(&chunk_tx_lock),
            resp_tx.clone(),
        );
        (Some(pipe_tx), Some(handle))
    } else {
        (None, None)
    };

    let (bitcode_shard, bc_emit_forwarder, bc_result_tx) = if let Some((
        codegen_spec,
        llvm_lib_path,
        llvm_ar_bin,
        explicit_codegen_units,
    )) = bitcode_setup
    {
        let (emit_tx, emit_rx) = mpsc::unbounded_channel::<BitcodeCguEmit>();
        let (result_tx, result_rx) = mpsc::unbounded_channel::<BitcodeCguResult>();
        let handle = spawn_bc_emit_forwarder(
            stream_id,
            emit_rx,
            Arc::clone(&bitcode_emit_stash),
            Arc::clone(&chunk_tx_lock),
            resp_tx.clone(),
        );
        (
            Some(BitcodeShardExecutionConfig {
                parent_job_id: req.job_id.clone(),
                target_triple: req.target_triple.clone(),
                llvm_lib_path,
                llvm_ar_bin,
                codegen_spec,
                explicit_codegen_units,
                emit_tx,
                result_rx,
            }),
            Some(handle),
            Some(result_tx),
        )
    } else {
        (None, None, None)
    };

    let (dtlto_in_tx, dtlto_in_rx) = if req.dtlto_enabled {
        let (tx, rx) = mpsc::unbounded_channel::<DtltoInboundEvent>();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let bc_result_pump =
        if req.enable_slot_control || req.bitcode_shard_spec.is_some() || req.dtlto_enabled {
            Some(spawn_bc_result_pump(
                stream_id,
                req.job_id.clone(),
                rustc_in_rx,
                bc_result_tx,
                Arc::clone(&slot_replies),
                Arc::clone(&bitcode_obj_downloads),
                dtlto_in_tx,
                resp_tx.clone(),
            ))
        } else {
            drop(rustc_in_rx);
            None
        };

    let dtlto_config = if req.dtlto_enabled {
        let local_clang_bin =
            resolve_dtlto_clang_bin(&state, req.dtlto_llvm_major, &req.target_triple).await;
        let bridge: Arc<dyn DtltoHostBridge> = Arc::new(VsockDtltoHostBridge::new(
            stream_id,
            resp_tx.clone(),
            Arc::clone(&chunk_tx_lock),
            dtlto_in_rx.expect("dtlto_in_rx must exist when req.dtlto_enabled"),
            state.sandbox_mgr.work_dir.clone(),
        ));
        Some(DtltoLinkLeaderConfig {
            llvm_major: req.dtlto_llvm_major,
            target_triple: req.target_triple.clone(),
            tenant_id: String::new(),
            bridge,
            local_clang_bin,
            work_dir: state.sandbox_mgr.work_dir.clone(),
            transparent_dtlto: thinlto_mode == ThinLtoMode::TransparentDtlto,
            scoped_rlib_dtlto: thinlto_mode == ThinLtoMode::ScopedRlibDtlto,
            rlib_unpack_cache: None,
            prelink_cache: None,
            cas: None,
            mold_bin: None,
            input_rlib_digests: Arc::new(HashMap::new()),
            split_dwarf: None,
            rlib_split_fetcher: None,
            rlib_split_publisher: None,
        })
    } else {
        None
    };

    let ctx = ExecutionContext {
        job_id: req.job_id,
        rustc_bin,
        sandbox,
        normalized_args: req.normalized_args,
        normalized_env: req.normalized_env,
        timeout: Duration::from_millis(req.timeout_ms),
        jobserver_fifo: None,
        pipelined_tx,
        shard_execution: None,
        link_mode,
        worker_glibc: state.worker_glibc,
        sysroot_lld,
        bitcode_shard,
        parallel_frontend_threads: req.parallel_frontend_threads,
        cpu_slots: req.cpu_slots.max(1),
        min_memory_bytes: req.min_memory_bytes,
        slot_control_tx,
        rustdoc_test: None,
        dtlto_config,
        real_ws_manifest_root: (!req.real_ws_manifest_root.is_empty())
            .then_some(req.real_ws_manifest_root),
        post_link_bg_tx: None,
        fast_rmeta: None,
    };

    let uploader: Arc<dyn OutputUploader> = Arc::new(VsockOutputUploader {
        stream_id,
        resp_tx: resp_tx.clone(),
        chunk_tx_lock: Arc::clone(&chunk_tx_lock),
        pipelined_stash,
        bitcode_emit_stash,
        bitcode_obj_downloads,
    });
    let executor = LocalProcessExecutor::with_sandbox_mode(state.cfg.sandbox_mode.clone());
    let outcome = executor.execute(ctx, cancel_rx, uploader).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    // Exact post-execution drain order (for ALL outcomes, BEFORE match outcome / inline_outputs):
    // 1. Remove stream_id from in_flight_rustc_inputs (closing in_rx) and await bc_result_pump.
    if let Ok(mut guard) = in_flight_rustc_inputs.lock() {
        guard.remove(&stream_id);
    }
    if let Some(pump) = bc_result_pump {
        let _ = pump.await;
    }
    // 2. Await pipelined_forwarder, bc_emit_forwarder, and slot_forwarder.
    if let Some(h) = pipelined_forwarder {
        let _ = h.await;
    }
    if let Some(h) = bc_emit_forwarder {
        let _ = h.await;
    }
    if let Some(h) = slot_forwarder {
        let _ = h.await;
    }

    match outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            dtlto_fallback,
            dtlto_telemetry,
            fast_rmeta_mismatch: _,
        } => {
            for blob in inline_outputs {
                let is_executable = result
                    .outputs
                    .iter()
                    .find(|o| o.digest == blob.digest)
                    .is_some_and(|o| o.is_executable);
                let (digest, raw) = match tokio::task::spawn_blocking(move || {
                    decode_inline_blob(blob, MAX_INLINE_OUTPUT_FILE_BYTES)
                })
                .await
                {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        send_rustc_error(
                            &resp_tx,
                            stream_id,
                            &format!("failed decoding inline output blob: {e}"),
                            duration_ms,
                        )
                        .await;
                        return;
                    }
                    Err(e) => {
                        send_rustc_error(
                            &resp_tx,
                            stream_id,
                            &format!("decode_inline_blob task panicked: {e}"),
                            duration_ms,
                        )
                        .await;
                        return;
                    }
                };
                let _tx_guard = chunk_tx_lock.lock().await;
                if stream_rustc_output_bytes(&resp_tx, stream_id, digest, is_executable, &raw)
                    .await
                    .is_err()
                {
                    return;
                }
            }

            if !result.stdout.is_empty() {
                for chunk in result.stdout.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                            is_stderr: false,
                            data: chunk.to_vec(),
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }
            if !result.stderr.is_empty() {
                for chunk in result.stderr.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES) {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                            is_stderr: true,
                            data: chunk.to_vec(),
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }

            let _ = send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcJobDone(RustcJobDone {
                    outcome_kind: RustcOutcomeKind::Completed as i32,
                    exit_code: result.exit_code,
                    outputs: result.outputs,
                    error_or_fallback_reason: String::new(),
                    missing_native_libs: Vec::new(),
                    duration_ms,
                    dtlto_fallback,
                    dtlto_telemetry,
                }),
            )
            .await;
        }
        ExecutionOutcome::LinkFallback {
            reason,
            missing_native_libs,
        } => {
            let _ = send_resp(
                &resp_tx,
                stream_id,
                data_response::Payload::RustcJobDone(RustcJobDone {
                    outcome_kind: RustcOutcomeKind::LinkFallback as i32,
                    exit_code: 0,
                    outputs: Vec::new(),
                    error_or_fallback_reason: truncate_error(&reason),
                    missing_native_libs,
                    duration_ms,
                    dtlto_fallback: false,
                    dtlto_telemetry: None,
                }),
            )
            .await;
        }
        ExecutionOutcome::ExecutionError(reason) => {
            send_rustc_error(&resp_tx, stream_id, &reason, duration_ms).await;
        }
        ExecutionOutcome::ShardCompleted { .. } => {
            send_rustc_error(
                &resp_tx,
                stream_id,
                "unexpected ShardCompleted outcome in guest worker",
                duration_ms,
            )
            .await;
        }
    }
}

struct ClangJobTask {
    state: WorkerSharedState,
    stream_id: u64,
    req: RunClangJobRequest,
    exec_req: crate::proto::ExecuteCRequest,
    effective_max_object_bytes: u64,
    preprocessed_bytes: Vec<u8>,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
}

async fn execute_clang_job(task: ClangJobTask) {
    let ClangJobTask {
        state,
        stream_id,
        req,
        exec_req,
        effective_max_object_bytes,
        preprocessed_bytes,
        resp_tx,
        cancel_rx,
        in_flight_cancels,
    } = task;
    let _guard = MapRemoveGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let start = Instant::now();

    let Some(clang_bin) = resolve_clang_bin(&state).await else {
        send_clang_error(
            &resp_tx,
            stream_id,
            "no clang >= 19 available in guest",
            start.elapsed().as_millis() as u64,
        )
        .await;
        return;
    };

    let timeout = Duration::from_millis(req.timeout_ms);
    let outcome_res = match &state.cfg.sandbox_mode {
        WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes,
            cgroup_cpu,
            seccomp_mode,
            ..
        } => {
            run_bwrap_clang_compile_with_cgroup(
                bwrap_bin,
                &clang_bin,
                &exec_req,
                &preprocessed_bytes,
                timeout,
                *max_job_fsize_bytes,
                effective_max_object_bytes,
                cgroup_cpu,
                *seccomp_mode,
                cancel_rx,
            )
            .await
        }
        WorkerSandboxMode::None => {
            run_direct_clang_compile(
                &clang_bin,
                &exec_req,
                &preprocessed_bytes,
                timeout,
                effective_max_object_bytes,
                cancel_rx,
            )
            .await
        }
    };

    let outcome = match outcome_res {
        Ok(o) => o,
        Err(e) => {
            send_clang_error(
                &resp_tx,
                stream_id,
                &format!("{e:#}"),
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let (has_object, object_total_bytes, object_blake3) =
        if let Some(obj_bytes) = outcome.object_bytes {
            let total = obj_bytes.len() as u64;
            let digest = blake3::hash(&obj_bytes).to_hex().to_string();
            if !obj_bytes.is_empty() {
                let chunks: Vec<&[u8]> =
                    obj_bytes.chunks(DEFAULT_GUEST_BLOB_CHUNK_BYTES).collect();
                let last_idx = chunks.len() - 1;
                for (idx, chunk) in chunks.into_iter().enumerate() {
                    if !send_resp(
                        &resp_tx,
                        stream_id,
                        data_response::Payload::ClangObjectChunk(ClangObjectChunk {
                            data: chunk.to_vec(),
                            is_last: idx == last_idx,
                        }),
                    )
                    .await
                    {
                        return;
                    }
                }
            }
            (true, total, digest)
        } else {
            (false, 0, String::new())
        };

    let _ = send_resp(
        &resp_tx,
        stream_id,
        data_response::Payload::ClangJobDone(ClangJobDone {
            ok: true,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            has_object,
            object_total_bytes,
            object_blake3,
            error: String::new(),
            duration_ms: outcome.duration_ms,
        }),
    )
    .await;
}

async fn handle_query_present_blobs(
    state: &WorkerSharedState,
    stream_id: u64,
    req: crate::guest_proto::QueryPresentBlobsRequest,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    if req.blobs.len() > MAX_QUERY_BLOBS_PER_REQUEST {
        send_stream_error(
            resp_tx,
            stream_id,
            &format!(
                "QueryPresentBlobs count {} exceeds max {MAX_QUERY_BLOBS_PER_REQUEST}",
                req.blobs.len()
            ),
        )
        .await;
        return;
    }
    for blob in &req.blobs {
        if let Err(e) = CasStore::validate_digest(&blob.digest) {
            send_stream_error(resp_tx, stream_id, &format!("invalid digest: {e}")).await;
            return;
        }
    }

    let mgr = Arc::clone(&state.sandbox_mgr);
    let blobs = req.blobs;
    let res = tokio::task::spawn_blocking(move || {
        let regular_keys: Vec<CasBlobKey> = blobs
            .iter()
            .filter(|b| !b.is_tree_bundle)
            .map(|b| CasBlobKey::new(b.digest.clone(), b.is_executable))
            .collect();
        let missing_regular: HashSet<CasBlobKey> = if regular_keys.is_empty() {
            HashSet::new()
        } else {
            mgr.cas.find_missing(&regular_keys).into_iter().collect()
        };

        blobs
            .iter()
            .map(|b| {
                if b.is_tree_bundle {
                    mgr.tree_cache
                        .contains_and_touch(&b.digest, Duration::from_secs(120))
                } else {
                    !missing_regular.contains(&CasBlobKey::new(b.digest.clone(), b.is_executable))
                }
            })
            .collect::<Vec<bool>>()
    })
    .await;

    match res {
        Ok(present) => {
            let _ = send_resp(
                resp_tx,
                stream_id,
                data_response::Payload::QueryPresentBlobsResp(QueryPresentBlobsResponse {
                    present,
                }),
            )
            .await;
        }
        Err(e) => {
            send_stream_error(
                resp_tx,
                stream_id,
                &format!("QueryPresentBlobs task panicked: {e}"),
            )
            .await;
        }
    }
}

async fn handle_stage_blob_header(
    state: &WorkerSharedState,
    stream_id: u64,
    hdr: crate::guest_proto::StageBlobHeader,
    conn: &mut DataConnState,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let already_in_stage = conn.pending_stage_blobs.contains_key(&stream_id);
    if conn.is_duplicate_stream(stream_id) {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("duplicate active stream_id {stream_id} for StageBlobHeader"),
        )
        .await;
        if !already_in_stage && hdr.total_size_bytes > 0 {
            conn.pending_stage_blobs
                .insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    if conn.pending_chunk_stream_count() >= MAX_PENDING_CHUNK_STREAMS {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("pending chunk stream limit ({MAX_PENDING_CHUNK_STREAMS}) reached"),
        )
        .await;
        return;
    }

    let pending_stage_blobs = &mut conn.pending_stage_blobs;

    let Some(spec) = hdr.blob else {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            "StageBlobHeader missing blob spec".to_string(),
        )
        .await;
        if hdr.total_size_bytes > 0 {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    };

    if let Err(e) = CasStore::validate_digest(&spec.digest) {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("StageBlobHeader invalid digest: {e}"),
        )
        .await;
        if hdr.total_size_bytes > 0 {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    let max_size = if spec.is_tree_bundle {
        MAX_TREE_BUNDLE_EXTRACT_BYTES
    } else {
        state.effective_cas_max_bytes
    };
    if hdr.total_size_bytes > max_size {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!(
                "StageBlobHeader total_size_bytes {} exceeds limit {max_size}",
                hdr.total_size_bytes
            ),
        )
        .await;
        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        return;
    }

    // 0-byte framing invariant: zero chunks follow; finalize immediately.
    if hdr.total_size_bytes == 0 {
        let mgr = Arc::clone(&state.sandbox_mgr);
        let digest = spec.digest;
        let is_executable = spec.is_executable;
        let is_tree_bundle = spec.is_tree_bundle;
        let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            if is_tree_bundle {
                let _pin = mgr.tree_cache.put_bundle(
                    &digest,
                    &[],
                    Duration::from_secs(120),
                    &mgr.cas,
                )?;
            } else {
                let writer = mgr.cas.begin_write(digest, is_executable)?;
                writer.commit(Duration::from_secs(120))?;
            }
            Ok(())
        })
        .await;

        match res {
            Ok(Ok(())) => send_stage_ack(resp_tx, stream_id, true, String::new()).await,
            Ok(Err(e)) => send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await,
            Err(e) => send_stage_ack(
                resp_tx,
                stream_id,
                false,
                format!("stage 0-byte task panicked: {e}"),
            )
            .await,
        }
        return;
    }

    if spec.is_tree_bundle {
        let prealloc = usize::try_from(hdr.total_size_bytes)
            .unwrap_or(0)
            .min(1024 * 1024);
        pending_stage_blobs.insert(
            stream_id,
            PendingStageBlob::Active(Box::new(ActiveStageBlob::TreeBundle {
                digest: spec.digest,
                total_size_bytes: hdr.total_size_bytes,
                buf: Vec::with_capacity(prealloc),
            })),
        );
    } else {
        let mgr = Arc::clone(&state.sandbox_mgr);
        let digest = spec.digest;
        let is_executable = spec.is_executable;
        let res = tokio::task::spawn_blocking(move || mgr.cas.begin_write(digest, is_executable))
            .await;
        match res {
            Ok(Ok(writer)) => {
                pending_stage_blobs.insert(
                    stream_id,
                    PendingStageBlob::Active(Box::new(ActiveStageBlob::Regular {
                        writer: Some(Box::new(writer)),
                        total_size_bytes: hdr.total_size_bytes,
                        received_bytes: 0,
                    })),
                );
            }
            Ok(Err(e)) => {
                send_stage_ack(resp_tx, stream_id, false, format!("begin_write failed: {e}"))
                    .await;
                pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
            }
            Err(e) => {
                send_stage_ack(
                    resp_tx,
                    stream_id,
                    false,
                    format!("begin_write task panicked: {e}"),
                )
                .await;
                pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
            }
        }
    }
}

async fn handle_stage_blob_chunk(
    state: &WorkerSharedState,
    stream_id: u64,
    chunk: crate::guest_proto::StageBlobChunk,
    pending_stage_blobs: &mut HashMap<u64, PendingStageBlob>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let Some(entry) = pending_stage_blobs.get_mut(&stream_id) else {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!("unexpected StageBlobChunk without active StageBlobHeader for stream {stream_id}"),
        )
        .await;
        return;
    };

    if matches!(entry, PendingStageBlob::DrainingRejected) {
        if chunk.is_last {
            pending_stage_blobs.remove(&stream_id);
        }
        return;
    }

    if chunk.data.is_empty() || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
        send_stage_ack(
            resp_tx,
            stream_id,
            false,
            format!(
                "invalid StageBlobChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                chunk.data.len()
            ),
        )
        .await;
        if chunk.is_last {
            pending_stage_blobs.remove(&stream_id);
        } else {
            pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
        }
        return;
    }

    let is_last = chunk.is_last;
    match entry {
        PendingStageBlob::DrainingRejected => unreachable!(),
        PendingStageBlob::Active(active) => match active.as_mut() {
            ActiveStageBlob::Regular {
                writer,
                total_size_bytes,
                received_bytes,
            } => {
                let Some(next_received) = received_bytes.checked_add(chunk.data.len() as u64)
                else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "StageBlobChunk size overflow".into(),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                };
                if next_received > *total_size_bytes
                    || (is_last && next_received != *total_size_bytes)
                {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        format!(
                            "StageBlobChunk byte count mismatch: received {next_received}, declared {}, is_last={is_last}",
                            *total_size_bytes
                        ),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                }
                *received_bytes = next_received;

                let Some(mut w) = writer.take() else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "internal error: missing CasWriter".to_string(),
                    )
                    .await;
                    pending_stage_blobs.remove(&stream_id);
                    return;
                };

                let data = chunk.data;
                let res = tokio::task::spawn_blocking(
                    move || -> anyhow::Result<Option<Box<CasWriter>>> {
                        w.write_chunk(&data)?;
                        if is_last {
                            w.commit(Duration::from_secs(120))?;
                            Ok(None)
                        } else {
                            Ok(Some(w))
                        }
                    },
                )
                .await;

                match res {
                    Ok(Ok(Some(w_back))) => {
                        if let Some(PendingStageBlob::Active(active)) =
                            pending_stage_blobs.get_mut(&stream_id)
                            && let ActiveStageBlob::Regular { writer, .. } = active.as_mut()
                        {
                            *writer = Some(w_back);
                        }
                    }
                    Ok(Ok(None)) => {
                        pending_stage_blobs.remove(&stream_id);
                        send_stage_ack(resp_tx, stream_id, true, String::new()).await;
                    }
                    Ok(Err(e)) => {
                        send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await;
                        if is_last {
                            pending_stage_blobs.remove(&stream_id);
                        } else {
                            pending_stage_blobs
                                .insert(stream_id, PendingStageBlob::DrainingRejected);
                        }
                    }
                    Err(e) => {
                        send_stage_ack(
                            resp_tx,
                            stream_id,
                            false,
                            format!("stage write/commit task panicked: {e}"),
                        )
                        .await;
                        if is_last {
                            pending_stage_blobs.remove(&stream_id);
                        } else {
                            pending_stage_blobs
                                .insert(stream_id, PendingStageBlob::DrainingRejected);
                        }
                    }
                }
            }
            ActiveStageBlob::TreeBundle {
                total_size_bytes,
                buf,
                ..
            } => {
                let Some(next_received) = (buf.len() as u64).checked_add(chunk.data.len() as u64)
                else {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        "TreeBundle size overflow".to_string(),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                };
                if next_received > *total_size_bytes
                    || (is_last && next_received != *total_size_bytes)
                {
                    send_stage_ack(
                        resp_tx,
                        stream_id,
                        false,
                        format!(
                            "TreeBundle chunk byte count mismatch: received {next_received}, declared {}, is_last={is_last}",
                            *total_size_bytes
                        ),
                    )
                    .await;
                    if is_last {
                        pending_stage_blobs.remove(&stream_id);
                    } else {
                        pending_stage_blobs.insert(stream_id, PendingStageBlob::DrainingRejected);
                    }
                    return;
                }
                buf.extend_from_slice(&chunk.data);

                if is_last {
                    let Some(PendingStageBlob::Active(active)) =
                        pending_stage_blobs.remove(&stream_id)
                    else {
                        return;
                    };
                    let ActiveStageBlob::TreeBundle { digest, buf, .. } = *active else {
                        return;
                    };
                    let mgr = Arc::clone(&state.sandbox_mgr);
                    let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                        let _pin = mgr.tree_cache.put_bundle(
                            &digest,
                            &buf,
                            Duration::from_secs(120),
                            &mgr.cas,
                        )?;
                        Ok(())
                    })
                    .await;

                    match res {
                        Ok(Ok(())) => send_stage_ack(resp_tx, stream_id, true, String::new()).await,
                        Ok(Err(e)) => {
                            send_stage_ack(resp_tx, stream_id, false, format!("{e:#}")).await
                        }
                        Err(e) => {
                            send_stage_ack(
                                resp_tx,
                                stream_id,
                                false,
                                format!("put_bundle task panicked: {e}"),
                            )
                            .await
                        }
                    }
                }
            }
        },
    }
}

async fn handle_run_clang_job(
    stream_id: u64,
    req: RunClangJobRequest,
    conn: &mut DataConnState,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let already_in_clang = conn.pending_clang_inputs.contains_key(&stream_id);
    if conn.is_duplicate_stream(stream_id) {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!("duplicate active stream_id {stream_id} for RunClangJob"),
            0,
        )
        .await;
        if !already_in_clang && req.preprocessed_total_bytes > 0 {
            conn.pending_clang_inputs
                .insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    if conn.pending_chunk_stream_count() >= MAX_PENDING_CHUNK_STREAMS {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!("pending chunk stream limit ({MAX_PENDING_CHUNK_STREAMS}) reached"),
            0,
        )
        .await;
        return;
    }

    let pending_clang_inputs = &mut conn.pending_clang_inputs;

    let validate_res: Result<(crate::proto::ExecuteCRequest, u64), String> = (|| {
        if req.job_id.is_empty() {
            return Err("RunClangJob job_id must not be empty".to_string());
        }
        if req.timeout_ms == 0 {
            return Err("RunClangJob timeout_ms must be > 0".to_string());
        }
        let Some(exec_req) = req.request.clone() else {
            return Err("RunClangJob missing ExecuteCRequest".to_string());
        };
        validate_execute_c_request(&exec_req)?;
        if req.preprocessed_total_bytes == 0
            || req.preprocessed_total_bytes > MAX_REMOTE_C_PREPROCESSED_BYTES
        {
            return Err(format!(
                "RunClangJob preprocessed_total_bytes ({}) must be in 1..={MAX_REMOTE_C_PREPROCESSED_BYTES}",
                req.preprocessed_total_bytes
            ));
        }
        if req.preprocessed_total_bytes != exec_req.preprocessed_size_bytes {
            return Err(format!(
                "RunClangJob preprocessed_total_bytes ({}) != request.preprocessed_size_bytes ({})",
                req.preprocessed_total_bytes, exec_req.preprocessed_size_bytes
            ));
        }
        let effective_max_object_bytes = if req.max_object_bytes == 0 {
            MAX_REMOTE_C_OBJECT_BYTES
        } else {
            req.max_object_bytes.min(MAX_REMOTE_C_OBJECT_BYTES)
        };
        Ok((exec_req, effective_max_object_bytes))
    })();

    match validate_res {
        Ok((exec_req, effective_max_object_bytes)) => {
            let prealloc = usize::try_from(req.preprocessed_total_bytes)
                .unwrap_or(0)
                .min(1024 * 1024);
            pending_clang_inputs.insert(
                stream_id,
                PendingClangInput::Active(Box::new(ActiveClangInput {
                    req,
                    exec_req,
                    effective_max_object_bytes,
                    buf: Vec::with_capacity(prealloc),
                })),
            );
        }
        Err(err) => {
            send_clang_error(resp_tx, stream_id, &err, 0).await;
            if req.preprocessed_total_bytes > 0 {
                pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
            }
        }
    }
}

async fn handle_run_clang_input_chunk(
    state: &WorkerSharedState,
    stream_id: u64,
    chunk: crate::guest_proto::RunClangInputChunk,
    pending_clang_inputs: &mut HashMap<u64, PendingClangInput>,
    in_flight_cancels: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let Some(entry) = pending_clang_inputs.get_mut(&stream_id) else {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "unexpected RunClangInputChunk without active RunClangJob for stream {stream_id}"
            ),
            0,
        )
        .await;
        return;
    };

    if matches!(entry, PendingClangInput::DrainingRejected) {
        if chunk.is_last {
            pending_clang_inputs.remove(&stream_id);
        }
        return;
    }

    let is_last = chunk.is_last;
    if chunk.data.is_empty() || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "invalid RunClangInputChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                chunk.data.len()
            ),
            0,
        )
        .await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    let PendingClangInput::Active(active) = entry else {
        unreachable!();
    };
    let req = &active.req;
    let buf = &mut active.buf;
    let Some(next_len) = (buf.len() as u64).checked_add(chunk.data.len() as u64) else {
        send_clang_error(resp_tx, stream_id, "RunClangInputChunk size overflow", 0).await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    };
    if next_len > req.preprocessed_total_bytes
        || (is_last && next_len != req.preprocessed_total_bytes)
    {
        send_clang_error(
            resp_tx,
            stream_id,
            &format!(
                "RunClangInputChunk byte count mismatch: received {next_len}, declared {}, is_last={is_last}",
                req.preprocessed_total_bytes
            ),
            0,
        )
        .await;
        if is_last {
            pending_clang_inputs.remove(&stream_id);
        } else {
            pending_clang_inputs.insert(stream_id, PendingClangInput::DrainingRejected);
        }
        return;
    }

    buf.extend_from_slice(&chunk.data);

    if is_last {
        let Some(PendingClangInput::Active(active)) = pending_clang_inputs.remove(&stream_id)
        else {
            return;
        };
        let ActiveClangInput {
            req,
            exec_req,
            effective_max_object_bytes,
            buf,
        } = *active;

        let actual_digest = blake3::hash(&buf).to_hex().to_string();
        if actual_digest != exec_req.preprocessed_digest {
            send_clang_error(
                resp_tx,
                stream_id,
                &format!(
                    "preprocessed input digest mismatch: expected {}, got {actual_digest}",
                    exec_req.preprocessed_digest
                ),
                0,
            )
            .await;
            return;
        }

        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut guard = in_flight_cancels.lock().unwrap();
            guard.insert(stream_id, cancel_tx);
        }
        let state_c = state.clone();
        let resp_tx_c = resp_tx.clone();
        let cancels_c = Arc::clone(in_flight_cancels);
        tokio::spawn(async move {
            execute_clang_job(ClangJobTask {
                state: state_c,
                stream_id,
                req,
                exec_req,
                effective_max_object_bytes,
                preprocessed_bytes: buf,
                resp_tx: resp_tx_c,
                cancel_rx,
                in_flight_cancels: cancels_c,
            })
            .await;
        });
    }
}

struct BitcodeCguJobTask {
    state: WorkerSharedState,
    stream_id: u64,
    req: RunBitcodeCguJobRequest,
    codegen_spec: BitcodeCodeGenSpec,
    llvm_lib_path: PathBuf,
    bc_bytes: Vec<u8>,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
}

async fn execute_bitcode_cgu_job(task: BitcodeCguJobTask) {
    let BitcodeCguJobTask {
        state,
        stream_id,
        req,
        codegen_spec,
        llvm_lib_path,
        bc_bytes,
        resp_tx,
        cancel_rx,
        in_flight_cancels,
    } = task;
    let _guard = MapRemoveGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let start = Instant::now();

    let timeout = Duration::from_millis(req.timeout_ms);
    let target_triple_opt = (!req.target_triple.is_empty()).then_some(req.target_triple.as_str());
    let sandbox_mode = &state.cfg.sandbox_mode;
    let expected_digest = req.bc_digest.clone();

    let work_fut = async {
        let bc_bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let actual_digest = blake3::hash(&bc_bytes).to_hex().to_string();
            anyhow::ensure!(
                actual_digest == expected_digest,
                "bitcode input digest mismatch: expected {expected_digest}, got {actual_digest}"
            );
            anyhow::ensure!(
                is_llvm_bitcode_bytes(&bc_bytes),
                "input payload is not valid LLVM bitcode"
            );
            Ok(bc_bytes)
        })
        .await
        .map_err(|e| anyhow::anyhow!("bitcode input verification task panicked: {e}"))??;

        compile_bc_to_obj_in_sandbox(
            sandbox_mode,
            llvm_lib_path,
            bc_bytes,
            codegen_spec,
            timeout,
            target_triple_opt,
        )
        .await
    };

    let obj_bytes = tokio::select! {
        biased;
        _ = recv_cancel(cancel_rx) => {
            send_bitcode_error(
                &resp_tx,
                stream_id,
                "cancelled",
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        res = work_fut => match res {
            Ok(bytes) => bytes,
            Err(e) => {
                send_bitcode_error(
                    &resp_tx,
                    stream_id,
                    &format!("{e:#}"),
                    start.elapsed().as_millis() as u64,
                )
                .await;
                return;
            }
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if obj_bytes.is_empty() || obj_bytes.len() > MAX_BITCODE_OBJECT_BYTES {
        send_bitcode_error(
            &resp_tx,
            stream_id,
            &format!(
                "compiled bitcode object size {} outside 1..={MAX_BITCODE_OBJECT_BYTES}",
                obj_bytes.len()
            ),
            duration_ms,
        )
        .await;
        return;
    }

    let obj_raw_size = obj_bytes.len() as u64;
    let (obj_digest, obj_bytes) = match tokio::task::spawn_blocking(move || {
        let digest = blake3::hash(&obj_bytes).to_hex().to_string();
        (digest, obj_bytes)
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            send_bitcode_error(
                &resp_tx,
                stream_id,
                &format!("bitcode object digest task panicked: {e}"),
                duration_ms,
            )
            .await;
            return;
        }
    };

    if send_chunked_payload(&resp_tx, stream_id, &obj_bytes, |data, is_last| {
        data_response::Payload::BitcodeCguObjectChunk(BitcodeCguObjectChunk { data, is_last })
    })
    .await
    .is_err()
    {
        return;
    }

    let _ = send_resp(
        &resp_tx,
        stream_id,
        data_response::Payload::BitcodeCguJobDone(BitcodeCguJobDone {
            ok: true,
            error: String::new(),
            obj_digest,
            obj_raw_size,
            duration_ms,
        }),
    )
    .await;
}

async fn handle_run_bitcode_cgu_job(
    state: &WorkerSharedState,
    stream_id: u64,
    req: RunBitcodeCguJobRequest,
    conn: &mut DataConnState,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let already_in_bitcode = conn.pending_bitcode_inputs.contains_key(&stream_id);
    if conn.is_duplicate_stream(stream_id) {
        send_bitcode_error(
            resp_tx,
            stream_id,
            &format!("duplicate active stream_id {stream_id} for RunBitcodeCguJob"),
            0,
        )
        .await;
        if !already_in_bitcode && req.bc_raw_size > 0 {
            conn.pending_bitcode_inputs
                .insert(stream_id, PendingBitcodeInput::DrainingRejected);
        }
        return;
    }

    if conn.pending_chunk_stream_count() >= MAX_PENDING_CHUNK_STREAMS {
        send_bitcode_error(
            resp_tx,
            stream_id,
            &format!("pending chunk stream limit ({MAX_PENDING_CHUNK_STREAMS}) reached"),
            0,
        )
        .await;
        return;
    }

    let pending_bitcode_inputs = &mut conn.pending_bitcode_inputs;

    let sync_validate: Result<(BitcodeCodeGenSpec, PathBuf), String> = (|| {
        if req.task_id.is_empty() {
            return Err("RunBitcodeCguJob task_id must not be empty".to_string());
        }
        if req.parent_job_id.is_empty() {
            return Err("RunBitcodeCguJob parent_job_id must not be empty".to_string());
        }
        if !validate_bitcode_cgu_id(&req.cgu_id) {
            return Err(format!("invalid RunBitcodeCguJob cgu_id {:?}", req.cgu_id));
        }
        if req.timeout_ms == 0 {
            return Err("RunBitcodeCguJob timeout_ms must be > 0".to_string());
        }
        if req.bc_raw_size == 0 || req.bc_raw_size > MAX_BITCODE_INPUT_BYTES as u64 {
            return Err(format!(
                "RunBitcodeCguJob bc_raw_size ({}) must be in 1..={MAX_BITCODE_INPUT_BYTES}",
                req.bc_raw_size
            ));
        }
        if let Err(e) = CasStore::validate_digest(&req.bc_digest) {
            return Err(format!("RunBitcodeCguJob invalid bc_digest: {e}"));
        }
        if req.target_triple.contains('\0') {
            return Err("RunBitcodeCguJob target_triple contains NUL byte".to_string());
        }
        let Some(cg_proto) = req.codegen_spec.as_ref() else {
            return Err("RunBitcodeCguJob missing codegen_spec".to_string());
        };
        let codegen_spec = BitcodeCodeGenSpec::try_from_proto(cg_proto)
            .map_err(|e| format!("RunBitcodeCguJob invalid codegen_spec: {e}"))?;
        let sysroot = resolve_toolchain_sysroot(
            &state.cfg,
            req.toolchain_slot,
            &req.toolchain_dir_override,
        )?;
        Ok((codegen_spec, sysroot))
    })();

    let (codegen_spec, sysroot) = match sync_validate {
        Ok(v) => v,
        Err(err) => {
            send_bitcode_error(resp_tx, stream_id, &err, 0).await;
            if req.bc_raw_size > 0 {
                pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
            }
            return;
        }
    };

    let sysroot_c = sysroot.clone();
    let llvm_lib_path = match tokio::task::spawn_blocking(move || {
        find_llvm_lib_path_for_toolchain(&sysroot_c)
    })
    .await
    {
        Ok(Some(p)) => p,
        Ok(None) => {
            send_bitcode_error(
                resp_tx,
                stream_id,
                &format!(
                    "libLLVM.so not found in toolchain sysroot {}",
                    sysroot.display()
                ),
                0,
            )
            .await;
            pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
            return;
        }
        Err(e) => {
            send_bitcode_error(
                resp_tx,
                stream_id,
                &format!("libLLVM.so lookup task panicked: {e}"),
                0,
            )
            .await;
            pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
            return;
        }
    };

    let prealloc =
        usize::try_from(req.bc_raw_size.min(MAX_BITCODE_IN_MEMORY_BYTES as u64)).unwrap_or(0);
    pending_bitcode_inputs.insert(
        stream_id,
        PendingBitcodeInput::Active(Box::new(ActiveBitcodeInput {
            req,
            codegen_spec,
            llvm_lib_path,
            buf: Vec::with_capacity(prealloc),
        })),
    );
}

async fn handle_run_bitcode_cgu_input_chunk(
    state: &WorkerSharedState,
    stream_id: u64,
    chunk: RunBitcodeCguInputChunk,
    pending_bitcode_inputs: &mut HashMap<u64, PendingBitcodeInput>,
    in_flight_cancels: &Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    let Some(entry) = pending_bitcode_inputs.get_mut(&stream_id) else {
        send_bitcode_error(
            resp_tx,
            stream_id,
            &format!(
                "unexpected RunBitcodeCguInputChunk without active RunBitcodeCguJob for stream {stream_id}"
            ),
            0,
        )
        .await;
        return;
    };

    if matches!(entry, PendingBitcodeInput::DrainingRejected) {
        if chunk.is_last {
            pending_bitcode_inputs.remove(&stream_id);
        }
        return;
    }

    let is_last = chunk.is_last;
    if chunk.data.is_empty() || chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
        send_bitcode_error(
            resp_tx,
            stream_id,
            &format!(
                "invalid RunBitcodeCguInputChunk size {} (expected 1..={DEFAULT_GUEST_BLOB_CHUNK_BYTES})",
                chunk.data.len()
            ),
            0,
        )
        .await;
        if is_last {
            pending_bitcode_inputs.remove(&stream_id);
        } else {
            pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
        }
        return;
    }

    let PendingBitcodeInput::Active(active) = entry else {
        unreachable!();
    };
    let req = &active.req;
    let buf = &mut active.buf;
    let Some(next_len) = (buf.len() as u64).checked_add(chunk.data.len() as u64) else {
        send_bitcode_error(resp_tx, stream_id, "RunBitcodeCguInputChunk size overflow", 0)
            .await;
        if is_last {
            pending_bitcode_inputs.remove(&stream_id);
        } else {
            pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
        }
        return;
    };
    if next_len > req.bc_raw_size || (is_last && next_len != req.bc_raw_size) {
        send_bitcode_error(
            resp_tx,
            stream_id,
            &format!(
                "RunBitcodeCguInputChunk byte count mismatch: received {next_len}, declared {}, is_last={is_last}",
                req.bc_raw_size
            ),
            0,
        )
        .await;
        if is_last {
            pending_bitcode_inputs.remove(&stream_id);
        } else {
            pending_bitcode_inputs.insert(stream_id, PendingBitcodeInput::DrainingRejected);
        }
        return;
    }

    buf.extend_from_slice(&chunk.data);

    if is_last {
        let Some(PendingBitcodeInput::Active(active)) = pending_bitcode_inputs.remove(&stream_id)
        else {
            return;
        };
        let ActiveBitcodeInput {
            req,
            codegen_spec,
            llvm_lib_path,
            buf,
        } = *active;

        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut guard = in_flight_cancels.lock().unwrap();
            guard.insert(stream_id, cancel_tx);
        }
        let state_c = state.clone();
        let resp_tx_c = resp_tx.clone();
        let cancels_c = Arc::clone(in_flight_cancels);
        tokio::spawn(async move {
            execute_bitcode_cgu_job(BitcodeCguJobTask {
                state: state_c,
                stream_id,
                req,
                codegen_spec,
                llvm_lib_path,
                bc_bytes: buf,
                resp_tx: resp_tx_c,
                cancel_rx,
                in_flight_cancels: cancels_c,
            })
            .await;
        });
    }
}

struct DtltoBackendJobTask {
    state: WorkerSharedState,
    stream_id: u64,
    req: RunDtltoBackendJobRequest,
    resp_tx: mpsc::Sender<DataResponse>,
    cancel_rx: oneshot::Receiver<()>,
    in_flight_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
}

async fn execute_dtlto_backend_job(task: DtltoBackendJobTask) {
    let DtltoBackendJobTask {
        state,
        stream_id,
        req,
        resp_tx,
        cancel_rx,
        in_flight_cancels,
    } = task;
    let mut cancel_rx = Some(cancel_rx);
    let _guard = MapRemoveGuard {
        stream_id,
        map: in_flight_cancels,
    };
    let start = Instant::now();

    let proto_task = crate::proto::ThinLtoBackendTask {
        task_id: req.task_id.clone(),
        batch_id: req.batch_id.clone(),
        parent_job_id: req.parent_job_id.clone(),
        job_index: 0,
        llvm_major: req.llvm_major,
        target_triple: req.target_triple.clone(),
        common_backend_args: req.common_backend_args.clone(),
        primary_bc_name: req.primary_bc_name.clone(),
        primary_bc_digest: req.primary_bc_digest.clone(),
        index_bc_name: req.index_bc_name.clone(),
        index_bc_digest: req.index_bc_digest.clone(),
        imports: req.imports.clone(),
        tenant_id: String::new(),
        min_memory_bytes: req.min_memory_bytes,
        s3_download_plans: Vec::new(),
        dwo_file_name: String::new(),
    };
    let validated_common_args =
        match crate::dtlto_validate::validate_dtlto_backend_task(&proto_task) {
            Ok(args) => args,
            Err(err) => {
                send_dtlto_backend_error(
                    &resp_tx,
                    stream_id,
                    &format!("invalid ThinLtoBackendTask: {err}"),
                    false,
                    0,
                    start.elapsed().as_millis() as u64,
                )
                .await;
                return;
            }
        };

    let (bwrap_bin, max_job_fsize_bytes, cgroup_cpu, seccomp_mode) = match &state.cfg.sandbox_mode
    {
        WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes,
            cgroup_cpu,
            seccomp_mode,
            ..
        } => (bwrap_bin, *max_job_fsize_bytes, cgroup_cpu, *seccomp_mode),
        WorkerSandboxMode::None => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                "DTLTO backend execution requires linux-ns sandbox mode",
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let clang_bin_opt = tokio::select! {
        biased;
        _ = recv_cancel_opt(&mut cancel_rx) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                "cancelled",
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        res = resolve_dtlto_clang_bin(&state, req.llvm_major, &req.target_triple) => res,
    };
    let Some(clang_bin) = clang_bin_opt else {
        send_dtlto_backend_error(
            &resp_tx,
            stream_id,
            &format!(
                "no DTLTO clang-{} backend supporting target {}",
                req.llvm_major, req.target_triple
            ),
            false,
            0,
            start.elapsed().as_millis() as u64,
        )
        .await;
        return;
    };

    let timeout = Duration::from_secs(
        req.timeout_secs
            .clamp(1, crate::dtlto_validate::DTLTO_TASK_TIMEOUT_SECS),
    );
    let pin_grace = timeout.saturating_add(Duration::from_secs(30));

    let mut unique_digests = BTreeSet::new();
    unique_digests.insert(req.primary_bc_digest.clone());
    unique_digests.insert(req.index_bc_digest.clone());
    for imp in &req.imports {
        unique_digests.insert(imp.digest.clone());
    }

    let mut stage_entries = Vec::with_capacity(2 + req.imports.len());
    stage_entries.push((req.primary_bc_name.clone(), req.primary_bc_digest.clone()));
    stage_entries.push((req.index_bc_name.clone(), req.index_bc_digest.clone()));
    for imp in &req.imports {
        stage_entries.push((imp.name.clone(), imp.digest.clone()));
    }

    let sandbox_mgr_c = Arc::clone(&state.sandbox_mgr);
    let stage_fut = tokio::task::spawn_blocking(
        move || -> Result<(Vec<crate::cas::PinGuard>, tempfile::TempDir), String> {
            let mut pins = Vec::with_capacity(unique_digests.len());
            for digest in unique_digests {
                let key = CasBlobKey::new(&digest, false);
                let pin = sandbox_mgr_c
                    .cas
                    .pin(&key, pin_grace)
                    .map_err(|_| format!("missing staged blob: {digest}"))?;
                pins.push(pin);
            }

            let stage_dir = tempfile::Builder::new()
                .prefix("dtlto-stage-")
                .tempdir_in(&sandbox_mgr_c.work_dir)
                .map_err(|e| {
                    format!(
                        "failed creating DTLTO stage_dir in {}: {e}",
                        sandbox_mgr_c.work_dir.display()
                    )
                })?;

            let mut staged: HashMap<String, String> = HashMap::with_capacity(stage_entries.len());
            for (name, digest) in stage_entries {
                if let Some(prev) = staged.get(&name) {
                    if prev != &digest {
                        return Err(format!(
                            "DTLTO stage filename collision on {name:?}: {prev} vs {digest}"
                        ));
                    }
                    continue;
                }
                let key = CasBlobKey::new(&digest, false);
                let src = sandbox_mgr_c.cas.blob_path(&key).map_err(|e| {
                    format!("missing CAS blob path for DTLTO input {digest}: {e}")
                })?;
                let dst = stage_dir.path().join(&name);
                match std::fs::hard_link(&src, &dst) {
                    Ok(()) => {}
                    #[cfg(unix)]
                    Err(err) if err.raw_os_error() == Some(libc::EXDEV) => {
                        std::fs::copy(&src, &dst).map_err(|e| {
                            format!(
                                "failed copying DTLTO input {} to {}: {e}",
                                src.display(),
                                dst.display()
                            )
                        })?;
                    }
                    Err(err) => {
                        return Err(format!(
                            "failed hardlinking DTLTO input {} to {}: {err}",
                            src.display(),
                            dst.display()
                        ));
                    }
                }
                staged.insert(name, digest);
            }
            Ok((pins, stage_dir))
        },
    );
    tokio::pin!(stage_fut);

    let stage_res = tokio::select! {
        biased;
        _ = recv_cancel_opt(&mut cancel_rx) => {
            if let Ok(Ok((pins, stage_dir))) = stage_fut.await {
                let _ = tokio::task::spawn_blocking(move || drop(stage_dir)).await;
                drop(pins);
            }
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                "cancelled",
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        res = &mut stage_fut => res,
    };

    let (pins, stage_dir) = match stage_res {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                &err,
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        Err(err) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                &format!("DTLTO input staging task panicked: {err}"),
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    let compile_res = {
        let (exec_cancel_tx, exec_cancel_rx) = oneshot::channel();
        let compile_fut = run_bwrap_dtlto_compile_with_cgroup(
            bwrap_bin,
            max_job_fsize_bytes,
            &clang_bin,
            stage_dir.path(),
            &req.primary_bc_name,
            &req.index_bc_name,
            &req.target_triple,
            &validated_common_args,
            None,
            req.min_memory_bytes,
            timeout,
            cgroup_cpu,
            seccomp_mode,
            exec_cancel_rx,
        );
        tokio::pin!(compile_fut);
        tokio::select! {
            biased;
            _ = recv_cancel_opt(&mut cancel_rx) => {
                let _ = exec_cancel_tx.send(());
                let _ = compile_fut.await;
                Err(BwrapDtltoError::Cancelled)
            }
            res = &mut compile_fut => res,
        }
    };

    let _ = tokio::task::spawn_blocking(move || drop(stage_dir)).await;
    drop(pins);

    let out = match compile_res {
        Ok(out) => out,
        Err(BwrapDtltoError::OomKilled {
            limit_bytes,
            stderr,
        }) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                &stderr,
                true,
                limit_bytes,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        Err(BwrapDtltoError::Cancelled) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                "cancelled",
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        Err(BwrapDtltoError::Failed(err)) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                &format!("{err:#}"),
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
    };

    if out.obj_bytes.is_empty() || out.obj_bytes.len() > MAX_BITCODE_OBJECT_BYTES {
        send_dtlto_backend_error(
            &resp_tx,
            stream_id,
            &format!(
                "compiled DTLTO object size {} outside 1..={MAX_BITCODE_OBJECT_BYTES}",
                out.obj_bytes.len()
            ),
            false,
            0,
            out.duration_ms,
        )
        .await;
        return;
    }

    let obj_raw_size = out.obj_bytes.len() as u64;
    let duration_ms = out.duration_ms;
    let obj_bytes_in = out.obj_bytes;
    let hash_fut = tokio::task::spawn_blocking(move || {
        let digest = blake3::hash(&obj_bytes_in).to_hex().to_string();
        (digest, obj_bytes_in)
    });
    tokio::pin!(hash_fut);

    let (obj_digest, obj_bytes) = tokio::select! {
        biased;
        _ = recv_cancel_opt(&mut cancel_rx) => {
            send_dtlto_backend_error(
                &resp_tx,
                stream_id,
                "cancelled",
                false,
                0,
                start.elapsed().as_millis() as u64,
            )
            .await;
            return;
        }
        res = &mut hash_fut => match res {
            Ok(v) => v,
            Err(err) => {
                send_dtlto_backend_error(
                    &resp_tx,
                    stream_id,
                    &format!("DTLTO object digest task panicked: {err}"),
                    false,
                    0,
                    duration_ms,
                )
                .await;
                return;
            }
        }
    };

    if send_chunked_payload(&resp_tx, stream_id, &obj_bytes, |data, is_last| {
        data_response::Payload::DtltoBackendObjectChunk(DtltoBackendObjectChunk { data, is_last })
    })
    .await
    .is_err()
    {
        return;
    }

    let _ = send_resp(
        &resp_tx,
        stream_id,
        data_response::Payload::DtltoBackendJobDone(DtltoBackendJobDone {
            ok: true,
            obj_digest,
            obj_raw_size,
            error: String::new(),
            duration_ms,
            oom_killed: false,
            oom_limit_bytes: 0,
        }),
    )
    .await;
}

async fn handle_run_dtlto_backend_job(
    state: &WorkerSharedState,
    stream_id: u64,
    req: RunDtltoBackendJobRequest,
    conn: &mut DataConnState,
    resp_tx: &mpsc::Sender<DataResponse>,
) {
    if conn.is_duplicate_stream(stream_id) {
        send_stream_error(
            resp_tx,
            stream_id,
            &format!("duplicate active stream_id {stream_id} for RunDtltoBackendJob"),
        )
        .await;
        return;
    }

    let (cancel_tx, cancel_rx) = oneshot::channel();
    {
        let mut guard = conn.in_flight_cancels.lock().unwrap();
        guard.insert(stream_id, cancel_tx);
    }
    let state_c = state.clone();
    let resp_tx_c = resp_tx.clone();
    let cancels_c = Arc::clone(&conn.in_flight_cancels);
    tokio::spawn(async move {
        execute_dtlto_backend_job(DtltoBackendJobTask {
            state: state_c,
            stream_id,
            req,
            resp_tx: resp_tx_c,
            cancel_rx,
            in_flight_cancels: cancels_c,
        })
        .await;
    });
}

fn forward_rustc_inbound(conn: &DataConnState, stream_id: u64, ev: RustcInboundEvent) {
    if let Some(tx) = conn
        .in_flight_rustc_inputs
        .lock()
        .ok()
        .and_then(|g| g.get(&stream_id).cloned())
    {
        let _ = tx.send(ev);
    }
}

async fn handle_data_connection(
    stream: crate::guest_proto::GuestStream,
    state: WorkerSharedState,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let (mut reader, mut writer) = stream.into_split();
    let (resp_tx, mut resp_rx) = mpsc::channel::<DataResponse>(128);
    let writer_task = tokio::spawn(async move {
        while let Some(resp) = resp_rx.recv().await {
            if let Err(e) = write_frame(&mut writer, &resp).await {
                tracing::debug!(error = %e, "guest worker response write failed");
                break;
            }
        }
    });

    let mut conn = DataConnState::new();

    let mut should_shutdown = false;
    loop {
        let frame = tokio::select! {
            _ = &mut *shutdown_rx => {
                should_shutdown = true;
                break;
            }
            res = read_frame::<_, DataRequest>(&mut reader) => res,
        };
        let req = match frame {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "guest worker data frame read error; closing connection");
                break;
            }
        };

        let stream_id = req.stream_id;
        if stream_id == 0 {
            send_stream_error(&resp_tx, 0, "stream_id must be non-zero").await;
            continue;
        }
        let Some(payload) = req.payload else {
            send_stream_error(&resp_tx, stream_id, "missing DataRequest payload").await;
            continue;
        };

        match payload {
            data_request::Payload::QueryPresentBlobs(query_req) => {
                handle_query_present_blobs(&state, stream_id, query_req, &resp_tx).await;
            }
            data_request::Payload::StageBlobHeader(hdr) => {
                handle_stage_blob_header(&state, stream_id, hdr, &mut conn, &resp_tx).await;
            }
            data_request::Payload::StageBlobChunk(chunk) => {
                handle_stage_blob_chunk(
                    &state,
                    stream_id,
                    chunk,
                    &mut conn.pending_stage_blobs,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::RunRustcJob(rustc_req) => {
                if conn.is_duplicate_stream(stream_id) {
                    send_rustc_error(
                        &resp_tx,
                        stream_id,
                        &format!("duplicate active stream_id {stream_id} for RunRustcJob"),
                        0,
                    )
                    .await;
                    continue;
                }
                let (cancel_tx, cancel_rx) = oneshot::channel();
                let (rustc_in_tx, rustc_in_rx) = mpsc::unbounded_channel::<RustcInboundEvent>();
                {
                    let mut guard = conn.in_flight_cancels.lock().unwrap();
                    guard.insert(stream_id, cancel_tx);
                }
                {
                    let mut guard = conn.in_flight_rustc_inputs.lock().unwrap();
                    guard.insert(stream_id, rustc_in_tx);
                }
                let state_c = state.clone();
                let resp_tx_c = resp_tx.clone();
                let cancels_c = Arc::clone(&conn.in_flight_cancels);
                let rustc_inputs_c = Arc::clone(&conn.in_flight_rustc_inputs);
                tokio::spawn(async move {
                    execute_rustc_job(
                        state_c,
                        stream_id,
                        rustc_req,
                        resp_tx_c,
                        cancel_rx,
                        cancels_c,
                        rustc_in_rx,
                        rustc_inputs_c,
                    )
                    .await;
                });
            }
            data_request::Payload::RunClangJob(clang_req) => {
                handle_run_clang_job(stream_id, clang_req, &mut conn, &resp_tx).await;
            }
            data_request::Payload::RunClangInputChunk(chunk) => {
                handle_run_clang_input_chunk(
                    &state,
                    stream_id,
                    chunk,
                    &mut conn.pending_clang_inputs,
                    &conn.in_flight_cancels,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::CancelStream(cancel_req) => {
                let target = cancel_req.target_stream_id;
                let maybe_tx = {
                    let mut guard = conn.in_flight_cancels.lock().unwrap();
                    guard.remove(&target)
                };
                if let Some(tx) = maybe_tx {
                    let _ = tx.send(());
                } else if let Some(entry) = conn.pending_clang_inputs.remove(&target) {
                    if !matches!(entry, PendingClangInput::DrainingRejected) {
                        send_clang_error(&resp_tx, target, "cancelled", 0).await;
                    }
                } else if let Some(entry) = conn.pending_bitcode_inputs.remove(&target) {
                    if !matches!(entry, PendingBitcodeInput::DrainingRejected) {
                        send_bitcode_error(&resp_tx, target, "cancelled", 0).await;
                    }
                } else {
                    conn.pending_stage_blobs.remove(&target);
                }
            }
            data_request::Payload::RustcSlotBoostGrant(grant) => {
                forward_rustc_inbound(
                    &conn,
                    stream_id,
                    RustcInboundEvent::SlotBoostGrant(grant.granted_extra_slots),
                );
            }
            data_request::Payload::RustcBitcodeCguResultHeader(hdr) => {
                forward_rustc_inbound(&conn, stream_id, RustcInboundEvent::BitcodeResultHeader(hdr));
            }
            data_request::Payload::RustcBitcodeCguResultChunk(chunk) => {
                forward_rustc_inbound(&conn, stream_id, RustcInboundEvent::BitcodeResultChunk(chunk));
            }
            data_request::Payload::RustcBitcodeResultsClosed(_) => {
                forward_rustc_inbound(&conn, stream_id, RustcInboundEvent::BitcodeResultsClosed);
            }
            data_request::Payload::RunBitcodeCguJob(bc_req) => {
                handle_run_bitcode_cgu_job(&state, stream_id, bc_req, &mut conn, &resp_tx).await;
            }
            data_request::Payload::RunBitcodeCguInputChunk(chunk) => {
                handle_run_bitcode_cgu_input_chunk(
                    &state,
                    stream_id,
                    chunk,
                    &mut conn.pending_bitcode_inputs,
                    &conn.in_flight_cancels,
                    &resp_tx,
                )
                .await;
            }
            data_request::Payload::RustcSlotParkAck(ack) => {
                forward_rustc_inbound(&conn, stream_id, RustcInboundEvent::SlotParkAck(ack.parked));
            }
            data_request::Payload::RustcSlotResumeGrant(grant) => {
                forward_rustc_inbound(
                    &conn,
                    stream_id,
                    RustcInboundEvent::SlotResumeGrant(grant.granted_slots),
                );
            }
            data_request::Payload::RustcDtltoRequestBlobs(req_blobs) => {
                forward_rustc_inbound(
                    &conn,
                    stream_id,
                    RustcInboundEvent::DtltoRequestBlobs(req_blobs),
                );
            }
            data_request::Payload::RustcDtltoResultHeader(hdr) => {
                forward_rustc_inbound(
                    &conn,
                    stream_id,
                    RustcInboundEvent::DtltoResultHeader(hdr),
                );
            }
            data_request::Payload::RustcDtltoResultChunk(chunk) => {
                forward_rustc_inbound(
                    &conn,
                    stream_id,
                    RustcInboundEvent::DtltoResultChunk(chunk),
                );
            }
            data_request::Payload::RunDtltoBackendJob(dtlto_req) => {
                handle_run_dtlto_backend_job(&state, stream_id, dtlto_req, &mut conn, &resp_tx)
                    .await;
            }
        }
    }

    // Cancel all in-flight jobs and drop all active staging writers/buffers immediately.
    {
        let mut guard = conn.in_flight_cancels.lock().unwrap();
        for (_, tx) in guard.drain() {
            let _ = tx.send(());
        }
    }
    if let Ok(mut guard) = conn.in_flight_rustc_inputs.lock() {
        guard.clear();
    }
    conn.pending_stage_blobs.clear();
    conn.pending_clang_inputs.clear();
    conn.pending_bitcode_inputs.clear();
    drop(resp_tx);
    let _ = writer_task.await;
    should_shutdown
}

pub async fn run_guest_worker_server(
    cfg: GuestWorkerConfig,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let effective_cas_max_bytes = if cfg.scratch_cas_max_bytes == 0 {
        DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES
    } else {
        cfg.scratch_cas_max_bytes
    };

    let cas_dir = cfg.scratch_dir.join("cas");
    let work_dir = cfg.scratch_dir.join("work");
    let tmp_dir = cfg.scratch_dir.join("tmp");
    std::fs::create_dir_all(&cas_dir)
        .with_context(|| format!("failed creating {}", cas_dir.display()))?;
    std::fs::create_dir_all(&work_dir)
        .with_context(|| format!("failed creating {}", work_dir.display()))?;
    std::fs::create_dir_all(&tmp_dir)
        .with_context(|| format!("failed creating {}", tmp_dir.display()))?;

    let sandbox_mgr = Arc::new(SandboxManager::new(
        cas_dir,
        work_dir,
        effective_cas_max_bytes,
        false,
    )?);
    let worker_glibc = tokio::task::spawn_blocking(detect_glibc_version)
        .await
        .unwrap_or(None);
    let listener = GuestListener::bind(&cfg.listen)?;

    #[cfg(unix)]
    if let Some(fd) = cfg.ready_fd {
        use std::io::Write as _;
        use std::os::fd::FromRawFd;
        // SAFETY: `ready_fd` is owned exclusively by this worker process to signal readiness.
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        f.write_all(b"READY\n")
            .context("failed writing READY\\n to readiness pipe")?;
        f.flush()
            .context("failed flushing readiness pipe")?;
        drop(f);
    }

    let state = WorkerSharedState {
        cfg: Arc::new(cfg),
        sandbox_mgr,
        effective_cas_max_bytes,
        worker_glibc,
        clang_bin_cell: Arc::new(OnceCell::new()),
        dsymutil_bin_cell: Arc::new(OnceCell::new()),
        llvm_ar_bin_cell: Arc::new(OnceCell::new()),
        dtlto_clangs_cell: Arc::new(OnceCell::new()),
    };

    loop {
        let stream = tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "guest worker listener accept failed");
                        continue;
                    }
                }
            }
        };

        if handle_data_connection(stream, state.clone(), &mut shutdown_rx).await {
            break;
        }
    }

    Ok(())
}

/// Validates `--sandbox-mode` for in-guest processes (`shardc-guest-init` and
/// `__internal-guest-worker`), accepting only `"linux-ns"` and `"none"` and failing closed on
/// `"kvm-microvm"` or unknown values.
pub(crate) fn parse_guest_sandbox_mode(mode: &str) -> anyhow::Result<String> {
    let normalized = mode.trim().to_ascii_lowercase();
    match normalized.as_str() {
        crate::config::SANDBOX_MODE_LINUX_NS => Ok(crate::config::SANDBOX_MODE_LINUX_NS.to_string()),
        crate::config::SANDBOX_MODE_NONE => Ok(crate::config::SANDBOX_MODE_NONE.to_string()),
        crate::config::SANDBOX_MODE_KVM_MICROVM => anyhow::bail!(
            "unsupported guest --sandbox-mode {mode:?}: \"kvm-microvm\" is a host-level mode; guest supports only \"linux-ns\" or \"none\""
        ),
        _ => anyhow::bail!(
            "invalid guest --sandbox-mode {mode:?}: expected \"linux-ns\" or \"none\""
        ),
    }
}

/// CLI entry for `shardc __internal-guest-worker`.
pub fn run_internal_guest_worker_cli(args: &[String]) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    let mut listen_vsock: Option<u32> = None;
    #[cfg(not(target_os = "linux"))]
    let listen_vsock: Option<u32> = None;
    let mut listen_uds: Option<PathBuf> = None;
    let mut scratch_dir = PathBuf::from(GUEST_SCRATCH_MOUNT_DIR);
    let mut scratch_cas_max_bytes: u64 = DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES;
    let mut toolchain_mount_base = PathBuf::from(GUEST_TOOLCHAIN_MOUNT_BASE);
    let mut cgroup_root: Option<PathBuf> = None;
    let mut cgroup_cpu_mode: Option<String> = None;
    let mut sandbox_mode_str = crate::config::SANDBOX_MODE_LINUX_NS.to_string();
    let mut seccomp_mode_str = crate::config::SECCOMP_MODE_ENFORCE.to_string();
    let mut driver_bin: Option<PathBuf> = None;
    let mut explicit_helper_exe: Option<PathBuf> = None;
    let mut allow_toolchain_dir_override = false;
    let mut ready_fd: Option<i32> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--allow-toolchain-dir-override" => {
                allow_toolchain_dir_override = true;
                idx += 1;
            }
            flag @ ("--listen-vsock"
            | "--listen-uds"
            | "--scratch-dir"
            | "--scratch-cas-max-bytes"
            | "--toolchain-mount-base"
            | "--cgroup-root"
            | "--cgroup-cpu-mode"
            | "--sandbox-mode"
            | "--seccomp-mode"
            | "--driver-bin"
            | "--helper-exe"
            | "--ready-fd") => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))?;
                anyhow::ensure!(!val.is_empty(), "empty value for {flag}");
                match flag {
                    "--listen-vsock" => {
                        #[cfg(target_os = "linux")]
                        {
                            listen_vsock = Some(val.parse::<u32>().with_context(|| {
                                format!("invalid --listen-vsock port {val:?}")
                            })?);
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            anyhow::bail!("--listen-vsock is only supported on Linux");
                        }
                    }
                    "--listen-uds" => listen_uds = Some(PathBuf::from(val)),
                    "--scratch-dir" => scratch_dir = PathBuf::from(val),
                    "--scratch-cas-max-bytes" => {
                        scratch_cas_max_bytes = val.parse::<u64>().with_context(|| {
                            format!("invalid --scratch-cas-max-bytes {val:?}")
                        })?;
                    }
                    "--toolchain-mount-base" => toolchain_mount_base = PathBuf::from(val),
                    "--cgroup-root" => cgroup_root = Some(PathBuf::from(val)),
                    "--cgroup-cpu-mode" => {
                        cgroup_cpu_mode = Some(
                            crate::config::normalize_and_validate_cgroup_cpu_mode(val)?,
                        );
                    }
                    "--sandbox-mode" => {
                        sandbox_mode_str = parse_guest_sandbox_mode(val)?;
                    }
                    "--seccomp-mode" => {
                        seccomp_mode_str =
                            crate::config::normalize_and_validate_seccomp_mode(val)?;
                    }
                    "--driver-bin" => driver_bin = Some(PathBuf::from(val)),
                    "--helper-exe" => explicit_helper_exe = Some(PathBuf::from(val)),
                    "--ready-fd" => {
                        let parsed = val
                            .parse::<i32>()
                            .with_context(|| format!("invalid --ready-fd {val:?}"))?;
                        anyhow::ensure!(parsed >= 0, "--ready-fd must be >= 0");
                        #[cfg(unix)]
                        {
                            // Restore FD_CLOEXEC so child probe processes (`bwrap`, `getconf`,
                            // `ldd`) spawned before signaling readiness never inherit the pipe
                            // write end.
                            if unsafe { libc::fcntl(parsed, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!("failed setting FD_CLOEXEC on --ready-fd {parsed}")
                                });
                            }
                        }
                        ready_fd = Some(parsed);
                    }
                    _ => unreachable!(),
                }
                idx += 1;
            }
            other => anyhow::bail!("unknown argument for __internal-guest-worker: {other:?}"),
        }
    }

    let listen = match (listen_vsock, listen_uds) {
        #[cfg(target_os = "linux")]
        (Some(port), None) => GuestListenAddr::Vsock { port },
        (None, Some(path)) => GuestListenAddr::Unix { path },
        (Some(_), Some(_)) => anyhow::bail!("specify only one of --listen-vsock or --listen-uds"),
        (None, None) => anyhow::bail!("missing required --listen-vsock or --listen-uds"),
        #[cfg(not(target_os = "linux"))]
        (Some(_), None) => anyhow::bail!("--listen-vsock is only supported on Linux"),
    };

    if std::env::var_os("TMPDIR").is_none() {
        let tmp_dir = scratch_dir.join("tmp");
        std::fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed creating {}", tmp_dir.display()))?;
        // SAFETY: Called strictly single-threaded before constructing the Tokio runtime.
        unsafe {
            std::env::set_var("TMPDIR", &tmp_dir);
        }
    }

    let sandbox_mode = match sandbox_mode_str.as_str() {
        crate::config::SANDBOX_MODE_LINUX_NS => {
            let seccomp_mode = SeccompMode::parse(&seccomp_mode_str)?;
            let bwrap_bin =
                crate::worker::bwrap::probe_bwrap_sandbox_with_seccomp(None, seccomp_mode)?;
            let effective_cgroup_mode =
                cgroup_cpu_mode.as_deref().unwrap_or(if cgroup_root.is_some() {
                    crate::config::CGROUP_CPU_MODE_REQUIRED
                } else {
                    crate::config::CGROUP_CPU_MODE_AUTO
                });
            let cgroup_cpu = CgroupCpuController::probe_with_policy(
                effective_cgroup_mode,
                cgroup_root.as_deref(),
                CgroupResourcePolicy::default(),
            )?;
            let helper_exe = explicit_helper_exe
                .or_else(|| std::env::current_exe().ok())
                .or_else(|| {
                    let p = PathBuf::from("/usr/local/bin/shardc");
                    p.is_file().then_some(p)
                });
            WorkerSandboxMode::LinuxNs {
                bwrap_bin,
                max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                helper_exe,
                cgroup_cpu,
                seccomp_mode,
            }
        }
        crate::config::SANDBOX_MODE_NONE => WorkerSandboxMode::None,
        other => anyhow::bail!("unsupported guest sandbox mode {other:?}"),
    };

    let cfg = GuestWorkerConfig {
        listen,
        scratch_dir,
        scratch_cas_max_bytes,
        toolchain_mount_base,
        sandbox_mode,
        driver_bin,
        clang_bin: None,
        dsymutil_bin: None,
        llvm_ar_bin: None,
        allow_toolchain_dir_override,
        ready_fd,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (_shutdown_tx, shutdown_rx) = oneshot::channel();
    rt.block_on(run_guest_worker_server(cfg, shutdown_rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_proto::{
        BlobKeySpec, CancelStreamRequest, QueryPresentBlobsRequest, StageBlobChunk, StageBlobHeader,
    };
    use crate::proto::EMPTY_BLAKE3_HEX;
    use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
    use tokio::net::UnixStream;

    async fn send_data(stream: &mut UnixStream, req: DataRequest) -> DataResponse {
        write_frame(stream, &req).await.unwrap();
        read_frame::<_, DataResponse>(stream)
            .await
            .unwrap()
            .expect("expected DataResponse")
    }

    #[tokio::test]
    async fn guest_worker_query_and_stage_blobs_handles_regular_exec_zero_byte_and_tree_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker.sock");
        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: dir.path().join("scratch"),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: dir.path().join("tc"),
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();

        let regular_bytes = b"hello regular blob".to_vec();
        let regular_digest = blake3::hash(&regular_bytes).to_hex().to_string();
        let exec_bytes = b"#!/bin/sh\necho exec\n".to_vec();
        let exec_digest = blake3::hash(&exec_bytes).to_hex().to_string();

        let bundle_bytes = encode_tree_bundle(&mut [TreeEntry {
            rel_path: "lib.rs".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"pub fn x() {}\n".to_vec(),
            },
        }])
        .unwrap();
        let bundle_digest = blake3::hash(&bundle_bytes).to_hex().to_string();

        // 1. Query initially -> all missing.
        let q1 = send_data(
            &mut client,
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: exec_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: EMPTY_BLAKE3_HEX.to_string(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: bundle_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: true,
                            },
                        ],
                    },
                )),
            },
        )
        .await;
        assert_eq!(q1.stream_id, 1);
        match q1.payload {
            Some(data_response::Payload::QueryPresentBlobsResp(r)) => {
                assert_eq!(r.present, vec![false, false, false, false, false]);
            }
            other => panic!("expected QueryPresentBlobsResp, got {other:?}"),
        }

        // 2. Stage 0-byte blob (zero chunks!).
        let ack_zero = send_data(
            &mut client,
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: EMPTY_BLAKE3_HEX.to_string(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 0,
                })),
            },
        )
        .await;
        match ack_zero.payload {
            Some(data_response::Payload::StageBlobAck(ack)) => {
                assert!(ack.ok, "zero-byte stage failed: {}", ack.error);
            }
            other => panic!("expected StageBlobAck, got {other:?}"),
        }

        // 3. Stage regular non-exec and exec blobs.
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: regular_digest.clone(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: regular_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack_reg = send_data(
            &mut client,
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: regular_bytes.clone(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_reg.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: exec_digest.clone(),
                        is_executable: true,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: exec_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack_exec = send_data(
            &mut client,
            DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: exec_bytes,
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_exec.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        // 4. Stage TreeBundle in two chunks.
        let mid = bundle_bytes.len() / 2;
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: bundle_digest.clone(),
                        is_executable: false,
                        is_tree_bundle: true,
                    }),
                    total_size_bytes: bundle_bytes.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: bundle_bytes[..mid].to_vec(),
                    is_last: false,
                })),
            },
        )
        .await
        .unwrap();
        let ack_tree = send_data(
            &mut client,
            DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: bundle_bytes[mid..].to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_tree.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
        ));

        // 5. Query again: regular(non-exec) present, regular(exec) still missing (DigestAndExec separation),
        //    exec present, 0-byte present, tree bundle present.
        let q2 = send_data(
            &mut client,
            DataRequest {
                stream_id: 6,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: regular_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: exec_digest.clone(),
                                is_executable: true,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: EMPTY_BLAKE3_HEX.to_string(),
                                is_executable: false,
                                is_tree_bundle: false,
                            },
                            BlobKeySpec {
                                digest: bundle_digest.clone(),
                                is_executable: false,
                                is_tree_bundle: true,
                            },
                        ],
                    },
                )),
            },
        )
        .await;
        match q2.payload {
            Some(data_response::Payload::QueryPresentBlobsResp(r)) => {
                assert_eq!(r.present, vec![true, false, true, true, true]);
            }
            other => panic!("expected QueryPresentBlobsResp, got {other:?}"),
        }

        // 6. Digest mismatch rejection returns StageBlobAck { ok: false, .. } (never StreamError).
        let wrong_digest = blake3::hash(b"wrong").to_hex().to_string();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: wrong_digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 5,
                })),
            },
        )
        .await
        .unwrap();
        let ack_mismatch = send_data(
            &mut client,
            DataRequest {
                stream_id: 7,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"abcde".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        match ack_mismatch.payload {
            Some(data_response::Payload::StageBlobAck(ack)) => {
                assert!(!ack.ok);
                assert!(!ack.error.is_empty());
            }
            other => panic!("expected StageBlobAck(false), got {other:?}"),
        }

        // 7. Header rejection + DrainingRejected drains remaining chunks cleanly without affecting sibling streams,
        //    and CancelStream on an active StageBlob drains remaining chunks cleanly.
        let ack_bad_hdr = send_data(
            &mut client,
            DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: "bad-digest".to_string(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 10,
                })),
            },
        )
        .await;
        assert!(matches!(
            ack_bad_hdr.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: false, .. }))
        ));
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"12345".to_vec(),
                    is_last: false,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 8,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"67890".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await
        .unwrap();

        // CancelStream on active staging stream 9 removes it immediately; any stray trailing chunk
        // receives StageBlobAck { ok: false, .. }.
        let c_digest = blake3::hash(b"123456").to_hex().to_string();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 9,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest: c_digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: 6,
                })),
            },
        )
        .await
        .unwrap();
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 10,
                payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                    target_stream_id: 9,
                    reason: "abort".to_string(),
                })),
            },
        )
        .await
        .unwrap();
        let ack_after_cancel = send_data(
            &mut client,
            DataRequest {
                stream_id: 9,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: b"123456".to_vec(),
                    is_last: true,
                })),
            },
        )
        .await;
        assert_eq!(ack_after_cancel.stream_id, 9);
        assert!(matches!(
            ack_after_cancel.payload,
            Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: false, .. }))
        ));

        // Verify sibling QueryPresentBlobs still responds cleanly on stream 11.
        let q3 = send_data(
            &mut client,
            DataRequest {
                stream_id: 11,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![BlobKeySpec {
                            digest: regular_digest,
                            is_executable: false,
                            is_tree_bundle: false,
                        }],
                    },
                )),
            },
        )
        .await;
        assert_eq!(q3.stream_id, 11);
        assert!(matches!(
            q3.payload,
            Some(data_response::Payload::QueryPresentBlobsResp(
                QueryPresentBlobsResponse { present }
            )) if present == vec![true]
        ));

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn guest_worker_cancel_stream_frees_pending_slots_without_hitting_cap() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker-cancel.sock");
        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: dir.path().join("scratch"),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: dir.path().join("tc"),
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();
        let payload = b"cancelled payload".to_vec();
        let digest = blake3::hash(&payload).to_hex().to_string();

        // Exceed MAX_PENDING_CHUNK_STREAMS sequentially, cancelling each before sending any chunks.
        let iterations = MAX_PENDING_CHUNK_STREAMS + 10;
        let mut next_sid: u64 = 1;
        for _ in 0..iterations {
            let stage_sid = next_sid;
            let cancel_sid = next_sid + 1;
            next_sid += 2;

            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: stage_sid,
                    payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                        blob: Some(BlobKeySpec {
                            digest: digest.clone(),
                            is_executable: false,
                            is_tree_bundle: false,
                        }),
                        total_size_bytes: payload.len() as u64,
                    })),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: cancel_sid,
                    payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                        target_stream_id: stage_sid,
                        reason: "abort".to_string(),
                    })),
                },
            )
            .await
            .unwrap();
        }

        // A subsequent full upload must succeed (slots were freed, never leaked).
        let final_sid = next_sid;
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: final_sid,
                payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                    blob: Some(BlobKeySpec {
                        digest,
                        is_executable: false,
                        is_tree_bundle: false,
                    }),
                    total_size_bytes: payload.len() as u64,
                })),
            },
        )
        .await
        .unwrap();
        let ack = send_data(
            &mut client,
            DataRequest {
                stream_id: final_sid,
                payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                    data: payload,
                    is_last: true,
                })),
            },
        )
        .await;
        assert_eq!(ack.stream_id, final_sid);
        match ack.payload {
            Some(data_response::Payload::StageBlobAck(a)) => {
                assert!(a.ok, "final stage after cancelled uploads failed: {}", a.error);
            }
            other => panic!("expected StageBlobAck, got {other:?}"),
        }

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn guest_sandbox_mode_rejects_kvm_microvm_and_unknown_values() {
        assert_eq!(parse_guest_sandbox_mode("linux-ns").unwrap(), "linux-ns");
        assert_eq!(parse_guest_sandbox_mode("  LINUX-NS ").unwrap(), "linux-ns");
        assert_eq!(parse_guest_sandbox_mode("none").unwrap(), "none");
        assert_eq!(parse_guest_sandbox_mode("  None ").unwrap(), "none");

        for bad in ["kvm-microvm", "  KVM-MICROVM ", "", "   ", "bogus"] {
            assert!(
                parse_guest_sandbox_mode(bad).is_err(),
                "expected error for guest sandbox mode {bad:?}"
            );
        }

        let err = run_internal_guest_worker_cli(&[
            "--sandbox-mode".to_string(),
            "kvm-microvm".to_string(),
        ])
        .unwrap_err();
        assert!(format!("{err:#}").contains("kvm-microvm"));
    }

    #[tokio::test]
    async fn guest_worker_standalone_bitcode_rejects_invalid_headers_and_cancel_frees_slot() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker-bc.sock");
        let tc_base = dir.path().join("tc");
        let tc0_lib = tc_base.join("tc0").join("lib");
        std::fs::create_dir_all(&tc0_lib).unwrap();
        std::fs::write(tc0_lib.join("libLLVM.so.19"), b"\x7fELFnot-dlopenable-mock").unwrap();

        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: dir.path().join("scratch"),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: tc_base,
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();
        let not_bc = b"not-llvm-bitcode-payload".to_vec();
        let not_bc_digest = blake3::hash(&not_bc).to_hex().to_string();
        let valid_spec = Some(BitcodeCodeGenSpec::default().to_proto());

        // 1. timeout_ms == 0 -> BitcodeCguJobDone { ok: false } (no StreamError), and trailing chunk drained.
        let r_timeout = send_data(
            &mut client,
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::RunBitcodeCguJob(
                    RunBitcodeCguJobRequest {
                        task_id: "t1".to_string(),
                        parent_job_id: "j1".to_string(),
                        cgu_id: "cgu0".to_string(),
                        toolchain_slot: 0,
                        toolchain_dir_override: String::new(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        codegen_spec: valid_spec.clone(),
                        bc_digest: not_bc_digest.clone(),
                        bc_raw_size: not_bc.len() as u64,
                        timeout_ms: 0,
                    },
                )),
            },
        )
        .await;
        match r_timeout.payload {
            Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                assert!(!done.ok);
                assert!(done.error.contains("timeout_ms"), "unexpected error: {}", done.error);
            }
            other => panic!("expected BitcodeCguJobDone, got {other:?}"),
        }
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                    RunBitcodeCguInputChunk {
                        data: not_bc.clone(),
                        is_last: true,
                    },
                )),
            },
        )
        .await
        .unwrap();

        // 2. bc_raw_size == 0 -> BitcodeCguJobDone { ok: false }.
        let r_zero = send_data(
            &mut client,
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::RunBitcodeCguJob(
                    RunBitcodeCguJobRequest {
                        task_id: "t2".to_string(),
                        parent_job_id: "j1".to_string(),
                        cgu_id: "cgu0".to_string(),
                        toolchain_slot: 0,
                        toolchain_dir_override: String::new(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        codegen_spec: valid_spec.clone(),
                        bc_digest: not_bc_digest.clone(),
                        bc_raw_size: 0,
                        timeout_ms: 5000,
                    },
                )),
            },
        )
        .await;
        match r_zero.payload {
            Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                assert!(!done.ok);
                assert!(done.error.contains("bc_raw_size"), "unexpected error: {}", done.error);
            }
            other => panic!("expected BitcodeCguJobDone, got {other:?}"),
        }

        // 3. bad cgu_id -> BitcodeCguJobDone { ok: false }.
        let r_bad_cgu = send_data(
            &mut client,
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::RunBitcodeCguJob(
                    RunBitcodeCguJobRequest {
                        task_id: "t3".to_string(),
                        parent_job_id: "j1".to_string(),
                        cgu_id: "../escape".to_string(),
                        toolchain_slot: 0,
                        toolchain_dir_override: String::new(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        codegen_spec: valid_spec.clone(),
                        bc_digest: not_bc_digest.clone(),
                        bc_raw_size: not_bc.len() as u64,
                        timeout_ms: 5000,
                    },
                )),
            },
        )
        .await;
        match r_bad_cgu.payload {
            Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                assert!(!done.ok);
                assert!(done.error.contains("cgu_id"), "unexpected error: {}", done.error);
            }
            other => panic!("expected BitcodeCguJobDone, got {other:?}"),
        }
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                    RunBitcodeCguInputChunk {
                        data: not_bc.clone(),
                        is_last: true,
                    },
                )),
            },
        )
        .await
        .unwrap();

        #[cfg(target_os = "linux")]
        {
            // 4. Non-bitcode payload with matching digest -> BitcodeCguJobDone { ok: false }.
            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: 4,
                    payload: Some(data_request::Payload::RunBitcodeCguJob(
                        RunBitcodeCguJobRequest {
                            task_id: "t4".to_string(),
                            parent_job_id: "j1".to_string(),
                            cgu_id: "cgu0".to_string(),
                            toolchain_slot: 0,
                            toolchain_dir_override: String::new(),
                            target_triple: "x86_64-unknown-linux-gnu".to_string(),
                            codegen_spec: valid_spec.clone(),
                            bc_digest: not_bc_digest.clone(),
                            bc_raw_size: not_bc.len() as u64,
                            timeout_ms: 5000,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            let r_non_bc = send_data(
                &mut client,
                DataRequest {
                    stream_id: 4,
                    payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                        RunBitcodeCguInputChunk {
                            data: not_bc.clone(),
                            is_last: true,
                        },
                    )),
                },
            )
            .await;
            match r_non_bc.payload {
                Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                    assert!(!done.ok);
                    assert!(
                        done.error.contains("not valid LLVM bitcode"),
                        "unexpected error: {}",
                        done.error
                    );
                }
                other => panic!("expected BitcodeCguJobDone, got {other:?}"),
            }

            // 5. CancelStream frees pending_bitcode_inputs slot cleanly across MAX_PENDING_CHUNK_STREAMS + 5 iterations.
            let mut next_sid = 10u64;
            for i in 0..(MAX_PENDING_CHUNK_STREAMS + 5) {
                let bc_sid = next_sid;
                let cancel_sid = next_sid + 1;
                next_sid += 2;

                write_frame(
                    &mut client,
                    &DataRequest {
                        stream_id: bc_sid,
                        payload: Some(data_request::Payload::RunBitcodeCguJob(
                            RunBitcodeCguJobRequest {
                                task_id: format!("t-cancel-{i}"),
                                parent_job_id: "j1".to_string(),
                                cgu_id: "cgu0".to_string(),
                                toolchain_slot: 0,
                                toolchain_dir_override: String::new(),
                                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                                codegen_spec: valid_spec.clone(),
                                bc_digest: not_bc_digest.clone(),
                                bc_raw_size: not_bc.len() as u64,
                                timeout_ms: 5000,
                            },
                        )),
                    },
                )
                .await
                .unwrap();
                let cancel_resp = send_data(
                    &mut client,
                    DataRequest {
                        stream_id: cancel_sid,
                        payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                            target_stream_id: bc_sid,
                            reason: "abort".to_string(),
                        })),
                    },
                )
                .await;
                assert_eq!(cancel_resp.stream_id, bc_sid);
                match cancel_resp.payload {
                    Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                        assert!(!done.ok);
                        assert_eq!(done.error, "cancelled");
                    }
                    other => panic!("expected BitcodeCguJobDone cancelled, got {other:?}"),
                }
            }

            // 6. A subsequent RunBitcodeCguJob must NOT hit pending chunk stream limit.
            let final_sid = next_sid;
            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: final_sid,
                    payload: Some(data_request::Payload::RunBitcodeCguJob(
                        RunBitcodeCguJobRequest {
                            task_id: "t-after-cancel".to_string(),
                            parent_job_id: "j1".to_string(),
                            cgu_id: "cgu0".to_string(),
                            toolchain_slot: 0,
                            toolchain_dir_override: String::new(),
                            target_triple: "x86_64-unknown-linux-gnu".to_string(),
                            codegen_spec: valid_spec,
                            bc_digest: not_bc_digest,
                            bc_raw_size: not_bc.len() as u64,
                            timeout_ms: 5000,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            let final_resp = send_data(
                &mut client,
                DataRequest {
                    stream_id: final_sid,
                    payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                        RunBitcodeCguInputChunk {
                            data: not_bc,
                            is_last: true,
                        },
                    )),
                },
            )
            .await;
            assert_eq!(final_resp.stream_id, final_sid);
            match final_resp.payload {
                Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                    assert!(!done.ok);
                    assert!(
                        done.error.contains("not valid LLVM bitcode"),
                        "expected payload error (not cap error), got: {}",
                        done.error
                    );
                }
                other => panic!("expected BitcodeCguJobDone, got {other:?}"),
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            // On non-Linux hosts, find_llvm_lib_path_for_toolchain returns None before accepting chunks.
            let r_non_linux = send_data(
                &mut client,
                DataRequest {
                    stream_id: 4,
                    payload: Some(data_request::Payload::RunBitcodeCguJob(
                        RunBitcodeCguJobRequest {
                            task_id: "t4".to_string(),
                            parent_job_id: "j1".to_string(),
                            cgu_id: "cgu0".to_string(),
                            toolchain_slot: 0,
                            toolchain_dir_override: String::new(),
                            target_triple: "x86_64-unknown-linux-gnu".to_string(),
                            codegen_spec: valid_spec,
                            bc_digest: not_bc_digest,
                            bc_raw_size: not_bc.len() as u64,
                            timeout_ms: 5000,
                        },
                    )),
                },
            )
            .await;
            match r_non_linux.payload {
                Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                    assert!(!done.ok);
                    assert!(
                        done.error.contains("libLLVM.so not found"),
                        "unexpected error: {}",
                        done.error
                    );
                }
                other => panic!("expected BitcodeCguJobDone, got {other:?}"),
            }
            write_frame(
                &mut client,
                &DataRequest {
                    stream_id: 4,
                    payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                        RunBitcodeCguInputChunk {
                            data: not_bc,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
        }

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn guest_worker_slot_boost_late_grant_after_drop_sends_release() {
        let pending: Mutex<Option<oneshot::Sender<u32>>> = Mutex::new(None);

        // 1. Live receiver receives the grant and needs no rollback.
        let (tx_live, mut rx_live) = oneshot::channel();
        *pending.lock().unwrap() = Some(tx_live);
        assert_eq!(deliver_slot_boost_grant(&pending, 3), None);
        assert_eq!(rx_live.try_recv().unwrap(), 3);

        // 2. Dropped receiver (timed out) triggers rollback release of 3.
        let (tx_dropped, rx_dropped) = oneshot::channel();
        drop(rx_dropped);
        *pending.lock().unwrap() = Some(tx_dropped);
        assert_eq!(deliver_slot_boost_grant(&pending, 3), Some(3));

        // 3. No pending reply stored + positive grant triggers rollback release.
        assert_eq!(deliver_slot_boost_grant(&pending, 2), Some(2));

        // 4. Zero grant never triggers rollback release even when None or dropped.
        assert_eq!(deliver_slot_boost_grant(&pending, 0), None);
        let (tx_zero_dropped, rx_zero_dropped) = oneshot::channel();
        drop(rx_zero_dropped);
        *pending.lock().unwrap() = Some(tx_zero_dropped);
        assert_eq!(deliver_slot_boost_grant(&pending, 0), None);
    }

    #[tokio::test]
    async fn guest_worker_handles_dtlto_backend_job_and_leader_vsock_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("worker-dtlto-none.sock");
        let scratch_dir = dir.path().join("scratch-none");
        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix { path: uds.clone() },
            scratch_dir: scratch_dir.clone(),
            scratch_cas_max_bytes: 32 * 1024 * 1024,
            toolchain_mount_base: dir.path().join("tc"),
            sandbox_mode: WorkerSandboxMode::None,
            driver_bin: None,
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: true,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg.clone(), shutdown_rx));
        for _ in 0..50 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&uds).await.unwrap();
        let dummy_digest = "a".repeat(64);

        // 1. Invalid RunDtltoBackendJobRequest returns DtltoBackendJobDone { ok: false }.
        let r_invalid = send_data(
            &mut client,
            DataRequest {
                stream_id: 1,
                payload: Some(data_request::Payload::RunDtltoBackendJob(
                    RunDtltoBackendJobRequest {
                        task_id: String::new(),
                        batch_id: "b1".to_string(),
                        parent_job_id: "j1".to_string(),
                        llvm_major: 22,
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        common_backend_args: vec![],
                        primary_bc_name: "a.bc".to_string(),
                        primary_bc_digest: dummy_digest.clone(),
                        index_bc_name: "a.thinlto.bc".to_string(),
                        index_bc_digest: dummy_digest.clone(),
                        imports: vec![],
                        min_memory_bytes: 0,
                        timeout_secs: 30,
                    },
                )),
            },
        )
        .await;
        match r_invalid.payload {
            Some(data_response::Payload::DtltoBackendJobDone(done)) => {
                assert!(!done.ok);
                assert!(done.error.contains("task_id"), "unexpected error: {}", done.error);
            }
            other => panic!("expected DtltoBackendJobDone, got {other:?}"),
        }

        // 2. WorkerSandboxMode::None returns DtltoBackendJobDone { ok: false } cleanly.
        let r_none = send_data(
            &mut client,
            DataRequest {
                stream_id: 2,
                payload: Some(data_request::Payload::RunDtltoBackendJob(
                    RunDtltoBackendJobRequest {
                        task_id: "t2".to_string(),
                        batch_id: "b1".to_string(),
                        parent_job_id: "j1".to_string(),
                        llvm_major: 22,
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        common_backend_args: vec!["--target=x86_64-unknown-linux-gnu".to_string()],
                        primary_bc_name: "a.bc".to_string(),
                        primary_bc_digest: dummy_digest.clone(),
                        index_bc_name: "a.thinlto.bc".to_string(),
                        index_bc_digest: dummy_digest.clone(),
                        imports: vec![],
                        min_memory_bytes: 0,
                        timeout_secs: 30,
                    },
                )),
            },
        )
        .await;
        match r_none.payload {
            Some(data_response::Payload::DtltoBackendJobDone(done)) => {
                assert!(!done.ok);
                assert!(done.error.contains("linux-ns"), "unexpected error: {}", done.error);
            }
            other => panic!("expected DtltoBackendJobDone, got {other:?}"),
        }

        // 3. Invalid thinlto_mode on RunRustcJob returns ExecutionError.
        let r_bad_mode = send_data(
            &mut client,
            DataRequest {
                stream_id: 3,
                payload: Some(data_request::Payload::RunRustcJob(RunRustcJobRequest {
                    job_id: "j-bad-mode".to_string(),
                    toolchain_slot: 0,
                    toolchain_dir_override: String::new(),
                    driver: GuestRustDriver::Rustc as i32,
                    normalized_args: vec![],
                    normalized_env: vec![],
                    input_manifest: vec![],
                    timeout_ms: 5000,
                    link_mode: LinkMode::ClientVirtualSysroot as i32,
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                    host_triple: "x86_64-unknown-linux-gnu".to_string(),
                    rustc_release: "1.90.0".to_string(),
                    parallel_frontend_threads: 1,
                    cpu_slots: 1,
                    enable_pipelining: false,
                    enable_slot_control: false,
                    bitcode_shard_spec: None,
                    min_memory_bytes: 0,
                    real_ws_manifest_root: String::new(),
                    thinlto_mode: 99,
                    dtlto_enabled: false,
                    dtlto_llvm_major: 0,
                })),
            },
        )
        .await;
        match r_bad_mode.payload {
            Some(data_response::Payload::RustcJobDone(done)) => {
                assert_eq!(done.outcome_kind, RustcOutcomeKind::ExecutionError as i32);
                assert!(done.error_or_fallback_reason.contains("thinlto_mode"));
            }
            other => panic!("expected RustcJobDone ExecutionError, got {other:?}"),
        }

        // 4. Stale Link Leader inbound frames on an inactive stream do not crash the connection.
        write_frame(
            &mut client,
            &DataRequest {
                stream_id: 4,
                payload: Some(data_request::Payload::RustcSlotParkAck(
                    crate::guest_proto::RustcSlotParkAck { parked: true },
                )),
            },
        )
        .await
        .unwrap();
        let q_ok = send_data(
            &mut client,
            DataRequest {
                stream_id: 5,
                payload: Some(data_request::Payload::QueryPresentBlobs(
                    QueryPresentBlobsRequest {
                        blobs: vec![BlobKeySpec {
                            digest: dummy_digest.clone(),
                            is_executable: false,
                            is_tree_bundle: false,
                        }],
                    },
                )),
            },
        )
        .await;
        assert!(matches!(
            q_ok.payload,
            Some(data_response::Payload::QueryPresentBlobsResp(
                QueryPresentBlobsResponse { present }
            )) if present == vec![false]
        ));

        drop(client);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();

        // 5. VsockDtltoHostBridge + spawn_slot_forwarder + spawn_bc_result_pump round-trip & close.
        {
            let leader_work_dir = dir.path().join("leader-work");
            std::fs::create_dir_all(&leader_work_dir).unwrap();
            let leader_src_dir = dir.path().join("leader-src");
            std::fs::create_dir_all(&leader_src_dir).unwrap();

            let hit_bytes = b"hit-bc-payload".to_vec();
            let hit_digest = blake3::hash(&hit_bytes).to_hex().to_string();
            let miss_bytes = vec![0x5a; DEFAULT_GUEST_BLOB_CHUNK_BYTES + 123];
            let miss_digest = blake3::hash(&miss_bytes).to_hex().to_string();
            std::fs::write(leader_src_dir.join("hit.bc"), &hit_bytes).unwrap();
            std::fs::write(leader_src_dir.join("miss.bc"), &miss_bytes).unwrap();

            let mut digest_to_host_file = HashMap::new();
            digest_to_host_file.insert(
                hit_digest.clone(),
                ConfinedHostFile {
                    root_dir: leader_src_dir.clone(),
                    rel_path: PathBuf::from("hit.bc"),
                    size_bytes: hit_bytes.len() as u64,
                },
            );
            digest_to_host_file.insert(
                miss_digest.clone(),
                ConfinedHostFile {
                    root_dir: leader_src_dir.clone(),
                    rel_path: PathBuf::from("miss.bc"),
                    size_bytes: miss_bytes.len() as u64,
                },
            );

            let (resp_tx, mut resp_rx) = mpsc::channel::<DataResponse>(64);
            let (rustc_in_tx, rustc_in_rx) = mpsc::unbounded_channel::<RustcInboundEvent>();
            let (slot_tx, slot_rx) = mpsc::unbounded_channel::<SlotControlMsg>();
            let (dtlto_in_tx, dtlto_in_rx) = mpsc::unbounded_channel::<DtltoInboundEvent>();
            let slot_replies = Arc::new(Mutex::new(SlotPendingReplies::default()));
            let bitcode_obj_downloads: RefcountedBlobStash = Arc::new(Mutex::new(HashMap::new()));
            let chunk_tx_lock = Arc::new(TokioMutex::new(()));

            let slot_handle = spawn_slot_forwarder(
                42,
                slot_rx,
                Arc::clone(&slot_replies),
                resp_tx.clone(),
            );
            let pump_handle = spawn_bc_result_pump(
                42,
                "leader-job-1".to_string(),
                rustc_in_rx,
                None,
                Arc::clone(&slot_replies),
                bitcode_obj_downloads,
                Some(dtlto_in_tx),
                resp_tx.clone(),
            );

            // 5a. ParkDtlto & ResumeDtlto round-trip.
            let (park_tx, park_rx) = oneshot::channel();
            slot_tx.send(SlotControlMsg::ParkDtlto { reply_tx: park_tx }).unwrap();
            let park_frame = resp_rx.recv().await.unwrap();
            assert!(matches!(
                park_frame.payload,
                Some(data_response::Payload::RustcSlotPark(_))
            ));
            rustc_in_tx.send(RustcInboundEvent::SlotParkAck(true)).unwrap();
            assert!(park_rx.await.unwrap());

            let (res_tx, res_rx) = oneshot::channel();
            slot_tx
                .send(SlotControlMsg::ResumeDtlto {
                    desired_extra: 3,
                    reply_tx: res_tx,
                })
                .unwrap();
            let res_frame = resp_rx.recv().await.unwrap();
            assert!(matches!(
                res_frame.payload,
                Some(data_response::Payload::RustcSlotResumeRequest(ref r)) if r.desired_extra_slots == 3
            ));
            rustc_in_tx.send(RustcInboundEvent::SlotResumeGrant(2)).unwrap();
            assert_eq!(res_rx.await.unwrap(), 2);

            // 5b. VsockDtltoHostBridge submit_and_upload_missing (uploads ONLY miss_digest, never hit_digest!).
            let bridge = VsockDtltoHostBridge::new(
                42,
                resp_tx.clone(),
                chunk_tx_lock,
                dtlto_in_rx,
                leader_work_dir.clone(),
            );
            let submit = crate::proto::ThinLtoBatchSubmit {
                batch_id: "batch-1".to_string(),
                parent_job_id: "leader-job-1".to_string(),
                llvm_major: 22,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                common_backend_args: vec!["--target=x86_64-unknown-linux-gnu".to_string()],
                jobs: vec![
                    crate::proto::ThinLtoJobSpec {
                        job_index: 0,
                        primary_bc_name: "hit.bc".to_string(),
                        primary_bc_digest: hit_digest.clone(),
                        index_bc_name: "hit.thinlto.bc".to_string(),
                        index_bc_digest: hit_digest.clone(),
                        imports: vec![],
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    },
                    crate::proto::ThinLtoJobSpec {
                        job_index: 1,
                        primary_bc_name: "miss.bc".to_string(),
                        primary_bc_digest: miss_digest.clone(),
                        index_bc_name: "miss.thinlto.bc".to_string(),
                        index_bc_digest: miss_digest.clone(),
                        imports: vec![],
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    },
                    crate::proto::ThinLtoJobSpec {
                        job_index: 2,
                        primary_bc_name: "miss2.bc".to_string(),
                        primary_bc_digest: miss_digest.clone(),
                        index_bc_name: "miss2.thinlto.bc".to_string(),
                        index_bc_digest: miss_digest.clone(),
                        imports: vec![],
                        primary_bc_raw_size: 0,
                        cluster_affinity_digest: String::new(),
                        dwo_file_name: String::new(),
                        canonical_index_digest: String::new(),
                    },
                ],
                input_sizes: Vec::new(),
            };

            let submit_fut = bridge.submit_and_upload_missing(submit.clone(), digest_to_host_file);
            tokio::pin!(submit_fut);

            let mut submit_buf = Vec::new();
            let mut declared_submit_len = 0u64;
            loop {
                tokio::select! {
                    _ = &mut submit_fut => panic!("submit_and_upload_missing returned early"),
                    Some(frame) = resp_rx.recv() => {
                        match frame.payload {
                            Some(data_response::Payload::RustcDtltoBatchSubmitHeader(h)) => {
                                declared_submit_len = h.total_size_bytes;
                            }
                            Some(data_response::Payload::RustcDtltoBatchSubmitChunk(c)) => {
                                submit_buf.extend_from_slice(&c.data);
                                if c.is_last {
                                    break;
                                }
                            }
                            other => panic!("unexpected frame during submit: {other:?}"),
                        }
                    }
                }
            }
            assert_eq!(submit_buf.len() as u64, declared_submit_len);
            let decoded_submit = crate::proto::ThinLtoBatchSubmit::decode(submit_buf.as_slice()).unwrap();
            assert_eq!(decoded_submit, submit);

            // Request ONLY miss_digest (hit_digest is a Cloud AC hit and must NOT be uploaded!).
            rustc_in_tx
                .send(RustcInboundEvent::DtltoRequestBlobs(
                    crate::proto::ThinLtoRequestBlobs {
                        batch_id: "batch-1".to_string(),
                        parent_job_id: "leader-job-1".to_string(),
                        missing_digests: vec![miss_digest.clone()],
                        rejected_reason: String::new(),
                        s3_upload_plans: Vec::new(),
                    },
                ))
                .unwrap();

            let mut uploaded_digests = Vec::new();
            let mut uploaded_miss_bytes = Vec::new();
            let mut saw_last = false;
            let mut submit_done = false;
            while !(submit_done && saw_last) {
                tokio::select! {
                    res = &mut submit_fut, if !submit_done => {
                        res.expect("submit_and_upload_missing must succeed");
                        submit_done = true;
                    }
                    Some(frame) = resp_rx.recv(), if !saw_last => {
                        match frame.payload {
                            Some(data_response::Payload::RustcDtltoBlobHeader(h)) => {
                                assert_eq!(h.batch_id, "batch-1");
                                uploaded_digests.push(h.digest.clone());
                                assert_eq!(h.digest, miss_digest);
                                assert_eq!(h.total_size_bytes, miss_bytes.len() as u64);
                            }
                            Some(data_response::Payload::RustcDtltoBlobChunk(c)) => {
                                uploaded_miss_bytes.extend_from_slice(&c.data);
                                if c.is_last {
                                    saw_last = true;
                                }
                            }
                            other => panic!("unexpected frame during blob upload: {other:?}"),
                        }
                    }
                }
            }
            assert_eq!(uploaded_digests, vec![miss_digest.clone()]);
            assert_eq!(uploaded_miss_bytes, miss_bytes);

            // 5c. run_batch_and_collect_results: compile_locally=true + duplicate-digest spilled .o!
            let collect_fut = bridge.run_batch_and_collect_results("batch-1", "leader-job-1", 3);
            tokio::pin!(collect_fut);

            let ready_frame = tokio::select! {
                _ = &mut collect_fut => panic!("run_batch_and_collect_results returned early"),
                Some(f) = resp_rx.recv() => f,
            };
            assert!(matches!(
                ready_frame.payload,
                Some(data_response::Payload::RustcDtltoBatchInputsReady(ref r)) if r.batch_id == "batch-1"
            ));

            let obj_bytes: Vec<u8> = (0..(DEFAULT_GUEST_BLOB_CHUNK_BYTES + 77))
                .map(|i| (i % 251) as u8)
                .collect();
            let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
            let obj_half = DEFAULT_GUEST_BLOB_CHUNK_BYTES;

            // Job 0: compile_locally = true (0 chunks)
            rustc_in_tx
                .send(RustcInboundEvent::DtltoResultHeader(RustcDtltoResultHeader {
                    batch_id: "batch-1".to_string(),
                    job_index: 0,
                    compile_locally: true,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    error: String::new(),
                    from_cache: false,
                }))
                .unwrap();

            // Job 1 & Job 2: identical obj_digest delivered in multi-chunks.
            for job_index in [1u32, 2u32] {
                rustc_in_tx
                    .send(RustcInboundEvent::DtltoResultHeader(RustcDtltoResultHeader {
                        batch_id: "batch-1".to_string(),
                        job_index,
                        compile_locally: false,
                        obj_digest: obj_digest.clone(),
                        obj_raw_size: obj_bytes.len() as u64,
                        error: String::new(),
                        from_cache: job_index == 1,
                    }))
                    .unwrap();
                rustc_in_tx
                    .send(RustcInboundEvent::DtltoResultChunk(RustcDtltoResultChunk {
                        data: obj_bytes[..obj_half].to_vec(),
                        is_last: false,
                    }))
                    .unwrap();
                rustc_in_tx
                    .send(RustcInboundEvent::DtltoResultChunk(RustcDtltoResultChunk {
                        data: obj_bytes[obj_half..].to_vec(),
                        is_last: true,
                    }))
                    .unwrap();
            }

            let batch_outcome = collect_fut
                .await
                .expect("run_batch_and_collect_results must succeed");
            assert_eq!(batch_outcome.results.len(), 3);
            assert!(batch_outcome.results[0].compile_locally);
            assert!(!batch_outcome.results[1].compile_locally);
            assert!(batch_outcome.results[1].obj_zstd_inline.is_empty());
            assert!(!batch_outcome.results[2].compile_locally);
            assert!(batch_outcome.results[2].obj_zstd_inline.is_empty());

            // Concurrent download_output_object for duplicate digest works cleanly.
            let (d1, d2) = tokio::join!(
                bridge.download_output_object(&obj_digest, obj_bytes.len() as u64),
                bridge.download_output_object(&obj_digest, obj_bytes.len() as u64),
            );
            assert_eq!(d1.unwrap(), obj_bytes);
            assert_eq!(d2.unwrap(), obj_bytes);

            // cancel_batch sends RustcDtltoBatchCancel and cleans up the per-batch TempDir.
            bridge.cancel_batch("batch-1", "leader-job-1", "done").await;
            let cancel_frame = resp_rx.recv().await.unwrap();
            assert!(matches!(
                cancel_frame.payload,
                Some(data_response::Payload::RustcDtltoBatchCancel(ref c)) if c.batch_id == "batch-1"
            ));
            assert_eq!(std::fs::read_dir(&leader_work_dir).unwrap().count(), 0);

            // Closing inbound channel wakes ParkDtlto (false) and ResumeDtlto (0) without hanging.
            drop(rustc_in_tx);
            pump_handle.await.unwrap();

            let (park2_tx, park2_rx) = oneshot::channel();
            slot_tx.send(SlotControlMsg::ParkDtlto { reply_tx: park2_tx }).unwrap();
            assert!(!park2_rx.await.unwrap());
            let (res2_tx, res2_rx) = oneshot::channel();
            slot_tx
                .send(SlotControlMsg::ResumeDtlto {
                    desired_extra: 1,
                    reply_tx: res2_tx,
                })
                .unwrap();
            assert_eq!(res2_rx.await.unwrap(), 0);

            drop(slot_tx);
            slot_handle.await.unwrap();
        }

        // 6. Real LinuxNs guest Peer Worker tests (missing blob, cancel, and real compile when clang-22+ & bwrap exist).
        #[cfg(target_os = "linux")]
        {
            if let Ok(bwrap_bin) = crate::worker::bwrap::probe_bwrap_sandbox(None) {
                let cgroup_cpu = CgroupCpuController::probe_with_policy(
                    crate::config::CGROUP_CPU_MODE_AUTO,
                    None,
                    CgroupResourcePolicy::default(),
                )
                .unwrap();
                let linux_sandbox = WorkerSandboxMode::LinuxNs {
                    bwrap_bin: bwrap_bin.clone(),
                    max_job_fsize_bytes: crate::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
                    helper_exe: None,
                    cgroup_cpu,
                    seccomp_mode: SeccompMode::Off,
                };
                let linux_uds = dir.path().join("worker-dtlto-linux.sock");
                let linux_scratch = dir.path().join("scratch-linux");
                let linux_cfg = GuestWorkerConfig {
                    listen: GuestListenAddr::Unix {
                        path: linux_uds.clone(),
                    },
                    scratch_dir: linux_scratch.clone(),
                    scratch_cas_max_bytes: 64 * 1024 * 1024,
                    toolchain_mount_base: dir.path().join("tc"),
                    sandbox_mode: linux_sandbox,
                    driver_bin: None,
                    clang_bin: None,
                    dsymutil_bin: None,
                    llvm_ar_bin: None,
                    allow_toolchain_dir_override: true,
                    ready_fd: None,
                };

                let (l_shutdown_tx, l_shutdown_rx) = oneshot::channel();
                let l_server_task =
                    tokio::spawn(run_guest_worker_server(linux_cfg.clone(), l_shutdown_rx));
                for _ in 0..50 {
                    if linux_uds.exists() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut l_client = UnixStream::connect(&linux_uds).await.unwrap();

                let clangs = discover_dtlto_clang_backends();
                #[cfg(target_arch = "x86_64")]
                let host_triple = "x86_64-unknown-linux-gnu";
                #[cfg(target_arch = "aarch64")]
                let host_triple = "aarch64-unknown-linux-gnu";

                if let Some(clang) = clangs
                    .iter()
                    .find(|c| c.info.supported_targets.iter().any(|t| t == host_triple))
                {
                    let major = clang.info.llvm_major;

                    // 6a. Missing staged blob returns DtltoBackendJobDone { ok: false }.
                    let missing_resp = send_data(
                        &mut l_client,
                        DataRequest {
                            stream_id: 1,
                            payload: Some(data_request::Payload::RunDtltoBackendJob(
                                RunDtltoBackendJobRequest {
                                    task_id: "t-missing".to_string(),
                                    batch_id: "b-linux".to_string(),
                                    parent_job_id: "j-linux".to_string(),
                                    llvm_major: major,
                                    target_triple: host_triple.to_string(),
                                    common_backend_args: vec![format!("--target={host_triple}")],
                                    primary_bc_name: "a.bc".to_string(),
                                    primary_bc_digest: dummy_digest.clone(),
                                    index_bc_name: "a.thinlto.bc".to_string(),
                                    index_bc_digest: dummy_digest.clone(),
                                    imports: vec![],
                                    min_memory_bytes: 0,
                                    timeout_secs: 30,
                                },
                            )),
                        },
                    )
                    .await;
                    match missing_resp.payload {
                        Some(data_response::Payload::DtltoBackendJobDone(done)) => {
                            assert!(!done.ok);
                            assert!(
                                done.error.contains("missing staged blob"),
                                "unexpected error: {}",
                                done.error
                            );
                        }
                        other => panic!("expected DtltoBackendJobDone missing blob, got {other:?}"),
                    }

                    // 6b. Pre-cancelled execute_dtlto_backend_job ALWAYS sends DtltoBackendJobDone { ok: false, error: "cancelled" }.
                    {
                        let tmp_mgr = Arc::new(
                            SandboxManager::new(
                                linux_scratch.join("cas"),
                                linux_scratch.join("work"),
                                64 * 1024 * 1024,
                                false,
                            )
                            .unwrap(),
                        );
                        let st = WorkerSharedState {
                            cfg: Arc::new(linux_cfg.clone()),
                            sandbox_mgr: tmp_mgr,
                            effective_cas_max_bytes: 64 * 1024 * 1024,
                            worker_glibc: None,
                            clang_bin_cell: Arc::new(OnceCell::new()),
                            dsymutil_bin_cell: Arc::new(OnceCell::new()),
                            llvm_ar_bin_cell: Arc::new(OnceCell::new()),
                            dtlto_clangs_cell: Arc::new(OnceCell::new()),
                        };
                        let (tx, mut rx) = mpsc::channel(4);
                        let (cancel_tx, cancel_rx) = oneshot::channel();
                        let cancels = Arc::new(Mutex::new(HashMap::new()));
                        let _ = cancel_tx.send(());
                        execute_dtlto_backend_job(DtltoBackendJobTask {
                            state: st,
                            stream_id: 99,
                            req: RunDtltoBackendJobRequest {
                                task_id: "t-cancel".to_string(),
                                batch_id: "b-linux".to_string(),
                                parent_job_id: "j-linux".to_string(),
                                llvm_major: major,
                                target_triple: host_triple.to_string(),
                                common_backend_args: vec![format!("--target={host_triple}")],
                                primary_bc_name: "a.bc".to_string(),
                                primary_bc_digest: dummy_digest.clone(),
                                index_bc_name: "a.thinlto.bc".to_string(),
                                index_bc_digest: dummy_digest.clone(),
                                imports: vec![],
                                min_memory_bytes: 0,
                                timeout_secs: 30,
                            },
                            resp_tx: tx,
                            cancel_rx,
                            in_flight_cancels: cancels,
                        })
                        .await;
                        let cancel_done = rx.recv().await.expect("must send DtltoBackendJobDone on cancel");
                        assert!(matches!(
                            cancel_done.payload,
                            Some(data_response::Payload::DtltoBackendJobDone(ref d))
                                if !d.ok && d.error == "cancelled" && !d.oom_killed
                        ));
                    }

                    // 6c. Real ThinLTO bitcode + index compilation over UDS if matching ld.lld-<major>/ld.lld exists.
                    let lld_candidate = [format!("ld.lld-{major}"), "ld.lld".to_string()]
                        .into_iter()
                        .find_map(|name| {
                            let which_out = std::process::Command::new("which").arg(&name).output().ok()?;
                            if !which_out.status.success() {
                                return None;
                            }
                            let p = PathBuf::from(String::from_utf8_lossy(&which_out.stdout).trim());
                            let ver = std::process::Command::new(&p)
                                .args(["-flavor", "gnu", "--version"])
                                .output()
                                .ok()?;
                            String::from_utf8_lossy(&ver.stdout)
                                .contains(&format!("LLD {major}."))
                                .then_some(p)
                        });
                    if let Some(lld_bin) = lld_candidate {
                        let bc_dir = dir.path().join("real-bc");
                        std::fs::create_dir_all(&bc_dir).unwrap();
                        let a_c = bc_dir.join("a.c");
                        let b_c = bc_dir.join("b.c");
                        let a_bc = bc_dir.join("a.bc");
                        let b_bc = bc_dir.join("b.bc");
                        std::fs::write(
                            &a_c,
                            b"extern int helper(int x);\nint entry(int x) { return helper(x) + 2; }\n",
                        )
                        .unwrap();
                        std::fs::write(&b_c, b"int helper(int x) { return x * 3; }\n").unwrap();
                        for (src, dst) in [(&a_c, &a_bc), (&b_c, &b_bc)] {
                            let out = std::process::Command::new(&clang.clang_bin)
                                .args([
                                    "-flto=thin",
                                    "-c",
                                    "-O2",
                                    "-fpic",
                                    &format!("--target={host_triple}"),
                                ])
                                .arg(src)
                                .arg("-o")
                                .arg(dst)
                                .output()
                                .unwrap();
                            assert!(out.status.success());
                        }
                        let thin_out = std::process::Command::new(&lld_bin)
                            .args(["-flavor", "gnu", "-r", "--thinlto-index-only"])
                            .arg(&a_bc)
                            .arg(&b_bc)
                            .output()
                            .unwrap();
                        assert!(thin_out.status.success());

                        let a_bytes = std::fs::read(&a_bc).unwrap();
                        let a_idx_bytes = std::fs::read(bc_dir.join("a.bc.thinlto.bc")).unwrap();
                        let b_bytes = std::fs::read(&b_bc).unwrap();
                        let a_digest = blake3::hash(&a_bytes).to_hex().to_string();
                        let a_idx_digest = blake3::hash(&a_idx_bytes).to_hex().to_string();
                        let b_digest = blake3::hash(&b_bytes).to_hex().to_string();

                        let mut next_sid = 10u64;
                        for (digest, bytes) in [
                            (&a_digest, &a_bytes),
                            (&a_idx_digest, &a_idx_bytes),
                            (&b_digest, &b_bytes),
                        ] {
                            let sid = next_sid;
                            next_sid += 1;
                            write_frame(
                                &mut l_client,
                                &DataRequest {
                                    stream_id: sid,
                                    payload: Some(data_request::Payload::StageBlobHeader(
                                        StageBlobHeader {
                                            blob: Some(BlobKeySpec {
                                                digest: digest.clone(),
                                                is_executable: false,
                                                is_tree_bundle: false,
                                            }),
                                            total_size_bytes: bytes.len() as u64,
                                        },
                                    )),
                                },
                            )
                            .await
                            .unwrap();
                            let ack = send_data(
                                &mut l_client,
                                DataRequest {
                                    stream_id: sid,
                                    payload: Some(data_request::Payload::StageBlobChunk(
                                        StageBlobChunk {
                                            data: bytes.clone(),
                                            is_last: true,
                                        },
                                    )),
                                },
                            )
                            .await;
                            assert!(matches!(
                                ack.payload,
                                Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
                            ));
                        }

                        // Notice: ThinLink emitted import path is host path; find the import path in index or
                        // stage both bare name and run only if index imports match, OR use b_bc if referenced.
                        // Actually `ld.lld` emitted absolute host path for `b.bc` in `a.bc.thinlto.bc`, which
                        // won't match `/__shardc__/dtlto/b.bc` unless ThinLink ran inside `/__shardc__/dtlto`!
                        // Running `ld.lld --thinlto-prefix-replace=<bc_dir>;/__shardc__/dtlto` rewrites it cleanly!
                        let prefix_replace =
                            format!("--thinlto-prefix-replace={};{}", bc_dir.display(), crate::dtlto_validate::DTLTO_CANONICAL_DIR);
                        let thin_out2 = std::process::Command::new(&lld_bin)
                            .args(["-flavor", "gnu", "-r", "--thinlto-index-only", &prefix_replace])
                            .arg(&a_bc)
                            .arg(&b_bc)
                            .output()
                            .unwrap();
                        if thin_out2.status.success() {
                            let a_idx2_bytes = std::fs::read(bc_dir.join("a.bc.thinlto.bc")).unwrap();
                            let a_idx2_digest = blake3::hash(&a_idx2_bytes).to_hex().to_string();
                            let sid = next_sid;
                            next_sid += 1;
                            write_frame(
                                &mut l_client,
                                &DataRequest {
                                    stream_id: sid,
                                    payload: Some(data_request::Payload::StageBlobHeader(
                                        StageBlobHeader {
                                            blob: Some(BlobKeySpec {
                                                digest: a_idx2_digest.clone(),
                                                is_executable: false,
                                                is_tree_bundle: false,
                                            }),
                                            total_size_bytes: a_idx2_bytes.len() as u64,
                                        },
                                    )),
                                },
                            )
                            .await
                            .unwrap();
                            let ack = send_data(
                                &mut l_client,
                                DataRequest {
                                    stream_id: sid,
                                    payload: Some(data_request::Payload::StageBlobChunk(
                                        StageBlobChunk {
                                            data: a_idx2_bytes,
                                            is_last: true,
                                        },
                                    )),
                                },
                            )
                            .await;
                            assert!(matches!(
                                ack.payload,
                                Some(data_response::Payload::StageBlobAck(StageBlobAck { ok: true, .. }))
                            ));

                            let compile_sid = next_sid;
                            write_frame(
                                &mut l_client,
                                &DataRequest {
                                    stream_id: compile_sid,
                                    payload: Some(data_request::Payload::RunDtltoBackendJob(
                                        RunDtltoBackendJobRequest {
                                            task_id: "t-real".to_string(),
                                            batch_id: "b-linux".to_string(),
                                            parent_job_id: "j-linux".to_string(),
                                            llvm_major: major,
                                            target_triple: host_triple.to_string(),
                                            common_backend_args: vec![
                                                format!("--target={host_triple}"),
                                                "-O2".to_string(),
                                                "-fpic".to_string(),
                                            ],
                                            primary_bc_name: "a.bc".to_string(),
                                            primary_bc_digest: a_digest,
                                            index_bc_name: "a.bc.thinlto.bc".to_string(),
                                            index_bc_digest: a_idx2_digest,
                                            imports: vec![crate::proto::ThinLtoImportInput {
                                                name: "b.bc".to_string(),
                                                digest: b_digest,
                                            }],
                                            min_memory_bytes: 0,
                                            timeout_secs: 30,
                                        },
                                    )),
                                },
                            )
                            .await
                            .unwrap();

                            let mut compiled_obj = Vec::new();
                            loop {
                                let resp = read_frame::<_, DataResponse>(&mut l_client)
                                    .await
                                    .unwrap()
                                    .unwrap();
                                assert_eq!(resp.stream_id, compile_sid);
                                match resp.payload {
                                    Some(data_response::Payload::DtltoBackendObjectChunk(c)) => {
                                        compiled_obj.extend_from_slice(&c.data);
                                    }
                                    Some(data_response::Payload::DtltoBackendJobDone(done)) => {
                                        assert!(done.ok, "real DTLTO backend job failed: {}", done.error);
                                        assert_eq!(compiled_obj.len() as u64, done.obj_raw_size);
                                        assert_eq!(
                                            blake3::hash(&compiled_obj).to_hex().to_string(),
                                            done.obj_digest
                                        );
                                        break;
                                    }
                                    other => panic!("unexpected DTLTO backend response: {other:?}"),
                                }
                            }
                        }
                    }
                }

                drop(l_client);
                let _ = l_shutdown_tx.send(());
                l_server_task.await.unwrap().unwrap();
            }
        }
    }
}
