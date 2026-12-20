use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};

use crate::cas::{CasBlobKey, CasStore};
use crate::coordinator::validate::MAX_REMOTE_C_OBJECT_BYTES;
use crate::guest_proto::{
    BlobKeySpec, CancelStreamRequest, ControlRequest, ControlResponse, DataRequest, DataResponse,
    DEFAULT_GUEST_BLOB_CHUNK_BYTES, DropCachesAck, DropCachesRequest, FrameError,
    GUEST_CANCEL_GRACE, GuestCapabilities, GuestStream, MAX_GUEST_ERROR_REASON_BYTES,
    MAX_QUERY_BLOBS_PER_REQUEST, MAX_SLOT_BOOST_REQUESTS_PER_JOB, MountToolchainAck,
    MountToolchainRequest, ProbeCapabilitiesRequest, QueryPresentBlobsRequest, ResetCheckAck,
    ResetCheckRequest, RunBitcodeCguInputChunk, RunBitcodeCguJobRequest, RunClangInputChunk,
    RunClangJobRequest, RunRustcJobRequest, RustcBitcodeCguResultHeader,
    RustcBitcodeResultsClosed, RustcOutcomeKind, RustcSlotBoostGrant, StageBlobChunk,
    StageBlobHeader, UnmountToolchainAck, UnmountToolchainRequest, control_request,
    control_response, data_request, data_response, firecracker_vsock_connect_handshake, read_frame,
    write_frame,
};
use crate::proto::{InputFile, InputKind, LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES};
use crate::worker::bitcode::{MAX_BITCODE_INPUT_BYTES, MAX_BITCODE_OBJECT_BYTES};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::clang::MAX_C_OBJECT_STDIO_BYTES;
use crate::worker::executor::{
    ExecutionOutcome, MAX_CONCURRENT_BITCODE_CGU_READS, OutputUploadEntry, OutputUploadPayload,
    OutputUploader, PipelinedMetadataEmit,
};
use crate::worker::guest_verify::{
    GuestProtocolViolation, HostOutputBlobReceiver, HostRustcVerifySpec, VerifiedBitcodeEmit,
    VerifiedBitcodeObject, VerifiedBitcodePayload, VerifiedPipelinedMetadata,
    verify_guest_bitcode_outcome, verify_guest_clang_outcome,
};

const WRITER_QUEUE_CAPACITY: usize = 128;
const STREAM_QUEUE_CAPACITY: usize = 64;
const MAX_GUEST_DTLTO_CLANG_BACKENDS: usize = 32;
const MAX_GUEST_DTLTO_CLANG_TARGETS: usize = 128;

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

fn cap_error_reason(msg: &str) -> String {
    if msg.len() <= MAX_GUEST_ERROR_REASON_BYTES {
        return msg.to_string();
    }
    let mut end = MAX_GUEST_ERROR_REASON_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_string()
}

fn clone_frame_error(err: &FrameError) -> FrameError {
    match err {
        FrameError::Io(e) => FrameError::Io(std::io::Error::new(e.kind(), e.to_string())),
        FrameError::UnexpectedEof => FrameError::UnexpectedEof,
        FrameError::FrameTooLarge { len, max } => FrameError::FrameTooLarge {
            len: *len,
            max: *max,
        },
        FrameError::EmptyFrame => FrameError::EmptyFrame,
        FrameError::Decode(e) => FrameError::Decode(e.clone()),
        FrameError::Encode(e) => FrameError::Encode(*e),
        FrameError::HandshakeFailed(s) => FrameError::HandshakeFailed(s.clone()),
    }
}

async fn recv_cancel(cancel: oneshot::Receiver<()>) {
    if cancel.await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[async_trait::async_trait]
pub trait HostGuestSlotBridge: Send + Sync {
    async fn on_slots_released(&self, job_id: &str, released_slots: u32);
    async fn request_link_boost(&self, job_id: &str, desired_extra_slots: u32) -> u32;
}

#[derive(Default)]
pub struct RunRustcGuestHooks {
    pub pipelined_tx: Option<mpsc::Sender<PipelinedMetadataEmit>>,
    pub bitcode_emit_tx: Option<mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>>,
    pub bitcode_result_rx: Option<mpsc::UnboundedReceiver<crate::proto::BitcodeCguResult>>,
    pub slot_bridge: Option<Arc<dyn HostGuestSlotBridge>>,
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn abort_now(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort_now();
    }
}

struct BoostGrantRollbackGuard {
    rx: Option<oneshot::Receiver<u32>>,
    bridge: Arc<dyn HostGuestSlotBridge>,
    job_id: String,
}

impl BoostGrantRollbackGuard {
    fn rx_mut(&mut self) -> Option<&mut oneshot::Receiver<u32>> {
        self.rx.as_mut()
    }

    fn disarm(&mut self) {
        let _ = self.rx.take();
    }
}

impl Drop for BoostGrantRollbackGuard {
    fn drop(&mut self) {
        if let Some(mut rx) = self.rx.take() {
            rx.close();
            if let Ok(g) = rx.try_recv()
                && g > 0
            {
                let bridge = Arc::clone(&self.bridge);
                let job_id = std::mem::take(&mut self.job_id);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        bridge.on_slots_released(&job_id, g).await;
                    });
                }
            }
        }
    }
}

async fn recv_boost_grant(
    guard: &mut Option<BoostGrantRollbackGuard>,
) -> Result<u32, oneshot::error::RecvError> {
    match guard.as_mut().and_then(|g| g.rx_mut()) {
        Some(rx) => rx.await,
        None => std::future::pending().await,
    }
}

fn send_slot_boost_grant_nonblocking(
    writer_tx: &mpsc::Sender<DataRequest>,
    stream_id: u64,
    granted_extra_slots: u32,
) {
    let req = DataRequest {
        stream_id,
        payload: Some(data_request::Payload::RustcSlotBoostGrant(
            RustcSlotBoostGrant {
                granted_extra_slots,
            },
        )),
    };
    match writer_tx.try_send(req) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(req)) => {
            let tx = writer_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(req).await;
            });
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

async fn send_bitcode_result_to_guest(
    writer_tx: &mpsc::Sender<DataRequest>,
    stream_id: u64,
    uploader: &Arc<dyn OutputUploader>,
    res: crate::proto::BitcodeCguResult,
) -> bool {
    let send_fallback = || async {
        let hdr = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RustcBitcodeCguResultHeader(
                RustcBitcodeCguResultHeader {
                    cgu_id: res.cgu_id.clone(),
                    compile_locally: true,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                },
            )),
        };
        writer_tx.send(hdr).await.is_ok()
    };

    if res.compile_locally {
        return send_fallback().await;
    }

    if res.obj_raw_size == 0
        || res.obj_raw_size > MAX_BITCODE_OBJECT_BYTES as u64
        || CasStore::validate_digest(&res.obj_digest).is_err()
    {
        return send_fallback().await;
    }

    let raw_bytes = if !res.obj_zstd_inline.is_empty() {
        let Ok(raw_len) = usize::try_from(res.obj_raw_size) else {
            return send_fallback().await;
        };
        let zstd = res.obj_zstd_inline.clone();
        match tokio::task::spawn_blocking(move || {
            crate::worker::bitcode::decompress_bitcode_inline(&zstd, raw_len)
        })
        .await
        {
            Ok(Ok(bytes)) => bytes,
            _ => return send_fallback().await,
        }
    } else {
        match uploader
            .download_blob_bytes(&res.obj_digest, res.obj_raw_size)
            .await
        {
            Ok(bytes) => bytes,
            Err(_) => return send_fallback().await,
        }
    };

    if raw_bytes.len() as u64 != res.obj_raw_size {
        return send_fallback().await;
    }

    let hdr = DataRequest {
        stream_id,
        payload: Some(data_request::Payload::RustcBitcodeCguResultHeader(
            RustcBitcodeCguResultHeader {
                cgu_id: res.cgu_id,
                compile_locally: false,
                obj_digest: res.obj_digest,
                obj_raw_size: res.obj_raw_size,
            },
        )),
    };
    if writer_tx.send(hdr).await.is_err() {
        return false;
    }

    let mut offset = 0usize;
    while offset < raw_bytes.len() {
        let end = (offset + DEFAULT_GUEST_BLOB_CHUNK_BYTES).min(raw_bytes.len());
        let is_last = end == raw_bytes.len();
        let chunk = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RustcBitcodeCguResultChunk(
                crate::guest_proto::RustcBitcodeCguResultChunk {
                    data: raw_bytes[offset..end].to_vec(),
                    is_last,
                },
            )),
        };
        if writer_tx.send(chunk).await.is_err() {
            return false;
        }
        offset = end;
    }

    true
}

type PipelinedTaskOutcome = Result<Option<(String, u64)>, (String, String)>;

fn spawn_pipelined_metadata_task(
    pipelined_tasks: &mut tokio::task::JoinSet<PipelinedTaskOutcome>,
    verified: VerifiedPipelinedMetadata,
    pipelined_tx: Option<mpsc::Sender<PipelinedMetadataEmit>>,
    bg_uploader: Option<Arc<dyn OutputUploader>>,
) {
    let digest = verified.metadata.digest.clone();
    let size_bytes = verified.metadata.size_bytes;
    let raw = verified.raw_bytes;
    let metadata = verified.metadata;
    let json_artifact_line = verified.json_artifact_line;

    if size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64 {
        let Some(tx) = pipelined_tx else {
            return;
        };
        pipelined_tasks.spawn(async move {
            if let Ok(inline_blob) =
                tokio::task::spawn_blocking(move || crate::cas::encode_inline_blob(digest, raw))
                    .await
            {
                let _ = tx
                    .send(PipelinedMetadataEmit {
                        metadata,
                        json_artifact_line,
                        inline_blob: Some(inline_blob),
                    })
                    .await;
            }
            Ok(None)
        });
    } else {
        let uploader = bg_uploader.expect("pipelining requires bg_uploader");
        pipelined_tasks.spawn(async move {
            let entry = OutputUploadEntry {
                digest: digest.clone(),
                is_executable: false,
                payload: OutputUploadPayload::Bytes(raw),
            };
            match uploader.upload_blob_entries(vec![entry]).await {
                Ok(()) => {
                    if let Some(tx) = pipelined_tx {
                        let _ = tx
                            .send(PipelinedMetadataEmit {
                                metadata,
                                json_artifact_line,
                                inline_blob: None,
                            })
                            .await;
                    }
                    Ok(Some((digest, size_bytes)))
                }
                Err(e) => Err((digest, format!("{e:#}"))),
            }
        });
    }
}

fn handle_pipelined_task_join(
    maybe_pipe: Option<Result<PipelinedTaskOutcome, tokio::task::JoinError>>,
    receiver: &mut HostOutputBlobReceiver,
    failed_pipelined_uploads: &mut HashMap<String, String>,
    pipelined_task_panic_err: &mut Option<String>,
) {
    match maybe_pipe {
        Some(Ok(Ok(Some((d, sz))))) => receiver.confirm_pipelined_upload(d, sz),
        Some(Ok(Ok(None))) => {}
        Some(Ok(Err((d, err)))) => {
            failed_pipelined_uploads.insert(d, err);
        }
        Some(Err(join_err)) if pipelined_task_panic_err.is_none() => {
            *pipelined_task_panic_err = Some(join_err.to_string());
        }
        Some(Err(_)) | None => {}
    }
}

fn spawn_bitcode_emit_upload_task(
    bg_tasks: &mut tokio::task::JoinSet<()>,
    cgu_read_sem: &Arc<tokio::sync::Semaphore>,
    uploader: Arc<dyn OutputUploader>,
    emit_tx_opt: Option<mpsc::UnboundedSender<crate::proto::BitcodeCguEmit>>,
    fallback_tx: Option<mpsc::UnboundedSender<crate::proto::BitcodeCguResult>>,
    parent_job_id: String,
    verified: VerifiedBitcodeEmit,
) {
    let sem = Arc::clone(cgu_read_sem);
    bg_tasks.spawn(async move {
        let Ok(_permit) = sem.acquire_owned().await else {
            return;
        };
        let cgu_id = verified.cgu_id;
        let bc_digest = verified.bc_digest;
        let bc_raw_size = verified.bc_raw_size;

        let push_fallback = |fb_opt: &Option<mpsc::UnboundedSender<crate::proto::BitcodeCguResult>>,
                             p_job_id: &str,
                             cgu: &str| {
            if let Some(fb) = fb_opt {
                let _ = fb.send(crate::proto::BitcodeCguResult {
                    parent_job_id: p_job_id.to_string(),
                    cgu_id: cgu.to_string(),
                    compile_locally: true,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    obj_zstd_inline: Vec::new(),
                });
            }
        };

        let Some(emit_tx) = emit_tx_opt else {
            push_fallback(&fallback_tx, &parent_job_id, &cgu_id);
            return;
        };

        let (bc_zstd_inline, upload_payload) = match verified.payload {
            VerifiedBitcodePayload::Bytes(raw) => {
                if raw.len() <= crate::worker::bitcode::BITCODE_INLINE_MAX_RAW_BYTES {
                    let compress_res = tokio::task::spawn_blocking(move || {
                        let compressed = crate::worker::bitcode::compress_bitcode_inline(&raw);
                        (compressed, raw)
                    })
                    .await;
                    match compress_res {
                        Ok((Ok(Some(zstd)), _)) => (zstd, None),
                        Ok((Ok(None), raw)) => (Vec::new(), Some(OutputUploadPayload::Bytes(raw))),
                        Ok((Err(_), _)) | Err(_) => {
                            push_fallback(&fallback_tx, &parent_job_id, &cgu_id);
                            return;
                        }
                    }
                } else {
                    (Vec::new(), Some(OutputUploadPayload::Bytes(raw)))
                }
            }
            VerifiedBitcodePayload::TempFile { file, size_bytes } => {
                let entry = OutputUploadEntry {
                    digest: bc_digest.clone(),
                    is_executable: false,
                    payload: OutputUploadPayload::File {
                        path: file.path().to_path_buf(),
                        size_bytes,
                    },
                };
                if uploader.upload_blob_entries(vec![entry]).await.is_err() {
                    drop(file);
                    push_fallback(&fallback_tx, &parent_job_id, &cgu_id);
                    return;
                }
                drop(file);
                (Vec::new(), None)
            }
        };

        if let Some(payload) = upload_payload {
            let entry = OutputUploadEntry {
                digest: bc_digest.clone(),
                is_executable: false,
                payload,
            };
            if uploader.upload_blob_entries(vec![entry]).await.is_err() {
                push_fallback(&fallback_tx, &parent_job_id, &cgu_id);
                return;
            }
        }

        let emit = crate::proto::BitcodeCguEmit {
            parent_job_id: parent_job_id.clone(),
            cgu_id: cgu_id.clone(),
            bc_digest,
            bc_raw_size,
            bc_zstd_inline,
        };
        if emit_tx.send(emit).is_err() {
            push_fallback(&fallback_tx, &parent_job_id, &cgu_id);
        }
    });
}

pub struct GuestControlClient {
    stream: GuestStream,
    next_req_id: u64,
}

impl GuestControlClient {
    pub async fn connect_uds_with_handshake(
        uds_path: &Path,
        port: u32,
        timeout: Duration,
    ) -> Result<Self, GuestProtocolViolation> {
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(uds_path))
            .await
            .map_err(|_| GuestProtocolViolation::Timeout(timeout))?
            .map_err(FrameError::Io)?;
        firecracker_vsock_connect_handshake(&mut stream, port, timeout).await?;
        Ok(Self::from_stream(GuestStream::Unix(stream)))
    }

    pub fn from_stream(stream: GuestStream) -> Self {
        Self {
            stream,
            next_req_id: 1,
        }
    }

    async fn send_request(
        &mut self,
        payload: control_request::Payload,
        timeout: Duration,
    ) -> Result<control_response::Payload, GuestProtocolViolation> {
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.checked_add(1).ok_or_else(|| {
            GuestProtocolViolation::Policy("control req_id overflow".to_string())
        })?;

        let req = ControlRequest {
            req_id,
            payload: Some(payload),
        };

        let resp = tokio::time::timeout(timeout, async {
            write_frame(&mut self.stream, &req).await?;
            let maybe_resp: Option<ControlResponse> = read_frame(&mut self.stream).await?;
            maybe_resp.ok_or(GuestProtocolViolation::Framing(FrameError::UnexpectedEof))
        })
        .await
        .map_err(|_| GuestProtocolViolation::Timeout(timeout))??;

        if resp.req_id != req_id {
            return Err(GuestProtocolViolation::Policy(format!(
                "control response req_id mismatch: expected {req_id}, got {}",
                resp.req_id
            )));
        }
        if resp.error.len() > MAX_GUEST_ERROR_REASON_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "control response error length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
                resp.error.len()
            )));
        }
        if !resp.ok {
            return Err(GuestProtocolViolation::Policy(resp.error));
        }
        resp.payload.ok_or_else(|| {
            GuestProtocolViolation::Policy("control response missing payload".to_string())
        })
    }

    pub async fn reset_check(
        &mut self,
        req: ResetCheckRequest,
        timeout: Duration,
    ) -> Result<ResetCheckAck, GuestProtocolViolation> {
        match self
            .send_request(control_request::Payload::ResetCheck(req), timeout)
            .await?
        {
            control_response::Payload::ResetCheckAck(ack) => Ok(ack),
            _ => Err(GuestProtocolViolation::Policy(
                "unexpected control response payload for ResetCheck".to_string(),
            )),
        }
    }

    pub async fn mount_toolchain(
        &mut self,
        req: MountToolchainRequest,
        timeout: Duration,
    ) -> Result<MountToolchainAck, GuestProtocolViolation> {
        let expected_slot = req.slot;
        match self
            .send_request(control_request::Payload::MountToolchain(req), timeout)
            .await?
        {
            control_response::Payload::MountToolchainAck(ack) => {
                if ack.slot != expected_slot
                    || ack.mount_path.is_empty()
                    || ack.mount_path.len() > 4096
                {
                    return Err(GuestProtocolViolation::Policy(format!(
                        "invalid MountToolchainAck: slot={} (expected {expected_slot}), mount_path={:?}",
                        ack.slot, ack.mount_path
                    )));
                }
                Ok(ack)
            }
            _ => Err(GuestProtocolViolation::Policy(
                "unexpected control response payload for MountToolchain".to_string(),
            )),
        }
    }

    pub async fn unmount_toolchain(
        &mut self,
        req: UnmountToolchainRequest,
        timeout: Duration,
    ) -> Result<UnmountToolchainAck, GuestProtocolViolation> {
        let expected_slot = req.slot;
        match self
            .send_request(control_request::Payload::UnmountToolchain(req), timeout)
            .await?
        {
            control_response::Payload::UnmountToolchainAck(ack) => {
                if ack.slot != expected_slot {
                    return Err(GuestProtocolViolation::Policy(format!(
                        "invalid UnmountToolchainAck: slot={} (expected {expected_slot})",
                        ack.slot
                    )));
                }
                Ok(ack)
            }
            _ => Err(GuestProtocolViolation::Policy(
                "unexpected control response payload for UnmountToolchain".to_string(),
            )),
        }
    }

    pub async fn drop_caches(
        &mut self,
        timeout: Duration,
    ) -> Result<DropCachesAck, GuestProtocolViolation> {
        match self
            .send_request(
                control_request::Payload::DropCaches(DropCachesRequest {}),
                timeout,
            )
            .await?
        {
            control_response::Payload::DropCachesAck(ack) => Ok(ack),
            _ => Err(GuestProtocolViolation::Policy(
                "unexpected control response payload for DropCaches".to_string(),
            )),
        }
    }

    pub async fn probe_capabilities(
        &mut self,
        timeout: Duration,
    ) -> Result<GuestCapabilities, GuestProtocolViolation> {
        match self
            .send_request(
                control_request::Payload::ProbeCapabilities(ProbeCapabilitiesRequest {}),
                timeout,
            )
            .await?
        {
            control_response::Payload::ProbeCapabilitiesAck(caps) => {
                if caps.host_triple.is_empty() || caps.host_triple.len() > 256 {
                    return Err(GuestProtocolViolation::Policy(format!(
                        "invalid GuestCapabilities host_triple {:?}",
                        caps.host_triple
                    )));
                }
                if let Some(ref c) = caps.clang {
                    let valid = c.clang_version.len() <= 128
                        && c.version_banner.len() <= 1024
                        && c.supported_targets.len() <= 128
                        && c.supported_targets.iter().all(|t| t.len() <= 256)
                        && c.supported_languages.len() <= 32
                        && c.supported_languages.iter().all(|l| l.len() <= 64)
                        && c.target_capabilities.len() <= 128
                        && c.target_capabilities.iter().all(|tc| {
                            tc.target_triple.len() <= 256
                                && tc.languages.len() <= 32
                                && tc.languages.iter().all(|l| l.len() <= 64)
                        });
                    if !valid {
                        return Err(GuestProtocolViolation::Policy(
                            "invalid GuestCapabilities.clang field bounds".to_string(),
                        ));
                    }
                }
                if caps.dtlto_clang_backends.len() > MAX_GUEST_DTLTO_CLANG_BACKENDS
                    || !caps.dtlto_clang_backends.iter().all(|b| {
                        (crate::worker::clang::MIN_DTLTO_CLANG_MAJOR..=1000).contains(&b.llvm_major)
                            && !b.supported_targets.is_empty()
                            && b.supported_targets.len() <= MAX_GUEST_DTLTO_CLANG_TARGETS
                            && b.supported_targets.iter().all(|t| {
                                t.len() <= 256 && crate::toolchain::validate_toolchain_spec(t)
                            })
                    })
                {
                    return Err(GuestProtocolViolation::Policy(
                        "invalid GuestCapabilities.dtlto_clang_backends field bounds".to_string(),
                    ));
                }
                Ok(caps)
            }
            _ => Err(GuestProtocolViolation::Policy(
                "unexpected control response payload for ProbeCapabilities".to_string(),
            )),
        }
    }
}

type StreamSender = mpsc::Sender<Result<DataResponse, GuestProtocolViolation>>;
type StreamReceiver = mpsc::Receiver<Result<DataResponse, GuestProtocolViolation>>;

struct DataClientShared {
    next_stream_id: AtomicU64,
    tainted: AtomicBool,
    pending: Mutex<HashMap<u64, StreamSender>>,
}

impl DataClientShared {
    fn new() -> Self {
        Self {
            next_stream_id: AtomicU64::new(1),
            tainted: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_stream_id(&self) -> Result<u64, GuestProtocolViolation> {
        let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            self.tainted.store(true, Ordering::Release);
            return Err(GuestProtocolViolation::Policy(
                "data stream_id wrapped to 0".to_string(),
            ));
        }
        Ok(id)
    }

    fn taint(&self) {
        self.tainted.store(true, Ordering::Release);
    }

    fn is_tainted(&self) -> bool {
        self.tainted.load(Ordering::Acquire)
    }

    fn fail_all_pending(&self, err: &GuestProtocolViolation) {
        self.taint();
        let senders: Vec<StreamSender> = {
            let mut guard = self.pending.lock().expect("guest data pending mutex poisoned");
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in senders {
            let cloned = match err {
                GuestProtocolViolation::Framing(f) => {
                    GuestProtocolViolation::Framing(clone_frame_error(f))
                }
                GuestProtocolViolation::Timeout(d) => GuestProtocolViolation::Timeout(*d),
                GuestProtocolViolation::Policy(s) => GuestProtocolViolation::Policy(s.clone()),
                GuestProtocolViolation::IntegrityMismatch { digest, detail } => {
                    GuestProtocolViolation::IntegrityMismatch {
                        digest: digest.clone(),
                        detail: detail.clone(),
                    }
                }
            };
            let _ = tx.try_send(Err(cloned));
        }
    }
}

struct StreamGuard<'a> {
    shared: &'a DataClientShared,
    stream_id: u64,
}

impl Drop for StreamGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.pending.lock() {
            guard.remove(&self.stream_id);
        }
    }
}

struct GuestDataClientInner {
    shared: Arc<DataClientShared>,
    staging_dir: Option<PathBuf>,
    writer_tx: mpsc::Sender<DataRequest>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl GuestDataClientInner {
    fn send_cancel_nonblocking(&self, target_stream_id: u64, reason: String) {
        let Ok(cancel_stream_id) = self.shared.alloc_stream_id() else {
            return;
        };
        let req = DataRequest {
            stream_id: cancel_stream_id,
            payload: Some(data_request::Payload::CancelStream(CancelStreamRequest {
                target_stream_id,
                reason,
            })),
        };
        match self.writer_tx.try_send(req) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(req)) => {
                let tx = self.writer_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(req).await;
                });
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

impl Drop for GuestDataClientInner {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

#[derive(Clone)]
pub struct GuestDataClient {
    inner: Arc<GuestDataClientInner>,
}

impl GuestDataClient {
    pub async fn connect_uds_with_handshake(
        uds_path: &Path,
        port: u32,
        timeout: Duration,
        staging_dir: Option<PathBuf>,
    ) -> Result<Self, GuestProtocolViolation> {
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(uds_path))
            .await
            .map_err(|_| GuestProtocolViolation::Timeout(timeout))?
            .map_err(FrameError::Io)?;
        firecracker_vsock_connect_handshake(&mut stream, port, timeout).await?;
        Ok(Self::from_stream(GuestStream::Unix(stream), staging_dir))
    }

    pub fn from_stream(stream: GuestStream, staging_dir: Option<PathBuf>) -> Self {
        let (mut read_half, mut write_half) = stream.into_split();
        let shared = Arc::new(DataClientShared::new());
        let (writer_tx, mut writer_rx) = mpsc::channel::<DataRequest>(WRITER_QUEUE_CAPACITY);

        let reader_shared = Arc::clone(&shared);
        let reader_task = tokio::spawn(async move {
            loop {
                match read_frame::<_, DataResponse>(&mut read_half).await {
                    Ok(Some(resp)) => {
                        if resp.stream_id == 0 {
                            let err = GuestProtocolViolation::Policy(
                                "guest sent DataResponse with stream_id == 0".to_string(),
                            );
                            reader_shared.fail_all_pending(&err);
                            break;
                        }
                        let tx = {
                            let guard = reader_shared
                                .pending
                                .lock()
                                .expect("guest data pending mutex poisoned");
                            guard.get(&resp.stream_id).cloned()
                        };
                        if let Some(tx) = tx {
                            // Silently ignore send failure if the receiver dropped mid-cancel.
                            let _ = tx.send(Ok(resp)).await;
                        }
                    }
                    Ok(None) => {
                        let err = GuestProtocolViolation::Framing(FrameError::UnexpectedEof);
                        reader_shared.fail_all_pending(&err);
                        break;
                    }
                    Err(frame_err) => {
                        let err = GuestProtocolViolation::Framing(frame_err);
                        reader_shared.fail_all_pending(&err);
                        break;
                    }
                }
            }
        });

        let writer_shared = Arc::clone(&shared);
        let writer_task = tokio::spawn(async move {
            while let Some(req) = writer_rx.recv().await {
                if let Err(frame_err) = write_frame(&mut write_half, &req).await {
                    let err = GuestProtocolViolation::Framing(frame_err);
                    writer_shared.fail_all_pending(&err);
                    break;
                }
            }
        });

        Self {
            inner: Arc::new(GuestDataClientInner {
                shared,
                staging_dir,
                writer_tx,
                reader_task,
                writer_task,
            }),
        }
    }

    pub fn is_tainted(&self) -> bool {
        self.inner.shared.is_tainted()
    }

    fn ensure_untainted(&self) -> Result<(), GuestProtocolViolation> {
        if self.is_tainted() {
            return Err(GuestProtocolViolation::Policy(
                "guest data client is tainted".to_string(),
            ));
        }
        Ok(())
    }

    fn register_stream(&self) -> Result<(u64, StreamReceiver, StreamGuard<'_>), GuestProtocolViolation> {
        self.ensure_untainted()?;
        let stream_id = self.inner.shared.alloc_stream_id()?;
        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        {
            let mut guard = self
                .inner
                .shared
                .pending
                .lock()
                .expect("guest data pending mutex poisoned");
            guard.insert(stream_id, tx);
        }
        // Re-check taint after insertion in case reader died concurrently.
        if self.is_tainted() {
            if let Ok(mut guard) = self.inner.shared.pending.lock() {
                guard.remove(&stream_id);
            }
            return Err(GuestProtocolViolation::Policy(
                "guest data client is tainted".to_string(),
            ));
        }
        Ok((
            stream_id,
            rx,
            StreamGuard {
                shared: &self.inner.shared,
                stream_id,
            },
        ))
    }

    async fn send_request_at(
        &self,
        req: DataRequest,
        deadline: tokio::time::Instant,
        timeout_for_err: Duration,
    ) -> Result<(), GuestProtocolViolation> {
        match tokio::time::timeout_at(deadline, self.inner.writer_tx.send(req)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof))
            }
            Err(_) => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Timeout(timeout_for_err))
            }
        }
    }

    async fn recv_response_at(
        &self,
        rx: &mut StreamReceiver,
        deadline: tokio::time::Instant,
        timeout_for_err: Duration,
    ) -> Result<DataResponse, GuestProtocolViolation> {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Ok(resp))) => Ok(resp),
            Ok(Some(Err(v))) => {
                self.inner.shared.taint();
                Err(v)
            }
            Ok(None) => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof))
            }
            Err(_) => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Timeout(timeout_for_err))
            }
        }
    }

    pub async fn query_present_blobs(
        &self,
        blobs: Vec<BlobKeySpec>,
        timeout: Duration,
    ) -> Result<Vec<bool>, GuestProtocolViolation> {
        self.ensure_untainted()?;
        if blobs.is_empty() {
            return Ok(Vec::new());
        }
        if blobs.len() > MAX_QUERY_BLOBS_PER_REQUEST {
            return Err(GuestProtocolViolation::Policy(format!(
                "QueryPresentBlobs batch size {} exceeds max {MAX_QUERY_BLOBS_PER_REQUEST}",
                blobs.len()
            )));
        }

        let expected_len = blobs.len();
        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::QueryPresentBlobs(
                QueryPresentBlobsRequest { blobs },
            )),
        };
        self.send_request_at(req, deadline, timeout).await?;

        let resp = self.recv_response_at(&mut rx, deadline, timeout).await?;
        match resp.payload {
            Some(data_response::Payload::QueryPresentBlobsResp(r)) => {
                if r.present.len() != expected_len {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(format!(
                        "QueryPresentBlobsResponse length {} does not match request {expected_len}",
                        r.present.len()
                    )));
                }
                Ok(r.present)
            }
            Some(data_response::Payload::StreamError(err)) => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Policy(cap_error_reason(
                    &err.message,
                )))
            }
            _ => {
                self.inner.shared.taint();
                Err(GuestProtocolViolation::Policy(
                    "unexpected DataResponse payload for QueryPresentBlobs".to_string(),
                ))
            }
        }
    }

    pub async fn stage_blob_from_reader<R: AsyncRead + Unpin>(
        &self,
        blob: BlobKeySpec,
        total_size_bytes: u64,
        reader: &mut R,
        timeout: Duration,
    ) -> Result<(), StageInputsError> {
        self.ensure_untainted()?;
        CasStore::validate_digest(&blob.digest).map_err(anyhow::Error::new)?;

        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let header_req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::StageBlobHeader(StageBlobHeader {
                blob: Some(blob),
                total_size_bytes,
            })),
        };
        self.send_request_at(header_req, deadline, timeout).await?;

        struct StageCancelOnDrop {
            inner: Arc<GuestDataClientInner>,
            stream_id: u64,
            armed: bool,
        }

        impl Drop for StageCancelOnDrop {
            fn drop(&mut self) {
                if self.armed && !self.inner.shared.is_tainted() {
                    self.inner.send_cancel_nonblocking(
                        self.stream_id,
                        "host cancelled input staging".to_string(),
                    );
                }
            }
        }

        let mut cancel_guard = StageCancelOnDrop {
            inner: Arc::clone(&self.inner),
            stream_id,
            armed: true,
        };

        if total_size_bytes > 0 {
            let mut sent_bytes: u64 = 0;
            let mut buf = vec![0u8; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
            let sleep = tokio::time::sleep_until(deadline);
            tokio::pin!(sleep);
            while sent_bytes < total_size_bytes {
                let remaining = total_size_bytes - sent_bytes;
                let max_read = (remaining as usize).min(buf.len());
                let read_res =
                    tokio::time::timeout_at(deadline, reader.read(&mut buf[..max_read])).await;
                let n = match read_res {
                    Ok(Ok(0)) => {
                        cancel_guard.armed = false;
                        self.inner.send_cancel_nonblocking(
                            stream_id,
                            "host reader hit premature EOF".to_string(),
                        );
                        return Err(StageInputsError::HostCas(anyhow::anyhow!(
                            "premature EOF reading host input blob at {sent_bytes}/{total_size_bytes} bytes"
                        )));
                    }
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        cancel_guard.armed = false;
                        self.inner.send_cancel_nonblocking(
                            stream_id,
                            format!("host reader I/O error: {e}"),
                        );
                        return Err(StageInputsError::HostCas(
                            anyhow::Error::new(e).context("failed reading host input blob"),
                        ));
                    }
                    Err(_) => {
                        cancel_guard.armed = false;
                        self.inner.shared.taint();
                        return Err(StageInputsError::Guest(GuestProtocolViolation::Timeout(
                            timeout,
                        )));
                    }
                };

                sent_bytes = sent_bytes.checked_add(n as u64).ok_or_else(|| {
                    StageInputsError::HostCas(anyhow::anyhow!("staged byte count overflow"))
                })?;
                let is_last = sent_bytes == total_size_bytes;

                let chunk_req = DataRequest {
                    stream_id,
                    payload: Some(data_request::Payload::StageBlobChunk(StageBlobChunk {
                        data: buf[..n].to_vec(),
                        is_last,
                    })),
                };

                tokio::select! {
                    biased;
                    maybe_msg = rx.recv() => {
                        cancel_guard.armed = false;
                        self.inner.shared.taint();
                        let violation = match maybe_msg {
                            None => GuestProtocolViolation::Framing(FrameError::UnexpectedEof),
                            Some(Err(v)) => v,
                            Some(Ok(resp)) => match resp.payload {
                                Some(data_response::Payload::StageBlobAck(ack)) if !ack.ok => {
                                    GuestProtocolViolation::Policy(cap_error_reason(&ack.error))
                                }
                                Some(data_response::Payload::StreamError(err)) => {
                                    GuestProtocolViolation::Policy(cap_error_reason(&err.message))
                                }
                                _ => GuestProtocolViolation::Policy(
                                    "unexpected early DataResponse frame while streaming StageBlob chunks"
                                        .to_string(),
                                ),
                            },
                        };
                        return Err(StageInputsError::Guest(violation));
                    }
                    _ = &mut sleep => {
                        cancel_guard.armed = false;
                        self.inner.shared.taint();
                        return Err(StageInputsError::Guest(GuestProtocolViolation::Timeout(
                            timeout,
                        )));
                    }
                    send_res = self.inner.writer_tx.send(chunk_req) => {
                        if send_res.is_err() {
                            cancel_guard.armed = false;
                            self.inner.shared.taint();
                            return Err(StageInputsError::Guest(GuestProtocolViolation::Framing(
                                FrameError::UnexpectedEof,
                            )));
                        }
                    }
                }
            }
        }

        let resp = self.recv_response_at(&mut rx, deadline, timeout).await?;
        cancel_guard.armed = false;
        match resp.payload {
            Some(data_response::Payload::StageBlobAck(ack)) => {
                if !ack.ok {
                    self.inner.shared.taint();
                    return Err(StageInputsError::Guest(GuestProtocolViolation::Policy(
                        cap_error_reason(&ack.error),
                    )));
                }
                Ok(())
            }
            Some(data_response::Payload::StreamError(err)) => {
                self.inner.shared.taint();
                Err(StageInputsError::Guest(GuestProtocolViolation::Policy(
                    cap_error_reason(&err.message),
                )))
            }
            _ => {
                self.inner.shared.taint();
                Err(StageInputsError::Guest(GuestProtocolViolation::Policy(
                    "unexpected DataResponse payload for StageBlob".to_string(),
                )))
            }
        }
    }

    pub async fn stage_blob_bytes(
        &self,
        blob: BlobKeySpec,
        bytes: &[u8],
        timeout: Duration,
    ) -> Result<(), GuestProtocolViolation> {
        let mut cursor = std::io::Cursor::new(bytes);
        match self
            .stage_blob_from_reader(blob, bytes.len() as u64, &mut cursor, timeout)
            .await
        {
            Ok(()) => Ok(()),
            Err(StageInputsError::Guest(v)) => Err(v),
            Err(StageInputsError::HostCas(e)) => Err(GuestProtocolViolation::Policy(format!(
                "in-memory staging reader failed: {e}"
            ))),
        }
    }

    pub async fn stage_missing_inputs(
        &self,
        manifest: &[InputFile],
        host_cas: &Arc<CasStore>,
        timeout: Duration,
    ) -> Result<StageStats, StageInputsError> {
        self.ensure_untainted()?;

        let mut seen = HashSet::new();
        let mut unique_blobs = Vec::new();
        for input in manifest {
            let kind = InputKind::try_from(input.kind).map_err(|_| {
                StageInputsError::HostCas(anyhow::anyhow!(
                    "unknown InputKind {} in manifest",
                    input.kind
                ))
            })?;
            let spec = match kind {
                InputKind::Regular => BlobKeySpec {
                    digest: input.digest.clone(),
                    is_executable: input.is_executable,
                    is_tree_bundle: false,
                },
                InputKind::TreeBundle => BlobKeySpec {
                    digest: input.digest.clone(),
                    is_executable: false,
                    is_tree_bundle: true,
                },
                InputKind::Symlink => continue,
            };
            if seen.insert(spec.clone()) {
                unique_blobs.push(spec);
            }
        }

        let mut stats = StageStats {
            queried: unique_blobs.len(),
            ..Default::default()
        };
        if unique_blobs.is_empty() {
            return Ok(stats);
        }

        for chunk in unique_blobs.chunks(MAX_QUERY_BLOBS_PER_REQUEST) {
            let present_flags = self.query_present_blobs(chunk.to_vec(), timeout).await?;
            for (blob, present) in chunk.iter().zip(present_flags) {
                if present {
                    stats.reused += 1;
                    continue;
                }
                // TreeBundles are stored as raw MRTB0001 bytes under is_executable = false in host CAS.
                let cas_key = CasBlobKey::new(
                    &blob.digest,
                    if blob.is_tree_bundle {
                        false
                    } else {
                        blob.is_executable
                    },
                );
                let (_pin_guard, size_bytes) = host_cas
                    .pin_with_size(&cas_key, Duration::from_secs(60))
                    .map_err(anyhow::Error::new)?;
                let path = host_cas.blob_path(&cas_key).map_err(anyhow::Error::new)?;
                let mut file = tokio::fs::File::open(&path).await.map_err(|e| {
                    anyhow::Error::new(e)
                        .context(format!("failed opening host CAS blob {}", path.display()))
                })?;

                self.stage_blob_from_reader(blob.clone(), size_bytes, &mut file, timeout)
                    .await?;
                stats.staged += 1;
                stats.staged_bytes = stats
                    .staged_bytes
                    .checked_add(size_bytes)
                    .ok_or_else(|| anyhow::anyhow!("staged_bytes counter overflow"))?;
            }
        }

        Ok(stats)
    }

    pub async fn run_rustc_job(
        &self,
        req: RunRustcJobRequest,
        verify_spec: &HostRustcVerifySpec,
        host_uploader: &dyn OutputUploader,
        cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<ExecutionOutcome, GuestProtocolViolation> {
        if req.enable_pipelining || req.enable_slot_control || req.bitcode_shard_spec.is_some() {
            return Err(GuestProtocolViolation::Policy(
                "use run_rustc_job_with_hooks when pipelining, slot control, or bitcode sharding is enabled"
                    .to_string(),
            ));
        }
        self.run_rustc_job_inner(
            req,
            verify_spec,
            None,
            host_uploader,
            RunRustcGuestHooks::default(),
            cancel_rx,
            timeout,
        )
        .await
    }

    pub async fn run_rustc_job_with_hooks(
        &self,
        req: RunRustcJobRequest,
        verify_spec: &HostRustcVerifySpec,
        host_uploader: Arc<dyn OutputUploader>,
        hooks: RunRustcGuestHooks,
        cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<ExecutionOutcome, GuestProtocolViolation> {
        let uploader_ref: &dyn OutputUploader = host_uploader.as_ref();
        self.run_rustc_job_inner(
            req,
            verify_spec,
            Some(Arc::clone(&host_uploader)),
            uploader_ref,
            hooks,
            cancel_rx,
            timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_rustc_job_inner(
        &self,
        req: RunRustcJobRequest,
        verify_spec: &HostRustcVerifySpec,
        bg_uploader: Option<Arc<dyn OutputUploader>>,
        host_uploader: &dyn OutputUploader,
        hooks: RunRustcGuestHooks,
        mut cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<ExecutionOutcome, GuestProtocolViolation> {
        self.ensure_untainted()?;
        if matches!(cancel_rx.try_recv(), Ok(())) {
            return Ok(ExecutionOutcome::ExecutionError("job cancelled".to_string()));
        }

        let job_id = req.job_id.clone();
        let enable_pipelining = req.enable_pipelining;
        let enable_slot_control = req.enable_slot_control;
        let is_bitcode_shard = req.bitcode_shard_spec.is_some();
        let mut held_slots = req.cpu_slots.max(1);

        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let data_req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RunRustcJob(req)),
        };
        self.send_request_at(data_req, deadline, timeout).await?;

        let mut fallback_tx: Option<mpsc::UnboundedSender<crate::proto::BitcodeCguResult>> = None;
        let mut bitcode_result_guard = AbortOnDrop(None);
        if is_bitcode_shard {
            let bg_uploader_bc = bg_uploader
                .clone()
                .expect("bitcode shard requires bg_uploader");
            let (fb_tx, mut fb_rx) =
                mpsc::unbounded_channel::<crate::proto::BitcodeCguResult>();
            fallback_tx = Some(fb_tx);
            let res_rx_opt = hooks.bitcode_result_rx;
            let writer_tx = self.inner.writer_tx.clone();
            let handle = tokio::spawn(async move {
                let Some(mut res_rx) = res_rx_opt else {
                    let _ = writer_tx
                        .send(DataRequest {
                            stream_id,
                            payload: Some(data_request::Payload::RustcBitcodeResultsClosed(
                                RustcBitcodeResultsClosed {},
                            )),
                        })
                        .await;
                    return;
                };
                let mut fallback_closed = false;
                loop {
                    let res = tokio::select! {
                        biased;
                        maybe_res = res_rx.recv() => match maybe_res {
                            Some(r) => r,
                            None => {
                                let _ = writer_tx
                                    .send(DataRequest {
                                        stream_id,
                                        payload: Some(
                                            data_request::Payload::RustcBitcodeResultsClosed(
                                                RustcBitcodeResultsClosed {},
                                            ),
                                        ),
                                    })
                                    .await;
                                break;
                            }
                        },
                        maybe_fb = fb_rx.recv(), if !fallback_closed => match maybe_fb {
                            Some(r) => r,
                            None => {
                                fallback_closed = true;
                                continue;
                            }
                        },
                    };
                    if !send_bitcode_result_to_guest(&writer_tx, stream_id, &bg_uploader_bc, res)
                        .await
                    {
                        break;
                    }
                }
            });
            bitcode_result_guard = AbortOnDrop(Some(handle));
        }

        let mut receiver = HostOutputBlobReceiver::new(self.inner.staging_dir.clone());
        receiver.set_bitcode_shard(is_bitcode_shard);

        let mut pipelined_tasks: tokio::task::JoinSet<PipelinedTaskOutcome> =
            tokio::task::JoinSet::new();
        let mut failed_pipelined_uploads: HashMap<String, String> = HashMap::new();
        let mut pipelined_task_panic_err: Option<String> = None;
        let mut bg_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        let cgu_read_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BITCODE_CGU_READS));
        let mut boost_guard: Option<BoostGrantRollbackGuard> = None;
        let mut boost_count: usize = 0;

        let mut cancel_sent = false;
        let cancel_fut = recv_cancel(cancel_rx);
        tokio::pin!(cancel_fut);
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);

        let done = loop {
            let maybe_msg = tokio::select! {
                biased;
                _ = &mut cancel_fut, if !cancel_sent => {
                    cancel_sent = true;
                    bitcode_result_guard.abort_now();
                    self.inner.send_cancel_nonblocking(
                        stream_id,
                        "host cancelled rustc job".to_string(),
                    );
                    sleep.as_mut().reset(tokio::time::Instant::now() + GUEST_CANCEL_GRACE);
                    continue;
                }
                _ = &mut sleep => {
                    self.inner.shared.taint();
                    let err_timeout = if cancel_sent { GUEST_CANCEL_GRACE } else { timeout };
                    return Err(GuestProtocolViolation::Timeout(err_timeout));
                }
                grant_res = recv_boost_grant(&mut boost_guard), if boost_guard.is_some() => {
                    let mut guard = boost_guard.take().expect("checked Some above");
                    let bridge = Arc::clone(&guard.bridge);
                    guard.disarm();
                    drop(guard);
                    if let Ok(g) = grant_res {
                        if cancel_sent {
                            if g > 0 {
                                let jid = job_id.clone();
                                tokio::spawn(async move {
                                    bridge.on_slots_released(&jid, g).await;
                                });
                            }
                        } else {
                            if g > 0 {
                                held_slots = held_slots.saturating_add(g);
                            }
                            send_slot_boost_grant_nonblocking(&self.inner.writer_tx, stream_id, g);
                        }
                    }
                    continue;
                }
                maybe_pipe = pipelined_tasks.join_next(), if !pipelined_tasks.is_empty() => {
                    handle_pipelined_task_join(
                        maybe_pipe,
                        &mut receiver,
                        &mut failed_pipelined_uploads,
                        &mut pipelined_task_panic_err,
                    );
                    continue;
                }
                _ = bg_tasks.join_next(), if !bg_tasks.is_empty() => {
                    continue;
                }
                msg = rx.recv() => msg,
            };

            let resp = match maybe_msg {
                Some(Ok(r)) => r,
                Some(Err(v)) => {
                    self.inner.shared.taint();
                    return Err(v);
                }
                None => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                }
            };

            match resp.payload {
                Some(data_response::Payload::RustcOutputHeader(h)) => {
                    if let Err(v) = receiver.begin_blob(h.digest, h.is_executable, h.total_size_bytes)
                    {
                        self.inner.shared.taint();
                        return Err(v);
                    }
                }
                Some(data_response::Payload::RustcOutputChunk(c)) => {
                    if let Err(v) = receiver.push_chunk(&c.data, c.is_last) {
                        self.inner.shared.taint();
                        return Err(v);
                    }
                }
                Some(data_response::Payload::RustcStdioChunk(s)) => {
                    if let Err(v) = receiver.push_stdio_chunk(s.is_stderr, &s.data) {
                        self.inner.shared.taint();
                        return Err(v);
                    }
                }
                Some(data_response::Payload::RustcPipelinedMetadataHeader(h)) => {
                    if !enable_pipelining || verify_spec.link_mode != LinkMode::None || is_bitcode_shard {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcPipelinedMetadataHeader when pipelining is disabled"
                                .to_string(),
                        ));
                    }
                    match receiver.begin_pipelined_metadata(h) {
                        Ok(Some(verified)) if !cancel_sent => {
                            spawn_pipelined_metadata_task(
                                &mut pipelined_tasks,
                                verified,
                                hooks.pipelined_tx.clone(),
                                bg_uploader.clone(),
                            );
                        }
                        Ok(_) => {}
                        Err(v) => {
                            self.inner.shared.taint();
                            return Err(v);
                        }
                    }
                }
                Some(data_response::Payload::RustcPipelinedMetadataChunk(c)) => {
                    if !enable_pipelining || verify_spec.link_mode != LinkMode::None || is_bitcode_shard {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcPipelinedMetadataChunk when pipelining is disabled"
                                .to_string(),
                        ));
                    }
                    match receiver.push_pipelined_chunk(&c.data, c.is_last) {
                        Ok(Some(verified)) if !cancel_sent => {
                            spawn_pipelined_metadata_task(
                                &mut pipelined_tasks,
                                verified,
                                hooks.pipelined_tx.clone(),
                                bg_uploader.clone(),
                            );
                        }
                        Ok(_) => {}
                        Err(v) => {
                            self.inner.shared.taint();
                            return Err(v);
                        }
                    }
                }
                Some(data_response::Payload::RustcBitcodeCguEmitHeader(h)) => {
                    if !is_bitcode_shard {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcBitcodeCguEmitHeader when bitcode sharding is disabled"
                                .to_string(),
                        ));
                    }
                    if let Err(v) = receiver.begin_bitcode_emit(h) {
                        self.inner.shared.taint();
                        return Err(v);
                    }
                }
                Some(data_response::Payload::RustcBitcodeCguEmitChunk(c)) => {
                    if !is_bitcode_shard {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcBitcodeCguEmitChunk when bitcode sharding is disabled"
                                .to_string(),
                        ));
                    }
                    match receiver.push_bitcode_emit_chunk(&c.data, c.is_last) {
                        Ok(Some(verified)) if !cancel_sent => {
                            let uploader = bg_uploader
                                .clone()
                                .expect("bitcode shard requires bg_uploader");
                            spawn_bitcode_emit_upload_task(
                                &mut bg_tasks,
                                &cgu_read_sem,
                                uploader,
                                hooks.bitcode_emit_tx.clone(),
                                fallback_tx.clone(),
                                job_id.clone(),
                                verified,
                            );
                        }
                        Ok(_) => {}
                        Err(v) => {
                            self.inner.shared.taint();
                            return Err(v);
                        }
                    }
                }
                Some(data_response::Payload::RustcSlotRelease(r)) => {
                    if !enable_slot_control {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcSlotRelease when slot control is disabled".to_string(),
                        ));
                    }
                    if r.released_slots == 0 || r.released_slots >= held_slots {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "invalid RustcSlotRelease {} against held_slots {held_slots}",
                            r.released_slots
                        )));
                    }
                    held_slots -= r.released_slots;
                    if let Some(bridge) = hooks.slot_bridge.clone() {
                        let jid = job_id.clone();
                        let released = r.released_slots;
                        tokio::spawn(async move {
                            bridge.on_slots_released(&jid, released).await;
                        });
                    }
                }
                Some(data_response::Payload::RustcSlotBoostRequest(b)) => {
                    if !enable_slot_control {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "unexpected RustcSlotBoostRequest when slot control is disabled"
                                .to_string(),
                        ));
                    }
                    if b.desired_extra_slots == 0
                        || b.desired_extra_slots > crate::config::MAX_ALLOWED_CPU_SLOTS_PER_JOB
                        || boost_guard.is_some()
                        || boost_count >= MAX_SLOT_BOOST_REQUESTS_PER_JOB
                    {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "invalid RustcSlotBoostRequest (desired={}, active={}, count={boost_count})",
                            b.desired_extra_slots,
                            boost_guard.is_some()
                        )));
                    }
                    boost_count += 1;
                    if cancel_sent {
                        send_slot_boost_grant_nonblocking(&self.inner.writer_tx, stream_id, 0);
                    } else if let Some(ref bridge_arc) = hooks.slot_bridge {
                        let bridge = Arc::clone(bridge_arc);
                        let (grant_tx, grant_rx) = oneshot::channel::<u32>();
                        boost_guard = Some(BoostGrantRollbackGuard {
                            rx: Some(grant_rx),
                            bridge: Arc::clone(&bridge),
                            job_id: job_id.clone(),
                        });
                        let jid = job_id.clone();
                        let desired = b.desired_extra_slots;
                        tokio::spawn(async move {
                            let g = bridge.request_link_boost(&jid, desired).await;
                            if grant_tx.send(g).is_err() && g > 0 {
                                bridge.on_slots_released(&jid, g).await;
                            }
                        });
                    } else {
                        send_slot_boost_grant_nonblocking(&self.inner.writer_tx, stream_id, 0);
                    }
                }
                Some(data_response::Payload::RustcJobDone(d)) => {
                    break d;
                }
                Some(data_response::Payload::StreamError(err)) => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(cap_error_reason(
                        &err.message,
                    )));
                }
                _ => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(
                        "unexpected DataResponse payload for RunRustcJob".to_string(),
                    ));
                }
            }
        };

        bitcode_result_guard.abort_now();
        bg_tasks.abort_all();
        drop(boost_guard);

        if cancel_sent {
            pipelined_tasks.abort_all();
            if done.error_or_fallback_reason.len() > MAX_GUEST_ERROR_REASON_BYTES {
                self.inner.shared.taint();
                return Err(GuestProtocolViolation::Policy(format!(
                    "guest error_or_fallback_reason length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
                    done.error_or_fallback_reason.len()
                )));
            }
            if RustcOutcomeKind::try_from(done.outcome_kind).is_err() {
                self.inner.shared.taint();
                return Err(GuestProtocolViolation::Policy(format!(
                    "unknown RustcOutcomeKind value {}",
                    done.outcome_kind
                )));
            }
            drop(receiver);
            return Ok(ExecutionOutcome::ExecutionError("job cancelled".to_string()));
        }

        if done.outcome_kind == RustcOutcomeKind::Completed as i32 && done.exit_code == 0 {
            while !pipelined_tasks.is_empty() {
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        self.inner.send_cancel_nonblocking(
                            stream_id,
                            "host cancelled rustc job".to_string(),
                        );
                        pipelined_tasks.abort_all();
                        return Ok(ExecutionOutcome::ExecutionError("job cancelled".to_string()));
                    }
                    _ = &mut sleep => {
                        pipelined_tasks.abort_all();
                        return Ok(ExecutionOutcome::ExecutionError(
                            "pipelined .rmeta upload timed out".to_string(),
                        ));
                    }
                    maybe_pipe = pipelined_tasks.join_next() => {
                        handle_pipelined_task_join(
                            maybe_pipe,
                            &mut receiver,
                            &mut failed_pipelined_uploads,
                            &mut pipelined_task_panic_err,
                        );
                    }
                }
            }

            if let Some(err) = pipelined_task_panic_err {
                return Ok(ExecutionOutcome::ExecutionError(format!(
                    "host pipelined .rmeta upload task failed: {err}"
                )));
            }

            for o in &done.outputs {
                if let Some(err) = failed_pipelined_uploads.get(&o.digest)
                    && !receiver.has_received_blob(&o.digest)
                {
                    return Ok(ExecutionOutcome::ExecutionError(format!(
                        "host pipelined .rmeta upload failed: {err}"
                    )));
                }
            }
        } else {
            pipelined_tasks.abort_all();
        }

        let spec_cloned = verify_spec.clone();
        let verify_res = tokio::task::spawn_blocking(move || {
            receiver.finish_and_verify_rustc(done, &spec_cloned)
        })
        .await
        .map_err(|e| {
            self.inner.shared.taint();
            GuestProtocolViolation::Policy(format!("host verifier task panicked: {e}"))
        })?;

        let verified = match verify_res {
            Ok(v) => v,
            Err(v) => {
                self.inner.shared.taint();
                return Err(v);
            }
        };

        if !verified.blobs_to_upload.is_empty() {
            let _staging_guard = verified._staging_guard;
            if let Err(e) = host_uploader
                .upload_blob_entries(verified.blobs_to_upload)
                .await
            {
                return Ok(ExecutionOutcome::ExecutionError(format!(
                    "host output upload failed: {e}"
                )));
            }
        }

        Ok(verified.outcome)
    }

    pub async fn run_clang_job(
        &self,
        mut req: RunClangJobRequest,
        preprocessed_bytes: &[u8],
        mut cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<Result<ClangCompileOutcome, String>, GuestProtocolViolation> {
        self.ensure_untainted()?;
        if matches!(cancel_rx.try_recv(), Ok(())) {
            return Ok(Err("clang job cancelled".to_string()));
        }

        let Some(ref mut execute_req) = req.request else {
            return Err(GuestProtocolViolation::Policy(
                "RunClangJobRequest missing ExecuteCRequest".to_string(),
            ));
        };
        execute_req.inline_preprocessed = None;
        let verify_req = execute_req.clone();

        req.preprocessed_total_bytes = preprocessed_bytes.len() as u64;
        let effective_max_object_bytes = if req.max_object_bytes == 0 {
            MAX_REMOTE_C_OBJECT_BYTES
        } else {
            req.max_object_bytes.min(MAX_REMOTE_C_OBJECT_BYTES)
        };

        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let start_req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RunClangJob(req)),
        };
        self.send_request_at(start_req, deadline, timeout).await?;

        let mut cancel_sent = false;
        let cancel_fut = recv_cancel(cancel_rx);
        tokio::pin!(cancel_fut);
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);

        // Stream preprocessed input chunks (0 chunks when empty).
        if !preprocessed_bytes.is_empty() {
            let mut offset = 0usize;
            while offset < preprocessed_bytes.len() {
                let end = (offset + DEFAULT_GUEST_BLOB_CHUNK_BYTES).min(preprocessed_bytes.len());
                let is_last = end == preprocessed_bytes.len();
                let chunk_req = DataRequest {
                    stream_id,
                    payload: Some(data_request::Payload::RunClangInputChunk(
                        RunClangInputChunk {
                            data: preprocessed_bytes[offset..end].to_vec(),
                            is_last,
                        },
                    )),
                };

                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        cancel_sent = true;
                        self.inner.send_cancel_nonblocking(
                            stream_id,
                            "host cancelled clang job".to_string(),
                        );
                        sleep.as_mut().reset(tokio::time::Instant::now() + GUEST_CANCEL_GRACE);
                        break;
                    }
                    _ = &mut sleep => {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Timeout(timeout));
                    }
                    maybe_msg = rx.recv() => {
                        match maybe_msg {
                            None => {
                                self.inner.shared.taint();
                                return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                            }
                            Some(Err(v)) => {
                                self.inner.shared.taint();
                                return Err(v);
                            }
                            Some(Ok(resp)) => match resp.payload {
                                Some(data_response::Payload::ClangJobDone(done))
                                    if !done.ok && !done.has_object =>
                                {
                                    match verify_guest_clang_outcome(&verify_req, done, None) {
                                        Ok(res) => {
                                            self.inner.send_cancel_nonblocking(
                                                stream_id,
                                                "host stopping input stream after early ClangJobDone"
                                                    .to_string(),
                                            );
                                            return Ok(res);
                                        }
                                        Err(v) => {
                                            self.inner.shared.taint();
                                            return Err(v);
                                        }
                                    }
                                }
                                Some(data_response::Payload::StreamError(err)) => {
                                    self.inner.shared.taint();
                                    return Err(GuestProtocolViolation::Policy(cap_error_reason(
                                        &err.message,
                                    )));
                                }
                                _ => {
                                    self.inner.shared.taint();
                                    return Err(GuestProtocolViolation::Policy(
                                        "unexpected early DataResponse frame while streaming RunClangInputChunk"
                                            .to_string(),
                                    ));
                                }
                            },
                        }
                    }
                    send_res = self.inner.writer_tx.send(chunk_req) => {
                        if send_res.is_err() {
                            self.inner.shared.taint();
                            return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                        }
                    }
                }

                offset = end;
            }
        }

        let mut object_bytes_buf: Vec<u8> = Vec::new();
        let mut saw_any_chunk = false;
        let mut saw_last_chunk = false;
        let mut object_total_received: u64 = 0;

        let done = loop {
            let maybe_msg = tokio::select! {
                biased;
                _ = &mut cancel_fut, if !cancel_sent => {
                    cancel_sent = true;
                    self.inner.send_cancel_nonblocking(
                        stream_id,
                        "host cancelled clang job".to_string(),
                    );
                    sleep.as_mut().reset(tokio::time::Instant::now() + GUEST_CANCEL_GRACE);
                    continue;
                }
                _ = &mut sleep => {
                    self.inner.shared.taint();
                    let err_timeout = if cancel_sent { GUEST_CANCEL_GRACE } else { timeout };
                    return Err(GuestProtocolViolation::Timeout(err_timeout));
                }
                msg = rx.recv() => msg,
            };

            let resp = match maybe_msg {
                Some(Ok(r)) => r,
                Some(Err(v)) => {
                    self.inner.shared.taint();
                    return Err(v);
                }
                None => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                }
            };

            match resp.payload {
                Some(data_response::Payload::ClangObjectChunk(chunk)) => {
                    if chunk.data.is_empty() {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "guest sent empty ClangObjectChunk".to_string(),
                        ));
                    }
                    if chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "ClangObjectChunk length {} exceeds max chunk size {DEFAULT_GUEST_BLOB_CHUNK_BYTES}",
                            chunk.data.len()
                        )));
                    }
                    if saw_last_chunk {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "received ClangObjectChunk after is_last == true".to_string(),
                        ));
                    }
                    let next_total = object_total_received
                        .checked_add(chunk.data.len() as u64)
                        .ok_or_else(|| {
                            self.inner.shared.taint();
                            GuestProtocolViolation::Policy(
                                "clang object byte count overflow".to_string(),
                            )
                        })?;
                    if next_total > effective_max_object_bytes {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "clang object size {next_total} exceeds max {effective_max_object_bytes} bytes"
                        )));
                    }
                    saw_any_chunk = true;
                    object_total_received = next_total;
                    if !cancel_sent {
                        object_bytes_buf.extend_from_slice(&chunk.data);
                    }
                    if chunk.is_last {
                        saw_last_chunk = true;
                    }
                }
                Some(data_response::Payload::ClangJobDone(done)) => {
                    if saw_any_chunk && !saw_last_chunk {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "ClangJobDone arrived before ClangObjectChunk with is_last == true"
                                .to_string(),
                        ));
                    }
                    break done;
                }
                Some(data_response::Payload::StreamError(err)) => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(cap_error_reason(
                        &err.message,
                    )));
                }
                _ => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(
                        "unexpected DataResponse payload for RunClangJob".to_string(),
                    ));
                }
            }
        };

        if cancel_sent {
            if done.stdout.len() > MAX_C_OBJECT_STDIO_BYTES
                || done.stderr.len() > MAX_C_OBJECT_STDIO_BYTES
                || done.error.len() > MAX_GUEST_ERROR_REASON_BYTES
            {
                self.inner.shared.taint();
                return Err(GuestProtocolViolation::Policy(
                    "cancelled ClangJobDone exceeded stdio/error bounds".to_string(),
                ));
            }
            return Ok(Err("clang job cancelled".to_string()));
        }

        let object_bytes = if saw_any_chunk {
            Some(object_bytes_buf)
        } else {
            None
        };
        match verify_guest_clang_outcome(&verify_req, done, object_bytes) {
            Ok(res) => Ok(res),
            Err(v) => {
                self.inner.shared.taint();
                Err(v)
            }
        }
    }

    pub async fn run_bitcode_cgu_job(
        &self,
        mut req: RunBitcodeCguJobRequest,
        bc_bytes: &[u8],
        mut cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<Result<VerifiedBitcodeObject, String>, GuestProtocolViolation> {
        self.ensure_untainted()?;
        if matches!(cancel_rx.try_recv(), Ok(())) {
            return Ok(Err("bitcode job cancelled".to_string()));
        }

        if bc_bytes.is_empty() || bc_bytes.len() > MAX_BITCODE_INPUT_BYTES {
            return Err(GuestProtocolViolation::Policy(format!(
                "bitcode input size {} outside 1..={MAX_BITCODE_INPUT_BYTES}",
                bc_bytes.len()
            )));
        }
        req.bc_raw_size = bc_bytes.len() as u64;
        if req.bc_digest.is_empty() {
            req.bc_digest = blake3::hash(bc_bytes).to_hex().to_string();
        } else {
            CasStore::validate_digest(&req.bc_digest).map_err(|e| {
                GuestProtocolViolation::Policy(format!("invalid bitcode bc_digest: {e}"))
            })?;
        }
        let target_triple = req.target_triple.clone();

        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let start_req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RunBitcodeCguJob(req)),
        };
        self.send_request_at(start_req, deadline, timeout).await?;

        let mut cancel_sent = false;
        let cancel_fut = recv_cancel(cancel_rx);
        tokio::pin!(cancel_fut);
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);

        let mut offset = 0usize;
        while offset < bc_bytes.len() {
            let end = (offset + DEFAULT_GUEST_BLOB_CHUNK_BYTES).min(bc_bytes.len());
            let is_last = end == bc_bytes.len();
            let chunk_req = DataRequest {
                stream_id,
                payload: Some(data_request::Payload::RunBitcodeCguInputChunk(
                    RunBitcodeCguInputChunk {
                        data: bc_bytes[offset..end].to_vec(),
                        is_last,
                    },
                )),
            };

            tokio::select! {
                biased;
                _ = &mut cancel_fut => {
                    cancel_sent = true;
                    self.inner.send_cancel_nonblocking(
                        stream_id,
                        "host cancelled bitcode job".to_string(),
                    );
                    sleep.as_mut().reset(tokio::time::Instant::now() + GUEST_CANCEL_GRACE);
                    break;
                }
                _ = &mut sleep => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Timeout(timeout));
                }
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        None => {
                            self.inner.shared.taint();
                            return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                        }
                        Some(Err(v)) => {
                            self.inner.shared.taint();
                            return Err(v);
                        }
                        Some(Ok(resp)) => match resp.payload {
                            Some(data_response::Payload::BitcodeCguJobDone(done))
                                if !done.ok && done.obj_raw_size == 0 =>
                            {
                                match verify_guest_bitcode_outcome(&target_triple, done, None) {
                                    Ok(res) => {
                                        self.inner.send_cancel_nonblocking(
                                            stream_id,
                                            "host stopping input stream after early BitcodeCguJobDone"
                                                .to_string(),
                                        );
                                        return Ok(res);
                                    }
                                    Err(v) => {
                                        self.inner.shared.taint();
                                        return Err(v);
                                    }
                                }
                            }
                            Some(data_response::Payload::StreamError(err)) => {
                                self.inner.shared.taint();
                                return Err(GuestProtocolViolation::Policy(cap_error_reason(
                                    &err.message,
                                )));
                            }
                            _ => {
                                self.inner.shared.taint();
                                return Err(GuestProtocolViolation::Policy(
                                    "unexpected early DataResponse frame while streaming RunBitcodeCguInputChunk"
                                        .to_string(),
                                ));
                            }
                        },
                    }
                }
                send_res = self.inner.writer_tx.send(chunk_req) => {
                    if send_res.is_err() {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                    }
                }
            }

            offset = end;
        }

        let mut object_bytes_buf: Vec<u8> = Vec::new();
        let mut saw_any_chunk = false;
        let mut saw_last_chunk = false;
        let mut object_total_received: u64 = 0;

        let done = loop {
            let maybe_msg = tokio::select! {
                biased;
                _ = &mut cancel_fut, if !cancel_sent => {
                    cancel_sent = true;
                    self.inner.send_cancel_nonblocking(
                        stream_id,
                        "host cancelled bitcode job".to_string(),
                    );
                    sleep.as_mut().reset(tokio::time::Instant::now() + GUEST_CANCEL_GRACE);
                    continue;
                }
                _ = &mut sleep => {
                    self.inner.shared.taint();
                    let err_timeout = if cancel_sent { GUEST_CANCEL_GRACE } else { timeout };
                    return Err(GuestProtocolViolation::Timeout(err_timeout));
                }
                msg = rx.recv() => msg,
            };

            let resp = match maybe_msg {
                Some(Ok(r)) => r,
                Some(Err(v)) => {
                    self.inner.shared.taint();
                    return Err(v);
                }
                None => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Framing(FrameError::UnexpectedEof));
                }
            };

            match resp.payload {
                Some(data_response::Payload::BitcodeCguObjectChunk(chunk)) => {
                    if chunk.data.is_empty() {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "guest sent empty BitcodeCguObjectChunk".to_string(),
                        ));
                    }
                    if chunk.data.len() > DEFAULT_GUEST_BLOB_CHUNK_BYTES {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "BitcodeCguObjectChunk length {} exceeds max chunk size {DEFAULT_GUEST_BLOB_CHUNK_BYTES}",
                            chunk.data.len()
                        )));
                    }
                    if saw_last_chunk {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "received BitcodeCguObjectChunk after is_last == true".to_string(),
                        ));
                    }
                    let next_total = object_total_received
                        .checked_add(chunk.data.len() as u64)
                        .ok_or_else(|| {
                            self.inner.shared.taint();
                            GuestProtocolViolation::Policy(
                                "bitcode object byte count overflow".to_string(),
                            )
                        })?;
                    if next_total > MAX_BITCODE_OBJECT_BYTES as u64 {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(format!(
                            "bitcode object size {next_total} exceeds max {MAX_BITCODE_OBJECT_BYTES} bytes"
                        )));
                    }
                    saw_any_chunk = true;
                    object_total_received = next_total;
                    if !cancel_sent {
                        object_bytes_buf.extend_from_slice(&chunk.data);
                    }
                    if chunk.is_last {
                        saw_last_chunk = true;
                    }
                }
                Some(data_response::Payload::BitcodeCguJobDone(done)) => {
                    if saw_any_chunk && !saw_last_chunk {
                        self.inner.shared.taint();
                        return Err(GuestProtocolViolation::Policy(
                            "BitcodeCguJobDone arrived before BitcodeCguObjectChunk with is_last == true"
                                .to_string(),
                        ));
                    }
                    break done;
                }
                Some(data_response::Payload::StreamError(err)) => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(cap_error_reason(
                        &err.message,
                    )));
                }
                _ => {
                    self.inner.shared.taint();
                    return Err(GuestProtocolViolation::Policy(
                        "unexpected DataResponse payload for RunBitcodeCguJob".to_string(),
                    ));
                }
            }
        };

        if cancel_sent {
            if done.error.len() > MAX_GUEST_ERROR_REASON_BYTES {
                self.inner.shared.taint();
                return Err(GuestProtocolViolation::Policy(format!(
                    "cancelled BitcodeCguJobDone error length {} exceeds max {MAX_GUEST_ERROR_REASON_BYTES}",
                    done.error.len()
                )));
            }
            return Ok(Err("bitcode job cancelled".to_string()));
        }

        let object_bytes = if saw_any_chunk {
            Some(object_bytes_buf)
        } else {
            None
        };
        let verify_res = tokio::task::spawn_blocking(move || {
            verify_guest_bitcode_outcome(&target_triple, done, object_bytes)
        })
        .await
        .map_err(|e| {
            self.inner.shared.taint();
            GuestProtocolViolation::Policy(format!("host bitcode verifier task panicked: {e}"))
        })?;
        match verify_res {
            Ok(res) => Ok(res),
            Err(v) => {
                self.inner.shared.taint();
                Err(v)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_proto::{
        DropCachesAck, GuestRustDriver, RustcJobDone, RustcOutputChunk, RustcOutputHeader,
    };
    use crate::proto::{GlibcVersion, LinkMode, OutputFile};
    use crate::worker::executor::OutputUploadEntry;
    use tokio::io::AsyncWriteExt;

    struct FailingUploader;

    #[async_trait::async_trait]
    impl OutputUploader for FailingUploader {
        async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
            anyhow::bail!("simulated S3/CAS outage");
        }

        async fn upload_blob_entries(
            &self,
            _entries: Vec<OutputUploadEntry>,
        ) -> anyhow::Result<()> {
            anyhow::bail!("simulated S3/CAS outage");
        }
    }

    #[tokio::test]
    async fn control_client_enforces_req_id_and_timeout_and_data_client_taints_on_framing_error() {
        // 1. Mismatched req_id returns GuestProtocolViolation::Policy
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: ControlRequest = read_frame(&mut s).await.unwrap().unwrap();
            let bad_resp = ControlResponse {
                req_id: req.req_id + 99,
                ok: true,
                error: String::new(),
                payload: Some(control_response::Payload::DropCachesAck(DropCachesAck {})),
            };
            write_frame(&mut s, &bad_resp).await.unwrap();
        });
        let mut ctrl = GuestControlClient::from_stream(GuestStream::Unix(client_end));
        let err = ctrl.drop_caches(Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));
        server_task.await.unwrap();

        // 2. Unresponsive control server returns GuestProtocolViolation::Timeout
        let (client_end, _server_end) = tokio::net::UnixStream::pair().unwrap();
        let mut ctrl = GuestControlClient::from_stream(GuestStream::Unix(client_end));
        let err = ctrl
            .drop_caches(Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Timeout(_)));

        // 3. Host OutputUploader failure does NOT taint GuestDataClient
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let large_payload = vec![b'z'; crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES + 1024];
        let large_digest = blake3::hash(&large_payload).to_hex().to_string();
        let large_len = large_payload.len() as u64;
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputHeader(
                        RustcOutputHeader {
                            digest: large_digest.clone(),
                            is_executable: false,
                            total_size_bytes: large_len,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputChunk(
                        RustcOutputChunk {
                            data: large_payload,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: vec![OutputFile {
                            rel_path: "big.rlib".to_string(),
                            digest: large_digest,
                            size_bytes: large_len,
                            is_executable: false,
                        }],
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 4,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            // Keep socket open briefly so reader doesn't see EOF before assertion.
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let job_req = RunRustcJobRequest {
            job_id: "job-1".to_string(),
            toolchain_slot: 0,
            toolchain_dir_override: String::new(),
            driver: GuestRustDriver::Rustc as i32,
            normalized_args: Vec::new(),
            normalized_env: Vec::new(),
            input_manifest: Vec::new(),
            timeout_ms: 5_000,
            link_mode: LinkMode::None as i32,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustc_release: "1.85.0".to_string(),
            parallel_frontend_threads: 1,
            cpu_slots: 1,
            enable_pipelining: false,
            enable_slot_control: false,
            bitcode_shard_spec: None,
            min_memory_bytes: 0,
            real_ws_manifest_root: String::new(),
            thinlto_mode: 0,
            dtlto_enabled: false,
            dtlto_llvm_major: 0,
        };
        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let outcome = data_client
            .run_rustc_job(
                job_req,
                &verify_spec,
                &FailingUploader,
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::ExecutionError(_)));
        assert!(!data_client.is_tainted());
        server_task.await.unwrap();

        // 4. Corrupt frame from mock server marks data_client.is_tainted() == true
        let (client_end, mut server_end) = tokio::net::UnixStream::pair().unwrap();
        let bad_server = tokio::spawn(async move {
            // Send 0-length frame (EmptyFrame) immediately
            server_end.write_all(&0u32.to_be_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let err = data_client
            .query_present_blobs(
                vec![BlobKeySpec {
                    digest: "a".repeat(64),
                    is_executable: false,
                    is_tree_bundle: false,
                }],
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GuestProtocolViolation::Framing(FrameError::EmptyFrame)
                | GuestProtocolViolation::Policy(_)
        ));
        assert!(data_client.is_tainted());
        bad_server.await.unwrap();

        // 5. Premature EOF on host reader in stage_blob_from_reader sends CancelStream & returns HostCas WITHOUT tainting
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let header_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                header_req.payload,
                Some(data_request::Payload::StageBlobHeader(_))
            ));
            let chunk_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                chunk_req.payload,
                Some(data_request::Payload::StageBlobChunk(c)) if !c.is_last && c.data == b"abc"
            ));
            let cancel_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                cancel_req.payload,
                Some(data_request::Payload::CancelStream(c)) if c.target_stream_id == header_req.stream_id
            ));
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let mut short_reader = std::io::Cursor::new(b"abc".to_vec());
        let err = data_client
            .stage_blob_from_reader(
                BlobKeySpec {
                    digest: "b".repeat(64),
                    is_executable: false,
                    is_tree_bundle: false,
                },
                10,
                &mut short_reader,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StageInputsError::HostCas(_)));
        assert!(!data_client.is_tainted());
        server_task.await.unwrap();

        // 6. CancelStream on run_rustc_job completes cleanly within GUEST_CANCEL_GRACE without tainting
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let job_sid = req.stream_id;
            let cancel_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                cancel_req.payload,
                Some(data_request::Payload::CancelStream(c)) if c.target_stream_id == job_sid
            ));
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: job_sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::ExecutionError as i32,
                        exit_code: -1,
                        outputs: Vec::new(),
                        error_or_fallback_reason: "cancelled".to_string(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 1,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (cancel_tx, cancel_rx) = oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = cancel_tx.send(());
        });
        let job_req = RunRustcJobRequest {
            job_id: "job-cancel".to_string(),
            toolchain_slot: 0,
            toolchain_dir_override: String::new(),
            driver: GuestRustDriver::Rustc as i32,
            normalized_args: Vec::new(),
            normalized_env: Vec::new(),
            input_manifest: Vec::new(),
            timeout_ms: 5_000,
            link_mode: LinkMode::None as i32,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustc_release: "1.85.0".to_string(),
            parallel_frontend_threads: 1,
            cpu_slots: 1,
            enable_pipelining: false,
            enable_slot_control: false,
            bitcode_shard_spec: None,
            min_memory_bytes: 0,
            real_ws_manifest_root: String::new(),
            thinlto_mode: 0,
            dtlto_enabled: false,
            dtlto_llvm_major: 0,
        };
        let outcome = data_client
            .run_rustc_job(
                job_req,
                &verify_spec,
                &FailingUploader,
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::ExecutionError(ref m) if m == "job cancelled"));
        assert!(!data_client.is_tainted());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stage_blob_from_reader_detects_unsolicited_server_flood_without_deadlock() {
        use tokio::io::AsyncReadExt as _;

        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let header_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = header_req.stream_id;
            // Stop reading chunks completely and flood unsolicited responses back so both
            // directions would deadlock if the client did not poll rx.recv() while uploading.
            let flood_resp = DataResponse {
                stream_id: sid,
                payload: Some(data_response::Payload::QueryPresentBlobsResp(
                    crate::guest_proto::QueryPresentBlobsResponse {
                        present: vec![true],
                    },
                )),
            };
            for _ in 0..200 {
                if write_frame(&mut s, &flood_resp).await.is_err() {
                    break;
                }
            }
        });

        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let total_size = 16 * 1024 * 1024u64;
        let mut reader = tokio::io::repeat(b'a').take(total_size);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            data_client.stage_blob_from_reader(
                BlobKeySpec {
                    digest: "c".repeat(64),
                    is_executable: false,
                    is_tree_bundle: false,
                },
                total_size,
                &mut reader,
                Duration::from_secs(10),
            ),
        )
        .await
        .expect("stage_blob_from_reader must not deadlock on unsolicited frame flood");

        assert!(matches!(
            res,
            Err(StageInputsError::Guest(GuestProtocolViolation::Policy(_)))
        ));
        assert!(data_client.is_tainted());
        server_task.await.unwrap();
    }

    struct RecordingSlotBridge {
        released: Mutex<Vec<(String, u32)>>,
        boost_return: u32,
        boost_delay: Duration,
        boost_calls: Mutex<Vec<(String, u32)>>,
    }

    #[async_trait::async_trait]
    impl HostGuestSlotBridge for RecordingSlotBridge {
        async fn on_slots_released(&self, job_id: &str, released_slots: u32) {
            self.released
                .lock()
                .expect("released mutex")
                .push((job_id.to_string(), released_slots));
        }

        async fn request_link_boost(&self, job_id: &str, desired_extra_slots: u32) -> u32 {
            self.boost_calls
                .lock()
                .expect("boost_calls mutex")
                .push((job_id.to_string(), desired_extra_slots));
            if !self.boost_delay.is_zero() {
                tokio::time::sleep(self.boost_delay).await;
            }
            self.boost_return
        }
    }

    fn base_rustc_req(job_id: &str, cpu_slots: u32, enable_slot_control: bool) -> RunRustcJobRequest {
        RunRustcJobRequest {
            job_id: job_id.to_string(),
            toolchain_slot: 0,
            toolchain_dir_override: String::new(),
            driver: GuestRustDriver::Rustc as i32,
            normalized_args: Vec::new(),
            normalized_env: Vec::new(),
            input_manifest: Vec::new(),
            timeout_ms: 5_000,
            link_mode: LinkMode::None as i32,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustc_release: "1.85.0".to_string(),
            parallel_frontend_threads: 1,
            cpu_slots,
            enable_pipelining: false,
            enable_slot_control,
            bitcode_shard_spec: None,
            min_memory_bytes: 0,
            real_ws_manifest_root: String::new(),
            thinlto_mode: 0,
            dtlto_enabled: false,
            dtlto_llvm_major: 0,
        }
    }

    fn base_verify_spec() -> HostRustcVerifySpec {
        HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            guest_glibc: None,
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        }
    }

    #[tokio::test]
    async fn slot_control_enforces_held_slot_bounds_and_boost_rollback_and_bitcode_job_handles_early_error()
    {
        // 0. Legacy run_rustc_job rejects enable_slot_control/enable_pipelining/bitcode_shard_spec without tainting
        let (client_end, _server_end) = tokio::net::UnixStream::pair().unwrap();
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let err = data_client
            .run_rustc_job(
                base_rustc_req("job-legacy-reject", 2, true),
                &base_verify_spec(),
                &FailingUploader,
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));
        assert!(!data_client.is_tainted());

        // 1. Releasing down to 0 held slots -> taint + Policy
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: req.stream_id,
                    payload: Some(data_response::Payload::RustcSlotRelease(
                        crate::guest_proto::RustcSlotRelease { released_slots: 2 },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let err = data_client
            .run_rustc_job_with_hooks(
                base_rustc_req("job-rel-zero", 2, true),
                &base_verify_spec(),
                Arc::new(FailingUploader),
                RunRustcGuestHooks::default(),
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));
        assert!(data_client.is_tainted());
        server_task.await.unwrap();

        // 2. Boost without enable_slot_control -> taint + Policy
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: req.stream_id,
                    payload: Some(data_response::Payload::RustcSlotBoostRequest(
                        crate::guest_proto::RustcSlotBoostRequest {
                            desired_extra_slots: 1,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let err = data_client
            .run_rustc_job_with_hooks(
                base_rustc_req("job-boost-off", 2, false),
                &base_verify_spec(),
                Arc::new(FailingUploader),
                RunRustcGuestHooks::default(),
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));
        assert!(data_client.is_tainted());
        server_task.await.unwrap();

        // 3. Valid release + boost invokes HostGuestSlotBridge, and slot_bridge: None replies 0
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotRelease(
                        crate::guest_proto::RustcSlotRelease { released_slots: 1 },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotBoostRequest(
                        crate::guest_proto::RustcSlotBoostRequest {
                            desired_extra_slots: 3,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            let grant_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                grant_req.payload,
                Some(data_request::Payload::RustcSlotBoostGrant(g)) if g.granted_extra_slots == 2
            ));
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: Vec::new(),
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 2,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let bridge = Arc::new(RecordingSlotBridge {
            released: Mutex::new(Vec::new()),
            boost_return: 2,
            boost_delay: Duration::ZERO,
            boost_calls: Mutex::new(Vec::new()),
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = data_client
            .run_rustc_job_with_hooks(
                base_rustc_req("job-slot-ok", 3, true),
                &base_verify_spec(),
                Arc::new(FailingUploader),
                RunRustcGuestHooks {
                    slot_bridge: Some(bridge.clone()),
                    ..Default::default()
                },
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::Completed { .. }));
        assert!(!data_client.is_tainted());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            *bridge.released.lock().unwrap(),
            vec![("job-slot-ok".to_string(), 1)]
        );
        assert_eq!(
            *bridge.boost_calls.lock().unwrap(),
            vec![("job-slot-ok".to_string(), 3)]
        );
        server_task.await.unwrap();

        // 4. Finished job rolls back late boost grant via BoostGrantRollbackGuard
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotBoostRequest(
                        crate::guest_proto::RustcSlotBoostRequest {
                            desired_extra_slots: 4,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            // Job finishes BEFORE slow request_link_boost resolves!
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: Vec::new(),
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 2,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });
        let slow_bridge = Arc::new(RecordingSlotBridge {
            released: Mutex::new(Vec::new()),
            boost_return: 4,
            boost_delay: Duration::from_millis(40),
            boost_calls: Mutex::new(Vec::new()),
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = data_client
            .run_rustc_job_with_hooks(
                base_rustc_req("job-rollback", 2, true),
                &base_verify_spec(),
                Arc::new(FailingUploader),
                RunRustcGuestHooks {
                    slot_bridge: Some(slow_bridge.clone()),
                    ..Default::default()
                },
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::Completed { .. }));
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert_eq!(
            *slow_bridge.released.lock().unwrap(),
            vec![("job-rollback".to_string(), 4)]
        );
        server_task.await.unwrap();

        // 5. slot_bridge: None replies granted_extra_slots: 0
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotBoostRequest(
                        crate::guest_proto::RustcSlotBoostRequest {
                            desired_extra_slots: 2,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            let grant_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            assert!(matches!(
                grant_req.payload,
                Some(data_request::Payload::RustcSlotBoostGrant(g)) if g.granted_extra_slots == 0
            ));
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: Vec::new(),
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 1,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = data_client
            .run_rustc_job_with_hooks(
                base_rustc_req("job-no-bridge", 2, true),
                &base_verify_spec(),
                Arc::new(FailingUploader),
                RunRustcGuestHooks::default(),
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::Completed { .. }));
        server_task.await.unwrap();

        // 6. run_bitcode_cgu_job handles early BitcodeCguJobDone { ok: false } without tainting
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let big_bc = vec![0x42u8; DEFAULT_GUEST_BLOB_CHUNK_BYTES * 3];
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            // Reply immediately with semantic BitcodeCguJobDone { ok: false } before draining input chunks
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::BitcodeCguJobDone(
                        crate::guest_proto::BitcodeCguJobDone {
                            ok: false,
                            error: "bad codegen spec".to_string(),
                            obj_digest: String::new(),
                            obj_raw_size: 0,
                            duration_ms: 1,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let bc_req = RunBitcodeCguJobRequest {
            task_id: "t1".to_string(),
            parent_job_id: "p1".to_string(),
            cgu_id: "cgu0".to_string(),
            toolchain_slot: 0,
            toolchain_dir_override: String::new(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            codegen_spec: None,
            bc_digest: String::new(),
            bc_raw_size: 0,
            timeout_ms: 5_000,
        };
        let res = data_client
            .run_bitcode_cgu_job(bc_req.clone(), &big_bc, cancel_rx, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(res.unwrap_err(), "bad codegen spec");
        assert!(!data_client.is_tainted());
        server_task.await.unwrap();

        // 7. run_bitcode_cgu_job detects unsolicited flood with immediate taint
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;
            let flood = DataResponse {
                stream_id: sid,
                payload: Some(data_response::Payload::QueryPresentBlobsResp(
                    crate::guest_proto::QueryPresentBlobsResponse {
                        present: vec![true],
                    },
                )),
            };
            for _ in 0..200 {
                if write_frame(&mut s, &flood).await.is_err() {
                    break;
                }
            }
        });
        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let huge_bc = vec![0x42u8; 16 * 1024 * 1024];
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            data_client.run_bitcode_cgu_job(bc_req, &huge_bc, cancel_rx, Duration::from_secs(10)),
        )
        .await
        .expect("run_bitcode_cgu_job must not deadlock on unsolicited flood")
        .unwrap_err();
        assert!(matches!(err, GuestProtocolViolation::Policy(_)));
        assert!(data_client.is_tainted());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn pipelined_upload_task_panic_returns_execution_error_without_tainting() {
        struct PanickingUploader;

        #[async_trait::async_trait]
        impl OutputUploader for PanickingUploader {
            async fn upload_blob(&self, _digest: &str, _data: Vec<u8>) -> anyhow::Result<()> {
                panic!("simulated host uploader panic");
            }

            async fn upload_blob_entries(
                &self,
                _entries: Vec<crate::worker::executor::OutputUploadEntry>,
            ) -> anyhow::Result<()> {
                panic!("simulated host uploader panic");
            }
        }

        let payload = vec![b'R'; crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES + 16];
        let digest = blake3::hash(&payload).to_hex().to_string();
        let total_size = payload.len() as u64;

        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let digest_srv = digest.clone();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = req.stream_id;

            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcPipelinedMetadataHeader(
                        crate::guest_proto::RustcPipelinedMetadataHeader {
                            rel_path: "libfoo.rmeta".to_string(),
                            digest: digest_srv.clone(),
                            total_size_bytes: total_size,
                            json_artifact_line: b"{\"artifact\":\"libfoo.rmeta\"}".to_vec(),
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcPipelinedMetadataChunk(
                        crate::guest_proto::RustcPipelinedMetadataChunk {
                            data: payload,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut s,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: vec![crate::proto::OutputFile {
                            rel_path: "libfoo.rmeta".to_string(),
                            digest: digest_srv,
                            size_bytes: total_size,
                            is_executable: false,
                        }],
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 1,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let mut req = base_rustc_req("job-pipelined-panic", 1, false);
        req.enable_pipelining = true;
        let outcome = data_client
            .run_rustc_job_with_hooks(
                req,
                &base_verify_spec(),
                Arc::new(PanickingUploader),
                RunRustcGuestHooks::default(),
                cancel_rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        match outcome {
            ExecutionOutcome::ExecutionError(msg) => {
                assert!(
                    msg.contains("host pipelined .rmeta upload task failed:"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected ExecutionError, got {other:?}"),
        }
        assert!(!data_client.is_tainted());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn stage_blob_from_reader_sends_cancel_on_drop_without_tainting() {
        let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
        let (hdr_tx, hdr_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let mut s = GuestStream::Unix(server_end);
            let header_req: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
            let sid = header_req.stream_id;
            let _ = hdr_tx.send(());
            loop {
                let frame: DataRequest = read_frame(&mut s).await.unwrap().unwrap();
                if let Some(data_request::Payload::CancelStream(cancel)) = frame.payload {
                    assert_eq!(cancel.target_stream_id, sid);
                    break;
                }
            }
        });

        let data_client = GuestDataClient::from_stream(GuestStream::Unix(client_end), None);
        {
            let mut reader = tokio::io::repeat(b'x');
            let stage_fut = data_client.stage_blob_from_reader(
                BlobKeySpec {
                    digest: "a".repeat(64),
                    is_executable: false,
                    is_tree_bundle: false,
                },
                16 * 1024 * 1024,
                &mut reader,
                Duration::from_secs(10),
            );
            tokio::pin!(stage_fut);

            tokio::select! {
                _ = &mut stage_fut => panic!("stage_blob_from_reader unexpectedly completed"),
                _ = hdr_rx => {}
            }
        }
        // `stage_fut` dropped at end of block after StageBlobHeader was received by server.
        // Drop of StageCancelOnDrop must send CancelStream without tainting data_client.

        assert!(!data_client.is_tainted());
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must receive CancelStream")
            .unwrap();
    }

    #[tokio::test]
    async fn probe_capabilities_validates_dtlto_clang_backends_bounds() {
        use crate::proto::DtltoClangBackend;

        let run_probe = |backends: Vec<DtltoClangBackend>| async move {
            let (client_end, server_end) = tokio::net::UnixStream::pair().unwrap();
            let server_task = tokio::spawn(async move {
                let mut s = GuestStream::Unix(server_end);
                let req: ControlRequest = read_frame(&mut s).await.unwrap().unwrap();
                let resp = ControlResponse {
                    req_id: req.req_id,
                    ok: true,
                    error: String::new(),
                    payload: Some(control_response::Payload::ProbeCapabilitiesAck(
                        GuestCapabilities {
                            host_triple: "x86_64-unknown-linux-gnu".to_string(),
                            glibc_major: 2,
                            glibc_minor: 39,
                            has_glibc: true,
                            supports_native_linking: false,
                            clang: None,
                            supports_darwin_dsymutil: false,
                            supports_darwin_llvm_ar: false,
                            supports_gnu_lld: false,
                            supports_darwin_lld: false,
                            supports_real_ws_manifest: true,
                            supports_self_contained_linking: true,
                            supports_msvc_lld: false,
                            supports_ws_extra_files: true,
                            dtlto_clang_backends: backends,
                            supports_dtlto_leader: false,
                            supports_dtlto_peer: false,
                        },
                    )),
                };
                write_frame(&mut s, &resp).await.unwrap();
            });
            let mut ctrl = GuestControlClient::from_stream(GuestStream::Unix(client_end));
            let res = ctrl.probe_capabilities(Duration::from_secs(2)).await;
            server_task.await.unwrap();
            res
        };

        // Valid entry succeeds.
        let valid = vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
        }];
        assert!(run_probe(valid).await.is_ok());

        // Invalid llvm_major < 22 fails.
        let bad_major = vec![DtltoClangBackend {
            llvm_major: 21,
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
        }];
        assert!(matches!(
            run_probe(bad_major).await,
            Err(GuestProtocolViolation::Policy(_))
        ));

        // Empty supported_targets fails.
        let empty_targets = vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: Vec::new(),
        }];
        assert!(matches!(
            run_probe(empty_targets).await,
            Err(GuestProtocolViolation::Policy(_))
        ));

        // Invalid target spec fails.
        let bad_target = vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec!["../escape".to_string()],
        }];
        assert!(matches!(
            run_probe(bad_target).await,
            Err(GuestProtocolViolation::Policy(_))
        ));

        // > 32 entries fails.
        let too_many = (0..=MAX_GUEST_DTLTO_CLANG_BACKENDS)
            .map(|_| DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            })
            .collect();
        assert!(matches!(
            run_probe(too_many).await,
            Err(GuestProtocolViolation::Policy(_))
        ));
    }
}
