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
    MAX_QUERY_BLOBS_PER_REQUEST, MountToolchainAck, MountToolchainRequest,
    ProbeCapabilitiesRequest, QueryPresentBlobsRequest, ResetCheckAck, ResetCheckRequest,
    RunClangInputChunk, RunClangJobRequest, RunRustcJobRequest, RustcOutcomeKind, StageBlobChunk,
    StageBlobHeader, UnmountToolchainAck, UnmountToolchainRequest, control_request,
    control_response, data_request, data_response, firecracker_vsock_connect_handshake, read_frame,
    write_frame,
};
use crate::proto::{InputFile, InputKind};
use crate::worker::bwrap::ClangCompileOutcome;
use crate::worker::clang::MAX_C_OBJECT_STDIO_BYTES;
use crate::worker::executor::{ExecutionOutcome, OutputUploader};
use crate::worker::guest_verify::{
    GuestProtocolViolation, HostOutputBlobReceiver, HostRustcVerifySpec, verify_guest_clang_outcome,
};

const WRITER_QUEUE_CAPACITY: usize = 128;
const STREAM_QUEUE_CAPACITY: usize = 64;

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
                        && c.supported_languages.iter().all(|l| l.len() <= 64);
                    if !valid {
                        return Err(GuestProtocolViolation::Policy(
                            "invalid GuestCapabilities.clang field bounds".to_string(),
                        ));
                    }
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
                        self.inner.send_cancel_nonblocking(
                            stream_id,
                            format!("host reader I/O error: {e}"),
                        );
                        return Err(StageInputsError::HostCas(
                            anyhow::Error::new(e).context("failed reading host input blob"),
                        ));
                    }
                    Err(_) => {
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
                        self.inner.shared.taint();
                        return Err(StageInputsError::Guest(GuestProtocolViolation::Timeout(
                            timeout,
                        )));
                    }
                    send_res = self.inner.writer_tx.send(chunk_req) => {
                        if send_res.is_err() {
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
        mut cancel_rx: oneshot::Receiver<()>,
        timeout: Duration,
    ) -> Result<ExecutionOutcome, GuestProtocolViolation> {
        self.ensure_untainted()?;
        if matches!(cancel_rx.try_recv(), Ok(())) {
            return Ok(ExecutionOutcome::ExecutionError("job cancelled".to_string()));
        }

        let (stream_id, mut rx, _guard) = self.register_stream()?;
        let deadline = tokio::time::Instant::now() + timeout;

        let data_req = DataRequest {
            stream_id,
            payload: Some(data_request::Payload::RunRustcJob(req)),
        };
        self.send_request_at(data_req, deadline, timeout).await?;

        let mut receiver = HostOutputBlobReceiver::new(self.inner.staging_dir.clone());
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

        if cancel_sent {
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
}
