use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::action_key::compute_action_key;
use shardc::cas::{CasBlobKey, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, RemoteDaemonOutcome, run_daemon_with_shutdown};
use shardc::config::Config;
use shardc::coordinator::state::LiveReadStep;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, CANONICAL_PREFIX, CHUNK_SIZE_BYTES, ClusterStatus, CoordinatorToWorker,
    DownloadBlobRequest, ExecuteEvent, ExecuteRequest, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetActionResultRequest, GetClusterStatusRequest, InputFile,
    InputKind, JobCompleted, LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    OutputFile, PROTOCOL_VERSION, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, ToolchainInfo, UploadBlobLiveAck,
    UploadBlobLiveStage, UploadBlobResponse, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
use walkdir::WalkDir;

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_addr: SocketAddr,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl TestCoordinator {
    async fn start() -> Self {
        let coord_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{coord_addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        let exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_addr,
            channel,
            exec_client,
            coord_task,
        }
    }

    fn cas_client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_count(&mut self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = self.status().await;
            if st.workers.len() == expected {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {expected} worker(s), saw {}",
                st.workers.len()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct WritableTempDir(TempDir);

impl WritableTempDir {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for WritableTempDir {
    fn drop(&mut self) {
        for entry in WalkDir::new(self.0.path())
            .follow_links(false)
            .contents_first(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir()
                && let Ok(meta) = entry.metadata()
            {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(
                        entry.path(),
                        fs::Permissions::from_mode(mode | 0o700),
                    );
                }
            }
        }
    }
}

struct RealWorkerHandle {
    _owned_dir: WritableTempDir,
    work_dir: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for RealWorkerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl RealWorkerHandle {
    fn spawn(coord_url: &str, worker_id: Option<&str>, max_concurrent_jobs: u32) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        let work_dir = worker_cfg.worker_work_dir();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            _owned_dir: owned,
            work_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("real worker task panicked")
                .expect("real worker exited with error");
        }
    }
}

struct TestDaemonHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for TestDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl TestDaemonHandle {
    async fn spawn(config: Config, socket_path: PathBuf) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let sock_clone = socket_path.clone();
        let task = tokio::spawn(async move {
            run_daemon_with_shutdown(&config, sock_clone, Duration::from_secs(30), shutdown_rx)
                .await
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
                break;
            }
            if task.is_finished() {
                let res = task.await.expect("daemon task panicked");
                panic!("daemon exited before socket ready: {res:?}");
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for daemon socket {}",
                socket_path.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Self {
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("daemon task panicked")
                .expect("daemon exited with error");
        }
    }
}

struct TcpCountingProxy {
    proxy_url: String,
    accepted_conns: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for TcpCountingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TcpCountingProxy {
    async fn start(target_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{proxy_addr}");
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&accepted_conns);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    break;
                };
                accepted.fetch_add(1, Ordering::SeqCst);
                let _ = inbound.set_nodelay(true);
                tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::TcpStream::connect(target_addr).await {
                        let _ = outbound.set_nodelay(true);
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });

        Self {
            proxy_url,
            accepted_conns,
            task,
        }
    }
}

struct WorkerCasProxy {
    proxy_url: String,
    barrier_tx: watch::Sender<bool>,
    upload_blob_live_calls: Arc<AtomicUsize>,
    upload_blob_calls: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for WorkerCasProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerCasProxy {
    async fn start(
        upstream_channel: Channel,
        unimplemented_live_upload: bool,
        gate_chunk_offset_at_or_above: Option<u64>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let (barrier_tx, barrier_rx) = watch::channel(gate_chunk_offset_at_or_above.is_none());
        let upload_blob_live_calls = Arc::new(AtomicUsize::new(0));
        let upload_blob_calls = Arc::new(AtomicUsize::new(0));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            unimplemented_live_upload,
            gate_chunk_offset_at_or_above,
            barrier_rx,
            upload_blob_live_calls: Arc::clone(&upload_blob_live_calls),
            upload_blob_calls: Arc::clone(&upload_blob_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerService {
            upstream: upstream_channel,
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(cas_svc)
                .add_service(worker_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            barrier_tx,
            upload_blob_live_calls,
            upload_blob_calls,
            task,
        }
    }

    fn is_barrier_released(&self) -> bool {
        *self.barrier_tx.borrow()
    }

    fn release_barrier(&self) {
        let _ = self.barrier_tx.send(true);
    }
}

struct ProxyCasService {
    upstream: Channel,
    unimplemented_live_upload: bool,
    gate_chunk_offset_at_or_above: Option<u64>,
    barrier_rx: watch::Receiver<bool>,
    upload_blob_live_calls: Arc<AtomicUsize>,
    upload_blob_calls: Arc<AtomicUsize>,
}

impl ProxyCasService {
    fn client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl CasService for ProxyCasService {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        self.client().find_missing_blobs(request.into_inner()).await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        self.upload_blob_calls.fetch_add(1, Ordering::SeqCst);
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.client().upload_blob(ReceiverStream::new(rx)).await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        self.upload_blob_live_calls.fetch_add(1, Ordering::SeqCst);
        if self.unimplemented_live_upload {
            return Err(Status::unimplemented("UploadBlobLive not implemented"));
        }
        let mut inbound = request.into_inner();
        let (to_upstream_tx, to_upstream_rx) = mpsc::channel::<BlobChunk>(16);
        let gate_cutoff = self.gate_chunk_offset_at_or_above;
        let mut barrier_rx = self.barrier_rx.clone();

        tokio::spawn(async move {
            let mut released = gate_cutoff.is_none() || *barrier_rx.borrow();
            loop {
                let msg = tokio::select! {
                    biased;
                    () = to_upstream_tx.closed() => break,
                    res = inbound.message() => res,
                };
                match msg {
                    Ok(Some(chunk)) => {
                        if !released
                            && let Some(cutoff) = gate_cutoff
                            && chunk.offset >= cutoff
                        {
                            let wait_res = tokio::select! {
                                biased;
                                () = to_upstream_tx.closed() => break,
                                r = barrier_rx.wait_for(|&ok| ok) => r,
                            };
                            if wait_res.is_err() {
                                break;
                            }
                            released = true;
                        }
                        if to_upstream_tx.send(chunk).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        });

        let mut upstream_acks = self
            .client()
            .upload_blob_live(ReceiverStream::new(to_upstream_rx))
            .await?
            .into_inner();
        let (ack_tx, ack_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                match upstream_acks.message().await {
                    Ok(Some(ack)) => {
                        if ack_tx.send(Ok(ack)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = ack_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(ack_rx)))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let mut upstream = self
            .client()
            .download_blob(request.into_inner())
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(chunk)) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.client()
            .batch_upload_blobs(ReceiverStream::new(rx))
            .await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let mut upstream = self
            .client()
            .batch_download_blobs(request.into_inner())
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew_session_lease(
        &self,
        request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        self.client()
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.client()
            .release_session_lease(request.into_inner())
            .await
    }

    async fn get_presigned_download_urls(
        &self,
        _request: Request<shardc::proto::GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<shardc::proto::GetPresignedDownloadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: Request<shardc::proto::RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<shardc::proto::RequestPresignedUploadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: Request<shardc::proto::ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<shardc::proto::ConfirmPresignedUploadsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }
}

struct ProxyWorkerService {
    upstream: Channel,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_in.message().await {
                if to_coord_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut worker_client = WorkerServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut coord_out = worker_client
            .worker_session(ReceiverStream::new(to_coord_rx))
            .await?
            .into_inner();

        let (to_worker_tx, to_worker_rx) = mpsc::channel::<Result<CoordinatorToWorker, Status>>(64);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if to_worker_tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = to_worker_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(to_worker_rx)))
    }
    async fn request_binary_delta_upload_url(
        &self,
        _request: tonic::Request<shardc::proto::RequestBinaryDeltaUploadUrlRequest>,
    ) -> Result<tonic::Response<shardc::proto::RequestBinaryDeltaUploadUrlResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "binary delta upload url not yet wired",
        ))
    }
}

fn make_incompressible_non_zero_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut z = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^= z >> 31;
        for b in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(if b == 0 { 1 } else { b });
        }
    }
    out
}

fn sample_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.88.0".to_string(),
        commit_hash: "1c3a6506abcdef0123456789".to_string(),
        commit_date: "2026-11-02".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "23.1.5".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

async fn connect_mock_worker(
    ch: Channel,
    worker_id: &str,
    toolchains: Vec<ToolchainInfo>,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<CoordinatorToWorker>,
) {
    let mut client = WorkerServiceClient::new(ch)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let (tx, rx) = mpsc::channel(32);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 2,
            max_concurrent_jobs: 2,
            toolchains,
            glibc_version: None,
            auto_install_toolchains: false,
            speed_score: 1.0,
            rtt_ms: 0.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let mut resp_stream = client
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let first = resp_stream.message().await.unwrap().unwrap();
    match first.msg {
        Some(coordinator_to_worker::Msg::Registered(reg)) => {
            assert_eq!(reg.worker_id, worker_id);
        }
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
    (tx, resp_stream)
}

fn make_execute_request_from_toolchain(
    tc: &ToolchainInfo,
    crate_name: &str,
    input_manifest: Vec<InputFile>,
    no_cache: bool,
    omit_output_blobs: bool,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple.clone(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        normalized_env: Vec::new(),
        input_manifest,
        no_cache,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

fn select_native_toolchain(status: &ClusterStatus) -> ToolchainInfo {
    let worker = status
        .workers
        .first()
        .expect("expected at least one registered worker");
    worker
        .toolchains
        .iter()
        .find(|tc| tc.target_triples.contains(&tc.host_triple))
        .cloned()
        .unwrap_or_else(|| {
            worker
                .toolchains
                .first()
                .expect("worker has no toolchains")
                .clone()
        })
}

async fn recv_terminal_execute_event(
    stream: &mut Streaming<ExecuteEvent>,
    timeout: Duration,
) -> (ExecuteEvent, execute_event::Event) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event.clone() {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return (ev, other),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn download_blob_full(cas: &mut CasServiceClient<Channel>, digest: &str) -> Vec<u8> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let mut out = Vec::new();
    while let Some(c) = tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .expect("timed out reading DownloadBlob chunk")
        .unwrap()
    {
        assert_eq!(c.offset, out.len() as u64);
        out.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c2_e2e_overlapped_uncached_upload_streams_cut_through_to_client_before_commit() {
    let mut coord = TestCoordinator::start().await;
    let proxy = WorkerCasProxy::start(
        coord.channel.clone(),
        false,
        Some(2 * CHUNK_SIZE_BYTES as u64),
    )
    .await;
    let worker = RealWorkerHandle::spawn(&proxy.proxy_url, Some("w-m7c2-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let payload = make_incompressible_non_zero_bytes(4 * 1024 * 1024, 0x1357_2468_abcd_ef01);
    let src_bytes = b"pub static PAYLOAD: &[u8] = include_bytes!(\"payload.bin\");\n";
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, src_bytes, Duration::from_secs(60))
        .unwrap();
    let payload_digest = coord
        .state
        .cas
        .put_bytes(None, false, &payload, Duration::from_secs(60))
        .unwrap();

    let req = make_execute_request_from_toolchain(
        &tc,
        "live_cut_through_rlib",
        vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src/payload.bin".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: payload_digest,
                symlink_target: String::new(),
            },
        ],
        true,
        false,
    );

    let mut exec = coord.exec_client.clone();
    let mut exec_stream = exec.execute(req).await.unwrap().into_inner();
    let (_, term) = recv_terminal_execute_event(&mut exec_stream, Duration::from_secs(30)).await;
    let result = match term {
        execute_event::Event::Completed(res) => res,
        other => panic!("expected Completed, got {other:?}"),
    };
    assert_eq!(
        result.exit_code,
        0,
        "rustc stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !proxy.is_barrier_released(),
        "ExecuteEvent::Completed must arrive BEFORE chunk-2 barrier is released"
    );

    let rlib_out = result
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".rlib"))
        .expect("missing .rlib output");
    assert!(
        rlib_out.size_bytes > 4 * 1024 * 1024,
        "expected emitted .rlib > 4 MiB, got {} bytes",
        rlib_out.size_bytes
    );
    assert!(
        coord.state.live_uploads.get(&rlib_out.digest).is_some(),
        "expected live upload entry to still be in-flight before chunk-2 barrier release"
    );
    assert!(
        proxy.upload_blob_live_calls.load(Ordering::SeqCst) >= 1,
        "expected worker to use UploadBlobLive"
    );

    // Start client DownloadBlob while upload is still gated behind chunk-2 barrier.
    let mut cas = coord.cas_client();
    let mut dl_stream = cas
        .download_blob(DownloadBlobRequest {
            digest: rlib_out.digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let c0 = tokio::time::timeout(Duration::from_secs(3), dl_stream.message())
        .await
        .expect("DownloadBlob chunk 0 must stream immediately while UploadBlobLive is in-flight")
        .unwrap()
        .expect("unexpected EOF before chunk 0");
    assert_eq!(c0.offset, 0);
    assert_eq!(c0.digest, rlib_out.digest);
    assert_eq!(c0.total_size, rlib_out.size_bytes);
    let mut downloaded = decompress_chunk(&c0.zstd_data, c0.raw_len as usize).unwrap();

    assert!(
        !proxy.is_barrier_released(),
        "chunk 0 must be received before chunk-2 barrier is released"
    );

    // Release chunk-2 barrier and verify full BLAKE3 parity + staging cleanup.
    proxy.release_barrier();

    while let Some(c) = tokio::time::timeout(Duration::from_secs(15), dl_stream.message())
        .await
        .expect("timed out reading remaining DownloadBlob chunks")
        .unwrap()
    {
        assert_eq!(c.offset, downloaded.len() as u64);
        downloaded.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
    }
    assert_eq!(downloaded.len() as u64, rlib_out.size_bytes);
    assert_eq!(
        blake3::hash(&downloaded).to_hex().as_str(),
        rlib_out.digest
    );

    let staging_dir = worker.work_dir().join(".upload-staging");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let has_entries = fs::read_dir(&staging_dir)
            .ok()
            .and_then(|mut rd| rd.next())
            .is_some();
        if !has_entries && coord.state.live_uploads.get(&rlib_out.digest).is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {} and live_uploads to drain",
            staging_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&rlib_out.digest, false)),
        "committed .rlib must be present in coordinator CAS"
    );

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c2_e2e_slow_reader_ring_overflow_fails_over_to_disk_and_committed_cas() {
    let coord = TestCoordinator::start().await;
    let mut cas = coord.cas_client();

    let total_len = 10 * CHUNK_SIZE_BYTES;
    let data = make_incompressible_non_zero_bytes(total_len, 0x5555_6666_7777_8888);
    let digest = blake3::hash(&data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, &data).unwrap();
    assert_eq!(chunks.len(), 10);

    let (up_tx, up_rx) = mpsc::channel::<BlobChunk>(16);
    up_tx.send(chunks[0].clone()).await.unwrap();
    let mut ack_stream = cas
        .upload_blob_live(ReceiverStream::new(up_rx))
        .await
        .unwrap()
        .into_inner();
    let reg_ack = tokio::time::timeout(Duration::from_secs(3), ack_stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reg_ack.stage, UploadBlobLiveStage::Registered as i32);
    assert_eq!(reg_ack.digest, digest);

    let entry = coord
        .state
        .live_uploads
        .get(&digest)
        .expect("live upload entry must be registered");

    // Upload chunks 1..9 (9 MiB > 8 MiB ring) while gating chunk 9 behind a barrier.
    for chunk in chunks.iter().take(9).skip(1) {
        up_tx.send(chunk.clone()).await.unwrap();
    }

    let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let notified = entry.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if matches!(
            entry.poll_chunk_or_state(0, false, false),
            LiveReadStep::FailoverToDisk {
                written_bytes,
                terminal: None
            } if written_bytes == (9 * CHUNK_SIZE_BYTES) as u64
        ) {
            break;
        }
        tokio::time::timeout_at(sync_deadline, notified)
            .await
            .expect("timed out waiting for 9 MiB ring eviction into FailoverToDisk");
    }

    // Start DownloadBlob after eviction: reads [0..9 MiB] from tmp_path while terminal == None.
    let mut dl_stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let mut got = Vec::with_capacity(total_len);
    while got.len() < 9 * CHUNK_SIZE_BYTES {
        let c = tokio::time::timeout(Duration::from_secs(5), dl_stream.message())
            .await
            .expect("timed out waiting for disk-failover chunk")
            .unwrap()
            .expect("unexpected EOF during disk failover");
        assert_eq!(c.offset, got.len() as u64);
        got.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
    }
    assert_eq!(got.len(), 9 * CHUNK_SIZE_BYTES);

    // Release chunk 9 and commit upload while slow reader finishes across commit.
    up_tx.send(chunks[9].clone()).await.unwrap();
    drop(up_tx);

    let comm_ack = tokio::time::timeout(Duration::from_secs(5), ack_stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(comm_ack.stage, UploadBlobLiveStage::Committed as i32);
    assert_eq!(comm_ack.committed_bytes, total_len as u64);

    while let Some(c) = tokio::time::timeout(Duration::from_secs(5), dl_stream.message())
        .await
        .expect("timed out reading post-commit chunk")
        .unwrap()
    {
        assert_eq!(c.offset, got.len() as u64);
        got.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
    }
    assert_eq!(got, data);
    assert_eq!(blake3::hash(&got).to_hex().as_str(), digest);

    // Subsequent DownloadBlob reads from committed CAS cleanly with exact parity.
    assert!(coord.state.live_uploads.get(&digest).is_none());
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&digest, false))
    );
    let committed_got = download_blob_full(&mut cas, &digest).await;
    assert_eq!(committed_got, data);
    assert_eq!(blake3::hash(&committed_got).to_hex().as_str(), digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c2_e2e_mid_stream_live_upload_abort_returns_data_loss_and_preserves_client_cas_pool() {
    let mut coord = TestCoordinator::start().await;
    let tc = sample_toolchain();
    let (worker_tx, mut worker_rx) =
        connect_mock_worker(coord.channel.clone(), "w-m7c2-t3", vec![tc.clone()]).await;
    coord.wait_for_worker_count(1).await;

    let proxy = TcpCountingProxy::start(coord.coord_addr).await;

    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("client_data")),
        ..Config::default()
    };
    daemon_cfg.client.cas_pool_size = 2;
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let tmp_staging = TempDir::new().unwrap();
    let src_path = daemon_dir.path().join("lib.rs");
    let src_bytes = b"pub fn abort_demo() -> u32 { 7 }\n";
    fs::write(&src_path, src_bytes).unwrap();
    let src_digest = blake3::hash(src_bytes).to_hex().to_string();

    let req = make_execute_request_from_toolchain(
        &tc,
        "live_abort_demo",
        vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }],
        true,
        false,
    );
    let mut input_blob_paths = HashMap::new();
    input_blob_paths.insert(src_digest, src_path);

    let out1_bytes = make_incompressible_non_zero_bytes(4 * CHUNK_SIZE_BYTES, 0xaaaa_bbbb_cccc_dddd);
    let out1_digest = blake3::hash(&out1_bytes).to_hex().to_string();
    let out1_chunks = encode_blob_chunks(&out1_digest, &out1_bytes).unwrap();
    assert_eq!(out1_chunks.len(), 4);

    let out2_bytes = make_incompressible_non_zero_bytes(2 * CHUNK_SIZE_BYTES, 0x1122_3344_5566_7788);
    let out2_digest = blake3::hash(&out2_bytes).to_hex().to_string();
    let out2_chunks = encode_blob_chunks(&out2_digest, &out2_bytes).unwrap();
    assert_eq!(out2_chunks.len(), 2);

    let (abort_tx, abort_rx) = oneshot::channel::<()>();
    let (worker_done_tx, worker_done_rx) = oneshot::channel::<()>();
    let cas_for_worker = coord.cas_client();
    let out1_digest_w = out1_digest.clone();
    let out2_digest_w = out2_digest.clone();
    let out2_len_w = out2_bytes.len() as u64;
    let worker_task = tokio::spawn(async move {
        // Job 1: register chunk 0, emit JobCompleted, hold stream open until abort_rx, then drop.
        let assign1 = loop {
            match worker_rx.message().await.unwrap().unwrap().msg {
                Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
                _ => continue,
            }
        };
        let (up1_tx, up1_rx) = mpsc::channel::<BlobChunk>(4);
        up1_tx.send(out1_chunks[0].clone()).await.unwrap();
        let mut cas1 = cas_for_worker.clone();
        let mut ack1_stream = cas1
            .upload_blob_live(ReceiverStream::new(up1_rx))
            .await
            .unwrap()
            .into_inner();
        let ack1 = ack1_stream.message().await.unwrap().unwrap();
        assert_eq!(ack1.stage, UploadBlobLiveStage::Registered as i32);

        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assign1.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "liblive_abort_demo.rlib".to_string(),
                            digest: out1_digest_w,
                            size_bytes: out1_bytes.len() as u64,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();

        let _ = abort_rx.await;
        drop(up1_tx);
        drop(ack1_stream);

        // Job 2: complete cleanly with full UploadBlobLive commit so subsequent request succeeds.
        let assign2 = loop {
            match worker_rx.message().await.unwrap().unwrap().msg {
                Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
                _ => continue,
            }
        };
        let (up2_tx, up2_rx) = mpsc::channel::<BlobChunk>(4);
        for chunk in out2_chunks {
            up2_tx.send(chunk).await.unwrap();
        }
        drop(up2_tx);
        let mut cas2 = cas_for_worker.clone();
        let mut ack2_stream = cas2
            .upload_blob_live(ReceiverStream::new(up2_rx))
            .await
            .unwrap()
            .into_inner();
        let reg2 = ack2_stream.message().await.unwrap().unwrap();
        assert_eq!(reg2.stage, UploadBlobLiveStage::Registered as i32);
        let comm2 = ack2_stream.message().await.unwrap().unwrap();
        assert_eq!(comm2.stage, UploadBlobLiveStage::Committed as i32);

        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assign2.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "liblive_abort_demo.rlib".to_string(),
                            digest: out2_digest_w,
                            size_bytes: out2_len_w,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
                    inline_outputs: Vec::new(),
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();

        // Keep worker_tx and worker_rx open until execute_remote_streaming #2 finishes.
        let _ = worker_done_rx.await;
    });

    let client1 = DaemonClient::for_socket(&socket_path);
    let proxy_url1 = proxy.proxy_url.clone();
    let req1 = req.clone();
    let input_paths1 = input_blob_paths.clone();
    let staging1 = tmp_staging.path().to_path_buf();
    let exec1_fut = tokio::spawn(async move {
        client1
            .execute_remote_streaming(
                &proxy_url1,
                &req1,
                &input_paths1,
                &HashMap::new(),
                &HashMap::new(),
                false,
                None,
                None,
                Some(&staging1),
            )
            .await
            .unwrap()
    });

    // Deterministic abort sync: wait until `.mr-stage-*` exists in tmp_staging.
    let stage_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let has_stage_file = fs::read_dir(tmp_staging.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(".mr-stage-"))
            });
        if has_stage_file {
            break;
        }
        assert!(
            Instant::now() < stage_deadline,
            "timed out waiting for .mr-stage-* file in {}",
            tmp_staging.path().display()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    abort_tx.send(()).unwrap();

    let outcome1 = tokio::time::timeout(Duration::from_secs(10), exec1_fut)
        .await
        .expect("timed out waiting for execute_remote_streaming #1")
        .unwrap();
    match outcome1 {
        RemoteDaemonOutcome::Fallback { reason, .. } => {
            assert!(
                reason.contains("Unrecoverable data loss or corruption"),
                "expected tonic Status::Display DataLoss text in reason, got: {reason}"
            );
            assert!(
                reason.contains("live upload aborted"),
                "expected 'live upload aborted' in reason, got: {reason}"
            );
        }
        other => panic!("expected Fallback after mid-stream abort, got {other:?}"),
    }

    let leftover_stage_files: Vec<_> = fs::read_dir(tmp_staging.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".mr-stage-"))
        })
        .collect();
    assert!(
        leftover_stage_files.is_empty(),
        "partial .mr-stage-* file must be deleted on abort, found {leftover_stage_files:?}"
    );

    let action_key = compute_action_key(&req);
    let gar = coord
        .exec_client
        .get_action_result(GetActionResultRequest {
            action_key,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!gar.hit, "Action Cache must remain empty after abort");
    assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);

    let conns_after_first = proxy.accepted_conns.load(Ordering::SeqCst);
    assert!(
        conns_after_first >= 3,
        "expected >= 3 TCP connections (main + 2-channel CAS pool), got {conns_after_first}"
    );

    // Subsequent request/download must succeed and open ZERO new TCP connections.
    let outcome2 = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &proxy.proxy_url,
            &req,
            &input_blob_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(tmp_staging.path()),
        )
        .await
        .unwrap();
    match outcome2 {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            let staged_path = staged_output_files
                .get(&out2_digest)
                .expect("expected staged output file on subsequent request");
            assert_eq!(fs::read(staged_path).unwrap(), out2_bytes);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on subsequent request, got {other:?}"),
    }

    let conns_after_second = proxy.accepted_conns.load(Ordering::SeqCst);
    assert_eq!(
        conns_after_second, conns_after_first,
        "healthy 2-channel CAS pool must NOT be evicted on DataLoss (expected {conns_after_first} TCP conns, got {conns_after_second})"
    );

    let _ = worker_done_tx.send(());
    worker_task.await.unwrap();
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c2_e2e_cached_and_thin_target_actions_do_not_overlap_before_commit() {
    let mut coord = TestCoordinator::start().await;
    let tc = sample_toolchain();
    let (worker_tx, mut worker_rx) =
        connect_mock_worker(coord.channel.clone(), "w-m7c2-t4", vec![tc.clone()]).await;
    coord.wait_for_worker_count(1).await;

    let mut cas = coord.cas_client();
    let mut exec = coord.exec_client.clone();

    // --- (a) Cached .rlib (no_cache = false, omit_output_blobs = false) ---
    let data_a = make_incompressible_non_zero_bytes(2 * CHUNK_SIZE_BYTES, 0x2468_ace0_1357_9bdf);
    let digest_a = blake3::hash(&data_a).to_hex().to_string();
    let chunks_a = encode_blob_chunks(&digest_a, &data_a).unwrap();

    let (up_tx_a, up_rx_a) = mpsc::channel::<BlobChunk>(4);
    up_tx_a.send(chunks_a[0].clone()).await.unwrap();
    let mut ack_a = cas
        .upload_blob_live(ReceiverStream::new(up_rx_a))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        ack_a.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );

    let src_a = coord
        .state
        .cas
        .put_bytes(None, false, b"pub fn cached_rlib() -> i32 { 1 }\n", Duration::from_secs(60))
        .unwrap();
    let req_a = make_execute_request_from_toolchain(
        &tc,
        "cached_overlap_guard",
        vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_a,
            symlink_target: String::new(),
        }],
        false,
        false,
    );
    let key_a = compute_action_key(&req_a);

    let mut exec_a1 = exec.execute(req_a.clone()).await.unwrap().into_inner();
    let assign_a1 = loop {
        match worker_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
            _ => continue,
        }
    };
    worker_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign_a1.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libcached_overlap_guard.rlib".to_string(),
                        digest: digest_a.clone(),
                        size_bytes: data_a.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let (_, term_a1) = recv_terminal_execute_event(&mut exec_a1, Duration::from_secs(5)).await;
    assert!(
        matches!(term_a1, execute_event::Event::UnavailableReason(_)),
        "cached .rlib must NOT complete before commit; got {term_a1:?}"
    );
    let gar_a1 = exec
        .get_action_result(GetActionResultRequest {
            action_key: key_a.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !gar_a1.hit,
        "Action Cache must miss after premature cached .rlib completion"
    );

    // Commit upload A, then run again and verify execution succeeds + AC hits.
    for chunk in chunks_a.into_iter().skip(1) {
        up_tx_a.send(chunk).await.unwrap();
    }
    drop(up_tx_a);
    assert_eq!(
        ack_a.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Committed as i32
    );

    let mut exec_a2 = exec.execute(req_a.clone()).await.unwrap().into_inner();
    let assign_a2 = loop {
        match worker_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
            _ => continue,
        }
    };
    worker_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign_a2.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libcached_overlap_guard.rlib".to_string(),
                        digest: digest_a.clone(),
                        size_bytes: data_a.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let (_, term_a2) = recv_terminal_execute_event(&mut exec_a2, Duration::from_secs(5)).await;
    match term_a2 {
        execute_event::Event::Completed(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.outputs[0].digest, digest_a);
        }
        other => panic!("expected Completed after commit for cached .rlib, got {other:?}"),
    }

    let gar_a2 = exec
        .get_action_result(GetActionResultRequest {
            action_key: key_a,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(gar_a2.hit, "cached .rlib must populate Action Cache after commit");

    let mut exec_a3 = exec.execute(req_a).await.unwrap().into_inner();
    let (ev_a3, term_a3) = recv_terminal_execute_event(&mut exec_a3, Duration::from_secs(5)).await;
    assert!(
        matches!(term_a3, execute_event::Event::Completed(_)),
        "expected AC hit Completed on 3rd cached run, got {term_a3:?}"
    );
    assert_eq!(ev_a3.remote_duration_ms, 0);

    // --- (b) thin ./target (no_cache = true, omit_output_blobs = true) ---
    let data_b = make_incompressible_non_zero_bytes(2 * CHUNK_SIZE_BYTES, 0xfedc_ba98_7654_3210);
    let digest_b = blake3::hash(&data_b).to_hex().to_string();
    let chunks_b = encode_blob_chunks(&digest_b, &data_b).unwrap();

    let (up_tx_b, up_rx_b) = mpsc::channel::<BlobChunk>(4);
    up_tx_b.send(chunks_b[0].clone()).await.unwrap();
    let mut ack_b = cas
        .upload_blob_live(ReceiverStream::new(up_rx_b))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        ack_b.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );

    let src_b = coord
        .state
        .cas
        .put_bytes(None, false, b"pub fn thin_target_stub() -> i32 { 2 }\n", Duration::from_secs(60))
        .unwrap();
    let req_b = make_execute_request_from_toolchain(
        &tc,
        "thin_target_overlap_guard",
        vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_b,
            symlink_target: String::new(),
        }],
        true,
        true,
    );
    let key_b = compute_action_key(&req_b);

    let mut exec_b1 = exec.execute(req_b.clone()).await.unwrap().into_inner();
    let assign_b1 = loop {
        match worker_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
            _ => continue,
        }
    };
    worker_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign_b1.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libthin_target_overlap_guard.rlib".to_string(),
                        digest: digest_b.clone(),
                        size_bytes: data_b.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let (_, term_b1) = recv_terminal_execute_event(&mut exec_b1, Duration::from_secs(5)).await;
    assert!(
        matches!(term_b1, execute_event::Event::UnavailableReason(_)),
        "thin ./target action must NOT complete before commit; got {term_b1:?}"
    );
    let gar_b1 = exec
        .get_action_result(GetActionResultRequest {
            action_key: key_b.clone(),
            secondary_action_key: None,
            omit_output_blobs: true,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!gar_b1.hit, "thin ./target Action Cache must miss before commit");

    // Commit upload B, then run again and verify execution succeeds without AC hit.
    for chunk in chunks_b.into_iter().skip(1) {
        up_tx_b.send(chunk).await.unwrap();
    }
    drop(up_tx_b);
    assert_eq!(
        ack_b.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Committed as i32
    );

    let mut exec_b2 = exec.execute(req_b).await.unwrap().into_inner();
    let assign_b2 = loop {
        match worker_rx.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(a)) => break a,
            _ => continue,
        }
    };
    worker_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign_b2.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libthin_target_overlap_guard.rlib".to_string(),
                        digest: digest_b.clone(),
                        size_bytes: data_b.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let (_, term_b2) = recv_terminal_execute_event(&mut exec_b2, Duration::from_secs(5)).await;
    match term_b2 {
        execute_event::Event::Completed(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.outputs[0].digest, digest_b);
        }
        other => panic!("expected Completed after commit for thin ./target action, got {other:?}"),
    }

    let gar_b2 = exec
        .get_action_result(GetActionResultRequest {
            action_key: key_b,
            secondary_action_key: None,
            omit_output_blobs: true,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !gar_b2.hit,
        "uncached thin ./target action (no_cache=true) must NOT populate Action Cache"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c2_e2e_legacy_coordinator_unimplemented_upload_blob_live_falls_back_cleanly() {
    let mut coord = TestCoordinator::start().await;
    let proxy = WorkerCasProxy::start(coord.channel.clone(), true, None).await;
    let worker = RealWorkerHandle::spawn(&proxy.proxy_url, Some("w-m7c2-t5"), 2);
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let payload1 = make_incompressible_non_zero_bytes(512 * 1024, 0x0102_0304_0506_0708);
    let src_bytes = b"pub static PAYLOAD: &[u8] = include_bytes!(\"payload.bin\");\n";
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, src_bytes, Duration::from_secs(60))
        .unwrap();
    let payload1_digest = coord
        .state
        .cas
        .put_bytes(None, false, &payload1, Duration::from_secs(60))
        .unwrap();

    let req1 = make_execute_request_from_toolchain(
        &tc,
        "legacy_fallback_1",
        vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.clone(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src/payload.bin".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: payload1_digest,
                symlink_target: String::new(),
            },
        ],
        true,
        false,
    );

    let mut exec = coord.exec_client.clone();
    let mut stream1 = exec.execute(req1).await.unwrap().into_inner();
    let (_, term1) = recv_terminal_execute_event(&mut stream1, Duration::from_secs(30)).await;
    let res1 = match term1 {
        execute_event::Event::Completed(res) => res,
        other => panic!("expected Completed on legacy UploadBlob fallback #1, got {other:?}"),
    };
    assert_eq!(
        res1.exit_code,
        0,
        "rustc stderr: {}",
        String::from_utf8_lossy(&res1.stderr)
    );
    let rlib1 = res1
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".rlib"))
        .expect("missing .rlib output #1");
    assert!(
        rlib1.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected output #1 > 256 KiB, got {}",
        rlib1.size_bytes
    );

    assert_eq!(proxy.upload_blob_live_calls.load(Ordering::SeqCst), 1);
    let uploads_after_first = proxy.upload_blob_calls.load(Ordering::SeqCst);
    assert!(
        uploads_after_first >= 1,
        "expected UploadBlob fallback after Code::Unimplemented"
    );

    let mut cas = coord.cas_client();
    let got1 = download_blob_full(&mut cas, &rlib1.digest).await;
    assert_eq!(got1.len() as u64, rlib1.size_bytes);
    assert_eq!(blake3::hash(&got1).to_hex().as_str(), rlib1.digest);

    // Second uncached > 256 KiB output reuses cached live_upload_supported=false without re-probing.
    let payload2 = make_incompressible_non_zero_bytes(512 * 1024, 0x8070_6050_4030_2010);
    let payload2_digest = coord
        .state
        .cas
        .put_bytes(None, false, &payload2, Duration::from_secs(60))
        .unwrap();
    let req2 = make_execute_request_from_toolchain(
        &tc,
        "legacy_fallback_2",
        vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "src/payload.bin".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: payload2_digest,
                symlink_target: String::new(),
            },
        ],
        true,
        false,
    );

    let mut stream2 = exec.execute(req2).await.unwrap().into_inner();
    let (_, term2) = recv_terminal_execute_event(&mut stream2, Duration::from_secs(30)).await;
    let res2 = match term2 {
        execute_event::Event::Completed(res) => res,
        other => panic!("expected Completed on legacy UploadBlob fallback #2, got {other:?}"),
    };
    assert_eq!(res2.exit_code, 0);
    let rlib2 = res2
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".rlib"))
        .expect("missing .rlib output #2");
    assert!(rlib2.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64);

    assert_eq!(
        proxy.upload_blob_live_calls.load(Ordering::SeqCst),
        1,
        "worker must cache live_upload_supported=false and not re-probe UploadBlobLive"
    );
    assert!(
        proxy.upload_blob_calls.load(Ordering::SeqCst) > uploads_after_first,
        "expected second job to upload via UploadBlob directly"
    );
    let got2 = download_blob_full(&mut cas, &rlib2.digest).await;
    assert_eq!(got2.len() as u64, rlib2.size_bytes);
    assert_eq!(blake3::hash(&got2).to_hex().as_str(), rlib2.digest);

    worker.shutdown().await;
}
