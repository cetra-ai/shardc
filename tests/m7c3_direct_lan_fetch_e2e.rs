use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{DaemonClient, RemoteDaemonOutcome, run_daemon_with_shutdown};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::direct_fetch::{current_unix_secs, validate_worker_direct_cas_config};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, CANONICAL_PREFIX, ClusterStatus, CoordinatorToWorker, DirectBlobHint,
    DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, InputFile, InputKind, JobCompleted, LinkMode,
    MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION, PrepareActionRequest,
    PrepareActionResponse, PutCObjectResultRequest, PutCObjectResultResponse,
    ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    ToolchainInfo, UploadBlobLiveAck, UploadBlobLiveStage, UploadBlobResponse, WorkerRegister,
    WorkerRegistered, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};
use walkdir::WalkDir;

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_addr: SocketAddr,
    coord_url: String,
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
            coord_url,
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
    fn spawn_with_direct_cas(
        coord_url: &str,
        worker_id: Option<&str>,
        cas_listen: String,
        cas_advertise: String,
    ) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = 2;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.cas_listen = Some(cas_listen);
        worker_cfg.worker.cas_advertise = Some(cas_advertise);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            _owned_dir: owned,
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

#[derive(Clone)]
enum HintRewrite {
    TamperMac,
    ExpireHintTimestamp,
    ExpireInnerTokenWithFutureHint,
    InjectHints(Vec<DirectBlobHint>),
}

struct CoordCountingProxy {
    proxy_url: String,
    download_blob_calls: Arc<AtomicUsize>,
    batch_download_blobs_calls: Arc<AtomicUsize>,
    recorded_completed_hints: Arc<Mutex<Vec<Vec<DirectBlobHint>>>>,
    hint_rewrites: Arc<StdMutex<VecDeque<HintRewrite>>>,
    task: JoinHandle<()>,
}

impl Drop for CoordCountingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CoordCountingProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let download_blob_calls = Arc::new(AtomicUsize::new(0));
        let batch_download_blobs_calls = Arc::new(AtomicUsize::new(0));
        let recorded_completed_hints = Arc::new(Mutex::new(Vec::new()));
        let hint_rewrites = Arc::new(StdMutex::new(VecDeque::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            download_blob_calls: Arc::clone(&download_blob_calls),
            batch_download_blobs_calls: Arc::clone(&batch_download_blobs_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            recorded_completed_hints: Arc::clone(&recorded_completed_hints),
            hint_rewrites: Arc::clone(&hint_rewrites),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(cas_svc)
                .add_service(exec_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            download_blob_calls,
            batch_download_blobs_calls,
            recorded_completed_hints,
            hint_rewrites,
            task,
        }
    }

    fn push_hint_rewrite(&self, rewrite: HintRewrite) {
        self.hint_rewrites.lock().unwrap().push_back(rewrite);
    }
}

struct ProxyCasService {
    upstream: Channel,
    download_blob_calls: Arc<AtomicUsize>,
    batch_download_blobs_calls: Arc<AtomicUsize>,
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
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        Err(Status::unimplemented("UploadBlobLive not used on client"))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        self.download_blob_calls.fetch_add(1, Ordering::SeqCst);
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
        self.batch_download_blobs_calls
            .fetch_add(1, Ordering::SeqCst);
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

struct ProxyExecutionService {
    upstream: Channel,
    recorded_completed_hints: Arc<Mutex<Vec<Vec<DirectBlobHint>>>>,
    hint_rewrites: Arc<StdMutex<VecDeque<HintRewrite>>>,
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

fn apply_hint_rewrite(hints: &mut Vec<DirectBlobHint>, rewrite: HintRewrite) {
    match rewrite {
        HintRewrite::TamperMac => {
            for hint in hints.iter_mut() {
                let exp = hint
                    .token
                    .split_once('.')
                    .map(|(e, _)| e.to_string())
                    .unwrap_or_else(|| hint.expires_at_unix_secs.to_string());
                hint.token = format!("{exp}.{}", "0".repeat(64));
            }
        }
        HintRewrite::ExpireHintTimestamp => {
            let expired = current_unix_secs().saturating_sub(10);
            for hint in hints.iter_mut() {
                hint.expires_at_unix_secs = expired;
            }
        }
        HintRewrite::ExpireInnerTokenWithFutureHint => {
            let now = current_unix_secs();
            let expired = now.saturating_sub(10);
            let future = now + 120;
            for hint in hints.iter_mut() {
                hint.expires_at_unix_secs = future;
                let mac_hex = hint
                    .token
                    .split_once('.')
                    .map(|(_, m)| m.to_string())
                    .unwrap_or_else(|| "a".repeat(64));
                hint.token = format!("{expired}.{mac_hex}");
            }
        }
        HintRewrite::InjectHints(injected) => {
            *hints = injected;
        }
    }
}

#[tonic::async_trait]
impl ExecutionService for ProxyExecutionService {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        self.client()
            .get_cluster_status(request.into_inner())
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        self.client()
            .get_action_result(request.into_inner())
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.client().prepare_action(request.into_inner()).await
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<shardc::proto::VerifyAndPinOutputsRequest>,
    ) -> Result<Response<shardc::proto::VerifyAndPinOutputsResponse>, Status> {
        self.client()
            .verify_and_pin_outputs(request.into_inner())
            .await
    }

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        self.client()
            .get_c_object_result(request.into_inner())
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        self.client()
            .put_c_object_result(request.into_inner())
            .await
    }

    async fn execute_c(
        &self,
        _request: tonic::Request<shardc::proto::ExecuteCRequest>,
    ) -> Result<tonic::Response<shardc::proto::ExecuteCResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("ExecuteC not implemented"))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let mut upstream = self.client().execute(request.into_inner()).await?.into_inner();
        let recorded_completed_hints = Arc::clone(&self.recorded_completed_hints);
        let hint_rewrites = Arc::clone(&self.hint_rewrites);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(mut ev)) => {
                        if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                            recorded_completed_hints
                                .lock()
                                .await
                                .push(ev.direct_blob_hints.clone());
                            let rewrite = hint_rewrites.lock().unwrap().pop_front();
                            if let Some(rw) = rewrite {
                                apply_hint_rewrite(&mut ev.direct_blob_hints, rw);
                            }
                        }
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

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        let mut upstream = self
            .client()
            .execute_shards(request.into_inner())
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
}

struct WorkerCasStatusRecordingProxy {
    proxy_url: String,
    recorded_codes: Arc<StdMutex<Vec<Code>>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerCasStatusRecordingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerCasStatusRecordingProxy {
    async fn start(upstream_worker_url: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");
        let recorded_codes = Arc::new(StdMutex::new(Vec::new()));

        let svc = CasServiceServer::new(WorkerCasStatusProxyImpl {
            upstream_url: upstream_worker_url,
            recorded_codes: Arc::clone(&recorded_codes),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            recorded_codes,
            task,
        }
    }

    fn codes(&self) -> Vec<Code> {
        self.recorded_codes.lock().unwrap().clone()
    }
}

struct WorkerCasStatusProxyImpl {
    upstream_url: String,
    recorded_codes: Arc<StdMutex<Vec<Code>>>,
}

#[tonic::async_trait]
impl CasService for WorkerCasStatusProxyImpl {
    async fn find_missing_blobs(
        &self,
        _request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    async fn upload_blob(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let auth_header = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let channel = Endpoint::from_shared(self.upstream_url.clone())
            .map_err(|e| Status::internal(e.to_string()))?
            .connect_timeout(Duration::from_secs(2))
            .connect()
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        let mut client = CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut up_req = Request::new(request.into_inner());
        if let Some(auth) = auth_header
            && let Ok(val) = MetadataValue::try_from(auth)
        {
            up_req.metadata_mut().insert("authorization", val);
        }

        match client.download_blob(up_req).await {
            Ok(resp) => {
                self.recorded_codes.lock().unwrap().push(Code::Ok);
                let mut upstream = resp.into_inner();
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
            Err(status) => {
                self.recorded_codes.lock().unwrap().push(status.code());
                Err(status)
            }
        }
    }

    async fn batch_upload_blobs(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        _request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    async fn renew_session_lease(
        &self,
        _request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        Err(Status::permission_denied("read-only proxy"))
    }

    async fn release_session_lease(
        &self,
        _request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        Err(Status::permission_denied("read-only proxy"))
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

fn reserve_ephemeral_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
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

fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    input_manifest: Vec<InputFile>,
    no_cache: bool,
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
        omit_output_blobs: false,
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

fn prepare_embedded_blob_crate(
    dir: &Path,
    seed: u64,
    payload_len: usize,
) -> (Vec<InputFile>, HashMap<String, PathBuf>) {
    let lib_src = b"pub static DATA: &[u8] = include_bytes!(\"blob.bin\");\n";
    let blob_bytes = make_incompressible_non_zero_bytes(payload_len, seed);

    let lib_path = dir.join("lib.rs");
    let blob_path = dir.join("blob.bin");
    fs::write(&lib_path, lib_src).unwrap();
    fs::write(&blob_path, &blob_bytes).unwrap();

    let lib_digest = blake3::hash(lib_src).to_hex().to_string();
    let blob_digest = blake3::hash(&blob_bytes).to_hex().to_string();

    let manifest = vec![
        InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: lib_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src/blob.bin".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: blob_digest.clone(),
            symlink_target: String::new(),
        },
    ];
    let mut input_paths = HashMap::new();
    input_paths.insert(lib_digest, lib_path);
    input_paths.insert(blob_digest, blob_path);
    (manifest, input_paths)
}

async fn connect_mock_worker_with_advertise(
    ch: Channel,
    worker_id: &str,
    toolchains: Vec<ToolchainInfo>,
    cas_advertise_url: &str,
) -> (
    WorkerRegistered,
    mpsc::Sender<WorkerToCoordinator>,
    Streaming<CoordinatorToWorker>,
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
            cas_advertise_url: cas_advertise_url.to_string(),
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
    let reg = match first.msg {
        Some(coordinator_to_worker::Msg::Registered(reg)) => {
            assert_eq!(reg.worker_id, worker_id);
            reg
        }
        other => panic!("expected WorkerRegistered, got {other:?}"),
    };
    (reg, tx, resp_stream)
}

async fn recv_terminal_execute_event(
    stream: &mut Streaming<ExecuteEvent>,
    timeout: Duration,
) -> (bool, ExecuteEvent, execute_event::Event) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut saw_accepted = false;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event.clone() {
            Some(execute_event::Event::AcceptedJobId(_)) => {
                saw_accepted = true;
            }
            Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return (saw_accepted, ev, other),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c3_e2e_direct_lan_fetch_bypasses_coordinator_download_for_uncached_output() {
    let mut coord = TestCoordinator::start().await;
    let coord_proxy = CoordCountingProxy::start(coord.channel.clone()).await;

    let worker_cas_port = reserve_ephemeral_port();
    let worker_cas_listen = format!("127.0.0.1:{worker_cas_port}");
    let worker_cas_advertise = format!("http://127.0.0.1:{worker_cas_port}");
    let worker = RealWorkerHandle::spawn_with_direct_cas(
        &coord.coord_url,
        Some("w-m7c3-t1"),
        worker_cas_listen,
        worker_cas_advertise.clone(),
    );
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("client_data")),
        ..Config::default()
    };
    daemon_cfg.client.direct_fetch = true;
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let src_dir = TempDir::new().unwrap();
    let (manifest, input_paths) =
        prepare_embedded_blob_crate(src_dir.path(), 0x1357_2468_abcd_ef01, 600 * 1024);
    let req = make_rlib_execute_request(&tc, "direct_lan_rlib", manifest, true);

    let staging_dir = TempDir::new().unwrap();
    let outcome = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();

    match outcome {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(
                result.exit_code,
                0,
                "rustc stderr: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let rlib_out = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .expect("expected .rlib output");
            assert!(
                rlib_out.size_bytes > 512 * 1024,
                "expected .rlib > 512 KiB, got {} bytes",
                rlib_out.size_bytes
            );

            let recorded_hints = coord_proxy.recorded_completed_hints.lock().await;
            assert_eq!(recorded_hints.len(), 1);
            assert!(
                !recorded_hints[0].is_empty(),
                "expected coordinator to emit non-empty DirectBlobHints"
            );
            let matching_hint = recorded_hints[0]
                .iter()
                .find(|h| h.digest == rlib_out.digest)
                .expect("expected DirectBlobHint for emitted .rlib digest");
            assert_eq!(matching_hint.url, worker_cas_advertise);

            let staged_path = staged_output_files
                .get(&rlib_out.digest)
                .expect("expected staged .rlib path");
            let bytes = fs::read(staged_path).unwrap();
            assert_eq!(bytes.len() as u64, rlib_out.size_bytes);
            assert_eq!(blake3::hash(&bytes).to_hex().as_str(), rlib_out.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    assert_eq!(
        coord_proxy.download_blob_calls.load(Ordering::SeqCst),
        0,
        "direct LAN fetch must bypass Coordinator DownloadBlob"
    );
    assert_eq!(
        coord_proxy.batch_download_blobs_calls.load(Ordering::SeqCst),
        0,
        "direct LAN fetch must bypass Coordinator BatchDownloadBlobs"
    );

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c3_e2e_tampered_or_expired_direct_hint_rejected_and_falls_back_to_coordinator() {
    let mut coord = TestCoordinator::start().await;
    let coord_proxy = CoordCountingProxy::start(coord.channel.clone()).await;

    let worker_cas_port = reserve_ephemeral_port();
    let worker_cas_listen = format!("127.0.0.1:{worker_cas_port}");
    let worker_cas_url = format!("http://127.0.0.1:{worker_cas_port}");
    let worker_cas_proxy = WorkerCasStatusRecordingProxy::start(worker_cas_url).await;

    let worker = RealWorkerHandle::spawn_with_direct_cas(
        &coord.coord_url,
        Some("w-m7c3-t2"),
        worker_cas_listen,
        worker_cas_proxy.proxy_url.clone(),
    );
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("client_data")),
        ..Config::default()
    };
    daemon_cfg.client.direct_fetch = true;
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let src_dir = TempDir::new().unwrap();
    let (manifest, input_paths) =
        prepare_embedded_blob_crate(src_dir.path(), 0x2468_ace0_1357_9bdf, 600 * 1024);
    let req = make_rlib_execute_request(&tc, "auth_reject_rlib", manifest, true);
    let staging_dir = TempDir::new().unwrap();

    // (a) Tampered MAC -> client dials worker -> worker returns Code::Unauthenticated -> falls back to Coordinator CAS.
    coord_proxy.push_hint_rewrite(HintRewrite::TamperMac);
    let out_a = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match out_a {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            let rlib = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap();
            let data = fs::read(staged_output_files.get(&rlib.digest).unwrap()).unwrap();
            assert_eq!(blake3::hash(&data).to_hex().as_str(), rlib.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on case (a), got {other:?}"),
    }
    assert_eq!(worker_cas_proxy.codes(), vec![Code::Unauthenticated]);
    assert_eq!(coord_proxy.download_blob_calls.load(Ordering::SeqCst), 1);

    // (b) Expired hint.expires_at_unix_secs -> client skips worker locally (0 worker requests) -> Coordinator CAS.
    coord_proxy.push_hint_rewrite(HintRewrite::ExpireHintTimestamp);
    let out_b = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match out_b {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            let rlib = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap();
            let data = fs::read(staged_output_files.get(&rlib.digest).unwrap()).unwrap();
            assert_eq!(blake3::hash(&data).to_hex().as_str(), rlib.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on case (b), got {other:?}"),
    }
    assert_eq!(
        worker_cas_proxy.codes(),
        vec![Code::Unauthenticated],
        "expired ExecuteEvent hint must be skipped client-side with 0 worker requests"
    );
    assert_eq!(coord_proxy.download_blob_calls.load(Ordering::SeqCst), 2);

    // (c) Expired timestamp inside hint.token with future hint.expires_at_unix_secs ->
    // client dials worker -> worker rejects Code::Unauthenticated -> falls back to Coordinator CAS.
    coord_proxy.push_hint_rewrite(HintRewrite::ExpireInnerTokenWithFutureHint);
    let out_c = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match out_c {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            let rlib = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap();
            let data = fs::read(staged_output_files.get(&rlib.digest).unwrap()).unwrap();
            assert_eq!(blake3::hash(&data).to_hex().as_str(), rlib.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on case (c), got {other:?}"),
    }
    assert_eq!(
        worker_cas_proxy.codes(),
        vec![Code::Unauthenticated, Code::Unauthenticated]
    );
    assert_eq!(coord_proxy.download_blob_calls.load(Ordering::SeqCst), 3);

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c3_e2e_unreachable_direct_worker_times_out_fast_and_preserves_coord_cas_pool() {
    let mut coord = TestCoordinator::start().await;
    let tcp_proxy = TcpCountingProxy::start(coord.coord_addr).await;

    let real_port = reserve_ephemeral_port();
    let closed_port = reserve_ephemeral_port();
    let worker = RealWorkerHandle::spawn_with_direct_cas(
        &coord.coord_url,
        Some("w-m7c3-t3"),
        format!("127.0.0.1:{real_port}"),
        format!("http://127.0.0.1:{closed_port}"),
    );
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("client_data")),
        ..Config::default()
    };
    daemon_cfg.client.cas_pool_size = 2;
    daemon_cfg.client.direct_fetch = true;
    daemon_cfg.client.direct_fetch_connect_timeout_ms = 150;
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let src_dir = TempDir::new().unwrap();
    let (manifest, input_paths) =
        prepare_embedded_blob_crate(src_dir.path(), 0x5555_6666_7777_8888, 600 * 1024);
    let req = make_rlib_execute_request(&tc, "unreachable_direct_rlib", manifest, true);
    let staging_dir = TempDir::new().unwrap();

    let out1 = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &tcp_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match out1 {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            stats,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            assert!(
                stats.download_ms < 2_000,
                "expected fast direct-connect timeout + fallback (< 2000ms), got {}ms",
                stats.download_ms
            );
            let rlib = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap();
            let data = fs::read(staged_output_files.get(&rlib.digest).unwrap()).unwrap();
            assert_eq!(blake3::hash(&data).to_hex().as_str(), rlib.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on run 1, got {other:?}"),
    }

    let conns_after_first = tcp_proxy.accepted_conns.load(Ordering::SeqCst);
    assert!(
        conns_after_first >= 3,
        "expected >= 3 Coordinator TCP connections (main + 2-channel CAS pool), got {conns_after_first}"
    );

    // Subsequent build falls back again and must reuse existing Coordinator CAS pool (0 new TCP conns).
    let out2 = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &tcp_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match out2 {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            stats,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            assert!(
                stats.download_ms < 2_000,
                "expected fast fallback on run 2 (< 2000ms), got {}ms",
                stats.download_ms
            );
            let rlib = result
                .outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap();
            let data = fs::read(staged_output_files.get(&rlib.digest).unwrap()).unwrap();
            assert_eq!(blake3::hash(&data).to_hex().as_str(), rlib.digest);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on run 2, got {other:?}"),
    }

    let conns_after_second = tcp_proxy.accepted_conns.load(Ordering::SeqCst);
    assert_eq!(
        conns_after_second, conns_after_first,
        "Coordinator CAS pool must NOT be evicted on direct-fetch timeout (expected {conns_after_first} conns, got {conns_after_second})"
    );

    daemon.shutdown().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c3_e2e_ssrf_invalid_advertise_url_rejected_across_layers() {
    let bad_urls = [
        "http://user:pass@127.0.0.1:9000",
        "http://127.0.0.1:9000/path",
        "http://127.0.0.1:0",
    ];

    // Layer 1: Worker config & startup reject SSRF / malformed advertise URLs.
    for bad in bad_urls {
        assert!(
            validate_worker_direct_cas_config(
                &Some("127.0.0.1:9000".to_string()),
                &Some(bad.to_string()),
            )
            .is_err(),
            "validate_worker_direct_cas_config must reject {bad:?}"
        );

        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.worker.cas_listen = Some("127.0.0.1:0".to_string());
        cfg.worker.cas_advertise = Some(bad.to_string());
        let (_tx, rx) = oneshot::channel();
        assert!(
            run_worker_with_shutdown(&cfg, rx).await.is_err(),
            "run_worker_with_shutdown must reject cas_advertise={bad:?}"
        );
    }

    // Layer 2: Coordinator strips invalid cas_advertise_url on raw WorkerRegister and emits 0 hints.
    let mut coord = TestCoordinator::start().await;
    let tc = sample_toolchain();

    for (idx, bad) in bad_urls.iter().enumerate() {
        let worker_id = format!("w-ssrf-check-{idx}");
        let (reg, w_tx, w_rx) = connect_mock_worker_with_advertise(
            coord.channel.clone(),
            &worker_id,
            vec![tc.clone()],
            bad,
        )
        .await;
        assert!(
            reg.direct_fetch_hmac_secret.is_empty(),
            "coordinator must NOT issue HMAC secret for invalid cas_advertise_url {bad:?}"
        );
        drop(w_tx);
        drop(w_rx);
    }
    coord.wait_for_worker_count(0).await;

    let (reg, w_tx, mut w_rx) = connect_mock_worker_with_advertise(
        coord.channel.clone(),
        "w-ssrf-exec",
        vec![tc.clone()],
        "http://user:pass@127.0.0.1:9000",
    )
    .await;
    assert!(reg.direct_fetch_hmac_secret.is_empty());
    coord.wait_for_worker_count(1).await;

    let out_bytes = make_incompressible_non_zero_bytes(600 * 1024, 0xfedc_ba98_7654_3210);
    let out_digest = blake3::hash(&out_bytes).to_hex().to_string();
    let out_chunks = encode_blob_chunks(&out_digest, &out_bytes).unwrap();
    let mut cas_client = coord.cas_client();
    let (up_tx, up_rx) = mpsc::channel(8);
    for c in out_chunks {
        up_tx.send(c).await.unwrap();
    }
    drop(up_tx);
    let mut ack_stream = cas_client
        .upload_blob_live(ReceiverStream::new(up_rx))
        .await
        .unwrap()
        .into_inner();
    while let Some(ack) = ack_stream.message().await.unwrap() {
        if ack.stage == UploadBlobLiveStage::Committed as i32 {
            break;
        }
    }

    let src_dir = TempDir::new().unwrap();
    let (manifest, input_paths) =
        prepare_embedded_blob_crate(src_dir.path(), 0x3333_4444_5555_6666, 128);
    let req = make_rlib_execute_request(&tc, "ssrf_coord_test", manifest, true);
    for (digest, path) in &input_paths {
        let data = fs::read(path).unwrap();
        coord
            .state
            .cas
            .put_bytes(Some(digest), false, &data, Duration::from_secs(60))
            .unwrap();
    }

    let out_digest_for_worker = out_digest.clone();
    let out_len_for_worker = out_bytes.len() as u64;
    let (worker_done_tx, worker_done_rx) = oneshot::channel::<()>();
    let worker_task = tokio::spawn(async move {
        for _ in 0..2 {
            let assign = loop {
                match w_rx.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(a)) = msg.msg {
                            break a;
                        }
                    }
                    Ok(None) | Err(_) => return,
                }
            };
            w_tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assign.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libssrf_coord_test.rlib".to_string(),
                            digest: out_digest_for_worker.clone(),
                            size_bytes: out_len_for_worker,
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
        }
        let _ = worker_done_rx.await;
    });

    // Direct ExecutionService call confirms coordinator emits 0 hints for invalid advertise URL.
    let mut exec_stream = coord
        .exec_client
        .clone()
        .execute(req.clone())
        .await
        .unwrap()
        .into_inner();
    let (_, ev_coord, term_coord) =
        recv_terminal_execute_event(&mut exec_stream, Duration::from_secs(10)).await;
    assert!(matches!(term_coord, execute_event::Event::Completed(_)));
    assert!(
        ev_coord.direct_blob_hints.is_empty(),
        "coordinator must emit zero DirectBlobHints when worker registered invalid advertise URL"
    );

    // Layer 3: Client daemon ignores injected SSRF-invalid hint URLs without dialing the target port.
    let bad_target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_target_port = bad_target_listener.local_addr().unwrap().port();
    let bad_target_conns = Arc::new(AtomicUsize::new(0));
    let bad_target_conns_clone = Arc::clone(&bad_target_conns);
    let bad_target_task = tokio::spawn(async move {
        while bad_target_listener.accept().await.is_ok() {
            bad_target_conns_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let coord_proxy = CoordCountingProxy::start(coord.channel.clone()).await;
    let future_exp = current_unix_secs() + 120;
    coord_proxy.push_hint_rewrite(HintRewrite::InjectHints(vec![
        DirectBlobHint {
            digest: out_digest.clone(),
            url: format!("http://user:pass@127.0.0.1:{bad_target_port}"),
            token: format!("{future_exp}.{}", "a".repeat(64)),
            expires_at_unix_secs: future_exp,
        },
        DirectBlobHint {
            digest: out_digest.clone(),
            url: format!("http://127.0.0.1:{bad_target_port}/path"),
            token: format!("{future_exp}.{}", "b".repeat(64)),
            expires_at_unix_secs: future_exp,
        },
        DirectBlobHint {
            digest: out_digest.clone(),
            url: "http://127.0.0.1:0".to_string(),
            token: format!("{future_exp}.{}", "c".repeat(64)),
            expires_at_unix_secs: future_exp,
        },
    ]));

    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("client_data")),
        ..Config::default()
    };
    daemon_cfg.client.direct_fetch = true;
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let staging_dir = TempDir::new().unwrap();
    let outcome = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_proxy.proxy_url,
            &req,
            &input_paths,
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(staging_dir.path()),
        )
        .await
        .unwrap();
    match outcome {
        RemoteDaemonOutcome::Completed {
            result,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            let staged_path = staged_output_files.get(&out_digest).unwrap();
            assert_eq!(fs::read(staged_path).unwrap(), out_bytes);
            drop(uds_claim_guard);
        }
        other => panic!("expected Completed on client SSRF ignore test, got {other:?}"),
    }

    assert_eq!(
        bad_target_conns.load(Ordering::SeqCst),
        0,
        "client daemon must NOT connect to SSRF-invalid hint URLs"
    );
    assert_eq!(
        coord_proxy.download_blob_calls.load(Ordering::SeqCst),
        1,
        "client daemon must fetch cleanly from Coordinator CAS when all hints fail SSRF validation"
    );

    bad_target_task.abort();
    let _ = worker_done_tx.send(());
    daemon.shutdown().await;
    let _ = worker_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7c3_e2e_action_cache_hit_emits_zero_direct_blob_hints() {
    let mut coord = TestCoordinator::start().await;

    let worker_cas_port = reserve_ephemeral_port();
    let worker_cas_listen = format!("127.0.0.1:{worker_cas_port}");
    let worker_cas_advertise = format!("http://127.0.0.1:{worker_cas_port}");
    let worker = RealWorkerHandle::spawn_with_direct_cas(
        &coord.coord_url,
        Some("w-m7c3-t5"),
        worker_cas_listen,
        worker_cas_advertise.clone(),
    );
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    let tc = select_native_toolchain(&status);

    let src_dir = TempDir::new().unwrap();
    let (manifest, input_paths) =
        prepare_embedded_blob_crate(src_dir.path(), 0x7777_8888_9999_aaaa, 600 * 1024);
    for (digest, path) in &input_paths {
        let data = fs::read(path).unwrap();
        coord
            .state
            .cas
            .put_bytes(Some(digest), false, &data, Duration::from_secs(60))
            .unwrap();
    }

    let req = make_rlib_execute_request(&tc, "ac_hit_no_hints_rlib", manifest, false);

    // Run 1: misses Action Cache, executes on worker, emits non-empty DirectBlobHints.
    let mut exec1 = coord
        .exec_client
        .clone()
        .execute(req.clone())
        .await
        .unwrap()
        .into_inner();
    let (saw_accepted_1, ev1, term1) =
        recv_terminal_execute_event(&mut exec1, Duration::from_secs(30)).await;
    assert!(saw_accepted_1, "Run 1 must execute on worker");
    let res1 = match term1 {
        execute_event::Event::Completed(r) => r,
        other => panic!("expected Completed on Run 1, got {other:?}"),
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
        .expect("expected .rlib output on Run 1");
    assert!(
        !ev1.direct_blob_hints.is_empty(),
        "Run 1 (fresh worker execution) must emit DirectBlobHints"
    );
    assert!(
        ev1.direct_blob_hints
            .iter()
            .any(|h| h.digest == rlib1.digest && h.url == worker_cas_advertise),
        "Run 1 hints must include .rlib digest with worker advertise URL"
    );
    assert_eq!(coord.state.action_cache.entry_count().unwrap(), 1);

    // Run 2: bypasses GetActionResult and hits run_execute_task's Action Cache branch directly.
    let mut exec2 = coord
        .exec_client
        .clone()
        .execute(req)
        .await
        .unwrap()
        .into_inner();
    let (saw_accepted_2, ev2, term2) =
        recv_terminal_execute_event(&mut exec2, Duration::from_secs(10)).await;
    assert!(!saw_accepted_2, "Run 2 must hit Action Cache without job execution");
    let res2 = match term2 {
        execute_event::Event::Completed(r) => r,
        other => panic!("expected Completed on Run 2, got {other:?}"),
    };
    assert_eq!(res2.exit_code, 0);
    assert_eq!(ev2.remote_duration_ms, 0);
    assert_eq!(res2.outputs, res1.outputs);
    assert!(
        ev2.direct_blob_hints.is_empty(),
        "Run 2 (Action Cache hit) must emit ZERO DirectBlobHints, got {:?}",
        ev2.direct_blob_hints
    );

    worker.shutdown().await;
}
