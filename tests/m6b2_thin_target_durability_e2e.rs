use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::cas::CasBlobKey;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, CoordinatorToWorker, DownloadBlobRequest, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, UploadBlobResponse, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const SANITIZED_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_JOBS",
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_DISABLE_STUB_SWEEP",
    "SHARDC_DISABLE_STUB_RETRY",
    "RUSTDOC",
    "SHARDC_REAL_RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
];

fn path_without_shardc_shims() -> std::ffi::OsString {
    let orig = std::env::var_os("PATH").unwrap_or_default();
    let kept: Vec<PathBuf> = std::env::split_paths(&orig)
        .filter(|dir| {
            let cargo = dir.join("cargo");
            if let Ok(target) = fs::read_link(&cargo)
                && target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "shardc")
            {
                return false;
            }
            !dir.ends_with(".shardc/shims")
        })
        .collect();
    std::env::join_paths(kept).unwrap_or(orig)
}

fn send_sync_daemon_shutdown(socket_path: &Path) {
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket_path) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let Ok(payload) = serde_json::to_vec(&DaemonRequest::Shutdown) else {
        return;
    };
    let Ok(len) = u32::try_from(payload.len()) else {
        return;
    };
    if stream.write_all(&len.to_be_bytes()).is_err() {
        return;
    }
    if stream.write_all(&payload).is_err() {
        return;
    }
    let _ = stream.flush();
    let mut ack = [0u8; 64];
    let _ = stream.read(&mut ack);
}

struct ClientTestEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    pin_stable_toolchain: bool,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new() -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        let pin_stable_toolchain = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            pin_stable_toolchain,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("PATH", path_without_shardc_shims())
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if self.pin_stable_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", "stable");
        }
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !self.daemon_socket.exists()
                || tokio::net::UnixStream::connect(&self.daemon_socket)
                    .await
                    .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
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
        Self::start_with(|_| {}).await
    }

    async fn start_with(configure: impl FnOnce(&mut Config)) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        configure(&mut coord_cfg);
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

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
            coord_url,
            channel,
            exec_client,
            coord_task,
        }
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

#[derive(Debug, Clone)]
struct RecordedExecuteRpc {
    local_idle_slots: u32,
    prefer_remote_queue: bool,
    saw_try_local: bool,
    saw_completed: bool,
}

struct CountingGrpcProxy {
    proxy_url: String,
    execute_delay_ms: Arc<AtomicU64>,
    legacy_unimplemented_leases: Arc<AtomicBool>,
    renew_calls: Arc<AtomicUsize>,
    release_calls: Arc<AtomicUsize>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRpc>>>,
    lib_above_arrived_rx: watch::Receiver<usize>,
    task: JoinHandle<()>,
}

impl Drop for CountingGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CountingGrpcProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let execute_delay_ms = Arc::new(AtomicU64::new(0));
        let legacy_unimplemented_leases = Arc::new(AtomicBool::new(false));
        let renew_calls = Arc::new(AtomicUsize::new(0));
        let release_calls = Arc::new(AtomicUsize::new(0));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let (lib_above_arrived_tx, lib_above_arrived_rx) = watch::channel(0usize);

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            legacy_unimplemented_leases: Arc::clone(&legacy_unimplemented_leases),
            renew_calls: Arc::clone(&renew_calls),
            release_calls: Arc::clone(&release_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            execute_delay_ms: Arc::clone(&execute_delay_ms),
            legacy_unimplemented_leases: Arc::clone(&legacy_unimplemented_leases),
            recorded_executes: Arc::clone(&recorded_executes),
            lib_above_arrived_tx,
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
            execute_delay_ms,
            legacy_unimplemented_leases,
            renew_calls,
            release_calls,
            recorded_executes,
            lib_above_arrived_rx,
            task,
        }
    }

    fn subscribe_lib_above(&self) -> watch::Receiver<usize> {
        self.lib_above_arrived_rx.clone()
    }

    fn set_execute_delay_ms(&self, ms: u64) {
        self.execute_delay_ms.store(ms, Ordering::Relaxed);
    }

    fn set_legacy_unimplemented_leases(&self, legacy: bool) {
        self.legacy_unimplemented_leases
            .store(legacy, Ordering::Relaxed);
    }

    fn renew_calls(&self) -> usize {
        self.renew_calls.load(Ordering::Relaxed)
    }

    fn release_calls(&self) -> usize {
        self.release_calls.load(Ordering::Relaxed)
    }

    async fn take_recorded_executes(&self) -> Vec<RecordedExecuteRpc> {
        let mut guard = self.recorded_executes.lock().await;
        std::mem::take(&mut *guard)
    }
}

struct ProxyCasService {
    upstream: Channel,
    legacy_unimplemented_leases: Arc<AtomicBool>,
    renew_calls: Arc<AtomicUsize>,
    release_calls: Arc<AtomicUsize>,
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

    type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
        Result<shardc::proto::UploadBlobLiveAck, tonic::Status>,
    >;

    async fn upload_blob_live(
        &self,
        _request: tonic::Request<tonic::Streaming<shardc::proto::BlobChunk>>,
    ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "UploadBlobLive not implemented",
        ))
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
        self.renew_calls.fetch_add(1, Ordering::Relaxed);
        if self.legacy_unimplemented_leases.load(Ordering::Relaxed) {
            return Err(Status::unimplemented("legacy coordinator"));
        }
        self.client()
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.release_calls.fetch_add(1, Ordering::Relaxed);
        if self.legacy_unimplemented_leases.load(Ordering::Relaxed) {
            return Err(Status::unimplemented("legacy coordinator"));
        }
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
    execute_delay_ms: Arc<AtomicU64>,
    legacy_unimplemented_leases: Arc<AtomicBool>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRpc>>>,
    lib_above_arrived_tx: watch::Sender<usize>,
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl ExecutionService for ProxyExecutionService {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        self.client().get_cluster_status(request.into_inner()).await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        self.client().get_action_result(request.into_inner()).await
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
        if self.legacy_unimplemented_leases.load(Ordering::Relaxed) {
            return Err(Status::unimplemented("legacy coordinator"));
        }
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
        let req = request.into_inner();
        let is_lib_above = req
            .normalized_args
            .iter()
            .any(|arg| arg == "lib_above" || arg == "--crate-name=lib_above");
        let idx = {
            let mut guard = self.recorded_executes.lock().await;
            let idx = guard.len();
            guard.push(RecordedExecuteRpc {
                local_idle_slots: req.local_idle_slots,
                prefer_remote_queue: req.prefer_remote_queue,
                saw_try_local: false,
                saw_completed: false,
            });
            idx
        };

        let delay_ms = self.execute_delay_ms.load(Ordering::Relaxed);
        let mut upstream = self.client().execute(req).await?.into_inner();
        if is_lib_above {
            self.lib_above_arrived_tx.send_modify(|c| *c += 1);
        }
        let recorded_executes = Arc::clone(&self.recorded_executes);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            let mut delayed = false;
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if delay_ms > 0
                            && !delayed
                            && !matches!(ev.event, Some(execute_event::Event::AcceptedJobId(_)))
                        {
                            delayed = true;
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        match &ev.event {
                            Some(execute_event::Event::TryLocalReason(_)) => {
                                if let Some(entry) = recorded_executes.lock().await.get_mut(idx) {
                                    entry.saw_try_local = true;
                                }
                            }
                            Some(execute_event::Event::Completed(_)) => {
                                if let Some(entry) = recorded_executes.lock().await.get_mut(idx) {
                                    entry.saw_completed = true;
                                }
                            }
                            _ => {}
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

/// Proxies `CasService` + `WorkerService` between `RealWorkerHandle` and `TestCoordinator` so
/// tests can deterministically hold a worker slot busy on the Coordinator's scheduler.
struct WorkerHoldProxy {
    proxy_url: String,
    hold_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    assigned_rx: watch::Receiver<usize>,
    task: JoinHandle<()>,
}

impl Drop for WorkerHoldProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerHoldProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let hold_gate = Arc::new(Mutex::new(None));
        let (assigned_tx, assigned_rx) = watch::channel(0usize);

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            legacy_unimplemented_leases: Arc::new(AtomicBool::new(false)),
            renew_calls: Arc::new(AtomicUsize::new(0)),
            release_calls: Arc::new(AtomicUsize::new(0)),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerService {
            upstream: upstream_channel,
            hold_gate: Arc::clone(&hold_gate),
            assigned_tx,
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
            hold_gate,
            assigned_rx,
            task,
        }
    }

    async fn arm_hold_gate(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        *self.hold_gate.lock().await = Some(rx);
        tx
    }

    fn assigned_count(&self) -> usize {
        *self.assigned_rx.borrow()
    }

    async fn wait_for_assigned_at_least(&self, min_count: usize) {
        let mut rx = self.assigned_rx.clone();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if *rx.borrow_and_update() >= min_count {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for worker assignment >= {min_count}"
            );
            let res = tokio::time::timeout(remaining, rx.changed()).await;
            assert!(
                res.is_ok(),
                "timed out waiting for worker assignment >= {min_count}"
            );
            res.unwrap()
                .expect("worker assignment watch channel closed unexpectedly");
        }
    }
}

struct ProxyWorkerService {
    upstream: Channel,
    hold_gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    assigned_tx: watch::Sender<usize>,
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
        let hold_gate = Arc::clone(&self.hold_gate);

        tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_in.message().await {
                if matches!(msg.msg, Some(worker_to_coordinator::Msg::JobCompleted(_)))
                    && let Some(hold_rx) = hold_gate.lock().await.take()
                {
                    let tx2 = to_coord_tx.clone();
                    tokio::spawn(async move {
                        let _ = hold_rx.await;
                        let _ = tx2.send(msg).await;
                    });
                    continue;
                }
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
        let assigned_tx = self.assigned_tx.clone();
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if matches!(msg.msg, Some(coordinator_to_worker::Msg::AssignJob(_))) {
                            assigned_tx.send_modify(|c| *c += 1);
                        }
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn assert_output_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

async fn run_binary_stdout(bin_path: &Path) -> String {
    let out = Command::new(bin_path)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin_path.display()));
    assert_output_ok(&out, &format!("running {}", bin_path.display()));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Finds `lib<crate_name>-*.<ext>` artifacts under `profile_dir` across both
/// pre-1.100 (`<profile>/deps/`) and Cargo >= 1.100 (`<profile>/build/<crate>/<hash>/out/`) layouts.
fn find_crate_artifacts(profile_dir: &Path, crate_name: &str, ext: &str) -> Vec<PathBuf> {
    let prefix = format!("lib{crate_name}-");
    let suffix = format!(".{ext}");
    let mut found = Vec::new();
    for entry in WalkDir::new(profile_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && let Some(name) = entry.file_name().to_str()
            && name.starts_with(&prefix)
            && name.ends_with(&suffix)
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn assert_is_stub(path: &Path) -> StubMetadata {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert_eq!(
        meta.len(),
        STUB_FILE_LEN as u64,
        "expected {STUB_FILE_LEN}-byte MRSTUB01 stub at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    read_stub_file(path)
        .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
        .unwrap_or_else(|| panic!("expected valid MRSTUB01 stub at {}", path.display()))
}

fn assert_is_real_artifact(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected hydrated/real artifact (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real non-stub bytes at {}",
        path.display()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_session_lease_protects_stubs_under_cas_pressure_and_releases_on_shutdown() {
    let mut coord = TestCoordinator::start_with(|cfg| {
        cfg.coordinator.cas_max_bytes = 4 * 1024 * 1024;
        cfg.coordinator.session_lease_max_fraction = 0.50;
    })
    .await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b2-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn leased_val() -> i32 { 42 }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"session-ok:{}\", lib_a::leased_val()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nexclude_crates = [\"app_bin\"]\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_a = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_a"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "build lib_a in thin ./target mode with session lease");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&thin_target_profile, "lib_a", "rmeta");
    assert!(!lib_a_rlibs.is_empty() && !lib_a_rmetas.is_empty());
    let mut lib_a_digests = Vec::new();
    for p in lib_a_rlibs.iter().chain(lib_a_rmetas.iter()) {
        lib_a_digests.push(assert_is_stub(p).digest);
    }

    let pinned_bytes = coord.state.session_lease_pinned_bytes();
    assert!(
        pinned_bytes > 0,
        "expected session lease to pin lib_a blobs in CAS, got 0 bytes"
    );

    // Flood CAS with 6 MiB of unrelated unpinned blobs (> 4 MiB cas_max_bytes), then advance past CAS_PIN_GRACE.
    let mut flood_digests = Vec::new();
    for i in 0u8..6 {
        let payload = vec![i.wrapping_add(17); 1024 * 1024];
        let digest = coord
            .state
            .cas
            .put_bytes(None, false, &payload, Duration::ZERO)
            .unwrap();
        flood_digests.push(digest);
    }
    let future = Instant::now() + Duration::from_secs(120);
    coord.state.cas.evict_to_bytes_at(0, future);

    for digest in &flood_digests {
        assert!(
            !coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(digest, false)),
            "unrelated unpinned flood blob {digest} should have been evicted"
        );
    }
    for digest in &lib_a_digests {
        assert!(
            coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(digest, false)),
            "session-leased lib_a stub digest {digest} must survive CAS eviction pressure"
        );
    }

    // Downstream app_bin hydrates lib_a from the preserved CAS blobs and links cleanly.
    let out_bin = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "build app_bin after CAS eviction pressure");
    let thin_target_bin = thin_target_profile.join("app_bin");
    assert_eq!(run_binary_stdout(&thin_target_bin).await, "session-ok:42");
    for p in &lib_a_rlibs {
        assert_is_stub(p);
    }

    // Shutting down daemon releases the session lease so CAS eviction reclaims all blobs.
    env.shutdown_daemon().await;
    let release_deadline = Instant::now() + Duration::from_secs(2);
    while coord.state.session_lease_pinned_bytes() > 0 && Instant::now() < release_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        coord.state.session_lease_pinned_bytes(),
        0,
        "expected session lease pins to drop to 0 on daemon shutdown"
    );

    coord
        .state
        .cas
        .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
    assert_eq!(
        coord.state.cas.stats().blob_count,
        0,
        "expected all CAS blobs to be reclaimed once session lease was released"
    );

    worker.shutdown().await;
}

fn write_stub_recovery_workspace(ws_root: &Path) {
    write_file(
        &ws_root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\", \"app_bin\"]\n",
    );
    write_file(
        &ws_root.join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_root.join("lib_a/src/lib.rs"),
        "pub fn seed() -> i32 { 13 }\n",
    );
    write_file(
        &ws_root.join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws_root.join("lib_b/src/lib.rs"),
        "pub fn combined() -> i32 { lib_a::seed() + 29 }\n",
    );
    write_file(
        &ws_root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_b = { path = \"../lib_b\" }\n",
    );
    write_file(
        &ws_root.join("app_bin/src/main.rs"),
        "fn main() { println!(\"recovered:{}\", lib_b::combined()); }\n",
    );
}

fn collect_lib_a_b_stub_digests(profile_dir: &Path) -> Vec<String> {
    let lib_a_rlibs = find_crate_artifacts(profile_dir, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(profile_dir, "lib_a", "rmeta");
    let lib_b_rlibs = find_crate_artifacts(profile_dir, "lib_b", "rlib");
    let lib_b_rmetas = find_crate_artifacts(profile_dir, "lib_b", "rmeta");
    assert!(
        !lib_a_rlibs.is_empty()
            && !lib_a_rmetas.is_empty()
            && !lib_b_rlibs.is_empty()
            && !lib_b_rmetas.is_empty(),
        "expected .rlib and .rmeta stubs for both lib_a and lib_b"
    );
    lib_a_rlibs
        .iter()
        .chain(lib_a_rmetas.iter())
        .chain(lib_b_rlibs.iter())
        .chain(lib_b_rmetas.iter())
        .map(|p| assert_is_stub(p).digest)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_cleared_cas_batch_eviction_recovery_and_clean_rerun() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-m6b2-t2-1"), 2);
    coord1.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into MRSTUB01 stubs on coord1");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let _ = collect_lib_a_b_stub_digests(&thin_target_profile);

    // Switch to a fresh empty Coordinator + Worker (cleared CAS) while keeping target/shardc/.
    env.shutdown_daemon().await;
    worker1.shutdown().await;
    drop(coord1);

    let mut coord2 = TestCoordinator::start().await;
    let worker2 = RealWorkerHandle::spawn(&coord2.coord_url, Some("w-m6b2-t2-2"), 2);
    coord2.wait_for_worker_count(1).await;

    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord2.coord_url),
    );

    // Option A detects coord2's new cas_epoch and runs Option 1 pre-flight sweep upfront so
    // building app_bin succeeds on the very first invocation without missing-stub errors or retry.
    let out_recover = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_recover,
        "single-pass cargo build --release -p app_bin on coord2",
    );
    let stderr_recover = String::from_utf8_lossy(&out_recover.stderr);
    assert!(
        !stderr_recover.contains("missing CAS stub"),
        "expected pre-flight sweep to avoid missing CAS stub diagnostic, got stderr:\n{stderr_recover}"
    );
    assert!(
        !stderr_recover.contains("retrying build once"),
        "expected pre-flight sweep to succeed without mid-build retry, got stderr:\n{stderr_recover}"
    );

    let thin_target_bin = thin_target_profile.join("app_bin");
    assert_eq!(run_binary_stdout(&thin_target_bin).await, "recovered:42");

    env.shutdown_daemon().await;
    worker2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_mid_build_eviction_triggers_single_automatic_retry() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-m6b2-retry-1"), 2);
    coord1.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into MRSTUB01 stubs on coord1");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let _ = collect_lib_a_b_stub_digests(&thin_target_profile);

    // Switch to a fresh empty Coordinator + Worker while keeping stale stubs on disk.
    env.shutdown_daemon().await;
    worker1.shutdown().await;
    drop(coord1);

    let mut coord2 = TestCoordinator::start().await;
    let worker2 = RealWorkerHandle::spawn(&coord2.coord_url, Some("w-m6b2-retry-2"), 2);
    coord2.wait_for_worker_count(1).await;

    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord2.coord_url),
    );

    // Bypass pre-flight sweep to simulate a mid-build CAS eviction where Cargo starts with
    // stale stubs still on disk; Option 2 must clean them and automatically retry once.
    let out_retry = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .env("SHARDC_DISABLE_STUB_SWEEP", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_retry,
        "mid-build stale-stub single automatic retry for app_bin",
    );
    let stderr_retry = String::from_utf8_lossy(&out_retry.stderr);
    assert!(
        stderr_retry.contains("retrying build once"),
        "expected automatic 1-shot retry banner in stderr:\n{stderr_retry}"
    );

    let thin_target_bin = thin_target_profile.join("app_bin");
    assert_eq!(run_binary_stdout(&thin_target_bin).await, "recovered:42");

    env.shutdown_daemon().await;
    worker2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_eviction_seq_triggers_preflight_resweep_without_coordinator_restart() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b2-evict-seq"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Build lib_b into MRSTUB01 stubs; the running daemon records sweep watermark at seq == 0.
    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into MRSTUB01 stubs on coord");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let stub_digests = collect_lib_a_b_stub_digests(&thin_target_profile);

    // Expire active session leases and evict all local CAS blobs past CAS_PIN_GRACE without
    // restarting the Coordinator or the client daemon.
    coord
        .state
        .expire_stale_session_leases(Instant::now() + Duration::from_secs(3600));
    coord
        .state
        .cas
        .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));

    assert!(
        coord.state.cas_eviction_seq() > 0,
        "expected cas_eviction_seq > 0 after local CAS eviction"
    );
    for digest in &stub_digests {
        assert!(
            !coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(digest, false)),
            "expected stub digest {digest} to be evicted from Coordinator CAS"
        );
    }

    // Keeping the exact same Coordinator and running daemon, Option A detects cas_eviction_seq > 0
    // and triggers the pre-flight re-sweep so app_bin succeeds on the first run.
    let out_recover = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_recover,
        "single-pass recovery cargo build --release -p app_bin after cas_eviction_seq bump",
    );
    let stderr_recover = String::from_utf8_lossy(&out_recover.stderr);
    assert!(
        !stderr_recover.contains("missing CAS stub"),
        "expected pre-flight re-sweep to avoid missing CAS stub diagnostic, got stderr:\n{stderr_recover}"
    );
    assert!(
        !stderr_recover.contains("retrying build once"),
        "expected pre-flight re-sweep to succeed without mid-build retry, got stderr:\n{stderr_recover}"
    );

    let thin_target_bin = thin_target_profile.join("app_bin");
    assert_eq!(run_binary_stdout(&thin_target_bin).await, "recovered:42");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_stub_byte_overflow_gate_and_prefer_remote_queue_extended_wait() {
    let mut coord = TestCoordinator::start_with(|cfg| {
        cfg.coordinator.queue_wait_ms = 50;
        cfg.coordinator.thin_target_queue_wait_ms = 5_000;
    })
    .await;
    let worker_proxy = WorkerHoldProxy::start(coord.channel.clone()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6b2-t3"), 1);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env = ClientTestEnv::new().await;
    let hold_env = ClientTestEnv::new().await;
    let ws_hold = TempDir::new().unwrap();
    let ws_a = TempDir::new().unwrap();
    let ws_b = TempDir::new().unwrap();

    // Workspace solely for holding the single 1-slot worker busy on Coordinator.
    write_file(
        &ws_hold.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_hold_a\", \"lib_hold_b\"]\n",
    );
    write_file(
        &ws_hold.path().join("lib_hold_a/Cargo.toml"),
        "[package]\nname = \"lib_hold_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_hold.path().join("lib_hold_a/src/lib.rs"),
        "pub fn hold_a() -> i32 { 1 }\n",
    );
    write_file(
        &ws_hold.path().join("lib_hold_b/Cargo.toml"),
        "[package]\nname = \"lib_hold_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_hold.path().join("lib_hold_b/src/lib.rs"),
        "pub fn hold_b() -> i32 { 2 }\n",
    );
    let hold_cfg_path = ws_hold.path().join("hold.toml");
    write_file(
        &hold_cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nno_cache = true\n",
            coord.coord_url
        ),
    );

    // Case A workspace: lib_a -> lib_below.
    write_file(
        &ws_a.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_below\"]\n",
    );
    write_file(
        &ws_a.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_a.path().join("lib_a/src/lib.rs"),
        "pub fn base() -> i32 { 10 }\n",
    );
    write_file(
        &ws_a.path().join("lib_below/Cargo.toml"),
        "[package]\nname = \"lib_below\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws_a.path().join("lib_below/src/lib.rs"),
        "pub fn below() -> i32 { lib_a::base() + 5 }\n",
    );

    let cfg_a_stub = ws_a.path().join("cfg_stub.toml");
    write_file(
        &cfg_a_stub,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nno_cache = true\n",
            client_proxy.proxy_url
        ),
    );
    let out_a1 = env
        .shardc_command(
            ws_a.path(),
            &[
                "--config",
                cfg_a_stub.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_a",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a1, "Case A prebuild lib_a into stubs");
    let ws_a_profile = ws_a.path().join("target/shardc/release");
    let ws_a_lib_a_rlibs = find_crate_artifacts(&ws_a_profile, "lib_a", "rlib");
    let ws_a_lib_a_rmetas = find_crate_artifacts(&ws_a_profile, "lib_a", "rmeta");
    assert!(!ws_a_lib_a_rlibs.is_empty() && !ws_a_lib_a_rmetas.is_empty());
    for p in ws_a_lib_a_rlibs.iter().chain(ws_a_lib_a_rmetas.iter()) {
        assert_is_stub(p);
    }

    // Hold the single worker slot busy via lib_hold_a while lib_below executes.
    let _ = client_proxy.take_recorded_executes().await;
    let hold_tx_a = worker_proxy.arm_hold_gate().await;
    let assigned_before_a = worker_proxy.assigned_count();
    let hold_task_a = {
        let mut cmd = hold_env.shardc_command(
            ws_hold.path(),
            &[
                "--config",
                hold_cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_hold_a",
            ],
        );
        tokio::spawn(async move { cmd.output().await.unwrap() })
    };
    worker_proxy
        .wait_for_assigned_at_least(assigned_before_a + 1)
        .await;

    // Case A: thin_target_local_overflow=true, thin_target_max_local_hydrate_bytes=64 MiB -> TryLocal, hydrates lib_a, builds locally.
    let cfg_a_overflow = ws_a.path().join("cfg_overflow.toml");
    write_file(
        &cfg_a_overflow,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nno_cache = true\ncolocated_worker = false\nmax_local_jobs = 2\nthin_target_local_overflow = true\nthin_target_max_local_hydrate_bytes = {}\n",
            client_proxy.proxy_url,
            64 * 1024 * 1024
        ),
    );
    let out_below = env
        .shardc_command(
            ws_a.path(),
            &[
                "--config",
                cfg_a_overflow.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_below",
            ],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_below, "Case A build lib_below via TryLocal overflow");

    let _ = hold_tx_a.send(());
    let hold_out_a = hold_task_a.await.unwrap();
    assert_output_ok(&hold_out_a, "lib_hold_a completion");

    let execs_a = client_proxy.take_recorded_executes().await;
    assert_eq!(execs_a.len(), 1, "expected 1 Execute RPC for lib_below");
    assert!(
        execs_a[0].local_idle_slots > 0,
        "expected local_idle_slots > 0 for Case A"
    );
    assert!(
        !execs_a[0].prefer_remote_queue,
        "expected prefer_remote_queue=false for Case A"
    );
    assert!(
        execs_a[0].saw_try_local,
        "expected Coordinator to return TryLocalReason for Case A while worker busy"
    );
    for p in ws_a_lib_a_rmetas.iter().chain(ws_a_lib_a_rlibs.iter()) {
        assert_is_stub(p);
    }
    let lib_below_rlibs = find_crate_artifacts(&ws_a_profile, "lib_below", "rlib");
    assert!(!lib_below_rlibs.is_empty());
    for p in &lib_below_rlibs {
        assert_is_real_artifact(p);
    }

    // Case B workspace: fresh target dir with lib_a -> lib_above, threshold=128 bytes.
    write_file(
        &ws_b.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_above\"]\n",
    );
    write_file(
        &ws_b.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_b.path().join("lib_a/src/lib.rs"),
        "pub fn base_b() -> i32 { 20 }\n",
    );
    write_file(
        &ws_b.path().join("lib_above/Cargo.toml"),
        "[package]\nname = \"lib_above\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws_b.path().join("lib_above/src/lib.rs"),
        "pub fn above() -> i32 { lib_a::base_b() + 7 }\n",
    );

    let cfg_b_stub = ws_b.path().join("cfg_stub.toml");
    write_file(
        &cfg_b_stub,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nno_cache = true\n",
            client_proxy.proxy_url
        ),
    );
    let out_b1 = env
        .shardc_command(
            ws_b.path(),
            &[
                "--config",
                cfg_b_stub.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_a",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b1, "Case B prebuild lib_a into stubs");
    let ws_b_profile = ws_b.path().join("target/shardc/release");
    let ws_b_lib_a_rlibs = find_crate_artifacts(&ws_b_profile, "lib_a", "rlib");
    let ws_b_lib_a_rmetas = find_crate_artifacts(&ws_b_profile, "lib_a", "rmeta");
    assert!(!ws_b_lib_a_rlibs.is_empty() && !ws_b_lib_a_rmetas.is_empty());
    for p in ws_b_lib_a_rlibs.iter().chain(ws_b_lib_a_rmetas.iter()) {
        assert_is_stub(p);
    }

    // Hold the single worker slot busy via lib_hold_b until lib_above arrives at Coordinator + 250ms.
    let _ = client_proxy.take_recorded_executes().await;
    let hold_tx_b = worker_proxy.arm_hold_gate().await;
    let assigned_before_b = worker_proxy.assigned_count();
    let hold_task_b = {
        let mut cmd = hold_env.shardc_command(
            ws_hold.path(),
            &[
                "--config",
                hold_cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_hold_b",
            ],
        );
        tokio::spawn(async move { cmd.output().await.unwrap() })
    };
    worker_proxy
        .wait_for_assigned_at_least(assigned_before_b + 1)
        .await;

    let mut lib_above_rx = client_proxy.subscribe_lib_above();
    let lib_above_seen_before = *lib_above_rx.borrow_and_update();
    let release_task_b = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(15);
        while *lib_above_rx.borrow_and_update() <= lib_above_seen_before {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for lib_above Execute RPC at Coordinator"
            );
            let res = tokio::time::timeout(remaining, lib_above_rx.changed()).await;
            assert!(
                res.is_ok(),
                "timed out waiting for lib_above Execute RPC at Coordinator"
            );
            res.unwrap()
                .expect("lib_above watch channel closed unexpectedly");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = hold_tx_b.send(());
    });

    let cfg_b_gate = ws_b.path().join("cfg_gate.toml");
    write_file(
        &cfg_b_gate,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nno_cache = true\ncolocated_worker = false\nmax_local_jobs = 2\nthin_target_local_overflow = true\nthin_target_max_local_hydrate_bytes = 128\n",
            client_proxy.proxy_url
        ),
    );
    let started_above = Instant::now();
    let out_above = env
        .shardc_command(
            ws_b.path(),
            &[
                "--config",
                cfg_b_gate.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_above",
            ],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    let elapsed_above = started_above.elapsed();
    assert_output_ok(&out_above, "Case B build lib_above via extended remote queue");
    assert!(
        elapsed_above >= Duration::from_millis(250),
        "expected lib_above to wait past queue_wait_ms=50ms for busy worker slot, took {elapsed_above:?}"
    );

    release_task_b.await.unwrap();
    let hold_out_b = hold_task_b.await.unwrap();
    assert_output_ok(&hold_out_b, "lib_hold_b completion");

    let execs_b = client_proxy.take_recorded_executes().await;
    assert_eq!(execs_b.len(), 1, "expected 1 Execute RPC for lib_above");
    assert_eq!(
        execs_b[0].local_idle_slots, 0,
        "expected daemon to keep local_idle_slots=0 when prefer_remote_queue=true"
    );
    assert!(
        execs_b[0].prefer_remote_queue,
        "expected prefer_remote_queue=true for Case B"
    );
    assert!(
        !execs_b[0].saw_try_local && execs_b[0].saw_completed,
        "expected Case B to complete remotely without TryLocal: {:?}",
        execs_b[0]
    );

    // lib_above produced MRSTUB01 stubs and lib_a remained unhydrated stubs on disk.
    let lib_above_rlibs = find_crate_artifacts(&ws_b_profile, "lib_above", "rlib");
    let lib_above_rmetas = find_crate_artifacts(&ws_b_profile, "lib_above", "rmeta");
    assert!(!lib_above_rlibs.is_empty() && !lib_above_rmetas.is_empty());
    for p in lib_above_rlibs.iter().chain(lib_above_rmetas.iter()) {
        assert_is_stub(p);
    }
    for p in ws_b_lib_a_rlibs.iter().chain(ws_b_lib_a_rmetas.iter()) {
        assert_is_stub(p);
    }

    env.shutdown_daemon().await;
    hold_env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_thin_client_suppresses_hedging_and_sizes_cargo_build_jobs() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b2-t4"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_execute_delay_ms(450);

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"leaf_lib\", \"probe_jobs\"]\n",
    );
    write_file(
        &ws.path().join("leaf_lib/Cargo.toml"),
        "[package]\nname = \"leaf_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("leaf_lib/src/lib.rs"),
        "pub fn leaf() -> i32 { 77 }\n",
    );
    write_file(
        &ws.path().join("probe_jobs/Cargo.toml"),
        "[package]\nname = \"probe_jobs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("probe_jobs/build.rs"),
        r#"fn main() {
    let num_jobs = std::env::var("NUM_JOBS").unwrap_or_default();
    println!("cargo:warning=OBSERVED_NUM_JOBS={num_jobs}");
}
"#,
    );
    write_file(
        &ws.path().join("probe_jobs/src/lib.rs"),
        "pub fn probed() -> i32 { 88 }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\nthin_target_local_overflow = false\nspeculative_hedge_delay_ms = 20\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. 0-extern leaf crate must NOT hedge locally at 20ms in thin-client mode; waits >= 400ms and emits stubs.
    let started = Instant::now();
    let out_leaf = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "leaf_lib"],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env_remove("CARGO_BUILD_JOBS")
        .output()
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_output_ok(&out_leaf, "thin-client build leaf_lib");
    assert!(
        elapsed >= Duration::from_millis(400),
        "expected thin-client mode to suppress 20ms hedge and wait >= 400ms (took {elapsed:?})"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let leaf_rlibs = find_crate_artifacts(&thin_target_profile, "leaf_lib", "rlib");
    let leaf_rmetas = find_crate_artifacts(&thin_target_profile, "leaf_lib", "rmeta");
    assert!(!leaf_rlibs.is_empty() && !leaf_rmetas.is_empty());
    for p in leaf_rlibs.iter().chain(leaf_rmetas.iter()) {
        assert_is_stub(p);
    }

    let execs = proxy.take_recorded_executes().await;
    assert_eq!(execs.len(), 1);
    assert!(execs[0].prefer_remote_queue);
    assert_eq!(execs[0].local_idle_slots, 0);

    // 2. Thin-client CARGO_BUILD_JOBS must equal min(cluster_cores=2, max_cargo_jobs=64) = 2.
    proxy.set_execute_delay_ms(0);
    let out_probe = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "probe_jobs"],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env_remove("CARGO_BUILD_JOBS")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_probe, "thin-client build probe_jobs");
    let stderr_probe = String::from_utf8_lossy(&out_probe.stderr);
    assert!(
        stderr_probe.contains("OBSERVED_NUM_JOBS=2"),
        "expected Cargo NUM_JOBS=2 in thin-client mode (cluster_cores=2), got stderr:\n{stderr_probe}"
    );

    let probe_rlibs = find_crate_artifacts(&thin_target_profile, "probe_jobs", "rlib");
    let probe_rmetas = find_crate_artifacts(&thin_target_profile, "probe_jobs", "rmeta");
    assert!(!probe_rlibs.is_empty() && !probe_rmetas.is_empty());
    for p in probe_rlibs.iter().chain(probe_rmetas.iter()) {
        assert_is_stub(p);
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6b2_legacy_coordinator_unimplemented_session_lease_falls_back_cleanly() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b2-t5"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_legacy_unimplemented_leases(true);

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn legacy_a() -> i32 { 11 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn legacy_b() -> i32 { lib_a::legacy_a() * 3 }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "multi-crate thin ./target build against legacy UNIMPLEMENTED lease coordinator");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&thin_target_profile, "lib_a", "rmeta");
    let lib_b_rlibs = find_crate_artifacts(&thin_target_profile, "lib_b", "rlib");
    let lib_b_rmetas = find_crate_artifacts(&thin_target_profile, "lib_b", "rmeta");
    assert!(
        !lib_a_rlibs.is_empty()
            && !lib_a_rmetas.is_empty()
            && !lib_b_rlibs.is_empty()
            && !lib_b_rmetas.is_empty()
    );
    for p in lib_a_rlibs
        .iter()
        .chain(lib_a_rmetas.iter())
        .chain(lib_b_rlibs.iter())
        .chain(lib_b_rmetas.iter())
    {
        assert_is_stub(p);
    }

    assert_eq!(
        proxy.renew_calls(),
        1,
        "singleflight must attempt RenewSessionLease at most once per channel generation on UNIMPLEMENTED"
    );

    env.shutdown_daemon().await;
    assert_eq!(
        proxy.release_calls(),
        0,
        "ReleaseSessionLease should not be sent when session lease was unsupported"
    );
    worker.shutdown().await;
}
