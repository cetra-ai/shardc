#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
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
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, UploadBlobLiveAck, UploadBlobResponse,
    WorkerSummary, WorkerToCoordinator, coordinator_to_worker,
};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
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
    "RUSTUP_TOOLCHAIN",
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_SPLIT_DEBUGINFO",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_CGU_SHARDING",
    "SHARDC_WORKER_CGU_SHARDING",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_COORDINATOR_TLS_CERT",
    "SHARDC_COORDINATOR_TLS_KEY",
    "SHARDC_COORDINATOR_AUTH_TOKEN_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_WORKER_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
    "LD_LIBRARY_PATH",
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
    "M8G_CFG_TAG",
    "M8G_SHELL_SHA",
    "M8G_OPT_BANNER",
    "M8G_DYN_FIRST",
    "M8G_DYN_SECOND",
    "M8G_SUPER_API_KEY",
];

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

struct TestCoordinator {
    _owned_dir: TempDir,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl TestCoordinator {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        let exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _owned_dir: dir,
            channel,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_sysroot_lld_ready(&mut self, worker_id: &str) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_sysroot_lld_linking)
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} sysroot lld readiness; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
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
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        enable_cgu_sharding: bool,
    ) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = enable_cgu_sharding;
        worker_cfg.worker.auto_install_toolchains = false;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(
                &worker_cfg,
                shutdown_rx,
                Some(PathBuf::from(SHARDC_BIN)),
            )
            .await
        });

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
    toolchain_hint: Option<String>,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new_with_stable_fallback() -> Self {
        let pin_stable = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());
        Self::new(pin_stable.then(|| "stable".to_string()))
    }

    fn new(toolchain_hint: Option<String>) -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            toolchain_hint,
        }
    }

    fn new_with_shared_data_dir(other: &Self, socket_name: &str) -> Self {
        let client_dir = TempDir::new().unwrap();
        let daemon_socket = client_dir.path().join(socket_name);
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _client_dir: client_dir,
            client_data_dir: other.client_data_dir.clone(),
            daemon_socket,
            xdg_config_home,
            cargo_home,
            toolchain_hint: other.toolchain_hint.clone(),
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_SPLIT_DEBUGINFO", "off")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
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

#[derive(Debug, Clone)]
struct RecordedPrepareAction {
    skip_action_cache: bool,
    is_linked_binary: bool,
}

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    normalized_env: Vec<(String, String)>,
}

struct ClientGrpcProxy {
    proxy_url: String,
    recorded_prepare_actions: Arc<Mutex<Vec<RecordedPrepareAction>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let recorded_prepare_actions = Arc::new(Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            recorded_prepare_actions: Arc::clone(&recorded_prepare_actions),
            recorded_executes: Arc::clone(&recorded_executes),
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
            recorded_prepare_actions,
            recorded_executes,
            task,
        }
    }

    async fn recorded_prepare_actions(&self) -> Vec<RecordedPrepareAction> {
        self.recorded_prepare_actions.lock().await.clone()
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.recorded_prepare_actions.lock().await.clear();
        self.recorded_executes.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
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
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let mut inbound = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut down_stream = self
            .client()
            .upload_blob_live(ReceiverStream::new(up_rx))
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(ack)) => {
                        if down_tx.send(Ok(ack)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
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

struct ProxyExecutionService {
    upstream: Channel,
    recorded_prepare_actions: Arc<Mutex<Vec<RecordedPrepareAction>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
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
        self.client()
            .get_cluster_status(request.into_inner())
            .await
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
        let req = request.into_inner();
        let skip_action_cache = req.skip_action_cache || req.action_key.is_empty();
        let is_linked_binary = req.is_linked_binary;
        self.recorded_prepare_actions
            .lock()
            .await
            .push(RecordedPrepareAction {
                skip_action_cache,
                is_linked_binary,
            });
        self.client().prepare_action(req).await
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
        let req = request.into_inner();
        let crate_name = request_crate_name(&req).map(ToString::to_string);
        let normalized_env = req
            .normalized_env
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name,
                normalized_env,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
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

struct WorkerProxy {
    proxy_url: String,
    assigned_jobs: Arc<Mutex<Vec<Option<String>>>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let assigned_jobs = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream: upstream_channel,
            assigned_jobs: Arc::clone(&assigned_jobs),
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
            assigned_jobs,
            task,
        }
    }

    async fn assigned_jobs(&self) -> Vec<Option<String>> {
        self.assigned_jobs.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.assigned_jobs.lock().await.clear();
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    assigned_jobs: Arc<Mutex<Vec<Option<String>>>>,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerControlService {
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
        let assigned_jobs = Arc::clone(&self.assigned_jobs);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(ref assign)) = msg.msg
                            && let Some(ref req) = assign.request
                        {
                            let crate_name = request_crate_name(req).map(ToString::to_string);
                            assigned_jobs.lock().await.push(crate_name);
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

fn request_crate_name(req: &ExecuteRequest) -> Option<&str> {
    let args = &req.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            return Some(val);
        }
        if arg == "--crate-name" {
            return args.get(i + 1).map(String::as_str);
        }
    }
    None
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

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(idx, line)| {
            serde_json::from_str::<TraceRecord>(line).unwrap_or_else(|e| {
                panic!(
                    "failed to parse TraceRecord on line {} of {}: {e}\nline={line}",
                    idx + 1,
                    path.display()
                )
            })
        })
        .collect()
}

fn find_app_trace(records: &[TraceRecord], context: &str) -> TraceRecord {
    records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app") && r.crate_type.as_deref() == Some("bin"))
        .cloned()
        .unwrap_or_else(|| {
            panic!("missing TraceRecord for app (crate_type=bin) in {context}: {records:?}")
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8g_e2e_cargo_config_env_and_source_scan_first_try_remote() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8g-t1", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8g-t1").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join(".cargo/config.toml"),
        "[env]\nM8G_CFG_TAG = \"from-cfg\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        r#"fn main() {
    println!(
        "{}:{}:{}",
        env!(concat!("M8G_CFG_", "TAG")),
        env!("M8G_SHELL_SHA"),
        option_env!("M8G_OPT_BANNER").unwrap_or("none")
    );
}
"#,
    );

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let target1 = scratch.path().join("target1");
    let trace1 = scratch.path().join("traces/t1_run1.jsonl");
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "--thin-target", "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1)
        .env("SHARDC_TRACE_FILE", &trace1)
        .env("M8G_SHELL_SHA", "abc1234")
        .env("M8G_OPT_BANNER", "hi-m8g");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8g t1 run 1 cargo build");

    let rec1 = find_app_trace(&parse_trace_jsonl(&trace1), "t1 run 1");
    assert_eq!(rec1.outcome, "remote_miss", "t1 run 1 trace: {rec1:?}");
    assert!(
        rec1.fallback_reason.is_none(),
        "unexpected fallback_reason in t1 run 1: {rec1:?}"
    );

    let execs1 = client_proxy.recorded_executes().await;
    let app_execs1: Vec<&RecordedExecuteRequest> = execs1
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app"))
        .collect();
    assert_eq!(
        app_execs1.len(),
        1,
        "expected exactly 1 ExecuteRequest for app on first try (zero retries), got {app_execs1:?}"
    );
    assert_eq!(
        run_binary_stdout(&target1.join("debug/app")).await,
        "from-cfg:abc1234:hi-m8g"
    );

    client_proxy.clear_observations().await;
    worker_proxy.clear_observations().await;

    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let target2 = scratch.path().join("target2");
    let trace2 = scratch.path().join("traces/t1_run2.jsonl");
    let mut cmd2 = env2.shardc_command(ws.path(), &["--config", cfg_arg, "--thin-target", "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2)
        .env("SHARDC_TRACE_FILE", &trace2)
        .env("M8G_SHELL_SHA", "abc1234")
        .env("M8G_OPT_BANNER", "hi-m8g");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8g t1 run 2 cargo build");

    let rec2 = find_app_trace(&parse_trace_jsonl(&trace2), "t1 run 2");
    assert_eq!(rec2.outcome, "remote_hit", "t1 run 2 trace: {rec2:?}");
    assert!(
        worker_proxy.assigned_jobs().await.is_empty(),
        "expected 0 worker AssignJobs on Warm AC hit, got {:?}",
        worker_proxy.assigned_jobs().await
    );
    assert_eq!(
        run_binary_stdout(&target2.join("debug/app")).await,
        "from-cfg:abc1234:hi-m8g"
    );

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8g_e2e_macro_generated_env_learns_retries_and_persists() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8g-t2", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8g-t2").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        r#"macro_rules! dyn_env {
    ($p1:literal, $p2:literal) => {
        env!(concat!($p1, $p2))
    };
}

macro_rules! dyn_opt_env {
    ($p1:literal, $p2:literal) => {
        option_env!(concat!($p1, $p2))
    };
}

fn main() {
    let first = dyn_env!("M8G_DYN_", "FIRST");
    let second = dyn_opt_env!("M8G_DYN_", "SECOND").unwrap_or("missing");
    println!("{first}:{second}");
}
"#,
    );

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let target1 = scratch.path().join("target1");
    let trace1 = scratch.path().join("traces/t2_run1.jsonl");
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "--thin-target", "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1)
        .env("SHARDC_TRACE_FILE", &trace1)
        .env("M8G_DYN_FIRST", "dyn1")
        .env("M8G_DYN_SECOND", "dyn2");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8g t2 run 1 cargo build");

    let rec1 = find_app_trace(&parse_trace_jsonl(&trace1), "t2 run 1");
    assert_eq!(rec1.outcome, "remote_miss", "t2 run 1 trace: {rec1:?}");
    assert!(
        rec1.fallback_reason.is_none(),
        "unexpected fallback_reason in t2 run 1: {rec1:?}"
    );
    assert_eq!(
        run_binary_stdout(&target1.join("debug/app")).await,
        "dyn1:dyn2"
    );

    env1.shutdown_daemon().await;

    let learned_env_path = env1.client_data_dir.join("client").join("learned_env.json");
    assert!(
        learned_env_path.is_file(),
        "expected learned_env.json at {}",
        learned_env_path.display()
    );
    let learned_raw = fs::read_to_string(&learned_env_path).unwrap();
    let learned_json: serde_json::Value = serde_json::from_str(&learned_raw).unwrap();
    let all_learned_keys: Vec<String> = learned_json["entries"]
        .as_object()
        .expect("learned_env.json entries must be a JSON object")
        .values()
        .flat_map(|entry| {
            entry["keys"]
                .as_array()
                .expect("learned_env.json entry.keys must be a JSON array")
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
        })
        .collect();
    assert!(
        all_learned_keys.iter().any(|k| k == "M8G_DYN_FIRST"),
        "expected M8G_DYN_FIRST in learned_env.json, got {learned_raw}"
    );
    assert!(
        all_learned_keys.iter().any(|k| k == "M8G_DYN_SECOND"),
        "expected M8G_DYN_SECOND in learned_env.json, got {learned_raw}"
    );

    client_proxy.clear_observations().await;
    worker_proxy.clear_observations().await;

    let env2 = ClientTestEnv::new_with_shared_data_dir(&env1, "daemon2.sock");
    let target2 = scratch.path().join("target2");
    let trace2 = scratch.path().join("traces/t2_run2.jsonl");
    let mut cmd2 = env2.shardc_command(ws.path(), &["--config", cfg_arg, "--thin-target", "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2)
        .env("SHARDC_TRACE_FILE", &trace2)
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .env("M8G_DYN_FIRST", "dyn1")
        .env("M8G_DYN_SECOND", "dyn2");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8g t2 run 2 cargo build");

    let rec2 = find_app_trace(&parse_trace_jsonl(&trace2), "t2 run 2");
    assert_eq!(rec2.outcome, "remote_hit", "t2 run 2 trace: {rec2:?}");
    assert_eq!(
        run_binary_stdout(&target2.join("debug/app")).await,
        "dyn1:dyn2"
    );
    assert!(
        worker_proxy.assigned_jobs().await.is_empty(),
        "expected 0 worker AssignJobs on Run 2 Warm AC hit, got {:?}",
        worker_proxy.assigned_jobs().await
    );

    let execs2 = client_proxy.recorded_executes().await;
    let execute_requests_for_app = execs2
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app"))
        .count();
    let prepare_actions_for_linked_bin = client_proxy
        .recorded_prepare_actions()
        .await
        .into_iter()
        .filter(|p| !p.skip_action_cache && p.is_linked_binary)
        .count();
    assert!(
        execute_requests_for_app <= 1,
        "expected execute_requests_for_app <= 1, got {execute_requests_for_app} ({execs2:?})"
    );
    assert_eq!(
        prepare_actions_for_linked_bin + execute_requests_for_app,
        1,
        "expected prepare_actions_for_linked_bin ({prepare_actions_for_linked_bin}) + execute_requests_for_app ({execute_requests_for_app}) == 1"
    );

    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8g_e2e_secret_env_never_auto_forwarded_without_opt_in() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8g-t3", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8g-t3").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        r#"fn main() {
    println!("{}", option_env!("M8G_SUPER_API_KEY").unwrap_or("missing"));
}
"#,
    );

    let cfg1_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg1_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg1_arg = cfg1_path.to_str().unwrap();

    let target1 = scratch.path().join("target1");
    let trace1 = scratch.path().join("traces/t3_run1.jsonl");
    let mut cmd1 =
        env1.shardc_command(ws.path(), &["--config", cfg1_arg, "--thin-target", "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1)
        .env("SHARDC_TRACE_FILE", &trace1)
        .env("M8G_SUPER_API_KEY", "top-secret-xyz");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8g t3 run 1 cargo build");

    assert_eq!(
        run_binary_stdout(&target1.join("debug/app")).await,
        "top-secret-xyz"
    );

    let execs1 = client_proxy.recorded_executes().await;
    let app_execs1: Vec<&RecordedExecuteRequest> = execs1
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app"))
        .collect();
    assert_eq!(
        app_execs1.len(),
        1,
        "expected exactly 1 ExecuteRequest for app (remote execution must have run), got {app_execs1:?}"
    );
    for req in &execs1 {
        assert!(
            !req.normalized_env
                .iter()
                .any(|(k, _)| k == "M8G_SUPER_API_KEY"),
            "secret M8G_SUPER_API_KEY must NEVER appear in ExecuteRequest.normalized_env without opt-in: {req:?}"
        );
    }

    let rec1 = find_app_trace(&parse_trace_jsonl(&trace1), "t3 run 1");
    assert_eq!(rec1.outcome, "local_fallback", "t3 run 1 trace: {rec1:?}");
    assert_eq!(
        rec1.fallback_reason.as_deref(),
        Some("materialize_env_dep_mismatch"),
        "t3 run 1 trace: {rec1:?}"
    );

    let cfg2_path = scratch.path().join("shardc-optin.toml");
    write_file(
        &cfg2_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nforward_env = [\"M8G_SUPER_API_KEY\"]\n",
            client_proxy.proxy_url
        ),
    );
    let cfg2_arg = cfg2_path.to_str().unwrap();

    let target2 = scratch.path().join("target2");
    let trace2 = scratch.path().join("traces/t3_run2.jsonl");
    let mut cmd2 =
        env1.shardc_command(ws.path(), &["--config", cfg2_arg, "--thin-target", "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2)
        .env("SHARDC_TRACE_FILE", &trace2)
        .env("M8G_SUPER_API_KEY", "top-secret-xyz");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8g t3 run 2 cargo build");

    let rec2 = find_app_trace(&parse_trace_jsonl(&trace2), "t3 run 2");
    assert_eq!(rec2.outcome, "remote_miss", "t3 run 2 trace: {rec2:?}");
    assert!(
        rec2.fallback_reason.is_none(),
        "unexpected fallback_reason in t3 run 2: {rec2:?}"
    );
    assert_eq!(
        run_binary_stdout(&target2.join("debug/app")).await,
        "top-secret-xyz"
    );

    env1.shutdown_daemon().await;
    worker.shutdown().await;
}
