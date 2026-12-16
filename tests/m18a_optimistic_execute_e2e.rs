#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::sysroot::build_client_base_sysroot;
use shardc::config::Config;
use shardc::coordinator::serve_coordinator_on_listener;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent,
    ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    MAX_INLINE_INPUT_FILE_BYTES, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobLiveAck, UploadBlobResponse, WorkerSummary,
};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::parse_rustc_vv;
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
    "SHARDC_CLIENT_OPTIMISTIC_EXECUTE",
    "SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS",
    "SHARDC_CLIENT_WAN_ZSTD_LEVEL",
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
];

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

    fn new_with_shared_data_dir(&self) -> Self {
        let client_dir = TempDir::new().unwrap();
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _client_dir: client_dir,
            client_data_dir: self.client_data_dir.clone(),
            daemon_socket,
            xdg_config_home,
            cargo_home,
            toolchain_hint: self.toolchain_hint.clone(),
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
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        cmd
    }

    async fn host_target_triple(&self) -> String {
        let mut cmd = Command::new("rustc");
        cmd.arg("-vV");
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let out = cmd.output().await.expect("rustc -vV failed");
        assert_output_ok(&out, "rustc -vV");
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_rustc_vv(&stdout)
            .expect("parse rustc -vV host triple")
            .3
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
    _owned_dir: TempDir,
    coord_url: String,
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
        let state = shardc::coordinator::CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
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
            _owned_dir: dir,
            coord_url,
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
                && w.toolchains.iter().any(|tc| tc.supports_sysroot_lld_linking)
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
    fn spawn(coord_url: &str, worker_id: &str, max_concurrent_jobs: u32) -> Self {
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
        worker_cfg.worker.enable_cgu_sharding = false;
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

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    manifest_digests: Vec<String>,
    inline_input_digests: Vec<String>,
    max_inline_wire_bytes: usize,
    max_inline_raw_bytes: usize,
}

#[derive(Clone, Default)]
struct ProxyConfig {
    zero_inline_caps_on_status: bool,
}

struct ClientGrpcProxy {
    proxy_url: String,
    prepare_action_calls: Arc<AtomicUsize>,
    prepare_action_digests: Arc<Mutex<Vec<String>>>,
    get_action_result_calls: Arc<AtomicUsize>,
    find_missing_digests: Arc<Mutex<Vec<String>>>,
    batch_upload_calls: Arc<AtomicUsize>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(upstream_channel: Channel, config: ProxyConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let prepare_action_calls = Arc::new(AtomicUsize::new(0));
        let prepare_action_digests = Arc::new(Mutex::new(Vec::new()));
        let get_action_result_calls = Arc::new(AtomicUsize::new(0));
        let find_missing_digests = Arc::new(Mutex::new(Vec::new()));
        let batch_upload_calls = Arc::new(AtomicUsize::new(0));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            find_missing_digests: Arc::clone(&find_missing_digests),
            batch_upload_calls: Arc::clone(&batch_upload_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            zero_inline_caps_on_status: config.zero_inline_caps_on_status,
            prepare_action_calls: Arc::clone(&prepare_action_calls),
            prepare_action_digests: Arc::clone(&prepare_action_digests),
            get_action_result_calls: Arc::clone(&get_action_result_calls),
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
            prepare_action_calls,
            prepare_action_digests,
            get_action_result_calls,
            find_missing_digests,
            batch_upload_calls,
            recorded_executes,
            task,
        }
    }

    fn prepare_action_calls(&self) -> usize {
        self.prepare_action_calls.load(Ordering::SeqCst)
    }

    async fn prepare_action_digests(&self) -> Vec<String> {
        self.prepare_action_digests.lock().await.clone()
    }

    async fn find_missing_digests(&self) -> Vec<String> {
        self.find_missing_digests.lock().await.clone()
    }

    fn batch_upload_calls(&self) -> usize {
        self.batch_upload_calls.load(Ordering::SeqCst)
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.prepare_action_calls.store(0, Ordering::SeqCst);
        self.prepare_action_digests.lock().await.clear();
        self.get_action_result_calls.store(0, Ordering::SeqCst);
        self.find_missing_digests.lock().await.clear();
        self.batch_upload_calls.store(0, Ordering::SeqCst);
        self.recorded_executes.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
    find_missing_digests: Arc<Mutex<Vec<String>>>,
    batch_upload_calls: Arc<AtomicUsize>,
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
        let req = request.into_inner();
        self.find_missing_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
        self.client().find_missing_blobs(req).await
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
        self.batch_upload_calls.fetch_add(1, Ordering::SeqCst);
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
    zero_inline_caps_on_status: bool,
    prepare_action_calls: Arc<AtomicUsize>,
    prepare_action_digests: Arc<Mutex<Vec<String>>>,
    get_action_result_calls: Arc<AtomicUsize>,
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
        let mut resp = self
            .client()
            .get_cluster_status(request.into_inner())
            .await?;
        if self.zero_inline_caps_on_status {
            let st = resp.get_mut();
            st.max_inline_input_file_bytes = 0;
            st.max_inline_input_total_bytes = 0;
        }
        Ok(resp)
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        self.get_action_result_calls.fetch_add(1, Ordering::SeqCst);
        self.client().get_action_result(request.into_inner()).await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.prepare_action_calls.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        self.prepare_action_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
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
        _request: Request<shardc::proto::ExecuteCRequest>,
    ) -> Result<Response<shardc::proto::ExecuteCResponse>, Status> {
        Err(Status::unimplemented("ExecuteC not implemented"))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let req = request.into_inner();
        let crate_name = request_crate_name(&req).map(ToString::to_string);
        let manifest_digests = req
            .input_manifest
            .iter()
            .map(|f| f.digest.clone())
            .collect();
        let inline_input_digests = req
            .inline_inputs
            .iter()
            .map(|b| b.digest.clone())
            .collect();
        let max_inline_wire_bytes = req
            .inline_inputs
            .iter()
            .map(|b| b.data.len())
            .max()
            .unwrap_or(0);
        let max_inline_raw_bytes = req
            .inline_inputs
            .iter()
            .map(|b| {
                if b.is_zstd {
                    usize::try_from(b.raw_len).unwrap_or(usize::MAX)
                } else {
                    b.data.len()
                }
            })
            .max()
            .unwrap_or(0);
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name,
                manifest_digests,
                inline_input_digests,
                max_inline_wire_bytes,
                max_inline_raw_bytes,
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

fn write_bytes(path: &Path, contents: &[u8]) {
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

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real ELF executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o755,
        "expected mode 0755 at {}",
        path.display()
    );
    let mut f = fs::File::open(path).unwrap();
    let mut hdr = [0u8; 5];
    f.read_exact(&mut hdr).unwrap();
    assert_eq!(&hdr[..4], b"\x7fELF", "expected ELF magic at {}", path.display());
    assert_eq!(hdr[4], 2, "expected ELF64 (EI_CLASS=2) at {}", path.display());
}

fn generate_200k_asset() -> Vec<u8> {
    let mut asset = vec![0u8; 200 * 1024];
    let mut x: u32 = 0xCAFE_BABE;
    for b in &mut asset {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    asset
}

fn expected_asset_checksum(asset: &[u8]) -> u64 {
    let mut acc: u64 = 0x1234_5678_9ABC_DEF0;
    for (i, &b) in asset.iter().enumerate() {
        acc = acc.wrapping_mul(131).wrapping_add(b as u64 ^ (i as u64));
    }
    acc
}

fn write_three_crate_200k_workspace(root: &Path) -> u64 {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"lib_consumer\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let asset = generate_200k_asset();
    let checksum = expected_asset_checksum(&asset);
    write_bytes(&root.join("lib_dep/src/asset.bin"), &asset);
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        r#"static ASSET: &[u8] = include_bytes!("asset.bin");

#[inline(never)]
pub fn asset_checksum() -> u64 {
    let mut acc: u64 = 0x1234_5678_9ABC_DEF0;
    for (i, &b) in ASSET.iter().enumerate() {
        acc = acc.wrapping_mul(131).wrapping_add(b as u64 ^ (i as u64));
    }
    acc
}
"#,
    );

    write_file(
        &root.join("lib_consumer/Cargo.toml"),
        "[package]\nname = \"lib_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("lib_consumer/src/lib.rs"),
        "#[inline(never)]\npub fn consumed_checksum() -> u64 {\n    lib_dep::asset_checksum()\n}\n",
    );

    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_consumer = { path = \"../lib_consumer\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() {\n    println!(\"m18a-ok:{:016x}\", lib_consumer::consumed_checksum());\n}\n",
    );
    checksum
}

fn find_stub_digests(deps_dir: &Path, crate_prefix: &str) -> (String, String) {
    let prefix = format!("lib{crate_prefix}-");
    let mut rlib_digest = None;
    let mut rmeta_digest = None;
    for entry in fs::read_dir(deps_dir)
        .unwrap_or_else(|e| panic!("read_dir {} failed: {e}", deps_dir.display()))
    {
        let entry = entry.unwrap();
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|s| s.to_str())
            && name.starts_with(&prefix)
        {
            if name.ends_with(".rlib")
                && let Some(meta) = read_stub_file(&path)
                    .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            {
                rlib_digest = Some(meta.digest);
            } else if name.ends_with(".rmeta")
                && let Some(meta) = read_stub_file(&path)
                    .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            {
                rmeta_digest = Some(meta.digest);
            }
        }
    }
    (
        rlib_digest.unwrap_or_else(|| {
            panic!("expected .rlib thin-target stub for {crate_prefix} in {}", deps_dir.display())
        }),
        rmeta_digest.unwrap_or_else(|| {
            panic!("expected .rmeta thin-target stub for {crate_prefix} in {}", deps_dir.display())
        }),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18a_cold_200k_workspace_and_unseen_stub_dep_use_1rtt_execute_zero_prepare_action() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18a-t1", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m18a-t1").await;

    let client_proxy =
        ClientGrpcProxy::start(coord.channel.clone(), ProxyConfig::default()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = env1.new_with_shared_data_dir();
    let host_triple = env1.host_target_triple().await;
    let sysroot_digests: Vec<String> = match build_client_base_sysroot(&host_triple) {
        Ok(b) => {
            let mut v = vec![b.digest];
            if let Some(m) = b.metadata_digest {
                v.push(m);
            }
            v
        }
        Err(_) => Vec::new(),
    };

    let ws = TempDir::new().unwrap();
    let expected_checksum = write_three_crate_200k_workspace(ws.path());
    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1a. Cold --no-cache build of lib_dep against a separate CARGO_TARGET_DIR so Cargo compiles it
    //     fresh and leaves target/ clean for the cached build below.
    let nocache_target = ws.path().join("target_nocache/shardc");
    let mut cmd_nocache = env1.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "--no-cache", "cargo", "build", "-p", "lib_dep", "--lib"],
    );
    cmd_nocache.env("CARGO_TARGET_DIR", &nocache_target);
    let out_nocache = cmd_nocache.output().await.unwrap();
    assert_output_ok(&out_nocache, "m18a t1 --no-cache lib_dep");

    assert_eq!(
        client_proxy.prepare_action_calls(),
        0,
        "200 KiB cold --no-cache build must skip PrepareAction and use 1-RTT Execute"
    );
    let non_sysroot_find_1: Vec<String> = client_proxy
        .find_missing_digests()
        .await
        .into_iter()
        .filter(|d| !sysroot_digests.contains(d))
        .collect();
    assert!(
        non_sysroot_find_1.is_empty(),
        "expected 0 non-sysroot FindMissingBlobs digests on --no-cache build, got {non_sysroot_find_1:?}"
    );
    let execs_nocache = client_proxy.recorded_executes().await;
    let dep_exec_nocache = execs_nocache
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
        .expect("expected remote Execute for lib_dep on --no-cache build");
    assert!(
        dep_exec_nocache.max_inline_raw_bytes > MAX_INLINE_INPUT_FILE_BYTES,
        "expected lib_dep to inline its >64 KiB (200 KiB) src bundle via negotiated cap, got max_inline_raw_bytes={}",
        dep_exec_nocache.max_inline_raw_bytes
    );

    // 1b. Cached build of lib_dep into default target/shardc (produces on-disk thin-target stub
    //     for Step 2 and populates AC).
    client_proxy.clear_observations().await;
    let out_cached = env1
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "-p", "lib_dep", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_cached, "m18a t1 cached lib_dep");
    assert_eq!(
        client_proxy.prepare_action_calls(),
        0,
        "cached lib_dep build must also use 0 PrepareAction calls"
    );
    let non_sysroot_find_2: Vec<String> = client_proxy
        .find_missing_digests()
        .await
        .into_iter()
        .filter(|d| !sysroot_digests.contains(d))
        .collect();
    assert!(
        non_sysroot_find_2.is_empty(),
        "expected 0 non-sysroot FindMissingBlobs digests on cached lib_dep build, got {non_sysroot_find_2:?}"
    );
    let (lib_dep_rlib_digest, lib_dep_rmeta_digest) =
        find_stub_digests(&ws.path().join("target/shardc/debug/deps"), "lib_dep");

    // 2. Shut down env1, start fresh env2 (empty known_remote_digests) against same target/,
    //    and build lib_consumer (--lib, rlib).
    env1.shutdown_daemon().await;
    client_proxy.clear_observations().await;

    let out_consumer = env2
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "-p", "lib_consumer", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_consumer, "m18a t1 lib_consumer with unseen stub dep");

    assert_eq!(
        client_proxy.prepare_action_calls(),
        0,
        "lib_consumer depending on unseen on-disk stub must use 1-RTT Execute (0 PrepareAction)"
    );
    let non_sysroot_find_3: Vec<String> = client_proxy
        .find_missing_digests()
        .await
        .into_iter()
        .filter(|d| !sysroot_digests.contains(d))
        .collect();
    assert!(
        non_sysroot_find_3.is_empty(),
        "expected 0 non-sysroot FindMissingBlobs digests for unseen stub dep, got {non_sysroot_find_3:?}"
    );
    let execs_consumer = client_proxy.recorded_executes().await;
    let consumer_exec = execs_consumer
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_consumer"))
        .expect("expected remote Execute for lib_consumer");
    assert!(
        consumer_exec.manifest_digests.contains(&lib_dep_rmeta_digest)
            || consumer_exec.manifest_digests.contains(&lib_dep_rlib_digest),
        "expected lib_consumer manifest {:?} to reference lib_dep stub digest (rmeta={lib_dep_rmeta_digest}, rlib={lib_dep_rlib_digest})",
        consumer_exec.manifest_digests
    );
    assert!(
        !consumer_exec.inline_input_digests.contains(&lib_dep_rmeta_digest)
            && !consumer_exec.inline_input_digests.contains(&lib_dep_rlib_digest),
        "stub digest must never be inlined"
    );

    // 3. Build and run app_bin, verifying expected checksum output.
    let out_bin = env2
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "-p", "app_bin"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "m18a t1 app_bin");
    let app_bin_path = ws.path().join("target/shardc/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin_path);
    let stdout = run_binary_stdout(&app_bin_path).await;
    assert_eq!(stdout, format!("m18a-ok:{expected_checksum:016x}"));

    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18a_optimistic_execute_disabled_on_warm_daemon_uses_prepare_action() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18a-t2", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m18a-t2").await;

    let client_proxy =
        ClientGrpcProxy::start(coord.channel.clone(), ProxyConfig::default()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = env1.new_with_shared_data_dir();

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep_a\", \"lib_dep_b\", \"consumer_a\", \"consumer_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_dep_a/Cargo.toml"),
        "[package]\nname = \"lib_dep_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_dep_a/src/lib.rs"),
        "#[inline(never)]\npub fn val_a() -> u32 { 41 }\n",
    );
    write_file(
        &ws.path().join("lib_dep_b/Cargo.toml"),
        "[package]\nname = \"lib_dep_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_dep_b/src/lib.rs"),
        "#[inline(never)]\npub fn val_b() -> u32 { 59 }\n",
    );
    write_file(
        &ws.path().join("consumer_a/Cargo.toml"),
        "[package]\nname = \"consumer_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep_a = { path = \"../lib_dep_a\" }\n",
    );
    write_file(
        &ws.path().join("consumer_a/src/lib.rs"),
        "pub fn use_a() -> u32 { lib_dep_a::val_a() }\n",
    );
    write_file(
        &ws.path().join("consumer_b/Cargo.toml"),
        "[package]\nname = \"consumer_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep_b = { path = \"../lib_dep_b\" }\n",
    );
    write_file(
        &ws.path().join("consumer_b/src/lib.rs"),
        "pub fn use_b() -> u32 { lib_dep_b::val_b() }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Pre-build both stub dependencies with env1, then shut down env1.
    let out_pre = env1
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "-p", "lib_dep_a", "-p", "lib_dep_b", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_pre, "m18a t2 prebuild lib_dep_a + lib_dep_b");
    let deps_dir = ws.path().join("target/shardc/debug/deps");
    let _stub_a_digests = find_stub_digests(&deps_dir, "lib_dep_a");
    let (stub_b_rlib_digest, stub_b_rmeta_digest) = find_stub_digests(&deps_dir, "lib_dep_b");
    env1.shutdown_daemon().await;

    // 1. Against fresh warm daemon env2 (empty known_remote_digests), build consumer_a with
    //    default optimistic_execute = true -> 0 PrepareAction calls.
    client_proxy.clear_observations().await;
    let out_a = env2
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "-p", "consumer_a", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "m18a t2 consumer_a optimistic");
    assert_eq!(
        client_proxy.prepare_action_calls(),
        0,
        "consumer_a with default optimistic_execute=true must skip PrepareAction"
    );
    assert!(
        client_proxy
            .recorded_executes()
            .await
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("consumer_a")),
        "expected remote Execute for consumer_a"
    );

    // 2. Against the SAME warm daemon env2, build consumer_b with SHARDC_CLIENT_OPTIMISTIC_EXECUTE=0
    //    -> PrepareAction IS invoked and includes lib_dep_b's unseen stub digest.
    client_proxy.clear_observations().await;
    let mut cmd_b = env2.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "-p", "consumer_b", "--lib"],
    );
    cmd_b.env("SHARDC_CLIENT_OPTIMISTIC_EXECUTE", "0");
    let out_b = cmd_b.output().await.unwrap();
    assert_output_ok(&out_b, "m18a t2 consumer_b SHARDC_CLIENT_OPTIMISTIC_EXECUTE=0");
    assert!(
        client_proxy.prepare_action_calls() >= 1,
        "consumer_b with SHARDC_CLIENT_OPTIMISTIC_EXECUTE=0 on warm daemon must invoke PrepareAction"
    );
    let prep_digests = client_proxy.prepare_action_digests().await;
    assert!(
        prep_digests.contains(&stub_b_rmeta_digest) || prep_digests.contains(&stub_b_rlib_digest),
        "expected PrepareAction digests to include unseen lib_dep_b stub digest (rmeta={stub_b_rmeta_digest}, rlib={stub_b_rlib_digest}), got {prep_digests:?}"
    );

    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18a_legacy_coordinator_zero_caps_falls_back_to_64k_prepare_action() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18a-t3", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m18a-t3").await;

    let client_proxy = ClientGrpcProxy::start(
        coord.channel.clone(),
        ProxyConfig {
            zero_inline_caps_on_status: true,
        },
    )
    .await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    let _checksum = write_three_crate_200k_workspace(ws.path());
    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "-p", "lib_dep", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "m18a t3 legacy zero-cap 200 KiB lib_dep");

    assert!(
        client_proxy.prepare_action_calls() >= 1,
        "legacy coordinator advertising 0 caps must fall back to PrepareAction for 200 KiB crate"
    );
    assert!(
        client_proxy.batch_upload_calls() >= 1,
        "legacy coordinator advertising 0 caps must upload >64 KiB bundle via BatchUploadBlobs"
    );
    let execs = client_proxy.recorded_executes().await;
    assert!(
        execs.iter().any(|r| r.crate_name.as_deref() == Some("lib_dep")),
        "expected remote Execute for lib_dep"
    );
    for exec in &execs {
        assert!(
            exec.max_inline_wire_bytes <= MAX_INLINE_INPUT_FILE_BYTES,
            "ExecuteRequest for {:?} exceeded legacy 64 KiB wire cap: {}",
            exec.crate_name,
            exec.max_inline_wire_bytes
        );
        assert!(
            exec.max_inline_raw_bytes <= MAX_INLINE_INPUT_FILE_BYTES,
            "ExecuteRequest for {:?} exceeded legacy 64 KiB raw cap: {}",
            exec.crate_name,
            exec.max_inline_raw_bytes
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
