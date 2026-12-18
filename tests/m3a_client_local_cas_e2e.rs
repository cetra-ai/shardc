use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{
    CasBlobRequest, DaemonClient, DaemonRequest, run_daemon_with_shutdown,
};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse,
    DownloadBlobRequest, ExecuteCRequest, ExecuteCResponse, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, GetPresignedDownloadUrlsRequest,
    GetPresignedDownloadUrlsResponse, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest, PutCObjectResultResponse,
    ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
    RenewSessionLeaseResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse,
};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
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
    "SHARDC_MAX_SOURCE_BYTES",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_TRACE_FILE",
    "SHARDC_CLIENT_CAS_POOL_SIZE",
    "SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES",
    "SHARDC_CLIENT_LOCAL_AC_ENABLED",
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

struct SyncDaemonShutdownGuard(PathBuf);

impl Drop for SyncDaemonShutdownGuard {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.0);
    }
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
        cmd.env("SHARDC_DATA_DIR", &self.client_data_dir)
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

    async fn wait_for_worker_ready(&mut self, worker_id: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains.iter().any(|tc| {
                    if cfg!(target_os = "macos") {
                        tc.supports_darwin_lld_linking
                    } else {
                        tc.supports_sysroot_lld_linking
                    }
                })
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} readiness; last status: {st:?}"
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
        while Instant::now() < deadline {
            if socket_path.exists()
                && DaemonClient::for_socket(&socket_path)
                    .get_info(Duration::from_millis(200))
                    .await
                    .is_ok()
            {
                return Self {
                    shutdown_tx: Some(shutdown_tx),
                    task: Some(task),
                };
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("test daemon failed to bind {}", socket_path.display());
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("test daemon task panicked")
                .expect("test daemon exited with error");
        }
    }
}

struct CoordCountingProxy {
    proxy_url: String,
    download_blob_calls: Arc<AtomicUsize>,
    batch_download_blobs_calls: Arc<AtomicUsize>,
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
        let addr: SocketAddr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let download_blob_calls = Arc::new(AtomicUsize::new(0));
        let batch_download_blobs_calls = Arc::new(AtomicUsize::new(0));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            download_blob_calls: Arc::clone(&download_blob_calls),
            batch_download_blobs_calls: Arc::clone(&batch_download_blobs_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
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
            task,
        }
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
        request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        self.client()
            .get_presigned_download_urls(request.into_inner())
            .await
    }

    async fn request_presigned_upload_urls(
        &self,
        request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        self.client()
            .request_presigned_upload_urls(request.into_inner())
            .await
    }

    async fn confirm_presigned_uploads(
        &self,
        request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        self.client()
            .confirm_presigned_uploads(request.into_inner())
            .await
    }
}

struct ProxyExecutionService {
    upstream: Channel,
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
        request: Request<VerifyAndPinOutputsRequest>,
    ) -> Result<Response<VerifyAndPinOutputsResponse>, Status> {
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
        _request: Request<ExecuteCRequest>,
    ) -> Result<Response<ExecuteCResponse>, Status> {
        Err(Status::unimplemented("ExecuteC not implemented"))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let mut upstream = self.client().execute(request.into_inner()).await?.into_inner();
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

fn write_file_bytes(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_file(path: &Path, contents: &str) {
    write_file_bytes(path, contents.as_bytes());
}

fn make_pseudorandom_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        buf.extend_from_slice(&state.to_le_bytes());
    }
    buf.truncate(len);
    buf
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

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    raw.lines()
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

fn create_large_binary_crate(root: &Path, payload_len: usize) {
    let payload = make_pseudorandom_bytes(payload_len, 0xfeed_face_cafe_beef);
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file_bytes(&root.join("src/payload.bin"), &payload);
    write_file(
        &root.join("src/main.rs"),
        r#"static LARGE_PAYLOAD: &[u8] = include_bytes!("payload.bin");

fn main() {
    let payload = std::hint::black_box(LARGE_PAYLOAD);
    let idx = std::hint::black_box(std::env::args().len()) % payload.len();
    let sample = std::hint::black_box(payload[idx]);
    println!("m3a-bin-ok:{}:{sample}", payload.len());
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3a_e2e_shared_client_cas_serves_second_worktree_with_zero_remote_cas_downloads() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m3a-shared-1", 2);
    coord.wait_for_worker_ready("w-m3a-shared-1").await;

    let coord_proxy = CoordCountingProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    let payload_len = MAX_INLINE_OUTPUT_FILE_BYTES + 128 * 1024; // 384 KiB > 256 KiB inline cap
    let ws1 = TempDir::new().unwrap();
    let ws2 = TempDir::new().unwrap();
    create_large_binary_crate(ws1.path(), payload_len);
    create_large_binary_crate(ws2.path(), payload_len);

    let cfg1 = ws1.path().join("shardc.toml");
    let cfg2 = ws2.path().join("shardc.toml");
    let toml_body = format!(
        "[client]\ncoordinator_url = \"{}\"\nthin_target = true\nthin_target_local_overflow = false\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
        coord_proxy.proxy_url
    );
    write_file(&cfg1, &toml_body);
    write_file(&cfg2, &toml_body);

    // Worktree 1: cold build populates coordinator AC/CAS and daemon's local CasStore.
    let out1 = env
        .shardc_command(
            ws1.path(),
            &["--config", cfg1.to_str().unwrap(), "cargo", "build", "--release"],
        )
        .env("SHARDC_TRACE_FILE", "traces/ws1.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "worktree 1 release build");

    let ws1_traces = parse_trace_jsonl(&ws1.path().join("traces/ws1.jsonl"));
    let ws1_rec = ws1_traces
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected app_bin trace record for ws1");
    assert_eq!(
        ws1_rec.outcome, "remote_miss",
        "expected ws1 app_bin to execute remotely, got trace {ws1_rec:?}"
    );

    let bin1 = ws1.path().join("target/shardc/release/app_bin");
    assert!(
        fs::metadata(&bin1).unwrap().len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected app_bin to exceed MAX_INLINE_OUTPUT_FILE_BYTES"
    );
    assert!(
        coord_proxy.download_blob_calls.load(Ordering::SeqCst) >= 1,
        "expected worktree 1 build to download >256 KiB binary from coordinator CAS"
    );

    let info_after_ws1 = DaemonClient::for_socket(&env.daemon_socket)
        .get_info(Duration::from_secs(2))
        .await
        .expect("get_info after ws1");
    let cas_dir = info_after_ws1
        .client_cas_dir
        .clone()
        .expect("expected daemon client_cas_dir to be enabled");
    assert!(
        info_after_ws1.client_cas_blobs >= 1,
        "expected at least 1 blob in client CAS after ws1"
    );

    let x_blobs: Vec<PathBuf> = WalkDir::new(&cas_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && e.file_name().to_str().is_some_and(|n| n.ends_with(".x"))
        })
        .map(|e| e.into_path())
        .collect();
    assert!(
        !x_blobs.is_empty(),
        "expected at least one .x executable blob in {}",
        cas_dir.display()
    );
    for blob_path in &x_blobs {
        assert_eq!(
            fs::metadata(blob_path).unwrap().permissions().mode() & 0o777,
            0o555,
            "CAS executable blob {} must remain 0o555",
            blob_path.display()
        );
    }

    // Reset coordinator CAS download counters before worktree 2 builds from a fresh ./target.
    coord_proxy.download_blob_calls.store(0, Ordering::SeqCst);
    coord_proxy
        .batch_download_blobs_calls
        .store(0, Ordering::SeqCst);

    // Worktree 2: identical crate in separate directory with fresh ./target shares the daemon.
    let out2 = env
        .shardc_command(
            ws2.path(),
            &["--config", cfg2.to_str().unwrap(), "cargo", "build", "--release"],
        )
        .env("SHARDC_TRACE_FILE", "traces/ws2.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "worktree 2 release build");

    assert_eq!(
        coord_proxy.download_blob_calls.load(Ordering::SeqCst),
        0,
        "worktree 2 must be served from shared client CasStore with 0 DownloadBlob RPCs"
    );
    assert_eq!(
        coord_proxy
            .batch_download_blobs_calls
            .load(Ordering::SeqCst),
        0,
        "worktree 2 must be served with 0 BatchDownloadBlobs RPCs"
    );

    let ws2_traces = parse_trace_jsonl(&ws2.path().join("traces/ws2.jsonl"));
    let ws2_rec = ws2_traces
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected app_bin trace record for ws2");
    assert_eq!(ws2_rec.exit_code, 0);
    assert!(
        ws2_rec.bytes_downloaded < MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "local CAS hit on ws2 must not count the >256 KiB executable as bytes_downloaded, got {}",
        ws2_rec.bytes_downloaded
    );

    // CAS .x blobs must still exist with 0o555 untouched.
    for blob_path in &x_blobs {
        assert!(
            blob_path.exists(),
            "CAS blob {} must not be unlinked",
            blob_path.display()
        );
        assert_eq!(
            fs::metadata(blob_path).unwrap().permissions().mode() & 0o777,
            0o555,
            "CAS blob {} permissions must remain 0o555 after materialization",
            blob_path.display()
        );
    }

    // Worktree 2's materialized executable has 0o755 and runs cleanly.
    let bin2 = ws2.path().join("target/shardc/release/app_bin");
    assert_eq!(
        fs::metadata(&bin2).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let run_out = Command::new(&bin2).output().await.unwrap();
    assert_output_ok(&run_out, "running worktree 2 app_bin");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.starts_with(&format!("m3a-bin-ok:{payload_len}:")),
        "unexpected app_bin stdout: {stdout}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3a_e2e_ensure_cas_blobs_singleflight_and_pin_guard_blocks_eviction_until_disconnect() {
    struct MockCountingCas {
        blobs: HashMap<String, Vec<u8>>,
        download_blob_calls: Arc<AtomicUsize>,
        slow_digest: String,
    }

    #[tonic::async_trait]
    impl CasService for MockCountingCas {
        async fn find_missing_blobs(
            &self,
            _request: Request<FindMissingBlobsRequest>,
        ) -> Result<Response<FindMissingBlobsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn upload_blob(
            &self,
            _request: Request<Streaming<BlobChunk>>,
        ) -> Result<Response<UploadBlobResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

        async fn upload_blob_live(
            &self,
            _request: Request<Streaming<BlobChunk>>,
        ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

        async fn download_blob(
            &self,
            request: Request<DownloadBlobRequest>,
        ) -> Result<Response<Self::DownloadBlobStream>, Status> {
            let digest = request.into_inner().digest;
            self.download_blob_calls.fetch_add(1, Ordering::SeqCst);
            if digest == self.slow_digest {
                // Hold stream open briefly so all 4 concurrent callers hit the singleflight entry.
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            let Some(data) = self.blobs.get(&digest) else {
                return Err(Status::not_found(format!("missing blob {digest}")));
            };
            let chunks = encode_blob_chunks(&digest, data).unwrap();
            let (tx, rx) = mpsc::channel(chunks.len().max(1));
            for ch in chunks {
                let _ = tx.send(Ok(ch)).await;
            }
            Ok(Response::new(ReceiverStream::new(rx)))
        }

        async fn batch_upload_blobs(
            &self,
            _request: Request<Streaming<BlobChunk>>,
        ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

        async fn batch_download_blobs(
            &self,
            _request: Request<BatchDownloadBlobsRequest>,
        ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn renew_session_lease(
            &self,
            _request: Request<RenewSessionLeaseRequest>,
        ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn release_session_lease(
            &self,
            _request: Request<ReleaseSessionLeaseRequest>,
        ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn get_presigned_download_urls(
            &self,
            _request: Request<GetPresignedDownloadUrlsRequest>,
        ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: Request<RequestPresignedUploadUrlsRequest>,
        ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: Request<ConfirmPresignedUploadsRequest>,
        ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    let blob_len = 100 * 1024; // 100 KiB
    let bytes_a = make_pseudorandom_bytes(blob_len, 0xaaaa_0001);
    let bytes_b = make_pseudorandom_bytes(blob_len, 0xbbbb_0002);
    let bytes_c = make_pseudorandom_bytes(blob_len, 0xcccc_0003);
    let digest_a = blake3::hash(&bytes_a).to_hex().to_string();
    let digest_b = blake3::hash(&bytes_b).to_hex().to_string();
    let digest_c = blake3::hash(&bytes_c).to_hex().to_string();

    let mut blobs = HashMap::new();
    blobs.insert(digest_a.clone(), bytes_a);
    blobs.insert(digest_b.clone(), bytes_b);
    blobs.insert(digest_c.clone(), bytes_c);

    let download_blob_calls = Arc::new(AtomicUsize::new(0));
    let mock_cas = MockCountingCas {
        blobs,
        download_blob_calls: Arc::clone(&download_blob_calls),
        slow_digest: digest_a.clone(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_url = format!("http://{}", listener.local_addr().unwrap());
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let cas_server = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(CasServiceServer::new(mock_cas))
            .serve_with_incoming(incoming)
            .await;
    });

    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("daemon.sock");
    let mut cfg = Config {
        data_dir: Some(dir.path().join("data")),
        ..Config::default()
    };
    cfg.client.local_cas_max_bytes = 150 * 1024; // 150 KiB = 1.5x of 100 KiB blob
    let daemon = TestDaemonHandle::spawn(cfg, socket_path.clone()).await;

    let client = DaemonClient::for_socket(&socket_path);
    let req_a = vec![CasBlobRequest {
        digest: digest_a.clone(),
        size_bytes: blob_len as u64,
        is_executable: false,
    }];

    // Fire 4 concurrent ensure_cas_blobs calls for blob A -> singleflight must coalesce to 1 RPC.
    let (r1, r2, r3, r4) = tokio::join!(
        client.ensure_cas_blobs(&coord_url, req_a.clone()),
        client.ensure_cas_blobs(&coord_url, req_a.clone()),
        client.ensure_cas_blobs(&coord_url, req_a.clone()),
        client.ensure_cas_blobs(&coord_url, req_a),
    );
    let out1 = r1.unwrap();
    let out2 = r2.unwrap();
    let out3 = r3.unwrap();
    let out4 = r4.unwrap();

    assert_eq!(
        download_blob_calls.load(Ordering::SeqCst),
        1,
        "4 concurrent ensure_cas_blobs calls for blob A must coalesce to 1 DownloadBlob RPC"
    );
    assert!(out1.cas_enabled);
    assert!(out1.missing_digests.is_empty());
    let path_a = out1.pinned[0].path.clone();
    assert!(path_a.exists());
    assert!(out1.uds_claim_guard.is_some());
    assert!(out2.uds_claim_guard.is_some());
    assert!(out3.uds_claim_guard.is_some());
    assert!(out4.uds_claim_guard.is_some());

    // While all 4 UdsClaimGuards for A are held, request blob B (100 KiB).
    // Combined A+B = 200 KiB > 150 KiB cap, but active PinGuards must block eviction of A!
    let out_b = client
        .ensure_cas_blobs(
            &coord_url,
            vec![CasBlobRequest {
                digest: digest_b.clone(),
                size_bytes: blob_len as u64,
                is_executable: false,
            }],
        )
        .await
        .unwrap();
    let path_b = out_b.pinned[0].path.clone();
    assert!(path_b.exists());
    assert!(
        path_a.exists(),
        "pinned blob A must NOT be evicted while UdsClaimGuards are held"
    );

    // Drop all 4 guards for blob A while keeping out_b's guard alive, then wait deterministically
    // until daemon reports active_conns == 1 (confirming A's PinGuards have dropped).
    drop((out1, out2, out3, out4));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let info = client.get_info(Duration::from_secs(2)).await.unwrap();
        if info.active_conns == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for active_conns == 1 after dropping blob A guards; got {}",
            info.active_conns
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Request blob C (100 KiB): B is still pinned, A is unpinned, so A must be evicted!
    let out_c = client
        .ensure_cas_blobs(
            &coord_url,
            vec![CasBlobRequest {
                digest: digest_c.clone(),
                size_bytes: blob_len as u64,
                is_executable: false,
            }],
        )
        .await
        .unwrap();
    let path_c = out_c.pinned[0].path.clone();
    assert!(path_c.exists());
    assert!(path_b.exists(), "pinned blob B must stay on disk");
    assert!(
        !path_a.exists(),
        "unpinned blob A must be evicted deterministically once UdsClaimGuards drop"
    );

    drop((out_b, out_c));
    daemon.shutdown().await;
    cas_server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3a_e2e_explicit_custom_sockets_isolate_cas_dirs_and_daemon_info_reports_overlays_dir() {
    let dir = TempDir::new().unwrap();
    let shared_data_dir = dir.path().join("shared_data");
    let sock1 = dir.path().join("custom-daemon-1.sock");
    let sock2 = dir.path().join("custom-daemon-2.sock");

    let cfg1 = Config {
        data_dir: Some(shared_data_dir.clone()),
        ..Config::default()
    };
    let cfg2 = Config {
        data_dir: Some(shared_data_dir.clone()),
        ..Config::default()
    };

    let d1 = TestDaemonHandle::spawn(cfg1, sock1.clone()).await;
    let d2 = TestDaemonHandle::spawn(cfg2, sock2.clone()).await;

    let info1 = DaemonClient::for_socket(&sock1)
        .get_info(Duration::from_secs(2))
        .await
        .unwrap();
    let info2 = DaemonClient::for_socket(&sock2)
        .get_info(Duration::from_secs(2))
        .await
        .unwrap();

    assert_eq!(info1.client_cas_key.len(), 16);
    assert_eq!(info2.client_cas_key.len(), 16);
    assert_ne!(info1.client_cas_key, info2.client_cas_key);

    let cas_dir1 = info1.client_cas_dir.expect("daemon 1 client_cas_dir");
    let cas_dir2 = info2.client_cas_dir.expect("daemon 2 client_cas_dir");
    assert_ne!(cas_dir1, cas_dir2);
    assert_ne!(info1.overlays_dir, info2.overlays_dir);

    let client_root = shared_data_dir.join("client");
    assert!(cas_dir1.starts_with(&client_root));
    assert!(cas_dir2.starts_with(&client_root));
    assert!(info1.overlays_dir.starts_with(&client_root));
    assert!(info2.overlays_dir.starts_with(&client_root));

    assert_eq!(info1.overlays_dir.parent(), cas_dir1.parent());
    assert_eq!(info2.overlays_dir.parent(), cas_dir2.parent());
    assert!(info1.overlays_dir.is_dir());
    assert!(info2.overlays_dir.is_dir());
    assert_eq!(
        fs::metadata(&info1.overlays_dir).unwrap().dev(),
        fs::metadata(&cas_dir1).unwrap().dev(),
        "overlays_dir and client_cas_dir must be on the same filesystem"
    );
    assert_eq!(
        fs::metadata(&info2.overlays_dir).unwrap().dev(),
        fs::metadata(&cas_dir2).unwrap().dev(),
        "overlays_dir and client_cas_dir must be on the same filesystem"
    );

    d1.shutdown().await;
    d2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3a_e2e_local_cas_disabled_when_max_bytes_zero_and_env_forwarded_on_spawn() {
    let dir = TempDir::new().unwrap();

    // Sub-case 1: TOML local_cas_max_bytes = 0 (without env override).
    let data1 = dir.path().join("data1");
    let sock1 = dir.path().join("daemon1.sock");
    let cfg1_path = dir.path().join("shardc1.toml");
    write_file(
        &cfg1_path,
        &format!(
            "data_dir = {:?}\n\n[client]\ndaemon_socket = {:?}\nlocal_cas_max_bytes = 0\n",
            data1.to_str().unwrap(),
            sock1.to_str().unwrap(),
        ),
    );
    let _guard1 = SyncDaemonShutdownGuard(sock1.clone());
    let restart1 = Command::new(SHARDC_BIN)
        .args(["--config", cfg1_path.to_str().unwrap(), "daemon", "restart"])
        .env_remove("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES")
        .env_remove("SHARDC_DATA_DIR")
        .env_remove("SHARDC_DAEMON_SOCKET")
        .env_remove("SHARDC_CONFIG")
        .env_remove("SHARDC_DISABLE")
        .env("XDG_CONFIG_HOME", "/nonexistent")
        .output()
        .await
        .unwrap();
    assert_output_ok(&restart1, "daemon restart with TOML local_cas_max_bytes = 0");

    let info1 = DaemonClient::for_socket(&sock1)
        .get_info(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        info1.client_cas_dir, None,
        "local CAS must be disabled when TOML local_cas_max_bytes = 0"
    );
    assert_eq!(info1.client_cas_blobs, 0);
    assert_eq!(info1.client_cas_bytes, 0);
    DaemonClient::for_socket(&sock1).shutdown().await.unwrap();

    // Sub-case 2: default TOML with SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES=0 forwarded on spawn.
    let data2 = dir.path().join("data2");
    let sock2 = dir.path().join("daemon2.sock");
    let cfg2_path = dir.path().join("shardc2.toml");
    write_file(
        &cfg2_path,
        &format!(
            "data_dir = {:?}\n\n[client]\ndaemon_socket = {:?}\n",
            data2.to_str().unwrap(),
            sock2.to_str().unwrap(),
        ),
    );
    let _guard2 = SyncDaemonShutdownGuard(sock2.clone());
    let restart2 = Command::new(SHARDC_BIN)
        .args(["--config", cfg2_path.to_str().unwrap(), "daemon", "restart"])
        .env("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES", "0")
        .env_remove("SHARDC_DATA_DIR")
        .env_remove("SHARDC_DAEMON_SOCKET")
        .env_remove("SHARDC_CONFIG")
        .env_remove("SHARDC_DISABLE")
        .env("XDG_CONFIG_HOME", "/nonexistent")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &restart2,
        "daemon restart with SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES=0",
    );

    let info2 = DaemonClient::for_socket(&sock2)
        .get_info(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        info2.client_cas_dir, None,
        "local CAS must be disabled when SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES=0 is forwarded on spawn"
    );
    DaemonClient::for_socket(&sock2).shutdown().await.unwrap();
}
