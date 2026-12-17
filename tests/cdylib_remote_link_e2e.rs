#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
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
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerSummary,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::version::CLIENT_VERSION_HEADER;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{RwLock, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::service::interceptor::InterceptedService;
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
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_OPTIMISTIC_EXECUTE",
    "SHARDC_CLIENT_LOCAL_AC_ENABLED",
    "SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES",
    "SHARDC_CLIENT_LOCAL_AC_MAX_BYTES",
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
    "SHARDC_BUILD_ID",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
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

fn clean_ws_target(ws: &Path) {
    let target = ws.join("target");
    if target.exists() {
        fs::remove_dir_all(&target).unwrap();
    }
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

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("PATH", path_without_shardc_shims())
            .env("SHARDC_COLOCATED_WORKER", "1")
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

    async fn generate_lockfile(&self, ws: &Path) {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(ws)
            .arg("generate-lockfile")
            .env("PATH", path_without_shardc_shims())
            .env("CARGO_HOME", &self.cargo_home);
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "cargo generate-lockfile");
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

type AuthedChannel = InterceptedService<Channel, BearerAuthInterceptor>;

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    channel: Channel,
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

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _owned_dir: dir,
            coord_url,
            channel,
            coord_task: Some(coord_task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn status(&self) -> ClusterStatus {
        self.exec_client(None)
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    fn exec_client(
        &self,
        auth_secret: Option<&AuthTokenSecret>,
    ) -> ExecutionServiceClient<AuthedChannel> {
        let intercepted = InterceptedService::new(
            self.channel.clone(),
            BearerAuthInterceptor::from_optional_token(auth_secret).unwrap(),
        );
        ExecutionServiceClient::new(intercepted)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_sysroot_lld_ready(
        &self,
        worker_id: &str,
        auth_secret: Option<&AuthTokenSecret>,
    ) -> WorkerSummary {
        let mut client = self.exec_client(auth_secret);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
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

fn copy_forwarded_headers(src: &MetadataMap, dst: &mut MetadataMap) {
    for key in ["authorization", CLIENT_VERSION_HEADER] {
        if let Some(val) = src.get(key) {
            dst.insert(key, val.clone());
        }
    }
}

fn forward_request<T>(req: Request<T>) -> Request<T> {
    let (metadata, _ext, inner) = req.into_parts();
    let mut out = Request::new(inner);
    copy_forwarded_headers(&metadata, out.metadata_mut());
    out
}

struct ClientGrpcProxy {
    proxy_url: String,
    prepare_action_calls: Arc<AtomicUsize>,
    get_action_result_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(initial_upstream: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let upstream = Arc::new(RwLock::new(initial_upstream));
        let prepare_action_calls = Arc::new(AtomicUsize::new(0));
        let get_action_result_calls = Arc::new(AtomicUsize::new(0));
        let execute_calls = Arc::new(AtomicUsize::new(0));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: Arc::clone(&upstream),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: Arc::clone(&upstream),
            prepare_action_calls: Arc::clone(&prepare_action_calls),
            get_action_result_calls: Arc::clone(&get_action_result_calls),
            execute_calls: Arc::clone(&execute_calls),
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
            get_action_result_calls,
            execute_calls,
            task,
        }
    }

    fn prepare_action_calls(&self) -> usize {
        self.prepare_action_calls.load(Ordering::SeqCst)
    }

    fn get_action_result_calls(&self) -> usize {
        self.get_action_result_calls.load(Ordering::SeqCst)
    }

    fn execute_calls(&self) -> usize {
        self.execute_calls.load(Ordering::SeqCst)
    }

    fn clear_observations(&self) {
        self.prepare_action_calls.store(0, Ordering::SeqCst);
        self.get_action_result_calls.store(0, Ordering::SeqCst);
        self.execute_calls.store(0, Ordering::SeqCst);
    }
}

struct ProxyCasService {
    upstream: Arc<RwLock<Channel>>,
}

impl ProxyCasService {
    async fn client(&self) -> CasServiceClient<Channel> {
        let ch = self.upstream.read().await.clone();
        CasServiceClient::new(ch)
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
        self.client()
            .await
            .find_missing_blobs(forward_request(request))
            .await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let (metadata, _ext, mut inbound) = request.into_parts();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().await.upload_blob(out).await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let (metadata, _ext, mut inbound) = request.into_parts();
        let (up_tx, up_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(up_rx));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        let mut down_stream = self.client().await.upload_blob_live(out).await?.into_inner();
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
            .await
            .download_blob(forward_request(request))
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
        let (metadata, _ext, mut inbound) = request.into_parts();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().await.batch_upload_blobs(out).await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let mut upstream = self
            .client()
            .await
            .batch_download_blobs(forward_request(request))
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
            .await
            .renew_session_lease(forward_request(request))
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.client()
            .await
            .release_session_lease(forward_request(request))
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
    upstream: Arc<RwLock<Channel>>,
    prepare_action_calls: Arc<AtomicUsize>,
    get_action_result_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
}

impl ProxyExecutionService {
    async fn client(&self) -> ExecutionServiceClient<Channel> {
        let ch = self.upstream.read().await.clone();
        ExecutionServiceClient::new(ch)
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
            .await
            .get_cluster_status(forward_request(request))
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        self.get_action_result_calls.fetch_add(1, Ordering::SeqCst);
        self.client()
            .await
            .get_action_result(forward_request(request))
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.prepare_action_calls.fetch_add(1, Ordering::SeqCst);
        self.client()
            .await
            .prepare_action(forward_request(request))
            .await
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<VerifyAndPinOutputsRequest>,
    ) -> Result<Response<VerifyAndPinOutputsResponse>, Status> {
        self.client()
            .await
            .verify_and_pin_outputs(forward_request(request))
            .await
    }

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        self.client()
            .await
            .get_c_object_result(forward_request(request))
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        self.client()
            .await
            .put_c_object_result(forward_request(request))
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
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        let mut upstream = self
            .client()
            .await
            .execute(forward_request(request))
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

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        let mut upstream = self
            .client()
            .await
            .execute_shards(forward_request(request))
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

fn find_crate_artifacts(dir: &Path, crate_name: &str, ext: &str) -> Vec<PathBuf> {
    let prefix = format!("lib{crate_name}-");
    let suffix = format!(".{ext}");
    let mut found = Vec::new();
    for entry in WalkDir::new(dir)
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

fn assert_is_elf64_et_dyn(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real ELF shared library (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real ELF shared library, not MRSTUB01 stub at {}",
        path.display()
    );
    let mut f = fs::File::open(path).unwrap();
    let mut ehdr = [0u8; 18];
    f.read_exact(&mut ehdr).unwrap();
    assert_eq!(&ehdr[..4], b"\x7fELF", "expected ELF magic at {}", path.display());
    assert_eq!(ehdr[4], 2, "expected ELF64 (EI_CLASS=2) at {}", path.display());
    let e_type = match ehdr[5] {
        1 => u16::from_le_bytes([ehdr[16], ehdr[17]]),
        2 => u16::from_be_bytes([ehdr[16], ehdr[17]]),
        other => panic!("unexpected ELF EI_DATA={other} at {}", path.display()),
    };
    assert_eq!(
        e_type,
        3,
        "expected ELF ET_DYN (e_type=3) at {}, got e_type={e_type}",
        path.display()
    );
}

fn verify_cdylib_i32_fn(so_path: &Path, symbol: &CStr, a: i32, b: i32, expected: i32) {
    let c_path = CString::new(so_path.as_os_str().as_bytes())
        .unwrap_or_else(|e| panic!("invalid path for dlopen {}: {e}", so_path.display()));
    unsafe {
        let _ = libc::dlerror();
    }
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let err = unsafe {
            let p = libc::dlerror();
            if p.is_null() {
                "unknown dlopen error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        panic!("dlopen({}) failed: {err}", so_path.display());
    }

    unsafe {
        let _ = libc::dlerror();
    }
    let sym_ptr = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    let sym_err = unsafe { libc::dlerror() };
    if sym_ptr.is_null() || !sym_err.is_null() {
        let err_msg = if sym_err.is_null() {
            "null symbol pointer".to_string()
        } else {
            unsafe { CStr::from_ptr(sym_err).to_string_lossy().into_owned() }
        };
        unsafe {
            libc::dlclose(handle);
        }
        panic!(
            "dlsym({}, {:?}) failed: {err_msg}",
            so_path.display(),
            symbol
        );
    }

    let func: unsafe extern "C" fn(i32, i32) -> i32 = unsafe { std::mem::transmute(sym_ptr) };
    let actual = unsafe { func(a, b) };
    let rc = unsafe { libc::dlclose(handle) };
    assert_eq!(rc, 0, "dlclose({}) failed with {rc}", so_path.display());
    assert_eq!(
        actual,
        expected,
        "unexpected result calling {:?}({a}, {b}) in {}",
        symbol,
        so_path.display()
    );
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

fn find_crate_trace<'a>(records: &'a [TraceRecord], crate_name: &str) -> &'a TraceRecord {
    records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some(crate_name) && !r.is_build_script)
        .unwrap_or_else(|| {
            panic!("missing non-build-script TraceRecord for {crate_name}: {records:?}")
        })
}

fn write_mixed_cdylib_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep_lib\", \"mixed_cdylib\", \"consumer_bin\"]\n",
    );
    write_file(
        &root.join("dep_lib/Cargo.toml"),
        "[package]\nname = \"dep_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("dep_lib/src/lib.rs"),
        "#[inline(never)]\npub fn add_numbers(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    write_file(
        &root.join("mixed_cdylib/Cargo.toml"),
        "[package]\nname = \"mixed_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n\n[dependencies]\ndep_lib = { path = \"../dep_lib\" }\n",
    );
    write_file(
        &root.join("mixed_cdylib/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn add_from_cdylib(a: i32, b: i32) -> i32 {\n    dep_lib::add_numbers(a, b)\n}\n\n#[inline(never)]\npub fn add_from_rlib(a: i32, b: i32) -> i32 {\n    dep_lib::add_numbers(a, b)\n}\n",
    );
    write_file(
        &root.join("consumer_bin/Cargo.toml"),
        "[package]\nname = \"consumer_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmixed_cdylib = { path = \"../mixed_cdylib\" }\n",
    );
    write_file(
        &root.join("consumer_bin/src/main.rs"),
        "fn main() {\n    println!(\"{}\", mixed_cdylib::add_from_rlib(19, 23));\n}\n",
    );
}

fn write_pure_cdylib_crate(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"pure_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    );
    write_file(
        &root.join("src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn mul_from_cdylib(a: i32, b: i32) -> i32 {\n    a * b\n}\n",
    );
}

fn assert_dep_lib_stays_stubbed(deps_dir: &Path) {
    let dep_rlibs = find_crate_artifacts(deps_dir, "dep_lib", "rlib");
    let dep_rmetas = find_crate_artifacts(deps_dir, "dep_lib", "rmeta");
    assert!(
        !dep_rlibs.is_empty(),
        "expected dep_lib .rlib stub under {}",
        deps_dir.display()
    );
    assert!(
        !dep_rmetas.is_empty(),
        "expected dep_lib .rmeta stub under {}",
        deps_dir.display()
    );
    for p in dep_rlibs.iter().chain(dep_rmetas.iter()) {
        assert_is_stub(p);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_cdylib_and_mixed_rlib_cdylib_remote_link_zero_rlib_hydration_and_cache() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-cdylib-t1", 4);
    coord
        .wait_for_worker_sysroot_lld_ready("w-cdylib-t1", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_mixed_cdylib_workspace(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let release_dir = ws.path().join("target/shardc/release");
    let deps_dir = release_dir.join("deps");
    let so_path = release_dir.join("libmixed_cdylib.so");
    let bin_path = release_dir.join("consumer_bin");

    // Build 1 (cold): remote link via client_virtual_sysroot, zero transitive .rlib hydration.
    let trace1 = scratch.path().join("trace1.jsonl");
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "cdylib build 1 (cold)");

    assert_dep_lib_stays_stubbed(&deps_dir);
    assert_is_elf64_et_dyn(&so_path);
    verify_cdylib_i32_fn(&so_path, c"add_from_cdylib", 19, 23, 42);
    assert_is_elf64_executable_0755(&bin_path);
    assert_eq!(run_binary_stdout(&bin_path).await, "42");

    let recs1 = parse_trace_jsonl(&trace1);
    let mixed_rec1 = find_crate_trace(&recs1, "mixed_cdylib");
    assert_eq!(
        mixed_rec1.outcome, "remote_miss",
        "mixed_cdylib build 1 trace: {mixed_rec1:?}"
    );
    assert_eq!(
        mixed_rec1.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "mixed_cdylib build 1 trace: {mixed_rec1:?}"
    );

    // Build 2 (warm clean rebuild, same daemon — M18b local AC).
    clean_ws_target(ws.path());
    proxy.clear_observations();

    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "cdylib build 2 (local AC)");

    assert_eq!(
        proxy.prepare_action_calls(),
        0,
        "Build 2 must have 0 PrepareAction calls"
    );
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 2 must have 0 GetActionResult calls"
    );
    assert_eq!(
        proxy.execute_calls(),
        0,
        "Build 2 must have 0 Execute calls"
    );

    assert_dep_lib_stays_stubbed(&deps_dir);
    assert_is_elf64_et_dyn(&so_path);
    verify_cdylib_i32_fn(&so_path, c"add_from_cdylib", 19, 23, 42);
    assert_is_elf64_executable_0755(&bin_path);
    assert_eq!(run_binary_stdout(&bin_path).await, "42");

    let recs2 = parse_trace_jsonl(&trace2);
    let dep_rec2 = find_crate_trace(&recs2, "dep_lib");
    assert!(
        dep_rec2.local_ac_hit,
        "expected dep_lib local_ac_hit=true on Build 2: {dep_rec2:?}"
    );
    assert_eq!(
        dep_rec2.bytes_downloaded, 0,
        "expected dep_lib bytes_downloaded=0 on Build 2: {dep_rec2:?}"
    );

    let mixed_rec2 = find_crate_trace(&recs2, "mixed_cdylib");
    assert_eq!(
        mixed_rec2.outcome, "remote_hit",
        "mixed_cdylib build 2 trace: {mixed_rec2:?}"
    );
    assert!(
        mixed_rec2.local_ac_hit,
        "expected mixed_cdylib local_ac_hit=true on Build 2: {mixed_rec2:?}"
    );
    assert_eq!(
        mixed_rec2.ac_lookup_ms, 0,
        "expected mixed_cdylib ac_lookup_ms=0 on Build 2: {mixed_rec2:?}"
    );

    // Build 3 (warm clean rebuild, SHARDC_CLIENT_LOCAL_AC_ENABLED=0 — Coordinator remote AC under default M18a 1-RTT Execute).
    clean_ws_target(ws.path());
    proxy.clear_observations();
    let st_before = coord.status().await;

    let trace3 = scratch.path().join("trace3.jsonl");
    let out3 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "cdylib build 3 (coordinator AC)");
    let st_after = coord.status().await;

    assert!(
        proxy.prepare_action_calls() + proxy.get_action_result_calls() + proxy.execute_calls()
            > 0,
        "Build 3 must contact Coordinator (prepare_action={}, get_action_result={}, execute={})",
        proxy.prepare_action_calls(),
        proxy.get_action_result_calls(),
        proxy.execute_calls()
    );
    assert!(
        st_after.action_cache_hits >= st_before.action_cache_hits + 3,
        "expected >= 3 Coordinator AC hits on Build 3 (before={}, after={})",
        st_before.action_cache_hits,
        st_after.action_cache_hits
    );
    assert_eq!(
        st_after.action_cache_misses, st_before.action_cache_misses,
        "expected 0 new Coordinator AC misses on Build 3 (before={}, after={})",
        st_before.action_cache_misses, st_after.action_cache_misses
    );

    assert_dep_lib_stays_stubbed(&deps_dir);
    assert_is_elf64_et_dyn(&so_path);
    verify_cdylib_i32_fn(&so_path, c"add_from_cdylib", 19, 23, 42);
    assert_is_elf64_executable_0755(&bin_path);
    assert_eq!(run_binary_stdout(&bin_path).await, "42");

    let recs3 = parse_trace_jsonl(&trace3);
    let mixed_rec3 = find_crate_trace(&recs3, "mixed_cdylib");
    assert_eq!(
        mixed_rec3.outcome, "remote_hit",
        "mixed_cdylib build 3 trace: {mixed_rec3:?}"
    );
    assert!(
        mixed_rec3.from_action_cache,
        "expected mixed_cdylib from_action_cache=true on Build 3: {mixed_rec3:?}"
    );
    assert!(
        !mixed_rec3.local_ac_hit,
        "expected mixed_cdylib local_ac_hit=false with SHARDC_CLIENT_LOCAL_AC_ENABLED=0: {mixed_rec3:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_pure_cdylib_and_rpath_fallback() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-cdylib-t2", 4);
    coord
        .wait_for_worker_sysroot_lld_ready("w-cdylib-t2", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_pure_cdylib_crate(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let so_path = ws.path().join("target/shardc/release/libpure_cdylib.so");

    // Build 1: pure cdylib remotely links via client_virtual_sysroot.
    let trace1 = scratch.path().join("trace1.jsonl");
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "pure cdylib build 1 (remote)");

    assert_is_elf64_et_dyn(&so_path);
    verify_cdylib_i32_fn(&so_path, c"mul_from_cdylib", 6, 7, 42);

    let recs1 = parse_trace_jsonl(&trace1);
    let rec1 = find_crate_trace(&recs1, "pure_cdylib");
    assert_eq!(rec1.outcome, "remote_miss", "pure_cdylib build 1: {rec1:?}");
    assert_eq!(
        rec1.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "pure_cdylib build 1: {rec1:?}"
    );

    // Build 2: clean rebuild with RUSTFLAGS="-C rpath" falls back cleanly to local_only.
    clean_ws_target(ws.path());
    proxy.clear_observations();

    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("RUSTFLAGS", "-C rpath")
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "pure cdylib build 2 (-C rpath fallback)");

    assert_is_elf64_et_dyn(&so_path);
    verify_cdylib_i32_fn(&so_path, c"mul_from_cdylib", 6, 7, 42);

    let recs2 = parse_trace_jsonl(&trace2);
    let rec2 = find_crate_trace(&recs2, "pure_cdylib");
    assert_eq!(rec2.outcome, "local_only", "pure_cdylib build 2: {rec2:?}");
    assert_eq!(
        rec2.fallback_reason.as_deref(),
        Some("shardable_local_link"),
        "pure_cdylib build 2: {rec2:?}"
    );
    assert_eq!(rec2.link_mode, None, "pure_cdylib build 2: {rec2:?}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
