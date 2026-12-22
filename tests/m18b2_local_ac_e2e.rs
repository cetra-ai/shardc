#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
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
    PrepareActionRequest, PrepareActionResponse, PurgeTenantCacheRequest,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    SetTenantSuspendedRequest, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerSummary,
};
use shardc::stub::STUB_FILE_LEN;
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::version::CLIENT_VERSION_HEADER;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};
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

    fn raw_cargo_command(&self, cwd: &Path, cfg_path: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("PATH", path_without_shardc_shims())
            .env("RUSTC_WRAPPER", SHARDC_BIN)
            .env("SHARDC_CONFIG", cfg_path)
            .env("SHARDC_COLOCATED_WORKER", "1")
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

type AuthedChannel = InterceptedService<Channel, BearerAuthInterceptor>;

struct TestCoordinator {
    _owned_dir: Option<TempDir>,
    coord_url: String,
    state: Arc<CoordinatorState>,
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
        let state_dir = dir.path().to_path_buf();
        Self::start_inner(Some(dir), &state_dir, |_| {}).await
    }

    async fn start_at_dir(data_dir: &Path, configure: impl FnOnce(&mut Config)) -> Self {
        Self::start_inner(None, data_dir, configure).await
    }

    async fn start_inner(
        owned_dir: Option<TempDir>,
        data_dir: &Path,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let mut coord_cfg = Config {
            data_dir: Some(data_dir.to_path_buf()),
            ..Config::default()
        };
        configure(&mut coord_cfg);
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
            _owned_dir: owned_dir,
            coord_url,
            state,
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

    fn exec_client(&self, auth_secret: Option<&AuthTokenSecret>) -> ExecutionServiceClient<AuthedChannel> {
        let intercepted = InterceptedService::new(
            self.channel.clone(),
            BearerAuthInterceptor::from_optional_token(auth_secret).unwrap(),
        );
        ExecutionServiceClient::new(intercepted)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn admin_client(&self, auth_secret: &AuthTokenSecret) -> AdminServiceClient<AuthedChannel> {
        let intercepted = InterceptedService::new(
            self.channel.clone(),
            BearerAuthInterceptor::from_optional_token(Some(auth_secret)).unwrap(),
        );
        AdminServiceClient::new(intercepted)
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
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        auth_token: Option<AuthTokenSecret>,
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
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        if let Some(tok) = auth_token {
            worker_cfg.worker.auth_token_env = Some(tok);
            worker_cfg.worker.allow_insecure_http_token = true;
            worker_cfg.worker.tenant_pool = "default".to_string();
        }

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
struct RecordedVerifyAndPin {
    known_cache_epoch: String,
    digests: Vec<String>,
    result: Result<VerifyAndPinOutputsResponse, Code>,
}

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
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
    upstream: Arc<RwLock<Channel>>,
    prepare_action_calls: Arc<AtomicUsize>,
    get_action_result_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
    renew_session_lease_calls: Arc<AtomicUsize>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_verify_and_pins: Arc<Mutex<Vec<RecordedVerifyAndPin>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(initial_upstream: Channel, unimplemented_verify_and_pin: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let upstream = Arc::new(RwLock::new(initial_upstream));
        let unimplemented_verify_and_pin = Arc::new(AtomicBool::new(unimplemented_verify_and_pin));
        let prepare_action_calls = Arc::new(AtomicUsize::new(0));
        let get_action_result_calls = Arc::new(AtomicUsize::new(0));
        let execute_calls = Arc::new(AtomicUsize::new(0));
        let renew_session_lease_calls = Arc::new(AtomicUsize::new(0));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let recorded_verify_and_pins = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: Arc::clone(&upstream),
            renew_session_lease_calls: Arc::clone(&renew_session_lease_calls),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: Arc::clone(&upstream),
            unimplemented_verify_and_pin: Arc::clone(&unimplemented_verify_and_pin),
            prepare_action_calls: Arc::clone(&prepare_action_calls),
            get_action_result_calls: Arc::clone(&get_action_result_calls),
            execute_calls: Arc::clone(&execute_calls),
            recorded_executes: Arc::clone(&recorded_executes),
            recorded_verify_and_pins: Arc::clone(&recorded_verify_and_pins),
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
            upstream,
            prepare_action_calls,
            get_action_result_calls,
            execute_calls,
            renew_session_lease_calls,
            recorded_executes,
            recorded_verify_and_pins,
            task,
        }
    }

    async fn set_upstream(&self, new_channel: Channel) {
        *self.upstream.write().await = new_channel;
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

    fn renew_session_lease_calls(&self) -> usize {
        self.renew_session_lease_calls.load(Ordering::SeqCst)
    }

    async fn recorded_verify_and_pins(&self) -> Vec<RecordedVerifyAndPin> {
        self.recorded_verify_and_pins.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.prepare_action_calls.store(0, Ordering::SeqCst);
        self.get_action_result_calls.store(0, Ordering::SeqCst);
        self.execute_calls.store(0, Ordering::SeqCst);
        self.renew_session_lease_calls.store(0, Ordering::SeqCst);
        self.recorded_executes.lock().await.clear();
        self.recorded_verify_and_pins.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Arc<RwLock<Channel>>,
    renew_session_lease_calls: Arc<AtomicUsize>,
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
        self.renew_session_lease_calls.fetch_add(1, Ordering::SeqCst);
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
    unimplemented_verify_and_pin: Arc<AtomicBool>,
    prepare_action_calls: Arc<AtomicUsize>,
    get_action_result_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_verify_and_pins: Arc<Mutex<Vec<RecordedVerifyAndPin>>>,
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
        let known_cache_epoch = request.get_ref().known_cache_epoch.clone();
        let digests = request.get_ref().digests.clone();
        if self.unimplemented_verify_and_pin.load(Ordering::SeqCst) {
            self.recorded_verify_and_pins
                .lock()
                .await
                .push(RecordedVerifyAndPin {
                    known_cache_epoch,
                    digests,
                    result: Err(Code::Unimplemented),
                });
            return Err(Status::unimplemented("legacy coordinator"));
        }
        let resp = self
            .client()
            .await
            .verify_and_pin_outputs(forward_request(request))
            .await;
        match &resp {
            Ok(ok) => {
                self.recorded_verify_and_pins
                    .lock()
                    .await
                    .push(RecordedVerifyAndPin {
                        known_cache_epoch,
                        digests,
                        result: Ok(ok.get_ref().clone()),
                    });
            }
            Err(status) => {
                self.recorded_verify_and_pins
                    .lock()
                    .await
                    .push(RecordedVerifyAndPin {
                        known_cache_epoch,
                        digests,
                        result: Err(status.code()),
                    });
            }
        }
        resp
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
        let crate_name = request_crate_name(request.get_ref()).map(ToString::to_string);
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest { crate_name });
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

fn write_three_crate_workspace(root: &Path, tag: &str) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\", \"app_bin\"]\n\n[profile.dev]\nsplit-debuginfo = \"off\"\n",
    );
    write_file(
        &root.join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_a/src/lib.rs"),
        "#[inline(never)]\npub fn base_val() -> u64 {\n    42\n}\n",
    );
    write_file(
        &root.join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &root.join("lib_b/src/lib.rs"),
        "#[inline(never)]\npub fn mid_val() -> u64 {\n    lib_a::base_val() + 58\n}\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_b = { path = \"../lib_b\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        &format!("fn main() {{\n    println!(\"{tag}:{{}}\", lib_b::mid_val());\n}}\n"),
    );
}

async fn run_git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run git {args:?}: {e}"));
    assert_output_ok(&out, &format!("git {args:?}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18b2_clean_rebuild_and_sibling_worktree_zero_rtt_and_trace() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18b2-t1", 4, None);
    coord.wait_for_worker_sysroot_lld_ready("w-m18b2-t1", None).await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone(), false).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;

    let repo_parent = TempDir::new().unwrap();
    let wt1 = repo_parent.path().join("wt1");
    let wt2 = repo_parent.path().join("wt2");
    fs::create_dir_all(&wt1).unwrap();
    write_three_crate_workspace(&wt1, "m18b2-wt");

    run_git(&wt1, &["init"]).await;
    run_git(&wt1, &["config", "user.email", "test@example.com"]).await;
    run_git(&wt1, &["config", "user.name", "Test User"]).await;
    run_git(&wt1, &["add", "."]).await;
    run_git(&wt1, &["commit", "-m", "initial commit"]).await;
    run_git(
        &wt1,
        &["worktree", "add", wt2.to_str().unwrap(), "-b", "wt2"],
    )
    .await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Build 1 in wt1: cold bootstrap populates local_ac.db, verifies VerifyAndPinOutputs(digests=[]),
    // and zero RenewSessionLease race before VerifyAndPinOutputs.
    let out1 = env1
        .shardc_command(&wt1, &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m18b2 t1 build 1 in wt1");
    let app_wt1 = wt1.join("target/shardc/debug/app_bin");
    assert_is_elf64_executable_0755(&app_wt1);
    assert_eq!(run_binary_stdout(&app_wt1).await, "m18b2-wt:100");

    let vaps1 = proxy.recorded_verify_and_pins().await;
    assert_eq!(
        vaps1.len(),
        1,
        "expected exactly 1 VerifyAndPinOutputs on Build 1, got {vaps1:?}"
    );
    assert!(
        vaps1[0].known_cache_epoch.is_empty() && vaps1[0].digests.is_empty(),
        "expected cold bootstrap VerifyAndPinOutputs(known_cache_epoch='', digests=[]), got {:?}",
        vaps1[0]
    );
    assert_eq!(
        proxy.renew_session_lease_calls(),
        0,
        "expected zero RenewSessionLease race before/alongside VerifyAndPinOutputs"
    );

    // Build 2 in wt1 after cargo clean: 0-RTT hits for lib_a/lib_b, 1-RTT direct CAS download for app_bin.
    clean_ws_target(&wt1);
    proxy.clear_observations().await;

    let trace2 = scratch.path().join("trace2.jsonl");
    let mut cmd2 = env1.shardc_command(&wt1, &["--config", cfg_arg, "cargo", "build"]);
    cmd2.env("SHARDC_TRACE_FILE", &trace2);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m18b2 t1 build 2 in wt1");
    assert_is_elf64_executable_0755(&app_wt1);
    assert_eq!(run_binary_stdout(&app_wt1).await, "m18b2-wt:100");

    let vaps2 = proxy.recorded_verify_and_pins().await;
    assert_eq!(
        vaps2.len(),
        1,
        "expected exactly 1 VerifyAndPinOutputs on Build 2, got {vaps2:?}"
    );
    assert!(
        !vaps2[0].digests.is_empty(),
        "expected non-empty digests in Build 2 VerifyAndPinOutputs; vaps1={vaps1:?}, vaps2={vaps2:?}"
    );
    assert_eq!(proxy.prepare_action_calls(), 0, "Build 2 must have 0 PrepareAction calls");
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 2 must have 0 GetActionResult calls"
    );
    let execs2 = proxy.recorded_executes.lock().await.clone();
    assert_eq!(
        proxy.execute_calls(),
        0,
        "Build 2 must have 0 Execute calls; execs2={execs2:?}, vaps={:?}, trace2={}",
        proxy.recorded_verify_and_pins().await,
        fs::read_to_string(&trace2).unwrap_or_default()
    );

    let recs2 = parse_trace_jsonl(&trace2);
    for crate_name in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs2, crate_name);
        assert_eq!(rec.outcome, "remote_hit", "{crate_name} trace: {rec:?}");
        assert!(rec.local_ac_hit, "expected local_ac_hit=true for {crate_name}: {rec:?}");
        assert_eq!(rec.ac_lookup_ms, 0, "expected ac_lookup_ms=0 for {crate_name}: {rec:?}");
        assert_eq!(rec.download_ms, 0, "expected download_ms=0 for {crate_name}: {rec:?}");
        assert_eq!(
            rec.bytes_downloaded, 0,
            "expected bytes_downloaded=0 for {crate_name}: {rec:?}"
        );
    }
    let app_rec2 = find_crate_trace(&recs2, "app_bin");
    assert_eq!(app_rec2.outcome, "remote_hit", "app_bin trace: {app_rec2:?}");
    assert!(app_rec2.local_ac_hit, "expected local_ac_hit=true for app_bin: {app_rec2:?}");
    assert_eq!(app_rec2.ac_lookup_ms, 0, "expected ac_lookup_ms=0 for app_bin: {app_rec2:?}");
    assert!(
        app_rec2.bytes_downloaded > 0,
        "expected 1-RTT CAS download bytes > 0 for app_bin: {app_rec2:?}"
    );

    // Build 3 in wt2 after fresh daemon restart: proves SQLite persistence and shared git-common-dir workspace_key.
    env1.shutdown_daemon().await;
    let env2 = env1.new_with_shared_data_dir();
    proxy.clear_observations().await;

    let trace3 = scratch.path().join("trace3.jsonl");
    let mut cmd3 = env2.shardc_command(&wt2, &["--config", cfg_arg, "cargo", "build"]);
    cmd3.env("SHARDC_TRACE_FILE", &trace3);
    let out3 = cmd3.output().await.unwrap();
    assert_output_ok(&out3, "m18b2 t1 build 3 in sibling wt2");
    let app_wt2 = wt2.join("target/shardc/debug/app_bin");
    assert_is_elf64_executable_0755(&app_wt2);
    assert_eq!(run_binary_stdout(&app_wt2).await, "m18b2-wt:100");

    let vaps3 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps3.len(), 1, "expected 1 VerifyAndPinOutputs on Build 3, got {vaps3:?}");
    assert!(
        !vaps3[0].digests.is_empty(),
        "expected wt2 to pre-pin wt1's digests via shared git-common-dir workspace_key"
    );
    assert_eq!(proxy.prepare_action_calls(), 0, "Build 3 must have 0 PrepareAction calls");
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 3 must have 0 GetActionResult calls"
    );
    assert_eq!(proxy.execute_calls(), 0, "Build 3 must have 0 Execute calls");
    let recs3 = parse_trace_jsonl(&trace3);
    for crate_name in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs3, crate_name);
        assert!(rec.local_ac_hit, "expected wt2 local_ac_hit=true for {crate_name}: {rec:?}");
        assert_eq!(rec.bytes_downloaded, 0);
    }

    // Build 4 using --manifest-path from /tmp against wt2/Cargo.toml.
    clean_ws_target(&wt2);
    proxy.clear_observations().await;

    let wt2_manifest = wt2.join("Cargo.toml");
    let out4 = env2
        .shardc_command(
            Path::new("/tmp"),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--manifest-path",
                wt2_manifest.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out4, "m18b2 t1 build 4 --manifest-path from /tmp");
    assert_is_elf64_executable_0755(&app_wt2);
    assert_eq!(run_binary_stdout(&app_wt2).await, "m18b2-wt:100");
    assert_eq!(proxy.prepare_action_calls(), 0, "Build 4 must have 0 PrepareAction calls");
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 4 must have 0 GetActionResult calls"
    );
    assert_eq!(proxy.execute_calls(), 0, "Build 4 must have 0 Execute calls");

    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18b2_non_thin_target_skips_prepare_action_and_raw_rustc_wrapper_stays_on_1rtt() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18b2-t2", 4, None);
    coord.wait_for_worker_sysroot_lld_ready("w-m18b2-t2", None).await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone(), false).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_three_crate_workspace(ws.path(), "m18b2-nonthin");

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = false\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Ensure Cargo.lock exists before Build 1 so resolve_workspace_key is stable across Build 1 & Build 2.
    let lock_out = Command::new("cargo")
        .current_dir(ws.path())
        .arg("generate-lockfile")
        .env("PATH", path_without_shardc_shims())
        .env("CARGO_HOME", &env.cargo_home)
        .output()
        .await
        .unwrap();
    assert_output_ok(&lock_out, "cargo generate-lockfile");

    // Build 1 with thin_target = false populates local_ac.db.
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_THIN_TARGET", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m18b2 t2 build 1 thin_target=false");
    let app_bin = ws.path().join("target/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-nonthin:100");

    // Clean + Build 2 with thin_target = false: 0 PrepareAction, 0 GetActionResult, 0 Execute
    // (direct 1-RTT CAS downloads of .rlibs).
    clean_ws_target(ws.path());
    proxy.clear_observations().await;

    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_THIN_TARGET", "0")
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "m18b2 t2 build 2 thin_target=false");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-nonthin:100");

    assert_eq!(proxy.prepare_action_calls(), 0, "Build 2 must have 0 PrepareAction calls");
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 2 must have 0 GetActionResult calls"
    );
    let execs2 = proxy.recorded_executes.lock().await.clone();
    assert_eq!(
        proxy.execute_calls(),
        0,
        "Build 2 must have 0 Execute calls; execs2={execs2:?}, vaps={:?}, trace2={}",
        proxy.recorded_verify_and_pins().await,
        fs::read_to_string(&trace2).unwrap_or_default()
    );

    let recs2 = parse_trace_jsonl(&trace2);
    for crate_name in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs2, crate_name);
        assert_eq!(rec.outcome, "remote_hit", "{crate_name} trace: {rec:?}");
        assert!(rec.local_ac_hit, "expected local_ac_hit=true for {crate_name}: {rec:?}");
        assert_eq!(rec.ac_lookup_ms, 0, "expected ac_lookup_ms=0 for {crate_name}: {rec:?}");
        assert!(
            rec.bytes_downloaded > 0,
            "expected direct CAS download bytes > 0 for thin_target=false {crate_name}: {rec:?}"
        );
    }

    // Raw RUSTC_WRAPPER=shardc cargo build with spoofed SHARDC_BUILD_ID=fake-id:
    // VerifyAndPinOutputs is NOT called and crates stay on 1-RTT M18a Execute (fail-closed D8).
    proxy.clear_observations().await;
    let raw_target = scratch.path().join("target_raw");
    let raw_trace = scratch.path().join("trace_raw.jsonl");
    let out_raw = env
        .raw_cargo_command(ws.path(), &cfg_path, &["build"])
        .env("CARGO_TARGET_DIR", &raw_target)
        .env("SHARDC_THIN_TARGET", "0")
        .env("SHARDC_BUILD_ID", "fake-id")
        .env("SHARDC_TRACE_FILE", &raw_trace)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_raw, "m18b2 t2 raw RUSTC_WRAPPER=shardc");

    let raw_app = raw_target.join("debug/app_bin");
    assert_is_elf64_executable_0755(&raw_app);
    assert_eq!(run_binary_stdout(&raw_app).await, "m18b2-nonthin:100");

    assert!(
        proxy.recorded_verify_and_pins().await.is_empty(),
        "raw RUSTC_WRAPPER must NOT call VerifyAndPinOutputs"
    );
    assert_eq!(
        proxy.prepare_action_calls(),
        0,
        "raw RUSTC_WRAPPER must stay on 1-RTT M18a Execute (0 PrepareAction)"
    );
    assert!(
        proxy.execute_calls() >= 2,
        "expected >= 2 1-RTT Execute calls for raw RUSTC_WRAPPER, got {}",
        proxy.execute_calls()
    );
    let recs_raw = parse_trace_jsonl(&raw_trace);
    for crate_name in ["lib_a", "lib_b", "app_bin"] {
        let rec = find_crate_trace(&recs_raw, crate_name);
        assert!(
            !rec.local_ac_hit,
            "spoofed SHARDC_BUILD_ID under raw RUSTC_WRAPPER must NOT hit local_ac: {rec:?}"
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18b2_purge_tenant_cache_eviction_unpinned_suspension_and_binary_cap() {
    let coord_dir = TempDir::new().unwrap();
    let coord1 = TestCoordinator::start_at_dir(coord_dir.path(), |cfg| {
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.max_cached_binary_bytes = 64 * 1024 * 1024;
    })
    .await;

    let store = coord1.state.auth_store.as_ref().unwrap();
    let admin_secret = store
        .create_token(CreateTokenParams {
            role: AuthRole::Admin,
            tenant_id: None,
            allowed_pools: Vec::new(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "admin".to_string(),
        })
        .unwrap()
        .plaintext_token;
    let worker_secret = store
        .create_token(CreateTokenParams {
            role: AuthRole::Worker,
            tenant_id: None,
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "worker".to_string(),
        })
        .unwrap()
        .plaintext_token;
    let tenant_secret = store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("tenant_a".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::starter()),
            expires_at_unix_secs: None,
            label: "tenant-a".to_string(),
        })
        .unwrap()
        .plaintext_token;

    let worker1 = RealWorkerHandle::spawn(
        &coord1.coord_url,
        "w-m18b2-t3-1",
        4,
        Some(worker_secret.clone()),
    );
    coord1
        .wait_for_worker_sysroot_lld_ready("w-m18b2-t3-1", Some(&admin_secret))
        .await;

    let proxy = ClientGrpcProxy::start(coord1.channel.clone(), false).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_three_crate_workspace(ws.path(), "m18b2-mt");

    let scratch = TempDir::new().unwrap();
    let token_file = scratch.path().join("tenant_a.token");
    fs::write(&token_file, tenant_secret.as_str()).unwrap();
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\n",
            proxy.proxy_url,
            token_file.display()
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();
    let app_bin = ws.path().join("target/shardc/debug/app_bin");

    // Ensure Cargo.lock exists before Build 1 so workspace_key is consistently lock:...
    let lock_out = Command::new("cargo")
        .current_dir(ws.path())
        .arg("generate-lockfile")
        .env("PATH", path_without_shardc_shims())
        .env("CARGO_HOME", &env.cargo_home)
        .output()
        .await
        .unwrap();
    assert_output_ok(&lock_out, "t3 cargo generate-lockfile");

    // (a) Cold build + PurgeTenantCache -> epoch_mismatch purges local_ac.db -> Build 3 hits 0 RTT.
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m18b2 t3 build 1 cold");
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");
    let vaps1 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps1.len(), 1);
    let epoch1 = vaps1[0]
        .result
        .as_ref()
        .expect("build 1 verify_and_pin ok")
        .cache_epoch
        .clone();

    let mut admin = coord1.admin_client(&admin_secret);
    admin
        .purge_tenant_cache(PurgeTenantCacheRequest {
            tenant_id: "tenant_a".to_string(),
        })
        .await
        .unwrap();

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "m18b2 t3 build 2 after PurgeTenantCache");
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");
    let vaps2 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps2.len(), 1);
    let vap2 = vaps2[0].result.as_ref().expect("build 2 verify_and_pin ok");
    assert!(
        vap2.epoch_mismatch,
        "expected epoch_mismatch=true after PurgeTenantCache; vaps1={vaps1:?}, vaps2={vaps2:?}"
    );
    assert_ne!(vap2.cache_epoch, epoch1);
    let recs2 = parse_trace_jsonl(&trace2);
    for c in ["lib_a", "lib_b", "app_bin"] {
        assert!(!find_crate_trace(&recs2, c).local_ac_hit);
    }

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace3 = scratch.path().join("trace3.jsonl");
    let out3 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "m18b2 t3 build 3 new epoch 0-RTT");
    assert_eq!(
        proxy.prepare_action_calls(),
        0,
        "Build 3 must have 0 PrepareAction calls; trace3={}",
        fs::read_to_string(&trace3).unwrap_or_default()
    );
    assert_eq!(proxy.execute_calls(), 0);
    let recs3 = parse_trace_jsonl(&trace3);
    for c in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs3, c);
        assert!(rec.local_ac_hit, "expected 0-RTT local_ac_hit for {c}: {rec:?}");
        assert_eq!(rec.bytes_downloaded, 0);
    }

    // (b) CAS eviction (missing_digests): shut down daemon to release pins, evict CAS, rebuild.
    env.shutdown_daemon().await;
    let evicted = coord1
        .state
        .cas
        .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
    assert!(evicted > 0, "expected CAS eviction to remove > 0 blobs");

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace4 = scratch.path().join("trace4.jsonl");
    let out4 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace4)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out4, "m18b2 t3 build 4 after CAS eviction");
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");
    let vaps4 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps4.len(), 1);
    let vap4 = vaps4[0].result.as_ref().expect("build 4 verify_and_pin ok");
    assert!(
        !vap4.missing_digests.is_empty(),
        "expected non-empty missing_digests after CAS eviction: {vap4:?}"
    );
    let recs4 = parse_trace_jsonl(&trace4);
    for c in ["lib_a", "lib_b", "app_bin"] {
        assert!(!find_crate_trace(&recs4, c).local_ac_hit);
    }

    // Build 5 hits 0 RTT again after re-populating CAS & local_ac.db.
    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace5 = scratch.path().join("trace5.jsonl");
    let out5 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace5)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out5, "m18b2 t3 build 5 0-RTT restored");
    assert_eq!(proxy.prepare_action_calls(), 0);
    assert_eq!(proxy.execute_calls(), 0);
    let recs5 = parse_trace_jsonl(&trace5);
    for c in ["lib_a", "lib_b"] {
        assert!(find_crate_trace(&recs5, c).local_ac_hit);
    }

    // (c) unpinned_digests preservation: restart coordinator with session_lease_max_fraction = 0.0.
    env.shutdown_daemon().await;
    worker1.shutdown().await;
    coord1.shutdown().await;

    let coord2 = TestCoordinator::start_at_dir(coord_dir.path(), |cfg| {
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.max_cached_binary_bytes = 64 * 1024 * 1024;
        cfg.coordinator.session_lease_max_fraction = 0.0;
    })
    .await;
    proxy.set_upstream(coord2.channel.clone()).await;
    let worker2 = RealWorkerHandle::spawn(
        &coord2.coord_url,
        "w-m18b2-t3-2",
        4,
        Some(worker_secret.clone()),
    );
    coord2
        .wait_for_worker_sysroot_lld_ready("w-m18b2-t3-2", Some(&admin_secret))
        .await;

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace6 = scratch.path().join("trace6.jsonl");
    let out6 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace6)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out6, "m18b2 t3 build 6 tight session_lease_max_fraction");
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");
    let vaps6 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps6.len(), 1);
    let vap6 = vaps6[0].result.as_ref().expect("build 6 verify_and_pin ok");
    assert!(
        !vap6.unpinned_digests.is_empty(),
        "expected non-empty unpinned_digests with session_lease_max_fraction=0.0: {vap6:?}"
    );
    assert!(
        vap6.missing_digests.is_empty(),
        "expected empty missing_digests when blobs are only unpinned: {vap6:?}"
    );
    assert!(
        proxy.execute_calls() > 0 || proxy.prepare_action_calls() > 0,
        "Gate 6 must fall through to 1-RTT M18a when digests are unpinned"
    );
    let recs6 = parse_trace_jsonl(&trace6);
    for c in ["lib_a", "lib_b", "app_bin"] {
        assert!(!find_crate_trace(&recs6, c).local_ac_hit);
    }

    // Restart coordinator with normal session_lease_max_fraction to prove local_ac.db entries were preserved.
    env.shutdown_daemon().await;
    worker2.shutdown().await;
    coord2.shutdown().await;

    let coord3 = TestCoordinator::start_at_dir(coord_dir.path(), |cfg| {
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.max_cached_binary_bytes = 64 * 1024 * 1024;
    })
    .await;
    proxy.set_upstream(coord3.channel.clone()).await;
    let worker3 = RealWorkerHandle::spawn(
        &coord3.coord_url,
        "w-m18b2-t3-3",
        4,
        Some(worker_secret.clone()),
    );
    coord3
        .wait_for_worker_sysroot_lld_ready("w-m18b2-t3-3", Some(&admin_secret))
        .await;

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace7 = scratch.path().join("trace7.jsonl");
    let out7 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace7)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out7, "m18b2 t3 build 7 preserved local_ac hits");
    assert_eq!(proxy.prepare_action_calls(), 0);
    assert_eq!(proxy.execute_calls(), 0);
    let recs7 = parse_trace_jsonl(&trace7);
    for c in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs7, c);
        assert!(rec.local_ac_hit, "expected preserved 0-RTT hit for {c}: {rec:?}");
        assert_eq!(rec.bytes_downloaded, 0);
    }

    // (d) Tenant suspension & unsuspend.
    let mut admin3 = coord3.admin_client(&admin_secret);
    admin3
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "tenant_a".to_string(),
            suspended: true,
        })
        .await
        .unwrap();

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace8 = scratch.path().join("trace8.jsonl");
    let out8 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace8)
        .output()
        .await
        .unwrap();
    let vaps8 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps8.len(), 1);
    assert_eq!(
        vaps8[0].result,
        Err(Code::PermissionDenied),
        "expected PermissionDenied when tenant_a is suspended"
    );
    if out8.status.success() {
        assert!(
            trace8.exists(),
            "expected trace8 file to exist when build succeeded"
        );
        let recs8 = parse_trace_jsonl(&trace8);
        assert!(
            recs8.iter().all(|r| !r.local_ac_hit && r.outcome != "remote_hit"),
            "suspended tenant must never serve 0-RTT or remote hits: {recs8:?}"
        );
    }

    admin3
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "tenant_a".to_string(),
            suspended: false,
        })
        .await
        .unwrap();

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace9 = scratch.path().join("trace9.jsonl");
    let out9 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace9)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out9, "m18b2 t3 build 9 after unsuspend");
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");
    let vaps9 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps9.len(), 1);
    let vap9 = vaps9[0].result.as_ref().expect("build 9 verify_and_pin ok");
    assert!(
        vap9.lease_created,
        "expected lease_created=true after suspension cleared old lease: {vap9:?}"
    );
    assert_eq!(proxy.execute_calls(), 0);

    // (e) Binary cap refresh (max_cached_binary_bytes = 0) keeping daemon & cache_epoch intact.
    worker3.shutdown().await;
    coord3.shutdown().await;

    let coord4 = TestCoordinator::start_at_dir(coord_dir.path(), |cfg| {
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.max_cached_binary_bytes = 0;
    })
    .await;
    proxy.set_upstream(coord4.channel.clone()).await;
    let worker4 = RealWorkerHandle::spawn(
        &coord4.coord_url,
        "w-m18b2-t3-4",
        4,
        Some(worker_secret),
    );
    coord4
        .wait_for_worker_sysroot_lld_ready("w-m18b2-t3-4", Some(&admin_secret))
        .await;

    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace10 = scratch.path().join("trace10.jsonl");
    let out10 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace10)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out10, "m18b2 t3 build 10 max_cached_binary_bytes=0");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-mt:100");

    let vaps10 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps10.len(), 1);
    let vap10 = vaps10[0].result.as_ref().expect("build 10 verify_and_pin ok");
    assert_eq!(
        vap10.max_cached_binary_bytes, 0,
        "expected VerifyAndPinOutputs to refresh max_cached_binary_bytes=0"
    );

    let recs10 = parse_trace_jsonl(&trace10);
    for c in ["lib_a", "lib_b"] {
        let rec = find_crate_trace(&recs10, c);
        assert!(rec.local_ac_hit, "expected {c} to still hit 0-RTT: {rec:?}");
        assert_eq!(rec.bytes_downloaded, 0);
    }
    let app_rec10 = find_crate_trace(&recs10, "app_bin");
    assert!(
        !app_rec10.local_ac_hit,
        "expected Gate 5 to skip local binary hit when max_cached_binary_bytes=0: {app_rec10:?}"
    );
    assert_eq!(
        app_rec10.outcome, "remote_miss",
        "expected app_bin to compile remotely on fresh worker when max_cached_binary_bytes=0: {app_rec10:?}"
    );
    let execs10 = proxy.recorded_executes.lock().await.clone();
    assert!(
        execs10
            .iter()
            .any(|e| e.crate_name.as_deref() == Some("app_bin")),
        "expected remote Execute for app_bin, got {execs10:?}"
    );

    env.shutdown_daemon().await;
    worker4.shutdown().await;
    coord4.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m18b2_legacy_coordinator_unimplemented_verify_and_pin_degrades_cleanly() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m18b2-t4", 4, None);
    coord.wait_for_worker_sysroot_lld_ready("w-m18b2-t4", None).await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone(), true).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_three_crate_workspace(ws.path(), "m18b2-legacy");

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Build 1: VerifyAndPinOutputs returns UNIMPLEMENTED -> degrades cleanly to 1-RTT M18a.
    let trace1 = scratch.path().join("trace1.jsonl");
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m18b2 t4 cold build against legacy coordinator");
    let app_bin = ws.path().join("target/shardc/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-legacy:100");

    let vaps1 = proxy.recorded_verify_and_pins().await;
    assert_eq!(vaps1.len(), 1);
    assert_eq!(vaps1[0].result, Err(Code::Unimplemented));
    assert!(proxy.execute_calls() >= 3);

    // Build 2 after cargo clean on same channel: VerifyAndPinOutputs is NOT retried on same channel gen,
    // and warm rebuild succeeds cleanly on remote AC without stalls or errors.
    clean_ws_target(ws.path());
    proxy.clear_observations().await;
    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "m18b2 t4 warm build against legacy coordinator");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m18b2-legacy:100");

    assert!(
        proxy.recorded_verify_and_pins().await.is_empty(),
        "VerifyAndPinOutputs must NOT be retried on same channel generation after UNIMPLEMENTED"
    );
    let recs2 = parse_trace_jsonl(&trace2);
    for c in ["lib_a", "lib_b", "app_bin"] {
        let rec = find_crate_trace(&recs2, c);
        assert_eq!(rec.outcome, "remote_hit", "{c} trace: {rec:?}");
        assert!(!rec.local_ac_hit, "{c} must not mark local_ac_hit against legacy coordinator");
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
