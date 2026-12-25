#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent,
    ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, ToolchainInfo, UploadBlobLiveAck,
    UploadBlobResponse, VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerRegister,
    WorkerSummary, WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::stub::{read_exec_stub_file, read_stub_file};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::version::CLIENT_VERSION_HEADER;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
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
    "SHARDC_WORKER_JOB_TIMEOUT_SECS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_BINARIES",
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

async fn resolve_wasm32_toolchain() -> Option<String> {
    let list_out = Command::new("rustup")
        .args(["toolchain", "list"])
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output()
        .await
        .ok()?;
    if !list_out.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&list_out.stdout);
    let mut candidates: Vec<(String, bool)> = stdout
        .lines()
        .filter(|line| !line.contains("no installed toolchains"))
        .filter_map(|line| {
            let name = line.split_whitespace().next()?.to_string();
            let preferred = line.contains("(active") || line.contains("(default");
            Some((name, preferred))
        })
        .collect();
    candidates.sort_by_key(|(_, preferred)| !*preferred);

    for (tc_name, _) in candidates {
        let Ok(which_out) = Command::new("rustup")
            .args(["which", "--toolchain", &tc_name, "rustc"])
            .env("RUSTUP_AUTO_INSTALL", "0")
            .output()
            .await
        else {
            continue;
        };
        if !which_out.status.success() {
            continue;
        }
        let rustc_bin = String::from_utf8_lossy(&which_out.stdout).trim().to_string();
        if rustc_bin.is_empty() {
            continue;
        }
        let Ok(sysroot_out) = Command::new(&rustc_bin)
            .args(["--print", "sysroot"])
            .output()
            .await
        else {
            continue;
        };
        if !sysroot_out.status.success() {
            continue;
        }
        let sysroot = String::from_utf8_lossy(&sysroot_out.stdout).trim().to_string();
        if sysroot.is_empty() {
            continue;
        }
        if Path::new(&sysroot)
            .join("lib/rustlib/wasm32-unknown-unknown/lib")
            .is_dir()
        {
            return Some(tc_name);
        }
    }
    None
}

async fn require_or_skip_wasm32_toolchain() -> Option<String> {
    if let Some(tc) = resolve_wasm32_toolchain().await {
        return Some(tc);
    }
    if std::env::var("SHARDC_REQUIRE_WASM32_E2E").ok().as_deref() == Some("1") {
        panic!(
            "SHARDC_REQUIRE_WASM32_E2E=1 is set, but no installed rustup toolchain has wasm32-unknown-unknown stdlib"
        );
    }
    eprintln!(
        "skipping wasm32 E2E test: no installed rustup toolchain has wasm32-unknown-unknown stdlib"
    );
    None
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

    async fn active_rustc_commit(&self) -> String {
        let mut cmd = Command::new("rustc");
        cmd.arg("-vV").env("PATH", path_without_shardc_shims());
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "rustc -vV");
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .find_map(|l| l.strip_prefix("commit-hash:"))
            .map(|s| s.trim().to_string())
            .expect("rustc -vV missing commit-hash")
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

    async fn wait_for_worker_wasm32_ready(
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
                && w.supports_self_contained_linking
                && w.toolchains
                    .iter()
                    .any(|tc| tc.target_triples.iter().any(|t| t == "wasm32-unknown-unknown"))
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} wasm32 self-contained readiness; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_worker_matching(
        &self,
        worker_id: &str,
        predicate: impl Fn(&WorkerSummary) -> bool,
    ) -> WorkerSummary {
        let mut client = self.exec_client(None);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && predicate(w)
            {
                return w.clone();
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
        use std::os::unix::fs::PermissionsExt;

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

fn assert_is_wasm_module(path: &Path) -> Vec<u8> {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > 8,
        "expected real .wasm module (> 8 bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_exec_stub_file(path)
            .unwrap_or_else(|e| panic!("read_exec_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real .wasm module, NOT SHARDC_EXEC_STUB_V1 stub at {}",
        path.display()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real .wasm module, NOT MRSTUB01 stub at {}",
        path.display()
    );
    let bytes =
        fs::read(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()));
    assert_eq!(
        &bytes[..4],
        b"\x00asm",
        "expected WebAssembly magic \\0asm at {}, got {:?}",
        path.display(),
        &bytes[..4.min(bytes.len())]
    );
    bytes
}

fn write_wasm_bin_and_cdylib_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep_lib\", \"wasm_bin\", \"wasm_cdylib\"]\n",
    );
    write_file(
        &root.join("dep_lib/Cargo.toml"),
        "[package]\nname = \"dep_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("dep_lib/src/lib.rs"),
        "#[inline(never)]\npub fn add_numbers(a: i32, b: i32) -> i32 {\n    a.wrapping_add(b)\n}\n",
    );
    write_file(
        &root.join("wasm_bin/Cargo.toml"),
        "[package]\nname = \"wasm_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"wasm_bin\"\npath = \"src/main.rs\"\n\n[dependencies]\ndep_lib = { path = \"../dep_lib\" }\n",
    );
    write_file(
        &root.join("wasm_bin/src/main.rs"),
        "fn main() {\n    let sum = dep_lib::add_numbers(19, 23);\n    std::hint::black_box(sum);\n}\n",
    );
    write_file(
        &root.join("wasm_cdylib/Cargo.toml"),
        "[package]\nname = \"wasm_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nname = \"wasm_cdylib\"\ncrate-type = [\"cdylib\"]\n\n[dependencies]\ndep_lib = { path = \"../dep_lib\" }\n",
    );
    write_file(
        &root.join("wasm_cdylib/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn add_from_wasm_cdylib(a: i32, b: i32) -> i32 {\n    dep_lib::add_numbers(a, b)\n}\n",
    );
}

fn write_wasm_bin_crate(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"wasm_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"wasm_bin\"\npath = \"src/main.rs\"\n",
    );
    write_file(
        &root.join("src/main.rs"),
        "fn main() {\n    std::hint::black_box(42_i32);\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm32_bin_and_cdylib_remote_link_caches_and_never_emits_exec_stub() {
    let Some(tc_name) = require_or_skip_wasm32_toolchain().await else {
        return;
    };

    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-wasm32-t1", 4);
    coord
        .wait_for_worker_wasm32_ready("w-wasm32-t1", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(Some(tc_name));

    let ws = TempDir::new().unwrap();
    write_wasm_bin_and_cdylib_workspace(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\nthin_binaries = \"all\"\ncache_linked_binaries = true\ncgu_sharding = false\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_dir = ws.path().join("target/shardc/wasm32-unknown-unknown/debug");
    let bin_wasm_path = out_dir.join("wasm_bin.wasm");
    let cdylib_wasm_path = out_dir.join("wasm_cdylib.wasm");

    // Run 1 (cold): remote_miss via self_contained, valid \0asm outputs (never exec stubs).
    let trace1 = scratch.path().join("trace1.jsonl");
    let out1 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target",
                "wasm32-unknown-unknown",
            ],
        )
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "wasm32 build 1 (cold)");

    let bin_bytes_1 = assert_is_wasm_module(&bin_wasm_path);
    let cdylib_bytes_1 = assert_is_wasm_module(&cdylib_wasm_path);

    let recs1 = parse_trace_jsonl(&trace1);
    let bin_rec1 = find_crate_trace(&recs1, "wasm_bin");
    let cdylib_rec1 = find_crate_trace(&recs1, "wasm_cdylib");
    assert_eq!(bin_rec1.outcome, "remote_miss", "wasm_bin run 1: {bin_rec1:?}");
    assert_eq!(
        bin_rec1.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_bin run 1: {bin_rec1:?}"
    );
    assert_eq!(
        cdylib_rec1.outcome, "remote_miss",
        "wasm_cdylib run 1: {cdylib_rec1:?}"
    );
    assert_eq!(
        cdylib_rec1.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_cdylib run 1: {cdylib_rec1:?}"
    );

    // Run 2 (wipe target/, keep daemon + local AC): remote_hit with local_ac_hit == true.
    clean_ws_target(ws.path());
    proxy.clear_observations();

    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target",
                "wasm32-unknown-unknown",
            ],
        )
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "wasm32 build 2 (local AC)");

    assert_eq!(proxy.prepare_action_calls(), 0, "Build 2 must have 0 PrepareAction calls");
    assert_eq!(
        proxy.get_action_result_calls(),
        0,
        "Build 2 must have 0 GetActionResult calls"
    );
    assert_eq!(proxy.execute_calls(), 0, "Build 2 must have 0 Execute calls");

    let bin_bytes_2 = assert_is_wasm_module(&bin_wasm_path);
    let cdylib_bytes_2 = assert_is_wasm_module(&cdylib_wasm_path);
    assert_eq!(bin_bytes_2, bin_bytes_1, "wasm_bin.wasm must be byte-identical on local AC hit");
    assert_eq!(
        cdylib_bytes_2, cdylib_bytes_1,
        "wasm_cdylib.wasm must be byte-identical on local AC hit"
    );

    let recs2 = parse_trace_jsonl(&trace2);
    let bin_rec2 = find_crate_trace(&recs2, "wasm_bin");
    let cdylib_rec2 = find_crate_trace(&recs2, "wasm_cdylib");
    assert_eq!(bin_rec2.outcome, "remote_hit", "wasm_bin run 2: {bin_rec2:?}");
    assert!(bin_rec2.local_ac_hit, "wasm_bin run 2 local_ac_hit: {bin_rec2:?}");
    assert_eq!(
        bin_rec2.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_bin run 2: {bin_rec2:?}"
    );
    assert_eq!(
        cdylib_rec2.outcome, "remote_hit",
        "wasm_cdylib run 2: {cdylib_rec2:?}"
    );
    assert!(
        cdylib_rec2.local_ac_hit,
        "wasm_cdylib run 2 local_ac_hit: {cdylib_rec2:?}"
    );
    assert_eq!(
        cdylib_rec2.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_cdylib run 2: {cdylib_rec2:?}"
    );

    // Run 3 (wipe target/, SHARDC_CLIENT_LOCAL_AC_ENABLED=0): coordinator Action Cache hit.
    clean_ws_target(ws.path());
    proxy.clear_observations();
    let st_before = coord.status().await;

    let trace3 = scratch.path().join("trace3.jsonl");
    let out3 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target",
                "wasm32-unknown-unknown",
            ],
        )
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "wasm32 build 3 (coordinator AC)");
    let st_after = coord.status().await;

    assert!(
        proxy.prepare_action_calls() + proxy.get_action_result_calls() + proxy.execute_calls()
            > 0,
        "Build 3 must contact Coordinator"
    );
    assert!(
        st_after.action_cache_hits >= st_before.action_cache_hits + 3,
        "expected >= 3 Coordinator AC hits on Build 3 (before={}, after={})",
        st_before.action_cache_hits,
        st_after.action_cache_hits
    );
    assert_eq!(
        st_after.action_cache_misses, st_before.action_cache_misses,
        "expected 0 new Coordinator AC misses on Build 3"
    );

    let bin_bytes_3 = assert_is_wasm_module(&bin_wasm_path);
    let cdylib_bytes_3 = assert_is_wasm_module(&cdylib_wasm_path);
    assert_eq!(
        bin_bytes_3, bin_bytes_1,
        "wasm_bin.wasm must be byte-identical on coordinator AC hit"
    );
    assert_eq!(
        cdylib_bytes_3, cdylib_bytes_1,
        "wasm_cdylib.wasm must be byte-identical on coordinator AC hit"
    );

    let recs3 = parse_trace_jsonl(&trace3);
    let bin_rec3 = find_crate_trace(&recs3, "wasm_bin");
    let cdylib_rec3 = find_crate_trace(&recs3, "wasm_cdylib");
    assert_eq!(bin_rec3.outcome, "remote_hit", "wasm_bin run 3: {bin_rec3:?}");
    assert!(
        !bin_rec3.local_ac_hit,
        "wasm_bin run 3 local_ac_hit=false: {bin_rec3:?}"
    );
    assert!(
        bin_rec3.from_action_cache,
        "wasm_bin run 3 from_action_cache=true: {bin_rec3:?}"
    );
    assert_eq!(
        bin_rec3.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_bin run 3: {bin_rec3:?}"
    );
    assert_eq!(
        cdylib_rec3.outcome, "remote_hit",
        "wasm_cdylib run 3: {cdylib_rec3:?}"
    );
    assert!(
        !cdylib_rec3.local_ac_hit,
        "wasm_cdylib run 3 local_ac_hit=false: {cdylib_rec3:?}"
    );
    assert!(
        cdylib_rec3.from_action_cache,
        "wasm_cdylib run 3 from_action_cache=true: {cdylib_rec3:?}"
    );
    assert_eq!(
        cdylib_rec3.link_mode.as_deref(),
        Some("self_contained"),
        "wasm_cdylib run 3: {cdylib_rec3:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm32_link_arg_falls_back_locally() {
    let Some(tc_name) = require_or_skip_wasm32_toolchain().await else {
        return;
    };

    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-wasm32-t2", 4);
    coord
        .wait_for_worker_wasm32_ready("w-wasm32-t2", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(Some(tc_name));

    let ws = TempDir::new().unwrap();
    write_wasm_bin_crate(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\ncgu_sharding = false\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let trace = scratch.path().join("trace.jsonl");
    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target",
                "wasm32-unknown-unknown",
            ],
        )
        .env("RUSTFLAGS", "-C link-arg=-s")
        .env("SHARDC_TRACE_FILE", &trace)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "wasm32 -C link-arg=-s local fallback");
    assert_eq!(
        proxy.execute_calls(),
        0,
        "wasm32 -C link-arg=-s must not execute remotely"
    );

    let bin_wasm_path = ws
        .path()
        .join("target/shardc/wasm32-unknown-unknown/debug/wasm_bin.wasm");
    assert_is_wasm_module(&bin_wasm_path);

    let recs = parse_trace_jsonl(&trace);
    let rec = find_crate_trace(&recs, "wasm_bin");
    assert_eq!(rec.outcome, "local_only", "wasm_bin -C link-arg=-s: {rec:?}");
    assert_eq!(rec.link_mode, None, "wasm_bin -C link-arg=-s: {rec:?}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm32_falls_back_when_worker_lacks_self_contained_capability() {
    let Some(tc_name) = require_or_skip_wasm32_toolchain().await else {
        return;
    };

    let coord = TestCoordinator::start().await;
    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(Some(tc_name));
    let active_commit = env.active_rustc_commit().await;

    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .filter(|tc| tc.commit_hash == active_commit)
        .collect();
    assert!(
        toolchains.iter().any(|tc| tc
            .target_triples
            .iter()
            .any(|t| t == "wasm32-unknown-unknown")),
        "expected discover_toolchains() for commit {active_commit} to include wasm32-unknown-unknown: {toolchains:?}"
    );

    let mut wrk_client = WorkerServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(64);
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: "w-no-self-contained".to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains,
            glibc_version: detect_glibc_version(),
            auto_install_toolchains: false,
            speed_score: 10.0,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: true,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: "default".to_string(),
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            max_job_memory_bytes: 0,
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
            supports_dtlto_split_debuginfo: false,
        })),
    })
    .await
    .unwrap();
    let mut w_in = wrk_client
        .worker_session(ReceiverStream::new(w_rx))
        .await
        .unwrap()
        .into_inner();
    let reg = w_in.message().await.unwrap().unwrap();
    assert!(matches!(
        reg.msg,
        Some(coordinator_to_worker::Msg::Registered(_))
    ));

    let worker_task = tokio::spawn(async move {
        while let Ok(Some(msg)) = w_in.message().await {
            if let Some(coordinator_to_worker::Msg::AssignJob(aj)) = msg.msg {
                panic!(
                    "worker lacking supports_self_contained_linking must not be assigned wasm32 job: {aj:?}"
                );
            }
        }
    });

    coord
        .wait_for_worker_matching("w-no-self-contained", |w| {
            !w.supports_self_contained_linking
                && w.toolchains
                    .iter()
                    .any(|tc| tc.target_triples.iter().any(|t| t == "wasm32-unknown-unknown"))
        })
        .await;

    let ws = TempDir::new().unwrap();
    write_wasm_bin_crate(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\ncgu_sharding = false\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let trace = scratch.path().join("trace.jsonl");
    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target",
                "wasm32-unknown-unknown",
            ],
        )
        .env("SHARDC_TRACE_FILE", &trace)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "wasm32 fallback when worker lacks self_contained capability");
    assert_eq!(
        proxy.execute_calls(),
        0,
        "must not execute remotely when no worker supports self_contained linking"
    );

    let bin_wasm_path = ws
        .path()
        .join("target/shardc/wasm32-unknown-unknown/debug/wasm_bin.wasm");
    assert_is_wasm_module(&bin_wasm_path);

    let recs = parse_trace_jsonl(&trace);
    let rec = find_crate_trace(&recs, "wasm_bin");
    assert_eq!(
        rec.outcome, "local_fallback",
        "wasm_bin no_compatible_link_worker: {rec:?}"
    );
    assert_eq!(
        rec.fallback_reason.as_deref(),
        Some("no_compatible_link_worker"),
        "wasm_bin no_compatible_link_worker: {rec:?}"
    );
    assert_eq!(rec.link_mode, None, "wasm_bin no_compatible_link_worker: {rec:?}");

    env.shutdown_daemon().await;
    drop(w_tx);
    worker_task.abort();
    coord.shutdown().await;
}
