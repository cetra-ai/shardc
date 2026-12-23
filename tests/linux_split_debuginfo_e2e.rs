#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use shardc::cas::CasBlobKey;
use shardc::client::daemon::DaemonRequest;
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::dtlto_service_client::DtltoServiceClient;
use shardc::proto::dtlto_service_server::{DtltoService, DtltoServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, ConfirmDtltoOutputUploadRequest, ConfirmDtltoOutputUploadResponse,
    ConfirmRlibSplitUploadRequest, ConfirmRlibSplitUploadResponse, CoordinatorToWorker,
    DownloadBlobRequest, DtltoTransientChunk, DtltoTransientUploadResponse, ExecuteEvent,
    ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetActionResultRequest, GetActionResultResponse,
    GetCObjectResultRequest, GetCObjectResultResponse, GetClusterStatusRequest,
    LookupRlibSplitCacheRequest, LookupRlibSplitCacheResponse, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, RequestDtltoOutputUploadUrlRequest,
    RequestDtltoOutputUploadUrlResponse, RequestRlibSplitUploadPlanRequest,
    RequestRlibSplitUploadPlanResponse, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinJobDwoOutputsRequest, VerifyAndPinJobDwoOutputsResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::stub::STUB_FILE_LEN;
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::version::CLIENT_VERSION_HEADER;
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::{DiscoveredDtltoClang, discover_dtlto_clang_backends};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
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
    "SHARDC_THINLTO_LEADER",
    "SHARDC_THINLTO_SCOPE",
    "SHARDC_THINLTO_CODEGEN_UNITS",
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
}

type AuthedChannel = InterceptedService<Channel, BearerAuthInterceptor>;

struct DtltoHostPair {
    toolchain: DiscoveredToolchain,
    rustup_name: String,
    llvm_major: u32,
    bwrap_bin: PathBuf,
}

fn parse_llvm_major(llvm_version: &str) -> Option<u32> {
    llvm_version.split('.').next()?.parse::<u32>().ok()
}

fn discover_dtlto_host_pair() -> Option<DtltoHostPair> {
    let bwrap_bin = match probe_bwrap_sandbox(None) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("linux_split_debuginfo_e2e: bwrap unavailable, skipping DTLTO test: {e}");
            return None;
        }
    };
    let clangs = discover_dtlto_clang_backends();
    if clangs.is_empty() {
        eprintln!("linux_split_debuginfo_e2e: no clang-22+ DTLTO backend found, skipping DTLTO test");
        return None;
    }
    let toolchains = discover_toolchains();
    let mut candidates: Vec<(DiscoveredToolchain, String, u32, DiscoveredDtltoClang)> = Vec::new();
    for tc in toolchains {
        if !tc.info.supports_dtlto_leader || !tc.info.supports_bundled_rust_lld {
            continue;
        }
        let Some(ref rustup_name) = tc.rustup_toolchain_name else {
            continue;
        };
        let Some(major) = parse_llvm_major(&tc.info.llvm_version) else {
            continue;
        };
        if major < 22 {
            continue;
        }
        if let Some(clang) = clangs.iter().find(|c| {
            c.info.llvm_major == major
                && c.info
                    .supported_targets
                    .iter()
                    .any(|t| t == &tc.info.host_triple)
        }) {
            candidates.push((tc.clone(), rustup_name.clone(), major, clang.clone()));
        }
    }
    candidates.sort_by(|a, b| b.0.info.rustc_release.cmp(&a.0.info.rustc_release));
    let Some((toolchain, rustup_name, llvm_major, clang)) = candidates.into_iter().next() else {
        eprintln!(
            "linux_split_debuginfo_e2e: no matching (supports_dtlto_leader rustup toolchain, clang-<major>) pair found, skipping DTLTO test"
        );
        return None;
    };
    eprintln!(
        "linux_split_debuginfo_e2e: using rustup toolchain {:?} (rustc {}, LLVM {}, clang {} at {})",
        rustup_name,
        toolchain.info.rustc_release,
        toolchain.info.llvm_version,
        clang.info.llvm_major,
        clang.clang_bin.display(),
    );
    Some(DtltoHostPair {
        toolchain,
        rustup_name,
        llvm_major,
        bwrap_bin,
    })
}

struct TestCoordinator {
    _owned_dir: TempDir,
    state: Arc<CoordinatorState>,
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
            state,
            coord_url,
            channel,
            coord_task: Some(coord_task),
        }
    }

    async fn wait_for_dtlto_role_workers(
        &self,
        leader_id: &str,
        peer_id: &str,
        peer_supports_split: &AtomicBool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self
                .state
                .cluster_status(None)
                .expect("cluster_status failed");
            let leader_ready = st.workers.iter().any(|w| {
                w.worker_id == leader_id
                    && w.supports_tree_bundles
                    && w.toolchains.iter().any(|tc| tc.supports_dtlto_leader)
            });
            let peer_ready = st
                .workers
                .iter()
                .any(|w| w.worker_id == peer_id && !w.dtlto_clang_backends.is_empty())
                && peer_supports_split.load(Ordering::Acquire);
            if leader_ready && peer_ready {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for DTLTO role workers ({leader_id}, {peer_id}); last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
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

    fn spawn_linux_ns(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        bwrap_path: PathBuf,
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
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        worker_cfg.worker.bwrap_path = Some(bwrap_path);
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.drain_timeout_secs = 15;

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
    observed_execute_args: Arc<Mutex<Vec<Vec<String>>>>,
    client_downloaded_digests: Arc<Mutex<Vec<String>>>,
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
        let observed_execute_args = Arc::new(Mutex::new(Vec::new()));
        let client_downloaded_digests = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: Arc::clone(&upstream),
            downloaded_digests: Arc::clone(&client_downloaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: Arc::clone(&upstream),
            observed_execute_args: Arc::clone(&observed_execute_args),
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
            observed_execute_args,
            client_downloaded_digests,
            task,
        }
    }

    fn take_observed_execute_args(&self) -> Vec<Vec<String>> {
        std::mem::take(&mut self.observed_execute_args.lock().unwrap())
    }

    fn take_client_downloaded_digests(&self) -> Vec<String> {
        std::mem::take(&mut self.client_downloaded_digests.lock().unwrap())
    }
}

struct ProxyCasService {
    upstream: Arc<RwLock<Channel>>,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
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
        let (metadata, _ext, mut stream) = request.into_parts();
        let mut chunks = Vec::new();
        while let Some(chunk) = stream.message().await? {
            chunks.push(chunk);
        }
        let mut out = Request::new(tokio_stream::iter(chunks));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().await.upload_blob(out).await
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let (metadata, _ext, mut stream) = request.into_parts();
        let mut chunks = Vec::new();
        while let Some(chunk) = stream.message().await? {
            chunks.push(chunk);
        }
        let mut out = Request::new(tokio_stream::iter(chunks));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().await.batch_upload_blobs(out).await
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
        self.downloaded_digests
            .lock()
            .unwrap()
            .push(request.get_ref().digest.clone());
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

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        self.downloaded_digests
            .lock()
            .unwrap()
            .extend(request.get_ref().digests.iter().cloned());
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
    observed_execute_args: Arc<Mutex<Vec<Vec<String>>>>,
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
        self.client()
            .await
            .get_action_result(forward_request(request))
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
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
        self.observed_execute_args
            .lock()
            .unwrap()
            .push(request.get_ref().normalized_args.clone());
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

fn write_split_debuginfo_workspace(root: &Path, split_debuginfo: &str, tag: &str) {
    write_file(
        &root.join("Cargo.toml"),
        &format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\"math_lib\", \"app_bin\"]\n\n[profile.dev]\ndebug = \"line-tables-only\"\nsplit-debuginfo = \"{split_debuginfo}\"\n"
        ),
    );
    write_file(
        &root.join("math_lib/Cargo.toml"),
        "[package]\nname = \"math_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("math_lib/src/lib.rs"),
        &format!(
            "#[inline(never)]\npub fn compute(a: i32, b: i32) -> i32 {{\n    a * 2 + b\n}}\n\npub fn label() -> &'static str {{\n    \"{tag}\"\n}}\n"
        ),
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmath_lib = { path = \"../math_lib\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() {\n    println!(\"{}:{}\", math_lib::label(), math_lib::compute(10, 22));\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_split_debuginfo_unpacked_and_packed_build_and_cache_remotely() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-split-dbg-t1", 4);
    coord
        .wait_for_worker_sysroot_lld_ready("w-split-dbg-t1", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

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

    for mode in ["unpacked", "packed"] {
        let ws = TempDir::new().unwrap();
        let tag = format!("mode-{mode}");
        write_split_debuginfo_workspace(ws.path(), mode, &tag);
        env.generate_lockfile(ws.path()).await;

        let bin_path = ws.path().join("target/shardc/debug/app_bin");

        // Build 1 (cold): remote compilation + remote link with split-debuginfo normalized to off.
        let _ = proxy.take_observed_execute_args();
        let trace1 = scratch.path().join(format!("trace-{mode}-1.jsonl"));
        let out1 = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
            .env("SHARDC_TRACE_FILE", &trace1)
            .output()
            .await
            .unwrap();
        assert_output_ok(&out1, &format!("split-debuginfo={mode} build 1 (cold)"));

        assert_is_elf64_executable_0755(&bin_path);
        assert_eq!(run_binary_stdout(&bin_path).await, format!("{tag}:42"));

        let recs1 = parse_trace_jsonl(&trace1);
        for rec in &recs1 {
            assert_ne!(
                rec.fallback_reason.as_deref(),
                Some("unsupported_split_debuginfo"),
                "unexpected unsupported_split_debuginfo fallback for {mode}: {rec:?}"
            );
        }
        let lib_rec1 = find_crate_trace(&recs1, "math_lib");
        let bin_rec1 = find_crate_trace(&recs1, "app_bin");
        assert_eq!(
            lib_rec1.outcome, "remote_miss",
            "math_lib build 1 ({mode}) trace: {lib_rec1:?}"
        );
        assert_eq!(
            bin_rec1.outcome, "remote_miss",
            "app_bin build 1 ({mode}) trace: {bin_rec1:?}"
        );
        assert_eq!(
            bin_rec1.link_mode.as_deref(),
            Some("client_virtual_sysroot"),
            "app_bin build 1 ({mode}) link_mode: {bin_rec1:?}"
        );

        let exec_args = proxy.take_observed_execute_args();
        assert_eq!(
            exec_args.len(),
            2,
            "expected 2 Execute calls (math_lib + app_bin) for {mode}, got {}",
            exec_args.len()
        );
        for args in &exec_args {
            if mode == "packed" {
                assert!(
                    !args.iter().any(|a| a.contains(mode)),
                    "expected {mode} stripped from ExecuteRequest.normalized_args: {args:?}"
                );
                let off_pos = args
                    .windows(2)
                    .position(|w| w[0] == "-C" && w[1] == "split-debuginfo=off");
                assert!(
                    off_pos.is_some(),
                    "expected `-C split-debuginfo=off` in ExecuteRequest.normalized_args for {mode}: {args:?}"
                );
            } else {
                let has_unpacked = args
                    .windows(2)
                    .any(|w| w[0] == "-C" && w[1] == "split-debuginfo=unpacked")
                    || args.iter().any(|a| {
                        a == "-Csplit-debuginfo=unpacked" || a == "--codegen=split-debuginfo=unpacked"
                    });
                assert!(
                    has_unpacked,
                    "expected `-C split-debuginfo=unpacked` preserved in ExecuteRequest.normalized_args: {args:?}"
                );
                let expected_emit_remap = format!(
                    "/__shardc__/emit={}",
                    ws.path().join("target/shardc/debug/deps").display()
                );
                let has_emit_remap = args
                    .windows(2)
                    .any(|w| w[0] == "--remap-path-prefix" && w[1] == expected_emit_remap);
                assert!(
                    has_emit_remap,
                    "expected `--remap-path-prefix {expected_emit_remap}` in ExecuteRequest.normalized_args: {args:?}"
                );
            }
        }
        if mode == "unpacked" {
            let dwo_count = std::fs::read_dir(ws.path().join("target/shardc/debug/deps"))
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("dwo"))
                .count();
            assert!(
                dwo_count > 0,
                "expected at least one .dwo file materialized under target/shardc/debug/deps"
            );
        }

        // Build 2 (clean rebuild, coordinator Action Cache): SHARDC_CLIENT_LOCAL_AC_ENABLED=0
        // verifies the normalized build hits the remote coordinator Action Cache.
        clean_ws_target(ws.path());
        let trace2 = scratch.path().join(format!("trace-{mode}-2.jsonl"));
        let out2 = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
            .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
            .env("SHARDC_TRACE_FILE", &trace2)
            .output()
            .await
            .unwrap();
        assert_output_ok(&out2, &format!("split-debuginfo={mode} build 2 (remote AC)"));

        assert_is_elf64_executable_0755(&bin_path);
        assert_eq!(run_binary_stdout(&bin_path).await, format!("{tag}:42"));
        if mode == "unpacked" {
            let dwo_count = std::fs::read_dir(ws.path().join("target/shardc/debug/deps"))
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("dwo"))
                .count();
            assert!(
                dwo_count > 0,
                "expected at least one .dwo file materialized after AC hit under target/shardc/debug/deps"
            );
        }

        let recs2 = parse_trace_jsonl(&trace2);
        let lib_rec2 = find_crate_trace(&recs2, "math_lib");
        let bin_rec2 = find_crate_trace(&recs2, "app_bin");
        assert_eq!(
            lib_rec2.outcome, "remote_hit",
            "math_lib build 2 ({mode}) trace: {lib_rec2:?}"
        );
        assert!(
            lib_rec2.from_action_cache,
            "expected math_lib from_action_cache=true ({mode}): {lib_rec2:?}"
        );
        assert_eq!(
            bin_rec2.outcome, "remote_hit",
            "app_bin build 2 ({mode}) trace: {bin_rec2:?}"
        );
        assert!(
            bin_rec2.from_action_cache,
            "expected app_bin from_action_cache=true ({mode}): {bin_rec2:?}"
        );
    }

    drop(env);
    drop(proxy);
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_split_debuginfo_transparent_default_on_opt_out_and_marker_isolation_e2e() {
    let coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-split-dbg-m4", 4);
    coord
        .wait_for_worker_sysroot_lld_ready("w-split-dbg-m4", None)
        .await;

    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    // 2-crate workspace with ZERO split-debuginfo settings in Cargo.toml or RUSTFLAGS.
    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"math_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("math_lib/Cargo.toml"),
        "[package]\nname = \"math_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("math_lib/src/lib.rs"),
        "#[inline(always)]\npub fn inline_boom() {\n    panic!(\"m4-transparent-boom\");\n}\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmath_lib = { path = \"../math_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    math_lib::inline_boom();\n}\n",
    );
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

    // Case 1: Transparent default-on (zero `-C split-debuginfo` in RUSTFLAGS or Cargo.toml).
    let _ = proxy.take_observed_execute_args();
    let trace1 = scratch.path().join("trace-m4-case1.jsonl");
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "M4 Case 1 transparent default-on cargo build");

    let recs1 = parse_trace_jsonl(&trace1);
    assert_eq!(find_crate_trace(&recs1, "math_lib").outcome, "remote_miss");
    assert_eq!(find_crate_trace(&recs1, "app_bin").outcome, "remote_miss");

    let exec_args1 = proxy.take_observed_execute_args();
    assert_eq!(
        exec_args1.len(),
        2,
        "expected 2 Execute calls (math_lib + app_bin) in Case 1, got {}",
        exec_args1.len()
    );
    let case1_deps_dir = ws.path().join("target/shardc/debug/deps");
    let expected_emit_remap1 = format!("/__shardc__/emit={}", case1_deps_dir.display());
    let mut saw_math_lib = false;
    for args in &exec_args1 {
        let has_unpacked = args
            .windows(2)
            .any(|w| w[0] == "-C" && w[1] == "split-debuginfo=unpacked")
            || args.iter().any(|a| {
                a == "-Csplit-debuginfo=unpacked" || a == "--codegen=split-debuginfo=unpacked"
            });
        assert!(
            has_unpacked,
            "expected `-C split-debuginfo=unpacked` transparently injected in Case 1: {args:?}"
        );
        let has_emit_remap = args
            .windows(2)
            .any(|w| w[0] == "--remap-path-prefix" && w[1] == expected_emit_remap1);
        assert!(
            has_emit_remap,
            "expected `--remap-path-prefix {expected_emit_remap1}` in Case 1: {args:?}"
        );
        let is_math_lib = args
            .windows(2)
            .any(|w| w[0] == "--crate-name" && w[1] == "math_lib")
            || args.iter().any(|a| a == "--crate-name=math_lib");
        if is_math_lib {
            saw_math_lib = true;
            let has_extra_filename = args
                .windows(2)
                .any(|w| w[0] == "-C" && w[1].starts_with("extra-filename="))
                || args.iter().any(|a| {
                    a.starts_with("-Cextra-filename=") || a.starts_with("--codegen=extra-filename=")
                });
            assert!(
                has_extra_filename,
                "expected native Linux math_lib to preserve `-C extra-filename=...`: {args:?}"
            );
        }
    }
    assert!(saw_math_lib, "expected math_lib ExecuteRequest in Case 1");

    let case1_dwo_count = WalkDir::new(&case1_deps_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().and_then(|x| x.to_str()) == Some("dwo")
        })
        .count();
    assert!(
        case1_dwo_count > 0,
        "expected materialized .dwo files under {} in Case 1",
        case1_deps_dir.display()
    );
    let case1_marker_path = ws.path().join("target/shardc/.shardc-split-debuginfo");
    assert_eq!(
        fs::read_to_string(&case1_marker_path).unwrap().trim(),
        "unpacked",
        "expected target/shardc/.shardc-split-debuginfo == unpacked"
    );

    let bin1 = ws.path().join("target/shardc/debug/app_bin");
    assert_is_elf64_executable_0755(&bin1);
    let run1 = Command::new(&bin1)
        .current_dir("/tmp")
        .env("RUST_BACKTRACE", "1")
        .output()
        .await
        .unwrap();
    assert!(
        !run1.status.success(),
        "expected Case 1 app_bin panic exit, got {:?}",
        run1.status
    );
    let stderr1 = String::from_utf8_lossy(&run1.stderr);
    assert!(
        stderr1.contains("m4-transparent-boom"),
        "expected panic payload in Case 1 stderr:\n{stderr1}"
    );
    assert!(
        stderr1.contains("math_lib::inline_boom"),
        "expected inlined frame `math_lib::inline_boom` in Case 1 RUST_BACKTRACE=1 stderr:\n{stderr1}"
    );

    // Case 2: Explicit user `-C split-debuginfo=off` in RUSTFLAGS is respected.
    let case2_td = scratch.path().join("case2-target");
    let _ = proxy.take_observed_execute_args();
    let trace2 = scratch.path().join("trace-m4-case2.jsonl");
    let out2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--target-dir",
                case2_td.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", "-C split-debuginfo=off")
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "M4 Case 2 explicit RUSTFLAGS -C split-debuginfo=off");

    let exec_args2 = proxy.take_observed_execute_args();
    assert_eq!(
        exec_args2.len(),
        2,
        "expected 2 Execute calls in Case 2, got {}",
        exec_args2.len()
    );
    for args in &exec_args2 {
        let has_unpacked = args.iter().any(|a| a.contains("split-debuginfo=unpacked"));
        assert!(
            !has_unpacked,
            "expected `-C split-debuginfo=unpacked` NOT injected when RUSTFLAGS=-C split-debuginfo=off: {args:?}"
        );
        let has_off = args
            .windows(2)
            .any(|w| w[0] == "-C" && w[1] == "split-debuginfo=off")
            || args
                .iter()
                .any(|a| a == "-Csplit-debuginfo=off" || a == "--codegen=split-debuginfo=off");
        assert!(
            has_off,
            "expected explicit `-C split-debuginfo=off` preserved in Case 2: {args:?}"
        );
    }
    let case2_dwo_count = WalkDir::new(&case2_td)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().and_then(|x| x.to_str()) == Some("dwo")
        })
        .count();
    assert_eq!(
        case2_dwo_count, 0,
        "expected 0 .dwo files in Case 2 under {}",
        case2_td.display()
    );

    // Case 3: `--split-debuginfo=off` opt-out routes to `target/shardc-nosd` without colliding with Case 1.
    let _ = proxy.take_observed_execute_args();
    let trace3 = scratch.path().join("trace-m4-case3.jsonl");
    let out3 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "--split-debuginfo=off", "cargo", "build"],
        )
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "M4 Case 3 --split-debuginfo=off cargo build");

    let nosd_dir = ws.path().join("target/shardc-nosd");
    let bin3 = nosd_dir.join("debug/app_bin");
    assert_is_elf64_executable_0755(&bin3);
    assert_eq!(
        fs::read_to_string(nosd_dir.join(".shardc-split-debuginfo"))
            .unwrap()
            .trim(),
        "off",
        "expected target/shardc-nosd/.shardc-split-debuginfo == off"
    );
    assert_eq!(
        fs::read_to_string(&case1_marker_path).unwrap().trim(),
        "unpacked",
        "expected Case 1 target/shardc/.shardc-split-debuginfo to remain unpacked"
    );
    let case3_dwo_count = WalkDir::new(&nosd_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().and_then(|x| x.to_str()) == Some("dwo")
        })
        .count();
    assert_eq!(
        case3_dwo_count, 0,
        "expected 0 .dwo files under target/shardc-nosd in Case 3"
    );

    // Case 4: `.shardc-split-debuginfo` marker conflict rejection when mixing modes in the same target dir.
    let case1_td = ws.path().join("target/shardc");
    let out4 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "--split-debuginfo=off",
                "cargo",
                "build",
                "--target-dir",
                case1_td.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert!(
        !out4.status.success(),
        "expected Case 4 marker conflict to fail, got success:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out4.stdout),
        String::from_utf8_lossy(&out4.stderr),
    );
    let stderr4 = String::from_utf8_lossy(&out4.stderr);
    assert!(
        stderr4.contains(".shardc-split-debuginfo"),
        "expected `.shardc-split-debuginfo` in Case 4 stderr:\n{stderr4}"
    );
    assert!(
        stderr4.contains("conflicts with current split-debuginfo"),
        "expected `conflicts with current split-debuginfo` in Case 4 stderr:\n{stderr4}"
    );

    drop(env);
    drop(proxy);
    worker.shutdown().await;
    coord.shutdown().await;
}

struct WorkerDtltoCasProxy {
    proxy_url: String,
    peer_supports_split_debuginfo: Arc<AtomicBool>,
    submitted_dwo_file_names: Arc<Mutex<Vec<String>>>,
    returned_dwo_digests: Arc<Mutex<HashSet<String>>>,
    worker_downloaded_digests: Arc<Mutex<HashSet<String>>>,
    verify_and_pin_dwo_results: Arc<Mutex<Vec<bool>>>,
    submitted_batch_count: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for WorkerDtltoCasProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerDtltoCasProxy {
    async fn start(upstream: Channel, leader_id: &str, peer_id: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let peer_supports_split_debuginfo = Arc::new(AtomicBool::new(false));
        let submitted_dwo_file_names = Arc::new(Mutex::new(Vec::new()));
        let returned_dwo_digests = Arc::new(Mutex::new(HashSet::new()));
        let worker_downloaded_digests = Arc::new(Mutex::new(HashSet::new()));
        let verify_and_pin_dwo_results = Arc::new(Mutex::new(Vec::new()));
        let submitted_batch_count = Arc::new(AtomicUsize::new(0));

        let worker_svc = WorkerServiceServer::new(ProxyDtltoWorkerService {
            upstream: upstream.clone(),
            leader_id: leader_id.to_string(),
            peer_id: peer_id.to_string(),
            peer_supports_split_debuginfo: Arc::clone(&peer_supports_split_debuginfo),
            submitted_dwo_file_names: Arc::clone(&submitted_dwo_file_names),
            returned_dwo_digests: Arc::clone(&returned_dwo_digests),
            submitted_batch_count: Arc::clone(&submitted_batch_count),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let dtlto_svc = DtltoServiceServer::new(ProxyWorkerDtltoService {
            upstream: upstream.clone(),
            verify_and_pin_dwo_results: Arc::clone(&verify_and_pin_dwo_results),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let cas_svc = CasServiceServer::new(ProxyWorkerCasService {
            upstream,
            downloaded_digests: Arc::clone(&worker_downloaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(worker_svc)
                .add_service(dtlto_svc)
                .add_service(cas_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            peer_supports_split_debuginfo,
            submitted_dwo_file_names,
            returned_dwo_digests,
            worker_downloaded_digests,
            verify_and_pin_dwo_results,
            submitted_batch_count,
            task,
        }
    }
}

struct ProxyDtltoWorkerService {
    upstream: Channel,
    leader_id: String,
    peer_id: String,
    peer_supports_split_debuginfo: Arc<AtomicBool>,
    submitted_dwo_file_names: Arc<Mutex<Vec<String>>>,
    returned_dwo_digests: Arc<Mutex<HashSet<String>>>,
    submitted_batch_count: Arc<AtomicUsize>,
}

#[tonic::async_trait]
impl WorkerService for ProxyDtltoWorkerService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);

        let leader_id = self.leader_id.clone();
        let peer_id = self.peer_id.clone();
        let peer_supports_split = Arc::clone(&self.peer_supports_split_debuginfo);
        let submitted_dwo_file_names = Arc::clone(&self.submitted_dwo_file_names);
        let submitted_batch_count = Arc::clone(&self.submitted_batch_count);

        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                match msg.msg {
                    Some(worker_to_coordinator::Msg::Register(ref mut reg)) => {
                        if reg.worker_id == leader_id {
                            reg.dtlto_clang_backends.clear();
                        } else if reg.worker_id == peer_id {
                            peer_supports_split
                                .store(reg.supports_dtlto_split_debuginfo, Ordering::Release);
                            reg.toolchains.clear();
                        }
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(ref submit)) => {
                        submitted_batch_count.fetch_add(1, Ordering::AcqRel);
                        let mut guard = submitted_dwo_file_names.lock().unwrap();
                        for job in &submit.jobs {
                            guard.push(job.dwo_file_name.clone());
                        }
                    }
                    _ => {}
                }
                if to_coord_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut worker_client = WorkerServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut out_req = Request::new(ReceiverStream::new(to_coord_rx));
        if let Some(val) = auth {
            out_req.metadata_mut().insert("authorization", val);
        }
        let mut coord_out = worker_client.worker_session(out_req).await?.into_inner();

        let (to_worker_tx, to_worker_rx) = mpsc::channel::<Result<CoordinatorToWorker, Status>>(64);
        let returned_dwo_digests = Arc::clone(&self.returned_dwo_digests);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::ThinLtoJobResult(ref res)) = msg.msg
                            && !res.dwo_digest.is_empty()
                        {
                            returned_dwo_digests
                                .lock()
                                .unwrap()
                                .insert(res.dwo_digest.clone());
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
        _request: Request<shardc::proto::RequestBinaryDeltaUploadUrlRequest>,
    ) -> Result<Response<shardc::proto::RequestBinaryDeltaUploadUrlResponse>, Status> {
        Err(Status::unimplemented(
            "binary delta upload url not yet wired",
        ))
    }
}

struct ProxyWorkerDtltoService {
    upstream: Channel,
    verify_and_pin_dwo_results: Arc<Mutex<Vec<bool>>>,
}

#[tonic::async_trait]
impl DtltoService for ProxyWorkerDtltoService {
    async fn upload_transient_blobs(
        &self,
        request: Request<Streaming<DtltoTransientChunk>>,
    ) -> Result<Response<DtltoTransientUploadResponse>, Status> {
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
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.upload_transient_blobs(out).await
    }

    async fn request_dtlto_output_upload_url(
        &self,
        request: Request<RequestDtltoOutputUploadUrlRequest>,
    ) -> Result<Response<RequestDtltoOutputUploadUrlResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client
            .request_dtlto_output_upload_url(forward_request(request))
            .await
    }

    async fn confirm_dtlto_output_upload(
        &self,
        request: Request<ConfirmDtltoOutputUploadRequest>,
    ) -> Result<Response<ConfirmDtltoOutputUploadResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client
            .confirm_dtlto_output_upload(forward_request(request))
            .await
    }

    async fn verify_and_pin_job_dwo_outputs(
        &self,
        request: Request<VerifyAndPinJobDwoOutputsRequest>,
    ) -> Result<Response<VerifyAndPinJobDwoOutputsResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let resp = client
            .verify_and_pin_job_dwo_outputs(forward_request(request))
            .await?;
        self.verify_and_pin_dwo_results
            .lock()
            .unwrap()
            .push(resp.get_ref().ok);
        Ok(resp)
    }

    async fn request_rlib_split_upload_plan(
        &self,
        request: Request<RequestRlibSplitUploadPlanRequest>,
    ) -> Result<Response<RequestRlibSplitUploadPlanResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client
            .request_rlib_split_upload_plan(forward_request(request))
            .await
    }

    async fn confirm_rlib_split_upload(
        &self,
        request: Request<ConfirmRlibSplitUploadRequest>,
    ) -> Result<Response<ConfirmRlibSplitUploadResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client
            .confirm_rlib_split_upload(forward_request(request))
            .await
    }

    async fn lookup_rlib_split_cache(
        &self,
        request: Request<LookupRlibSplitCacheRequest>,
    ) -> Result<Response<LookupRlibSplitCacheResponse>, Status> {
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client
            .lookup_rlib_split_cache(forward_request(request))
            .await
    }
}

struct ProxyWorkerCasService {
    upstream: Channel,
    downloaded_digests: Arc<Mutex<HashSet<String>>>,
}

impl ProxyWorkerCasService {
    fn client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl CasService for ProxyWorkerCasService {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        self.client()
            .find_missing_blobs(forward_request(request))
            .await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let (metadata, _ext, mut stream) = request.into_parts();
        let mut chunks = Vec::new();
        while let Some(chunk) = stream.message().await? {
            chunks.push(chunk);
        }
        let mut out = Request::new(tokio_stream::iter(chunks));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().upload_blob(out).await
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let (metadata, _ext, mut stream) = request.into_parts();
        let mut chunks = Vec::new();
        while let Some(chunk) = stream.message().await? {
            chunks.push(chunk);
        }
        let mut out = Request::new(tokio_stream::iter(chunks));
        copy_forwarded_headers(&metadata, out.metadata_mut());
        self.client().batch_upload_blobs(out).await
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
        let mut down_stream = self.client().upload_blob_live(out).await?.into_inner();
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
        self.downloaded_digests
            .lock()
            .unwrap()
            .insert(request.get_ref().digest.clone());
        let mut upstream = self
            .client()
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

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        self.downloaded_digests
            .lock()
            .unwrap()
            .extend(request.get_ref().digests.iter().cloned());
        let mut upstream = self
            .client()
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
            .renew_session_lease(forward_request(request))
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.client()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_split_debuginfo_dtlto_zero_touch_leader_and_backtrace_e2e() {
    let Some(pair) = discover_dtlto_host_pair() else {
        return;
    };
    eprintln!(
        "linux_split_debuginfo_dtlto_zero_touch_leader_and_backtrace_e2e: running with rustc {} (LLVM {})",
        pair.toolchain.info.rustc_release, pair.llvm_major
    );

    let coord = TestCoordinator::start().await;
    let worker_proxy = WorkerDtltoCasProxy::start(
        coord.channel.clone(),
        "w-split-dtlto-leader",
        "w-split-dtlto-peer",
    )
    .await;

    let w_leader = RealWorkerHandle::spawn_linux_ns(
        &worker_proxy.proxy_url,
        "w-split-dtlto-leader",
        2,
        pair.bwrap_bin.clone(),
    );
    let w_peer = RealWorkerHandle::spawn_linux_ns(
        &worker_proxy.proxy_url,
        "w-split-dtlto-peer",
        2,
        pair.bwrap_bin.clone(),
    );

    coord
        .wait_for_dtlto_role_workers(
            "w-split-dtlto-leader",
            "w-split-dtlto-peer",
            &worker_proxy.peer_supports_split_debuginfo,
        )
        .await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(Some(pair.rustup_name));

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"helper_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("helper_lib/Cargo.toml"),
        "[package]\nname = \"helper_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("helper_lib/src/lib.rs"),
        "#[inline(always)]\npub fn boom() {\n    panic!(\"dtlto-split-dwarf-boom\");\n}\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhelper_lib = { path = \"../helper_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    helper_lib::boom();\n}\n",
    );
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\nthinlto_scope = \"full\"\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let rustflags = "-C linker-plugin-lto -C debuginfo=2 -C split-debuginfo=unpacked";

    // Build 1 (cold): remote DTLTO with zero-touch split-debuginfo=unpacked.
    let trace1 = scratch.path().join("trace-dtlto-1.jsonl");
    let out1 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "--thin-target",
                "--thinlto-leader",
                "remote",
                "cargo",
                "build",
            ],
        )
        .env("RUSTFLAGS", rustflags)
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "DTLTO split-debuginfo=unpacked build 1 (cold)");

    let bin_path = ws.path().join("target/shardc-full/debug/app_bin");
    assert_is_elf64_executable_0755(&bin_path);

    let recs1 = parse_trace_jsonl(&trace1);
    let lib_rec1 = find_crate_trace(&recs1, "helper_lib");
    let bin_rec1 = find_crate_trace(&recs1, "app_bin");
    assert_eq!(lib_rec1.outcome, "remote_miss", "helper_lib trace: {lib_rec1:?}");
    assert_eq!(bin_rec1.outcome, "remote_miss", "app_bin trace: {bin_rec1:?}");

    // 1. Verify submitted dwo_file_name paths are under client's absolute deps/dwo/app_bin*/*.dwo.
    let expected_deps_dir = ws.path().join("target/shardc-full/debug/deps");
    let expected_deps_prefix = format!("{}/dwo/app_bin", expected_deps_dir.display());
    let submitted_dwo_names = worker_proxy
        .submitted_dwo_file_names
        .lock()
        .unwrap()
        .clone();
    assert!(
        !submitted_dwo_names.is_empty(),
        "expected non-empty ThinLtoBatchSubmit.jobs[].dwo_file_name"
    );
    for dwo_name in &submitted_dwo_names {
        assert!(
            dwo_name.ends_with(".dwo") && dwo_name.starts_with(&expected_deps_prefix),
            "expected dwo_file_name under {expected_deps_prefix}*.dwo, got {dwo_name:?}"
        );
    }

    // 2. Zero-touch link leader proof: returned_dwo_digests is non-empty and none were downloaded by workers.
    let returned_dwo_digests = worker_proxy.returned_dwo_digests.lock().unwrap().clone();
    assert!(
        !returned_dwo_digests.is_empty(),
        "expected non-empty ThinLtoJobResult.dwo_digest"
    );
    let worker_downloaded = worker_proxy
        .worker_downloaded_digests
        .lock()
        .unwrap()
        .clone();
    for dwo_digest in &returned_dwo_digests {
        assert!(
            !worker_downloaded.contains(dwo_digest),
            "zero-touch link leader violation: worker downloaded .dwo digest {dwo_digest}"
        );
    }

    // 3. Local target/.../deps/dwo/app_bin*/ exists and contains .dwo files; snapshot (ino, mtime).
    let dwo_root = expected_deps_dir.join("dwo");
    assert!(
        dwo_root.is_dir(),
        "expected dwo root dir at {}",
        dwo_root.display()
    );
    let mut dwo_snapshots: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    for entry in WalkDir::new(&dwo_root).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if entry.file_type().is_file() && p.extension().and_then(|x| x.to_str()) == Some("dwo") {
            assert!(
                p.to_string_lossy().contains("/dwo/app_bin"),
                "expected .dwo inside dwo/app_bin*/, got {}",
                p.display()
            );
            let meta = fs::symlink_metadata(p).unwrap();
            dwo_snapshots.push((p.to_path_buf(), meta.ino(), meta.modified().unwrap()));
        }
    }
    assert!(
        !dwo_snapshots.is_empty(),
        "expected at least one materialized .dwo file under {}",
        dwo_root.display()
    );

    // 4. Execute app_bin from /tmp with RUST_BACKTRACE=1 and verify inlined helper_lib::boom frame + source location.
    let run_out = Command::new(&bin_path)
        .current_dir("/tmp")
        .env("RUST_BACKTRACE", "1")
        .output()
        .await
        .unwrap();
    assert!(
        !run_out.status.success(),
        "expected app_bin panic exit, got {:?}",
        run_out.status
    );
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_stderr.contains("dtlto-split-dwarf-boom"),
        "expected panic payload in stderr:\n{run_stderr}"
    );
    assert!(
        run_stderr.contains("helper_lib::boom"),
        "expected inlined frame `helper_lib::boom` in RUST_BACKTRACE=1 stderr:\n{run_stderr}"
    );
    assert!(
        run_stderr.contains("lib.rs:3"),
        "expected source filename/line `lib.rs:3` in RUST_BACKTRACE=1 stderr:\n{run_stderr}"
    );

    // 5. Shut down client daemon (flushing output_stat_cache_v1.json), wait for socket exit,
    //    wipe client cas-* dirs (preserving output_stat_cache_v1.json and deps/dwo/),
    //    bump app_bin/src/main.rs mtime without changing contents, and run Build 2 with
    //    SHARDC_CLIENT_LOCAL_AC_ENABLED=0 -> remote AC hit + zero .dwo downloads + unchanged (ino, mtime).
    send_sync_daemon_shutdown(&env.daemon_socket);
    let daemon_exit_deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&env.daemon_socket).is_ok() {
        assert!(
            Instant::now() < daemon_exit_deadline,
            "timed out waiting for client daemon socket {} to close",
            env.daemon_socket.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sub = env.client_data_dir.join("client");
    assert!(
        client_sub.join("output_stat_cache_v1.json").is_file(),
        "expected output_stat_cache_v1.json under {}",
        client_sub.display()
    );
    for entry in fs::read_dir(&client_sub).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("cas-") && entry.file_type().unwrap().is_dir() {
            fs::remove_dir_all(entry.path()).unwrap();
        }
    }
    let _ = client_proxy.take_client_downloaded_digests();

    let main_rs = ws.path().join("app_bin/src/main.rs");
    let main_file = fs::OpenOptions::new().write(true).open(&main_rs).unwrap();
    main_file
        .set_modified(SystemTime::now() + Duration::from_secs(2))
        .unwrap();
    drop(main_file);

    let trace2 = scratch.path().join("trace-dtlto-2.jsonl");
    let out2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "--thin-target",
                "--thinlto-leader",
                "remote",
                "cargo",
                "build",
            ],
        )
        .env("RUSTFLAGS", rustflags)
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "DTLTO split-debuginfo=unpacked build 2 (remote AC + stat-cache skip)");

    let recs2 = parse_trace_jsonl(&trace2);
    let bin_rec2 = find_crate_trace(&recs2, "app_bin");
    assert_eq!(bin_rec2.outcome, "remote_hit", "app_bin build 2 trace: {bin_rec2:?}");
    assert!(
        bin_rec2.from_action_cache,
        "expected app_bin build 2 from_action_cache=true: {bin_rec2:?}"
    );

    let client_downloaded_2 = client_proxy.take_client_downloaded_digests();
    for dwo_digest in &returned_dwo_digests {
        assert!(
            !client_downloaded_2.contains(dwo_digest),
            "expected stat-cache skip on .dwo digest {dwo_digest}, but client downloaded it: {client_downloaded_2:?}"
        );
    }

    for (path, orig_ino, orig_mtime) in &dwo_snapshots {
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            meta.ino(),
            *orig_ino,
            "expected unchanged inode on stat-cache skipped {}",
            path.display()
        );
        assert_eq!(
            meta.modified().unwrap(),
            *orig_mtime,
            "expected unchanged mtime on stat-cache skipped {}",
            path.display()
        );
    }

    drop(env);
    drop(client_proxy);
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    drop(worker_proxy);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_split_debuginfo_prelink_v5_warm_edit_and_eviction_fallback_e2e() {
    let Some(pair) = discover_dtlto_host_pair() else {
        return;
    };
    eprintln!(
        "linux_split_debuginfo_prelink_v5_warm_edit_and_eviction_fallback_e2e: running with rustc {} (LLVM {})",
        pair.toolchain.info.rustc_release, pair.llvm_major
    );

    let coord = TestCoordinator::start().await;
    let worker_proxy = WorkerDtltoCasProxy::start(
        coord.channel.clone(),
        "w-v5-leader",
        "w-v5-peer",
    )
    .await;

    let w_leader = RealWorkerHandle::spawn_linux_ns(
        &worker_proxy.proxy_url,
        "w-v5-leader",
        2,
        pair.bwrap_bin.clone(),
    );
    let w_peer = RealWorkerHandle::spawn_linux_ns(
        &worker_proxy.proxy_url,
        "w-v5-peer",
        2,
        pair.bwrap_bin.clone(),
    );

    coord
        .wait_for_dtlto_role_workers(
            "w-v5-leader",
            "w-v5-peer",
            &worker_proxy.peer_supports_split_debuginfo,
        )
        .await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(Some(pair.rustup_name));

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"helper_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("helper_lib/Cargo.toml"),
        "[package]\nname = \"helper_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("helper_lib/src/lib.rs"),
        "#[inline(always)]\nfn inner_boom() {\n    panic!(\"v5-dtlto-boom\");\n}\n\n#[inline(never)]\npub fn run_boom() {\n    inner_boom();\n}\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhelper_lib = { path = \"../helper_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    eprintln!(\"v5-tag-1\");\n    helper_lib::run_boom();\n}\n",
    );
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let rustflags = "-C linker-plugin-lto -C debuginfo=2 -C split-debuginfo=unpacked";
    let build_args = [
        "--config",
        cfg_arg,
        "--thinlto-scope",
        "workspace-libs",
        "--thin-target",
        "--thinlto-leader",
        "remote",
        "cargo",
        "build",
    ];
    let bin_path = ws.path().join("target/shardc-wsl/debug/app_bin");

    // Build 1 (cold DTLTO Split-DWARF): populates thinlto_prelink_v5 on w-v5-leader.
    let trace1 = scratch.path().join("trace-v5-1.jsonl");
    let out1 = env
        .shardc_command(ws.path(), &build_args)
        .env("RUSTFLAGS", rustflags)
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "prelink_v5 build 1 (cold DTLTO)");
    assert_is_elf64_executable_0755(&bin_path);

    assert_eq!(
        worker_proxy.submitted_batch_count.load(Ordering::Acquire),
        1,
        "expected exactly 1 DTLTO batch in cold Build 1"
    );
    let build1_dwo_digests = worker_proxy.returned_dwo_digests.lock().unwrap().clone();
    assert!(
        !build1_dwo_digests.is_empty(),
        "expected non-empty returned_dwo_digests from cold Build 1"
    );

    let run1 = Command::new(&bin_path)
        .current_dir("/tmp")
        .env("RUST_BACKTRACE", "1")
        .output()
        .await
        .unwrap();
    assert!(!run1.status.success());
    let stderr1 = String::from_utf8_lossy(&run1.stderr);
    assert!(stderr1.contains("v5-tag-1"), "Build 1 stderr:\n{stderr1}");
    assert!(
        stderr1.contains("v5-dtlto-boom"),
        "Build 1 stderr:\n{stderr1}"
    );
    assert!(
        stderr1.contains("helper_lib::inner_boom"),
        "Build 1 missing inlined frame helper_lib::inner_boom:\n{stderr1}"
    );

    // Build 2 (1-line edit in app_bin/src/main.rs -> warm v5 prelink hit!).
    worker_proxy.worker_downloaded_digests.lock().unwrap().clear();
    worker_proxy
        .verify_and_pin_dwo_results
        .lock()
        .unwrap()
        .clear();
    worker_proxy.submitted_batch_count.store(0, Ordering::Release);

    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    eprintln!(\"v5-tag-22\");\n    helper_lib::run_boom();\n}\n",
    );

    let trace2 = scratch.path().join("trace-v5-2.jsonl");
    let out2 = env
        .shardc_command(ws.path(), &build_args)
        .env("RUSTFLAGS", rustflags)
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "prelink_v5 build 2 (warm v5 prelink hit)");

    let verify_results_2 = worker_proxy
        .verify_and_pin_dwo_results
        .lock()
        .unwrap()
        .clone();
    assert_eq!(
        verify_results_2,
        vec![true],
        "expected VerifyAndPinJobDwoOutputs == [true] in Build 2"
    );
    assert_eq!(
        worker_proxy.submitted_batch_count.load(Ordering::Acquire),
        0,
        "expected zero DTLTO batches in warm Build 2 (prelink_v5 hit)"
    );
    let worker_downloaded_2 = worker_proxy
        .worker_downloaded_digests
        .lock()
        .unwrap()
        .clone();
    for dwo_digest in &build1_dwo_digests {
        assert!(
            !worker_downloaded_2.contains(dwo_digest),
            "zero-touch leader violation in Build 2: worker downloaded .dwo {dwo_digest}"
        );
    }

    let run2 = Command::new(&bin_path)
        .current_dir("/tmp")
        .env("RUST_BACKTRACE", "1")
        .output()
        .await
        .unwrap();
    assert!(!run2.status.success());
    let stderr2 = String::from_utf8_lossy(&run2.stderr);
    assert!(stderr2.contains("v5-tag-22"), "Build 2 stderr:\n{stderr2}");
    assert!(
        stderr2.contains("v5-dtlto-boom"),
        "Build 2 stderr:\n{stderr2}"
    );
    assert!(
        stderr2.contains("helper_lib::inner_boom"),
        "Build 2 missing inlined frame helper_lib::inner_boom:\n{stderr2}"
    );

    // Build 3 (evicted .dwo in coordinator CAS -> clean fallback to DTLTO!).
    let evicted_dwo = build1_dwo_digests.iter().next().unwrap().clone();
    let evicted_path = coord
        .state
        .cas
        .blob_path(&CasBlobKey::new(&evicted_dwo, false))
        .unwrap();
    fs::remove_file(&evicted_path).unwrap();

    worker_proxy
        .verify_and_pin_dwo_results
        .lock()
        .unwrap()
        .clear();
    worker_proxy.submitted_batch_count.store(0, Ordering::Release);

    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    eprintln!(\"v5-tag-333\");\n    helper_lib::run_boom();\n}\n",
    );

    let trace3 = scratch.path().join("trace-v5-3.jsonl");
    let out3 = env
        .shardc_command(ws.path(), &build_args)
        .env("RUSTFLAGS", rustflags)
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "prelink_v5 build 3 (evicted .dwo DTLTO fallback)");

    let verify_results_3 = worker_proxy
        .verify_and_pin_dwo_results
        .lock()
        .unwrap()
        .clone();
    assert!(
        verify_results_3.contains(&false),
        "expected VerifyAndPinJobDwoOutputs to report false on evicted .dwo, got {verify_results_3:?}"
    );
    assert_eq!(
        worker_proxy.submitted_batch_count.load(Ordering::Acquire),
        1,
        "expected clean DTLTO fallback (submitted_batch_count == 1) in Build 3"
    );

    let run3 = Command::new(&bin_path)
        .current_dir("/tmp")
        .env("RUST_BACKTRACE", "1")
        .output()
        .await
        .unwrap();
    assert!(!run3.status.success());
    let stderr3 = String::from_utf8_lossy(&run3.stderr);
    assert!(stderr3.contains("v5-tag-333"), "Build 3 stderr:\n{stderr3}");
    assert!(
        stderr3.contains("v5-dtlto-boom"),
        "Build 3 stderr:\n{stderr3}"
    );
    assert!(
        stderr3.contains("helper_lib::inner_boom"),
        "Build 3 missing inlined frame helper_lib::inner_boom:\n{stderr3}"
    );

    drop(env);
    drop(client_proxy);
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    drop(worker_proxy);
    coord.shutdown().await;
}
