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

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{ClusterCapabilities, DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, CoordinatorToWorker, DownloadBlobRequest, DtltoClangBackend, ExecuteEvent,
    ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetActionResultRequest, GetActionResultResponse,
    GetCObjectResultRequest, GetCObjectResultResponse, GetClusterStatusRequest,
    GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse, GlibcVersion, InputFile,
    InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, PrepareActionRequest,
    PrepareActionResponse, PutCObjectResultRequest, PutCObjectResultResponse,
    ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
    RenewSessionLeaseResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, ToolchainInfo, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerHeartbeat, WorkerRegister,
    WorkerSummary, WorkerToCoordinator, ConfirmPresignedUploadsRequest,
    ConfirmPresignedUploadsResponse, ExecuteCRequest, ExecuteCResponse, coordinator_to_worker,
    execute_event, worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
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
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_OPTIMISTIC_EXECUTE",
    "SHARDC_CLIENT_LOCAL_AC_ENABLED",
    "SHARDC_CLIENT_LOCAL_AC_MAX_ENTRIES",
    "SHARDC_CLIENT_LOCAL_AC_MAX_BYTES",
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
    let text = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<TraceRecord>(l)
                .unwrap_or_else(|e| panic!("invalid TraceRecord JSON {l:?}: {e}"))
        })
        .collect()
}

fn find_crate_trace<'a>(recs: &'a [TraceRecord], crate_name: &str) -> &'a TraceRecord {
    recs.iter()
        .find(|r| r.crate_name.as_deref() == Some(crate_name))
        .unwrap_or_else(|| panic!("missing trace record for crate {crate_name:?} in {recs:?}"))
}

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

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real ELF executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected non-stub bytes at {}",
        path.display()
    );
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
    let mut f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
    let mut header = [0u8; 5];
    f.read_exact(&mut header)
        .unwrap_or_else(|e| panic!("read ELF header from {} failed: {e}", path.display()));
    assert_eq!(
        &header[0..4],
        b"\x7fELF",
        "expected ELF magic at {}",
        path.display()
    );
    assert_eq!(
        header[4],
        2,
        "expected ELF64 (EI_CLASS=2) at {}",
        path.display()
    );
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

    async fn active_rustc_info(&self) -> (String, String, PathBuf) {
        let mut vv_cmd = Command::new("rustc");
        vv_cmd.arg("-vV").env("PATH", path_without_shardc_shims());
        if let Some(ref hint) = self.toolchain_hint {
            vv_cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let vv_out = vv_cmd.output().await.unwrap();
        assert_output_ok(&vv_out, "rustc -vV");
        let vv_str = String::from_utf8_lossy(&vv_out.stdout);
        let commit = vv_str
            .lines()
            .find_map(|l| l.strip_prefix("commit-hash:"))
            .map(|s| s.trim().to_string())
            .expect("rustc -vV missing commit-hash");
        let host = vv_str
            .lines()
            .find_map(|l| l.strip_prefix("host:"))
            .map(|s| s.trim().to_string())
            .expect("rustc -vV missing host");

        let mut sr_cmd = Command::new("rustc");
        sr_cmd
            .args(["--print", "sysroot"])
            .env("PATH", path_without_shardc_shims());
        if let Some(ref hint) = self.toolchain_hint {
            sr_cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let sr_out = sr_cmd.output().await.unwrap();
        assert_output_ok(&sr_out, "rustc --print sysroot");
        let sysroot = PathBuf::from(String::from_utf8_lossy(&sr_out.stdout).trim());
        (commit, host, sysroot)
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
    async fn start_with_config(configure: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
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

    async fn start() -> Self {
        Self::start_with_config(|_| {}).await
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_matching(
        &mut self,
        worker_id: &str,
        predicate: impl Fn(&WorkerSummary) -> bool,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.status().await;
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
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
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
struct RecordedAssignJob {
    crate_name: Option<String>,
    link_mode: i32,
}

struct WorkerProxy {
    proxy_url: String,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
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
            upstream: Arc::new(RwLock::new(upstream_channel.clone())),
            downloaded_digests: Arc::new(Mutex::new(Vec::new())),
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

    async fn assigned_jobs(&self) -> Vec<RecordedAssignJob> {
        self.assigned_jobs.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.assigned_jobs.lock().await.clear();
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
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
                            assigned_jobs.lock().await.push(RecordedAssignJob {
                                crate_name: request_crate_name(req).map(ToString::to_string),
                                link_mode: req.link_mode,
                            });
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

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    link_mode: i32,
}

struct ClientGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    execute_calls: Arc<AtomicUsize>,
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

        let downloaded_digests = Arc::new(Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let execute_calls = Arc::new(AtomicUsize::new(0));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: Arc::new(RwLock::new(upstream_channel.clone())),
            downloaded_digests: Arc::clone(&downloaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: Arc::new(RwLock::new(upstream_channel)),
            recorded_executes: Arc::clone(&recorded_executes),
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
            downloaded_digests,
            recorded_executes,
            execute_calls,
            task,
        }
    }

    async fn downloaded_digests(&self) -> Vec<String> {
        self.downloaded_digests.lock().await.clone()
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    fn execute_calls(&self) -> usize {
        self.execute_calls.load(Ordering::SeqCst)
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
        self.execute_calls.store(0, Ordering::SeqCst);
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
            .find_missing_blobs(request.into_inner())
            .await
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
        self.client()
            .await
            .upload_blob(ReceiverStream::new(rx))
            .await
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
            .await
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
        let req = request.into_inner();
        self.downloaded_digests
            .lock()
            .await
            .push(req.digest.clone());
        let mut upstream = self.client().await.download_blob(req).await?.into_inner();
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
            .await
            .batch_upload_blobs(ReceiverStream::new(rx))
            .await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let req = request.into_inner();
        self.downloaded_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
        let mut upstream = self
            .client()
            .await
            .batch_download_blobs(req)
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
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.client()
            .await
            .release_session_lease(request.into_inner())
            .await
    }

    async fn get_presigned_download_urls(
        &self,
        _request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }
}

struct ProxyExecutionService {
    upstream: Arc<RwLock<Channel>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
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
            .get_cluster_status(request.into_inner())
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        self.client()
            .await
            .get_action_result(request.into_inner())
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.client()
            .await
            .prepare_action(request.into_inner())
            .await
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: request_crate_name(&req).map(ToString::to_string),
                link_mode: req.link_mode,
            });
        let mut upstream = self.client().await.execute(req).await?.into_inner();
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

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        self.client()
            .await
            .get_c_object_result(request.into_inner())
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        self.client()
            .await
            .put_c_object_result(request.into_inner())
            .await
    }

    async fn execute_c(
        &self,
        _request: Request<ExecuteCRequest>,
    ) -> Result<Response<ExecuteCResponse>, Status> {
        Err(Status::unimplemented("ExecuteC not implemented"))
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<VerifyAndPinOutputsRequest>,
    ) -> Result<Response<VerifyAndPinOutputsResponse>, Status> {
        self.client()
            .await
            .verify_and_pin_outputs(request.into_inner())
            .await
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

fn write_two_crate_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        "#[inline(never)]\npub fn answer_val() -> i32 { 42 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() {\n    println!(\"m1-dtlto-ok:{}\", lib_dep::answer_val());\n}\n",
    );
}

fn write_single_bin_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"solo_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("src/main.rs"),
        "fn main() {\n    println!(\"m1-fallback-ok\");\n}\n",
    );
}

async fn upload_cas_blob<T>(cas: &mut CasServiceClient<T>, data: &[u8]) -> String
where
    T: tonic::client::GrpcService<tonic::body::Body> + Send + Sync + 'static,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    T::Future: Send,
{
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
    cas.upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap();
    digest
}

fn make_tree_bundle_bytes(rel_path: &str, bytes: &[u8]) -> (Vec<u8>, String) {
    let mut entries = vec![TreeEntry {
        rel_path: rel_path.to_string(),
        kind: TreeEntryKind::Regular {
            is_executable: false,
            data: bytes.to_vec(),
        },
    }];
    let bundle = encode_tree_bundle(&mut entries).unwrap();
    let digest = blake3::hash(&bundle).to_hex().to_string();
    (bundle, digest)
}

fn run_openssl(args: &[&str], context: &str) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke openssl ({context}): {e}"));
    assert!(
        out.status.success(),
        "openssl {context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn generate_ephemeral_test_pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    fs::create_dir_all(dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let server_key = dir.join("server.key");
    let server_csr = dir.join("server.csr");
    let server_ext = dir.join("server.ext");
    let server_pem = dir.join("server.pem");

    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=shardc-m1-dtlto-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        "generate test CA",
    );

    run_openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ],
        "generate server CSR",
    );

    fs::write(
        &server_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            server_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            server_ext.to_str().unwrap(),
        ],
        "sign server leaf cert",
    );

    (ca_pem, server_pem, server_key)
}

struct MultiTenantCoord {
    _owned_dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for MultiTenantCoord {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantCoord {
    async fn start(ca_pem: PathBuf, server_pem: PathBuf, server_key: PathBuf) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: owned_dir,
            coord_url,
            ca_pem,
            state,
            coord_task: Some(coord_task),
        }
    }

    fn create_token(
        &self,
        role: AuthRole,
        tenant_id: Option<&str>,
        worker_id_prefix: Option<&str>,
        label: &str,
    ) -> AuthTokenSecret {
        self.state
            .auth_store
            .as_ref()
            .unwrap()
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(str::to_string),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas: None,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn connect(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn exec_client(ch: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(ch: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_linker_plugin_lto_remote_link_with_databend_style_flags_thin_target_and_ac_hit() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m1-dtlto", 4);

    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new(env1.toolchain_hint.clone());
    let (commit, host_triple, sysroot) = env1.active_rustc_info().await;

    let gcc_ld_dir = sysroot
        .join("lib/rustlib")
        .join(&host_triple)
        .join("bin/gcc-ld");
    assert!(
        gcc_ld_dir.is_dir(),
        "expected bundled gcc-ld dir at {}",
        gcc_ld_dir.display()
    );

    coord
        .wait_for_worker_matching("w-m1-dtlto", |w| {
            w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.commit_hash == commit && tc.supports_bundled_rust_lld)
        })
        .await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let ws = TempDir::new().unwrap();
    write_two_crate_workspace(ws.path());
    env1.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\nthin_binaries = \"off\"\nthinlto_scope = \"full\"\nlocal_ac_enabled = false\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let thinlto_cache_dir = scratch.path().join("dtlto-cache");
    let rustflags = format!(
        "-C linker-plugin-lto -C linker=clang -C link-arg=-B{} -C link-arg=-fuse-ld=lld -C link-arg=-Wl,--thinlto-jobs=8 -C link-arg=-Wl,--thinlto-cache-dir={} -C link-arg=-Wl,--thinlto-cache-policy=cache_size_bytes=8g",
        gcc_ld_dir.display(),
        thinlto_cache_dir.display(),
    );

    // Run 1: cold compile & remote ClientVirtualSysroot link.
    let trace1 = scratch.path().join("trace1.jsonl");
    let out1 = env1
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "Run 1 Databend-style linker-plugin-lto build");

    let recs1 = parse_trace_jsonl(&trace1);
    let lib_rec1 = find_crate_trace(&recs1, "lib_dep");
    assert_eq!(lib_rec1.outcome, "remote_miss", "lib_dep Run 1: {lib_rec1:?}");
    assert_eq!(lib_rec1.link_mode, None, "lib_dep Run 1: {lib_rec1:?}");

    let bin_rec1 = find_crate_trace(&recs1, "app_bin");
    assert_eq!(bin_rec1.outcome, "remote_miss", "app_bin Run 1: {bin_rec1:?}");
    assert_eq!(
        bin_rec1.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "app_bin Run 1: {bin_rec1:?}"
    );

    let execs1 = client_proxy.recorded_executes().await;
    let bin_exec1 = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(bin_exec1.link_mode, LinkMode::ClientVirtualSysroot as i32);

    let assigned1 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned1.iter().any(|j| {
            j.crate_name.as_deref() == Some("app_bin")
                && j.link_mode == LinkMode::ClientVirtualSysroot as i32
        }),
        "expected worker AssignJob for app_bin with ClientVirtualSysroot, got {assigned1:?}"
    );

    let profile1 = ws.path().join("target/shardc-full/debug");
    let app_bin1 = profile1.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    assert_eq!(run_binary_stdout(&app_bin1).await, "m1-dtlto-ok:42");

    let deps1 = profile1.join("deps");
    let lib_rlibs1 = find_crate_artifacts(&deps1, "lib_dep", "rlib");
    let lib_rmetas1 = find_crate_artifacts(&deps1, "lib_dep", "rmeta");
    assert!(!lib_rlibs1.is_empty(), "expected lib_dep .rlib stub in ./target");
    assert!(!lib_rmetas1.is_empty(), "expected lib_dep .rmeta stub in ./target");
    let mut stub_digests1 = Vec::new();
    for p in lib_rlibs1.iter().chain(lib_rmetas1.iter()) {
        stub_digests1.push(assert_is_stub(p).digest);
    }
    let dl1 = client_proxy.downloaded_digests().await;
    for d in &stub_digests1 {
        assert!(
            !dl1.contains(d),
            "thin ./target intermediate dep digest {d} must not be downloaded on Run 1"
        );
    }

    // Run 2: remove target and rebuild with a fresh daemon/client env -> Action Cache hit.
    fs::remove_dir_all(ws.path().join("target")).unwrap();
    worker_proxy.clear_observations().await;
    client_proxy.clear_observations().await;
    let st_before = coord.status().await;

    let trace2 = scratch.path().join("trace2.jsonl");
    let out2 = env2
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "Run 2 warm AC hit build after rm -rf target");

    let recs2 = parse_trace_jsonl(&trace2);
    let lib_rec2 = find_crate_trace(&recs2, "lib_dep");
    assert_eq!(lib_rec2.outcome, "remote_hit", "lib_dep Run 2: {lib_rec2:?}");
    assert!(lib_rec2.from_action_cache, "lib_dep Run 2: {lib_rec2:?}");

    let bin_rec2 = find_crate_trace(&recs2, "app_bin");
    assert_eq!(bin_rec2.outcome, "remote_hit", "app_bin Run 2: {bin_rec2:?}");
    assert!(bin_rec2.from_action_cache, "app_bin Run 2: {bin_rec2:?}");
    assert_eq!(
        bin_rec2.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "app_bin Run 2: {bin_rec2:?}"
    );

    let assigned2 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned2.is_empty(),
        "Run 2 warm AC hit must dispatch 0 jobs to worker, got {assigned2:?}"
    );

    let st_after = coord.status().await;
    assert!(
        st_after.action_cache_hits >= st_before.action_cache_hits + 2,
        "expected >= 2 AC hits on Run 2 (before={}, after={})",
        st_before.action_cache_hits,
        st_after.action_cache_hits
    );
    assert_eq!(
        st_after.action_cache_misses, st_before.action_cache_misses,
        "expected 0 new AC misses on Run 2 (before={}, after={})",
        st_before.action_cache_misses, st_after.action_cache_misses
    );

    let app_bin2 = profile1.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, "m1-dtlto-ok:42");

    let lib_rlibs2 = find_crate_artifacts(&deps1, "lib_dep", "rlib");
    assert!(!lib_rlibs2.is_empty(), "expected lib_dep .rlib stub on Run 2");
    for p in &lib_rlibs2 {
        assert_is_stub(p);
    }

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_linker_plugin_lto_rejects_worker_without_bundled_rust_lld() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 150;
        cfg.coordinator.thin_target_queue_wait_ms = 150;
    })
    .await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let (commit, host_triple, sysroot) = env.active_rustc_info().await;

    let mut non_bundled_toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .filter(|tc| tc.info.commit_hash == commit)
        .map(|mut tc| {
            tc.info.supports_sysroot_lld_linking = true;
            tc.info.supports_bundled_rust_lld = false;
            tc.info.supports_dtlto_leader = false;
            tc.info
        })
        .collect();
    assert!(
        !non_bundled_toolchains.is_empty(),
        "expected discovered toolchain for active commit {commit}"
    );
    let sample_tc = non_bundled_toolchains.remove(0);
    let mut registered_toolchains = vec![sample_tc.clone()];
    registered_toolchains.extend(non_bundled_toolchains);

    let mut wrk_client = WorkerServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(64);
    let worker_glibc = detect_glibc_version();
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: "w-no-bundled-lld".to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: registered_toolchains,
            glibc_version: worker_glibc,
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
    let hb_ms = match reg.msg {
        Some(coordinator_to_worker::Msg::Registered(r)) => r.heartbeat_interval_ms.clamp(100, 1_500),
        other => panic!("expected WorkerRegistered, got {other:?}"),
    };

    let (w_stop_tx, mut w_stop_rx) = oneshot::channel::<()>();
    let hb_tx = w_tx.clone();
    let worker_task = tokio::spawn(async move {
        let mut hb_tick = tokio::time::interval(Duration::from_millis(hb_ms));
        hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut w_stop_rx => break,
                _ = hb_tick.tick() => {
                    if hb_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                                active_jobs: 0,
                                speed_score: 10.0,
                                rtt_ms: 1.0,
                                ping_seq: 0,
                                warm_tenants: Vec::new(),
                            })),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                msg = w_in.message() => {
                    match msg {
                        Ok(Some(msg)) => {
                            if let Some(coordinator_to_worker::Msg::AssignJob(aj)) = msg.msg {
                                panic!(
                                    "worker lacking supports_bundled_rust_lld must never receive ClientVirtualSysroot or WorkerNativeLibc AssignJob: {aj:?}"
                                );
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    });

    coord
        .wait_for_worker_matching("w-no-bundled-lld", |w| {
            w.supports_tree_bundles
                && w.supports_native_linking
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_sysroot_lld_linking && !tc.supports_bundled_rust_lld)
        })
        .await;

    let status = coord.status().await;
    let caps = ClusterCapabilities::from_status(&status);
    assert!(caps.has_tree_bundle_worker);
    assert!(caps.has_sysroot_lld_worker);
    assert!(
        !caps.has_bundled_rust_lld_worker,
        "ClusterCapabilities must report has_bundled_rust_lld_worker == false: {caps:?}"
    );

    // Direct Coordinator check: a ClientVirtualSysroot -C linker-plugin-lto ExecuteRequest
    // must NOT be routed to the non-bundled worker.
    let mut cas = CasServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let src_digest = upload_cas_blob(&mut cas, b"fn main() {}\n").await;
    let (sysroot_bundle, sysroot_digest) =
        make_tree_bundle_bytes("lib/libc.so", b"GROUP ( /lib/libc.so.6 )\n");
    upload_cas_blob(&mut cas, &sysroot_bundle).await;

    let direct_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: sample_tc.rustc_release.clone(),
        rustc_commit_hash: sample_tc.commit_hash.clone(),
        rustc_commit_date: sample_tc.commit_date.clone(),
        host_triple: sample_tc.host_triple.clone(),
        target_triple: host_triple.clone(),
        llvm_version: sample_tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "direct_probe".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "-C".to_string(),
            "linker-plugin-lto".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![
            InputFile {
                canonical_path: "src/main.rs".to_string(),
                digest: src_digest,
                kind: InputKind::Regular as i32,
                is_executable: false,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "sysroot".to_string(),
                digest: sysroot_digest,
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                symlink_target: String::new(),
            },
        ],
        no_cache: true,
        client_glibc: worker_glibc,
        link_mode: LinkMode::ClientVirtualSysroot as i32,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        ..Default::default()
    };
    let mut direct_stream = coord
        .exec_client
        .execute(direct_req)
        .await
        .unwrap()
        .into_inner();
    let mut saw_unavailable = false;
    while let Some(ev) = direct_stream.message().await.unwrap() {
        match ev.event {
            Some(execute_event::Event::UnavailableReason(_)) => {
                saw_unavailable = true;
                break;
            }
            Some(execute_event::Event::Completed(done)) => {
                panic!("Coordinator must not complete ClientVirtualSysroot linker-plugin-lto on non-bundled worker: {done:?}");
            }
            _ => {}
        }
    }
    assert!(
        saw_unavailable,
        "expected UnavailableReason from Coordinator when only non-bundled worker exists"
    );

    // Real shardc client check: falls back locally via bundled rust-lld without dispatching
    // ClientVirtualSysroot or WorkerNativeLibc to the worker.
    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let ws = TempDir::new().unwrap();
    write_single_bin_workspace(ws.path());
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\nthin_binaries = \"off\"\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let gcc_ld_dir = sysroot
        .join("lib/rustlib")
        .join(&host_triple)
        .join("bin/gcc-ld");
    assert!(
        gcc_ld_dir.is_dir(),
        "expected bundled gcc-ld dir at {}",
        gcc_ld_dir.display()
    );
    let rustflags = format!(
        "-C linker-plugin-lto -C link-arg=-B{} -C link-arg=-fuse-ld=lld",
        gcc_ld_dir.display(),
    );

    let trace = scratch.path().join("trace.jsonl");
    let out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "local fallback build without bundled-lld worker");
    assert_eq!(
        client_proxy.execute_calls(),
        0,
        "client must not dispatch Execute when has_bundled_rust_lld_worker == false"
    );

    let recs = parse_trace_jsonl(&trace);
    let rec = find_crate_trace(&recs, "solo_bin");
    assert_eq!(rec.outcome, "local_fallback", "solo_bin trace: {rec:?}");
    assert_eq!(
        rec.fallback_reason.as_deref(),
        Some("no_compatible_link_worker"),
        "solo_bin fallback_reason: {rec:?}"
    );
    assert_eq!(rec.link_mode, None, "solo_bin link_mode: {rec:?}");

    let solo_bin = ws.path().join("target/shardc/debug/solo_bin");
    assert_is_elf64_executable_0755(&solo_bin);
    assert_eq!(run_binary_stdout(&solo_bin).await, "m1-fallback-ok");

    env.shutdown_daemon().await;
    let _ = w_stop_tx.send(());
    drop(w_tx);
    let _ = worker_task.await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_multitenant_cluster_status_propagates_and_clamps_dtlto_capabilities() {
    let pki_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(pki_dir.path());
    let coord = MultiTenantCoord::start(ca_pem, server_pem, server_key).await;

    let tenant_secret = coord.create_token(AuthRole::Tenant, Some("acme"), None, "m1-t3-t");
    let w_ns_secret = coord.create_token(AuthRole::Worker, None, Some("w-dtlto-ns"), "m1-t3-ns");
    let w_none_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-dtlto-none"),
        "m1-t3-none",
    );

    let make_tc = || ToolchainInfo {
        rustc_release: "1.101.0-nightly".to_string(),
        commit_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
        commit_date: "2026-11-02".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "23.1.5".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: true,
        bitcode_sharding_supported: false,
        llvm_targets: vec!["X86".to_string()],
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: true,
        supports_dtlto_leader: true,
        supports_fast_rmeta: false,
    };

    let reg_worker = |secret: AuthTokenSecret,
                      worker_id: &'static str,
                      sandbox_mode: &'static str,
                      dtlto_clang_backends: Vec<DtltoClangBackend>| {
        let coord_ref = &coord;
        async move {
            let mut wrk = MultiTenantCoord::worker_client(coord_ref.connect(&secret).await);
            let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![make_tc()],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 36,
                    }),
                    auto_install_toolchains: false,
                    speed_score: 10.0,
                    rtt_ms: 1.0,
                    supports_tree_bundles: true,
                    supports_native_linking: true,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    tenant_pool: "default".to_string(),
                    sandbox_mode: sandbox_mode.to_string(),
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
                    dtlto_clang_backends,
                    supports_binary_delta: false,
                    supports_dtlto_split_debuginfo: false,
                })),
            })
            .await
            .unwrap();
            let mut stream = wrk
                .worker_session(ReceiverStream::new(rx))
                .await
                .unwrap()
                .into_inner();
            let ack = stream.message().await.unwrap().unwrap();
            assert!(matches!(
                ack.msg,
                Some(coordinator_to_worker::Msg::Registered(_))
            ));
            (tx, stream)
        }
    };

    // 1) linux-ns worker with supports_bundled_rust_lld = true, supports_dtlto_leader = true,
    //    and clang backends 22 & 23.
    let (_ns_tx, _ns_rx) = reg_worker(
        w_ns_secret,
        "w-dtlto-ns",
        SANDBOX_MODE_LINUX_NS,
        vec![
            DtltoClangBackend {
                llvm_major: 23,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            },
            DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-unknown-linux-gnu".to_string(),
                ],
            },
        ],
    )
    .await;

    // 2) none-sandbox worker attempting to advertise supports_dtlto_leader = true.
    let (_none_tx, _none_rx) = reg_worker(
        w_none_secret,
        "w-dtlto-none",
        SANDBOX_MODE_NONE,
        vec![DtltoClangBackend {
            llvm_major: 22,
            supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
        }],
    )
    .await;

    let mut tenant_exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let status = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(
        status.workers.len(),
        2,
        "expected 2 anonymized worker groups, got {:?}",
        status.workers
    );
    assert!(
        status
            .workers
            .iter()
            .all(|w| w.worker_id.starts_with("pool-")),
        "multi-tenant GetClusterStatus must anonymize worker IDs: {:?}",
        status
            .workers
            .iter()
            .map(|w| &w.worker_id)
            .collect::<Vec<_>>()
    );

    let ns_groups: Vec<&WorkerSummary> = status
        .workers
        .iter()
        .filter(|w| w.toolchains.iter().any(|tc| tc.supports_dtlto_leader))
        .collect();
    assert_eq!(
        ns_groups.len(),
        1,
        "expected exactly 1 group with supports_dtlto_leader == true (the linux-ns group): {:?}",
        status.workers
    );
    let ns_group = ns_groups[0];
    assert!(ns_group.toolchains[0].supports_bundled_rust_lld);
    assert_eq!(
        ns_group.dtlto_clang_backends,
        vec![
            DtltoClangBackend {
                llvm_major: 22,
                supported_targets: vec![
                    "aarch64-unknown-linux-gnu".to_string(),
                    "x86_64-unknown-linux-gnu".to_string(),
                ],
            },
            DtltoClangBackend {
                llvm_major: 23,
                supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            },
        ]
    );

    let none_groups: Vec<&WorkerSummary> = status
        .workers
        .iter()
        .filter(|w| w.toolchains.iter().all(|tc| !tc.supports_dtlto_leader))
        .collect();
    assert_eq!(
        none_groups.len(),
        1,
        "expected exactly 1 clamped group with supports_dtlto_leader == false (the none group): {:?}",
        status.workers
    );
    let none_group = none_groups[0];
    assert!(
        none_group.toolchains[0].supports_bundled_rust_lld,
        "none-sandbox worker should retain supports_bundled_rust_lld == true"
    );
    assert!(
        none_group.dtlto_clang_backends.is_empty(),
        "none-sandbox worker's dtlto_clang_backends must be omitted from anonymized multi-tenant status: {:?}",
        none_group.dtlto_clang_backends
    );

    let caps = ClusterCapabilities::from_status(&status);
    assert!(caps.has_bundled_rust_lld_worker);
    assert!(caps.has_dtlto_leader_worker);
    assert!(caps.has_dtlto_clang_backend_worker);

    coord.shutdown().await;
}
