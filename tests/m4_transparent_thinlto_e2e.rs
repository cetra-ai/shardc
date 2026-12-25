#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::compute_action_key;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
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
    ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse, ConfirmRlibSplitUploadRequest,
    ConfirmRlibSplitUploadResponse,
    CoordinatorToWorker, DownloadBlobRequest, DtltoLeaderParkAck, DtltoLeaderParkRequest,
    DtltoLeaderResumeGrant, DtltoLeaderResumeRequest, DtltoTransientChunk,
    DtltoTransientUploadResponse, ExecuteCRequest, ExecuteCResponse, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, GetPresignedDownloadUrlsRequest,
    GetPresignedDownloadUrlsResponse, JobCompleted, LinkMode, LookupRlibSplitCacheRequest,
    LookupRlibSplitCacheResponse, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, RequestDtltoOutputUploadUrlRequest,
    RequestDtltoOutputUploadUrlResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, RequestRlibSplitUploadPlanRequest,
    RequestRlibSplitUploadPlanResponse, ThinLtoBackendDone, ThinLtoBackendTask,
    ThinLtoBatchCancel, ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoJobResult, ThinLtoMode,
    ThinLtoRequestBlobs, UploadBlobLiveAck, UploadBlobResponse, VerifyAndPinJobDwoOutputsRequest,
    VerifyAndPinJobDwoOutputsResponse, VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::{DiscoveredDtltoClang, discover_dtlto_clang_backends};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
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
    "SHARDC_TRANSPARENT_THINLTO",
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

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
    let mut f =
        fs::File::open(path).unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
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

struct DtltoHostPair {
    rustup_name: String,
}

fn parse_llvm_major(llvm_version: &str) -> Option<u32> {
    llvm_version.split('.').next()?.parse::<u32>().ok()
}

fn discover_dtlto_host_pair() -> DtltoHostPair {
    let _bwrap_bin = probe_bwrap_sandbox(None)
        .expect("m4_transparent_thinlto_e2e requires working bwrap sandbox on host");
    let clangs = discover_dtlto_clang_backends();
    assert!(
        !clangs.is_empty(),
        "m4_transparent_thinlto_e2e requires clang-22+ DTLTO backend on host"
    );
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
    let (toolchain, rustup_name, _llvm_major, clang) = candidates.into_iter().next().expect(
        "m4_transparent_thinlto_e2e requires matching (supports_dtlto_leader rustup toolchain, clang-22+) pair",
    );
    eprintln!(
        "m4_transparent_thinlto_e2e: using rustup toolchain {:?} (rustc {}, LLVM {}, clang {} at {})",
        rustup_name,
        toolchain.info.rustc_release,
        toolchain.info.llvm_version,
        clang.info.llvm_major,
        clang.clang_bin.display(),
    );
    DtltoHostPair { rustup_name }
}

struct MultiTenantTestCoordinator {
    _owned_dir: TempDir,
    state: Arc<CoordinatorState>,
    channel: Channel,
    shutdown_tx: Option<oneshot::Sender<()>>,
    coord_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for MultiTenantTestCoordinator {
    fn drop(&mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantTestCoordinator {
    async fn start_with_config(configure: impl FnOnce(&mut Config)) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(true);
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.crates_io_fetch = false;
        cfg.coordinator.lease_ttl_secs = 20;
        cfg.coordinator.heartbeat_interval_secs = 3;
        cfg.coordinator.queue_wait_ms = 5_000;
        cfg.coordinator.thin_target_queue_wait_ms = 5_000;
        cfg.coordinator.dtlto_transient_cas_max_bytes = 64 * 1024 * 1024;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
        configure(&mut cfg);

        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        let channel = Endpoint::from_shared(coord_url)
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _owned_dir: owned_dir,
            state,
            channel,
            shutdown_tx: Some(shutdown_tx),
            coord_task: Some(coord_task),
        }
    }

    fn create_token(
        &self,
        role: AuthRole,
        tenant_id: Option<&str>,
        worker_id_prefix: Option<&str>,
        quotas: Option<TenantQuotas>,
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
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn wait_for_worker_registered(&self, worker_id: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.state.list_workers_admin();
            if st.workers.iter().any(|w| w.worker_id == worker_id) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} registration; last admin list: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_dtlto_transient_empty(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.state.dtlto_transient.live_bytes() != 0 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for dtlto_transient.live_bytes() == 0 (still {})",
                self.state.dtlto_transient.live_bytes()
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn shutdown(mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("coordinator shutdown timed out")
                .expect("coordinator task panicked");
            assert!(res.is_ok(), "coordinator exited with error: {res:?}");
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
        auth_token: AuthTokenSecret,
        max_concurrent_jobs: u32,
    ) -> Self {
        let owned = WritableTempDir::new();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.auth_token_env = Some(auth_token);
        worker_cfg.worker.allow_insecure_http_token = true;
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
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
            tokio::time::timeout(Duration::from_secs(10), handle)
                .await
                .expect("real worker shutdown timed out")
                .expect("real worker task panicked")
                .expect("real worker exited with error");
        }
    }
}

#[derive(Debug, Default, Clone)]
struct RecordedDtltoWire {
    batch_submits: Vec<(String, ThinLtoBatchSubmit)>,
    request_blobs: Vec<(String, ThinLtoRequestBlobs)>,
    inputs_ready: Vec<(String, ThinLtoBatchInputsReady)>,
    batch_cancels: Vec<(String, ThinLtoBatchCancel)>,
    park_requests: Vec<(String, DtltoLeaderParkRequest)>,
    park_acks: Vec<(String, DtltoLeaderParkAck)>,
    resume_requests: Vec<(String, DtltoLeaderResumeRequest)>,
    resume_grants: Vec<(String, DtltoLeaderResumeGrant)>,
    backend_tasks: Vec<(String, ThinLtoBackendTask)>,
    backend_dones: Vec<(String, ThinLtoBackendDone)>,
    job_results: Vec<(String, ThinLtoJobResult)>,
    job_completed: Vec<(String, JobCompleted)>,
}

fn forward_auth<T>(src_meta: &MetadataMap, payload: T) -> Request<T> {
    let mut out = Request::new(payload);
    if let Some(val) = src_meta.get("authorization") {
        out.metadata_mut().insert("authorization", val.clone());
    }
    out
}

struct WorkerDtltoProxy {
    proxy_url: String,
    wire: Arc<Mutex<RecordedDtltoWire>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerDtltoProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerDtltoProxy {
    async fn start(
        upstream_channel: Channel,
        strip_dtlto_clang_backends_for: HashSet<String>,
        strip_toolchains_for: HashSet<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let wire = Arc::new(Mutex::new(RecordedDtltoWire::default()));

        let worker_svc = WorkerServiceServer::new(ProxyWorkerService {
            upstream: upstream_channel.clone(),
            strip_dtlto_clang_backends_for: Arc::new(strip_dtlto_clang_backends_for),
            strip_toolchains_for: Arc::new(strip_toolchains_for),
            wire: Arc::clone(&wire),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let dtlto_svc = DtltoServiceServer::new(ProxyDtltoService {
            upstream: upstream_channel,
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(worker_svc)
                .add_service(cas_svc)
                .add_service(dtlto_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            wire,
            task,
        }
    }

    async fn snapshot(&self) -> RecordedDtltoWire {
        self.wire.lock().await.clone()
    }
}

struct ProxyWorkerService {
    upstream: Channel,
    strip_dtlto_clang_backends_for: Arc<HashSet<String>>,
    strip_toolchains_for: Arc<HashSet<String>>,
    wire: Arc<Mutex<RecordedDtltoWire>>,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);

        let worker_id_slot: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let worker_id_in = Arc::clone(&worker_id_slot);
        let strip_backends = Arc::clone(&self.strip_dtlto_clang_backends_for);
        let strip_tc = Arc::clone(&self.strip_toolchains_for);
        let wire_in = Arc::clone(&self.wire);

        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                let wid = worker_id_in
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "<unregistered>".to_string());
                match msg.msg {
                    Some(worker_to_coordinator::Msg::Register(ref mut reg)) => {
                        *worker_id_in.lock().unwrap() = Some(reg.worker_id.clone());
                        if strip_backends.contains(&reg.worker_id) {
                            reg.dtlto_clang_backends.clear();
                        }
                        if strip_tc.contains(&reg.worker_id) {
                            reg.toolchains.clear();
                        }
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(ref s)) => {
                        wire_in.lock().await.batch_submits.push((wid, s.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(ref r)) => {
                        wire_in.lock().await.inputs_ready.push((wid, r.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchCancel(ref c)) => {
                        wire_in.lock().await.batch_cancels.push((wid, c.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBackendDone(ref d)) => {
                        wire_in.lock().await.backend_dones.push((wid, d.clone()));
                    }
                    Some(worker_to_coordinator::Msg::DtltoLeaderPark(ref p)) => {
                        wire_in.lock().await.park_requests.push((wid, p.clone()));
                    }
                    Some(worker_to_coordinator::Msg::DtltoLeaderResume(ref r)) => {
                        wire_in.lock().await.resume_requests.push((wid, r.clone()));
                    }
                    Some(worker_to_coordinator::Msg::JobCompleted(ref jc)) => {
                        wire_in.lock().await.job_completed.push((wid, jc.clone()));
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
        let wire_out = Arc::clone(&self.wire);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        let wid = worker_id_slot
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_else(|| "<unregistered>".to_string());
                        match msg.msg {
                            Some(coordinator_to_worker::Msg::ThinLtoRequestBlobs(ref r)) => {
                                wire_out.lock().await.request_blobs.push((wid, r.clone()));
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoJobResult(ref r)) => {
                                wire_out.lock().await.job_results.push((wid, r.clone()));
                            }
                            Some(coordinator_to_worker::Msg::ThinLtoBackendTask(ref t)) => {
                                wire_out.lock().await.backend_tasks.push((wid, t.clone()));
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderParkAck(ref a)) => {
                                wire_out.lock().await.park_acks.push((wid, a.clone()));
                            }
                            Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(ref g)) => {
                                wire_out.lock().await.resume_grants.push((wid, g.clone()));
                            }
                            _ => {}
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
        let meta = request.metadata().clone();
        self.client()
            .find_missing_blobs(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        self.client().upload_blob(out).await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(up_rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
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
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .download_blob(forward_auth(&meta, request.into_inner()))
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
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        self.client().batch_upload_blobs(out).await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .batch_download_blobs(forward_auth(&meta, request.into_inner()))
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
        let meta = request.metadata().clone();
        self.client()
            .renew_session_lease(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .release_session_lease(forward_auth(&meta, request.into_inner()))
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

struct ProxyDtltoService {
    upstream: Channel,
}

#[tonic::async_trait]
impl DtltoService for ProxyDtltoService {
    async fn upload_transient_blobs(
        &self,
        request: Request<Streaming<DtltoTransientChunk>>,
    ) -> Result<Response<DtltoTransientUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut out = Request::new(ReceiverStream::new(rx));
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.upload_transient_blobs(out).await
    }

    async fn request_dtlto_output_upload_url(
        &self,
        request: Request<RequestDtltoOutputUploadUrlRequest>,
    ) -> Result<Response<RequestDtltoOutputUploadUrlResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.request_dtlto_output_upload_url(out).await
    }

    async fn confirm_dtlto_output_upload(
        &self,
        request: Request<ConfirmDtltoOutputUploadRequest>,
    ) -> Result<Response<ConfirmDtltoOutputUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.confirm_dtlto_output_upload(out).await
    }

    async fn verify_and_pin_job_dwo_outputs(
        &self,
        request: Request<VerifyAndPinJobDwoOutputsRequest>,
    ) -> Result<Response<VerifyAndPinJobDwoOutputsResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.verify_and_pin_job_dwo_outputs(out).await
    }

    async fn request_rlib_split_upload_plan(
        &self,
        request: Request<RequestRlibSplitUploadPlanRequest>,
    ) -> Result<Response<RequestRlibSplitUploadPlanResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.request_rlib_split_upload_plan(out).await
    }

    async fn confirm_rlib_split_upload(
        &self,
        request: Request<ConfirmRlibSplitUploadRequest>,
    ) -> Result<Response<ConfirmRlibSplitUploadResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.confirm_rlib_split_upload(out).await
    }

    async fn lookup_rlib_split_cache(
        &self,
        request: Request<LookupRlibSplitCacheRequest>,
    ) -> Result<Response<LookupRlibSplitCacheResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut out = Request::new(request.into_inner());
        if let Some(val) = auth {
            out.metadata_mut().insert("authorization", val);
        }
        let mut client = DtltoServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        client.lookup_rlib_split_cache(out).await
    }
}

#[derive(Clone)]
struct RecordedExecution {
    crate_name: Option<String>,
    request: ExecuteRequest,
    events: Arc<std::sync::Mutex<Vec<ExecuteEvent>>>,
}

impl RecordedExecution {
    fn completed_event(&self) -> Option<ExecuteEvent> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|ev| matches!(ev.event, Some(execute_event::Event::Completed(_))))
            .cloned()
    }
}

struct ClientProxy {
    proxy_url: String,
    executions: Arc<Mutex<Vec<RecordedExecution>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let executions = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            executions: Arc::clone(&executions),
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
            executions,
            task,
        }
    }

    async fn executions(&self) -> Vec<RecordedExecution> {
        self.executions.lock().await.clone()
    }
}

struct ProxyExecutionService {
    upstream: Channel,
    executions: Arc<Mutex<Vec<RecordedExecution>>>,
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

fn request_crate_name(req: &ExecuteRequest) -> Option<String> {
    let args = &req.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            return Some(val.to_string());
        }
        if arg == "--crate-name" {
            return args.get(i + 1).cloned();
        }
    }
    None
}

#[tonic::async_trait]
impl ExecutionService for ProxyExecutionService {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_cluster_status(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_action_result(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .prepare_action(forward_auth(&meta, request.into_inner()))
            .await
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let meta = request.metadata().clone();
        let req = request.into_inner();
        let crate_name = request_crate_name(&req);
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        self.executions.lock().await.push(RecordedExecution {
            crate_name,
            request: req.clone(),
            events: Arc::clone(&events),
        });
        let mut upstream = self
            .client()
            .execute(forward_auth(&meta, req))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        events.lock().unwrap().push(ev.clone());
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
        let meta = request.metadata().clone();
        let mut upstream = self
            .client()
            .execute_shards(forward_auth(&meta, request.into_inner()))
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
        let meta = request.metadata().clone();
        self.client()
            .get_c_object_result(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .put_c_object_result(forward_auth(&meta, request.into_inner()))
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
        let meta = request.metadata().clone();
        self.client()
            .verify_and_pin_outputs(forward_auth(&meta, request.into_inner()))
            .await
    }
}

struct ClientTestEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    toolchain_name: String,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    fn new(toolchain_name: String) -> Self {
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
            toolchain_name,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("PATH", path_without_shardc_shims())
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home)
            .env("RUSTUP_TOOLCHAIN", &self.toolchain_name);
        cmd
    }

    async fn generate_lockfile(&self, ws: &Path) {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(ws)
            .arg("generate-lockfile")
            .env("PATH", path_without_shardc_shims())
            .env("CARGO_HOME", &self.cargo_home)
            .env("RUSTUP_TOOLCHAIN", &self.toolchain_name);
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

fn write_unmodified_rlib_workspace(root: &Path, tag: &str) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"bin_app\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        "pub mod math {\n    #[inline(never)]\n    pub fn compute_val(x: i32) -> i32 {\n        x * 3 + 7\n    }\n}\n\npub mod fmt_util {\n    #[inline(never)]\n    pub fn format_tag(tag: &str, val: i32) -> String {\n        format!(\"{tag}:{val}\")\n    }\n}\n",
    );
    write_file(
        &root.join("bin_app/Cargo.toml"),
        "[package]\nname = \"bin_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_bin_app_main(root, tag);
}

fn write_transparent_thinlto_workspace(root: &Path, tag: &str) {
    write_unmodified_rlib_workspace(root, tag);
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"bin_app\"]\n\n[profile.release]\nlto = \"thin\"\n",
    );
}

fn write_bin_app_main(root: &Path, tag: &str) {
    write_file(
        &root.join("bin_app/src/main.rs"),
        &format!(
            "fn main() {{\n    let v = lib_dep::math::compute_val(11);\n    println!(\"{{}}\", lib_dep::fmt_util::format_tag(\"{tag}\", v));\n}}\n"
        ),
    );
}

fn write_client_config(dir: &Path, coord_url: &str, tenant_secret: &AuthTokenSecret) -> PathBuf {
    let token_path = dir.join("tenant.token");
    write_file(&token_path, tenant_secret.as_str());
    #[cfg(unix)]
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_path = dir.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\nthin_target = true\nthin_binaries = \"off\"\nthinlto_scope = \"full\"\nlocal_ac_enabled = false\n",
            token_path.display()
        ),
    );
    cfg_path
}

fn write_default_client_config(
    dir: &Path,
    coord_url: &str,
    tenant_secret: &AuthTokenSecret,
) -> PathBuf {
    let token_path = dir.join("tenant.token");
    write_file(&token_path, tenant_secret.as_str());
    #[cfg(unix)]
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg_path = dir.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\nthin_target = true\nthin_binaries = \"off\"\nlocal_ac_enabled = false\n",
            token_path.display()
        ),
    );
    cfg_path
}

fn assert_no_dtlto_intermediate_outputs(outputs: &[shardc::proto::OutputFile], ctx: &str) {
    for out in outputs {
        let p = out.rel_path.as_str();
        assert!(
            !p.ends_with(".dist-file.json")
                && !p.ends_with(".thinlto.bc")
                && !p.ends_with(".imports")
                && !p.ends_with(".native.o"),
            "{ctx}: ActionResult.outputs leaked DTLTO intermediate {p:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_transparent_lto_thin_distributes_unmodified_rlibs_and_hits_cloud_cache_on_pr_edit() {
    let pair = discover_dtlto_host_pair();

    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m4-t1-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m4-t1-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m4-t1-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    write_unmodified_rlib_workspace(ws.path(), "m4-cold");
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
    let cold_trace_path = scratch.path().join("trace_cold.jsonl");

    // 1a. Build `lib_dep` as a completely standard unmodified Cargo `.rlib` (default `-C embed-bitcode=yes`,
    //     ZERO `-C linker-plugin-lto`, ZERO `-C lto`) so its ELF `.o` members carry `.llvmbc` sections.
    let lib_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_dep",
            ],
        )
        .env("SHARDC_TRACE_FILE", &cold_trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&lib_out, "Test 1 unmodified lib_dep .rlib build");

    // 1b. Cold build of `bin_app` with `-C lto=thin` consuming the unmodified `lib_dep` `.rlib`.
    let cold_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "rustc",
                "--release",
                "-p",
                "bin_app",
                "--",
                "-C",
                "lto=thin",
            ],
        )
        .env("SHARDC_TRACE_FILE", &cold_trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&cold_out, "Test 1 cold transparent -C lto=thin build");

    let cold_recs = parse_trace_jsonl(&cold_trace_path);
    let lib_rec = find_crate_trace(&cold_recs, "lib_dep");
    assert_eq!(lib_rec.outcome, "remote_miss", "lib_dep trace: {lib_rec:?}");
    let bin_rec = find_crate_trace(&cold_recs, "bin_app");
    assert_eq!(bin_rec.outcome, "remote_miss", "bin_app trace: {bin_rec:?}");
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "bin_app link_mode: {bin_rec:?}"
    );

    let app_bin = ws.path().join("target/shardc-full/release/bin_app");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-cold:40");

    // Verify `ExecuteRequest.thinlto_mode` and `ExecuteEvent.dtlto_telemetry`.
    let cold_execs = client_proxy.executions().await;
    let lib_exec = cold_execs
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("lib_dep"))
        .expect("expected ExecuteRequest for lib_dep");
    assert_eq!(
        lib_exec.request.thinlto_mode,
        ThinLtoMode::Default as i32,
        "rlib lib_dep must use ThinLtoMode::Default"
    );
    assert!(
        !lib_exec
            .request
            .normalized_args
            .iter()
            .any(|a| a.contains("linker-plugin-lto")),
        "lib_dep .rlib must remain unmodified (no linker-plugin-lto): {:?}",
        lib_exec.request.normalized_args
    );

    let bin_cold_exec = cold_execs
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for bin_app");
    assert_eq!(
        bin_cold_exec.request.thinlto_mode,
        ThinLtoMode::TransparentDtlto as i32,
        "bin_app -C lto=thin must automatically select ThinLtoMode::TransparentDtlto"
    );
    assert_eq!(
        bin_cold_exec.request.link_mode,
        LinkMode::ClientVirtualSysroot as i32
    );

    let bin_cold_ev = bin_cold_exec
        .completed_event()
        .expect("expected ExecuteEvent::Completed for cold bin_app");
    let cold_tel = bin_cold_ev
        .dtlto_telemetry
        .as_ref()
        .expect("expected ExecuteEvent.dtlto_telemetry on cold bin_app");
    assert!(
        cold_tel.jobs >= 2 && cold_tel.misses >= 2 && cold_tel.wall_ms > 0,
        "expected jobs >= 2, misses >= 2, wall_ms > 0 on cold transparent DTLTO build, got {cold_tel:?}"
    );
    assert_eq!(cold_tel.local_fallback_jobs, 0, "{cold_tel:?}");
    assert!(cold_tel.fallback_reason.is_empty(), "{cold_tel:?}");

    if let Some(execute_event::Event::Completed(ref res)) = bin_cold_ev.event {
        assert_no_dtlto_intermediate_outputs(&res.outputs, "cold bin_app ExecuteEvent::Completed");
    }

    let cold_wire = worker_proxy.snapshot().await;
    let cold_peer_tasks = cold_wire
        .backend_tasks
        .iter()
        .filter(|(w, _)| w == "w-peer")
        .count();
    assert!(
        cold_peer_tasks >= 2,
        "expected peer_tasks >= 2 (lib_dep .llvmbc + bin_app CGUs) on cold build, got {cold_peer_tasks}"
    );
    let cold_peer_dones_ok = cold_wire
        .backend_dones
        .iter()
        .filter(|(w, d)| w == "w-peer" && d.ok)
        .count();
    assert!(
        cold_peer_dones_ok >= cold_peer_tasks,
        "expected all w-peer ThinLtoBackendDone ok=true (tasks={cold_peer_tasks}, ok={cold_peer_dones_ok})"
    );
    assert!(
        cold_wire
            .backend_tasks
            .iter()
            .all(|(w, _)| w != "w-leader"),
        "w-leader must execute 0 ThinLtoBackendTask"
    );
    assert!(
        cold_wire
            .job_completed
            .iter()
            .all(|(_, jc)| !jc.dtlto_fallback),
        "cold build must not trigger dtlto_fallback"
    );
    coord.wait_for_dtlto_transient_empty().await;

    // Locate `lib_dep`'s `.rlib` on disk to verify it remains untouched across the PR edit.
    let deps_dir = ws.path().join("target/shardc-full/release/deps");
    let rlib_mtime_before = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("liblib_dep-") && s.ends_with(".rlib")
        })
        .expect("expected liblib_dep-*.rlib in target/shardc-full/release/deps")
        .metadata()
        .unwrap()
        .modified()
        .unwrap();

    // 2. PR edit: modify `bin_app`, keep `lib_dep` `.rlib` unmodified, remove `./target` binary.
    fs::remove_file(&app_bin).unwrap();
    write_bin_app_main(ws.path(), "m4-pr-edit");

    let pr_trace_path = scratch.path().join("trace_pr.jsonl");
    let pr_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "rustc",
                "--release",
                "-p",
                "bin_app",
                "--",
                "-C",
                "lto=thin",
            ],
        )
        .env("SHARDC_TRACE_FILE", &pr_trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&pr_out, "Test 1 PR-edit transparent -C lto=thin build");

    let rlib_mtime_after = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("liblib_dep-") && s.ends_with(".rlib")
        })
        .expect("expected liblib_dep-*.rlib after PR edit")
        .metadata()
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        rlib_mtime_before, rlib_mtime_after,
        "lib_dep .rlib must remain unmodified on PR edit"
    );

    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-pr-edit:40");

    let pr_recs = parse_trace_jsonl(&pr_trace_path);
    let pr_bin_rec = find_crate_trace(&pr_recs, "bin_app");
    assert_eq!(pr_bin_rec.outcome, "remote_miss", "{pr_bin_rec:?}");

    let all_execs = client_proxy.executions().await;
    let bin_pr_exec = all_execs
        .iter()
        .skip(cold_execs.len())
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected second ExecuteRequest for PR-edited bin_app");
    assert_eq!(
        bin_pr_exec.request.thinlto_mode,
        ThinLtoMode::TransparentDtlto as i32
    );
    let bin_pr_ev = bin_pr_exec
        .completed_event()
        .expect("expected ExecuteEvent::Completed for PR-edited bin_app");
    let pr_tel = bin_pr_ev
        .dtlto_telemetry
        .as_ref()
        .expect("expected ExecuteEvent.dtlto_telemetry on PR-edited bin_app");
    assert!(
        pr_tel.hits >= 1 && pr_tel.jobs >= 2,
        "expected Cloud ThinLTO Object Cache hits >= 1 on PR edit, got {pr_tel:?}"
    );
    assert_eq!(pr_tel.local_fallback_jobs, 0, "{pr_tel:?}");

    let pr_wire = worker_proxy.snapshot().await;
    let pr_new_peer_tasks = pr_wire
        .backend_tasks
        .iter()
        .skip(cold_wire.backend_tasks.len())
        .filter(|(w, _)| w == "w-peer")
        .count();
    assert!(
        pr_new_peer_tasks >= 1 && (pr_new_peer_tasks as u64) < pr_tel.jobs,
        "expected peer to compile only modified modules on PR edit (new_peer_tasks={pr_new_peer_tasks}, total_jobs={})",
        pr_tel.jobs
    );
    let metrics = coord.state.metrics_snapshot();
    assert!(
        metrics.dtlto_cache_hits_total >= 1,
        "expected coordinator dtlto_cache_hits_total >= 1, got {metrics:?}"
    );
    eprintln!(
        "m4 Test 1 verified: cold(jobs={}, misses={}, peer_tasks={}), pr_edit(jobs={}, hits={}, misses={}, new_peer_tasks={})",
        cold_tel.jobs,
        cold_tel.misses,
        cold_peer_tasks,
        pr_tel.jobs,
        pr_tel.hits,
        pr_tel.misses,
        pr_new_peer_tasks
    );

    coord.wait_for_dtlto_transient_empty().await;
    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_transparent_lto_thin_whole_link_fallback_retries_original_thin_lto_and_skips_dtlto_ac() {
    let pair = discover_dtlto_host_pair();

    let coord = MultiTenantTestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.dtlto_transient_cas_max_bytes = 0;
        cfg.coordinator.max_cached_binary_bytes = 64 * 1024 * 1024;
    })
    .await;
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m4-t2-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m4-t2-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m4-t2-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 2);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    write_transparent_thinlto_workspace(ws.path(), "m4-fallback");
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
    let trace_path = scratch.path().join("trace_fallback.jsonl");

    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("SHARDC_TRACE_FILE", &trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "Test 2 transparent whole-link fallback build");

    let recs = parse_trace_jsonl(&trace_path);
    let bin_rec = find_crate_trace(&recs, "bin_app");
    assert_eq!(bin_rec.outcome, "remote_miss", "bin_app trace: {bin_rec:?}");
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "bin_app link_mode: {bin_rec:?}"
    );

    let app_bin = ws.path().join("target/shardc-full/release/bin_app");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-fallback:40");

    let wire = worker_proxy.snapshot().await;
    assert!(
        wire.request_blobs
            .iter()
            .any(|(w, r)| w == "w-leader" && !r.rejected_reason.is_empty()),
        "expected rejected ThinLtoRequestBlobs when dtlto_transient_cas_max_bytes=0: {:?}",
        wire.request_blobs
    );
    assert!(
        wire.backend_tasks.is_empty(),
        "expected 0 ThinLtoBackendTask during whole-link fallback: {:?}",
        wire.backend_tasks
    );
    assert!(
        wire.job_completed
            .iter()
            .any(|(w, jc)| w == "w-leader" && jc.dtlto_fallback),
        "expected JobCompleted.dtlto_fallback == true from w-leader: {:?}",
        wire.job_completed
    );
    for (_, jc) in &wire.job_completed {
        if let Some(ref res) = jc.result {
            assert_no_dtlto_intermediate_outputs(&res.outputs, "Test 2 JobCompleted");
        }
    }

    let execs = client_proxy.executions().await;
    let bin_exec = execs
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for bin_app");
    assert_eq!(
        bin_exec.request.thinlto_mode,
        ThinLtoMode::TransparentDtlto as i32
    );

    let bin_ev = bin_exec
        .completed_event()
        .expect("expected ExecuteEvent::Completed for bin_app");
    assert!(
        bin_ev.matched_action_key.is_none(),
        "dtlto_fallback must skip writing DTLTO AC entry (expected matched_action_key.is_none(), got {:?})",
        bin_ev.matched_action_key
    );

    // Verify DTLTO Action Cache entry is absent via GetActionResult on Coordinator.
    let bin_action_key = compute_action_key(&bin_exec.request);
    let tenant_ic = BearerAuthInterceptor::from_optional_token(Some(&tenant_secret)).unwrap();
    let mut exec_cli =
        ExecutionServiceClient::new(InterceptedService::new(coord.channel.clone(), tenant_ic));
    let gar = exec_cli
        .get_action_result(GetActionResultRequest {
            action_key: bin_action_key,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !gar.hit && gar.matched_action_key.is_none(),
        "expected empty DTLTO Action Cache entry after dtlto_fallback, got {gar:?}"
    );
    eprintln!(
        "m4 Test 2 verified: dtlto_fallback=true, matched_action_key=None, AC empty, binary ran cleanly"
    );

    coord.wait_for_dtlto_transient_empty().await;
    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_transparent_thinlto_kill_switch_and_disqualifiers_bypass_dtlto() {
    let pair = discover_dtlto_host_pair();

    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m4-t3-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m4-t3-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m4-t3-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 2);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);

    // Subcase 1: SHARDC_TRANSPARENT_THINLTO=0 kill-switch opts out to ThinLtoMode::Default.
    let ws1 = TempDir::new().unwrap();
    write_transparent_thinlto_workspace(ws1.path(), "m4-kill-switch");
    env.generate_lockfile(ws1.path()).await;
    let trace1 = scratch.path().join("trace_kill_switch.jsonl");
    let out1 = env
        .shardc_command(
            ws1.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("SHARDC_TRANSPARENT_THINLTO", "0")
        .env("SHARDC_TRACE_FILE", &trace1)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "Test 3a SHARDC_TRANSPARENT_THINLTO=0 build");

    let recs1 = parse_trace_jsonl(&trace1);
    let bin_rec1 = find_crate_trace(&recs1, "bin_app");
    assert_eq!(bin_rec1.outcome, "remote_miss", "{bin_rec1:?}");
    assert_eq!(
        bin_rec1.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "{bin_rec1:?}"
    );
    assert!(
        bin_rec1.dtlto_telemetry.is_none(),
        "kill-switch build must emit no dtlto_telemetry: {bin_rec1:?}"
    );
    let bin1 = ws1.path().join("target/shardc-full/release/bin_app");
    assert_is_elf64_executable_0755(&bin1);
    assert_eq!(run_binary_stdout(&bin1).await, "m4-kill-switch:40");

    let execs1 = client_proxy.executions().await;
    let bin_exec1 = execs1
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for kill-switch bin_app");
    assert_eq!(
        bin_exec1.request.thinlto_mode,
        ThinLtoMode::Default as i32,
        "SHARDC_TRANSPARENT_THINLTO=0 must send ThinLtoMode::Default"
    );

    // Subcase 2: `-C instrument-coverage` disqualifier bypasses TransparentDtlto.
    let ws2 = TempDir::new().unwrap();
    write_transparent_thinlto_workspace(ws2.path(), "m4-coverage");
    env.generate_lockfile(ws2.path()).await;
    let trace2 = scratch.path().join("trace_coverage.jsonl");
    let out2 = env
        .shardc_command(
            ws2.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("RUSTFLAGS", "-C instrument-coverage")
        .env("SHARDC_TRACE_FILE", &trace2)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "Test 3b -C instrument-coverage build");

    let bin2 = ws2.path().join("target/shardc-full/release/bin_app");
    assert_is_elf64_executable_0755(&bin2);
    let profraw_pattern = scratch.path().join("m4_cov_%p.profraw");
    let bin2_out = Command::new(&bin2)
        .env("LLVM_PROFILE_FILE", &profraw_pattern)
        .output()
        .await
        .unwrap();
    assert_output_ok(&bin2_out, "running -C instrument-coverage bin_app");
    assert_eq!(
        String::from_utf8_lossy(&bin2_out.stdout).trim(),
        "m4-coverage:40"
    );

    let execs2 = client_proxy.executions().await;
    let bin_exec2 = execs2
        .iter()
        .skip(execs1.len())
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for -C instrument-coverage bin_app");
    assert_eq!(
        bin_exec2.request.thinlto_mode,
        ThinLtoMode::Default as i32,
        "-C instrument-coverage must bypass TransparentDtlto"
    );

    // Subcase 3: `cdylib` crate type disqualifier bypasses TransparentDtlto.
    let ws3 = TempDir::new().unwrap();
    write_file(
        &ws3.path().join("Cargo.toml"),
        "[package]\nname = \"cdylib_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[profile.release]\nlto = \"thin\"\n",
    );
    write_file(
        &ws3.path().join("src/lib.rs"),
        "#[unsafe(no_mangle)]\npub extern \"C\" fn m4_cdylib_add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    env.generate_lockfile(ws3.path()).await;
    let trace3 = scratch.path().join("trace_cdylib.jsonl");
    let out3 = env
        .shardc_command(
            ws3.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("SHARDC_TRACE_FILE", &trace3)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "Test 3c cdylib -C lto=thin build");

    let cdylib_so = ws3.path().join("target/shardc-full/release/libcdylib_app.so");
    assert!(
        cdylib_so.is_file(),
        "expected compiled cdylib at {}",
        cdylib_so.display()
    );
    let recs3 = parse_trace_jsonl(&trace3);
    let cdylib_rec = find_crate_trace(&recs3, "cdylib_app");
    assert_eq!(cdylib_rec.outcome, "remote_miss", "{cdylib_rec:?}");

    let execs3 = client_proxy.executions().await;
    let cdylib_exec = execs3
        .iter()
        .skip(execs2.len())
        .find(|e| e.crate_name.as_deref() == Some("cdylib_app"))
        .expect("expected ExecuteRequest for cdylib_app");
    assert_eq!(
        cdylib_exec.request.thinlto_mode,
        ThinLtoMode::Default as i32,
        "cdylib must bypass TransparentDtlto"
    );

    let wire = worker_proxy.snapshot().await;
    assert!(
        wire.batch_submits.is_empty(),
        "expected 0 ThinLtoBatchSubmit across kill-switch & disqualifiers: {:?}",
        wire.batch_submits
    );
    assert!(
        wire.backend_tasks.is_empty(),
        "expected 0 ThinLtoBackendTask across kill-switch & disqualifiers: {:?}",
        wire.backend_tasks
    );
    eprintln!("m4 Test 3 verified: kill-switch, -C instrument-coverage, and cdylib all bypassed DTLTO cleanly");

    coord.wait_for_dtlto_transient_empty().await;
    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_default_workspace_libs_and_auto_cgu_uses_scoped_rlib_dtlto_and_prelink_hit() {
    let pair = discover_dtlto_host_pair();

    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m4-t4-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m4-t4-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m4-t4-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    write_unmodified_rlib_workspace(ws.path(), "m4-default-cold");
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"bin_app\"]\n\n[profile.release]\nlto = \"thin\"\ncodegen-units = 1\n",
    );
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path =
        write_default_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
    let cold_trace_path = scratch.path().join("trace_cold.jsonl");

    // 1. Cold build with zero thinlto_scope / thinlto_codegen_units overrides.
    let cold_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("SHARDC_TRACE_FILE", &cold_trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &cold_out,
        "Test 4 cold default WorkspaceLibs + Auto CGU release build",
    );

    let cold_recs = parse_trace_jsonl(&cold_trace_path);
    let lib_rec = find_crate_trace(&cold_recs, "lib_dep");
    assert_eq!(lib_rec.outcome, "remote_miss", "lib_dep trace: {lib_rec:?}");
    let bin_rec = find_crate_trace(&cold_recs, "bin_app");
    assert_eq!(bin_rec.outcome, "remote_miss", "bin_app trace: {bin_rec:?}");

    let app_bin = ws.path().join("target/shardc/release/bin_app");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-default-cold:40");

    let cold_execs = client_proxy.executions().await;
    let lib_exec = cold_execs
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("lib_dep"))
        .expect("expected ExecuteRequest for lib_dep");
    assert!(
        lib_exec
            .request
            .normalized_args
            .iter()
            .any(|a| a.contains("codegen-units=32")),
        "expected Auto CGU to lift lib_dep codegen-units=1 -> 32: {:?}",
        lib_exec.request.normalized_args
    );
    assert!(
        lib_exec
            .request
            .normalized_args
            .iter()
            .any(|a| a.contains("linker-plugin-lto")),
        "WorkspaceLibs must preserve Cargo's linker-plugin-lto on workspace lib_dep .rlib: {:?}",
        lib_exec.request.normalized_args
    );
    assert!(
        !lib_exec
            .request
            .normalized_args
            .iter()
            .any(|a| a.contains("embed-bitcode=no")),
        "lib_dep .rlib must retain bitcode (no embed-bitcode=no): {:?}",
        lib_exec.request.normalized_args
    );

    let bin_cold_exec = cold_execs
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for cold bin_app");
    assert_eq!(
        bin_cold_exec.request.thinlto_mode,
        ThinLtoMode::ScopedRlibDtlto as i32,
        "default WorkspaceLibs must select ThinLtoMode::ScopedRlibDtlto for bin_app"
    );
    let bin_cold_ev = bin_cold_exec
        .completed_event()
        .expect("expected ExecuteEvent::Completed for cold bin_app");
    let cold_tel = bin_cold_ev
        .dtlto_telemetry
        .as_ref()
        .expect("expected ExecuteEvent.dtlto_telemetry on cold ScopedRlibDtlto bin_app");
    assert!(
        cold_tel.jobs >= 1 && cold_tel.misses >= 1,
        "expected jobs >= 1 and misses >= 1 on cold ScopedRlibDtlto build, got {cold_tel:?}"
    );

    let cold_wire = worker_proxy.snapshot().await;
    coord.wait_for_dtlto_transient_empty().await;

    let deps_dir = ws.path().join("target/shardc/release/deps");
    let rlib_mtime_before = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("liblib_dep-") && s.ends_with(".rlib")
        })
        .expect("expected liblib_dep-*.rlib in target/shardc/release/deps")
        .metadata()
        .unwrap()
        .modified()
        .unwrap();

    // 2. Warm 1-line main.rs edit (same symbol set): must hit thinlto_prelink_v6 and bypass DTLTO.
    fs::remove_file(&app_bin).unwrap();
    write_bin_app_main(ws.path(), "m4-default-pr");

    let pr_trace_path = scratch.path().join("trace_pr.jsonl");
    let pr_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .env("SHARDC_TRACE_FILE", &pr_trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &pr_out,
        "Test 4 warm 1-line PR edit default WorkspaceLibs build",
    );

    let pr_recs = parse_trace_jsonl(&pr_trace_path);
    let pr_bin_rec = find_crate_trace(&pr_recs, "bin_app");
    assert_eq!(pr_bin_rec.outcome, "remote_miss", "{pr_bin_rec:?}");

    let rlib_mtime_after = fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with("liblib_dep-") && s.ends_with(".rlib")
        })
        .expect("expected liblib_dep-*.rlib after warm PR edit")
        .metadata()
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        rlib_mtime_before, rlib_mtime_after,
        "lib_dep .rlib must remain unmodified on 1-line bin_app edit"
    );

    let all_execs = client_proxy.executions().await;
    let bin_pr_exec = all_execs
        .iter()
        .skip(cold_execs.len())
        .find(|e| e.crate_name.as_deref() == Some("bin_app"))
        .expect("expected ExecuteRequest for warm PR-edited bin_app");
    assert_eq!(
        bin_pr_exec.request.thinlto_mode,
        ThinLtoMode::ScopedRlibDtlto as i32
    );
    let bin_pr_ev = bin_pr_exec
        .completed_event()
        .expect("expected ExecuteEvent::Completed for warm PR-edited bin_app");
    assert!(
        bin_pr_ev.dtlto_telemetry.as_ref().is_none_or(|t| {
            t.jobs == 0
                && t.hits == 0
                && t.misses == 0
                && t.local_fallback_jobs == 0
                && t.fallback_reason.is_empty()
        }),
        "expected thinlto_prelink_v6 hit to bypass DTLTO on warm 1-line edit, got {:?}",
        bin_pr_ev.dtlto_telemetry
    );

    let pr_wire = worker_proxy.snapshot().await;
    assert_eq!(
        pr_wire.batch_submits.len(),
        cold_wire.batch_submits.len(),
        "expected 0 new DTLTO batch_submits on thinlto_prelink_v6 hit"
    );
    assert_eq!(
        pr_wire.backend_tasks.len(),
        cold_wire.backend_tasks.len(),
        "expected 0 new DTLTO backend_tasks on thinlto_prelink_v6 hit"
    );

    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-default-pr:40");

    coord.wait_for_dtlto_transient_empty().await;
    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}
