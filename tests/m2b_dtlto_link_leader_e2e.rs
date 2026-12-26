#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::sysroot::build_client_base_sysroot;
use shardc::client::trace::TraceRecord;
use shardc::config::{
    Config, DEFAULT_MAX_JOB_FSIZE_BYTES, SANDBOX_MODE_LINUX_NS,
};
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
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, ClusterStatus, ConfirmDtltoOutputUploadRequest, ConfirmDtltoOutputUploadResponse,
    ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse, ConfirmRlibSplitUploadRequest,
    ConfirmRlibSplitUploadResponse,
    CoordinatorToWorker, DownloadBlobRequest, DtltoLeaderParkAck,
    DtltoLeaderParkRequest, DtltoLeaderResumeGrant, DtltoLeaderResumeRequest, DtltoTransientChunk,
    DtltoTransientUploadResponse, ExecuteCRequest, ExecuteCResponse, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, GetPresignedDownloadUrlsRequest,
    GetPresignedDownloadUrlsResponse, InputFile, InputKind, JobCompleted, LinkMode,
    LookupRlibSplitCacheRequest, LookupRlibSplitCacheResponse,
    MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    RequestDtltoOutputUploadUrlRequest, RequestDtltoOutputUploadUrlResponse,
    RequestPresignedUploadUrlsRequest, RequestPresignedUploadUrlsResponse,
    RequestRlibSplitUploadPlanRequest, RequestRlibSplitUploadPlanResponse, ThinLtoBackendDone,
    ThinLtoBackendTask, ThinLtoBatchCancel, ThinLtoBatchInputsReady, ThinLtoBatchSubmit,
    ThinLtoJobResult, ThinLtoRequestBlobs, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinJobDwoOutputsRequest, VerifyAndPinJobDwoOutputsResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::worker::bwrap::{WorkerSandboxMode, probe_bwrap_sandbox};
use shardc::worker::cgroup::CgroupCpuController;
use shardc::worker::clang::{DiscoveredDtltoClang, discover_dtlto_clang_backends};
use shardc::worker::executor::{
    ConfinedHostFile, DtltoBatchExecutionOutcome, DtltoHostBridge, DtltoLinkLeaderConfig,
    ExecutionContext, ExecutionOutcome, Executor as _, LocalProcessExecutor, OutputUploadEntry,
    OutputUploadPayload, OutputUploader, SlotControlMsg, SysrootLldConfig,
};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::safe_fs::open_confined_regular_file;
use shardc::worker::sandbox::SandboxManager;
use shardc::worker::seccomp::SeccompMode;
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
            eprintln!("m2b_dtlto_link_leader_e2e: bwrap unavailable, skipping: {e}");
            return None;
        }
    };
    let clangs = discover_dtlto_clang_backends();
    if clangs.is_empty() {
        eprintln!("m2b_dtlto_link_leader_e2e: no clang-22+ DTLTO backend found, skipping");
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
            "m2b_dtlto_link_leader_e2e: no matching (supports_dtlto_leader rustup toolchain, clang-<major>) pair found, skipping"
        );
        return None;
    };
    eprintln!(
        "m2b_dtlto_link_leader_e2e: using rustup toolchain {:?} (rustc {}, LLVM {}, clang {} at {})",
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

        let channel = Endpoint::from_shared(coord_url.clone())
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
    registrations: Vec<WorkerRegister>,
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
                        wire_in.lock().await.registrations.push(reg.clone());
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
}

struct ClientProxy {
    proxy_url: String,
    completed_results: Arc<Mutex<Vec<(Option<String>, ActionResult)>>>,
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

        let completed_results = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            completed_results: Arc::clone(&completed_results),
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
            completed_results,
            task,
        }
    }

    async fn completed_results(&self) -> Vec<(Option<String>, ActionResult)> {
        self.completed_results.lock().await.clone()
    }
}

struct ProxyExecutionService {
    upstream: Channel,
    completed_results: Arc<Mutex<Vec<(Option<String>, ActionResult)>>>,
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
        let mut upstream = self
            .client()
            .execute(forward_auth(&meta, req))
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        let completed_results = Arc::clone(&self.completed_results);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if let Some(execute_event::Event::Completed(ref res)) = ev.event {
                            completed_results
                                .lock()
                                .await
                                .push((crate_name.clone(), res.clone()));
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

fn write_two_crate_workspace(root: &Path, tag: &str) {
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
        "#[inline(never)]\npub fn compute_val(x: i32) -> i32 { x * 3 + 7 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        &format!(
            "fn main() {{\n    println!(\"{tag}:{{}}\", lib_dep::compute_val(11));\n}}\n"
        ),
    );
}

fn write_client_config(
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
            "[client]\ncoordinator_url = \"{coord_url}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\nthin_target = true\nthin_binaries = \"off\"\nthinlto_scope = \"full\"\nlocal_ac_enabled = false\n",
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
async fn m2b_real_rust_linker_plugin_lto_binary_distributes_thinlto_across_peer_with_cap_one() {
    let Some(pair) = discover_dtlto_host_pair() else {
        return;
    };

    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let tenant_quotas = TenantQuotas {
        max_concurrent_jobs: 1,
        ..TenantQuotas::pro()
    };
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(tenant_quotas),
        "m2b-t1-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m2b-t1-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m2b-t1-peer",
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
    write_two_crate_workspace(ws.path(), "m2b-t1-ok");
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);

    let sysroot = pair
        .toolchain
        .rustc_bin
        .parent()
        .and_then(Path::parent)
        .expect("rustc sysroot");
    let gcc_ld_dir = sysroot
        .join("lib/rustlib")
        .join(&pair.toolchain.info.host_triple)
        .join("bin/gcc-ld");
    assert!(
        gcc_ld_dir.is_dir(),
        "expected bundled gcc-ld dir at {}",
        gcc_ld_dir.display()
    );

    let rustflags = format!(
        "-C linker-plugin-lto -C link-arg=-B{} -C link-arg=-fuse-ld=lld",
        gcc_ld_dir.display()
    );
    let trace_path = scratch.path().join("trace.jsonl");
    let out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "Test 1 linker-plugin-lto distributed ThinLTO build");

    let recs = parse_trace_jsonl(&trace_path);
    let lib_rec = find_crate_trace(&recs, "lib_dep");
    assert_eq!(lib_rec.outcome, "remote_miss", "lib_dep trace: {lib_rec:?}");
    let bin_rec = find_crate_trace(&recs, "app_bin");
    assert_eq!(bin_rec.outcome, "remote_miss", "app_bin trace: {bin_rec:?}");
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "app_bin link_mode: {bin_rec:?}"
    );

    let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m2b-t1-ok:40");

    let wire = worker_proxy.snapshot().await;
    assert!(
        wire.batch_submits.iter().any(|(w, _)| w == "w-leader"),
        "expected ThinLtoBatchSubmit from w-leader: {:?}",
        wire.batch_submits
    );
    assert!(
        wire.request_blobs
            .iter()
            .any(|(w, r)| w == "w-leader" && r.rejected_reason.is_empty()),
        "expected accepted ThinLtoRequestBlobs for w-leader: {:?}",
        wire.request_blobs
    );
    assert!(
        wire.park_requests.iter().any(|(w, _)| w == "w-leader"),
        "expected DtltoLeaderParkRequest from w-leader"
    );
    assert!(
        wire.park_acks
            .iter()
            .any(|(w, a)| w == "w-leader" && a.parked),
        "expected DtltoLeaderParkAck(parked=true) for w-leader: {:?}",
        wire.park_acks
    );
    assert!(
        wire.resume_requests.iter().any(|(w, _)| w == "w-leader"),
        "expected DtltoLeaderResumeRequest from w-leader"
    );
    assert!(
        wire.resume_grants
            .iter()
            .any(|(w, g)| w == "w-leader" && g.granted_slots >= 1),
        "expected DtltoLeaderResumeGrant(>=1) for w-leader: {:?}",
        wire.resume_grants
    );

    let peer_tasks: Vec<_> = wire
        .backend_tasks
        .iter()
        .filter(|(w, _)| w == "w-peer")
        .collect();
    assert!(
        !peer_tasks.is_empty(),
        "expected >= 1 ThinLtoBackendTask executed on w-peer, got {wire:?}"
    );
    let peer_dones_ok = wire
        .backend_dones
        .iter()
        .filter(|(w, d)| w == "w-peer" && d.ok)
        .count();
    assert!(
        peer_dones_ok >= peer_tasks.len(),
        "expected all w-peer ThinLtoBackendDone ok=true (tasks={}, dones_ok={peer_dones_ok}): {:?}",
        peer_tasks.len(),
        wire.backend_dones
    );
    assert!(
        wire.backend_tasks.iter().all(|(w, _)| w != "w-leader"),
        "w-leader had stripped dtlto_clang_backends so must receive 0 ThinLtoBackendTask"
    );
    assert!(
        !wire.job_results.is_empty()
            && wire
                .job_results
                .iter()
                .all(|(w, r)| w == "w-leader" && !r.compile_locally),
        "expected remote ThinLtoJobResult(compile_locally=false) on w-leader: {:?}",
        wire.job_results
    );
    eprintln!(
        "m2b Test 1 verified: peer_tasks={}, peer_dones_ok={}, park_acks={}, resume_grants={}",
        peer_tasks.len(),
        peer_dones_ok,
        wire.park_acks.len(),
        wire.resume_grants.len()
    );

    // Verify zero leaked DTLTO intermediates in ActionResult.outputs (both worker and client views).
    let leader_bin_completed = wire
        .job_completed
        .iter()
        .filter(|(w, _)| w == "w-leader")
        .filter_map(|(_, jc)| jc.result.as_ref())
        .collect::<Vec<_>>();
    assert!(
        !leader_bin_completed.is_empty(),
        "expected JobCompleted from w-leader"
    );
    for res in leader_bin_completed {
        assert_no_dtlto_intermediate_outputs(&res.outputs, "worker JobCompleted");
    }

    let client_completed = client_proxy.completed_results().await;
    let app_client_res = client_completed
        .iter()
        .find(|(k, _)| k.as_deref() == Some("app_bin"))
        .map(|(_, r)| r)
        .expect("expected ExecuteEvent::Completed for app_bin");
    assert_no_dtlto_intermediate_outputs(&app_client_res.outputs, "client ExecuteEvent::Completed");

    coord.wait_for_dtlto_transient_empty().await;

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2b_tier1_per_module_local_fallback_and_tier2_whole_link_fallback_produce_valid_binary() {
    let Some(pair) = discover_dtlto_host_pair() else {
        return;
    };

    let sysroot = pair
        .toolchain
        .rustc_bin
        .parent()
        .and_then(Path::parent)
        .expect("rustc sysroot");
    let gcc_ld_dir = sysroot
        .join("lib/rustlib")
        .join(&pair.toolchain.info.host_triple)
        .join("bin/gcc-ld");
    let rustflags = format!(
        "-C linker-plugin-lto -C link-arg=-B{} -C link-arg=-fuse-ld=lld",
        gcc_ld_dir.display()
    );

    // Part (a): Tier-1 per-module host-sandboxed local clang fallback.
    // Only w-leader is connected, and proxy strips dtlto_clang_backends on Coordinator while
    // w-leader still keeps its real local clang-<major> in DtltoLinkLeaderConfig.
    {
        let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
        let tenant_secret = coord.create_token(
            AuthRole::Tenant,
            Some("acme"),
            None,
            Some(TenantQuotas::pro()),
            "m2b-t2a-tenant",
        );
        let leader_secret = coord.create_token(
            AuthRole::Worker,
            None,
            Some("w-leader"),
            None,
            "m2b-t2a-leader",
        );

        let worker_proxy = WorkerDtltoProxy::start(
            coord.channel.clone(),
            HashSet::from(["w-leader".to_string()]),
            HashSet::new(),
        )
        .await;
        let client_proxy = ClientProxy::start(coord.channel.clone()).await;

        let w_leader =
            RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 2);
        coord.wait_for_worker_registered("w-leader").await;

        let env = ClientTestEnv::new(pair.rustup_name.clone());
        let ws = TempDir::new().unwrap();
        write_two_crate_workspace(ws.path(), "m2b-tier1-ok");
        env.generate_lockfile(ws.path()).await;

        let scratch = TempDir::new().unwrap();
        let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
        let trace_path = scratch.path().join("trace_t1.jsonl");

        let out = env
            .shardc_command(
                ws.path(),
                &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
            )
            .env("RUSTFLAGS", &rustflags)
            .env("SHARDC_TRACE_FILE", &trace_path)
            .output()
            .await
            .unwrap();
        assert_output_ok(&out, "Test 2a Tier-1 local fallback build");

        let recs = parse_trace_jsonl(&trace_path);
        let bin_rec = find_crate_trace(&recs, "app_bin");
        assert_eq!(bin_rec.outcome, "remote_miss", "app_bin trace: {bin_rec:?}");
        assert_eq!(
            bin_rec.link_mode.as_deref(),
            Some("client_virtual_sysroot"),
            "app_bin link_mode: {bin_rec:?}"
        );

        let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
        assert_is_elf64_executable_0755(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "m2b-tier1-ok:40");

        let wire = worker_proxy.snapshot().await;
        assert!(
            wire.park_acks
                .iter()
                .any(|(w, a)| w == "w-leader" && a.parked),
            "expected w-leader park ack in Tier-1 fallback"
        );
        assert!(
            wire.resume_grants
                .iter()
                .any(|(w, g)| w == "w-leader" && g.granted_slots >= 1),
            "expected w-leader resume grant in Tier-1 fallback"
        );
        assert!(
            wire.job_results
                .iter()
                .any(|(w, r)| w == "w-leader" && r.compile_locally),
            "expected ThinLtoJobResult(compile_locally=true) in Tier-1 fallback: {:?}",
            wire.job_results
        );
        assert!(
            wire.backend_tasks.is_empty(),
            "expected 0 remote ThinLtoBackendTask in Tier-1 fallback: {:?}",
            wire.backend_tasks
        );
        eprintln!(
            "m2b Test 2a Tier-1 local clang fallback verified: local_results={}, peer_tasks=0",
            wire.job_results.iter().filter(|(_, r)| r.compile_locally).count()
        );
        for (_, jc) in &wire.job_completed {
            if let Some(ref res) = jc.result {
                assert_no_dtlto_intermediate_outputs(&res.outputs, "Tier-1 JobCompleted");
            }
        }
        coord.wait_for_dtlto_transient_empty().await;

        env.shutdown_daemon().await;
        w_leader.shutdown().await;
        coord.shutdown().await;
    }

    // Part (b): Tier-2 whole-link fallback when dtlto_transient_cas_max_bytes = 0.
    {
        let coord = MultiTenantTestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.dtlto_transient_cas_max_bytes = 0;
        })
        .await;
        let tenant_secret = coord.create_token(
            AuthRole::Tenant,
            Some("acme"),
            None,
            Some(TenantQuotas::pro()),
            "m2b-t2b-tenant",
        );
        let leader_secret = coord.create_token(
            AuthRole::Worker,
            None,
            Some("w-leader"),
            None,
            "m2b-t2b-leader",
        );
        let peer_secret = coord.create_token(
            AuthRole::Worker,
            None,
            Some("w-peer"),
            None,
            "m2b-t2b-peer",
        );

        let worker_proxy = WorkerDtltoProxy::start(
            coord.channel.clone(),
            HashSet::from(["w-leader".to_string()]),
            HashSet::from(["w-peer".to_string()]),
        )
        .await;
        let client_proxy = ClientProxy::start(coord.channel.clone()).await;

        let w_leader =
            RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 2);
        let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
        coord.wait_for_worker_registered("w-leader").await;
        coord.wait_for_worker_registered("w-peer").await;

        let env = ClientTestEnv::new(pair.rustup_name.clone());
        let ws = TempDir::new().unwrap();
        write_two_crate_workspace(ws.path(), "m2b-tier2-ok");
        env.generate_lockfile(ws.path()).await;

        let scratch = TempDir::new().unwrap();
        let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
        let trace_path = scratch.path().join("trace_t2.jsonl");

        let out = env
            .shardc_command(
                ws.path(),
                &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
            )
            .env("RUSTFLAGS", &rustflags)
            .env("SHARDC_TRACE_FILE", &trace_path)
            .output()
            .await
            .unwrap();
        assert_output_ok(&out, "Test 2b Tier-2 whole-link fallback build");

        let recs = parse_trace_jsonl(&trace_path);
        let bin_rec = find_crate_trace(&recs, "app_bin");
        assert_eq!(bin_rec.outcome, "remote_miss", "app_bin trace: {bin_rec:?}");
        assert_eq!(
            bin_rec.link_mode.as_deref(),
            Some("client_virtual_sysroot"),
            "app_bin link_mode: {bin_rec:?}"
        );

        let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
        assert_is_elf64_executable_0755(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "m2b-tier2-ok:40");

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
            "expected 0 ThinLtoBackendTask in Tier-2 fallback: {:?}",
            wire.backend_tasks
        );
        eprintln!(
            "m2b Test 2b Tier-2 whole-link fallback verified: rejected={:?}, peer_tasks=0",
            wire.request_blobs
                .iter()
                .find(|(_, r)| !r.rejected_reason.is_empty())
                .map(|(_, r)| r.rejected_reason.as_str())
        );
        for (_, jc) in &wire.job_completed {
            if let Some(ref res) = jc.result {
                assert_no_dtlto_intermediate_outputs(&res.outputs, "Tier-2 JobCompleted");
            }
        }
        coord.wait_for_dtlto_transient_empty().await;

        env.shutdown_daemon().await;
        w_leader.shutdown().await;
        w_peer.shutdown().await;
        coord.shutdown().await;
    }
}

struct TestGrpcDtltoHostBridge {
    leader_tx: mpsc::Sender<WorkerToCoordinator>,
    dtlto_client: DtltoServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    cas_client: CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    rx: Mutex<mpsc::UnboundedReceiver<coordinator_to_worker::Msg>>,
}

impl TestGrpcDtltoHostBridge {
    async fn recv_matching<T>(
        &self,
        label: &str,
        mut matcher: impl FnMut(&coordinator_to_worker::Msg) -> Option<T>,
    ) -> Result<T, String> {
        let mut rx = self.rx.lock().await;
        tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(msg) = rx.recv().await {
                if let Some(v) = matcher(&msg) {
                    return Ok(v);
                }
            }
            Err(format!("leader stream closed waiting for {label}"))
        })
        .await
        .map_err(|_| format!("timed out waiting for {label}"))?
    }
}

#[async_trait::async_trait]
impl DtltoHostBridge for TestGrpcDtltoHostBridge {
    async fn submit_and_upload_missing(
        &self,
        submit: ThinLtoBatchSubmit,
        digest_to_host_file: HashMap<String, ConfinedHostFile>,
    ) -> Result<(), String> {
        let batch_id = submit.batch_id.clone();
        let parent_job_id = submit.parent_job_id.clone();
        self.leader_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(submit)),
            })
            .await
            .map_err(|_| "failed sending ThinLtoBatchSubmit".to_string())?;

        let req_blobs = self
            .recv_matching("ThinLtoRequestBlobs", |m| match m {
                coordinator_to_worker::Msg::ThinLtoRequestBlobs(r) if r.batch_id == batch_id => {
                    Some(r.clone())
                }
                _ => None,
            })
            .await?;
        if !req_blobs.rejected_reason.is_empty() {
            return Err(req_blobs.rejected_reason);
        }

        if !req_blobs.missing_digests.is_empty() {
            let expected = req_blobs.missing_digests.len();
            let mut items = Vec::with_capacity(expected);
            for d in req_blobs.missing_digests {
                let hf = digest_to_host_file
                    .get(&d)
                    .cloned()
                    .ok_or_else(|| format!("missing ConfinedHostFile for {d}"))?;
                items.push((d, hf));
            }
            let batch_id_c = batch_id.clone();
            let chunks = tokio::task::spawn_blocking(move || -> Result<Vec<DtltoTransientChunk>, String> {
                use std::io::Read as _;
                let mut out = Vec::new();
                for (digest, hf) in items {
                    let mut file = open_confined_regular_file(&hf.root_dir, &hf.rel_path)
                        .map_err(|e| format!("open_confined_regular_file({digest}): {e}"))?;
                    let mut buf = Vec::new();
                    file.read_to_end(&mut buf)
                        .map_err(|e| format!("read confined DTLTO blob {digest}: {e}"))?;
                    let raw_chunks = encode_blob_chunks(&digest, &buf)
                        .map_err(|e| format!("encode_blob_chunks({digest}): {e}"))?;
                    for (idx, c) in raw_chunks.into_iter().enumerate() {
                        out.push(DtltoTransientChunk {
                            batch_id: if idx == 0 { batch_id_c.clone() } else { String::new() },
                            digest: if idx == 0 { digest.clone() } else { String::new() },
                            total_size: if idx == 0 { buf.len() as u64 } else { 0 },
                            offset: c.offset,
                            zstd_data: c.zstd_data,
                            raw_len: u64::from(c.raw_len),
                        });
                    }
                }
                Ok(out)
            })
            .await
            .map_err(|e| format!("upload chunk builder panicked: {e}"))??;

            let mut cli = self.dtlto_client.clone();
            let resp = cli
                .upload_transient_blobs(tokio_stream::iter(chunks))
                .await
                .map_err(|e| format!("UploadTransientBlobs failed: {e}"))?
                .into_inner();
            if resp.blobs_uploaded as usize != expected {
                self.cancel_batch(&batch_id, &parent_job_id, "upload count mismatch")
                    .await;
                return Err(format!(
                    "uploaded {} blobs, expected {expected}",
                    resp.blobs_uploaded
                ));
            }
        }
        Ok(())
    }

    async fn run_batch_and_collect_results(
        &self,
        batch_id: &str,
        parent_job_id: &str,
        job_count: usize,
    ) -> Result<DtltoBatchExecutionOutcome, String> {
        self.leader_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                    ThinLtoBatchInputsReady {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                    },
                )),
            })
            .await
            .map_err(|_| "failed sending ThinLtoBatchInputsReady".to_string())?;

        let mut results = Vec::with_capacity(job_count);
        while results.len() < job_count {
            enum Ev {
                Res(ThinLtoJobResult),
                Rejected(String),
            }
            let ev = self
                .recv_matching("ThinLtoJobResult", |m| match m {
                    coordinator_to_worker::Msg::ThinLtoJobResult(r) if r.batch_id == batch_id => {
                        Some(Ev::Res(r.clone()))
                    }
                    coordinator_to_worker::Msg::ThinLtoRequestBlobs(r)
                        if r.batch_id == batch_id && !r.rejected_reason.is_empty() =>
                    {
                        Some(Ev::Rejected(r.rejected_reason.clone()))
                    }
                    _ => None,
                })
                .await?;
            match ev {
                Ev::Res(r) => results.push(r),
                Ev::Rejected(reason) => return Err(reason),
            }
        }
        Ok(DtltoBatchExecutionOutcome { results })
    }

    async fn download_output_object(
        &self,
        digest: &str,
        expected_raw_size: u64,
    ) -> Result<Vec<u8>, String> {
        let mut cli = self.cas_client.clone();
        let mut stream = cli
            .download_blob(DownloadBlobRequest {
                digest: digest.to_string(),
                preferred_zstd_level: 0,
            })
            .await
            .map_err(|e| format!("DownloadBlob({digest}): {e}"))?
            .into_inner();
        let mut out = Vec::with_capacity(expected_raw_size as usize);
        while let Some(chunk) = stream
            .message()
            .await
            .map_err(|e| format!("DownloadBlob stream({digest}): {e}"))?
        {
            let dec = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                .map_err(|e| format!("decompress_chunk({digest}): {e}"))?;
            out.extend_from_slice(&dec);
        }
        Ok(out)
    }

    async fn cancel_batch(&self, batch_id: &str, parent_job_id: &str, reason: &str) {
        let _ = self
            .leader_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchCancel(
                    ThinLtoBatchCancel {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.to_string(),
                        reason: reason.to_string(),
                    },
                )),
            })
            .await;
    }
}

struct TestCasUploader {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

impl TestCasUploader {
    fn new() -> Self {
        Self {
            blobs: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait::async_trait]
impl OutputUploader for TestCasUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        self.blobs.lock().await.insert(digest.to_string(), data);
        Ok(())
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        for entry in entries {
            let bytes = match entry.payload {
                OutputUploadPayload::Bytes(b) => b,
                OutputUploadPayload::File { path, .. } => tokio::fs::read(&path).await?,
            };
            self.blobs.lock().await.insert(entry.digest, bytes);
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2b_whole_archive_constructor_preserved_during_rlib_unpacking() {
    let Some(pair) = discover_dtlto_host_pair() else {
        return;
    };

    let coord = MultiTenantTestCoordinator::start_with_config(|_| {}).await;
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m2b-t3-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m2b-t3-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m2b-t3-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;

    // Real linux-ns Peer Worker (toolchains stripped by proxy so only DTLTO tasks run on it).
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 2);
    coord.wait_for_worker_registered("w-peer").await;

    // Precompile real -C linker-plugin-lto libctor.rlib (with .init_array constructor) + main.o
    // (helper object with helper_val() compiled as bitcode .o).
    let build_dir = TempDir::new().unwrap();
    let ctor_rs = build_dir.path().join("ctor.rs");
    let libctor_rlib = build_dir.path().join("libctor.rlib");
    write_file(
        &ctor_rs,
        r#"
unsafe extern "C" {
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
}

#[unsafe(no_mangle)]
pub extern "C" fn m2b_ctor_init() {
    let msg = b"CTOR_RAN\n";
    unsafe {
        write(1, msg.as_ptr(), msg.len());
    }
}

#[used]
#[unsafe(link_section = ".init_array")]
pub static M2B_CTOR_PTR: extern "C" fn() = m2b_ctor_init;
"#,
    );
    let mut ctor_cmd = Command::new(&pair.toolchain.rustc_bin);
    for key in SANITIZED_ENV_VARS {
        ctor_cmd.env_remove(key);
    }
    let ctor_out = ctor_cmd
        .args([
            "--crate-type",
            "rlib",
            "--crate-name",
            "ctor",
            "-C",
            "linker-plugin-lto",
            "-C",
            "opt-level=2",
            ctor_rs.to_str().unwrap(),
            "-o",
            libctor_rlib.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_output_ok(&ctor_out, "compile -C linker-plugin-lto libctor.rlib");

    let helper_rs = build_dir.path().join("helper.rs");
    let helper_o = build_dir.path().join("main.o");
    write_file(
        &helper_rs,
        r#"
#[unsafe(no_mangle)]
pub extern "C" fn helper_val() -> i32 {
    77
}
"#,
    );
    let mut helper_cmd = Command::new(&pair.toolchain.rustc_bin);
    for key in SANITIZED_ENV_VARS {
        helper_cmd.env_remove(key);
    }
    let helper_out = helper_cmd
        .args([
            "--crate-type",
            "lib",
            "--emit=obj",
            "-C",
            "linker-plugin-lto",
            "-C",
            "opt-level=2",
            helper_rs.to_str().unwrap(),
            "-o",
            helper_o.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_output_ok(&helper_out, "compile -C linker-plugin-lto main.o");

    // Connect Link Leader session through WorkerDtltoProxy so Coordinator dispatches a real
    // parent job and routes DTLTO batch/park/resume/peer tasks end-to-end.
    let proxy_channel = Endpoint::from_shared(worker_proxy.proxy_url.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let leader_ic = BearerAuthInterceptor::from_optional_token(Some(&leader_secret)).unwrap();
    let mut leader_wrk =
        WorkerServiceClient::new(InterceptedService::new(proxy_channel.clone(), leader_ic.clone()));
    let (leader_tx, leader_rx_in) = mpsc::channel::<WorkerToCoordinator>(64);
    let mut leader_tc = pair.toolchain.info.clone();
    leader_tc.supports_dtlto_leader = true;
    leader_tc.supports_bundled_rust_lld = true;
    leader_tc.supports_sysroot_lld_linking = true;
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "w-leader".to_string(),
                cpu_cores: 2,
                max_concurrent_jobs: 2,
                toolchains: vec![leader_tc],
                glibc_version: shardc::worker::toolchain::detect_glibc_version(),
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
    let mut leader_stream = leader_wrk
        .worker_session(ReceiverStream::new(leader_rx_in))
        .await
        .unwrap()
        .into_inner();
    match leader_stream.message().await.unwrap().unwrap().msg {
        Some(coordinator_to_worker::Msg::Registered(_)) => {}
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
    coord.wait_for_worker_registered("w-leader").await;

    let tenant_ic = BearerAuthInterceptor::from_optional_token(Some(&tenant_secret)).unwrap();
    let mut exec_cli =
        ExecutionServiceClient::new(InterceptedService::new(coord.channel.clone(), tenant_ic));
    let mut exec_stream = exec_cli
        .execute(ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: pair.toolchain.info.rustc_release.clone(),
            rustc_commit_hash: pair.toolchain.info.commit_hash.clone(),
            rustc_commit_date: pair.toolchain.info.commit_date.clone(),
            host_triple: pair.toolchain.info.host_triple.clone(),
            target_triple: pair.toolchain.info.host_triple.clone(),
            llvm_version: pair.toolchain.info.llvm_version.clone(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "m2b_whole_archive_parent".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
            link_mode: LinkMode::None as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();

    let parent_job_id = loop {
        match leader_stream.message().await.unwrap().unwrap().msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => break aj.job_id,
            _ => continue,
        }
    };

    let (park_ack_tx, park_ack_rx) = mpsc::unbounded_channel::<DtltoLeaderParkAck>();
    let (resume_grant_tx, resume_grant_rx) = mpsc::unbounded_channel::<DtltoLeaderResumeGrant>();
    let (bridge_msg_tx, bridge_msg_rx) = mpsc::unbounded_channel::<coordinator_to_worker::Msg>();
    let pump_task = tokio::spawn(async move {
        while let Ok(Some(msg)) = leader_stream.message().await {
            if let Some(m) = msg.msg {
                match m {
                    coordinator_to_worker::Msg::DtltoLeaderParkAck(a) => {
                        let _ = park_ack_tx.send(a);
                    }
                    coordinator_to_worker::Msg::DtltoLeaderResumeGrant(g) => {
                        let _ = resume_grant_tx.send(g);
                    }
                    other => {
                        let _ = bridge_msg_tx.send(other);
                    }
                }
            }
        }
    });

    let (slot_tx, mut slot_rx) = mpsc::unbounded_channel::<SlotControlMsg>();
    let slot_leader_tx = leader_tx.clone();
    let slot_job_id = parent_job_id.clone();
    let slot_task = tokio::spawn(async move {
        let mut park_rx = park_ack_rx;
        let mut resume_rx = resume_grant_rx;
        while let Some(msg) = slot_rx.recv().await {
            match msg {
                SlotControlMsg::Release(_) => {}
                SlotControlMsg::RequestBoost { reply_tx, .. } => {
                    let _ = reply_tx.send(1);
                }
                SlotControlMsg::ParkDtlto { reply_tx } => {
                    let _ = slot_leader_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::DtltoLeaderPark(
                                DtltoLeaderParkRequest {
                                    job_id: slot_job_id.clone(),
                                },
                            )),
                        })
                        .await;
                    let parked = park_rx.recv().await.is_some_and(|a| a.parked);
                    let _ = reply_tx.send(parked);
                }
                SlotControlMsg::ResumeDtlto {
                    desired_extra,
                    reply_tx,
                } => {
                    let _ = slot_leader_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::DtltoLeaderResume(
                                DtltoLeaderResumeRequest {
                                    job_id: slot_job_id.clone(),
                                    desired_extra_slots: desired_extra,
                                },
                            )),
                        })
                        .await;
                    let granted = resume_rx.recv().await.map_or(0, |g| g.granted_slots);
                    let _ = reply_tx.send(granted);
                }
            }
        }
    });

    // Materialize sandbox with virtual sysroot, main.rs, precompiled main.o, and libctor.rlib.
    let sandbox_root = WritableTempDir::new();
    let mgr = SandboxManager::new(
        sandbox_root.path().join("cas"),
        sandbox_root.path().join("work"),
        64 * 1024 * 1024,
        true,
    )
    .unwrap();
    let base_sysroot = build_client_base_sysroot(&pair.toolchain.info.host_triple).unwrap();
    let _sysroot_pin = mgr
        .tree_cache
        .put_bundle(
            &base_sysroot.digest,
            &base_sysroot.bytes,
            Duration::from_secs(60),
            &mgr.cas,
        )
        .unwrap();

    let main_rs_bytes = br#"
unsafe extern "C" {
    fn helper_val() -> i32;
}

fn main() {
    let v = unsafe { helper_val() };
    println!("MAIN_RAN:{v}");
}
"#;
    let libctor_bytes = fs::read(&libctor_rlib).unwrap();
    let helper_o_bytes = fs::read(&helper_o).unwrap();
    let main_digest = mgr
        .cas
        .put_bytes(None, false, main_rs_bytes, Duration::from_secs(60))
        .unwrap();
    let libctor_digest = mgr
        .cas
        .put_bytes(None, false, &libctor_bytes, Duration::from_secs(60))
        .unwrap();
    let helper_o_digest = mgr
        .cas
        .put_bytes(None, false, &helper_o_bytes, Duration::from_secs(60))
        .unwrap();

    let sandbox = mgr
        .materialize(
            &parent_job_id,
            &[
                InputFile {
                    canonical_path: "sysroot".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: base_sysroot.digest,
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/main.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: main_digest,
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/libctor.rlib".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: libctor_digest,
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/main.o".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: helper_o_digest,
                    symlink_target: String::new(),
                },
            ],
        )
        .unwrap();

    let bridge: Arc<dyn DtltoHostBridge> = Arc::new(TestGrpcDtltoHostBridge {
        leader_tx: leader_tx.clone(),
        dtlto_client: DtltoServiceClient::new(InterceptedService::new(
            proxy_channel.clone(),
            leader_ic.clone(),
        ))
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        cas_client: CasServiceClient::new(InterceptedService::new(proxy_channel, leader_ic))
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        rx: Mutex::new(bridge_msg_rx),
    });

    let lld_bin = pair
        .toolchain
        .lld_bin
        .clone()
        .expect("toolchain bundled rust-lld");
    let executor = LocalProcessExecutor::with_sandbox_mode(WorkerSandboxMode::LinuxNs {
        bwrap_bin: pair.bwrap_bin.clone(),
        max_job_fsize_bytes: DEFAULT_MAX_JOB_FSIZE_BYTES,
        helper_exe: None,
        cgroup_cpu: CgroupCpuController::Disabled,
        seccomp_mode: SeccompMode::Enforce,
    });
    let uploader = Arc::new(TestCasUploader::new());
    let (_cancel_tx, cancel_rx) = oneshot::channel();
    let outcome = executor
        .execute(
            ExecutionContext {
                job_id: parent_job_id.clone(),
                rustc_bin: pair.toolchain.rustc_bin.clone(),
                sandbox,
                normalized_args: vec![
                    "--crate-name".to_string(),
                    "ctor_app".to_string(),
                    "--crate-type".to_string(),
                    "bin".to_string(),
                    "-C".to_string(),
                    "linker-plugin-lto".to_string(),
                    "-C".to_string(),
                    "opt-level=2".to_string(),
                    "-C".to_string(),
                    "link-arg=-Wl,--whole-archive".to_string(),
                    "-C".to_string(),
                    "link-arg=/__shardc__/src/libctor.rlib".to_string(),
                    "-C".to_string(),
                    "link-arg=-Wl,--no-whole-archive".to_string(),
                    "-C".to_string(),
                    "link-arg=/__shardc__/src/main.o".to_string(),
                    "--out-dir".to_string(),
                    "/__shardc__/emit".to_string(),
                    "/__shardc__/src/main.rs".to_string(),
                ],
                normalized_env: Vec::new(),
                timeout: Duration::from_secs(120),
                jobserver_fifo: None,
                pipelined_tx: None,
                shard_execution: None,
                link_mode: LinkMode::ClientVirtualSysroot,
                worker_glibc: None,
                sysroot_lld: Some(SysrootLldConfig {
                    lld_bin,
                    driver_bin: PathBuf::from(SHARDC_BIN),
                    target_triple: pair.toolchain.info.host_triple.clone(),
                    dsymutil_bin: None,
                }),
                bitcode_shard: None,
                parallel_frontend_threads: 0,
                cpu_slots: 1,
                min_memory_bytes: 0,
                slot_control_tx: Some(slot_tx),
                rustdoc_test: None,
                dtlto_config: Some(DtltoLinkLeaderConfig {
                    llvm_major: pair.llvm_major,
                    target_triple: pair.toolchain.info.host_triple.clone(),
                    bridge,
                    local_clang_bin: None,
                    work_dir: sandbox_root.path().join("work"),
                    transparent_dtlto: false,
                    tenant_id: String::new(),
                    scoped_rlib_dtlto: false,
                    prelink_cache: None,
                    cas: None,
                    mold_bin: None,
                    rlib_unpack_cache: None,
                    input_rlib_digests: Arc::new(HashMap::new()),
                    split_dwarf: None,
                    rlib_split_fetcher: None,
                    rlib_split_publisher: None,
                }),
                real_ws_manifest_root: None,
                post_link_bg_tx: None,
                fast_rmeta: None,
            },
            cancel_rx,
            uploader.clone(),
        )
        .await;

    let (result, inline_outputs) = match outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => {
            assert_eq!(
                result.exit_code,
                0,
                "whole-archive link failed: stderr={}",
                String::from_utf8_lossy(&result.stderr)
            );
            (result, inline_outputs)
        }
        other => panic!("expected ExecutionOutcome::Completed, got {other:?}"),
    };
    assert_no_dtlto_intermediate_outputs(&result.outputs, "Test 3 ActionResult");

    let exe_out = result
        .outputs
        .iter()
        .find(|o| o.rel_path == "ctor_app")
        .expect("expected ctor_app in ActionResult.outputs");
    let exe_bytes = if let Some(inl) = inline_outputs.iter().find(|i| i.digest == exe_out.digest) {
        if inl.is_zstd {
            decompress_chunk(&inl.data, inl.raw_len as usize).unwrap()
        } else {
            inl.data.clone()
        }
    } else {
        let blobs = uploader.blobs.lock().await;
        blobs
            .get(&exe_out.digest)
            .expect("expected ctor_app blob in uploader")
            .clone()
    };

    let out_bin_dir = TempDir::new().unwrap();
    let out_bin_path = out_bin_dir.path().join("ctor_app");
    fs::write(&out_bin_path, &exe_bytes).unwrap();
    fs::set_permissions(&out_bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_is_elf64_executable_0755(&out_bin_path);
    assert_eq!(
        run_binary_stdout(&out_bin_path).await,
        "CTOR_RAN\nMAIN_RAN:77"
    );

    let wire = worker_proxy.snapshot().await;
    let peer_tasks = wire
        .backend_tasks
        .iter()
        .filter(|(w, _)| w == "w-peer")
        .count();
    assert!(
        peer_tasks >= 1,
        "expected >= 1 ThinLtoBackendTask distributed to w-peer, got {wire:?}"
    );
    assert!(
        wire.backend_dones
            .iter()
            .any(|(w, d)| w == "w-peer" && d.ok),
        "expected w-peer ThinLtoBackendDone(ok=true): {:?}",
        wire.backend_dones
    );
    assert!(
        wire.park_acks
            .iter()
            .any(|(w, a)| w == "w-leader" && a.parked),
        "expected w-leader ParkAck(true)"
    );
    assert!(
        wire.resume_grants
            .iter()
            .any(|(w, g)| w == "w-leader" && g.granted_slots >= 1),
        "expected w-leader ResumeGrant(>=1)"
    );
    eprintln!(
        "m2b Test 3 --whole-archive constructor verified: peer_tasks={}, ctor+main output OK",
        peer_tasks
    );

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: parent_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    ..Default::default()
                }),
                duration_ms: 10,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    while let Ok(Some(ev)) = exec_stream.message().await {
        if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
            break;
        }
    }
    coord.wait_for_dtlto_transient_empty().await;

    drop(leader_tx);
    slot_task.abort();
    pump_task.abort();
    w_peer.shutdown().await;
    coord.shutdown().await;
}
