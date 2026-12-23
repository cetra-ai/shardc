#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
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
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, ClusterStatus, ConfirmDtltoOutputUploadRequest, ConfirmDtltoOutputUploadResponse,
    ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse, ConfirmRlibSplitUploadRequest,
    ConfirmRlibSplitUploadResponse, CoordinatorToWorker,
    DownloadBlobRequest, DtltoTransientChunk, DtltoTransientUploadResponse, ExecuteCRequest,
    ExecuteCResponse, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse,
    LookupRlibSplitCacheRequest, LookupRlibSplitCacheResponse,
    MAX_GRPC_MESSAGE_BYTES, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    RequestDtltoOutputUploadUrlRequest, RequestDtltoOutputUploadUrlResponse,
    RequestPresignedUploadUrlsRequest, RequestPresignedUploadUrlsResponse,
    RequestRlibSplitUploadPlanRequest, RequestRlibSplitUploadPlanResponse, ThinLtoBackendDone,
    ThinLtoBackendTask, ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoJobResult,
    ThinLtoRequestBlobs, UploadBlobLiveAck, UploadBlobResponse, VerifyAndPinJobDwoOutputsRequest,
    VerifyAndPinJobDwoOutputsResponse, VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse,
    WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::transport::AuthTokenSecret;
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::discover_dtlto_clang_backends;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const TEST_S3_BUCKET: &str = "test-dtlto-s3-bucket";
const TEST_S3_PREFIX: &str = "cas/";
const TEST_S3_ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const TEST_S3_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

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
    "SHARDC_COORDINATOR_S3_BUCKET",
    "SHARDC_COORDINATOR_S3_REGION",
    "SHARDC_COORDINATOR_S3_ENDPOINT_URL",
    "SHARDC_COORDINATOR_S3_PREFIX",
    "SHARDC_COORDINATOR_S3_TIER_THRESHOLD_BYTES",
    "SHARDC_COORDINATOR_S3_PRESIGN_TTL_SECS",
    "SHARDC_COORDINATOR_S3_ACCESS_KEY_ID",
    "SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY",
    "SHARDC_COORDINATOR_S3_SESSION_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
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

#[derive(Clone, Debug)]
struct RecordedS3Request {
    method: String,
    path: String,
}

struct MockS3Server {
    endpoint_url: String,
    objects: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<StdMutex<Vec<RecordedS3Request>>>,
    task: JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint_url = format!("http://{addr}");
        let objects: Arc<StdMutex<HashMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let requests: Arc<StdMutex<Vec<RecordedS3Request>>> =
            Arc::new(StdMutex::new(Vec::new()));

        let objects_srv = Arc::clone(&objects);
        let requests_srv = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects = Arc::clone(&objects_srv);
                let requests = Arc::clone(&requests_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };

                    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = header_text.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("");
                    let path = target.split('?').next().unwrap_or(target).to_string();

                    let mut content_length = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }

                    while buf.len() < header_end + content_length {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    if buf.len() < header_end + content_length {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let body = buf[header_end..header_end + content_length].to_vec();

                    requests.lock().unwrap().push(RecordedS3Request {
                        method: method.clone(),
                        path: path.clone(),
                    });

                    match method.as_str() {
                        "PUT" => {
                            objects.lock().unwrap().insert(path, body);
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                        "HEAD" => {
                            let len = objects.lock().unwrap().get(&path).map(Vec::len);
                            if let Some(len) = len {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                        "GET" => {
                            let data = objects.lock().unwrap().get(&path).cloned();
                            if let Some(data) = data {
                                let resp_hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = sock.write_all(resp_hdr.as_bytes()).await;
                                let _ = sock.write_all(&data).await;
                            } else {
                                let _ = sock
                                    .write_all(
                                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                            }
                        }
                        "DELETE" => {
                            objects.lock().unwrap().remove(&path);
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                });
            }
        });

        Self {
            endpoint_url,
            objects,
            requests,
            task,
        }
    }

    fn requests_snapshot(&self) -> Vec<RecordedS3Request> {
        self.requests.lock().unwrap().clone()
    }

    fn objects_keys(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }

    fn transient_keys(&self) -> Vec<String> {
        self.objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.contains("/dtlto-transient/"))
            .cloned()
            .collect()
    }

    async fn wait_for_no_transient_keys(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let rem = self.transient_keys();
            if rem.is_empty() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for S3 dtlto-transient keys to be deleted; remaining: {rem:?}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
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
    if stream.write_all(&len.to_be_bytes()).is_err() || stream.write_all(&payload).is_err() {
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
    assert_eq!(&header[0..4], b"\x7fELF");
    assert_eq!(header[4], 2);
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
}

fn parse_llvm_major(llvm_version: &str) -> Option<u32> {
    llvm_version.split('.').next()?.parse::<u32>().ok()
}

fn discover_dtlto_host_pair() -> DtltoHostPair {
    let _bwrap_bin = probe_bwrap_sandbox(None)
        .expect("m2_dtlto_s3_data_plane_e2e requires working bwrap sandbox on host");
    let clangs = discover_dtlto_clang_backends();
    assert!(
        !clangs.is_empty(),
        "m2_dtlto_s3_data_plane_e2e requires clang-22+ DTLTO backend on host"
    );
    let toolchains = discover_toolchains();
    let mut candidates: Vec<(DiscoveredToolchain, String)> = Vec::new();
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
        if clangs.iter().any(|c| {
            c.info.llvm_major == major
                && c.info
                    .supported_targets
                    .iter()
                    .any(|t| t == &tc.info.host_triple)
        }) {
            let name = rustup_name.clone();
            candidates.push((tc, name));
        }
    }
    candidates.sort_by(|a, b| b.0.info.rustc_release.cmp(&a.0.info.rustc_release));
    let (toolchain, rustup_name) = candidates.into_iter().next().expect(
        "m2_dtlto_s3_data_plane_e2e requires a matching (supports_dtlto_leader rustup toolchain, clang-<major>) pair",
    );
    DtltoHostPair {
        toolchain,
        rustup_name,
    }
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
        cfg.coordinator.cas_max_bytes = 256 * 1024 * 1024;
        cfg.coordinator.dtlto_transient_cas_max_bytes = 64 * 1024 * 1024;
        cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
        cfg.coordinator.dtlto_cache_max_entries_per_tenant = 256;
        cfg.coordinator.dtlto_cache_max_bytes_per_tenant = 256 * 1024 * 1024;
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

    async fn wait_for_worker_deregistered(&self, worker_id: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.state.list_workers_admin();
            if !st.workers.iter().any(|w| w.worker_id == worker_id) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} deregistration; last admin list: {st:?}"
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
    backend_tasks: Vec<(String, ThinLtoBackendTask)>,
    backend_dones: Vec<(String, ThinLtoBackendDone)>,
    job_results: Vec<(String, ThinLtoJobResult)>,
    upload_transient_blobs_calls: usize,
    request_dtlto_output_upload_calls: usize,
    confirm_dtlto_output_upload_calls: usize,
}

struct JobCompletedGate {
    arrived_tx: Option<oneshot::Sender<String>>,
    release_rx: Option<oneshot::Receiver<()>>,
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
    job_completed_gate: Arc<Mutex<Option<JobCompletedGate>>>,
    max_transient_live_bytes: Arc<AtomicU64>,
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
        coord_state: Arc<CoordinatorState>,
        strip_dtlto_clang_backends_for: HashSet<String>,
        strip_toolchains_for: HashSet<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let wire = Arc::new(Mutex::new(RecordedDtltoWire::default()));
        let dtlto_parent_jobs = Arc::new(Mutex::new(HashSet::new()));
        let job_completed_gate = Arc::new(Mutex::new(None));
        let max_transient_live_bytes = Arc::new(AtomicU64::new(0));

        let worker_svc = WorkerServiceServer::new(ProxyWorkerService {
            upstream: upstream_channel.clone(),
            coord_state,
            strip_dtlto_clang_backends_for: Arc::new(strip_dtlto_clang_backends_for),
            strip_toolchains_for: Arc::new(strip_toolchains_for),
            wire: Arc::clone(&wire),
            dtlto_parent_jobs: Arc::clone(&dtlto_parent_jobs),
            job_completed_gate: Arc::clone(&job_completed_gate),
            max_transient_live_bytes: Arc::clone(&max_transient_live_bytes),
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
            wire: Arc::clone(&wire),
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
            job_completed_gate,
            max_transient_live_bytes,
            task,
        }
    }

    async fn snapshot(&self) -> RecordedDtltoWire {
        self.wire.lock().await.clone()
    }

    async fn arm_next_dtlto_parent_job_completed_gate(
        &self,
    ) -> (oneshot::Receiver<String>, oneshot::Sender<()>) {
        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *self.job_completed_gate.lock().await = Some(JobCompletedGate {
            arrived_tx: Some(arrived_tx),
            release_rx: Some(release_rx),
        });
        (arrived_rx, release_tx)
    }
}

struct ProxyWorkerService {
    upstream: Channel,
    coord_state: Arc<CoordinatorState>,
    strip_dtlto_clang_backends_for: Arc<HashSet<String>>,
    strip_toolchains_for: Arc<HashSet<String>>,
    wire: Arc<Mutex<RecordedDtltoWire>>,
    dtlto_parent_jobs: Arc<Mutex<HashSet<String>>>,
    job_completed_gate: Arc<Mutex<Option<JobCompletedGate>>>,
    max_transient_live_bytes: Arc<AtomicU64>,
}

impl ProxyWorkerService {
    fn sample_transient_live(&self) {
        let live = self.coord_state.dtlto_transient.live_bytes();
        self.max_transient_live_bytes
            .fetch_max(live, Ordering::Relaxed);
    }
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

        let worker_id_slot: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let worker_id_in = Arc::clone(&worker_id_slot);
        let strip_backends = Arc::clone(&self.strip_dtlto_clang_backends_for);
        let strip_tc = Arc::clone(&self.strip_toolchains_for);
        let wire_in = Arc::clone(&self.wire);
        let parent_jobs_in = Arc::clone(&self.dtlto_parent_jobs);
        let gate_in = Arc::clone(&self.job_completed_gate);
        let coord_in = Arc::clone(&self.coord_state);
        let max_live_in = Arc::clone(&self.max_transient_live_bytes);

        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                max_live_in.fetch_max(
                    coord_in.dtlto_transient.live_bytes(),
                    Ordering::Relaxed,
                );
                let wid = worker_id_in
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "<unregistered>".to_string());
                let mut wait_gate: Option<oneshot::Receiver<()>> = None;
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
                        parent_jobs_in
                            .lock()
                            .await
                            .insert(s.parent_job_id.clone());
                        wire_in.lock().await.batch_submits.push((wid, s.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(ref r)) => {
                        wire_in.lock().await.inputs_ready.push((wid, r.clone()));
                    }
                    Some(worker_to_coordinator::Msg::ThinLtoBackendDone(ref d)) => {
                        wire_in.lock().await.backend_dones.push((wid, d.clone()));
                    }
                    Some(worker_to_coordinator::Msg::JobCompleted(ref jc)) => {
                        let is_dtlto_parent = parent_jobs_in.lock().await.contains(&jc.job_id);
                        if is_dtlto_parent {
                            let mut gate_guard = gate_in.lock().await;
                            if let Some(mut gate) = gate_guard.take() {
                                if let Some(tx) = gate.arrived_tx.take() {
                                    let _ = tx.send(jc.job_id.clone());
                                }
                                wait_gate = gate.release_rx.take();
                            }
                        }
                    }
                    _ => {}
                }
                if let Some(rx) = wait_gate {
                    let _ = rx.await;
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
        let coord_out_state = Arc::clone(&self.coord_state);
        let max_live_out = Arc::clone(&self.max_transient_live_bytes);
        self.sample_transient_live();
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        max_live_out.fetch_max(
                            coord_out_state.dtlto_transient.live_bytes(),
                            Ordering::Relaxed,
                        );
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
        request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .get_presigned_download_urls(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn request_presigned_upload_urls(
        &self,
        request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .request_presigned_upload_urls(forward_auth(&meta, request.into_inner()))
            .await
    }

    async fn confirm_presigned_uploads(
        &self,
        request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .confirm_presigned_uploads(forward_auth(&meta, request.into_inner()))
            .await
    }
}

struct ProxyDtltoService {
    upstream: Channel,
    wire: Arc<Mutex<RecordedDtltoWire>>,
}

#[tonic::async_trait]
impl DtltoService for ProxyDtltoService {
    async fn upload_transient_blobs(
        &self,
        request: Request<Streaming<DtltoTransientChunk>>,
    ) -> Result<Response<DtltoTransientUploadResponse>, Status> {
        self.wire.lock().await.upload_transient_blobs_calls += 1;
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
        self.wire.lock().await.request_dtlto_output_upload_calls += 1;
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
        self.wire.lock().await.confirm_dtlto_output_upload_calls += 1;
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

struct ClientProxy {
    proxy_url: String,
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

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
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

        Self { proxy_url, task }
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
        let mut upstream = self
            .client()
            .execute(forward_auth(&meta, request.into_inner()))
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
        request: Request<ExecuteCRequest>,
    ) -> Result<Response<ExecuteCResponse>, Status> {
        let meta = request.metadata().clone();
        self.client()
            .execute_c(forward_auth(&meta, request.into_inner()))
            .await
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

fn write_three_crate_big_small_workspace(root: &Path, tag: &str) -> u8 {
    // 1.2 MiB of deterministic incompressible bytes -> lib_big `.bc` >= 1 MiB and `.o` zstd > 32 KiB.
    let mut big_bytes = vec![0u8; 1_200_000];
    blake3::Hasher::new()
        .update(b"m2-dtlto-s3-big-crate-payload")
        .finalize_xof()
        .fill(&mut big_bytes);
    let expected_probe = big_bytes[42];

    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_small\", \"lib_big\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_small/Cargo.toml"),
        "[package]\nname = \"lib_small\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_small/src/lib.rs"),
        "#[inline(never)]\npub fn compute_val(x: i32) -> i32 { x * 3 + 7 }\n",
    );
    write_file(
        &root.join("lib_big/Cargo.toml"),
        "[package]\nname = \"lib_big\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    fs::create_dir_all(root.join("lib_big/src")).unwrap();
    fs::write(root.join("lib_big/src/big.bin"), &big_bytes).unwrap();
    write_file(
        &root.join("lib_big/src/lib.rs"),
        "#[no_mangle]\npub static BIG_DATA: [u8; 1_200_000] = *include_bytes!(\"big.bin\");\n\n#[inline(never)]\npub fn big_probe(idx: usize) -> u8 {\n    BIG_DATA[idx % BIG_DATA.len()]\n}\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_small = { path = \"../lib_small\" }\nlib_big = { path = \"../lib_big\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        &format!(
            "fn main() {{\n    println!(\"{tag}:{{}}:{{}}\", lib_small::compute_val(11), lib_big::big_probe(42));\n}}\n"
        ),
    );

    expected_probe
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
            "[client]\ncoordinator_url = \"{coord_url}\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = true\nthin_target = true\nthin_binaries = \"off\"\nthinlto_scope = \"full\"\nlocal_ac_enabled = false\ncache_linked_binaries = false\n",
            token_path.display()
        ),
    );
    cfg_path
}

fn dtlto_rustflags(pair: &DtltoHostPair) -> String {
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
    format!(
        "-C linker-plugin-lto -C link-arg=-B{} -C link-arg=-fuse-ld=lld",
        gcc_ld_dir.display()
    )
}

fn configure_mock_s3(cfg: &mut Config, endpoint_url: &str) {
    cfg.coordinator.s3_bucket = Some(TEST_S3_BUCKET.to_string());
    cfg.coordinator.s3_region = "us-east-1".to_string();
    cfg.coordinator.s3_endpoint_url = Some(endpoint_url.to_string());
    cfg.coordinator.s3_prefix = TEST_S3_PREFIX.to_string();
    cfg.coordinator.s3_tier_threshold_bytes = 16 * 1024 * 1024;
    cfg.coordinator.s3_presign_ttl_secs = 300;
    cfg.coordinator.s3_access_key_id = Some(TEST_S3_ACCESS_KEY.to_string());
    cfg.coordinator.s3_secret_access_key =
        Some(AuthTokenSecret::new(TEST_S3_SECRET_KEY.to_string()).unwrap());
}

fn clean_app_bin_target(target_root: &Path) {
    let debug_dir = target_root.join("shardc-full/debug");
    for name in ["app_bin", "app_bin.d"] {
        let p = debug_dir.join(name);
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    for sub in ["deps", ".fingerprint"] {
        let dir = debug_dir.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.starts_with("app_bin") || s.starts_with("libapp_bin") {
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = fs::remove_dir_all(path);
                    } else {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_s3_dtlto_packs_transient_inputs_bypasses_coordinator_disk_and_cleans_up_s3() {
    let pair = discover_dtlto_host_pair();
    let mock_s3 = MockS3Server::start().await;
    let s3_ep = mock_s3.endpoint_url.clone();
    let coord = MultiTenantTestCoordinator::start_with_config(move |cfg| {
        configure_mock_s3(cfg, &s3_ep);
    })
    .await;

    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m2-s3-t1-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m2-s3-t1-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m2-s3-t1-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        Arc::clone(&coord.state),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret.clone(), 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 4);

    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m2-s3-t1");
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
    let rustflags = dtlto_rustflags(&pair);

    // Background sampler continuously verifies coordinator dtlto_transient.live_bytes() == 0.
    let stop_sampler = Arc::new(AtomicBool::new(false));
    let stop_sampler_c = Arc::clone(&stop_sampler);
    let coord_sample = Arc::clone(&coord.state);
    let max_sampled_live = Arc::new(AtomicU64::new(0));
    let max_sampled_live_c = Arc::clone(&max_sampled_live);
    let sampler_task = tokio::spawn(async move {
        while !stop_sampler_c.load(Ordering::Relaxed) {
            max_sampled_live_c.fetch_max(
                coord_sample.dtlto_transient.live_bytes(),
                Ordering::Relaxed,
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });

    // --- Batch 1: Cold miss with small (< 1 MiB) + large (>= 1 MiB) `.bc` and `> 32 KiB` `.o` ---
    let out1 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
        )
        .env("RUSTFLAGS", &rustflags)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "M2 S3 DTLTO Batch 1 build");

    let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m2-s3-t1:40:{expected_probe}")
    );

    mock_s3.wait_for_no_transient_keys().await;
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 0);
    assert_eq!(
        worker_proxy.max_transient_live_bytes.load(Ordering::Relaxed),
        0,
        "coordinator dtlto_transient must remain 0 bytes on all wire events"
    );
    assert_eq!(
        max_sampled_live.load(Ordering::Relaxed),
        0,
        "coordinator dtlto_transient must remain 0 bytes throughout S3 DTLTO batch"
    );

    let wire1 = worker_proxy.snapshot().await;
    assert_eq!(
        wire1.upload_transient_blobs_calls, 0,
        "S3 DTLTO batch must not call gRPC UploadTransientBlobs"
    );
    assert_eq!(wire1.batch_submits.len(), 1);
    let (submit_wid, batch1_submit) = &wire1.batch_submits[0];
    assert_eq!(submit_wid, "w-leader");
    assert!(
        !batch1_submit.input_sizes.is_empty(),
        "leader must populate input_sizes"
    );
    let batch1_id = batch1_submit.batch_id.clone();

    assert_eq!(wire1.request_blobs.len(), 1);
    let req_blobs1 = &wire1.request_blobs[0].1;
    assert!(req_blobs1.rejected_reason.is_empty());
    assert!(req_blobs1.missing_digests.is_empty());
    let pack_plan = req_blobs1
        .s3_upload_plans
        .iter()
        .find(|p| p.is_pack && p.item_id == "p0")
        .expect("expected packed S3 upload plan p0 for < 1 MiB inputs");
    assert!(!pack_plan.member_digests.is_empty());
    let standalone_plan = req_blobs1
        .s3_upload_plans
        .iter()
        .find(|p| !p.is_pack)
        .expect("expected standalone S3 upload plan for >= 1 MiB lib_big input");
    assert_eq!(standalone_plan.member_digests.len(), 1);

    assert!(
        wire1.backend_tasks.len() >= 2,
        "expected >= 2 peer ThinLtoBackendTask dispatches, got {}",
        wire1.backend_tasks.len()
    );
    for (wid, task) in &wire1.backend_tasks {
        assert_eq!(wid, "w-peer");
        let has_pack_dl = task.s3_download_plans.iter().any(|p| {
            p.is_pack
                && p.item_id == "p0"
                && p.member_digests.is_empty()
                && !p.pack_manifest_digest.is_empty()
        });
        assert!(
            has_pack_dl,
            "peer task {} missing compact pack download plan: {:?}",
            task.job_index, task.s3_download_plans
        );
    }
    assert!(
        wire1
            .backend_dones
            .iter()
            .any(|(w, d)| w == "w-peer" && d.ok && d.obj_zstd_inline.is_empty() && !d.obj_is_transient_s3),
        "expected at least one > 32 KiB .o uploaded directly to persistent S3 blobs: {:?}",
        wire1.backend_dones
    );

    let s3_reqs1 = mock_s3.requests_snapshot();
    let pack_http_path = format!("/{TEST_S3_BUCKET}/cas/dtlto-transient/acme/{batch1_id}/pack/p0.dtpack.zst");
    let standalone_http_path = format!(
        "/{TEST_S3_BUCKET}/cas/dtlto-transient/acme/{batch1_id}/in/{}.zst",
        standalone_plan.item_id
    );
    assert_eq!(
        s3_reqs1
            .iter()
            .filter(|r| r.method == "PUT" && r.path == pack_http_path)
            .count(),
        1,
        "expected 1 PUT for {pack_http_path}"
    );
    assert_eq!(
        s3_reqs1
            .iter()
            .filter(|r| r.method == "PUT" && r.path == standalone_http_path)
            .count(),
        1,
        "expected 1 PUT for {standalone_http_path}"
    );
    assert_eq!(
        s3_reqs1
            .iter()
            .filter(|r| r.method == "GET" && r.path == pack_http_path)
            .count(),
        1,
        "peer must fetch pack {pack_http_path} exactly once across {} concurrent tasks",
        wire1.backend_tasks.len()
    );
    assert_eq!(
        s3_reqs1
            .iter()
            .filter(|r| r.method == "GET" && r.path == standalone_http_path)
            .count(),
        1,
        "peer must fetch standalone blob {standalone_http_path} once"
    );
    assert!(
        s3_reqs1
            .iter()
            .any(|r| r.method == "PUT" && r.path.starts_with(&format!("/{TEST_S3_BUCKET}/cas/blobs/"))),
        "expected direct .o PUT to S3 blobs/"
    );
    assert!(
        s3_reqs1
            .iter()
            .any(|r| r.method == "DELETE" && r.path == pack_http_path),
        "expected eager DELETE for {pack_http_path}"
    );
    assert!(
        s3_reqs1
            .iter()
            .any(|r| r.method == "DELETE" && r.path == standalone_http_path),
        "expected eager DELETE for {standalone_http_path}"
    );

    let snap1 = coord.state.metrics_snapshot();
    assert_eq!(snap1.dtlto_cache_hits_total, 0);
    assert!(snap1.dtlto_cache_misses_total >= 2);
    let backend_tasks_after_b1 = wire1.backend_tasks.len();
    let s3_transient_puts_after_b1 = s3_reqs1
        .iter()
        .filter(|r| r.method == "PUT" && r.path.contains("/dtlto-transient/"))
        .count();

    // --- Batch 2: Identical rebuild -> 100% Cloud ThinLTO Object Cache hit, 0 S3 transient PUTs ---
    // Restart w-leader with a fresh data_dir/prelink cache so Batch 2 exercises Coordinator + S3
    // Cloud ThinLTO Object Cache rather than hitting w-leader's local thinlto_prelink_v6 cache.
    w_leader.shutdown().await;
    coord.wait_for_worker_deregistered("w-leader").await;
    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    coord.wait_for_worker_registered("w-leader").await;
    clean_app_bin_target(&ws.path().join("target"));
    let out2 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
        )
        .env("RUSTFLAGS", &rustflags)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "M2 S3 DTLTO Batch 2 cache-hit build");
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m2-s3-t1:40:{expected_probe}")
    );

    stop_sampler.store(true, Ordering::Relaxed);
    sampler_task.await.unwrap();
    assert_eq!(max_sampled_live.load(Ordering::Relaxed), 0);

    let wire2 = worker_proxy.snapshot().await;
    assert_eq!(wire2.batch_submits.len(), 2, "expected 2nd DTLTO batch submit");
    assert_eq!(wire2.request_blobs.len(), 2);
    let req_blobs2 = &wire2.request_blobs[1].1;
    assert!(req_blobs2.rejected_reason.is_empty());
    assert!(req_blobs2.missing_digests.is_empty());
    assert!(
        req_blobs2.s3_upload_plans.is_empty(),
        "100% cache hit must return 0 s3_upload_plans"
    );
    let batch2_id = &wire2.batch_submits[1].1.batch_id;
    let b2_results: Vec<_> = wire2
        .job_results
        .iter()
        .filter(|(_, r)| r.batch_id == *batch2_id)
        .collect();
    assert!(!b2_results.is_empty());
    assert!(
        b2_results.iter().all(|(_, r)| r.from_cache && !r.compile_locally),
        "expected 100% from_cache=true in Batch 2: {b2_results:?}"
    );
    assert_eq!(
        wire2.backend_tasks.len(),
        backend_tasks_after_b1,
        "100% cache hit must dispatch 0 peer tasks"
    );
    let s3_transient_puts_after_b2 = mock_s3
        .requests_snapshot()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.contains("/dtlto-transient/"))
        .count();
    assert_eq!(
        s3_transient_puts_after_b2, s3_transient_puts_after_b1,
        "100% cache hit must perform 0 new S3 transient PUTs"
    );
    let snap2 = coord.state.metrics_snapshot();
    assert_eq!(snap2.dtlto_cache_misses_total, snap1.dtlto_cache_misses_total);
    assert_eq!(
        snap2.dtlto_cache_hits_total,
        snap1.dtlto_cache_misses_total
    );

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_s3_dtlto_private_duplicate_output_uses_non_promoted_transient_fallback_without_leak() {
    let pair = discover_dtlto_host_pair();
    let mock_s3 = MockS3Server::start().await;
    let s3_ep = mock_s3.endpoint_url.clone();
    let coord = MultiTenantTestCoordinator::start_with_config(move |cfg| {
        configure_mock_s3(cfg, &s3_ep);
    })
    .await;

    let tenant_a_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-a"),
        None,
        Some(TenantQuotas::pro()),
        "m2-s3-t2-tenant-a",
    );
    let tenant_b_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-b"),
        None,
        Some(TenantQuotas::pro()),
        "m2-s3-t2-tenant-b",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m2-s3-t2-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m2-s3-t2-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        Arc::clone(&coord.state),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;
    let client_proxy = ClientProxy::start(coord.channel.clone()).await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 4);

    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let ws = TempDir::new().unwrap();
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m2-s3-t2");
    let env_a = ClientTestEnv::new(pair.rustup_name.clone());
    env_a.generate_lockfile(ws.path()).await;

    let scratch_a = TempDir::new().unwrap();
    let cfg_a = write_client_config(scratch_a.path(), &client_proxy.proxy_url, &tenant_a_secret);
    let rustflags = dtlto_rustflags(&pair);

    // 1. Tenant A produces `.o` digest `D` (> 32 KiB compressed) in persistent S3 `blobs/`.
    let out_a = env_a
        .shardc_command(
            ws.path(),
            &["--config", cfg_a.to_str().unwrap(), "cargo", "build"],
        )
        .env("RUSTFLAGS", &rustflags)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "Tenant A build");
    mock_s3.wait_for_no_transient_keys().await;
    env_a.shutdown_daemon().await;

    let wire_a = worker_proxy.snapshot().await;
    let s3_o_digests_a: HashSet<String> = wire_a
        .backend_dones
        .iter()
        .filter(|(_, d)| d.ok && d.obj_zstd_inline.is_empty() && !d.obj_is_transient_s3)
        .map(|(_, d)| d.obj_digest.clone())
        .collect();
    assert!(
        !s3_o_digests_a.is_empty(),
        "Tenant A must produce >= 1 S3-backed .o digest"
    );
    let vis = coord
        .state
        .cas_visibility
        .as_ref()
        .expect("multi-tenant cas_visibility");
    for d in &s3_o_digests_a {
        assert!(vis.has_dtlto_blob("tenant-a", d));
        assert!(!vis.has_dtlto_blob("tenant-b", d));
    }
    let dones_before_b = wire_a.backend_dones.len();
    let submits_before_b = wire_a.batch_submits.len();

    // 2. Wipe target and build identical workspace as Tenant B while gating Tenant B's parent
    //    JobCompleted so we can verify the transient `.o` S3 key remains alive until job finish.
    fs::remove_dir_all(ws.path().join("target")).unwrap();
    let (arrived_rx, release_tx) = worker_proxy
        .arm_next_dtlto_parent_job_completed_gate()
        .await;

    let env_b = ClientTestEnv::new(pair.rustup_name.clone());
    let scratch_b = TempDir::new().unwrap();
    let cfg_b = write_client_config(scratch_b.path(), &client_proxy.proxy_url, &tenant_b_secret);

    let mut build_b_task = tokio::spawn({
        let ws_path = ws.path().to_path_buf();
        let cfg_b_c = cfg_b.clone();
        let rustflags_c = rustflags.clone();
        async move {
            let out_b = env_b
                .shardc_command(
                    &ws_path,
                    &["--config", cfg_b_c.to_str().unwrap(), "cargo", "build"],
                )
                .env("RUSTFLAGS", &rustflags_c)
                .output()
                .await
                .unwrap();
            (env_b, out_b)
        }
    });

    // Wait until Tenant B's leader finished linking (materialized transient `.o` + sent JobCompleted).
    let _tenant_b_parent_job_id = tokio::select! {
        res = arrived_rx => res.expect("JobCompleted gate channel closed unexpectedly"),
        res = &mut build_b_task => {
            let (_env_b, out_b) = res.unwrap();
            panic!(
                "Tenant B build exited before hitting JobCompleted gate: status={:?}\nstdout={}\nstderr={}",
                out_b.status,
                String::from_utf8_lossy(&out_b.stdout),
                String::from_utf8_lossy(&out_b.stderr)
            );
        }
        _ = tokio::time::sleep(Duration::from_secs(60)) => {
            panic!("timed out waiting for Tenant B parent JobCompleted");
        }
    };

    let wire_b = worker_proxy.snapshot().await;
    assert_eq!(wire_b.batch_submits.len(), submits_before_b + 1);
    let batch_b_id = wire_b.batch_submits[submits_before_b].1.batch_id.clone();

    let transient_dones_b: Vec<&ThinLtoBackendDone> = wire_b.backend_dones[dones_before_b..]
        .iter()
        .map(|(_, d)| d)
        .filter(|d| d.ok && d.obj_is_transient_s3)
        .collect();
    assert!(
        !transient_dones_b.is_empty(),
        "Tenant B peer must use transient S3 fallback for private duplicate .o: {:?}",
        &wire_b.backend_dones[dones_before_b..]
    );
    let dup_digest = transient_dones_b[0].obj_digest.clone();
    assert!(
        s3_o_digests_a.contains(&dup_digest),
        "expected Tenant B transient fallback digest {dup_digest} to match Tenant A's S3 .o {s3_o_digests_a:?}"
    );
    assert!(transient_dones_b[0].obj_zstd_inline.is_empty());

    // Leader must have received `transient_obj_presigned_get_url` pointing to `out/<idx>-<task_id>.zst`.
    let transient_url_results: Vec<&ThinLtoJobResult> = wire_b
        .job_results
        .iter()
        .map(|(_, r)| r)
        .filter(|r| {
            r.batch_id == batch_b_id
                && r.obj_digest == dup_digest
                && !r.transient_obj_presigned_get_url.is_empty()
        })
        .collect();
    assert!(
        !transient_url_results.is_empty(),
        "Tenant B leader must receive transient_obj_presigned_get_url for {dup_digest}"
    );
    let expected_out_suffix = format!(
        "/dtlto-transient/tenant-b/{batch_b_id}/out/{}-{}.zst",
        transient_dones_b[0].job_index, transient_dones_b[0].task_id
    );
    assert!(
        transient_url_results[0]
            .transient_obj_presigned_get_url
            .contains(&expected_out_suffix),
        "unexpected transient_obj_presigned_get_url: {}",
        transient_url_results[0].transient_obj_presigned_get_url
    );

    // While Tenant B's parent link job is active:
    // - Batch input keys were already eagerly deleted,
    // - Transient `.o` key under `/out/` MUST STILL BE PRESENT in S3,
    // - Tenant B MUST NOT gain persistent `dtlto_cas_visibility` or `cas_visibility` on `dup_digest`.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let keys = mock_s3.objects_keys();
        let has_b_inputs = keys.iter().any(|k| {
            k.contains(&format!("/dtlto-transient/tenant-b/{batch_b_id}/pack/"))
                || k.contains(&format!("/dtlto-transient/tenant-b/{batch_b_id}/in/"))
        });
        if !has_b_inputs {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Tenant B batch input keys must be deleted on batch completion: {keys:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let expected_s3_out_path = format!("/{TEST_S3_BUCKET}/cas{expected_out_suffix}");
    assert!(
        mock_s3.objects_keys().contains(&expected_s3_out_path),
        "transient .o S3 key {expected_s3_out_path} must stay alive while parent link job is active; keys={:?}",
        mock_s3.objects_keys()
    );
    let s3_reqs_b_active = mock_s3.requests_snapshot();
    assert!(
        s3_reqs_b_active
            .iter()
            .any(|r| r.method == "PUT" && r.path == expected_s3_out_path),
        "expected peer PUT to transient .o path {expected_s3_out_path}"
    );
    assert!(
        s3_reqs_b_active
            .iter()
            .any(|r| r.method == "GET" && r.path == expected_s3_out_path),
        "expected leader GET from transient .o path {expected_s3_out_path}"
    );
    assert!(
        !vis.has_dtlto_blob("tenant-b", &dup_digest),
        "Tenant B must NOT gain persistent dtlto_cas_visibility on private duplicate {dup_digest}"
    );
    assert!(
        !vis.is_visible("tenant-b", &dup_digest),
        "Tenant B must NOT gain cas_visibility on private duplicate {dup_digest}"
    );

    // 3. Release Tenant B's JobCompleted -> build finishes, binary runs, and transient `.o` key
    //    is eagerly deleted from S3!
    let _ = release_tx.send(());
    let (env_b, out_b) = build_b_task.await.unwrap();
    assert_output_ok(&out_b, "Tenant B build");

    let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m2-s3-t2:40:{expected_probe}")
    );

    mock_s3.wait_for_no_transient_keys().await;
    assert!(
        mock_s3
            .requests_snapshot()
            .iter()
            .any(|r| r.method == "DELETE" && r.path == expected_s3_out_path),
        "expected eager DELETE for transient .o path {expected_s3_out_path}"
    );
    assert!(!vis.has_dtlto_blob("tenant-b", &dup_digest));
    assert!(!vis.is_visible("tenant-b", &dup_digest));
    assert!(vis.has_dtlto_blob("tenant-a", &dup_digest));

    env_b.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_s3_dtlto_falls_back_to_coordinator_transient_when_s3_unconfigured() {
    let pair = discover_dtlto_host_pair();
    let coord = MultiTenantTestCoordinator::start_with_config(|cfg| {
        assert!(cfg.coordinator.s3_bucket.is_none());
        assert!(cfg.coordinator.s3_endpoint_url.is_none());
    })
    .await;

    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        None,
        Some(TenantQuotas::pro()),
        "m2-s3-t3-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m2-s3-t3-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m2-s3-t3-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        Arc::clone(&coord.state),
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
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m2-s3-t3");
    env.generate_lockfile(ws.path()).await;

    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &client_proxy.proxy_url, &tenant_secret);
    let rustflags = dtlto_rustflags(&pair);

    let out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
        )
        .env("RUSTFLAGS", &rustflags)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "non-S3 fallback DTLTO build");

    let app_bin = ws.path().join("target/shardc-full/debug/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m2-s3-t3:40:{expected_probe}")
    );

    let wire = worker_proxy.snapshot().await;
    assert!(
        wire.upload_transient_blobs_calls >= 1,
        "non-S3 coordinator must receive gRPC UploadTransientBlobs calls"
    );
    assert_eq!(wire.confirm_dtlto_output_upload_calls, 0);
    assert_eq!(wire.request_blobs.len(), 1);
    assert!(wire.request_blobs[0].1.s3_upload_plans.is_empty());
    assert!(!wire.request_blobs[0].1.missing_digests.is_empty());
    assert!(!wire.backend_tasks.is_empty());
    assert!(
        wire.backend_tasks
            .iter()
            .all(|(_, t)| t.s3_download_plans.is_empty())
    );
    coord.wait_for_dtlto_transient_empty().await;

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}
