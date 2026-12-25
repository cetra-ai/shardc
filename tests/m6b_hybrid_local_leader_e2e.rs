#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::direct_fetch::hmac_sha256;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::dtlto_service_client::DtltoServiceClient;
use shardc::proto::dtlto_service_server::{DtltoService, DtltoServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ConfirmDtltoOutputUploadRequest, ConfirmDtltoOutputUploadResponse,
    ConfirmPresignedUploadsRequest, ConfirmPresignedUploadsResponse, ConfirmRlibSplitUploadRequest,
    ConfirmRlibSplitUploadResponse, CoordinatorToWorker,
    DownloadBlobRequest, DtltoTransientChunk, DtltoTransientUploadResponse, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse,
    LookupRlibSplitCacheRequest, LookupRlibSplitCacheResponse,
    MAX_GRPC_MESSAGE_BYTES, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, RequestDtltoOutputUploadUrlRequest,
    RequestDtltoOutputUploadUrlResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, RequestRlibSplitUploadPlanRequest,
    RequestRlibSplitUploadPlanResponse, ThinLtoBackendDone, ThinLtoBackendTask,
    ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoJobResult, ThinLtoRequestBlobs,
    UploadBlobLiveAck, UploadBlobResponse, VerifyAndPinJobDwoOutputsRequest,
    VerifyAndPinJobDwoOutputsResponse, WorkerToCoordinator, coordinator_to_worker,
    worker_to_coordinator,
};
use shardc::stub::STUB_MAGIC;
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
const TEST_S3_BUCKET: &str = "test-m6b-s3-bucket";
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
    "XDG_CACHE_HOME",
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
    "SHARDC_THINLTO_LEADER",
    "SHARDC_THINLTO_SCOPE",
    "SHARDC_THINLTO_CODEGEN_UNITS",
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

#[derive(Clone, Debug)]
struct RecordedS3Request {
    method: String,
    path: String,
    query: String,
    content_length_header: Option<u64>,
    body_len: usize,
    sigv4_verified: bool,
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn verify_presigned_put_sigv4(
    method: &str,
    path: &str,
    query: &str,
    host_header: Option<&str>,
    content_length_header: Option<u64>,
    body_len: usize,
) -> bool {
    let Some(host) = host_header.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let Some(cl) = content_length_header.filter(|&cl| cl > 0) else {
        return false;
    };
    if cl != body_len as u64 {
        return false;
    }

    let mut provided_sig: Option<&str> = None;
    let mut amz_date: Option<&str> = None;
    let mut canonical_params: Vec<(&str, &str)> = Vec::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return false;
        };
        if k == "X-Amz-Signature" {
            provided_sig = Some(v);
        } else {
            if k == "X-Amz-Date" {
                amz_date = Some(v);
            }
            canonical_params.push((k, v));
        }
    }

    let Some(provided_sig) = provided_sig else {
        return false;
    };
    let Some(amz_date) = amz_date.filter(|d| d.is_ascii() && d.len() >= 8) else {
        return false;
    };
    canonical_params.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    let canonical_querystring = canonical_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{path}\n{canonical_querystring}\ncontent-length:{cl}\nhost:{host}\n\ncontent-length;host\nUNSIGNED-PAYLOAD"
    );
    let canonical_request_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/us-east-1/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{TEST_S3_SECRET_KEY}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, b"us-east-1");
    let k_service = hmac_sha256(&k_region, b"s3");
    let signing_key = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    provided_sig == expected_sig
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
                    let (path_raw, query_raw) = target.split_once('?').unwrap_or((target, ""));
                    let path = path_raw.to_string();
                    let query = query_raw.to_string();

                    let mut content_length_header: Option<u64> = None;
                    let mut host_header: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let name = k.trim();
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length_header = v.trim().parse::<u64>().ok();
                            } else if name.eq_ignore_ascii_case("host") {
                                host_header = Some(v.trim().to_string());
                            }
                        }
                    }
                    let content_length = content_length_header.unwrap_or(0) as usize;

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
                    let body_len = body.len();

                    let mut sigv4_verified = false;
                    if method == "PUT"
                        && query.contains("X-Amz-SignedHeaders=content-length%3Bhost")
                    {
                        if !verify_presigned_put_sigv4(
                            &method,
                            &path,
                            &query,
                            host_header.as_deref(),
                            content_length_header,
                            body_len,
                        ) {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        sigv4_verified = true;
                    }

                    requests.lock().unwrap().push(RecordedS3Request {
                        method: method.clone(),
                        path: path.clone(),
                        query,
                        content_length_header,
                        body_len,
                        sigv4_verified,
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

fn try_discover_dtlto_host_pair() -> Option<DtltoHostPair> {
    if probe_bwrap_sandbox(None).is_err() {
        return None;
    }
    let clangs = discover_dtlto_clang_backends();
    if clangs.is_empty() {
        return None;
    }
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
    let (toolchain, rustup_name) = candidates.into_iter().next()?;
    Some(DtltoHostPair {
        toolchain,
        rustup_name,
    })
}

struct MultiTenantTestCoordinator {
    _owned_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_url: String,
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

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _owned_dir: owned_dir,
            state,
            coord_url,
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

        let worker_id_slot: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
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
                    Some(worker_to_coordinator::Msg::ThinLtoBackendDone(ref d)) => {
                        wire_in.lock().await.backend_dones.push((wid, d.clone()));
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
    let mut big_bytes = vec![0u8; 1_200_000];
    blake3::Hasher::new()
        .update(b"m6b-dtlto-s3-big-crate-payload")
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

fn dtlto_rustflags_nodebug(pair: &DtltoHostPair) -> String {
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
        "-C debuginfo=0 -C linker-plugin-lto -C link-arg=-B{} -C link-arg=-fuse-ld=lld",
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

fn clean_app_bin_profile(target_dir: &Path, profile: &str) {
    let prof_dir = target_dir.join(profile);
    for name in ["app_bin", "app_bin.d"] {
        let p = prof_dir.join(name);
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    for sub in ["deps", ".fingerprint"] {
        let dir = prof_dir.join(sub);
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

fn read_trace_records(path: &Path) -> Vec<TraceRecord> {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading trace file {}: {e}", path.display()));
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<TraceRecord>(l).unwrap())
        .collect()
}

fn find_app_bin_trace(records: &[TraceRecord]) -> &TraceRecord {
    records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && r.crate_type.as_deref() == Some("bin"))
        .unwrap_or_else(|| panic!("missing app_bin bin trace record in {records:?}"))
}

fn collect_dep_rlibs(deps_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(deps_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("rlib") {
            let fname = path.file_name().unwrap().to_string_lossy();
            if fname.starts_with("liblib_small-") || fname.starts_with("liblib_big-") {
                out.push(path);
            }
        }
    }
    out.sort();
    assert_eq!(out.len(), 2, "expected lib_small & lib_big rlibs in {}", deps_dir.display());
    out
}

fn is_stub_file(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes.starts_with(STUB_MAGIC)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m6b_local_leader_distributes_and_shares_cloud_cache_with_remote_leader() {
    let Some(pair) = try_discover_dtlto_host_pair() else {
        eprintln!(
            "skipping m6b_local_leader_distributes_and_shares_cloud_cache_with_remote_leader: host lacks bwrap, LLVM >= 22 rustc/rust-lld, or matching clang"
        );
        return;
    };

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
        "m6b-t1-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m6b-t1-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m6b-t1-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 4);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m6b-t1");
    env.generate_lockfile(ws.path()).await;

    let shared_target = ws.path().join("shared_target");
    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &coord.coord_url, &tenant_secret);
    let rustflags = dtlto_rustflags_nodebug(&pair);

    // --- Step A: Cold build with `--thinlto-leader local` ---
    let trace_a_path = scratch.path().join("trace_a.jsonl");
    let out_a = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--thinlto-leader",
                "local",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_a_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "Step A (--thinlto-leader local)");

    let app_bin = shared_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t1:40:{expected_probe}")
    );

    mock_s3.wait_for_no_transient_keys().await;
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 0);

    let s3_reqs_a = mock_s3.requests_snapshot();
    let transient_puts_a: Vec<&RecordedS3Request> = s3_reqs_a
        .iter()
        .filter(|r| {
            r.method == "PUT"
                && r.path.contains("/dtlto-transient/")
                && (r.path.contains("/pack/") || r.path.contains("/in/"))
        })
        .collect();
    assert!(
        !transient_puts_a.is_empty(),
        "Step A client local-leader must upload transient pack/blob PUTs to S3"
    );
    for put in &transient_puts_a {
        assert!(
            put.query.contains("X-Amz-SignedHeaders=content-length%3Bhost"),
            "client transient PUT missing signed content-length;host header: {:?}",
            put
        );
        assert!(
            put.sigv4_verified,
            "client transient PUT failed SigV4 content-length;host HMAC verification: {:?}",
            put
        );
        assert_eq!(
            put.content_length_header,
            Some(put.body_len as u64),
            "client transient PUT Content-Length mismatch: {:?}",
            put
        );
        assert!(put.body_len > 0);
    }

    let recs_a = read_trace_records(&trace_a_path);
    let bin_rec_a = find_app_bin_trace(&recs_a);
    assert_eq!(bin_rec_a.link_mode.as_deref(), Some("local_dtlto_leader"));
    assert_eq!(bin_rec_a.outcome, "remote_miss");
    let dt_a = bin_rec_a
        .dtlto_telemetry
        .as_ref()
        .expect("Step A app_bin trace must contain dtlto_telemetry");
    assert!(dt_a.jobs > 0, "expected dtlto jobs > 0, got {dt_a:?}");
    assert!(dt_a.misses > 0, "expected cold misses > 0, got {dt_a:?}");
    assert!(dt_a.fallback_reason.is_empty(), "unexpected fallback: {dt_a:?}");

    let wire_a = worker_proxy.snapshot().await;
    assert!(
        wire_a.batch_submits.is_empty(),
        "Step A must be client-led, not worker-led: {:?}",
        wire_a.batch_submits
    );
    assert!(
        wire_a.backend_tasks.len() >= 2,
        "expected peer worker to execute ThinLTO backend jobs, got {}",
        wire_a.backend_tasks.len()
    );
    assert!(
        wire_a.backend_tasks.iter().all(|(wid, _)| wid == "w-peer"),
        "all backend tasks must execute on w-peer: {:?}",
        wire_a.backend_tasks
    );

    let backend_tasks_after_a = wire_a.backend_tasks.len();
    let transient_put_count_after_a = s3_reqs_a
        .iter()
        .filter(|r| r.method == "PUT" && r.path.contains("/dtlto-transient/"))
        .count();

    // --- Step B: Remove only app_bin and relink with `--thinlto-leader remote` ---
    clean_app_bin_profile(&shared_target, "release");
    let trace_b_path = scratch.path().join("trace_b.jsonl");
    let out_b = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--thinlto-leader",
                "remote",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_b_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "Step B (--thinlto-leader remote)");

    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t1:40:{expected_probe}")
    );

    let recs_b = read_trace_records(&trace_b_path);
    let compiled_b: Vec<&TraceRecord> = recs_b
        .iter()
        .filter(|r| r.fallback_reason.as_deref() != Some("fast_probe"))
        .collect();
    assert_eq!(
        compiled_b.len(),
        1,
        "Step B must only relink app_bin without recompiling rlibs: {compiled_b:?}"
    );
    let bin_rec_b = find_app_bin_trace(&recs_b);
    assert_ne!(bin_rec_b.link_mode.as_deref(), Some("local_dtlto_leader"));
    let dt_b = bin_rec_b
        .dtlto_telemetry
        .as_ref()
        .expect("Step B remote-leader trace must contain dtlto_telemetry");
    assert!(dt_b.jobs > 0, "expected dtlto jobs > 0 in Step B: {dt_b:?}");
    assert_eq!(
        dt_b.hits, dt_b.jobs,
        "Step B remote-leader must achieve 100% Cloud ThinLTO Object Cache hits from Step A local-leader: {dt_b:?}"
    );
    assert_eq!(
        dt_b.misses, 0,
        "Step B remote-leader must have 0 cache misses: {dt_b:?}"
    );

    let wire_b = worker_proxy.snapshot().await;
    assert_eq!(wire_b.batch_submits.len(), 1);
    assert_eq!(
        wire_b.backend_tasks.len(),
        backend_tasks_after_a,
        "100% cache hit in Step B must dispatch 0 peer backend tasks"
    );
    let transient_put_count_after_b = mock_s3
        .requests_snapshot()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.contains("/dtlto-transient/"))
        .count();
    assert_eq!(
        transient_put_count_after_b, transient_put_count_after_a,
        "Step B 100% cache hit must perform 0 new transient S3 PUTs"
    );

    // --- Step C: Remove only app_bin again and relink with `--thinlto-leader local` ---
    clean_app_bin_profile(&shared_target, "release");
    let trace_c_path = scratch.path().join("trace_c.jsonl");
    let out_c = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--thinlto-leader",
                "local",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_c_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_c, "Step C (--thinlto-leader local warm)");

    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t1:40:{expected_probe}")
    );

    let recs_c = read_trace_records(&trace_c_path);
    let compiled_c: Vec<&TraceRecord> = recs_c
        .iter()
        .filter(|r| r.fallback_reason.as_deref() != Some("fast_probe"))
        .collect();
    assert_eq!(
        compiled_c.len(),
        1,
        "Step C must only relink app_bin without recompiling rlibs: {compiled_c:?}"
    );
    let bin_rec_c = find_app_bin_trace(&recs_c);
    assert_eq!(bin_rec_c.link_mode.as_deref(), Some("local_dtlto_leader"));
    assert_eq!(bin_rec_c.outcome, "remote_miss");
    let dt_c = bin_rec_c
        .dtlto_telemetry
        .as_ref()
        .expect("Step C trace must contain dtlto_telemetry");
    assert!(dt_c.jobs > 0, "expected dtlto jobs > 0 in Step C: {dt_c:?}");
    assert_eq!(
        dt_c.hits, dt_c.jobs,
        "Step C warm local-leader must achieve 100% Cloud ThinLTO Object Cache hits: {dt_c:?}"
    );
    assert_eq!(
        dt_c.misses, 0,
        "Step C warm local-leader must have 0 cache misses: {dt_c:?}"
    );
    assert!(dt_c.fallback_reason.is_empty());

    let transient_put_count_after_c = mock_s3
        .requests_snapshot()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.contains("/dtlto-transient/"))
        .count();
    assert_eq!(
        transient_put_count_after_c, transient_put_count_after_b,
        "Step C 100% cache hit must perform 0 transient S3 uploads"
    );
    let wire_c = worker_proxy.snapshot().await;
    assert_eq!(wire_c.backend_tasks.len(), backend_tasks_after_a);

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m6b_auto_mode_skips_local_leader_on_thin_target_stubs_and_local_mode_hydrates() {
    let Some(pair) = try_discover_dtlto_host_pair() else {
        eprintln!(
            "skipping m6b_auto_mode_skips_local_leader_on_thin_target_stubs_and_local_mode_hydrates: host lacks bwrap, LLVM >= 22 rustc/rust-lld, or matching clang"
        );
        return;
    };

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
        "m6b-t2-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m6b-t2-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m6b-t2-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 4);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m6b-t2");
    env.generate_lockfile(ws.path()).await;

    let shared_target = ws.path().join("shared_target");
    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &coord.coord_url, &tenant_secret);
    let rustflags = dtlto_rustflags_nodebug(&pair);

    // 1. `--thinlto-leader auto` with thin_target = true:
    //    rlibs produce stubs on disk -> app_bin skips local leader (`thin_target_stubs_auto`)
    //    and routes to remote-leader DTLTO without hydrating stubs locally.
    let trace_auto_path = scratch.path().join("trace_auto.jsonl");
    let out_auto = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--thinlto-leader",
                "auto",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_auto_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_auto, "Auto mode build with thin-target stubs");

    let app_bin = shared_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t2:40:{expected_probe}")
    );
    mock_s3.wait_for_no_transient_keys().await;

    let recs_auto = read_trace_records(&trace_auto_path);
    let bin_rec_auto = find_app_bin_trace(&recs_auto);
    assert_ne!(
        bin_rec_auto.link_mode.as_deref(),
        Some("local_dtlto_leader"),
        "auto mode must skip local leader on thin-target stubs: {bin_rec_auto:?}"
    );
    assert!(
        bin_rec_auto.dtlto_telemetry.is_some(),
        "auto mode must route to remote-leader DTLTO: {bin_rec_auto:?}"
    );

    let wire_auto = worker_proxy.snapshot().await;
    assert_eq!(
        wire_auto.batch_submits.len(),
        1,
        "remote worker leader must run the DTLTO batch in auto mode"
    );
    let dep_rlibs = collect_dep_rlibs(&shared_target.join("release/deps"));
    assert!(
        dep_rlibs.iter().all(|p| is_stub_file(p)),
        "auto mode must leave thin-target .rlib stubs unhydrated on disk: {dep_rlibs:?}"
    );

    // 2. Remove only app_bin (keeping the exact same thin-target stubs on disk) and relink
    //    with `--thinlto-leader local`: must hydrate stubs into isolated overlay and succeed.
    clean_app_bin_profile(&shared_target, "release");
    let trace_local_path = scratch.path().join("trace_local.jsonl");
    let out_local = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--thinlto-leader",
                "local",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_local_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_local, "Local mode build hydrating thin-target stubs");

    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t2:40:{expected_probe}")
    );

    let recs_local = read_trace_records(&trace_local_path);
    let compiled_local: Vec<&TraceRecord> = recs_local
        .iter()
        .filter(|r| r.fallback_reason.as_deref() != Some("fast_probe"))
        .collect();
    assert_eq!(
        compiled_local.len(),
        1,
        "local mode relink must only run app_bin: {compiled_local:?}"
    );
    let bin_rec_local = find_app_bin_trace(&recs_local);
    assert_eq!(
        bin_rec_local.link_mode.as_deref(),
        Some("local_dtlto_leader")
    );
    assert_eq!(bin_rec_local.outcome, "remote_miss");
    let dt_local = bin_rec_local
        .dtlto_telemetry
        .as_ref()
        .expect("local mode trace must contain dtlto_telemetry");
    assert!(dt_local.jobs > 0);
    assert!(dt_local.fallback_reason.is_empty());

    let wire_local = worker_proxy.snapshot().await;
    assert_eq!(
        wire_local.batch_submits.len(),
        1,
        "local mode must lead locally rather than dispatching a remote worker batch"
    );
    assert!(
        dep_rlibs.iter().all(|p| is_stub_file(p)),
        "isolated hydration must leave workspace .rlib stubs intact on disk: {dep_rlibs:?}"
    );

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m6b_auto_mode_uses_local_leader_on_no_thin_target_materialized_rlibs() {
    let Some(pair) = try_discover_dtlto_host_pair() else {
        eprintln!(
            "skipping m6b_auto_mode_uses_local_leader_on_no_thin_target_materialized_rlibs: host lacks bwrap, LLVM >= 22 rustc/rust-lld, or matching clang"
        );
        return;
    };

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
        "m6b-t3-tenant",
    );
    let leader_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-leader"),
        None,
        "m6b-t3-leader",
    );
    let peer_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-peer"),
        None,
        "m6b-t3-peer",
    );

    let worker_proxy = WorkerDtltoProxy::start(
        coord.channel.clone(),
        HashSet::from(["w-leader".to_string()]),
        HashSet::from(["w-peer".to_string()]),
    )
    .await;

    let w_leader = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-leader", leader_secret, 1);
    let w_peer = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-peer", peer_secret, 4);
    coord.wait_for_worker_registered("w-leader").await;
    coord.wait_for_worker_registered("w-peer").await;

    let env = ClientTestEnv::new(pair.rustup_name.clone());
    let ws = TempDir::new().unwrap();
    let expected_probe = write_three_crate_big_small_workspace(ws.path(), "m6b-t3");
    env.generate_lockfile(ws.path()).await;

    let shared_target = ws.path().join("shared_target");
    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), &coord.coord_url, &tenant_secret);
    let rustflags = dtlto_rustflags_nodebug(&pair);

    // `--no-thin-target` materializes .rlib dependencies on disk (`thin_target = false`).
    // `--thinlto-leader auto` must select `UseLocalLeader { hydrate_stubs: false }`, populate
    // `precomputed_rlib_digests` for the materialized .rlibs, and execute as `local_dtlto_leader`.
    let trace_path = scratch.path().join("trace_auto_no_thin_target.jsonl");
    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "--no-thin-target",
                "--thinlto-leader",
                "auto",
                "cargo",
                "build",
                "--release",
                "--target-dir",
                shared_target.to_str().unwrap(),
            ],
        )
        .env("RUSTFLAGS", &rustflags)
        .env("SHARDC_TRACE_FILE", &trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "Auto mode with --no-thin-target (materialized .rlibs)");

    let app_bin = shared_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        format!("m6b-t3:40:{expected_probe}")
    );

    mock_s3.wait_for_no_transient_keys().await;
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 0);

    let s3_reqs = mock_s3.requests_snapshot();
    let transient_puts: Vec<&RecordedS3Request> = s3_reqs
        .iter()
        .filter(|r| {
            r.method == "PUT"
                && r.path.contains("/dtlto-transient/")
                && (r.path.contains("/pack/") || r.path.contains("/in/"))
        })
        .collect();
    assert!(
        !transient_puts.is_empty(),
        "auto mode with --no-thin-target must upload transient client input PUTs to S3"
    );
    for put in &transient_puts {
        assert!(
            put.sigv4_verified,
            "client transient PUT failed SigV4 content-length;host HMAC verification: {:?}",
            put
        );
    }

    let dep_rlibs = collect_dep_rlibs(&shared_target.join("release/deps"));
    assert!(
        dep_rlibs.iter().all(|p| !is_stub_file(p)),
        "--no-thin-target must materialize real .rlib files on disk: {dep_rlibs:?}"
    );

    let recs = read_trace_records(&trace_path);
    let bin_rec = find_app_bin_trace(&recs);
    assert_eq!(bin_rec.link_mode.as_deref(), Some("local_dtlto_leader"));
    assert_eq!(bin_rec.outcome, "remote_miss");
    let dt = bin_rec
        .dtlto_telemetry
        .as_ref()
        .expect("app_bin trace must contain dtlto_telemetry");
    assert!(dt.jobs > 0, "expected dtlto jobs > 0, got {dt:?}");
    assert!(dt.misses > 0, "expected cold misses > 0, got {dt:?}");
    assert!(dt.fallback_reason.is_empty(), "unexpected fallback: {dt:?}");

    let wire = worker_proxy.snapshot().await;
    assert!(
        wire.batch_submits.is_empty(),
        "auto mode with materialized .rlibs must be client-led, not worker-led: {:?}",
        wire.batch_submits
    );
    assert!(
        wire.backend_tasks.len() >= 2,
        "expected peer worker to execute ThinLTO backend jobs, got {}",
        wire.backend_tasks.len()
    );
    assert!(
        wire.backend_tasks.iter().all(|(wid, _)| wid == "w-peer"),
        "all backend tasks must execute on w-peer: {:?}",
        wire.backend_tasks
    );

    env.shutdown_daemon().await;
    w_leader.shutdown().await;
    w_peer.shutdown().await;
    coord.shutdown().await;
}
