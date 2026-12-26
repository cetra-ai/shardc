#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::elf::is_elf_bytes;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, CoordinatorToWorker, DownloadBlobRequest, ExecuteEvent, ExecuteRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetClusterStatusRequest, InputFile,
    InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    ToolchainInfo, UploadBlobLiveAck, UploadBlobResponse, WorkerSummary, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bitcode::{
    BitcodeCodeGenSpec, LLVM_BITCODE_MAGIC, is_llvm_bitcode_bytes, probe_llvm_lib_for_toolchain,
};
use shardc::worker::bwrap::{probe_bwrap_sandbox, run_bwrap_bitcode_compile};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::detect_glibc_version;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig};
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
    "XDG_CONFIG_HOME",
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
    "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_COORDINATOR_MULTI_TENANT",
    "SHARDC_COORDINATOR_AUTH_DB",
    "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
    "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_DIRECT_FETCH",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORKER_TENANT_POOL",
    "SHARDC_WORKER_CAS_LISTEN",
    "SHARDC_WORKER_CAS_ADVERTISE",
    "SHARDC_WORKER_SANDBOX_MODE",
    "SHARDC_WORKER_BWRAP_PATH",
    "SHARDC_WORKER_MAX_JOB_FSIZE_BYTES",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_COORDINATOR_TLS_CERT",
    "SHARDC_COORDINATOR_TLS_KEY",
    "SHARDC_COORDINATOR_AUTH_TOKEN_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_WORKER_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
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

fn require_bwrap_or_skip(test_name: &str) -> Option<PathBuf> {
    match probe_bwrap_sandbox(None) {
        Ok(bwrap_bin) => {
            eprintln!("[{test_name}] bwrap probe succeeded: {}", bwrap_bin.display());
            Some(bwrap_bin)
        }
        Err(err) => {
            eprintln!("SKIPPING {test_name}: bwrap sandbox probe unavailable: {err:#}");
            None
        }
    }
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
            "/CN=shardc-test-ca",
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

fn write_auth_token_file(path: &Path, token: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, format!("{token}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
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

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real non-stub executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real non-stub bytes at {}",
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

async fn run_binary_stdout(bin: &Path) -> String {
    let out = Command::new(bin)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin.display()));
    assert_output_ok(&out, &format!("run binary {}", bin.display()));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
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
    async fn start_https_multitenant_with_config(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.crates_io_fetch = false;
        configure(&mut coord_cfg);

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

    async fn connect_channel_with_secret(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn exec_client(channel: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(channel: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_ready(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
        require_commit: Option<&str>,
        require_bitcode_and_lld: bool,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && !w.toolchains.is_empty()
                && (!require_bitcode_and_lld
                    || w.toolchains.iter().any(|tc| {
                        require_commit.is_none_or(|c| tc.commit_hash == c)
                            && tc.bitcode_sharding_supported
                            && !tc.cgu_sharding_supported
                            && tc.supports_sysroot_lld_linking
                    }))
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

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[derive(Debug, Clone)]
struct RecordedWorkerRegister {
    worker_id: String,
    sandbox_mode: String,
}

#[derive(Debug, Clone)]
struct RecordedBitcodeTask {
    worker_id: String,
    task_id: String,
    cgu_id: String,
}

#[derive(Debug, Clone)]
struct RecordedBitcodeDone {
    worker_id: String,
    task_id: String,
    cgu_id: String,
    ok: bool,
}

struct WorkerControlProxy {
    proxy_url: String,
    registers: Arc<Mutex<Vec<RecordedWorkerRegister>>>,
    bitcode_tasks: Arc<Mutex<Vec<RecordedBitcodeTask>>>,
    bitcode_dones: Arc<Mutex<Vec<RecordedBitcodeDone>>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerControlProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerControlProxy {
    async fn start(
        coord_url: &str,
        ca_pem: &Path,
        server_pem: &Path,
        server_key: &Path,
    ) -> Self {
        let ca_bytes = fs::read(ca_pem).unwrap();
        let client_tls = ClientTlsConfig::new()
            .with_webpki_roots()
            .ca_certificate(Certificate::from_pem(ca_bytes));
        let upstream = Endpoint::from_shared(coord_url.to_string())
            .unwrap()
            .tls_config(client_tls)
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .tcp_nodelay(true)
            .connect()
            .await
            .unwrap();

        let cert_pem = fs::read(server_pem).unwrap();
        let key_pem = fs::read(server_key).unwrap();
        let server_tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(cert_pem, key_pem))
            .timeout(Duration::from_secs(10));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("https://{addr}");

        let registers = Arc::new(Mutex::new(Vec::new()));
        let bitcode_tasks = Arc::new(Mutex::new(Vec::new()));
        let bitcode_dones = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream,
            registers: Arc::clone(&registers),
            bitcode_tasks: Arc::clone(&bitcode_tasks),
            bitcode_dones: Arc::clone(&bitcode_dones),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .tls_config(server_tls)
                .unwrap()
                .add_service(cas_svc)
                .add_service(worker_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            registers,
            bitcode_tasks,
            bitcode_dones,
            task,
        }
    }

    async fn registers(&self) -> Vec<RecordedWorkerRegister> {
        self.registers.lock().await.clone()
    }

    async fn bitcode_tasks(&self) -> Vec<RecordedBitcodeTask> {
        self.bitcode_tasks.lock().await.clone()
    }

    async fn bitcode_dones(&self) -> Vec<RecordedBitcodeDone> {
        self.bitcode_dones.lock().await.clone()
    }
}

fn forward_auth_metadata<T>(
    auth_header: Option<MetadataValue<tonic::metadata::Ascii>>,
    payload: T,
) -> Request<T> {
    let mut req = Request::new(payload);
    if let Some(val) = auth_header {
        req.metadata_mut().insert("authorization", val);
    }
    req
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
        let auth = request.metadata().get("authorization").cloned();
        let req = forward_auth_metadata(auth, request.into_inner());
        self.client().find_missing_blobs(req).await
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
        let req = forward_auth_metadata(auth, ReceiverStream::new(rx));
        self.client().upload_blob(req).await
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
        let up_req = forward_auth_metadata(auth, ReceiverStream::new(up_rx));
        let mut down_stream = self.client().upload_blob_live(up_req).await?.into_inner();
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
        let auth = request.metadata().get("authorization").cloned();
        let req = forward_auth_metadata(auth, request.into_inner());
        let mut upstream = self.client().download_blob(req).await?.into_inner();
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
        let req = forward_auth_metadata(auth, ReceiverStream::new(rx));
        self.client().batch_upload_blobs(req).await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let req = forward_auth_metadata(auth, request.into_inner());
        let mut upstream = self.client().batch_download_blobs(req).await?.into_inner();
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
        let auth = request.metadata().get("authorization").cloned();
        let req = forward_auth_metadata(auth, request.into_inner());
        self.client().renew_session_lease(req).await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let req = forward_auth_metadata(auth, request.into_inner());
        self.client().release_session_lease(req).await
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

struct ProxyWorkerControlService {
    upstream: Channel,
    registers: Arc<Mutex<Vec<RecordedWorkerRegister>>>,
    bitcode_tasks: Arc<Mutex<Vec<RecordedBitcodeTask>>>,
    bitcode_dones: Arc<Mutex<Vec<RecordedBitcodeDone>>>,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerControlService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let auth = request.metadata().get("authorization").cloned();
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);

        let session_worker_id = Arc::new(StdMutex::new(None::<String>));
        let in_worker_id = Arc::clone(&session_worker_id);
        let registers = Arc::clone(&self.registers);
        let bitcode_dones = Arc::clone(&self.bitcode_dones);
        tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_in.message().await {
                match &msg.msg {
                    Some(worker_to_coordinator::Msg::Register(reg)) => {
                        *in_worker_id.lock().unwrap() = Some(reg.worker_id.clone());
                        registers.lock().await.push(RecordedWorkerRegister {
                            worker_id: reg.worker_id.clone(),
                            sandbox_mode: reg.sandbox_mode.clone(),
                        });
                    }
                    Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => {
                        let wid = in_worker_id
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string());
                        bitcode_dones.lock().await.push(RecordedBitcodeDone {
                            worker_id: wid,
                            task_id: done.task_id.clone(),
                            cgu_id: done.cgu_id.clone(),
                            ok: done.ok,
                        });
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
        let out_req = forward_auth_metadata(auth, ReceiverStream::new(to_coord_rx));
        let mut coord_out = worker_client.worker_session(out_req).await?.into_inner();

        let (to_worker_tx, to_worker_rx) = mpsc::channel::<Result<CoordinatorToWorker, Status>>(64);
        let out_worker_id = Arc::clone(&session_worker_id);
        let bitcode_tasks = Arc::clone(&self.bitcode_tasks);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::BitcodeCguTask(ref task)) = msg.msg
                        {
                            let wid = out_worker_id
                                .lock()
                                .unwrap()
                                .clone()
                                .unwrap_or_else(|| "<unknown>".to_string());
                            bitcode_tasks.lock().await.push(RecordedBitcodeTask {
                                worker_id: wid,
                                task_id: task.task_id.clone(),
                                cgu_id: task.cgu_id.clone(),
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
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        tenant_pool: Option<String>,
        sandbox_mode: &str,
        driver_target_exe: Option<PathBuf>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = true;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(&worker_cfg, shutdown_rx, driver_target_exe)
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
        let default_ok = Command::new("rustup")
            .args(["which", "cargo"])
            .output()
            .await
            .is_ok_and(|out| out.status.success())
            && Command::new("rustup")
                .args(["which", "rustc"])
                .output()
                .await
                .is_ok_and(|out| out.status.success());
        if default_ok {
            return Self::new(None);
        }
        let pin_stable = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success())
            && Command::new("rustup")
                .args(["which", "--toolchain", "stable", "cargo"])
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

    async fn active_rustc_commit_and_sysroot(&self) -> (String, PathBuf) {
        let mut cmd_vv = Command::new("rustc");
        cmd_vv.arg("-vV");
        if let Some(ref hint) = self.toolchain_hint {
            cmd_vv.env("RUSTUP_TOOLCHAIN", hint);
        } else {
            cmd_vv.env_remove("RUSTUP_TOOLCHAIN");
        }
        let vv_out = cmd_vv.output().await.expect("rustc -vV failed");
        assert_output_ok(&vv_out, "rustc -vV");
        let vv_str = String::from_utf8_lossy(&vv_out.stdout);
        let commit_hash = vv_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == "commit-hash").then(|| v.trim().to_string())
            })
            .expect("commit-hash missing in rustc -vV");

        let mut cmd_sys = Command::new("rustc");
        cmd_sys.args(["--print", "sysroot"]);
        if let Some(ref hint) = self.toolchain_hint {
            cmd_sys.env("RUSTUP_TOOLCHAIN", hint);
        } else {
            cmd_sys.env_remove("RUSTUP_TOOLCHAIN");
        }
        let sys_out = cmd_sys.output().await.expect("rustc --print sysroot failed");
        assert_output_ok(&sys_out, "rustc --print sysroot");
        let sysroot = PathBuf::from(String::from_utf8_lossy(&sys_out.stdout).trim());
        (commit_hash, sysroot)
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_CGU_SHARDING", "1")
            .env("SHARDC_HEDGE_DELAY_MS", "0")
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

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    label: &str,
) -> AuthTokenSecret {
    coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap()
        .plaintext_token
}

async fn upload_cas_bytes(cas: &mut CasServiceClient<CoordinatorChannel>, data: &[u8]) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    assert_eq!(resp.committed_bytes, data.len() as u64);
    digest
}

async fn download_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    digest: &str,
) -> Vec<u8> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await.unwrap() {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
        out.extend_from_slice(&raw);
    }
    out
}

fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple.clone(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }],
        no_cache: false,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

async fn recv_execute_terminal_event(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return other,
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

fn multi_module_functions_src(mod_prefix: &str, fn_name: &str) -> String {
    format!(
        r#"
mod {mod_prefix}1 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(3).wrapping_add(10)
    }}
}}
mod {mod_prefix}2 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(5).wrapping_add(20)
    }}
}}
mod {mod_prefix}3 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(7).wrapping_add(30)
    }}
}}
mod {mod_prefix}4 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(11).wrapping_add(40)
    }}
}}
mod {mod_prefix}5 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(13).wrapping_add(50)
    }}
}}
mod {mod_prefix}6 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(17).wrapping_add(60)
    }}
}}

#[inline(never)]
pub fn {fn_name}(x: u64) -> u64 {{
    {mod_prefix}1::f(x)
        .wrapping_add({mod_prefix}2::f(x))
        .wrapping_add({mod_prefix}3::f(x))
        .wrapping_add({mod_prefix}4::f(x))
        .wrapping_add({mod_prefix}5::f(x))
        .wrapping_add({mod_prefix}6::f(x))
}}
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b2_e2e_linux_ns_two_worker_bitcode_sharded_release_binary_and_rlib() {
    let Some(_bwrap) = require_bwrap_or_skip(
        "m9b2_e2e_linux_ns_two_worker_bitcode_sharded_release_binary_and_rlib",
    ) else {
        return;
    };

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        },
    )
    .await;
    assert!(coord.state.config.resolved_require_sandboxed_workers());
    assert!(coord.state.config.enable_bitcode_sharding);

    let proxy = WorkerControlProxy::start(&coord.coord_url, &ca_pem, &server_pem, &server_key).await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "m9b2-admin");
    let worker_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "m9b2-worker");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "m9b2-acme");
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let (active_commit, _) = env.active_rustc_commit_and_sysroot().await;

    let w1_id = "w-m9b2-linux-ns-1";
    let w2_id = "w-m9b2-linux-ns-2";
    let w1 = RealWorkerHandle::spawn(
        &proxy.proxy_url,
        w1_id,
        Some(ca_pem.clone()),
        Some(worker_token_file.clone()),
        Some("default".to_string()),
        SANDBOX_MODE_LINUX_NS,
        Some(PathBuf::from(SHARDC_BIN)),
    );
    let w2 = RealWorkerHandle::spawn(
        &proxy.proxy_url,
        w2_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        SANDBOX_MODE_LINUX_NS,
        Some(PathBuf::from(SHARDC_BIN)),
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let s1 = coord
        .wait_for_worker_ready(&mut admin_exec, w1_id, Some(&active_commit), true)
        .await;
    let s2 = coord
        .wait_for_worker_ready(&mut admin_exec, w2_id, Some(&active_commit), true)
        .await;

    for (wid, summary) in [(w1_id, &s1), (w2_id, &s2)] {
        let matching_tc = summary
            .toolchains
            .iter()
            .find(|tc| tc.commit_hash == active_commit)
            .unwrap_or_else(|| panic!("worker {wid} missing active commit {active_commit}"));
        assert!(
            matching_tc.bitcode_sharding_supported,
            "worker {wid} must advertise bitcode_sharding_supported == true"
        );
        for tc in &summary.toolchains {
            assert!(
                !tc.cgu_sharding_supported,
                "worker {wid} in linux-ns must keep cgu_sharding_supported == false, got {tc:?}"
            );
        }
    }

    let regs = proxy.registers().await;
    for wid in [w1_id, w2_id] {
        let reg = regs
            .iter()
            .find(|r| r.worker_id == wid)
            .unwrap_or_else(|| panic!("proxy did not observe WorkerRegister for {wid}: {regs:?}"));
        assert_eq!(
            reg.sandbox_mode, SANDBOX_MODE_LINUX_NS,
            "worker {wid} registered unexpected sandbox_mode"
        );
    }

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_dep/src/lib.rs"),
        &multi_module_functions_src("d", "base_offset"),
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"m9b2-bin:{{}}\", sum_modules(2).wrapping_add(lib_dep::base_offset(5)));\n}}\n",
            multi_module_functions_src("m", "sum_modules")
        ),
    );

    let cfg_path = sec_dir.path().join("shardc-client.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\ncgu_sharding = true\nthin_target = true\n",
            coord.coord_url,
            ca_pem.display(),
            tenant_token_file.display(),
        ),
    );

    let target_dir = ws.path().join("target");
    let trace_file = ws.path().join("trace.jsonl");
    let mut cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--thin-target",
            "cargo",
            "build",
            "--release",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");

    let out = cmd.output().await.unwrap();
    assert_output_ok(
        &out,
        "two-worker linux-ns bitcode-sharded cargo build --release",
    );

    let tasks = proxy.bitcode_tasks().await;
    let dones = proxy.bitcode_dones().await;
    eprintln!(
        "[m9b2_e2e_linux_ns_two_worker] observed {} BitcodeCguTask(s) and {} BitcodeCguDone(s)",
        tasks.len(),
        dones.len()
    );
    assert!(
        !tasks.is_empty(),
        "expected >= 1 BitcodeCguTask dispatched to a peer linux-ns worker, saw 0"
    );
    assert!(
        dones.iter().any(|d| d.ok),
        "expected >= 1 BitcodeCguDone {{ ok: true }} from a peer linux-ns worker, saw {dones:?}"
    );
    assert!(
        tasks.iter().any(|t| t.cgu_id.contains("app_bin"))
            && dones
                .iter()
                .any(|d| d.ok && d.cgu_id.contains("app_bin") && tasks.iter().any(|t| t.task_id == d.task_id && t.worker_id == d.worker_id)),
        "expected peer linux-ns worker to complete >= 1 BitcodeCguTask for app_bin; tasks={tasks:?}, dones={dones:?}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let lib_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for lib_dep in {recs:?}"));
    assert_eq!(lib_rec.exit_code, 0);
    assert!(
        lib_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for lib_dep: {lib_rec:?}"
    );
    assert!(
        lib_rec.cgu_sharded,
        "expected cgu_sharded == true for multi-module lib_dep, got {lib_rec:?}"
    );

    let bin_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for app_bin in {recs:?}"));
    assert_eq!(bin_rec.exit_code, 0);
    assert!(
        bin_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for app_bin: {bin_rec:?}"
    );
    assert!(
        bin_rec.cgu_sharded,
        "expected cgu_sharded == true for app_bin, got {bin_rec:?}"
    );
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "expected link_mode == Some(\"client_virtual_sysroot\") for app_bin, got {bin_rec:?}"
    );

    let built_bin = target_dir.join("release/app_bin");
    assert_is_elf64_executable_0755(&built_bin);
    // 322 (sum_modules(2)) + 490 (base_offset(5)) = 812
    assert_eq!(run_binary_stdout(&built_bin).await, "m9b2-bin:812\n");

    env.shutdown_daemon().await;
    w1.shutdown().await;
    w2.shutdown().await;
    proxy.task.abort();
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b2_e2e_malformed_bitcode_isolated_in_bwrap_helper_without_crashing_worker() {
    let Some(bwrap_bin) = require_bwrap_or_skip(
        "m9b2_e2e_malformed_bitcode_isolated_in_bwrap_helper_without_crashing_worker",
    ) else {
        return;
    };

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let (_, sysroot) = env.active_rustc_commit_and_sysroot().await;
    let probe = probe_llvm_lib_for_toolchain(&sysroot)
        .expect("host toolchain sysroot must provide usable libLLVM.so for bitcode compilation");

    let work_dir = TempDir::new().unwrap();
    let src_rs = work_dir.path().join("sample.rs");
    fs::write(
        &src_rs,
        r#"
#[inline(never)]
pub fn compute(x: u64) -> u64 {
    x.wrapping_mul(19).wrapping_add(41)
}
"#,
    )
    .unwrap();

    let out_dir = work_dir.path().join("bc_out");
    fs::create_dir_all(&out_dir).unwrap();
    let mut rustc_cmd = Command::new(sysroot.join("bin/rustc"));
    rustc_cmd
        .args([
            "--crate-name",
            "bc_probe",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "-C",
            "opt-level=2",
            "--emit=llvm-bc",
            "--out-dir",
        ])
        .arg(&out_dir)
        .arg(&src_rs);
    let rustc_out = rustc_cmd.output().await.unwrap();
    assert_output_ok(&rustc_out, "compile sample.rs with --emit=llvm-bc");

    let bc_path = fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.extension().is_some_and(|ext| ext == "bc")
        })
        .expect("rustc --emit=llvm-bc must emit a .bc file");
    let valid_bc = fs::read(&bc_path).unwrap();
    assert!(
        is_llvm_bitcode_bytes(&valid_bc),
        "emitted {} does not start with LLVM_BITCODE_MAGIC",
        bc_path.display()
    );

    let spec = BitcodeCodeGenSpec::default();
    let helper_exe = Path::new(SHARDC_BIN);

    // 1. Valid bitcode compiles to a valid ELF object inside real bwrap.
    let obj_ok_1 = run_bwrap_bitcode_compile(
        &bwrap_bin,
        helper_exe,
        &probe.llvm_lib_path,
        &valid_bc,
        &spec,
        0,
        Duration::from_secs(30),
    )
    .await
    .expect("valid bitcode compilation in bwrap helper must succeed");
    assert!(
        is_elf_bytes(&obj_ok_1),
        "first bwrap bitcode compile must emit valid ELF object"
    );

    // 2. Malformed/truncated bitcode starting with LLVM_BITCODE_MAGIC fails cleanly inside the
    // ephemeral bwrap helper without crashing the host process.
    let mut malformed = LLVM_BITCODE_MAGIC.to_vec();
    malformed.extend_from_slice(&[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78]);
    let malformed_err = run_bwrap_bitcode_compile(
        &bwrap_bin,
        helper_exe,
        &probe.llvm_lib_path,
        &malformed,
        &spec,
        0,
        Duration::from_secs(30),
    )
    .await
    .expect_err("malformed bitcode must fail cleanly in bwrap helper");
    eprintln!(
        "[m9b2_e2e_malformed_bitcode] isolated malformed bitcode error: {malformed_err:#}"
    );

    let truncated_len = (valid_bc.len() / 2).max(LLVM_BITCODE_MAGIC.len() + 4);
    let truncated = &valid_bc[..truncated_len.min(valid_bc.len().saturating_sub(1))];
    let truncated_err = run_bwrap_bitcode_compile(
        &bwrap_bin,
        helper_exe,
        &probe.llvm_lib_path,
        truncated,
        &spec,
        0,
        Duration::from_secs(30),
    )
    .await
    .expect_err("truncated bitcode must fail cleanly in bwrap helper");
    eprintln!(
        "[m9b2_e2e_malformed_bitcode] isolated truncated bitcode error: {truncated_err:#}"
    );

    // 3. Subsequent valid bitcode compilation still succeeds cleanly.
    let obj_ok_2 = run_bwrap_bitcode_compile(
        &bwrap_bin,
        helper_exe,
        &probe.llvm_lib_path,
        &valid_bc,
        &spec,
        0,
        Duration::from_secs(30),
    )
    .await
    .expect("second valid bitcode compilation after malformed input must succeed");
    assert!(
        is_elf_bytes(&obj_ok_2),
        "second bwrap bitcode compile must emit valid ELF object"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b2_e2e_linux_ns_worker_without_helper_exe_fails_closed_for_bitcode_sharding() {
    let Some(_bwrap) = require_bwrap_or_skip(
        "m9b2_e2e_linux_ns_worker_without_helper_exe_fails_closed_for_bitcode_sharding",
    ) else {
        return;
    };

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "m9b2-t3-admin");
    let worker_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "m9b2-t3-worker");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "m9b2-t3-acme");
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_id = "w-m9b2-no-helper";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem),
        Some(worker_token_file),
        Some("default".to_string()),
        SANDBOX_MODE_LINUX_NS,
        None,
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let summary = coord
        .wait_for_worker_ready(&mut admin_exec, worker_id, None, false)
        .await;

    for tc in &summary.toolchains {
        assert!(
            !tc.bitcode_sharding_supported,
            "linux-ns worker with driver_target_exe=None must fail closed for bitcode_sharding_supported: {tc:?}"
        );
        assert!(
            !tc.cgu_sharding_supported,
            "linux-ns worker must keep cgu_sharding_supported == false: {tc:?}"
        );
        assert!(
            tc.llvm_targets.is_empty(),
            "linux-ns worker with driver_target_exe=None must clear llvm_targets: {tc:?}"
        );
        assert!(
            !tc.supports_sysroot_lld_linking,
            "linux-ns worker with driver_target_exe=None must disable supports_sysroot_lld_linking: {tc:?}"
        );
    }

    // Normal LinkMode::None .rlib compile via Tenant still succeeds inside bwrap.
    let tc = summary
        .toolchains
        .first()
        .expect("worker must report at least one toolchain");
    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    let src = b"pub fn no_helper_rlib_ok(x: u32) -> u32 {\n    x.wrapping_add(77)\n}\n";
    let src_digest = upload_cas_bytes(&mut tenant_cas, src).await;
    let req = make_rlib_execute_request(tc, "no_helper_rlib", src_digest);

    let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut stream, Duration::from_secs(30)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code,
            stderr,
            outputs,
            ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "normal rlib compile failed with stderr: {}",
                String::from_utf8_lossy(&stderr)
            );
            let rlib_out = outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap_or_else(|| panic!("expected .rlib output, got {outputs:?}"));
            let rlib_bytes = download_cas_bytes(&mut tenant_cas, &rlib_out.digest).await;
            assert!(
                rlib_bytes.starts_with(b"!<arch>\n"),
                "expected standard ar archive for compiled .rlib"
            );
        }
        other => panic!("expected Completed for normal rlib compile inside bwrap, got {other:?}"),
    }

    worker.shutdown().await;
    coord.shutdown().await;
}
