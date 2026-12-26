#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use shardc::action_cache::PUBLIC_NAMESPACE;
use shardc::cas::{CasBlobKey, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::usage_service_client::UsageServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, CObjectResult, CratesIoHint, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, FindMissingBlobsRequest, GetCObjectResultRequest, GetClusterStatusRequest,
    GetUsageRequest, GlibcVersion, JobCompleted, LinkMode, MAX_GRPC_MESSAGE_BYTES, OutputFile,
    PROTOCOL_VERSION, PutCObjectResultRequest, RenewSessionLeaseRequest, ToolchainInfo,
    WorkerRegister, WorkerSummary, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::tree_bundle::{TreePackExclusions, pack_directory};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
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
    "SHARDC_COORDINATOR_MULTI_TENANT",
    "SHARDC_COORDINATOR_AUTH_DB",
    "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
    "SHARDC_COORDINATOR_MAX_QUEUED_JOBS_PER_TENANT",
    "SHARDC_COORDINATOR_MAX_ESTIMATED_DURATION_MS",
    "SHARDC_COORDINATOR_MAX_PRIVATE_AC_ENTRIES_PER_TENANT",
    "SHARDC_COORDINATOR_CRATES_IO_MAX_CONCURRENT_PER_TENANT",
    "SHARDC_COORDINATOR_CRATES_IO_MAX_FETCHES_PER_MIN_PER_TENANT",
    "SHARDC_COORDINATOR_METRICS_LISTEN",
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

fn write_test_file(path: &Path, contents: &str) {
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

async fn run_binary_stdout(bin: &Path) -> String {
    let out = Command::new(bin)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin.display()));
    assert_output_ok(&out, &format!("run binary {}", bin.display()));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct TestCoordinator {
    _owned_dir: Option<TempDir>,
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
        let data_dir = owned_dir.path().to_path_buf();
        Self::start_https_multitenant_in_dir(
            Some(owned_dir),
            data_dir,
            ca_pem,
            server_pem,
            server_key,
            configure,
        )
        .await
    }

    async fn start_https_multitenant_at_dir(
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        Self::start_https_multitenant_in_dir(
            None,
            data_dir,
            ca_pem,
            server_pem,
            server_key,
            configure,
        )
        .await
    }

    async fn start_https_multitenant_in_dir(
        owned_dir: Option<TempDir>,
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let mut coord_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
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

    fn worker_client(channel: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn usage_client(channel: CoordinatorChannel) -> UsageServiceClient<CoordinatorChannel> {
        UsageServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_sysroot_lld_ready(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_sysroot_lld_linking)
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

    async fn wait_for_metrics_addr(&self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(addr) = self.state.metrics_local_addr() {
                return addr;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Prometheus metrics listener address"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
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
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        tenant_pool: Option<String>,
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
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();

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
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_SPLIT_DEBUGINFO", "off")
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
    quotas: Option<TenantQuotas>,
    label: &str,
) -> (String, AuthTokenSecret) {
    let created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
            worker_id_prefix: None,
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap();
    (created.record.token_id, created.plaintext_token)
}

async fn upload_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    data: &[u8],
    session_id: &str,
) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let mut chunks = encode_blob_chunks(&digest, data).unwrap();
    if !session_id.is_empty()
        && let Some(first) = chunks.first_mut()
    {
        first.session_id = session_id.to_string();
    }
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
) -> Result<Vec<u8>, tonic::Status> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await? {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .map_err(|e| tonic::Status::internal(format!("decompress chunk failed: {e}")))?;
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

fn sample_toolchain(commit_hash: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.85.0".to_string(),
        commit_hash: commit_hash.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

fn make_mock_exec_request(
    commit_hash: &str,
    tag_cfg: &str,
    estimated_duration_ms: u64,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.85.0".to_string(),
        rustc_commit_hash: commit_hash.to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        normalized_args: vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--cfg".to_string(),
            tag_cfg.to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        no_cache: true,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: true,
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

async fn connect_mock_worker(
    coord: &TestCoordinator,
    secret: &AuthTokenSecret,
    worker_id: &str,
    commit_hash: &str,
    max_concurrent_jobs: u32,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect_channel_with_secret(secret).await;
    let mut wrk = TestCoordinator::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(64);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: max_concurrent_jobs,
            max_concurrent_jobs,
            toolchains: vec![sample_toolchain(commit_hash)],
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            auto_install_toolchains: false,
            speed_score: 4.0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: "default".to_string(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut inbound = wrk
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let reg = inbound.message().await.unwrap().unwrap();
    assert!(matches!(
        reg.msg,
        Some(coordinator_to_worker::Msg::Registered(_))
    ));
    (tx, inbound)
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
            Some(terminal) => return terminal,
            None => panic!("empty ExecuteEvent"),
        }
    }
}

fn build_test_crate_tarball(name: &str, version: &str) -> (Vec<u8>, String, String) {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join(format!("{name}-{version}"));
    fs::create_dir_all(root.join("src")).unwrap();

    let cargo_toml = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n");
    let lib_rs = format!("pub fn crate_name() -> &'static str {{ \"{name}\" }}\n");
    fs::write(root.join("Cargo.toml"), &cargo_toml).unwrap();
    fs::write(root.join("src/lib.rs"), &lib_rs).unwrap();

    let packed = pack_directory(
        &root,
        &TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        },
        None,
        1024 * 1024,
    )
    .unwrap()
    .unwrap();

    let prefix = format!("{name}-{version}");
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = tar::Builder::new(gz);
    let mut dir_hdr = tar::Header::new_gnu();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_size(0);
    dir_hdr.set_cksum();
    builder.append_data(&mut dir_hdr, &prefix, &[][..]).unwrap();

    for (rel, data) in [
        ("Cargo.toml", cargo_toml.as_bytes()),
        ("src/lib.rs", lib_rs.as_bytes()),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(data.len() as u64);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, format!("{prefix}/{rel}"), data)
            .unwrap();
    }

    let tarball_gz = builder.into_inner().unwrap().finish().unwrap();
    let sha256 = format!("{:x}", Sha256::digest(&tarball_gz));
    (tarball_gz, sha256, packed.digest)
}

async fn http_get_metrics(addr: SocketAddr, bearer: Option<&str>) -> (u16, String) {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("timed out connecting to metrics endpoint")
        .expect("failed to connect to metrics endpoint");

    let mut req = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("timed out reading /metrics HTTP response")
        .unwrap();

    let text = String::from_utf8(raw).expect("non-UTF8 /metrics response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("malformed HTTP response from /metrics");
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status line in {head:?}"));
    (status_code, body.to_string())
}

fn completed_job_msg(job_id: String, duration_ms: u64) -> WorkerToCoordinator {
    WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
            job_id,
            result: Some(ActionResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                outputs: Vec::new(),
                linked_glibc: None,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: false,
                embeds_canonical_out_path: false,
            }),
            inline_outputs: Vec::new(),
            duration_ms,
            dtlto_telemetry: None,
            dtlto_fallback: false,
            binary_delta: None,
            fast_rmeta_mismatch: false,
        })),
    }
}

fn extract_tag_from_assign(aj: &shardc::proto::AssignJob) -> &'static str {
    let args = &aj.request.as_ref().unwrap().normalized_args;
    if args.iter().any(|a| a == "tenant_starter") {
        "starter"
    } else if args.iter().any(|a| a == "tenant_pro") {
        "pro"
    } else if args.iter().any(|a| a == "tenant_filler") {
        "filler"
    } else {
        panic!("unexpected normalized_args in AssignJob: {args:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9d_e2e_weighted_fair_share_and_burst_cap_under_contention() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 10_000;
            cfg.coordinator.max_queued_jobs_per_tenant = 8;
            cfg.coordinator.max_estimated_duration_ms = 60_000;
        },
    )
    .await;

    let starter_quotas = TenantQuotas {
        fair_share_weight: 1,
        max_concurrent_jobs: 2,
        max_private_cas_bytes: 1024 * 1024,
        max_session_pin_bytes: 1024 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };
    let pro_quotas = TenantQuotas {
        fair_share_weight: 4,
        max_concurrent_jobs: 8,
        max_private_cas_bytes: 1024 * 1024,
        max_session_pin_bytes: 1024 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };

    let (_s_id, starter_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("starter"),
        &["default"],
        Some(starter_quotas),
        "m9d-starter",
    );
    let (_p_id, pro_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("pro"),
        &["default"],
        Some(pro_quotas),
        "m9d-pro",
    );
    let (_f_id, filler_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("filler"),
        &["default"],
        Some(pro_quotas),
        "m9d-filler",
    );
    let (_w_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m9d-worker",
    );

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-m9d-sched", "commit-sched", 4).await;

    let starter_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&starter_secret).await);
    let pro_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&pro_secret).await);
    let filler_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&filler_secret).await);

    // (a) Starter bursts up to its cap of 2 on the 4-slot worker while 3rd concurrent job waits in queue.
    let mut starter_active_streams = Vec::new();
    let mut starter_active_job_ids = Vec::new();
    for _ in 0..2 {
        let mut c = starter_exec.clone();
        let s = c
            .execute(make_mock_exec_request("commit-sched", "tenant_starter", 100))
            .await
            .unwrap()
            .into_inner();
        starter_active_streams.push(s);
        let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for starter burst, got {other:?}"),
        };
        assert_eq!(extract_tag_from_assign(&aj), "starter");
        starter_active_job_ids.push(aj.job_id);
    }
    assert_eq!(coord.state.tenant_active_job_count("starter"), 2);

    // 3rd Starter job must queue instead of taking worker slot 3.
    let mut queued_streams = Vec::new();
    {
        let mut c = starter_exec.clone();
        queued_streams.push(
            c.execute(make_mock_exec_request("commit-sched", "tenant_starter", 100))
                .await
                .unwrap()
                .into_inner(),
        );
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while coord
        .state
        .metrics_snapshot()
        .tenant_queued_jobs
        .get("starter")
        .copied()
        .unwrap_or(0)
        < 1
    {
        assert!(Instant::now() < deadline, "3rd starter job did not queue");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(120), w_in.message())
            .await
            .is_err(),
        "3rd starter job must wait in queue when starter is at cap=2"
    );

    // (c) Fill remaining 7 queue slots (max_queued_jobs_per_tenant = 8), then 9th queued job gets UnavailableReason.
    for _ in 0..7 {
        let mut c = starter_exec.clone();
        queued_streams.push(
            c.execute(make_mock_exec_request("commit-sched", "tenant_starter", 100))
                .await
                .unwrap()
                .into_inner(),
        );
    }
    let q_deadline = Instant::now() + Duration::from_secs(3);
    while coord
        .state
        .metrics_snapshot()
        .tenant_queued_jobs
        .get("starter")
        .copied()
        .unwrap_or(0)
        < 8
    {
        assert!(Instant::now() < q_deadline, "starter queue did not reach cap=8");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut overflow_exec = starter_exec.clone();
    let mut overflow_stream = overflow_exec
        .execute(make_mock_exec_request("commit-sched", "tenant_starter", 100))
        .await
        .unwrap()
        .into_inner();
    match recv_execute_terminal_event(&mut overflow_stream, Duration::from_secs(3)).await {
        execute_event::Event::UnavailableReason(reason) => {
            assert!(
                reason.contains("queue full"),
                "expected queue-full UnavailableReason, got {reason:?}"
            );
        }
        other => panic!("expected UnavailableReason when exceeding queue cap, got {other:?}"),
    }

    // Cancel queued starter waiters and complete the 2 active starter jobs.
    drop(queued_streams);
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while coord.state.metrics_snapshot().wait_queue_depth > 0 {
        assert!(Instant::now() < drain_deadline, "wait queue did not drain");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for jid in starter_active_job_ids {
        w_tx.send(completed_job_msg(jid, 20)).await.unwrap();
    }
    for mut s in starter_active_streams {
        match recv_execute_terminal_event(&mut s, Duration::from_secs(5)).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed for starter burst job, got {other:?}"),
        }
    }
    assert_eq!(coord.state.tenant_active_job_count("starter"), 0);

    // (b) Contention: saturate all 4 worker slots with filler jobs, then queue 6 Starter (spoofed est_ms = u64::MAX)
    // and 8 Pro (est_ms = 100) jobs. Measure first 8 dispatches while both queues remain non-empty.
    let mut filler_streams = Vec::new();
    let mut filler_job_ids = Vec::new();
    for _ in 0..4 {
        let mut c = filler_exec.clone();
        filler_streams.push(
            c.execute(make_mock_exec_request("commit-sched", "tenant_filler", 100))
                .await
                .unwrap()
                .into_inner(),
        );
        let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob for filler, got {other:?}"),
        };
        assert_eq!(extract_tag_from_assign(&aj), "filler");
        filler_job_ids.push(aj.job_id);
    }

    let mut starter_streams = Vec::new();
    for _ in 0..6 {
        let mut c = starter_exec.clone();
        starter_streams.push(
            c.execute(make_mock_exec_request(
                "commit-sched",
                "tenant_starter",
                u64::MAX,
            ))
            .await
            .unwrap()
            .into_inner(),
        );
    }
    let mut pro_streams = Vec::new();
    for _ in 0..8 {
        let mut c = pro_exec.clone();
        pro_streams.push(
            c.execute(make_mock_exec_request("commit-sched", "tenant_pro", 100))
                .await
                .unwrap()
                .into_inner(),
        );
    }

    let both_queued_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = coord.state.metrics_snapshot();
        if snap.tenant_queued_jobs.get("starter").copied() == Some(6)
            && snap.tenant_queued_jobs.get("pro").copied() == Some(8)
        {
            break;
        }
        assert!(
            Instant::now() < both_queued_deadline,
            "timed out waiting for starter+pro queues to fill: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Release all 4 filler slots to trigger contended dispatches.
    for jid in filler_job_ids {
        w_tx.send(completed_job_msg(jid, 25)).await.unwrap();
    }
    for mut fs in filler_streams {
        match recv_execute_terminal_event(&mut fs, Duration::from_secs(5)).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed for filler job, got {other:?}"),
        }
    }

    // Complete wave 1 (first 4 dispatches) together after 60ms, then observe wave 2 (dispatches 5..8),
    // and then drain all remaining 6 jobs.
    let mut first_8_tags = Vec::new();
    let mut wave1_jobs = Vec::new();
    for _ in 0..4 {
        let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob in wave 1, got {other:?}"),
        };
        first_8_tags.push(extract_tag_from_assign(&aj));
        wave1_jobs.push(aj.job_id);
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    for jid in wave1_jobs {
        w_tx.send(completed_job_msg(jid, 40)).await.unwrap();
    }

    let mut wave2_jobs = Vec::new();
    for _ in 0..4 {
        let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected AssignJob in wave 2, got {other:?}"),
        };
        first_8_tags.push(extract_tag_from_assign(&aj));
        wave2_jobs.push(aj.job_id);
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    for jid in wave2_jobs {
        w_tx.send(completed_job_msg(jid, 40)).await.unwrap();
    }

    let starter_dispatches = first_8_tags.iter().filter(|&&t| t == "starter").count();
    let pro_dispatches = first_8_tags.iter().filter(|&&t| t == "pro").count();
    assert_eq!(
        (pro_dispatches, starter_dispatches),
        (6, 2),
        "expected Pro (weight=4) to receive 6/8 vs Starter (weight=1) 2/8 across 4-slot contention waves even with spoofed u64::MAX, got {first_8_tags:?}"
    );
    assert!(pro_dispatches > starter_dispatches);

    // Drain remaining 6 queued jobs cleanly.
    for _ in 0..6 {
        let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .msg
        {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
            other => panic!("expected remaining AssignJob, got {other:?}"),
        };
        w_tx.send(completed_job_msg(aj.job_id, 10)).await.unwrap();
    }

    for mut s in starter_streams.into_iter().chain(pro_streams.into_iter()) {
        match recv_execute_terminal_event(&mut s, Duration::from_secs(5)).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed for contended job, got {other:?}"),
        }
    }

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9d_e2e_soft_private_cas_lru_eviction_never_fails_builds_and_preserves_public() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 2_000;
        },
    )
    .await;

    let acme_quotas = TenantQuotas {
        fair_share_weight: 1,
        max_concurrent_jobs: 32,
        max_private_cas_bytes: 128 * 1024,
        max_session_pin_bytes: 1024 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };
    let (_pw_id, pw_secret) =
        create_token(&coord, AuthRole::Prewarmer, None, &["default"], None, "pw");
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(acme_quotas),
        "acme-soft-lru",
    );
    let (_w_id, worker_secret) =
        create_token(&coord, AuthRole::Worker, None, &["default"], None, "wrk");

    let mut pw_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&pw_secret).await);
    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch);

    // Prewarmer uploads 64 KiB public blob D_pub.
    let pub_bytes = vec![0xA5u8; 64 * 1024];
    let d_pub = upload_cas_bytes(&mut pw_cas, &pub_bytes, "").await;

    // Tenant A opens a session lease and uploads a 32 KiB pinned blob FIRST (oldest overall).
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-pin-lru".to_string(),
        })
        .await
        .unwrap();
    let pinned_bytes = vec![0x11u8; 32 * 1024];
    let d_pinned = upload_cas_bytes(&mut acme_cas, &pinned_bytes, "sess-pin-lru").await;
    assert!(coord.state.cas.is_pinned(&d_pinned));

    // Tenant A uploads 4 x 48 KiB unpinned private blobs (192 KiB > 128 KiB cap).
    // Every upload must succeed without failing!
    let mut unpinned = Vec::new();
    for i in 0..4u8 {
        let payload = vec![0x20u8 + i; 48 * 1024];
        let digest = upload_cas_bytes(&mut acme_cas, &payload, "").await;
        unpinned.push((digest, payload));
    }

    let vis = coord.state.cas_visibility.as_ref().unwrap();
    // Pinned blob (32 KiB) + 2 newest unpinned blobs (2 x 48 KiB) = 128 KiB <= 128 KiB.
    assert_eq!(vis.namespace_stats("acme").1, 128 * 1024);

    // Pinned oldest blob is spared and readable.
    assert!(vis.is_visible("acme", &d_pinned));
    assert_eq!(
        download_cas_bytes(&mut acme_cas, &d_pinned).await.unwrap(),
        pinned_bytes
    );

    // Oldest unpinned blobs (index 0, 1) were evicted from Tenant A's visibility AND disk.
    for (evicted_digest, _) in &unpinned[..2] {
        assert!(!vis.is_visible("acme", evicted_digest));
        assert!(
            coord
                .state
                .cas
                .read_bytes(&CasBlobKey::new(evicted_digest, false))
                .is_err(),
            "evicted unpinned private blob {evicted_digest} should be removed from disk"
        );
        assert_eq!(
            download_cas_bytes(&mut acme_cas, evicted_digest)
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
    }

    // Newest blobs (index 2, 3) remain readable.
    for (kept_digest, expected_bytes) in &unpinned[2..] {
        assert!(vis.is_visible("acme", kept_digest));
        assert_eq!(
            &download_cas_bytes(&mut acme_cas, kept_digest)
                .await
                .unwrap(),
            expected_bytes
        );
    }

    // Public blob D_pub remains intact and readable by both Prewarmer and Tenant A.
    assert!(vis.is_public(&d_pub));
    assert_eq!(vis.namespace_stats(PUBLIC_NAMESPACE), (1, 64 * 1024));
    assert_eq!(
        download_cas_bytes(&mut pw_cas, &d_pub).await.unwrap(),
        pub_bytes
    );
    assert_eq!(
        download_cas_bytes(&mut acme_cas, &d_pub).await.unwrap(),
        pub_bytes
    );

    // Even when Tenant A is at its 128 KiB CAS cap, a remote build producing a 48 KiB output
    // succeeds cleanly (soft-LRU evicts unpinned[2] instead of failing the build!).
    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-m9d-lru", "commit-lru", 2).await;
    let wrk_cas = TestCoordinator::cas_client(coord.connect_channel_with_secret(&worker_secret).await);

    let mut exec_stream = acme_exec
        .execute(make_mock_exec_request("commit-lru", "tenant_starter", 100))
        .await
        .unwrap()
        .into_inner();
    let aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob, got {other:?}"),
    };

    let build_out = vec![0x77u8; 48 * 1024];
    let build_out_digest = blake3::hash(&build_out).to_hex().to_string();
    let mut wrk_cas_mut = wrk_cas;
    wrk_cas_mut
        .upload_blob(tokio_stream::iter(
            encode_blob_chunks(&build_out_digest, &build_out).unwrap(),
        ))
        .await
        .unwrap();

    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
            job_id: aj.job_id,
            result: Some(ActionResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                outputs: vec![OutputFile {
                    rel_path: "libout.rlib".to_string(),
                    digest: build_out_digest.clone(),
                    size_bytes: build_out.len() as u64,
                    is_executable: false,
                }],
                linked_glibc: None,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: false,
                embeds_canonical_out_path: false,
            }),
            inline_outputs: Vec::new(),
            duration_ms: 15,
            dtlto_telemetry: None,
            dtlto_fallback: false,
            binary_delta: None,
            fast_rmeta_mismatch: false,
        })),
    })
    .await
    .unwrap();

    match recv_execute_terminal_event(&mut exec_stream, Duration::from_secs(5)).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("build must succeed despite CAS quota pressure, got {other:?}"),
    }
    assert_eq!(vis.namespace_stats("acme").1, 128 * 1024);
    assert!(vis.is_visible("acme", &d_pinned));
    assert!(vis.is_visible("acme", &build_out_digest));
    assert!(!vis.is_visible("acme", &unpinned[2].0));
    assert!(vis.is_public(&d_pub));

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9d_e2e_crates_io_per_tenant_fetch_rate_cap_falls_back_cleanly() {
    let crates: Vec<(&str, &str, Vec<u8>, String, String)> = [
        ("m9d-a1", "0.1.0"),
        ("m9d-a2", "0.1.0"),
        ("m9d-a3", "0.1.0"),
        ("m9d-a4", "0.1.0"),
        ("m9d-b1", "0.1.0"),
        ("m9d-b2", "0.1.0"),
    ]
    .into_iter()
    .map(|(n, v)| {
        let (gz, sha, dig) = build_test_crate_tarball(n, v);
        (n, v, gz, sha, dig)
    })
    .collect();

    let payloads: Arc<HashMap<String, Vec<u8>>> = Arc::new(
        crates
            .iter()
            .map(|(n, v, gz, _, _)| (format!("/{n}/{n}-{v}.crate"), gz.clone()))
            .collect(),
    );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_srv = Arc::clone(&http_hits);
    let payloads_srv = Arc::clone(&payloads);
    let mock_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_listener.accept().await {
            let hits = Arc::clone(&http_hits_srv);
            let payloads = Arc::clone(&payloads_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut filled = 0usize;
                loop {
                    let Ok(Ok(n)) = tokio::time::timeout(
                        Duration::from_secs(2),
                        sock.read(&mut buf[filled..]),
                    )
                    .await
                    else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    filled += n;
                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") || filled == buf.len() {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..filled]);
                hits.fetch_add(1, Ordering::SeqCst);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = match payloads.get(path) {
                    Some(bytes) => ("200 OK", bytes.as_slice()),
                    None => ("404 Not Found", &[][..]),
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.crates_io_fetch = true;
            cfg.coordinator.crates_io_base_url = format!("http://{mock_addr}");
            cfg.coordinator.crates_io_max_concurrent_per_tenant = 4;
            cfg.coordinator.crates_io_max_fetches_per_min_per_tenant = 2;
        },
    )
    .await;

    let (_a_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "acme-crates",
    );
    let (_b_id, globex_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("globex"),
        &["default"],
        None,
        "globex-crates",
    );

    let mut acme_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&acme_secret).await);
    let mut globex_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&globex_secret).await);

    let a_digests: Vec<String> = crates[0..4].iter().map(|c| c.4.clone()).collect();
    let a_hints: Vec<CratesIoHint> = crates[0..4]
        .iter()
        .map(|(n, v, _, sha, dig)| CratesIoHint {
            bundle_digest: dig.clone(),
            crate_name: (*n).to_string(),
            crate_version: (*v).to_string(),
            package_sha256: sha.clone(),
        })
        .collect();

    // Tenant A sends 4 hints with per-minute budget = 2:
    // RPC succeeds cleanly, at most 2 HTTP fetches occur, and the remaining 2 are omitted cleanly.
    let fmb_a = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: a_digests.clone(),
            crates_io_hints: a_hints.clone(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(http_hits.load(Ordering::SeqCst), 2);
    assert_eq!(fmb_a.missing_digests.len(), 2);

    let vis = coord.state.cas_visibility.as_ref().unwrap();
    let mut fetched_a = Vec::new();
    for d in &a_digests {
        if fmb_a.missing_digests.contains(d) {
            assert!(!vis.is_public(d));
            assert_eq!(
                download_cas_bytes(&mut acme_cas, d)
                    .await
                    .unwrap_err()
                    .code(),
                Code::NotFound
            );
        } else {
            assert!(vis.is_public(d));
            assert!(download_cas_bytes(&mut acme_cas, d).await.is_ok());
            fetched_a.push(d.clone());
        }
    }
    assert_eq!(fetched_a.len(), 2);

    // Tenant B still gets its own 2-fetch budget independently of Tenant A's exhausted budget.
    let b_digests: Vec<String> = crates[4..6].iter().map(|c| c.4.clone()).collect();
    let b_hints: Vec<CratesIoHint> = crates[4..6]
        .iter()
        .map(|(n, v, _, sha, dig)| CratesIoHint {
            bundle_digest: dig.clone(),
            crate_name: (*n).to_string(),
            crate_version: (*v).to_string(),
            package_sha256: sha.clone(),
        })
        .collect();
    let fmb_b = globex_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: b_digests.clone(),
            crates_io_hints: b_hints,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        fmb_b.missing_digests.is_empty(),
        "Tenant B should fetch both crates within its own budget, missing={:?}",
        fmb_b.missing_digests
    );
    assert_eq!(http_hits.load(Ordering::SeqCst), 4);
    for d in &b_digests {
        assert!(vis.is_public(d));
    }

    // Re-querying already-cached public crates for Tenant A uses 0 new HTTP fetches.
    let fmb_a_cached = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: fetched_a,
            crates_io_hints: a_hints[0..2].to_vec(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(fmb_a_cached.missing_digests.is_empty());
    assert_eq!(http_hits.load(Ordering::SeqCst), 4);

    mock_srv.abort();
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9d_e2e_usage_service_cli_persistence_and_admin_prometheus_metrics() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord_data_dir = TempDir::new().unwrap();
    let auth_db_path = coord_data_dir.path().join("coordinator/auth.db");
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    // Start Coordinator 1 with metrics endpoint enabled on ephemeral port.
    let coord1 = TestCoordinator::start_https_multitenant_at_dir(
        coord_data_dir.path().to_path_buf(),
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path.clone());
            cfg.coordinator.metrics_listen_addr = Some("127.0.0.1:0".to_string());
        },
    )
    .await;

    let metrics_addr = coord1.wait_for_metrics_addr().await;

    let acme_quotas = TenantQuotas::pro();
    let (_adm_id, admin_secret) =
        create_token(&coord1, AuthRole::Admin, None, &[], None, "m9d-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord1,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m9d-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(acme_quotas),
        "m9d-acme",
    );
    let (_globex_id, globex_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("globex"),
        &["default"],
        None,
        "m9d-globex",
    );

    let admin_token_file =
        write_auth_token_file(&sec_dir.path().join("admin.token"), admin_secret.as_str());
    let worker_token_file =
        write_auth_token_file(&sec_dir.path().join("worker.token"), worker_secret.as_str());
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let worker_id = "w-m9d-usage-1";
    let worker = RealWorkerHandle::spawn(
        &coord1.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord1.connect_channel_with_secret(&admin_secret).await);
    coord1
        .wait_for_worker_sysroot_lld_ready(&mut admin_exec, worker_id)
        .await;

    // 1. Real remote cold build + warm AC hit via `shardc --thin-target cargo build`.
    write_test_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"greeter\", \"app\"]\nresolver = \"2\"\n",
    );
    write_test_file(
        &ws.path().join("greeter/Cargo.toml"),
        "[package]\nname = \"greeter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_test_file(
        &ws.path().join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"m9d-usage-ok:42\"\n}\n",
    );
    write_test_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngreeter = { path = \"../greeter\" }\n",
    );
    write_test_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", greeter::greet());\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_test_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord1.coord_url,
            ca_pem.display(),
            acme_token_file.display(),
        ),
    );

    let cold_target = ws.path().join("target_cold");
    let cold_trace = ws.path().join("traces/cold.jsonl");
    let mut cold_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_path.to_str().unwrap(), "--thin-target", "cargo", "build"],
    );
    cold_cmd
        .env("CARGO_TARGET_DIR", &cold_target)
        .env("SHARDC_TRACE_FILE", &cold_trace)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let cold_out = cold_cmd.output().await.unwrap();
    assert_output_ok(&cold_out, "m9d cold cargo build");
    let cold_recs = parse_trace_jsonl(&cold_trace);
    for c in ["greeter", "app"] {
        let rec = cold_recs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(c) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing cold TraceRecord for {c}: {cold_recs:?}"));
        assert_eq!(rec.outcome, "remote_miss");
        assert_eq!(rec.exit_code, 0);
    }
    assert_eq!(
        run_binary_stdout(&cold_target.join("debug/app")).await,
        "m9d-usage-ok:42\n"
    );

    let warm_target = ws.path().join("target_warm");
    let warm_trace = ws.path().join("traces/warm.jsonl");
    let mut warm_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_path.to_str().unwrap(), "--thin-target", "cargo", "build"],
    );
    warm_cmd
        .env("CARGO_TARGET_DIR", &warm_target)
        .env("SHARDC_TRACE_FILE", &warm_trace)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0")
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0");
    let warm_out = warm_cmd.output().await.unwrap();
    assert_output_ok(&warm_out, "m9d warm cargo build");
    let warm_recs = parse_trace_jsonl(&warm_trace);
    for c in ["greeter", "app"] {
        let rec = warm_recs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(c) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing warm TraceRecord for {c}: {warm_recs:?}"));
        assert_eq!(rec.outcome, "remote_hit");
        assert_eq!(rec.exit_code, 0);
    }
    assert_eq!(
        run_binary_stdout(&warm_target.join("debug/app")).await,
        "m9d-usage-ok:42\n"
    );

    // 2. PutCObjectResult + GetCObjectResult + explicit UploadBlob + DownloadBlob for acme.
    let acme_ch = coord1.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);

    let explicit_blob = vec![0x5Au8; 16 * 1024];
    let explicit_digest = upload_cas_bytes(&mut acme_cas, &explicit_blob, "").await;
    assert_eq!(
        download_cas_bytes(&mut acme_cas, &explicit_digest)
            .await
            .unwrap(),
        explicit_blob
    );

    let c_obj_bytes = b"m9d-c-object-payload-bytes".to_vec();
    let c_obj_digest = upload_cas_bytes(&mut acme_cas, &c_obj_bytes, "").await;
    let c_cache_key = blake3::hash(b"m9d-c-cache-key").to_hex().to_string();
    assert!(
        acme_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_cache_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "m9d.o".to_string(),
                        digest: c_obj_digest,
                        size_bytes: c_obj_bytes.len() as u64,
                        is_executable: false,
                    }),
                }),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .stored
    );
    assert!(
        acme_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_cache_key,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );

    // 3. UsageService::GetUsage assertions (self, cross-tenant PermissionDenied, Admin).
    let acme_usage_resp = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(acme_usage_resp.tenant_id, "acme");
    assert_eq!(acme_usage_resp.quotas, Some(acme_quotas.to_proto()));
    let totals = acme_usage_resp.totals.unwrap();
    assert!(totals.jobs_executed > 0, "totals={totals:?}");
    assert!(totals.remote_cpu_ms > 0, "totals={totals:?}");
    assert!(totals.remote_wall_ms > 0, "totals={totals:?}");
    assert!(totals.private_ac_hits > 0, "totals={totals:?}");
    assert!(totals.ac_misses > 0, "totals={totals:?}");
    assert!(totals.c_ac_hits > 0, "totals={totals:?}");
    assert!(totals.cas_upload_bytes > 0, "totals={totals:?}");
    assert!(
        totals.cas_download_bytes >= explicit_blob.len() as u64,
        "totals={totals:?}"
    );

    let cross_err = acme_usage
        .get_usage(GetUsageRequest {
            tenant_id: Some("globex".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(cross_err.code(), Code::PermissionDenied);

    let mut admin_usage =
        TestCoordinator::usage_client(coord1.connect_channel_with_secret(&admin_secret).await);
    let admin_usage_resp = admin_usage
        .get_usage(GetUsageRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_usage_resp.totals.as_ref(), Some(&totals));

    // Also verify Tenant B (`globex`) has zero usage.
    let mut globex_usage =
        TestCoordinator::usage_client(coord1.connect_channel_with_secret(&globex_secret).await);
    let globex_resp = globex_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(globex_resp.totals.unwrap().jobs_executed, 0);

    // 4. Verify `shardc usage --json` CLI (both Tenant self-query and Admin `--tenant-id acme`).
    let cli_tenant_out = env
        .shardc_command(
            ws.path(),
            &[
                "usage",
                "--coordinator",
                &coord1.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                acme_token_file.to_str().unwrap(),
                "--days",
                "1",
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&cli_tenant_out, "shardc usage --json (tenant)");
    let cli_tenant_json: serde_json::Value =
        serde_json::from_slice(&cli_tenant_out.stdout).expect("parse tenant usage json");
    assert_eq!(cli_tenant_json["tenant_id"], "acme");
    assert_eq!(
        cli_tenant_json["totals"]["jobs_executed"],
        totals.jobs_executed
    );
    assert_eq!(
        cli_tenant_json["totals"]["remote_cpu_ms"],
        totals.remote_cpu_ms
    );
    assert_eq!(
        cli_tenant_json["totals"]["remote_wall_ms"],
        totals.remote_wall_ms
    );
    assert_eq!(
        cli_tenant_json["totals"]["private_ac_hits"],
        totals.private_ac_hits
    );
    assert_eq!(cli_tenant_json["totals"]["ac_misses"], totals.ac_misses);
    assert_eq!(cli_tenant_json["totals"]["c_ac_hits"], totals.c_ac_hits);
    assert_eq!(
        cli_tenant_json["totals"]["cas_upload_bytes"],
        totals.cas_upload_bytes
    );
    assert_eq!(
        cli_tenant_json["totals"]["cas_download_bytes"],
        totals.cas_download_bytes
    );
    assert_eq!(
        cli_tenant_json["quotas"]["fair_share_weight"],
        acme_quotas.fair_share_weight
    );

    let cli_admin_out = env
        .shardc_command(
            ws.path(),
            &[
                "usage",
                "--coordinator",
                &coord1.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                admin_token_file.to_str().unwrap(),
                "--tenant-id",
                "acme",
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&cli_admin_out, "shardc usage --json (admin)");
    let cli_admin_json: serde_json::Value =
        serde_json::from_slice(&cli_admin_out.stdout).expect("parse admin usage json");
    assert_eq!(cli_admin_json["tenant_id"], "acme");
    assert_eq!(
        cli_admin_json["totals"]["remote_cpu_ms"],
        totals.remote_cpu_ms
    );

    // 5. Verify Prometheus `/metrics` auth gating (unauth -> 401, Tenant -> 403, Admin -> 200 OK).
    let (unauth_code, _) = http_get_metrics(metrics_addr, None).await;
    assert_eq!(unauth_code, 401);

    let (tenant_code, _) = http_get_metrics(metrics_addr, Some(acme_secret.as_str())).await;
    assert_eq!(tenant_code, 403);

    let (admin_code, metrics_body) =
        http_get_metrics(metrics_addr, Some(admin_secret.as_str())).await;
    assert_eq!(admin_code, 200);
    let expected_cpu_line = format!(
        "shardc_tenant_remote_cpu_ms_total{{tenant=\"acme\"}} {}",
        totals.remote_cpu_ms
    );
    assert!(
        metrics_body.contains(&expected_cpu_line),
        "expected {expected_cpu_line:?} in /metrics body:\n{metrics_body}"
    );
    assert!(
        metrics_body.contains("shardc_workers_connected 1"),
        "expected connected worker gauge in /metrics body:\n{metrics_body}"
    );

    // 6. Restart Coordinator on the same `data_dir` and verify `usage.db` totals persisted.
    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord1.shutdown().await;

    let usage_db_path = coord_data_dir.path().join("coordinator/usage.db");
    let usage_db_mode = fs::metadata(&usage_db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(usage_db_mode, 0o600, "usage.db must have 0600 permissions");

    let coord2 = TestCoordinator::start_https_multitenant_at_dir(
        coord_data_dir.path().to_path_buf(),
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path);
        },
    )
    .await;

    let mut acme_usage_after =
        TestCoordinator::usage_client(coord2.connect_channel_with_secret(&acme_secret).await);
    let persisted_resp = acme_usage_after
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    let persisted_totals = persisted_resp.totals.unwrap();
    assert_eq!(persisted_totals, totals);

    coord2.shutdown().await;
}
