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

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::identity_service_client::IdentityServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    BlobChunk, CreateTokenRequest, ExecuteRequest, ExecuteShardsRequest,
    FindMissingBlobsRequest, GetCObjectResultRequest, GetClusterStatusRequest,
    ListTokensRequest, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, PROTOCOL_VERSION,
    PutCObjectResultRequest, RevokeTokenRequest, RotateTokenRequest, TokenRole, ToolchainInfo,
    WhoAmIRequest, WorkerHeartbeat, WorkerRegister, WorkerRegistered, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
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
    async fn start_https_multitenant(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        auth_db_path: Option<PathBuf>,
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.auth_db_path = auth_db_path;
        coord_cfg.coordinator.enable_bitcode_sharding = false;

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

    async fn connect_channel_with_token_file(&self, token_file: &Path) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), Some(token_file), None, false)
                .unwrap();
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

    fn identity_client(channel: CoordinatorChannel) -> IdentityServiceClient<CoordinatorChannel> {
        IdentityServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn admin_client(channel: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(channel)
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
        cas_listen: Option<String>,
        cas_advertise: Option<String>,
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
        worker_cfg.worker.cas_listen = cas_listen;
        worker_cfg.worker.cas_advertise = cas_advertise;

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

fn sample_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.85.0".to_string(),
        commit_hash: "0000000000000000000000000000000000000000".to_string(),
        commit_date: "2025-01-01".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1.7".to_string(),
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
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

fn sample_worker_register(worker_id: &str, tenant_pool: &str, cas_advertise_url: &str) -> WorkerRegister {
    WorkerRegister {
        worker_id: worker_id.to_string(),
        cpu_cores: 8,
        max_concurrent_jobs: 8,
        toolchains: vec![sample_toolchain()],
        glibc_version: None,
        auto_install_toolchains: false,
        speed_score: 4.0,
        rtt_ms: 1.0,
        supports_tree_bundles: true,
        supports_native_linking: true,
        cas_advertise_url: cas_advertise_url.to_string(),
        supports_conditional_overlapped_upload: false,
        tenant_pool: tenant_pool.to_string(),
        ..Default::default()
    }
}

async fn attempt_worker_session(
    channel: CoordinatorChannel,
    reg: WorkerRegister,
) -> Result<
    (
        WorkerRegistered,
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    ),
    tonic::Status,
> {
    let mut client = TestCoordinator::worker_client(channel);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(8);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(reg)),
    })
    .await
    .unwrap();
    let mut stream = client.worker_session(ReceiverStream::new(rx)).await?.into_inner();
    let first = stream
        .message()
        .await?
        .expect("worker_session stream ended before WorkerRegistered");
    match first.msg {
        Some(coordinator_to_worker::Msg::Registered(registered)) => Ok((registered, tx, stream)),
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a1_e2e_multitenant_https_build_with_separate_worker_and_tenant_tokens() {
    let canary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_addr = canary_listener.local_addr().unwrap();
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits_task = Arc::clone(&canary_hits);
    let canary_task = tokio::spawn(async move {
        while let Ok((_stream, _peer)) = canary_listener.accept().await {
            canary_hits_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let auth_db_path = sec_dir.path().join("auth.db");
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    // 1. Bootstrap initial Admin token offline via `shardc token create --auth-db`.
    let bootstrap_out = env
        .shardc_command(
            ws.path(),
            &[
                "token",
                "create",
                "--role",
                "admin",
                "--label",
                "bootstrap-admin",
                "--auth-db",
                auth_db_path.to_str().unwrap(),
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&bootstrap_out, "bootstrap admin token create");
    let bootstrap_json: serde_json::Value =
        serde_json::from_slice(&bootstrap_out.stdout).expect("parse admin token json");
    let admin_plaintext = bootstrap_json["plaintext_token"]
        .as_str()
        .expect("admin plaintext_token")
        .to_string();
    assert!(admin_plaintext.starts_with("sc_adm_"));
    let admin_token_file = write_auth_token_file(&sec_dir.path().join("admin.token"), &admin_plaintext);

    let db_mode = fs::metadata(&auth_db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(db_mode, 0o600, "auth.db must have 0600 permissions");

    // 2. Start multi-tenant HTTPS Coordinator.
    let coord = TestCoordinator::start_https_multitenant(
        ca_pem.clone(),
        server_pem,
        server_key,
        Some(auth_db_path),
    )
    .await;

    // 3. Create Worker and Tenant tokens LIVE via `shardc token create --coordinator https://...`.
    let worker_create_out = env
        .shardc_command(
            ws.path(),
            &[
                "token",
                "create",
                "--role",
                "worker",
                "--pool",
                "default",
                "--label",
                "live-worker",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                admin_token_file.to_str().unwrap(),
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&worker_create_out, "live worker token create");
    let worker_json: serde_json::Value =
        serde_json::from_slice(&worker_create_out.stdout).expect("parse worker token json");
    let worker_plaintext = worker_json["plaintext_token"]
        .as_str()
        .expect("worker plaintext_token")
        .to_string();
    assert!(worker_plaintext.starts_with("sc_wrk_"));
    let worker_token_file =
        write_auth_token_file(&sec_dir.path().join("worker.token"), &worker_plaintext);

    let tenant_create_out = env
        .shardc_command(
            ws.path(),
            &[
                "token",
                "create",
                "--role",
                "tenant",
                "--tenant-id",
                "acme",
                "--plan",
                "pro",
                "--pool",
                "default",
                "--label",
                "acme-pro",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                admin_token_file.to_str().unwrap(),
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&tenant_create_out, "live tenant token create");
    let tenant_json: serde_json::Value =
        serde_json::from_slice(&tenant_create_out.stdout).expect("parse tenant token json");
    let tenant_plaintext = tenant_json["plaintext_token"]
        .as_str()
        .expect("tenant plaintext_token")
        .to_string();
    assert!(tenant_plaintext.starts_with("sc_live_"));
    let tenant_token_file =
        write_auth_token_file(&sec_dir.path().join("tenant.token"), &tenant_plaintext);

    // 4. Verify `shardc whoami` using the Tenant token.
    let whoami_out = env
        .shardc_command(
            ws.path(),
            &[
                "whoami",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                tenant_token_file.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&whoami_out, "tenant whoami");
    let whoami_stdout = String::from_utf8_lossy(&whoami_out.stdout);
    assert!(
        whoami_stdout.contains("Role: tenant")
            && whoami_stdout.contains("Tenant ID: acme")
            && whoami_stdout.contains("Max concurrent jobs: 128")
            && whoami_stdout.contains("Multi-tenant: true"),
        "unexpected whoami stdout:\n{whoami_stdout}"
    );

    // 5. Start real worker using ONLY the Worker token (with cas_listen/cas_advertise set).
    let real_worker_id = "w-m9a1-real-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        real_worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        Some("127.0.0.1:0".to_string()),
        Some(format!("https://{canary_addr}")),
    );

    let admin_ch = coord.connect_channel_with_token_file(&admin_token_file).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    coord
        .wait_for_worker_sysroot_lld_ready(&mut admin_exec, real_worker_id)
        .await;

    // 6. Build a real workspace via `shardc --thin-target cargo build` using ONLY the Tenant token.
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"greeter\", \"app\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.path().join("greeter/Cargo.toml"),
        "[package]\nname = \"greeter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"m9a1-multitenant-ok:7\"\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngreeter = { path = \"../greeter\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", greeter::greet());\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
            tenant_token_file.display(),
        ),
    );
    let target_dir = ws.path().join("target_mt");
    let trace_path = ws.path().join("traces/mt_cold.jsonl");

    let mut build_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_path.to_str().unwrap(), "--thin-target", "cargo", "build"],
    );
    build_cmd
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_path)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let build_out = build_cmd.output().await.unwrap();
    assert_output_ok(&build_out, "m9a1 tenant cargo build");

    let recs = parse_trace_jsonl(&trace_path);
    for expected_crate in ["greeter", "app"] {
        let rec = recs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(expected_crate) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing TraceRecord for {expected_crate} in {recs:?}"));
        assert_eq!(
            rec.outcome, "remote_miss",
            "expected cold remote_miss for {expected_crate}, got {rec:?}"
        );
        assert_eq!(rec.exit_code, 0);
        assert!(
            rec.fallback_reason.is_none(),
            "unexpected fallback_reason for {expected_crate}: {rec:?}"
        );
    }

    let built_bin = target_dir.join("debug/app");
    let bin_len = fs::metadata(&built_bin).unwrap().len();
    assert!(
        bin_len > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected built binary {} ({bin_len} bytes) to exceed MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
        built_bin.display()
    );
    assert_eq!(run_binary_stdout(&built_bin).await, "m9a1-multitenant-ok:7\n");
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "DirectBlobHint must be suppressed in multi-tenant mode"
    );

    // 7. Compare Tenant vs Admin GetClusterStatus views.
    let tenant_ch = coord.connect_channel_with_token_file(&tenant_token_file).await;
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);
    let tenant_status = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tenant_status.workers.len(), 1);
    assert_eq!(tenant_status.workers[0].worker_id, "pool-0");
    assert_ne!(tenant_status.workers[0].worker_id, real_worker_id);
    assert_eq!(tenant_status.workers[0].active_jobs, 0);
    assert!(!tenant_status.workers[0].auto_install_toolchains);
    assert_eq!(tenant_status.workers[0].rtt_ms, 0.0);
    assert_eq!(tenant_status.workers[0].last_heartbeat_ms_ago, 0);
    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_status.workers.len(), 1);
    assert_eq!(admin_status.workers[0].worker_id, real_worker_id);
    assert!(admin_status.cas_blob_count > 0);
    assert!(admin_status.cas_total_bytes > 0);
    assert!(admin_status.action_cache_entries > 0);
    assert!(admin_status.action_cache_misses > 0);

    assert!(tenant_status.cas_blob_count > 0);
    assert!(tenant_status.cas_total_bytes > 0);
    assert!(tenant_status.action_cache_entries > 0);
    assert!(tenant_status.cas_blob_count <= admin_status.cas_blob_count);
    assert!(tenant_status.cas_total_bytes <= admin_status.cas_total_bytes);
    assert!(tenant_status.action_cache_entries <= admin_status.action_cache_entries);
    assert_eq!(tenant_status.action_cache_hits, 0);
    assert!(
        tenant_status.action_cache_misses > 0
            && tenant_status.action_cache_misses <= admin_status.action_cache_misses
    );

    canary_task.abort();
    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a1_e2e_live_token_rotation_and_revocation_without_restart() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key, None).await;

    let admin_created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role: AuthRole::Admin,
            tenant_id: None,
            allowed_pools: Vec::new(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "t2-admin".to_string(),
        })
        .unwrap();

    let admin_ch = coord
        .connect_channel_with_secret(&admin_created.plaintext_token)
        .await;
    let mut admin_client = TestCoordinator::admin_client(admin_ch);

    let created_tenant = admin_client
        .create_token(CreateTokenRequest {
            role: TokenRole::Tenant as i32,
            tenant_id: "acme-rot".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::pro().to_proto()),
            expires_at_unix_secs: None,
            label: "rot-test".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    let old_record = created_tenant.record.unwrap();
    let old_secret = AuthTokenSecret::new(created_tenant.plaintext_token).unwrap();

    // Old token works over HTTPS WhoAmI.
    let old_ch = coord.connect_channel_with_secret(&old_secret).await;
    let mut old_identity = TestCoordinator::identity_client(old_ch);
    let old_who = old_identity.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(old_who.role, TokenRole::Tenant as i32);
    assert_eq!(old_who.token_id, old_record.token_id);
    assert_eq!(old_who.tenant_id, "acme-rot");
    assert_eq!(old_who.quotas.as_ref().unwrap().max_concurrent_jobs, 128);
    assert_eq!(old_who.quotas.as_ref().unwrap().fair_share_weight, 4);

    // Rotate live without restarting Coordinator.
    let rotated = admin_client
        .rotate_token(RotateTokenRequest {
            token_id: old_record.token_id.clone(),
            expires_at_unix_secs: None,
        })
        .await
        .unwrap()
        .into_inner();
    let rotated_record = rotated.record.unwrap();
    assert_ne!(rotated_record.token_id, old_record.token_id);
    let new_secret = AuthTokenSecret::new(rotated.plaintext_token).unwrap();

    // Old token immediately fails with Unauthenticated.
    let old_err = old_identity
        .who_am_i(WhoAmIRequest {})
        .await
        .unwrap_err();
    assert_eq!(old_err.code(), Code::Unauthenticated);

    // Rotated token immediately succeeds with identical tenant_id and quotas.
    let new_ch = coord.connect_channel_with_secret(&new_secret).await;
    let mut new_identity = TestCoordinator::identity_client(new_ch);
    let new_who = new_identity.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(new_who.role, TokenRole::Tenant as i32);
    assert_eq!(new_who.token_id, rotated_record.token_id);
    assert_eq!(new_who.tenant_id, "acme-rot");
    assert_eq!(new_who.allowed_pools, vec!["default".to_string()]);
    assert_eq!(new_who.quotas.as_ref().unwrap().max_concurrent_jobs, 128);
    assert_eq!(new_who.quotas.as_ref().unwrap().fair_share_weight, 4);

    // Revoke rotated token live without restarting Coordinator.
    let rev = admin_client
        .revoke_token(RevokeTokenRequest {
            token_id: rotated_record.token_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rev.revoked);

    let revoked_err = new_identity
        .who_am_i(WhoAmIRequest {})
        .await
        .unwrap_err();
    assert_eq!(revoked_err.code(), Code::Unauthenticated);

    // ListTokens confirms active vs revoked visibility without restart.
    let active_only = admin_client
        .list_tokens(ListTokensRequest {
            include_revoked: false,
            tenant_id: Some("acme-rot".to_string()),
            role: Some(TokenRole::Tenant as i32),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(active_only.tokens.is_empty());

    let with_revoked = admin_client
        .list_tokens(ListTokensRequest {
            include_revoked: true,
            tenant_id: Some("acme-rot".to_string()),
            role: Some(TokenRole::Tenant as i32),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(with_revoked.tokens.len(), 2);
    assert!(
        with_revoked
            .tokens
            .iter()
            .all(|t| t.revoked_at_unix_secs.is_some())
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a1_e2e_role_isolation_blocks_cross_role_rpcs() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key, None).await;

    let admin_created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role: AuthRole::Admin,
            tenant_id: None,
            allowed_pools: Vec::new(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "t3-admin".to_string(),
        })
        .unwrap();

    let admin_ch = coord
        .connect_channel_with_secret(&admin_created.plaintext_token)
        .await;
    let mut admin_client = TestCoordinator::admin_client(admin_ch);

    let tenant_secret = AuthTokenSecret::new(
        admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Tenant as i32,
                tenant_id: "iso-tenant".to_string(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "t3-tenant".to_string(),
            })
            .await
            .unwrap()
            .into_inner()
            .plaintext_token,
    )
    .unwrap();

    let prewarmer_secret = AuthTokenSecret::new(
        admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Prewarmer as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "t3-prewarmer".to_string(),
            })
            .await
            .unwrap()
            .into_inner()
            .plaintext_token,
    )
    .unwrap();

    let worker_secret = AuthTokenSecret::new(
        admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Worker as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "t3-worker".to_string(),
            })
            .await
            .unwrap()
            .into_inner()
            .plaintext_token,
    )
    .unwrap();

    // 1. Tenant isolation: blocked on WorkerSession, UploadBlobLive, AdminService::ListTokens; allowed on WhoAmI & GetClusterStatus.
    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_id = TestCoordinator::identity_client(tenant_ch.clone());
    assert_eq!(
        tenant_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner().role,
        TokenRole::Tenant as i32
    );
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch.clone());
    tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap();

    let mut tenant_wrk = TestCoordinator::worker_client(tenant_ch.clone());
    let (ws_tx, ws_rx) = mpsc::channel::<WorkerToCoordinator>(1);
    drop(ws_tx);
    assert_eq!(
        tenant_wrk
            .worker_session(ReceiverStream::new(ws_rx))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let (ubl_tx, ubl_rx) = mpsc::channel::<BlobChunk>(1);
    drop(ubl_tx);
    assert_eq!(
        tenant_cas
            .upload_blob_live(ReceiverStream::new(ubl_rx))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut tenant_adm = TestCoordinator::admin_client(tenant_ch);
    assert_eq!(
        tenant_adm
            .list_tokens(ListTokensRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // 2. Prewarmer isolation: blocked on ExecuteShards, WorkerSession, AdminService::ListTokens; allowed on WhoAmI, GetClusterStatus, PutCObjectResult, and GetCObjectResult.
    let pw_ch = coord.connect_channel_with_secret(&prewarmer_secret).await;
    let mut pw_id = TestCoordinator::identity_client(pw_ch.clone());
    assert_eq!(
        pw_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner().role,
        TokenRole::Prewarmer as i32
    );
    let mut pw_exec = TestCoordinator::exec_client(pw_ch.clone());
    pw_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap();

    let empty_digest = blake3::hash(b"").to_hex().to_string();
    assert_eq!(
        pw_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: empty_digest.clone(),
                result: None,
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert!(
        !pw_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: empty_digest.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );
    assert_eq!(
        pw_exec
            .execute_shards(ExecuteShardsRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut pw_wrk = TestCoordinator::worker_client(pw_ch.clone());
    let (pw_ws_tx, pw_ws_rx) = mpsc::channel::<WorkerToCoordinator>(1);
    drop(pw_ws_tx);
    assert_eq!(
        pw_wrk
            .worker_session(ReceiverStream::new(pw_ws_rx))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut pw_adm = TestCoordinator::admin_client(pw_ch);
    assert_eq!(
        pw_adm
            .list_tokens(ListTokensRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // 3. Worker isolation: blocked on GetClusterStatus, Execute, FindMissingBlobs, AdminService::ListTokens; allowed on WhoAmI.
    let wrk_ch = coord.connect_channel_with_secret(&worker_secret).await;
    let mut wrk_id = TestCoordinator::identity_client(wrk_ch.clone());
    assert_eq!(
        wrk_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner().role,
        TokenRole::Worker as i32
    );

    let mut wrk_exec = TestCoordinator::exec_client(wrk_ch.clone());
    assert_eq!(
        wrk_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        wrk_exec
            .execute(ExecuteRequest {
                protocol_version: PROTOCOL_VERSION,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut wrk_cas = TestCoordinator::cas_client(wrk_ch.clone());
    assert_eq!(
        wrk_cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![empty_digest],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut wrk_adm = TestCoordinator::admin_client(wrk_ch);
    assert_eq!(
        wrk_adm
            .list_tokens(ListTokensRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a1_e2e_worker_pool_prefix_anti_hijack_and_direct_fetch_suppressed() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key, None).await;

    let admin_created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role: AuthRole::Admin,
            tenant_id: None,
            allowed_pools: Vec::new(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "t4-admin".to_string(),
        })
        .unwrap();

    let admin_ch = coord
        .connect_channel_with_secret(&admin_created.plaintext_token)
        .await;
    let mut admin_client = TestCoordinator::admin_client(admin_ch.clone());
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);

    let token_a_secret = AuthTokenSecret::new(
        admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Worker as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["enterprise".to_string()],
                worker_id_prefix: Some("ent-".to_string()),
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker-a".to_string(),
            })
            .await
            .unwrap()
            .into_inner()
            .plaintext_token,
    )
    .unwrap();

    let token_b_secret = AuthTokenSecret::new(
        admin_client
            .create_token(CreateTokenRequest {
                role: TokenRole::Worker as i32,
                tenant_id: String::new(),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: None,
                expires_at_unix_secs: None,
                label: "worker-b".to_string(),
            })
            .await
            .unwrap()
            .into_inner()
            .plaintext_token,
    )
    .unwrap();

    let ch_a = coord.connect_channel_with_secret(&token_a_secret).await;
    let ch_b = coord.connect_channel_with_secret(&token_b_secret).await;

    // 1. Token A rejected on prefix mismatch ("bad-1") and pool mismatch ("default").
    let bad_prefix = attempt_worker_session(
        ch_a.clone(),
        sample_worker_register("bad-1", "enterprise", ""),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_prefix.code(), Code::PermissionDenied);

    let bad_pool = attempt_worker_session(
        ch_a.clone(),
        sample_worker_register("ent-1", "default", ""),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_pool.code(), Code::PermissionDenied);

    // 2. Worker A registers with valid prefix and pool, and direct_fetch_hmac_secret is suppressed.
    let (reg_ack, w_a_tx, mut w_a_stream) = attempt_worker_session(
        ch_a,
        sample_worker_register("ent-1", "enterprise", "http://127.0.0.1:19999"),
    )
    .await
    .unwrap();
    assert_eq!(reg_ack.worker_id, "ent-1");
    assert!(
        reg_ack.direct_fetch_hmac_secret.is_empty(),
        "direct_fetch_hmac_secret must be empty in multi-tenant mode"
    );

    // 3. Token B attempts to hijack worker_id = "ent-1" on pool = "default": must fail with PermissionDenied.
    let hijack_err = attempt_worker_session(
        ch_b,
        sample_worker_register("ent-1", "default", ""),
    )
    .await
    .unwrap_err();
    assert_eq!(hijack_err.code(), Code::PermissionDenied);

    // 4. Worker A's active session stays alive and responsive to heartbeats.
    w_a_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 4.0,
                rtt_ms: 1.0,
                ping_seq: 77,
                warm_tenants: Vec::new(),
            })),
        })
        .await
        .unwrap();

    let ack = tokio::time::timeout(Duration::from_secs(5), w_a_stream.message())
        .await
        .expect("timed out waiting for HeartbeatAck on Worker A")
        .unwrap()
        .expect("Worker A stream closed unexpectedly");
    match ack.msg {
        Some(coordinator_to_worker::Msg::HeartbeatAck(hb)) => assert_eq!(hb.ping_seq, 77),
        other => panic!("expected HeartbeatAck, got {other:?}"),
    }

    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_status.workers.len(), 1);
    assert_eq!(admin_status.workers[0].worker_id, "ent-1");

    drop(w_a_tx);
    coord.shutdown().await;
}
