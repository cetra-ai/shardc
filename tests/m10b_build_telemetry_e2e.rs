#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::action_cache::ActionCache;
use shardc::cas::{CasKeyMode, CasStore};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::{Config, CoordinatorConfig};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas, TokenStore};
use shardc::coordinator::builds::BuildStore;
use shardc::coordinator::cas_visibility::CasVisibilityStore;
use shardc::coordinator::usage::UsageStore;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::build_telemetry_service_server::{
    BuildTelemetryService, BuildTelemetryServiceServer,
};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    BuildSourceProto, BuildStatusProto, CrateKindProto, CrateOutcomeProto, CrateSpanProto,
    GetBuildRequest, GetBuildResponse, GetClusterStatusRequest, ListBuildsRequest,
    ListBuildsResponse, MAX_GRPC_MESSAGE_BYTES, ReportBuildRequest, ReportBuildResponse,
    SetTenantSuspendedRequest, WorkerSummary,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::server::TcpIncoming;
use tonic::{Code, Request, Response, Status};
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
    "XDG_RUNTIME_DIR",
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
    "SHARDC_TELEMETRY",
    "SHARDC_BUILD_ID",
    "GITHUB_ACTIONS",
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_SPLIT_DEBUGINFO",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_COORDINATOR",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
];

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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

fn send_sync_daemon_shutdown(socket_path: &Path) {
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket_path) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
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

struct IsolatedClientEnv {
    _root: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    cargo_home: PathBuf,
}

impl Drop for IsolatedClientEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl IsolatedClientEnv {
    async fn new() -> Self {
        let root = TempDir::new().unwrap();
        let client_data_dir = root.path().join("data");
        let daemon_socket = root.path().join("daemon.sock");
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let cargo_home = root.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&xdg_runtime_dir).unwrap();
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _root: root,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            xdg_runtime_dir,
            cargo_home,
        }
    }

    fn sanitize_cmd(&self, cmd: &mut Command) {
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("SHARDC_") || s.starts_with("CARGO_"))
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("CARGO_HOME", &self.cargo_home)
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_SPLIT_DEBUGINFO", "off")
            .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        self.sanitize_cmd(&mut cmd);
        cmd
    }

    fn cargo_wrapper_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(cwd).args(args);
        self.sanitize_cmd(&mut cmd);
        cmd.env("RUSTC_WRAPPER", SHARDC_BIN);
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
        let deadline = Instant::now() + Duration::from_secs(3);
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
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 2_000;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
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

    async fn start_https_multitenant_with_builds(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        builds: Arc<BuildStore>,
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let data_dir = owned_dir.path().to_path_buf();
        let mut coord_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 2_000;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;

        let auth_store = TokenStore::open(&coord_cfg.coordinator_auth_db_path()).unwrap();
        let cas = CasStore::open(
            coord_cfg.coordinator_cas_dir(),
            CasKeyMode::DigestOnly,
            coord_cfg.coordinator.cas_max_bytes,
        )
        .unwrap();
        let action_cache = Arc::new(
            ActionCache::open(
                &coord_cfg.coordinator_action_cache_path(),
                coord_cfg.coordinator.action_cache_max_entries,
                coord_cfg.coordinator.action_cache_max_bytes,
            )
            .unwrap(),
        );
        let cas_visibility =
            CasVisibilityStore::open(&coord_cfg.coordinator_cas_visibility_path()).unwrap();
        let usage = UsageStore::in_memory();
        let coord_only_cfg: CoordinatorConfig = coord_cfg.coordinator;

        let state = CoordinatorState::with_auth_visibility_usage_and_builds(
            cas,
            action_cache,
            coord_only_cfg,
            None,
            Some(auth_store),
            Some(cas_visibility),
            usage,
            builds,
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: Some(owned_dir),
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

    fn admin_client(channel: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn exec_client(channel: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn telemetry_client(
        channel: CoordinatorChannel,
    ) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        BuildTelemetryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_ready(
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
            if let Some(w) = st
                .workers
                .iter()
                .find(|w| w.worker_id == worker_id && !w.toolchains.is_empty())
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

fn create_two_crate_workspace(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"greeter\", \"app\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.join("greeter/Cargo.toml"),
        "[package]\nname = \"greeter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"m10b-ok\"\n}\n",
    );
    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngreeter = { path = \"../greeter\" }\n",
    );
    write_file(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", greeter::greet());\n}\n",
    );
}

fn write_client_config(
    cfg_path: &Path,
    coord_url: &str,
    ca_pem: &Path,
    token_file: &Path,
    allow_insecure_http_token: bool,
) {
    let mut contents = format!(
        "[client]\ncoordinator_url = \"{coord_url}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\nthin_target = true\n",
        ca_pem.display(),
        token_file.display(),
    );
    if allow_insecure_http_token {
        contents.push_str("allow_insecure_http_token = true\n");
    }
    write_file(cfg_path, &contents);
}

fn sample_report(repo: &str, status: BuildStatusProto) -> ReportBuildRequest {
    ReportBuildRequest {
        repo: repo.to_string(),
        branch: "main".to_string(),
        commit_sha: "deadbeef1234".to_string(),
        command: "cargo build".to_string(),
        source: BuildSourceProto::BuildSourceLaptop as i32,
        status: status as i32,
        started_at_unix_ms: now_unix_ms(),
        wall_ms: 420,
        estimated_local_ms: 1_250,
        cache_hits: 1,
        total_crates: 2,
        thin_target_bytes_skipped: 4096,
        peak_cores: 4,
        spans: vec![
            CrateSpanProto {
                crate_name: "greeter".to_string(),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: 0,
                duration_ms: 120,
                estimated_local_ms: 900,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            },
            CrateSpanProto {
                crate_name: "app".to_string(),
                kind: CrateKindProto::CrateKindBin as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
                start_ms: 120,
                duration_ms: 300,
                estimated_local_ms: 350,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            },
        ],
        offload_category_counts: std::collections::HashMap::new(),
        fallback_reason_counts: std::collections::HashMap::new(),
        client_version: String::new(),
        build_script_summary: None,
        build_script_events: Vec::new(),
        dtlto_summary: None,
    }
}

struct SlowTelemetryMock;

#[tonic::async_trait]
impl BuildTelemetryService for SlowTelemetryMock {
    async fn report_build(
        &self,
        _request: Request<ReportBuildRequest>,
    ) -> Result<Response<ReportBuildResponse>, Status> {
        tokio::time::sleep(Duration::from_secs(3)).await;
        Err(Status::unavailable("simulated telemetry outage"))
    }

    async fn list_builds(
        &self,
        _request: Request<ListBuildsRequest>,
    ) -> Result<Response<ListBuildsResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_build(
        &self,
        _request: Request<GetBuildRequest>,
    ) -> Result<Response<GetBuildResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10b_e2e_shardc_cargo_reports_cold_warm_and_compile_error_with_secret_redaction() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |_| {},
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "m10b-t1-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m10b-t1-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m10b-t1-acme",
    );

    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m10b-t1",
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
    );
    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_secret).await);
    coord.wait_for_worker_ready(&mut admin_exec, "w-m10b-t1").await;

    let env = IsolatedClientEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_two_crate_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &acme_token_file, false);
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold `shardc cargo build` into target_cold.
    let target_cold = ws.path().join("target_cold");
    let mut cold_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cold_cmd.env("CARGO_TARGET_DIR", &target_cold);
    let cold_out = cold_cmd.output().await.unwrap();
    assert_output_ok(&cold_out, "m10b t1 cold shardc cargo build");

    // 2. Warm `shardc cargo build` into clean target_warm so Cargo invokes rustc and hits AC.
    let target_warm = ws.path().join("target_warm");
    let mut warm_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    warm_cmd.env("CARGO_TARGET_DIR", &target_warm);
    let warm_out = warm_cmd.output().await.unwrap();
    assert_output_ok(&warm_out, "m10b t1 warm shardc cargo build");

    let mut acme_bt =
        TestCoordinator::telemetry_client(coord.connect_channel_with_secret(&acme_secret).await);

    let list_passed = acme_bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_passed.builds.len(), 2, "expected 2 builds persisted");
    assert!(
        list_passed
            .builds
            .iter()
            .all(|b| b.status == BuildStatusProto::BuildStatusPassed as i32),
        "expected both builds Passed: {:?}",
        list_passed.builds
    );
    let aggs = list_passed.aggregates.expect("aggregates present");
    assert_eq!(aggs.total_builds, 2);
    assert!(aggs.total_estimated_local_ms > 0);
    assert!(aggs.total_wall_ms > 0);

    let warm_summary = list_passed
        .builds
        .iter()
        .find(|b| b.cache_hits > 0)
        .unwrap_or_else(|| {
            panic!(
                "expected warm build with cache_hits > 0 in {:?}",
                list_passed.builds
            )
        });
    assert!(
        warm_summary.estimated_local_ms > 0,
        "expected calibrated estimated_local_ms > 0 on warm build"
    );
    assert!(warm_summary.total_crates >= 2);
    assert!(warm_summary.command.contains("cargo build"));

    let warm_detail = acme_bt
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: warm_summary.build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        warm_detail
            .spans
            .iter()
            .any(|s| s.crate_name == "greeter"
                && s.outcome == CrateOutcomeProto::CrateOutcomeRemoteHit as i32),
        "expected RemoteHit span for greeter in {:?}",
        warm_detail.spans
    );

    let query_match = acme_bt
        .list_builds(ListBuildsRequest {
            query: Some("greeter".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(query_match.builds.len(), 2);

    let query_miss = acme_bt
        .list_builds(ListBuildsRequest {
            query: Some("nonexistent_crate_xyz".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(query_miss.builds.is_empty());

    // 3. Compile error containing a secret token `sc_live_deadbeef1234567890`.
    write_file(
        &ws.path().join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    let _broken: u32 = \"m10b_err_marker sc_live_deadbeef1234567890\";\n    \"oops\"\n}\n",
    );
    let target_err = ws.path().join("target_err");
    let mut err_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    err_cmd.env("CARGO_TARGET_DIR", &target_err);
    let err_out = err_cmd.output().await.unwrap();
    assert!(
        !err_out.status.success(),
        "expected compile-error shardc cargo build to fail"
    );

    let err_stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        err_stderr.contains("error[E0308]"),
        "expected E0308 in stderr:\n{err_stderr}"
    );
    assert_eq!(
        err_stderr.matches("m10b_err_marker").count(),
        1,
        "stderr must not be double-printed:\n{err_stderr}"
    );

    let failed_list = acme_bt
        .list_builds(ListBuildsRequest {
            status: Some(BuildStatusProto::BuildStatusFailed as i32),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(failed_list.builds.len(), 1);
    let failed_build_id = &failed_list.builds[0].build_id;

    // Keyset cursor pagination across the 3 recorded acme builds (limit = 2 -> 2 + 1).
    let all_three = acme_bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all_three.builds.len(), 3);
    assert!(!all_three.has_more);
    assert!(all_three.next_cursor.is_none());

    let page1 = acme_bt
        .list_builds(ListBuildsRequest {
            limit: 2,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page1.builds.len(), 2);
    assert!(page1.has_more);
    assert!(page1.next_cursor.is_some());
    assert_eq!(page1.aggregates.as_ref().unwrap().total_builds, 3);

    let page2 = acme_bt
        .list_builds(ListBuildsRequest {
            limit: 2,
            cursor: page1.next_cursor.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page2.builds.len(), 1);
    assert!(!page2.has_more);
    assert!(page2.next_cursor.is_none());
    assert_eq!(page2.aggregates.as_ref().unwrap().total_builds, 3);

    let paged_ids: Vec<&str> = page1
        .builds
        .iter()
        .chain(page2.builds.iter())
        .map(|b| b.build_id.as_str())
        .collect();
    let expected_ids: Vec<&str> = all_three
        .builds
        .iter()
        .map(|b| b.build_id.as_str())
        .collect();
    assert_eq!(paged_ids, expected_ids);

    let failed_detail = acme_bt
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: failed_build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    let err_span = failed_detail
        .spans
        .iter()
        .find(|s| {
            s.crate_name == "greeter"
                && s.outcome == CrateOutcomeProto::CrateOutcomeCompileError as i32
        })
        .unwrap_or_else(|| {
            panic!(
                "expected CompileError span for greeter in {:?}",
                failed_detail.spans
            )
        });
    assert!(
        err_span.stderr_snippet.contains("E0308")
            || err_span.stderr_snippet.contains("mismatched types"),
        "expected human-readable diagnostic in stderr_snippet: {:?}",
        err_span.stderr_snippet
    );
    assert!(
        !err_span.stderr_snippet.contains("\"$message_type\"")
            && !err_span.stderr_snippet.contains("\"artifact\""),
        "stderr_snippet must not contain raw cargo JSON artifact blobs: {:?}",
        err_span.stderr_snippet
    );
    assert!(
        err_span.stderr_snippet.contains("[REDACTED]"),
        "expected [REDACTED] in stderr_snippet: {:?}",
        err_span.stderr_snippet
    );
    assert!(
        !err_span.stderr_snippet.contains("sc_live_deadbeef1234567890"),
        "secret token leaked in stderr_snippet: {:?}",
        err_span.stderr_snippet
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10b_e2e_bare_rustc_wrapper_flushes_on_daemon_shutdown_and_respects_opt_out() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |_| {},
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "m10b-t2-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m10b-t2-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m10b-t2-acme",
    );

    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m10b-t2",
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
    );
    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_secret).await);
    coord.wait_for_worker_ready(&mut admin_exec, "w-m10b-t2").await;

    let env = IsolatedClientEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_two_crate_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &acme_token_file, false);
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Plain `cargo build` with `RUSTC_WRAPPER=shardc` and `GITHUB_ACTIONS=true`.
    let target_wrapper = ws.path().join("target_wrapper");
    let mut wrapper_cmd = env.cargo_wrapper_command(ws.path(), &["build"]);
    wrapper_cmd
        .env("SHARDC_CONFIG", &cfg_path)
        .env("GITHUB_ACTIONS", "true")
        .env("CARGO_TARGET_DIR", &target_wrapper);
    let wrapper_out = wrapper_cmd.output().await.unwrap();
    assert_output_ok(&wrapper_out, "m10b t2 bare RUSTC_WRAPPER=shardc cargo build");

    // Gracefully shut down the daemon so it flushes the implicit build immediately.
    env.shutdown_daemon().await;

    let mut acme_bt =
        TestCoordinator::telemetry_client(coord.connect_channel_with_secret(&acme_secret).await);
    let after_wrapper = acme_bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        after_wrapper.builds.len(),
        1,
        "expected 1 implicit build flushed on daemon shutdown: {:?}",
        after_wrapper.builds
    );
    let implicit_build = &after_wrapper.builds[0];
    assert_eq!(
        implicit_build.source,
        BuildSourceProto::BuildSourceGithubActions as i32
    );
    assert_eq!(
        implicit_build.status,
        BuildStatusProto::BuildStatusPassed as i32
    );
    assert_eq!(implicit_build.command, "cargo (RUSTC_WRAPPER)");
    assert!(implicit_build.total_crates >= 2);

    // 2. Opt-out via `SHARDC_TELEMETRY=0` into a fresh CARGO_TARGET_DIR so rustc runs.
    let target_optout = ws.path().join("target_optout");
    let mut optout_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    optout_cmd
        .env("SHARDC_TELEMETRY", "0")
        .env("CARGO_TARGET_DIR", &target_optout);
    let optout_out = optout_cmd.output().await.unwrap();
    assert_output_ok(&optout_out, "m10b t2 SHARDC_TELEMETRY=0 shardc cargo build");

    env.shutdown_daemon().await;

    let after_optout = acme_bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        after_optout.builds.len(),
        1,
        "SHARDC_TELEMETRY=0 must not report builds"
    );

    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10b_e2e_tenant_isolation_admin_scoping_suspension_and_persistence() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord_data_dir = TempDir::new().unwrap();
    let auth_db_path = coord_data_dir.path().join("coordinator/auth.db");
    let builds_db_path = coord_data_dir.path().join("coordinator/builds.db");

    let coord1 = TestCoordinator::start_https_multitenant_at_dir(
        coord_data_dir.path().to_path_buf(),
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path.clone());
        },
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord1, AuthRole::Admin, None, &[], None, "m10b-t3-admin");
    let (_acme_id, acme_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::starter()),
        "m10b-t3-acme",
    );
    let (_beta_id, beta_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("beta"),
        &["default"],
        Some(TenantQuotas::starter()),
        "m10b-t3-beta",
    );

    let mut admin_cli1 =
        TestCoordinator::admin_client(coord1.connect_channel_with_secret(&admin_secret).await);
    let mut admin_bt1 =
        TestCoordinator::telemetry_client(coord1.connect_channel_with_secret(&admin_secret).await);
    let mut acme_bt1 =
        TestCoordinator::telemetry_client(coord1.connect_channel_with_secret(&acme_secret).await);
    let mut beta_bt1 =
        TestCoordinator::telemetry_client(coord1.connect_channel_with_secret(&beta_secret).await);

    // 1. Acme reports a build and builds.db has 0600 permissions.
    let acme_build_id = acme_bt1
        .report_build(sample_report("acme/app", BuildStatusProto::BuildStatusPassed))
        .await
        .unwrap()
        .into_inner()
        .build_id;
    let mode = fs::metadata(&builds_db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "builds.db must have 0o600 permissions");

    // 2. Tenant B (`beta`) cannot list or fetch Tenant A (`acme`)'s build.
    let beta_list = beta_bt1
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(beta_list.builds.is_empty());
    assert_eq!(beta_list.aggregates.unwrap().total_builds, 0);

    let beta_cross_list = beta_bt1
        .list_builds(ListBuildsRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(beta_cross_list.code(), Code::PermissionDenied);

    let beta_get_own = beta_bt1
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(beta_get_own.code(), Code::NotFound);

    let beta_get_cross = beta_bt1
        .get_build(GetBuildRequest {
            tenant_id: Some("acme".to_string()),
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(beta_get_cross.code(), Code::PermissionDenied);

    // 3. Admin scoping (IDOR-proof).
    let admin_no_tenant = admin_bt1
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(admin_no_tenant.code(), Code::InvalidArgument);

    let admin_wrong_tenant = admin_bt1
        .get_build(GetBuildRequest {
            tenant_id: Some("beta".to_string()),
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(admin_wrong_tenant.code(), Code::NotFound);

    let admin_right_tenant = admin_bt1
        .get_build(GetBuildRequest {
            tenant_id: Some("acme".to_string()),
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_right_tenant.summary.unwrap().build_id, acme_build_id);

    // 4. Suspend Tenant A: ReportBuild returns PermissionDenied, while Admin can still read.
    admin_cli1
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "acme".to_string(),
            suspended: true,
        })
        .await
        .unwrap();

    let suspended_report_err = acme_bt1
        .report_build(sample_report("acme/blocked", BuildStatusProto::BuildStatusPassed))
        .await
        .unwrap_err();
    assert_eq!(suspended_report_err.code(), Code::PermissionDenied);

    let admin_list_while_suspended = admin_bt1
        .list_builds(ListBuildsRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_list_while_suspended.builds.len(), 1);
    assert_eq!(admin_list_while_suspended.builds[0].build_id, acme_build_id);

    let admin_get_while_suspended = admin_bt1
        .get_build(GetBuildRequest {
            tenant_id: Some("acme".to_string()),
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        admin_get_while_suspended.summary.unwrap().build_id,
        acme_build_id
    );

    // 5. Persistence across Coordinator restart + preserved 0o600 permissions.
    coord1.shutdown().await;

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

    let mode_after_restart = fs::metadata(&builds_db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_after_restart, 0o600);

    let mut admin_bt2 =
        TestCoordinator::telemetry_client(coord2.connect_channel_with_secret(&admin_secret).await);
    let persisted_list = admin_bt2
        .list_builds(ListBuildsRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(persisted_list.builds.len(), 1);
    assert_eq!(persisted_list.builds[0].build_id, acme_build_id);

    let persisted_get = admin_bt2
        .get_build(GetBuildRequest {
            tenant_id: Some("acme".to_string()),
            build_id: acme_build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(persisted_get.summary.unwrap().build_id, acme_build_id);
    assert_eq!(persisted_get.spans.len(), 2);

    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10b_e2e_report_build_rate_limit_and_unavailable_coordinator_never_breaks_build() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let builds = BuildStore::in_memory_with_rate_limit(1.0, 0.0);
    let coord = TestCoordinator::start_https_multitenant_with_builds(
        ca_pem.clone(),
        server_pem,
        server_key,
        builds,
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "m10b-t4-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m10b-t4-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m10b-t4-acme",
    );

    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m10b-t4",
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
    );
    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_secret).await);
    coord.wait_for_worker_ready(&mut admin_exec, "w-m10b-t4").await;

    // 1. Exhaust per-tenant rate limit (burst=1.0, refill=0.0): 1st passes, 2nd returns ResourceExhausted.
    let mut acme_bt =
        TestCoordinator::telemetry_client(coord.connect_channel_with_secret(&acme_secret).await);
    acme_bt
        .report_build(sample_report("acme/one", BuildStatusProto::BuildStatusPassed))
        .await
        .unwrap();
    let rl_err = acme_bt
        .report_build(sample_report("acme/two", BuildStatusProto::BuildStatusPassed))
        .await
        .unwrap_err();
    assert_eq!(rl_err.code(), Code::ResourceExhausted);

    let env = IsolatedClientEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_two_crate_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &acme_token_file, false);
    let cfg_arg = cfg_path.to_str().unwrap();

    // 2. Authenticated `SHARDC_TELEMETRY=1 shardc cargo build` against rate-limited Coordinator still exits 0.
    let target_rl = ws.path().join("target_rl");
    let mut rl_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    rl_cmd
        .env("SHARDC_TELEMETRY", "1")
        .env("CARGO_TARGET_DIR", &target_rl);
    let rl_out = rl_cmd.output().await.unwrap();
    assert_output_ok(
        &rl_out,
        "m10b t4 shardc cargo build against rate-limited ReportBuild",
    );

    let builds_after_rl = acme_bt
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(builds_after_rl.builds.len(), 1);

    // 3. Shut down Coordinator & worker so coordinator_url becomes unavailable, then run another build.
    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;

    let target_unavail = ws.path().join("target_unavail");
    let mut unavail_cmd = env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    unavail_cmd
        .env("SHARDC_TELEMETRY", "1")
        .env("CARGO_TARGET_DIR", &target_unavail);
    let unavail_out = unavail_cmd.output().await.unwrap();
    assert_output_ok(
        &unavail_out,
        "m10b t4 shardc cargo build against unavailable Coordinator",
    );
    env.shutdown_daemon().await;

    // 4. Slow/failing ReportBuild RPC (exceeds 2s telemetry RPC timeout) never fails or stalls the build.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_incoming = TcpIncoming::from(mock_listener).with_nodelay(Some(true));
    let mock_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(BuildTelemetryServiceServer::new(SlowTelemetryMock))
            .serve_with_incoming(mock_incoming)
            .await;
    });

    let cfg_slow_path = ws.path().join("shardc_slow.toml");
    write_client_config(
        &cfg_slow_path,
        &format!("http://{mock_addr}"),
        &ca_pem,
        &acme_token_file,
        true,
    );
    let cfg_slow_arg = cfg_slow_path.to_str().unwrap();

    let target_slow = ws.path().join("target_slow");
    let mut slow_cmd =
        env.shardc_command(ws.path(), &["--config", cfg_slow_arg, "cargo", "build"]);
    slow_cmd
        .env("SHARDC_TELEMETRY", "1")
        .env("CARGO_TARGET_DIR", &target_slow);
    let slow_started = Instant::now();
    let slow_out = slow_cmd.output().await.unwrap();
    let slow_elapsed = slow_started.elapsed();
    assert_output_ok(
        &slow_out,
        "m10b t4 shardc cargo build against slow/failing ReportBuild mock",
    );
    assert!(
        slow_elapsed < Duration::from_secs(15),
        "build stalled unexpectedly on slow telemetry: {slow_elapsed:?}"
    );

    env.shutdown_daemon().await;
    mock_task.abort();
    let _ = mock_task.await;
}
