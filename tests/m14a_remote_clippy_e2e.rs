#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::dag::DagStore;
use shardc::client::shadow::check_recipe_shadow_eligibility;
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, DriverKind, EnvVar, ExecuteEvent, ExecuteRequest, ExecuteShardsRequest,
    GetClusterStatusRequest, GlibcVersion, InputFile, InputKind, JobCompleted, LinkMode,
    MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ToolchainInfo, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::stub::{STUB_MAGIC, StubArtifactKind, read_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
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
    "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_DIRECT_FETCH",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_REMOTE_CLIPPY",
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
    "CLIPPY_ARGS",
    "CLIPPY_CONF_DIR",
    "CLIPPY_DISABLE_DOCS_LINKS",
    "__CARGO_FIX_PLZ",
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
            "/CN=shardc-m14a-test-ca",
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
    async fn start_with_config(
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
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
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
                allowed_pools: if role == AuthRole::Admin {
                    Vec::new()
                } else {
                    vec!["default".to_string()]
                },
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    fn total_jobs_executed(&self) -> u64 {
        self.state
            .metrics_snapshot()
            .tenant_usage_totals
            .values()
            .map(|u| u.jobs_executed)
            .sum()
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

    fn cas_client(ch: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(ch)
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
        auth_token: Option<AuthTokenSecret>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let sandbox_mode = match probe_bwrap_sandbox(None) {
            Ok(_) => SANDBOX_MODE_LINUX_NS,
            Err(_) => SANDBOX_MODE_NONE,
        };
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 2;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_env = auth_token;
        worker_cfg.worker.tenant_pool = "default".to_string();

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
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    fn new() -> Self {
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
        }
    }

    fn write_client_config(
        &self,
        path: &Path,
        coord_url: &str,
        ca_pem: &Path,
        token_file: &Path,
    ) {
        write_file(
            path,
            &format!(
                "data_dir = \"{}\"\n\n[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\ndaemon_socket = \"{}\"\ncolocated_worker = true\nthin_target = true\nremote_clippy = true\nupload_build_telemetry = false\n",
                self.client_data_dir.display(),
                coord_url,
                ca_pem.display(),
                token_file.display(),
                self.daemon_socket.display(),
            ),
        );
    }

    fn shardc_wrap_command(&self, cwd: &Path, cfg_path: &Path, wrap_args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd)
            .arg("--config")
            .arg(cfg_path)
            .arg("--thin-target")
            .arg("wrap")
            .args(wrap_args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        cmd
    }

    fn shardc_cargo_command(&self, cwd: &Path, cfg_path: &Path, cargo_args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd)
            .arg("--config")
            .arg(cfg_path)
            .arg("cargo")
            .args(cargo_args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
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

fn find_clippy_toolchain() -> DiscoveredToolchain {
    discover_toolchains()
        .into_iter()
        .find(|tc| {
            tc.info.clippy_supported && tc.clippy_bin.as_ref().is_some_and(|p| p.is_file())
        })
        .expect("expected a local toolchain with clippy-driver installed on big-server-vm")
}

async fn wait_for_workers(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    expected_count: usize,
    predicate: impl Fn(&WorkerSummary) -> bool,
    desc: &str,
) -> Vec<WorkerSummary> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        let matching: Vec<WorkerSummary> =
            st.workers.iter().filter(|w| predicate(w)).cloned().collect();
        if matching.len() >= expected_count {
            return matching;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_count} worker(s) matching ({desc}); last status: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn sample_clippy_test_toolchain(commit_hash: &str, clippy_supported: bool) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: commit_hash.to_string(),
        commit_date: "2026-10-13".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "22.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

async fn connect_mock_worker(
    coord: &MultiTenantCoord,
    secret: &AuthTokenSecret,
    worker_id: &str,
    toolchain: ToolchainInfo,
    auto_install_toolchains: bool,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect(secret).await;
    let mut wrk = MultiTenantCoord::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![toolchain],
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            auto_install_toolchains,
            speed_score: 2.0,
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

async fn upload_cas_bytes(cas: &mut CasServiceClient<CoordinatorChannel>, data: &[u8]) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14a_e2e_remote_clippy_lints_cache_hit_rustc_isolation_and_zero_rlib_hydration() {
    let tc = find_clippy_toolchain();
    let clippy_bin = tc.clippy_bin.clone().unwrap();
    let rustc_bin = tc.rustc_bin.clone();

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14a-t1-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14a-t1"),
        None,
        "m14a-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14a-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m14a-t1-tenant",
    );
    let tenant_token_file = write_auth_token_file(
        &tmp.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14a-t1",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.toolchains
                .iter()
                .any(|wt| wt.commit_hash == tc.info.commit_hash && wt.clippy_supported)
        },
        "worker with clippy_supported matching local toolchain",
    )
    .await;

    let env = ClientTestEnv::new();
    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &tenant_token_file);

    let ws = TempDir::new().unwrap();
    let deps_dir = ws.path().join("target/debug/deps");
    let clippy_emit_dir = ws.path().join("target/debug/clippy_emit");
    let rustc_emit_dir = ws.path().join("target/debug/rustc_emit");
    let test_emit_dir = ws.path().join("target/debug/clippy_test_emit");
    fs::create_dir_all(&deps_dir).unwrap();
    fs::create_dir_all(&clippy_emit_dir).unwrap();
    fs::create_dir_all(&rustc_emit_dir).unwrap();
    fs::create_dir_all(&test_emit_dir).unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"dep_lib\", \"app_lib\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.path().join("dep_lib/Cargo.toml"),
        "[package]\nname = \"dep_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let dep_dir = ws.path().join("dep_lib");
    let dep_rs = dep_dir.join("src/lib.rs");
    write_file(&dep_rs, "pub fn dep_val() -> u32 {\n    42\n}\n");

    write_file(
        &ws.path().join("app_lib/Cargo.toml"),
        "[package]\nname = \"app_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep_lib = { path = \"../dep_lib\" }\n",
    );
    let app_dir = ws.path().join("app_lib");
    let app_rs = app_dir.join("src/lib.rs");
    write_file(
        &app_rs,
        "#![allow(unknown_lints)]\n#![warn(clippy::eq_op)]\n\npub fn eq_check(x: u32) -> bool {\n    if x == x {\n        dep_lib::dep_val() > 0\n    } else {\n        false\n    }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke() {\n        assert!(super::eq_check(7));\n    }\n}\n",
    );

    let rustc_str = rustc_bin.to_str().unwrap();
    let clippy_str = clippy_bin.to_str().unwrap();
    let deps_dir_str = deps_dir.to_str().unwrap();
    let dep_search_arg = format!("dependency={deps_dir_str}");

    // 1. Compile dep_lib remotely via rustc with thin ./target so its .rlib is an MRSTUB01 stub on disk.
    let trace_dep = tmp.path().join("trace_dep.jsonl");
    let mut dep_cmd = env.shardc_wrap_command(
        ws.path(),
        &cfg_path,
        &[
            rustc_str,
            "--crate-name",
            "dep_lib",
            "--crate-type",
            "lib",
            "--edition",
            "2021",
            "--emit=dep-info,metadata,link",
            "--out-dir",
            deps_dir_str,
            dep_rs.to_str().unwrap(),
        ],
    );
    dep_cmd
        .env("CARGO_MANIFEST_DIR", &dep_dir)
        .env("SHARDC_TRACE_FILE", &trace_dep);
    let dep_out = dep_cmd.output().await.unwrap();
    assert_output_ok(&dep_out, "remote dep_lib compile");
    let dep_recs = parse_trace_jsonl(&trace_dep);
    assert_eq!(dep_recs.len(), 1);
    assert_eq!(dep_recs[0].outcome, "remote_miss", "got {:?}", dep_recs[0]);

    let dep_rlib_path = deps_dir.join("libdep_lib.rlib");
    let dep_rlib_stub = read_stub_file(&dep_rlib_path)
        .unwrap()
        .expect("dep_lib .rlib must be an MRSTUB01 stub on disk");
    assert_eq!(dep_rlib_stub.artifact_kind, StubArtifactKind::Rlib);
    assert!(
        fs::read(&dep_rlib_path)
            .unwrap()
            .starts_with(STUB_MAGIC),
        "dep_lib .rlib must begin with MRSTUB01"
    );

    // 2. Run shardc wrapping real clippy-driver (with Cargo's shifted <rustc> arg and CLIPPY_ARGS="").
    let dep_extern_arg = format!("dep_lib={}", dep_rlib_path.display());
    let clippy_emit_str = clippy_emit_dir.to_str().unwrap();
    let clippy_args: &[&str] = &[
        clippy_str,
        rustc_str,
        "--crate-name",
        "app_lib",
        "--crate-type",
        "lib",
        "--edition",
        "2021",
        "--emit=dep-info,metadata",
        "-L",
        &dep_search_arg,
        "--extern",
        &dep_extern_arg,
        "--out-dir",
        clippy_emit_str,
        app_rs.to_str().unwrap(),
    ];

    let trace_clippy_1 = tmp.path().join("trace_clippy_1.jsonl");
    let mut clippy_cmd_1 = env.shardc_wrap_command(ws.path(), &cfg_path, clippy_args);
    clippy_cmd_1
        .env("CARGO_MANIFEST_DIR", &app_dir)
        .env("CLIPPY_ARGS", "")
        .env("SHARDC_TRACE_FILE", &trace_clippy_1);
    let clippy_out_1 = clippy_cmd_1.output().await.unwrap();
    assert_output_ok(&clippy_out_1, "remote clippy-driver miss run");
    let clippy_stderr_1 = String::from_utf8_lossy(&clippy_out_1.stderr);
    assert!(
        clippy_stderr_1.contains("clippy::eq_op"),
        "expected clippy::eq_op warning on stderr, got:\n{clippy_stderr_1}"
    );
    assert!(
        clippy_stderr_1.contains("src/lib.rs"),
        "expected local source path in clippy stderr, got:\n{clippy_stderr_1}"
    );
    assert!(
        !clippy_stderr_1.contains("/__shardc__"),
        "canonical path leaked in clippy stderr:\n{clippy_stderr_1}"
    );
    let recs_c1 = parse_trace_jsonl(&trace_clippy_1);
    assert_eq!(recs_c1.len(), 1);
    assert_eq!(recs_c1[0].outcome, "remote_miss", "got {:?}", recs_c1[0]);
    assert!(recs_c1[0].fallback_reason.is_none());

    let app_rmeta = clippy_emit_dir.join("libapp_lib.rmeta");
    let app_depinfo = clippy_emit_dir.join("app_lib.d");
    assert!(app_rmeta.is_file(), "expected {} to be written", app_rmeta.display());
    assert!(app_depinfo.is_file(), "expected {} to be written", app_depinfo.display());
    let depinfo_text = fs::read_to_string(&app_depinfo).unwrap();
    assert!(
        depinfo_text.contains("src/lib.rs"),
        "expected source path in .d file:\n{depinfo_text}"
    );
    assert!(
        !depinfo_text.contains("/__shardc__"),
        "canonical path leaked in .d file:\n{depinfo_text}"
    );
    assert!(
        fs::read(&dep_rlib_path)
            .unwrap()
            .starts_with(STUB_MAGIC),
        "dep_lib .rlib MRSTUB01 stub must NOT be hydrated during remote clippy-driver"
    );

    // 3. Repeat exact same clippy-driver invocation -> Action Cache hit!
    let _ = fs::remove_file(&app_rmeta);
    let _ = fs::remove_file(&app_depinfo);
    let hits_before = coord.state.cache_hits();
    let jobs_before_hit = coord.total_jobs_executed();

    let trace_clippy_2 = tmp.path().join("trace_clippy_2.jsonl");
    let mut clippy_cmd_2 = env.shardc_wrap_command(ws.path(), &cfg_path, clippy_args);
    clippy_cmd_2
        .env("CARGO_MANIFEST_DIR", &app_dir)
        .env("CLIPPY_ARGS", "")
        .env("SHARDC_TRACE_FILE", &trace_clippy_2);
    let clippy_out_2 = clippy_cmd_2.output().await.unwrap();
    assert_output_ok(&clippy_out_2, "remote clippy-driver Action Cache hit run");
    let clippy_stderr_2 = String::from_utf8_lossy(&clippy_out_2.stderr);
    assert_eq!(
        clippy_stderr_2, clippy_stderr_1,
        "warm Action Cache hit must replay identical rewritten clippy lint warning"
    );
    let recs_c2 = parse_trace_jsonl(&trace_clippy_2);
    assert_eq!(recs_c2.len(), 1);
    assert_eq!(recs_c2[0].outcome, "remote_hit", "got {:?}", recs_c2[0]);
    assert!(recs_c2[0].from_action_cache);
    assert_eq!(
        coord.state.cache_hits(),
        hits_before + 1,
        "expected Coordinator action_cache_hits to increment by 1"
    );
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_hit,
        "Action Cache hit must not execute a worker job"
    );
    assert!(
        fs::read(&dep_rlib_path)
            .unwrap()
            .starts_with(STUB_MAGIC),
        "dep_lib .rlib MRSTUB01 stub must remain intact after Action Cache hit"
    );

    // 4. Plain rustc with identical --crate-type lib --emit=dep-info,metadata args -> NO AC collision!
    let rustc_emit_str = rustc_emit_dir.to_str().unwrap();
    let trace_rustc = tmp.path().join("trace_rustc.jsonl");
    let mut rustc_cmd = env.shardc_wrap_command(
        ws.path(),
        &cfg_path,
        &[
            rustc_str,
            "--crate-name",
            "app_lib",
            "--crate-type",
            "lib",
            "--edition",
            "2021",
            "--emit=dep-info,metadata",
            "-L",
            &dep_search_arg,
            "--extern",
            &dep_extern_arg,
            "--out-dir",
            rustc_emit_str,
            app_rs.to_str().unwrap(),
        ],
    );
    rustc_cmd
        .env("CARGO_MANIFEST_DIR", &app_dir)
        .env("SHARDC_TRACE_FILE", &trace_rustc);
    let rustc_out = rustc_cmd.output().await.unwrap();
    assert_output_ok(&rustc_out, "plain rustc with identical metadata args");
    let rustc_stderr = String::from_utf8_lossy(&rustc_out.stderr);
    assert!(
        !rustc_stderr.contains("clippy::eq_op"),
        "plain rustc must NOT collide with clippy AC entry or replay clippy warning:\n{rustc_stderr}"
    );
    let recs_rustc = parse_trace_jsonl(&trace_rustc);
    assert_eq!(recs_rustc.len(), 1);
    assert_eq!(recs_rustc[0].outcome, "remote_miss", "got {:?}", recs_rustc[0]);

    // 5. clippy-driver with --test --emit=dep-info,metadata -> remote execution succeeds!
    let test_emit_str = test_emit_dir.to_str().unwrap();
    let trace_clippy_test = tmp.path().join("trace_clippy_test.jsonl");
    let mut clippy_test_cmd = env.shardc_wrap_command(
        ws.path(),
        &cfg_path,
        &[
            clippy_str,
            rustc_str,
            "--crate-name",
            "app_lib",
            "--test",
            "--edition",
            "2021",
            "--emit=dep-info,metadata",
            "-L",
            &dep_search_arg,
            "--extern",
            &dep_extern_arg,
            "--out-dir",
            test_emit_str,
            app_rs.to_str().unwrap(),
        ],
    );
    clippy_test_cmd
        .env("CARGO_MANIFEST_DIR", &app_dir)
        .env("CLIPPY_ARGS", "")
        .env("SHARDC_TRACE_FILE", &trace_clippy_test);
    let clippy_test_out = clippy_test_cmd.output().await.unwrap();
    assert_output_ok(&clippy_test_out, "remote clippy-driver --test metadata");
    let recs_test = parse_trace_jsonl(&trace_clippy_test);
    assert_eq!(recs_test.len(), 1);
    assert_eq!(recs_test[0].outcome, "remote_miss", "got {:?}", recs_test[0]);
    assert!(recs_test[0].fallback_reason.is_none());

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14a_e2e_clippy_toml_ancestor_symlink_clippy_args_and_fix_fallback() {
    let tc = find_clippy_toolchain();
    let clippy_bin = tc.clippy_bin.clone().unwrap();
    let rustc_bin = tc.rustc_bin.clone();

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14a-t2-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14a-t2"),
        None,
        "m14a-t2-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14a-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m14a-t2-tenant",
    );
    let tenant_token_file = write_auth_token_file(
        &tmp.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14a-t2",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.toolchains
                .iter()
                .any(|wt| wt.commit_hash == tc.info.commit_hash && wt.clippy_supported)
        },
        "worker with clippy_supported matching local toolchain",
    )
    .await;

    let env = ClientTestEnv::new();
    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &tenant_token_file);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/sub\"]\nresolver = \"2\"\n",
    );
    let sub_dir = ws.path().join("crates/sub");
    write_file(
        &sub_dir.join("Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let sub_rs = sub_dir.join("src/lib.rs");
    let sub_lib_two_args = "pub fn two_args(a: u32, b: u32) -> u32 {\n    a + b\n}\n";
    let sub_lib_with_eq =
        "pub fn two_args(a: u32, b: u32) -> u32 {\n    a + b\n}\n\npub fn eq_check(x: u32) -> bool {\n    x == x\n}\n";
    write_file(&sub_rs, sub_lib_two_args);
    let emit_dir = ws.path().join("target/debug/deps");
    fs::create_dir_all(&emit_dir).unwrap();

    let rustc_str = rustc_bin.to_str().unwrap();
    let clippy_str = clippy_bin.to_str().unwrap();
    let emit_str = emit_dir.to_str().unwrap();
    let sub_args: &[&str] = &[
        clippy_str,
        rustc_str,
        "--crate-name",
        "sub",
        "--crate-type",
        "lib",
        "--edition",
        "2021",
        "--emit=dep-info,metadata",
        "--out-dir",
        emit_str,
        sub_rs.to_str().unwrap(),
    ];

    // 1. Workspace-root ancestor clippy.toml (too-many-arguments-threshold = 1) for nested crates/sub.
    let root_clippy_toml = ws.path().join("clippy.toml");
    write_file(&root_clippy_toml, "too-many-arguments-threshold = 1\n");

    let trace_1 = tmp.path().join("trace_ancestor.jsonl");
    let mut cmd_1 = env.shardc_wrap_command(ws.path(), &cfg_path, sub_args);
    cmd_1
        .env("CARGO_MANIFEST_DIR", &sub_dir)
        .env("CLIPPY_ARGS", "")
        .env("SHARDC_TRACE_FILE", &trace_1);
    let out_1 = cmd_1.output().await.unwrap();
    assert_output_ok(&out_1, "remote clippy-driver with workspace-root ancestor clippy.toml");
    let stderr_1 = String::from_utf8_lossy(&out_1.stderr);
    assert!(
        stderr_1.contains("clippy::too_many_arguments"),
        "expected workspace-root clippy.toml to trigger clippy::too_many_arguments, got:\n{stderr_1}"
    );
    let recs_1 = parse_trace_jsonl(&trace_1);
    assert_eq!(recs_1.len(), 1);
    assert_eq!(recs_1[0].outcome, "remote_miss", "got {:?}", recs_1[0]);

    // 2. Remove <ws>/clippy.toml and create symlink crates/sub/clippy.toml -> ../../shared_clippy.toml.
    fs::remove_file(&root_clippy_toml).unwrap();
    let shared_clippy_toml = ws.path().join("shared_clippy.toml");
    write_file(
        &shared_clippy_toml,
        "too-many-arguments-threshold = 1\n# symlinked shared config\n",
    );
    symlink("../../shared_clippy.toml", sub_dir.join("clippy.toml")).unwrap();

    let trace_2 = tmp.path().join("trace_symlink.jsonl");
    let mut cmd_2 = env.shardc_wrap_command(ws.path(), &cfg_path, sub_args);
    cmd_2
        .env("CARGO_MANIFEST_DIR", &sub_dir)
        .env("CLIPPY_ARGS", "")
        .env("SHARDC_TRACE_FILE", &trace_2);
    let out_2 = cmd_2.output().await.unwrap();
    assert_output_ok(&out_2, "remote clippy-driver with symlinked clippy.toml");
    let stderr_2 = String::from_utf8_lossy(&out_2.stderr);
    assert!(
        stderr_2.contains("clippy::too_many_arguments"),
        "expected symlinked clippy.toml to trigger clippy::too_many_arguments, got:\n{stderr_2}"
    );
    let recs_2 = parse_trace_jsonl(&trace_2);
    assert_eq!(recs_2.len(), 1);
    assert_eq!(recs_2[0].outcome, "remote_miss", "got {:?}", recs_2[0]);

    // 3. CLIPPY_ARGS denying clippy::eq_op -> non-zero exit code remotely.
    write_file(&sub_rs, sub_lib_with_eq);
    let trace_3 = tmp.path().join("trace_deny.jsonl");
    let mut cmd_3 = env.shardc_wrap_command(ws.path(), &cfg_path, sub_args);
    cmd_3
        .env("CARGO_MANIFEST_DIR", &sub_dir)
        .env(
            "CLIPPY_ARGS",
            "__CLIPPY_HACKERY__-D__CLIPPY_HACKERY__clippy::eq_op__CLIPPY_HACKERY__",
        )
        .env("SHARDC_TRACE_FILE", &trace_3);
    let out_3 = cmd_3.output().await.unwrap();
    assert!(
        !out_3.status.success(),
        "expected CLIPPY_ARGS -D clippy::eq_op to fail with non-zero exit"
    );
    let stderr_3 = String::from_utf8_lossy(&out_3.stderr);
    assert!(
        stderr_3.contains("clippy::eq_op") || stderr_3.contains("clippy::eq-op"),
        "expected clippy::eq_op / clippy::eq-op error in stderr, got:\n{stderr_3}"
    );
    let recs_3 = parse_trace_jsonl(&trace_3);
    assert_eq!(recs_3.len(), 1);
    assert_eq!(recs_3[0].outcome, "remote_miss", "got {:?}", recs_3[0]);
    assert_ne!(recs_3[0].exit_code, 0);
    assert!(recs_3[0].fallback_reason.is_none());

    // 4. Unsafe CLIPPY_ARGS and __CARGO_FIX_PLZ=1 -> clean local fallback with 0 remote increments.
    write_file(&sub_rs, sub_lib_two_args);
    let jobs_before_fb = coord.total_jobs_executed();
    let hits_before_fb = coord.state.cache_hits();
    let misses_before_fb = coord.state.cache_misses();

    let trace_4a = tmp.path().join("trace_unsafe_args.jsonl");
    let mut cmd_4a = env.shardc_wrap_command(ws.path(), &cfg_path, sub_args);
    cmd_4a
        .env("CARGO_MANIFEST_DIR", &sub_dir)
        .env("CLIPPY_ARGS", "-C__CLIPPY_HACKERY__linker=sh")
        .env("SHARDC_TRACE_FILE", &trace_4a);
    let out_4a = cmd_4a.output().await.unwrap();
    assert_output_ok(&out_4a, "local fallback on unsafe CLIPPY_ARGS");
    let recs_4a = parse_trace_jsonl(&trace_4a);
    assert_eq!(recs_4a.len(), 1);
    assert_eq!(recs_4a[0].outcome, "local_fallback", "got {:?}", recs_4a[0]);
    assert_eq!(
        recs_4a[0].fallback_reason.as_deref(),
        Some("unsupported_clippy_args")
    );

    let trace_4b = tmp.path().join("trace_fix_plz.jsonl");
    let mut cmd_4b = env.shardc_wrap_command(ws.path(), &cfg_path, sub_args);
    cmd_4b
        .env("CARGO_MANIFEST_DIR", &sub_dir)
        .env("CLIPPY_ARGS", "")
        .env("__CARGO_FIX_PLZ", "1")
        .env("SHARDC_TRACE_FILE", &trace_4b);
    let out_4b = cmd_4b.output().await.unwrap();
    assert_output_ok(&out_4b, "local fallback on __CARGO_FIX_PLZ=1");
    let recs_4b = parse_trace_jsonl(&trace_4b);
    assert_eq!(recs_4b.len(), 1);
    assert_eq!(recs_4b[0].outcome, "local_fallback", "got {:?}", recs_4b[0]);
    assert_eq!(
        recs_4b[0].fallback_reason.as_deref(),
        Some("clippy_fix_local")
    );

    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_fb,
        "local fallbacks must not increment Coordinator jobs_executed"
    );
    assert_eq!(
        coord.state.cache_hits(),
        hits_before_fb,
        "local fallbacks must not increment Coordinator action_cache_hits"
    );
    assert_eq!(
        coord.state.cache_misses(),
        misses_before_fb,
        "local fallbacks must not increment Coordinator action_cache_misses"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14a_e2e_coordinator_security_validation_and_clippy_worker_matching() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = MultiTenantCoord::start_with_config(ca_pem, server_pem, server_key, |cfg| {
        cfg.coordinator.queue_wait_ms = 200;
    })
    .await;

    let worker_secret = coord.create_token(AuthRole::Worker, None, None, None, "m14a-t3-worker");
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme-m14a"),
        None,
        Some(TenantQuotas::pro()),
        "m14a-t3-tenant",
    );

    let tc_no_clippy = sample_clippy_test_toolchain("commit-m14a-match", false);
    let tc_with_clippy = sample_clippy_test_toolchain("commit-m14a-match", true);

    // Register 2 workers:
    // - w-no-clippy: clippy_supported=false, auto_install_toolchains=true
    // - w-clippy-ok: clippy_supported=true, auto_install_toolchains=false
    let (_w1_tx, mut w1_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14a-no-clippy",
        tc_no_clippy,
        true,
    )
    .await;
    let (w2_tx, mut w2_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14a-clippy-ok",
        tc_with_clippy.clone(),
        false,
    )
    .await;

    let tenant_ch = coord.connect(&tenant_secret).await;
    let mut tenant_cas = MultiTenantCoord::cas_client(tenant_ch.clone());
    let mut tenant_exec = MultiTenantCoord::exec_client(tenant_ch);

    // Wait for tenant-scoped anonymized ClusterStatus to show both distinct worker summaries.
    let deadline = Instant::now() + Duration::from_secs(10);
    let tenant_status = loop {
        let st = tenant_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if st.workers.len() == 2 {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 2 anonymized workers in tenant ClusterStatus: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(tenant_status.workers.len(), 2);
    assert!(
        tenant_status.supports_auto_install,
        "ClusterStatus.supports_auto_install must be true when an accessible worker has auto_install_toolchains=true"
    );
    assert!(
        tenant_status
            .workers
            .iter()
            .all(|w| !w.auto_install_toolchains),
        "multi-tenant WorkerSummary.auto_install_toolchains must be redacted: {:?}",
        tenant_status.workers
    );
    let clippy_flags: Vec<bool> = tenant_status
        .workers
        .iter()
        .map(|w| w.toolchains.iter().any(|tc| tc.clippy_supported))
        .collect();
    assert!(
        clippy_flags.contains(&false) && clippy_flags.contains(&true),
        "expected distinct clippy_supported summaries preserved in anonymized status: {clippy_flags:?}"
    );

    let src_digest = upload_cas_bytes(&mut tenant_cas, b"pub fn clippy_ok() -> u32 { 7 }\n").await;
    let base_clippy_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc_with_clippy.rustc_release.clone(),
        rustc_commit_hash: tc_with_clippy.commit_hash.clone(),
        rustc_commit_date: tc_with_clippy.commit_date.clone(),
        host_triple: tc_with_clippy.host_triple.clone(),
        target_triple: tc_with_clippy.host_triple.clone(),
        llvm_version: tc_with_clippy.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "clippy_route".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        }],
        link_mode: LinkMode::None as i32,
        driver_kind: DriverKind::Clippy as i32,
        ..Default::default()
    };

    let mut invalid_exec_cases: Vec<(&str, ExecuteRequest)> = Vec::new();
    {
        let mut r = base_clippy_req.clone();
        r.driver_kind = DriverKind::Rustc as i32;
        r.normalized_env = vec![EnvVar {
            key: "CLIPPY_ARGS".to_string(),
            value: String::new(),
        }];
        invalid_exec_cases.push(("CLIPPY_ARGS on Rustc", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.driver_kind = DriverKind::Rustc as i32;
        r.normalized_env = vec![EnvVar {
            key: "CLIPPY_CONF_DIR".to_string(),
            value: "/__shardc__/src".to_string(),
        }];
        invalid_exec_cases.push(("CLIPPY_CONF_DIR on Rustc", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.normalized_env = vec![EnvVar {
            key: "CLIPPY_CONF_DIR".to_string(),
            value: "/etc".to_string(),
        }];
        invalid_exec_cases.push(("CLIPPY_CONF_DIR=/etc on Clippy", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.input_manifest.push(InputFile {
            canonical_path: "clippy_conf/evil.toml".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.clone(),
            symlink_target: String::new(),
        });
        invalid_exec_cases.push(("clippy_conf/evil.toml on Clippy", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.input_manifest.push(InputFile {
            canonical_path: "clippy_conf/clippy.toml".to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: String::new(),
            symlink_target: "../../etc/passwd".to_string(),
        });
        invalid_exec_cases.push(("clippy_conf symlink on Clippy", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.link_mode = LinkMode::WorkerNativeLibc as i32;
        invalid_exec_cases.push(("Clippy with WorkerNativeLibc", r));
    }
    {
        let mut r = base_clippy_req.clone();
        r.driver_kind = DriverKind::RustdocTest as i32;
        invalid_exec_cases.push(("DriverKind::RustdocTest", r));
    }

    for (label, req) in invalid_exec_cases {
        let err = tenant_exec
            .execute(req)
            .await
            .expect_err(&format!("Execute unexpectedly accepted {label}"));
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "Execute for {label} returned {:?}: {}",
            err.code(),
            err.message()
        );
    }

    let shards_err = tenant_exec
        .execute_shards(ExecuteShardsRequest {
            base_request: Some(base_clippy_req.clone()),
            max_remote_shards: 2,
            ..Default::default()
        })
        .await
        .expect_err("ExecuteShards unexpectedly accepted DriverKind::Clippy");
    assert_eq!(
        shards_err.code(),
        Code::InvalidArgument,
        "ExecuteShards for Clippy returned {:?}: {}",
        shards_err.code(),
        shards_err.message()
    );

    assert!(
        tokio::time::timeout(Duration::from_millis(60), w1_rx.message())
            .await
            .is_err(),
        "w1 must receive 0 messages for rejected requests"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w2_rx.message())
            .await
            .is_err(),
        "w2 must receive 0 messages for rejected requests"
    );

    // Valid DriverKind::Clippy request must route exclusively to w-m14a-clippy-ok (w2).
    let mut exec_stream = tenant_exec
        .execute(base_clippy_req)
        .await
        .unwrap()
        .into_inner();

    let assigned = tokio::time::timeout(Duration::from_secs(5), w2_rx.message())
        .await
        .expect("timed out waiting for AssignJob on clippy_supported=true worker")
        .unwrap()
        .unwrap();
    let job_id = match assigned.msg {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
            assert_eq!(
                aj.request.as_ref().map(|r| r.driver_kind),
                Some(DriverKind::Clippy as i32)
            );
            assert!(aj.disable_pipelining);
            aj.job_id
        }
        other => panic!("expected AssignJob on w2, got {other:?}"),
    };

    assert!(
        tokio::time::timeout(Duration::from_millis(80), w1_rx.message())
            .await
            .is_err(),
        "clippy_supported=false worker must receive 0 dispatches/auto-installs when clippy_supported=true worker is available"
    );

    w2_tx
        .send(WorkerToCoordinator {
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
                duration_ms: 10,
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
        other => panic!("expected Completed for routed Clippy job, got {other:?}"),
    }

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14a_e2e_clippy_workspace_proc_macro_records_shadow_recipe_and_offloads_consumer() {
    let tc = find_clippy_toolchain();
    let rustup_tc_name = tc
        .rustc_bin
        .parent()
        .and_then(Path::parent)
        .filter(|tc_root| {
            tc_root
                .parent()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                == Some("toolchains")
        })
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .map(str::to_string);

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14a-t4-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14a-t4"),
        None,
        "m14a-t4-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14a-t4"),
        None,
        Some(TenantQuotas::pro()),
        "m14a-t4-tenant",
    );
    let tenant_token_file = write_auth_token_file(
        &tmp.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14a-t4",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.toolchains
                .iter()
                .any(|wt| wt.commit_hash == tc.info.commit_hash && wt.clippy_supported)
        },
        "worker with clippy_supported matching local toolchain",
    )
    .await;

    let env = ClientTestEnv::new();
    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &tenant_token_file);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"pm_helper\", \"my_macros\", \"app\"]\nresolver = \"2\"\n\n[workspace.lints.clippy]\neq_op = \"warn\"\n",
    );
    write_file(
        &ws.path().join("pm_helper/Cargo.toml"),
        "[package]\nname = \"pm_helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lints]\nworkspace = true\n",
    );
    write_file(
        &ws.path().join("pm_helper/src/lib.rs"),
        "pub fn helper_suffix() -> &'static str {\n    \"_from_helper\"\n}\n",
    );
    write_file(
        &ws.path().join("my_macros/Cargo.toml"),
        "[package]\nname = \"my_macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n\n[dependencies]\npm_helper = { path = \"../pm_helper\" }\n\n[lints]\nworkspace = true\n",
    );
    write_file(
        &ws.path().join("my_macros/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\n#[proc_macro]\npub fn make_answer(_input: TokenStream) -> TokenStream {\n    let suffix = pm_helper::helper_suffix();\n    format!(\"pub fn answer() -> &'static str {{ \\\"42{suffix}\\\" }}\")\n        .parse()\n        .unwrap()\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmy_macros = { path = \"../my_macros\" }\n\n[lints]\nworkspace = true\n",
    );
    write_file(
        &ws.path().join("app/src/lib.rs"),
        "my_macros::make_answer!();\n\npub fn check_answer(x: u32) -> bool {\n    if x == x {\n        answer() == \"42_from_helper\"\n    } else {\n        false\n    }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() {\n        assert!(super::check_answer(1));\n    }\n}\n",
    );

    let trace_path = tmp.path().join("trace_clippy_ws.jsonl");
    let mut cmd = env.shardc_cargo_command(
        ws.path(),
        &cfg_path,
        &["clippy", "--workspace", "--all-targets"],
    );
    if let Some(ref tc_name) = rustup_tc_name {
        cmd.env("RUSTUP_TOOLCHAIN", tc_name);
    }
    cmd.env("SHARDC_ENABLE_SHADOW_RECIPES", "1")
        .env("SHARDC_TRACE_FILE", &trace_path);

    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shardc cargo clippy --workspace --all-targets");

    let deps_dir = ws.path().join("target/shardc/debug/deps");
    let mut pm_helper_rlib: Option<PathBuf> = None;
    let mut my_macros_so: Option<PathBuf> = None;
    let pm_ext = if cfg!(target_os = "macos") {
        ".dylib"
    } else {
        ".so"
    };
    for entry in fs::read_dir(&deps_dir).unwrap() {
        let path = entry.unwrap().path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("libpm_helper-") && name.ends_with(".rlib") {
            pm_helper_rlib = Some(path);
        } else if name.starts_with("libmy_macros-") && name.ends_with(pm_ext) {
            my_macros_so = Some(path);
        }
    }
    let pm_helper_rlib = pm_helper_rlib.expect("expected libpm_helper-*.rlib in deps");
    let my_macros_so = my_macros_so.expect("expected libmy_macros-*.so/.dylib in deps");

    assert!(
        !fs::read(&pm_helper_rlib).unwrap().starts_with(STUB_MAGIC),
        "pm_helper .rlib must be materialized locally"
    );
    assert!(
        !fs::read(&my_macros_so).unwrap().starts_with(STUB_MAGIC),
        "my_macros proc-macro must be materialized locally"
    );

    let dag_store = DagStore::new(env.client_data_dir.join("client").join("dag"));
    let helper_digest = DagStore::hash_file(&pm_helper_rlib).unwrap();
    let pm_digest = DagStore::hash_file(&my_macros_so).unwrap();

    let helper_recipe = dag_store
        .load_build_recipe(&helper_digest)
        .unwrap()
        .expect("expected BuildRecipe for clippy-linked pm_helper .rlib");
    let pm_recipe = dag_store
        .load_build_recipe(&pm_digest)
        .unwrap()
        .expect("expected BuildRecipe for clippy-linked my_macros proc-macro");

    assert!(!helper_recipe.is_proc_macro);
    assert!(pm_recipe.is_proc_macro);
    assert_eq!(check_recipe_shadow_eligibility(&helper_recipe), Ok(()));
    assert_eq!(check_recipe_shadow_eligibility(&pm_recipe), Ok(()));
    assert!(
        pm_recipe
            .direct_externs
            .iter()
            .any(|ext| ext.digest == helper_digest),
        "expected my_macros BuildRecipe direct_externs to reference pm_helper digest {helper_digest}, got {:?}",
        pm_recipe.direct_externs
    );
    for (label, recipe) in [("pm_helper", &helper_recipe), ("my_macros", &pm_recipe)] {
        assert!(
            !recipe
                .normalized_env
                .iter()
                .any(|(k, _)| k.to_ascii_uppercase().starts_with("CLIPPY_")),
            "{label} recipe leaked CLIPPY_* env var: {:?}",
            recipe.normalized_env
        );
        assert!(
            !recipe
                .normalized_args
                .iter()
                .any(|a| a.contains("clippy::")),
            "{label} recipe leaked clippy::* lint arg: {:?}",
            recipe.normalized_args
        );
    }

    let recs = parse_trace_jsonl(&trace_path);
    assert!(
        !recs.iter().any(|r| {
            r.fallback_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("shadow_proc_macro"))
        }),
        "unexpected shadow_proc_macro fallback in trace records: {recs:?}"
    );
    let app_recs: Vec<&TraceRecord> = recs
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app"))
        .collect();
    assert!(
        !app_recs.is_empty(),
        "expected trace records for app crate, got: {recs:?}"
    );
    assert!(
        app_recs
            .iter()
            .all(|r| matches!(r.outcome.as_str(), "remote_miss" | "remote_hit")),
        "expected all app invocations to offload remotely, got: {app_recs:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
