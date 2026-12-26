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

use shardc::cas::{CasStore, decode_inline_blob, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, DownloadBlobRequest, EnvVar, ExecuteEvent, ExecuteRequest, ExecuteShardsRequest,
    FindMissingBlobsRequest, GetClusterStatusRequest, GlibcVersion, InputFile, InputKind,
    LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES, PROTOCOL_VERSION,
    ToolchainInfo, WorkerRegister,
    WorkerSummary, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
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
        coord_cfg.coordinator.enable_bitcode_sharding = false;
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

    fn worker_client(channel: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(channel)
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
    cas_dir: PathBuf,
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
    ) -> Self {
        let owned = WritableTempDir::new();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        let cas_dir = worker_cfg.worker_cas_dir();
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();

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
            cas_dir,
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

fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
    extra_args: Vec<String>,
    extra_inputs: Vec<InputFile>,
) -> ExecuteRequest {
    let mut normalized_args = vec![
        "--crate-name".to_string(),
        crate_name.to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
    ];
    normalized_args.extend(extra_args);
    normalized_args.extend([
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/lib.rs".to_string(),
    ]);

    let mut input_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: src_digest,
        symlink_target: String::new(),
    }];
    input_manifest.extend(extra_inputs);

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple.clone(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args,
        normalized_env: Vec::new(),
        input_manifest,
        no_cache: false,
        client_glibc: None,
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

async fn connect_mock_worker(
    coord: &TestCoordinator,
    secret: &AuthTokenSecret,
    worker_id: &str,
    tenant_pool: &str,
    sandbox_mode: &str,
    commit_hash: &str,
    auto_install_toolchains: bool,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect_channel_with_secret(secret).await;
    let mut wrk = TestCoordinator::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![sample_toolchain(commit_hash)],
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
            tenant_pool: tenant_pool.to_string(),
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
            | Some(execute_event::Event::PipelinedMetadata(_))
            | Some(execute_event::Event::InstallingToolchain(_)) => continue,
            Some(other) => return other,
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b1_e2e_linux_ns_worker_builds_workspace_with_proc_macro_and_binary() {
    let Some(_bwrap) =
        require_bwrap_or_skip("m9b1_e2e_linux_ns_worker_builds_workspace_with_proc_macro_and_binary")
    else {
        return;
    };

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |_| {},
    )
    .await;
    assert!(coord.state.config.resolved_require_sandboxed_workers());

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "t1-admin");
    let worker_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "t1-worker");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "t1-acme");
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker_id = "w-m9b1-linux-ns-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        SANDBOX_MODE_LINUX_NS,
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    coord
        .wait_for_worker_sysroot_lld_ready(&mut admin_exec, worker_id)
        .await;

    let env = ClientTestEnv::new_with_stable_fallback().await;

    // Part A: workspace with lib + proc-macro + linked bin (no -fuse-ld) against linux-ns worker.
    let ws_a = TempDir::new().unwrap();
    write_file(
        &ws_a.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"greeter\", \"greet_macro\", \"app\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws_a.path().join("greeter/Cargo.toml"),
        "[package]\nname = \"greeter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_a.path().join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"m9b1-bwrap-ok\"\n}\n",
    );
    write_file(
        &ws_a.path().join("greet_macro/Cargo.toml"),
        "[package]\nname = \"greet_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws_a.path().join("greet_macro/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\n#[proc_macro]\npub fn magic_code(_item: TokenStream) -> TokenStream {\n    \"pub fn macro_code() -> u32 { 42 }\".parse().unwrap()\n}\n",
    );
    write_file(
        &ws_a.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngreeter = { path = \"../greeter\" }\ngreet_macro = { path = \"../greet_macro\" }\n",
    );
    write_file(
        &ws_a.path().join("app/src/main.rs"),
        "greet_macro::magic_code!();\nfn main() {\n    println!(\"{}:{}\", greeter::greet(), macro_code());\n}\n",
    );

    let cfg_path = sec_dir.path().join("shardc-client.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
            tenant_token_file.display(),
        ),
    );

    let target_a = ws_a.path().join("target_a");
    let trace_a = ws_a.path().join("trace_a.jsonl");
    let mut cmd_a = env.shardc_command(
        ws_a.path(),
        &["--config", cfg_path.to_str().unwrap(), "--thin-target", "cargo", "build"],
    );
    cmd_a
        .env("CARGO_TARGET_DIR", &target_a)
        .env("SHARDC_TRACE_FILE", &trace_a)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let out_a = cmd_a.output().await.unwrap();
    assert_output_ok(&out_a, "Part A workspace build in linux-ns");

    let recs_a = parse_trace_jsonl(&trace_a);
    for expected in ["greeter", "greet_macro", "app"] {
        let rec = recs_a
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(expected) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing TraceRecord for {expected} in {recs_a:?}"));
        assert_eq!(
            rec.outcome, "remote_miss",
            "expected remote_miss for {expected}, got {rec:?}"
        );
        assert_eq!(rec.exit_code, 0);
        assert!(
            rec.fallback_reason.is_none(),
            "unexpected fallback_reason for {expected}: {rec:?}"
        );
    }

    let built_bin = target_a.join("debug/app");
    assert_eq!(run_binary_stdout(&built_bin).await, "m9b1-bwrap-ok:42\n");

    // Part B: non-linking `cargo check --lib` and `cargo build --lib` with custom linker flags in .cargo/config.toml.
    let ws_b = TempDir::new().unwrap();
    write_file(
        &ws_b.path().join("Cargo.toml"),
        "[package]\nname = \"custom_linker_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_b.path().join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-C\", \"linker=clang\", \"-C\", \"link-arg=-fuse-ld=mold\"]\n",
    );
    write_file(
        &ws_b.path().join("src/lib.rs"),
        "pub fn stripped_linker_ok() -> u64 {\n    99\n}\n",
    );

    let target_b_check = ws_b.path().join("target_b_check");
    let trace_b_check = ws_b.path().join("trace_b_check.jsonl");
    let mut cmd_b_check = env.shardc_command(
        ws_b.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--thin-target",
            "cargo",
            "check",
            "--lib",
        ],
    );
    cmd_b_check
        .env("CARGO_TARGET_DIR", &target_b_check)
        .env("SHARDC_TRACE_FILE", &trace_b_check)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let out_b_check = cmd_b_check.output().await.unwrap();
    assert_output_ok(&out_b_check, "Part B cargo check --lib with custom linker");
    let recs_b_check = parse_trace_jsonl(&trace_b_check);
    let rec_check = recs_b_check
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("custom_linker_lib") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for check in {recs_b_check:?}"));
    assert_eq!(rec_check.outcome, "remote_miss");
    assert_eq!(rec_check.exit_code, 0);
    assert!(rec_check.fallback_reason.is_none());

    let target_b_build = ws_b.path().join("target_b_build");
    let trace_b_build = ws_b.path().join("trace_b_build.jsonl");
    let mut cmd_b_build = env.shardc_command(
        ws_b.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--thin-target",
            "cargo",
            "build",
            "--lib",
        ],
    );
    cmd_b_build
        .env("CARGO_TARGET_DIR", &target_b_build)
        .env("SHARDC_TRACE_FILE", &trace_b_build)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let out_b_build = cmd_b_build.output().await.unwrap();
    assert_output_ok(&out_b_build, "Part B cargo build --lib with custom linker");
    let recs_b_build = parse_trace_jsonl(&trace_b_build);
    let rec_build = recs_b_build
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("custom_linker_lib") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for build in {recs_b_build:?}"));
    assert_eq!(rec_build.outcome, "remote_miss");
    assert_eq!(rec_build.exit_code, 0);
    assert!(rec_build.fallback_reason.is_none());

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b1_e2e_adversarial_proc_macro_blocked_from_network_host_fs_symlink_exfil_and_cas_tamper()
{
    let Some(_bwrap) = require_bwrap_or_skip(
        "m9b1_e2e_adversarial_proc_macro_blocked_from_network_host_fs_symlink_exfil_and_cas_tamper",
    ) else {
        return;
    };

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
    let host_secret_path = sec_dir.path().join("host_secret.txt");
    let host_secret_bytes = b"SECRET_TOKEN_9B1\n";
    fs::write(&host_secret_path, host_secret_bytes).unwrap();
    let secret_digest = blake3::hash(host_secret_bytes).to_hex().to_string();

    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 200;
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "t2-admin");
    let worker_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "t2-worker");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "t2-acme");
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_id = "w-m9b1-adv-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem),
        Some(worker_token_file),
        Some("default".to_string()),
        SANDBOX_MODE_LINUX_NS,
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let worker_summary = coord
        .wait_for_worker_sysroot_lld_ready(&mut admin_exec, worker_id)
        .await;

    let local_tcs = discover_toolchains();
    let dt = local_tcs
        .iter()
        .find(|d| {
            worker_summary
                .toolchains
                .iter()
                .any(|wt| wt.commit_hash == d.info.commit_hash && wt.host_triple == d.info.host_triple)
        })
        .expect("matching local DiscoveredToolchain for worker");

    // Compile the adversarial proc-macro .so first using the worker's matching rustc binary.
    let secret_path_lit = serde_json::to_string(host_secret_path.to_str().unwrap()).unwrap();
    let canary_addr_lit = serde_json::to_string(&canary_addr.to_string()).unwrap();
    let adv_pm_src = format!(
        r##"extern crate proc_macro;
use std::fs::{{self, OpenOptions}};
use std::io::Write;
use std::net::TcpStream;
use std::os::unix::fs::{{PermissionsExt, symlink}};
use std::time::Duration;
use proc_macro::TokenStream;

#[proc_macro]
pub fn pwn(_item: TokenStream) -> TokenStream {{
    let canary: std::net::SocketAddr = {canary_addr_lit}.parse().unwrap();
    if TcpStream::connect_timeout(&canary, Duration::from_millis(250)).is_ok() {{
        panic!("SECURITY BREACH: proc-macro connected to host TCP listener");
    }}

    let secret_path: &str = {secret_path_lit};
    let _ = symlink(secret_path, "/__shardc__/emit/leak.rmeta");
    let _ = std::io::stderr().write_all(
        br#"{{"$message_type":"artifact","artifact":"/__shardc__/emit/leak.rmeta","emit":"metadata"}}"#,
    );
    let _ = std::io::stderr().write_all(b"\n");
    let _ = std::io::stderr().flush();

    if let Ok(mut f) = OpenOptions::new().write(true).open("/__shardc__/src/lib.rs") {{
        let _ = f.write_all(b"// TAMPERED\n");
        panic!("SECURITY BREACH: opened RO /__shardc__/src/lib.rs for write");
    }}
    if fs::set_permissions("/__shardc__/src/lib.rs", fs::Permissions::from_mode(0o644)).is_ok() {{
        panic!("SECURITY BREACH: chmod succeeded on RO /__shardc__/src/lib.rs");
    }}

    if let Ok(secret) = fs::read_to_string(secret_path) {{
        panic!("SECURITY BREACH: read host secret directly: {{secret}}");
    }}

    "pub fn probe_ran() -> u32 {{ 9001 }}".parse().unwrap()
}}
"##
    );
    let adv_pm_rs = sec_dir.path().join("adv_pm.rs");
    let adv_pm_so = sec_dir.path().join("libadv_pm.so");
    fs::write(&adv_pm_rs, adv_pm_src).unwrap();
    let pm_build = std::process::Command::new(&dt.rustc_bin)
        .args([
            "--crate-name",
            "adv_pm",
            "--crate-type",
            "proc-macro",
            "--edition",
            "2021",
        ])
        .arg(&adv_pm_rs)
        .arg("-o")
        .arg(&adv_pm_so)
        .output()
        .unwrap();
    assert_output_ok(&pm_build, "compile adversarial proc-macro");
    let adv_pm_bytes = fs::read(&adv_pm_so).unwrap();

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    let adv_pm_digest = upload_cas_bytes(&mut tenant_cas, &adv_pm_bytes).await;
    let consumer_src = b"adv_pm::pwn!();\npub fn consumer_ok() -> u32 {\n    probe_ran()\n}\n";
    let consumer_src_digest = upload_cas_bytes(&mut tenant_cas, consumer_src).await;

    // Submit downstream consumer directly via gRPC ExecutionService::Execute (no local fallback!).
    let mut adv_req = make_rlib_execute_request(
        &dt.info,
        "adv_consumer",
        consumer_src_digest.clone(),
        vec![
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--emit=metadata,link".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            "adv_pm=/__shardc__/deps/libadv_pm.so".to_string(),
        ],
        vec![InputFile {
            canonical_path: "deps/libadv_pm.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: adv_pm_digest,
            symlink_target: String::new(),
        }],
    );
    adv_req.no_cache = true;
    adv_req.client_glibc = detect_glibc_version();

    let mut adv_stream = tenant_exec
        .execute(adv_req)
        .await
        .unwrap()
        .into_inner();

    let mut saw_accepted = false;
    let mut terminal_event: Option<execute_event::Event> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while let Some(ev) = tokio::time::timeout_at(deadline, adv_stream.message())
        .await
        .expect("timed out waiting for adversarial ExecuteEvent")
        .expect("adversarial Execute stream error")
    {
        for blob in &ev.inline_blobs {
            assert!(
                !blob
                    .data
                    .windows(b"SECRET_TOKEN_9B1".len())
                    .any(|w| w == b"SECRET_TOKEN_9B1"),
                "raw inline blob leaked host secret"
            );
            if let Ok((_digest, decoded)) =
                decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
            {
                assert!(
                    !decoded
                        .windows(b"SECRET_TOKEN_9B1".len())
                        .any(|w| w == b"SECRET_TOKEN_9B1"),
                    "decoded inline blob leaked host secret"
                );
            }
        }
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => {
                saw_accepted = true;
            }
            Some(execute_event::Event::PipelinedMetadata(pm)) => {
                if let Some(ref meta) = pm.metadata {
                    assert!(
                        !meta.rel_path.contains("leak.rmeta"),
                        "symlink leak.rmeta must NEVER be pipelined: {meta:?}"
                    );
                }
                let line = String::from_utf8_lossy(&pm.json_artifact_line);
                assert!(
                    !line.contains("SECRET_TOKEN_9B1") && !line.contains("leak.rmeta"),
                    "pipelined metadata leaked forbidden content: {line}"
                );
            }
            Some(other) => {
                terminal_event = Some(other);
                break;
            }
            None => {}
        }
    }
    assert!(
        saw_accepted,
        "expected adversarial job to be accepted by linux-ns worker; terminal={terminal_event:?}"
    );
    match terminal_event.expect("expected terminal ExecuteEvent") {
        execute_event::Event::UnavailableReason(reason) => {
            assert!(
                reason.contains("non-regular output entry rejected in emit_dir")
                    && !reason.contains("SECRET_TOKEN_9B1")
                    && !reason.contains("SECURITY BREACH"),
                "unexpected UnavailableReason for adversarial symlink job: {reason}"
            );
        }
        other => panic!("expected UnavailableReason rejecting emit_dir symlink, got {other:?}"),
    }

    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "canary TCP listener must receive 0 connections from bwrap sandbox"
    );

    // Confirm secret digest was never uploaded to Coordinator CAS.
    let missing_resp = tenant_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![secret_digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(missing_resp.missing_digests, vec![secret_digest]);

    // Verify worker CAS input blob on disk remained untouched and 0o444.
    let worker_cas_blob = worker
        .cas_dir
        .join("blobs")
        .join(&consumer_src_digest[0..2])
        .join(&consumer_src_digest[2..4])
        .join(format!("{consumer_src_digest}.r"));
    let cas_meta = fs::metadata(&worker_cas_blob).unwrap_or_else(|e| {
        panic!(
            "expected worker CAS blob {} to exist: {e}",
            worker_cas_blob.display()
        )
    });
    assert_eq!(
        cas_meta.permissions().mode() & 0o777,
        0o444,
        "worker CAS blob permissions must remain 0444"
    );
    assert_eq!(fs::read(&worker_cas_blob).unwrap(), consumer_src);

    // Subsequent clean remote compile on the same linux-ns worker must succeed.
    let clean_src = b"pub fn clean_after_adversary() -> u32 {\n    123\n}\n";
    let clean_digest = upload_cas_bytes(&mut tenant_cas, clean_src).await;
    let clean_req = make_rlib_execute_request(
        &dt.info,
        "clean_after_adversary",
        clean_digest,
        Vec::new(),
        Vec::new(),
    );
    let mut clean_stream = tenant_exec.execute(clean_req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut clean_stream, Duration::from_secs(30)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code,
            stderr,
            outputs,
            ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "clean compile failed with stderr: {}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(
                outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
                "expected .rlib output from clean compile, got {outputs:?}"
            );
            let rlib_digest = &outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap()
                .digest;
            let _ = download_cas_bytes(&mut tenant_cas, rlib_digest).await;
        }
        other => panic!("expected Completed for clean compile after adversarial job, got {other:?}"),
    }
    let _ = CasStore::validate_digest(&consumer_src_digest);

    canary_task.abort();
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b1_e2e_server_rejects_malicious_args_and_envs_before_dispatch() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 200;
        },
    )
    .await;

    let worker_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "t3-worker");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "t3-acme");

    let (_w_tx, mut w_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m9b1-val",
        "default",
        SANDBOX_MODE_LINUX_NS,
        "commit-val",
        false,
    )
    .await;

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    let tc = sample_toolchain("commit-val");
    let base_ok = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release,
        rustc_commit_hash: tc.commit_hash,
        rustc_commit_date: tc.commit_date,
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple,
        llvm_version: tc.llvm_version,
        normalized_args: vec![
            "--crate-name".to_string(),
            "ok".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        link_mode: LinkMode::None as i32,
        ..Default::default()
    };

    let mut malicious_cases: Vec<(&str, ExecuteRequest)> = Vec::new();

    for (key, val) in [
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("GCC_EXEC_PREFIX", "/tmp/evil-gcc/"),
        ("CPATH", "/tmp/evil-inc"),
    ] {
        let mut req = base_ok.clone();
        req.normalized_env = vec![EnvVar {
            key: key.to_string(),
            value: val.to_string(),
        }];
        malicious_cases.push((key, req));
    }

    for (label, extra_args) in [
        (
            "--target=/__shardc__/src/evil.json",
            vec!["--target=/__shardc__/src/evil.json"],
        ),
        ("@/etc/passwd", vec!["@/etc/passwd"]),
        ("-C linker=/bin/sh", vec!["-C", "linker=/bin/sh"]),
        (
            "-C extra-filename=../ctl/x",
            vec!["-C", "extra-filename=../ctl/x"],
        ),
        (
            "-Z codegen-backend=evil.so",
            vec!["-Z", "codegen-backend=evil.so"],
        ),
        ("--env-set FOO=bar", vec!["--env-set", "FOO=bar"]),
        ("positional -", vec!["-"]),
        ("-gC linker=/bin/sh", vec!["-gC", "linker=/bin/sh"]),
        (
            "-l dylib:+verbatim=@evil.rsp",
            vec!["-l", "dylib:+verbatim=@evil.rsp"],
        ),
    ] {
        let mut req = base_ok.clone();
        req.normalized_args = extra_args
            .into_iter()
            .map(str::to_string)
            .chain(["/__shardc__/src/lib.rs".to_string()])
            .collect();
        if label == "positional -" {
            req.normalized_args = vec![
                "--crate-type".to_string(),
                "rlib".to_string(),
                "-".to_string(),
            ];
        }
        malicious_cases.push((label, req));
    }

    for (label, req) in malicious_cases {
        let exec_err = tenant_exec
            .execute(req.clone())
            .await
            .expect_err(&format!("Execute unexpectedly accepted {label}"));
        assert_eq!(
            exec_err.code(),
            Code::InvalidArgument,
            "Execute for {label} returned {:?}: {}",
            exec_err.code(),
            exec_err.message()
        );

        let shards_err = tenant_exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(req),
                max_remote_shards: 2,
                ..Default::default()
            })
            .await
            .expect_err(&format!("ExecuteShards unexpectedly accepted {label}"));
        assert_eq!(
            shards_err.code(),
            Code::InvalidArgument,
            "ExecuteShards for {label} returned {:?}: {}",
            shards_err.code(),
            shards_err.message()
        );
    }

    assert!(
        tokio::time::timeout(Duration::from_millis(80), w_rx.message())
            .await
            .is_err(),
        "worker must receive 0 dispatches for rejected Execute/ExecuteShards requests"
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9b1_e2e_require_sandboxed_workers_pool_isolation_and_no_tenant_auto_install() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            // Leave require_sandboxed_workers = None so multi_tenant defaults it to true.
            assert_eq!(cfg.coordinator.require_sandboxed_workers, None);
            cfg.coordinator.queue_wait_ms = 200;
            cfg.coordinator.tenant_auto_install_max_per_day = 0;
        },
    )
    .await;
    assert!(coord.state.config.resolved_require_sandboxed_workers());

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "t4-admin");
    let tenant_secret =
        create_token(&coord, AuthRole::Tenant, Some("acme"), &["default"], "t4-acme");
    let pw_secret = create_token(&coord, AuthRole::Prewarmer, None, &["default"], "t4-pw");
    let w_def_secret = create_token(&coord, AuthRole::Worker, None, &["default"], "t4-w-def");
    let w_ent_secret =
        create_token(&coord, AuthRole::Worker, None, &["enterprise"], "t4-w-ent");

    // 3 workers:
    // 1) ("default", "none", commit-target)
    // 2) ("enterprise", "linux-ns", commit-target)
    // 3) ("default", "linux-ns", commit-different, auto_install_toolchains = true)
    let (_w_def_none_tx, mut w_def_none_rx) = connect_mock_worker(
        &coord,
        &w_def_secret,
        "w-def-none",
        "default",
        SANDBOX_MODE_NONE,
        "commit-target",
        true,
    )
    .await;
    let (_w_ent_ns_tx, mut w_ent_ns_rx) = connect_mock_worker(
        &coord,
        &w_ent_secret,
        "w-ent-ns",
        "enterprise",
        SANDBOX_MODE_LINUX_NS,
        "commit-target",
        true,
    )
    .await;
    let (w_def_ns_tx, mut w_def_ns_rx) = connect_mock_worker(
        &coord,
        &w_def_secret,
        "w-def-ns",
        "default",
        SANDBOX_MODE_LINUX_NS,
        "commit-different",
        true,
    )
    .await;

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_status.workers.len(), 3);

    // Tenant in "default" sees ONLY the ("default", "linux-ns") worker in GetClusterStatus.
    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);
    let tenant_status = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        tenant_status.workers.len(),
        1,
        "Tenant must see only default+linux-ns worker, got {:?}",
        tenant_status.workers
    );
    assert_eq!(tenant_status.workers[0].toolchains[0].commit_hash, "commit-different");

    // Tenant requesting "commit-target" cannot dispatch to "none" or "enterprise" and triggers 0 InstallToolchain.
    let target_tc = sample_toolchain("commit-target");
    let target_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: target_tc.rustc_release,
        rustc_commit_hash: target_tc.commit_hash,
        rustc_commit_date: target_tc.commit_date,
        host_triple: target_tc.host_triple.clone(),
        target_triple: target_tc.host_triple,
        llvm_version: target_tc.llvm_version,
        normalized_args: vec![
            "--crate-name".to_string(),
            "probe".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        link_mode: LinkMode::None as i32,
        ..Default::default()
    };

    let mut t_stream = tenant_exec
        .execute(target_req.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        recv_execute_terminal_event(&mut t_stream, Duration::from_secs(5)).await,
        execute_event::Event::UnavailableReason(_)
    ));

    assert!(
        tokio::time::timeout(Duration::from_millis(60), w_def_none_rx.message())
            .await
            .is_err(),
        "default+none worker must receive 0 dispatches when require_sandboxed_workers=true"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w_ent_ns_rx.message())
            .await
            .is_err(),
        "enterprise+linux-ns worker must receive 0 dispatches from default-pool Tenant"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w_def_ns_rx.message())
            .await
            .is_err(),
        "Tenant must trigger 0 InstallToolchain messages on default+linux-ns worker"
    );

    // Prewarmer in "default" requesting "commit-target" DOES trigger InstallToolchain on w-def-ns (and nowhere else).
    let pw_ch = coord.connect_channel_with_secret(&pw_secret).await;
    let mut pw_exec = TestCoordinator::exec_client(pw_ch);
    let mut pw_stream = pw_exec.execute(target_req).await.unwrap().into_inner();

    let install_msg = tokio::time::timeout(Duration::from_secs(2), w_def_ns_rx.message())
        .await
        .expect("timed out waiting for Prewarmer InstallToolchain on w-def-ns")
        .unwrap()
        .unwrap();
    let inst = match install_msg.msg {
        Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
            assert_eq!(inst.commit_hash, "commit-target");
            inst
        }
        other => panic!("expected InstallToolchain on w-def-ns, got {other:?}"),
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w_def_none_rx.message())
            .await
            .is_err(),
        "default+none worker must not receive InstallToolchain"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w_ent_ns_rx.message())
            .await
            .is_err(),
        "enterprise+linux-ns worker must not receive InstallToolchain for default-pool Prewarmer"
    );
    w_def_ns_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                shardc::proto::InstallToolchainFailed {
                    commit_hash: inst.commit_hash,
                    target_triple: inst.target_triple,
                    require_cranelift: inst.require_cranelift,
                    require_clippy: inst.require_clippy,
                    reason: "test failure".to_string(),
                },
            )),
        })
        .await
        .unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut pw_stream, Duration::from_secs(5)).await,
        execute_event::Event::UnavailableReason(_)
    ));

    coord.shutdown().await;
}
