#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::compute_action_key;
use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::identity_service_client::IdentityServiceClient;
use shardc::proto::usage_service_client::UsageServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, CObjectResult, DownloadBlobRequest, ExecuteEvent,
    ExecuteRequest, FindMissingBlobsRequest, GetActionResultRequest, GetCObjectResultRequest,
    GetClusterStatusRequest, GetUsageRequest, GlibcVersion, InputFile, InputKind, JobCompleted,
    LinkMode, ListTokensRequest, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION,
    PutCObjectResultRequest, RenewSessionLeaseRequest, TokenRole,
    ToolchainInfo, UpdateTenantQuotasRequest, WhoAmIRequest, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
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
    "XDG_RUNTIME_DIR",
    "LD_LIBRARY_PATH",
    "RUSTDOC",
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

fn assert_output_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

struct IsolatedCliEnv {
    _root: TempDir,
    xdg_config_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    cargo_home: PathBuf,
}

impl IsolatedCliEnv {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let cargo_home = root.path().join("cargo_home");
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&xdg_runtime_dir).unwrap();
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _root: root,
            xdg_config_home,
            xdg_runtime_dir,
            cargo_home,
        }
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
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
            .env("CARGO_HOME", &self.cargo_home);
        cmd
    }

    async fn run_with_stdin(&self, cwd: &Path, args: &[&str], stdin_data: &str) -> Output {
        let mut child = self
            .command(cwd, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn shardc {args:?}: {e}"));
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(stdin_data.as_bytes()).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        child.wait_with_output().await.unwrap()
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

    fn admin_client(channel: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn identity_client(channel: CoordinatorChannel) -> IdentityServiceClient<CoordinatorChannel> {
        IdentityServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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

fn make_mock_exec_request(commit_hash: &str, tag_cfg: &str) -> ExecuteRequest {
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
        estimated_duration_ms: 100,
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

fn make_real_rlib_execute_request(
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10a_e2e_live_update_tenant_quotas_zero_tokens_downgrade_and_cli() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord_data_dir = TempDir::new().unwrap();
    let auth_db_path = coord_data_dir.path().join("coordinator/auth.db");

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
        create_token(&coord1, AuthRole::Admin, None, &[], None, "m10a-q-admin");
    let admin_token_file =
        write_auth_token_file(&sec_dir.path().join("admin.token"), admin_secret.as_str());

    let cli_env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();

    // 1. Set Pro quotas for `acme` via CLI BEFORE `acme` has any tokens.
    let set_pro_out = cli_env
        .command(
            work_dir.path(),
            &[
                "tenant",
                "set-quotas",
                "--tenant-id",
                "acme",
                "--plan",
                "pro",
                "--coordinator",
                &coord1.coord_url,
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
    assert_output_ok(&set_pro_out, "shardc tenant set-quotas --plan pro --json");
    let set_pro_json: serde_json::Value =
        serde_json::from_slice(&set_pro_out.stdout).expect("parse set-quotas json");
    assert_eq!(set_pro_json["tenant_id"], "acme");
    assert_eq!(set_pro_json["updated_active_tokens"], 0);
    assert_eq!(set_pro_json["suspended"], false);
    assert_eq!(set_pro_json["quotas"]["fair_share_weight"], 4);
    assert_eq!(set_pro_json["quotas"]["max_concurrent_jobs"], 128);

    // 2. Create `acme` Tenant token via CLI with NO --plan/quota flags -> inherits Pro policy.
    let tok_create_out = cli_env
        .command(
            work_dir.path(),
            &[
                "token",
                "create",
                "--role",
                "tenant",
                "--tenant-id",
                "acme",
                "--pool",
                "default",
                "--label",
                "m10a-inherited",
                "--coordinator",
                &coord1.coord_url,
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
    assert_output_ok(&tok_create_out, "shardc token create (inherited policy)");
    let tok_create_json: serde_json::Value =
        serde_json::from_slice(&tok_create_out.stdout).expect("parse token create json");
    assert_eq!(tok_create_json["record"]["tenant_id"], "acme");
    assert_eq!(tok_create_json["record"]["quotas"]["fair_share_weight"], 4);
    assert_eq!(
        tok_create_json["record"]["quotas"]["max_concurrent_jobs"],
        128
    );

    let acme_plaintext = tok_create_json["plaintext_token"]
        .as_str()
        .expect("plaintext_token string")
        .to_string();
    let acme_secret = AuthTokenSecret::new(acme_plaintext).unwrap();
    let acme_ch = coord1.connect_channel_with_secret(&acme_secret).await;
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch);

    let who_pro = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(!who_pro.suspended);
    let who_pro_q = who_pro.quotas.expect("WhoAmI quotas present");
    assert_eq!(who_pro_q.max_concurrent_jobs, 128);
    assert_eq!(who_pro_q.fair_share_weight, 4);

    // 3. Downgrade `acme` via live AdminService::UpdateTenantQuotas to max_private_cas_bytes = 64 KiB.
    let mut admin_cli =
        TestCoordinator::admin_client(coord1.connect_channel_with_secret(&admin_secret).await);
    let downgraded_quotas = TenantQuotas {
        fair_share_weight: 1,
        max_concurrent_jobs: 2,
        max_private_cas_bytes: 64 * 1024,
        max_session_pin_bytes: 32 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };
    let update_resp = admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(downgraded_quotas.to_proto()),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(update_resp.tenant_id, "acme");
    assert_eq!(update_resp.updated_active_tokens, 1);
    assert!(!update_resp.suspended);
    assert_eq!(update_resp.quotas, Some(downgraded_quotas.to_proto()));
    assert_eq!(
        coord1.state.tenant_cas_quota("acme"),
        Some(64 * 1024),
        "live UpdateTenantQuotas must update CoordinatorState tenant_cas_quotas"
    );

    // Same token immediately reflects downgraded quotas on WhoAmI without rotation.
    let who_down = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(who_down.quotas, Some(downgraded_quotas.to_proto()));

    // Upload 2 x 48 KiB blobs (96 KiB > 64 KiB cap): oldest is soft-LRU evicted cleanly.
    let blob_a = vec![0x41u8; 48 * 1024];
    let blob_b = vec![0x42u8; 48 * 1024];
    let digest_a = upload_cas_bytes(&mut acme_cas, &blob_a, "").await;
    let digest_b = upload_cas_bytes(&mut acme_cas, &blob_b, "").await;

    let vis1 = coord1.state.cas_visibility.as_ref().unwrap();
    assert_eq!(vis1.namespace_stats("acme").1, 48 * 1024);
    assert!(!vis1.is_visible("acme", &digest_a));
    assert!(vis1.is_visible("acme", &digest_b));
    assert_eq!(
        download_cas_bytes(&mut acme_cas, &digest_a)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        download_cas_bytes(&mut acme_cas, &digest_b).await.unwrap(),
        blob_b
    );

    // 4. Restart Coordinator on same data_dir and verify policy & tenant_cas_quotas seeding survive.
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

    assert_eq!(
        coord2.state.tenant_cas_quota("acme"),
        Some(64 * 1024),
        "Coordinator startup must seed tenant_cas_quotas from persisted tenant_policies"
    );

    let acme_ch2 = coord2.connect_channel_with_secret(&acme_secret).await;
    let mut acme_id2 = TestCoordinator::identity_client(acme_ch2.clone());
    let mut acme_cas2 = TestCoordinator::cas_client(acme_ch2);

    let who_after_restart = acme_id2
        .who_am_i(WhoAmIRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(who_after_restart.quotas, Some(downgraded_quotas.to_proto()));
    assert!(!who_after_restart.suspended);

    // Upload a 3rd 48 KiB blob after restart -> seeded 64 KiB cap evicts blob_b and keeps blob_c.
    let blob_c = vec![0x43u8; 48 * 1024];
    let digest_c = upload_cas_bytes(&mut acme_cas2, &blob_c, "").await;
    let vis2 = coord2.state.cas_visibility.as_ref().unwrap();
    assert_eq!(vis2.namespace_stats("acme").1, 48 * 1024);
    assert!(!vis2.is_visible("acme", &digest_b));
    assert!(vis2.is_visible("acme", &digest_c));

    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10a_e2e_tenant_suspension_cancels_waiters_releases_leases_and_doctor_reports() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 30_000;
            cfg.coordinator.max_queued_jobs_per_tenant = 8;
        },
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "m10a-susp-adm");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m10a-susp-wrk",
    );
    let (_filler_id, filler_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("filler"),
        &["default"],
        Some(TenantQuotas::starter()),
        "m10a-susp-filler",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m10a-susp-acme",
    );

    let admin_token_file =
        write_auth_token_file(&sec_dir.path().join("admin.token"), admin_secret.as_str());

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-m10a-susp", "commit-susp", 1).await;

    let mut filler_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&filler_secret).await);
    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);
    let mut admin_usage =
        TestCoordinator::usage_client(coord.connect_channel_with_secret(&admin_secret).await);

    // Log in `acme` into IsolatedCliEnv so `shardc doctor --json` has valid config & token.
    let cli_env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();
    let login_out = cli_env
        .run_with_stdin(
            work_dir.path(),
            &[
                "login",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--token-stdin",
                "--json",
            ],
            &format!("{}\n", acme_secret.as_str()),
        )
        .await;
    assert_output_ok(&login_out, "shardc login before suspend");

    // 1. Saturate the 1-slot mock worker with a filler job.
    let mut filler_stream = filler_exec
        .execute(make_mock_exec_request("commit-susp", "tenant_filler"))
        .await
        .unwrap()
        .into_inner();
    let filler_aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob for filler, got {other:?}"),
    };

    // 2. Pin a CAS blob for `acme` via RenewSessionLease + UploadBlob.
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-acme-susp".to_string(),
        })
        .await
        .unwrap();
    let pinned_digest = upload_cas_bytes(&mut acme_cas, &vec![0x33u8; 8192], "sess-acme-susp").await;
    assert!(coord.state.cas.is_pinned(&pinned_digest));

    // 3. Enqueue a waiting `Execute` job for `acme` and wait deterministically until queued.
    let mut waiting_acme_stream = acme_exec
        .execute(make_mock_exec_request("commit-susp", "tenant_acme"))
        .await
        .unwrap()
        .into_inner();
    let q_deadline = Instant::now() + Duration::from_secs(5);
    while coord
        .state
        .metrics_snapshot()
        .tenant_queued_jobs
        .get("acme")
        .copied()
        .unwrap_or(0)
        < 1
    {
        assert!(Instant::now() < q_deadline, "acme job did not enter wait queue");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 4. Suspend `acme` via CLI -> cancels waiter, releases lease, and fails waiting stream immediately.
    let susp_out = cli_env
        .command(
            work_dir.path(),
            &[
                "tenant",
                "suspend",
                "--tenant-id",
                "acme",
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
    assert_output_ok(&susp_out, "shardc tenant suspend --json");
    let susp_json: serde_json::Value =
        serde_json::from_slice(&susp_out.stdout).expect("parse tenant suspend json");
    assert_eq!(susp_json["tenant_id"], "acme");
    assert_eq!(susp_json["suspended"], true);
    assert!(
        susp_json["canceled_waiters"].as_u64().unwrap() >= 1,
        "expected canceled_waiters >= 1, got {susp_json}"
    );
    assert!(
        susp_json["released_session_leases"].as_u64().unwrap() >= 1,
        "expected released_session_leases >= 1, got {susp_json}"
    );

    // Waiting Execute stream must terminate immediately with PermissionDenied.
    let wait_err = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match waiting_acme_stream.message().await {
                Ok(Some(ev)) => match ev.event {
                    Some(execute_event::Event::AcceptedJobId(_))
                    | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
                    other => panic!("expected PermissionDenied on canceled waiter, got {other:?}"),
                },
                Ok(None) => panic!("stream ended cleanly instead of PermissionDenied"),
                Err(status) => return status,
            }
        }
    })
    .await
    .expect("waiting Execute stream did not terminate promptly on tenant suspension");
    assert_eq!(wait_err.code(), Code::PermissionDenied);
    assert!(
        wait_err.message().contains("suspended"),
        "unexpected waiter error message: {}",
        wait_err.message()
    );
    assert!(
        !coord.state.cas.is_pinned(&pinned_digest),
        "session lease release on suspension must unpin tenant CAS digests"
    );

    // 5. Subsequent compute RPCs reject with PermissionDenied ("tenant account suspended").
    let fmb_err = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![pinned_digest],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(fmb_err.code(), Code::PermissionDenied);
    assert!(fmb_err.message().contains("tenant account suspended"));

    let gar_err = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key: "deadbeef".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(gar_err.code(), Code::PermissionDenied);
    assert!(gar_err.message().contains("tenant account suspended"));

    let exec_err = acme_exec
        .execute(make_mock_exec_request("commit-susp", "tenant_acme"))
        .await
        .unwrap_err();
    assert_eq!(exec_err.code(), Code::PermissionDenied);
    assert!(exec_err.message().contains("tenant account suspended"));

    // 6. WhoAmI returns Ok(suspended == true), UsageService succeeds, and `shardc doctor --json` diagnoses suspension.
    let who_susp = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who_susp.suspended);

    let admin_usage_resp = admin_usage
        .get_usage(GetUsageRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_usage_resp.tenant_id, "acme");
    let acme_usage_resp = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(acme_usage_resp.tenant_id, "acme");

    let doc_out = cli_env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        doc_out.status.code(),
        Some(1),
        "doctor on suspended tenant must exit 1, stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr),
    );
    let doc_json: serde_json::Value =
        serde_json::from_slice(&doc_out.stdout).expect("parse doctor --json");
    assert_eq!(doc_json["schema_version"], 2);
    assert_eq!(doc_json["ok"], false);
    let auth_check = doc_json["sections"]
        .as_array()
        .expect("sections array")
        .iter()
        .flat_map(|s| s["checks"].as_array().into_iter().flatten())
        .find(|c| c["id"] == "cluster.account")
        .expect("cluster.account check present");
    assert_eq!(auth_check["status"], "fail");
    assert!(
        auth_check["primary"]
            .as_str()
            .is_some_and(|p| p.contains("suspended")),
        "expected suspended primary in cluster.account check: {auth_check}"
    );

    // Complete filler job to free the worker slot.
    w_tx.send(completed_job_msg(filler_aj.job_id, 15))
        .await
        .unwrap();
    match recv_execute_terminal_event(&mut filler_stream, Duration::from_secs(5)).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed for filler job, got {other:?}"),
    }

    // 7. Resume `acme` via CLI -> WhoAmI reports suspended == false and builds succeed immediately.
    let resume_out = cli_env
        .command(
            work_dir.path(),
            &[
                "tenant",
                "resume",
                "--tenant-id",
                "acme",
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
    assert_output_ok(&resume_out, "shardc tenant resume --json");
    let resume_json: serde_json::Value =
        serde_json::from_slice(&resume_out.stdout).expect("parse tenant resume json");
    assert_eq!(resume_json["tenant_id"], "acme");
    assert_eq!(resume_json["suspended"], false);

    let who_resumed = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(!who_resumed.suspended);

    let mut resumed_stream = acme_exec
        .execute(make_mock_exec_request("commit-susp", "tenant_acme"))
        .await
        .unwrap()
        .into_inner();
    let resumed_aj = match tokio::time::timeout(Duration::from_secs(5), w_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob for resumed acme, got {other:?}"),
    };
    w_tx.send(completed_job_msg(resumed_aj.job_id, 20))
        .await
        .unwrap();
    match recv_execute_terminal_event(&mut resumed_stream, Duration::from_secs(5)).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed after resume, got {other:?}"),
    }

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10a_e2e_token_hint_debounced_last_used_and_c_ac_misses() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord_data_dir = TempDir::new().unwrap();
    let auth_db_path = coord_data_dir.path().join("coordinator/auth.db");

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
        create_token(&coord1, AuthRole::Admin, None, &[], None, "m10a-meta-adm");
    let (acme_id, acme_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::starter()),
        "m10a-meta-acme",
    );
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let mut admin_cli =
        TestCoordinator::admin_client(coord1.connect_channel_with_secret(&admin_secret).await);

    // 1. Before acme authenticates: ListTokens returns non-empty token_hint & last_used_unix_secs == None.
    let list_before = admin_cli
        .list_tokens(ListTokensRequest {
            include_revoked: false,
            tenant_id: Some("acme".to_string()),
            role: Some(TokenRole::Tenant as i32),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_before.tokens.len(), 1);
    let rec_before = &list_before.tokens[0];
    assert_eq!(rec_before.token_id, acme_id);
    let acme_plain = acme_secret.as_str();
    let expected_hint = format!(
        "{}••••{}",
        &acme_plain[..12],
        &acme_plain[acme_plain.len() - 4..]
    );
    assert_eq!(rec_before.token_hint, expected_hint);
    assert!(rec_before.token_hint.starts_with("sc_live_"));
    assert!(rec_before.token_hint.contains("••••"));
    assert_eq!(rec_before.last_used_unix_secs, None);

    // 2. Authenticate via WhoAmI + record a C-AC miss + PutCObjectResult + C-AC hit.
    let acme_ch = coord1.connect_channel_with_secret(&acme_secret).await;
    let mut acme_id_cli = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);

    let who = acme_id_cli
        .who_am_i(WhoAmIRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(who.tenant_id, "acme");

    let c_key = blake3::hash(b"m10a-c-ac-miss-key").to_hex().to_string();
    let c_miss = acme_exec
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: c_key.clone(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!c_miss.hit);

    let c_obj_bytes = b"m10a-c-object-bytes".to_vec();
    let c_obj_digest = upload_cas_bytes(&mut acme_cas, &c_obj_bytes, "").await;
    assert!(
        acme_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_key.clone(),
                result: Some(CObjectResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    object_file: Some(OutputFile {
                        rel_path: "m10a.o".to_string(),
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
    let c_hit = acme_exec
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: c_key,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(c_hit.hit);

    // 3. ListTokens immediately reflects pending last_used_unix_secs; GetUsage & CLI report c_ac_misses + c_ac_hits.
    let list_after_use = admin_cli
        .list_tokens(ListTokensRequest {
            include_revoked: false,
            tenant_id: Some("acme".to_string()),
            role: Some(TokenRole::Tenant as i32),
        })
        .await
        .unwrap()
        .into_inner();
    let first_last_used = list_after_use.tokens[0]
        .last_used_unix_secs
        .expect("last_used_unix_secs should be recorded immediately in ListTokens");
    assert!(first_last_used > 0);

    let usage_resp = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    let totals = usage_resp.totals.unwrap();
    assert_eq!(totals.c_ac_misses, 1);
    assert_eq!(totals.c_ac_hits, 1);

    let cli_env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();
    let cli_usage_out = cli_env
        .command(
            work_dir.path(),
            &[
                "usage",
                "--coordinator",
                &coord1.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--auth-token-file",
                acme_token_file.to_str().unwrap(),
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&cli_usage_out, "shardc usage --json (c_ac_misses)");
    let cli_usage_json: serde_json::Value =
        serde_json::from_slice(&cli_usage_out.stdout).expect("parse usage --json");
    assert_eq!(cli_usage_json["totals"]["c_ac_misses"], 1);
    assert_eq!(cli_usage_json["totals"]["c_ac_hits"], 1);

    // 4. Deterministically flush last_used + usage before restart and verify persistence across restart.
    coord1
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .flush_last_used()
        .unwrap();
    coord1.state.usage.flush().unwrap();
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

    let mut admin_cli2 =
        TestCoordinator::admin_client(coord2.connect_channel_with_secret(&admin_secret).await);
    let list_persisted = admin_cli2
        .list_tokens(ListTokensRequest {
            include_revoked: false,
            tenant_id: Some("acme".to_string()),
            role: Some(TokenRole::Tenant as i32),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_persisted.tokens.len(), 1);
    assert_eq!(list_persisted.tokens[0].token_hint, expected_hint);
    assert_eq!(
        list_persisted.tokens[0].last_used_unix_secs,
        Some(first_last_used)
    );

    let mut acme_usage2 =
        TestCoordinator::usage_client(coord2.connect_channel_with_secret(&acme_secret).await);
    let persisted_usage = acme_usage2
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    let persisted_totals = persisted_usage.totals.unwrap();
    assert_eq!(persisted_totals.c_ac_misses, 1);
    assert_eq!(persisted_totals.c_ac_hits, 1);

    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10a_e2e_action_result_persists_orig_compile_ms_across_cache_hits() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.crates_io_fetch = false;
            cfg.coordinator.queue_wait_ms = 2_000;
            cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
        },
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "m10a-ms-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "m10a-ms-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m10a-ms-acme",
    );

    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let worker_id = "w-m10a-compile-ms-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem),
        Some(worker_token_file),
        Some("default".to_string()),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_secret).await);
    let worker_summary = coord.wait_for_worker_ready(&mut admin_exec, worker_id).await;
    let tc = worker_summary.toolchains[0].clone();

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch);

    let src = b"pub fn m10a_compile_ms_probe(x: u64) -> u64 { x.wrapping_mul(3).wrapping_add(1) }\n";
    let src_digest = upload_cas_bytes(&mut acme_cas, src, "").await;
    let req = make_real_rlib_execute_request(&tc, "m10a_compile_ms_probe", src_digest);
    let action_key = compute_action_key(&req);

    // 1. Cold remote compile (Action Cache miss).
    let mut cold_stream = acme_exec
        .execute(req.clone())
        .await
        .unwrap()
        .into_inner();
    let cold_res = match recv_execute_terminal_event(&mut cold_stream, Duration::from_secs(30)).await
    {
        execute_event::Event::Completed(res) => res,
        other => panic!("expected ExecuteEvent::Completed on cold miss, got {other:?}"),
    };
    assert_eq!(cold_res.exit_code, 0);
    assert!(!cold_res.outputs.is_empty());
    assert!(
        cold_res.orig_compile_ms > 0,
        "expected orig_compile_ms > 0 on cold miss, got {}",
        cold_res.orig_compile_ms
    );
    assert!(
        cold_res.orig_worker_speed_score > 0.0 && cold_res.orig_worker_speed_score.is_finite(),
        "expected positive finite orig_worker_speed_score on cold miss, got {}",
        cold_res.orig_worker_speed_score
    );

    // 2. Direct GetActionResult lookup (Action Cache hit) preserves exact orig_compile_ms & speed score.
    let ac_hit = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ac_hit.hit, "expected GetActionResult hit after cold compile");
    let ac_res = ac_hit.result.expect("GetActionResult hit missing result");
    assert_eq!(ac_res.exit_code, 0);
    assert_eq!(ac_res.orig_compile_ms, cold_res.orig_compile_ms);
    assert_eq!(
        ac_res.orig_worker_speed_score,
        cold_res.orig_worker_speed_score
    );

    // 3. Warm Execute (Action Cache hit) also surfaces persisted orig_compile_ms & speed score.
    let mut warm_stream = acme_exec.execute(req).await.unwrap().into_inner();
    let warm_res = match recv_execute_terminal_event(&mut warm_stream, Duration::from_secs(10)).await
    {
        execute_event::Event::Completed(res) => res,
        other => panic!("expected ExecuteEvent::Completed on warm hit, got {other:?}"),
    };
    assert_eq!(warm_res.exit_code, 0);
    assert_eq!(warm_res.orig_compile_ms, cold_res.orig_compile_ms);
    assert_eq!(
        warm_res.orig_worker_speed_score,
        cold_res.orig_worker_speed_score
    );

    worker.shutdown().await;
    coord.shutdown().await;
}
