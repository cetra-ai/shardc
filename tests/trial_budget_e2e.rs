#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{DaemonClient, RemoteDaemonOutcome, run_daemon_with_shutdown};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas, TokenStore};
use shardc::coordinator::usage::UsageStore;
use shardc::coordinator::{
    CoordinatorState, serve_coordinator_on_listener, serve_coordinator_on_listener_with_shutdown,
};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::identity_service_client::IdentityServiceClient;
use shardc::proto::usage_service_client::UsageServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BatchDownloadBlobsRequest, BuildSourceProto, BuildStatusProto, CObjectResult,
    CreateTokenRequest, DownloadBlobRequest, ExecuteCRequest, ExecuteEvent, ExecuteRequest,
    ExecuteShardsRequest, FindMissingBlobsRequest, GetActionResultRequest, GetBuildRequest,
    GetCObjectResultRequest, GetClusterStatusRequest, GetUsageRequest, GlibcVersion, JobCompleted,
    LinkMode, ListBuildsRequest, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION,
    PrepareActionRequest, PutCObjectResultRequest, ReleaseSessionLeaseRequest,
    RenewSessionLeaseRequest, ReportBuildRequest, TokenRole, ToolchainInfo,
    UpdateTenantQuotasRequest, WhoAmIRequest, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const EXPECTED_COMPILE_CAP_MSG: &str =
    "trial_limit_reached:compile_cap: Free trial compile limit (60 min) reached. Upgrade at https://shardc.dev/dashboard";
const EXPECTED_EXPIRED_MSG: &str =
    "trial_limit_reached:expired: 7-day free trial expired. Upgrade at https://shardc.dev/dashboard";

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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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
    coord_task: Option<JoinHandle<anyhow::Result<()>>>,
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
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
        configure(&mut coord_cfg);

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            serve_coordinator_on_listener(listener, server_state).await
        });

        Self {
            _owned_dir: owned_dir,
            coord_url,
            ca_pem,
            state,
            coord_task: Some(coord_task),
        }
    }

    async fn start_https_multitenant_with_shutdown_at_dir(
        data_dir: PathBuf,
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> (Self, oneshot::Sender<()>) {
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
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
        configure(&mut coord_cfg);

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
                let _ = shutdown_rx.await;
            })
            .await
        });

        (
            Self {
                _owned_dir: None,
                coord_url,
                ca_pem,
                state,
                coord_task: Some(coord_task),
            },
            shutdown_tx,
        )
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

    fn telemetry_client(
        channel: CoordinatorChannel,
    ) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        BuildTelemetryServiceClient::new(channel)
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

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    quotas: Option<TenantQuotas>,
    label: &str,
) -> (String, AuthTokenSecret) {
    let store = coord.state.auth_store.as_ref().unwrap();
    if role == AuthRole::Tenant
        && let (Some(tid), Some(q)) = (tenant_id, quotas)
    {
        store.update_tenant_quotas(tid, q).unwrap();
    }
    let created = store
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

async fn recv_assign_job(
    inbound: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    timeout: Duration,
) -> shardc::proto::AssignJob {
    match tokio::time::timeout(timeout, inbound.message())
        .await
        .expect("timed out waiting for AssignJob")
        .expect("worker stream error")
        .expect("worker stream closed")
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob, got {other:?}"),
    }
}

fn assert_trial_compile_cap_error(status: &tonic::Status, rpc_name: &str) {
    assert_eq!(
        status.code(),
        Code::ResourceExhausted,
        "{rpc_name} must fail with ResourceExhausted, got {status:?}"
    );
    assert_eq!(
        status.message(),
        EXPECTED_COMPILE_CAP_MSG,
        "{rpc_name} returned unexpected message: {}",
        status.message()
    );
}

fn assert_trial_expired_error(status: &tonic::Status, rpc_name: &str) {
    assert_eq!(
        status.code(),
        Code::ResourceExhausted,
        "{rpc_name} must fail with ResourceExhausted, got {status:?}"
    );
    assert_eq!(
        status.message(),
        EXPECTED_EXPIRED_MSG,
        "{rpc_name} returned unexpected message: {}",
        status.message()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_active_compile_ms_unions_overlapping_jobs_and_excludes_cache_hits() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 5_000;
            cfg.coordinator.max_queued_jobs_per_tenant = 8;
        },
    )
    .await;

    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t1-worker",
    );
    let (_filler_id, filler_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("filler"),
        &["default"],
        Some(TenantQuotas {
            max_concurrent_jobs: 2,
            ..TenantQuotas::starter()
        }),
        "t1-filler",
    );
    let trial_quotas = TenantQuotas {
        max_concurrent_jobs: 2,
        max_active_compile_ms: Some(60_000),
        trial_expires_at_unix_secs: Some(now_unix_secs() + 86_400),
        ..TenantQuotas::starter()
    };
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(trial_quotas),
        "t1-acme",
    );

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-union", "commit-t1", 2).await;

    let mut filler_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&filler_secret).await);
    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);

    // 1. Saturate both worker slots with filler jobs, then queue `acme` and verify wait-queue
    //    dwell time does NOT accrue active_compile_ms.
    let mut f1_stream = filler_exec
        .execute(make_mock_exec_request("commit-t1", "filler_1"))
        .await
        .unwrap()
        .into_inner();
    let f1 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    let mut f2_stream = filler_exec
        .execute(make_mock_exec_request("commit-t1", "filler_2"))
        .await
        .unwrap()
        .into_inner();
    let f2 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;

    let mut a1_stream = acme_exec
        .execute(make_mock_exec_request("commit-t1", "acme_overlap_1"))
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

    tokio::time::sleep(Duration::from_millis(80)).await;
    let who_queued = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(who_queued.trial_active_compile_ms, 0);
    let usage_queued = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(usage_queued.trial_active_compile_ms, 0);
    assert_eq!(usage_queued.totals.unwrap().active_compile_ms, 0);

    // Release filler slots so `acme` job 1 begins executing.
    let union_started = Instant::now();
    w_tx.send(completed_job_msg(f1.job_id, 10)).await.unwrap();
    w_tx.send(completed_job_msg(f2.job_id, 10)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut f1_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));
    assert!(matches!(
        recv_execute_terminal_event(&mut f2_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let a1 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;

    // 2. Start an overlapping second job for `acme` while job 1 is still active.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let mut a2_stream = acme_exec
        .execute(make_mock_exec_request("commit-t1", "acme_overlap_2"))
        .await
        .unwrap()
        .into_inner();
    let a2 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;

    tokio::time::sleep(Duration::from_millis(150)).await;
    let who_live = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(
        who_live.trial_active_compile_ms >= 100,
        "expected live in-flight active_compile_ms >= 100, got {}",
        who_live.trial_active_compile_ms
    );
    assert!(!who_live.trial_limit_reached);

    // Complete job 1 first, keep job 2 running another 50ms, then complete job 2.
    // Worker-reported duration_ms is 5_000 each (10_000 total) to verify active_compile_ms
    // measures server wall-clock union (~240ms) rather than worker duration_ms sum.
    w_tx.send(completed_job_msg(a1.job_id, 5_000)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut a1_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    tokio::time::sleep(Duration::from_millis(50)).await;
    w_tx.send(completed_job_msg(a2.job_id, 5_000)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut a2_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));
    let union_wall_ms = union_started.elapsed().as_millis() as u64;

    let who_after_union = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    let usage_after_union = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    let totals_after_union = usage_after_union.totals.unwrap();
    assert_eq!(
        who_after_union.trial_active_compile_ms,
        totals_after_union.active_compile_ms
    );
    assert_eq!(
        usage_after_union.trial_active_compile_ms,
        totals_after_union.active_compile_ms
    );
    assert_eq!(totals_after_union.remote_wall_ms, 10_000);
    assert!(
        totals_after_union.active_compile_ms >= 180,
        "expected union active_compile_ms >= 180, got {}",
        totals_after_union.active_compile_ms
    );
    assert!(
        totals_after_union.active_compile_ms <= union_wall_ms + 50,
        "overlapping jobs must be unioned ({} ms <= wall {} + 50 ms)",
        totals_after_union.active_compile_ms,
        union_wall_ms
    );

    // 3. Cold cacheable job populates Action Cache; subsequent Execute & GetActionResult hits
    //    must NOT increment active_compile_ms.
    let mut cacheable_req = make_mock_exec_request("commit-t1", "acme_cache_probe");
    cacheable_req.no_cache = false;

    let mut cold_stream = acme_exec
        .execute(cacheable_req.clone())
        .await
        .unwrap()
        .into_inner();
    let cold_aj = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(15)).await;
    w_tx.send(completed_job_msg(cold_aj.job_id, 15))
        .await
        .unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut cold_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let after_cold_ms = acme_id
        .who_am_i(WhoAmIRequest {})
        .await
        .unwrap()
        .into_inner()
        .trial_active_compile_ms;
    assert!(after_cold_ms >= totals_after_union.active_compile_ms);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut warm_stream = acme_exec
        .execute(cacheable_req.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        recv_execute_terminal_event(&mut warm_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let action_key = shardc::action_key::compute_action_key(&cacheable_req);
    let gar = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(gar.hit);

    let who_after_hits = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    let usage_after_hits = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(who_after_hits.trial_active_compile_ms, after_cold_ms);
    let totals_after_hits = usage_after_hits.totals.unwrap();
    assert_eq!(totals_after_hits.active_compile_ms, after_cold_ms);
    assert!(totals_after_hits.private_ac_hits >= 2);

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_trial_compile_cap_gates_compile_cache_cas_and_allows_status_usage_telemetry() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant_with_config(ca_pem, server_pem, server_key, |_| {})
            .await;

    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t2-worker",
    );
    let trial_quotas = TenantQuotas {
        max_active_compile_ms: Some(50),
        trial_expires_at_unix_secs: Some(now_unix_secs() + 86_400),
        ..TenantQuotas::starter()
    };
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(trial_quotas),
        "t2-acme",
    );

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-cap", "commit-t2", 1).await;

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch.clone());
    let mut acme_telemetry = TestCoordinator::telemetry_client(acme_ch);

    // Seed CAS blob and session lease before hitting the compile cap.
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-trial-cap".to_string(),
        })
        .await
        .unwrap();
    let seed_bytes = b"trial-cap-seed-cas-blob".to_vec();
    let seed_digest = upload_cas_bytes(&mut acme_cas, &seed_bytes, "sess-trial-cap").await;

    // Run 1 job >= 50ms to cross the trial compile cap.
    let mut exec_stream = acme_exec
        .execute(make_mock_exec_request("commit-t2", "cross_cap"))
        .await
        .unwrap()
        .into_inner();
    let aj = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    w_tx.send(completed_job_msg(aj.job_id, 80)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut exec_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let who = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who.trial_limit_reached);
    assert!(who.trial_active_compile_ms >= 50);
    assert_eq!(who.trial_max_active_compile_ms, 50);

    // Verify all 13 gated RPCs reject with exact ResourceExhausted("trial_limit_reached:compile_cap:...").
    let err_execute = acme_exec
        .execute(make_mock_exec_request("commit-t2", "after_cap"))
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_execute, "ExecutionService/Execute");

    let err_execute_shards = acme_exec
        .execute_shards(ExecuteShardsRequest {
            base_request: Some(make_mock_exec_request("commit-t2", "after_cap_shards")),
            max_remote_shards: 2,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_execute_shards, "ExecutionService/ExecuteShards");

    let err_execute_c = acme_exec
        .execute_c(ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: seed_digest.clone(),
            preprocessed_size_bytes: seed_bytes.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "t2.o".to_string(),
            no_cache: true,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_execute_c, "ExecutionService/ExecuteC");

    let err_prepare = acme_exec
        .prepare_action(PrepareActionRequest {
            action_key: "trial-cap-ak".to_string(),
            digests: vec![seed_digest.clone()],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_prepare, "ExecutionService/PrepareAction");

    let err_gar = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key: "trial-cap-ak".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_gar, "ExecutionService/GetActionResult");

    let c_key = blake3::hash(b"trial-cap-c-key").to_hex().to_string();
    let err_get_c = acme_exec
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: c_key.clone(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_get_c, "ExecutionService/GetCObjectResult");

    let err_put_c = acme_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: c_key,
            result: Some(CObjectResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                object_file: Some(OutputFile {
                    rel_path: "t2.o".to_string(),
                    digest: seed_digest.clone(),
                    size_bytes: seed_bytes.len() as u64,
                    is_executable: false,
                }),
            }),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_put_c, "ExecutionService/PutCObjectResult");

    let err_fmb = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![seed_digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_fmb, "CasService/FindMissingBlobs");

    let new_blob = b"after-cap-upload-attempt".to_vec();
    let new_digest = blake3::hash(&new_blob).to_hex().to_string();
    let err_upload = acme_cas
        .upload_blob(tokio_stream::iter(
            encode_blob_chunks(&new_digest, &new_blob).unwrap(),
        ))
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_upload, "CasService/UploadBlob");

    let err_download = acme_cas
        .download_blob(DownloadBlobRequest {
            digest: seed_digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_download, "CasService/DownloadBlob");

    let err_batch_upload = acme_cas
        .batch_upload_blobs(tokio_stream::iter(
            encode_blob_chunks(&new_digest, &new_blob).unwrap(),
        ))
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_batch_upload, "CasService/BatchUploadBlobs");

    let err_batch_download = acme_cas
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests: vec![seed_digest],
            preferred_zstd_level: 0,
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_batch_download, "CasService/BatchDownloadBlobs");

    let err_renew = acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-trial-cap".to_string(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_renew, "CasService/RenewSessionLease");

    // Verify all 7 permitted RPCs succeed while trial_limit_reached == true.
    let cluster = acme_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cluster.workers.len(), 1);

    acme_cas
        .release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-trial-cap".to_string(),
        })
        .await
        .unwrap();

    let who_open = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who_open.trial_limit_reached);

    let usage_open = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(usage_open.trial_limit_reached);
    assert!(usage_open.trial_active_compile_ms >= 50);

    let report_resp = acme_telemetry
        .report_build(ReportBuildRequest {
            repo: "acme/trial-repo".to_string(),
            branch: "main".to_string(),
            commit_sha: "0123456789abcdef".to_string(),
            command: "cargo build".to_string(),
            source: BuildSourceProto::BuildSourceLaptop as i32,
            status: BuildStatusProto::BuildStatusPassed as i32,
            started_at_unix_ms: 1_700_000_000_000,
            wall_ms: 120,
            estimated_local_ms: 400,
            cache_hits: 0,
            total_crates: 1,
            thin_target_bytes_skipped: 0,
            peak_cores: 1,
            spans: Vec::new(),
            offload_category_counts: Default::default(),
            fallback_reason_counts: Default::default(),
            client_version: String::new(),
            build_script_summary: None,
            build_script_events: Vec::new(),
            dtlto_summary: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!report_resp.build_id.is_empty());

    let list_resp = acme_telemetry
        .list_builds(ListBuildsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(list_resp.builds.iter().any(|b| b.build_id == report_resp.build_id));

    let get_resp = acme_telemetry
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: report_resp.build_id,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(get_resp.summary.unwrap().repo, "acme/trial-repo");

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_trial_expiry_deadline_rejects_with_expired_reason() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant_with_config(ca_pem, server_pem, server_key, |_| {})
            .await;

    let past_deadline = 1_000_000_000u64;
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas {
            max_active_compile_ms: Some(3_600_000),
            trial_expires_at_unix_secs: Some(past_deadline),
            ..TenantQuotas::starter()
        }),
        "t3-acme",
    );

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);

    let who = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who.trial_limit_reached);
    assert_eq!(who.trial_active_compile_ms, 0);
    assert_eq!(who.trial_max_active_compile_ms, 3_600_000);
    assert_eq!(who.trial_expires_at_unix_secs, past_deadline);

    let usage = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(usage.trial_limit_reached);
    assert_eq!(usage.trial_expires_at_unix_secs, past_deadline);

    let err_exec = acme_exec
        .execute(make_mock_exec_request("commit-t3", "expired_exec"))
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_exec, "ExecutionService/Execute");

    let err_shards = acme_exec
        .execute_shards(ExecuteShardsRequest {
            base_request: Some(make_mock_exec_request("commit-t3", "expired_shards")),
            max_remote_shards: 2,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_shards, "ExecutionService/ExecuteShards");

    let err_exec_c = acme_exec
        .execute_c(ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: blake3::hash(b"expired").to_hex().to_string(),
            preprocessed_size_bytes: 7,
            inline_preprocessed: None,
            output_rel_path: "exp.o".to_string(),
            no_cache: true,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_exec_c, "ExecutionService/ExecuteC");

    let err_prepare = acme_exec
        .prepare_action(PrepareActionRequest {
            action_key: "expired-ak".to_string(),
            digests: Vec::new(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_prepare, "ExecutionService/PrepareAction");

    let err_gar = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key: "expired-ak".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_gar, "ExecutionService/GetActionResult");

    let err_fmb = acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![blake3::hash(b"expired").to_hex().to_string()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_fmb, "CasService/FindMissingBlobs");

    let err_dl = acme_cas
        .download_blob(DownloadBlobRequest {
            digest: blake3::hash(b"expired").to_hex().to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap_err();
    assert_trial_expired_error(&err_dl, "CasService/DownloadBlob");

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_update_tenant_quotas_preserves_trial_ms_and_paid_upgrade_clears_caps() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant_with_config(ca_pem, server_pem, server_key, |_| {})
            .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "t4-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t4-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas {
            max_active_compile_ms: Some(50),
            trial_expires_at_unix_secs: Some(now_unix_secs() + 86_400),
            ..TenantQuotas::starter()
        }),
        "t4-acme",
    );

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-upgrade", "commit-t4", 1).await;

    let mut admin_cli =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_secret).await);
    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_exec = TestCoordinator::exec_client(acme_ch.clone());
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_id = TestCoordinator::identity_client(acme_ch.clone());
    let mut acme_usage = TestCoordinator::usage_client(acme_ch);

    // 1. Burn >= 50ms on trial so compile cap triggers.
    let mut s1 = acme_exec
        .execute(make_mock_exec_request("commit-t4", "burn_trial"))
        .await
        .unwrap()
        .into_inner();
    let aj1 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    w_tx.send(completed_job_msg(aj1.job_id, 80)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut s1, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let who_capped = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who_capped.trial_limit_reached);
    let burned_ms = who_capped.trial_active_compile_ms;
    assert!(burned_ms >= 50);

    let err_before_upgrade = acme_exec
        .execute(make_mock_exec_request("commit-t4", "blocked_before_upgrade"))
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_before_upgrade, "ExecutionService/Execute");

    // 2. Extend trial cap via UpdateTenantQuotas -> trial_active_compile_ms must NOT reset to 0.
    let raised_trial = TenantQuotas {
        max_active_compile_ms: Some(10_000),
        trial_expires_at_unix_secs: Some(now_unix_secs() + 172_800),
        ..TenantQuotas::starter()
    };
    admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(raised_trial.to_proto()),
        })
        .await
        .unwrap();

    let who_raised = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(!who_raised.trial_limit_reached);
    assert_eq!(who_raised.trial_active_compile_ms, burned_ms);
    assert_eq!(who_raised.trial_max_active_compile_ms, 10_000);

    // 3. Upgrade `acme` to paid Pro plan (clears trial caps) -> trial_active_compile_ms remains
    //    preserved monotonically, trial_limit_reached == false, and RPCs work again.
    let paid_pro = TenantQuotas::pro();
    let up_resp = admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(paid_pro.to_proto()),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(up_resp.updated_active_tokens, 1);
    assert_eq!(up_resp.quotas, Some(paid_pro.to_proto()));

    let who_paid = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(!who_paid.trial_limit_reached);
    assert_eq!(who_paid.trial_active_compile_ms, burned_ms);
    assert_eq!(who_paid.trial_max_active_compile_ms, 0);
    assert_eq!(who_paid.trial_expires_at_unix_secs, 0);
    assert_eq!(who_paid.quotas, Some(paid_pro.to_proto()));

    acme_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![blake3::hash(b"paid-probe").to_hex().to_string()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap();

    // Running a paid job increases usage.active_compile_ms without mutating trial_active_compile_ms.
    let mut s2 = acme_exec
        .execute(make_mock_exec_request("commit-t4", "paid_job"))
        .await
        .unwrap()
        .into_inner();
    let aj2 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    w_tx.send(completed_job_msg(aj2.job_id, 50)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut s2, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let who_after_paid = acme_id.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(who_after_paid.trial_active_compile_ms, burned_ms);
    let usage_after_paid = acme_usage
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(!usage_after_paid.trial_limit_reached);
    assert_eq!(usage_after_paid.trial_active_compile_ms, burned_ms);
    assert!(
        usage_after_paid.totals.unwrap().active_compile_ms > burned_ms,
        "paid job must still increment usage.totals.active_compile_ms"
    );

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_create_token_inherits_or_cannot_bypass_authoritative_trial_policy() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant_with_config(ca_pem, server_pem, server_key, |_| {})
            .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "t5-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t5-worker",
    );

    let mut admin_cli =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_secret).await);

    // 1. Seed authoritative trial policy on `acme` before creating any tokens.
    let exp = now_unix_secs() + 86_400;
    let trial_quotas = TenantQuotas {
        max_active_compile_ms: Some(50),
        trial_expires_at_unix_secs: Some(exp),
        ..TenantQuotas::starter()
    };
    admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(trial_quotas.to_proto()),
        })
        .await
        .unwrap();

    // 2. Create Token A with quotas=None -> inherits authoritative trial quotas.
    let tok_a_resp = admin_cli
        .create_token(CreateTokenRequest {
            role: TokenRole::Tenant as i32,
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "t5-inherited".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        tok_a_resp.record.as_ref().unwrap().quotas,
        Some(trial_quotas.to_proto())
    );
    let secret_a = AuthTokenSecret::new(tok_a_resp.plaintext_token).unwrap();

    // 3. Create Token B explicitly requesting uncapped Pro quotas -> tenant_policies must remain
    //    authoritative on WhoAmI, GetUsage, and admission enforcement.
    let tok_b_resp = admin_cli
        .create_token(CreateTokenRequest {
            role: TokenRole::Tenant as i32,
            tenant_id: "acme".to_string(),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::pro().to_proto()),
            expires_at_unix_secs: None,
            label: "t5-attempted-bypass".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    let secret_b = AuthTokenSecret::new(tok_b_resp.plaintext_token).unwrap();

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-auth", "commit-t5", 1).await;

    let ch_a = coord.connect_channel_with_secret(&secret_a).await;
    let mut exec_a = TestCoordinator::exec_client(ch_a);

    let ch_b = coord.connect_channel_with_secret(&secret_b).await;
    let mut exec_b = TestCoordinator::exec_client(ch_b.clone());
    let mut cas_b = TestCoordinator::cas_client(ch_b.clone());
    let mut id_b = TestCoordinator::identity_client(ch_b.clone());
    let mut usage_b = TestCoordinator::usage_client(ch_b);

    let who_b_before = id_b.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert_eq!(who_b_before.quotas, Some(trial_quotas.to_proto()));
    assert_eq!(who_b_before.trial_max_active_compile_ms, 50);
    assert!(!who_b_before.trial_limit_reached);

    // Exhaust trial cap using Token A.
    let mut s_a = exec_a
        .execute(make_mock_exec_request("commit-t5", "exhaust_via_a"))
        .await
        .unwrap()
        .into_inner();
    let aj = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    w_tx.send(completed_job_msg(aj.job_id, 80)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut s_a, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    // Token B must immediately see trial_limit_reached == true and be rejected on gated RPCs.
    let who_b_after = id_b.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(who_b_after.trial_limit_reached);
    assert!(who_b_after.trial_active_compile_ms >= 50);

    let usage_b_after = usage_b
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(usage_b_after.trial_limit_reached);
    assert_eq!(usage_b_after.quotas, Some(trial_quotas.to_proto()));

    let err_b_exec = exec_b
        .execute(make_mock_exec_request("commit-t5", "bypass_exec"))
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_b_exec, "Token B ExecutionService/Execute");

    let err_b_cas = cas_b
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![blake3::hash(b"bypass").to_hex().to_string()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_trial_compile_cap_error(&err_b_cas, "Token B CasService/FindMissingBlobs");

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_graceful_shutdown_flushes_trial_active_compile_ms_across_restart() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord_data_dir = TempDir::new().unwrap();
    let auth_db_path = coord_data_dir.path().join("coordinator/auth.db");

    let (mut coord1, shutdown_tx) = TestCoordinator::start_https_multitenant_with_shutdown_at_dir(
        coord_data_dir.path().to_path_buf(),
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.auth_db_path = Some(auth_db_path.clone());
        },
    )
    .await;

    let (_wrk_id, worker_secret) = create_token(
        &coord1,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t6-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord1,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas {
            max_active_compile_ms: Some(60_000),
            trial_expires_at_unix_secs: Some(now_unix_secs() + 86_400),
            ..TenantQuotas::starter()
        }),
        "t6-acme",
    );

    let (_w_tx, mut w_in) =
        connect_mock_worker(&coord1, &worker_secret, "w-trial-shutdown", "commit-t6", 1).await;
    let mut acme_exec1 =
        TestCoordinator::exec_client(coord1.connect_channel_with_secret(&acme_secret).await);

    // Start an active job and leave it in-flight on the connected worker across graceful shutdown.
    let mut inflight_stream = acme_exec1
        .execute(make_mock_exec_request("commit-t6", "inflight_shutdown"))
        .await
        .unwrap()
        .into_inner();
    let _aj = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;

    tokio::time::sleep(Duration::from_millis(80)).await;

    let usage_db_path = coord_data_dir.path().join("coordinator/usage.db");

    // Trigger graceful shutdown (NOT task.abort()) and assert clean server exit with worker connected.
    let coord1_task = coord1.coord_task.take().expect("coord1 task present");
    shutdown_tx.send(()).unwrap();
    let serve_res = tokio::time::timeout(Duration::from_secs(5), coord1_task)
        .await
        .expect("coordinator graceful shutdown hung with connected worker")
        .expect("coordinator server task panicked");
    serve_res.expect("coordinator graceful shutdown returned error");

    // Before dropping `coord1` (whose Drop also flushes stores), verify
    // `serve_coordinator_on_listener_with_shutdown` itself durably flushed both SQLite DBs.
    {
        let auth_reopened = TokenStore::open(&auth_db_path).unwrap();
        let persisted_trial_ms = auth_reopened
            .get_tenant_policy("acme")
            .unwrap()
            .trial_active_compile_ms;
        assert!(
            persisted_trial_ms >= 60,
            "expected graceful shutdown to flush trial_active_compile_ms >= 60 before Drop, got {persisted_trial_ms}"
        );

        let usage_reopened = UsageStore::open(&usage_db_path).unwrap();
        let (totals_reopened, _) = usage_reopened.query_usage("acme", None, None, 24).unwrap();
        assert!(
            totals_reopened.active_compile_ms >= 60,
            "expected graceful shutdown to flush usage active_compile_ms >= 60 before Drop, got {}",
            totals_reopened.active_compile_ms
        );
    }

    match recv_execute_terminal_event(&mut inflight_stream, Duration::from_secs(3)).await {
        execute_event::Event::UnavailableReason(reason) => {
            assert!(
                reason.contains("shutting down"),
                "unexpected shutdown reason: {reason}"
            );
        }
        other => panic!("expected UnavailableReason on shutdown, got {other:?}"),
    }
    drop(w_in);
    drop(acme_exec1);
    drop(coord1);

    // Reopen a fresh Coordinator on the same auth.db and usage.db and verify persisted counters.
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

    let ch2 = coord2.connect_channel_with_secret(&acme_secret).await;
    let mut acme_id2 = TestCoordinator::identity_client(ch2.clone());
    let mut acme_usage2 = TestCoordinator::usage_client(ch2);

    let who2 = acme_id2.who_am_i(WhoAmIRequest {}).await.unwrap().into_inner();
    assert!(
        who2.trial_active_compile_ms >= 60,
        "expected persisted trial_active_compile_ms >= 60 across restart, got {}",
        who2.trial_active_compile_ms
    );
    assert_eq!(who2.trial_max_active_compile_ms, 60_000);
    assert!(!who2.trial_limit_reached);

    let usage2 = acme_usage2
        .get_usage(GetUsageRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(usage2.trial_active_compile_ms, who2.trial_active_compile_ms);
    assert_eq!(
        usage2.totals.unwrap().active_compile_ms,
        who2.trial_active_compile_ms
    );

    coord2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_wait_queue_recheck_cancels_waiters_when_trial_cap_crossed() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 30_000;
            cfg.coordinator.max_queued_jobs_per_tenant = 8;
        },
    )
    .await;

    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t7-worker",
    );
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas {
            max_concurrent_jobs: 1,
            max_active_compile_ms: Some(400),
            trial_expires_at_unix_secs: Some(now_unix_secs() + 86_400),
            ..TenantQuotas::starter()
        }),
        "t7-acme",
    );

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-queue", "commit-t7", 1).await;

    let mut acme_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&acme_secret).await);

    // 1. Start job 1 occupying the tenant's single slot.
    let mut s1 = acme_exec
        .execute(make_mock_exec_request("commit-t7", "job_1"))
        .await
        .unwrap()
        .into_inner();
    let aj1 = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;

    // 2. Queue two sibling jobs for `acme` while job 1 is still running.
    let mut w_stream_1 = acme_exec
        .execute(make_mock_exec_request("commit-t7", "waiter_1"))
        .await
        .unwrap()
        .into_inner();
    let mut w_stream_2 = acme_exec
        .execute(make_mock_exec_request("commit-t7", "waiter_2"))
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
        < 2
    {
        assert!(Instant::now() < q_deadline, "waiters did not enter wait queue");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. Wait deterministically until job 1 exceeds the 400ms trial cap, then complete it.
    let cap_deadline = Instant::now() + Duration::from_secs(5);
    while coord.state.live_in_flight_active_compile_ms("acme") < 420 {
        assert!(
            Instant::now() < cap_deadline,
            "timed out waiting for in-flight job 1 to cross 420ms (currently {}ms)",
            coord.state.live_in_flight_active_compile_ms("acme")
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    w_tx.send(completed_job_msg(aj1.job_id, 420)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut s1, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    // 4. Both woken and canceled queued waiters must terminate immediately with
    //    ResourceExhausted("trial_limit_reached:..."), NOT PermissionDenied("suspended").
    for (idx, stream) in [(1, &mut w_stream_1), (2, &mut w_stream_2)] {
        let status = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match stream.message().await {
                    Ok(Some(ev)) => match ev.event {
                        Some(execute_event::Event::AcceptedJobId(_))
                        | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
                        other => {
                            panic!("expected ResourceExhausted for waiter {idx}, got {other:?}")
                        }
                    },
                    Ok(None) => panic!("waiter {idx} stream closed without error"),
                    Err(status) => return status,
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("waiter {idx} did not cancel promptly"));
        assert_trial_compile_cap_error(&status, &format!("queued waiter {idx}"));
    }

    // Worker must not have received any AssignJob for the canceled waiters.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), w_in.message())
            .await
            .is_err(),
        "canceled waiters must never be assigned to worker"
    );

    drop(w_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_daemon_uds_trial_notice_and_cli_status_doctor() {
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
        create_token(&coord, AuthRole::Admin, None, &[], None, "t8-admin");
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t8-worker",
    );
    let active_quotas = TenantQuotas {
        max_active_compile_ms: Some(3_600_000),
        trial_expires_at_unix_secs: Some(now_unix_secs() + 5 * 86_400),
        ..TenantQuotas::starter()
    };
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(active_quotas),
        "t8-acme",
    );
    let acme_token_file =
        write_auth_token_file(&sec_dir.path().join("acme.token"), acme_secret.as_str());

    let cli_env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();

    // 1. Login and check active trial output in `shardc login`, `shardc status`, and `shardc doctor`.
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
            ],
            &format!("{}\n", acme_secret.as_str()),
        )
        .await;
    assert_output_ok(&login_out, "shardc login (active trial)");
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    assert!(
        login_stdout.contains("Trial:") && login_stdout.contains("60.0 min used"),
        "expected active trial line in login stdout:\n{login_stdout}"
    );

    let status_active_out = cli_env
        .command(work_dir.path(), &["status"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&status_active_out, "shardc status (active trial)");
    let status_active_stdout = String::from_utf8_lossy(&status_active_out.stdout);
    assert!(
        status_active_stdout.contains("Trial:")
            && status_active_stdout.contains("60.0 min used")
            && status_active_stdout.contains("d left"),
        "expected active trial line in status stdout:\n{status_active_stdout}"
    );

    let find_check = |json: &serde_json::Value, id: &str| -> serde_json::Value {
        json["sections"]
            .as_array()
            .expect("sections array")
            .iter()
            .flat_map(|s| s["checks"].as_array().into_iter().flatten())
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id} in {json}"))
            .clone()
    };

    let doc_active_out = cli_env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&doc_active_out, "shardc doctor --json (active trial)");
    let doc_active_json: serde_json::Value =
        serde_json::from_slice(&doc_active_out.stdout).expect("parse active doctor --json");
    assert_eq!(doc_active_json["schema_version"], 2);
    assert_eq!(doc_active_json["ok"], true);
    let active_auth_check = find_check(&doc_active_json, "cluster.account");
    assert_eq!(active_auth_check["status"], "pass");
    assert!(
        active_auth_check["meta"]
            .as_str()
            .is_some_and(|m| m.contains("trial=") && m.contains("60.0 min used")),
        "expected trial meta in cluster.account check: {active_auth_check}"
    );

    // 2. Lower cap to 20ms and burn >= 30ms via mock worker so trial_limit_reached becomes true.
    let mut admin_cli =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_secret).await);
    admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(
                TenantQuotas {
                    max_active_compile_ms: Some(20),
                    trial_expires_at_unix_secs: Some(now_unix_secs() + 5 * 86_400),
                    ..TenantQuotas::starter()
                }
                .to_proto(),
            ),
        })
        .await
        .unwrap();

    let (w_tx, mut w_in) =
        connect_mock_worker(&coord, &worker_secret, "w-trial-daemon", "commit-t8", 1).await;
    let mut acme_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&acme_secret).await);
    let mut s_burn = acme_exec
        .execute(make_mock_exec_request("commit-t8", "burn_for_daemon"))
        .await
        .unwrap()
        .into_inner();
    let aj = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    w_tx.send(completed_job_msg(aj.job_id, 40)).await.unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut s_burn, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    // 3. Start an isolated local `shardc` daemon pointed at the trial-limited Coordinator and
    //    issue two back-to-back UDS remote requests.
    let daemon_dir = TempDir::new().unwrap();
    let socket_path = daemon_dir.path().join("trial-notice.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(daemon_dir.path().join("data")),
        ..Config::default()
    };
    daemon_cfg.client.coordinator_url = coord.coord_url.clone();
    daemon_cfg.client.tls_ca_cert = Some(ca_pem.clone());
    daemon_cfg.client.auth_token_file = Some(acme_token_file);

    let (daemon_sd_tx, daemon_sd_rx) = oneshot::channel::<()>();
    let daemon_sock_for_task = socket_path.clone();
    let daemon_task = tokio::spawn(async move {
        run_daemon_with_shutdown(
            &daemon_cfg,
            daemon_sock_for_task,
            Duration::from_secs(30),
            daemon_sd_rx,
        )
        .await
    });

    let sock_deadline = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&socket_path).await.is_err() {
        assert!(Instant::now() < sock_deadline, "daemon UDS socket did not come up");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let daemon_client = DaemonClient::for_socket(&socket_path);
    let remote_req = make_mock_exec_request("commit-t8", "uds_trial_req");
    let empty_inputs = HashMap::new();

    // First UDS call: returns Fallback with user_notice.is_some() and disable_shardable_fallback == true.
    let outcome1 = daemon_client
        .execute_remote(&coord.coord_url, &remote_req, &empty_inputs, false)
        .await
        .unwrap();
    match outcome1 {
        RemoteDaemonOutcome::Fallback {
            reason,
            user_notice,
            disable_shardable_fallback,
            ..
        } => {
            assert!(
                disable_shardable_fallback,
                "first trial fallback must set disable_shardable_fallback = true"
            );
            let notice = user_notice.expect("first trial fallback must include user_notice");
            assert!(
                notice.contains("Free trial compile limit")
                    && notice.contains("https://shardc.dev/dashboard")
                    && notice.contains("falling back to local compilation"),
                "unexpected trial notice: {notice} (reason={reason})"
            );
        }
        other => panic!("expected Fallback on first UDS request, got {other:?}"),
    }

    // Second UDS call within 30s cooldown: returns Fallback with user_notice.is_none() and
    // disable_shardable_fallback == true.
    let outcome2 = daemon_client
        .execute_remote(&coord.coord_url, &remote_req, &empty_inputs, false)
        .await
        .unwrap();
    match outcome2 {
        RemoteDaemonOutcome::Fallback {
            user_notice,
            disable_shardable_fallback,
            ..
        } => {
            assert!(
                disable_shardable_fallback,
                "cooldown trial fallback must keep disable_shardable_fallback = true"
            );
            assert!(
                user_notice.is_none(),
                "expected user_notice == None during 30s cooldown, got {user_notice:?}"
            );
        }
        other => panic!("expected Fallback on second UDS request, got {other:?}"),
    }

    let _ = daemon_sd_tx.send(());
    let _ = daemon_client.shutdown().await;
    daemon_task.await.unwrap().unwrap();

    // 4. Verify `shardc status` and `shardc doctor --json` report trial limit reached.
    let status_limit_out = cli_env
        .command(work_dir.path(), &["status"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&status_limit_out, "shardc status (trial limit reached)");
    let status_limit_stdout = String::from_utf8_lossy(&status_limit_out.stdout);
    assert!(
        status_limit_stdout
            .contains("Trial:        TRIAL LIMIT REACHED — upgrade at https://shardc.dev/dashboard"),
        "expected TRIAL LIMIT REACHED line in status stdout:\n{status_limit_stdout}"
    );

    let doc_limit_out = cli_env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        doc_limit_out.status.code(),
        Some(1),
        "doctor when trial limit reached must exit 1, stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_limit_out.stdout),
        String::from_utf8_lossy(&doc_limit_out.stderr),
    );
    let doc_limit_json: serde_json::Value =
        serde_json::from_slice(&doc_limit_out.stdout).expect("parse limit-reached doctor --json");
    assert_eq!(doc_limit_json["schema_version"], 2);
    assert_eq!(doc_limit_json["ok"], false);
    let limit_auth_check = find_check(&doc_limit_json, "cluster.account");
    assert_eq!(limit_auth_check["status"], "fail");
    assert!(
        limit_auth_check["primary"]
            .as_str()
            .is_some_and(|p| p.contains("free trial limit reached"))
            && limit_auth_check["meta"]
                .as_str()
                .is_some_and(|m| m.contains("https://shardc.dev/dashboard")),
        "expected trial limit reached primary+meta in cluster.account: {limit_auth_check}"
    );
    let cas_check = find_check(&doc_limit_json, "cluster.cache");
    assert_eq!(cas_check["status"], "skip");
    let cluster_clippy_check = find_check(&doc_limit_json, "cluster.clippy");
    assert_eq!(cluster_clippy_check["status"], "skip");
    let cluster_section = doc_limit_json["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "cluster")
        .expect("cluster section present");
    assert!(
        cluster_section["collapsed_skips"].is_object(),
        "expected collapsed_skips on cluster section when trial limit reached: {cluster_section}"
    );

    drop(w_tx);
    coord.shutdown().await;
}
