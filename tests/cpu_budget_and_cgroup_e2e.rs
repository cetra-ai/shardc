use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, ExecuteEvent, ExecuteRequest, GlibcVersion, JobCompleted,
    JobSlotsRequest, LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ToolchainInfo,
    WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::process::Output;
#[cfg(target_os = "linux")]
use std::sync::Mutex as StdMutex;

#[cfg(target_os = "linux")]
use shardc::cas::{decompress_chunk, encode_blob_chunks};
#[cfg(target_os = "linux")]
use shardc::client::daemon::{DaemonClient, DaemonRequest};
#[cfg(target_os = "linux")]
use shardc::client::trace::TraceRecord;
#[cfg(target_os = "linux")]
use shardc::config::CGROUP_CPU_MODE_REQUIRED;
#[cfg(target_os = "linux")]
use shardc::proto::cas_service_client::CasServiceClient;
#[cfg(target_os = "linux")]
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
#[cfg(target_os = "linux")]
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
#[cfg(target_os = "linux")]
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    CoordinatorToWorker, DownloadBlobRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetClusterStatusRequest, InputFile, InputKind, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobLiveAck, UploadBlobResponse, WorkerSummary,
};
#[cfg(target_os = "linux")]
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
#[cfg(target_os = "linux")]
use shardc::worker::bwrap::probe_bwrap_sandbox;
#[cfg(target_os = "linux")]
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
#[cfg(target_os = "linux")]
use shardc::worker::toolchain::detect_glibc_version;
#[cfg(target_os = "linux")]
use tokio::process::Command;
#[cfg(target_os = "linux")]
use tokio::sync::{Mutex, oneshot};
#[cfg(target_os = "linux")]
use tonic::metadata::MetadataValue;
#[cfg(target_os = "linux")]
use tonic::transport::server::TcpIncoming;
#[cfg(target_os = "linux")]
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig};
#[cfg(target_os = "linux")]
use tonic::{Request, Response, Status, Streaming};
#[cfg(target_os = "linux")]
use walkdir::WalkDir;

#[cfg(target_os = "linux")]
const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

#[cfg(target_os = "linux")]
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
    "SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB",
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
    "SHARDC_WORKER_CGROUP_CPU_MODE",
    "SHARDC_WORKER_CGROUP_ROOT",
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

    #[cfg(target_os = "linux")]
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

    #[cfg(target_os = "linux")]
    async fn wait_for_worker_matching(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
        predicate: impl Fn(&WorkerSummary) -> bool,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && predicate(w)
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

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    quotas: Option<TenantQuotas>,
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
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap()
        .plaintext_token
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
    is_workspace_crate: bool,
    source_bytes: u64,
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
        source_bytes,
        is_workspace_crate,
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
    cpu_cores: u32,
    max_concurrent_jobs: u32,
    sandbox_mode: &str,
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
            cpu_cores,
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

async fn recv_assign_job(
    inbound: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    timeout: Duration,
) -> AssignJob {
    let msg = tokio::time::timeout(timeout, inbound.message())
        .await
        .expect("timed out waiting for AssignJob")
        .expect("worker session returned error")
        .expect("worker session ended unexpectedly")
        .msg;
    match msg {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob, got {other:?}"),
    }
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
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cpu_budget_multi_tenant_cap_reclaim_and_boost_grants() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.max_cpu_slots_per_job = 4;
            cfg.coordinator.queue_wait_ms = 10_000;
            cfg.coordinator.max_queued_jobs_per_tenant = 8;
            cfg.coordinator.max_estimated_duration_ms = 60_000;
            cfg.coordinator.require_sandboxed_workers = Some(true);
        },
    )
    .await;

    let tenant_a_quotas = TenantQuotas {
        fair_share_weight: 1,
        max_concurrent_jobs: 4,
        max_private_cas_bytes: 1024 * 1024,
        max_session_pin_bytes: 1024 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };
    let tenant_b_quotas = TenantQuotas {
        fair_share_weight: 1,
        max_concurrent_jobs: 1,
        max_private_cas_bytes: 1024 * 1024,
        max_session_pin_bytes: 1024 * 1024,
        max_active_compile_ms: None,
        trial_expires_at_unix_secs: None,
    };

    let tenant_a_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        Some(tenant_a_quotas),
        "cpu-budget-tenant-a",
    );
    let tenant_b_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        Some(tenant_b_quotas),
        "cpu-budget-tenant-b",
    );
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "cpu-budget-worker",
    );

    let (w_tx, mut w_in) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-cpu-budget-mock",
        "commit-cpu-budget",
        16,
        16,
        SANDBOX_MODE_LINUX_NS,
    )
    .await;

    let mut tenant_a_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut tenant_b_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_secret).await);

    // 1. Tenant A (cap = 4) submits heavy crate a1 -> cpu_slots == 4, tenant_active == 4.
    let mut a1_stream = tenant_a_exec
        .execute(make_mock_exec_request(
            "commit-cpu-budget",
            "a1_heavy",
            5_000,
            true,
            128 * 1024,
        ))
        .await
        .unwrap()
        .into_inner();
    let a1_assign = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    assert_eq!(a1_assign.cpu_slots, 4);
    assert_eq!(coord.state.tenant_active_job_count("tenant-a"), 4);

    // 2. Tenant A submits 2nd light job a2 -> queues because tenant-a is at 4/4.
    let mut a2_stream = tenant_a_exec
        .execute(make_mock_exec_request(
            "commit-cpu-budget",
            "a2_light",
            100,
            false,
            1024,
        ))
        .await
        .unwrap()
        .into_inner();
    let deadline = Instant::now() + Duration::from_secs(3);
    while coord
        .state
        .metrics_snapshot()
        .tenant_queued_jobs
        .get("tenant-a")
        .copied()
        .unwrap_or(0)
        < 1
    {
        assert!(Instant::now() < deadline, "job a2 did not enter wait queue");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(120), w_in.message())
            .await
            .is_err(),
        "a2 must stay queued while tenant-a is at 4/4"
    );

    // 3. Mock worker releases 3 slots on a1 -> tenant_active drops to 1 and queued light job a2
    //    immediately dispatches (cpu_slots == 1, tenant_active == 2).
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::JobSlotsReleased(
            shardc::proto::JobSlotsReleased {
                job_id: a1_assign.job_id.clone(),
                released_slots: 3,
            },
        )),
    })
    .await
    .unwrap();
    let a2_assign = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    assert_eq!(a2_assign.cpu_slots, 1);
    assert!(
        a2_assign
            .request
            .as_ref()
            .unwrap()
            .normalized_args
            .iter()
            .any(|a| a == "a2_light"),
        "expected queued job a2_light, got {:?}",
        a2_assign.request
    );
    assert_eq!(coord.state.tenant_active_job_count("tenant-a"), 2);

    // 4. Mock worker sends JobSlotsRequest(desired_extra_slots: 4) for a1 -> receives
    //    JobSlotsGrant(granted_extra_slots: 2) clamped by Tenant A's remaining cap (4 - 2 = 2),
    //    bringing tenant_active("tenant-a") to 4/4 without exceeding cap.
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::JobSlotsRequest(
            JobSlotsRequest {
                job_id: a1_assign.job_id.clone(),
                desired_extra_slots: 4,
            },
        )),
    })
    .await
    .unwrap();
    let grant_msg = tokio::time::timeout(Duration::from_secs(5), w_in.message())
        .await
        .expect("timed out waiting for JobSlotsGrant")
        .unwrap()
        .unwrap()
        .msg;
    match grant_msg {
        Some(coordinator_to_worker::Msg::JobSlotsGrant(grant)) => {
            assert_eq!(grant.job_id, a1_assign.job_id);
            assert_eq!(grant.granted_extra_slots, 2);
        }
        other => panic!("expected JobSlotsGrant, got {other:?}"),
    }
    assert_eq!(coord.state.tenant_active_job_count("tenant-a"), 4);

    // 5. While a waiter is queued (even when Tenant A has free cap!), JobSlotsRequest returns
    //    granted_extra_slots == 0.
    //    Complete a2 so tenant-a has 1 free slot (3/4), and have tenant-b (cap = 1) occupy 1 slot
    //    and queue a 2nd job b2 in the global wait_queue.
    w_tx.send(completed_job_msg(a2_assign.job_id.clone(), 20))
        .await
        .unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut a2_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));
    assert_eq!(coord.state.tenant_active_job_count("tenant-a"), 3);

    let mut b1_stream = tenant_b_exec
        .execute(make_mock_exec_request(
            "commit-cpu-budget",
            "b1_light",
            100,
            false,
            1024,
        ))
        .await
        .unwrap()
        .into_inner();
    let b1_assign = recv_assign_job(&mut w_in, Duration::from_secs(5)).await;
    assert_eq!(b1_assign.cpu_slots, 1);
    assert_eq!(coord.state.tenant_active_job_count("tenant-b"), 1);

    let b2_stream = tenant_b_exec
        .execute(make_mock_exec_request(
            "commit-cpu-budget",
            "b2_queued",
            100,
            false,
            1024,
        ))
        .await
        .unwrap()
        .into_inner();
    let deadline = Instant::now() + Duration::from_secs(3);
    while coord.state.metrics_snapshot().wait_queue_depth < 1 {
        assert!(Instant::now() < deadline, "b2 did not enter wait queue");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Tenant A has 3/4 slots (1 free) and worker has 12 free slots, yet wait_queue is non-empty!
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::JobSlotsRequest(
            JobSlotsRequest {
                job_id: a1_assign.job_id.clone(),
                desired_extra_slots: 1,
            },
        )),
    })
    .await
    .unwrap();
    let queued_grant_msg = tokio::time::timeout(Duration::from_secs(5), w_in.message())
        .await
        .expect("timed out waiting for JobSlotsGrant while waiter queued")
        .unwrap()
        .unwrap()
        .msg;
    match queued_grant_msg {
        Some(coordinator_to_worker::Msg::JobSlotsGrant(grant)) => {
            assert_eq!(grant.job_id, a1_assign.job_id);
            assert_eq!(grant.granted_extra_slots, 0);
        }
        other => panic!("expected JobSlotsGrant(0), got {other:?}"),
    }

    // 6. Complete/cancel all jobs and verify every counter drains back to exact 0.
    w_tx.send(completed_job_msg(a1_assign.job_id.clone(), 50))
        .await
        .unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut a1_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    // Drop b2_stream (cancel queued job) and complete b1.
    drop(b2_stream);
    w_tx.send(completed_job_msg(b1_assign.job_id.clone(), 20))
        .await
        .unwrap();
    assert!(matches!(
        recv_execute_terminal_event(&mut b1_stream, Duration::from_secs(5)).await,
        execute_event::Event::Completed(_)
    ));

    let drain_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snap = coord.state.metrics_snapshot();
        if snap.active_jobs == 0
            && snap.wait_queue_depth == 0
            && coord.state.tenant_active_job_count("tenant-a") == 0
            && coord.state.tenant_active_job_count("tenant-b") == 0
        {
            break;
        }
        assert!(
            Instant::now() < drain_deadline,
            "counters did not drain to 0: snap={snap:?}, a={}, b={}",
            coord.state.tenant_active_job_count("tenant-a"),
            coord.state.tenant_active_job_count("tenant-b"),
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    drop(w_tx);
    coord.shutdown().await;
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn write_auth_token_file(path: &Path, token: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, format!("{token}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
}

#[cfg(target_os = "linux")]
fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

#[cfg(target_os = "linux")]
fn assert_output_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
async fn run_binary_stdout(bin: &Path) -> String {
    let out = Command::new(bin)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin.display()));
    assert_output_ok(&out, &format!("run binary {}", bin.display()));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
    is_workspace_crate: bool,
    source_bytes: u64,
    estimated_duration_ms: u64,
    no_cache: bool,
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
        no_cache,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes,
        is_workspace_crate,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

#[cfg(target_os = "linux")]
fn extract_crate_name_from_args(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--crate-name" {
            return args.get(i + 1).cloned();
        }
        if let Some(name) = args[i].strip_prefix("--crate-name=") {
            return Some(name.to_string());
        }
        i += 1;
    }
    None
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct RecordedWorkerRegister {
    worker_id: String,
    sandbox_mode: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct RecordedAssignJob {
    job_id: String,
    crate_name: Option<String>,
    cpu_slots: u32,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct RecordedSlotRequest {
    job_id: String,
    desired_extra_slots: u32,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct RecordedBitcodeTask {
    worker_id: String,
    task_id: String,
    cgu_id: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct RecordedBitcodeDone {
    worker_id: String,
    task_id: String,
    cgu_id: String,
    ok: bool,
}

#[cfg(target_os = "linux")]
struct WorkerControlProxy {
    proxy_url: String,
    registers: Arc<Mutex<Vec<RecordedWorkerRegister>>>,
    assigns: Arc<Mutex<Vec<RecordedAssignJob>>>,
    slot_requests: Arc<Mutex<Vec<RecordedSlotRequest>>>,
    bitcode_tasks: Arc<Mutex<Vec<RecordedBitcodeTask>>>,
    bitcode_dones: Arc<Mutex<Vec<RecordedBitcodeDone>>>,
    task: JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl Drop for WorkerControlProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(target_os = "linux")]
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
        let assigns = Arc::new(Mutex::new(Vec::new()));
        let slot_requests = Arc::new(Mutex::new(Vec::new()));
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
            assigns: Arc::clone(&assigns),
            slot_requests: Arc::clone(&slot_requests),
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
            assigns,
            slot_requests,
            bitcode_tasks,
            bitcode_dones,
            task,
        }
    }

    async fn registers(&self) -> Vec<RecordedWorkerRegister> {
        self.registers.lock().await.clone()
    }

    async fn assigns(&self) -> Vec<RecordedAssignJob> {
        self.assigns.lock().await.clone()
    }

    async fn slot_requests(&self) -> Vec<RecordedSlotRequest> {
        self.slot_requests.lock().await.clone()
    }

    async fn bitcode_tasks(&self) -> Vec<RecordedBitcodeTask> {
        self.bitcode_tasks.lock().await.clone()
    }

    async fn bitcode_dones(&self) -> Vec<RecordedBitcodeDone> {
        self.bitcode_dones.lock().await.clone()
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct ProxyCasService {
    upstream: Channel,
}

#[cfg(target_os = "linux")]
impl ProxyCasService {
    fn client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct ProxyWorkerControlService {
    upstream: Channel,
    registers: Arc<Mutex<Vec<RecordedWorkerRegister>>>,
    assigns: Arc<Mutex<Vec<RecordedAssignJob>>>,
    slot_requests: Arc<Mutex<Vec<RecordedSlotRequest>>>,
    bitcode_tasks: Arc<Mutex<Vec<RecordedBitcodeTask>>>,
    bitcode_dones: Arc<Mutex<Vec<RecordedBitcodeDone>>>,
}

#[cfg(target_os = "linux")]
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
        let slot_requests = Arc::clone(&self.slot_requests);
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
                    Some(worker_to_coordinator::Msg::JobSlotsRequest(req)) => {
                        slot_requests.lock().await.push(RecordedSlotRequest {
                            job_id: req.job_id.clone(),
                            desired_extra_slots: req.desired_extra_slots,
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
        let assigns = Arc::clone(&self.assigns);
        let bitcode_tasks = Arc::clone(&self.bitcode_tasks);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        match &msg.msg {
                            Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
                                let crate_name = aj
                                    .request
                                    .as_ref()
                                    .and_then(|r| extract_crate_name_from_args(&r.normalized_args));
                                assigns.lock().await.push(RecordedAssignJob {
                                    job_id: aj.job_id.clone(),
                                    crate_name,
                                    cpu_slots: aj.cpu_slots,
                                });
                            }
                            Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => {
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

#[cfg(target_os = "linux")]
struct WritableTempDir(TempDir);

#[cfg(target_os = "linux")]
impl WritableTempDir {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct RealWorkerHandle {
    _owned_dir: Option<WritableTempDir>,
    data_dir: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
impl RealWorkerHandle {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        tenant_pool: Option<String>,
        max_concurrent_jobs: u32,
        enable_cgu_sharding: bool,
        cgroup_cpu_mode: &str,
        driver_target_exe: Option<PathBuf>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();
        let mut worker_cfg = Config {
            data_dir: Some(data_dir.clone()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = enable_cgu_sharding;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        worker_cfg.worker.cgroup_cpu_mode = cgroup_cpu_mode.to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(&worker_cfg, shutdown_rx, driver_target_exe)
                .await
        });

        Self {
            _owned_dir: Some(owned),
            data_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) -> WritableTempDir {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("real worker task panicked")
                .expect("real worker exited with error");
        }
        self._owned_dir
            .take()
            .expect("RealWorkerHandle already shut down")
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct ClientTestEnv {
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    toolchain_hint: Option<String>,
}

#[cfg(target_os = "linux")]
impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

#[cfg(target_os = "linux")]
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

    async fn active_rustc_commit(&self) -> String {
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
        vv_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == "commit-hash").then(|| v.trim().to_string())
            })
            .expect("commit-hash missing in rustc -vV")
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cpu_budget_live_mid_job_reclamation_wakes_queued_job_end_to_end() {
    let Some(_bwrap) =
        require_bwrap_or_skip("cpu_budget_live_mid_job_reclamation_wakes_queued_job_end_to_end")
    else {
        return;
    };

    let avail = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    if avail < 2 {
        eprintln!(
            "SKIPPING cpu_budget_live_mid_job_reclamation_wakes_queued_job_end_to_end: available_parallelism ({avail}) < 2"
        );
        return;
    }
    let slots = 4.min(avail);
    let read_tokens = slots - 1;
    let write_tokens = if slots == 2 { 1 } else { slots - 2 };
    let plus_bytes = "+".repeat(write_tokens as usize);

    let fake_sysroot_dir = TempDir::new().unwrap();
    let fake_sysroot = fs::canonicalize(fake_sysroot_dir.path()).unwrap();
    let fake_bin_dir = fake_sysroot.join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let fake_rustc = fake_bin_dir.join("rustc");

    let host_triple = format!("{}-unknown-linux-gnu", std::env::consts::ARCH);
    let fake_commit = "deadbeef1234567890abcdef1234567890abcdef";
    let script = format!(
        r#"#!/bin/sh
set -eu

if [ "${{1:-}}" = "-vV" ]; then
    cat <<'EOF'
rustc 1.99.0-fake
release: 1.99.0
commit-hash: {fake_commit}
commit-date: 2026-01-01
host: {host_triple}
LLVM version: 20.1.0
EOF
    exit 0
fi

if [ "${{1:-}}" = "--print" ] && [ "${{2:-}}" = "sysroot" ]; then
    printf '%s\n' "{sysroot}"
    exit 0
fi

out_dir=""
crate_name=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "--out-dir" ]; then
        out_dir="$arg"
        prev=""
    elif [ "$prev" = "--crate-name" ]; then
        crate_name="$arg"
        prev=""
    else
        case "$arg" in
            --out-dir=*) out_dir="${{arg#--out-dir=}}" ;;
            --crate-name=*) crate_name="${{arg#--crate-name=}}" ;;
            --out-dir|--crate-name) prev="$arg" ;;
        esac
    fi
done

case "${{crate_name}}:$*" in
    *fake_slow*)
        FIFO="/__shardc__/ctl/jobserver.fifo"
        dd if="$FIFO" bs=1 count={read_tokens} of=/dev/null 2>/dev/null
        sleep 0.4
        printf '%s' "{plus_bytes}" > "$FIFO"
        sleep 2.5
        ;;
    *fake_fast*)
        ;;
esac

if [ -n "$out_dir" ]; then
    name="${{crate_name:-dummy}}"
    printf '!<arch>\n' > "${{out_dir}}/lib${{name}}.rlib"
fi
exit 0
"#,
        sysroot = fake_sysroot.display(),
    );
    fs::write(&fake_rustc, script).unwrap();
    fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 10_000;
            cfg.coordinator.max_cpu_slots_per_job = slots;
            cfg.coordinator.require_sandboxed_workers = Some(true);
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], None, "reclaim-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "reclaim-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "reclaim-tenant",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_data_dir = WritableTempDir::new();
    let worker_id = "w-live-reclaim-e2e";
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let mut worker_cmd = Command::new(SHARDC_BIN);
    for key in SANITIZED_ENV_VARS {
        worker_cmd.env_remove(key);
    }
    worker_cmd
        .args([
            "worker",
            "--coordinator",
            &coord.coord_url,
            "--data-dir",
            worker_data_dir.path().to_str().unwrap(),
            "--max-jobs",
            &slots.to_string(),
            "--worker-id",
            worker_id,
            "--allow-root",
            "--tls-ca-cert",
            ca_pem.to_str().unwrap(),
            "--auth-token-file",
            worker_token_file.to_str().unwrap(),
            "--tenant-pool",
            "default",
            "--sandbox-mode",
            SANDBOX_MODE_LINUX_NS,
            "--cgroup-cpu-mode",
            CGROUP_CPU_MODE_REQUIRED,
        ])
        .env("PATH", format!("{}:{orig_path}", fake_bin_dir.display()))
        .kill_on_drop(true);

    let mut worker_child = worker_cmd
        .spawn()
        .expect("failed to spawn shardc worker child process");

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let summary = coord
        .wait_for_worker_matching(&mut admin_exec, worker_id, |w| {
            w.toolchains.iter().any(|tc| tc.commit_hash == fake_commit)
        })
        .await;
    let fake_tc = summary
        .toolchains
        .iter()
        .find(|tc| tc.commit_hash == fake_commit)
        .unwrap()
        .clone();

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec_1 = TestCoordinator::exec_client(tenant_ch.clone());
    let mut tenant_exec_2 = TestCoordinator::exec_client(tenant_ch);

    let slow_digest = upload_cas_bytes(&mut tenant_cas, b"pub fn fake_slow() {}\n").await;
    let fast_digest = upload_cas_bytes(&mut tenant_cas, b"pub fn fake_fast() {}\n").await;

    let req_slow = make_rlib_execute_request(
        &fake_tc,
        "fake_slow",
        slow_digest,
        true,
        128 * 1024,
        5_000,
        true,
    );
    let req_fast =
        make_rlib_execute_request(&fake_tc, "fake_fast", fast_digest, false, 64, 100, true);

    // Submit Job 1 (fake_slow) -> occupies all slots/slots on worker.
    let mut slow_stream = tenant_exec_1
        .execute(req_slow)
        .await
        .unwrap()
        .into_inner();
    let slow_handle = tokio::spawn(async move {
        let ev = recv_execute_terminal_event(&mut slow_stream, Duration::from_secs(20)).await;
        (ev, Instant::now())
    });

    // Wait until Job 1 is actively holding all `slots` on the worker before submitting Job 2.
    let active_deadline = Instant::now() + Duration::from_secs(5);
    while coord.state.tenant_active_job_count("acme") < slots {
        assert!(
            Instant::now() < active_deadline,
            "Job 1 did not acquire {slots} slots in time (active={})",
            coord.state.tenant_active_job_count("acme")
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Submit Job 2 (fake_fast) -> queues because worker is full, then wakes via JobSlotsReleased!
    let mut fast_stream = tenant_exec_2
        .execute(req_fast)
        .await
        .unwrap()
        .into_inner();
    let fast_ev = recv_execute_terminal_event(&mut fast_stream, Duration::from_secs(15)).await;
    let fast_done_at = Instant::now();

    match fast_ev {
        execute_event::Event::Completed(ActionResult {
            exit_code, stderr, ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "fake_fast failed: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        other => panic!("expected Completed for fake_fast, got {other:?}"),
    }
    assert!(
        !slow_handle.is_finished(),
        "fake_fast MUST complete BEFORE fake_slow finishes (live mid-job reclamation)"
    );

    let (slow_ev, slow_done_at) = slow_handle.await.unwrap();
    match slow_ev {
        execute_event::Event::Completed(ActionResult {
            exit_code, stderr, ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "fake_slow failed: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        other => panic!("expected Completed for fake_slow, got {other:?}"),
    }
    assert!(
        fast_done_at < slow_done_at,
        "expected fast_done_at ({fast_done_at:?}) < slow_done_at ({slow_done_at:?})"
    );
    assert_eq!(coord.state.tenant_active_job_count("acme"), 0);
    assert_eq!(coord.state.metrics_snapshot().active_jobs, 0);

    let _ = worker_child.kill().await;
    let _ = worker_child.wait().await;
    coord.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cpu_budget_linux_ns_real_rustc_fifo_cgroup_and_lld_boost() {
    let Some(_bwrap) =
        require_bwrap_or_skip("cpu_budget_linux_ns_real_rustc_fifo_cgroup_and_lld_boost")
    else {
        return;
    };

    let avail = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    if avail < 2 {
        eprintln!(
            "SKIPPING cpu_budget_linux_ns_real_rustc_fifo_cgroup_and_lld_boost: available_parallelism ({avail}) < 2"
        );
        return;
    }

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let proxy = WorkerControlProxy::start(&coord.coord_url, &ca_pem, &server_pem, &server_key).await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], None, "t3-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t3-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "t3-acme",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let active_commit = env.active_rustc_commit().await;

    let worker_id = "w-cpu-budget-t3";
    let worker_max_jobs = 8.min(avail).max(2);
    let worker = RealWorkerHandle::spawn(
        &proxy.proxy_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        worker_max_jobs,
        false,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
    );
    let worker_data_dir = worker.data_dir.clone();

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let summary = coord
        .wait_for_worker_matching(&mut admin_exec, worker_id, |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|tc| {
                    tc.commit_hash == active_commit && tc.supports_sysroot_lld_linking
                })
        })
        .await;
    let tc = summary
        .toolchains
        .iter()
        .find(|tc| tc.commit_hash == active_commit && tc.supports_sysroot_lld_linking)
        .unwrap()
        .clone();

    let regs = proxy.registers().await;
    assert!(
        regs.iter()
            .any(|r| r.worker_id == worker_id && r.sandbox_mode == SANDBOX_MODE_LINUX_NS),
        "expected WorkerRegister with linux-ns for {worker_id}: {regs:?}"
    );

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    // 1. Heavy multi-module .rlib crate (is_workspace_crate: true, source_bytes >= 64 KiB)
    //    -> AssignJob.cpu_slots > 1.
    let mut heavy_src = multi_module_functions_src("h", "heavy_sum");
    while heavy_src.len() < 72 * 1024 {
        heavy_src.push_str("// cpu_budget heavy crate padding comment for cold sharding threshold\n");
    }
    let heavy_len = heavy_src.len() as u64;
    assert!(heavy_len >= 64 * 1024);
    let heavy_digest = upload_cas_bytes(&mut tenant_cas, heavy_src.as_bytes()).await;

    let heavy_req = make_rlib_execute_request(
        &tc,
        "heavy_rlib",
        heavy_digest.clone(),
        true,
        heavy_len,
        0,
        false,
    );
    let mut heavy_stream = tenant_exec.execute(heavy_req).await.unwrap().into_inner();
    let heavy_rlib_digest =
        match recv_execute_terminal_event(&mut heavy_stream, Duration::from_secs(45)).await {
            execute_event::Event::Completed(ActionResult {
                exit_code,
                stderr,
                outputs,
                ..
            }) => {
                assert_eq!(
                    exit_code,
                    0,
                    "heavy_rlib compile failed: {}",
                    String::from_utf8_lossy(&stderr)
                );
                let out = outputs
                    .iter()
                    .find(|o| o.rel_path.ends_with(".rlib"))
                    .unwrap_or_else(|| panic!("missing .rlib output for heavy_rlib: {outputs:?}"));
                let bytes = download_cas_bytes(&mut tenant_cas, &out.digest).await;
                assert!(bytes.starts_with(b"!<arch>\n"));
                out.digest.clone()
            }
            other => panic!("expected Completed for heavy_rlib, got {other:?}"),
        };

    let assigns_after_heavy = proxy.assigns().await;
    let heavy_assign = assigns_after_heavy
        .iter()
        .find(|a| a.crate_name.as_deref() == Some("heavy_rlib"))
        .unwrap_or_else(|| panic!("missing AssignJob for heavy_rlib: {assigns_after_heavy:?}"));
    assert!(
        heavy_assign.cpu_slots > 1,
        "expected AssignJob.cpu_slots > 1 for heavy_rlib on {avail}-core host, got {}",
        heavy_assign.cpu_slots
    );

    // 2. Identical Action Cache hit even when request metadata would allocate cpu_slots == 1.
    let assign_count_before_heavy_hit = assigns_after_heavy.len();
    let heavy_ac_req =
        make_rlib_execute_request(&tc, "heavy_rlib", heavy_digest, false, 128, 0, false);
    let mut heavy_ac_stream = tenant_exec
        .execute(heavy_ac_req)
        .await
        .unwrap()
        .into_inner();
    match recv_execute_terminal_event(&mut heavy_ac_stream, Duration::from_secs(15)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code, outputs, ..
        }) => {
            assert_eq!(exit_code, 0);
            let out = outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .expect("missing .rlib output on AC hit");
            assert_eq!(out.digest, heavy_rlib_digest);
        }
        other => panic!("expected Completed AC hit for heavy_rlib, got {other:?}"),
    }
    assert_eq!(
        proxy.assigns().await.len(),
        assign_count_before_heavy_hit,
        "Action Cache hit for heavy_rlib must not dispatch to worker regardless of cpu_slots"
    );

    // 3. Light .rlib crate -> AssignJob.cpu_slots == 1, and AC hit when metadata says heavy.
    let light_src = b"pub fn light_add(x: u32) -> u32 { x.wrapping_add(1) }\n";
    let light_digest = upload_cas_bytes(&mut tenant_cas, light_src).await;
    let light_req = make_rlib_execute_request(
        &tc,
        "light_rlib",
        light_digest.clone(),
        false,
        light_src.len() as u64,
        0,
        false,
    );
    let mut light_stream = tenant_exec.execute(light_req).await.unwrap().into_inner();
    let light_rlib_digest =
        match recv_execute_terminal_event(&mut light_stream, Duration::from_secs(30)).await {
            execute_event::Event::Completed(ActionResult {
                exit_code,
                stderr,
                outputs,
                ..
            }) => {
                assert_eq!(
                    exit_code,
                    0,
                    "light_rlib compile failed: {}",
                    String::from_utf8_lossy(&stderr)
                );
                let out = outputs
                    .iter()
                    .find(|o| o.rel_path.ends_with(".rlib"))
                    .unwrap_or_else(|| panic!("missing .rlib output for light_rlib: {outputs:?}"));
                out.digest.clone()
            }
            other => panic!("expected Completed for light_rlib, got {other:?}"),
        };

    let assigns_after_light = proxy.assigns().await;
    let light_assign = assigns_after_light
        .iter()
        .find(|a| a.crate_name.as_deref() == Some("light_rlib"))
        .unwrap_or_else(|| panic!("missing AssignJob for light_rlib: {assigns_after_light:?}"));
    assert_eq!(light_assign.cpu_slots, 1);

    let assign_count_before_light_hit = assigns_after_light.len();
    let light_ac_req =
        make_rlib_execute_request(&tc, "light_rlib", light_digest, true, 128 * 1024, 0, false);
    let mut light_ac_stream = tenant_exec
        .execute(light_ac_req)
        .await
        .unwrap()
        .into_inner();
    match recv_execute_terminal_event(&mut light_ac_stream, Duration::from_secs(15)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code, outputs, ..
        }) => {
            assert_eq!(exit_code, 0);
            let out = outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .expect("missing .rlib output on light AC hit");
            assert_eq!(out.digest, light_rlib_digest);
        }
        other => panic!("expected Completed AC hit for light_rlib, got {other:?}"),
    }
    assert_eq!(
        proxy.assigns().await.len(),
        assign_count_before_light_hit,
        "Action Cache hit for light_rlib must not dispatch to worker regardless of cpu_slots"
    );

    // 4. Real light (source_bytes < 64 KiB -> cpu_slots == 1 < 8) ClientVirtualSysroot linked
    //    binary invoking shardc-lld-driver with /__shardc__/lld_boost.sock -> observes
    //    JobSlotsRequest, exit_code == 0, valid ELF64 executable output.
    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"light_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        "fn main() {\n    println!(\"cpu-budget-light-bin:42\");\n}\n",
    );

    let cfg_path = sec_dir.path().join("shardc-client.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\nthin_target = true\n",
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
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "light_bin ClientVirtualSysroot build");

    let recs = parse_trace_jsonl(&trace_file);
    let bin_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("light_bin") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for light_bin in {recs:?}"));
    assert_eq!(bin_rec.exit_code, 0);
    assert!(
        bin_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for light_bin: {bin_rec:?}"
    );
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "expected ClientVirtualSysroot for light_bin, got {bin_rec:?}"
    );

    let built_bin = target_dir.join("debug/light_bin");
    assert_is_elf64_executable_0755(&built_bin);
    assert_eq!(
        run_binary_stdout(&built_bin).await,
        "cpu-budget-light-bin:42\n"
    );

    let assigns_after_bin = proxy.assigns().await;
    let bin_assign = assigns_after_bin
        .iter()
        .find(|a| a.crate_name.as_deref() == Some("light_bin"))
        .unwrap_or_else(|| panic!("missing AssignJob for light_bin: {assigns_after_bin:?}"));
    assert_eq!(
        bin_assign.cpu_slots, 1,
        "expected light_bin AssignJob.cpu_slots == 1 (< 8), got {}",
        bin_assign.cpu_slots
    );

    let slot_reqs = proxy.slot_requests().await;
    assert!(
        slot_reqs
            .iter()
            .any(|r| r.job_id == bin_assign.job_id && r.desired_extra_slots > 0),
        "expected JobSlotsRequest from shardc-lld-driver for light_bin job {}, saw {slot_reqs:?}",
        bin_assign.job_id
    );

    assert_eq!(coord.state.metrics_snapshot().active_jobs, 0);
    assert_eq!(coord.state.tenant_active_job_count("acme"), 0);

    env.shutdown_daemon().await;
    let _worker_dir_guard = worker.shutdown().await;
    proxy.task.abort();
    coord.shutdown().await;

    // 5. Verify zero leftover FIFOs or sandbox dirs in worker_data_dir.
    assert!(
        worker_data_dir.exists(),
        "expected worker_data_dir {} to exist after shutdown",
        worker_data_dir.display()
    );
    let work_dir = worker_data_dir.join("worker").join("work");
    assert!(
        work_dir.exists(),
        "expected work_dir {} to exist after shutdown",
        work_dir.display()
    );
    let work_entries: Vec<_> = fs::read_dir(&work_dir)
        .unwrap()
        .map(|e| e.expect("read_dir work_dir entry").path())
        .collect();
    for path in &work_entries {
        if path.file_name().and_then(|n| n.to_str()) == Some(".upload-staging") {
            assert!(
                path.is_dir(),
                "expected .upload-staging to be a directory at {}",
                path.display()
            );
            let staged: Vec<_> = fs::read_dir(path)
                .unwrap()
                .map(|e| e.expect("read_dir .upload-staging entry").path())
                .collect();
            assert!(
                staged.is_empty(),
                "expected zero staged files in {}, found {staged:?}",
                path.display()
            );
        } else {
            panic!(
                "expected zero leftover job sandbox dirs in {}, found {}",
                work_dir.display(),
                path.display()
            );
        }
    }
    let jobserver_dir = worker_data_dir.join("worker").join("jobserver");
    assert!(
        jobserver_dir.exists(),
        "expected jobserver_dir {} to exist after shutdown",
        jobserver_dir.display()
    );
    let leftover_jobserver: Vec<_> = fs::read_dir(&jobserver_dir)
        .unwrap()
        .map(|e| e.expect("read_dir jobserver_dir entry").path())
        .collect();
    assert!(
        leftover_jobserver.is_empty(),
        "expected zero leftover jobserver FIFOs in {}, found {leftover_jobserver:?}",
        jobserver_dir.display()
    );
    for entry in WalkDir::new(&worker_data_dir).follow_links(false) {
        let entry = entry.unwrap_or_else(|e| {
            panic!(
                "WalkDir error in {}: {e}",
                worker_data_dir.display()
            )
        });
        assert_ne!(
            entry.file_name().to_str(),
            Some("jobserver.fifo"),
            "found leftover jobserver.fifo at {}",
            entry.path().display()
        );
        assert!(
            !entry.file_type().is_fifo(),
            "found leftover FIFO at {}",
            entry.path().display()
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cpu_budget_linux_ns_bitcode_cgu_under_cgroup_required() {
    let Some(_bwrap) =
        require_bwrap_or_skip("cpu_budget_linux_ns_bitcode_cgu_under_cgroup_required")
    else {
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

    let proxy = WorkerControlProxy::start(&coord.coord_url, &ca_pem, &server_pem, &server_key).await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], None, "t4-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "t4-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "t4-acme",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let active_commit = env.active_rustc_commit().await;

    let w1_id = "w-cpu-budget-bc-1";
    let w2_id = "w-cpu-budget-bc-2";
    let w1 = RealWorkerHandle::spawn(
        &proxy.proxy_url,
        w1_id,
        Some(ca_pem.clone()),
        Some(worker_token_file.clone()),
        Some("default".to_string()),
        4,
        true,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
    );
    let w2 = RealWorkerHandle::spawn(
        &proxy.proxy_url,
        w2_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        4,
        true,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    for wid in [w1_id, w2_id] {
        coord
            .wait_for_worker_matching(&mut admin_exec, wid, |w| {
                w.supports_tree_bundles
                    && w.toolchains.iter().any(|tc| {
                        tc.commit_hash == active_commit
                            && tc.bitcode_sharding_supported
                            && !tc.cgu_sharding_supported
                            && tc.supports_sysroot_lld_linking
                    })
            })
            .await;
    }

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"cgu_heavy_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"cgu-cgroup-bin:{{}}\", sum_modules(2));\n}}\n",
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
        .env("SHARDC_CGU_SHARDING", "1")
        .env("RUSTFLAGS", "-C opt-level=2 -C codegen-units=4")
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");

    let out = cmd.output().await.unwrap();
    assert_output_ok(
        &out,
        "two-worker linux-ns bitcode-sharded build under cgroup_cpu_mode=required",
    );

    let tasks = proxy.bitcode_tasks().await;
    let dones = proxy.bitcode_dones().await;
    assert!(
        !tasks.is_empty()
            && dones.iter().any(|d| {
                d.ok
                    && d.cgu_id.contains("cgu_heavy_bin")
                    && tasks
                        .iter()
                        .any(|t| t.task_id == d.task_id && t.worker_id == d.worker_id && t.cgu_id == d.cgu_id)
            }),
        "expected >= 1 peer BitcodeCguTask and matching BitcodeCguDone(ok=true) for cgu_heavy_bin; tasks={tasks:?}, dones={dones:?}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let bin_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("cgu_heavy_bin") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for cgu_heavy_bin in {recs:?}"));
    assert_eq!(bin_rec.exit_code, 0);
    assert!(
        bin_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for cgu_heavy_bin: {bin_rec:?}"
    );
    assert!(
        bin_rec.cgu_sharded,
        "expected was_sharded / cgu_sharded == true for cgu_heavy_bin, got {bin_rec:?}"
    );

    let built_bin = target_dir.join("release/cgu_heavy_bin");
    assert_is_elf64_executable_0755(&built_bin);
    assert_eq!(run_binary_stdout(&built_bin).await, "cgu-cgroup-bin:322\n");

    assert_eq!(coord.state.metrics_snapshot().active_jobs, 0);
    assert_eq!(coord.state.tenant_active_job_count("acme"), 0);

    env.shutdown_daemon().await;
    let _w1_dir = w1.shutdown().await;
    let _w2_dir = w2.shutdown().await;
    proxy.task.abort();
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coordinator_oom_retries_on_higher_memory_worker_with_min_memory_bytes_and_preserves_pipelined_rmeta()
{
    use shardc::proto::{InlineBlob, JobPipelinedMetadata, OutputFile};

    const GIB: u64 = 1024 * 1024 * 1024;
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "oom-retry-tenant",
    );
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "oom-retry-worker",
    );

    let connect_mem_worker = |worker_id: &'static str,
                              speed_score: f64,
                              max_job_memory_bytes: u64| {
        let coord = &coord;
        let worker_secret = &worker_secret;
        async move {
            let ch = coord.connect_channel_with_secret(worker_secret).await;
            let mut wrk = TestCoordinator::worker_client(ch);
            let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(64);
            tx.send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    toolchains: vec![sample_toolchain("commit-oom-retry")],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 35,
                    }),
                    auto_install_toolchains: false,
                    speed_score,
                    rtt_ms: 1.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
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
                    max_job_memory_bytes,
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
    };

    let (small_tx, mut small_in) = connect_mem_worker("small-fast", 10.0, 4 * GIB).await;
    let (big_tx, mut big_in) = connect_mem_worker("big-slower", 5.0, 16 * GIB).await;

    let mut tenant_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_secret).await);
    let mut req = make_mock_exec_request("commit-oom-retry", "oom_crate", 100, true, 1024);
    req.omit_output_blobs = false;

    let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();

    // Attempt 0 lands on faster small-fast.
    let assign0 = recv_assign_job(&mut small_in, Duration::from_secs(5)).await;
    assert!(!assign0.disable_pipelining);
    assert_eq!(assign0.min_memory_bytes, 0);

    // small-fast emits pipelined .rmeta with a real BLAKE3 inline_blob, then OOMs.
    let rmeta_bytes = b"pipelined-rmeta-oom-test".to_vec();
    let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();
    small_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                JobPipelinedMetadata {
                    job_id: assign0.job_id.clone(),
                    metadata: Some(OutputFile {
                        rel_path: "liboom_crate.rmeta".to_string(),
                        digest: rmeta_digest.clone(),
                        size_bytes: rmeta_bytes.len() as u64,
                        is_executable: false,
                    }),
                    json_artifact_line: b"{\"$message_type\":\"artifact\",\"artifact\":\"/__shardc__/emit/liboom_crate.rmeta\",\"emit\":\"metadata\"}\n".to_vec(),
                    inline_blob: Some(InlineBlob {
                        digest: rmeta_digest.clone(),
                        data: rmeta_bytes.clone(),
                        is_zstd: false,
                        raw_len: rmeta_bytes.len() as u64,
                    }),
                    defer_slot_release: false,
                },
            )),
        })
        .await
        .unwrap();

    small_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign0.job_id,
                result: Some(ActionResult {
                    exit_code: 137,
                    stdout: Vec::new(),
                    stderr: b"shardc: compilation exceeded worker memory limit (3584 MiB)\n"
                        .to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 50,
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    // Coordinator must retry on big-slower with min_memory_bytes == 16 GiB and disable_pipelining == true.
    let assign1 = recv_assign_job(&mut big_in, Duration::from_secs(5)).await;
    assert_eq!(assign1.min_memory_bytes, 16 * GIB);
    assert!(assign1.disable_pipelining);

    // Even if big-slower emits a duplicate JobPipelinedMetadata, the coordinator suppresses it.
    big_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                JobPipelinedMetadata {
                    job_id: assign1.job_id.clone(),
                    metadata: Some(OutputFile {
                        rel_path: "liboom_crate.rmeta".to_string(),
                        digest: rmeta_digest.clone(),
                        size_bytes: rmeta_bytes.len() as u64,
                        is_executable: false,
                    }),
                    json_artifact_line: Vec::new(),
                    inline_blob: Some(InlineBlob {
                        digest: rmeta_digest,
                        raw_len: rmeta_bytes.len() as u64,
                        data: rmeta_bytes,
                        is_zstd: false,
                    }),
                    defer_slot_release: false,
                },
            )),
        })
        .await
        .unwrap();
    big_tx
        .send(completed_job_msg(assign1.job_id, 75))
        .await
        .unwrap();

    let mut pipelined_count = 0usize;
    let terminal = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream error")
            .expect("Execute stream ended unexpectedly");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(execute_event::Event::PipelinedMetadata(_)) => {
                pipelined_count += 1;
            }
            Some(other) => break other,
            None => panic!("empty ExecuteEvent"),
        }
    };
    assert_eq!(
        pipelined_count, 1,
        "client must receive exactly one PipelinedMetadata across OOM retry"
    );
    match terminal {
        execute_event::Event::Completed(res) => {
            assert_eq!(res.exit_code, 0);
        }
        other => panic!("expected Completed(exit_code=0), got {other:?}"),
    }

    drop(small_tx);
    drop(big_tx);
    coord.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_falls_back_locally_when_all_workers_oom() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use shardc::coordinator::admin_events::RUST_OOM_STDERR_MARKER;
    use shardc::worker::toolchain::discover_toolchains;

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "oom-fallback-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "oom-fallback-acme",
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let active_commit = env.active_rustc_commit().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .filter(|tc| tc.commit_hash == active_commit)
        .collect();
    assert!(
        !toolchains.is_empty(),
        "expected local discover_toolchains() to include active commit {active_commit}"
    );

    let ch = coord.connect_channel_with_secret(&worker_secret).await;
    let mut wrk = TestCoordinator::worker_client(ch);
    let (w_tx, w_rx) = mpsc::channel::<WorkerToCoordinator>(64);
    w_tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: "w-oom-only".to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains,
            glibc_version: detect_glibc_version(),
            auto_install_toolchains: false,
            speed_score: 5.0,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: true,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: "default".to_string(),
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            supports_manifest_dir_mount: true,
            supports_out_dir_mount: true,
            supports_workspace_layout: true,
            supports_ws_manifest: true,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            max_job_memory_bytes: 3584 * 1024 * 1024,
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
            supports_dtlto_split_debuginfo: false,
        })),
    })
    .await
    .unwrap();
    let mut w_in = wrk
        .worker_session(ReceiverStream::new(w_rx))
        .await
        .unwrap()
        .into_inner();
    let reg = w_in.message().await.unwrap().unwrap();
    assert!(matches!(
        reg.msg,
        Some(coordinator_to_worker::Msg::Registered(_))
    ));

    let assign_count = Arc::new(AtomicUsize::new(0));
    let assign_count_worker = Arc::clone(&assign_count);
    let worker_task = tokio::spawn(async move {
        while let Ok(Some(msg)) = w_in.message().await {
            if let Some(coordinator_to_worker::Msg::AssignJob(aj)) = msg.msg {
                assign_count_worker.fetch_add(1, Ordering::SeqCst);
                let _ = w_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                            job_id: aj.job_id,
                            result: Some(ActionResult {
                                exit_code: 137,
                                stdout: Vec::new(),
                                stderr: format!("{RUST_OOM_STDERR_MARKER} (3584 MiB)\n")
                                    .into_bytes(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            }),
                            inline_outputs: Vec::new(),
                            duration_ms: 25,
                            dtlto_telemetry: None,
                            dtlto_fallback: false,
                            binary_delta: None,
                            fast_rmeta_mismatch: false,
                        })),
                    })
                    .await;
            }
        }
    });

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"oom_fallback_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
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

    let target_dir = ws.path().join("target");
    let trace_file = ws.path().join("trace.jsonl");
    let mut cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "cargo",
            "build",
            "--lib",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file);

    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "client local fallback when all workers OOM");
    assert_eq!(
        assign_count.load(Ordering::SeqCst),
        1,
        "coordinator must exclude OOM worker after 1 attempt instead of looping"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote worker ran out of memory; falling back to local rustc"),
        "expected OOM fallback stderr message, got:\n{stderr}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let lib_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("oom_fallback_lib") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for oom_fallback_lib in {recs:?}"));
    assert_eq!(lib_rec.exit_code, 0);
    assert_eq!(lib_rec.outcome, "local_fallback");
    assert_eq!(lib_rec.fallback_reason.as_deref(), Some("worker_oom"));

    env.shutdown_daemon().await;
    worker_task.abort();
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_memory_lto_compile_soft_prefers_large_worker_and_sets_8gib_attempt0_floor() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let lto_flags = [
        "-C",
        "opt-level=3",
        "-C",
        "linker-plugin-lto",
        "-C",
        "codegen-units=1",
    ];

    async fn connect_mem_worker(
        coord: &TestCoordinator,
        worker_secret: &AuthTokenSecret,
        worker_id: &str,
        speed_score: f64,
        max_job_memory_bytes: u64,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    ) {
        let ch = coord.connect_channel_with_secret(worker_secret).await;
        let mut wrk = TestCoordinator::worker_client(ch);
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(64);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: vec![sample_toolchain("commit-high-mem")],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: 35,
                }),
                auto_install_toolchains: false,
                speed_score,
                rtt_ms: 1.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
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
                max_job_memory_bytes,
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

    // Part 1: small-fast (6 GiB, speed 10.0) + big-slower (16 GiB, speed 5.0).
    // Attempt 0 softly prefers big-slower and sets min_memory_bytes = 8 GiB.
    {
        let sec_dir = TempDir::new().unwrap();
        let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
        let coord = TestCoordinator::start_https_multitenant_with_config(
            ca_pem,
            server_pem,
            server_key,
            |cfg| {
                cfg.coordinator.require_sandboxed_workers = Some(true);
                cfg.coordinator.enable_bitcode_sharding = false;
            },
        )
        .await;
        let tenant_secret = create_token(
            &coord,
            AuthRole::Tenant,
            Some("acme"),
            &["default"],
            None,
            "high-mem-tenant-1",
        );
        let worker_secret = create_token(
            &coord,
            AuthRole::Worker,
            None,
            &["default"],
            None,
            "high-mem-worker-1",
        );

        let (_small_tx, mut small_in) =
            connect_mem_worker(&coord, &worker_secret, "small-fast", 10.0, 6 * GIB).await;
        let (big_tx, mut big_in) =
            connect_mem_worker(&coord, &worker_secret, "big-slower", 5.0, 32 * GIB).await;

        let mut tenant_exec =
            TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_secret).await);
        let mut req = make_mock_exec_request("commit-high-mem", "fuel_core", 100, true, 1024);
        req.normalized_args
            .extend(lto_flags.iter().map(|s| (*s).to_string()));

        let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();
        let assign0 = recv_assign_job(&mut big_in, Duration::from_secs(5)).await;
        assert_eq!(assign0.min_memory_bytes, 16 * GIB);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), small_in.message())
                .await
                .is_err(),
            "small-fast should not receive Attempt 0 when big-slower is available"
        );

        big_tx
            .send(completed_job_msg(assign0.job_id, 50))
            .await
            .unwrap();
        match recv_execute_terminal_event(&mut stream, Duration::from_secs(5)).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed(exit_code=0), got {other:?}"),
        }

        drop(_small_tx);
        drop(big_tx);
        coord.shutdown().await;
    }

    // Part 2: Only small-fast (6 GiB) online -> STILL accepts Attempt 0 (soft preference,
    // never NoEligibleWorker), clamped to worker cap (6 GiB).
    {
        let sec_dir = TempDir::new().unwrap();
        let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
        let coord = TestCoordinator::start_https_multitenant_with_config(
            ca_pem,
            server_pem,
            server_key,
            |cfg| {
                cfg.coordinator.require_sandboxed_workers = Some(true);
                cfg.coordinator.enable_bitcode_sharding = false;
            },
        )
        .await;
        let tenant_secret = create_token(
            &coord,
            AuthRole::Tenant,
            Some("acme"),
            &["default"],
            None,
            "high-mem-tenant-2",
        );
        let worker_secret = create_token(
            &coord,
            AuthRole::Worker,
            None,
            &["default"],
            None,
            "high-mem-worker-2",
        );

        let (small_tx, mut small_in) =
            connect_mem_worker(&coord, &worker_secret, "small-fast", 10.0, 6 * GIB).await;

        let mut tenant_exec =
            TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_secret).await);
        let mut req = make_mock_exec_request("commit-high-mem", "fuel_core", 100, true, 1024);
        req.normalized_args
            .extend(lto_flags.iter().map(|s| (*s).to_string()));

        let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();
        let assign0 = recv_assign_job(&mut small_in, Duration::from_secs(5)).await;
        assert_eq!(assign0.min_memory_bytes, 6 * GIB);

        small_tx
            .send(completed_job_msg(assign0.job_id, 50))
            .await
            .unwrap();
        match recv_execute_terminal_event(&mut stream, Duration::from_secs(5)).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed(exit_code=0), got {other:?}"),
        }

        drop(small_tx);
        coord.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bitcode_shard0_attempt0_floor_and_sharded_oom_retry_e2e() {
    use shardc::config::HIGH_MEMORY_JOB_FLOOR_BYTES;
    use shardc::proto::{BitcodeCguDone, BitcodeCguEmit};
    use shardc::worker::bitcode::compress_bitcode_inline;

    const GIB: u64 = 1024 * 1024 * 1024;
    assert_eq!(HIGH_MEMORY_JOB_FLOOR_BYTES, 16 * GIB);

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        },
    )
    .await;

    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "bc-shard0-oom-tenant",
    );
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        None,
        "bc-shard0-oom-worker",
    );

    async fn connect_bitcode_worker(
        coord: &TestCoordinator,
        worker_secret: &AuthTokenSecret,
        worker_id: &str,
        speed_score: f64,
        max_job_memory_bytes: u64,
        supports_tree_bundles: bool,
        toolchain: ToolchainInfo,
    ) -> (
        mpsc::Sender<WorkerToCoordinator>,
        tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    ) {
        let ch = coord.connect_channel_with_secret(worker_secret).await;
        let mut wrk = TestCoordinator::worker_client(ch);
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(64);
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
                auto_install_toolchains: false,
                speed_score,
                rtt_ms: 1.0,
                supports_tree_bundles,
                supports_native_linking: false,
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
                max_job_memory_bytes,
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

    let mut x86_tc = sample_toolchain("commit-bc-oom");
    x86_tc.bitcode_sharding_supported = true;
    x86_tc.llvm_targets = vec!["x86_64".to_string()];

    let mut peer_tc = sample_toolchain("commit-bc-oom");
    peer_tc.host_triple = "aarch64-unknown-linux-gnu".to_string();
    peer_tc.target_triples = vec!["aarch64-unknown-linux-gnu".to_string()];
    peer_tc.bitcode_sharding_supported = true;
    peer_tc.llvm_targets = vec!["aarch64".to_string(), "x86_64".to_string()];

    let (small_tx, mut small_in) = connect_bitcode_worker(
        &coord,
        &worker_secret,
        "w-4g-fast",
        30.0,
        4 * GIB,
        true,
        x86_tc.clone(),
    )
    .await;
    let (big_tx, mut big_in) = connect_bitcode_worker(
        &coord,
        &worker_secret,
        "w-32g-slow",
        10.0,
        32 * GIB,
        true,
        x86_tc,
    )
    .await;
    let (peer_tx, mut peer_in) = connect_bitcode_worker(
        &coord,
        &worker_secret,
        "w-peer-cgu",
        50.0,
        4 * GIB,
        false,
        peer_tc,
    )
    .await;

    let mut tenant_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_secret).await);
    let mut req = make_mock_exec_request("commit-bc-oom", "bc_oom_crate", 100, true, 128 * 1024);
    req.allow_cgu_sharding = true;
    req.normalized_args
        .extend(["-C".to_string(), "opt-level=2".to_string()]);

    let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();

    // Attempt 0: prefers 32 GiB worker with bitcode_shard_spec and 16 GiB Attempt-0 floor.
    let assign0 = recv_assign_job(&mut big_in, Duration::from_secs(5)).await;
    assert!(
        assign0.bitcode_shard_spec.is_some(),
        "Attempt 0 must be bitcode-sharded"
    );
    assert_eq!(assign0.min_memory_bytes, HIGH_MEMORY_JOB_FLOOR_BYTES);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), small_in.message())
            .await
            .is_err(),
        "4 GiB fast worker must not receive Attempt 0 when 32 GiB worker is available"
    );

    // Attempt 0 OOM-kills at 16384 MiB.
    big_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assign0.job_id,
                result: Some(ActionResult {
                    exit_code: 137,
                    stdout: Vec::new(),
                    stderr: b"shardc: compilation exceeded worker memory limit (16384 MiB)\n"
                        .to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 25,
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    // Attempt 1: stays bitcode-sharded on 32 GiB worker with min_memory_bytes == 32 GiB.
    let assign1 = recv_assign_job(&mut big_in, Duration::from_secs(5)).await;
    assert!(
        assign1.bitcode_shard_spec.is_some(),
        "Attempt 1 OOM retry must stay bitcode-sharded"
    );
    assert_eq!(assign1.min_memory_bytes, 32 * GIB);

    // Complete Attempt 1 sharded via peer CGU worker.
    let bc0 = b"BC\xc0\xde-cgu0-oom-retry".to_vec();
    let bc0_digest = blake3::hash(&bc0).to_hex().to_string();
    let bc0_zstd = compress_bitcode_inline(&bc0).unwrap().unwrap();
    big_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                parent_job_id: assign1.job_id.clone(),
                cgu_id: "cgu.0".to_string(),
                bc_digest: bc0_digest,
                bc_raw_size: bc0.len() as u64,
                bc_zstd_inline: bc0_zstd,
            })),
        })
        .await
        .unwrap();

    let cgu_task = match tokio::time::timeout(Duration::from_secs(5), peer_in.message())
        .await
        .expect("timed out waiting for BitcodeCguTask on peer")
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::BitcodeCguTask(t)) => t,
        other => panic!("expected BitcodeCguTask on peer, got {other:?}"),
    };
    assert_eq!(cgu_task.parent_job_id, assign1.job_id);
    assert_eq!(cgu_task.cgu_id, "cgu.0");

    let obj0 = b"\x7fELF-cgu0-oom-retry-obj".to_vec();
    let obj0_digest = blake3::hash(&obj0).to_hex().to_string();
    let obj0_zstd = compress_bitcode_inline(&obj0).unwrap().unwrap();
    peer_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                task_id: cgu_task.task_id,
                parent_job_id: assign1.job_id.clone(),
                cgu_id: "cgu.0".to_string(),
                ok: true,
                error: String::new(),
                obj_digest: obj0_digest.clone(),
                obj_raw_size: obj0.len() as u64,
                obj_zstd_inline: obj0_zstd.clone(),
                duration_ms: 15,
            })),
        })
        .await
        .unwrap();

    let cgu_res = match tokio::time::timeout(Duration::from_secs(5), big_in.message())
        .await
        .expect("timed out waiting for BitcodeCguResult on shard0")
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::BitcodeCguResult(r)) => r,
        other => panic!("expected BitcodeCguResult on shard0, got {other:?}"),
    };
    assert_eq!(cgu_res.cgu_id, "cgu.0");
    assert!(!cgu_res.compile_locally);
    assert_eq!(cgu_res.obj_digest, obj0_digest);
    assert_eq!(cgu_res.obj_zstd_inline, obj0_zstd);

    big_tx
        .send(completed_job_msg(assign1.job_id, 60))
        .await
        .unwrap();

    match recv_execute_terminal_event(&mut stream, Duration::from_secs(5)).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed(exit_code=0), got {other:?}"),
    }

    drop(small_tx);
    drop(big_tx);
    drop(peer_tx);
    coord.shutdown().await;
}
