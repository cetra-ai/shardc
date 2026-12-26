#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use shardc::action_cache::PUBLIC_NAMESPACE;
use shardc::action_key::compute_action_key;
use shardc::cas::{decode_inline_blob, encode_blob_chunks};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::prewarm::{PrewarmStatsJson, SEED_MANIFEST_VERSION, SeedManifest};
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::prewarm_service_client::PrewarmServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BuildSourceProto, BuildStatusProto, CObjectResult, CrateKindProto,
    CrateOutcomeProto, CrateSpanProto, CratesIoHint, ExecuteEvent, ExecuteRequest,
    GetActionResultRequest, GetBuildRequest, GetCObjectResultRequest, GetPrewarmStatsRequest,
    GlibcVersion, InputFile, InputKind, JobCompleted, LeasePrewarmSpecsRequest, LinkMode,
    ListBuildsRequest, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION,
    PrewarmReportOutcomeProto, PutCObjectResultRequest, ReportBuildRequest,
    ReportPrewarmResultRequest, ToolchainInfo, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;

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

    fn telemetry_client(
        channel: CoordinatorChannel,
    ) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        BuildTelemetryServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn prewarm_client(channel: CoordinatorChannel) -> PrewarmServiceClient<CoordinatorChannel> {
        PrewarmServiceClient::new(channel)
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
    worker_id_prefix: Option<&str>,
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
            worker_id_prefix: worker_id_prefix.map(str::to_string),
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap();
    (created.record.token_id, created.plaintext_token)
}

fn sample_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        commit_date: "2025-02-17".to_string(),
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

fn sample_execute_request(manifest: Vec<InputFile>, args: Vec<String>) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.99.1".to_string(),
        rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1.7".to_string(),
        normalized_args: args,
        normalized_env: Vec::new(),
        input_manifest: manifest,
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

async fn register_mock_worker(
    mut wrk: WorkerServiceClient<CoordinatorChannel>,
    worker_id: &str,
    glibc: Option<GlibcVersion>,
    supports_tree_bundles: bool,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![sample_toolchain()],
            glibc_version: glibc,
            auto_install_toolchains: false,
            speed_score: 10.0,
            rtt_ms: 1.0,
            supports_tree_bundles,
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
    let mut stream = wrk
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let first = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker_session gRPC error")
        .expect("worker_session ended before WorkerRegistered");
    assert!(
        matches!(first.msg, Some(coordinator_to_worker::Msg::Registered(_))),
        "expected WorkerRegistered, got {first:?}"
    );
    (tx, stream)
}

async fn recv_assign_job(
    stream: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    worker_label: &str,
) -> shardc::proto::AssignJob {
    let msg = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for AssignJob on {worker_label}"))
        .expect("worker stream gRPC error")
        .expect("worker stream ended before AssignJob");
    match msg.msg {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob on {worker_label}, got {other:?}"),
    }
}

async fn recv_execute_completed(
    stream: &mut tonic::Streaming<ExecuteEvent>,
) -> (ActionResult, u64) {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(execute_event::Event::Completed(res)) => return (res, ev.remote_duration_ms),
            Some(other) => panic!("expected Completed event, got {other:?}"),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn upload_cas_blob(cas: &mut CasServiceClient<CoordinatorChannel>, bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, bytes).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
}

fn make_tree_bundle_bytes(rel_path: &str, contents: &[u8]) -> (Vec<u8>, String) {
    let mut entries = vec![TreeEntry {
        rel_path: rel_path.to_string(),
        kind: TreeEntryKind::Regular {
            is_executable: false,
            data: contents.to_vec(),
        },
    }];
    let bytes = encode_tree_bundle(&mut entries).unwrap();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    (bytes, digest)
}

async fn complete_next_job(
    wrk_tx: &mpsc::Sender<WorkerToCoordinator>,
    wrk_rx: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    duration_ms: u64,
    out_digest: String,
    out_len: u64,
) {
    let aj = recv_assign_job(wrk_rx, "w-t4-1").await;
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libserde.rlib".to_string(),
                        digest: out_digest,
                        size_bytes: out_len,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
}

async fn poll_prewarm_stats_until(
    pw_prewarm: &mut PrewarmServiceClient<CoordinatorChannel>,
    expected_events: u64,
    expected_pending: u64,
) -> shardc::proto::GetPrewarmStatsResponse {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let stats = pw_prewarm
            .get_prewarm_stats(GetPrewarmStatsRequest {})
            .await
            .unwrap()
            .into_inner();
        if stats.total_demand_events == expected_events && stats.pending_count == expected_pending {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for prewarm stats (expected events={expected_events}, pending={expected_pending}); got {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_e2e_cross_glibc_proc_macro_public_hit_and_monotonic_guard() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |_| {},
    )
    .await;

    let (_pw_id, pw_secret) = create_token(
        &coord,
        AuthRole::Prewarmer,
        None,
        &["default"],
        None,
        None,
        "m11-t1-pw",
    );
    let (_ta_id, tenant_a_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t1-tenant-a",
    );
    let (_tb_id, tenant_b_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t1-tenant-b",
    );
    let (_w235_id, w235_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-235"),
        None,
        "m11-t1-w235",
    );
    let (_w243_id, w243_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-243"),
        None,
        "m11-t1-w243",
    );
    let (_w231_id, w231_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-231"),
        None,
        "m11-t1-w231",
    );

    let g231 = GlibcVersion {
        major: 2,
        minor: 31,
    };
    let g235 = GlibcVersion {
        major: 2,
        minor: 35,
    };
    let g243 = GlibcVersion {
        major: 2,
        minor: 43,
    };

    let mut pw_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut pw_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut tenant_a_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut tenant_b_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_secret).await);

    let mut w235_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&w235_secret).await);
    let mut w243_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&w243_secret).await);
    let mut w231_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&w231_secret).await);

    // Register w-235 first so Part A routes max_worker_glibc=2.35 deterministically to w-235.
    let (w235_tx, mut w235_rx) = register_mock_worker(
        TestCoordinator::worker_client(coord.connect_channel_with_secret(&w235_secret).await),
        "w-235",
        Some(g235),
        false,
    )
    .await;

    let src1_digest = upload_cas_blob(&mut pw_cas, b"#[proc_macro] pub fn m11_pm1() {}").await;
    let make_pm_req = |src_digest: &str, max_g: GlibcVersion| {
        let mut req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest.to_string(),
                symlink_target: String::new(),
            }],
            vec![
                "--crate-name".to_string(),
                "m11_pm".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
        );
        req.link_mode = LinkMode::WorkerNativeLibc as i32;
        req.max_worker_glibc = Some(max_g);
        req
    };

    let pm1_key = compute_action_key(&make_pm_req(&src1_digest, g235));
    assert_eq!(
        compute_action_key(&make_pm_req(&src1_digest, g243)),
        pm1_key
    );
    assert_eq!(
        compute_action_key(&make_pm_req(&src1_digest, g231)),
        pm1_key
    );

    // Part A: Prewarmer stores WorkerNativeLibc proc-macro with linked_glibc = 2.35 in public.
    let mut pw_stream = pw_exec
        .execute(make_pm_req(&src1_digest, g235))
        .await
        .unwrap()
        .into_inner();
    let aj_part_a = recv_assign_job(&mut w235_rx, "w-235").await;
    let out_235_bytes = b"ELF-proc-macro-glibc-2.35".to_vec();
    let out_235_digest = upload_cas_blob(&mut w235_cas, &out_235_bytes).await;
    w235_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_part_a.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libm11_pm.so".to_string(),
                        digest: out_235_digest.clone(),
                        size_bytes: out_235_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: Some(g235),
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 25,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let (pw_res, pw_dur) = recv_execute_completed(&mut pw_stream).await;
    assert_eq!(pw_res.linked_glibc, Some(g235));
    assert!(pw_dur > 0);
    assert!(
        coord
            .state
            .action_cache
            .get_in(PUBLIC_NAMESPACE, &pm1_key)
            .unwrap()
            .is_some(),
        "Prewarmer must populate PUBLIC_NAMESPACE AC"
    );

    // Tenant A (max_worker_glibc = 2.43) hits public cache via both GetActionResult and Execute.
    let ta_ac = tenant_a_exec
        .get_action_result(GetActionResultRequest {
            action_key: pm1_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: Some(g243),
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ta_ac.hit, "Tenant A (2.43) must hit 2.35 public proc-macro");
    assert_eq!(ta_ac.result.as_ref().unwrap().linked_glibc, Some(g235));
    assert_eq!(
        ta_ac.result.as_ref().unwrap().outputs[0].digest,
        out_235_digest
    );

    let mut ta_exec_stream = tenant_a_exec
        .execute(make_pm_req(&src1_digest, g243))
        .await
        .unwrap()
        .into_inner();
    let (ta_res, ta_dur) = recv_execute_completed(&mut ta_exec_stream).await;
    assert_eq!(ta_dur, 0, "Tenant A Execute must be a public AC hit");
    assert_eq!(ta_res.linked_glibc, Some(g235));
    assert_eq!(ta_res.outputs[0].digest, out_235_digest);

    // Tenant B (max_worker_glibc = 2.31) gets fail-closed cache miss (2.35 > 2.31).
    let tb_ac = tenant_b_exec
        .get_action_result(GetActionResultRequest {
            action_key: pm1_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: Some(g231),
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !tb_ac.hit,
        "Tenant B (2.31) must miss fail-closed when public entry is 2.35"
    );
    assert_eq!(
        coord
            .state
            .action_cache
            .get_in(PUBLIC_NAMESPACE, &pm1_key)
            .unwrap()
            .unwrap()
            .linked_glibc,
        Some(g235),
        "fail-closed miss must NOT evict 2.35 public entry"
    );

    // Part B: Monotonic overwrite guard with concurrent 2.43 + 2.35 execution.
    // Drop w-235 momentarily and register w-243 so the 2.43 request deterministically lands on w-243.
    drop(w235_tx);
    drop(w235_rx);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (w243_tx, mut w243_rx) = register_mock_worker(
        TestCoordinator::worker_client(coord.connect_channel_with_secret(&w243_secret).await),
        "w-243",
        Some(g243),
        false,
    )
    .await;

    let src2_digest = upload_cas_blob(&mut pw_cas, b"#[proc_macro] pub fn m11_pm2() {}").await;
    let pm2_key = compute_action_key(&make_pm_req(&src2_digest, g235));

    // 1. Prewarmer sends 2.43 request -> misses AC and dispatches to w-243 (held in flight).
    let mut pw_exec_2 =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut s_243 = pw_exec_2
        .execute(make_pm_req(&src2_digest, g243))
        .await
        .unwrap()
        .into_inner();
    let aj_243 = recv_assign_job(&mut w243_rx, "w-243").await;

    // 2. Register w-235 and send concurrent 2.35 request -> w-243 (2.43 > 2.35) is ineligible, so it goes to w-235.
    let (w235_tx2, mut w235_rx2) = register_mock_worker(
        TestCoordinator::worker_client(coord.connect_channel_with_secret(&w235_secret).await),
        "w-235",
        Some(g235),
        false,
    )
    .await;
    let mut s_235 = pw_exec
        .execute(make_pm_req(&src2_digest, g235))
        .await
        .unwrap()
        .into_inner();
    let aj_235 = recv_assign_job(&mut w235_rx2, "w-235").await;

    // 3. w-235 commits 2.35 FIRST.
    let out2_235_bytes = b"ELF-pm2-glibc-2.35".to_vec();
    let out2_235_digest = upload_cas_blob(&mut w235_cas, &out2_235_bytes).await;
    w235_tx2
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_235.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libm11_pm.so".to_string(),
                        digest: out2_235_digest.clone(),
                        size_bytes: out2_235_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: Some(g235),
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 20,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let (res_235, _) = recv_execute_completed(&mut s_235).await;
    assert_eq!(res_235.linked_glibc, Some(g235));

    // 4. w-243 commits 2.43 AFTER 2.35 committed -> monotonic guard preserves 2.35 in public AC!
    let out2_243_bytes = b"ELF-pm2-glibc-2.43".to_vec();
    let out2_243_digest = upload_cas_blob(&mut w243_cas, &out2_243_bytes).await;
    w243_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_243.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libm11_pm.so".to_string(),
                        digest: out2_243_digest,
                        size_bytes: out2_243_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: Some(g243),
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 20,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let (res_243, _) = recv_execute_completed(&mut s_243).await;
    assert_eq!(res_243.linked_glibc, Some(g243));

    let after_race = tenant_a_exec
        .get_action_result(GetActionResultRequest {
            action_key: pm2_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: Some(g235),
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        after_race.hit,
        "monotonic guard must preserve 2.35 entry after late 2.43 completion"
    );
    assert_eq!(after_race.result.as_ref().unwrap().linked_glibc, Some(g235));
    assert_eq!(
        after_race.result.as_ref().unwrap().outputs[0].digest,
        out2_235_digest
    );

    // Part C: Register w-231 and execute pm2 with max_worker_glibc = 2.31 -> misses AC (2.35 > 2.31),
    // compiles on w-231, and replaces 2.35 with lower glibc 2.31!
    let (w231_tx, mut w231_rx) = register_mock_worker(
        TestCoordinator::worker_client(coord.connect_channel_with_secret(&w231_secret).await),
        "w-231",
        Some(g231),
        false,
    )
    .await;

    let mut s_231 = pw_exec
        .execute(make_pm_req(&src2_digest, g231))
        .await
        .unwrap()
        .into_inner();
    let aj_231 = recv_assign_job(&mut w231_rx, "w-231").await;
    let out2_231_bytes = b"ELF-pm2-glibc-2.31".to_vec();
    let out2_231_digest = upload_cas_blob(&mut w231_cas, &out2_231_bytes).await;
    w231_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_231.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libm11_pm.so".to_string(),
                        digest: out2_231_digest.clone(),
                        size_bytes: out2_231_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: Some(g231),
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 20,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let (res_231, dur_231) = recv_execute_completed(&mut s_231).await;
    assert!(dur_231 > 0);
    assert_eq!(res_231.linked_glibc, Some(g231));

    let after_replace = tenant_b_exec
        .get_action_result(GetActionResultRequest {
            action_key: pm2_key,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: Some(g231),
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        after_replace.hit,
        "2.31 execution must replace 2.35 entry with 2.31"
    );
    assert_eq!(
        after_replace.result.as_ref().unwrap().linked_glibc,
        Some(g231)
    );
    assert_eq!(
        after_replace.result.as_ref().unwrap().outputs[0].digest,
        out2_231_digest
    );

    drop(w231_tx);
    drop(w235_tx2);
    drop(w243_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_e2e_public_c_action_cache_prewarmer_and_tenant_hit() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.allow_client_c_cache_writes = true;
        },
    )
    .await;

    let (_pw_id, pw_secret) = create_token(
        &coord,
        AuthRole::Prewarmer,
        None,
        &["default"],
        None,
        None,
        "m11-t2-pw",
    );
    let (_ta_id, tenant_a_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t2-tenant-a",
    );
    let (_tb_id, tenant_b_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t2-tenant-b",
    );

    let mut pw_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut pw_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut ta_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut ta_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut tb_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_secret).await);

    // 1. Prewarmer uploads C object blob to CAS and stores result via PutCObjectResult -> PUBLIC_NAMESPACE.
    let pub_obj_bytes = b"ELF-prewarmed-c-object-zstd-payload".to_vec();
    let pub_obj_digest = upload_cas_blob(&mut pw_cas, &pub_obj_bytes).await;
    let pub_c_key = blake3::hash(b"m11-public-c-key").to_hex().to_string();
    let pub_c_res = CObjectResult {
        exit_code: 0,
        stdout: Vec::new(),
        stderr: Vec::new(),
        object_file: Some(OutputFile {
            rel_path: "zlib_crc32.o".to_string(),
            digest: pub_obj_digest.clone(),
            size_bytes: pub_obj_bytes.len() as u64,
            is_executable: false,
        }),
    };

    let put_resp = pw_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: pub_c_key.clone(),
            result: Some(pub_c_res.clone()),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(put_resp.stored);
    assert!(
        coord
            .state
            .cas_visibility
            .as_ref()
            .unwrap()
            .is_public(&pub_obj_digest),
        "Prewarmer C object blob must be recorded in PUBLIC_NAMESPACE"
    );
    assert_eq!(
        coord
            .state
            .action_cache
            .get_c_object_in(PUBLIC_NAMESPACE, &pub_c_key)
            .unwrap(),
        Some(pub_c_res.clone())
    );

    // 2. Fresh Tenant A and Tenant B hit PUBLIC_NAMESPACE via GetCObjectResult.
    for (label, exec_cli) in [("tenant-a", &mut ta_exec), ("tenant-b", &mut tb_exec)] {
        let get_resp = exec_cli
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: pub_c_key.clone(),
                session_id: format!("{label}-sess"),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(get_resp.hit, "{label} must hit public C object cache");
        assert_eq!(get_resp.result, Some(pub_c_res.clone()));
        let (decoded_digest, decoded_bytes) = decode_inline_blob(
            get_resp.inline_object.unwrap(),
            MAX_GRPC_MESSAGE_BYTES,
        )
        .unwrap();
        assert_eq!(decoded_digest, pub_obj_digest);
        assert_eq!(
            decoded_bytes,
            pub_obj_bytes,
            "{label} must receive C object bytes"
        );
    }

    // 3. Tenant A private C object write remains isolated from Tenant B.
    let priv_obj_bytes = b"tenant-a-private-c-obj".to_vec();
    let priv_obj_digest = upload_cas_blob(&mut ta_cas, &priv_obj_bytes).await;
    let priv_c_key = blake3::hash(b"m11-tenant-a-priv-c-key").to_hex().to_string();
    let priv_put = ta_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: priv_c_key.clone(),
            result: Some(CObjectResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                object_file: Some(OutputFile {
                    rel_path: "secret.o".to_string(),
                    digest: priv_obj_digest,
                    size_bytes: priv_obj_bytes.len() as u64,
                    is_executable: false,
                }),
            }),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(priv_put.stored);

    let tb_priv_get = tb_exec
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: priv_c_key,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !tb_priv_get.hit,
        "Tenant B must NOT hit Tenant A's private C object"
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_e2e_builds_512_span_priority_retention() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |_| {},
    )
    .await;

    let (_ta_id, tenant_a_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t3-acme",
    );

    let mut bt =
        TestCoordinator::telemetry_client(coord.connect_channel_with_secret(&tenant_a_secret).await);

    let mut spans = Vec::with_capacity(620);
    for idx in 0..618u64 {
        spans.push(CrateSpanProto {
            crate_name: format!("crate_{idx:04}"),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
            start_ms: idx * 10,
            duration_ms: 20,
            estimated_local_ms: 50,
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
        });
    }
    // Span #618: CompileError
    spans.push(CrateSpanProto {
        crate_name: "crate_0618_err".to_string(),
        kind: CrateKindProto::CrateKindLib as i32,
        outcome: CrateOutcomeProto::CrateOutcomeCompileError as i32,
        start_ms: 6_180,
        duration_ms: 5,
        estimated_local_ms: 10,
        fallback_reason: String::new(),
        stderr_snippet: "error[E0308]: mismatched types".to_string(),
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
    });
    // Span #619: slow CrateKindBin (350_000ms)
    spans.push(CrateSpanProto {
        crate_name: "crate_0619_slow_bin".to_string(),
        kind: CrateKindProto::CrateKindBin as i32,
        outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
        start_ms: 6_190,
        duration_ms: 350_000,
        estimated_local_ms: 500_000,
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
    });

    let build_id = bt
        .report_build(ReportBuildRequest {
            repo: "acme/monorepo".to_string(),
            branch: "main".to_string(),
            commit_sha: "abc123def456".to_string(),
            command: "cargo build --workspace".to_string(),
            source: BuildSourceProto::BuildSourceGithubActions as i32,
            status: BuildStatusProto::BuildStatusFailed as i32,
            started_at_unix_ms: now_unix_ms(),
            wall_ms: 356_190,
            estimated_local_ms: 530_900,
            cache_hits: 618,
            total_crates: 620,
            thin_target_bytes_skipped: 1024 * 1024,
            peak_cores: 32,
            spans,
            offload_category_counts: std::collections::HashMap::new(),
            fallback_reason_counts: std::collections::HashMap::new(),
            client_version: String::new(),
            build_script_summary: None,
            build_script_events: Vec::new(),
            dtlto_summary: None,
        })
        .await
        .unwrap()
        .into_inner()
        .build_id;

    let detail = bt
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(detail.spans.len(), 512, "GetBuild must retain exactly 512 spans");
    assert!(
        detail
            .spans
            .windows(2)
            .all(|w| w[0].start_ms <= w[1].start_ms),
        "retained spans must be sorted by start_ms ascending"
    );

    let err_span = detail
        .spans
        .iter()
        .find(|s| s.crate_name == "crate_0618_err")
        .expect("CompileError span #618 must be retained");
    assert_eq!(
        err_span.outcome,
        CrateOutcomeProto::CrateOutcomeCompileError as i32
    );

    let slow_bin_span = detail
        .spans
        .iter()
        .find(|s| s.crate_name == "crate_0619_slow_bin")
        .expect("slow CrateKindBin span #619 must be retained");
    assert_eq!(slow_bin_span.kind, CrateKindProto::CrateKindBin as i32);
    assert_eq!(slow_bin_span.duration_ms, 350_000);

    // Search index covers all incoming spans (not just retained 512), finding crate #610 and #0000.
    for target_crate in ["crate_0610", "crate_0000"] {
        let list_resp = bt
            .list_builds(ListBuildsRequest {
                query: Some(target_crate.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            list_resp.builds.len(),
            1,
            "ListBuilds query '{target_crate}' must find build"
        );
        assert_eq!(list_resp.builds[0].build_id, build_id);
    }

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_e2e_demand_queue_enqueue_lease_report_and_rbac() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.prewarm_queue_enabled = true;
            cfg.coordinator.prewarm_min_compile_ms = 50;
        },
    )
    .await;

    let (_pw_id, pw_secret) = create_token(
        &coord,
        AuthRole::Prewarmer,
        None,
        &["default"],
        None,
        None,
        "m11-t4-pw",
    );
    let (_ta_id, tenant_a_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t4-tenant-a",
    );
    let (_tb_id, tenant_b_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t4-tenant-b",
    );
    let (_wrk_id, worker_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-t4"),
        None,
        "m11-t4-worker",
    );

    let mut pw_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut pw_prewarm =
        TestCoordinator::prewarm_client(coord.connect_channel_with_secret(&pw_secret).await);
    let mut ta_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut ta_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut ta_prewarm =
        TestCoordinator::prewarm_client(coord.connect_channel_with_secret(&tenant_a_secret).await);
    let mut tb_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_secret).await);
    let mut wrk_cas =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&worker_secret).await);

    let (wrk_tx, mut wrk_rx) = register_mock_worker(
        TestCoordinator::worker_client(coord.connect_channel_with_secret(&worker_secret).await),
        "w-t4-1",
        Some(GlibcVersion {
            major: 2,
            minor: 39,
        }),
        true,
    )
    .await;

    // 1. Register verified public "src" TreeBundle and private tenant "src" TreeBundle.
    let (pub_bundle_bytes, pub_bundle_digest) =
        make_tree_bundle_bytes("lib.rs", b"pub fn serde_stub() {}\n");
    let uploaded_pub_digest = upload_cas_blob(&mut pw_cas, &pub_bundle_bytes).await;
    assert_eq!(uploaded_pub_digest, pub_bundle_digest);
    coord
        .state
        .cas_visibility
        .as_ref()
        .unwrap()
        .record_blob(
            PUBLIC_NAMESPACE,
            &pub_bundle_digest,
            pub_bundle_bytes.len() as u64,
        )
        .unwrap();
    assert!(
        coord
            .state
            .cas_visibility
            .as_ref()
            .unwrap()
            .is_public(&pub_bundle_digest)
    );

    let (priv_bundle_bytes, priv_bundle_digest) =
        make_tree_bundle_bytes("lib.rs", b"pub fn private_secret() {}\n");
    let uploaded_priv_digest = upload_cas_blob(&mut ta_cas, &priv_bundle_bytes).await;
    assert_eq!(uploaded_priv_digest, priv_bundle_digest);
    assert!(
        !coord
            .state
            .cas_visibility
            .as_ref()
            .unwrap()
            .is_public(&priv_bundle_digest)
    );

    let out_bytes = b"rlib-compiled-output".to_vec();
    let out_digest = upload_cas_blob(&mut wrk_cas, &out_bytes).await;

    let make_crates_io_lib_req = |crate_name: &str, bundle_digest: &str| {
        let mut req = sample_execute_request(
            vec![InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.to_string(),
                symlink_target: String::new(),
            }],
            vec![
                "--crate-name".to_string(),
                crate_name.replace('-', "_"),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--cfg".to_string(),
                "feature=\"derive\"".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
        );
        req.crates_io_hints = vec![CratesIoHint {
            bundle_digest: bundle_digest.to_string(),
            crate_name: crate_name.to_string(),
            crate_version: "1.0.219".to_string(),
            package_sha256: "a".repeat(64),
        }];
        req
    };

    // 2. Tenant A misses on heavy verified crates.io lib -> enqueued (total_demand_events=1, pending_count=1).
    let valid_req = make_crates_io_lib_req("serde", &pub_bundle_digest);
    let mut ta_s1 = ta_exec
        .execute(valid_req.clone())
        .await
        .unwrap()
        .into_inner();
    complete_next_job(
        &wrk_tx,
        &mut wrk_rx,
        150,
        out_digest.clone(),
        out_bytes.len() as u64,
    )
    .await;
    let (_res1, dur1) = recv_execute_completed(&mut ta_s1).await;
    assert!(dur1 > 0);
    poll_prewarm_stats_until(&mut pw_prewarm, 1, 1).await;

    // 3. Tenant B misses on the SAME crate (bypassing Tenant A's private AC without no_cache=true!)
    //    -> total_demand_events=2, pending_count=1.
    let mut tb_s1 = tb_exec.execute(valid_req).await.unwrap().into_inner();
    complete_next_job(
        &wrk_tx,
        &mut wrk_rx,
        220,
        out_digest.clone(),
        out_bytes.len() as u64,
    )
    .await;
    let (_res2, dur2) = recv_execute_completed(&mut tb_s1).await;
    assert!(dur2 > 0);
    poll_prewarm_stats_until(&mut pw_prewarm, 2, 1).await;

    // 4. Negative cases must NOT be enqueued:
    // 4a. Forged private CratesIoHint (bundle_digest is private, not in PUBLIC_NAMESPACE).
    let forged_req = make_crates_io_lib_req("forged-crate", &priv_bundle_digest);
    let mut ta_forged = ta_exec.execute(forged_req).await.unwrap().into_inner();
    complete_next_job(
        &wrk_tx,
        &mut wrk_rx,
        200,
        out_digest.clone(),
        out_bytes.len() as u64,
    )
    .await;
    recv_execute_completed(&mut ta_forged).await;

    // 4b. Workspace crate (private src, is_workspace_crate = true, no CratesIoHint).
    let mut ws_req = sample_execute_request(
        vec![InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: priv_bundle_digest.clone(),
            symlink_target: String::new(),
        }],
        vec![
            "--crate-name".to_string(),
            "my_workspace_crate".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
    );
    ws_req.is_workspace_crate = true;
    let mut ta_ws = ta_exec.execute(ws_req).await.unwrap().into_inner();
    complete_next_job(
        &wrk_tx,
        &mut wrk_rx,
        200,
        out_digest.clone(),
        out_bytes.len() as u64,
    )
    .await;
    recv_execute_completed(&mut ta_ws).await;

    // 4c. build_script_build (even with a public bundle + hint).
    let mut bs_req = sample_execute_request(
        vec![InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: pub_bundle_digest.clone(),
            symlink_target: String::new(),
        }],
        vec![
            "--crate-name".to_string(),
            "build_script_build".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
    );
    bs_req.crates_io_hints = vec![CratesIoHint {
        bundle_digest: pub_bundle_digest.clone(),
        crate_name: "serde".to_string(),
        crate_version: "1.0.219".to_string(),
        package_sha256: "a".repeat(64),
    }];
    let mut ta_bs = ta_exec.execute(bs_req).await.unwrap().into_inner();
    complete_next_job(&wrk_tx, &mut wrk_rx, 200, out_digest, out_bytes.len() as u64).await;
    recv_execute_completed(&mut ta_bs).await;

    // Give background record_miss tasks a short window to settle, then assert counts did not grow.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stats_after_neg = pw_prewarm
        .get_prewarm_stats(GetPrewarmStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        stats_after_neg.total_demand_events, 2,
        "forged private hint, workspace crate, and build_script_build must not enqueue"
    );
    assert_eq!(stats_after_neg.pending_count, 1);

    // 5. Tenant RBAC: LeasePrewarmSpecs & GetPrewarmStats return PERMISSION_DENIED.
    let err_lease = ta_prewarm
        .lease_prewarm_specs(LeasePrewarmSpecsRequest {
            limit: 4,
            lease_secs: 60,
            worker_id: "tenant-trying-lease".to_string(),
            rustc_releases: vec![],
            target_triples: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err_lease.code(), Code::PermissionDenied);

    let err_stats = ta_prewarm
        .get_prewarm_stats(GetPrewarmStatsRequest {})
        .await
        .unwrap_err();
    assert_eq!(err_stats.code(), Code::PermissionDenied);

    // 6. Prewarmer leases (verifying demand_count == 2), reports Completed, observes completed_count=1, pending_count=0.
    let leased = pw_prewarm
        .lease_prewarm_specs(LeasePrewarmSpecsRequest {
            limit: 4,
            lease_secs: 120,
            worker_id: "pw-e2e-1".to_string(),
            rustc_releases: vec![],
            target_triples: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .specs;
    assert_eq!(leased.len(), 1);
    let spec = &leased[0];
    assert_eq!(spec.crate_name, "serde");
    assert_eq!(spec.crate_version, "1.0.219");
    assert_eq!(spec.rustc_release, "1.99.1");
    assert_eq!(spec.target_triple, "x86_64-unknown-linux-gnu");
    assert_eq!(spec.profile_preset, "dev");
    assert_eq!(spec.features, vec!["derive".to_string()]);
    assert_eq!(spec.demand_count, 2);
    assert_eq!(spec.max_compile_ms, 220);

    let report_resp = pw_prewarm
        .report_prewarm_result(ReportPrewarmResultRequest {
            spec_hash: spec.spec_hash.clone(),
            worker_id: "pw-e2e-1".to_string(),
            outcome: PrewarmReportOutcomeProto::PrewarmOutcomeCompleted as i32,
            error_message: String::new(),
            compile_ms: 190,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(report_resp.accepted);

    let final_stats = pw_prewarm
        .get_prewarm_stats(GetPrewarmStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(final_stats.completed_count, 1);
    assert_eq!(final_stats.pending_count, 0);
    assert_eq!(final_stats.leased_count, 0);
    assert_eq!(final_stats.failed_count, 0);
    assert_eq!(final_stats.total_demand_events, 2);

    drop(wrk_tx);
    coord.shutdown().await;
}

fn write_token_file(path: &Path, token: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, format!("{token}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
}

fn append_tar_csv(builder: &mut tar::Builder<GzEncoder<Vec<u8>>>, path: &str, body: &str) {
    let bytes = body.as_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder.append_data(&mut header, path, bytes).unwrap();
}

async fn run_shardc_cli(isolation_dir: &Path, args: &[&str]) -> Output {
    let xdg_cfg = isolation_dir.join("xdg_config");
    let xdg_rt = isolation_dir.join("xdg_runtime");
    fs::create_dir_all(&xdg_cfg).unwrap();
    fs::create_dir_all(&xdg_rt).unwrap();
    fs::set_permissions(&xdg_rt, fs::Permissions::from_mode(0o700)).unwrap();

    let mut cmd = tokio::process::Command::new(SHARDC_BIN);
    for var in SANITIZED_ENV_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        if let Some(s) = key.to_str()
            && (s.starts_with("SHARDC_") || s.starts_with("CARGO_"))
        {
            cmd.env_remove(&key);
        }
    }
    cmd.env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(args);

    tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .unwrap_or_else(|_| panic!("timed out running shardc {args:?}"))
        .unwrap_or_else(|e| panic!("failed to execute shardc {args:?}: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m11_e2e_cli_prewarm_commands_and_whoami_role_gate() {
    let work_dir = TempDir::new().unwrap();
    let home_dir = work_dir.path().join("home");
    fs::create_dir_all(&home_dir).unwrap();

    // 1. `shardc prewarm generate-seed` against a synthetic .tar.gz -> valid seed.json.
    let dump_path = work_dir.path().join("db-dump.tar.gz");
    let seed_path = work_dir.path().join("out").join("seed.json");
    {
        let crates_csv = "id,name,downloads\n1,itoa,10000\n2,ryu,5000\n";
        let crate_downloads_csv = "crate_id,downloads\n1,25000\n2,12000\n";
        let versions_csv = "id,crate_id,num,yanked,downloads,links,has_lib\n10,1,1.0.14,f,100,,t\n20,2,1.0.18,f,50,,t\n";
        let dependencies_csv = "version_id,crate_id,kind\n20,1,0\n";

        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        append_tar_csv(
            &mut builder,
            "2026-12-10/data/crate_downloads.csv",
            crate_downloads_csv,
        );
        append_tar_csv(&mut builder, "2026-12-10/data/crates.csv", crates_csv);
        append_tar_csv(
            &mut builder,
            "2026-12-10/data/dependencies.csv",
            dependencies_csv,
        );
        append_tar_csv(&mut builder, "2026-12-10/data/versions.csv", versions_csv);
        let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
        fs::write(&dump_path, gz_bytes).unwrap();
    }

    let gen_out = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "generate-seed",
            "--dump",
            dump_path.to_str().unwrap(),
            "--out",
            seed_path.to_str().unwrap(),
            "--limit",
            "10",
            "--max-deps",
            "2",
            "--versions-per-crate",
            "1",
        ],
    )
    .await;
    assert!(
        gen_out.status.success(),
        "generate-seed failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let manifest: SeedManifest =
        serde_json::from_str(&fs::read_to_string(&seed_path).unwrap()).unwrap();
    assert_eq!(manifest.version, SEED_MANIFEST_VERSION);
    assert_eq!(manifest.crates.len(), 2);
    assert_eq!(manifest.crates[0].name, "itoa");
    assert_eq!(manifest.crates[0].version, "1.0.14");
    assert_eq!(manifest.crates[0].downloads, 25000);
    assert_eq!(manifest.crates[0].reverse_deps, 1);

    // 2. `shardc prewarm seed --dry-run` -> exits 0 without connecting to any coordinator.
    let dry_out = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "seed",
            "--manifest",
            seed_path.to_str().unwrap(),
            "--profiles",
            "dev,release-abort",
            "--batch-size",
            "5",
            "--coordinator",
            "https://127.0.0.1:1",
            "--dry-run",
        ],
    )
    .await;
    assert!(
        dry_out.status.success(),
        "seed --dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_stdout.contains("Dry run: 2 crates across 1 batch(es) and 2 profile(s)"));
    assert!(dry_stdout.contains("version = \"=1.0.14\""));

    // Start HTTPS multi-tenant coordinator for live WhoAmI gate, stats, and daemon tests.
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.prewarm_queue_enabled = true;
        },
    )
    .await;

    let (_pw_id, pw_secret) = create_token(
        &coord,
        AuthRole::Prewarmer,
        None,
        &["default"],
        None,
        None,
        "m11-t5-pw",
    );
    let (_ta_id, tenant_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-cli-test"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m11-t5-tenant",
    );

    let pw_tok_file = write_token_file(&work_dir.path().join("pw.tok"), pw_secret.as_str());
    let tenant_tok_file =
        write_token_file(&work_dir.path().join("tenant.tok"), tenant_secret.as_str());

    // 3. `shardc prewarm seed` & `shardc prewarm daemon --once` with Tenant token -> fail fast with role error (D1).
    let seed_denied = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "seed",
            "--manifest",
            seed_path.to_str().unwrap(),
            "--coordinator",
            &coord.coord_url,
            "--tls-ca-cert",
            ca_pem.to_str().unwrap(),
            "--auth-token-file",
            tenant_tok_file.to_str().unwrap(),
        ],
    )
    .await;
    assert!(
        !seed_denied.status.success(),
        "seed with Tenant token must fail"
    );
    let seed_denied_stderr = String::from_utf8_lossy(&seed_denied.stderr);
    assert!(
        seed_denied_stderr.contains("prewarmer") && seed_denied_stderr.contains("tenant"),
        "expected D1 WhoAmI role error in seed stderr, got: {seed_denied_stderr}"
    );

    let daemon_denied = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "daemon",
            "--coordinator",
            &coord.coord_url,
            "--tls-ca-cert",
            ca_pem.to_str().unwrap(),
            "--auth-token-file",
            tenant_tok_file.to_str().unwrap(),
            "--worker-id",
            "pw-denied-test",
            "--once",
        ],
    )
    .await;
    assert!(
        !daemon_denied.status.success(),
        "daemon --once with Tenant token must fail"
    );
    let daemon_denied_stderr = String::from_utf8_lossy(&daemon_denied.stderr);
    assert!(
        daemon_denied_stderr.contains("prewarmer") && daemon_denied_stderr.contains("tenant"),
        "expected D1 WhoAmI role error in daemon stderr, got: {daemon_denied_stderr}"
    );

    // 4. `shardc prewarm stats --json` and `shardc prewarm daemon --once` (empty queue) with Prewarmer token.
    let stats_out = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "stats",
            "--coordinator",
            &coord.coord_url,
            "--tls-ca-cert",
            ca_pem.to_str().unwrap(),
            "--auth-token-file",
            pw_tok_file.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        stats_out.status.success(),
        "stats --json failed: {}",
        String::from_utf8_lossy(&stats_out.stderr)
    );
    let stats_json: PrewarmStatsJson =
        serde_json::from_slice(&stats_out.stdout).expect("valid PrewarmStatsJson");
    assert_eq!(stats_json.pending_count, 0);
    assert_eq!(stats_json.leased_count, 0);
    assert_eq!(stats_json.completed_count, 0);
    assert_eq!(stats_json.failed_count, 0);
    assert_eq!(stats_json.total_demand_events, 0);

    let daemon_ok = run_shardc_cli(
        &home_dir,
        &[
            "prewarm",
            "daemon",
            "--coordinator",
            &coord.coord_url,
            "--tls-ca-cert",
            ca_pem.to_str().unwrap(),
            "--auth-token-file",
            pw_tok_file.to_str().unwrap(),
            "--worker-id",
            "pw-cli-e2e",
            "--once",
        ],
    )
    .await;
    assert!(
        daemon_ok.status.success(),
        "daemon --once on empty queue failed: {}",
        String::from_utf8_lossy(&daemon_ok.stderr)
    );

    coord.shutdown().await;
}
