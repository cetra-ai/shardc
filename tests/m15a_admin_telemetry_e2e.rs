#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthPrincipal, AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::state::{AssignCJobOutcome, AssignDecision};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, ActiveJobKind, AdminEventCategory, AdminEventSeverity, BitcodeCguDone,
    BuildSourceProto, BuildStatusProto, ClangToolchainInfo, CrateKindProto, CrateOutcomeProto,
    CrateSpanProto, DrainWorkerRequest, ExecuteRequest, GetAdminOverviewRequest, GetBuildRequest,
    JobCompleted, JobExecutionError, LinkMode, ListAdminEventsRequest, ListBuildsRequest,
    ListWorkersRequest, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ReportBuildRequest,
    SetTenantSuspendedRequest, ShardCompileError, ToolchainInfo, UpdateTenantQuotasRequest,
    WorkerHeartbeat, WorkerRegister, WorkerRegistered, WorkerToCoordinator, coordinator_to_worker,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;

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
            "/CN=shardc-m15a-test-ca",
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
    _dir: TempDir,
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
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.tls_cert = Some(server_pem);
        cfg.coordinator.tls_key = Some(server_key);
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.enable_bitcode_sharding = true;

        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _dir: dir,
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
        allowed_pools: &[&str],
        quotas: Option<TenantQuotas>,
        label: &str,
    ) -> AuthTokenSecret {
        let store = self
            .state
            .auth_store
            .as_ref()
            .expect("auth_store initialized in multi-tenant mode");
        store
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(ToString::to_string),
                allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
                worker_id_prefix: None,
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn connect_channel(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn admin_client(ch: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(ch: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn build_telemetry_client(
        ch: CoordinatorChannel,
    ) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        BuildTelemetryServiceClient::new(ch)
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

fn mock_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.99.0-nightly".to_string(),
        commit_hash: "abcdef1234567890".to_string(),
        commit_date: "2026-11-03".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "21.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: true,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: true,
        llvm_targets: vec!["x86_64".to_string()],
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

fn mock_clang_toolchain() -> ClangToolchainInfo {
    ClangToolchainInfo {
        clang_version: "19.1.7".to_string(),
        version_banner: "clang 19.1.7".to_string(),
        supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
        supported_languages: vec!["c".to_string(), "c++".to_string()],
        target_capabilities: Vec::new(),
    }
}

fn mock_rust_execute_request(crate_name: &str) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.99.0-nightly".to_string(),
        rustc_commit_hash: "abcdef1234567890".to_string(),
        rustc_commit_date: "2026-11-03".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "21.1".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        estimated_duration_ms: 100,
        allow_cgu_sharding: true,
        link_mode: LinkMode::None as i32,
        ..Default::default()
    }
}

async fn connect_mock_worker(
    coord: &TestCoordinator,
    worker_tok: &AuthTokenSecret,
    worker_id: &str,
    pool: &str,
) -> (
    WorkerRegistered,
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect_channel(worker_tok).await;
    let mut client = TestCoordinator::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    let reg = WorkerRegister {
        worker_id: worker_id.to_string(),
        cpu_cores: 8,
        max_concurrent_jobs: 8,
        toolchains: vec![mock_toolchain()],
        speed_score: 5.0,
        tenant_pool: pool.to_string(),
        sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
        clang: Some(mock_clang_toolchain()),
        ..Default::default()
    };
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(reg)),
    })
    .await
    .unwrap();
    let mut stream = client
        .worker_session(ReceiverStream::new(rx))
        .await
        .expect("worker_session handshake failed")
        .into_inner();
    let first = stream
        .message()
        .await
        .expect("worker_session stream error")
        .expect("worker_session ended before WorkerRegistered");
    match first.msg {
        Some(coordinator_to_worker::Msg::Registered(registered)) => (registered, tx, stream),
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
}

async fn sync_worker_stream_with_heartbeat(
    tx: &mpsc::Sender<WorkerToCoordinator>,
    stream: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    ping_seq: u64,
) {
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
            active_jobs: 0,
            speed_score: 5.0,
            rtt_ms: 1.0,
            ping_seq,
            warm_tenants: Vec::new(),
        })),
    })
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let msg = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), stream.message())
            .await
            .expect("timed out waiting for HeartbeatAck")
            .expect("worker stream error")
            .expect("worker stream closed");
        if let Some(coordinator_to_worker::Msg::HeartbeatAck(ack)) = msg.msg
            && ack.ping_seq == ping_seq
        {
            return;
        }
    }
}

fn tenant_access(
    state: &CoordinatorState,
    tenant_id: &str,
) -> shardc::coordinator::state::DispatchAccess {
    state.dispatch_access_for_principal(&AuthPrincipal::Tenant {
        token_id: format!("tok-{tenant_id}"),
        tenant_id: tenant_id.to_string(),
        allowed_pools: vec!["default".to_string()],
        quotas: TenantQuotas::pro(),
        suspended: false,
    })
}

fn sample_build_report(
    repo: &str,
    status: BuildStatusProto,
    started_at_unix_ms: u64,
) -> ReportBuildRequest {
    ReportBuildRequest {
        repo: repo.to_string(),
        branch: "main".to_string(),
        commit_sha: "deadbeef".to_string(),
        command: "cargo build --release".to_string(),
        source: BuildSourceProto::BuildSourceLaptop as i32,
        status: status as i32,
        started_at_unix_ms,
        wall_ms: 1200,
        estimated_local_ms: 4800,
        cache_hits: 3,
        total_crates: 6,
        thin_target_bytes_skipped: 2048,
        peak_cores: 8,
        spans: vec![CrateSpanProto {
            crate_name: "demo".to_string(),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
            start_ms: 0,
            duration_ms: 300,
            estimated_local_ms: 1000,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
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
        }],
        offload_category_counts: std::collections::HashMap::new(),
        fallback_reason_counts: std::collections::HashMap::new(),
        client_version: String::new(),
        build_script_summary: None,
        build_script_events: Vec::new(),
        dtlto_summary: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m15a_admin_overview_and_rbac() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key).await;

    let admin_tok = coord.create_token(AuthRole::Admin, None, &[], None, "admin");
    let acme_tok = coord.create_token(
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(TenantQuotas::starter()),
        "acme",
    );
    let worker_tok = coord.create_token(AuthRole::Worker, None, &["default"], None, "worker");
    let prewarmer_tok =
        coord.create_token(AuthRole::Prewarmer, None, &["default"], None, "prewarmer");

    let mut admin_cli = TestCoordinator::admin_client(coord.connect_channel(&admin_tok).await);
    let mut tenant_cli = TestCoordinator::admin_client(coord.connect_channel(&acme_tok).await);
    let mut worker_cli = TestCoordinator::admin_client(coord.connect_channel(&worker_tok).await);
    let mut prewarmer_cli =
        TestCoordinator::admin_client(coord.connect_channel(&prewarmer_tok).await);

    let (_reg, w_tx, w_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-overview-1", "default").await;

    admin_cli
        .set_tenant_suspended(SetTenantSuspendedRequest {
            tenant_id: "beta".to_string(),
            suspended: true,
        })
        .await
        .unwrap();
    admin_cli
        .update_tenant_quotas(UpdateTenantQuotasRequest {
            tenant_id: "acme".to_string(),
            quotas: Some(TenantQuotas::pro().to_proto()),
        })
        .await
        .unwrap();

    let access = tenant_access(&coord.state, "acme");
    let rust_req = mock_rust_execute_request("demo_crate");
    let rust_job = match coord
        .state
        .try_assign_job_for_waiter_with_access(&rust_req, None, None, false, &access)
    {
        AssignDecision::Assigned(j) => j,
        other => panic!("expected Assigned rust job, got {other:?}"),
    };
    let c_job = match coord.state.try_assign_c_job_with_label(
        &access,
        "x86_64-unknown-linux-gnu",
        "c",
        "sqlite3.o",
        None,
        None,
    ) {
        AssignCJobOutcome::Assigned(j) => j,
        other => panic!("expected Assigned C job, got {other:?}"),
    };

    let overview = admin_cli
        .get_admin_overview(GetAdminOverviewRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        overview.coordinator_started_at_unix_secs,
        coord.state.started_at_unix_secs()
    );
    assert_eq!(overview.cluster_cores, 8);
    assert_eq!(
        overview.ready_occupied_slots,
        u64::from(rust_job.cpu_slots) + 1
    );
    assert_eq!(overview.workers.len(), 1);
    assert_eq!(overview.workers[0].worker_id, "w-overview-1");
    assert_eq!(overview.workers[0].pool, "default");
    assert_eq!(overview.workers[0].active_jobs, 2);
    assert!(!overview.workers[0].draining);

    assert_eq!(overview.active_jobs.len(), 2);
    let rust_active = overview
        .active_jobs
        .iter()
        .find(|j| j.job_id == rust_job.job_id)
        .expect("rust job in active_jobs");
    assert_eq!(rust_active.label, "demo_crate");
    assert_eq!(rust_active.kind, ActiveJobKind::Rust as i32);
    assert_eq!(rust_active.tenant_id, "acme");
    assert_eq!(rust_active.worker_id, "w-overview-1");
    assert_eq!(rust_active.cpu_slots, rust_job.cpu_slots);
    assert!(rust_active.started_at_unix_secs > 0);

    let c_active = overview
        .active_jobs
        .iter()
        .find(|j| j.job_id == c_job.job_id)
        .expect("C job in active_jobs");
    assert_eq!(c_active.label, "sqlite3.o");
    assert_eq!(c_active.kind, ActiveJobKind::C as i32);
    assert_eq!(c_active.tenant_id, "acme");
    assert_eq!(c_active.worker_id, "w-overview-1");
    assert_eq!(c_active.cpu_slots, 1);

    assert_eq!(overview.cas_blobs, 0);
    assert_eq!(overview.cas_bytes, 0);
    assert_eq!(overview.s3_cas_blobs, 0);
    assert_eq!(overview.s3_cas_bytes, 0);
    assert_eq!(overview.prewarm_pending, 0);
    assert_eq!(overview.prewarm_leased, 0);
    assert_eq!(overview.prewarm_completed, 0);
    assert_eq!(overview.prewarm_failed, 0);

    let acme_summary = overview
        .tenants
        .iter()
        .find(|t| t.tenant_id == "acme")
        .expect("acme tenant summary");
    assert!(!acme_summary.suspended);
    assert_eq!(acme_summary.active_jobs, rust_job.cpu_slots + 1);
    assert_eq!(
        acme_summary.quotas,
        Some(TenantQuotas::pro().to_proto())
    );

    let beta_summary = overview
        .tenants
        .iter()
        .find(|t| t.tenant_id == "beta")
        .expect("beta tenant summary");
    assert!(beta_summary.suspended);
    assert_eq!(beta_summary.active_jobs, 0);

    // RBAC: tenant, worker, and prewarmer tokens are denied on GetAdminOverview and ListAdminEvents.
    for (role_name, cli) in [
        ("tenant", &mut tenant_cli),
        ("worker", &mut worker_cli),
        ("prewarmer", &mut prewarmer_cli),
    ] {
        assert_eq!(
            cli.get_admin_overview(GetAdminOverviewRequest {})
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
            "{role_name} GetAdminOverview must be denied"
        );
        assert_eq!(
            cli.list_admin_events(ListAdminEventsRequest::default())
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
            "{role_name} ListAdminEvents must be denied"
        );
    }

    drop(w_tx);
    drop(w_stream);
    drop(rust_job);
    drop(c_job);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m15a_worker_disconnect_and_drain_events() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key).await;

    let admin_tok = coord.create_token(AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = coord.create_token(AuthRole::Worker, None, &["default"], None, "worker");
    let mut admin_cli = TestCoordinator::admin_client(coord.connect_channel(&admin_tok).await);

    let (_reg1, w1_tx, w1_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-drain", "default").await;
    let (_reg2, w2_tx, w2_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-drop", "default").await;

    // Drain w-drain cleanly, then drop its stream -> 0 WorkerDisconnect events.
    let drain_resp = admin_cli
        .drain_worker(DrainWorkerRequest {
            worker_id: "w-drain".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(drain_resp.found);
    assert!(drain_resp.draining);
    drop(w1_tx);
    drop(w1_stream);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let workers = admin_cli
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner()
            .workers;
        if !workers.iter().any(|w| w.worker_id == "w-drain") {
            break;
        }
        assert!(Instant::now() < deadline, "w-drain did not unregister");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let after_drain = admin_cli
        .list_admin_events(ListAdminEventsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(
        after_drain.events.is_empty(),
        "clean drain disconnect must emit 0 events, got: {:?}",
        after_drain.events
    );
    assert_eq!(after_drain.latest_event_id, 0);

    // Drop w-drop unexpectedly -> Critical WorkerDisconnect (0 ready workers left).
    drop(w2_tx);
    drop(w2_stream);

    let deadline = Instant::now() + Duration::from_secs(5);
    let events_resp = loop {
        let resp = admin_cli
            .list_admin_events(ListAdminEventsRequest::default())
            .await
            .unwrap()
            .into_inner();
        if !resp.events.is_empty() {
            break resp;
        }
        assert!(Instant::now() < deadline, "w-drop event not recorded");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    assert_eq!(events_resp.events.len(), 1);
    let ev = &events_resp.events[0];
    assert_eq!(
        ev.category,
        AdminEventCategory::WorkerDisconnect as i32
    );
    assert_eq!(ev.severity, AdminEventSeverity::Critical as i32);
    assert_eq!(ev.worker_id.as_deref(), Some("w-drop"));
    assert_eq!(
        events_resp.coordinator_started_at_unix_secs,
        coord.state.started_at_unix_secs()
    );
    assert_eq!(events_resp.latest_event_id, ev.id);

    // Cursor semantics: since_id, min_severity, and limit.
    let (_reg3, w3_tx, w3_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-stay", "default").await;
    let (_reg4, w4_tx, w4_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-second-drop", "default").await;
    drop(w4_tx);
    drop(w4_stream);

    let deadline = Instant::now() + Duration::from_secs(5);
    let since_first = loop {
        let resp = admin_cli
            .list_admin_events(ListAdminEventsRequest {
                since_id: Some(ev.id),
                min_severity: None,
                limit: 0,
            })
            .await
            .unwrap()
            .into_inner();
        if !resp.events.is_empty() {
            break resp;
        }
        assert!(Instant::now() < deadline, "w-second-drop event not recorded");
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert_eq!(since_first.events.len(), 1);
    assert_eq!(
        since_first.events[0].severity,
        AdminEventSeverity::Error as i32
    );
    assert_eq!(since_first.events[0].worker_id.as_deref(), Some("w-second-drop"));
    assert_eq!(since_first.latest_event_id, since_first.events[0].id);

    let crit_only = admin_cli
        .list_admin_events(ListAdminEventsRequest {
            since_id: None,
            min_severity: Some(AdminEventSeverity::Critical as i32),
            limit: 10,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(crit_only.events.len(), 1);
    assert_eq!(crit_only.events[0].id, ev.id);

    let limited = admin_cli
        .list_admin_events(ListAdminEventsRequest {
            since_id: None,
            min_severity: None,
            limit: 1,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(limited.events.len(), 1);
    assert_eq!(limited.events[0].id, since_first.events[0].id);
    assert_eq!(limited.latest_event_id, since_first.events[0].id);

    let empty_cursor = admin_cli
        .list_admin_events(ListAdminEventsRequest {
            since_id: Some(limited.latest_event_id),
            min_severity: None,
            limit: 10,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(empty_cursor.events.is_empty());
    assert_eq!(empty_cursor.latest_event_id, limited.latest_event_id);

    assert_eq!(
        admin_cli
            .list_admin_events(ListAdminEventsRequest {
                since_id: None,
                min_severity: Some(99),
                limit: 10,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    drop(w3_tx);
    drop(w3_stream);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m15a_worker_oom_sandbox_and_cancelled_job_classification() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key).await;

    let admin_tok = coord.create_token(AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = coord.create_token(AuthRole::Worker, None, &["default"], None, "worker");
    let mut admin_cli = TestCoordinator::admin_client(coord.connect_channel(&admin_tok).await);

    let (_reg_main, w_main_tx, mut w_main_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-main", "default").await;
    let (_reg_bc, w_bc_tx, mut w_bc_stream) =
        connect_mock_worker(&coord, &worker_tok, "w-bc", "default").await;

    let access = tenant_access(&coord.state, "acme");

    // 1. Rust JobCompleted with exit_code = 137 + OOM marker -> OomKill.
    let mut job1 = match coord.state.try_assign_job_for_waiter_with_access(
        &mock_rust_execute_request("oom_crate"),
        Some("w-bc"),
        None,
        false,
        &access,
    ) {
        AssignDecision::Assigned(j) => j,
        other => panic!("expected Assigned job1, got {other:?}"),
    };
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: job1.job_id.clone(),
                result: Some(ActionResult {
                    exit_code: 137,
                    stderr: b"shardc: compilation exceeded worker memory limit (32 MiB)\n".to_vec(),
                    ..Default::default()
                }),
                duration_ms: 50,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let _ = job1.event_rx.recv().await.unwrap();

    // 2. Rust ShardCompileError with exit_code = 137 + OOM marker -> OomKill.
    let mut job2 = match coord.state.try_assign_job_for_waiter_with_access(
        &mock_rust_execute_request("shard_oom_crate"),
        Some("w-bc"),
        None,
        false,
        &access,
    ) {
        AssignDecision::Assigned(j) => j,
        other => panic!("expected Assigned job2, got {other:?}"),
    };
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ShardCompileError(
                ShardCompileError {
                    job_id: job2.job_id.clone(),
                    shard_index: 1,
                    exit_code: 137,
                    stdout: Vec::new(),
                    stderr: b"shardc: compilation exceeded worker memory limit (64 MiB)\n".to_vec(),
                },
            )),
        })
        .await
        .unwrap();
    let _ = job2.event_rx.recv().await.unwrap();

    // 3. JobError with Clang OOM marker -> OomKill.
    let mut job3 = match coord.state.try_assign_c_job_with_label(
        &access,
        "x86_64-unknown-linux-gnu",
        "c",
        "clang_oom.o",
        Some("w-bc"),
        None,
    ) {
        AssignCJobOutcome::Assigned(j) => j,
        other => panic!("expected Assigned job3, got {other:?}"),
    };
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: job3.job_id.clone(),
                reason: "bwrap clang compile exceeded worker memory limit (64 MiB)".to_string(),
            })),
        })
        .await
        .unwrap();
    let _ = job3.event_rx.recv().await.unwrap();

    // 4. JobError with sandbox failure -> SandboxError.
    let mut job4 = match coord.state.try_assign_c_job_with_label(
        &access,
        "x86_64-unknown-linux-gnu",
        "c",
        "sandbox_fail.o",
        Some("w-bc"),
        None,
    ) {
        AssignCJobOutcome::Assigned(j) => j,
        other => panic!("expected Assigned job4, got {other:?}"),
    };
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: job4.job_id.clone(),
                reason: "bwrap sandbox setup failed: EPERM".to_string(),
            })),
        })
        .await
        .unwrap();
    let _ = job4.event_rx.recv().await.unwrap();
    sync_worker_stream_with_heartbeat(&w_main_tx, &mut w_main_stream, 98).await;

    // 5. BitcodeCguDone { ok: false } with bitcode OOM marker -> OomKill with crate_name = Some(cgu_id).
    let _emit_rx = coord
        .state
        .register_bitcode_parent("bc-parent-1".to_string());
    let bc_task = coord
        .state
        .try_assign_bitcode_cgu_task_with_access(
            "bc-parent-1",
            "demo_cgu.rcgu.0",
            "w-main",
            None,
            "abcdef1234567890",
            "21.1",
            "x86_64",
            &access,
        )
        .expect("w-bc should accept bitcode CGU task");
    w_bc_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                task_id: bc_task.task_id.clone(),
                parent_job_id: "bc-parent-1".to_string(),
                cgu_id: "demo_cgu.rcgu.0".to_string(),
                ok: false,
                error: "bwrap bitcode helper exceeded worker memory limit (32 MiB)".to_string(),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = bc_task.done_rx.await.unwrap();
    sync_worker_stream_with_heartbeat(&w_bc_tx, &mut w_bc_stream, 99).await;
    coord
        .state
        .cleanup_bitcode_parent_and_tasks("bc-parent-1", "done");

    // 6a. JobError with cancellation reason on active job -> NOT recorded.
    let mut job_cancel_reason = match coord.state.try_assign_job_for_waiter_with_access(
        &mock_rust_execute_request("cancelled_crate"),
        Some("w-bc"),
        None,
        false,
        &access,
    ) {
        AssignDecision::Assigned(j) => j,
        other => panic!("expected Assigned job_cancel_reason, got {other:?}"),
    };
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: job_cancel_reason.job_id.clone(),
                reason: "job cancelled by client".to_string(),
            })),
        })
        .await
        .unwrap();
    let _ = job_cancel_reason.event_rx.recv().await.unwrap();

    // 6b. Late JobError arriving after cancel_job_sync -> NOT recorded (even with non-cancel text).
    let job_late_after_cancel = match coord.state.try_assign_job_for_waiter_with_access(
        &mock_rust_execute_request("late_after_cancel_crate"),
        Some("w-bc"),
        None,
        false,
        &access,
    ) {
        AssignDecision::Assigned(j) => j,
        other => panic!("expected Assigned job_late_after_cancel, got {other:?}"),
    };
    coord
        .state
        .cancel_job_sync(&job_late_after_cancel.job_id, "client disconnected");
    w_main_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: job_late_after_cancel.job_id.clone(),
                reason: "worker execution failed after kill".to_string(),
            })),
        })
        .await
        .unwrap();
    sync_worker_stream_with_heartbeat(&w_main_tx, &mut w_main_stream, 100).await;

    let resp = admin_cli
        .list_admin_events(ListAdminEventsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        resp.events.len(),
        5,
        "expected exactly 5 failure events (2 cancellations excluded), got: {:?}",
        resp.events
    );

    assert_eq!(resp.events[0].category, AdminEventCategory::OomKill as i32);
    assert_eq!(resp.events[0].severity, AdminEventSeverity::Error as i32);
    assert_eq!(resp.events[0].worker_id.as_deref(), Some("w-main"));
    assert_eq!(resp.events[0].tenant_id.as_deref(), Some("acme"));
    assert_eq!(resp.events[0].crate_name.as_deref(), Some("oom_crate"));

    assert_eq!(resp.events[1].category, AdminEventCategory::OomKill as i32);
    assert_eq!(resp.events[1].severity, AdminEventSeverity::Error as i32);
    assert_eq!(
        resp.events[1].crate_name.as_deref(),
        Some("shard_oom_crate")
    );

    assert_eq!(resp.events[2].category, AdminEventCategory::OomKill as i32);
    assert_eq!(resp.events[2].severity, AdminEventSeverity::Error as i32);
    assert_eq!(resp.events[2].crate_name.as_deref(), Some("clang_oom.o"));

    assert_eq!(
        resp.events[3].category,
        AdminEventCategory::SandboxError as i32
    );
    assert_eq!(resp.events[3].severity, AdminEventSeverity::Error as i32);
    assert_eq!(
        resp.events[3].crate_name.as_deref(),
        Some("sandbox_fail.o")
    );

    assert_eq!(resp.events[4].category, AdminEventCategory::OomKill as i32);
    assert_eq!(resp.events[4].severity, AdminEventSeverity::Error as i32);
    assert_eq!(resp.events[4].worker_id.as_deref(), Some("w-bc"));
    assert_eq!(resp.events[4].tenant_id.as_deref(), Some("acme"));
    assert_eq!(
        resp.events[4].crate_name.as_deref(),
        Some("demo_cgu.rcgu.0")
    );

    drop(w_main_tx);
    drop(w_main_stream);
    drop(w_bc_tx);
    drop(w_bc_stream);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m15a_admin_cross_tenant_list_builds_and_tenant_isolation() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key).await;

    let admin_tok = coord.create_token(AuthRole::Admin, None, &[], None, "admin");
    let acme_tok = coord.create_token(AuthRole::Tenant, Some("acme"), &["default"], None, "acme");
    let beta_tok = coord.create_token(AuthRole::Tenant, Some("beta"), &["default"], None, "beta");

    let mut admin_bt =
        TestCoordinator::build_telemetry_client(coord.connect_channel(&admin_tok).await);
    let mut acme_bt =
        TestCoordinator::build_telemetry_client(coord.connect_channel(&acme_tok).await);
    let mut beta_bt =
        TestCoordinator::build_telemetry_client(coord.connect_channel(&beta_tok).await);

    let acme_pass_id = acme_bt
        .report_build(sample_build_report(
            "acme/web",
            BuildStatusProto::BuildStatusPassed,
            1_700_000_001_000,
        ))
        .await
        .unwrap()
        .into_inner()
        .build_id;
    let acme_fail_id = acme_bt
        .report_build(sample_build_report(
            "acme/cli",
            BuildStatusProto::BuildStatusFailed,
            1_700_000_002_000,
        ))
        .await
        .unwrap()
        .into_inner()
        .build_id;
    let beta_fail_id = beta_bt
        .report_build(sample_build_report(
            "beta/core",
            BuildStatusProto::BuildStatusFailed,
            1_700_000_003_000,
        ))
        .await
        .unwrap()
        .into_inner()
        .build_id;

    // Cross-tenant Admin ListBuilds with None and Some("").
    for tid in [None, Some(String::new())] {
        let resp = admin_bt
            .list_builds(ListBuildsRequest {
                tenant_id: tid,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.builds.len(), 3);
        assert_eq!(resp.builds[0].build_id, beta_fail_id);
        assert_eq!(resp.builds[0].tenant_id, "beta");
        assert_eq!(resp.builds[1].build_id, acme_fail_id);
        assert_eq!(resp.builds[1].tenant_id, "acme");
        assert_eq!(resp.builds[2].build_id, acme_pass_id);
        assert_eq!(resp.builds[2].tenant_id, "acme");
        assert_eq!(resp.aggregates.unwrap().total_builds, 3);
        assert!(!resp.has_more);
        assert!(resp.next_cursor.is_none());
    }

    // Cross-tenant Admin keyset cursor pagination (limit = 2 -> [beta_fail, acme_fail], then [acme_pass]).
    let page1 = admin_bt
        .list_builds(ListBuildsRequest {
            tenant_id: None,
            limit: 2,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page1.builds.len(), 2);
    assert_eq!(page1.builds[0].build_id, beta_fail_id);
    assert_eq!(page1.builds[1].build_id, acme_fail_id);
    assert!(page1.has_more);
    assert!(page1.next_cursor.is_some());
    assert_eq!(page1.aggregates.unwrap().total_builds, 3);

    let page2 = admin_bt
        .list_builds(ListBuildsRequest {
            tenant_id: None,
            limit: 2,
            cursor: page1.next_cursor.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page2.builds.len(), 1);
    assert_eq!(page2.builds[0].build_id, acme_pass_id);
    assert!(!page2.has_more);
    assert!(page2.next_cursor.is_none());
    assert_eq!(page2.aggregates.unwrap().total_builds, 3);

    // Malformed cursor returns InvalidArgument.
    assert_eq!(
        admin_bt
            .list_builds(ListBuildsRequest {
                cursor: Some("v1:bad:cursor".to_string()),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Cross-tenant status filter.
    let failed = admin_bt
        .list_builds(ListBuildsRequest {
            tenant_id: None,
            status: Some(BuildStatusProto::BuildStatusFailed as i32),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(failed.builds.len(), 2);
    assert_eq!(failed.builds[0].build_id, beta_fail_id);
    assert_eq!(failed.builds[1].build_id, acme_fail_id);

    // Admin ListBuilds scoped to acme.
    let acme_only = admin_bt
        .list_builds(ListBuildsRequest {
            tenant_id: Some("acme".to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(acme_only.builds.len(), 2);
    assert!(acme_only.builds.iter().all(|b| b.tenant_id == "acme"));
    assert_eq!(acme_only.aggregates.unwrap().total_builds, 2);

    // Admin GetBuild still requires non-empty tenant_id.
    assert_eq!(
        admin_bt
            .get_build(GetBuildRequest {
                tenant_id: None,
                build_id: acme_pass_id.clone(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Tenant isolation: acme sees only its own builds and is denied on beta.
    let acme_self = acme_bt
        .list_builds(ListBuildsRequest {
            tenant_id: None,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(acme_self.builds.len(), 2);
    assert!(acme_self.builds.iter().all(|b| b.tenant_id == "acme"));

    assert_eq!(
        acme_bt
            .list_builds(ListBuildsRequest {
                tenant_id: Some("beta".to_string()),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    coord.shutdown().await;
}
