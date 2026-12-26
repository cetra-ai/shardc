#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use shardc::cas::{CasBlobKey, ZSTD_LEVEL_DEFAULT, decompress_chunk, encode_blob_chunks};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::dtlto_service_client::DtltoServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BatchDownloadBlobsRequest, CoordinatorToWorker, DownloadBlobRequest,
    DtltoClangBackend, DtltoJobTelemetry, DtltoTransientChunk, ExecuteEvent, ExecuteRequest,
    JobCompleted, LinkMode, PROTOCOL_VERSION, PurgeTenantCacheRequest, ThinLtoBackendDone,
    ThinLtoBackendTask, ThinLtoBatchInputsReady, ThinLtoBatchSubmit, ThinLtoJobResult,
    ThinLtoJobSpec, ToolchainInfo, WorkerRegister, WorkerToCoordinator, batch_download_blob_event,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, BearerAuthInterceptor};
use shardc::worker::clang::is_valid_object_for_target;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Streaming};

const GIB: u64 = 1024 * 1024 * 1024;
const LEADER_RUSTC_RELEASE: &str = "1.85.0-dtlto-m3-leader";
const LEADER_COMMIT_HASH: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const PEER_RUSTC_RELEASE: &str = "1.85.0-dtlto-m3-peer";
const PEER_COMMIT_HASH: &str = "cafebabecafebabecafebabecafebabecafebabe";
const LLVM_MAJOR: u32 = 22;

struct TestCoordinator {
    _dir: TempDir,
    state: Arc<CoordinatorState>,
    channel: Channel,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl TestCoordinator {
    async fn shutdown(mut self) {
        self.state.shutdown_all_workers();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.server_task.take() {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("coordinator shutdown timed out")
                .expect("coordinator task panicked");
            assert!(res.is_ok(), "coordinator exited with error: {res:?}");
        }
    }
}

async fn spawn_test_coordinator(configure: impl FnOnce(&mut Config)) -> TestCoordinator {
    let dir = TempDir::new().expect("tempdir for coordinator");
    let mut cfg = Config {
        data_dir: Some(dir.path().to_path_buf()),
        ..Config::default()
    };
    cfg.coordinator.multi_tenant = true;
    cfg.coordinator.lease_ttl_secs = 20;
    cfg.coordinator.heartbeat_interval_secs = 3;
    cfg.coordinator.dtlto_transient_cas_max_bytes = 16 * 1024 * 1024;
    cfg.coordinator.dtlto_max_parked_leaders_per_worker = 2;
    configure(&mut cfg);

    let state = CoordinatorState::open(&cfg).expect("CoordinatorState::open");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind coordinator listener");
    let addr: SocketAddr = listener.local_addr().expect("listener local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_state = Arc::clone(&state);
    let server_task = tokio::spawn(async move {
        serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .expect("valid coordinator endpoint")
        .connect()
        .await
        .expect("connect to test coordinator");

    TestCoordinator {
        _dir: dir,
        state,
        channel,
        shutdown_tx: Some(shutdown_tx),
        server_task: Some(server_task),
    }
}

fn issue_token(
    state: &CoordinatorState,
    role: AuthRole,
    tenant_id: Option<&str>,
    quotas: Option<TenantQuotas>,
    label: &str,
) -> (String, AuthTokenSecret) {
    let store = state.auth_store.as_ref().expect("multi-tenant auth_store");
    let allowed_pools = if role == AuthRole::Admin {
        Vec::new()
    } else {
        vec!["default".to_string()]
    };
    let created = store
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools,
            worker_id_prefix: None,
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .expect("create auth token");
    (created.record.token_id, created.plaintext_token)
}

fn ic(secret: &AuthTokenSecret) -> BearerAuthInterceptor {
    BearerAuthInterceptor::from_optional_token(Some(secret)).expect("valid bearer interceptor")
}

fn host_triple_str() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64-unknown-linux-gnu"
    }
}

fn leader_toolchain(target_triple: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: LEADER_RUSTC_RELEASE.to_string(),
        commit_hash: LEADER_COMMIT_HASH.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        target_triples: vec![target_triple.to_string()],
        supports_dtlto_leader: true,
        supports_bundled_rust_lld: true,
        supports_sysroot_lld_linking: true,
        ..Default::default()
    }
}

fn peer_only_toolchain(target_triple: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: PEER_RUSTC_RELEASE.to_string(),
        commit_hash: PEER_COMMIT_HASH.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        target_triples: vec![target_triple.to_string()],
        ..Default::default()
    }
}

fn leader_execute_request(
    target_triple: &str,
    crate_name: &str,
    no_cache: bool,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: LEADER_RUSTC_RELEASE.to_string(),
        rustc_commit_hash: LEADER_COMMIT_HASH.to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: target_triple.to_string(),
        target_triple: target_triple.to_string(),
        llvm_version: "22.0".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        no_cache,
        link_mode: LinkMode::None as i32,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_mock_worker(
    channel: Channel,
    secret: &AuthTokenSecret,
    worker_id: &str,
    slots: u32,
    max_job_memory_bytes: u64,
    speed_score: f64,
    toolchains: Vec<ToolchainInfo>,
    dtlto_clang_backends: Vec<DtltoClangBackend>,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    Streaming<CoordinatorToWorker>,
) {
    let mut client = WorkerServiceClient::new(InterceptedService::new(channel, ic(secret)));
    let (tx, rx) = mpsc::channel(64);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: slots,
            max_concurrent_jobs: slots,
            toolchains,
            speed_score,
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            tenant_pool: "default".to_string(),
            max_job_memory_bytes,
            dtlto_clang_backends,
            ..Default::default()
        })),
    })
    .await
    .expect("send WorkerRegister");

    let mut stream = client
        .worker_session(ReceiverStream::new(rx))
        .await
        .expect("worker_session RPC")
        .into_inner();
    match tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker stream error")
        .expect("worker stream closed")
        .msg
    {
        Some(coordinator_to_worker::Msg::Registered(reg)) => {
            assert_eq!(reg.worker_id, worker_id);
        }
        other => panic!("expected WorkerRegistered, got {other:?}"),
    }
    (tx, stream)
}

async fn recv_worker_msg(
    stream: &mut Streaming<CoordinatorToWorker>,
    label: &str,
) -> coordinator_to_worker::Msg {
    tokio::time::timeout(Duration::from_secs(10), stream.message())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
        .unwrap_or_else(|e| panic!("stream error waiting for {label}: {e}"))
        .unwrap_or_else(|| panic!("stream closed waiting for {label}"))
        .msg
        .unwrap_or_else(|| panic!("empty CoordinatorToWorker waiting for {label}"))
}

async fn recv_terminal_execute_event(
    stream: &mut Streaming<ExecuteEvent>,
    label: &str,
) -> ExecuteEvent {
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = stream
            .message()
            .await
            .unwrap_or_else(|e| panic!("Execute stream error ({label}): {e}"))
        {
            match ev.event {
                Some(
                    execute_event::Event::AcceptedJobId(_)
                    | execute_event::Event::InstallingToolchain(_),
                ) => continue,
                Some(_) => return ev,
                None => panic!("ExecuteEvent with None ({label})"),
            }
        }
        panic!("Execute stream ended without terminal event ({label})");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for terminal ExecuteEvent ({label})"))
}

fn make_transient_chunks(batch_id: &str, digest: &str, data: &[u8]) -> Vec<DtltoTransientChunk> {
    let total_size = data.len() as u64;
    encode_blob_chunks(digest, data)
        .expect("encode_blob_chunks")
        .into_iter()
        .enumerate()
        .map(|(idx, c)| DtltoTransientChunk {
            batch_id: if idx == 0 {
                batch_id.to_string()
            } else {
                String::new()
            },
            digest: if idx == 0 {
                digest.to_string()
            } else {
                String::new()
            },
            total_size: if idx == 0 { total_size } else { 0 },
            offset: c.offset,
            zstd_data: c.zstd_data,
            raw_len: u64::from(c.raw_len),
        })
        .collect()
}

fn make_tagged_et_rel_elf64(target_triple: &str, tag: &[u8], total_len: usize) -> Vec<u8> {
    assert!(total_len >= 64, "ELF64 header requires at least 64 bytes");
    let mut bytes = vec![0u8; total_len];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    let e_machine: u16 = match target_triple {
        "aarch64-unknown-linux-gnu" => 183,
        _ => 62,
    };
    bytes[18..20].copy_from_slice(&e_machine.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    let payload_cap = total_len - 64;
    let copy_len = tag.len().min(payload_cap);
    bytes[64..64 + copy_len].copy_from_slice(&tag[..copy_len]);
    bytes
}

async fn download_cas_blob(
    cas_cli: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    digest: &str,
) -> Vec<u8> {
    let mut dl = cas_cli
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .expect("download_blob RPC")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = dl.message().await.expect("download_blob chunk") {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .expect("decompress downloaded chunk");
        out.extend_from_slice(&raw);
    }
    out
}

async fn batch_download_cas_blobs(
    cas_cli: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    digests: Vec<String>,
) -> HashMap<String, Vec<u8>> {
    let mut dl = cas_cli
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests,
            preferred_zstd_level: 0,
        })
        .await
        .expect("batch_download_blobs RPC")
        .into_inner();
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut current_digest = String::new();
    while let Some(ev) = dl.message().await.expect("batch_download_blobs event") {
        match ev.event {
            Some(batch_download_blob_event::Event::Chunk(chunk)) => {
                if !chunk.digest.is_empty() {
                    current_digest = chunk.digest;
                }
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                    .expect("decompress batch chunk");
                out.entry(current_digest.clone())
                    .or_default()
                    .extend_from_slice(&raw);
            }
            Some(batch_download_blob_event::Event::NotFoundDigest(d)) => {
                panic!("unexpected NotFoundDigest({d}) in BatchDownloadBlobs");
            }
            other => panic!("unexpected BatchDownloadBlobEvent: {other:?}"),
        }
    }
    out
}

fn proto_done_ok(
    task: &ThinLtoBackendTask,
    obj_digest: String,
    obj_raw_size: u64,
    obj_zstd_inline: Vec<u8>,
) -> worker_to_coordinator::Msg {
    worker_to_coordinator::Msg::ThinLtoBackendDone(ThinLtoBackendDone {
        task_id: task.task_id.clone(),
        batch_id: task.batch_id.clone(),
        parent_job_id: task.parent_job_id.clone(),
        job_index: task.job_index,
        ok: true,
        obj_digest,
        obj_raw_size,
        obj_zstd_inline,
        error: String::new(),
        duration_ms: 5,
        oom_killed: false,
        oom_limit_bytes: 0,
        obj_is_transient_s3: false,
        dwo_digest: String::new(),
        dwo_raw_size: 0,
    })
}

async fn run_mock_peer_compile_task(
    peer_rx: &mut Streaming<CoordinatorToWorker>,
    peer_tx: &mpsc::Sender<WorkerToCoordinator>,
    peer_cas: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    target_triple: &str,
    obj_len: usize,
) -> (u32, Vec<u8>, String) {
    let task = match recv_worker_msg(peer_rx, "ThinLtoBackendTask").await {
        coordinator_to_worker::Msg::ThinLtoBackendTask(t) => t,
        other => panic!("expected ThinLtoBackendTask, got {other:?}"),
    };
    let mut digests = vec![task.primary_bc_digest.clone(), task.index_bc_digest.clone()];
    for imp in &task.imports {
        digests.push(imp.digest.clone());
    }
    let downloaded = batch_download_cas_blobs(peer_cas, digests).await;
    assert!(downloaded.contains_key(&task.primary_bc_digest));
    assert!(downloaded.contains_key(&task.index_bc_digest));

    let obj = make_tagged_et_rel_elf64(target_triple, task.primary_bc_digest.as_bytes(), obj_len);
    assert!(is_valid_object_for_target(&obj, target_triple));
    let obj_digest = blake3::hash(&obj).to_hex().to_string();
    let obj_inline = zstd::bulk::compress(&obj, ZSTD_LEVEL_DEFAULT).expect("zstd compress obj");
    peer_tx
        .send(WorkerToCoordinator {
            msg: Some(proto_done_ok(
                &task,
                obj_digest.clone(),
                obj.len() as u64,
                obj_inline,
            )),
        })
        .await
        .expect("send ThinLtoBackendDone");
    (task.job_index, obj, obj_digest)
}

async fn start_parent_job(
    exec_cli: &mut ExecutionServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
    leader_rx: &mut Streaming<CoordinatorToWorker>,
    target_triple: &str,
    crate_name: &str,
    no_cache: bool,
) -> (Streaming<ExecuteEvent>, String) {
    let exec_stream = exec_cli
        .execute(leader_execute_request(target_triple, crate_name, no_cache))
        .await
        .expect("Execute RPC")
        .into_inner();
    let parent_job_id = match recv_worker_msg(leader_rx, "AssignJob").await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj.job_id,
        other => panic!("expected AssignJob, got {other:?}"),
    };
    (exec_stream, parent_job_id)
}

async fn finish_parent_job(
    leader_tx: &mpsc::Sender<WorkerToCoordinator>,
    exec_stream: &mut Streaming<ExecuteEvent>,
    parent_job_id: String,
    wall_ms: u64,
    label: &str,
) -> Option<DtltoJobTelemetry> {
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: parent_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    ..Default::default()
                }),
                duration_ms: 25,
                inline_outputs: Vec::new(),
                dtlto_telemetry: Some(DtltoJobTelemetry {
                    jobs: 0,
                    hits: 0,
                    misses: 0,
                    wall_ms,
                    local_fallback_jobs: 0,
                    fallback_reason: String::new(),
                    ..Default::default()
                }),
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .expect("send JobCompleted");
    let ev = recv_terminal_execute_event(exec_stream, label).await;
    assert!(
        matches!(ev.event, Some(execute_event::Event::Completed(ref c)) if c.exit_code == 0),
        "expected Completed exit_code=0 for {label}, got {ev:?}"
    );
    ev.dtlto_telemetry
}

async fn wait_transient_drained(state: &CoordinatorState) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while state.dtlto_transient.live_bytes() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("transient blobs must drain after batch completion");
}

#[tokio::test]
async fn m3_cloud_thinlto_cache_cold_miss_then_full_hit_zero_upload_and_pr_edit_partial_hit() {
    let target_triple = host_triple_str();
    let coord = spawn_test_coordinator(|_| {}).await;

    let (_, tenant_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("acme"),
        Some(TenantQuotas::pro()),
        "tenant-acme",
    );
    let (_, leader_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-m3-t1");
    let (_, peer_secret) = issue_token(&coord.state, AuthRole::Worker, None, None, "peer-m3-t1");

    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_secret,
        "w-m3-t1-leader",
        2,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;
    let (peer_tx, mut peer_rx) = connect_mock_worker(
        coord.channel.clone(),
        &peer_secret,
        "w-m3-t1-peer",
        2,
        4 * GIB,
        10.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: LLVM_MAJOR,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let mut exec_cli = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_secret),
    ));
    let mut dtlto_cli = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let mut leader_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let mut peer_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&peer_secret),
    ));

    let a_bc = b"module-a-bitcode-v1".to_vec();
    let a_idx = b"module-a-index-v1".to_vec();
    let b_bc = b"module-b-bitcode-v1".to_vec();
    let b_idx = b"module-b-index-v1".to_vec();
    let a_bc_d = blake3::hash(&a_bc).to_hex().to_string();
    let a_idx_d = blake3::hash(&a_idx).to_hex().to_string();
    let b_bc_d = blake3::hash(&b_bc).to_hex().to_string();
    let b_idx_d = blake3::hash(&b_idx).to_hex().to_string();
    let common_args = vec![
        format!("--target={target_triple}"),
        "-O2".to_string(),
        "-fpic".to_string(),
    ];

    let spec_a_v1 = ThinLtoJobSpec {
        job_index: 0,
        primary_bc_name: "a.bc".to_string(),
        primary_bc_digest: a_bc_d.clone(),
        index_bc_name: "a.bc.thinlto.bc".to_string(),
        index_bc_digest: a_idx_d.clone(),
        imports: Vec::new(),
        primary_bc_raw_size: 0,
        cluster_affinity_digest: String::new(),
        dwo_file_name: String::new(),
        canonical_index_digest: String::new(),
    };
    let spec_b = ThinLtoJobSpec {
        job_index: 1,
        primary_bc_name: "b.bc".to_string(),
        primary_bc_digest: b_bc_d.clone(),
        index_bc_name: "b.bc.thinlto.bc".to_string(),
        index_bc_digest: b_idx_d.clone(),
        imports: Vec::new(),
        primary_bc_raw_size: 0,
        cluster_affinity_digest: String::new(),
        dwo_file_name: String::new(),
        canonical_index_digest: String::new(),
    };

    // --- Batch 1: Cold miss (2 modules -> 0 hits, 2 misses, both compiled by mock peer) ---
    let (mut exec_s1, job1_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_b1", false).await;
    let batch1_id = "batch-m3-t1-cold";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch1_id.to_string(),
                    parent_job_id: job1_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: common_args.clone(),
                    jobs: vec![spec_a_v1.clone(), spec_b.clone()],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #1");

    let missing1 = match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #1").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch1_id);
            assert!(req.rejected_reason.is_empty(), "{}", req.rejected_reason);
            assert_eq!(
                req.missing_digests.iter().cloned().collect::<HashSet<_>>(),
                HashSet::from([
                    a_bc_d.clone(),
                    a_idx_d.clone(),
                    b_bc_d.clone(),
                    b_idx_d.clone(),
                ])
            );
            req.missing_digests
        }
        other => panic!("expected ThinLtoRequestBlobs #1, got {other:?}"),
    };

    let payloads1 = HashMap::from([
        (a_bc_d.clone(), a_bc.clone()),
        (a_idx_d.clone(), a_idx.clone()),
        (b_bc_d.clone(), b_bc.clone()),
        (b_idx_d.clone(), b_idx.clone()),
    ]);
    let mut up1 = Vec::new();
    for d in &missing1 {
        up1.extend(make_transient_chunks(batch1_id, d, &payloads1[d]));
    }
    let up1_resp = dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(up1))
        .await
        .expect("UploadTransientBlobs #1")
        .into_inner();
    assert_eq!(up1_resp.blobs_uploaded, 4);

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch1_id.to_string(),
                    parent_job_id: job1_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #1");

    let mut compiled_b1: HashMap<u32, (Vec<u8>, String)> = HashMap::new();
    for _ in 0..2 {
        let (idx, obj, dig) =
            run_mock_peer_compile_task(&mut peer_rx, &peer_tx, &mut peer_cas, target_triple, 128)
                .await;
        compiled_b1.insert(idx, (obj, dig));
    }
    for _ in 0..2 {
        match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #1").await {
            coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
                assert_eq!(res.batch_id, batch1_id);
                assert!(!res.compile_locally, "{}", res.error);
                assert!(!res.from_cache);
                let (exp_obj, exp_dig) = &compiled_b1[&res.job_index];
                assert_eq!(&res.obj_digest, exp_dig);
                assert_eq!(res.obj_raw_size, exp_obj.len() as u64);
            }
            other => panic!("expected ThinLtoJobResult #1, got {other:?}"),
        }
    }
    wait_transient_drained(&coord.state).await;

    let tel1 = finish_parent_job(&leader_tx, &mut exec_s1, job1_id, 41, "m3_b1")
        .await
        .expect("Batch 1 must emit dtlto_telemetry");
    assert_eq!(tel1.jobs, 2);
    assert_eq!(tel1.hits, 0);
    assert_eq!(tel1.misses, 2);
    assert_eq!(tel1.wall_ms, 41);

    // --- Batch 2: Full cache hit (no_cache: true, zero upload, ThinLtoRequestBlobs FIRST) ---
    let (mut exec_s2, job2_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_b2", true).await;
    let batch2_id = "batch-m3-t1-full-hit";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: job2_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: common_args.clone(),
                    jobs: vec![spec_a_v1.clone(), spec_b.clone()],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #2");

    // ThinLtoRequestBlobs MUST arrive FIRST with missing_digests empty (0 bytes uploaded).
    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #2").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch2_id);
            assert!(req.rejected_reason.is_empty(), "{}", req.rejected_reason);
            assert!(
                req.missing_digests.is_empty(),
                "expected zero missing_digests on 100% cache hit, got {:?}",
                req.missing_digests
            );
        }
        other => panic!("expected ThinLtoRequestBlobs #2 FIRST, got {other:?}"),
    }
    assert_eq!(coord.state.dtlto_transient.live_bytes(), 0);

    // Followed immediately by 2 ThinLtoJobResult { from_cache: true }!
    let mut hit_results_b2: HashMap<u32, ThinLtoJobResult> = HashMap::new();
    while hit_results_b2.len() < 2 {
        match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #2 (hit)").await {
            coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
                assert_eq!(res.batch_id, batch2_id);
                assert!(res.from_cache, "expected from_cache=true on Batch 2");
                assert!(!res.compile_locally);
                assert!(res.obj_zstd_inline.is_empty());
                hit_results_b2.insert(res.job_index, res);
            }
            other => panic!("expected ThinLtoJobResult #2, got {other:?}"),
        }
    }

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: job2_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #2");

    // Link Leader downloads both cached `.o` blobs via CasService::DownloadBlob & verifies bytes.
    for idx in [0u32, 1u32] {
        let hit = &hit_results_b2[&idx];
        let (exp_obj, exp_dig) = &compiled_b1[&idx];
        assert_eq!(&hit.obj_digest, exp_dig);
        let downloaded = download_cas_blob(&mut leader_cas, &hit.obj_digest).await;
        assert_eq!(&downloaded, exp_obj);
    }
    // Zero peer tasks dispatched during Batch 2.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), peer_rx.message())
            .await
            .is_err(),
        "expected no ThinLtoBackendTask on 100% cache hit"
    );

    let tel2 = finish_parent_job(&leader_tx, &mut exec_s2, job2_id, 12, "m3_b2")
        .await
        .expect("Batch 2 must emit dtlto_telemetry");
    assert_eq!(tel2.jobs, 2);
    assert_eq!(tel2.hits, 2);
    assert_eq!(tel2.misses, 0);
    assert_eq!(tel2.wall_ms, 12);

    let snap2 = coord.state.metrics_snapshot();
    assert_eq!(snap2.dtlto_cache_hits_total, 2);
    assert_eq!(snap2.dtlto_cache_misses_total, 2);

    // --- Batch 3: PR-edit partial hit (module `a` modified, module `b` unchanged) ---
    let a_bc_v2 = b"module-a-bitcode-v2-pr-edit".to_vec();
    let a_idx_v2 = b"module-a-index-v2-pr-edit".to_vec();
    let a_bc_v2_d = blake3::hash(&a_bc_v2).to_hex().to_string();
    let a_idx_v2_d = blake3::hash(&a_idx_v2).to_hex().to_string();
    let spec_a_v2 = ThinLtoJobSpec {
        job_index: 0,
        primary_bc_name: "a.bc".to_string(),
        primary_bc_digest: a_bc_v2_d.clone(),
        index_bc_name: "a.bc.thinlto.bc".to_string(),
        index_bc_digest: a_idx_v2_d.clone(),
        imports: Vec::new(),
        primary_bc_raw_size: 0,
        cluster_affinity_digest: String::new(),
        dwo_file_name: String::new(),
        canonical_index_digest: String::new(),
    };

    let (mut exec_s3, job3_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_b3", true).await;
    let batch3_id = "batch-m3-t1-pr-edit";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch3_id.to_string(),
                    parent_job_id: job3_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: common_args,
                    jobs: vec![spec_a_v2, spec_b],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #3");

    // Only the missed module's `.bc` + `.thinlto.bc` are requested in `missing_digests`!
    let missing3 = match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #3").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch3_id);
            assert!(req.rejected_reason.is_empty(), "{}", req.rejected_reason);
            assert_eq!(
                req.missing_digests.iter().cloned().collect::<HashSet<_>>(),
                HashSet::from([a_bc_v2_d.clone(), a_idx_v2_d.clone()])
            );
            req.missing_digests
        }
        other => panic!("expected ThinLtoRequestBlobs #3, got {other:?}"),
    };

    // Followed by 1 hit ThinLtoJobResult for job_index 1 (`b.bc`).
    let hit_b_b3 = match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #3 (hit b)").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert_eq!(res.batch_id, batch3_id);
            assert_eq!(res.job_index, 1);
            assert!(res.from_cache);
            assert!(!res.compile_locally);
            assert_eq!(res.obj_digest, compiled_b1[&1].1);
            res
        }
        other => panic!("expected hit ThinLtoJobResult #3, got {other:?}"),
    };

    let payloads3 = HashMap::from([
        (a_bc_v2_d.clone(), a_bc_v2),
        (a_idx_v2_d.clone(), a_idx_v2),
    ]);
    let mut up3 = Vec::new();
    for d in &missing3 {
        up3.extend(make_transient_chunks(batch3_id, d, &payloads3[d]));
    }
    let up3_resp = dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(up3))
        .await
        .expect("UploadTransientBlobs #3")
        .into_inner();
    assert_eq!(up3_resp.blobs_uploaded, 2);

    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch3_id.to_string(),
                    parent_job_id: job3_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #3");

    let (miss_idx, a_v2_obj, a_v2_dig) =
        run_mock_peer_compile_task(&mut peer_rx, &peer_tx, &mut peer_cas, target_triple, 128)
            .await;
    assert_eq!(miss_idx, 0);

    match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #3 (miss a_v2)").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert_eq!(res.batch_id, batch3_id);
            assert_eq!(res.job_index, 0);
            assert!(!res.from_cache);
            assert!(!res.compile_locally, "{}", res.error);
            assert_eq!(res.obj_digest, a_v2_dig);
            assert_eq!(res.obj_raw_size, a_v2_obj.len() as u64);
        }
        other => panic!("expected miss ThinLtoJobResult #3, got {other:?}"),
    }
    wait_transient_drained(&coord.state).await;

    let downloaded_b = download_cas_blob(&mut leader_cas, &hit_b_b3.obj_digest).await;
    assert_eq!(downloaded_b, compiled_b1[&1].0);

    let tel3 = finish_parent_job(&leader_tx, &mut exec_s3, job3_id, 29, "m3_b3")
        .await
        .expect("Batch 3 must emit dtlto_telemetry");
    assert_eq!(tel3.jobs, 2);
    assert_eq!(tel3.hits, 1);
    assert_eq!(tel3.misses, 1);
    assert_eq!(tel3.wall_ms, 29);

    let snap3 = coord.state.metrics_snapshot();
    assert_eq!(snap3.dtlto_cache_hits_total, 3);
    assert_eq!(snap3.dtlto_cache_misses_total, 3);

    drop(leader_tx);
    drop(peer_tx);
    coord.shutdown().await;
}

#[tokio::test]
async fn m3_tenant_isolation_quota_isolation_and_purge_tenant_cache() {
    let target_triple = host_triple_str();
    // Tight 256-byte per-tenant DTLTO byte cap: two 100-byte `.o` fit (200 <= 256),
    // inserting a third evicts the oldest!
    let coord = spawn_test_coordinator(|cfg| {
        cfg.coordinator.dtlto_cache_max_entries_per_tenant = 20_000;
        cfg.coordinator.dtlto_cache_max_bytes_per_tenant = 256;
    })
    .await;

    let (_, admin_secret) = issue_token(&coord.state, AuthRole::Admin, None, None, "admin-m3-t2");
    let (_, tenant_a_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("tenant_a"),
        Some(TenantQuotas {
            max_private_cas_bytes: 1024,
            ..TenantQuotas::pro()
        }),
        "tenant-a",
    );
    let (_, tenant_b_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("tenant_b"),
        Some(TenantQuotas::pro()),
        "tenant-b",
    );
    let (_, leader_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-m3-t2");
    let (_, peer_secret) = issue_token(&coord.state, AuthRole::Worker, None, None, "peer-m3-t2");

    // Seed a standard `.rlib` blob for tenant_a in `cas_visibility` (must remain untouched by DTLTO LRU).
    let vis = coord
        .state
        .cas_visibility
        .as_ref()
        .expect("multi-tenant cas_visibility");
    let rlib_bytes = vec![0x42u8; 300];
    let rlib_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rlib_bytes, Duration::ZERO)
        .expect("seed rlib in cas");
    vis.record_blob("tenant_a", &rlib_digest, rlib_bytes.len() as u64)
        .expect("record rlib in cas_visibility");
    assert_eq!(vis.namespace_stats("tenant_a"), (1, 300));

    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_secret,
        "w-m3-t2-leader",
        2,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;
    let (peer_tx, mut peer_rx) = connect_mock_worker(
        coord.channel.clone(),
        &peer_secret,
        "w-m3-t2-peer",
        2,
        4 * GIB,
        10.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: LLVM_MAJOR,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let mut exec_a = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_a_secret),
    ));
    let mut exec_b = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_b_secret),
    ));
    let mut tenant_a_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_a_secret),
    ));
    let mut dtlto_cli = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let mut peer_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&peer_secret),
    ));
    let mut admin_cli = AdminServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&admin_secret),
    ));

    #[allow(clippy::too_many_arguments)]
    async fn run_single_module_batch(
        exec_cli: &mut ExecutionServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
        leader_tx: &mpsc::Sender<WorkerToCoordinator>,
        leader_rx: &mut Streaming<CoordinatorToWorker>,
        dtlto_cli: &mut DtltoServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
        peer_rx: &mut Streaming<CoordinatorToWorker>,
        peer_tx: &mpsc::Sender<WorkerToCoordinator>,
        peer_cas: &mut CasServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>,
        state: &CoordinatorState,
        target_triple: &str,
        batch_id: &str,
        tag: &str,
        no_cache: bool,
    ) -> (String, DtltoJobTelemetry) {
        let bc = format!("bc-{tag}").into_bytes();
        let idx = format!("idx-{tag}").into_bytes();
        let bc_d = blake3::hash(&bc).to_hex().to_string();
        let idx_d = blake3::hash(&idx).to_hex().to_string();

        let (mut exec_stream, parent_job_id) =
            start_parent_job(exec_cli, leader_rx, target_triple, batch_id, no_cache).await;

        leader_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                    ThinLtoBatchSubmit {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.clone(),
                        llvm_major: LLVM_MAJOR,
                        target_triple: target_triple.to_string(),
                        common_backend_args: vec!["-O2".to_string()],
                        jobs: vec![ThinLtoJobSpec {
                            job_index: 0,
                            primary_bc_name: format!("{tag}.bc"),
                            primary_bc_digest: bc_d.clone(),
                            index_bc_name: format!("{tag}.bc.thinlto.bc"),
                            index_bc_digest: idx_d.clone(),
                            imports: Vec::new(),
                            primary_bc_raw_size: 0,
                            cluster_affinity_digest: String::new(),
                            dwo_file_name: String::new(),
                            canonical_index_digest: String::new(),
                        }],
                        input_sizes: Vec::new(),
                    },
                )),
            })
            .await
            .expect("send BatchSubmit");

        let missing = match recv_worker_msg(leader_rx, "ThinLtoRequestBlobs").await {
            coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
                assert!(req.rejected_reason.is_empty(), "{}", req.rejected_reason);
                assert_eq!(
                    req.missing_digests.iter().cloned().collect::<HashSet<_>>(),
                    HashSet::from([bc_d.clone(), idx_d.clone()])
                );
                req.missing_digests
            }
            other => panic!("expected ThinLtoRequestBlobs, got {other:?}"),
        };

        let mut chunks = Vec::new();
        for d in &missing {
            let bytes = if d == &bc_d { &bc } else { &idx };
            chunks.extend(make_transient_chunks(batch_id, d, bytes));
        }
        dtlto_cli
            .upload_transient_blobs(tokio_stream::iter(chunks))
            .await
            .expect("UploadTransientBlobs");

        leader_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                    ThinLtoBatchInputsReady {
                        batch_id: batch_id.to_string(),
                        parent_job_id: parent_job_id.clone(),
                    },
                )),
            })
            .await
            .expect("send InputsReady");

        let (_, _, obj_digest) =
            run_mock_peer_compile_task(peer_rx, peer_tx, peer_cas, target_triple, 100).await;

        match recv_worker_msg(leader_rx, "ThinLtoJobResult").await {
            coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
                assert_eq!(res.batch_id, batch_id);
                assert!(!res.from_cache);
                assert!(!res.compile_locally, "{}", res.error);
                assert_eq!(res.obj_digest, obj_digest);
            }
            other => panic!("expected ThinLtoJobResult, got {other:?}"),
        }
        wait_transient_drained(state).await;

        let tel = finish_parent_job(leader_tx, &mut exec_stream, parent_job_id, 10, batch_id)
            .await
            .expect("dtlto_telemetry");
        (obj_digest, tel)
    }

    // 1. Tenant A produces obj1 (100B).
    let (obj1_d, tel_a1) = run_single_module_batch(
        &mut exec_a,
        &leader_tx,
        &mut leader_rx,
        &mut dtlto_cli,
        &mut peer_rx,
        &peer_tx,
        &mut peer_cas,
        &coord.state,
        target_triple,
        "batch-ta-1",
        "shared-mod-1",
        false,
    )
    .await;
    assert_eq!((tel_a1.jobs, tel_a1.hits, tel_a1.misses), (1, 0, 1));
    assert!(vis.has_dtlto_blob("tenant_a", &obj1_d));
    // Standard `cas_visibility` private quota stats must be unchanged!
    assert_eq!(vis.namespace_stats("tenant_a"), (1, 300));

    // Tenant A's tenant token CANNOT directly download its cached ThinLTO `.o` via CasService::DownloadBlob.
    let tenant_dl_err = tenant_a_cas
        .download_blob(DownloadBlobRequest {
            digest: obj1_d.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .expect_err("tenant token must not directly download ThinLTO .o");
    assert_eq!(tenant_dl_err.code(), Code::NotFound);

    // 2. Tenant B runs identical inputs -> MUST miss Tenant A's cached ThinLTO object.
    let (obj_b_d, tel_b1) = run_single_module_batch(
        &mut exec_b,
        &leader_tx,
        &mut leader_rx,
        &mut dtlto_cli,
        &mut peer_rx,
        &peer_tx,
        &mut peer_cas,
        &coord.state,
        target_triple,
        "batch-tb-1",
        "shared-mod-1",
        true,
    )
    .await;
    assert_eq!((tel_b1.jobs, tel_b1.hits, tel_b1.misses), (1, 0, 1));
    assert!(vis.has_dtlto_blob("tenant_b", &obj_b_d));

    // 3. Tenant A inserts obj2 (100B -> 200B <= 256B) and obj3 (100B -> 300B > 256B, evicting obj1).
    let (obj2_d, _) = run_single_module_batch(
        &mut exec_a,
        &leader_tx,
        &mut leader_rx,
        &mut dtlto_cli,
        &mut peer_rx,
        &peer_tx,
        &mut peer_cas,
        &coord.state,
        target_triple,
        "batch-ta-2",
        "mod-2",
        true,
    )
    .await;
    assert!(vis.has_dtlto_blob("tenant_a", &obj1_d));
    assert!(vis.has_dtlto_blob("tenant_a", &obj2_d));

    let (obj3_d, _) = run_single_module_batch(
        &mut exec_a,
        &leader_tx,
        &mut leader_rx,
        &mut dtlto_cli,
        &mut peer_rx,
        &peer_tx,
        &mut peer_cas,
        &coord.state,
        target_triple,
        "batch-ta-3",
        "mod-3",
        true,
    )
    .await;
    // obj1_d was evicted (and Tenant B holds obj1_d? Note obj_b_d == obj1_d! Wait: if obj_b_d == obj1_d,
    // Tenant B still references it in dtlto_cas_visibility!). Let's verify Tenant A's visibility AND
    // also test true local CAS deletion via mod-2/mod-3 or distinct Tenant B tag!
    assert!(!vis.has_dtlto_blob("tenant_a", &obj1_d));
    assert!(vis.has_dtlto_blob("tenant_a", &obj2_d));
    assert!(vis.has_dtlto_blob("tenant_a", &obj3_d));
    // Standard `.rlib` and private CAS stats remain completely untouched!
    assert_eq!(vis.namespace_stats("tenant_a"), (1, 300));
    assert!(vis.is_visible("tenant_a", &rlib_digest));
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&rlib_digest, false))
    );

    // Insert a 4th object for Tenant A so `obj2_d` (unique to Tenant A) is LRU-evicted and deleted from CAS!
    let (obj4_d, _) = run_single_module_batch(
        &mut exec_a,
        &leader_tx,
        &mut leader_rx,
        &mut dtlto_cli,
        &mut peer_rx,
        &peer_tx,
        &mut peer_cas,
        &coord.state,
        target_triple,
        "batch-ta-4",
        "mod-4",
        true,
    )
    .await;
    assert!(!vis.has_dtlto_blob("tenant_a", &obj2_d));
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj2_d, false)),
        "LRU-evicted unreferenced obj2 must be reclaimed from local CAS"
    );
    assert!(vis.has_dtlto_blob("tenant_a", &obj3_d));
    assert!(vis.has_dtlto_blob("tenant_a", &obj4_d));
    // Tenant B's copy of obj_b_d keeps obj1_d alive in CAS for Tenant B!
    assert!(vis.has_dtlto_blob("tenant_b", &obj_b_d));
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj_b_d, false))
    );

    // 4. PurgeTenantCache for tenant_a reports dtlto_object_entries_deleted > 0 and deletes obj3 + obj4 from CAS.
    let purge_resp = admin_cli
        .purge_tenant_cache(PurgeTenantCacheRequest {
            tenant_id: "tenant_a".to_string(),
        })
        .await
        .expect("PurgeTenantCache RPC")
        .into_inner();
    assert_eq!(purge_resp.tenant_id, "tenant_a");
    assert_eq!(purge_resp.dtlto_object_entries_deleted, 2);
    assert_eq!(purge_resp.skipped_pinned_blobs, 0);
    assert!(!vis.has_dtlto_blob("tenant_a", &obj3_d));
    assert!(!vis.has_dtlto_blob("tenant_a", &obj4_d));
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj3_d, false))
    );
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj4_d, false))
    );
    // Tenant B's cached `.o` remains intact!
    assert!(vis.has_dtlto_blob("tenant_b", &obj_b_d));
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj_b_d, false))
    );

    drop(leader_tx);
    drop(peer_tx);
    coord.shutdown().await;
}

#[tokio::test]
async fn m3_stale_evicted_row_self_heals_as_miss() {
    let target_triple = host_triple_str();
    let coord = spawn_test_coordinator(|_| {}).await;

    let (_, tenant_secret) = issue_token(
        &coord.state,
        AuthRole::Tenant,
        Some("acme"),
        Some(TenantQuotas::pro()),
        "tenant-heal",
    );
    let (_, leader_secret) =
        issue_token(&coord.state, AuthRole::Worker, None, None, "leader-heal");
    let (_, peer_secret) = issue_token(&coord.state, AuthRole::Worker, None, None, "peer-heal");

    let (leader_tx, mut leader_rx) = connect_mock_worker(
        coord.channel.clone(),
        &leader_secret,
        "w-m3-t3-leader",
        2,
        4 * GIB,
        10.0,
        vec![leader_toolchain(target_triple)],
        Vec::new(),
    )
    .await;
    let (peer_tx, mut peer_rx) = connect_mock_worker(
        coord.channel.clone(),
        &peer_secret,
        "w-m3-t3-peer",
        2,
        4 * GIB,
        10.0,
        vec![peer_only_toolchain(target_triple)],
        vec![DtltoClangBackend {
            llvm_major: LLVM_MAJOR,
            supported_targets: vec![target_triple.to_string()],
        }],
    )
    .await;

    let mut exec_cli = ExecutionServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&tenant_secret),
    ));
    let mut dtlto_cli = DtltoServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&leader_secret),
    ));
    let mut peer_cas = CasServiceClient::new(InterceptedService::new(
        coord.channel.clone(),
        ic(&peer_secret),
    ));

    let bc = b"self-heal-bitcode".to_vec();
    let idx = b"self-heal-index".to_vec();
    let bc_d = blake3::hash(&bc).to_hex().to_string();
    let idx_d = blake3::hash(&idx).to_hex().to_string();
    let spec = ThinLtoJobSpec {
        job_index: 0,
        primary_bc_name: "heal.bc".to_string(),
        primary_bc_digest: bc_d.clone(),
        index_bc_name: "heal.bc.thinlto.bc".to_string(),
        index_bc_digest: idx_d.clone(),
        imports: Vec::new(),
        primary_bc_raw_size: 0,
        cluster_affinity_digest: String::new(),
        dwo_file_name: String::new(),
        canonical_index_digest: String::new(),
    };

    // 1. Batch 1 populates the cache and completes its parent job to release `.o` pins.
    let (mut exec_s1, job1_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_heal_1", false).await;
    let batch1_id = "batch-m3-heal-1";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch1_id.to_string(),
                    parent_job_id: job1_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![spec.clone()],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #1");

    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #1").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.missing_digests.len(), 2);
        }
        other => panic!("expected ThinLtoRequestBlobs #1, got {other:?}"),
    }
    let mut up1 = make_transient_chunks(batch1_id, &bc_d, &bc);
    up1.extend(make_transient_chunks(batch1_id, &idx_d, &idx));
    dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(up1))
        .await
        .expect("UploadTransientBlobs #1");
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch1_id.to_string(),
                    parent_job_id: job1_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #1");

    let (_, _, obj_digest) =
        run_mock_peer_compile_task(&mut peer_rx, &peer_tx, &mut peer_cas, target_triple, 128)
            .await;
    match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #1").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert!(!res.from_cache);
            assert_eq!(res.obj_digest, obj_digest);
        }
        other => panic!("expected ThinLtoJobResult #1, got {other:?}"),
    }
    wait_transient_drained(&coord.state).await;
    let tel1 = finish_parent_job(&leader_tx, &mut exec_s1, job1_id, 15, "m3_heal_1")
        .await
        .expect("dtlto_telemetry #1");
    assert_eq!((tel1.jobs, tel1.hits, tel1.misses), (1, 0, 1));

    // 2. Parent job finished -> `.o` pin is released -> manually evict `.o` from local CAS (no S3).
    assert!(!coord.state.cas.is_pinned(&obj_digest));
    assert!(
        coord.state.cas.delete_if_unpinned_if(&obj_digest, || true),
        "manual CAS eviction of unpinned cached .o must succeed"
    );
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&obj_digest, false))
    );

    // 3. Submit matching batch (`no_cache: true`): stale row self-heals as miss, recompiles, succeeds!
    let (mut exec_s2, job2_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_heal_2", true).await;
    let batch2_id = "batch-m3-heal-2";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: job2_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![spec.clone()],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #2");

    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #2").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert_eq!(req.batch_id, batch2_id);
            assert!(req.rejected_reason.is_empty(), "{}", req.rejected_reason);
            assert_eq!(
                req.missing_digests.iter().cloned().collect::<HashSet<_>>(),
                HashSet::from([bc_d.clone(), idx_d.clone()]),
                "stale row must self-heal and request module inputs"
            );
        }
        other => panic!("expected ThinLtoRequestBlobs #2, got {other:?}"),
    }

    let mut up2 = make_transient_chunks(batch2_id, &bc_d, &bc);
    up2.extend(make_transient_chunks(batch2_id, &idx_d, &idx));
    dtlto_cli
        .upload_transient_blobs(tokio_stream::iter(up2))
        .await
        .expect("UploadTransientBlobs #2");
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch2_id.to_string(),
                    parent_job_id: job2_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #2");

    let (_, _, recompiled_digest) =
        run_mock_peer_compile_task(&mut peer_rx, &peer_tx, &mut peer_cas, target_triple, 128)
            .await;
    assert_eq!(recompiled_digest, obj_digest);
    match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #2").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert_eq!(res.batch_id, batch2_id);
            assert!(!res.from_cache);
            assert!(!res.compile_locally, "{}", res.error);
            assert_eq!(res.obj_digest, recompiled_digest);
        }
        other => panic!("expected ThinLtoJobResult #2, got {other:?}"),
    }
    wait_transient_drained(&coord.state).await;

    let tel2 = finish_parent_job(&leader_tx, &mut exec_s2, job2_id, 21, "m3_heal_2")
        .await
        .expect("dtlto_telemetry #2");
    assert_eq!((tel2.jobs, tel2.hits, tel2.misses), (1, 0, 1));

    // 4. Subsequent matching batch hits the healed & re-populated cache!
    let (mut exec_s3, job3_id) =
        start_parent_job(&mut exec_cli, &mut leader_rx, target_triple, "m3_heal_3", true).await;
    let batch3_id = "batch-m3-heal-3";
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchSubmit(
                ThinLtoBatchSubmit {
                    batch_id: batch3_id.to_string(),
                    parent_job_id: job3_id.clone(),
                    llvm_major: LLVM_MAJOR,
                    target_triple: target_triple.to_string(),
                    common_backend_args: vec!["-O2".to_string()],
                    jobs: vec![spec],
                    input_sizes: Vec::new(),
                },
            )),
        })
        .await
        .expect("send BatchSubmit #3");

    match recv_worker_msg(&mut leader_rx, "ThinLtoRequestBlobs #3").await {
        coordinator_to_worker::Msg::ThinLtoRequestBlobs(req) => {
            assert!(req.missing_digests.is_empty());
        }
        other => panic!("expected ThinLtoRequestBlobs #3, got {other:?}"),
    }
    match recv_worker_msg(&mut leader_rx, "ThinLtoJobResult #3 (hit)").await {
        coordinator_to_worker::Msg::ThinLtoJobResult(res) => {
            assert!(res.from_cache);
            assert_eq!(res.obj_digest, recompiled_digest);
        }
        other => panic!("expected hit ThinLtoJobResult #3, got {other:?}"),
    }
    leader_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::ThinLtoBatchInputsReady(
                ThinLtoBatchInputsReady {
                    batch_id: batch3_id.to_string(),
                    parent_job_id: job3_id.clone(),
                },
            )),
        })
        .await
        .expect("send InputsReady #3");
    let tel3 = finish_parent_job(&leader_tx, &mut exec_s3, job3_id, 5, "m3_heal_3")
        .await
        .expect("dtlto_telemetry #3");
    assert_eq!((tel3.jobs, tel3.hits, tel3.misses), (1, 1, 0));

    drop(leader_tx);
    drop(peer_tx);
    coord.shutdown().await;
}
