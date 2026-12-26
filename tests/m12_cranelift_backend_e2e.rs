use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, CancelJob, ClusterStatus, ExecuteEvent, ExecuteRequest,
    ExecuteShardsRequest, GetClusterStatusRequest, GlibcVersion, InputFile, InputKind,
    InstallToolchain, JobCompleted, LinkMode, MAX_GRPC_MESSAGE_BYTES, OutputFile,
    PROTOCOL_VERSION, ToolchainInfo, WorkerHeartbeat, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, execute_shards_event, worker_to_coordinator,
};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl TestCoordinator {
    async fn start() -> Self {
        Self::start_with_config(|_| {}).await
    }

    async fn start_with_config(mutate: impl FnOnce(&mut Config)) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        mutate(&mut coord_cfg);
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        let exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_url,
            channel,
            exec_client,
            coord_task,
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_count(&mut self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = self.status().await;
            if st.workers.len() == expected {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {expected} worker(s), saw {}",
                st.workers.len()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

struct RealWorkerHandle {
    _worker_dir: TempDir,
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
        worker_id: Option<&str>,
        max_concurrent_jobs: u32,
        sandbox_mode: &str,
    ) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            _worker_dir: worker_dir,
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

struct MockWorkerOpts<'a> {
    worker_id: &'a str,
    max_concurrent_jobs: u32,
    speed_score: f64,
    auto_install_toolchains: bool,
    glibc_version: Option<GlibcVersion>,
    toolchains: Vec<ToolchainInfo>,
    heartbeat_interval: Option<Duration>,
}

struct MockWorkerHandle {
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    assign_rx: mpsc::Receiver<AssignJob>,
    install_rx: mpsc::Receiver<InstallToolchain>,
    _cancel_rx: mpsc::Receiver<CancelJob>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Drop for MockWorkerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl MockWorkerHandle {
    async fn connect(channel: Channel, opts: MockWorkerOpts<'_>) -> Self {
        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: opts.worker_id.to_string(),
                    cpu_cores: opts.max_concurrent_jobs,
                    max_concurrent_jobs: opts.max_concurrent_jobs,
                    toolchains: opts.toolchains,
                    glibc_version: opts.glibc_version,
                    auto_install_toolchains: opts.auto_install_toolchains,
                    speed_score: opts.speed_score,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    cas_advertise_url: String::new(),
                    supports_conditional_overlapped_upload: false,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let mut inbound = client
            .worker_session(ReceiverStream::new(out_rx))
            .await
            .unwrap()
            .into_inner();

        let first = inbound.message().await.unwrap().unwrap();
        let reg = match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => reg,
            other => panic!("expected WorkerRegistered, got {other:?}"),
        };
        assert_eq!(reg.worker_id, opts.worker_id);

        let (assign_tx, assign_rx) = mpsc::channel::<AssignJob>(64);
        let (install_tx, install_rx) = mpsc::channel::<InstallToolchain>(16);
        let (cancel_tx, cancel_rx) = mpsc::channel::<CancelJob>(16);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let loop_tx = out_tx.clone();
        let hb_interval = opts.heartbeat_interval;
        let speed_score = opts.speed_score;

        let task = tokio::spawn(async move {
            let mut hb_tick = hb_interval.map(|dur| {
                let mut t = tokio::time::interval(dur);
                t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                t
            });

            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = async {
                        match hb_tick.as_mut() {
                            Some(t) => t.tick().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if loop_tx
                            .send(WorkerToCoordinator {
                                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                                    active_jobs: 0,
                                    speed_score,
                                    rtt_ms: 0.0,
                                    ping_seq: 0,
                                    warm_tenants: Vec::new(),
                                })),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    msg_res = inbound.message() => {
                        match msg_res {
                            Ok(Some(msg)) => match msg.msg {
                                Some(coordinator_to_worker::Msg::AssignJob(assign)) => {
                                    let _ = assign_tx.send(assign).await;
                                }
                                Some(coordinator_to_worker::Msg::InstallToolchain(inst)) => {
                                    let _ = install_tx.send(inst).await;
                                }
                                Some(coordinator_to_worker::Msg::CancelJob(cancel)) => {
                                    let _ = cancel_tx.send(cancel).await;
                                }
                                Some(coordinator_to_worker::Msg::Registered(_))
                                | Some(coordinator_to_worker::Msg::HeartbeatAck(_))
                                | Some(coordinator_to_worker::Msg::DeliverShardObjects(_))
                                | Some(coordinator_to_worker::Msg::BitcodeCguTask(_))
                                | Some(coordinator_to_worker::Msg::BitcodeCguResult(_))
                                | Some(coordinator_to_worker::Msg::JobSlotsGrant(_))
                                | Some(coordinator_to_worker::Msg::AssignCJob(_))
                                | Some(coordinator_to_worker::Msg::Drain(_))
                                | Some(coordinator_to_worker::Msg::ThinLtoRequestBlobs(_))
                                | Some(coordinator_to_worker::Msg::ThinLtoBackendTask(_))
                                | Some(coordinator_to_worker::Msg::ThinLtoJobResult(_))
                                | Some(coordinator_to_worker::Msg::DtltoLeaderParkAck(_))
                                | Some(coordinator_to_worker::Msg::DtltoLeaderResumeGrant(_))
                                | None => {}
                            },
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
        });

        Self {
            out_tx,
            assign_rx,
            install_rx,
            _cancel_rx: cancel_rx,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

fn find_installed_cranelift_nightly() -> Option<DiscoveredToolchain> {
    discover_toolchains()
        .into_iter()
        .find(|tc| tc.info.cranelift_supported)
}

struct ExecuteStreamSummary {
    saw_accepted_job_id: bool,
    terminal_event: execute_event::Event,
    terminal_envelope: ExecuteEvent,
}

async fn collect_execute_stream(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> ExecuteStreamSummary {
    let mut saw_accepted_job_id = false;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event.clone() {
            Some(execute_event::Event::AcceptedJobId(_)) => {
                saw_accepted_job_id = true;
            }
            Some(
                execute_event::Event::PipelinedMetadata(_)
                | execute_event::Event::InstallingToolchain(_),
            ) => {}
            Some(other) => {
                return ExecuteStreamSummary {
                    saw_accepted_job_id,
                    terminal_event: other,
                    terminal_envelope: ev,
                };
            }
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn send_success_completion(
    coord: &TestCoordinator,
    worker_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: String,
) {
    let out_digest = coord
        .state
        .cas
        .put_bytes(None, false, b"rlib-out", Duration::from_secs(60))
        .unwrap();
    worker_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.rlib".to_string(),
                        digest: out_digest,
                        size_bytes: 8,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 5,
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

fn sample_nightly_toolchain(commit_hash: &str, cranelift_supported: bool) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.101.0-nightly".to_string(),
        commit_hash: commit_hash.to_string(),
        commit_date: "2026-11-02".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "22.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

fn make_compile_request(
    tc: &ToolchainInfo,
    src_digest: String,
    crate_name: &str,
    extra_args: &[&str],
) -> ExecuteRequest {
    let mut normalized_args = vec![
        "--crate-name".to_string(),
        crate_name.to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--emit=dep-info,metadata,link".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
    ];
    normalized_args.extend(extra_args.iter().map(|s| (*s).to_string()));
    normalized_args.push("/__shardc__/src/lib.rs".to_string());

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
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }],
        no_cache: false,
        link_mode: LinkMode::None as i32,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_cranelift_real_remote_compile_cache_hit_and_llvm_isolation() {
    let Some(tc) = find_installed_cranelift_nightly() else {
        eprintln!("SKIP: no nightly toolchain with rustc-codegen-cranelift installed");
        return;
    };

    let sandbox_mode = match probe_bwrap_sandbox(None) {
        Ok(bwrap_bin) => {
            eprintln!(
                "[m12] using Cranelift toolchain {:?} (release={}, commit={}) with bwrap ({})",
                tc.rustup_toolchain_name.as_deref().unwrap_or("<direct>"),
                tc.info.rustc_release,
                tc.info.commit_hash,
                bwrap_bin.display(),
            );
            SANDBOX_MODE_LINUX_NS
        }
        Err(err) => {
            eprintln!(
                "[m12] using Cranelift toolchain {:?} (release={}, commit={}) with sandbox=none (bwrap unavailable: {err:#})",
                tc.rustup_toolchain_name.as_deref().unwrap_or("<direct>"),
                tc.info.rustc_release,
                tc.info.commit_hash,
            );
            SANDBOX_MODE_NONE
        }
    };

    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-m12-clif"), 2, sandbox_mode);

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let st = coord.status().await;
        let ready = st.workers.iter().any(|w| {
            w.toolchains
                .iter()
                .any(|wtc| wtc.commit_hash == tc.info.commit_hash && wtc.cranelift_supported)
        });
        if ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker to register cranelift toolchain {}; last status: {st:?}",
            tc.info.commit_hash
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let src = b"pub fn cranelift_add(a: i32, b: i32) -> i32 {\n    a.wrapping_add(b)\n}\n";
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, src, Duration::from_secs(60))
        .unwrap();

    let mut clif_req = make_compile_request(
        &tc.info,
        src_digest.clone(),
        "m12_clif_demo",
        &["-O", "-Z", "codegen-backend=cranelift"],
    );
    clif_req.allow_cgu_sharding = true;

    let mut exec = coord.exec_client.clone();

    // 1. First Cranelift compile -> cache miss, executed remotely on worker.
    let status_before_1 = coord.status().await;
    let mut s1 = exec.execute(clif_req.clone()).await.unwrap().into_inner();
    let sum1 = collect_execute_stream(&mut s1, Duration::from_secs(30)).await;
    assert!(
        sum1.saw_accepted_job_id,
        "expected AcceptedJobId on initial Cranelift cache miss"
    );
    assert!(
        !sum1.terminal_envelope.is_sharded && !sum1.terminal_envelope.was_sharded,
        "Cranelift compile must not be sharded (is_sharded={}, was_sharded={})",
        sum1.terminal_envelope.is_sharded,
        sum1.terminal_envelope.was_sharded
    );
    let clif_outputs_1 = match sum1.terminal_event {
        execute_event::Event::Completed(res) => {
            assert_eq!(
                res.exit_code,
                0,
                "Cranelift compile failed: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            assert!(
                res.outputs
                    .iter()
                    .any(|o| o.rel_path.ends_with(".rlib") && o.size_bytes > 0),
                "expected non-empty .rlib output, got {:?}",
                res.outputs
            );
            res.outputs
        }
        other => panic!("expected Completed for first Cranelift compile, got {other:?}"),
    };
    let status_after_1 = coord.status().await;
    assert_eq!(
        status_after_1.action_cache_misses,
        status_before_1.action_cache_misses + 1,
        "expected action_cache_misses to increment by 1"
    );

    // 2. Second identical Cranelift compile -> Action Cache hit.
    let mut s2 = exec.execute(clif_req).await.unwrap().into_inner();
    let sum2 = collect_execute_stream(&mut s2, Duration::from_secs(10)).await;
    assert!(
        !sum2.saw_accepted_job_id,
        "expected no AcceptedJobId on Cranelift Action Cache hit"
    );
    assert_eq!(
        sum2.terminal_envelope.remote_duration_ms, 0,
        "expected remote_duration_ms == 0 on Action Cache hit"
    );
    let clif_outputs_2 = match sum2.terminal_event {
        execute_event::Event::Completed(res) => {
            assert_eq!(res.exit_code, 0);
            res.outputs
        }
        other => panic!("expected Completed on Cranelift cache hit, got {other:?}"),
    };
    let digest_pairs = |outputs: &[OutputFile]| -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = outputs
            .iter()
            .map(|o| (o.rel_path.clone(), o.digest.clone()))
            .collect();
        pairs.sort();
        pairs
    };
    assert_eq!(
        digest_pairs(&clif_outputs_1),
        digest_pairs(&clif_outputs_2),
        "cache hit output digests must match initial Cranelift compile"
    );
    let status_after_2 = coord.status().await;
    assert_eq!(
        status_after_2.action_cache_hits,
        status_after_1.action_cache_hits + 1,
        "expected action_cache_hits to increment by 1"
    );

    // 3. Same crate without -Z codegen-backend=cranelift (default LLVM) -> cache miss (isolated).
    let llvm_req = make_compile_request(&tc.info, src_digest, "m12_clif_demo", &["-O"]);
    let mut s3 = exec.execute(llvm_req).await.unwrap().into_inner();
    let sum3 = collect_execute_stream(&mut s3, Duration::from_secs(30)).await;
    assert!(
        sum3.saw_accepted_job_id,
        "expected AcceptedJobId (cache miss) for default LLVM compile of same crate"
    );
    match sum3.terminal_event {
        execute_event::Event::Completed(res) => {
            assert_eq!(
                res.exit_code,
                0,
                "default LLVM compile failed: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            assert!(
                res.outputs
                    .iter()
                    .any(|o| o.rel_path.ends_with(".rlib") && o.size_bytes > 0),
                "expected non-empty .rlib output from LLVM compile, got {:?}",
                res.outputs
            );
        }
        other => panic!("expected Completed for default LLVM compile, got {other:?}"),
    }
    let status_after_3 = coord.status().await;
    assert_eq!(
        status_after_3.action_cache_misses,
        status_after_2.action_cache_misses + 1,
        "expected action_cache_misses to increment on LLVM cache miss"
    );

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_cranelift_capability_routing_and_auto_install_trigger() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 100;
    })
    .await;
    let mut exec = coord.exec_client.clone();

    let commit_hash = "1212121212121212121212121212121212121212";
    let llvm_only_tc = sample_nightly_toolchain(commit_hash, false);
    let clif_tc = sample_nightly_toolchain(commit_hash, true);

    let mut w_llvm = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-llvm",
            max_concurrent_jobs: 2,
            speed_score: 10.0,
            auto_install_toolchains: true,
            glibc_version: detect_glibc_version(),
            toolchains: vec![llvm_only_tc.clone()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let src_digest = coord
        .state
        .cas
        .put_bytes(
            None,
            false,
            b"pub fn route_me() -> i32 { 7 }\n",
            Duration::from_secs(60),
        )
        .unwrap();

    // 1. Cranelift request while only w-llvm is connected -> waits while InstallToolchain{require_cranelift: true} is in flight,
    //    and falls back with UnavailableReason only if install fails.
    let clif_req = make_compile_request(
        &llvm_only_tc,
        src_digest.clone(),
        "clif_routing",
        &["-Z", "codegen-backend=cranelift"],
    );
    let mut s1 = exec.execute(clif_req.clone()).await.unwrap().into_inner();
    let inst = tokio::time::timeout(Duration::from_secs(2), w_llvm.install_rx.recv())
        .await
        .expect("timed out waiting for InstallToolchain on w-llvm")
        .expect("w-llvm install_rx closed");
    assert!(
        inst.require_cranelift,
        "expected InstallToolchain.require_cranelift == true"
    );
    assert_eq!(inst.commit_hash, commit_hash);
    assert!(
        tokio::time::timeout(Duration::from_millis(120), w_llvm.assign_rx.recv())
            .await
            .is_err(),
        "w-llvm must NOT be assigned a Cranelift job"
    );
    w_llvm
        .out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::InstallToolchainFailed(
                shardc::proto::InstallToolchainFailed {
                    commit_hash: inst.commit_hash,
                    target_triple: inst.target_triple,
                    require_cranelift: inst.require_cranelift,
                    require_clippy: inst.require_clippy,
                    reason: "cranelift unavailable in test".to_string(),
                },
            )),
        })
        .await
        .unwrap();
    let sum1 = collect_execute_stream(&mut s1, Duration::from_secs(5)).await;
    assert!(
        matches!(sum1.terminal_event, execute_event::Event::UnavailableReason(_)),
        "expected UnavailableReason after install failure on w-llvm, got {:?}",
        sum1.terminal_event
    );

    // 2. Connect slower w-clif (cranelift_supported: true, speed_score: 2.0).
    let mut w_clif = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-clif",
            max_concurrent_jobs: 2,
            speed_score: 2.0,
            auto_install_toolchains: false,
            glibc_version: detect_glibc_version(),
            toolchains: vec![clif_tc],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // 3. Cranelift request routes exclusively to w-clif (never w-llvm).
    let mut s2 = exec.execute(clif_req).await.unwrap().into_inner();
    let job_clif = tokio::time::timeout(Duration::from_secs(2), w_clif.assign_rx.recv())
        .await
        .expect("timed out waiting for Cranelift job on w-clif")
        .expect("w-clif assign_rx closed");
    assert!(
        w_llvm.assign_rx.try_recv().is_err(),
        "w-llvm must NOT receive the Cranelift job"
    );
    send_success_completion(&coord, &w_clif.out_tx, job_clif.job_id).await;
    let sum2 = collect_execute_stream(&mut s2, Duration::from_secs(5)).await;
    assert!(
        matches!(sum2.terminal_event, execute_event::Event::Completed(ref r) if r.exit_code == 0),
        "expected Completed(0) from w-clif, got {:?}",
        sum2.terminal_event
    );

    // 4. Last-wins LLVM (`-Z codegen-backend=cranelift -Z codegen-backend=llvm`) routes to faster w-llvm.
    let last_wins_llvm_req = make_compile_request(
        &llvm_only_tc,
        src_digest,
        "clif_routing_llvm",
        &[
            "-Z",
            "codegen-backend=cranelift",
            "-Z",
            "codegen-backend=llvm",
        ],
    );
    let mut s3 = exec.execute(last_wins_llvm_req).await.unwrap().into_inner();
    let job_llvm = tokio::time::timeout(Duration::from_secs(2), w_llvm.assign_rx.recv())
        .await
        .expect("timed out waiting for last-wins LLVM job on faster w-llvm")
        .expect("w-llvm assign_rx closed");
    assert!(
        w_clif.assign_rx.try_recv().is_err(),
        "w-clif must NOT receive last-wins LLVM job when faster w-llvm is idle"
    );
    send_success_completion(&coord, &w_llvm.out_tx, job_llvm.job_id).await;
    let sum3 = collect_execute_stream(&mut s3, Duration::from_secs(5)).await;
    assert!(
        matches!(sum3.terminal_event, execute_event::Event::Completed(ref r) if r.exit_code == 0),
        "expected Completed(0) from w-llvm, got {:?}",
        sum3.terminal_event
    );

    w_clif.shutdown().await;
    w_llvm.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m12_cranelift_rejects_evil_backends_and_execute_shards() {
    let coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();
    let tc = sample_nightly_toolchain("3434343434343434343434343434343434343434", true);
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, b"pub fn dummy() {}\n", Duration::from_secs(60))
        .unwrap();

    // 1. Disallowed -Z codegen-backend values fail Execute with InvalidArgument.
    let rejected_cases: &[(&str, &[&str])] = &[
        ("evil .so path", &["-Z", "codegen-backend=/tmp/evil.so"]),
        ("uppercase CRANELIFT", &["-Z", "codegen-backend=CRANELIFT"]),
        ("unknown gcc backend", &["-Z", "codegen-backend=gcc"]),
        ("bare codegen-backend", &["-Z", "codegen-backend"]),
    ];

    for (label, extra_args) in rejected_cases {
        let req = make_compile_request(&tc, src_digest.clone(), "evil_backend", extra_args);
        let err = exec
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
        assert!(
            err.message().contains("codegen-backend"),
            "Execute error for {label} did not mention codegen-backend: {}",
            err.message()
        );
    }

    // 2. ExecuteShards rejects explicit -Z codegen-backend=cranelift and -Z codegen-backend=llvm
    //    with UnavailableReason mentioning codegen-backend.
    for backend in ["cranelift", "llvm"] {
        let z_val = format!("codegen-backend={backend}");
        let base_req = make_compile_request(&tc, src_digest.clone(), "sharded_backend", &["-Z", &z_val]);
        let mut stream = exec
            .execute_shards(ExecuteShardsRequest {
                base_request: Some(base_req),
                max_remote_shards: 2,
                ..Default::default()
            })
            .await
            .expect("execute_shards RPC should return stream with UnavailableReason")
            .into_inner();
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("timed out waiting for ExecuteShardsEvent")
            .expect("ExecuteShards stream gRPC error")
            .expect("ExecuteShards stream ended without event");
        match ev.event {
            Some(execute_shards_event::Event::UnavailableReason(reason)) => {
                assert!(
                    reason.contains("codegen-backend"),
                    "expected UnavailableReason mentioning codegen-backend for {backend}, got {reason:?}"
                );
            }
            other => panic!(
                "expected ExecuteShards UnavailableReason for {backend}, got {other:?}"
            ),
        }
    }
}
