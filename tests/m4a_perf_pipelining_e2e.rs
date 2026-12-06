use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use many_rusts::cas::{CasBlobKey, decompress_chunk, encode_blob_chunks, encode_inline_blob};
use many_rusts::client::daemon::{DaemonClient, DaemonRequest};
use many_rusts::client::dag::{DagStore, RmetaPair};
use many_rusts::config::Config;
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::cas_service_client::CasServiceClient;
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::worker_service_client::WorkerServiceClient;
use many_rusts::proto::{
    ActionResult, AssignJob, CancelJob, ClusterStatus, DownloadBlobRequest, ExecuteEvent,
    ExecuteRequest, GetClusterStatusRequest, HeartbeatAck, InputFile, InputKind,
    InstallToolchain, JobCompleted, JobPipelinedMetadata, MAX_GRPC_MESSAGE_BYTES, OutputFile,
    PROTOCOL_VERSION, ToolchainInfo, WorkerHeartbeat, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use many_rusts::worker::run_worker_with_shutdown;
use many_rusts::worker::toolchain::{detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};

const MANY_RUSTS_BIN: &str = env!("CARGO_BIN_EXE_many-rusts");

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
    "MANY_RUSTS_DISABLE",
    "MANY_RUSTS_NO_CACHE",
    "MANY_RUSTS_CONFIG",
    "MANY_RUSTS_WRAPPER_MODE",
    "MANY_RUSTS_COLOCATED_WORKER",
    "MANY_RUSTS_MAX_LOCAL_JOBS",
    "MANY_RUSTS_MAX_CARGO_JOBS",
    "MANY_RUSTS_HEDGE_DELAY_MS",
    "MANY_RUSTS_COORDINATOR",
    "MANY_RUSTS_COORDINATOR_QUEUE_WAIT_MS",
    "MANY_RUSTS_WORKER_MAX_JOBS",
    "MANY_RUSTS_WORKER_AUTO_INSTALL",
    "MANY_RUSTS_WORKER_ID",
    "MANY_RUSTS_DATA_DIR",
    "MANY_RUSTS_DAEMON_SOCKET",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
];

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
    pin_stable_toolchain: bool,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new() -> Self {
        let client_dir = TempDir::new().unwrap();
        let client_data_dir = client_dir.path().join("data");
        let daemon_socket = client_dir.path().join("daemon.sock");
        let xdg_config_home = client_dir.path().join("xdg_config");
        let cargo_home = client_dir.path().join("cargo_home");
        fs::create_dir_all(&client_data_dir).unwrap();
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        let pin_stable_toolchain = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            pin_stable_toolchain,
        }
    }

    fn many_rusts_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(MANY_RUSTS_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("MANY_RUSTS_DATA_DIR", &self.client_data_dir)
            .env("MANY_RUSTS_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if self.pin_stable_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", "stable");
        }
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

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
    fn spawn(coord_url: &str, worker_id: Option<&str>, max_concurrent_jobs: u32) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;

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
    rtt_ms: f64,
    auto_install_toolchains: bool,
    toolchains: Vec<ToolchainInfo>,
    heartbeat_interval: Option<Duration>,
}

#[allow(dead_code)]
struct MockWorkerHandle {
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    assign_rx: mpsc::Receiver<AssignJob>,
    install_rx: mpsc::Receiver<InstallToolchain>,
    cancel_rx: mpsc::Receiver<CancelJob>,
    ack_rx: mpsc::Receiver<HeartbeatAck>,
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

        let glibc_version = detect_glibc_version();
        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: opts.worker_id.to_string(),
                    cpu_cores: opts.max_concurrent_jobs,
                    max_concurrent_jobs: opts.max_concurrent_jobs,
                    toolchains: opts.toolchains,
                    glibc_version,
                    auto_install_toolchains: opts.auto_install_toolchains,
                    speed_score: opts.speed_score,
                    rtt_ms: opts.rtt_ms,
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
        let (ack_tx, ack_rx) = mpsc::channel::<HeartbeatAck>(16);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let loop_tx = out_tx.clone();
        let hb_interval = opts.heartbeat_interval;
        let speed_score = opts.speed_score;
        let rtt_ms = opts.rtt_ms;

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
                                    rtt_ms,
                                    ping_seq: 0,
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
                                Some(coordinator_to_worker::Msg::HeartbeatAck(ack)) => {
                                    let _ = ack_tx.send(ack).await;
                                }
                                Some(coordinator_to_worker::Msg::Registered(_))
                                | Some(coordinator_to_worker::Msg::DeliverShardObjects(_))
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
            cancel_rx,
            ack_rx,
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

async fn run_binary_stdout(bin_path: &Path) -> String {
    let out = Command::new(bin_path)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin_path.display()));
    assert_output_ok(&out, &format!("running {}", bin_path.display()));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sample_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.85.0".to_string(),
        commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
    }
}

fn make_rs_request(coord: &TestCoordinator, src: &[u8], no_cache: bool) -> ExecuteRequest {
    let digest = coord
        .state
        .cas
        .put_bytes(None, false, src, Duration::from_secs(60))
        .unwrap();
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.85.0".to_string(),
        rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        normalized_args: vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__many_rusts__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        }],
        no_cache,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
    }
}

async fn recv_terminal_event(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> (Vec<String>, execute_event::Event) {
    let mut accepted_ids = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(id)) => accepted_ids.push(id),
            Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return (accepted_ids, other),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn send_success_completion_with_duration(
    coord: &TestCoordinator,
    worker_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: String,
    duration_ms: u64,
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
                }),
                duration_ms,
                inline_outputs: Vec::new(),
            })),
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_inline_small_blobs_and_hot_cache_hit() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-m4a-inline"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let out1_dir = proj.path().join("out1");
    let out2_dir = proj.path().join("out2");
    fs::create_dir_all(&out1_dir).unwrap();
    fs::create_dir_all(&out2_dir).unwrap();
    write_file(
        &proj.path().join("lib.rs"),
        "pub fn inline_answer() -> i32 { 123 }\n",
    );

    let wrap_out1 = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "inline_e2e",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,link",
                "--out-dir",
                out1_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "0")
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&wrap_out1, "first standalone rlib wrap");

    let rlib1 = out1_dir.join("libinline_e2e.rlib");
    let dep1 = out1_dir.join("inline_e2e.d");
    assert!(rlib1.is_file() && fs::metadata(&rlib1).unwrap().len() > 0);
    assert!(dep1.is_file() && fs::metadata(&dep1).unwrap().len() > 0);

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 1,
        "expected Action Cache populated, got {}",
        st1.action_cache_entries
    );

    // Second compile into out2_dir exercises Action Cache hit + inline output delivery.
    let wrap_out2 = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "inline_e2e",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,link",
                "--out-dir",
                out2_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "0")
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&wrap_out2, "cached standalone rlib wrap");
    assert_eq!(
        fs::read(&rlib1).unwrap(),
        fs::read(out2_dir.join("libinline_e2e.rlib")).unwrap()
    );
    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= 1,
        "expected action_cache_hits >= 1, got {}",
        st2.action_cache_hits
    );

    // Verify Coordinator HotChunkCache populated on large-blob UploadBlob + hits on repeated DownloadBlob.
    let mut cas = CasServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let large_blob = vec![0x5Au8; 320 * 1024];
    let large_digest = blake3::hash(&large_blob).to_hex().to_string();
    let chunks = encode_blob_chunks(&large_digest, &large_blob).unwrap();
    cas.upload_blob(tokio_stream::iter(chunks)).await.unwrap();

    let after_upload = coord.state.hot_cache.stats();
    assert!(
        after_upload.entries >= 1 && after_upload.total_bytes > 0,
        "expected hot_cache populated after UploadBlob, got {after_upload:?}"
    );

    for download_round in 1..=2 {
        let mut dl = cas
            .download_blob(DownloadBlobRequest {
                digest: large_digest.clone(),
            })
            .await
            .unwrap()
            .into_inner();
        let mut downloaded = Vec::new();
        while let Some(c) = dl.message().await.unwrap() {
            downloaded.extend_from_slice(&decompress_chunk(&c.zstd_data, c.raw_len as usize).unwrap());
        }
        assert_eq!(downloaded, large_blob);

        let stats = coord.state.hot_cache.stats();
        assert!(
            stats.hits >= download_round,
            "expected hot_cache hits >= {download_round} after DownloadBlob #{download_round}, got {stats:?}"
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_pipelined_metadata_arrives_before_completed_and_cancels_hedge() {
    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    let mut w_remote = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-pipe-e2e",
            max_concurrent_jobs: 2,
            speed_score: 0.0,
            rtt_ms: 0.0,
            auto_install_toolchains: false,
            toolchains,
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let out_dir = proj.path().join("out");
    let pre_dir = proj.path().join("pre");
    let bin_dir = proj.path().join("bin");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&pre_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    write_file(
        &proj.path().join("lib.rs"),
        "pub fn pipelined_answer() -> i32 { 77 }\n",
    );

    let real_rustc = if env.pin_stable_toolchain {
        let out = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .unwrap();
        assert_output_ok(&out, "rustup which --toolchain stable rustc");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        "rustc".to_string()
    };

    let pre_out = Command::new(&real_rustc)
        .current_dir(proj.path())
        .args([
            "--crate-name",
            "pipe_e2e",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=dep-info,metadata,link",
            "--error-format=json",
            "--json=artifacts",
            "--out-dir",
        ])
        .arg(&pre_dir)
        .arg("lib.rs")
        .output()
        .await
        .unwrap();
    assert_output_ok(&pre_out, "pre-compile real .rmeta and .rlib");

    let rmeta_bytes = fs::read(pre_dir.join("libpipe_e2e.rmeta")).unwrap();
    let rlib_bytes = fs::read(pre_dir.join("libpipe_e2e.rlib")).unwrap();
    assert!(!rmeta_bytes.is_empty() && !rlib_bytes.is_empty());

    let rmeta_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rmeta_bytes, Duration::from_secs(60))
        .unwrap();
    let rlib_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rlib_bytes, Duration::from_secs(60))
        .unwrap();

    // Start the daemon explicitly beforehand so cold daemon spawn doesn't race the 300ms hedge timer.
    let mut daemon_child = ChildGuard(Some(
        env.many_rusts_command(
            proj.path(),
            &[
                "daemon",
                "--socket",
                env.daemon_socket.to_str().unwrap(),
                "--idle-timeout",
                "60",
            ],
        )
        .env("MANY_RUSTS_MAX_LOCAL_JOBS", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap(),
    ));
    let daemon_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(&env.daemon_socket).await.is_ok() {
            break;
        }
        if let Some(status) = daemon_child.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("daemon exited unexpectedly before socket ready: {status}");
        }
        assert!(
            Instant::now() < daemon_deadline,
            "timed out waiting for explicit daemon socket {}",
            env.daemon_socket.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Fake `rustc` script whose basename is literally `rustc` (ProbeCache rejects other basenames).
    let fake_rustc = bin_dir.join("rustc");
    let hedge_marker = proj.path().join("hedge_spawned.marker");
    let script = format!(
        "#!/bin/sh\ncase \"${{1:-}}\" in\n  -V|-vV|--print|--print=*)\n    exec '{real_rustc}' \"$@\"\n    ;;\n  *)\n    : > '{}'\n    exec sleep 60\n    ;;\nesac\n",
        hedge_marker.display()
    );
    fs::write(&fake_rustc, script).unwrap();
    fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

    // Deterministic gate: mock worker emits JobPipelinedMetadata immediately, then awaits release_completed_rx
    // before emitting JobCompleted.
    let (release_completed_tx, release_completed_rx) = oneshot::channel::<()>();
    let worker_tx = w_remote.out_tx.clone();
    let rmeta_bytes_c = rmeta_bytes.clone();
    let rmeta_digest_c = rmeta_digest.clone();
    let rlib_digest_c = rlib_digest.clone();
    let rmeta_len = rmeta_bytes.len() as u64;
    let rlib_len = rlib_bytes.len() as u64;

    let responder_task = tokio::spawn(async move {
        let assigned = tokio::time::timeout(Duration::from_secs(5), w_remote.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on mock worker")
            .expect("assign_rx closed unexpectedly");

        let meta_json_line = br#"{"$message_type":"artifact","artifact":"/__many_rusts__/emit/libpipe_e2e.rmeta","emit":"metadata"}"#;
        let mut meta_json_with_nl = meta_json_line.to_vec();
        meta_json_with_nl.push(b'\n');

        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                    JobPipelinedMetadata {
                        job_id: assigned.job_id.clone(),
                        metadata: Some(OutputFile {
                            rel_path: "libpipe_e2e.rmeta".to_string(),
                            digest: rmeta_digest_c.clone(),
                            size_bytes: rmeta_len,
                            is_executable: false,
                        }),
                        json_artifact_line: meta_json_with_nl.clone(),
                        inline_blob: Some(encode_inline_blob(
                            rmeta_digest_c.clone(),
                            rmeta_bytes_c,
                        )),
                    },
                )),
            })
            .await
            .unwrap();

        // Hold JobCompleted until test verifies .rmeta on disk and hedge cancellation.
        release_completed_rx
            .await
            .expect("release_completed_tx dropped before releasing JobCompleted");

        let link_json_line = br#"{"$message_type":"artifact","artifact":"/__many_rusts__/emit/libpipe_e2e.rlib","emit":"link"}"#;
        let mut completed_stderr = meta_json_with_nl;
        completed_stderr.extend_from_slice(link_json_line);
        completed_stderr.push(b'\n');

        worker_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assigned.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: completed_stderr,
                        outputs: vec![
                            OutputFile {
                                rel_path: "libpipe_e2e.rmeta".to_string(),
                                digest: rmeta_digest_c,
                                size_bytes: rmeta_len,
                                is_executable: false,
                            },
                            OutputFile {
                                rel_path: "libpipe_e2e.rlib".to_string(),
                                digest: rlib_digest_c,
                                size_bytes: rlib_len,
                                is_executable: false,
                            },
                        ],
                    }),
                    duration_ms: 25,
                    inline_outputs: Vec::new(),
                })),
            })
            .await
            .unwrap();

        w_remote
    });

    let shim_child = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                fake_rustc.to_str().unwrap(),
                "--crate-name",
                "pipe_e2e",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "300")
        .env("MANY_RUSTS_MAX_LOCAL_JOBS", "2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    // Poll for .rmeta appearing on disk BEFORE JobCompleted is released.
    let rmeta_out_path = out_dir.join("libpipe_e2e.rmeta");
    let rlib_out_path = out_dir.join("libpipe_e2e.rlib");
    let rmeta_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if rmeta_out_path.is_file() {
            break;
        }
        assert!(
            Instant::now() < rmeta_deadline,
            "timed out waiting for pipelined .rmeta at {}",
            rmeta_out_path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Proof that .rmeta materialized before JobCompleted was released.
    assert!(
        !rlib_out_path.exists(),
        ".rlib must not exist before JobCompleted is released"
    );
    assert_eq!(fs::read(&rmeta_out_path).unwrap(), rmeta_bytes);

    // Wait > 300ms hedge delay while JobCompleted is STILL gated to verify hedge was cancelled.
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        !hedge_marker.exists(),
        "speculative local hedge should have been cancelled when pipelined .rmeta arrived"
    );
    for entry in fs::read_dir(&out_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".many-rusts-hedge-"),
            "unexpected staging directory {name} in {}",
            out_dir.display()
        );
    }

    // Release JobCompleted now.
    release_completed_tx.send(()).unwrap();

    let output = tokio::time::timeout(Duration::from_secs(5), shim_child.wait_with_output())
        .await
        .expect("timed out waiting for wrap child to exit")
        .unwrap();
    assert_output_ok(&output, "pipelined wrap build");

    // Verify final stderr contains `"emit":"metadata"` exactly once (not duplicated) and `"emit":"link"` once.
    let mut metadata_json_count = 0usize;
    let mut link_json_count = 0usize;
    for line in output.stderr.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if !trimmed.starts_with(b"{") {
            continue;
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed)
            && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
        {
            match val.get("emit").and_then(|v| v.as_str()) {
                Some("metadata") => metadata_json_count += 1,
                Some("link") => link_json_count += 1,
                _ => {}
            }
        }
    }
    assert_eq!(
        metadata_json_count,
        1,
        "expected exactly 1 metadata JSON artifact line in stderr, got {metadata_json_count}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        link_json_count,
        1,
        "expected exactly 1 link JSON artifact line in stderr, got {link_json_count}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(fs::read(&rmeta_out_path).unwrap(), rmeta_bytes);
    assert_eq!(fs::read(&rlib_out_path).unwrap(), rlib_bytes);

    let dag_store = DagStore::new(env.client_data_dir.join("client").join("dag"));
    assert!(
        dag_store.load(&rmeta_digest).unwrap().is_some(),
        "expected DAG entry recorded for pipelined .rmeta"
    );
    assert!(
        dag_store.load(&rlib_digest).unwrap().is_some(),
        "expected DAG entry recorded for .rlib"
    );

    let w_remote = responder_task.await.unwrap();
    env.shutdown_daemon().await;
    if let Some(mut child) = daemon_child.0.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let _ = child.start_kill();
    }
    w_remote.shutdown().await;
}

fn create_three_layer_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"layer1\", \"layer2\", \"layer3\", \"app\"]\n",
    );

    write_file(
        &root.join("layer1/Cargo.toml"),
        "[package]\nname = \"layer1\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("layer1/src/lib.rs"),
        "pub fn v1() -> i32 {\n    10\n}\n",
    );

    write_file(
        &root.join("layer2/Cargo.toml"),
        "[package]\nname = \"layer2\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlayer1 = { path = \"../layer1\" }\n",
    );
    write_file(
        &root.join("layer2/src/lib.rs"),
        "pub fn v2() -> i32 {\n    layer1::v1() + 20\n}\n",
    );

    write_file(
        &root.join("layer3/Cargo.toml"),
        "[package]\nname = \"layer3\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlayer2 = { path = \"../layer2\" }\n",
    );
    write_file(
        &root.join("layer3/src/lib.rs"),
        "pub fn v3() -> i32 {\n    layer2::v2() + 30\n}\n",
    );

    write_file(
        &root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlayer3 = { path = \"../layer3\" }\n",
    );
    write_file(
        &root.join("app/src/main.rs"),
        "fn main() {\n    println!(\"layered:{}\", layer3::v3());\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_cargo_multi_layer_workspace_pipelined_build() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;
    let worker_1 = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-1"), 2);
    let worker_2 = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-2"), 2);
    coord.wait_for_worker_count(2).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_three_layer_workspace(ws.path());

    let out1 = env
        .many_rusts_command(ws.path(), &["cargo", "build", "--release"])
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "first 3-layer cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "layered:60");

    let st1 = coord.status().await;
    assert_eq!(st1.workers.len(), 2);
    assert!(
        st1.action_cache_entries >= 3,
        "expected action_cache_entries >= 3 (layer1..layer3), got {}",
        st1.action_cache_entries
    );

    let clean_out = env
        .many_rusts_command(ws.path(), &["cargo", "clean"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out, "many-rusts cargo clean");
    assert!(!app_bin.exists());

    let out2 = env
        .many_rusts_command(ws.path(), &["cargo", "build", "--release"])
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "warm rebuild 3-layer cargo build --release");
    assert_eq!(run_binary_stdout(&app_bin).await, "layered:60");

    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= 3,
        "expected action_cache_hits >= 3 on warm rebuild, got {}",
        st2.action_cache_hits
    );

    env.shutdown_daemon().await;
    worker_1.shutdown().await;
    worker_2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_continuous_rtt_and_throughput_ewma_adaptation() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_a = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-a",
            max_concurrent_jobs: 2,
            speed_score: 4.0,
            rtt_ms: 1.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: None,
        },
    )
    .await;
    let mut w_b = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-b",
            max_concurrent_jobs: 2,
            speed_score: 4.0,
            rtt_ms: 1.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: None,
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // 1. Continuous RTT HeartbeatAck echo.
    w_a.out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                active_jobs: 0,
                speed_score: 4.0,
                rtt_ms: 1.0,
                ping_seq: 1,
            })),
        })
        .await
        .unwrap();

    let ack = tokio::time::timeout(Duration::from_secs(2), w_a.ack_rx.recv())
        .await
        .expect("timed out waiting for HeartbeatAck")
        .expect("ack_rx closed unexpectedly");
    assert_eq!(ack.ping_seq, 1);

    // 2. Complete 4 jobs on w-a (duration_ms = 4000) and 4 jobs on w-b (duration_ms = 500)
    //    across 2 full-cluster batches of 4 concurrent jobs.
    for batch in 0..2usize {
        let mut streams = Vec::new();
        for slot in 0..4usize {
            let src = format!("pub fn ewma_{batch}_{slot}() {{}}");
            let stream = exec
                .execute(make_rs_request(&coord, src.as_bytes(), true))
                .await
                .unwrap()
                .into_inner();
            streams.push(stream);
        }

        let mut wa_jobs = Vec::new();
        let mut wb_jobs = Vec::new();
        for _ in 0..2 {
            let aj_a = tokio::time::timeout(Duration::from_secs(2), w_a.assign_rx.recv())
                .await
                .expect("timed out waiting for AssignJob on w-a")
                .expect("w-a assign_rx closed");
            wa_jobs.push(aj_a.job_id);

            let aj_b = tokio::time::timeout(Duration::from_secs(2), w_b.assign_rx.recv())
                .await
                .expect("timed out waiting for AssignJob on w-b")
                .expect("w-b assign_rx closed");
            wb_jobs.push(aj_b.job_id);
        }

        for job_id in wa_jobs {
            send_success_completion_with_duration(&coord, &w_a.out_tx, job_id, 4000).await;
        }
        for job_id in wb_jobs {
            send_success_completion_with_duration(&coord, &w_b.out_tx, job_id, 500).await;
        }
        for stream in &mut streams {
            assert!(matches!(
                recv_terminal_event(stream, Duration::from_secs(5)).await.1,
                execute_event::Event::Completed(r) if r.exit_code == 0
            ));
        }
    }

    // 3. Verify GetClusterStatus reports w-b.speed_score > w-a.speed_score.
    let status = coord.status().await;
    let wa_summary = status
        .workers
        .iter()
        .find(|w| w.worker_id == "w-a")
        .expect("missing w-a in ClusterStatus");
    let wb_summary = status
        .workers
        .iter()
        .find(|w| w.worker_id == "w-b")
        .expect("missing w-b in ClusterStatus");
    assert!(
        wb_summary.speed_score > wa_summary.speed_score,
        "expected w-b.speed_score > w-a.speed_score, got w-a={}, w-b={}",
        wa_summary.speed_score,
        wb_summary.speed_score
    );

    // 4. With both workers idle, a new job is routed to fast w-b over slow w-a.
    let mut s_next = exec
        .execute(make_rs_request(&coord, b"pub fn route_wb() {}", true))
        .await
        .unwrap()
        .into_inner();
    let aj_next = tokio::time::timeout(Duration::from_secs(2), w_b.assign_rx.recv())
        .await
        .expect("timed out waiting for new job routed to w-b")
        .expect("w-b assign_rx closed");
    assert!(
        w_a.assign_rx.try_recv().is_err(),
        "slow w-a should not receive the job when fast w-b is idle"
    );

    send_success_completion_with_duration(&coord, &w_b.out_tx, aj_next.job_id, 500).await;
    assert!(matches!(
        recv_terminal_event(&mut s_next, Duration::from_secs(5)).await.1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    w_a.shutdown().await;
    w_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_slow_spillover_accelerates_hedge_and_suppresses_pipelining() {
    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    let mut w_slow = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-slow-spillover-e2e",
            max_concurrent_jobs: 2,
            speed_score: 0.1,
            rtt_ms: 200.0,
            auto_install_toolchains: false,
            toolchains,
            heartbeat_interval: None,
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let out_dir = proj.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    write_file(
        &proj.path().join("lib.rs"),
        "pub fn slow_spillover_answer() -> i32 { 42 }\n",
    );

    // Start the daemon explicitly with 1 local job slot.
    let mut daemon_child = ChildGuard(Some(
        env.many_rusts_command(
            proj.path(),
            &[
                "daemon",
                "--socket",
                env.daemon_socket.to_str().unwrap(),
                "--idle-timeout",
                "60",
            ],
        )
        .env("MANY_RUSTS_MAX_LOCAL_JOBS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap(),
    ));
    let daemon_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(&env.daemon_socket).await.is_ok() {
            break;
        }
        if let Some(status) = daemon_child.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("daemon exited unexpectedly before socket ready: {status}");
        }
        assert!(
            Instant::now() < daemon_deadline,
            "timed out waiting for explicit daemon socket {}",
            env.daemon_socket.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Saturate the 1 local core before launching `many-rusts wrap` (simulating Wave 1).
    let dc = DaemonClient::for_socket(&env.daemon_socket);
    let wave1_permit = dc.acquire_local_permit().await.unwrap();

    let (assign_seen_tx, assign_seen_rx) = oneshot::channel::<()>();
    let responder_task = tokio::spawn(async move {
        let assigned = tokio::time::timeout(Duration::from_secs(5), w_slow.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on slow mock worker")
            .expect("assign_rx closed unexpectedly");
        assert!(
            assigned.disable_pipelining,
            "expected AssignJob.disable_pipelining == true on slow spillover worker"
        );

        // Send JobPipelinedMetadata anyway to verify coordinator defense-in-depth suppression.
        let fake_rmeta = b"suppressed-slow-worker-rmeta".to_vec();
        let fake_rmeta_digest = blake3::hash(&fake_rmeta).to_hex().to_string();
        let meta_json_line = br#"{"$message_type":"artifact","artifact":"/__many_rusts__/emit/libslow_spill_e2e.rmeta","emit":"metadata"}"#.to_vec();
        let mut meta_json_with_nl = meta_json_line;
        meta_json_with_nl.push(b'\n');

        w_slow
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                    JobPipelinedMetadata {
                        job_id: assigned.job_id.clone(),
                        metadata: Some(OutputFile {
                            rel_path: "libslow_spill_e2e.rmeta".to_string(),
                            digest: fake_rmeta_digest.clone(),
                            size_bytes: fake_rmeta.len() as u64,
                            is_executable: false,
                        }),
                        json_artifact_line: meta_json_with_nl,
                        inline_blob: Some(encode_inline_blob(fake_rmeta_digest, fake_rmeta)),
                    },
                )),
            })
            .await
            .unwrap();

        let _ = assign_seen_tx.send(());

        let cancel = tokio::select! {
            res = w_slow.cancel_rx.recv() => {
                res.expect("cancel_rx closed before receiving CancelJob")
            }
            _ = tokio::time::sleep(Duration::from_secs(10)) => {
                panic!("timed out waiting for CancelJob on slow mock worker");
            }
        };
        assert_eq!(cancel.job_id, assigned.job_id);
        w_slow
    });

    let started = Instant::now();
    let shim_child = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "slow_spill_e2e",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "15000")
        .env("MANY_RUSTS_MAX_LOCAL_JOBS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), assign_seen_rx)
        .await
        .expect("timed out waiting for slow worker AssignJob notification")
        .expect("assign_seen_tx dropped unexpectedly");

    // Simulate Wave 1 finishing so the speculative local hedge can wake up immediately.
    wave1_permit.release(false).await;

    let output = tokio::time::timeout(Duration::from_secs(10), shim_child.wait_with_output())
        .await
        .expect("timed out waiting for wrap child to exit")
        .unwrap();
    let elapsed = started.elapsed();

    assert_output_ok(&output, "slow spillover accelerated local hedge wrap");
    assert!(
        elapsed < Duration::from_secs(10),
        "expected wrap to finish well below hedge_delay=15000ms via accelerated spillover hedge, took {elapsed:?}"
    );

    let rlib_out = out_dir.join("libslow_spill_e2e.rlib");
    let rmeta_out = out_dir.join("libslow_spill_e2e.rmeta");
    assert!(
        rlib_out.is_file() && fs::metadata(&rlib_out).unwrap().len() > 0,
        "expected compiled .rlib at {}",
        rlib_out.display()
    );
    assert!(
        rmeta_out.is_file() && fs::metadata(&rmeta_out).unwrap().len() > 0,
        "expected compiled .rmeta at {}",
        rmeta_out.display()
    );

    let mut metadata_json_count = 0usize;
    for line in output.stderr.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if !trimmed.starts_with(b"{") {
            continue;
        }
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed)
            && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
            && val.get("emit").and_then(|v| v.as_str()) == Some("metadata")
        {
            metadata_json_count += 1;
        }
    }
    assert_eq!(
        metadata_json_count,
        1,
        "expected exactly 1 metadata JSON artifact line in stderr, got {metadata_json_count}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let w_slow = responder_task.await.unwrap();
    env.shutdown_daemon().await;
    if let Some(mut child) = daemon_child.0.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let _ = child.start_kill();
    }
    w_slow.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a_remote_rlib_uses_rmeta_inputs_and_unifies_action_cache_key() {
    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let deps_dir = proj.path().join("deps");
    let b_out1 = proj.path().join("b_out1");
    let b_out2 = proj.path().join("b_out2");
    fs::create_dir_all(&deps_dir).unwrap();
    fs::create_dir_all(&b_out1).unwrap();
    fs::create_dir_all(&b_out2).unwrap();

    write_file(
        &proj.path().join("a.rs"),
        "pub fn crate_a_value() -> i32 { 42 }\n#[inline(never)] pub fn crate_a_work(x: i32) -> i32 { x.wrapping_mul(3).wrapping_add(7) }\n",
    );
    write_file(
        &proj.path().join("b.rs"),
        "pub fn crate_b_value() -> i32 { a::crate_a_value() + a::crate_a_work(1) }\n",
    );

    // Compile crate A locally via `wrap` (pointing at an unreachable coordinator port)
    // so `liba.rmeta` and `liba.rlib` exist on disk and in DagStore without populating Coordinator CAS.
    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_coord_url = format!("http://{}", unused_listener.local_addr().unwrap());
    drop(unused_listener);

    let a_wrap_out = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "a",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                deps_dir.to_str().unwrap(),
                "a.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &unused_coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&a_wrap_out, "local wrap compile of crate A");

    let a_rmeta_path = deps_dir.join("liba.rmeta");
    let a_rlib_path = deps_dir.join("liba.rlib");
    assert!(a_rmeta_path.is_file());
    assert!(a_rlib_path.is_file());
    assert!(
        fs::metadata(&a_rlib_path).unwrap().len() > fs::metadata(&a_rmeta_path).unwrap().len(),
        "expected liba.rlib to be larger than liba.rmeta"
    );

    let a_rmeta_digest = DagStore::hash_file(&a_rmeta_path).unwrap();
    let a_rlib_digest = DagStore::hash_file(&a_rlib_path).unwrap();
    let dag_store = DagStore::new(env.client_data_dir.join("client").join("dag"));
    assert!(dag_store.load(&a_rmeta_digest).unwrap().is_some());
    assert!(dag_store.load(&a_rlib_digest).unwrap().is_some());
    assert_eq!(
        dag_store.load_rmeta_pair(&a_rlib_digest).unwrap(),
        Some(RmetaPair {
            filename: "liba.rmeta".to_string(),
            digest: a_rmeta_digest.clone(),
        })
    );

    // Start Coordinator + RealWorker for remote compilation of crate B.
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-m4a-rmeta"), 2);
    coord.wait_for_worker_count(1).await;

    let dep_search_arg = format!("dependency={}", deps_dir.display());
    let extern_rlib_arg = format!("a={}", a_rlib_path.display());
    let extern_rmeta_arg = format!("a={}", a_rmeta_path.display());

    // 1. Compile B remotely with `--extern a=.../liba.rlib` (non-pipelined form).
    let b_wrap_rlib = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "b",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                "-L",
                &dep_search_arg,
                "--extern",
                &extern_rlib_arg,
                "--out-dir",
                b_out1.to_str().unwrap(),
                "b.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "0")
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&b_wrap_rlib, "remote wrap compile of crate B via .rlib extern");

    let b_rlib1 = b_out1.join("libb.rlib");
    assert!(b_rlib1.is_file() && fs::metadata(&b_rlib1).unwrap().len() > 0);

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 1,
        "expected Action Cache populated after B compile, got {}",
        st1.action_cache_entries
    );
    assert!(
        !coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&a_rlib_digest, false)),
        "liba.rlib must NOT be uploaded to Coordinator CAS when sibling liba.rmeta is substituted"
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&a_rmeta_digest, false)),
        "liba.rmeta MUST be present in Coordinator CAS as the substituted input"
    );

    // 2. Compile B again with `--extern a=.../liba.rmeta` (pipelined form) -> Action Cache HIT!
    let b_wrap_rmeta = env
        .many_rusts_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "b",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=artifacts",
                "-L",
                &dep_search_arg,
                "--extern",
                &extern_rmeta_arg,
                "--out-dir",
                b_out2.to_str().unwrap(),
                "b.rs",
            ],
        )
        .env("MANY_RUSTS_COORDINATOR", &coord.coord_url)
        .env("MANY_RUSTS_HEDGE_DELAY_MS", "0")
        .env("MANY_RUSTS_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &b_wrap_rmeta,
        "remote wrap compile of crate B via .rmeta extern",
    );

    let b_rlib2 = b_out2.join("libb.rlib");
    assert_eq!(fs::read(&b_rlib1).unwrap(), fs::read(&b_rlib2).unwrap());

    let st2 = coord.status().await;
    assert_eq!(
        st2.action_cache_hits,
        st1.action_cache_hits + 1,
        "expected Action Cache hit when switching from --extern liba.rlib to --extern liba.rmeta (before={}, after={})",
        st1.action_cache_hits,
        st2.action_cache_hits
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
