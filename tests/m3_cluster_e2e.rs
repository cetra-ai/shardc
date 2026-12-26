use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::wrap::run_wrap_captured;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, CancelJob, ClusterStatus, ExecuteEvent, ExecuteRequest,
    GetClusterStatusRequest, InstallToolchain, JobCompleted, JobExecutionError,
    MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION, ToolchainInfo, UpdateToolchains,
    WorkerHeartbeat, WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};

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
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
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

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_THIN_TARGET", "0")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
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
    auto_install_toolchains: bool,
    toolchains: Vec<ToolchainInfo>,
    heartbeat_interval: Option<Duration>,
}

struct MockWorkerHandle {
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    assign_rx: mpsc::Receiver<AssignJob>,
    install_rx: mpsc::Receiver<InstallToolchain>,
    cancel_rx: mpsc::Receiver<CancelJob>,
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
            cancel_rx,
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

fn make_rs_request(
    coord: &TestCoordinator,
    src: &[u8],
    no_cache: bool,
    local_idle_slots: u32,
    rustup_toolchain_hint: Option<&str>,
) -> ExecuteRequest {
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
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![shardc::proto::InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: shardc::proto::InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        }],
        no_cache,
        client_glibc: None,
        local_idle_slots,
        rustup_toolchain_hint: rustup_toolchain_hint.map(ToString::to_string),
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: shardc::proto::LinkMode::None as i32,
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
            Some(
                execute_event::Event::PipelinedMetadata(_)
                | execute_event::Event::InstallingToolchain(_),
            ) => continue,
            Some(other) => return (accepted_ids, other),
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

fn create_fanout_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"leaf1\", \"leaf2\", \"leaf3\", \"leaf4\", \"leaf5\", \"leaf6\", \"agg\", \"app\"]\n",
    );

    for idx in 1..=6 {
        let name = format!("leaf{idx}");
        write_file(
            &root.join(format!("{name}/Cargo.toml")),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        );
        write_file(
            &root.join(format!("{name}/src/lib.rs")),
            &format!("pub fn val() -> i32 {{\n    {idx}\n}}\n"),
        );
    }

    write_file(
        &root.join("agg/Cargo.toml"),
        "[package]\nname = \"agg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nleaf1 = { path = \"../leaf1\" }\nleaf2 = { path = \"../leaf2\" }\nleaf3 = { path = \"../leaf3\" }\nleaf4 = { path = \"../leaf4\" }\nleaf5 = { path = \"../leaf5\" }\nleaf6 = { path = \"../leaf6\" }\n",
    );
    write_file(
        &root.join("agg/src/lib.rs"),
        "pub fn total() -> i32 {\n    leaf1::val() + leaf2::val() + leaf3::val() + leaf4::val() + leaf5::val() + leaf6::val()\n}\n",
    );

    write_file(
        &root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nagg = { path = \"../agg\" }\n",
    );
    write_file(
        &root.join("app/src/main.rs"),
        "fn main() {\n    println!(\"sum:{}\", agg::total());\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_multi_worker_parallel_workspace_build() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;
    let worker_a = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-a"), 2);
    let worker_b = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-b"), 2);
    coord.wait_for_worker_count(2).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_fanout_workspace(ws.path());

    let out1 = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "first multi-worker cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "sum:21");

    let st1 = coord.status().await;
    assert_eq!(st1.workers.len(), 2);
    assert!(
        st1.action_cache_entries >= 7,
        "expected action_cache_entries >= 7 (6 leaves + agg), got {}",
        st1.action_cache_entries
    );

    let status_out = env
        .shardc_command(
            ws.path(),
            &["status", "--verbose", "--coordinator", &coord.coord_url],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&status_out, "shardc status");
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("Online workers: 2"),
        "missing Online workers: 2 in:\n{status_stdout}"
    );
    assert!(
        status_stdout.contains("worker-a") && status_stdout.contains("worker-b"),
        "missing worker IDs in status output:\n{status_stdout}"
    );
    assert!(
        status_stdout.contains("hits:")
            && status_stdout.contains("misses:")
            && status_stdout.contains("hit rate:"),
        "missing Action Cache hit/miss stats in status output:\n{status_stdout}"
    );

    let clean_out = env
        .shardc_command(ws.path(), &["cargo", "clean"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out, "shardc cargo clean");
    assert!(!app_bin.exists());

    let out2 = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "second multi-worker cargo build --release");
    assert_eq!(run_binary_stdout(&app_bin).await, "sum:21");

    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= 7,
        "expected action_cache_hits >= 7 after clean rebuild, got {}",
        st2.action_cache_hits
    );

    env.shutdown_daemon().await;
    worker_a.shutdown().await;
    worker_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_slot_pool_scheduler_prioritizes_faster_worker() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_a = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-a",
            max_concurrent_jobs: 2,
            speed_score: 0.4,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    let mut w_b = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-b",
            max_concurrent_jobs: 2,
            speed_score: 6.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // Job 1 lands on w-b (15x faster: 1000ms predicted vs w-a's 15000ms).
    let mut s1 = exec
        .execute(make_rs_request(&coord, b"pub fn j1() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let j1 = tokio::time::timeout(Duration::from_secs(2), w_b.assign_rx.recv())
        .await
        .expect("timed out waiting for job 1 on w-b")
        .expect("w-b assign_rx closed");

    // Job 2 lands on w-b (1250ms predicted at 1/2 load < w-a's 15000ms).
    let mut s2 = exec
        .execute(make_rs_request(&coord, b"pub fn j2() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let j2 = tokio::time::timeout(Duration::from_secs(2), w_b.assign_rx.recv())
        .await
        .expect("timed out waiting for job 2 on w-b")
        .expect("w-b assign_rx closed");

    // Job 3 overflows to w-a once w-b is full (2/2 active).
    let mut s3 = exec
        .execute(make_rs_request(&coord, b"pub fn j3() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let j3 = tokio::time::timeout(Duration::from_secs(2), w_a.assign_rx.recv())
        .await
        .expect("timed out waiting for job 3 on w-a")
        .expect("w-a assign_rx closed");

    send_success_completion(&coord, &w_b.out_tx, j1.job_id).await;
    send_success_completion(&coord, &w_b.out_tx, j2.job_id).await;
    send_success_completion(&coord, &w_a.out_tx, j3.job_id).await;

    assert!(matches!(
        recv_terminal_event(&mut s1, Duration::from_secs(5)).await.1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));
    assert!(matches!(
        recv_terminal_event(&mut s2, Duration::from_secs(5)).await.1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));
    assert!(matches!(
        recv_terminal_event(&mut s3, Duration::from_secs(5)).await.1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    w_a.shutdown().await;
    w_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_worker_disconnect_and_execution_error_retry_failover() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_fast = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-fast",
            max_concurrent_jobs: 1,
            speed_score: 5.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    let mut w_slow = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-slow",
            max_concurrent_jobs: 1,
            speed_score: 1.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // 1. Disconnect failover: w-fast disconnects right after receiving AssignJob -> w-slow completes it.
    let mut s_disc = exec
        .execute(make_rs_request(&coord, b"pub fn disc() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let _aj_fast_1 = tokio::time::timeout(Duration::from_secs(2), w_fast.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on w-fast")
        .unwrap();
    w_fast.shutdown().await;

    let aj_slow_1 = tokio::time::timeout(Duration::from_secs(3), w_slow.assign_rx.recv())
        .await
        .expect("timed out waiting for failover AssignJob on w-slow")
        .unwrap();
    send_success_completion(&coord, &w_slow.out_tx, aj_slow_1.job_id).await;

    let (disc_ids, disc_ev) = recv_terminal_event(&mut s_disc, Duration::from_secs(5)).await;
    assert_eq!(disc_ids.len(), 2);
    assert!(matches!(
        disc_ev,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    // Reconnect w-fast with higher speed_score so it is preferred again.
    let mut w_fast = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-fast",
            max_concurrent_jobs: 1,
            speed_score: 5.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // 2. JobExecutionError failover: w-fast returns JobExecutionError -> retries on w-slow -> completes.
    let mut s_err = exec
        .execute(make_rs_request(&coord, b"pub fn jerr() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let aj_fast_2 = tokio::time::timeout(Duration::from_secs(2), w_fast.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on w-fast")
        .unwrap();
    w_fast
        .out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: aj_fast_2.job_id,
                reason: "OOM killed".to_string(),
            })),
        })
        .await
        .unwrap();

    let aj_slow_2 = tokio::time::timeout(Duration::from_secs(3), w_slow.assign_rx.recv())
        .await
        .expect("timed out waiting for JobExecutionError failover on w-slow")
        .unwrap();
    send_success_completion(&coord, &w_slow.out_tx, aj_slow_2.job_id).await;

    let (err_ids, err_ev) = recv_terminal_event(&mut s_err, Duration::from_secs(5)).await;
    assert_eq!(err_ids.len(), 2);
    assert!(matches!(
        err_ev,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    // 3. Normal non-zero compile error is NEVER retried.
    let mut s_compile = exec
        .execute(make_rs_request(&coord, b"pub fn bad() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let aj_fast_3 = tokio::time::timeout(Duration::from_secs(2), w_fast.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on w-fast")
        .unwrap();
    w_fast
        .out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: aj_fast_3.job_id,
                result: Some(ActionResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: b"error[E0308]: mismatched types".to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 4,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let (compile_ids, compile_ev) = recv_terminal_event(&mut s_compile, Duration::from_secs(5)).await;
    assert_eq!(compile_ids.len(), 1);
    assert!(matches!(
        compile_ev,
        execute_event::Event::Completed(r) if r.exit_code == 1 && r.stderr == b"error[E0308]: mismatched types"
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(150), w_slow.assign_rx.recv())
            .await
            .is_err(),
        "w-slow must receive 0 jobs on normal compile error"
    );

    w_fast.shutdown().await;
    w_slow.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_heartbeat_lease_expiration_evicts_stalled_worker_and_fails_over() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.lease_ttl_secs = 1;
    })
    .await;
    let mut exec = coord.exec_client.clone();

    let mut w_stall = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-stall",
            max_concurrent_jobs: 2,
            speed_score: 5.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: None,
        },
    )
    .await;
    let mut w_healthy = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-healthy",
            max_concurrent_jobs: 1,
            speed_score: 1.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(200)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let mut stream = exec
        .execute(make_rs_request(&coord, b"pub fn lease() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();

    let _stalled_job = tokio::time::timeout(Duration::from_secs(2), w_stall.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on w-stall")
        .unwrap();

    let healthy_job = tokio::time::timeout(Duration::from_secs(5), w_healthy.assign_rx.recv())
        .await
        .expect("timed out waiting for lease-expiry failover AssignJob on w-healthy")
        .unwrap();
    send_success_completion(&coord, &w_healthy.out_tx, healthy_job.job_id).await;

    let (accepted_ids, ev) = recv_terminal_event(&mut stream, Duration::from_secs(5)).await;
    assert_eq!(accepted_ids.len(), 2);
    assert!(matches!(
        ev,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    let st = coord.status().await;
    assert_eq!(st.workers.len(), 1);
    assert_eq!(st.workers[0].worker_id, "w-healthy");

    w_stall.shutdown().await;
    w_healthy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_try_local_backpressure_and_queue_wait() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_busy = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-busy",
            max_concurrent_jobs: 1,
            speed_score: 1.0,
            auto_install_toolchains: false,
            toolchains: vec![sample_toolchain()],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let mut s1 = exec
        .execute(make_rs_request(&coord, b"pub fn hold() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();
    let j1 = tokio::time::timeout(Duration::from_secs(2), w_busy.assign_rx.recv())
        .await
        .expect("timed out waiting for holding job 1")
        .unwrap();

    // With local_idle_slots = 2, client immediately receives TryLocalReason (< 500 ms).
    let mut s_local = exec
        .execute(make_rs_request(&coord, b"pub fn local() {}", true, 2, None))
        .await
        .unwrap()
        .into_inner();
    let (local_ids, local_ev) =
        recv_terminal_event(&mut s_local, Duration::from_millis(500)).await;
    assert!(local_ids.is_empty());
    assert!(matches!(
        local_ev,
        execute_event::Event::TryLocalReason(_)
    ));

    // With local_idle_slots = 0, client queues until worker completes job 1 after 150 ms.
    let mut s_queued = exec
        .execute(make_rs_request(&coord, b"pub fn queued() {}", true, 0, None))
        .await
        .unwrap()
        .into_inner();

    tokio::time::sleep(Duration::from_millis(150)).await;
    send_success_completion(&coord, &w_busy.out_tx, j1.job_id).await;
    assert!(matches!(
        recv_terminal_event(&mut s1, Duration::from_secs(5)).await.1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    let j_queued = tokio::time::timeout(Duration::from_secs(2), w_busy.assign_rx.recv())
        .await
        .expect("timed out waiting for queued job on w-busy")
        .unwrap();
    send_success_completion(&coord, &w_busy.out_tx, j_queued.job_id).await;

    let (queued_ids, queued_ev) = recv_terminal_event(&mut s_queued, Duration::from_secs(5)).await;
    assert_eq!(queued_ids.len(), 1);
    assert!(matches!(
        queued_ev,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    w_busy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_auto_install_trigger_and_update_toolchains() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_auto = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-auto",
            max_concurrent_jobs: 1,
            speed_score: 2.0,
            auto_install_toolchains: true,
            toolchains: Vec::new(),
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let req = make_rs_request(
        &coord,
        b"pub fn auto_install_e2e() -> i32 { 7 }",
        false,
        0,
        Some("1.85.0"),
    );

    let mut s1 = exec.execute(req.clone()).await.unwrap().into_inner();

    let inst = tokio::time::timeout(Duration::from_secs(2), w_auto.install_rx.recv())
        .await
        .expect("timed out waiting for InstallToolchain")
        .unwrap();
    assert_eq!(inst.rustc_release, "1.85.0");
    assert_eq!(inst.commit_hash, req.rustc_commit_hash);
    assert_eq!(inst.commit_date, "2025-02-17");
    assert_eq!(inst.host_triple, "x86_64-unknown-linux-gnu");
    assert_eq!(inst.target_triple, "x86_64-unknown-linux-gnu");
    assert_eq!(inst.rustup_toolchain_hint.as_deref(), Some("1.85.0"));

    w_auto
        .out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::UpdateToolchains(
                UpdateToolchains {
                    toolchains: vec![sample_toolchain()],
                },
            )),
        })
        .await
        .unwrap();

    // Waiting request s1 wakes up and dispatches as soon as UpdateToolchains arrives!
    let job1 = tokio::time::timeout(Duration::from_secs(2), w_auto.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on waiting s1 after UpdateToolchains")
        .unwrap();
    send_success_completion(&coord, &w_auto.out_tx, job1.job_id).await;
    let (_, ev1) = recv_terminal_event(&mut s1, Duration::from_secs(2)).await;
    assert!(matches!(
        ev1,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = coord.status().await;
        if st
            .workers
            .iter()
            .any(|w| w.worker_id == "w-auto" && !w.toolchains.is_empty())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for UpdateToolchains in GetClusterStatus"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut req2 = req;
    req2.no_cache = true;
    let mut s2 = exec.execute(req2).await.unwrap().into_inner();
    let aj = tokio::time::timeout(Duration::from_secs(2), w_auto.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob after UpdateToolchains")
        .unwrap();
    send_success_completion(&coord, &w_auto.out_tx, aj.job_id).await;

    let (ids2, ev2) = recv_terminal_event(&mut s2, Duration::from_secs(5)).await;
    assert_eq!(ids2.len(), 1);
    assert!(matches!(
        ev2,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    w_auto.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_worker_jobserver_concurrent_jobs_real_rustc() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-js"), 2);
    coord.wait_for_worker_count(1).await;

    let client_data_dir = TempDir::new().unwrap();
    let mut cfg = Config {
        data_dir: Some(client_data_dir.path().to_path_buf()),
        ..Config::default()
    };
    cfg.client.coordinator_url = coord.coord_url.clone();

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    write_file(
        &dir_a.path().join("lib.rs"),
        "pub fn alpha(x: i32) -> i32 { x + 1 }\n",
    );
    write_file(
        &dir_b.path().join("lib.rs"),
        "pub fn beta(x: i32) -> i32 { x * 2 }\n",
    );

    let args_a = vec![
        "--crate-name".to_string(),
        "alpha".to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "lib.rs".to_string(),
    ];
    let args_b = vec![
        "--crate-name".to_string(),
        "beta".to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "lib.rs".to_string(),
    ];

    let (res_a, res_b) = tokio::join!(
        run_wrap_captured(&cfg, Path::new("rustc"), &args_a, dir_a.path(), None),
        run_wrap_captured(&cfg, Path::new("rustc"), &args_b, dir_b.path(), None),
    );

    let out_a = res_a.unwrap();
    let out_b = res_b.unwrap();
    assert_eq!(
        out_a.exit_code,
        0,
        "concurrent rlib alpha failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(
        out_b.exit_code,
        0,
        "concurrent rlib beta failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );

    let rlib_a = dir_a.path().join("libalpha.rlib");
    let rlib_b = dir_b.path().join("libbeta.rlib");
    assert!(rlib_a.is_file() && fs::metadata(&rlib_a).unwrap().len() > 0);
    assert!(rlib_b.is_file() && fs::metadata(&rlib_b).unwrap().len() > 0);

    let st = coord.status().await;
    assert_eq!(st.action_cache_entries, 2);

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_speculative_hedge_beats_stalled_worker_and_cancels_remote() {
    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    let mut w_stalled = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-stalled",
            max_concurrent_jobs: 2,
            speed_score: 0.0,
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
    fs::create_dir_all(&out_dir).unwrap();
    write_file(
        &proj.path().join("lib.rs"),
        "pub fn hedged_answer() -> i32 { 42 }\n",
    );

    let out_dir_str = out_dir.to_string_lossy().to_string();
    let shim_child = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "hedge_beat",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,link",
                "--out-dir",
                &out_dir_str,
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "200")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let assigned = tokio::time::timeout(Duration::from_secs(5), w_stalled.assign_rx.recv())
        .await
        .expect("timed out waiting for stalled worker AssignJob")
        .expect("assign_rx closed unexpectedly");

    let output = tokio::time::timeout(Duration::from_secs(5), shim_child.wait_with_output())
        .await
        .expect("timed out waiting for speculative local hedge to complete (< 5s)")
        .unwrap();
    assert_output_ok(&output, "speculative hedge vs stalled worker");

    let cancelled = tokio::time::timeout(Duration::from_secs(2), w_stalled.cancel_rx.recv())
        .await
        .expect("timed out waiting for CancelJob on stalled worker")
        .expect("cancel_rx closed unexpectedly");
    assert_eq!(cancelled.job_id, assigned.job_id);

    let rlib_path = out_dir.join("libhedge_beat.rlib");
    let dep_path = out_dir.join("hedge_beat.d");
    assert!(rlib_path.is_file() && fs::metadata(&rlib_path).unwrap().len() > 0);
    assert!(dep_path.is_file());

    let dep_contents = fs::read_to_string(&dep_path).unwrap();
    assert!(
        !dep_contents.contains(".shardc-hedge-"),
        "dep-info leaked staging path:\n{dep_contents}"
    );
    assert!(
        dep_contents.contains(&rlib_path.to_string_lossy().to_string()),
        "dep-info missing promoted rlib path {}:\n{dep_contents}",
        rlib_path.display()
    );

    for entry in fs::read_dir(&out_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".shardc-hedge-"),
            "lingering staging directory {name} in {}",
            out_dir.display()
        );
    }

    let st = coord.status().await;
    assert_eq!(st.action_cache_entries, 0);

    env.shutdown_daemon().await;
    w_stalled.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_speculative_hedge_killed_cleanly_when_remote_wins() {
    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    let mut w_remote = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-remote-win",
            max_concurrent_jobs: 2,
            speed_score: 0.0,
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
        "pub fn remote_wins() -> i32 { 99 }\n",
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
            "hedge_kill",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--out-dir",
        ])
        .arg(&pre_dir)
        .arg("lib.rs")
        .output()
        .await
        .unwrap();
    assert_output_ok(&pre_out, "pre-compile real rlib for CAS");
    let pre_rlib_bytes = fs::read(pre_dir.join("libhedge_kill.rlib")).unwrap();
    assert!(!pre_rlib_bytes.is_empty());
    let pre_rlib_digest = coord
        .state
        .cas
        .put_bytes(None, false, &pre_rlib_bytes, Duration::from_secs(60))
        .unwrap();

    let fake_rustc = bin_dir.join("rustc");
    let script = format!(
        "#!/bin/sh\ncase \"${{1:-}}\" in\n  -V|-vV|--print|--print=*)\n    exec '{real_rustc}' \"$@\"\n    ;;\n  *)\n    exec sleep 60\n    ;;\nesac\n"
    );
    fs::write(&fake_rustc, script).unwrap();
    fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

    let shim_child = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                fake_rustc.to_str().unwrap(),
                "--crate-name",
                "hedge_kill",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "50")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let assigned = tokio::time::timeout(Duration::from_secs(5), w_remote.assign_rx.recv())
        .await
        .expect("timed out waiting for remote AssignJob")
        .expect("assign_rx closed unexpectedly");

    let hedge_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let has_staging = fs::read_dir(&out_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".shardc-hedge-")
            });
        if has_staging {
            break;
        }
        assert!(
            Instant::now() < hedge_deadline,
            "timed out waiting for .shardc-hedge-* staging dir in {}",
            out_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    w_remote
        .out_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: assigned.job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libhedge_kill.rlib".to_string(),
                        digest: pre_rlib_digest,
                        size_bytes: pre_rlib_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 10,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let output = tokio::time::timeout(Duration::from_secs(5), shim_child.wait_with_output())
        .await
        .expect("timed out waiting for remote-win build")
        .unwrap();
    assert_output_ok(&output, "remote wins over blocked speculative hedge");

    let st = coord.status().await;
    assert!(
        st.action_cache_entries >= 1,
        "expected action_cache_entries >= 1 when remote won, got {}",
        st.action_cache_entries
    );

    assert_eq!(
        fs::read(out_dir.join("libhedge_kill.rlib")).unwrap(),
        pre_rlib_bytes
    );

    for entry in fs::read_dir(&out_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".shardc-hedge-"),
            "lingering staging directory {name} in {}",
            out_dir.display()
        );
    }

    let dc = DaemonClient::for_socket(&env.daemon_socket);
    let p1 = tokio::time::timeout(Duration::from_secs(2), dc.acquire_local_permit())
        .await
        .expect("timed out acquiring local permit 1 after hedge cancel")
        .expect("acquire_local_permit 1 failed");
    let p2 = tokio::time::timeout(Duration::from_secs(2), dc.acquire_local_permit())
        .await
        .expect("timed out acquiring local permit 2 after hedge cancel")
        .expect("acquire_local_permit 2 failed");
    p1.release(false).await;
    p2.release(false).await;

    env.shutdown_daemon().await;
    w_remote.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_extra_filename_normalization_shares_action_cache_and_links_downstream() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-ef"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let src_dir = proj.path().join("src");
    let out1 = proj.path().join("out1");
    let out2 = proj.path().join("out2");
    let bin_out = proj.path().join("bin_out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out1).unwrap();
    fs::create_dir_all(&out2).unwrap();
    fs::create_dir_all(&bin_out).unwrap();

    write_file(&src_dir.join("lib.rs"), "pub fn magic_number() -> i32 { 42 }\n");
    write_file(
        &src_dir.join("main.rs"),
        "fn main() {\n    println!(\"magic:{}\", foo::magic_number());\n}\n",
    );

    // 1. First build with -C extra-filename=-aaa111 populates Action Cache.
    let build1 = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
                "-C",
                "metadata=meta1",
                "-C",
                "extra-filename=-aaa111",
                "--out-dir",
                out1.to_str().unwrap(),
                "src/lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .output()
        .await
        .unwrap();
    assert_output_ok(&build1, "first remote lib build with -aaa111");
    assert!(out1.join("libfoo-aaa111.rlib").is_file());
    assert!(out1.join("libfoo-aaa111.rmeta").is_file());
    assert!(out1.join("foo-aaa111.d").is_file());

    let st1 = coord.status().await;
    assert_eq!(st1.action_cache_entries, 1);
    assert_eq!(st1.action_cache_hits, 0);

    // 2. Second build with different -C extra-filename=-bbb222 and -C link-arg=-fuse-ld=mold
    //    must hit the same Action Cache entry and materialize -bbb222 files + paths.
    let build2 = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=dep-info,metadata,link",
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
                "-C",
                "metadata=meta1",
                "-C",
                "extra-filename=-bbb222",
                "-C",
                "link-arg=-fuse-ld=mold",
                "--out-dir",
                out2.to_str().unwrap(),
                "src/lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .output()
        .await
        .unwrap();
    assert_output_ok(&build2, "second remote lib build with -bbb222");

    let st2 = coord.status().await;
    assert_eq!(
        st2.action_cache_hits, 1,
        "expected Action Cache HIT on second build with different -C extra-filename"
    );
    assert_eq!(st2.action_cache_entries, 1);

    let rlib2 = out2.join("libfoo-bbb222.rlib");
    let rmeta2 = out2.join("libfoo-bbb222.rmeta");
    let dep2 = out2.join("foo-bbb222.d");
    assert!(rlib2.is_file(), "missing {}", rlib2.display());
    assert!(rmeta2.is_file(), "missing {}", rmeta2.display());
    assert!(dep2.is_file(), "missing {}", dep2.display());
    assert!(!out2.join("libfoo.rlib").exists());
    assert!(!out2.join("libfoo-aaa111.rlib").exists());

    let dep2_text = fs::read_to_string(&dep2).unwrap();
    assert!(
        dep2_text.contains("libfoo-bbb222.rlib:") && dep2_text.contains("libfoo-bbb222.rmeta:"),
        "expected rewritten -bbb222 targets in .d:\n{dep2_text}"
    );
    assert!(
        !dep2_text.contains("/__shardc__/emit"),
        "canonical emit prefix leaked into .d:\n{dep2_text}"
    );

    let stderr2 = String::from_utf8_lossy(&build2.stderr);
    assert!(
        stderr2.contains("libfoo-bbb222.rmeta") && stderr2.contains("libfoo-bbb222.rlib"),
        "expected rewritten -bbb222 artifact paths in JSON stderr:\n{stderr2}"
    );
    assert!(
        !stderr2.contains("/__shardc__/emit"),
        "canonical emit prefix leaked into stderr:\n{stderr2}"
    );

    // 3. Downstream binary compiles and links cleanly against libfoo-bbb222.rlib.
    let extern_arg = format!("foo={}", rlib2.display());
    let dep_search_arg = format!("dependency={}", out2.display());
    let bin_build = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--edition",
                "2021",
                "--extern",
                &extern_arg,
                "-L",
                &dep_search_arg,
                "--out-dir",
                bin_out.to_str().unwrap(),
                "src/main.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .output()
        .await
        .unwrap();
    assert_output_ok(&bin_build, "downstream binary link against libfoo-bbb222.rlib");

    let app_bin = bin_out.join("app");
    assert_eq!(run_binary_stdout(&app_bin).await, "magic:42");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
