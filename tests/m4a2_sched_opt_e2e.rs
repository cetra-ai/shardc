use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::cas::encode_inline_blob;
use shardc::client::cache::{
    CRATE_TIME_MIN_SAMPLE_MS, CRATE_TIME_STORE_VERSION, CrateTimeEntry, PersistedCrateTimesV2,
};
use shardc::client::classify::{CrateTimeKind, crate_time_key};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, CancelJob, ClusterStatus, ExecuteEvent, ExecuteRequest,
    GetClusterStatusRequest, InputFile, InputKind, JobCompleted, MAX_GRPC_MESSAGE_BYTES,
    OutputFile, PROTOCOL_VERSION, ToolchainInfo, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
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
    client_dir: TempDir,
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
            client_dir,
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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

async fn spawn_daemon_and_wait(
    env: &ClientTestEnv,
    cwd: &Path,
    max_local_jobs: u32,
) -> ChildGuard {
    let max_jobs_str = max_local_jobs.to_string();
    let mut guard = ChildGuard(Some(
        env.shardc_command(
            cwd,
            &[
                "daemon",
                "--socket",
                env.daemon_socket.to_str().unwrap(),
                "--idle-timeout",
                "60",
            ],
        )
        .env("SHARDC_MAX_LOCAL_JOBS", max_jobs_str)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap(),
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(&env.daemon_socket).await.is_ok() {
            break;
        }
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("daemon exited unexpectedly before socket ready: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon socket {}",
            env.daemon_socket.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    guard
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
    toolchains: Vec<ToolchainInfo>,
}

struct MockWorkerHandle {
    out_tx: mpsc::Sender<WorkerToCoordinator>,
    assign_rx: mpsc::Receiver<AssignJob>,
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
                    auto_install_toolchains: false,
                    speed_score: opts.speed_score,
                    rtt_ms: opts.rtt_ms,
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
        let (cancel_tx, cancel_rx) = mpsc::channel::<CancelJob>(16);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    msg_res = inbound.message() => {
                        match msg_res {
                            Ok(Some(msg)) => match msg.msg {
                                Some(coordinator_to_worker::Msg::AssignJob(assign)) => {
                                    let _ = assign_tx.send(assign).await;
                                }
                                Some(coordinator_to_worker::Msg::CancelJob(cancel)) => {
                                    let _ = cancel_tx.send(cancel).await;
                                }
                                Some(coordinator_to_worker::Msg::InstallToolchain(_))
                                | Some(coordinator_to_worker::Msg::HeartbeatAck(_))
                                | Some(coordinator_to_worker::Msg::Registered(_))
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn resolve_real_rustc(pin_stable: bool) -> (String, String) {
    let rustc_bin = if pin_stable {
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
    let vv = Command::new(&rustc_bin)
        .arg("-vV")
        .output()
        .await
        .unwrap();
    assert_output_ok(&vv, "rustc -vV");
    let host_triple = String::from_utf8_lossy(&vv.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::trim))
        .expect("missing host: line in rustc -vV")
        .to_string();
    (rustc_bin, host_triple)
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
    crate_name: &str,
    src: &[u8],
    estimated_duration_ms: u64,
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
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        }],
        no_cache: true,
        client_glibc: None,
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
) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return other,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a2_hot_cache_serves_warm_inline_outputs_without_recompress() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-m4a2-hot"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let out1_dir = proj.path().join("out1");
    let out2_dir = proj.path().join("out2");
    fs::create_dir_all(&out1_dir).unwrap();
    fs::create_dir_all(&out2_dir).unwrap();

    let mut src = String::new();
    for idx in 0..80 {
        src.push_str(&format!(
            "pub fn hot_fn_{idx}(x: i64) -> i64 {{ x.wrapping_mul({idx} + 3).wrapping_add(17) }}\n"
        ));
    }
    write_file(&proj.path().join("lib.rs"), &src);

    let out1 = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "hot_cache_e2e",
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
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "first remote compile populating HotChunkCache");

    let rlib1 = out1_dir.join("libhot_cache_e2e.rlib");
    let rlib1_bytes = fs::read(&rlib1).unwrap();
    assert!(
        rlib1_bytes.len() >= 2048,
        "expected >= 2 KiB .rlib, got {} bytes",
        rlib1_bytes.len()
    );

    let stats_after_cold = coord.state.hot_cache.stats();
    assert!(
        stats_after_cold.entries >= 1,
        "expected Coordinator HotChunkCache entries >= 1 after first compile, got {stats_after_cold:?}"
    );
    let hits_before_warm = stats_after_cold.hits;

    let out2 = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "hot_cache_e2e",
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
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "second warm compile hitting HotChunkCache");

    let rlib2 = out2_dir.join("libhot_cache_e2e.rlib");
    assert_eq!(fs::read(&rlib2).unwrap(), rlib1_bytes);

    let stats_after_warm = coord.state.hot_cache.stats();
    assert!(
        stats_after_warm.hits > hits_before_warm && stats_after_warm.hits >= 1,
        "expected HotChunkCache hits >= 1 on warm inline delivery (before={hits_before_warm}, after={stats_after_warm:?})"
    );
    let cluster_status = coord.status().await;
    assert!(
        cluster_status.action_cache_hits >= 1,
        "expected action_cache_hits >= 1, got {}",
        cluster_status.action_cache_hits
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a2_crate_time_history_persists_and_routes_short_crate_locally() {
    let mut env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let (real_rustc, host_triple) = resolve_real_rustc(env.pin_stable_toolchain).await;

    let daemon1_sock = env.client_dir.path().join("daemon1.sock");
    let daemon2_sock = env.client_dir.path().join("daemon2.sock");
    env.daemon_socket = daemon1_sock.clone();

    let mut daemon1_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    let recorded_key = crate_time_key(
        "recorded_probe_crate",
        CrateTimeKind::Lib,
        "0",
        &host_triple,
        false,
    );
    DaemonClient::for_socket(&daemon1_sock)
        .record_crate_time(&recorded_key, CRATE_TIME_MIN_SAMPLE_MS + 40)
        .await
        .unwrap();
    DaemonClient::for_socket(&daemon1_sock)
        .shutdown()
        .await
        .unwrap();

    // Immediately assert crate_times.json exists and parses cleanly right after ShutdownAck.
    let crate_times_path = env.client_data_dir.join("client").join("crate_times.json");
    assert!(
        crate_times_path.is_file(),
        "expected crate_times.json at {} immediately after ShutdownAck",
        crate_times_path.display()
    );
    let mut persisted: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap()).unwrap();
    assert_eq!(persisted.version, CRATE_TIME_STORE_VERSION);
    let recorded_entry = persisted
        .entries
        .get(&recorded_key)
        .unwrap_or_else(|| panic!("expected persisted key {recorded_key} in {persisted:?}"));
    assert_eq!(recorded_entry.samples, 1);
    let expected_min_unit = (CRATE_TIME_MIN_SAMPLE_MS + 40) as f64;
    assert!(
        recorded_entry.unit_ewma_ms >= 10.0 && recorded_entry.unit_ewma_ms <= 1000.0,
        "expected unit_ewma_ms normalized from {expected_min_unit}ms to be in [10, 1000], got {}",
        recorded_entry.unit_ewma_ms
    );

    if let Some(mut child) = daemon1_guard.0.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let _ = child.start_kill();
    }

    // Seed short_crate (< 2 * 250ms) and heavy_crate (>= 2 * 250ms) into crate_times.json
    // scaled by w-high-rtt's speed_score (100.0) so wall-ms estimates equal 120ms and 2000ms.
    let now_secs = now_unix_secs();
    persisted.entries.insert(
        crate_time_key("short_crate", CrateTimeKind::Lib, "0", &host_triple, false),
        CrateTimeEntry {
            unit_ewma_ms: 120.0 * 100.0,
            samples: 1,
            last_updated_unix_secs: now_secs,
        },
    );
    persisted.entries.insert(
        crate_time_key("heavy_crate", CrateTimeKind::Lib, "0", &host_triple, false),
        CrateTimeEntry {
            unit_ewma_ms: 2000.0 * 100.0,
            samples: 1,
            last_updated_unix_secs: now_secs,
        },
    );
    fs::write(&crate_times_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

    // Start daemon #2 on daemon2.sock pointing at the same SHARDC_DATA_DIR.
    env.daemon_socket = daemon2_sock;
    let mut daemon2_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    let mut w_mock = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-high-rtt",
            max_concurrent_jobs: 2,
            speed_score: 100.0,
            rtt_ms: 250.0,
            toolchains,
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    write_file(
        &proj.path().join("short.rs"),
        "pub fn short_val() -> i32 { 7 }\n",
    );
    write_file(
        &proj.path().join("heavy.rs"),
        "pub fn heavy_val() -> i32 { 99 }\n",
    );

    let short_out_dir = proj.path().join("short_out");
    let heavy_out_dir = proj.path().join("heavy_out");
    let pre_dir = proj.path().join("pre_heavy");
    fs::create_dir_all(&short_out_dir).unwrap();
    fs::create_dir_all(&heavy_out_dir).unwrap();
    fs::create_dir_all(&pre_dir).unwrap();

    // Part 1: short_crate still dispatches remotely under slot-pool scheduling (carrying estimated_duration_ms=120).
    let pre_short = Command::new(&real_rustc)
        .current_dir(proj.path())
        .args([
            "--crate-name",
            "short_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=link",
            "--out-dir",
        ])
        .arg(&pre_dir)
        .arg("short.rs")
        .output()
        .await
        .unwrap();
    assert_output_ok(&pre_short, "pre-compile short_crate .rlib");
    let short_rlib_bytes = fs::read(pre_dir.join("libshort_crate.rlib")).unwrap();
    let short_rlib_digest = blake3::hash(&short_rlib_bytes).to_hex().to_string();
    let short_rlib_len = short_rlib_bytes.len() as u64;

    // Pre-compile heavy.rs so the mock worker returns a real .rlib.
    let pre_heavy = Command::new(&real_rustc)
        .current_dir(proj.path())
        .args([
            "--crate-name",
            "heavy_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=link",
            "--out-dir",
        ])
        .arg(&pre_dir)
        .arg("heavy.rs")
        .output()
        .await
        .unwrap();
    assert_output_ok(&pre_heavy, "pre-compile heavy_crate .rlib");
    let heavy_rlib_bytes = fs::read(pre_dir.join("libheavy_crate.rlib")).unwrap();
    let heavy_rlib_digest = blake3::hash(&heavy_rlib_bytes).to_hex().to_string();
    let heavy_rlib_len = heavy_rlib_bytes.len() as u64;

    // Both short_crate (120ms) and heavy_crate (2000ms) dispatch remotely with persisted estimated_duration_ms.
    let responder_task = tokio::spawn(async move {
        let assigned_short = tokio::time::timeout(Duration::from_secs(5), w_mock.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on short_crate")
            .expect("assign_rx closed unexpectedly");
        let req_short = assigned_short
            .request
            .as_ref()
            .expect("AssignJob missing ExecuteRequest");
        assert_eq!(req_short.estimated_duration_ms, 120);
        w_mock
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assigned_short.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libshort_crate.rlib".to_string(),
                            digest: short_rlib_digest.clone(),
                            size_bytes: short_rlib_len,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 120,
                    inline_outputs: vec![encode_inline_blob(short_rlib_digest, short_rlib_bytes)],
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();

        let assigned = tokio::time::timeout(Duration::from_secs(5), w_mock.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on heavy_crate")
            .expect("assign_rx closed unexpectedly");
        let req = assigned
            .request
            .as_ref()
            .expect("AssignJob missing ExecuteRequest");
        assert_eq!(req.estimated_duration_ms, 2000);

        w_mock
            .out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assigned.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: "libheavy_crate.rlib".to_string(),
                            digest: heavy_rlib_digest.clone(),
                            size_bytes: heavy_rlib_len,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 2000,
                    inline_outputs: vec![encode_inline_blob(heavy_rlib_digest, heavy_rlib_bytes)],
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();

        w_mock
    });

    let short_out = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "short_crate",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=link",
                "--out-dir",
                short_out_dir.to_str().unwrap(),
                "short.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output()
        .await
        .unwrap();
    assert_output_ok(&short_out, "short_crate remote dispatch wrap");
    assert!(short_out_dir.join("libshort_crate.rlib").is_file());

    let heavy_out = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "heavy_crate",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=link",
                "--out-dir",
                heavy_out_dir.to_str().unwrap(),
                "heavy.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output()
        .await
        .unwrap();
    assert_output_ok(&heavy_out, "heavy_crate remote dispatch wrap");
    assert!(heavy_out_dir.join("libheavy_crate.rlib").is_file());

    let w_mock = responder_task.await.unwrap();
    env.shutdown_daemon().await;
    if let Some(mut child) = daemon2_guard.0.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let _ = child.start_kill();
    }
    w_mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a2_adaptive_hedge_delay_rescues_fast_crate_before_base_delay() {
    let mut coord = TestCoordinator::start().await;
    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    // Uncalibrated worker (speed_score = 0.0) so is_slow_spillover == false, testing pure adaptive hedging.
    let mut w_stall = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-stall-adaptive",
            max_concurrent_jobs: 2,
            speed_score: 0.0,
            rtt_ms: 0.0,
            toolchains,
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
        "pub fn adaptive_hedge_ok() -> i32 { 321 }\n",
    );

    let (_, host_triple) = resolve_real_rustc(env.pin_stable_toolchain).await;
    let crate_times_path = env.client_data_dir.join("client").join("crate_times.json");
    fs::create_dir_all(crate_times_path.parent().unwrap()).unwrap();
    let mut seed = BTreeMap::new();
    seed.insert(
        crate_time_key(
            "fast_hedge_crate",
            CrateTimeKind::Lib,
            "0",
            &host_triple,
            false,
        ),
        CrateTimeEntry {
            unit_ewma_ms: 300.0,
            samples: 1,
            last_updated_unix_secs: now_unix_secs(),
        },
    );
    let seed_doc = PersistedCrateTimesV2 {
        version: CRATE_TIME_STORE_VERSION,
        entries: seed,
    };
    fs::write(&crate_times_path, serde_json::to_vec(&seed_doc).unwrap()).unwrap();

    let mut daemon_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    let responder_task = tokio::spawn(async move {
        let assigned = tokio::time::timeout(Duration::from_secs(5), w_stall.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on stalling worker")
            .expect("assign_rx closed unexpectedly");
        assert!(
            !assigned.disable_pipelining,
            "uncalibrated worker must NOT be classified as slow spillover"
        );
        let req = assigned
            .request
            .as_ref()
            .expect("AssignJob missing ExecuteRequest");
        assert_eq!(req.estimated_duration_ms, 300);

        // Stall up to 10s until the adaptive 400ms local hedge finishes and cancels the remote job.
        let cancel = tokio::time::timeout(Duration::from_secs(10), w_stall.cancel_rx.recv())
            .await
            .expect("timed out waiting for CancelJob after adaptive hedge")
            .expect("cancel_rx closed before receiving CancelJob");
        assert_eq!(cancel.job_id, assigned.job_id);
        w_stall
    });

    let started = Instant::now();
    let wrap_fut = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "fast_hedge_crate",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=link",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "15000")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output();

    let output = tokio::time::timeout(Duration::from_secs(10), wrap_fut)
        .await
        .expect("adaptive hedge wrap exceeded 10s (should rescue near 400ms, well before 15s)")
        .unwrap();
    let elapsed = started.elapsed();

    assert_output_ok(&output, "adaptive hedge wrap");
    assert!(
        elapsed < Duration::from_secs(10),
        "expected wrap to finish in < 10s via adaptive 400ms hedge, took {elapsed:?}"
    );
    assert!(out_dir.join("libfast_hedge_crate.rlib").is_file());

    let w_stall = responder_task.await.unwrap();
    env.shutdown_daemon().await;
    if let Some(mut child) = daemon_guard.0.take() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let _ = child.start_kill();
    }
    w_stall.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m4a2_coordinator_lpt_queue_dispatches_heavy_crate_before_light_crate() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;
    let mut exec = coord.exec_client.clone();

    let mut w = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-lpt-1slot",
            max_concurrent_jobs: 1,
            speed_score: 4.0,
            rtt_ms: 1.0,
            toolchains: vec![sample_toolchain()],
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    // 1. Occupy the single worker slot with blocker job0.
    let mut s0 = exec
        .execute(make_rs_request(&coord, "job0", b"pub fn job0() {}", 500))
        .await
        .unwrap()
        .into_inner();
    let aj0 = tokio::time::timeout(Duration::from_secs(2), w.assign_rx.recv())
        .await
        .expect("timed out waiting for job0 AssignJob")
        .expect("assign_rx closed");

    // 2. Enqueue light (100ms) first, then heavy (8000ms) second, polling deterministically for both waiters.
    let mut s_light = exec
        .execute(make_rs_request(&coord, "light", b"pub fn light() {}", 100))
        .await
        .unwrap()
        .into_inner();
    let wait_one_deadline = Instant::now() + Duration::from_secs(5);
    while coord.state.queued_waiter_count() < 1 {
        assert!(
            Instant::now() < wait_one_deadline,
            "timed out waiting for light job to enter wait_queue"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let mut s_heavy = exec
        .execute(make_rs_request(
            &coord,
            "heavy",
            b"pub fn heavy() {}",
            8000,
        ))
        .await
        .unwrap()
        .into_inner();
    let wait_two_deadline = Instant::now() + Duration::from_secs(5);
    while coord.state.queued_waiter_count() != 2 {
        assert!(
            Instant::now() < wait_two_deadline,
            "timed out waiting for queued_waiter_count() == 2, saw {}",
            coord.state.queued_waiter_count()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert!(
        w.assign_rx.try_recv().is_err(),
        "no additional AssignJob should be sent while job0 occupies the single slot"
    );

    // 3. Complete job0: Coordinator must dispatch `heavy` (8000ms) BEFORE `light` (100ms).
    send_success_completion_with_duration(&coord, &w.out_tx, aj0.job_id, 500).await;
    assert!(matches!(
        recv_terminal_event(&mut s0, Duration::from_secs(5)).await,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    let aj_next = tokio::time::timeout(Duration::from_secs(5), w.assign_rx.recv())
        .await
        .expect("timed out waiting for LPT dispatch after job0")
        .expect("assign_rx closed");
    let next_req = aj_next
        .request
        .as_ref()
        .expect("AssignJob missing ExecuteRequest");
    assert_eq!(
        next_req.estimated_duration_ms, 8000,
        "expected heavy (8000ms) to be dispatched before light (100ms), got {:?}",
        next_req.normalized_args
    );
    assert!(
        next_req.normalized_args.iter().any(|a| a == "heavy"),
        "expected heavy crate args, got {:?}",
        next_req.normalized_args
    );

    // 4. Complete heavy: `light` (100ms) is dispatched next.
    send_success_completion_with_duration(&coord, &w.out_tx, aj_next.job_id, 8000).await;
    assert!(matches!(
        recv_terminal_event(&mut s_heavy, Duration::from_secs(5)).await,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    let aj_last = tokio::time::timeout(Duration::from_secs(5), w.assign_rx.recv())
        .await
        .expect("timed out waiting for light dispatch after heavy")
        .expect("assign_rx closed");
    let last_req = aj_last
        .request
        .as_ref()
        .expect("AssignJob missing ExecuteRequest");
    assert_eq!(last_req.estimated_duration_ms, 100);
    assert!(
        last_req.normalized_args.iter().any(|a| a == "light"),
        "expected light crate args, got {:?}",
        last_req.normalized_args
    );

    send_success_completion_with_duration(&coord, &w.out_tx, aj_last.job_id, 100).await;
    assert!(matches!(
        recv_terminal_event(&mut s_light, Duration::from_secs(5)).await,
        execute_event::Event::Completed(r) if r.exit_code == 0
    ));

    w.shutdown().await;
}
