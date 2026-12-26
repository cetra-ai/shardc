use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::encode_inline_blob;
use shardc::client::cache::{
    CRATE_TIME_MIN_SAMPLE_MS, CRATE_TIME_STORE_VERSION, PersistedCrateTimesV2,
};
use shardc::client::classify::{CrateTimeKind, crate_time_key};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, ClusterStatus, ExecuteEvent, ExecuteRequest, GetClusterStatusRequest,
    InputFile, InputKind, JobCompleted, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION,
    ToolchainInfo, WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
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
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_COLOCATED_WORKER", "0")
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

async fn shutdown_and_wait_daemon(socket: &Path, guard: &mut ChildGuard) {
    DaemonClient::for_socket(socket)
        .shutdown()
        .await
        .expect("daemon shutdown failed");
    if let Some(mut child) = guard.0.take() {
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("timed out waiting for daemon process exit")
            .expect("failed waiting for daemon process");
        assert!(
            status.success(),
            "daemon exited with non-zero status: {status}"
        );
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
        let coord_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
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
                                Some(coordinator_to_worker::Msg::CancelJob(_))
                                | Some(coordinator_to_worker::Msg::InstallToolchain(_))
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
    local_idle_slots: u32,
    local_speed_score: f64,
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
        local_idle_slots,
        rustup_toolchain_hint: None,
        local_speed_score,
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

async fn recv_terminal_event_full(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> ExecuteEvent {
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
            Some(_) => return ev,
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

async fn precompile_rlib(
    real_rustc: &str,
    cwd: &Path,
    crate_name: &str,
    src_file: &str,
    out_dir: &Path,
) -> (Vec<u8>, String, u64) {
    fs::create_dir_all(out_dir).unwrap();
    let out = Command::new(real_rustc)
        .current_dir(cwd)
        .args([
            "--crate-name",
            crate_name,
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=link",
            "--out-dir",
        ])
        .arg(out_dir)
        .arg(src_file)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, &format!("pre-compile {crate_name} .rlib"));
    let bytes = fs::read(out_dir.join(format!("lib{crate_name}.rlib"))).unwrap();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let len = bytes.len() as u64;
    (bytes, digest, len)
}

struct UnitTimingRoundtripCase<'a> {
    crate_name: &'a str,
    w1_id: &'a str,
    w1_speed: f64,
    w1_duration_ms: u64,
    expected_unit_ewma_ms: f64,
    w2_id: &'a str,
    w2_speed: f64,
    expected_estimated_duration_ms: u64,
}

async fn run_unit_timing_roundtrip_case(case: UnitTimingRoundtripCase<'_>) {
    let UnitTimingRoundtripCase {
        crate_name,
        w1_id,
        w1_speed,
        w1_duration_ms,
        expected_unit_ewma_ms,
        w2_id,
        w2_speed,
        expected_estimated_duration_ms,
    } = case;
    let mut env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let (real_rustc, host_triple) = resolve_real_rustc(env.pin_stable_toolchain).await;

    let daemon1_sock = env.client_dir.path().join("daemon1.sock");
    let daemon2_sock = env.client_dir.path().join("daemon2.sock");
    env.daemon_socket = daemon1_sock.clone();

    let toolchains: Vec<ToolchainInfo> = discover_toolchains()
        .into_iter()
        .map(|tc| tc.info)
        .collect();
    assert!(
        !toolchains.is_empty(),
        "expected discover_toolchains() to find at least one toolchain"
    );

    // Phase 1: Compile on w1 (fast worker), verify unit_ewma_ms persisted in v2 crate_times.json.
    let mut coord1 = TestCoordinator::start().await;
    let mut w1 = MockWorkerHandle::connect(
        coord1.channel.clone(),
        MockWorkerOpts {
            worker_id: w1_id,
            max_concurrent_jobs: 2,
            speed_score: w1_speed,
            rtt_ms: 1.0,
            toolchains: toolchains.clone(),
        },
    )
    .await;
    coord1.wait_for_worker_count(1).await;

    let mut daemon1_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    write_file(
        &proj.path().join("lib.rs"),
        "pub fn unit_timing_v1() -> i32 { 101 }\n",
    );
    let pre1_dir = proj.path().join("pre1");
    let out1_dir = proj.path().join("out1");
    fs::create_dir_all(&out1_dir).unwrap();
    let (rlib1_bytes, rlib1_digest, rlib1_len) =
        precompile_rlib(&real_rustc, proj.path(), crate_name, "lib.rs", &pre1_dir).await;
    let rlib_filename = format!("lib{crate_name}.rlib");

    let rlib_filename_1 = rlib_filename.clone();
    let responder1 = tokio::spawn(async move {
        let assigned = tokio::time::timeout(Duration::from_secs(5), w1.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on worker 1")
            .expect("worker 1 assign_rx closed unexpectedly");
        w1.out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assigned.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: rlib_filename_1,
                            digest: rlib1_digest.clone(),
                            size_bytes: rlib1_len,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: w1_duration_ms,
                    inline_outputs: vec![encode_inline_blob(rlib1_digest, rlib1_bytes)],
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();
        w1
    });

    let wrap1_out = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                crate_name,
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=link",
                "--out-dir",
                out1_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord1.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output()
        .await
        .unwrap();
    assert_output_ok(&wrap1_out, "phase 1 wrap rustc");
    assert!(out1_dir.join(&rlib_filename).is_file());

    let w1 = responder1.await.unwrap();
    shutdown_and_wait_daemon(&daemon1_sock, &mut daemon1_guard).await;
    w1.shutdown().await;
    drop(coord1);

    let crate_times_path = env.client_data_dir.join("client").join("crate_times.json");
    assert!(
        crate_times_path.is_file(),
        "expected crate_times.json at {} after daemon #1 exit",
        crate_times_path.display()
    );
    let persisted: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap())
            .expect("crate_times.json must parse as PersistedCrateTimesV2");
    assert_eq!(persisted.version, CRATE_TIME_STORE_VERSION);
    let key = crate_time_key(crate_name, CrateTimeKind::Lib, "0", &host_triple, false);
    let entry = persisted
        .entries
        .get(&key)
        .unwrap_or_else(|| panic!("expected key {key} in {persisted:?}"));
    assert_eq!(entry.samples, 1);
    assert!(
        (entry.unit_ewma_ms - expected_unit_ewma_ms).abs() < 1e-6,
        "expected unit_ewma_ms == {expected_unit_ewma_ms}, got {}",
        entry.unit_ewma_ms
    );

    // Phase 2: Restart coordinator + slower worker w2 + daemon #2 on same SHARDC_DATA_DIR.
    let mut coord2 = TestCoordinator::start().await;
    let mut w2 = MockWorkerHandle::connect(
        coord2.channel.clone(),
        MockWorkerOpts {
            worker_id: w2_id,
            max_concurrent_jobs: 2,
            speed_score: w2_speed,
            rtt_ms: 1.0,
            toolchains,
        },
    )
    .await;
    coord2.wait_for_worker_count(1).await;

    env.daemon_socket = daemon2_sock.clone();
    let mut daemon2_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    // Modify source so phase 2 is a genuine cache miss.
    write_file(
        &proj.path().join("lib.rs"),
        "pub fn unit_timing_v2() -> i32 { 202 }\n",
    );
    let pre2_dir = proj.path().join("pre2");
    let out2_dir = proj.path().join("out2");
    fs::create_dir_all(&out2_dir).unwrap();
    let (rlib2_bytes, rlib2_digest, rlib2_len) =
        precompile_rlib(&real_rustc, proj.path(), crate_name, "lib.rs", &pre2_dir).await;

    let rlib_filename_2 = rlib_filename.clone();
    let responder2 = tokio::spawn(async move {
        let assigned = tokio::time::timeout(Duration::from_secs(5), w2.assign_rx.recv())
            .await
            .expect("timed out waiting for AssignJob on worker 2")
            .expect("worker 2 assign_rx closed unexpectedly");
        let req = assigned
            .request
            .as_ref()
            .expect("AssignJob missing ExecuteRequest");
        assert_eq!(
            req.estimated_duration_ms, expected_estimated_duration_ms,
            "expected ExecuteRequest.estimated_duration_ms == {expected_estimated_duration_ms}, got {}",
            req.estimated_duration_ms
        );
        w2.out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: assigned.job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: rlib_filename_2,
                            digest: rlib2_digest.clone(),
                            size_bytes: rlib2_len,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: expected_estimated_duration_ms,
                    inline_outputs: vec![encode_inline_blob(rlib2_digest, rlib2_bytes)],
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();
        w2
    });

    let wrap2_out = env
        .shardc_command(
            proj.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                crate_name,
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--emit=link",
                "--out-dir",
                out2_dir.to_str().unwrap(),
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord2.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output()
        .await
        .unwrap();
    assert_output_ok(&wrap2_out, "phase 2 wrap rustc");
    assert!(out2_dir.join(&rlib_filename).is_file());

    let w2 = responder2.await.unwrap();
    shutdown_and_wait_daemon(&daemon2_sock, &mut daemon2_guard).await;
    w2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7b_e2e_speed_and_rtt_worker_ranking_without_try_local() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let mut w_low_rtt = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-low-rtt",
            max_concurrent_jobs: 4,
            speed_score: 5.94,
            rtt_ms: 0.4,
            toolchains: vec![sample_toolchain()],
        },
    )
    .await;
    let mut w_fast_wan = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-fast-wan",
            max_concurrent_jobs: 4,
            speed_score: 9.37,
            rtt_ms: 93.0,
            toolchains: vec![sample_toolchain()],
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    // 1. Heavy crate (5000ms) assigns to w-fast-wan despite local idle slots and 93ms RTT.
    let mut s_heavy = exec
        .execute(make_rs_request(
            &coord,
            "heavy_crate",
            b"pub fn heavy() -> i32 { 1 }",
            5000,
            4,
            10.0,
        ))
        .await
        .unwrap()
        .into_inner();
    let aj_heavy = tokio::time::timeout(Duration::from_secs(2), w_fast_wan.assign_rx.recv())
        .await
        .expect("timed out waiting for heavy crate on w-fast-wan")
        .expect("w-fast-wan assign_rx closed");
    assert!(
        w_low_rtt.assign_rx.try_recv().is_err(),
        "heavy crate must not assign to w-low-rtt"
    );
    send_success_completion_with_duration(&coord, &w_fast_wan.out_tx, aj_heavy.job_id, 5000).await;
    let heavy_ev = recv_terminal_event_full(&mut s_heavy, Duration::from_secs(5)).await;
    assert!(
        matches!(
            heavy_ev.event,
            Some(execute_event::Event::Completed(ref r)) if r.exit_code == 0
        ),
        "expected Completed(0) without TryLocalReason for heavy crate, got {:?}",
        heavy_ev.event
    );
    assert!((heavy_ev.executed_speed_score - 9.37).abs() < 1e-9);

    // 2. Tiny crate (50ms) assigns to w-low-rtt despite local idle slots and lower raw speed.
    let mut s_tiny = exec
        .execute(make_rs_request(
            &coord,
            "tiny_crate",
            b"pub fn tiny() -> i32 { 2 }",
            50,
            4,
            10.0,
        ))
        .await
        .unwrap()
        .into_inner();
    let aj_tiny = tokio::time::timeout(Duration::from_secs(2), w_low_rtt.assign_rx.recv())
        .await
        .expect("timed out waiting for tiny crate on w-low-rtt")
        .expect("w-low-rtt assign_rx closed");
    assert!(
        w_fast_wan.assign_rx.try_recv().is_err(),
        "tiny crate must not assign to w-fast-wan"
    );
    send_success_completion_with_duration(&coord, &w_low_rtt.out_tx, aj_tiny.job_id, 50).await;
    let tiny_ev = recv_terminal_event_full(&mut s_tiny, Duration::from_secs(5)).await;
    assert!(
        matches!(
            tiny_ev.event,
            Some(execute_event::Event::Completed(ref r)) if r.exit_code == 0
        ),
        "expected Completed(0) without TryLocalReason for tiny crate, got {:?}",
        tiny_ev.event
    );
    assert!((tiny_ev.executed_speed_score - 5.94).abs() < 1e-9);

    w_low_rtt.shutdown().await;
    w_fast_wan.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7b_e2e_executed_speed_score_persists_unit_ewma_and_converts_wall_ms() {
    run_unit_timing_roundtrip_case(UnitTimingRoundtripCase {
        crate_name: "speed_roundtrip_crate",
        w1_id: "w-fast",
        w1_speed: 8.0,
        w1_duration_ms: 500,
        expected_unit_ewma_ms: 4000.0,
        w2_id: "w-slow",
        w2_speed: 2.0,
        expected_estimated_duration_ms: 2000,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7b_e2e_legacy_v1_crate_times_discarded_cleanly_on_daemon_start() {
    let env = ClientTestEnv::new().await;
    let proj = TempDir::new().unwrap();
    let crate_times_path = env.client_data_dir.join("client").join("crate_times.json");
    let legacy_key = "legacy_crate|lib|0|x86_64|0";
    write_file(
        &crate_times_path,
        r#"{"legacy_crate|lib|0|x86_64|0": {"ewma_ms": 5000.0, "samples": 3, "last_updated_unix_secs": 1700000000}}"#,
    );

    let mut daemon_guard = spawn_daemon_and_wait(&env, proj.path(), 2).await;

    let new_key = crate_time_key(
        "fresh_v2_crate",
        CrateTimeKind::Lib,
        "0",
        "x86_64-unknown-linux-gnu",
        false,
    );
    DaemonClient::for_socket(&env.daemon_socket)
        .record_crate_time(&new_key, CRATE_TIME_MIN_SAMPLE_MS + 40)
        .await
        .unwrap();

    shutdown_and_wait_daemon(&env.daemon_socket, &mut daemon_guard).await;

    let persisted: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap())
            .expect("crate_times.json must parse as PersistedCrateTimesV2 after v1 discard");
    assert_eq!(persisted.version, CRATE_TIME_STORE_VERSION);
    assert!(
        !persisted.entries.contains_key(legacy_key),
        "legacy v1 key {legacy_key} should have been discarded, found {:?}",
        persisted.entries
    );
    let new_entry = persisted
        .entries
        .get(&new_key)
        .unwrap_or_else(|| panic!("expected new v2 key {new_key} in {persisted:?}"));
    assert_eq!(new_entry.samples, 1);
    assert!(new_entry.unit_ewma_ms > 0.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7b_e2e_heavy_crate_unit_timing_not_clamped_at_600k() {
    run_unit_timing_roundtrip_case(UnitTimingRoundtripCase {
        crate_name: "cetra_server",
        w1_id: "w-m4",
        w1_speed: 9.4,
        w1_duration_ms: 105_000,
        expected_unit_ewma_ms: 987_000.0,
        w2_id: "w-ragnarok",
        w2_speed: 5.94,
        expected_estimated_duration_ms: 166_162,
    })
    .await;
}
