use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, CancelJob, ClusterStatus, ExecuteEvent, ExecuteRequest,
    GetClusterStatusRequest, GlibcVersion, InputFile, InputKind, InstallToolchain, JobCompleted,
    MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION, ToolchainInfo, WorkerHeartbeat,
    WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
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
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC",
    "SHARDC_THIN_TARGET",
    "SHARDC_REAL_RUSTDOC",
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
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    fn new() -> Self {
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
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("SHARDC_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("SHARDC_THIN_TARGET", "0")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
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

fn find_toolchain_with_target(target: &str) -> Option<DiscoveredToolchain> {
    discover_toolchains()
        .into_iter()
        .find(|tc| tc.info.target_triples.iter().any(|t| t == target))
}

async fn recv_terminal_execute_event(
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
            | Some(execute_event::Event::PipelinedMetadata(_))
            | Some(execute_event::Event::InstallingToolchain(_)) => continue,
            Some(_) => return ev,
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

fn create_darwin_cross_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"mid_lib\"]\n",
    );
    write_file(
        &root.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("core_lib/src/lib.rs"),
        "pub fn core_add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    write_file(
        &root.join("mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("mid_lib/src/lib.rs"),
        "pub fn mid_calc(x: i32) -> i32 {\n    core_lib::core_add(x, 7) * 2\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cross_compile_cargo_darwin_dev_unpacked_and_release_with_cache() {
    let Some(tc) = find_toolchain_with_target("aarch64-apple-darwin") else {
        eprintln!(
            "skipping e2e_cross_compile_cargo_darwin_dev_unpacked_and_release_with_cache: no installed toolchain has target aarch64-apple-darwin"
        );
        return;
    };

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-cross-darwin"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    create_darwin_cross_workspace(ws.path());

    // 1. Dev build targeting aarch64-apple-darwin (exercises -C split-debuginfo=unpacked,
    //    canonical --target stripping + worker --target injection, .rmeta pipelining, and .rcgu.o materialization).
    let out_dev1 = env
        .shardc_command(
            ws.path(),
            &["cargo", "build", "--target", "aarch64-apple-darwin"],
        )
        .env("RUSTC", &tc.rustc_bin)
        .env("CARGO_INCREMENTAL", "0")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_dev1,
        "first cargo build --target aarch64-apple-darwin",
    );

    let st_dev1 = coord.status().await;
    assert!(
        st_dev1.action_cache_entries >= 2,
        "expected action_cache_entries >= 2 after dev cross build, got {}",
        st_dev1.action_cache_entries
    );

    let debug_dir = ws.path().join("target/aarch64-apple-darwin/debug");
    assert!(
        debug_dir.is_dir(),
        "missing debug target dir {}",
        debug_dir.display()
    );
    assert!(
        debug_dir.join("libmid_lib.rlib").is_file(),
        "missing {} after dev cross build",
        debug_dir.join("libmid_lib.rlib").display()
    );
    let has_mid_rlib_in_deps = debug_dir.join("deps").is_dir()
        && fs::read_dir(debug_dir.join("deps"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("libmid_lib-") && name.ends_with(".rlib")
            });
    let has_mid_rlib_in_build_dir = debug_dir.join("build/mid_lib").is_dir()
        && fs::read_dir(debug_dir.join("build/mid_lib"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|unit_dir| {
                let out_dir = unit_dir.path().join("out");
                out_dir.is_dir()
                    && fs::read_dir(out_dir)
                        .unwrap()
                        .filter_map(Result::ok)
                        .any(|entry| {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            name.starts_with("libmid_lib-") && name.ends_with(".rlib")
                        })
            });
    assert!(
        has_mid_rlib_in_deps || has_mid_rlib_in_build_dir,
        "expected libmid_lib-*.rlib in {}/deps or {}/build/mid_lib/*/out",
        debug_dir.display(),
        debug_dir.display()
    );

    // 2. Clean + second dev build hits Action Cache for both crates.
    let clean_out = env
        .shardc_command(ws.path(), &["cargo", "clean"])
        .env("RUSTC", &tc.rustc_bin)
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out, "cargo clean");

    let out_dev2 = env
        .shardc_command(
            ws.path(),
            &["cargo", "build", "--target", "aarch64-apple-darwin"],
        )
        .env("RUSTC", &tc.rustc_bin)
        .env("CARGO_INCREMENTAL", "0")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_dev2,
        "second cargo build --target aarch64-apple-darwin after clean",
    );

    let st_dev2 = coord.status().await;
    assert!(
        st_dev2.action_cache_hits >= 2,
        "expected action_cache_hits >= 2 after clean dev rebuild, got {}",
        st_dev2.action_cache_hits
    );

    // 3. Release build targeting aarch64-apple-darwin populates release cache entries.
    let entries_before_release = st_dev2.action_cache_entries;
    let out_release = env
        .shardc_command(
            ws.path(),
            &[
                "cargo",
                "build",
                "--release",
                "--target",
                "aarch64-apple-darwin",
            ],
        )
        .env("RUSTC", &tc.rustc_bin)
        .env("CARGO_INCREMENTAL", "0")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_release,
        "cargo build --release --target aarch64-apple-darwin",
    );

    let st_release = coord.status().await;
    assert!(
        st_release.action_cache_entries >= entries_before_release + 2,
        "expected release cross build to add >= 2 action cache entries (before={}, after={})",
        entries_before_release,
        st_release.action_cache_entries
    );

    // 4. Clean + cargo check targeting aarch64-apple-darwin populates metadata-only cache entries.
    let clean_out2 = env
        .shardc_command(ws.path(), &["cargo", "clean"])
        .env("RUSTC", &tc.rustc_bin)
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out2, "cargo clean before check");

    let entries_before_check = st_release.action_cache_entries;
    let out_check = env
        .shardc_command(
            ws.path(),
            &["cargo", "check", "--target", "aarch64-apple-darwin"],
        )
        .env("RUSTC", &tc.rustc_bin)
        .env("CARGO_INCREMENTAL", "0")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_COLOCATED_WORKER", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_check,
        "cargo check --target aarch64-apple-darwin",
    );

    let st_check = coord.status().await;
    assert!(
        st_check.action_cache_entries >= entries_before_check + 2,
        "expected cargo check --target aarch64-apple-darwin to add >= 2 action cache entries (before={}, after={})",
        entries_before_check,
        st_check.action_cache_entries
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cross_host_simulated_darwin_client_executes_on_linux_worker_and_shares_action_cache() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("worker-cross-host"), 2);
    coord.wait_for_worker_count(1).await;

    let worker_tc = find_toolchain_with_target("aarch64-apple-darwin").unwrap_or_else(|| {
        discover_toolchains()
            .into_iter()
            .next()
            .expect("at least one local toolchain")
    });

    let target = if worker_tc
        .info
        .target_triples
        .iter()
        .any(|t| t == "aarch64-apple-darwin")
    {
        "aarch64-apple-darwin".to_string()
    } else {
        worker_tc.info.host_triple.clone()
    };

    let client1_host = if worker_tc.info.host_triple == "aarch64-apple-darwin" {
        "x86_64-unknown-linux-gnu".to_string()
    } else {
        "aarch64-apple-darwin".to_string()
    };
    let client2_host = worker_tc.info.host_triple.clone();

    let src = b"pub fn cross_host_ok(x: i32) -> i32 { x * 3 + 1 }\n";
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, src, Duration::from_secs(60))
        .unwrap();

    let base_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: worker_tc.info.rustc_release.clone(),
        rustc_commit_hash: worker_tc.info.commit_hash.clone(),
        rustc_commit_date: worker_tc.info.commit_date.clone(),
        host_triple: client1_host,
        target_triple: target,
        llvm_version: worker_tc.info.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "cross_demo".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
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
    };

    let mut exec = coord.exec_client.clone();

    // Request 1: foreign-host client (omitting --target) executes on the real worker.
    let mut s1 = exec
        .execute(base_req.clone())
        .await
        .unwrap()
        .into_inner();
    let ev1 = recv_terminal_execute_event(&mut s1, Duration::from_secs(15)).await;
    match ev1.event {
        Some(execute_event::Event::Completed(ref res)) => {
            assert_eq!(
                res.exit_code,
                0,
                "cross-host Execute failed: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            assert!(
                res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
                "expected .rlib output in {:?}",
                res.outputs
            );
        }
        other => panic!("expected Completed for request 1, got {other:?}"),
    }

    // Request 2: worker-native host client with same target_triple & inputs gets Action Cache hit.
    let mut req2 = base_req;
    req2.host_triple = client2_host;
    let mut s2 = exec.execute(req2).await.unwrap().into_inner();
    let ev2 = recv_terminal_execute_event(&mut s2, Duration::from_secs(5)).await;
    assert_eq!(
        ev2.remote_duration_ms, 0,
        "expected Action Cache hit (remote_duration_ms == 0)"
    );
    match ev2.event {
        Some(execute_event::Event::Completed(ref res)) => {
            assert_eq!(res.exit_code, 0);
            assert!(
                res.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
                "expected .rlib output on cache hit in {:?}",
                res.outputs
            );
        }
        other => panic!("expected Completed for request 2, got {other:?}"),
    }

    let st = coord.status().await;
    assert!(
        st.action_cache_hits >= 1,
        "expected action_cache_hits >= 1, got {}",
        st.action_cache_hits
    );

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_dylib_proc_macro_enforces_host_abi_isolation_and_skips_linux_auto_install() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let linux_tc = ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        commit_date: "2026-01-15".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "20.1".to_string(),
        target_triples: vec![
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-apple-darwin".to_string(),
        ],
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
    };

    let mut w_linux = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-linux-cross",
            max_concurrent_jobs: 2,
            speed_score: 5.0,
            auto_install_toolchains: true,
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            toolchains: vec![linux_tc.clone()],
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
            b"pub fn uses_macro() -> i32 { 1 }\n",
            Duration::from_secs(60),
        )
        .unwrap();
    let dylib_digest = coord
        .state
        .cas
        .put_bytes(None, true, b"fake-macho-dylib", Duration::from_secs(60))
        .unwrap();

    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: linux_tc.rustc_release.clone(),
        rustc_commit_hash: linux_tc.commit_hash.clone(),
        rustc_commit_date: linux_tc.commit_date.clone(),
        host_triple: "aarch64-apple-darwin".to_string(),
        target_triple: "aarch64-apple-darwin".to_string(),
        llvm_version: linux_tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "macro_consumer".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/0/libpm.dylib".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: true,
                digest: dylib_digest,
                symlink_target: String::new(),
            },
        ],
        no_cache: false,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: Some("1.99.1-aarch64-apple-darwin".to_string()),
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
    };

    // 1. Only Linux worker online: must return UnavailableReason, never AssignJob, never InstallToolchain.
    let mut s1 = exec.execute(req.clone()).await.unwrap().into_inner();
    let ev1 = recv_terminal_execute_event(&mut s1, Duration::from_secs(2)).await;
    assert!(
        matches!(ev1.event, Some(execute_event::Event::UnavailableReason(_))),
        "expected UnavailableReason when only Linux worker is online for .dylib input, got {:?}",
        ev1.event
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), w_linux.assign_rx.recv())
            .await
            .is_err(),
        "Linux worker must NOT receive AssignJob for .dylib host-ABI request"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), w_linux.install_rx.recv())
            .await
            .is_err(),
        "Linux worker must NOT receive InstallToolchain for .dylib host-ABI request"
    );

    // 2. Connect macOS worker: retrying the same request assigns & completes on macOS worker.
    let macos_tc = ToolchainInfo {
        rustc_release: linux_tc.rustc_release,
        commit_hash: linux_tc.commit_hash,
        commit_date: linux_tc.commit_date,
        host_triple: "aarch64-apple-darwin".to_string(),
        llvm_version: linux_tc.llvm_version,
        target_triples: vec!["aarch64-apple-darwin".to_string()],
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
    };
    let mut w_macos = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-macos-native",
            max_concurrent_jobs: 2,
            speed_score: 4.0,
            auto_install_toolchains: false,
            glibc_version: None,
            toolchains: vec![macos_tc],
            heartbeat_interval: Some(Duration::from_millis(500)),
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let mut s2 = exec.execute(req).await.unwrap().into_inner();
    let aj = tokio::time::timeout(Duration::from_secs(2), w_macos.assign_rx.recv())
        .await
        .expect("timed out waiting for AssignJob on macOS worker")
        .expect("w_macos assign_rx closed");
    send_success_completion(&coord, &w_macos.out_tx, aj.job_id).await;

    let ev2 = recv_terminal_execute_event(&mut s2, Duration::from_secs(5)).await;
    assert!(
        matches!(ev2.event, Some(execute_event::Event::Completed(ref r)) if r.exit_code == 0),
        "expected Completed(0) from macOS worker, got {:?}",
        ev2.event
    );
    assert!(
        w_linux.assign_rx.try_recv().is_err(),
        "Linux worker must still have 0 AssignJob messages"
    );

    w_macos.shutdown().await;
    w_linux.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cross_target_auto_install_dispatched_to_linux_worker() {
    let mut coord = TestCoordinator::start().await;
    let mut exec = coord.exec_client.clone();

    let linux_tc = ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        commit_date: "2026-01-15".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "20.1".to_string(),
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
    };

    let mut w_linux = MockWorkerHandle::connect(
        coord.channel.clone(),
        MockWorkerOpts {
            worker_id: "w-linux-autoinstall",
            max_concurrent_jobs: 2,
            speed_score: 5.0,
            auto_install_toolchains: true,
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            toolchains: vec![linux_tc.clone()],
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
            b"pub fn pure_rust() -> i32 { 42 }\n",
            Duration::from_secs(60),
        )
        .unwrap();

    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: linux_tc.rustc_release.clone(),
        rustc_commit_hash: linux_tc.commit_hash.clone(),
        rustc_commit_date: linux_tc.commit_date.clone(),
        host_triple: "aarch64-apple-darwin".to_string(),
        target_triple: "aarch64-apple-darwin".to_string(),
        llvm_version: linux_tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "pure_cross".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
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
        no_cache: false,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: Some("1.99.1-aarch64-apple-darwin".to_string()),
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
    };

    let mut s1 = exec.execute(req.clone()).await.unwrap().into_inner();
    let inst = tokio::time::timeout(Duration::from_secs(2), w_linux.install_rx.recv())
        .await
        .expect("timed out waiting for InstallToolchain on Linux worker")
        .expect("w_linux install_rx closed");

    assert!(
        !inst.requires_host_abi,
        "expected InstallToolchain.requires_host_abi == false for pure-Rust request"
    );
    assert_eq!(inst.target_triple, "aarch64-apple-darwin");
    assert_eq!(inst.commit_hash, req.rustc_commit_hash);
    assert_eq!(inst.rustc_release, req.rustc_release);
    assert_eq!(inst.host_triple, "aarch64-apple-darwin");
    assert_eq!(
        inst.rustup_toolchain_hint.as_deref(),
        Some("1.99.1-aarch64-apple-darwin")
    );
    assert!(
        w_linux.assign_rx.try_recv().is_err(),
        "Linux worker must not receive AssignJob before target is installed"
    );

    w_linux.shutdown().await;
    let ev1 = recv_terminal_execute_event(&mut s1, Duration::from_secs(2)).await;
    assert!(
        matches!(ev1.event, Some(execute_event::Event::UnavailableReason(_))),
        "expected UnavailableReason after worker disconnects mid-install, got {:?}",
        ev1.event
    );
}
