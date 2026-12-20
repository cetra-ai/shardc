use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use shardc::client::cargo_cmd::compute_cargo_build_jobs;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    AssignJob, CancelJob, ClusterStatus, GetClusterStatusRequest, JobExecutionError,
    MAX_GRPC_MESSAGE_BYTES, WorkerHeartbeat, WorkerRegister, WorkerToCoordinator,
    coordinator_to_worker, worker_to_coordinator,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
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
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_HYDRATE_CRATES",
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

        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, Arc::clone(&state)).await;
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
    fn spawn(coord_url: &str) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.max_concurrent_jobs = 1;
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

struct MockWorkerHandle {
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
    async fn connect(
        channel: Channel,
        worker_id: &str,
        max_concurrent_jobs: u32,
        on_assign: impl FnMut(AssignJob, mpsc::Sender<WorkerToCoordinator>) + Send + 'static,
        on_cancel: impl FnMut(CancelJob) + Send + 'static,
    ) -> Self {
        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let discovered = discover_toolchains();
        assert!(
            !discovered.is_empty(),
            "expected at least one local rustc toolchain for mock worker"
        );
        let toolchains = discovered.into_iter().map(|tc| tc.info).collect();
        let glibc_version = detect_glibc_version();

        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: max_concurrent_jobs,
                    max_concurrent_jobs,
                    toolchains,
                    glibc_version,
                    auto_install_toolchains: false,
                    speed_score: 0.0,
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
        assert_eq!(reg.worker_id, worker_id);

        let hb_ms = reg.heartbeat_interval_ms.clamp(100, 2_000);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let mut on_assign = on_assign;
        let mut on_cancel = on_cancel;

        let task = tokio::spawn(async move {
            let mut hb_tick = tokio::time::interval(Duration::from_millis(hb_ms));
            hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = hb_tick.tick() => {
                        if out_tx
                            .send(WorkerToCoordinator {
                                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                                    active_jobs: 0,
                                    speed_score: 1.0,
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
                                    on_assign(assign, out_tx.clone());
                                }
                                Some(coordinator_to_worker::Msg::CancelJob(cancel)) => {
                                    on_cancel(cancel);
                                }
                                Some(coordinator_to_worker::Msg::Registered(_))
                                | Some(coordinator_to_worker::Msg::InstallToolchain(_))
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

fn write_executable_script(path: &Path, contents: &str) {
    write_file(path, contents);
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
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

fn create_standard_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"mid_lib\", \"app\"]\n",
    );

    write_file(
        &root.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("core_lib/src/lib.rs"),
        "pub fn core_val() -> i32 {\n    20\n}\n",
    );

    write_file(
        &root.join("mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("mid_lib/src/lib.rs"),
        "pub fn mid_val() -> i32 {\n    core_lib::core_val() + 22\n}\n",
    );

    write_file(
        &root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\n",
    );
    write_file(
        &root.join("app/src/main.rs"),
        "fn main() {\n    println!(\"ws:{}\", mid_lib::mid_val());\n}\n",
    );
}

fn extract_fifo_from_makeflags(makeflags: &str) -> Option<String> {
    makeflags
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("--jobserver-auth=fifo:"))
        .map(ToString::to_string)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_shardc_cargo_builds_workspace_and_propagates_config() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_standard_workspace(ws.path());

    // Write config in workspace root and pass a relative path to test normalization & propagation.
    let rel_config = "shardc-e2e.toml";
    write_file(
        &ws.path().join(rel_config),
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );

    let out1 = env
        .shardc_command(
            ws.path(),
            &["--config", rel_config, "cargo", "build", "--release"],
        )
        .env_remove("SHARDC_COORDINATOR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "shardc --config <rel> cargo build --release");

    assert!(
        UnixStream::connect(&env.daemon_socket).await.is_ok(),
        "expected daemon to auto-spawn and accept connections at {}",
        env.daemon_socket.display()
    );

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 2,
        "expected action_cache_entries >= 2 (core_lib + mid_lib), got {}",
        st1.action_cache_entries
    );
    assert_eq!(st1.action_cache_hits, 0);

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let clean_out = env
        .shardc_command(ws.path(), &["--config", rel_config, "cargo", "clean"])
        .env_remove("SHARDC_COORDINATOR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out, "shardc cargo clean");
    assert!(!app_bin.exists());

    let out2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                rel_config,
                "--no-cache",
                "cargo",
                "build",
                "--release",
            ],
        )
        .env_remove("SHARDC_COORDINATOR")
        .env_remove("RUSTC_WRAPPER")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "shardc --no-cache cargo build --release");
    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let st2 = coord.status().await;
    assert_eq!(
        st2.action_cache_hits, 0,
        "expected --no-cache to propagate and produce 0 cache hits, got {}",
        st2.action_cache_hits
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_shardc_cargo_amplifies_build_jobs_from_cluster() {
    let mut coord = TestCoordinator::start().await;
    let unexpected_assign = Arc::new(AtomicBool::new(false));
    let unexpected_assign_flag = Arc::clone(&unexpected_assign);

    let mock_worker = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-jobs-worker",
        12,
        move |assign, out_tx| {
            unexpected_assign_flag.store(true, Ordering::SeqCst);
            let job_id = assign.job_id;
            tokio::spawn(async move {
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                            job_id,
                            reason: "unexpected remote job in binary-only test".to_string(),
                        })),
                    })
                    .await;
            });
        },
        |_cancel| {},
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    let local_cores = u32::try_from(
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    )
    .unwrap_or(u32::MAX);
    let max_cargo_jobs = local_cores.saturating_add(12).max(64);
    let expected_jobs =
        compute_cargo_build_jobs(12, local_cores, max_cargo_jobs, false, false).unwrap();
    assert!(expected_jobs > local_cores);

    let cfg_path = ws.path().join("jobs-config.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nmax_cargo_jobs = {max_cargo_jobs}\ncolocated_worker = false\nthin_target_local_overflow = true\n",
            coord.coord_url
        ),
    );

    // Binary-only crate (src/main.rs + build.rs, no src/lib.rs) so nothing dispatches remotely.
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"bin_only_jobs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"fn main() {
    let num_jobs = std::env::var("NUM_JOBS").expect("NUM_JOBS must be set by cargo");
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_file = std::path::Path::new(&manifest_dir).join("num_jobs.txt");
    std::fs::write(out_file, num_jobs).expect("failed to write num_jobs.txt");
}
"#,
    );
    write_file(
        &ws.path().join("src/main.rs"),
        "fn main() {\n    println!(\"ok\");\n}\n",
    );

    let cfg_arg = cfg_path.to_string_lossy().to_string();
    let out = env
        .shardc_command(ws.path(), &["--config", &cfg_arg, "cargo", "build", "--release"])
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("SHARDC_COLOCATED_WORKER")
        .env_remove("SHARDC_MAX_CARGO_JOBS")
        .env_remove("SHARDC_MAX_LOCAL_JOBS")
        .env_remove("RUSTC")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "shardc cargo build --release on binary-only crate");

    assert!(
        !unexpected_assign.load(Ordering::SeqCst),
        "binary-only crate should not have dispatched any remote jobs"
    );

    let recorded = fs::read_to_string(ws.path().join("num_jobs.txt"))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert_eq!(recorded, expected_jobs);

    env.shutdown_daemon().await;
    mock_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_shardc_cargo_defaults_to_thin_client_jobs() {
    let mut coord = TestCoordinator::start().await;
    let unexpected_assign = Arc::new(AtomicBool::new(false));
    let unexpected_assign_flag = Arc::clone(&unexpected_assign);

    let mock_worker = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-thin-jobs-worker",
        12,
        move |assign, out_tx| {
            unexpected_assign_flag.store(true, Ordering::SeqCst);
            let job_id = assign.job_id;
            tokio::spawn(async move {
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                            job_id,
                            reason: "unexpected remote job in binary-only test".to_string(),
                        })),
                    })
                    .await;
            });
        },
        |_cancel| {},
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    let local_cores = u32::try_from(
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    )
    .unwrap_or(u32::MAX);
    let max_cargo_jobs = local_cores.saturating_add(12).max(64);
    let expected_jobs =
        compute_cargo_build_jobs(12, local_cores, max_cargo_jobs, false, true).unwrap();
    assert_eq!(expected_jobs, 12);

    let cfg_path = ws.path().join("jobs-config.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nmax_cargo_jobs = {max_cargo_jobs}\ncolocated_worker = false\n",
            coord.coord_url
        ),
    );

    // Binary-only crate (src/main.rs + build.rs, no src/lib.rs) so nothing dispatches remotely.
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"bin_only_thin_jobs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"fn main() {
    let num_jobs = std::env::var("NUM_JOBS").expect("NUM_JOBS must be set by cargo");
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_file = std::path::Path::new(&manifest_dir).join("num_jobs.txt");
    std::fs::write(out_file, num_jobs).expect("failed to write num_jobs.txt");
}
"#,
    );
    write_file(
        &ws.path().join("src/main.rs"),
        "fn main() {\n    println!(\"ok\");\n}\n",
    );

    let cfg_arg = cfg_path.to_string_lossy().to_string();
    let out = env
        .shardc_command(ws.path(), &["--config", &cfg_arg, "cargo", "build", "--release"])
        .env_remove("SHARDC_THIN_TARGET")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("SHARDC_COLOCATED_WORKER")
        .env_remove("SHARDC_MAX_CARGO_JOBS")
        .env_remove("SHARDC_MAX_LOCAL_JOBS")
        .env_remove("RUSTC")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "shardc cargo build --release thin-client default");

    assert!(
        !unexpected_assign.load(Ordering::SeqCst),
        "binary-only crate should not have dispatched any remote jobs"
    );

    let recorded = fs::read_to_string(ws.path().join("num_jobs.txt"))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert_eq!(recorded, expected_jobs);

    env.shutdown_daemon().await;
    mock_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_shardc_cargo_disable_passthrough() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_standard_workspace(ws.path());

    let out = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("SHARDC_DISABLE", "1")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "SHARDC_DISABLE=1 shardc cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let st = coord.status().await;
    assert_eq!(
        st.action_cache_entries, 0,
        "expected 0 action_cache_entries when SHARDC_DISABLE=1, got {}",
        st.action_cache_entries
    );
    assert_eq!(
        st.cas_blob_count, 0,
        "expected 0 cas_blob_count when SHARDC_DISABLE=1, got {}",
        st.cas_blob_count
    );
    assert!(
        !env.daemon_socket.exists(),
        "expected no daemon socket at {} when SHARDC_DISABLE=1",
        env.daemon_socket.display()
    );

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_ctrl_c_shim_kill_cancels_remote_worker_job() {
    let mut coord = TestCoordinator::start().await;
    let (assign_tx, mut assign_rx) = mpsc::channel::<AssignJob>(4);
    let (cancel_tx, mut cancel_rx) = mpsc::channel::<CancelJob>(4);

    let mock_worker = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-cancel-worker",
        4,
        move |assign, _out_tx| {
            let _ = assign_tx.try_send(assign);
        },
        move |cancel| {
            let _ = cancel_tx.try_send(cancel);
        },
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let src_dir = TempDir::new().unwrap();
    write_file(&src_dir.path().join("lib.rs"), "pub fn slow() -> i32 { 7 }\n");

    let mut shim_child = env
        .shardc_command(
            src_dir.path(),
            &[
                "wrap",
                "rustc",
                "--crate-name",
                "cancel_lib",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "lib.rs",
            ],
        )
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let assigned = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(10), assign_rx.recv()) => {
            res.expect("timed out waiting for mock worker AssignJob")
                .expect("assign channel closed unexpectedly")
        }
        status = shim_child.wait() => {
            let mut stderr = Vec::new();
            if let Some(mut s) = shim_child.stderr.take() {
                use tokio::io::AsyncReadExt;
                let _ = s.read_to_end(&mut stderr).await;
            }
            panic!(
                "shim_child exited prematurely before AssignJob with {:?}; stderr:\n{}",
                status,
                String::from_utf8_lossy(&stderr)
            );
        }
    };

    shim_child.kill().await.unwrap();
    let _ = shim_child.wait().await;

    let cancelled = tokio::time::timeout(Duration::from_secs(2), cancel_rx.recv())
        .await
        .expect("timed out waiting for CancelJob within 2s after shim SIGKILL")
        .expect("cancel channel closed unexpectedly");
    assert_eq!(cancelled.job_id, assigned.job_id);

    env.shutdown_daemon().await;
    mock_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_local_jobserver_recovers_after_signal_kill() {
    let env = ClientTestEnv::new().await;
    let work_dir = TempDir::new().unwrap();

    let slow_script = work_dir.path().join("slow_driver.sh");
    write_executable_script(
        &slow_script,
        "#!/bin/sh\nset -eu\nmarker=\"$1\"\ntmp=\"${marker}.tmp\"\nprintf '%s\\n%s\\n' \"${CARGO_MAKEFLAGS:-}\" \"$$\" > \"$tmp\"\nmv \"$tmp\" \"$marker\"\nexec sleep 5\n",
    );

    let fast_script = work_dir.path().join("fast_driver.sh");
    write_executable_script(
        &fast_script,
        "#!/bin/sh\nset -eu\nmarker=\"$1\"\ntmp=\"${marker}.tmp\"\nprintf '%s\\n' \"${CARGO_MAKEFLAGS:-}\" > \"$tmp\"\nmv \"$tmp\" \"$marker\"\nsleep 0.05\n",
    );

    let marker1 = work_dir.path().join("epoch1.marker");
    let slow_str = slow_script.to_string_lossy().to_string();
    let marker1_str = marker1.to_string_lossy().to_string();

    let mut slow_shim = env
        .shardc_command(work_dir.path(), &["wrap", &slow_str, &marker1_str])
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker1.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for slow_driver.sh marker file"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let marker_contents = fs::read_to_string(&marker1).unwrap();
    let mut lines = marker_contents.lines();
    let makeflags1 = lines.next().expect("missing CARGO_MAKEFLAGS line");
    let script_pid: libc::pid_t = lines
        .next()
        .expect("missing script PID line")
        .trim()
        .parse()
        .expect("invalid script PID");
    let epoch1_fifo = extract_fifo_from_makeflags(makeflags1)
        .unwrap_or_else(|| panic!("missing --jobserver-auth=fifo: in {makeflags1:?}"));
    assert!(
        Path::new(&epoch1_fifo).exists(),
        "expected epoch 1 FIFO {} to exist while permit is held",
        epoch1_fifo
    );

    slow_shim.kill().await.unwrap();
    let _ = slow_shim.wait().await;
    // `slow_driver.sh` finished with `exec sleep 5`, so killing `script_pid` terminates `sleep`.
    unsafe {
        libc::kill(script_pid, libc::SIGKILL);
    }

    let unlink_deadline = Instant::now() + Duration::from_secs(2);
    while Path::new(&epoch1_fifo).exists() {
        assert!(
            Instant::now() < unlink_deadline,
            "timed out waiting for daemon to unlink rotated FIFO {}",
            epoch1_fifo
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let fast_str = fast_script.to_string_lossy().to_string();
    let fast_marker_a = work_dir.path().join("fast_a.marker");
    let fast_marker_b = work_dir.path().join("fast_b.marker");
    let fast_marker_a_str = fast_marker_a.to_string_lossy().to_string();
    let fast_marker_b_str = fast_marker_b.to_string_lossy().to_string();

    let fut_a = env
        .shardc_command(work_dir.path(), &["wrap", &fast_str, &fast_marker_a_str])
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output();
    let fut_b = env
        .shardc_command(work_dir.path(), &["wrap", &fast_str, &fast_marker_b_str])
        .env("SHARDC_MAX_LOCAL_JOBS", "2")
        .output();

    let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(fut_a, fut_b)
    })
    .await
    .expect("timed out waiting for concurrent fast shims after epoch rotation");

    let out_a = res_a.unwrap();
    let out_b = res_b.unwrap();
    assert_output_ok(&out_a, "concurrent fast shim A");
    assert_output_ok(&out_b, "concurrent fast shim B");

    let makeflags_a = fs::read_to_string(&fast_marker_a).unwrap();
    let makeflags_b = fs::read_to_string(&fast_marker_b).unwrap();
    let fifo_a = extract_fifo_from_makeflags(makeflags_a.trim())
        .unwrap_or_else(|| panic!("missing --jobserver-auth=fifo: in {makeflags_a:?}"));
    let fifo_b = extract_fifo_from_makeflags(makeflags_b.trim())
        .unwrap_or_else(|| panic!("missing --jobserver-auth=fifo: in {makeflags_b:?}"));

    assert_ne!(fifo_a, epoch1_fifo);
    assert_ne!(fifo_b, epoch1_fifo);
    assert_eq!(fifo_a, fifo_b);
    assert!(
        Path::new(&fifo_a).exists(),
        "expected rotated epoch FIFO {} to exist while daemon is alive",
        fifo_a
    );

    env.shutdown_daemon().await;
}
