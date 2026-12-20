use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::client::cache::{CRATE_TIME_STORE_VERSION, CrateTimeEntry, PersistedCrateTimesV2};
use shardc::client::classify::{CrateTimeKind, crate_time_key};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    AssignJob, ClusterStatus, GetClusterStatusRequest, JobExecutionError, MAX_GRPC_MESSAGE_BYTES,
    ShardCompileError, ShardRole, ToolchainInfo, WorkerHeartbeat, WorkerRegister,
    WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::worker::codegen_plugin::{
    cached_plugin_path, ensure_plugin_built, is_nightly_release, sysroot_has_rustc_dev,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{OnceCell, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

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
    "SHARDC_DISABLE",
    "SHARDC_NO_CACHE",
    "SHARDC_CONFIG",
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_CGU_SHARDING",
    "SHARDC_WORKER_CGU_SHARDING",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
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
    "SHARDC_TEST_LOCAL_SECRET",
];

const SIX_SUBMODULE_COMPUTE_BODY: &str = r#"
#[inline(never)]
pub(crate) fn root_helper(x: u64) -> u64 {
    x.wrapping_mul(3).wrapping_add(1)
}

mod m1 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::root_helper(x).wrapping_add(10)
    }
}

mod m2 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m1::f(x).wrapping_add(20)
    }
}

mod m3 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m2::f(x).wrapping_add(30)
    }
}

mod m4 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m3::f(x).wrapping_add(40)
    }
}

mod m5 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m4::f(x).wrapping_add(50)
    }
}

mod m6 {
    #[inline(never)]
    pub(crate) fn f(x: u64) -> u64 {
        super::m5::f(x).wrapping_add(60)
    }
}

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
        .wrapping_add(m5::f(x))
        .wrapping_add(m6::f(x))
}
"#;

fn find_nightly_with_rustc_dev() -> DiscoveredToolchain {
    discover_toolchains()
        .into_iter()
        .find(|tc| {
            is_nightly_release(&tc.info.rustc_release)
                && sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
        })
        .expect("nightly toolchain with rustc-dev component is required for M5b E2E tests")
}

static SHARED_PLUGIN: OnceCell<(PathBuf, PathBuf)> = OnceCell::const_new();

async fn get_or_build_shared_plugin(tc: &DiscoveredToolchain) -> PathBuf {
    let (_, plugin_path) = SHARED_PLUGIN
        .get_or_init(|| async {
            let tc = tc.clone();
            tokio::task::spawn_blocking(move || {
                let cache_dir = std::env::temp_dir()
                    .join(format!("shardc-m5b-plugin-{}", std::process::id()));
                fs::create_dir_all(&cache_dir).unwrap();
                let plugin = ensure_plugin_built(
                    &cache_dir,
                    &tc.rustc_bin,
                    &tc.info.rustc_release,
                    &tc.info.commit_hash,
                    &tc.info.host_triple,
                )
                .expect("ensure_plugin_built should not error")
                .expect("nightly with rustc-dev must produce a compiled plugin");
                assert!(plugin.is_file());
                (cache_dir, plugin)
            })
            .await
            .expect("plugin build task panicked")
        })
        .await;
    plugin_path.clone()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn count_files_in_dir(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .count()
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
    async fn new() -> Self {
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
    extra_env: &[(&str, &str)],
) -> ChildGuard {
    let mut cmd = env.shardc_command(
        cwd,
        &[
            "daemon",
            "--socket",
            env.daemon_socket.to_str().unwrap(),
            "--idle-timeout",
            "60",
        ],
    );
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut guard = ChildGuard(Some(
        cmd.stdin(Stdio::null())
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

async fn shutdown_daemon_and_wait(env: &ClientTestEnv, guard: &mut ChildGuard) {
    env.shutdown_daemon().await;
    if let Some(mut child) = guard.0.take() {
        let exit_status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("timed out waiting for daemon exit after shutdown")
            .expect("waiting on daemon process failed");
        assert!(
            exit_status.success(),
            "daemon exited with non-zero status: {exit_status:?}"
        );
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

    async fn wait_for_worker_cgu_sharding_ready(
        &mut self,
        worker_id: &str,
        tc: &DiscoveredToolchain,
    ) -> shardc::proto::WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.host_triple == tc.info.host_triple
                        && info.cgu_sharding_supported
                })
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} to advertise cgu_sharding_supported=true; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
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
    _owned_dir: Option<TempDir>,
    worker_cas_blobs_dir: PathBuf,
    worker_cas_trees_dir: PathBuf,
    worker_id_file: PathBuf,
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
    async fn spawn_and_wait_sharding_ready(
        coord: &mut TestCoordinator,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
        prebuilt_plugin: &Path,
    ) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let data_dir = worker_dir.path().to_path_buf();
        Self::spawn_in_data_dir(
            coord,
            Some(worker_dir),
            data_dir,
            Some(worker_id),
            max_concurrent_jobs,
            tc,
            prebuilt_plugin,
        )
        .await
    }

    async fn spawn_in_data_dir(
        coord: &mut TestCoordinator,
        owned_dir: Option<TempDir>,
        data_dir: PathBuf,
        worker_id: Option<&str>,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
        prebuilt_plugin: &Path,
    ) -> Self {
        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord.coord_url.clone();
        worker_cfg.worker.worker_id = worker_id.map(str::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = true;
        worker_cfg.worker.auto_install_toolchains = false;

        let dest_plugin = cached_plugin_path(
            &worker_cfg.worker_codegen_plugins_dir(),
            &tc.info.commit_hash,
            &tc.info.host_triple,
        );
        fs::create_dir_all(dest_plugin.parent().unwrap()).unwrap();
        fs::copy(prebuilt_plugin, &dest_plugin).expect("copying prebuilt plugin to worker dir");

        let worker_cas_dir = worker_cfg.worker_cas_dir();
        let worker_cas_blobs_dir = worker_cas_dir.join("blobs");
        let worker_cas_trees_dir = worker_cas_dir.join("trees");
        let worker_id_file = worker_cfg.worker_id_file_path();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        let handle = Self {
            _owned_dir: owned_dir,
            worker_cas_blobs_dir,
            worker_cas_trees_dir,
            worker_id_file,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        };

        let resolved_id = match worker_id {
            Some(id) => id.to_string(),
            None => {
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if let Ok(raw) = fs::read_to_string(&handle.worker_id_file) {
                        let trimmed = raw.trim().to_string();
                        if !trimmed.is_empty() {
                            break trimmed;
                        }
                    }
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for worker_id file at {}",
                        handle.worker_id_file.display()
                    );
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        };

        coord
            .wait_for_worker_cgu_sharding_ready(&resolved_id, tc)
            .await;
        handle
    }

    fn cas_entry_file_count(&self) -> usize {
        count_files_in_dir(&self.worker_cas_blobs_dir)
            + count_files_in_dir(&self.worker_cas_trees_dir)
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
        cpu_cores: u32,
        max_concurrent_jobs: u32,
        speed_score: f64,
        toolchains: Vec<ToolchainInfo>,
        on_assign: impl FnMut(AssignJob, mpsc::Sender<WorkerToCoordinator>) + Send + 'static,
    ) -> Self {
        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let glibc_version = detect_glibc_version();
        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores,
                    max_concurrent_jobs,
                    toolchains,
                    glibc_version,
                    auto_install_toolchains: false,
                    speed_score,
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
                                    on_assign(assign, out_tx.clone());
                                }
                                Some(coordinator_to_worker::Msg::Registered(_))
                                | Some(coordinator_to_worker::Msg::InstallToolchain(_))
                                | Some(coordinator_to_worker::Msg::CancelJob(_))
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
            handle.await.expect("mock worker task panicked");
        }
    }
}

fn cdylib_output_filename(crate_name: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("lib{crate_name}.dylib")
    } else {
        format!("lib{crate_name}.so")
    }
}

fn advertised_sharding_toolchain(tc: &DiscoveredToolchain) -> ToolchainInfo {
    let mut info = tc.info.clone();
    info.cgu_sharding_supported = true;
    info
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5b_cargo_nightly_release_bin_cdylib_and_test_sharded_with_file_parity() {
    let tc = find_nightly_with_rustc_dev();
    let nightly_toolchain = tc
        .rustup_toolchain_name
        .as_deref()
        .expect("discovered nightly toolchain must have rustup_toolchain_name");
    eprintln!(
        "running e2e_m5b_cargo_nightly_release_bin_cdylib_and_test_sharded_with_file_parity on {nightly_toolchain} ({})",
        tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;

    // Part A: bin + cdylib + --test sharded execution & file!() parity (cgu_shard_min_duration_ms = 0).
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;

    let w1 = RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w-m5b-1", 2, &tc, &plugin)
        .await;
    let w2 = RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w-m5b-2", 2, &tc, &plugin)
        .await;

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"my_cdylib\"]\n\n[profile.release]\ncodegen-units = 6\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        r#"mod sub;

fn main() {
    let total = sub::compute(5);
    println!("total={total}");
    println!("main_file={}", file!());
    println!("sub_file={}", sub::sub_file());
}
"#,
    );
    write_file(
        &ws.path().join("app/src/sub.rs"),
        &format!(
            r#"pub fn sub_file() -> &'static str {{
    file!()
}}

{SIX_SUBMODULE_COMPUTE_BODY}

#[cfg(test)]
mod tests {{
    use super::*;

    #[test]
    fn test_compute_and_file() {{
        assert_eq!(compute(5), 656);
        assert_eq!(sub_file(), file!());
        assert!(file!().ends_with("src/sub.rs"));
    }}
}}
"#
        ),
    );
    write_file(
        &ws.path().join("my_cdylib/Cargo.toml"),
        "[package]\nname = \"my_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    );
    write_file(
        &ws.path().join("my_cdylib/src/lib.rs"),
        &format!(
            r#"{SIX_SUBMODULE_COMPUTE_BODY}

#[unsafe(no_mangle)]
pub extern "C" fn cdylib_compute(x: u64) -> u64 {{
    compute(x)
}}
"#
        ),
    );

    // Run stock unsharded `cargo build --release` first to capture exact stock `file!()` output.
    let mut stock_cmd = Command::new("cargo");
    stock_cmd.current_dir(ws.path()).args(["build", "--release"]);
    for key in SANITIZED_ENV_VARS {
        stock_cmd.env_remove(key);
    }
    stock_cmd.env("RUSTUP_TOOLCHAIN", nightly_toolchain);
    let stock_build = stock_cmd.output().await.unwrap();
    assert_output_ok(&stock_build, "stock nightly cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    let stock_stdout = run_binary_stdout(&app_bin).await;
    assert!(
        stock_stdout.contains("total=656"),
        "expected stock stdout to contain total=656, got:\n{stock_stdout}"
    );
    assert!(
        stock_stdout.contains("main_file=app/src/main.rs")
            && stock_stdout.contains("sub_file=app/src/sub.rs"),
        "expected stock file!() paths in stdout, got:\n{stock_stdout}"
    );

    let mut clean_cmd = Command::new("cargo");
    clean_cmd.current_dir(ws.path()).arg("clean");
    for key in SANITIZED_ENV_VARS {
        clean_cmd.env_remove(key);
    }
    clean_cmd.env("RUSTUP_TOOLCHAIN", nightly_toolchain);
    assert_output_ok(&clean_cmd.output().await.unwrap(), "cargo clean before sharded build");
    assert!(!app_bin.exists());

    let env = ClientTestEnv::new().await;
    let mut daemon_guard = spawn_daemon_and_wait(
        &env,
        ws.path(),
        &[
            ("RUSTUP_TOOLCHAIN", nightly_toolchain),
            ("SHARDC_COORDINATOR", &coord.coord_url),
            ("SHARDC_HEDGE_DELAY_MS", "500"),
            ("SHARDC_CGU_SHARDING", "1"),
            ("SHARDC_COLOCATED_WORKER", "0"),
        ],
    )
    .await;

    let sharded_build = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&sharded_build, "sharded nightly cargo build --release");

    // Verify anti-silent-fallback assertions after build.
    let client_plugins_dir = env.client_data_dir.join("client").join("codegen-plugins");
    assert!(
        client_plugins_dir.is_dir(),
        "expected client codegen-plugins dir to exist at {}",
        client_plugins_dir.display()
    );
    let expected_client_plugin =
        cached_plugin_path(&client_plugins_dir, &tc.info.commit_hash, &tc.info.host_triple);
    assert!(
        expected_client_plugin.is_file(),
        "expected built client plugin at {}",
        expected_client_plugin.display()
    );

    let w1_blobs_after_build = w1.cas_entry_file_count();
    let w2_blobs_after_build = w2.cas_entry_file_count();
    assert!(
        w1_blobs_after_build > 0 || w2_blobs_after_build > 0,
        "expected at least one worker's CAS blobs/trees dir to be non-empty (w1={w1_blobs_after_build}, w2={w2_blobs_after_build})"
    );

    let st_after_build = coord.status().await;
    assert!(
        st_after_build.cas_blob_count > 2,
        "expected coordinator cas_blob_count ({}) > 2 (one TreeBundle per crate + outputs), proving remote shards produced outputs",
        st_after_build.cas_blob_count
    );

    // Verify bin output & exact file!() parity with stock rustc, plus cdylib output.
    let sharded_stdout = run_binary_stdout(&app_bin).await;
    assert_eq!(
        sharded_stdout, stock_stdout,
        "sharded bin stdout/file!() must match stock rustc identically"
    );
    let cdylib_path = ws
        .path()
        .join("target/release")
        .join(cdylib_output_filename("my_cdylib"));
    assert!(
        cdylib_path.is_file(),
        "expected cdylib artifact at {}",
        cdylib_path.display()
    );

    // Run `shardc cargo test --release` (--test target sharded).
    let sharded_test = env
        .shardc_command(ws.path(), &["cargo", "test", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&sharded_test, "sharded nightly cargo test --release");
    let test_stdout = String::from_utf8_lossy(&sharded_test.stdout);
    assert!(
        test_stdout.contains("test_compute_and_file ... ok"),
        "expected test_compute_and_file to pass in cargo test output, got:\n{test_stdout}"
    );

    let st_after_test = coord.status().await;
    assert!(
        st_after_test.cas_blob_count > st_after_build.cas_blob_count,
        "expected cargo test --release sharded run to add shard output blobs to CAS (build={}, test={})",
        st_after_build.cas_blob_count,
        st_after_test.cas_blob_count
    );

    shutdown_daemon_and_wait(&env, &mut daemon_guard).await;
    w1.shutdown().await;
    w2.shutdown().await;
    drop(coord);

    // Part B: CrateTimeStore behavior with cgu_shard_min_duration_ms = 2000.
    let mut coord2 = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 2000;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;
    let w3 =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord2, "w-m5b-ct-1", 2, &tc, &plugin)
            .await;
    let w4 =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord2, "w-m5b-ct-2", 2, &tc, &plugin)
            .await;

    let ws2 = TempDir::new().unwrap();
    write_file(
        &ws2.path().join("Cargo.toml"),
        "[package]\nname = \"cold_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\ncodegen-units = 6\n",
    );
    write_file(
        &ws2.path().join("src/main.rs"),
        &format!(
            r#"{SIX_SUBMODULE_COMPUTE_BODY}

fn main() {{
    println!("{{}}", compute(5));
}}
"#
        ),
    );

    let env2 = ClientTestEnv::new().await;
    let mut daemon_guard2 = spawn_daemon_and_wait(
        &env2,
        ws2.path(),
        &[
            ("RUSTUP_TOOLCHAIN", nightly_toolchain),
            ("SHARDC_COORDINATOR", &coord2.coord_url),
            ("SHARDC_HEDGE_DELAY_MS", "500"),
            ("SHARDC_CGU_SHARDING", "1"),
            ("SHARDC_COLOCATED_WORKER", "0"),
        ],
    )
    .await;

    // Cold build: no CrateTimeStore entry yet -> estimated_duration_ms == 0 < 2000 -> unsharded local build.
    let cold_build = env2
        .shardc_command(ws2.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_COORDINATOR", &coord2.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&cold_build, "cold cargo build --release with threshold=2000ms");
    let cold_bin = ws2.path().join("target/release/cold_app");
    assert_eq!(run_binary_stdout(&cold_bin).await, "656");

    assert_eq!(
        w3.cas_entry_file_count(),
        0,
        "cold build below threshold must not dispatch to w3"
    );
    assert_eq!(
        w4.cas_entry_file_count(),
        0,
        "cold build below threshold must not dispatch to w4"
    );
    assert_eq!(
        coord2.status().await.cas_blob_count,
        0,
        "cold build below threshold must reject ExecuteShards before MissingBlobs upload"
    );

    shutdown_daemon_and_wait(&env2, &mut daemon_guard2).await;

    let crate_times_path = env2.client_data_dir.join("client").join("crate_times.json");
    assert!(
        crate_times_path.is_file(),
        "expected crate_times.json after daemon shutdown at {}",
        crate_times_path.display()
    );
    let bin_key = crate_time_key(
        "cold_app",
        CrateTimeKind::Bin,
        "3",
        &tc.info.host_triple,
        false,
    );
    let cold_times: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap()).unwrap();
    assert_eq!(cold_times.version, CRATE_TIME_STORE_VERSION);
    let cold_entry = cold_times
        .entries
        .get(&bin_key)
        .unwrap_or_else(|| panic!("missing {bin_key} in crate_times.json: {cold_times:?}"));
    assert_eq!(cold_entry.samples, 1);
    assert!(cold_entry.unit_ewma_ms > 0.0);

    // Pre-seed Bin entry with 100_000.0 unit-ms (samples = 1), clean, and rebuild -> must shard & preserve 100_000.0 / 1.
    let mut seeded = BTreeMap::new();
    seeded.insert(
        bin_key.clone(),
        CrateTimeEntry {
            unit_ewma_ms: 100_000.0,
            samples: 1,
            last_updated_unix_secs: now_unix_secs(),
        },
    );
    let seeded_doc = PersistedCrateTimesV2 {
        version: CRATE_TIME_STORE_VERSION,
        entries: seeded,
    };
    fs::write(&crate_times_path, serde_json::to_vec(&seeded_doc).unwrap()).unwrap();

    let mut clean_ws2_cmd = Command::new("cargo");
    clean_ws2_cmd.current_dir(ws2.path()).arg("clean");
    for key in SANITIZED_ENV_VARS {
        clean_ws2_cmd.env_remove(key);
    }
    clean_ws2_cmd.env("RUSTUP_TOOLCHAIN", nightly_toolchain);
    let clean_ws2 = clean_ws2_cmd.output().await.unwrap();
    assert_output_ok(&clean_ws2, "cargo clean on ws2");

    let mut daemon_guard3 = spawn_daemon_and_wait(
        &env2,
        ws2.path(),
        &[
            ("RUSTUP_TOOLCHAIN", nightly_toolchain),
            ("SHARDC_COORDINATOR", &coord2.coord_url),
            ("SHARDC_HEDGE_DELAY_MS", "500"),
            ("SHARDC_CGU_SHARDING", "1"),
            ("SHARDC_COLOCATED_WORKER", "0"),
        ],
    )
    .await;

    let seeded_build = env2
        .shardc_command(ws2.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_COORDINATOR", &coord2.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&seeded_build, "seeded sharded cargo build --release");
    assert_eq!(run_binary_stdout(&cold_bin).await, "656");

    let w3_blobs = w3.cas_entry_file_count();
    let w4_blobs = w4.cas_entry_file_count();
    assert!(
        w3_blobs > 0 || w4_blobs > 0,
        "seeded sharded build must dispatch to remote worker(s) (w3={w3_blobs}, w4={w4_blobs})"
    );
    let st_seeded = coord2.status().await;
    assert!(
        st_seeded.cas_blob_count > 1,
        "expected coordinator cas_blob_count ({}) > 1",
        st_seeded.cas_blob_count
    );

    shutdown_daemon_and_wait(&env2, &mut daemon_guard3).await;
    let persisted_after_sharded: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap()).unwrap();
    assert_eq!(persisted_after_sharded.version, CRATE_TIME_STORE_VERSION);
    let entry_after = persisted_after_sharded
        .entries
        .get(&bin_key)
        .unwrap_or_else(|| panic!("missing {bin_key} after sharded build"));
    assert_eq!(
        entry_after.unit_ewma_ms, 100_000.0,
        "sharded M5b completion must NOT overwrite pre-seeded CrateTimeStore unit_ewma_ms"
    );
    assert_eq!(
        entry_after.samples, 1,
        "sharded M5b completion must NOT increment CrateTimeStore samples"
    );

    w3.shutdown().await;
    w4.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5b_option_env_mismatch_aborts_local_shard0_and_falls_back_cleanly() {
    let tc = find_nightly_with_rustc_dev();
    let nightly_toolchain = tc
        .rustup_toolchain_name
        .as_deref()
        .expect("discovered nightly toolchain must have rustup_toolchain_name");
    eprintln!(
        "running e2e_m5b_option_env_mismatch_aborts_local_shard0_and_falls_back_cleanly on {nightly_toolchain} ({})",
        tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;

    let worker =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w-m5b-env-1", 2, &tc, &plugin)
            .await;

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"secret_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\ncodegen-units = 6\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        &format!(
            r#"{SIX_SUBMODULE_COMPUTE_BODY}

fn main() {{
    let total = compute(5);
    let secret = option_env!("SHARDC_TEST_LOCAL_SECRET").unwrap_or("missing");
    println!("{{total}}:{{secret}}");
}}
"#
        ),
    );

    let env = ClientTestEnv::new().await;
    let mut daemon_guard = spawn_daemon_and_wait(
        &env,
        ws.path(),
        &[
            ("RUSTUP_TOOLCHAIN", nightly_toolchain),
            ("SHARDC_COORDINATOR", &coord.coord_url),
            ("SHARDC_HEDGE_DELAY_MS", "500"),
            ("SHARDC_CGU_SHARDING", "1"),
            ("SHARDC_COLOCATED_WORKER", "0"),
        ],
    )
    .await;

    let build = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_TEST_LOCAL_SECRET", "top-secret-42")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build, "option_env mismatch fallback cargo build --release");

    // Client plugin must exist under <client_data_dir>/client/codegen-plugins/.
    let client_plugins_dir = env.client_data_dir.join("client").join("codegen-plugins");
    assert!(
        client_plugins_dir.is_dir(),
        "expected client codegen-plugins dir at {}",
        client_plugins_dir.display()
    );
    assert!(
        cached_plugin_path(&client_plugins_dir, &tc.info.commit_hash, &tc.info.host_triple)
            .is_file(),
        "expected built client plugin under {}",
        client_plugins_dir.display()
    );

    // Worker CAS blobs/trees must be non-empty, proving Shard 1 actually compiled and returned # env-dep:.
    let worker_blobs = worker.cas_entry_file_count();
    assert!(
        worker_blobs > 0,
        "expected remote worker CAS blobs/trees dir to be non-empty (got {worker_blobs})"
    );
    let st = coord.status().await;
    assert!(
        st.cas_blob_count > 1,
        "expected coordinator cas_blob_count ({}) > 1",
        st.cas_blob_count
    );
    assert_eq!(st.total_active_jobs, 0);

    // Built binary comes from clean local fallback and prints "top-secret-42".
    let bin_path = ws.path().join("target/release/secret_app");
    let stdout = run_binary_stdout(&bin_path).await;
    assert_eq!(stdout, "656:top-secret-42");

    shutdown_daemon_and_wait(&env, &mut daemon_guard).await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5b_remote_shard_failure_compile_error_and_colocated_worker_exclusion() {
    let tc = find_nightly_with_rustc_dev();
    let nightly_toolchain = tc
        .rustup_toolchain_name
        .as_deref()
        .expect("discovered nightly toolchain must have rustup_toolchain_name");
    eprintln!(
        "running e2e_m5b_remote_shard_failure_compile_error_and_colocated_worker_exclusion on {nightly_toolchain} ({})",
        tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let advertised_tc = advertised_sharding_toolchain(&tc);

    // --- Subtest A: remote shard infra failure (JobError) aborts Local Shard 0, discards buffered stdio, falls back locally ---
    {
        let mut coord = TestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.cgu_max_shards = 4;
            cfg.coordinator.queue_wait_ms = 10_000;
        })
        .await;

        let assign_count = Arc::new(AtomicUsize::new(0));
        let assign_count_c = Arc::clone(&assign_count);
        let mock_worker = MockWorkerHandle::connect(
            coord.channel.clone(),
            "mock-w-infra-fail",
            4,
            4,
            50.0,
            vec![advertised_tc.clone()],
            move |assign, out_tx| {
                assign_count_c.fetch_add(1, Ordering::SeqCst);
                let spec = assign
                    .shard_spec
                    .as_ref()
                    .expect("expected SHARD AssignJob to carry shard_spec");
                assert_eq!(spec.role, ShardRole::Shard as i32);
                assert_eq!(spec.shard_index, 1);
                let job_id = assign.job_id;
                tokio::spawn(async move {
                    let _ = out_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                                job_id,
                                reason: "simulated remote shard crash".to_string(),
                            })),
                        })
                        .await;
                });
            },
        )
        .await;
        coord.wait_for_worker_count(1).await;

        let ws = TempDir::new().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"infra_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.path().join("src/main.rs"),
            &format!(
                r#"{SIX_SUBMODULE_COMPUTE_BODY}

fn main() {{
    let unused_warn_sentinel = 123;
    println!("{{}}", compute(5));
}}
"#
            ),
        );

        let env = ClientTestEnv::new().await;
        let mut daemon_guard = spawn_daemon_and_wait(
            &env,
            ws.path(),
            &[
                ("RUSTUP_TOOLCHAIN", nightly_toolchain),
                ("SHARDC_COORDINATOR", &coord.coord_url),
                ("SHARDC_HEDGE_DELAY_MS", "500"),
                ("SHARDC_CGU_SHARDING", "1"),
                ("SHARDC_COLOCATED_WORKER", "0"),
            ],
        )
        .await;

        let build = env
            .shardc_command(ws.path(), &["cargo", "build", "--release"])
            .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
            .env("SHARDC_COORDINATOR", &coord.coord_url)
            .env("SHARDC_HEDGE_DELAY_MS", "500")
            .env("SHARDC_CGU_SHARDING", "1")
            .env("SHARDC_COLOCATED_WORKER", "0")
            .output()
            .await
            .unwrap();
        assert_output_ok(&build, "Subtest A fallback cargo build --release");
        assert_eq!(
            assign_count.load(Ordering::SeqCst),
            1,
            "Subtest A must dispatch Shard 1 to mock worker before falling back"
        );
        let stderr = String::from_utf8_lossy(&build.stderr);
        assert_eq!(
            stderr.matches("warning: unused variable:").count(),
            1,
            "buffered Local Shard 0 stdio must be discarded on abort (stderr:\n{stderr})"
        );
        assert_eq!(
            run_binary_stdout(&ws.path().join("target/release/infra_app")).await,
            "656"
        );

        shutdown_daemon_and_wait(&env, &mut daemon_guard).await;
        mock_worker.shutdown().await;
    }

    // --- Subtest B: remote ShardCompileError aborts Local Shard 0, fast-fails exit_code == 1 without local fallback ---
    {
        let mut coord = TestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.cgu_max_shards = 4;
            cfg.coordinator.queue_wait_ms = 10_000;
        })
        .await;

        let assign_count = Arc::new(AtomicUsize::new(0));
        let assign_count_c = Arc::clone(&assign_count);
        let mock_worker = MockWorkerHandle::connect(
            coord.channel.clone(),
            "mock-w-compile-err",
            4,
            4,
            50.0,
            vec![advertised_tc],
            move |assign, out_tx| {
                assign_count_c.fetch_add(1, Ordering::SeqCst);
                let spec = assign
                    .shard_spec
                    .as_ref()
                    .expect("expected SHARD AssignJob to carry shard_spec");
                assert_eq!(spec.role, ShardRole::Shard as i32);
                let job_id = assign.job_id;
                let shard_index = spec.shard_index;
                tokio::spawn(async move {
                    let _ = out_tx
                        .send(WorkerToCoordinator {
                            msg: Some(worker_to_coordinator::Msg::ShardCompileError(
                                ShardCompileError {
                                    job_id,
                                    shard_index,
                                    exit_code: 1,
                                    stdout: Vec::new(),
                                    stderr: b"error: simulated remote cgu compile error\n".to_vec(),
                                },
                            )),
                        })
                        .await;
                });
            },
        )
        .await;
        coord.wait_for_worker_count(1).await;

        let ws = TempDir::new().unwrap();
        let src_main = ws.path().join("src/main.rs");
        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"compile_err_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &src_main,
            &format!(
                r#"{SIX_SUBMODULE_COMPUTE_BODY}

fn main() {{
    println!("{{}}", compute(5));
}}
"#
            ),
        );
        let out_dir = ws.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let env = ClientTestEnv::new().await;
        let mut daemon_guard = spawn_daemon_and_wait(
            &env,
            ws.path(),
            &[
                ("RUSTUP_TOOLCHAIN", nightly_toolchain),
                ("SHARDC_COORDINATOR", &coord.coord_url),
                ("SHARDC_HEDGE_DELAY_MS", "500"),
                ("SHARDC_CGU_SHARDING", "1"),
                ("SHARDC_COLOCATED_WORKER", "0"),
            ],
        )
        .await;

        let wrap_out = env
            .shardc_command(
                ws.path(),
                &[
                    "wrap",
                    "rustc",
                    "--edition",
                    "2021",
                    "--crate-name",
                    "compile_err_app",
                    "--crate-type",
                    "bin",
                    "--emit=dep-info,link",
                    "-C",
                    "opt-level=3",
                    "-C",
                    "codegen-units=6",
                    "--out-dir",
                    out_dir.to_str().unwrap(),
                    "src/main.rs",
                ],
            )
            .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
            .env("CARGO_MANIFEST_DIR", ws.path())
            .env("SHARDC_COORDINATOR", &coord.coord_url)
            .env("SHARDC_HEDGE_DELAY_MS", "500")
            .env("SHARDC_CGU_SHARDING", "1")
            .env("SHARDC_COLOCATED_WORKER", "0")
            .output()
            .await
            .unwrap();

        assert_eq!(
            assign_count.load(Ordering::SeqCst),
            1,
            "Subtest B must dispatch Shard 1 once and never retry"
        );
        assert_eq!(
            wrap_out.status.code(),
            Some(1),
            "Subtest B expected exit_code == 1, got {:?}\nstderr:\n{}",
            wrap_out.status.code(),
            String::from_utf8_lossy(&wrap_out.stderr)
        );
        let stderr = String::from_utf8_lossy(&wrap_out.stderr);
        assert!(
            stderr.contains("simulated remote cgu compile error"),
            "expected remote compile error message in stderr, got:\n{stderr}"
        );
        assert!(
            !out_dir.join("compile_err_app").exists(),
            "Subtest B must NOT run a fallback local build after ShardCompileError"
        );

        shutdown_daemon_and_wait(&env, &mut daemon_guard).await;
        mock_worker.shutdown().await;
    }

    // --- Subtest C: colocated_worker = true reads <data_dir>/worker/worker_id and excludes self ---
    {
        let mut coord = TestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.cgu_max_shards = 4;
            cfg.coordinator.queue_wait_ms = 10_000;
        })
        .await;

        let env = ClientTestEnv::new().await;
        let colocated_worker = RealWorkerHandle::spawn_in_data_dir(
            &mut coord,
            None,
            env.client_data_dir.clone(),
            None,
            2,
            &tc,
            &plugin,
        )
        .await;

        let persisted_worker_id = fs::read_to_string(&colocated_worker.worker_id_file)
            .expect("worker must persist worker_id file")
            .trim()
            .to_string();
        assert!(!persisted_worker_id.is_empty());

        let st_before = coord.status().await;
        assert_eq!(st_before.workers.len(), 1);
        assert_eq!(
            persisted_worker_id, st_before.workers[0].worker_id,
            "<data_dir>/worker/worker_id must match coordinator worker_id"
        );

        let ws = TempDir::new().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"colocated_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.path().join("src/main.rs"),
            &format!(
                r#"{SIX_SUBMODULE_COMPUTE_BODY}

fn main() {{
    println!("{{}}", compute(5));
}}
"#
            ),
        );

        let mut daemon_guard = spawn_daemon_and_wait(
            &env,
            ws.path(),
            &[
                ("RUSTUP_TOOLCHAIN", nightly_toolchain),
                ("SHARDC_COORDINATOR", &coord.coord_url),
                ("SHARDC_HEDGE_DELAY_MS", "500"),
                ("SHARDC_CGU_SHARDING", "1"),
                ("SHARDC_COLOCATED_WORKER", "1"),
            ],
        )
        .await;

        let build = env
            .shardc_command(ws.path(), &["cargo", "build", "--release"])
            .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
            .env("SHARDC_COORDINATOR", &coord.coord_url)
            .env("SHARDC_HEDGE_DELAY_MS", "500")
            .env("SHARDC_CGU_SHARDING", "1")
            .env("SHARDC_COLOCATED_WORKER", "1")
            .output()
            .await
            .unwrap();
        assert_output_ok(&build, "Subtest C colocated_worker local build");

        assert_eq!(
            colocated_worker.cas_entry_file_count(),
            0,
            "co-located worker must be excluded so zero AssignJobs are dispatched to it"
        );
        assert_eq!(
            run_binary_stdout(&ws.path().join("target/release/colocated_app")).await,
            "656"
        );

        shutdown_daemon_and_wait(&env, &mut daemon_guard).await;
        colocated_worker.shutdown().await;
    }
}
