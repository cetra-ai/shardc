use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::action_key::{compute_action_key, compute_sharded_action_key};
use shardc::cas::{decode_inline_blob, decompress_chunk};
use shardc::client::cache::{CRATE_TIME_STORE_VERSION, CrateTimeEntry, PersistedCrateTimesV2};
use shardc::client::classify::{CrateTimeKind, crate_time_key};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, CANONICAL_PREFIX, ClusterStatus, DownloadBlobRequest,
    ExecuteEvent, ExecuteRequest, GetActionResultRequest, GetClusterStatusRequest, InlineBlob,
    InputFile, InputKind, JobExecutionError, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    OutputFile, PROTOCOL_VERSION, ShardCompileError, ShardRole, ToolchainInfo, WorkerHeartbeat,
    WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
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
];

const SIX_SUBMODULE_LIB_SRC: &str = r#"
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

const FOUR_SUBMODULE_LIB_SRC: &str = r#"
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

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
}
"#;

fn find_nightly_with_rustc_dev() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        is_nightly_release(&tc.info.rustc_release)
            && sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
    })
}

static SHARED_PLUGIN: OnceCell<(PathBuf, PathBuf)> = OnceCell::const_new();

async fn get_or_build_shared_plugin(tc: &DiscoveredToolchain) -> PathBuf {
    let (_, plugin_path) = SHARED_PLUGIN
        .get_or_init(|| async {
            let tc = tc.clone();
            tokio::task::spawn_blocking(move || {
                let cache_dir = std::env::temp_dir().join(format!(
                    "shardc-m5a2-plugin-{}",
                    std::process::id()
                ));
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

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    cas_client: CasServiceClient<Channel>,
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
        let cas_client = CasServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_url,
            channel,
            exec_client,
            cas_client,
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
        let ready = loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.host_triple == tc.info.host_triple
                        && info.cgu_sharding_supported
                })
            {
                break w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} to advertise cgu_sharding_supported=true; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        // Wait briefly for the worker's immediate post-registration Heartbeat so rtt_ms
        // has settled before callers calibrate mock workers against real_eff.
        if ready.rtt_ms == 0.0 {
            let rtt_deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < rtt_deadline {
                let st = self.status().await;
                if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                    && w.rtt_ms > 0.0
                {
                    return w.clone();
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let st = self.status().await;
            if let Some(w) = st.workers.into_iter().find(|w| w.worker_id == worker_id) {
                return w;
            }
        }
        ready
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
    async fn spawn_and_wait_sharding_ready(
        coord: &mut TestCoordinator,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
        prebuilt_plugin: &Path,
    ) -> (Self, shardc::proto::WorkerSummary) {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord.coord_url.clone();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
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

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        let handle = Self {
            _worker_dir: worker_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        };
        let summary = coord
            .wait_for_worker_cgu_sharding_ready(worker_id, tc)
            .await;
        (handle, summary)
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

fn make_nightly_rlib_request(
    coord: &TestCoordinator,
    tc: &DiscoveredToolchain,
    src: &[u8],
    args: &[&str],
    allow_cgu_sharding: bool,
) -> ExecuteRequest {
    let digest = coord
        .state
        .cas
        .put_bytes(None, false, src, Duration::from_secs(60))
        .unwrap();
    let mut normalized_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    normalized_args.push("--out-dir".to_string());
    normalized_args.push(format!("{CANONICAL_PREFIX}/emit"));
    normalized_args.push(format!("{CANONICAL_PREFIX}/src/lib.rs"));

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.info.rustc_release.clone(),
        rustc_commit_hash: tc.info.commit_hash.clone(),
        rustc_commit_date: tc.info.commit_date.clone(),
        host_triple: tc.info.host_triple.clone(),
        target_triple: tc.info.host_triple.clone(),
        llvm_version: tc.info.llvm_version.clone(),
        normalized_args,
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        }],
        no_cache: false,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: tc.rustup_toolchain_name.clone(),
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding,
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

struct CollectedExecuteEvents {
    accepted: Vec<(String, bool)>, // (job_id, is_sharded)
    result: ActionResult,
    inline_blobs: Vec<InlineBlob>,
    was_sharded: bool,
}

async fn recv_execute_completion(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> CollectedExecuteEvents {
    let mut accepted = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(id)) => {
                accepted.push((id, ev.is_sharded));
            }
            Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(execute_event::Event::Completed(result)) => {
                return CollectedExecuteEvents {
                    accepted,
                    result,
                    inline_blobs: ev.inline_blobs,
                    was_sharded: ev.was_sharded,
                };
            }
            Some(other) => {
                panic!("unexpected terminal ExecuteEvent: {other:?}");
            }
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn fetch_output_bytes(
    cas: &mut CasServiceClient<Channel>,
    inline_blobs: &[InlineBlob],
    output: &OutputFile,
) -> Vec<u8> {
    if let Some(blob) = inline_blobs.iter().find(|b| b.digest == output.digest) {
        let (digest, raw) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_FILE_BYTES)
            .expect("decoding inline output blob failed");
        assert_eq!(digest, output.digest);
        return raw;
    }

    let mut dl = cas
        .download_blob(DownloadBlobRequest {
            digest: output.digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .expect("CAS download_blob failed")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = dl.message().await.expect("CAS chunk stream failed") {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .expect("decompress_chunk failed");
        out.extend_from_slice(&raw);
    }
    assert_eq!(
        blake3::hash(&out).to_hex().to_string(),
        output.digest,
        "downloaded CAS blob digest mismatch"
    );
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5a2_three_worker_sharded_rlib_and_two_key_action_cache() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_m5a2_three_worker_sharded_rlib_and_two_key_action_cache: no nightly toolchain with rustc-dev found"
        );
        return;
    };
    eprintln!(
        "running e2e_m5a2_three_worker_sharded_rlib_and_two_key_action_cache on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.enable_bitcode_sharding = false;
    })
    .await;

    // Start 3 real workers sequentially so startup CPU contention never skews measure_cpu_speed_score().
    let (w1, s1) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w1", 2, &tc, &plugin).await;
    let (w2, s2) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w2", 2, &tc, &plugin).await;
    let (w3, s3) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w3", 2, &tc, &plugin).await;
    eprintln!(
        "3 workers registered: w1={:.2}, w2={:.2}, w3={:.2}",
        s1.speed_score, s2.speed_score, s3.speed_score
    );

    let req = make_nightly_rlib_request(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_m5a2",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=6",
            "-C",
            "embed-bitcode=no",
        ],
        true,
    );

    let k_normal = compute_action_key(&req);
    let k_sharded = compute_sharded_action_key(&req)
        .expect("nightly opt-level=3 without explicit -C lto must produce K_sharded_lto_off");
    assert_ne!(k_normal, k_sharded);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req.clone()).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(90)).await;

    assert_eq!(ev.accepted.len(), 1, "expected single accepted event");
    assert!(
        ev.accepted[0].1,
        "expected AcceptedJobId.is_sharded == true, got {:?}",
        ev.accepted
    );
    assert!(ev.was_sharded, "expected Completed.was_sharded == true");
    assert_eq!(
        ev.result.exit_code,
        0,
        "sharded rlib compile failed:\n{}",
        String::from_utf8_lossy(&ev.result.stderr)
    );

    let rlib_out = ev
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_m5a2.rlib")
        .expect("missing libmylib_m5a2.rlib in sharded outputs");
    let rmeta_out = ev
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_m5a2.rmeta")
        .expect("missing libmylib_m5a2.rmeta in sharded outputs");

    let rlib_bytes = fetch_output_bytes(&mut coord.cas_client, &ev.inline_blobs, rlib_out).await;
    let rmeta_bytes = fetch_output_bytes(&mut coord.cas_client, &ev.inline_blobs, rmeta_out).await;

    let out_dir = TempDir::new().unwrap();
    let rlib_path = out_dir.path().join("libmylib_m5a2.rlib");
    let rmeta_path = out_dir.path().join("libmylib_m5a2.rmeta");
    fs::write(&rlib_path, &rlib_bytes).unwrap();
    fs::write(&rmeta_path, &rmeta_bytes).unwrap();

    // Downstream consumer compiled with STOCK nightly rustc (no -Z codegen-backend).
    let consumer_src = out_dir.path().join("consumer.rs");
    write_file(
        &consumer_src,
        "fn main() {\n    let v = mylib_m5a2::compute(5);\n    assert_eq!(v, 656);\n    println!(\"{v}\");\n}\n",
    );

    let meta_dir = out_dir.path().join("meta_check");
    fs::create_dir_all(&meta_dir).unwrap();
    let meta_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021", "--emit=metadata", "--crate-name", "consumer_meta"])
        .arg("--extern")
        .arg(format!("mylib_m5a2={}", rmeta_path.display()))
        .arg("--out-dir")
        .arg(&meta_dir)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert_output_ok(&meta_out, "stock nightly rustc metadata check against sharded .rmeta");

    let consumer_bin = out_dir.path().join("consumer_bin");
    let link_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021", "--crate-name", "consumer_bin"])
        .arg("--extern")
        .arg(format!("mylib_m5a2={}", rlib_path.display()))
        .arg("-o")
        .arg(&consumer_bin)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "stock nightly rustc link against sharded .rlib");
    assert_eq!(run_binary_stdout(&consumer_bin).await, "656");

    // Two-Key Action Cache isolation assertions:
    let ac_normal_miss = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !ac_normal_miss.hit,
        "sharded opt-level=3 build must NOT write K_normal"
    );

    let ac_secondary_hit = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal.clone(),
            secondary_action_key: Some(k_sharded.clone()),
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_secondary_hit.hit,
        "sharded opt-level=3 build must hit on secondary_action_key (K_sharded_lto_off)"
    );

    // Repeat Execute with allow_cgu_sharding = false -> unsharded, populates K_normal.
    let mut unsharded_req = req.clone();
    unsharded_req.allow_cgu_sharding = false;
    assert_eq!(compute_action_key(&unsharded_req), k_normal);

    let mut unsharded_stream = exec.execute(unsharded_req).await.unwrap().into_inner();
    let unsharded_ev = recv_execute_completion(&mut unsharded_stream, Duration::from_secs(60)).await;
    assert_eq!(unsharded_ev.accepted.len(), 1);
    assert!(
        !unsharded_ev.accepted[0].1,
        "expected unsharded AcceptedJobId.is_sharded == false"
    );
    assert!(
        !unsharded_ev.was_sharded,
        "expected unsharded Completed.was_sharded == false"
    );
    assert_eq!(unsharded_ev.result.exit_code, 0);

    let ac_normal_hit = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_normal_hit.hit,
        "unsharded build must populate K_normal"
    );

    w1.shutdown().await;
    w2.shutdown().await;
    w3.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5a2_opt_level_zero_sharded_rlib_writes_k_normal_directly() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_m5a2_opt_level_zero_sharded_rlib_writes_k_normal_directly: no nightly toolchain with rustc-dev found"
        );
        return;
    };
    eprintln!(
        "running e2e_m5a2_opt_level_zero_sharded_rlib_writes_k_normal_directly on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.enable_bitcode_sharding = false;
    })
    .await;

    let (w1, _) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w1", 2, &tc, &plugin).await;
    let (w2, _) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w2", 2, &tc, &plugin).await;

    let req = make_nightly_rlib_request(
        &coord,
        &tc,
        FOUR_SUBMODULE_LIB_SRC.as_bytes(),
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_opt0_m5a2",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=0",
            "-C",
            "codegen-units=4",
        ],
        true,
    );

    let k_normal = compute_action_key(&req);
    assert_eq!(
        compute_sharded_action_key(&req),
        None,
        "opt-level=0 must not produce a separate K_sharded_lto_off"
    );

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(60)).await;

    assert_eq!(ev.accepted.len(), 1);
    assert!(ev.accepted[0].1, "expected is_sharded == true for opt-level=0");
    assert!(ev.was_sharded, "expected was_sharded == true for opt-level=0");
    assert_eq!(
        ev.result.exit_code,
        0,
        "opt-level=0 sharded rlib failed:\n{}",
        String::from_utf8_lossy(&ev.result.stderr)
    );

    let rlib_out = ev
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_opt0_m5a2.rlib")
        .expect("missing libmylib_opt0_m5a2.rlib");
    let rlib_bytes = fetch_output_bytes(&mut coord.cas_client, &ev.inline_blobs, rlib_out).await;
    let out_dir = TempDir::new().unwrap();
    let rlib_path = out_dir.path().join("libmylib_opt0_m5a2.rlib");
    fs::write(&rlib_path, &rlib_bytes).unwrap();
    let consumer_src = out_dir.path().join("consumer.rs");
    write_file(
        &consumer_src,
        "fn main() {\n    println!(\"{}\", mylib_opt0_m5a2::compute(5));\n}\n",
    );
    let consumer_bin = out_dir.path().join("consumer");
    let link_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021"])
        .arg("--extern")
        .arg(format!("mylib_opt0_m5a2={}", rlib_path.display()))
        .arg("-o")
        .arg(&consumer_bin)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "link against opt-level=0 sharded rlib");
    assert_eq!(run_binary_stdout(&consumer_bin).await, "264");

    let ac_hit = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_hit.hit,
        "opt-level=0 sharded build must write K_normal directly"
    );

    w1.shutdown().await;
    w2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5a2_shard_worker_failure_falls_back_cleanly_to_unsharded() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_m5a2_shard_worker_failure_falls_back_cleanly_to_unsharded: no nightly toolchain with rustc-dev found"
        );
        return;
    };
    eprintln!(
        "running e2e_m5a2_shard_worker_failure_falls_back_cleanly_to_unsharded on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.enable_bitcode_sharding = false;
    })
    .await;

    let (real_worker, real_summary) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "real-w0", 2, &tc, &plugin)
            .await;
    let real_eff = real_summary.speed_score / (1.0 + real_summary.rtt_ms / 100.0);
    let mock_speed = real_eff * 0.85;
    let advertised_nightly_tc = real_summary
        .toolchains
        .iter()
        .find(|info| {
            info.commit_hash == tc.info.commit_hash
                && info.host_triple == tc.info.host_triple
                && info.cgu_sharding_supported
        })
        .expect("real worker must advertise cgu_sharding_supported nightly toolchain")
        .clone();

    let mock_assign_count = Arc::new(AtomicUsize::new(0));
    let mock_assign_count_c = Arc::clone(&mock_assign_count);
    let mock_worker = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-w1-fail",
        1,
        1,
        mock_speed,
        vec![advertised_nightly_tc],
        move |assign, out_tx| {
            mock_assign_count_c.fetch_add(1, Ordering::SeqCst);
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
                            reason: "simulated shard disconnect".to_string(),
                        })),
                    })
                    .await;
            });
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let req = make_nightly_rlib_request(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_fallback_m5a2",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=6",
            "-C",
            "embed-bitcode=no",
        ],
        true,
    );
    let k_normal = compute_action_key(&req);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(60)).await;

    assert_eq!(
        mock_assign_count.load(Ordering::SeqCst),
        1,
        "failed mock worker must be excluded on unsharded retry"
    );
    assert_eq!(
        ev.accepted.len(),
        2,
        "expected sharded attempt + 1 unsharded fallback AcceptedJobId, got {:?}",
        ev.accepted
    );
    assert!(ev.accepted[0].1, "first AcceptedJobId must be is_sharded == true");
    assert!(
        !ev.accepted[1].1,
        "fallback AcceptedJobId must be is_sharded == false"
    );
    assert!(
        !ev.was_sharded,
        "unsharded fallback must report was_sharded == false"
    );
    assert_eq!(
        ev.result.exit_code,
        0,
        "unsharded fallback failed:\n{}",
        String::from_utf8_lossy(&ev.result.stderr)
    );
    assert!(
        ev.result
            .outputs
            .iter()
            .any(|o| o.rel_path == "libmylib_fallback_m5a2.rlib"),
        "missing libmylib_fallback_m5a2.rlib after fallback"
    );

    let ac_hit = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_hit.hit,
        "unsharded fallback build must write K_normal"
    );

    mock_worker.shutdown().await;
    real_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5a2_shard_compile_error_fast_fails_without_unsharded_retry() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_m5a2_shard_compile_error_fast_fails_without_unsharded_retry: no nightly toolchain with rustc-dev found"
        );
        return;
    };
    eprintln!(
        "running e2e_m5a2_shard_compile_error_fast_fails_without_unsharded_retry on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.enable_bitcode_sharding = false;
    })
    .await;

    let (real_worker, real_summary) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "real-w0", 2, &tc, &plugin)
            .await;
    let real_eff = real_summary.speed_score / (1.0 + real_summary.rtt_ms / 100.0);
    let mock_speed = real_eff * 0.85;
    let advertised_nightly_tc = real_summary
        .toolchains
        .iter()
        .find(|info| {
            info.commit_hash == tc.info.commit_hash
                && info.host_triple == tc.info.host_triple
                && info.cgu_sharding_supported
        })
        .expect("real worker must advertise cgu_sharding_supported nightly toolchain")
        .clone();

    let mock_assign_count = Arc::new(AtomicUsize::new(0));
    let mock_assign_count_c = Arc::clone(&mock_assign_count);
    let mock_worker = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-w1-compile-err",
        1,
        1,
        mock_speed,
        vec![advertised_nightly_tc],
        move |assign, out_tx| {
            mock_assign_count_c.fetch_add(1, Ordering::SeqCst);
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
                                stderr: b"error: simulated post-mono error\n".to_vec(),
                            },
                        )),
                    })
                    .await;
            });
        },
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let req = make_nightly_rlib_request(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_fastfail_m5a2",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=6",
            "-C",
            "embed-bitcode=no",
        ],
        true,
    );
    let k_normal = compute_action_key(&req);
    let k_sharded = compute_sharded_action_key(&req);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(30)).await;

    assert_eq!(
        mock_assign_count.load(Ordering::SeqCst),
        1,
        "ShardCompileError must NOT trigger any retry"
    );
    assert_eq!(
        ev.accepted.len(),
        1,
        "expected only 1 AcceptedJobId (no unsharded retry), got {:?}",
        ev.accepted
    );
    assert!(ev.accepted[0].1);
    assert!(ev.was_sharded);
    assert_eq!(ev.result.exit_code, 1);
    let stderr = String::from_utf8_lossy(&ev.result.stderr);
    assert!(
        stderr.contains("simulated post-mono error"),
        "expected ShardCompileError stderr in result, got:\n{stderr}"
    );

    // Ensure W_0 was cancelled cleanly and no active jobs linger.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = coord.status().await;
        if st.total_active_jobs == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for cancelled W_0 active_jobs to drop to 0: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let ac = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: k_sharded,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!ac.hit, "failed compilation must not populate Action Cache");

    mock_worker.shutdown().await;
    real_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_m5a2_cargo_nightly_release_workspace_sharded_build_and_crate_times() {
    let Some(tc) = find_nightly_with_rustc_dev() else {
        eprintln!(
            "skipping e2e_m5a2_cargo_nightly_release_workspace_sharded_build_and_crate_times: no nightly toolchain with rustc-dev found"
        );
        return;
    };
    let nightly_toolchain = tc
        .rustup_toolchain_name
        .as_deref()
        .expect("discovered nightly toolchain must have rustup_toolchain_name");
    eprintln!(
        "running e2e_m5a2_cargo_nightly_release_workspace_sharded_build_and_crate_times on {nightly_toolchain} ({})",
        tc.info.host_triple
    );

    let plugin = get_or_build_shared_plugin(&tc).await;
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 2000;
        cfg.coordinator.cgu_max_shards = 4;
        cfg.coordinator.queue_wait_ms = 10_000;
        cfg.coordinator.enable_bitcode_sharding = false;
    })
    .await;

    let (w1, _) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w-cargo-1", 2, &tc, &plugin)
            .await;
    let (w2, _) =
        RealWorkerHandle::spawn_and_wait_sharding_ready(&mut coord, "w-cargo-2", 2, &tc, &plugin)
            .await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"heavy_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("heavy_lib/Cargo.toml"),
        "[package]\nname = \"heavy_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.path().join("heavy_lib/src/lib.rs"), SIX_SUBMODULE_LIB_SRC);
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nheavy_lib = { path = \"../heavy_lib\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", heavy_lib::compute(5));\n}\n",
    );

    // Pre-seed crate_times.json with heavy_lib = 4500ms (>= 2000ms threshold).
    let crate_times_path = env.client_data_dir.join("client").join("crate_times.json");
    fs::create_dir_all(crate_times_path.parent().unwrap()).unwrap();
    let heavy_key = crate_time_key(
        "heavy_lib",
        CrateTimeKind::Lib,
        "3",
        &tc.info.host_triple,
        false,
    );
    let mut seed = BTreeMap::new();
    seed.insert(
        heavy_key.clone(),
        CrateTimeEntry {
            unit_ewma_ms: 100_000.0,
            samples: 1,
            last_updated_unix_secs: now_unix_secs(),
        },
    );
    let seed_doc = PersistedCrateTimesV2 {
        version: CRATE_TIME_STORE_VERSION,
        entries: seed,
    };
    fs::write(&crate_times_path, serde_json::to_vec(&seed_doc).unwrap()).unwrap();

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

    let build1 = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build1, "first nightly sharded cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "656");

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 1,
        "expected action_cache_entries >= 1 after sharded cargo build, got {} (status={st1:?})\nbuild1 stderr:\n{}",
        st1.action_cache_entries,
        String::from_utf8_lossy(&build1.stderr),
    );

    // Clean rebuild with SHARDC_CGU_SHARDING=1 -> must hit K_sharded_lto_off.
    let clean1 = env
        .shardc_command(ws.path(), &["cargo", "clean"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean1, "first cargo clean");
    assert!(!app_bin.exists());

    let build2 = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build2, "second nightly sharded cargo build --release");
    assert_eq!(run_binary_stdout(&app_bin).await, "656");

    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits > st1.action_cache_hits,
        "expected action_cache_hits to increment on clean sharded rebuild (before={}, after={})",
        st1.action_cache_hits,
        st2.action_cache_hits
    );

    // Shut down daemon and await daemon process exit BEFORE checking crate_times.json
    // and BEFORE running the unsharded rebuild.
    env.shutdown_daemon().await;
    if let Some(mut child) = daemon_guard.0.take() {
        let exit_status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("timed out waiting for daemon exit after shutdown")
            .expect("waiting on daemon process failed");
        assert!(
            exit_status.success(),
            "daemon exited with non-zero status: {exit_status:?}"
        );
    }

    let persisted: PersistedCrateTimesV2 =
        serde_json::from_slice(&fs::read(&crate_times_path).unwrap()).unwrap();
    assert_eq!(persisted.version, CRATE_TIME_STORE_VERSION);
    let entry = persisted
        .entries
        .get(&heavy_key)
        .unwrap_or_else(|| panic!("missing {heavy_key} in crate_times.json: {persisted:?}"));
    assert_eq!(
        entry.unit_ewma_ms, 100_000.0,
        "sharded completion must NOT overwrite pre-seeded CrateTimeStore baseline"
    );
    assert_eq!(
        entry.samples, 1,
        "sharded completion must NOT increment CrateTimeStore samples"
    );

    // Final clean rebuild with SHARDC_CGU_SHARDING=0 -> must miss K_normal!
    let clean2 = env
        .shardc_command(ws.path(), &["cargo", "clean"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean2, "second cargo clean");
    assert!(!app_bin.exists());

    let build3 = env
        .shardc_command(ws.path(), &["cargo", "build", "--release"])
        .env("RUSTUP_TOOLCHAIN", nightly_toolchain)
        .env("SHARDC_CGU_SHARDING", "0")
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_HEDGE_DELAY_MS", "500")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build3, "unsharded nightly cargo build --release");
    assert_eq!(run_binary_stdout(&app_bin).await, "656");

    let st3 = coord.status().await;
    assert!(
        st3.action_cache_misses > st2.action_cache_misses,
        "expected unsharded rebuild with SHARDC_CGU_SHARDING=0 to miss K_normal (before={}, after={})",
        st2.action_cache_misses,
        st3.action_cache_misses
    );

    env.shutdown_daemon().await;
    w1.shutdown().await;
    w2.shutdown().await;
}
