use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::action_key::{compute_action_key, compute_bitcode_sharded_action_key};
use shardc::cas::{
    CasBlobKey, decode_inline_blob, decompress_chunk, encode_blob_chunks,
};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    ActionResult, AssignJob, BatchDownloadBlobEvent, BatchDownloadBlobsRequest,
    BatchUploadBlobsResponse, BitcodeCguDone, BitcodeCguTask, BlobChunk, CANONICAL_PREFIX,
    ClusterStatus, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GetActionResultRequest, GetClusterStatusRequest, GlibcVersion,
    InlineBlob, InputFile, InputKind, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    OutputFile, PROTOCOL_VERSION, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, ToolchainInfo, UploadBlobLiveAck,
    UploadBlobResponse, WorkerHeartbeat, WorkerRegister, WorkerSummary, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::worker::bitcode::{
    BitcodeCodeGenSpec, compile_bc_to_obj, compress_bitcode_inline, decompress_bitcode_inline,
    extract_rlib_member, is_llvm_bitcode_bytes, list_rlib_members, target_arch_from_triple,
};
use shardc::worker::codegen_plugin::is_nightly_release;
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};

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

fn find_stable_bitcode_toolchain() -> Option<DiscoveredToolchain> {
    let all = discover_toolchains();
    all.iter()
        .find(|tc| {
            !is_nightly_release(&tc.info.rustc_release)
                && !tc.info.rustc_release.contains("-beta")
                && tc.info.bitcode_sharding_supported
                && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
        })
        .cloned()
        .or_else(|| {
            all.into_iter().find(|tc| {
                tc.info.bitcode_sharding_supported
                    && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
            })
        })
}

fn opposite_triple_for(host_triple: &str) -> &'static str {
    if host_triple.starts_with("x86_64") {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}

fn make_opposite_arch_bitcode_toolchain(
    tc: &DiscoveredToolchain,
    opposite_triple: &str,
) -> ToolchainInfo {
    let host_arch = target_arch_from_triple(&tc.info.host_triple).to_string();
    let opp_arch = target_arch_from_triple(opposite_triple).to_string();
    let mut llvm_targets = tc.info.llvm_targets.clone();
    if !llvm_targets.iter().any(|t| t == &host_arch) {
        llvm_targets.push(host_arch);
    }
    if !llvm_targets.iter().any(|t| t == &opp_arch) {
        llvm_targets.push(opp_arch);
    }
    ToolchainInfo {
        rustc_release: tc.info.rustc_release.clone(),
        commit_hash: tc.info.commit_hash.clone(),
        commit_date: tc.info.commit_date.clone(),
        host_triple: opposite_triple.to_string(),
        llvm_version: tc.info.llvm_version.clone(),
        target_triples: vec![opposite_triple.to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: true,
        llvm_targets,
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

fn assert_rlib_has_no_bitcode_leaks(rlib_path: &Path) {
    let members = list_rlib_members(rlib_path)
        .unwrap_or_else(|e| panic!("list_rlib_members({}) failed: {e:#}", rlib_path.display()));
    let mut rcgu_count = 0usize;
    for member in &members {
        if member.ends_with(".rcgu.o") {
            rcgu_count += 1;
            let bytes = extract_rlib_member(rlib_path, member).unwrap_or_else(|e| {
                panic!(
                    "extract_rlib_member({}, {member}) failed: {e:#}",
                    rlib_path.display()
                )
            });
            assert!(
                !is_llvm_bitcode_bytes(&bytes),
                "bitcode leak detected in {} member {member}",
                rlib_path.display()
            );
        }
    }
    assert!(
        rcgu_count >= 1,
        "expected at least one *.rcgu.o member in {}, got {members:?}",
        rlib_path.display()
    );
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

    async fn wait_for_worker_bitcode_ready(
        &mut self,
        worker_id: &str,
        tc: &DiscoveredToolchain,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        let ready = loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.host_triple == tc.info.host_triple
                        && info.bitcode_sharding_supported
                })
            {
                break w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} to advertise bitcode_sharding_supported=true; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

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

    async fn wait_for_zero_active_jobs(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = self.status().await;
            if st.total_active_jobs == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for active jobs to drop to 0: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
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
    async fn spawn_and_wait_bitcode_ready(
        coord: &mut TestCoordinator,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
    ) -> (Self, WorkerSummary) {
        let coord_url = coord.coord_url.clone();
        Self::spawn_and_wait_bitcode_ready_at(
            coord,
            &coord_url,
            worker_id,
            max_concurrent_jobs,
            tc,
        )
        .await
    }

    async fn spawn_and_wait_bitcode_ready_at(
        coord: &mut TestCoordinator,
        coordinator_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
    ) -> (Self, WorkerSummary) {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coordinator_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = true;
        worker_cfg.worker.auto_install_toolchains = false;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        let handle = Self {
            _worker_dir: worker_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        };
        let summary = coord.wait_for_worker_bitcode_ready(worker_id, tc).await;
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
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        channel: Channel,
        worker_id: &str,
        cpu_cores: u32,
        max_concurrent_jobs: u32,
        speed_score: f64,
        glibc_version: Option<GlibcVersion>,
        toolchains: Vec<ToolchainInfo>,
        on_assign: impl FnMut(AssignJob, mpsc::Sender<WorkerToCoordinator>) -> bool + Send + 'static,
        on_bitcode_task: impl FnMut(BitcodeCguTask, mpsc::Sender<WorkerToCoordinator>) + Send + 'static,
    ) -> Self {
        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(128);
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
        let mut on_bitcode_task = on_bitcode_task;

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
                                    if !on_assign(assign, out_tx.clone()) {
                                        break;
                                    }
                                }
                                Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => {
                                    on_bitcode_task(task, out_tx.clone());
                                }
                                Some(coordinator_to_worker::Msg::Registered(_))
                                | Some(coordinator_to_worker::Msg::InstallToolchain(_))
                                | Some(coordinator_to_worker::Msg::CancelJob(_))
                                | Some(coordinator_to_worker::Msg::HeartbeatAck(_))
                                | Some(coordinator_to_worker::Msg::DeliverShardObjects(_))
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

async fn download_cas_bytes(cas: &mut CasServiceClient<Channel>, digest: &str) -> Vec<u8> {
    let mut dl = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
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
        digest,
        "downloaded CAS blob digest mismatch"
    );
    out
}

async fn upload_cas_bytes(cas: &mut CasServiceClient<Channel>, digest: &str, bytes: &[u8]) {
    let chunks = encode_blob_chunks(digest, bytes).expect("encode_blob_chunks failed");
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .expect("CAS upload_blob failed")
        .into_inner();
    assert_eq!(resp.digest, digest, "CAS upload_blob returned mismatched digest");
    assert_eq!(
        resp.committed_bytes,
        bytes.len() as u64,
        "CAS upload_blob returned mismatched committed_bytes"
    );
}

#[allow(clippy::too_many_arguments)]
async fn spawn_simulated_bitcode_worker(
    channel: Channel,
    worker_id: &str,
    cpu_cores: u32,
    max_concurrent_jobs: u32,
    speed_score: f64,
    toolchains: Vec<ToolchainInfo>,
    llvm_libs: Arc<HashMap<(String, String), PathBuf>>,
    task_count: Arc<AtomicUsize>,
    compiled_cgu_ids: Option<Arc<Mutex<Vec<String>>>>,
) -> MockWorkerHandle {
    let cas_template = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let worker_name = worker_id.to_string();

    MockWorkerHandle::connect(
        channel,
        worker_id,
        cpu_cores,
        max_concurrent_jobs,
        speed_score,
        None,
        toolchains,
        move |assign, _tx| {
            panic!("simulated opposite-arch bitcode worker {worker_name} unexpectedly received AssignJob: {assign:?}");
        },
        move |task, out_tx| {
            let llvm_libs = Arc::clone(&llvm_libs);
            let task_count = Arc::clone(&task_count);
            let compiled_cgu_ids = compiled_cgu_ids.clone();
            let mut cas = cas_template.clone();
            tokio::spawn(async move {
                let start = Instant::now();
                task_count.fetch_add(1, Ordering::SeqCst);
                if let Some(ids) = compiled_cgu_ids {
                    ids.lock().await.push(task.cgu_id.clone());
                }
                let llvm_lib_path = llvm_libs
                    .get(&(task.rustc_commit_hash.clone(), task.llvm_version.clone()))
                    .unwrap_or_else(|| {
                        panic!(
                            "missing llvm_lib_path for ({}, {})",
                            task.rustc_commit_hash, task.llvm_version
                        )
                    })
                    .clone();
                let spec = BitcodeCodeGenSpec::try_from_proto(
                    task.codegen_spec.as_ref().expect("missing codegen_spec"),
                )
                .expect("invalid BitcodeCodeGenSpecProto");
                let bc_bytes = if !task.bc_zstd_inline.is_empty() {
                    decompress_bitcode_inline(&task.bc_zstd_inline, task.bc_raw_size as usize)
                        .expect("decompress_bitcode_inline failed")
                } else {
                    download_cas_bytes(&mut cas, &task.bc_digest).await
                };
                assert_eq!(
                    blake3::hash(&bc_bytes).to_hex().to_string(),
                    task.bc_digest,
                    "bitcode input digest mismatch"
                );
                let obj_bytes = tokio::task::spawn_blocking(move || {
                    compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec)
                })
                .await
                .expect("compile_bc_to_obj task panicked")
                .expect("compile_bc_to_obj failed");

                let obj_raw_size = obj_bytes.len() as u64;
                let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
                let obj_zstd_inline = match compress_bitcode_inline(&obj_bytes)
                    .expect("compress_bitcode_inline failed")
                {
                    Some(zstd) => zstd,
                    None => {
                        upload_cas_bytes(&mut cas, &obj_digest, &obj_bytes).await;
                        Vec::new()
                    }
                };
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                            task_id: task.task_id,
                            parent_job_id: task.parent_job_id,
                            cgu_id: task.cgu_id,
                            ok: true,
                            error: String::new(),
                            obj_digest,
                            obj_raw_size,
                            obj_zstd_inline,
                            duration_ms: start.elapsed().as_millis() as u64,
                        })),
                    })
                    .await;
            });
        },
    )
    .await
}

fn make_rlib_request_with_inputs(
    coord: &TestCoordinator,
    tc: &DiscoveredToolchain,
    src: &[u8],
    extra_inputs: &[(&str, &[u8])],
    args: &[&str],
    allow_cgu_sharding: bool,
) -> ExecuteRequest {
    let src_digest = coord
        .state
        .cas
        .put_bytes(None, false, src, Duration::from_secs(60))
        .unwrap();
    let mut input_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: src_digest,
        symlink_target: String::new(),
    }];
    for (rel_path, bytes) in extra_inputs {
        let digest = coord
            .state
            .cas
            .put_bytes(None, false, bytes, Duration::from_secs(60))
            .unwrap();
        input_manifest.push(InputFile {
            canonical_path: (*rel_path).to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        });
    }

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
        input_manifest,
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
    accepted: Vec<(String, bool)>,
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
    download_cas_bytes(cas, &output.digest).await
}

#[derive(Default)]
struct ObservedBitcodeTraffic {
    shard0_workers: HashSet<String>,
    remote_cgu_workers: HashSet<String>,
    emits: Vec<(String, String, u64, bool)>, // (cgu_id, bc_digest, bc_raw_size, inline_empty)
    tasks: Vec<(String, bool)>,              // (cgu_id, bc_inline_empty)
    dones: Vec<(String, bool, String, u64, bool)>, // (cgu_id, ok, obj_digest, obj_raw_size, inline_empty)
    results: Vec<(String, bool, bool)>,            // (cgu_id, compile_locally, obj_inline_empty)
}

#[derive(Clone)]
struct ProxyForwarder {
    upstream: Channel,
    observed: Arc<Mutex<ObservedBitcodeTraffic>>,
}

impl ProxyForwarder {
    fn cas_client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(&self) -> WorkerServiceClient<Channel> {
        WorkerServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl CasService for ProxyForwarder {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        self.cas_client()
            .find_missing_blobs(request.into_inner())
            .await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let mut in_stream = request.into_inner();
        let (tx, rx) = mpsc::channel::<BlobChunk>(16);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = in_stream.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.cas_client()
            .upload_blob(ReceiverStream::new(rx))
            .await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        let mut in_stream = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel::<BlobChunk>(16);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = in_stream.message().await {
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut down_stream = self
            .cas_client()
            .upload_blob_live(ReceiverStream::new(up_rx))
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(ack)) => {
                        if down_tx.send(Ok(ack)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let mut down_stream = self
            .cas_client()
            .download_blob(request.into_inner())
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(chunk)) => {
                        if down_tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let mut in_stream = request.into_inner();
        let (tx, rx) = mpsc::channel::<BlobChunk>(16);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = in_stream.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.cas_client()
            .batch_upload_blobs(ReceiverStream::new(rx))
            .await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let mut down_stream = self
            .cas_client()
            .batch_download_blobs(request.into_inner())
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(16);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(ev)) => {
                        if down_tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
    }

    async fn renew_session_lease(
        &self,
        request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        self.cas_client()
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.cas_client()
            .release_session_lease(request.into_inner())
            .await
    }

    async fn get_presigned_download_urls(
        &self,
        _request: Request<shardc::proto::GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<shardc::proto::GetPresignedDownloadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: Request<shardc::proto::RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<shardc::proto::RequestPresignedUploadUrlsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: Request<shardc::proto::ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<shardc::proto::ConfirmPresignedUploadsResponse>, Status> {
        Err(Status::unimplemented("presigned S3 CAS RPC not implemented"))
    }
}

#[tonic::async_trait]
impl WorkerService for ProxyForwarder {
    type WorkerSessionStream = ReceiverStream<Result<shardc::proto::CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let mut in_stream = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        let observed_up = Arc::clone(&self.observed);
        let session_worker_id = Arc::new(Mutex::new(String::new()));
        let session_worker_id_up = Arc::clone(&session_worker_id);

        tokio::spawn(async move {
            while let Ok(Some(msg)) = in_stream.message().await {
                match &msg.msg {
                    Some(worker_to_coordinator::Msg::Register(reg)) => {
                        *session_worker_id_up.lock().await = reg.worker_id.clone();
                    }
                    Some(worker_to_coordinator::Msg::BitcodeCguEmit(emit)) => {
                        let wid = session_worker_id_up.lock().await.clone();
                        let mut obs = observed_up.lock().await;
                        if !wid.is_empty() {
                            obs.shard0_workers.insert(wid);
                        }
                        obs.emits.push((
                            emit.cgu_id.clone(),
                            emit.bc_digest.clone(),
                            emit.bc_raw_size,
                            emit.bc_zstd_inline.is_empty(),
                        ));
                    }
                    Some(worker_to_coordinator::Msg::BitcodeCguDone(done)) => {
                        let wid = session_worker_id_up.lock().await.clone();
                        let mut obs = observed_up.lock().await;
                        if !wid.is_empty() {
                            obs.remote_cgu_workers.insert(wid);
                        }
                        obs.dones.push((
                            done.cgu_id.clone(),
                            done.ok,
                            done.obj_digest.clone(),
                            done.obj_raw_size,
                            done.obj_zstd_inline.is_empty(),
                        ));
                    }
                    _ => {}
                }
                if up_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut down_stream = self
            .worker_client()
            .worker_session(ReceiverStream::new(up_rx))
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(64);
        let observed_down = Arc::clone(&self.observed);
        tokio::spawn(async move {
            loop {
                match down_stream.message().await {
                    Ok(Some(msg)) => {
                        match &msg.msg {
                            Some(coordinator_to_worker::Msg::BitcodeCguTask(task)) => {
                                observed_down
                                    .lock()
                                    .await
                                    .tasks
                                    .push((task.cgu_id.clone(), task.bc_zstd_inline.is_empty()));
                            }
                            Some(coordinator_to_worker::Msg::BitcodeCguResult(res)) => {
                                observed_down.lock().await.results.push((
                                    res.cgu_id.clone(),
                                    res.compile_locally,
                                    res.obj_zstd_inline.is_empty(),
                                ));
                            }
                            _ => {}
                        }
                        if down_tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = down_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(down_rx)))
    }
    async fn request_binary_delta_upload_url(
        &self,
        _request: tonic::Request<shardc::proto::RequestBinaryDeltaUploadUrlRequest>,
    ) -> Result<tonic::Response<shardc::proto::RequestBinaryDeltaUploadUrlResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "binary delta upload url not yet wired",
        ))
    }
}

struct TestWorkerCasProxy {
    url: String,
    observed: Arc<Mutex<ObservedBitcodeTraffic>>,
    task: JoinHandle<()>,
}

impl Drop for TestWorkerCasProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestWorkerCasProxy {
    async fn start(upstream: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let observed = Arc::new(Mutex::new(ObservedBitcodeTraffic::default()));
        let forwarder = ProxyForwarder {
            upstream,
            observed: Arc::clone(&observed),
        };
        let cas_svc = CasServiceServer::new(forwarder.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let worker_svc = WorkerServiceServer::new(forwarder)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(cas_svc)
                .add_service(worker_svc)
                .serve_with_incoming(incoming)
                .await;
        });
        Self {
            url,
            observed,
            task,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_cross_arch_stable_rlib_sharding_and_bitcode_action_cache() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_cross_arch_stable_rlib_sharding_and_bitcode_action_cache: no bitcode-capable toolchain found"
        );
        return;
    };
    eprintln!(
        "running m7e1_e2e_cross_arch_stable_rlib_sharding_and_bitcode_action_cache on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;

    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "real-host-s0", 2, &tc).await;

    let opposite_triple = opposite_triple_for(&tc.info.host_triple);
    let opp_tc = make_opposite_arch_bitcode_toolchain(&tc, opposite_triple);
    let mut llvm_libs = HashMap::new();
    llvm_libs.insert(
        (tc.info.commit_hash.clone(), tc.info.llvm_version.clone()),
        tc.llvm_lib_path.clone().unwrap(),
    );
    let cross_arch_tasks = Arc::new(AtomicUsize::new(0));
    let opp_worker = spawn_simulated_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        8,
        8,
        20.0,
        vec![opp_tc],
        Arc::new(llvm_libs),
        Arc::clone(&cross_arch_tasks),
        None,
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let req = make_rlib_request_with_inputs(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=4",
        ],
        true,
    );

    let k_normal = compute_action_key(&req);
    let k_bitcode = compute_bitcode_sharded_action_key(&req)
        .expect("opt-level=2 rlib must produce tertiary bitcode_action_key");
    assert_ne!(k_normal, k_bitcode);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req.clone()).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(90)).await;

    assert_eq!(ev.accepted.len(), 1);
    assert!(ev.accepted[0].1, "expected AcceptedJobId.is_sharded == true");
    assert!(ev.was_sharded, "expected Completed.was_sharded == true");
    assert_eq!(
        ev.result.exit_code,
        0,
        "bitcode-sharded rlib compile failed:\n{}",
        String::from_utf8_lossy(&ev.result.stderr)
    );
    assert!(
        cross_arch_tasks.load(Ordering::SeqCst) >= 1,
        "expected simulated cross-arch worker to compile >= 1 CGU"
    );

    let rlib_out = ev
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_m7e1.rlib")
        .expect("missing libmylib_m7e1.rlib");
    let rlib_bytes = fetch_output_bytes(&mut coord.cas_client, &ev.inline_blobs, rlib_out).await;

    let out_dir = TempDir::new().unwrap();
    let rlib_path = out_dir.path().join("libmylib_m7e1.rlib");
    fs::write(&rlib_path, &rlib_bytes).unwrap();
    assert_rlib_has_no_bitcode_leaks(&rlib_path);

    let consumer_src = out_dir.path().join("consumer.rs");
    write_file(
        &consumer_src,
        "fn main() {\n    let v = mylib_m7e1::compute(5);\n    assert_eq!(v, 656);\n    println!(\"{v}\");\n}\n",
    );

    for lto_mode in ["no", "thin", "fat"] {
        let bin_path = out_dir.path().join(format!("consumer_{lto_mode}"));
        let link_out = Command::new(&tc.rustc_bin)
            .args(["--edition", "2021", "-C", &format!("lto={lto_mode}")])
            .arg("--extern")
            .arg(format!("mylib_m7e1={}", rlib_path.display()))
            .arg("-o")
            .arg(&bin_path)
            .arg(&consumer_src)
            .output()
            .await
            .unwrap();
        assert_output_ok(&link_out, &format!("downstream link with -C lto={lto_mode}"));
        assert_eq!(run_binary_stdout(&bin_path).await, "656");
    }

    // Tertiary Action Cache isolation assertions:
    let ac_primary_only = exec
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
        !ac_primary_only.hit,
        "bitcode-sharded build must NOT populate primary action_key"
    );

    let ac_bitcode = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: Some(k_bitcode),
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_bitcode.hit,
        "bitcode-sharded build must hit under tertiary bitcode_action_key"
    );

    let tasks_before_hit = cross_arch_tasks.load(Ordering::SeqCst);
    let mut hit_stream = exec.execute(req).await.unwrap().into_inner();
    let hit_ev = recv_execute_completion(&mut hit_stream, Duration::from_secs(30)).await;
    assert!(
        hit_ev.accepted.is_empty(),
        "AC hit must not dispatch any worker job"
    );
    assert_eq!(hit_ev.result.exit_code, 0);
    assert_eq!(
        cross_arch_tasks.load(Ordering::SeqCst),
        tasks_before_hit,
        "AC hit must not execute any remote CGUs"
    );

    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_remote_cgu_failure_retries_then_falls_back_locally_on_shard0() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_remote_cgu_failure_retries_then_falls_back_locally_on_shard0: no bitcode-capable toolchain found"
        );
        return;
    };

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;

    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "real-host-s0", 2, &tc).await;

    let opposite_triple = opposite_triple_for(&tc.info.host_triple);
    let opp_tc = make_opposite_arch_bitcode_toolchain(&tc, opposite_triple);
    let mut llvm_libs = HashMap::new();
    llvm_libs.insert(
        (tc.info.commit_hash.clone(), tc.info.llvm_version.clone()),
        tc.llvm_lib_path.clone().unwrap(),
    );
    let llvm_libs = Arc::new(llvm_libs);

    // Part A: Failing opposite-arch worker has much higher speed_score AND cpu_cores/max_concurrent_jobs >= num_cgus
    // so attempt 0 deterministically routes to it before retrying on healthy_opp.
    let fail_count = Arc::new(AtomicUsize::new(0));
    let fail_count_c = Arc::clone(&fail_count);
    let failing_opp = MockWorkerHandle::connect(
        coord.channel.clone(),
        "sim-opp-fail",
        16,
        16,
        1000.0,
        None,
        vec![opp_tc.clone()],
        |assign, _| {
            panic!("failing opposite-arch worker unexpectedly received AssignJob: {assign:?}");
        },
        move |task, out_tx| {
            fail_count_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = out_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                            task_id: task.task_id,
                            parent_job_id: task.parent_job_id,
                            cgu_id: task.cgu_id,
                            ok: false,
                            error: "simulated cross-arch CGU failure".to_string(),
                            obj_digest: String::new(),
                            obj_raw_size: 0,
                            obj_zstd_inline: Vec::new(),
                            duration_ms: 1,
                        })),
                    })
                    .await;
            });
        },
    )
    .await;

    let ok_count = Arc::new(AtomicUsize::new(0));
    let healthy_opp = spawn_simulated_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-ok",
        16,
        16,
        1.0,
        vec![opp_tc],
        llvm_libs,
        Arc::clone(&ok_count),
        None,
    )
    .await;
    coord.wait_for_worker_count(3).await;

    let req_a = make_rlib_request_with_inputs(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_retry_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=4",
        ],
        true,
    );

    let mut exec = coord.exec_client.clone();
    let mut stream_a = exec.execute(req_a).await.unwrap().into_inner();
    let ev_a = recv_execute_completion(&mut stream_a, Duration::from_secs(90)).await;
    assert_eq!(ev_a.accepted.len(), 1);
    assert!(ev_a.accepted[0].1);
    assert!(ev_a.was_sharded);
    assert_eq!(
        ev_a.result.exit_code,
        0,
        "Part A retry build failed:\n{}",
        String::from_utf8_lossy(&ev_a.result.stderr)
    );
    assert!(
        fail_count.load(Ordering::SeqCst) >= 1,
        "expected failing worker to receive attempt 0"
    );
    assert!(
        ok_count.load(Ordering::SeqCst) >= 1,
        "expected healthy worker to receive retry attempt 1"
    );
    let rlib_a_out = ev_a
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_retry_m7e1.rlib")
        .expect("missing libmylib_retry_m7e1.rlib");
    let rlib_a_bytes = fetch_output_bytes(&mut coord.cas_client, &ev_a.inline_blobs, rlib_a_out).await;
    let out_dir = TempDir::new().unwrap();
    let rlib_a_path = out_dir.path().join("libmylib_retry_m7e1.rlib");
    fs::write(&rlib_a_path, &rlib_a_bytes).unwrap();
    assert_rlib_has_no_bitcode_leaks(&rlib_a_path);

    // Part B: Shut down healthy_opp so ONLY failing_opp remains; Shard 0 must fall back locally.
    healthy_opp.shutdown().await;
    coord.wait_for_worker_count(2).await;

    let fails_before_b = fail_count.load(Ordering::SeqCst);
    let req_b = make_rlib_request_with_inputs(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_local_fallback_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=4",
        ],
        true,
    );

    let mut stream_b = exec.execute(req_b).await.unwrap().into_inner();
    let ev_b = recv_execute_completion(&mut stream_b, Duration::from_secs(90)).await;
    assert_eq!(ev_b.accepted.len(), 1);
    assert!(ev_b.accepted[0].1);
    assert!(ev_b.was_sharded);
    assert_eq!(
        ev_b.result.exit_code,
        0,
        "Part B Shard 0 local fallback failed:\n{}",
        String::from_utf8_lossy(&ev_b.result.stderr)
    );
    assert!(
        fail_count.load(Ordering::SeqCst) > fails_before_b,
        "expected failing worker to be tried before Shard 0 local fallback"
    );

    let rlib_b_out = ev_b
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libmylib_local_fallback_m7e1.rlib")
        .expect("missing libmylib_local_fallback_m7e1.rlib");
    let rlib_b_bytes = fetch_output_bytes(&mut coord.cas_client, &ev_b.inline_blobs, rlib_b_out).await;
    let rlib_b_path = out_dir.path().join("libmylib_local_fallback_m7e1.rlib");
    fs::write(&rlib_b_path, &rlib_b_bytes).unwrap();
    assert_rlib_has_no_bitcode_leaks(&rlib_b_path);

    let consumer_src = out_dir.path().join("consumer_b.rs");
    write_file(
        &consumer_src,
        "fn main() {\n    println!(\"{}\", mylib_local_fallback_m7e1::compute(5));\n}\n",
    );
    let bin_b = out_dir.path().join("consumer_b");
    let link_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021"])
        .arg("--extern")
        .arg(format!("mylib_local_fallback_m7e1={}", rlib_b_path.display()))
        .arg("-o")
        .arg(&bin_b)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "link against Shard 0 local-fallback rlib");
    assert_eq!(run_binary_stdout(&bin_b).await, "656");

    failing_opp.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_shard0_compile_error_fast_fails_without_unsharded_retry() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_shard0_compile_error_fast_fails_without_unsharded_retry: no bitcode-capable toolchain found"
        );
        return;
    };

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;

    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "real-host-s0", 2, &tc).await;

    let opposite_triple = opposite_triple_for(&tc.info.host_triple);
    let opp_tc = make_opposite_arch_bitcode_toolchain(&tc, opposite_triple);
    let mut llvm_libs = HashMap::new();
    llvm_libs.insert(
        (tc.info.commit_hash.clone(), tc.info.llvm_version.clone()),
        tc.llvm_lib_path.clone().unwrap(),
    );
    let cross_arch_tasks = Arc::new(AtomicUsize::new(0));
    let opp_worker = spawn_simulated_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        8,
        8,
        20.0,
        vec![opp_tc],
        Arc::new(llvm_libs),
        Arc::clone(&cross_arch_tasks),
        None,
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let req = make_rlib_request_with_inputs(
        &coord,
        &tc,
        b"pub fn broken( -> { let x = ; }\n",
        &[],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_syntax_err_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=4",
        ],
        true,
    );
    let k_normal = compute_action_key(&req);
    let k_bitcode = compute_bitcode_sharded_action_key(&req);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(30)).await;

    assert_eq!(
        ev.accepted.len(),
        1,
        "compile error on Shard 0 must NOT retry unsharded, got {:?}",
        ev.accepted
    );
    assert!(ev.accepted[0].1, "expected is_sharded == true");
    assert!(ev.was_sharded, "expected was_sharded == true");
    assert_ne!(ev.result.exit_code, 0, "expected non-zero rustc exit_code");
    let stderr = String::from_utf8_lossy(&ev.result.stderr);
    assert!(
        stderr.contains("error"),
        "expected rustc diagnostic in stderr, got:\n{stderr}"
    );
    assert_eq!(
        cross_arch_tasks.load(Ordering::SeqCst),
        0,
        "syntax error must abort before remote CGU dispatch"
    );

    coord.wait_for_zero_active_jobs().await;

    let ac = exec
        .get_action_result(GetActionResultRequest {
            action_key: k_normal,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: k_bitcode,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!ac.hit, "failed compilation must not populate Action Cache");

    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_shard0_disconnect_falls_back_to_unsharded_worker() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_shard0_disconnect_falls_back_to_unsharded_worker: no bitcode-capable toolchain found"
        );
        return;
    };

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;

    let (real_w0, real_summary) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "real-host-healthy", 2, &tc)
            .await;
    let real_eff = real_summary.speed_score / (1.0 + real_summary.rtt_ms / 100.0);
    let mock_shard0_speed = real_eff.max(1.0) * 50.0;
    let host_tc = real_summary
        .toolchains
        .iter()
        .find(|info| {
            info.commit_hash == tc.info.commit_hash
                && info.host_triple == tc.info.host_triple
                && info.bitcode_sharding_supported
        })
        .expect("real worker must advertise bitcode_sharding_supported host toolchain")
        .clone();

    let mock_s0_assigns = Arc::new(AtomicUsize::new(0));
    let mock_s0_assigns_c = Arc::clone(&mock_s0_assigns);
    let mock_shard0 = MockWorkerHandle::connect(
        coord.channel.clone(),
        "mock-shard0-dc",
        real_summary.cpu_cores.max(2),
        real_summary.max_concurrent_jobs.max(2),
        mock_shard0_speed,
        detect_glibc_version(),
        vec![host_tc],
        move |assign, _| {
            assert!(
                assign.bitcode_shard_spec.is_some(),
                "expected BitcodeShardSpec on Shard 0 AssignJob, got {assign:?}"
            );
            mock_s0_assigns_c.fetch_add(1, Ordering::SeqCst);
            // Return false to drop the WorkerSession stream immediately (simulating Shard 0 disconnect).
            false
        },
        |task, _| {
            panic!("mock Shard 0 worker unexpectedly received BitcodeCguTask: {task:?}");
        },
    )
    .await;

    let opposite_triple = opposite_triple_for(&tc.info.host_triple);
    let opp_tc = make_opposite_arch_bitcode_toolchain(&tc, opposite_triple);
    let mut llvm_libs = HashMap::new();
    llvm_libs.insert(
        (tc.info.commit_hash.clone(), tc.info.llvm_version.clone()),
        tc.llvm_lib_path.clone().unwrap(),
    );
    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let opp_worker = spawn_simulated_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        8,
        8,
        10.0,
        vec![opp_tc],
        Arc::new(llvm_libs),
        Arc::clone(&opp_tasks),
        None,
    )
    .await;
    coord.wait_for_worker_count(3).await;

    let mut req = make_rlib_request_with_inputs(
        &coord,
        &tc,
        SIX_SUBMODULE_LIB_SRC.as_bytes(),
        &[],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "mylib_s0_dc_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=4",
        ],
        true,
    );
    req.estimated_duration_ms = 2000;
    let k_normal = compute_action_key(&req);

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(60)).await;

    assert_eq!(
        mock_s0_assigns.load(Ordering::SeqCst),
        1,
        "mock Shard 0 must be assigned once before disconnecting"
    );
    assert_eq!(
        ev.accepted.len(),
        2,
        "expected sharded attempt + unsharded fallback AcceptedJobId, got {:?}",
        ev.accepted
    );
    assert!(ev.accepted[0].1, "first AcceptedJobId must be sharded");
    assert!(!ev.accepted[1].1, "fallback AcceptedJobId must be unsharded");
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
            .any(|o| o.rel_path == "libmylib_s0_dc_m7e1.rlib"),
        "missing libmylib_s0_dc_m7e1.rlib after fallback"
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
    assert!(ac_hit.hit, "unsharded fallback must populate primary key");

    opp_worker.shutdown().await;
    mock_shard0.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_large_cgu_uses_cas_transport_beyond_512kib_inline_threshold() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_large_cgu_uses_cas_transport_beyond_512kib_inline_threshold: no bitcode-capable toolchain found"
        );
        return;
    };

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
    })
    .await;
    let proxy = TestWorkerCasProxy::start(coord.channel.clone()).await;

    // Start two REAL workers sequentially through the proxy so we inspect actual production
    // BitcodeCguEmit / BitcodeCguTask / BitcodeCguDone / BitcodeCguResult + CAS DownloadBlob/UploadBlob.
    let (w1, _) = RealWorkerHandle::spawn_and_wait_bitcode_ready_at(
        &mut coord,
        &proxy.url,
        "real-w1",
        2,
        &tc,
    )
    .await;
    let (w2, _) = RealWorkerHandle::spawn_and_wait_bitcode_ready_at(
        &mut coord,
        &proxy.url,
        "real-w2",
        2,
        &tc,
    )
    .await;

    // 768 KiB deterministic PRNG bytes (incompressible by zstd -> exceeds 512 KiB inline threshold
    // for both the emitted .rcgu.bc and compiled .o).
    let mut blob = vec![0u8; 768 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in blob.chunks_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&val[..n]);
    }
    let expected_first = blob[0];
    let expected_last = blob[blob.len() - 1];

    let lib_src = r#"
pub static DATA: &[u8] = include_bytes!("blob.bin");

#[inline(never)]
pub fn read_edge() -> (usize, u8, u8) {
    (DATA.len(), DATA[0], DATA[DATA.len() - 1])
}

mod extra {
    #[inline(never)]
    pub fn mul(x: u64) -> u64 {
        x.wrapping_mul(7).wrapping_add(3)
    }
}

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    extra::mul(x).wrapping_add(DATA.len() as u64)
}
"#;

    let req = make_rlib_request_with_inputs(
        &coord,
        &tc,
        lib_src.as_bytes(),
        &[("src/blob.bin", &blob)],
        &[
            "--edition",
            "2021",
            "--crate-name",
            "big_blob_m7e1",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=2",
            "-C",
            "codegen-units=2",
        ],
        true,
    );

    let mut exec = coord.exec_client.clone();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let ev = recv_execute_completion(&mut stream, Duration::from_secs(120)).await;

    assert_eq!(ev.accepted.len(), 1);
    assert!(ev.accepted[0].1);
    assert!(ev.was_sharded);
    assert_eq!(
        ev.result.exit_code,
        0,
        "large CGU bitcode build failed:\n{}",
        String::from_utf8_lossy(&ev.result.stderr)
    );

    {
        let obs = proxy.observed.lock().await;
        assert_eq!(
            obs.shard0_workers.len(),
            1,
            "expected exactly 1 Shard 0 worker, got {:?}",
            obs.shard0_workers
        );
        assert!(
            !obs.remote_cgu_workers.is_empty(),
            "expected remote real worker to execute BitcodeCguTask"
        );
        assert!(
            obs.shard0_workers.is_disjoint(&obs.remote_cgu_workers),
            "Shard 0 and remote CGU worker must be distinct real workers: s0={:?}, remote={:?}",
            obs.shard0_workers,
            obs.remote_cgu_workers
        );

        let large_emit = obs
            .emits
            .iter()
            .find(|(_, _, raw_size, inline_empty)| *inline_empty && *raw_size > 512 * 1024)
            .unwrap_or_else(|| {
                panic!(
                    "expected at least one large BitcodeCguEmit with empty bc_zstd_inline, saw {:?}",
                    obs.emits
                )
            });
        assert!(
            coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(large_emit.1.clone(), false)),
            "expected large .bc digest {} in coordinator CAS",
            large_emit.1
        );

        assert!(
            obs.tasks.iter().any(|(_, inline_empty)| *inline_empty),
            "expected BitcodeCguTask with empty bc_zstd_inline, saw {:?}",
            obs.tasks
        );

        let large_done = obs
            .dones
            .iter()
            .find(|(_, ok, _, raw_size, inline_empty)| {
                *ok && *inline_empty && *raw_size > 512 * 1024
            })
            .unwrap_or_else(|| {
                panic!(
                    "expected at least one large BitcodeCguDone with empty obj_zstd_inline, saw {:?}",
                    obs.dones
                )
            });
        assert!(
            coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(large_done.2.clone(), false)),
            "expected large .o digest {} in coordinator CAS",
            large_done.2
        );

        assert!(
            obs.results
                .iter()
                .any(|(_, compile_locally, inline_empty)| !*compile_locally && *inline_empty),
            "expected BitcodeCguResult with compile_locally=false and empty obj_zstd_inline, saw {:?}",
            obs.results
        );
    }

    let rlib_out = ev
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "libbig_blob_m7e1.rlib")
        .expect("missing libbig_blob_m7e1.rlib");
    let rlib_bytes = fetch_output_bytes(&mut coord.cas_client, &ev.inline_blobs, rlib_out).await;
    let out_dir = TempDir::new().unwrap();
    let rlib_path = out_dir.path().join("libbig_blob_m7e1.rlib");
    fs::write(&rlib_path, &rlib_bytes).unwrap();
    assert_rlib_has_no_bitcode_leaks(&rlib_path);

    let consumer_src = out_dir.path().join("consumer.rs");
    write_file(
        &consumer_src,
        &format!(
            "fn main() {{\n    assert_eq!(big_blob_m7e1::read_edge(), ({}, {expected_first}, {expected_last}));\n    println!(\"{{}}\", big_blob_m7e1::compute(5));\n}}\n",
            blob.len()
        ),
    );
    let bin_path = out_dir.path().join("consumer_big");
    let link_out = Command::new(&tc.rustc_bin)
        .args(["--edition", "2021"])
        .arg("--extern")
        .arg(format!("big_blob_m7e1={}", rlib_path.display()))
        .arg("-o")
        .arg(&bin_path)
        .arg(&consumer_src)
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "link against large CAS-transported rlib");
    let expected_sum = (5u64 * 7 + 3).wrapping_add(blob.len() as u64);
    assert_eq!(
        run_binary_stdout(&bin_path).await,
        expected_sum.to_string()
    );

    w1.shutdown().await;
    w2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e1_e2e_cargo_workspace_proc_macro_rlib_cross_arch_sharding_with_thin_target_disabled() {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m7e1_e2e_cargo_workspace_proc_macro_rlib_cross_arch_sharding_with_thin_target_disabled: no bitcode-capable toolchain found"
        );
        return;
    };
    let toolchain_hint = tc.rustup_toolchain_name.as_deref();
    eprintln!(
        "running m7e1_e2e_cargo_workspace_proc_macro_rlib_cross_arch_sharding_with_thin_target_disabled on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.queue_wait_ms = 10_000;
    })
    .await;

    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "real-host-s0", 2, &tc).await;

    let discovered = discover_toolchains();
    let mut opp_toolchains = Vec::new();
    let mut llvm_libs = HashMap::new();
    for dt in &discovered {
        if dt.info.bitcode_sharding_supported
            && let Some(llvm_path) = dt.llvm_lib_path.as_ref().filter(|p| p.is_file())
        {
            let opp_triple = opposite_triple_for(&dt.info.host_triple);
            opp_toolchains.push(make_opposite_arch_bitcode_toolchain(dt, opp_triple));
            llvm_libs.insert(
                (dt.info.commit_hash.clone(), dt.info.llvm_version.clone()),
                llvm_path.clone(),
            );
        }
    }
    assert!(
        !opp_toolchains.is_empty(),
        "expected at least one bitcode_sharding_supported toolchain"
    );

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_simulated_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        8,
        8,
        20.0,
        opp_toolchains,
        Arc::new(llvm_libs),
        Arc::clone(&opp_tasks),
        Some(Arc::clone(&compiled_cgu_ids)),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"pm\", \"pm_lib\", \"pm_bin\"]\n",
    );
    write_file(
        &ws.path().join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.path().join("pm/src/lib.rs"),
        r##"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn make_add_fn(input: TokenStream) -> TokenStream {
    let s = input.to_string();
    let mut parts = s.splitn(2, ',');
    let name = parts.next().unwrap().trim();
    let add = parts.next().unwrap().trim();
    format!("#[inline(never)] pub fn {name}(x: u64) -> u64 {{ x.wrapping_add({add}) }}")
        .parse()
        .unwrap()
}
"##,
    );
    write_file(
        &ws.path().join("pm_lib/Cargo.toml"),
        "[package]\nname = \"pm_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npm = { path = \"../pm\" }\n",
    );
    write_file(
        &ws.path().join("pm_lib/src/lib.rs"),
        r#"
mod m1 { pm::make_add_fn!(f, 10); }
mod m2 { pm::make_add_fn!(f, 20); }
mod m3 { pm::make_add_fn!(f, 30); }
mod m4 { pm::make_add_fn!(f, 40); }
mod m5 { pm::make_add_fn!(f, 50); }
mod m6 { pm::make_add_fn!(f, 60); }

#[inline(never)]
pub fn compute(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
        .wrapping_add(m5::f(x))
        .wrapping_add(m6::f(x))
}
"#,
    );
    write_file(
        &ws.path().join("pm_bin/Cargo.toml"),
        "[package]\nname = \"pm_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npm_lib = { path = \"../pm_lib\" }\n",
    );
    write_file(
        &ws.path().join("pm_bin/src/main.rs"),
        "fn main() {\n    println!(\"{}\", pm_lib::compute(5));\n}\n",
    );

    let mut daemon_env = vec![
        ("SHARDC_COORDINATOR", coord.coord_url.as_str()),
        ("SHARDC_THIN_TARGET", "0"),
        ("SHARDC_COLOCATED_WORKER", "0"),
        ("SHARDC_HEDGE_DELAY_MS", "0"),
        ("SHARDC_CGU_SHARDING", "1"),
    ];
    if let Some(hint) = toolchain_hint {
        daemon_env.push(("RUSTUP_TOOLCHAIN", hint));
    }
    let _daemon_guard = spawn_daemon_and_wait(&env, ws.path(), &daemon_env).await;

    let mut build_cmd = env.shardc_command(ws.path(), &["cargo", "build", "--release"]);
    build_cmd
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_THIN_TARGET", "0")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_CGU_SHARDING", "1");
    if let Some(hint) = toolchain_hint {
        build_cmd.env("RUSTUP_TOOLCHAIN", hint);
    }
    let build_out = build_cmd.output().await.unwrap();
    assert_output_ok(
        &build_out,
        "cargo build --release 3-crate proc-macro workspace",
    );

    let bin_path = ws.path().join("target/release/pm_bin");
    assert_eq!(run_binary_stdout(&bin_path).await, "240");

    let cgu_ids = compiled_cgu_ids.lock().await.clone();
    assert!(
        cgu_ids.iter().any(|id| id.contains("pm_lib")),
        "expected simulated cross-arch worker to compile >= 1 CGU for pm_lib, saw {cgu_ids:?}"
    );
    assert!(opp_tasks.load(Ordering::SeqCst) >= 1);

    env.shutdown_daemon().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}
