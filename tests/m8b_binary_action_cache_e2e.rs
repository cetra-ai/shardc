#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::action_key::{
    compute_action_key, compute_bitcode_sharded_action_key, request_is_linked_binary,
};
use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    AssignJob, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BitcodeCguDone, BitcodeCguTask, BlobChunk, ClusterStatus, CoordinatorToWorker,
    DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, GlibcVersion, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    MAX_INLINE_OUTPUT_FILE_BYTES, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    ToolchainInfo, UploadBlobLiveAck, UploadBlobResponse, WorkerHeartbeat, WorkerRegister,
    WorkerSummary, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::bitcode::{
    BitcodeCodeGenSpec, compile_bc_to_obj, compress_bitcode_inline, decompress_bitcode_inline,
    target_arch_from_triple,
};
use shardc::worker::codegen_plugin::is_nightly_release;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};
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
    "SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_DIRECT_FETCH",
    "LD_LIBRARY_PATH",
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

fn has_bitcode_and_lld(tc: &DiscoveredToolchain) -> bool {
    tc.info.bitcode_sharding_supported
        && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
        && tc.info.supports_sysroot_lld_linking
        && tc.lld_bin.as_ref().is_some_and(|p| p.is_file())
}

fn find_host_bitcode_and_lld_toolchain() -> Option<DiscoveredToolchain> {
    let all = discover_toolchains();
    if let Ok(env_tc) = std::env::var("RUSTUP_TOOLCHAIN")
        && !env_tc.is_empty()
        && let Some(matched) = all
            .iter()
            .find(|tc| tc.rustup_toolchain_name.as_deref() == Some(env_tc.as_str()) && has_bitcode_and_lld(tc))
    {
        return Some(matched.clone());
    }
    all.iter()
        .find(|tc| {
            !is_nightly_release(&tc.info.rustc_release)
                && !tc.info.rustc_release.contains("-beta")
                && has_bitcode_and_lld(tc)
        })
        .cloned()
        .or_else(|| all.into_iter().find(has_bitcode_and_lld))
}

fn effective_rustup_toolchain(tc: &DiscoveredToolchain) -> Option<String> {
    tc.rustup_toolchain_name.clone().or_else(|| {
        std::env::var("RUSTUP_TOOLCHAIN")
            .ok()
            .filter(|s| !s.is_empty())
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
    toolchain_hint: Option<String>,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new_with_stable_fallback() -> Self {
        let pin_stable = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());
        Self::new(pin_stable.then(|| "stable".to_string()))
    }

    fn new(toolchain_hint: Option<String>) -> Self {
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
            toolchain_hint,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !self.daemon_socket.exists()
                || tokio::net::UnixStream::connect(&self.daemon_socket)
                    .await
                    .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct TestCoordinator {
    _owned_dir: Option<TempDir>,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl TestCoordinator {
    async fn start_with_dir(
        owned_dir: Option<TempDir>,
        data_dir: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let mut coord_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        configure(&mut coord_cfg);
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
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
            _owned_dir: owned_dir,
            coord_url,
            channel,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_path_buf();
        Self::start_with_dir(Some(dir), path, |_| {}).await
    }

    async fn start_with_max_cached_binary_bytes(cap: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_path_buf();
        Self::start_with_dir(Some(dir), path, |cfg| {
            cfg.coordinator.max_cached_binary_bytes = cap;
        })
        .await
    }

    async fn start_on_existing_dir(data_dir: &Path, max_cached_binary_bytes: u64) -> Self {
        Self::start_with_dir(None, data_dir.to_path_buf(), |cfg| {
            cfg.coordinator.max_cached_binary_bytes = max_cached_binary_bytes;
        })
        .await
    }

    async fn start_bitcode_enabled() -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_path_buf();
        Self::start_with_dir(Some(dir), path, |cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
        })
        .await
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_sysroot_lld_ready(&mut self, worker_id: &str) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains.iter().any(|tc| tc.supports_sysroot_lld_linking)
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} sysroot lld readiness; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_worker_bitcode_and_lld_ready(
        &mut self,
        worker_id: &str,
        tc: &DiscoveredToolchain,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        let ready = loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.host_triple == tc.info.host_triple
                        && info.bitcode_sharding_supported
                        && info.supports_sysroot_lld_linking
                })
            {
                break w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} bitcode+lld readiness; last status: {st:?}"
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
}

struct WritableTempDir(TempDir);

impl WritableTempDir {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for WritableTempDir {
    fn drop(&mut self) {
        for entry in WalkDir::new(self.0.path())
            .follow_links(false)
            .contents_first(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir()
                && let Ok(meta) = entry.metadata()
            {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(
                        entry.path(),
                        fs::Permissions::from_mode(mode | 0o700),
                    );
                }
            }
        }
    }
}

struct RealWorkerHandle {
    _owned_dir: WritableTempDir,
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
        worker_id: &str,
        max_concurrent_jobs: u32,
        enable_cgu_sharding: bool,
    ) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = enable_cgu_sharding;
        worker_cfg.worker.auto_install_toolchains = false;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(
                &worker_cfg,
                shutdown_rx,
                Some(PathBuf::from(SHARDC_BIN)),
            )
            .await
        });

        Self {
            _owned_dir: owned,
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
    #[allow(clippy::too_many_arguments)]
    async fn connect(
        channel: Channel,
        worker_id: &str,
        cpu_cores: u32,
        max_concurrent_jobs: u32,
        speed_score: f64,
        glibc_version: Option<GlibcVersion>,
        supports_tree_bundles: bool,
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
                    supports_tree_bundles,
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
    assert_eq!(resp.digest, digest);
    assert_eq!(resp.committed_bytes, bytes.len() as u64);
}

async fn spawn_opposite_arch_bitcode_worker(
    channel: Channel,
    worker_id: &str,
    host_triple: &str,
    task_count: Arc<AtomicUsize>,
    compiled_cgu_ids: Arc<Mutex<Vec<String>>>,
) -> MockWorkerHandle {
    let discovered = discover_toolchains();
    let mut opp_toolchains = Vec::new();
    let mut llvm_libs = HashMap::new();
    let opp_triple = opposite_triple_for(host_triple);
    for dt in &discovered {
        if dt.info.bitcode_sharding_supported
            && let Some(llvm_path) = dt.llvm_lib_path.as_ref().filter(|p| p.is_file())
        {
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

    let llvm_libs = Arc::new(llvm_libs);
    let cas_template = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let worker_name = worker_id.to_string();

    MockWorkerHandle::connect(
        channel,
        worker_id,
        8,
        8,
        20.0,
        None,
        false,
        opp_toolchains,
        move |assign, _tx| {
            panic!("simulated opposite-arch bitcode worker {worker_name} unexpectedly received AssignJob: {assign:?}");
        },
        move |task, out_tx| {
            let llvm_libs = Arc::clone(&llvm_libs);
            let task_count = Arc::clone(&task_count);
            let compiled_cgu_ids = Arc::clone(&compiled_cgu_ids);
            let mut cas = cas_template.clone();
            tokio::spawn(async move {
                let start = Instant::now();
                task_count.fetch_add(1, Ordering::SeqCst);
                compiled_cgu_ids.lock().await.push(task.cgu_id.clone());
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

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    is_test: bool,
    link_mode: i32,
    no_cache: bool,
    action_key: String,
    bitcode_action_key: Option<String>,
}

#[derive(Debug, Clone)]
struct RecordedExecuteCompletion {
    crate_name: Option<String>,
    is_test: bool,
    link_mode: i32,
    was_sharded: bool,
    exit_code: i32,
}

#[derive(Debug, Clone)]
struct RecordedGetActionResult {
    is_linked_binary: bool,
    hit: bool,
}

struct ClientGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
    recorded_get_action_results: Arc<Mutex<Vec<RecordedGetActionResult>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let downloaded_digests = Arc::new(Mutex::new(Vec::new()));
        let inlined_output_digests = Arc::new(Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let recorded_completions = Arc::new(Mutex::new(Vec::new()));
        let recorded_get_action_results = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::clone(&downloaded_digests),
            upload_blob_live_calls: Arc::new(AtomicUsize::new(0)),
            live_uploaded_digests: Arc::new(Mutex::new(Vec::new())),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            inlined_output_digests: Arc::clone(&inlined_output_digests),
            recorded_executes: Arc::clone(&recorded_executes),
            recorded_completions: Arc::clone(&recorded_completions),
            recorded_get_action_results: Arc::clone(&recorded_get_action_results),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(cas_svc)
                .add_service(exec_svc)
                .serve_with_incoming(incoming)
                .await;
        });

        Self {
            proxy_url,
            downloaded_digests,
            inlined_output_digests,
            recorded_executes,
            recorded_completions,
            recorded_get_action_results,
            task,
        }
    }

    async fn downloaded_digests(&self) -> Vec<String> {
        self.downloaded_digests.lock().await.clone()
    }

    async fn inlined_output_digests(&self) -> Vec<String> {
        self.inlined_output_digests.lock().await.clone()
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    async fn recorded_completions(&self) -> Vec<RecordedExecuteCompletion> {
        self.recorded_completions.lock().await.clone()
    }

    async fn recorded_get_action_results(&self) -> Vec<RecordedGetActionResult> {
        self.recorded_get_action_results.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
        self.recorded_completions.lock().await.clear();
        self.recorded_get_action_results.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    upload_blob_live_calls: Arc<AtomicUsize>,
    live_uploaded_digests: Arc<Mutex<Vec<String>>>,
}

impl ProxyCasService {
    fn client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl CasService for ProxyCasService {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        self.client().find_missing_blobs(request.into_inner()).await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.client().upload_blob(ReceiverStream::new(rx)).await
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        self.upload_blob_live_calls.fetch_add(1, Ordering::SeqCst);
        let mut inbound = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel(32);
        let live_digests = Arc::clone(&self.live_uploaded_digests);
        tokio::spawn(async move {
            let mut recorded_digest = false;
            while let Ok(Some(chunk)) = inbound.message().await {
                if !recorded_digest && !chunk.digest.is_empty() {
                    live_digests.lock().await.push(chunk.digest.clone());
                    recorded_digest = true;
                }
                if up_tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        let mut down_stream = self
            .client()
            .upload_blob_live(ReceiverStream::new(up_rx))
            .await?
            .into_inner();
        let (down_tx, down_rx) = mpsc::channel(32);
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
        let req = request.into_inner();
        self.downloaded_digests
            .lock()
            .await
            .push(req.digest.clone());
        let mut upstream = self.client().download_blob(req).await?.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(chunk)) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if tx.send(chunk).await.is_err() {
                    break;
                }
            }
        });
        self.client()
            .batch_upload_blobs(ReceiverStream::new(rx))
            .await
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        let req = request.into_inner();
        self.downloaded_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
        let mut upstream = self.client().batch_download_blobs(req).await?.into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew_session_lease(
        &self,
        request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        self.client()
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        self.client()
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

struct ProxyExecutionService {
    upstream: Channel,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
    recorded_get_action_results: Arc<Mutex<Vec<RecordedGetActionResult>>>,
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }
}

#[tonic::async_trait]
impl ExecutionService for ProxyExecutionService {
    async fn get_cluster_status(
        &self,
        request: Request<GetClusterStatusRequest>,
    ) -> Result<Response<ClusterStatus>, Status> {
        self.client()
            .get_cluster_status(request.into_inner())
            .await
    }

    async fn get_action_result(
        &self,
        request: Request<GetActionResultRequest>,
    ) -> Result<Response<GetActionResultResponse>, Status> {
        let req = request.into_inner();
        let is_linked_binary = req.is_linked_binary;
        let resp = self.client().get_action_result(req).await?;
        let hit = resp.get_ref().hit;
        self.recorded_get_action_results
            .lock()
            .await
            .push(RecordedGetActionResult {
                is_linked_binary,
                hit,
            });
        let mut inlined = self.inlined_output_digests.lock().await;
        for blob in &resp.get_ref().inline_blobs {
            inlined.push(blob.digest.clone());
        }
        Ok(resp)
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        let req = request.into_inner();
        let skip_action_cache = req.skip_action_cache || req.action_key.is_empty();
        let is_linked_binary = req.is_linked_binary;
        let resp = self.client().prepare_action(req).await?;
        if !skip_action_cache {
            let hit = resp.get_ref().hit;
            self.recorded_get_action_results
                .lock()
                .await
                .push(RecordedGetActionResult {
                    is_linked_binary,
                    hit,
                });
        }
        let mut inlined = self.inlined_output_digests.lock().await;
        for blob in &resp.get_ref().inline_blobs {
            inlined.push(blob.digest.clone());
        }
        Ok(resp)
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<shardc::proto::VerifyAndPinOutputsRequest>,
    ) -> Result<Response<shardc::proto::VerifyAndPinOutputsResponse>, Status> {
        self.client()
            .verify_and_pin_outputs(request.into_inner())
            .await
    }

    async fn get_c_object_result(
        &self,
        request: Request<GetCObjectResultRequest>,
    ) -> Result<Response<GetCObjectResultResponse>, Status> {
        self.client()
            .get_c_object_result(request.into_inner())
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        self.client()
            .put_c_object_result(request.into_inner())
            .await
    }

    async fn execute_c(
        &self,
        _request: tonic::Request<shardc::proto::ExecuteCRequest>,
    ) -> Result<tonic::Response<shardc::proto::ExecuteCResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("ExecuteC not implemented"))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, Status>>;

    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        let req = request.into_inner();
        let crate_name = request_crate_name(&req).map(ToString::to_string);
        let link_mode = req.link_mode;
        let is_test = req.normalized_args.iter().any(|a| a == "--test");
        let action_key = compute_action_key(&req);
        let bitcode_action_key = compute_bitcode_sharded_action_key(&req);
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: crate_name.clone(),
                is_test,
                link_mode,
                no_cache: req.no_cache,
                action_key,
                bitcode_action_key,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
        let inlined_output_digests = Arc::clone(&self.inlined_output_digests);
        let recorded_completions = Arc::clone(&self.recorded_completions);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if !ev.inline_blobs.is_empty() {
                            let mut inlined = inlined_output_digests.lock().await;
                            for blob in &ev.inline_blobs {
                                inlined.push(blob.digest.clone());
                            }
                        }
                        if let Some(execute_event::Event::Completed(ref res)) = ev.event {
                            recorded_completions.lock().await.push(
                                RecordedExecuteCompletion {
                                    crate_name: crate_name.clone(),
                                    is_test,
                                    link_mode,
                                    was_sharded: ev.was_sharded,
                                    exit_code: res.exit_code,
                                },
                            );
                        }
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        let mut upstream = self
            .client()
            .execute_shards(request.into_inner())
            .await?
            .into_inner();
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[derive(Debug, Clone)]
struct RecordedAssignJob {
    crate_name: Option<String>,
    max_cached_binary_bytes: Option<u64>,
    req_no_cache: bool,
}

#[derive(Clone, Default)]
struct WorkerProxyConfig {
    strip_conditional_overlapped_upload: bool,
    force_no_cache_for_linked_binary_on_assign: bool,
}

struct WorkerProxy {
    proxy_url: String,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
    upload_blob_live_calls: Arc<AtomicUsize>,
    live_uploaded_digests: Arc<Mutex<Vec<String>>>,
    saw_worker_register_conditional_cap: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for WorkerProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerProxy {
    async fn start(upstream_channel: Channel, config: WorkerProxyConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let assigned_jobs = Arc::new(Mutex::new(Vec::new()));
        let upload_blob_live_calls = Arc::new(AtomicUsize::new(0));
        let live_uploaded_digests = Arc::new(Mutex::new(Vec::new()));
        let saw_worker_register_conditional_cap = Arc::new(AtomicBool::new(false));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::new(Mutex::new(Vec::new())),
            upload_blob_live_calls: Arc::clone(&upload_blob_live_calls),
            live_uploaded_digests: Arc::clone(&live_uploaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream: upstream_channel,
            config,
            assigned_jobs: Arc::clone(&assigned_jobs),
            saw_worker_register_conditional_cap: Arc::clone(
                &saw_worker_register_conditional_cap,
            ),
        })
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
            proxy_url,
            assigned_jobs,
            upload_blob_live_calls,
            live_uploaded_digests,
            saw_worker_register_conditional_cap,
            task,
        }
    }

    async fn assigned_jobs(&self) -> Vec<RecordedAssignJob> {
        self.assigned_jobs.lock().await.clone()
    }

    fn upload_blob_live_calls(&self) -> usize {
        self.upload_blob_live_calls.load(Ordering::SeqCst)
    }

    async fn live_uploaded_digests(&self) -> Vec<String> {
        self.live_uploaded_digests.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.assigned_jobs.lock().await.clear();
        self.upload_blob_live_calls.store(0, Ordering::SeqCst);
        self.live_uploaded_digests.lock().await.clear();
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    config: WorkerProxyConfig,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
    saw_worker_register_conditional_cap: Arc<AtomicBool>,
}

#[tonic::async_trait]
impl WorkerService for ProxyWorkerControlService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let mut worker_in = request.into_inner();
        let (to_coord_tx, to_coord_rx) = mpsc::channel::<WorkerToCoordinator>(64);

        let strip_conditional = self.config.strip_conditional_overlapped_upload;
        let saw_cap = Arc::clone(&self.saw_worker_register_conditional_cap);
        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                if let Some(worker_to_coordinator::Msg::Register(reg)) = &mut msg.msg {
                    saw_cap.store(
                        reg.supports_conditional_overlapped_upload,
                        Ordering::SeqCst,
                    );
                    if strip_conditional {
                        reg.supports_conditional_overlapped_upload = false;
                    }
                }
                if to_coord_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut worker_client = WorkerServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut coord_out = worker_client
            .worker_session(ReceiverStream::new(to_coord_rx))
            .await?
            .into_inner();

        let (to_worker_tx, to_worker_rx) = mpsc::channel::<Result<CoordinatorToWorker, Status>>(64);
        let assigned_jobs = Arc::clone(&self.assigned_jobs);
        let force_no_cache_for_linked = self.config.force_no_cache_for_linked_binary_on_assign;
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(mut msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(ref mut assign)) = msg.msg
                            && let Some(ref mut req) = assign.request
                        {
                            let crate_name = request_crate_name(req).map(ToString::to_string);
                            assigned_jobs.lock().await.push(RecordedAssignJob {
                                crate_name,
                                max_cached_binary_bytes: assign.max_cached_binary_bytes,
                                req_no_cache: req.no_cache,
                            });
                            if force_no_cache_for_linked && request_is_linked_binary(req) {
                                req.no_cache = true;
                            }
                        }
                        if to_worker_tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(status) => {
                        let _ = to_worker_tx.send(Err(status)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(to_worker_rx)))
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

fn request_crate_name(req: &ExecuteRequest) -> Option<&str> {
    let args = &req.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            return Some(val);
        }
        if arg == "--crate-name" {
            return args.get(i + 1).map(String::as_str);
        }
    }
    None
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_bytes(path: &Path, contents: &[u8]) {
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

fn find_crate_artifacts(profile_dir: &Path, crate_name: &str, ext: &str) -> Vec<PathBuf> {
    let prefix = format!("lib{crate_name}-");
    let suffix = format!(".{ext}");
    let mut found = Vec::new();
    for entry in WalkDir::new(profile_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && let Some(name) = entry.file_name().to_str()
            && name.starts_with(&prefix)
            && name.ends_with(&suffix)
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn find_test_binaries(profile_dir: &Path, crate_name: &str) -> Vec<PathBuf> {
    let prefix = format!("{crate_name}-");
    let mut found = Vec::new();
    for entry in WalkDir::new(profile_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && let Some(name) = entry.file_name().to_str()
            && name.starts_with(&prefix)
            && !name.contains('.')
        {
            let mode = fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode();
            if (mode & 0o111) != 0 {
                found.push(entry.into_path());
            }
        }
    }
    found.sort();
    found
}

fn assert_is_stub(path: &Path) -> StubMetadata {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert_eq!(
        meta.len(),
        STUB_FILE_LEN as u64,
        "expected {STUB_FILE_LEN}-byte MRSTUB01 stub at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    read_stub_file(path)
        .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
        .unwrap_or_else(|| panic!("expected valid MRSTUB01 stub at {}", path.display()))
}

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real ELF executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected non-stub bytes at {}",
        path.display()
    );
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
    let mut f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
    let mut header = [0u8; 5];
    f.read_exact(&mut header)
        .unwrap_or_else(|e| panic!("read ELF header from {} failed: {e}", path.display()));
    assert_eq!(
        &header[0..4],
        b"\x7fELF",
        "expected ELF magic at {}",
        path.display()
    );
    assert_eq!(
        header[4],
        2,
        "expected ELF64 (EI_CLASS=2) at {}",
        path.display()
    );
}

async fn assert_no_intermediate_rlib_downloads(
    client_proxy: &ClientGrpcProxy,
    rlib_digests: &[String],
) {
    let downloaded = client_proxy.downloaded_digests().await;
    let inlined = client_proxy.inlined_output_digests().await;
    for digest in rlib_digests {
        assert!(
            !downloaded.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be downloaded"
        );
        assert!(
            !inlined.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be inlined"
        );
    }
}

fn blake3_file_digest(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()));
    blake3::hash(&bytes).to_hex().to_string()
}

async fn query_ac(
    exec_client: &mut ExecutionServiceClient<Channel>,
    req: &RecordedExecuteRequest,
    is_linked_binary: bool,
) -> GetActionResultResponse {
    exec_client
        .get_action_result(GetActionResultRequest {
            action_key: req.action_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: req.bitcode_action_key.clone(),
            is_linked_binary,
        })
        .await
        .expect("get_action_result failed")
        .into_inner()
}

fn write_lib_app_and_test_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        "#[inline(never)]\npub fn answer_val() -> i32 { 42 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() {\n    println!(\"m8b-bin-ok:{}\", lib_dep::answer_val());\n}\n",
    );
    write_file(
        &root.join("app_bin/tests/it_test.rs"),
        "#[test]\nfn it_works() {\n    assert_eq!(lib_dep::answer_val(), 42);\n    println!(\"m8b-test-ok\");\n}\n",
    );
}

fn write_large_payload_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        "#[inline(never)]\npub fn offset_val() -> usize { 40 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );

    // Deterministic incompressible-ish payload > MAX_INLINE_OUTPUT_FILE_BYTES (256 KiB)
    // so UploadBlobLive is deterministically used whenever live upload is active.
    let payload_len = MAX_INLINE_OUTPUT_FILE_BYTES + 128 * 1024;
    let mut payload = vec![0u8; payload_len];
    let mut x: u32 = 0x1234_5678;
    for b in &mut payload {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    write_bytes(&root.join("app_bin/src/payload.bin"), &payload);
    write_file(
        &root.join("app_bin/src/main.rs"),
        r#"static LARGE_PAYLOAD: &[u8] = include_bytes!("payload.bin");

fn main() {
    let payload = std::hint::black_box(LARGE_PAYLOAD);
    let idx = std::hint::black_box(std::env::args().len()) % payload.len();
    let sample = std::hint::black_box(payload[idx]);
    println!("m8b-large-ok:{}:{}:{sample}", lib_dep::offset_val(), payload.len());
}
"#,
    );
}

fn multi_module_functions_src() -> &'static str {
    r#"
mod m1 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(3).wrapping_add(10)
    }
}
mod m2 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(5).wrapping_add(20)
    }
}
mod m3 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(7).wrapping_add(30)
    }
}
mod m4 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(11).wrapping_add(40)
    }
}
mod m5 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(13).wrapping_add(50)
    }
}
mod m6 {
    #[inline(never)]
    pub fn f(x: u64) -> u64 {
        x.wrapping_mul(17).wrapping_add(60)
    }
}

#[inline(never)]
fn sum_modules(x: u64) -> u64 {
    m1::f(x)
        .wrapping_add(m2::f(x))
        .wrapping_add(m3::f(x))
        .wrapping_add(m4::f(x))
        .wrapping_add(m5::f(x))
        .wrapping_add(m6::f(x))
}
"#
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8b_e2e_client_virtual_sysroot_bin_and_test_warm_ac_hit_with_zero_worker_execs() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone(), WorkerProxyConfig::default()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8b-t1", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8b-t1").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    write_lib_app_and_test_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_binaries = \"off\"\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold thin ./target `cargo build --release` + `cargo test --release --no-run` populates AC.
    let out_build1 = env1
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_build1, "m8b t1 cold cargo build --release");

    let out_test1 = env1
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_test1, "m8b t1 cold cargo test --release --no-run");

    let execs1 = client_proxy.recorded_executes().await;
    let app_req = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(!app_req.no_cache);

    let it_req = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("it_test") && r.is_test)
        .expect("expected ExecuteRequest for it_test");
    assert_eq!(it_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(!it_req.no_cache);

    let cold_profile = ws.path().join("target/shardc/release");
    let app_bin1 = cold_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    assert_eq!(run_binary_stdout(&app_bin1).await, "m8b-bin-ok:42");

    let test_bins1 = find_test_binaries(&cold_profile, "it_test");
    assert_eq!(test_bins1.len(), 1);
    assert_is_elf64_executable_0755(&test_bins1[0]);
    let test_out1 = run_binary_stdout(&test_bins1[0]).await;
    assert!(test_out1.contains("1 passed"), "got:\n{test_out1}");

    // 2. Warm build in fresh target2/shardc with fresh daemon env2:
    //    0 new worker AssignJobs for lib_dep, app_bin, and it_test!
    let st_before_warm = coord.status().await;
    worker_proxy.clear_observations().await;
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd_build2 = env2.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--release"],
    );
    cmd_build2.env("CARGO_TARGET_DIR", &target2_thin_target);
    let out_build2 = cmd_build2.output().await.unwrap();
    assert_output_ok(&out_build2, "m8b t1 warm cargo build --release");

    let mut cmd_test2 = env2.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
    );
    cmd_test2.env("CARGO_TARGET_DIR", &target2_thin_target);
    let out_test2 = cmd_test2.output().await.unwrap();
    assert_output_ok(&out_test2, "m8b t1 warm cargo test --release --no-run");

    let assigned2 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned2.is_empty(),
        "warm build in fresh target2/ must hit AC with 0 worker AssignJobs, got {assigned2:?}"
    );

    let st_after_warm = coord.status().await;
    assert!(
        st_after_warm.action_cache_hits >= st_before_warm.action_cache_hits + 3,
        "expected >= 3 AC hits on warm build (before={}, after={})",
        st_before_warm.action_cache_hits,
        st_after_warm.action_cache_hits
    );
    assert_eq!(
        st_after_warm.action_cache_misses, st_before_warm.action_cache_misses,
        "expected 0 new AC misses on warm build (before={}, after={})",
        st_before_warm.action_cache_misses, st_after_warm.action_cache_misses
    );

    let gar2 = client_proxy.recorded_get_action_results().await;
    let execs2 = client_proxy.recorded_executes().await;
    assert!(
        gar2.iter().any(|g| g.is_linked_binary && g.hit)
            || execs2.iter().any(|r| r.crate_name.as_deref() == Some("app_bin")),
        "expected warm build GetActionResult/PrepareAction or 1-RTT Execute for app_bin, got gar={gar2:?}, execs={execs2:?}"
    );
    assert!(
        execs2.iter().any(|r| r.crate_name.as_deref() == Some("lib_dep")),
        "expected lib_dep ExecuteRequest on warm build (satisfied via Coordinator AC), got {execs2:?}"
    );

    let warm_profile = target2_thin_target.join("release");
    let lib_rlibs2 = find_crate_artifacts(&warm_profile, "lib_dep", "rlib");
    assert!(!lib_rlibs2.is_empty(), "expected lib_dep .rlib stub in warm target");
    let rlib_digests2: Vec<String> = lib_rlibs2.iter().map(|p| assert_is_stub(p).digest).collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests2).await;

    let app_bin2 = warm_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, "m8b-bin-ok:42");

    let test_bins2 = find_test_binaries(&warm_profile, "it_test");
    assert_eq!(test_bins2.len(), 1);
    assert_is_elf64_executable_0755(&test_bins2[0]);
    let test_out2 = run_binary_stdout(&test_bins2[0]).await;
    assert!(test_out2.contains("1 passed"), "got:\n{test_out2}");

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8b_e2e_bitcode_sharded_client_virtual_sysroot_bin_warm_ac_hit() {
    let Some(tc) = find_host_bitcode_and_lld_toolchain() else {
        eprintln!(
            "skipping m8b_e2e_bitcode_sharded_client_virtual_sysroot_bin_warm_ac_hit: no bitcode+lld toolchain found"
        );
        return;
    };
    let toolchain_hint = effective_rustup_toolchain(&tc);

    let mut coord = TestCoordinator::start_bitcode_enabled().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone(), WorkerProxyConfig::default()).await;
    let real_w0 = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8b-bc-0", 4, true);
    coord
        .wait_for_worker_bitcode_and_lld_ready("w-m8b-bc-0", &tc)
        .await;

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_opposite_arch_bitcode_worker(
        coord.channel.clone(),
        "w-m8b-bc-opp",
        &tc.info.host_triple,
        Arc::clone(&opp_tasks),
        Arc::clone(&compiled_cgu_ids),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new(toolchain_hint.clone());
    let env2 = ClientTestEnv::new(toolchain_hint);
    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_dep/src/lib.rs"),
        "#[inline(never)]\npub fn base_offset(x: u64) -> u64 { x.wrapping_add(100) }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"m8b-sharded-ok:{{}}\", sum_modules(2).wrapping_add(lib_dep::base_offset(5)));\n}}\n",
            multi_module_functions_src()
        ),
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncgu_sharding = true\nthin_target = true\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build compiles app_bin via M7e-2 bitcode sharding and populates bitcode_action_key.
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd1.env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8b t2 cold bitcode-sharded cargo build --release");

    assert!(
        opp_tasks.load(Ordering::SeqCst) > 0,
        "expected bitcode sharding to dispatch >= 1 CGU task"
    );
    let cgu_ids = compiled_cgu_ids.lock().await.clone();
    assert!(
        cgu_ids.iter().any(|id| id.contains("app_bin")),
        "expected opposite-arch worker to compile >= 1 CGU for app_bin, got {cgu_ids:?}"
    );

    let execs1 = client_proxy.recorded_executes().await;
    let app_req = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(!app_req.no_cache);
    assert!(
        app_req.bitcode_action_key.is_some(),
        "bitcode-sharded ClientVirtualSysroot app_bin must compute bitcode_action_key"
    );

    let completions1 = client_proxy.recorded_completions().await;
    assert!(
        completions1.iter().any(|c| {
            c.crate_name.as_deref() == Some("app_bin")
                && !c.is_test
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
                && c.was_sharded
        }),
        "expected was_sharded == true completion for app_bin, got {completions1:?}"
    );

    let ac_resp = query_ac(&mut coord.exec_client, app_req, true).await;
    assert!(
        ac_resp.hit,
        "expected AC hit via bitcode_action_key for sharded app_bin"
    );

    // 2. Fresh target2/shardc warm build hits AC via bitcode_action_key with 0 new worker execs.
    let st_before_warm = coord.status().await;
    let opp_tasks_before = opp_tasks.load(Ordering::SeqCst);
    worker_proxy.clear_observations().await;
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 = env2.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--release"],
    );
    cmd2.env("CARGO_TARGET_DIR", &target2_thin_target)
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_HEDGE_DELAY_MS", "0");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8b t2 warm bitcode-sharded cargo build --release");

    let assigned2 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned2.is_empty(),
        "warm bitcode-sharded build must hit AC with 0 worker AssignJobs, got {assigned2:?}"
    );
    assert_eq!(
        opp_tasks.load(Ordering::SeqCst),
        opp_tasks_before,
        "warm AC-hit build must dispatch 0 bitcode CGU tasks"
    );

    let st_after_warm = coord.status().await;
    assert!(
        st_after_warm.action_cache_hits >= st_before_warm.action_cache_hits + 2,
        "expected >= 2 AC hits on warm build (before={}, after={})",
        st_before_warm.action_cache_hits,
        st_after_warm.action_cache_hits
    );
    assert_eq!(
        st_after_warm.action_cache_misses, st_before_warm.action_cache_misses,
        "expected 0 new AC misses on warm build (before={}, after={})",
        st_before_warm.action_cache_misses, st_after_warm.action_cache_misses
    );

    let warm_profile = target2_thin_target.join("release");
    let lib_rlibs2 = find_crate_artifacts(&warm_profile, "lib_dep", "rlib");
    assert!(!lib_rlibs2.is_empty());
    let rlib_digests2: Vec<String> = lib_rlibs2.iter().map(|p| assert_is_stub(p).digest).collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests2).await;

    let app_bin2 = warm_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, "m8b-sharded-ok:427");

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8b_e2e_max_cached_binary_bytes_enforces_cap_and_retains_live_upload() {
    let ws = TempDir::new().unwrap();
    write_large_payload_workspace(ws.path());

    // --- Part A: Write-side cap enforcement (cap = 1024 bytes) ---
    {
        let mut coord = TestCoordinator::start_with_max_cached_binary_bytes(1024).await;
        let worker_proxy =
            WorkerProxy::start(coord.channel.clone(), WorkerProxyConfig::default()).await;
        let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8b-t3a", 4, false);
        coord.wait_for_worker_sysroot_lld_ready("w-m8b-t3a").await;

        let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
        let env1 = ClientTestEnv::new_with_stable_fallback().await;
        let env2 = ClientTestEnv::new_with_stable_fallback().await;

        let cfg_path = ws.path().join("shardc-t3a.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
        );
        let cfg_arg = cfg_path.to_str().unwrap();

        let out1 = env1
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
            .output()
            .await
            .unwrap();
        assert_output_ok(&out1, "m8b t3a cold build with tiny max_cached_binary_bytes=1024");

        let app_bin1 = ws.path().join("target/shardc/release/app_bin");
        assert_is_elf64_executable_0755(&app_bin1);
        let app_meta = fs::metadata(&app_bin1).unwrap();
        assert!(
            app_meta.len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
            "expected linked app_bin > MAX_INLINE_OUTPUT_FILE_BYTES ({}), got {}",
            MAX_INLINE_OUTPUT_FILE_BYTES,
            app_meta.len()
        );
        let app_digest = blake3_file_digest(&app_bin1);
        let stdout1 = run_binary_stdout(&app_bin1).await;
        assert!(stdout1.starts_with("m8b-large-ok:40:"), "got {stdout1}");

        let assigned1 = worker_proxy.assigned_jobs().await;
        let app_assign1 = assigned1
            .iter()
            .find(|j| j.crate_name.as_deref() == Some("app_bin"))
            .expect("expected AssignJob for app_bin");
        assert_eq!(app_assign1.max_cached_binary_bytes, Some(1024));
        assert!(
            worker_proxy.upload_blob_live_calls() >= 1,
            "expected UploadBlobLive to be invoked for oversized app_bin"
        );
        assert!(
            worker_proxy.live_uploaded_digests().await.contains(&app_digest),
            "expected UploadBlobLive digest list to contain app_bin digest {app_digest}"
        );

        let execs1 = client_proxy.recorded_executes().await;
        let app_req = execs1
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin"))
            .expect("expected ExecuteRequest for app_bin");
        let ac_resp = query_ac(&mut coord.exec_client, app_req, true).await;
        assert!(
            !ac_resp.hit,
            "oversized app_bin (> max_cached_binary_bytes=1024) must NOT populate AC"
        );

        // Second build in fresh target2/shardc re-executes app_bin while hitting AC for lib_dep.
        worker_proxy.clear_observations().await;
        client_proxy.clear_observations().await;
        let target2_thin_target = ws.path().join("target2/shardc");
        let mut cmd2 = env2.shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release"],
        );
        cmd2.env("CARGO_TARGET_DIR", &target2_thin_target);
        let out2 = cmd2.output().await.unwrap();
        assert_output_ok(&out2, "m8b t3a second build in fresh target2");

        let assigned2 = worker_proxy.assigned_jobs().await;
        assert!(
            assigned2.iter().all(|j| j.crate_name.as_deref() != Some("lib_dep")),
            "lib_dep must hit AC on second build, got {assigned2:?}"
        );
        assert!(
            assigned2.iter().any(|j| j.crate_name.as_deref() == Some("app_bin")),
            "uncached oversized app_bin must re-execute on worker, got {assigned2:?}"
        );
        assert!(
            worker_proxy.live_uploaded_digests().await.contains(&app_digest),
            "expected second build to also use UploadBlobLive for app_bin"
        );

        env1.shutdown_daemon().await;
        env2.shutdown_daemon().await;
        worker.shutdown().await;
        coord.shutdown().await;
    }

    // --- Part B: Lookup-side cap enforcement across Coordinator restart on same data_dir ---
    let shared_coord_dir = TempDir::new().unwrap();
    let app_req_saved: RecordedExecuteRequest;
    {
        // Populate AC + CAS with default large cap (128 MiB).
        let mut coord1 = TestCoordinator::start_on_existing_dir(
            shared_coord_dir.path(),
            shardc::config::DEFAULT_MAX_CACHED_BINARY_BYTES,
        )
        .await;
        let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, "w-m8b-t3b-1", 4, false);
        coord1.wait_for_worker_sysroot_lld_ready("w-m8b-t3b-1").await;

        let client_proxy1 = ClientGrpcProxy::start(coord1.channel.clone()).await;
        let env3 = ClientTestEnv::new_with_stable_fallback().await;
        let cfg_path = ws.path().join("shardc-t3b1.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy1.proxy_url),
        );

        let target_pop = ws.path().join("target_lookup_pop/shardc");
        let mut cmd = env3.shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        );
        cmd.env("CARGO_TARGET_DIR", &target_pop);
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "m8b t3b populate build with default 128 MiB cap");

        let execs = client_proxy1.recorded_executes().await;
        app_req_saved = execs
            .into_iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin"))
            .expect("expected ExecuteRequest for app_bin");
        let ac_hit = query_ac(&mut coord1.exec_client, &app_req_saved, true).await;
        assert!(
            ac_hit.hit,
            "expected app_bin to populate AC under 128 MiB cap"
        );

        env3.shutdown_daemon().await;
        worker1.shutdown().await;
        coord1.shutdown().await;
    }

    {
        // Restart a second TestCoordinator pointing at the same data_dir with max_cached_binary_bytes = 0.
        let mut coord2 = TestCoordinator::start_on_existing_dir(shared_coord_dir.path(), 0).await;
        let worker_proxy2 =
            WorkerProxy::start(coord2.channel.clone(), WorkerProxyConfig::default()).await;
        let worker2 = RealWorkerHandle::spawn(&worker_proxy2.proxy_url, "w-m8b-t3b-2", 4, false);
        coord2.wait_for_worker_sysroot_lld_ready("w-m8b-t3b-2").await;

        let client_proxy2 = ClientGrpcProxy::start(coord2.channel.clone()).await;
        let env4 = ClientTestEnv::new_with_stable_fallback().await;
        let cfg_path = ws.path().join("shardc-t3b2.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy2.proxy_url),
        );

        let target_warm = ws.path().join("target_lookup_warm/shardc");
        let mut cmd = env4.shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        );
        cmd.env("CARGO_TARGET_DIR", &target_warm);
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "m8b t3b warm build on restarted max_cached_binary_bytes=0");

        let assigned = worker_proxy2.assigned_jobs().await;
        assert!(
            assigned.iter().all(|j| j.crate_name.as_deref() != Some("lib_dep")),
            "lib_dep must still hit persisted AC when max_cached_binary_bytes=0, got {assigned:?}"
        );
        let app_assign = assigned
            .iter()
            .find(|j| j.crate_name.as_deref() == Some("app_bin"))
            .expect("app_bin must miss persisted AC and re-execute when max_cached_binary_bytes=0");
        assert_eq!(app_assign.max_cached_binary_bytes, Some(0));

        let app_bin_warm = target_warm.join("release/app_bin");
        assert_is_elf64_executable_0755(&app_bin_warm);
        assert!(fs::metadata(&app_bin_warm).unwrap().len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64);
        let app_digest = blake3_file_digest(&app_bin_warm);
        assert!(
            worker_proxy2.live_uploaded_digests().await.contains(&app_digest),
            "expected cap=0 re-execution to use UploadBlobLive"
        );
        let ac_miss = query_ac(&mut coord2.exec_client, &app_req_saved, true).await;
        assert!(!ac_miss.hit, "GetActionResult with is_linked_binary=true must miss when cap=0");

        let st = coord2.status().await;
        assert!(st.action_cache_hits >= 1, "expected lib_dep AC hit");
        assert!(st.action_cache_misses >= 1, "expected app_bin AC miss");

        let gar = client_proxy2.recorded_get_action_results().await;
        let execs2 = client_proxy2.recorded_executes().await;
        assert!(
            gar.iter().any(|g| g.is_linked_binary && !g.hit)
                || execs2.iter().any(|r| r.crate_name.as_deref() == Some("app_bin")),
            "expected app_bin GetActionResult/PrepareAction or 1-RTT Execute miss under cap=0, got gar={gar:?}, execs={execs2:?}"
        );
        let lib_req2 = execs2
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
            .expect("expected ExecuteRequest for lib_dep on warm build (satisfied via Coordinator AC)");
        let lib_ac = query_ac(&mut coord2.exec_client, lib_req2, false).await;
        assert!(
            lib_ac.hit,
            "expected lib_dep GetActionResult(is_linked_binary=false) hit under cap=0"
        );

        env4.shutdown_daemon().await;
        worker2.shutdown().await;
        coord2.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8b_e2e_cache_linked_binaries_false_opts_out_and_keeps_live_upload() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(coord.channel.clone(), WorkerProxyConfig::default()).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8b-t4", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8b-t4").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    write_large_payload_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build with SHARDC_CLIENT_CACHE_LINKED_BINARIES=0.
    let mut cmd1 =
        env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd1.env("SHARDC_CLIENT_CACHE_LINKED_BINARIES", "0");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8b t4 cold build with cache_linked_binaries=0");

    let execs1 = client_proxy.recorded_executes().await;
    let lib_req = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
        .expect("expected ExecuteRequest for lib_dep");
    assert!(!lib_req.no_cache, "lib_dep must keep no_cache = false");

    let app_req = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        app_req.no_cache,
        "SHARDC_CLIENT_CACHE_LINKED_BINARIES=0 must send no_cache = true for app_bin"
    );

    let app_bin1 = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    assert!(
        fs::metadata(&app_bin1).unwrap().len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected app_bin > MAX_INLINE_OUTPUT_FILE_BYTES"
    );
    let app_digest = blake3_file_digest(&app_bin1);
    let stdout1 = run_binary_stdout(&app_bin1).await;
    assert!(stdout1.starts_with("m8b-large-ok:40:"), "got {stdout1}");

    let assigned1 = worker_proxy.assigned_jobs().await;
    let app_assign1 = assigned1
        .iter()
        .find(|j| j.crate_name.as_deref() == Some("app_bin"))
        .expect("expected AssignJob for app_bin");
    assert_eq!(app_assign1.max_cached_binary_bytes, None);
    assert!(
        worker_proxy.live_uploaded_digests().await.contains(&app_digest),
        "expected UploadBlobLive to be used when cache_linked_binaries=0"
    );

    let ac_app = query_ac(&mut coord.exec_client, app_req, true).await;
    assert!(!ac_app.hit, "app_bin must NOT populate AC when cache_linked_binaries=0");

    // 2. Second build in fresh target2/shardc re-executes app_bin while hitting AC for lib_dep.
    worker_proxy.clear_observations().await;
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 =
        env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd2.env("SHARDC_CLIENT_CACHE_LINKED_BINARIES", "0")
        .env("CARGO_TARGET_DIR", &target2_thin_target);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8b t4 second build with cache_linked_binaries=0");

    let assigned2 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned2.iter().all(|j| j.crate_name.as_deref() != Some("lib_dep")),
        "lib_dep must hit AC on second build, got {assigned2:?}"
    );
    assert!(
        assigned2.iter().any(|j| j.crate_name.as_deref() == Some("app_bin")),
        "opted-out app_bin must re-execute on worker, got {assigned2:?}"
    );
    assert!(
        worker_proxy.live_uploaded_digests().await.contains(&app_digest),
        "expected second opted-out build to use UploadBlobLive"
    );

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8b_e2e_pre_m8b_worker_mixed_version_compat() {
    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerProxy::start(
        coord.channel.clone(),
        WorkerProxyConfig {
            strip_conditional_overlapped_upload: true,
            force_no_cache_for_linked_binary_on_assign: true,
        },
    )
    .await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, "w-m8b-t5-legacy", 4, false);
    coord
        .wait_for_worker_sysroot_lld_ready("w-m8b-t5-legacy")
        .await;
    assert!(
        worker_proxy
            .saw_worker_register_conditional_cap
            .load(Ordering::SeqCst),
        "real worker must advertise supports_conditional_overlapped_upload=true before proxy strips it"
    );

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    write_large_payload_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Cold build with cache_linked_binaries = true against simulated pre-M8b worker.
    let out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "m8b t5 cold build against pre-M8b worker");

    let app_bin = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert!(
        fs::metadata(&app_bin).unwrap().len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected app_bin > MAX_INLINE_OUTPUT_FILE_BYTES"
    );
    let app_digest = blake3_file_digest(&app_bin);
    let stdout = run_binary_stdout(&app_bin).await;
    assert!(stdout.starts_with("m8b-large-ok:40:"), "got {stdout}");

    // Coordinator received req.no_cache == false for app_bin.
    let execs = client_proxy.recorded_executes().await;
    let lib_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
        .expect("expected ExecuteRequest for lib_dep");
    let app_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(!app_req.no_cache, "client must send no_cache = false for app_bin");

    // Coordinator sent AssignJob.max_cached_binary_bytes == None for app_bin
    // (because worker registered supports_conditional_overlapped_upload = false).
    let assigned = worker_proxy.assigned_jobs().await;
    let app_assign = assigned
        .iter()
        .find(|j| j.crate_name.as_deref() == Some("app_bin"))
        .expect("expected AssignJob for app_bin");
    assert_eq!(
        app_assign.max_cached_binary_bytes, None,
        "Coordinator must send max_cached_binary_bytes == None to pre-M8b worker"
    );
    assert!(!app_assign.req_no_cache);

    // Pre-M8b worker used UploadBlobLive, Coordinator accepted without CasError::NotFound,
    // and skipped AC write for app_bin (while lib_dep still populated AC).
    assert!(
        worker_proxy.upload_blob_live_calls() >= 1,
        "expected UploadBlobLive from pre-M8b worker"
    );
    assert!(
        worker_proxy.live_uploaded_digests().await.contains(&app_digest),
        "expected UploadBlobLive digest list to contain app_bin digest {app_digest}"
    );

    let ac_app = query_ac(&mut coord.exec_client, app_req, true).await;
    assert!(
        !ac_app.hit,
        "Coordinator must skip AC write for pre-M8b worker linked binary completion"
    );
    let ac_lib = query_ac(&mut coord.exec_client, lib_req, false).await;
    assert!(
        ac_lib.hit,
        "lib_dep must remain unaffected and populate AC"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
