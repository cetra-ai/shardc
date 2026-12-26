#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::action_key::{compute_action_key, compute_bitcode_sharded_action_key};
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
    GetClusterStatusRequest, GlibcVersion, InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, ToolchainInfo, UploadBlobLiveAck,
    UploadBlobResponse, WorkerHeartbeat, WorkerRegister, WorkerSummary, WorkerToCoordinator,
    coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::bitcode::{
    BitcodeCodeGenSpec, compile_bc_to_obj, compress_bitcode_inline, decompress_bitcode_inline,
    target_arch_from_triple,
};
use shardc::worker::codegen_plugin::is_nightly_release;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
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
            .env("SHARDC_CGU_SHARDING", "1")
            .env("SHARDC_HEDGE_DELAY_MS", "0")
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
    async fn start_bitcode_enabled() -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.enable_bitcode_sharding = true;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 0;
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
                "timed out waiting for worker {worker_id} to advertise bitcode+lld readiness; last status: {st:?}"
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
    async fn spawn_and_wait_ready(
        coord: &mut TestCoordinator,
        coordinator_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
    ) -> (Self, WorkerSummary) {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coordinator_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = true;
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

        let handle = Self {
            _owned_dir: owned,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        };
        let summary = coord
            .wait_for_worker_bitcode_and_lld_ready(worker_id, tc)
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
    assert_eq!(
        resp.digest, digest,
        "CAS upload_blob returned mismatched digest"
    );
    assert_eq!(
        resp.committed_bytes,
        bytes.len() as u64,
        "CAS upload_blob returned mismatched committed_bytes"
    );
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
    has_sysroot_tree_bundle: bool,
    sysroot_digest: Option<String>,
    action_key: String,
    bitcode_action_key: Option<String>,
}

#[derive(Debug, Clone)]
struct RecordedExecuteCompletion {
    crate_name: Option<String>,
    is_test: bool,
    link_mode: i32,
    was_sharded: bool,
    accepted_sharded_flags: Vec<bool>,
    exit_code: i32,
}

#[derive(Debug, Clone)]
struct RecordedExecuteLinkFallback {
    crate_name: Option<String>,
    missing_native_libs: Vec<String>,
}

struct CountingGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
    recorded_link_fallbacks: Arc<Mutex<Vec<RecordedExecuteLinkFallback>>>,
    task: JoinHandle<()>,
}

impl Drop for CountingGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CountingGrpcProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let downloaded_digests = Arc::new(Mutex::new(Vec::new()));
        let inlined_output_digests = Arc::new(Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let recorded_completions = Arc::new(Mutex::new(Vec::new()));
        let recorded_link_fallbacks = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::clone(&downloaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            inlined_output_digests: Arc::clone(&inlined_output_digests),
            recorded_executes: Arc::clone(&recorded_executes),
            recorded_completions: Arc::clone(&recorded_completions),
            recorded_link_fallbacks: Arc::clone(&recorded_link_fallbacks),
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
            recorded_link_fallbacks,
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

    async fn recorded_link_fallbacks(&self) -> Vec<RecordedExecuteLinkFallback> {
        self.recorded_link_fallbacks.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
        self.recorded_completions.lock().await.clear();
        self.recorded_link_fallbacks.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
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
        let mut inbound = request.into_inner();
        let (up_tx, up_rx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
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
    recorded_link_fallbacks: Arc<Mutex<Vec<RecordedExecuteLinkFallback>>>,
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
        let resp = self
            .client()
            .get_action_result(request.into_inner())
            .await?;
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
        let resp = self.client().prepare_action(request.into_inner()).await?;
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
        let sysroot_digest = req
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "sysroot" && f.kind == InputKind::TreeBundle as i32)
            .map(|f| f.digest.clone());
        let has_sysroot_tree_bundle = sysroot_digest.is_some();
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
                has_sysroot_tree_bundle,
                sysroot_digest,
                action_key,
                bitcode_action_key,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
        let inlined_output_digests = Arc::clone(&self.inlined_output_digests);
        let recorded_completions = Arc::clone(&self.recorded_completions);
        let recorded_link_fallbacks = Arc::clone(&self.recorded_link_fallbacks);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            let mut accepted_sharded_flags = Vec::new();
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if !ev.inline_blobs.is_empty() {
                            let mut inlined = inlined_output_digests.lock().await;
                            for blob in &ev.inline_blobs {
                                inlined.push(blob.digest.clone());
                            }
                        }
                        match &ev.event {
                            Some(execute_event::Event::AcceptedJobId(_)) => {
                                accepted_sharded_flags.push(ev.is_sharded);
                            }
                            Some(execute_event::Event::LinkFallback(fb)) => {
                                recorded_link_fallbacks.lock().await.push(
                                    RecordedExecuteLinkFallback {
                                        crate_name: crate_name.clone(),
                                        missing_native_libs: fb.missing_native_libs.clone(),
                                    },
                                );
                            }
                            Some(execute_event::Event::Completed(res)) => {
                                recorded_completions.lock().await.push(
                                    RecordedExecuteCompletion {
                                        crate_name: crate_name.clone(),
                                        is_test,
                                        link_mode,
                                        was_sharded: ev.was_sharded,
                                        accepted_sharded_flags: accepted_sharded_flags.clone(),
                                        exit_code: res.exit_code,
                                    },
                                );
                            }
                            _ => {}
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
struct RecordedJobLinkFallback {
    crate_name: Option<String>,
    missing_native_libs: Vec<String>,
}

#[derive(Debug, Clone)]
struct RecordedAssignJob {
    crate_name: Option<String>,
    link_mode: i32,
    bitcode_sharded: bool,
}

struct WorkerControlProxy {
    proxy_url: String,
    job_link_fallbacks: Arc<Mutex<Vec<RecordedJobLinkFallback>>>,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerControlProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerControlProxy {
    async fn start(upstream_channel: Channel) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let job_link_fallbacks = Arc::new(Mutex::new(Vec::new()));
        let assigned_jobs = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::new(Mutex::new(Vec::new())),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream: upstream_channel,
            job_link_fallbacks: Arc::clone(&job_link_fallbacks),
            assigned_jobs: Arc::clone(&assigned_jobs),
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
            job_link_fallbacks,
            assigned_jobs,
            task,
        }
    }

    async fn job_link_fallbacks(&self) -> Vec<RecordedJobLinkFallback> {
        self.job_link_fallbacks.lock().await.clone()
    }

    async fn assigned_jobs(&self) -> Vec<RecordedAssignJob> {
        self.assigned_jobs.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.job_link_fallbacks.lock().await.clear();
        self.assigned_jobs.lock().await.clear();
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    job_link_fallbacks: Arc<Mutex<Vec<RecordedJobLinkFallback>>>,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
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
        let job_crates: Arc<Mutex<HashMap<String, Option<String>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let job_link_fallbacks = Arc::clone(&self.job_link_fallbacks);
        let job_crates_in = Arc::clone(&job_crates);
        tokio::spawn(async move {
            while let Ok(Some(msg)) = worker_in.message().await {
                if let Some(worker_to_coordinator::Msg::JobLinkFallback(fb)) = &msg.msg {
                    let crate_name = job_crates_in.lock().await.get(&fb.job_id).cloned().flatten();
                    job_link_fallbacks
                        .lock()
                        .await
                        .push(RecordedJobLinkFallback {
                            crate_name,
                            missing_native_libs: fb.missing_native_libs.clone(),
                        });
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
        let job_crates_out = Arc::clone(&job_crates);
        let assigned_jobs = Arc::clone(&self.assigned_jobs);
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(ref assign)) = msg.msg
                            && let Some(ref req) = assign.request
                        {
                            let crate_name = request_crate_name(req).map(ToString::to_string);
                            job_crates_out
                                .lock()
                                .await
                                .insert(assign.job_id.clone(), crate_name.clone());
                            assigned_jobs.lock().await.push(RecordedAssignJob {
                                crate_name,
                                link_mode: req.link_mode,
                                bitcode_sharded: assign.bitcode_shard_spec.is_some(),
                            });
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

fn assert_output_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

async fn run_binary_stdout_with_ld_library_path(
    bin_path: &Path,
    ld_library_path: Option<&OsStr>,
) -> String {
    let mut cmd = Command::new(bin_path);
    cmd.env_remove("LD_LIBRARY_PATH");
    if let Some(val) = ld_library_path {
        cmd.env("LD_LIBRARY_PATH", val);
    }
    let out = cmd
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
        "expected real non-stub executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real non-stub bytes at {}",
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
    client_proxy: &CountingGrpcProxy,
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

fn init_test_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e2_e2e_thin_target_cargo_release_bin_and_test_cross_arch_bitcode_sharded_zero_rlib_downloads() {
    init_test_tracing();
    let Some(tc) = find_host_bitcode_and_lld_toolchain() else {
        eprintln!(
            "skipping m7e2_e2e_thin_target_cargo_release_bin_and_test_cross_arch_bitcode_sharded_zero_rlib_downloads: no bitcode+lld toolchain found"
        );
        return;
    };
    let toolchain_hint = effective_rustup_toolchain(&tc);

    let mut coord = TestCoordinator::start_bitcode_enabled().await;
    let coord_url = coord.coord_url.clone();
    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_ready(&mut coord, &coord_url, "real-host-s0", 4, &tc)
            .await;

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_opposite_arch_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        &tc.info.host_triple,
        Arc::clone(&opp_tasks),
        Arc::clone(&compiled_cgu_ids),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(toolchain_hint);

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
            "{}\nfn main() {{\n    println!(\"m7e2-bin:{{}}\", sum_modules(2).wrapping_add(lib_dep::base_offset(5)));\n}}\n",
            multi_module_functions_src()
        ),
    );
    write_file(
        &ws.path().join("app_bin/tests/it_test.rs"),
        &format!(
            "{}\n#[test]\nfn it_works() {{\n    let total = sum_modules(2).wrapping_add(lib_dep::base_offset(5));\n    assert_eq!(total, 427);\n}}\n",
            multi_module_functions_src()
        ),
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncgu_sharding = true\nthin_target = true\nthin_binaries = \"off\"\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Build release binary (`app_bin`) under thin ./target + cross-arch bitcode sharding.
    let out_build = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_build, "m7e2 test 1 cargo build --release");

    let cgu_ids_after_build = compiled_cgu_ids.lock().await.clone();
    assert!(
        cgu_ids_after_build.iter().any(|id| id.contains("app_bin")),
        "expected simulated opposite-arch worker to compile >= 1 CGU for app_bin, saw {cgu_ids_after_build:?}"
    );

    // 2. Build release integration test (`it_test`) without running it.
    let out_test = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_test, "m7e2 test 1 cargo test --release --no-run");

    let cgu_ids_after_test = compiled_cgu_ids.lock().await.clone();
    let test_only_cgus = &cgu_ids_after_test[cgu_ids_after_build.len()..];
    assert!(
        test_only_cgus.iter().any(|id| id.contains("it_test")),
        "expected simulated opposite-arch worker to compile >= 1 CGU for it_test, saw {test_only_cgus:?}"
    );

    // Verify ExecuteRequests & Completions for app_bin and it_test.
    let execs = client_proxy.recorded_executes().await;
    let app_bin_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_bin_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(app_bin_req.has_sysroot_tree_bundle);
    assert!(
        !app_bin_req.no_cache,
        "ClientVirtualSysroot app_bin must set no_cache = false when cache_linked_binaries is enabled"
    );
    assert!(
        app_bin_req.bitcode_action_key.is_some(),
        "ClientVirtualSysroot bitcode-sharded app_bin must compute a bitcode_action_key"
    );

    let it_test_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("it_test") && r.is_test)
        .expect("expected ExecuteRequest for it_test");
    assert_eq!(it_test_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(it_test_req.has_sysroot_tree_bundle);
    assert!(!it_test_req.no_cache);

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("app_bin")
                && !c.is_test
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
                && c.was_sharded
        }),
        "expected bitcode-sharded ClientVirtualSysroot completion for app_bin, got {completions:?}"
    );
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("it_test")
                && c.is_test
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
                && c.was_sharded
        }),
        "expected bitcode-sharded ClientVirtualSysroot completion for it_test, got {completions:?}"
    );

    // Verify Action Cache IS populated for M7e-2 sharded ClientVirtualSysroot app_bin.
    let ac_resp = coord
        .exec_client
        .get_action_result(GetActionResultRequest {
            action_key: app_bin_req.action_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: app_bin_req.bitcode_action_key.clone(),
            is_linked_binary: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_resp.hit,
        "M7e-2 sharded ClientVirtualSysroot app_bin must populate Action Cache via bitcode_action_key"
    );

    // Verify lib_dep.rlib remains a thin ./target stub and was NEVER downloaded or inlined.
    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_rlibs = find_crate_artifacts(&thin_target_profile, "lib_dep", "rlib");
    assert!(!lib_rlibs.is_empty(), "expected lib_dep .rlib stub");
    let rlib_digests: Vec<String> = lib_rlibs.iter().map(|p| assert_is_stub(p).digest).collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    // Verify both linked binaries exist on disk, are ELF64 0o755, and run cleanly.
    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "m7e2-bin:427"
    );

    let test_bins = find_test_binaries(&thin_target_profile, "it_test");
    assert_eq!(
        test_bins.len(),
        1,
        "expected exactly 1 compiled test binary for it_test, got {test_bins:?}"
    );
    assert_is_elf64_executable_0755(&test_bins[0]);
    let test_stdout = run_binary_stdout_with_ld_library_path(&test_bins[0], None).await;
    assert!(
        test_stdout.contains("1 passed"),
        "expected it_test stdout to contain '1 passed', got:\n{test_stdout}"
    );

    env.shutdown_daemon().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e2_e2e_client_virtual_sysroot_bitcode_sharded_reactive_link_fallback() {
    init_test_tracing();
    let Some(tc) = find_host_bitcode_and_lld_toolchain() else {
        eprintln!(
            "skipping m7e2_e2e_client_virtual_sysroot_bitcode_sharded_reactive_link_fallback: no bitcode+lld toolchain found"
        );
        return;
    };
    let toolchain_hint = effective_rustup_toolchain(&tc);

    let mut coord = TestCoordinator::start_bitcode_enabled().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone()).await;
    let (real_w0, _) = RealWorkerHandle::spawn_and_wait_ready(
        &mut coord,
        &worker_proxy.proxy_url,
        "real-host-s0",
        2,
        &tc,
    )
    .await;

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_opposite_arch_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        &tc.info.host_triple,
        Arc::clone(&opp_tasks),
        Arc::clone(&compiled_cgu_ids),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(toolchain_hint);

    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path().join("ext_libs");
    let ext_build = ext_tmp.path().join("ext_build");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::create_dir_all(&ext_build).unwrap();

    let react_c = ext_build.join("extreact.c");
    write_file(&react_c, "int react_val(void) { return 55; }\n");
    let react_so = ext_dir.join("libextreact.so");
    let out_cc = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-Wl,-soname,libextreact.so"])
        .arg(&react_c)
        .arg("-o")
        .arg(&react_so)
        .output()
        .expect("compile libextreact.so");
    assert_output_ok(&out_cc, "compile libextreact.so");

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"attr_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("attr_lib/Cargo.toml"),
        "[package]\nname = \"attr_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    // Emit ONLY native search dir; omit cargo:rustc-link-lib so extreact is discovered
    // reactively via worker JobLinkFallback { missing_native_libs: ["extreact"] }.
    write_file(
        &ws.path().join("attr_lib/build.rs"),
        &format!(
            "fn main() {{\n    println!(\"cargo:rustc-link-search=native={}\");\n}}\n",
            ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("attr_lib/src/lib.rs"),
        r#"#[link(name = "extreact")]
extern "C" {
    fn react_val() -> i32;
}

pub fn get_react() -> i32 {
    unsafe { react_val() }
}
"#,
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nattr_lib = { path = \"../attr_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"react:{{}}:{{}}\", attr_lib::get_react(), sum_modules(1));\n}}\n",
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
    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "m7e2 test 2 cargo build --release");

    // Verify worker emitted JobLinkFallback and coordinator forwarded ExecuteEvent::LinkFallback directly to client.
    let worker_fallbacks = worker_proxy.job_link_fallbacks().await;
    assert!(
        worker_fallbacks.iter().any(|fb| {
            fb.crate_name.as_deref() == Some("app_bin")
                && fb.missing_native_libs == vec!["extreact".to_string()]
        }),
        "expected JobLinkFallback for app_bin with missing_native_libs=[\"extreact\"], got {worker_fallbacks:?}"
    );
    let client_fallbacks = client_proxy.recorded_link_fallbacks().await;
    assert!(
        client_fallbacks.iter().any(|fb| {
            fb.crate_name.as_deref() == Some("app_bin")
                && fb.missing_native_libs == vec!["extreact".to_string()]
        }),
        "expected coordinator to forward ExecuteEvent::LinkFallback directly to client, got {client_fallbacks:?}"
    );

    let execs = client_proxy.recorded_executes().await;
    let app_execs: Vec<&RecordedExecuteRequest> = execs
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .collect();
    assert_eq!(
        app_execs.len(),
        2,
        "expected exactly 2 remote ExecuteRequests for app_bin (initial + 1 reactive retry), got {app_execs:?}"
    );
    assert_eq!(app_execs[0].link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert_eq!(app_execs[1].link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(app_execs[0].has_sysroot_tree_bundle);
    assert!(app_execs[1].has_sysroot_tree_bundle);
    assert_ne!(
        app_execs[0].sysroot_digest, app_execs[1].sysroot_digest,
        "reactive retry must upload an augmented sysroot TreeBundle digest"
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("app_bin")
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
                && c.was_sharded
        }),
        "expected bitcode-sharded ClientVirtualSysroot completion for app_bin, got {completions:?}"
    );

    let cgu_ids = compiled_cgu_ids.lock().await.clone();
    assert!(
        cgu_ids.iter().any(|id| id.contains("app_bin")),
        "expected simulated opposite-arch worker to compile >= 1 CGU for app_bin, saw {cgu_ids:?}"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let attr_rlibs = find_crate_artifacts(&thin_target_profile, "attr_lib", "rlib");
    assert!(!attr_rlibs.is_empty(), "expected attr_lib .rlib stub");
    let rlib_digests: Vec<String> = attr_rlibs.iter().map(|p| assert_is_stub(p).digest).collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, Some(ext_dir.as_os_str())).await,
        "react:55:266"
    );

    env.shutdown_daemon().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e2_e2e_client_virtual_sysroot_shard0_disconnect_falls_back_unsharded_remote() {
    let Some(tc) = find_host_bitcode_and_lld_toolchain() else {
        eprintln!(
            "skipping m7e2_e2e_client_virtual_sysroot_shard0_disconnect_falls_back_unsharded_remote: no bitcode+lld toolchain found"
        );
        return;
    };
    let toolchain_hint = effective_rustup_toolchain(&tc);

    let mut coord = TestCoordinator::start_bitcode_enabled().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone()).await;
    let (real_w0, real_summary) = RealWorkerHandle::spawn_and_wait_ready(
        &mut coord,
        &worker_proxy.proxy_url,
        "real-host-healthy",
        2,
        &tc,
    )
    .await;

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_opposite_arch_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        &tc.info.host_triple,
        Arc::clone(&opp_tasks),
        Arc::clone(&compiled_cgu_ids),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(toolchain_hint);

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
        "#[inline(never)]\npub fn helper(x: u64) -> u64 { x.wrapping_add(7) }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"dc-fallback:{{}}\", sum_modules(1).wrapping_add(lib_dep::helper(10)));\n}}\n",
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

    // Build lib_dep first so it becomes a thin ./target stub on disk before connecting the disconnecting mock Shard 0.
    let out_lib = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_dep"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_lib, "m7e2 test 3 pre-build lib_dep");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_rlibs = find_crate_artifacts(&thin_target_profile, "lib_dep", "rlib");
    assert!(!lib_rlibs.is_empty(), "expected lib_dep .rlib stub");
    let rlib_digests: Vec<String> = lib_rlibs.iter().map(|p| assert_is_stub(p).digest).collect();

    client_proxy.clear_observations().await;
    worker_proxy.clear_observations().await;

    // Connect a higher-ranked mock Shard 0 worker that disconnects immediately upon receiving app_bin's AssignJob.
    let real_eff = real_summary.speed_score / (1.0 + real_summary.rtt_ms / 100.0);
    let mock_shard0_speed = real_eff.max(1.0) * 50.0;
    let host_tc = real_summary
        .toolchains
        .iter()
        .find(|info| {
            info.commit_hash == tc.info.commit_hash
                && info.host_triple == tc.info.host_triple
                && info.bitcode_sharding_supported
                && info.supports_sysroot_lld_linking
        })
        .expect("real worker must advertise bitcode+lld host toolchain")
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
        true,
        vec![host_tc],
        move |assign, _| {
            assert!(
                assign.bitcode_shard_spec.is_some(),
                "expected BitcodeShardSpec on Shard 0 AssignJob, got {assign:?}"
            );
            let req = assign.request.as_ref().expect("AssignJob missing request");
            assert_eq!(request_crate_name(req), Some("app_bin"));
            assert_eq!(req.link_mode, LinkMode::ClientVirtualSysroot as i32);
            mock_s0_assigns_c.fetch_add(1, Ordering::SeqCst);
            // Drop WorkerSession stream immediately to simulate Shard 0 disconnect.
            false
        },
        |task, _| {
            panic!("mock Shard 0 worker unexpectedly received BitcodeCguTask: {task:?}");
        },
    )
    .await;
    coord.wait_for_worker_count(3).await;

    // Build app_bin: mock Shard 0 disconnects -> coordinator falls back transparently to unsharded remote ClientVirtualSysroot on real_w0.
    let out_bin = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "m7e2 test 3 cargo build --release -p app_bin");

    assert_eq!(
        mock_s0_assigns.load(Ordering::SeqCst),
        1,
        "mock Shard 0 must receive app_bin AssignJob once before disconnecting"
    );

    let completions = client_proxy.recorded_completions().await;
    let app_comp = completions
        .iter()
        .find(|c| c.crate_name.as_deref() == Some("app_bin") && !c.is_test)
        .expect("expected completion for app_bin");
    assert_eq!(app_comp.exit_code, 0);
    assert_eq!(app_comp.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        !app_comp.was_sharded,
        "unsharded fallback must report was_sharded == false"
    );
    assert_eq!(
        app_comp.accepted_sharded_flags,
        vec![true, false],
        "expected sharded attempt followed by unsharded fallback AcceptedJobId"
    );

    let real_assigns = worker_proxy.assigned_jobs().await;
    assert!(
        real_assigns.iter().any(|j| {
            j.crate_name.as_deref() == Some("app_bin")
                && j.link_mode == LinkMode::ClientVirtualSysroot as i32
                && !j.bitcode_sharded
        }),
        "expected healthy real worker to execute unsharded ClientVirtualSysroot fallback for app_bin, got {real_assigns:?}"
    );

    // Verify 100% thin ./target: lib_dep.rlib remained a stub and was never downloaded/inlined.
    for p in &lib_rlibs {
        assert_is_stub(p);
    }
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "dc-fallback:283"
    );

    env.shutdown_daemon().await;
    mock_shard0.shutdown().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m7e2_e2e_thin_lto_bin_excluded_from_bitcode_sharding_links_unsharded() {
    let Some(tc) = find_host_bitcode_and_lld_toolchain() else {
        eprintln!(
            "skipping m7e2_e2e_thin_lto_bin_excluded_from_bitcode_sharding_links_unsharded: no bitcode+lld toolchain found"
        );
        return;
    };
    let toolchain_hint = effective_rustup_toolchain(&tc);

    let mut coord = TestCoordinator::start_bitcode_enabled().await;
    let coord_url = coord.coord_url.clone();
    let (real_w0, _) =
        RealWorkerHandle::spawn_and_wait_ready(&mut coord, &coord_url, "real-host-s0", 2, &tc)
            .await;

    let opp_tasks = Arc::new(AtomicUsize::new(0));
    let compiled_cgu_ids = Arc::new(Mutex::new(Vec::new()));
    let opp_worker = spawn_opposite_arch_bitcode_worker(
        coord.channel.clone(),
        "sim-opp-arch-w1",
        &tc.info.host_triple,
        Arc::clone(&opp_tasks),
        Arc::clone(&compiled_cgu_ids),
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new(toolchain_hint);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\nlto = \"thin\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"thin-lto:{{}}\", sum_modules(3));\n}}\n",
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
    let out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "m7e2 test 4 cargo build --release with lto=thin");

    let execs = client_proxy.recorded_executes().await;
    let app_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(app_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(app_req.has_sysroot_tree_bundle);

    let completions = client_proxy.recorded_completions().await;
    let app_comp = completions
        .iter()
        .find(|c| c.crate_name.as_deref() == Some("app_bin") && !c.is_test)
        .expect("expected completion for app_bin");
    assert_eq!(app_comp.exit_code, 0);
    assert_eq!(app_comp.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        !app_comp.was_sharded,
        "-C lto=thin binary must NOT be bitcode-sharded"
    );
    assert_eq!(
        app_comp.accepted_sharded_flags,
        vec![false],
        "-C lto=thin binary must be accepted unsharded"
    );

    assert_eq!(
        opp_tasks.load(Ordering::SeqCst),
        0,
        "expected 0 BitcodeCguTasks dispatched to opposite-arch worker for -C lto=thin binary"
    );
    assert!(compiled_cgu_ids.lock().await.is_empty());

    let app_bin = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "thin-lto:378"
    );

    env.shutdown_daemon().await;
    opp_worker.shutdown().await;
    real_w0.shutdown().await;
}
