use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::cas::{
    CasBlobKey, CasKeyMode, CasStore, decode_inline_blob, decompress_chunk, encode_blob_chunks,
};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    BatchDownloadBlobsRequest, ClusterStatus, FindMissingBlobsRequest, GetClusterStatusRequest,
    InputKind, JobCompleted, JobExecutionError, JobLinkFallback, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    ToolchainInfo, WorkerHeartbeat, WorkerRegister, WorkerToCoordinator, batch_download_blob_event,
    coordinator_to_worker, worker_to_coordinator,
};
use shardc::worker::executor::{
    ExecutionContext, ExecutionOutcome, Executor, LocalProcessExecutor, OutputUploader,
};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::sandbox::SandboxManager;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use shardc::worker::tree_cache::WorkerTreeCache;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};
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
    data_dir: PathBuf,
    _owned_dir: Option<WritableTempDir>,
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
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();
        Self::spawn_in_dir(
            coord_url,
            worker_id,
            max_concurrent_jobs,
            Config::default().worker.cas_max_bytes,
            data_dir,
            Some(owned),
        )
    }

    fn spawn_at(
        coord_url: &str,
        worker_id: Option<&str>,
        max_concurrent_jobs: u32,
        cas_max_bytes: u64,
        data_dir: PathBuf,
    ) -> Self {
        Self::spawn_in_dir(
            coord_url,
            worker_id,
            max_concurrent_jobs,
            cas_max_bytes,
            data_dir,
            None,
        )
    }

    fn spawn_in_dir(
        coord_url: &str,
        worker_id: Option<&str>,
        max_concurrent_jobs: u32,
        cas_max_bytes: u64,
        data_dir: PathBuf,
        owned_dir: Option<WritableTempDir>,
    ) -> Self {
        let mut worker_cfg = Config {
            data_dir: Some(data_dir.clone()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.cas_max_bytes = cas_max_bytes;
        worker_cfg.worker.allow_root = true;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            data_dir,
            _owned_dir: owned_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn cas_dir(&self) -> PathBuf {
        self.data_dir.join("worker").join("cas")
    }

    fn trees_dir(&self) -> PathBuf {
        self.cas_dir().join("trees")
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

struct CoordCasUploader {
    cas: Arc<CasStore>,
}

#[async_trait::async_trait]
impl OutputUploader for CoordCasUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        self.cas
            .put_bytes(Some(digest), false, &data, Duration::from_secs(60))?;
        Ok(())
    }
}

type ManifestSummary = Vec<(String, i32)>;

struct LegacyWorkerHandle {
    _worker_dir: TempDir,
    assigned_jobs: Arc<AtomicUsize>,
    saw_tree_bundle_count: Arc<AtomicUsize>,
    assigned_manifests: Arc<Mutex<Vec<ManifestSummary>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Drop for LegacyWorkerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl LegacyWorkerHandle {
    async fn connect(
        channel: Channel,
        coord_cas: Arc<CasStore>,
        worker_id: &str,
        speed_score: f64,
    ) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let cas_dir = worker_dir.path().join("cas");
        let work_dir = worker_dir.path().join("work");
        let sandbox_mgr = Arc::new(
            SandboxManager::new(cas_dir, work_dir, 64 * 1024 * 1024, true)
                .expect("legacy sandbox manager"),
        );

        let discovered: Vec<DiscoveredToolchain> = discover_toolchains();
        let toolchains: Vec<ToolchainInfo> = discovered.iter().map(|tc| tc.info.clone()).collect();
        assert!(
            !toolchains.is_empty(),
            "host must have at least one discovered rustc toolchain"
        );

        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let glibc_version = detect_glibc_version();
        let (out_tx, out_rx) = mpsc::channel::<WorkerToCoordinator>(64);
        out_tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                    worker_id: worker_id.to_string(),
                    cpu_cores: 2,
                    max_concurrent_jobs: 2,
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
        match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => {
                assert_eq!(reg.worker_id, worker_id);
            }
            other => panic!("expected WorkerRegistered, got {other:?}"),
        }

        let assigned_jobs = Arc::new(AtomicUsize::new(0));
        let saw_tree_bundle_count = Arc::new(AtomicUsize::new(0));
        let assigned_manifests = Arc::new(Mutex::new(Vec::new()));
        let assigned_jobs_c = Arc::clone(&assigned_jobs);
        let saw_tree_bundle_c = Arc::clone(&saw_tree_bundle_count);
        let assigned_manifests_c = Arc::clone(&assigned_manifests);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            let mut hb_tick = tokio::time::interval(Duration::from_millis(500));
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
                                    assigned_jobs_c.fetch_add(1, Ordering::SeqCst);
                                    let req = assign.request.expect("AssignJob missing request");
                                    let summary: Vec<(String, i32)> = req
                                        .input_manifest
                                        .iter()
                                        .map(|f| (f.canonical_path.clone(), f.kind))
                                        .collect();
                                    if req
                                        .input_manifest
                                        .iter()
                                        .any(|f| f.kind == InputKind::TreeBundle as i32)
                                    {
                                        saw_tree_bundle_c.fetch_add(1, Ordering::SeqCst);
                                    }
                                    assigned_manifests_c.lock().await.push(summary);

                                    let rustc_bin = discovered
                                        .iter()
                                        .find(|tc| tc.info.commit_hash == req.rustc_commit_hash)
                                        .unwrap_or(&discovered[0])
                                        .rustc_bin
                                        .clone();

                                    let mgr = Arc::clone(&sandbox_mgr);
                                    let coord_cas_c = Arc::clone(&coord_cas);
                                    let tx = out_tx.clone();
                                    let job_id = assign.job_id.clone();

                                    tokio::spawn(async move {
                                        let mut inline_map = HashMap::new();
                                        for ib in req.inline_inputs {
                                            if let Ok((d, raw)) =
                                                decode_inline_blob(ib, MAX_GRPC_MESSAGE_BYTES)
                                            {
                                                inline_map.insert(d, raw);
                                            }
                                        }
                                        for entry in &req.input_manifest {
                                            if entry.kind != InputKind::Regular as i32 {
                                                continue;
                                            }
                                            let key = CasBlobKey::new(&entry.digest, entry.is_executable);
                                            if mgr.cas.pin(&key, Duration::from_secs(60)).is_ok() {
                                                continue;
                                            }
                                            let bytes = if let Some(b) = inline_map.get(&entry.digest) {
                                                b.clone()
                                            } else {
                                                coord_cas_c
                                                    .read_bytes(&CasBlobKey::new(&entry.digest, false))
                                                    .expect("legacy worker missing input in coordinator CAS")
                                            };
                                            mgr.cas
                                                .put_bytes(
                                                    Some(&entry.digest),
                                                    entry.is_executable,
                                                    &bytes,
                                                    Duration::from_secs(60),
                                                )
                                                .expect("legacy worker CAS put_bytes");
                                        }

                                        let manifest = req.input_manifest.clone();
                                        let jid = job_id.clone();
                                        let mgr_c = Arc::clone(&mgr);
                                        let sandbox = tokio::task::spawn_blocking(move || {
                                            mgr_c.materialize(&jid, &manifest)
                                        })
                                        .await
                                        .unwrap()
                                        .unwrap();

                                        let uploader: Arc<dyn OutputUploader> =
                                            Arc::new(CoordCasUploader { cas: coord_cas_c });
                                        let (_cancel_tx, cancel_rx) = oneshot::channel();
                                        let start = Instant::now();
                                        let outcome = LocalProcessExecutor::new()
                                            .execute(
                                                ExecutionContext {
                                                    job_id: job_id.clone(),
                                                    rustc_bin,
                                                    sandbox,
                                                    normalized_args: req.normalized_args,
                                                    normalized_env: req.normalized_env,
                                                    timeout: Duration::from_secs(60),
                                                    jobserver_fifo: None,
                                                    pipelined_tx: None,
                                                    shard_execution: None,
                                                    link_mode: LinkMode::None,
                                                    worker_glibc: None,
                                                    sysroot_lld: None,
                                                    bitcode_shard: None,
                                                    parallel_frontend_threads: 0,
                                                    cpu_slots: 1,
                                                    slot_control_tx: None,
                                                    rustdoc_test: None,
                                                    dtlto_config: None,
                                                    min_memory_bytes: 0,
                                                    real_ws_manifest_root: None,
                                                    post_link_bg_tx: None,
                                                    fast_rmeta: None,
                                                },
                                                cancel_rx,
                                                uploader,
                                            )
                                            .await;
                                        let duration_ms = start.elapsed().as_millis() as u64;

                                        let reply = match outcome {
                                            ExecutionOutcome::Completed {
                                                result,
                                                inline_outputs,
                                                dtlto_fallback,
                                                dtlto_telemetry,
                                                fast_rmeta_mismatch: _,
                                            } => WorkerToCoordinator {
                                                msg: Some(worker_to_coordinator::Msg::JobCompleted(
                                                    JobCompleted {
                                                        job_id,
                                                        result: Some(result),
                                                        duration_ms,
                                                        inline_outputs,
                                                        dtlto_telemetry,
                                                        dtlto_fallback,
                                                        binary_delta: None,
                                                        fast_rmeta_mismatch: false,
                                                    },
                                                )),
                                            },
                                            ExecutionOutcome::ExecutionError(reason) => {
                                                WorkerToCoordinator {
                                                    msg: Some(worker_to_coordinator::Msg::JobError(
                                                        JobExecutionError { job_id, reason },
                                                    )),
                                                }
                                            }
                                            ExecutionOutcome::ShardCompleted { .. } => {
                                                WorkerToCoordinator {
                                                    msg: Some(worker_to_coordinator::Msg::JobError(
                                                        JobExecutionError {
                                                            job_id,
                                                            reason: "unexpected shard outcome"
                                                                .to_string(),
                                                        },
                                                    )),
                                                }
                                            }
                                            ExecutionOutcome::LinkFallback {
                                                reason,
                                                missing_native_libs,
                                            } => WorkerToCoordinator {
                                                msg: Some(
                                                    worker_to_coordinator::Msg::JobLinkFallback(
                                                        JobLinkFallback {
                                                            job_id,
                                                            reason,
                                                            missing_native_libs,
                                                        },
                                                    ),
                                                ),
                                            },
                                        };
                                        let _ = tx.send(reply).await;
                                    });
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
            _worker_dir: worker_dir,
            assigned_jobs,
            saw_tree_bundle_count,
            assigned_manifests,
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

fn collect_extracted_tree_dirs(trees_dir: &Path) -> Vec<PathBuf> {
    if !trees_dir.is_dir() {
        return Vec::new();
    }
    WalkDir::new(trees_dir)
        .min_depth(3)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_dir())
        .map(|e| e.into_path())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_tree_bundle_multi_crate_build_with_out_dir_symlinks_and_cargo_markers() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-bundle-multi"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"gen_lib\", \"mid_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("gen_lib/Cargo.toml"),
        "[package]\nname = \"gen_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("gen_lib/.cargo-checksum.json"),
        "{\"files\":{\"src/lib.rs\":\"deadbeef\"}}",
    );
    write_file(&ws.path().join("gen_lib/.cargo-ok"), "ok");
    write_file(&ws.path().join("gen_lib/src/real_data.txt"), "symlink-ok");
    write_file(
        &ws.path().join("gen_lib/src/helper_tool.sh"),
        "#!/bin/sh\necho tool-ok\n",
    );
    fs::set_permissions(
        ws.path().join("gen_lib/src/helper_tool.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::create_dir_all(ws.path().join("gen_lib/src/sub")).unwrap();
    symlink(
        "../real_data.txt",
        ws.path().join("gen_lib/src/sub/rel_link.txt"),
    )
    .unwrap();
    symlink(
        ws.path().join("gen_lib/src/real_data.txt"),
        ws.path().join("gen_lib/src/abs_link.txt"),
    )
    .unwrap();

    write_file(
        &ws.path().join("gen_lib/build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::create_dir_all(out_dir.join("nested")).unwrap();
    fs::write(out_dir.join("gen.rs"), "pub const GEN_NUM: i32 = 42;\n").unwrap();
    fs::write(out_dir.join("nested/note.txt"), "out-note").unwrap();
    println!("cargo:rustc-env=BUNDLE_TAG=tb-ok");
}
"#,
    );
    write_file(
        &ws.path().join("gen_lib/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
pub const REL_LINK: &str = include_str!("sub/rel_link.txt");
pub const ABS_LINK: &str = include_str!("abs_link.txt");
pub const OUT_NOTE: &str = include_str!(concat!(env!("OUT_DIR"), "/nested/note.txt"));
pub fn summary() -> String {
    format!("{}:{GEN_NUM}:{REL_LINK}:{ABS_LINK}:{OUT_NOTE}", env!("BUNDLE_TAG"))
}
"#,
    );

    write_file(
        &ws.path().join("mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngen_lib = { path = \"../gen_lib\" }\n",
    );
    write_file(
        &ws.path().join("mid_lib/src/lib.rs"),
        "pub fn mid_summary() -> String {\n    format!(\"mid({})\", gen_lib::summary())\n}\n",
    );

    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", mid_lib::mid_summary());\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "first multi-crate TreeBundle build");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        "mid(tb-ok:42:symlink-ok:symlink-ok:out-note)"
    );

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 2,
        "expected action_cache_entries >= 2 (gen_lib + mid_lib), got {}",
        st1.action_cache_entries
    );

    // Verify <worker_cas_dir>/trees/ contains the extracted gen_lib src and out trees.
    let extracted_trees = collect_extracted_tree_dirs(&worker.trees_dir());
    assert!(
        extracted_trees.len() >= 3,
        "expected >= 3 extracted trees (gen_lib src, gen_lib out, mid_lib src), found {}: {:?}",
        extracted_trees.len(),
        extracted_trees
    );

    let gen_src_tree = extracted_trees
        .iter()
        .find(|dir| dir.join("src/helper_tool.sh").is_file())
        .expect("expected extracted gen_lib src TreeBundle in worker trees/");
    assert!(
        !gen_src_tree.join(".cargo-checksum.json").exists(),
        ".cargo-checksum.json must be excluded from TreeBundle"
    );
    assert!(
        !gen_src_tree.join(".cargo-ok").exists(),
        ".cargo-ok must be excluded from TreeBundle"
    );
    assert_eq!(
        fs::metadata(gen_src_tree.join("src/helper_tool.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555,
        "executable file in extracted worker tree must have 0o555 permissions"
    );
    let rel_meta = fs::symlink_metadata(gen_src_tree.join("src/sub/rel_link.txt")).unwrap();
    assert!(rel_meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(gen_src_tree.join("src/sub/rel_link.txt")).unwrap(),
        Path::new("../real_data.txt")
    );
    let abs_meta = fs::symlink_metadata(gen_src_tree.join("src/abs_link.txt")).unwrap();
    assert!(abs_meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(gen_src_tree.join("src/abs_link.txt")).unwrap(),
        Path::new("real_data.txt")
    );

    let out_tree = extracted_trees
        .iter()
        .find(|dir| dir.join("nested/note.txt").is_file() && dir.join("gen.rs").is_file())
        .expect("expected extracted OUT_DIR TreeBundle in worker trees/");
    assert_eq!(
        fs::read_to_string(out_tree.join("nested/note.txt")).unwrap(),
        "out-note"
    );

    // Clean and rebuild: second build hits Action Cache cleanly.
    let clean_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "clean"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out, "cargo clean before cached rebuild");

    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "second cached build");
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        "mid(tb-ok:42:symlink-ok:symlink-ok:out-note)"
    );
    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= 2,
        "expected action_cache_hits >= 2 on second build, got {}",
        st2.action_cache_hits
    );

    // Third --no-cache rebuild reuses warm WorkerTreeCache entries cleanly.
    let clean_out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "clean"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out2, "cargo clean before --no-cache rebuild");

    let out3 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "--no-cache", "cargo", "build", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "third --no-cache rebuild reusing worker tree cache");
    assert_eq!(
        run_binary_stdout(&app_bin).await,
        "mid(tb-ok:42:symlink-ok:symlink-ok:out-note)"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_batch_cas_upload_and_download_mixed_found_and_not_found() {
    let coord = TestCoordinator::start().await;
    let mut cas = CasServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let zero_blob: Vec<u8> = Vec::new();
    let zero_digest = blake3::hash(&zero_blob).to_hex().to_string();
    let small_blob = b"batch-cas-small-payload".to_vec();
    let small_digest = blake3::hash(&small_blob).to_hex().to_string();
    let large_blob: Vec<u8> = (0..1_500_000usize)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let large_digest = blake3::hash(&large_blob).to_hex().to_string();
    let missing_digest = "a".repeat(64);

    let mut upload_chunks = Vec::new();
    upload_chunks.extend(encode_blob_chunks(&zero_digest, &zero_blob).unwrap());
    upload_chunks.extend(encode_blob_chunks(&small_digest, &small_blob).unwrap());
    let large_chunks = encode_blob_chunks(&large_digest, &large_blob).unwrap();
    assert!(
        large_chunks.len() > 1,
        "expected >1 MiB blob to split into multiple chunks"
    );
    upload_chunks.extend(large_chunks);

    let upload_resp = cas
        .batch_upload_blobs(tokio_stream::iter(upload_chunks))
        .await
        .expect("BatchUploadBlobs failed")
        .into_inner();
    assert_eq!(upload_resp.uploaded.len(), 3);
    assert_eq!(upload_resp.uploaded[0].digest, zero_digest);
    assert_eq!(upload_resp.uploaded[0].committed_bytes, 0);
    assert_eq!(upload_resp.uploaded[1].digest, small_digest);
    assert_eq!(
        upload_resp.uploaded[1].committed_bytes,
        small_blob.len() as u64
    );
    assert_eq!(upload_resp.uploaded[2].digest, large_digest);
    assert_eq!(
        upload_resp.uploaded[2].committed_bytes,
        large_blob.len() as u64
    );

    let missing_resp = cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![
                zero_digest.clone(),
                small_digest.clone(),
                large_digest.clone(),
                missing_digest.clone(),
            ],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(missing_resp.missing_digests, vec![missing_digest.clone()]);

    let mut dl_stream = cas
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests: vec![
                zero_digest.clone(),
                missing_digest.clone(),
                large_digest.clone(),
                small_digest.clone(),
            ],
            preferred_zstd_level: 0,
        })
        .await
        .expect("BatchDownloadBlobs RPC failed")
        .into_inner();

    let mut not_found = Vec::new();
    let mut reassembled: HashMap<String, Vec<u8>> = HashMap::new();
    let mut chunk_counts: HashMap<String, usize> = HashMap::new();
    let mut current_digest: Option<String> = None;
    let mut current_total_size: u64 = 0;
    let mut event_order: Vec<String> = Vec::new();

    while let Some(ev) = dl_stream
        .message()
        .await
        .expect("BatchDownloadBlobs stream aborted unexpectedly")
    {
        match ev.event.expect("BatchDownloadBlobEvent missing payload") {
            batch_download_blob_event::Event::NotFoundDigest(digest) => {
                assert!(current_digest.is_none(), "NotFoundDigest received mid-blob");
                event_order.push(digest.clone());
                not_found.push(digest);
            }
            batch_download_blob_event::Event::Chunk(chunk) => {
                let digest = if chunk.offset == 0 {
                    assert!(
                        !chunk.digest.is_empty(),
                        "chunk 0 must carry blob digest"
                    );
                    assert!(
                        current_digest.is_none(),
                        "chunk 0 received mid-blob"
                    );
                    current_digest = Some(chunk.digest.clone());
                    current_total_size = chunk.total_size;
                    reassembled.entry(chunk.digest.clone()).or_default();
                    chunk.digest.clone()
                } else {
                    current_digest
                        .clone()
                        .expect("non-zero offset chunk without active digest")
                };
                *chunk_counts.entry(digest.clone()).or_insert(0) += 1;
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
                let buf = reassembled.get_mut(&digest).unwrap();
                assert_eq!(buf.len() as u64, chunk.offset);
                buf.extend_from_slice(&raw);
                if buf.len() as u64 == current_total_size {
                    event_order.push(digest);
                    current_digest = None;
                    current_total_size = 0;
                }
            }
        }
    }

    assert!(current_digest.is_none(), "stream ended mid-blob");
    assert_eq!(
        event_order,
        vec![
            zero_digest.clone(),
            missing_digest.clone(),
            large_digest.clone(),
            small_digest.clone(),
        ]
    );
    assert_eq!(not_found, vec![missing_digest]);
    assert_eq!(reassembled.get(&zero_digest), Some(&zero_blob));
    assert_eq!(reassembled.get(&small_digest), Some(&small_blob));
    assert_eq!(reassembled.get(&large_digest), Some(&large_blob));
    assert!(chunk_counts[&large_digest] > 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_mixed_version_legacy_worker_falls_back_to_per_file() {
    let mut coord = TestCoordinator::start().await;
    let legacy_worker = LegacyWorkerHandle::connect(
        coord.channel.clone(),
        Arc::clone(&coord.state.cas),
        "w-legacy-only",
        1.0,
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("core_lib/src/helper.rs"),
        "pub fn add_ten(v: i32) -> i32 { v + 10 }\n",
    );
    write_file(
        &ws.path().join("core_lib/src/lib.rs"),
        "mod helper;\npub fn compute() -> i32 { helper::add_ten(32) }\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"legacy:{}\", core_lib::compute());\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\n",
            coord.coord_url
        ),
    );

    let out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "legacy worker per-file build");

    assert_eq!(
        run_binary_stdout(&ws.path().join("target/release/app")).await,
        "legacy:42"
    );
    assert_eq!(
        legacy_worker.assigned_jobs.load(Ordering::SeqCst),
        1,
        "expected legacy worker to compile core_lib remotely"
    );
    assert_eq!(
        legacy_worker.saw_tree_bundle_count.load(Ordering::SeqCst),
        0,
        "legacy worker must receive zero TreeBundle entries"
    );

    let manifests = legacy_worker.assigned_manifests.lock().await;
    assert_eq!(manifests.len(), 1);
    assert!(
        manifests[0]
            .iter()
            .any(|(p, k)| p == "src/src/lib.rs" && *k == InputKind::Regular as i32),
        "expected per-file Regular src/src/lib.rs entry, got {:?}",
        manifests[0]
    );
    assert!(
        manifests[0]
            .iter()
            .any(|(p, k)| p == "src/src/helper.rs" && *k == InputKind::Regular as i32),
        "expected per-file Regular src/src/helper.rs entry, got {:?}",
        manifests[0]
    );
    drop(manifests);

    let st = coord.status().await;
    assert_eq!(st.action_cache_entries, 1);

    env.shutdown_daemon().await;
    legacy_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_legacy_worker_disconnect_mid_ttl_triggers_per_file_retry() {
    let mut coord = TestCoordinator::start().await;
    let bundle_worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-bundle-ttl"), 2);
    let legacy_worker = LegacyWorkerHandle::connect(
        coord.channel.clone(),
        Arc::clone(&coord.state.cas),
        "w-legacy-ttl",
        0.1,
    )
    .await;
    coord.wait_for_worker_count(2).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crate_a\", \"app_a\", \"crate_b\", \"app_b\"]\n",
    );
    write_file(
        &ws.path().join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("crate_a/src/lib.rs"),
        "pub fn val_a() -> i32 { 11 }\n",
    );
    write_file(
        &ws.path().join("app_a/Cargo.toml"),
        "[package]\nname = \"app_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
    );
    write_file(
        &ws.path().join("app_a/src/main.rs"),
        "fn main() { println!(\"a:{}\", crate_a::val_a()); }\n",
    );

    write_file(
        &ws.path().join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("crate_b/src/lib.rs"),
        "pub fn val_b() -> i32 { 22 }\n",
    );
    write_file(
        &ws.path().join("app_b/Cargo.toml"),
        "[package]\nname = \"app_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
    );
    write_file(
        &ws.path().join("app_b/src/main.rs"),
        "fn main() { println!(\"b:{}\", crate_b::val_b()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Warm the daemon's 5s ClusterHostSnapshot with bundle_worker online (Build 1 uses TreeBundle).
    let out1 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_a"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "initial bundle build warming ClusterHostSnapshot");
    assert_eq!(
        run_binary_stdout(&ws.path().join("target/release/app_a")).await,
        "a:11"
    );
    assert_eq!(
        legacy_worker.assigned_jobs.load(Ordering::SeqCst),
        0,
        "Build 1 must run on bundle_worker, not legacy_worker"
    );
    assert!(
        !collect_extracted_tree_dirs(&bundle_worker.trees_dir()).is_empty(),
        "expected bundle_worker to extract crate_a TreeBundle"
    );

    let daemon = DaemonClient::for_socket(&env.daemon_socket);
    daemon
        .get_cluster_status(&coord.coord_url, None, Duration::from_secs(2))
        .await
        .expect("refresh daemon ClusterHostSnapshot")
        .expect("expected live ClusterStatus from coordinator");
    let snapshot_warmed_at = Instant::now();

    // 2. Disconnect bundle_worker while the daemon's 5s ClusterHostSnapshot is still warm.
    bundle_worker.shutdown().await;
    coord.wait_for_worker_count(1).await;
    assert!(
        daemon
            .has_tree_bundle_worker(&coord.coord_url)
            .await
            .unwrap(),
        "expected stale ClusterHostSnapshot to still report a tree-bundle worker"
    );

    // 3. Build 2 passes `-j 1` so `shardc cargo` sets `should_amplify_jobs = false`
    //    and skips refreshing `get_cluster_status`. Build 2 therefore attempts TreeBundle
    //    against Coordinator -> UnavailableReason("no eligible...") -> client invalidates
    //    snapshot and retries per-file remotely on legacy_worker.
    let crate_b_dir = shardc::client::classify::lexical_normalize(&ws.path().join("crate_b"));
    let crate_b_packed = shardc::tree_bundle::pack_directory(
        &crate_b_dir,
        &shardc::tree_bundle::TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        },
        Some("src/lib.rs"),
        Config::default().client.max_source_bytes,
    )
    .unwrap()
    .expect("crate_b should pack into a TreeBundle");

    let out2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-j",
                "1",
                "-p",
                "app_b",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "mid-TTL disconnect per-file fallback build");
    assert_eq!(
        run_binary_stdout(&ws.path().join("target/release/app_b")).await,
        "b:22"
    );

    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&crate_b_packed.digest, false)),
        "expected crate_b TreeBundle digest {} in coordinator CAS from initial attempt",
        crate_b_packed.digest
    );
    assert!(
        !daemon
            .has_tree_bundle_worker(&coord.coord_url)
            .await
            .unwrap(),
        "expected invalidate_cluster_status to evict stale tree-bundle snapshot"
    );
    assert!(
        snapshot_warmed_at.elapsed() < Duration::from_secs(5),
        "snapshot TTL elapsed naturally ({:?}); did not exercise mid-TTL invalidation",
        snapshot_warmed_at.elapsed()
    );

    assert_eq!(
        legacy_worker.assigned_jobs.load(Ordering::SeqCst),
        1,
        "expected legacy_worker to execute crate_b remotely after per-file retry"
    );
    assert_eq!(
        legacy_worker.saw_tree_bundle_count.load(Ordering::SeqCst),
        0,
        "legacy_worker must never receive TreeBundle entries"
    );

    let st = coord.status().await;
    assert_eq!(
        st.action_cache_entries, 2,
        "expected both crate_a and crate_b cached remotely"
    );

    env.shutdown_daemon().await;
    legacy_worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_worker_tree_cache_lru_eviction_and_pin_protection() {
    let mut coord = TestCoordinator::start().await;
    let worker_dir = WritableTempDir::new();
    let worker_data_dir = worker_dir.path().to_path_buf();
    let worker_cas_dir = worker_data_dir.join("worker").join("cas");
    let worker_trees_dir = worker_cas_dir.join("trees");

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"pause_macro\", \"crate_a\", \"crate_b\", \"crate_c\", \"crate_d\", \"crate_e\"]\n",
    );
    write_file(
        &ws.path().join("pause_macro/Cargo.toml"),
        "[package]\nname = \"pause_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.path().join("pause_macro/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;
use std::io::Read;
use std::net::TcpStream;

#[proc_macro]
pub fn maybe_pause(_input: TokenStream) -> TokenStream {
    if let Ok(addr) = std::env::var("MR_PAUSE_ADDR") {
        if let Ok(mut stream) = TcpStream::connect(&addr) {
            let mut buf = [0u8; 1];
            let _ = stream.read(&mut buf);
        }
    }
    "()".parse().unwrap()
}
"#,
    );

    let pad_64k = "A".repeat(64 * 1024);
    let pad_128k = "B".repeat(128 * 1024);

    write_file(
        &ws.path().join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npause_macro = { path = \"../pause_macro\" }\n",
    );
    write_file(&ws.path().join("crate_a/src/pad.txt"), &pad_64k);
    write_file(
        &ws.path().join("crate_a/src/lib.rs"),
        "const _: &str = include_str!(\"pad.txt\");\npub fn a_val() -> i32 { pause_macro::maybe_pause!(); 1 }\n",
    );

    for (name, pad) in [
        ("crate_b", pad_64k.as_str()),
        ("crate_c", pad_64k.as_str()),
        ("crate_d", pad_64k.as_str()),
        ("crate_e", pad_128k.as_str()),
    ] {
        write_file(
            &ws.path().join(format!("{name}/Cargo.toml")),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        );
        write_file(&ws.path().join(format!("{name}/src/pad.txt")), pad);
        write_file(
            &ws.path().join(format!("{name}/src/lib.rs")),
            "const _: &str = include_str!(\"pad.txt\");\npub fn val() -> i32 { 2 }\n",
        );
    }

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\nforward_env = [\"MR_PAUSE_ADDR\"]\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let target_a = ws.path().join("target_a");
    let target_b = ws.path().join("target_b");
    let target_c = ws.path().join("target_c");
    let target_d = ws.path().join("target_d");
    let target_e = ws.path().join("target_e");

    // Phase 1: Populate crate_a, crate_b, crate_d trees in order with distinct mtimes.
    let worker1 = RealWorkerHandle::spawn_at(
        &coord.coord_url,
        Some("w-lru-1"),
        2,
        64 * 1024 * 1024,
        worker_data_dir.clone(),
    );
    coord.wait_for_worker_count(1).await;

    let find_tree_with_marker = |marker: &str| -> PathBuf {
        collect_extracted_tree_dirs(&worker_trees_dir)
            .into_iter()
            .find(|dir| {
                fs::read_to_string(dir.join("Cargo.toml"))
                    .is_ok_and(|c| c.contains(marker))
            })
            .unwrap_or_else(|| panic!("missing extracted tree for {marker}"))
    };

    let out_a1 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "crate_a",
                "--target-dir",
                target_a.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a1, "phase 1 build crate_a");
    let tree_a = find_tree_with_marker("name = \"crate_a\"");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let out_b = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "crate_b",
                "--target-dir",
                target_b.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "phase 1 build crate_b");
    let tree_b = find_tree_with_marker("name = \"crate_b\"");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let out_d = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "crate_d",
                "--target-dir",
                target_d.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_d, "phase 1 build crate_d");
    let tree_d = find_tree_with_marker("name = \"crate_d\"");

    assert_eq!(
        fs::metadata(&tree_a).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(&tree_b).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(&tree_d).unwrap().permissions().mode() & 0o777,
        0o555
    );

    worker1.shutdown().await;
    coord.wait_for_worker_count(0).await;

    // Measure existing blobs + trees so Phase 2 enforces a tight budget (fits blob + 3*64K, not 4*64K).
    let blob_bytes = CasStore::open(
        worker_cas_dir.clone(),
        CasKeyMode::DigestAndExec,
        u64::MAX,
    )
    .unwrap()
    .stats()
    .total_bytes;
    let (_, initial_tree_bytes) = WorkerTreeCache::open(&worker_cas_dir, u64::MAX)
        .unwrap()
        .stats();
    let tight_cas_max_bytes = blob_bytes + initial_tree_bytes + 16 * 1024;

    // Clean only crate_a release artifacts so target_a keeps the exact same libpause_macro.so on Phase 2 rebuild.
    let clean_a = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "clean",
                "--release",
                "-p",
                "crate_a",
                "--target-dir",
                target_a.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_a, "cargo clean -p crate_a");

    // Phase 2: Restart worker on the same cas_dir with tight cas_max_bytes.
    // Startup scan sets grace_until = now for tree_a, tree_b, tree_d (ordered by mtime).
    let worker2 = RealWorkerHandle::spawn_at(
        &coord.coord_url,
        Some("w-lru-2"),
        2,
        tight_cas_max_bytes,
        worker_data_dir.clone(),
    );
    coord.wait_for_worker_count(1).await;

    let pause_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pause_addr = pause_listener.local_addr().unwrap().to_string();

    let mut cmd_a = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "cargo",
            "build",
            "--release",
            "-p",
            "crate_a",
            "--target-dir",
            target_a.to_str().unwrap(),
        ],
    );
    cmd_a
        .env("MR_PAUSE_ADDR", &pause_addr)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child_a = cmd_a.spawn().unwrap();

    // Hold the accepted TCP connection open so crate_a stays mid-compile holding TreePinGuard for tree_a.
    let (pause_stream, _) = tokio::time::timeout(Duration::from_secs(15), pause_listener.accept())
        .await
        .expect("timed out waiting for crate_a proc-macro to pause on worker")
        .unwrap();

    let paused_status = coord.status().await;
    assert_eq!(paused_status.workers.len(), 1);
    assert_eq!(
        paused_status.workers[0].active_jobs, 1,
        "expected crate_a to be actively running on worker while paused"
    );

    // Build crate_c (64 KiB) while crate_a holds pin on tree_a:
    // total > tight_cas_max_bytes -> oldest unpinned 0o555 tree (tree_b) is evicted cleanly; tree_d & pinned tree_a stay.
    let out_c = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "crate_c",
                "--target-dir",
                target_c.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_c, "phase 2 build crate_c");
    let tree_c = find_tree_with_marker("name = \"crate_c\"");

    assert!(
        !tree_b.exists(),
        "oldest unpinned 0o555 tree_b should have been evicted when crate_c arrived"
    );
    assert!(
        tree_d.exists(),
        "newer unpinned tree_d should remain after single LRU eviction"
    );
    assert!(
        tree_a.exists(),
        "actively pinned tree_a must never be evicted mid-compile"
    );
    assert!(tree_c.exists());

    // Build crate_e (128 KiB) while crate_a STILL holds pin on tree_a:
    // tree_d (0o555) is evicted cleanly, and pinned tree_a survives even though total > tight_cas_max_bytes.
    let out_e = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "crate_e",
                "--target-dir",
                target_e.to_str().unwrap(),
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_e, "phase 2 build crate_e");
    let tree_e = find_tree_with_marker("name = \"crate_e\"");

    assert!(
        !tree_d.exists(),
        "unpinned 0o555 tree_d should have been evicted when crate_e arrived"
    );
    assert!(
        tree_a.exists(),
        "actively pinned tree_a must remain intact even when exceeding cas_max_bytes"
    );
    assert!(tree_e.exists());

    // Release crate_a pause and verify it compiles to completion using its pinned tree_a.
    drop(pause_stream);
    let out_a2 = tokio::time::timeout(Duration::from_secs(15), child_a.wait_with_output())
        .await
        .expect("timed out waiting for crate_a to finish after unpause")
        .unwrap();
    assert_output_ok(&out_a2, "phase 2 crate_a finish after unpause");

    env.shutdown_daemon().await;
    worker2.shutdown().await;
}
