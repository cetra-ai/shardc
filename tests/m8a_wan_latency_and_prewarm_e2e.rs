#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::cas::{CasBlobKey, decompress_chunk};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::sysroot::build_client_base_sysroot;
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::{
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsEvent,
    ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, InputKind, LinkMode,
    MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobLiveAck, UploadBlobResponse, WorkerSummary,
};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::parse_rustc_vv;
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
    "SHARDC_CLIENT_OPTIMISTIC_EXECUTE",
    "SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS",
    "SHARDC_CLIENT_WAN_ZSTD_LEVEL",
    "SHARDC_TRACE_FILE",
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

    async fn host_target_triple(&self) -> String {
        let mut cmd = Command::new("rustc");
        cmd.arg("-vV");
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
        }
        let out = cmd.output().await.expect("rustc -vV failed");
        assert_output_ok(&out, "rustc -vV");
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_rustc_vv(&stdout)
            .expect("parse rustc -vV host triple")
            .3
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
    _owned_dir: TempDir,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    state: Arc<CoordinatorState>,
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
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(configure: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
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
            _owned_dir: dir,
            coord_url,
            channel,
            exec_client,
            state,
            coord_task: Some(coord_task),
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

#[derive(Debug, Clone)]
struct RecordedDownloadBlob {
    digest: String,
    preferred_zstd_level: u32,
    compressed_wire_bytes: usize,
}

#[derive(Debug, Clone)]
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    link_mode: i32,
    src_tree_bundle_digest: Option<String>,
}

#[derive(Clone, Default)]
struct ProxyConfig {
    reject_prepare_action_unimplemented: bool,
}

struct ClientGrpcProxy {
    proxy_url: String,
    prepare_action_calls: Arc<AtomicUsize>,
    prepare_action_hits: Arc<AtomicUsize>,
    prepare_action_digests: Arc<Mutex<Vec<String>>>,
    get_action_result_calls: Arc<AtomicUsize>,
    find_missing_calls: Arc<AtomicUsize>,
    find_missing_digests: Arc<Mutex<Vec<String>>>,
    upload_blob_calls: Arc<AtomicUsize>,
    uploaded_digests: Arc<Mutex<Vec<String>>>,
    download_records: Arc<Mutex<Vec<RecordedDownloadBlob>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    task: JoinHandle<()>,
}

impl Drop for ClientGrpcProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClientGrpcProxy {
    async fn start(upstream_channel: Channel, config: ProxyConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let prepare_action_calls = Arc::new(AtomicUsize::new(0));
        let prepare_action_hits = Arc::new(AtomicUsize::new(0));
        let prepare_action_digests = Arc::new(Mutex::new(Vec::new()));
        let get_action_result_calls = Arc::new(AtomicUsize::new(0));
        let find_missing_calls = Arc::new(AtomicUsize::new(0));
        let find_missing_digests = Arc::new(Mutex::new(Vec::new()));
        let upload_blob_calls = Arc::new(AtomicUsize::new(0));
        let uploaded_digests = Arc::new(Mutex::new(Vec::new()));
        let download_records = Arc::new(Mutex::new(Vec::new()));
        let recorded_executes = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            find_missing_calls: Arc::clone(&find_missing_calls),
            find_missing_digests: Arc::clone(&find_missing_digests),
            upload_blob_calls: Arc::clone(&upload_blob_calls),
            uploaded_digests: Arc::clone(&uploaded_digests),
            download_records: Arc::clone(&download_records),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            reject_prepare_action_unimplemented: config.reject_prepare_action_unimplemented,
            prepare_action_calls: Arc::clone(&prepare_action_calls),
            prepare_action_hits: Arc::clone(&prepare_action_hits),
            prepare_action_digests: Arc::clone(&prepare_action_digests),
            get_action_result_calls: Arc::clone(&get_action_result_calls),
            recorded_executes: Arc::clone(&recorded_executes),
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
            prepare_action_calls,
            prepare_action_hits,
            prepare_action_digests,
            get_action_result_calls,
            find_missing_calls,
            find_missing_digests,
            upload_blob_calls,
            uploaded_digests,
            download_records,
            recorded_executes,
            task,
        }
    }

    fn prepare_action_calls(&self) -> usize {
        self.prepare_action_calls.load(Ordering::SeqCst)
    }

    fn prepare_action_hits(&self) -> usize {
        self.prepare_action_hits.load(Ordering::SeqCst)
    }

    async fn prepare_action_digests(&self) -> Vec<String> {
        self.prepare_action_digests.lock().await.clone()
    }

    fn get_action_result_calls(&self) -> usize {
        self.get_action_result_calls.load(Ordering::SeqCst)
    }

    fn find_missing_calls(&self) -> usize {
        self.find_missing_calls.load(Ordering::SeqCst)
    }

    async fn find_missing_digests(&self) -> Vec<String> {
        self.find_missing_digests.lock().await.clone()
    }

    async fn uploaded_digests(&self) -> Vec<String> {
        self.uploaded_digests.lock().await.clone()
    }

    async fn download_records(&self) -> Vec<RecordedDownloadBlob> {
        self.download_records.lock().await.clone()
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.prepare_action_calls.store(0, Ordering::SeqCst);
        self.prepare_action_hits.store(0, Ordering::SeqCst);
        self.prepare_action_digests.lock().await.clear();
        self.get_action_result_calls.store(0, Ordering::SeqCst);
        self.find_missing_calls.store(0, Ordering::SeqCst);
        self.find_missing_digests.lock().await.clear();
        self.upload_blob_calls.store(0, Ordering::SeqCst);
        self.uploaded_digests.lock().await.clear();
        self.download_records.lock().await.clear();
        self.recorded_executes.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
    find_missing_calls: Arc<AtomicUsize>,
    find_missing_digests: Arc<Mutex<Vec<String>>>,
    upload_blob_calls: Arc<AtomicUsize>,
    uploaded_digests: Arc<Mutex<Vec<String>>>,
    download_records: Arc<Mutex<Vec<RecordedDownloadBlob>>>,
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
        self.find_missing_calls.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        self.find_missing_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
        self.client().find_missing_blobs(req).await
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        self.upload_blob_calls.fetch_add(1, Ordering::SeqCst);
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(32);
        let uploaded_digests = Arc::clone(&self.uploaded_digests);
        tokio::spawn(async move {
            let mut recorded = false;
            while let Ok(Some(chunk)) = inbound.message().await {
                if !recorded && !chunk.digest.is_empty() {
                    uploaded_digests.lock().await.push(chunk.digest.clone());
                    recorded = true;
                }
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
        let digest = req.digest.clone();
        let preferred_zstd_level = req.preferred_zstd_level;
        let mut upstream = self.client().download_blob(req).await?.into_inner();
        let (tx, rx) = mpsc::channel(32);
        let download_records = Arc::clone(&self.download_records);
        tokio::spawn(async move {
            let mut wire_bytes = 0usize;
            let mut completed = false;
            loop {
                match upstream.message().await {
                    Ok(Some(chunk)) => {
                        wire_bytes = wire_bytes.saturating_add(chunk.zstd_data.len());
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        completed = true;
                        break;
                    }
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        break;
                    }
                }
            }
            if completed {
                download_records.lock().await.push(RecordedDownloadBlob {
                    digest,
                    preferred_zstd_level,
                    compressed_wire_bytes: wire_bytes,
                });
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
        let uploaded_digests = Arc::clone(&self.uploaded_digests);
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = inbound.message().await {
                if !chunk.digest.is_empty() {
                    uploaded_digests.lock().await.push(chunk.digest.clone());
                }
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
        let mut upstream = self
            .client()
            .batch_download_blobs(request.into_inner())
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
    reject_prepare_action_unimplemented: bool,
    prepare_action_calls: Arc<AtomicUsize>,
    prepare_action_hits: Arc<AtomicUsize>,
    prepare_action_digests: Arc<Mutex<Vec<String>>>,
    get_action_result_calls: Arc<AtomicUsize>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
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
        self.get_action_result_calls.fetch_add(1, Ordering::SeqCst);
        self.client().get_action_result(request.into_inner()).await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.prepare_action_calls.fetch_add(1, Ordering::SeqCst);
        if self.reject_prepare_action_unimplemented {
            return Err(Status::unimplemented("legacy coordinator"));
        }
        let req = request.into_inner();
        self.prepare_action_digests
            .lock()
            .await
            .extend(req.digests.iter().cloned());
        let resp = self.client().prepare_action(req).await?;
        if resp.get_ref().hit {
            self.prepare_action_hits.fetch_add(1, Ordering::SeqCst);
        }
        Ok(resp)
    }

    async fn verify_and_pin_outputs(
        &self,
        request: Request<shardc::proto::VerifyAndPinOutputsRequest>,
    ) -> Result<Response<shardc::proto::VerifyAndPinOutputsResponse>, Status> {
        if self.reject_prepare_action_unimplemented {
            return Err(Status::unimplemented("legacy coordinator"));
        }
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
        let src_tree_bundle_digest = req
            .input_manifest
            .iter()
            .find(|f| f.kind == InputKind::TreeBundle as i32 && f.canonical_path == "src")
            .map(|f| f.digest.clone());
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name,
                link_mode: req.link_mode,
                src_tree_bundle_digest,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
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

fn blake3_file_digest(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()));
    blake3::hash(&bytes).to_hex().to_string()
}

fn write_large_asset_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );

    let asset_len = MAX_COORDINATOR_INLINE_INPUT_FILE_BYTES + 16 * 1024;
    let mut asset = vec![0u8; asset_len];
    let mut x: u32 = 0xCAFE_BABE;
    for b in &mut asset {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    write_bytes(&root.join("lib_dep/src/asset.bin"), &asset);
    write_file(
        &root.join("lib_dep/src/lib.rs"),
        r#"static ASSET: &[u8] = include_bytes!("asset.bin");

#[inline(never)]
pub fn asset_checksum() -> u64 {
    let mut acc: u64 = 0x1234_5678_9ABC_DEF0;
    for (i, &b) in ASSET.iter().enumerate() {
        acc = acc.wrapping_mul(131).wrapping_add(b as u64 ^ (i as u64));
    }
    acc
}
"#,
    );

    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() {\n    println!(\"m8a-asset-ok:{:016x}\", lib_dep::asset_checksum());\n}\n",
    );
}

fn write_wan_zstd_workspace(root: &Path) {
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
        "#[inline(never)]\npub fn seed_offset() -> u64 { 42 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );

    // ~540 KiB (> MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB) of structured varied repetitive data
    // with overlapping matches spaced > 16 KiB apart so zstd level 6 compresses strictly smaller
    // than zstd level 1, while remaining well within hot_cache_max_bytes / 4.
    let mut payload = Vec::with_capacity(560 * 1024);
    for i in 0..6400usize {
        let line = format!(
            "fn crate_{}_item_{:04}(x_{}: u64, y_{}: u64) -> u64 {{ x_{}.wrapping_mul({}).wrapping_add(y_{}) }}\n",
            i % 13,
            i,
            i % 7,
            i % 11,
            i % 7,
            (i * 17 + 3) % 997,
            i % 11,
        );
        payload.extend_from_slice(line.as_bytes());
    }
    assert!(payload.len() > 500 * 1024);
    write_bytes(&root.join("app_bin/src/payload.bin"), &payload);
    write_file(
        &root.join("app_bin/src/main.rs"),
        r#"static PAYLOAD: &[u8] = include_bytes!("payload.bin");

fn main() {
    let data = std::hint::black_box(PAYLOAD);
    let mut hash: u64 = lib_dep::seed_offset();
    for (idx, &b) in data.iter().enumerate() {
        hash = hash.wrapping_mul(1_099_511_628_211).wrapping_add(b as u64 ^ (idx as u64));
    }
    println!("m8a-wan-ok:{}:{hash:016x}", data.len());
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8a_prepare_action_cold_and_warm_rpc_counts_and_trace() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m8a-t1", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8a-t1").await;

    let client_proxy =
        ClientGrpcProxy::start(coord.channel.clone(), ProxyConfig::default()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let host_triple = env1.host_target_triple().await;
    let base_sysroot_digest = build_client_base_sysroot(&host_triple)
        .ok()
        .map(|b| b.digest);

    let ws = TempDir::new().unwrap();
    write_large_asset_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold run #1 with SHARDC_TRACE_FILE set.
    let mut cmd1 =
        env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd1.env("SHARDC_TRACE_FILE", "traces/m8a.jsonl");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8a t1 cold cargo build --release");

    let app_bin1 = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    let expected_stdout = run_binary_stdout(&app_bin1).await;
    assert!(expected_stdout.starts_with("m8a-asset-ok:"), "got {expected_stdout}");

    assert!(
        client_proxy.prepare_action_calls() >= 1,
        "cold run must use PrepareAction (>= 1 call)"
    );
    assert_eq!(
        client_proxy.get_action_result_calls(),
        0,
        "cold run must not fall back to GetActionResult"
    );

    let execs1 = client_proxy.recorded_executes().await;
    let lib_src_bundle_digest = execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
        .and_then(|r| r.src_tree_bundle_digest.clone())
        .expect("expected lib_dep ExecuteRequest with >64 KiB src TreeBundle");

    let prep_digests1 = client_proxy.prepare_action_digests().await;
    let find_digests1 = client_proxy.find_missing_digests().await;
    assert!(
        prep_digests1.contains(&lib_src_bundle_digest),
        "expected PrepareAction digests to include >64 KiB lib_dep src bundle {lib_src_bundle_digest}, got {prep_digests1:?}"
    );
    assert!(
        !find_digests1.contains(&lib_src_bundle_digest),
        "lib_dep src bundle {lib_src_bundle_digest} checked via PrepareAction must NOT be re-sent to FindMissingBlobs"
    );
    for d in &prep_digests1 {
        if base_sysroot_digest.as_deref() != Some(d.as_str()) {
            assert!(
                !find_digests1.contains(d),
                "non-sysroot digest {d} checked via PrepareAction must never be re-sent to FindMissingBlobs"
            );
        }
    }

    // 2. Warm AC run #2 with a fresh ClientTestEnv (empty known_remote_digests) & clean target2/.
    let st_before_warm = coord.status().await;
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 =
        env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd2.env("CARGO_TARGET_DIR", &target2_thin_target)
        .env("SHARDC_TRACE_FILE", "traces/m8a.jsonl");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8a t1 warm cargo build --release");

    assert!(
        client_proxy.prepare_action_calls() >= 1,
        "warm run with fresh daemon must call PrepareAction at least for lib_dep, got {}",
        client_proxy.prepare_action_calls()
    );
    assert!(
        client_proxy.prepare_action_hits() >= 1,
        "warm run must hit AC directly via PrepareAction (>= 1 hit), got {}",
        client_proxy.prepare_action_hits()
    );
    assert_eq!(
        client_proxy.get_action_result_calls(),
        0,
        "warm run must not call GetActionResult"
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

    let app_bin2 = target2_thin_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, expected_stdout);

    // 3. Verify ac_lookup_ms in every trace record & run bench_diagnose.py analyze --trace.
    let trace_path = ws.path().join("traces/m8a.jsonl");
    assert!(trace_path.is_file(), "expected trace file at {}", trace_path.display());
    let trace_raw = fs::read_to_string(&trace_path).unwrap();
    let lines: Vec<&str> = trace_raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(lines.len() >= 4, "expected >= 4 trace records across cold + warm builds, got {}", lines.len());

    let mut saw_remote_hit = false;
    let mut saw_remote_miss = false;
    for line in &lines {
        let json_val: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON trace line: {e}: {line}"));
        assert!(
            json_val
                .get("ac_lookup_ms")
                .and_then(|v| v.as_u64())
                .is_some(),
            "every trace record must contain integer ac_lookup_ms: {line}"
        );
        let rec: TraceRecord = serde_json::from_str(line).unwrap();
        if rec.outcome == "remote_hit" && rec.from_action_cache {
            saw_remote_hit = true;
        }
        if rec.outcome == "remote_miss" && !rec.from_action_cache {
            saw_remote_miss = true;
        }
    }
    assert!(saw_remote_miss, "expected at least one remote_miss record in trace");
    assert!(saw_remote_hit, "expected at least one remote_hit record in trace");

    let bench_script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/bench_diagnose.py");
    let diag_out = Command::new("python3")
        .arg(&bench_script)
        .args(["analyze", "--trace"])
        .arg(&trace_path)
        .output()
        .await
        .expect("failed to execute python3 bench_diagnose.py");
    assert_output_ok(&diag_out, "bench_diagnose.py analyze --trace");
    let diag_stdout = String::from_utf8_lossy(&diag_out.stdout);
    assert!(
        !diag_stdout.trim().is_empty(),
        "expected non-empty Markdown report from bench_diagnose.py analyze"
    );

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8a_legacy_coordinator_unimplemented_prepare_action_fallback() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m8a-t2", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8a-t2").await;

    let client_proxy = ClientGrpcProxy::start(
        coord.channel.clone(),
        ProxyConfig {
            reject_prepare_action_unimplemented: true,
        },
    )
    .await;
    let env = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_large_asset_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build: PrepareAction returns UNIMPLEMENTED once; lib_dep + app_bin fall back cleanly.
    let out1 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m8a t2 cold build against legacy UNIMPLEMENTED coordinator");

    let app_bin1 = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    let expected_stdout = run_binary_stdout(&app_bin1).await;

    assert_eq!(
        client_proxy.prepare_action_calls(),
        1,
        "PrepareAction must be attempted strictly once across channel lifetime after UNIMPLEMENTED"
    );
    // lib_dep always falls back to GetActionResult (unseen >64 KiB src TreeBundle);
    // app_bin may take the 1-RTT Execute fast path if PrewarmSysroot already marked the
    // base sysroot digest in known_remote_digests before app_bin started.
    assert!(
        client_proxy.get_action_result_calls() >= 1,
        "expected GetActionResult fallback at least for lib_dep, got {}",
        client_proxy.get_action_result_calls()
    );
    assert!(
        client_proxy.find_missing_calls() >= 1,
        "expected FindMissingBlobs fallback on cold run"
    );
    let lib_src_bundle_digest = client_proxy
        .recorded_executes()
        .await
        .into_iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_dep"))
        .and_then(|r| r.src_tree_bundle_digest)
        .expect("expected lib_dep ExecuteRequest with >64 KiB src TreeBundle");
    assert!(
        client_proxy
            .find_missing_digests()
            .await
            .contains(&lib_src_bundle_digest),
        "expected fallback FindMissingBlobs to include lib_dep src bundle {lib_src_bundle_digest}"
    );

    // 2. Warm AC build in target2/ reusing the SAME ClientTestEnv / daemon channel:
    //    PrepareAction call count remains strictly 1.
    let st_before_warm = coord.status().await;
    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 =
        env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd2.env("CARGO_TARGET_DIR", &target2_thin_target);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8a t2 warm build reusing same daemon channel");

    assert_eq!(
        client_proxy.prepare_action_calls(),
        1,
        "PrepareAction must NOT be retried on subsequent invocations on the same channel"
    );

    let st_after_warm = coord.status().await;
    assert!(
        st_after_warm.action_cache_hits >= st_before_warm.action_cache_hits + 2,
        "expected >= 2 AC hits on warm fallback build (before={}, after={})",
        st_before_warm.action_cache_hits,
        st_after_warm.action_cache_hits
    );
    assert_eq!(
        st_after_warm.action_cache_misses, st_before_warm.action_cache_misses,
        "expected 0 new AC misses on warm fallback build"
    );

    let app_bin2 = target2_thin_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, expected_stdout);

    // 3. Subsequent crate with unseen >64 KiB inputs on the SAME daemon channel skips
    //    PrepareAction completely and goes directly to GetActionResult + FindMissingBlobs.
    let ws_extra = TempDir::new().unwrap();
    write_large_asset_workspace(ws_extra.path());
    write_file(
        &ws_extra.path().join("lib_dep/src/extra.txt"),
        "extra-unseen-bundle-variation\n",
    );
    let gar_before_extra = client_proxy.get_action_result_calls();
    let find_before_extra = client_proxy.find_missing_calls();
    let out_extra = env
        .shardc_command(
            ws_extra.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_dep"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_extra, "m8a t2 unseen crate build on same daemon channel");

    assert_eq!(
        client_proxy.prepare_action_calls(),
        1,
        "PrepareAction must still be skipped on the same channel for unseen non-inlined inputs"
    );
    assert!(
        client_proxy.get_action_result_calls() > gar_before_extra,
        "unseen non-inlined crate on cached-unsupported channel must go directly to GetActionResult"
    );
    assert!(
        client_proxy.find_missing_calls() > find_before_extra,
        "unseen non-inlined crate on cached-unsupported channel must go directly to FindMissingBlobs"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8a_async_sysroot_prewarm_uploads_base_bundle_before_final_link() {
    if !cfg!(target_os = "linux") {
        return;
    }

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let host_triple = env.host_target_triple().await;
    let base_bundle = match build_client_base_sysroot(&host_triple) {
        Ok(bundle) => bundle,
        Err(err) => {
            eprintln!(
                "skipping m8a_async_sysroot_prewarm_uploads_base_bundle_before_final_link: local base sysroot probe unavailable: {err:#}"
            );
            return;
        }
    };
    let base_digest = base_bundle.digest.clone();
    let base_byte_len = base_bundle.byte_len;

    let mut coord = TestCoordinator::start_with(|cfg| {
        cfg.coordinator.cas_max_bytes = (base_byte_len * 4).max(32 * 1024 * 1024);
        cfg.coordinator.session_lease_max_fraction = 0.75;
    })
    .await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m8a-t3", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8a-t3").await;

    let client_proxy =
        ClientGrpcProxy::start(coord.channel.clone(), ProxyConfig::default()).await;

    let ws = TempDir::new().unwrap();
    write_large_asset_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Run `shardc cargo check --release`: triggers async PrewarmSysroot without running any bin link.
    let check_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "check", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&check_out, "m8a t3 cargo check --release");

    // Verify no ClientVirtualSysroot binary link ran during `cargo check`.
    let check_execs = client_proxy.recorded_executes().await;
    assert!(
        check_execs
            .iter()
            .all(|r| r.link_mode != LinkMode::ClientVirtualSysroot as i32),
        "cargo check must not run any bin link, got {check_execs:?}"
    );

    // Explicitly trigger PrewarmSysroot IPC as well and verify immediate ack.
    let dc = DaemonClient::for_socket(&env.daemon_socket);
    tokio::time::timeout(
        Duration::from_millis(500),
        dc.prewarm_sysroot(&client_proxy.proxy_url, &host_triple),
    )
    .await
    .expect("PrewarmSysroot IPC timed out waiting for immediate ack")
    .expect("PrewarmSysroot IPC failed");

    // 2. Poll until base sysroot bundle is present in Coordinator CAS and pinned to the daemon session.
    let base_key = CasBlobKey::new(&base_digest, false);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let in_cas = coord.state.cas.contains_and_touch(&base_key);
        let pinned = coord.state.session_lease_pinned_bytes();
        if in_cas && pinned >= base_byte_len {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for prewarmed base sysroot {base_digest} ({base_byte_len} bytes) to be present and session-pinned in Coordinator CAS (in_cas={in_cas}, pinned_bytes={pinned})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Prove the prewarmed base sysroot digest is specifically session-pinned under CAS eviction pressure.
    let mut flood_digests = Vec::new();
    for i in 0u8..4 {
        let payload = vec![i.wrapping_add(31); 1024 * 1024];
        let d = coord
            .state
            .cas
            .put_bytes(None, false, &payload, Duration::ZERO)
            .unwrap();
        flood_digests.push(d);
    }
    coord
        .state
        .cas
        .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
    for d in &flood_digests {
        assert!(
            !coord
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(d, false)),
            "unpinned flood blob {d} should be evicted"
        );
    }
    assert!(
        coord.state.cas.contains_and_touch(&base_key),
        "session-pinned base sysroot {base_digest} must survive CAS eviction pressure"
    );

    // 4. Subsequent `cargo build --release` links `app_bin` via ClientVirtualSysroot without re-uploading base sysroot.
    client_proxy.clear_observations().await;
    let build_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "m8a t3 cargo build --release after prewarm");

    assert!(
        !client_proxy
            .uploaded_digests()
            .await
            .contains(&base_digest),
        "prewarmed base sysroot {base_digest} must not be re-uploaded during bin link"
    );
    assert!(
        !client_proxy
            .find_missing_digests()
            .await
            .contains(&base_digest),
        "prewarmed base sysroot {base_digest} must already be in known_remote_digests"
    );

    let app_bin = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    let stdout = run_binary_stdout(&app_bin).await;
    assert!(stdout.starts_with("m8a-asset-ok:"), "got {stdout}");

    // 5. Daemon shutdown releases the session lease so CAS eviction reclaims the base sysroot.
    env.shutdown_daemon().await;
    let release_deadline = Instant::now() + Duration::from_secs(2);
    while coord.state.session_lease_pinned_bytes() > 0 && Instant::now() < release_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        coord.state.session_lease_pinned_bytes(),
        0,
        "expected session lease pins to drop to 0 on daemon shutdown"
    );
    coord
        .state
        .cas
        .evict_to_bytes_at(0, Instant::now() + Duration::from_secs(120));
    assert!(
        !coord.state.cas.contains_and_touch(&base_key),
        "released base sysroot {base_digest} should be reclaimed by CAS eviction"
    );

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8a_wan_preferred_zstd_level_compresses_downloads_and_upgrades_hot_cache() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m8a-t4", 4, false);
    coord.wait_for_worker_sysroot_lld_ready("w-m8a-t4").await;

    let client_proxy =
        ClientGrpcProxy::start(coord.channel.clone(), ProxyConfig::default()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let env3 = ClientTestEnv::new_with_stable_fallback().await;

    let ws = TempDir::new().unwrap();
    write_wan_zstd_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build populates Coordinator CAS and Action Cache with `app_bin`.
    let out1 = env1
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "m8a t4 cold cargo build --release");

    let app_bin1 = ws.path().join("target/shardc/release/app_bin");
    assert_is_elf64_executable_0755(&app_bin1);
    let bin_len = fs::metadata(&app_bin1).unwrap().len();
    assert!(
        bin_len > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected app_bin > MAX_INLINE_OUTPUT_FILE_BYTES ({}), got {bin_len}",
        MAX_INLINE_OUTPUT_FILE_BYTES
    );
    assert!(
        bin_len <= coord.state.hot_cache.max_bytes() / 4,
        "expected app_bin ({bin_len} bytes) <= hot_cache_max_bytes / 4 ({})",
        coord.state.hot_cache.max_bytes() / 4
    );
    let bin_digest = blake3_file_digest(&app_bin1);
    let expected_stdout = run_binary_stdout(&app_bin1).await;
    assert!(expected_stdout.starts_with("m8a-wan-ok:"), "got {expected_stdout}");

    // 2. Clear the upload-populated level-3 hot cache entry and seed HotChunkCache at level 1.
    coord.state.hot_cache.remove(&bin_digest);

    let mut direct_cas = CasServiceClient::new(coord.channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut lvl1_stream = direct_cas
        .download_blob(DownloadBlobRequest {
            digest: bin_digest.clone(),
            preferred_zstd_level: 1,
        })
        .await
        .expect("level-1 baseline DownloadBlob failed")
        .into_inner();
    let mut lvl1_wire_bytes = 0usize;
    let mut lvl1_decoded = Vec::new();
    while let Some(chunk) = lvl1_stream.message().await.unwrap() {
        lvl1_wire_bytes = lvl1_wire_bytes.saturating_add(chunk.zstd_data.len());
        lvl1_decoded.extend_from_slice(
            &decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap(),
        );
    }
    assert_eq!(blake3::hash(&lvl1_decoded).to_hex().to_string(), bin_digest);
    assert!(
        coord
            .state
            .hot_cache
            .get_with_min_level(&bin_digest, 1)
            .is_some(),
        "level-1 download should populate HotChunkCache at level 1"
    );
    assert!(
        coord
            .state
            .hot_cache
            .get_with_min_level(&bin_digest, 6)
            .is_none(),
        "level-1 HotChunkCache entry must NOT satisfy min_zstd_level=6"
    );

    // 3. Fresh client Warm AC build with WAN zstd level 6 enabled.
    let hot_stats_before = coord.state.hot_cache.stats();
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 =
        env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd2.env("CARGO_TARGET_DIR", &target2_thin_target)
        .env("SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS", "0")
        .env("SHARDC_CLIENT_WAN_ZSTD_LEVEL", "6");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8a t4 warm build with wan_zstd_level=6");

    let hot_stats_after = coord.state.hot_cache.stats();
    assert!(
        hot_stats_after.misses > hot_stats_before.misses,
        "expected HotChunkCache miss when level-1 entry cannot satisfy level 6 (before={}, after={})",
        hot_stats_before.misses,
        hot_stats_after.misses
    );

    let downloads2 = client_proxy.download_records().await;
    let bin_dl = downloads2
        .iter()
        .find(|d| d.digest == bin_digest)
        .unwrap_or_else(|| {
            panic!("expected DownloadBlob for app_bin digest {bin_digest}, got {downloads2:?}")
        });
    assert_eq!(
        bin_dl.preferred_zstd_level, 6,
        "expected client with wan_rtt_threshold_ms=0 & wan_zstd_level=6 to request level 6"
    );
    assert!(
        bin_dl.compressed_wire_bytes < lvl1_wire_bytes,
        "expected level-6 compressed wire bytes ({}) < level-1 wire bytes ({lvl1_wire_bytes})",
        bin_dl.compressed_wire_bytes
    );
    assert!(
        coord
            .state
            .hot_cache
            .get_with_min_level(&bin_digest, 6)
            .is_some(),
        "HotChunkCache must be upgraded to zstd_level >= 6 after level-6 download"
    );

    let app_bin2 = target2_thin_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, expected_stdout);

    // 4. Direct level-6 DownloadBlob hits the upgraded HotChunkCache entry with zero misses,
    //    and a second WAN level-6 client build reuses the upgraded HotChunkCache entry cleanly.
    let direct_stats_before = coord.state.hot_cache.stats();
    let mut lvl6_stream = direct_cas
        .download_blob(DownloadBlobRequest {
            digest: bin_digest.clone(),
            preferred_zstd_level: 6,
        })
        .await
        .expect("level-6 cached DownloadBlob failed")
        .into_inner();
    let mut direct_lvl6_wire = 0usize;
    let mut direct_lvl6_decoded = Vec::new();
    while let Some(chunk) = lvl6_stream.message().await.unwrap() {
        direct_lvl6_wire = direct_lvl6_wire.saturating_add(chunk.zstd_data.len());
        direct_lvl6_decoded.extend_from_slice(
            &decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap(),
        );
    }
    assert_eq!(
        blake3::hash(&direct_lvl6_decoded).to_hex().to_string(),
        bin_digest
    );
    assert_eq!(direct_lvl6_wire, bin_dl.compressed_wire_bytes);
    let direct_stats_after = coord.state.hot_cache.stats();
    assert_eq!(direct_stats_after.hits, direct_stats_before.hits + 1);
    assert_eq!(direct_stats_after.misses, direct_stats_before.misses);

    let hot_stats_before_3 = coord.state.hot_cache.stats();
    client_proxy.clear_observations().await;

    let target3_thin_target = ws.path().join("target3/shardc");
    let mut cmd3 =
        env3.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"]);
    cmd3.env("CARGO_TARGET_DIR", &target3_thin_target)
        .env("SHARDC_CLIENT_WAN_RTT_THRESHOLD_MS", "0")
        .env("SHARDC_CLIENT_WAN_ZSTD_LEVEL", "6");
    let out3 = cmd3.output().await.unwrap();
    assert_output_ok(&out3, "m8a t4 second warm build hitting upgraded hot cache");

    let hot_stats_after_3 = coord.state.hot_cache.stats();
    assert!(
        hot_stats_after_3.hits > hot_stats_before_3.hits,
        "expected HotChunkCache hit on second level-6 download"
    );
    let downloads3 = client_proxy.download_records().await;
    let bin_dl3 = downloads3
        .iter()
        .find(|d| d.digest == bin_digest)
        .expect("expected DownloadBlob on second warm build");
    assert_eq!(bin_dl3.preferred_zstd_level, 6);
    assert_eq!(bin_dl3.compressed_wire_bytes, bin_dl.compressed_wire_bytes);

    let app_bin3 = target3_thin_target.join("release/app_bin");
    assert_is_elf64_executable_0755(&app_bin3);
    assert_eq!(run_binary_stdout(&app_bin3).await, expected_stdout);

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    env3.shutdown_daemon().await;
    worker.shutdown().await;
}
