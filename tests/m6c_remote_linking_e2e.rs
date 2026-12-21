#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::client::dag::DagStore;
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
    BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse, BlobChunk,
    ClusterStatus, CoordinatorToWorker, DownloadBlobRequest, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, GlibcVersion, JobLinkFallback, LinkMode,
    MAX_GRPC_MESSAGE_BYTES, PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobResponse, WorkerToCoordinator, coordinator_to_worker, worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::codegen_plugin::{is_nightly_release, sysroot_has_rustc_dev};
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{
    DiscoveredToolchain, detect_glibc_version, discover_toolchains,
};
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

    fn dag_dir(&self) -> PathBuf {
        self.client_data_dir.join("client").join("dag")
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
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
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(configure: impl FnOnce(&mut Config)) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        configure(&mut coord_cfg);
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
    fn spawn(coord_url: &str, worker_id: Option<&str>, max_concurrent_jobs: u32) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();

        let mut worker_cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = worker_id.map(ToString::to_string);
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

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
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    link_mode: i32,
    no_cache: bool,
    omit_output_blobs: bool,
    allow_cgu_sharding: bool,
    min_worker_glibc: Option<GlibcVersion>,
    max_worker_glibc: Option<GlibcVersion>,
}

struct CountingGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    execute_shards_calls: Arc<AtomicUsize>,
    strip_supports_native_linking: Arc<AtomicBool>,
    strip_sysroot_lld_linking: Arc<AtomicBool>,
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
        let execute_shards_calls = Arc::new(AtomicUsize::new(0));
        let strip_supports_native_linking = Arc::new(AtomicBool::new(false));
        let strip_sysroot_lld_linking = Arc::new(AtomicBool::new(false));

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
            execute_shards_calls: Arc::clone(&execute_shards_calls),
            strip_supports_native_linking: Arc::clone(&strip_supports_native_linking),
            strip_sysroot_lld_linking: Arc::clone(&strip_sysroot_lld_linking),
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
            execute_shards_calls,
            strip_supports_native_linking,
            strip_sysroot_lld_linking,
            task,
        }
    }

    fn set_strip_supports_native_linking(&self, strip: bool) {
        self.strip_supports_native_linking
            .store(strip, Ordering::SeqCst);
    }

    fn set_strip_sysroot_lld_linking(&self, strip: bool) {
        self.strip_sysroot_lld_linking
            .store(strip, Ordering::SeqCst);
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

    fn execute_shards_calls(&self) -> usize {
        self.execute_shards_calls.load(Ordering::SeqCst)
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
        self.execute_shards_calls.store(0, Ordering::SeqCst);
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

    type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
        Result<shardc::proto::UploadBlobLiveAck, tonic::Status>,
    >;

    async fn upload_blob_live(
        &self,
        _request: tonic::Request<tonic::Streaming<shardc::proto::BlobChunk>>,
    ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "UploadBlobLive not implemented",
        ))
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
    execute_shards_calls: Arc<AtomicUsize>,
    strip_supports_native_linking: Arc<AtomicBool>,
    strip_sysroot_lld_linking: Arc<AtomicBool>,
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
        let mut resp = self
            .client()
            .get_cluster_status(request.into_inner())
            .await?
            .into_inner();
        let strip_native = self.strip_supports_native_linking.load(Ordering::SeqCst);
        let strip_sysroot_lld = self.strip_sysroot_lld_linking.load(Ordering::SeqCst);
        if strip_native || strip_sysroot_lld {
            for w in &mut resp.workers {
                if strip_native {
                    w.supports_native_linking = false;
                }
                for tc in &mut w.toolchains {
                    tc.supports_sysroot_lld_linking = false;
                }
            }
        }
        Ok(Response::new(resp))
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
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: request_crate_name(&req).map(ToString::to_string),
                link_mode: req.link_mode,
                no_cache: req.no_cache,
                omit_output_blobs: req.omit_output_blobs,
                allow_cgu_sharding: req.allow_cgu_sharding,
                min_worker_glibc: req.min_worker_glibc,
                max_worker_glibc: req.max_worker_glibc,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
        let inlined_output_digests = Arc::clone(&self.inlined_output_digests);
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
        self.execute_shards_calls.fetch_add(1, Ordering::SeqCst);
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
    link_mode: i32,
}

/// Proxies `CasService` + `WorkerService` for a `RealWorkerHandle`, optionally overriding
/// `WorkerRegister.glibc_version` + `JobCompleted.result.linked_glibc` AND/OR converting
/// `JobCompleted` for a target crate into `JobLinkFallback`.
struct WorkerControlProxy {
    proxy_url: String,
    assigned_jobs: Arc<Mutex<Vec<RecordedAssignJob>>>,
    task: JoinHandle<()>,
}

impl Drop for WorkerControlProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WorkerControlProxy {
    async fn start(
        upstream_channel: Channel,
        glibc_override: Option<GlibcVersion>,
        link_fallback_crate: Option<&str>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let assigned_jobs = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::new(Mutex::new(Vec::new())),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream: upstream_channel,
            glibc_override,
            link_fallback_crate: link_fallback_crate.map(ToString::to_string),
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
            assigned_jobs,
            task,
        }
    }

    async fn assigned_jobs(&self) -> Vec<RecordedAssignJob> {
        self.assigned_jobs.lock().await.clone()
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    glibc_override: Option<GlibcVersion>,
    link_fallback_crate: Option<String>,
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
        let fallback_job_ids = Arc::new(Mutex::new(HashSet::<String>::new()));

        let glibc_override = self.glibc_override;
        let fallback_job_ids_in = Arc::clone(&fallback_job_ids);
        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                match &mut msg.msg {
                    Some(worker_to_coordinator::Msg::Register(reg)) => {
                        if let Some(g) = glibc_override {
                            reg.glibc_version = Some(g);
                        }
                    }
                    Some(worker_to_coordinator::Msg::JobCompleted(completed)) => {
                        if fallback_job_ids_in.lock().await.remove(&completed.job_id) {
                            let job_id = completed.job_id.clone();
                            msg = WorkerToCoordinator {
                                msg: Some(worker_to_coordinator::Msg::JobLinkFallback(
                                    JobLinkFallback {
                                        job_id,
                                        reason: "disallowed DT_NEEDED: libssl.so.3".to_string(),
                                        missing_native_libs: Vec::new(),
                                    },
                                )),
                            };
                        } else if let Some(g) = glibc_override
                            && let Some(res) = completed.result.as_mut()
                            && res.linked_glibc.is_some()
                        {
                            res.linked_glibc = Some(g);
                        }
                    }
                    _ => {}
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
        let link_fallback_crate = self.link_fallback_crate.clone();
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(ref assign)) = msg.msg
                            && let Some(ref req) = assign.request
                        {
                            let crate_name = request_crate_name(req).map(ToString::to_string);
                            assigned_jobs.lock().await.push(RecordedAssignJob {
                                crate_name: crate_name.clone(),
                                link_mode: req.link_mode,
                            });
                            if let Some(ref target_crate) = link_fallback_crate
                                && crate_name.as_deref() == Some(target_crate.as_str())
                                && req.link_mode == LinkMode::WorkerNativeLibc as i32
                            {
                                fallback_job_ids.lock().await.insert(assign.job_id.clone());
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

/// Finds `lib<crate_name>-*.<ext>` artifacts under `profile_dir` across both
/// pre-1.100 (`<profile>/deps/`) and Cargo >= 1.100 (`<profile>/build/<crate>/<hash>/out/`) layouts.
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

/// Finds compiled test executables `<crate_name>-<hex>` under `profile_dir` across both
/// pre-1.100 (`<profile>/deps/`) and Cargo >= 1.100 (`<profile>/build/<crate>/<hash>/out/`).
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

fn assert_is_real_artifact(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real non-stub artifact (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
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
}

fn assert_is_executable(path: &Path) {
    assert_is_real_artifact(path);
    let mode = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777;
    assert!(
        (mode & 0o111) != 0,
        "expected executable permissions at {}, got {mode:o}",
        path.display()
    );
}

fn assert_is_executable_0755(path: &Path) {
    assert_is_real_artifact(path);
    let mode = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
}

fn write_macro_lib_app_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"my_macro\", \"lib_user\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("my_macro/Cargo.toml"),
        "[package]\nname = \"my_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &root.join("my_macro/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn answer(_: TokenStream) -> TokenStream {
    "42".parse().unwrap()
}
"#,
    );
    write_file(
        &root.join("lib_user/Cargo.toml"),
        "[package]\nname = \"lib_user\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmy_macro = { path = \"../my_macro\" }\n",
    );
    write_file(
        &root.join("lib_user/src/lib.rs"),
        "pub fn val() -> i32 { my_macro::answer!() }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_user = { path = \"../lib_user\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() { println!(\"macro-ok:{}\", lib_user::val()); }\n",
    );
}

fn find_nightly_with_rustc_dev_opt() -> Option<DiscoveredToolchain> {
    discover_toolchains().into_iter().find(|tc| {
        is_nightly_release(&tc.info.rustc_release)
            && tc.rustup_toolchain_name.is_some()
            && sysroot_has_rustc_dev(&tc.rustc_bin, &tc.info.host_triple)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_remote_proc_macro_global_thin_target_non_thin_target_and_abi_safe_cache() {
    let host_glibc = detect_glibc_version().expect("Linux glibc host required");

    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6c-t1"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env1 = ClientTestEnv::new().await;
    let env2 = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_macro_lib_app_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. thin ./target client (`env1`): builds `lib_user`, which compiles `my_macro` remotely into a stub
    //    and then compiles `lib_user` remotely using `my_macro`'s stubbed `.so` with 0 `.so` downloads.
    let out1 = env1
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_user"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "thin ./target cargo build --release -p lib_user");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let macro_sos = find_crate_artifacts(&thin_target_profile, "my_macro", "so");
    let lib_user_rlibs = find_crate_artifacts(&thin_target_profile, "lib_user", "rlib");
    assert!(!macro_sos.is_empty(), "expected my_macro .so stub");
    assert!(!lib_user_rlibs.is_empty(), "expected lib_user .rlib stub");

    let mut stub_digests = Vec::new();
    let mut expected_macro_glibc: Option<GlibcVersion> = None;
    for p in &macro_sos {
        let meta = assert_is_stub(p);
        let Some((maj, min)) = meta.linked_glibc else {
            panic!("my_macro stub must record linked_glibc");
        };
        assert!(
            maj == host_glibc.major && min <= host_glibc.minor,
            "my_macro stub linked_glibc ({maj}.{min}) must not exceed host_glibc ({}.{})",
            host_glibc.major,
            host_glibc.minor
        );
        let gv = GlibcVersion {
            major: maj,
            minor: min,
        };
        match expected_macro_glibc {
            Some(prev) => assert_eq!(gv, prev, "all my_macro .so stubs must agree on linked_glibc"),
            None => expected_macro_glibc = Some(gv),
        }
        stub_digests.push(meta.digest);
    }
    let expected_macro_glibc = expected_macro_glibc.expect("at least one my_macro .so stub");
    for p in &lib_user_rlibs {
        stub_digests.push(assert_is_stub(p).digest);
    }

    let downloaded1 = proxy.downloaded_digests().await;
    let inlined1 = proxy.inlined_output_digests().await;
    for digest in &stub_digests {
        assert!(
            !downloaded1.contains(digest),
            "thin ./target build of lib_user must not download stub digest {digest}"
        );
        assert!(
            !inlined1.contains(digest),
            "thin ./target build of lib_user must not inline stub digest {digest}"
        );
    }

    let executes1 = proxy.recorded_executes().await;
    let macro_req = executes1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("my_macro"))
        .expect("expected remote ExecuteRequest for my_macro");
    assert_eq!(macro_req.link_mode, LinkMode::WorkerNativeLibc as i32);
    assert!(macro_req.omit_output_blobs);
    assert!(!macro_req.no_cache);
    assert_eq!(macro_req.max_worker_glibc, Some(host_glibc));

    let lib_user_req = executes1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("lib_user"))
        .expect("expected remote ExecuteRequest for lib_user");
    assert_eq!(lib_user_req.link_mode, LinkMode::None as i32);
    assert_eq!(lib_user_req.min_worker_glibc, Some(expected_macro_glibc));

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 2,
        "expected >= 2 AC entries (my_macro + lib_user), got {}",
        st1.action_cache_entries
    );

    // 2. Non-thin-target client (`env2` with `--no-thin-target`): builds `lib_user` against the same Coordinator
    //    -> hits ABI-safe Action Cache for `my_macro` and `lib_user`, materializes real 0o755 `.so`,
    //    and records DagStore `.glibc.json`.
    let out2 = env2
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "--no-thin-target",
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_user",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "non-thin-target cargo build --release -p lib_user");

    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= st1.action_cache_hits + 2,
        "expected Action Cache hits on non-thin-target my_macro + lib_user (before={}, after={})",
        st1.action_cache_hits,
        st2.action_cache_hits
    );
    assert_eq!(
        st2.action_cache_misses, st1.action_cache_misses,
        "expected 0 new AC misses on non-thin-target my_macro (before={}, after={})",
        st1.action_cache_misses, st2.action_cache_misses
    );

    let non_thin_target_profile = ws.path().join("target/release");
    let non_thin_target_sos = find_crate_artifacts(&non_thin_target_profile, "my_macro", "so");
    assert!(!non_thin_target_sos.is_empty(), "expected materialized my_macro .so");
    let env2_dag = DagStore::new(env2.dag_dir());
    for p in &non_thin_target_sos {
        assert_is_executable_0755(p);
        let bytes = fs::read(p).unwrap();
        let digest = blake3::hash(&bytes).to_hex().to_string();
        assert_eq!(
            env2_dag.load(&digest).unwrap(),
            Some(Vec::new()),
            "proc-macro .so must record empty DAG edges []"
        );
        let expected_so_glibc = shardc::elf::parse_max_glibc_version(&bytes)
            .ok()
            .flatten()
            .unwrap_or((host_glibc.major, host_glibc.minor));
        assert_eq!(
            env2_dag.load_linked_glibc(&digest).unwrap(),
            Some(expected_so_glibc),
            "proc-macro .so must record .glibc.json in DagStore"
        );
        assert_eq!(
            expected_so_glibc,
            (expected_macro_glibc.major, expected_macro_glibc.minor)
        );
    }

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_thin_target_remote_bin_and_test_linking_zero_rlib_downloads_and_uncached() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6c-t2"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_strip_sysroot_lld_linking(true);

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn seed() -> i32 { 20 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn compute() -> i32 { lib_a::seed() * 2 + 2 }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_b = { path = \"../lib_b\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        r#"fn main() {
    println!("thin-target-link:{}", lib_b::compute());
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_works() {
        assert_eq!(lib_b::compute(), 42);
    }
}
"#,
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Build workspace (libs + bin) and test binary (--no-run) in thin ./target mode.
    let out_build = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_build, "thin ./target cargo build --release");

    let out_test = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "test",
                "--release",
                "-p",
                "app_bin",
                "--no-run",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_test, "thin ./target cargo test --release -p app_bin --no-run");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let app_bin = thin_target_profile.join("app_bin");
    assert_is_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "thin-target-link:42");

    let test_bins = find_test_binaries(&thin_target_profile, "app_bin");
    assert_eq!(
        test_bins.len(),
        1,
        "expected exactly 1 compiled test binary for app_bin, got {test_bins:?}"
    );
    assert_is_executable_0755(&test_bins[0]);
    let test_stdout = run_binary_stdout(&test_bins[0]).await;
    assert!(
        test_stdout.contains("1 passed"),
        "expected test binary output to contain '1 passed', got:\n{test_stdout}"
    );

    // lib_a and lib_b .rlib/.rmeta must STILL be 108-byte MRSTUB01 stubs with ZERO wire downloads!
    let mut intermediate_digests = Vec::new();
    for crate_name in ["lib_a", "lib_b"] {
        let rlibs = find_crate_artifacts(&thin_target_profile, crate_name, "rlib");
        let rmetas = find_crate_artifacts(&thin_target_profile, crate_name, "rmeta");
        assert!(!rlibs.is_empty() && !rmetas.is_empty());
        for p in rlibs.iter().chain(rmetas.iter()) {
            intermediate_digests.push(assert_is_stub(p).digest);
        }
    }
    let downloaded = proxy.downloaded_digests().await;
    let inlined = proxy.inlined_output_digests().await;
    for digest in &intermediate_digests {
        assert!(
            !downloaded.contains(digest),
            "intermediate stub digest {digest} must NOT be downloaded"
        );
        assert!(
            !inlined.contains(digest),
            "intermediate stub digest {digest} must NOT be inlined"
        );
    }

    let executes = proxy.recorded_executes().await;
    let app_bin_executes: Vec<&RecordedExecuteRequest> = executes
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("app_bin"))
        .collect();
    assert_eq!(
        app_bin_executes.len(),
        2,
        "expected 2 remote ExecuteRequests for app_bin (bin + --test), got {app_bin_executes:?}"
    );
    for req in app_bin_executes {
        assert_eq!(req.link_mode, LinkMode::WorkerNativeLibc as i32);
        assert!(req.no_cache, "linked bin/--test must set no_cache=true");
        assert!(
            !req.omit_output_blobs,
            "linked bin/--test must set omit_output_blobs=false"
        );
    }

    // 2. Verify Coordinator Action Cache did NOT store the linked `bin` (`no_cache=true`),
    //    while `cargo check --release -p app_bin` (`link_mode=NONE`) DOES populate & hit AC!
    let st_before_clean = coord.status().await;
    proxy.clear_observations().await;

    let clean_out1 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "clean", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out1, "cargo clean --release -p app_bin (before rebuild)");
    assert!(
        !app_bin.exists(),
        "expected cargo clean --release -p app_bin to remove {}",
        app_bin.display()
    );

    let rebuild_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&rebuild_out, "rebuild app_bin after clean");
    assert_is_executable_0755(&app_bin);

    let rebuild_execs = proxy.recorded_executes().await;
    let rebuild_req = rebuild_execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin rebuild");
    assert_eq!(rebuild_req.link_mode, LinkMode::WorkerNativeLibc as i32);
    assert!(
        rebuild_req.no_cache,
        "rebuild app_bin must set no_cache=true"
    );
    for crate_name in ["lib_a", "lib_b"] {
        let rlibs = find_crate_artifacts(&thin_target_profile, crate_name, "rlib");
        assert!(!rlibs.is_empty());
        for p in &rlibs {
            assert_is_stub(p);
        }
    }

    let st_after_rebuild = coord.status().await;
    assert_eq!(
        st_after_rebuild.action_cache_hits, st_before_clean.action_cache_hits,
        "linked bin must NOT hit Action Cache"
    );
    assert_eq!(
        st_after_rebuild.action_cache_entries, st_before_clean.action_cache_entries,
        "linked bin must NOT add an Action Cache entry"
    );

    proxy.clear_observations().await;
    let check_out1 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "check", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&check_out1, "first cargo check --release -p app_bin");

    let check_execs1 = proxy.recorded_executes().await;
    let check_req1 = check_execs1
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin check");
    assert_eq!(check_req1.link_mode, LinkMode::None as i32);
    assert!(!check_req1.no_cache);

    let st_after_check1 = coord.status().await;
    assert!(
        st_after_check1.action_cache_entries > st_after_rebuild.action_cache_entries,
        "cargo check on app_bin must populate Action Cache (before={}, after={})",
        st_after_rebuild.action_cache_entries,
        st_after_check1.action_cache_entries
    );

    let clean_out2 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "clean", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&clean_out2, "cargo clean --release -p app_bin (before second check)");

    let check_out2 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "check", "--release", "-p", "app_bin"],
        )
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&check_out2, "second cargo check --release -p app_bin");

    let st_after_check2 = coord.status().await;
    assert!(
        st_after_check2.action_cache_hits > st_after_check1.action_cache_hits,
        "second cargo check on app_bin must hit Action Cache (before={}, after={})",
        st_after_check1.action_cache_hits,
        st_after_check2.action_cache_hits
    );
    assert_eq!(
        st_after_check2.action_cache_misses, st_after_check1.action_cache_misses,
        "second cargo check on app_bin must incur 0 new AC misses"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_heterogeneous_dual_glibc_newer_laptop_older_worker_and_reverse_fallback() {
    let host = detect_glibc_version().expect("Linux glibc host required");
    let older_glibc = GlibcVersion {
        major: host.major,
        minor: host
            .minor
            .checked_sub(1)
            .expect("host glibc minor must be >= 1"),
    };
    let newer_glibc = GlibcVersion {
        major: host.major,
        minor: host.minor + 1,
    };

    // --- Case A: Newer laptop (`host`) + older LTS worker (`older_glibc`) ---
    {
        let mut coord = TestCoordinator::start().await;
        let worker_proxy =
            WorkerControlProxy::start(coord.channel.clone(), Some(older_glibc), None).await;
        let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6c-older"), 2);
        coord.wait_for_worker_count(1).await;
        let status_a = coord.status().await;
        assert_eq!(status_a.workers[0].glibc_version, Some(older_glibc));

        let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
        client_proxy.set_strip_sysroot_lld_linking(true);
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_macro_lib_app_workspace(ws.path());

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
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
        assert_output_ok(&out, "Case A newer laptop + older worker build");

        let thin_target_profile = ws.path().join("target/shardc/release");
        let app_bin = thin_target_profile.join("app_bin");
        assert_is_executable(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "macro-ok:42");

        let macro_sos = find_crate_artifacts(&thin_target_profile, "my_macro", "so");
        assert!(!macro_sos.is_empty());
        for p in &macro_sos {
            let meta = assert_is_stub(p);
            assert_eq!(
                meta.linked_glibc,
                Some((older_glibc.major, older_glibc.minor)),
                "my_macro stub must record older_glibc from worker"
            );
        }

        let execs = client_proxy.recorded_executes().await;
        let lib_user_req = execs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("lib_user"))
            .expect("expected ExecuteRequest for lib_user");
        assert_eq!(lib_user_req.min_worker_glibc, Some(older_glibc));

        let app_req = execs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin"))
            .expect("expected ExecuteRequest for app_bin");
        assert_eq!(app_req.link_mode, LinkMode::WorkerNativeLibc as i32);
        assert_eq!(app_req.min_worker_glibc, Some(older_glibc));
        assert_eq!(app_req.max_worker_glibc, Some(host));

        let assigned = worker_proxy.assigned_jobs().await;
        for expected_crate in ["my_macro", "lib_user", "app_bin"] {
            assert!(
                assigned
                    .iter()
                    .any(|j| j.crate_name.as_deref() == Some(expected_crate)),
                "expected {expected_crate} to execute remotely on older_glibc worker, got {assigned:?}"
            );
        }

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }

    // --- Case B: Older laptop (`host`) + newer worker (`newer_glibc`) only ---
    {
        let mut coord = TestCoordinator::start().await;
        let worker_proxy =
            WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc), None).await;
        let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6c-newer"), 2);
        coord.wait_for_worker_count(1).await;
        let status_b = coord.status().await;
        assert_eq!(status_b.workers[0].glibc_version, Some(newer_glibc));

        let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
        client_proxy.set_strip_sysroot_lld_linking(true);
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_macro_lib_app_workspace(ws.path());

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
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
        assert_output_ok(&out, "Case B older laptop + newer worker fallback build");

        let thin_target_profile = ws.path().join("target/shardc/release");
        let app_bin = thin_target_profile.join("app_bin");
        assert_is_executable(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "macro-ok:42");

        // `lib_user` ran remotely as a stub and was consumed via ephemeral overlay for local `app_bin` link.
        let lib_user_rlibs = find_crate_artifacts(&thin_target_profile, "lib_user", "rlib");
        assert!(!lib_user_rlibs.is_empty());
        for p in &lib_user_rlibs {
            assert_is_stub(p);
        }

        // Coordinator must NEVER assign WORKER_NATIVE_LIBC jobs (`my_macro` / `app_bin`) to `newer_glibc`.
        let assigned = worker_proxy.assigned_jobs().await;
        assert!(
            assigned
                .iter()
                .all(|j| j.link_mode != LinkMode::WorkerNativeLibc as i32),
            "newer_glibc worker must receive 0 WORKER_NATIVE_LIBC AssignJobs, got {assigned:?}"
        );
        assert!(
            assigned
                .iter()
                .any(|j| j.crate_name.as_deref() == Some("lib_user")),
            "expected lib_user (link_mode=NONE) to execute remotely on newer_glibc worker, got {assigned:?}"
        );

        let execs = client_proxy.recorded_executes().await;
        assert!(
            execs.iter().all(|r| r.link_mode == LinkMode::None as i32),
            "older client must short-circuit locally without sending doomed WORKER_NATIVE_LIBC ExecuteRequests, got {execs:?}"
        );

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_worker_dt_needed_link_fallback_non_retryable_and_hydrates_locally() {
    let mut coord = TestCoordinator::start().await;
    let wp1 = WorkerControlProxy::start(coord.channel.clone(), None, Some("app_bin")).await;
    let wp2 = WorkerControlProxy::start(coord.channel.clone(), None, Some("app_bin")).await;
    let w1 = RealWorkerHandle::spawn(&wp1.proxy_url, Some("w-m6c-fb-1"), 2);
    let w2 = RealWorkerHandle::spawn(&wp2.proxy_url, Some("w-m6c-fb-2"), 2);
    coord.wait_for_worker_count(2).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    client_proxy.set_strip_sysroot_lld_linking(true);
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn greeting() -> &'static str { \"dt-needed-fallback-ok\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"{}\", lib_a::greeting()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Build lib_a into MRSTUB01 stubs first.
    let out_lib = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_a"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_lib, "build lib_a into stub");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    assert!(!lib_a_rlibs.is_empty());
    let lib_a_digests: Vec<String> = lib_a_rlibs.iter().map(|p| assert_is_stub(p).digest).collect();

    // 2. Build app_bin: worker returns JobLinkFallback -> Coordinator must NOT retry on 2nd worker;
    //    client transparently hydrates lib_a.rlib and links app_bin locally.
    client_proxy.clear_observations().await;
    let out_bin = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "build app_bin with LinkFallback -> local hydration");

    let app_bin_assigns_w1 = wp1
        .assigned_jobs()
        .await
        .into_iter()
        .filter(|j| j.crate_name.as_deref() == Some("app_bin"))
        .count();
    let app_bin_assigns_w2 = wp2
        .assigned_jobs()
        .await
        .into_iter()
        .filter(|j| j.crate_name.as_deref() == Some("app_bin"))
        .count();
    assert_eq!(
        app_bin_assigns_w1 + app_bin_assigns_w2,
        1,
        "total AssignJobs for app_bin across BOTH workers must be 1 (non-retryable LinkFallback), got w1={app_bin_assigns_w1}, w2={app_bin_assigns_w2}"
    );

    for p in &lib_a_rlibs {
        assert_is_stub(p);
    }
    let downloaded = client_proxy.downloaded_digests().await;
    for digest in &lib_a_digests {
        assert!(
            downloaded.contains(digest),
            "expected CAS hydration download for lib_a.rlib digest {digest}"
        );
    }

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_executable(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "dt-needed-fallback-ok");

    env.shutdown_daemon().await;
    w1.shutdown().await;
    w2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_legacy_pre_6c_cluster_capability_gate_falls_back_cleanly() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6c-legacy"), 2);
    coord.wait_for_worker_count(1).await;

    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_strip_supports_native_linking(true);

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_macro_lib_app_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Build `lib_user`: `my_macro` falls back locally (capability gate == false), while
    //    `lib_user` still compiles remotely as a MRSTUB01 stub!
    let out_lib = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_user"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_lib, "legacy cluster cargo build --release -p lib_user");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let macro_sos = find_crate_artifacts(&thin_target_profile, "my_macro", "so");
    assert!(!macro_sos.is_empty());
    for p in &macro_sos {
        assert_is_real_artifact(p);
    }

    let lib_user_rlibs = find_crate_artifacts(&thin_target_profile, "lib_user", "rlib");
    assert!(!lib_user_rlibs.is_empty());
    let lib_user_digests: Vec<String> = lib_user_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();

    // 2. Build `app_bin`: falls back locally, hydrates `lib_user.rlib` from CAS, and links cleanly.
    let out_bin = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "legacy cluster cargo build --release -p app_bin");

    for p in &lib_user_rlibs {
        assert_is_stub(p);
    }
    let downloaded = proxy.downloaded_digests().await;
    for digest in &lib_user_digests {
        assert!(
            downloaded.contains(digest),
            "expected CAS hydration download for lib_user.rlib digest {digest}"
        );
    }

    let execs = proxy.recorded_executes().await;
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("lib_user")),
        "expected lib_user to still execute remotely"
    );
    assert!(
        execs
            .iter()
            .all(|r| r.link_mode != LinkMode::WorkerNativeLibc as i32),
        "client must NEVER send link_mode=WORKER_NATIVE_LIBC against legacy cluster, got {execs:?}"
    );

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_executable(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "macro-ok:42");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6c_thin_target_remote_bin_takes_precedence_over_m5b_and_falls_back_when_disqualified() {
    let nightly_opt = find_nightly_with_rustc_dev_opt();

    let mut coord = TestCoordinator::start_with(|cfg| {
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.cgu_max_shards = 4;
    })
    .await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6c-t6"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_strip_sysroot_lld_linking(true);

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"app_clean\", \"app_ext\"]\n\n[profile.release]\ncodegen-units = 6\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn base() -> i32 { 42 }\n",
    );
    write_file(
        &ws.path().join("app_clean/Cargo.toml"),
        "[package]\nname = \"app_clean\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app_clean/src/main.rs"),
        "mod m1 { pub fn f() -> i32 { 1 } }\nmod m2 { pub fn f() -> i32 { 2 } }\nfn main() { println!(\"clean:{}:{}\", lib_a::base(), m1::f() + m2::f()); }\n",
    );
    write_file(
        &ws.path().join("app_ext/Cargo.toml"),
        "[package]\nname = \"app_ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app_ext/build.rs"),
        "fn main() { println!(\"cargo:rustc-link-search=native=/usr/lib\"); }\n",
    );
    write_file(
        &ws.path().join("app_ext/src/main.rs"),
        "fn main() { println!(\"ext:{}\", lib_a::base()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncgu_sharding = true\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let run_cargo = |pkg: &str| {
        let mut cmd = env.shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", pkg],
        );
        if let Some(ref tc) = nightly_opt
            && let Some(ref name) = tc.rustup_toolchain_name
        {
            cmd.env("RUSTUP_TOOLCHAIN", name);
        }
        cmd
    };

    // 1. Build `app_clean`: thin ./target remote binary linking takes precedence over M5b (`cgu_sharding=true`),
    //    uses `WORKER_NATIVE_LIBC` with 0 `ExecuteShards`, and keeps `lib_a` as a MRSTUB01 stub!
    let out_clean = run_cargo("app_clean").output().await.unwrap();
    assert_output_ok(&out_clean, "build app_clean with cgu_sharding=true in thin ./target mode");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    assert!(!lib_a_rlibs.is_empty());
    let lib_a_digests: Vec<String> = lib_a_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();

    assert_eq!(
        proxy.execute_shards_calls(),
        0,
        "app_clean must take thin ./target remote linking precedence over M5b ExecuteShards"
    );
    let execs_clean = proxy.recorded_executes().await;
    let clean_req = execs_clean
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_clean"))
        .expect("expected remote ExecuteRequest for app_clean");
    assert_eq!(clean_req.link_mode, LinkMode::WorkerNativeLibc as i32);
    assert!(!clean_req.allow_cgu_sharding);

    let downloaded_clean = proxy.downloaded_digests().await;
    for digest in &lib_a_digests {
        assert!(
            !downloaded_clean.contains(digest),
            "app_clean remote link must not download lib_a.rlib stub {digest}"
        );
    }

    let app_clean_bin = thin_target_profile.join("app_clean");
    assert_is_executable_0755(&app_clean_bin);
    assert_eq!(run_binary_stdout(&app_clean_bin).await, "clean:42:3");

    // 2. Build `app_ext` (disqualified by external `-L native=/usr/lib` from build.rs):
    //    skips `WORKER_NATIVE_LIBC`, hydrates `lib_a.rlib`, and links cleanly locally!
    proxy.clear_observations().await;
    let out_ext = run_cargo("app_ext").output().await.unwrap();
    assert_output_ok(&out_ext, "build disqualified app_ext");

    if nightly_opt.is_some() {
        assert!(
            proxy.execute_shards_calls() >= 1,
            "expected disqualified ShardableLocalLink app_ext to reach ExecuteShards as positive control for M5b"
        );
    }

    let execs_ext = proxy.recorded_executes().await;
    assert!(
        execs_ext.iter().all(|r| {
            r.crate_name.as_deref() != Some("app_ext")
                || r.link_mode != LinkMode::WorkerNativeLibc as i32
        }),
        "disqualified app_ext must NOT use link_mode=WORKER_NATIVE_LIBC, got {execs_ext:?}"
    );
    for p in &lib_a_rlibs {
        assert_is_stub(p);
    }
    let downloaded_ext = proxy.downloaded_digests().await;
    for digest in &lib_a_digests {
        assert!(
            downloaded_ext.contains(digest),
            "app_ext local fallback must hydrate lib_a.rlib digest {digest}"
        );
    }

    let app_ext_bin = thin_target_profile.join("app_ext");
    assert_is_executable(&app_ext_bin);
    assert_eq!(run_binary_stdout(&app_ext_bin).await, "ext:42");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
