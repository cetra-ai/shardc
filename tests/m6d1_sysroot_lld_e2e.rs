#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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
    GetCObjectResultResponse, GetClusterStatusRequest, GlibcVersion, InputKind, LinkMode,
    MAX_GRPC_MESSAGE_BYTES, PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobResponse, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::detect_glibc_version;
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
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    is_test: bool,
    link_mode: i32,
    has_sysroot_tree_bundle: bool,
}

#[derive(Debug, Clone)]
struct RecordedExecuteCompletion {
    crate_name: Option<String>,
    link_mode: i32,
    linked_glibc: Option<GlibcVersion>,
    exit_code: i32,
}

struct CountingGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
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
        let recorded_completions = Arc::new(Mutex::new(Vec::new()));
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
            recorded_completions: Arc::clone(&recorded_completions),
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
            recorded_completions,
            strip_sysroot_lld_linking,
            task,
        }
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

    async fn recorded_completions(&self) -> Vec<RecordedExecuteCompletion> {
        self.recorded_completions.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
        self.recorded_completions.lock().await.clear();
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
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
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
        if self.strip_sysroot_lld_linking.load(Ordering::SeqCst) {
            for w in &mut resp.workers {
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
        let crate_name = request_crate_name(&req).map(ToString::to_string);
        let link_mode = req.link_mode;
        let is_test = req.normalized_args.iter().any(|a| a == "--test");
        let has_sysroot_tree_bundle = req
            .input_manifest
            .iter()
            .any(|f| f.canonical_path == "sysroot" && f.kind == InputKind::TreeBundle as i32);
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: crate_name.clone(),
                is_test,
                link_mode,
                has_sysroot_tree_bundle,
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
                            recorded_completions
                                .lock()
                                .await
                                .push(RecordedExecuteCompletion {
                                    crate_name: crate_name.clone(),
                                    link_mode,
                                    linked_glibc: res.linked_glibc,
                                    exit_code: res.exit_code,
                                });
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
    link_mode: i32,
}

/// Proxies `CasService` + `WorkerService` for a `RealWorkerHandle`, spoofing **ONLY**
/// `Register.glibc_version` (never overwriting `JobCompleted.result.linked_glibc`).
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
    async fn start(upstream_channel: Channel, register_glibc_override: Option<GlibcVersion>) -> Self {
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
            register_glibc_override,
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

    async fn clear_assigned_jobs(&self) {
        self.assigned_jobs.lock().await.clear();
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    register_glibc_override: Option<GlibcVersion>,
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

        let glibc_override = self.register_glibc_override;
        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                if let Some(worker_to_coordinator::Msg::Register(reg)) = &mut msg.msg
                    && let Some(g) = glibc_override
                {
                    reg.glibc_version = Some(g);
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
        tokio::spawn(async move {
            loop {
                match coord_out.message().await {
                    Ok(Some(msg)) => {
                        if let Some(coordinator_to_worker::Msg::AssignJob(ref assign)) = msg.msg
                            && let Some(ref req) = assign.request
                        {
                            let crate_name = request_crate_name(req).map(ToString::to_string);
                            assigned_jobs.lock().await.push(RecordedAssignJob {
                                crate_name,
                                link_mode: req.link_mode,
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
    let bin_path = profile_dir.join(crate_name);
    let bin_id = fs::symlink_metadata(&bin_path).ok().and_then(|meta| {
        if meta.is_file() {
            let hash = blake3::hash(&fs::read(&bin_path).unwrap());
            Some(((meta.dev(), meta.ino()), hash))
        } else {
            None
        }
    });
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
            let meta = fs::symlink_metadata(entry.path()).unwrap();
            if (meta.permissions().mode() & 0o111) != 0 {
                if let Some(((bin_dev, bin_ino), bin_hash)) = bin_id
                    && ((meta.dev(), meta.ino()) == (bin_dev, bin_ino)
                        || blake3::hash(&fs::read(entry.path()).unwrap()) == bin_hash)
                {
                    continue;
                }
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

fn assert_is_elf64_executable(path: &Path) {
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

fn assert_is_elf64_executable_0755(path: &Path) {
    assert_is_elf64_executable(path);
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

fn write_macro_core_app_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"my_macro\", \"core_lib\", \"app_bin\"]\n",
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
    "40".parse().unwrap()
}
"#,
    );
    write_file(
        &root.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("core_lib/src/lib.rs"),
        "pub fn offset() -> i32 { 2 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmy_macro = { path = \"../my_macro\" }\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        r#"fn main() {
    println!("sysroot-lld-ok:{}", my_macro::answer!() + core_lib::offset());
}

#[cfg(test)]
mod tests {
    #[test]
    fn macro_and_core_lib_work() {
        assert_eq!(my_macro::answer!() + core_lib::offset(), 42);
    }
}
"#,
    );
}

fn write_core_app_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"app_bin\"]\n",
    );
    write_file(
        &root.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("core_lib/src/lib.rs"),
        "pub fn greeting() -> &'static str { \"fallback-ok:42\" }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() { println!(\"{}\", core_lib::greeting()); }\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d1_newer_glibc_worker_links_runnable_bin_test_and_proc_macro_via_virtual_sysroot()
{
    let host_glibc = detect_glibc_version().expect("Linux glibc host required");
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d1-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    assert_eq!(status.workers[0].glibc_version, Some(newer_glibc));
    assert!(
        status.workers[0]
            .toolchains
            .iter()
            .any(|tc| tc.supports_sysroot_lld_linking),
        "expected worker with driver_exe to advertise supports_sysroot_lld_linking=true"
    );

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_macro_core_app_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_binaries = \"off\"\n",
            client_proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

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

    let execs = client_proxy.recorded_executes().await;
    let my_macro_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("my_macro") && !r.is_test)
        .expect("expected remote ExecuteRequest for my_macro");
    assert_eq!(my_macro_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        my_macro_req.has_sysroot_tree_bundle,
        "my_macro must attach \"sysroot\" InputKind::TreeBundle"
    );

    let app_bin_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
        .expect("expected remote ExecuteRequest for app_bin");
    assert_eq!(app_bin_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        app_bin_req.has_sysroot_tree_bundle,
        "app_bin must attach \"sysroot\" InputKind::TreeBundle"
    );

    let app_test_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin") && r.is_test)
        .expect("expected remote ExecuteRequest for app_bin --test");
    assert_eq!(app_test_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
    assert!(
        app_test_req.has_sysroot_tree_bundle,
        "app_bin --test must attach \"sysroot\" InputKind::TreeBundle"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let core_rlibs = find_crate_artifacts(&thin_target_profile, "core_lib", "rlib");
    assert!(!core_rlibs.is_empty(), "expected core_lib .rlib stub");
    let mut rlib_digests = Vec::new();
    for p in &core_rlibs {
        rlib_digests.push(assert_is_stub(p).digest);
    }

    let macro_sos = find_crate_artifacts(&thin_target_profile, "my_macro", "so");
    assert!(!macro_sos.is_empty(), "expected my_macro .so stub");
    for p in &macro_sos {
        let meta = assert_is_stub(p);
        let Some((maj, min)) = meta.linked_glibc else {
            panic!("my_macro stub must record linked_glibc");
        };
        assert!(
            maj == host_glibc.major && min <= host_glibc.minor && (maj, min) != (2, 99),
            "my_macro stub must record real client linked_glibc <= {}.{}, not spoofed 2.99 (got {maj}.{min})",
            host_glibc.major,
            host_glibc.minor
        );
    }

    let downloaded = client_proxy.downloaded_digests().await;
    let inlined = client_proxy.inlined_output_digests().await;
    for digest in &rlib_digests {
        assert!(
            !downloaded.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be downloaded"
        );
        assert!(
            !inlined.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be inlined"
        );
    }

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "sysroot-lld-ok:42");

    let test_bins = find_test_binaries(&thin_target_profile, "app_bin");
    assert_eq!(
        test_bins.len(),
        1,
        "expected exactly 1 compiled test binary for app_bin, got {test_bins:?}"
    );
    assert_is_elf64_executable_0755(&test_bins[0]);
    let test_stdout = run_binary_stdout(&test_bins[0]).await;
    assert!(
        test_stdout.contains("1 passed"),
        "expected test binary stdout to contain '1 passed', got:\n{test_stdout}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d1_artifact_aware_precedence_proc_macro_native_bin_virtual_sysroot() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6d1-t2"), 2);
    coord.wait_for_worker_count(1).await;

    let status = coord.status().await;
    assert!(
        status.workers[0].supports_native_linking,
        "expected genuine worker to advertise supports_native_linking=true"
    );
    assert!(
        status.workers[0]
            .toolchains
            .iter()
            .any(|tc| tc.supports_sysroot_lld_linking),
        "expected genuine worker to advertise supports_sysroot_lld_linking=true"
    );

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_macro_core_app_workspace(ws.path());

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
    assert_output_ok(&out, "artifact-aware precedence cargo build --release");

    let execs = client_proxy.recorded_executes().await;
    let macro_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("my_macro"))
        .expect("expected ExecuteRequest for my_macro");
    assert_eq!(
        macro_req.link_mode,
        LinkMode::WorkerNativeLibc as i32,
        "proc-macro must prefer WORKER_NATIVE_LIBC when worker_glibc <= client_glibc"
    );
    assert!(
        !macro_req.has_sysroot_tree_bundle,
        "proc-macro in WORKER_NATIVE_LIBC mode must not upload sysroot TreeBundle"
    );

    let app_req = execs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("app_bin"))
        .expect("expected ExecuteRequest for app_bin");
    assert_eq!(
        app_req.link_mode,
        LinkMode::ClientVirtualSysroot as i32,
        "bin must prefer CLIENT_VIRTUAL_SYSROOT when worker supports sysroot lld linking"
    );
    assert!(
        app_req.has_sysroot_tree_bundle,
        "app_bin in CLIENT_VIRTUAL_SYSROOT mode must attach \"sysroot\" TreeBundle"
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("my_macro")
                && c.exit_code == 0
                && c.link_mode == LinkMode::WorkerNativeLibc as i32
        }),
        "expected exit_code==0 completion for my_macro in WORKER_NATIVE_LIBC mode, got {completions:?}"
    );
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("app_bin")
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
        }),
        "expected exit_code==0 completion for app_bin in CLIENT_VIRTUAL_SYSROOT mode, got {completions:?}"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let core_rlibs = find_crate_artifacts(&thin_target_profile, "core_lib", "rlib");
    assert!(!core_rlibs.is_empty(), "expected core_lib .rlib stub");
    let mut rlib_digests = Vec::new();
    for p in &core_rlibs {
        rlib_digests.push(assert_is_stub(p).digest);
    }

    let macro_sos = find_crate_artifacts(&thin_target_profile, "my_macro", "so");
    assert!(!macro_sos.is_empty(), "expected my_macro .so stub");
    for p in &macro_sos {
        assert_is_stub(p);
    }

    let downloaded = client_proxy.downloaded_digests().await;
    let inlined = client_proxy.inlined_output_digests().await;
    for digest in &rlib_digests {
        assert!(
            !downloaded.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be downloaded"
        );
        assert!(
            !inlined.contains(digest),
            "intermediate .rlib stub digest {digest} must NOT be inlined"
        );
    }

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "sysroot-lld-ok:42");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d1_virtual_sysroot_proc_macro_action_cache_sharing_and_linked_glibc() {
    let host_glibc = detect_glibc_version().expect("Linux glibc host required");
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d1-t3"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new().await;
    let env2 = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_macro_core_app_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build: my_macro compiles remotely via ClientVirtualSysroot and records real client glibc.
    let out1 = env1
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "cold build with ClientVirtualSysroot");

    let completions1 = client_proxy.recorded_completions().await;
    let macro_completion = completions1
        .iter()
        .find(|c| c.crate_name.as_deref() == Some("my_macro"))
        .expect("expected ExecuteEvent::Completed for my_macro");
    assert_eq!(macro_completion.exit_code, 0);
    assert_eq!(
        macro_completion.link_mode,
        LinkMode::ClientVirtualSysroot as i32
    );
    let expected_macro_glibc = macro_completion
        .linked_glibc
        .expect("ActionResult.linked_glibc must be recorded");
    assert!(
        expected_macro_glibc.major == host_glibc.major
            && expected_macro_glibc.minor <= host_glibc.minor
            && expected_macro_glibc != GlibcVersion { major: 2, minor: 99 },
        "ActionResult.linked_glibc must be <= real client glibc ({}.{}), NOT spoofed 2.99 (got {expected_macro_glibc:?})",
        host_glibc.major,
        host_glibc.minor
    );

    let assigned1 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned1
            .iter()
            .any(|j| j.crate_name.as_deref() == Some("my_macro")
                && j.link_mode == LinkMode::ClientVirtualSysroot as i32),
        "expected cold build to execute my_macro on worker via ClientVirtualSysroot"
    );

    // 2. Warm build in a fresh target dir against the same Coordinator:
    //    my_macro, core_lib, AND app_bin all hit the Action Cache (0 new worker executions for
    //    my_macro and app_bin!) and app_bin runs cleanly.
    let st_before_warm = coord.status().await;
    worker_proxy.clear_assigned_jobs().await;
    client_proxy.clear_observations().await;

    let target2_thin_target = ws.path().join("target2/shardc");
    let mut cmd2 = env2.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--release"],
    );
    cmd2.env("CARGO_TARGET_DIR", &target2_thin_target);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "warm build in fresh target dir");

    let assigned2 = worker_proxy.assigned_jobs().await;
    assert!(
        assigned2
            .iter()
            .all(|j| j.crate_name.as_deref() != Some("my_macro")),
        "warm second-build my_macro must hit Action Cache with 0 new worker executions, got {assigned2:?}"
    );
    assert!(
        assigned2
            .iter()
            .all(|j| j.crate_name.as_deref() != Some("app_bin")),
        "warm second-build app_bin must hit Action Cache with 0 new worker executions, got {assigned2:?}"
    );

    let st_after_warm = coord.status().await;
    assert!(
        st_after_warm.action_cache_hits >= st_before_warm.action_cache_hits + 3,
        "expected Coordinator AC hit counter to increase by at least 3 (before={}, after={})",
        st_before_warm.action_cache_hits,
        st_after_warm.action_cache_hits
    );
    assert_eq!(
        st_after_warm.action_cache_misses, st_before_warm.action_cache_misses,
        "expected 0 new AC misses on warm build (before={}, after={})",
        st_before_warm.action_cache_misses, st_after_warm.action_cache_misses
    );

    let target2_release = target2_thin_target.join("release");
    let macro_sos2 = find_crate_artifacts(&target2_release, "my_macro", "so");
    assert!(
        !macro_sos2.is_empty(),
        "expected my_macro .so stub in warm target2/shardc/release"
    );
    for p in &macro_sos2 {
        let meta = assert_is_stub(p);
        assert_eq!(
            meta.linked_glibc,
            Some((expected_macro_glibc.major, expected_macro_glibc.minor)),
            "warm AC-hit my_macro stub must record real client linked_glibc, not spoofed 2.99"
        );
    }

    let app_bin2 = target2_release.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin2);
    assert_eq!(run_binary_stdout(&app_bin2).await, "sysroot-lld-ok:42");

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d1_disqualified_flags_and_pre_6d1_worker_fall_back_cleanly() {
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    // --- Case A: Legacy pre-6d-1 worker (`supports_sysroot_lld_linking = false`) + newer glibc ---
    {
        let mut coord = TestCoordinator::start().await;
        let worker_proxy =
            WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
        let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d1-t4a"), 2);
        coord.wait_for_worker_count(1).await;

        let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
        client_proxy.set_strip_sysroot_lld_linking(true);

        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_core_app_workspace(ws.path());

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
        assert_output_ok(&out, "Case A pre-6d-1 worker fallback build");

        let execs = client_proxy.recorded_executes().await;
        assert!(
            execs.iter().all(|r| r.link_mode == LinkMode::None as i32),
            "client must NOT attempt any remote link mode when supports_sysroot_lld_linking=false and worker glibc is 2.99, got {execs:?}"
        );
        assert!(
            execs
                .iter()
                .any(|r| r.crate_name.as_deref() == Some("core_lib")
                    && r.link_mode == LinkMode::None as i32),
            "expected core_lib to still execute remotely as rlib stub, got {execs:?}"
        );

        let thin_target_profile = ws.path().join("target/shardc/release");
        let core_rlibs = find_crate_artifacts(&thin_target_profile, "core_lib", "rlib");
        assert!(!core_rlibs.is_empty());
        for p in &core_rlibs {
            assert_is_stub(p);
        }
        assert!(
            !client_proxy.downloaded_digests().await.is_empty(),
            "expected CAS hydration download for core_lib.rlib on local link fallback"
        );

        let app_bin = thin_target_profile.join("app_bin");
        assert_is_elf64_executable(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "fallback-ok:42");

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }

    // --- Case B: Disqualified flag (`RUSTFLAGS="-C linker=cc"`) on newer-glibc sysroot-lld worker ---
    {
        let mut coord = TestCoordinator::start().await;
        let worker_proxy =
            WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
        let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d1-t4b"), 2);
        coord.wait_for_worker_count(1).await;

        let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_core_app_workspace(ws.path());

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
        );

        let mut cmd = env.shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_path.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
            ],
        );
        cmd.env("RUSTFLAGS", "-C linker=cc");
        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, "Case B disqualified RUSTFLAGS=-C linker=cc fallback build");

        let execs = client_proxy.recorded_executes().await;
        assert!(
            execs.iter().all(|r| r.crate_name.as_deref() != Some("app_bin")),
            "disqualified app_bin must fall back locally without sending any ExecuteRequest RPC, got {execs:?}"
        );
        assert!(
            execs
                .iter()
                .any(|r| r.crate_name.as_deref() == Some("core_lib")
                    && r.link_mode == LinkMode::None as i32),
            "expected core_lib to compile remotely as rlib stub, got {execs:?}"
        );

        let thin_target_profile = ws.path().join("target/shardc/release");
        let core_rlibs = find_crate_artifacts(&thin_target_profile, "core_lib", "rlib");
        assert!(!core_rlibs.is_empty());
        for p in &core_rlibs {
            assert_is_stub(p);
        }
        assert!(
            !client_proxy.downloaded_digests().await.is_empty(),
            "expected CAS hydration download for core_lib.rlib on disqualified local link fallback"
        );

        let app_bin = thin_target_profile.join("app_bin");
        assert_is_elf64_executable(&app_bin);
        assert_eq!(run_binary_stdout(&app_bin).await, "fallback-ok:42");

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }
}
