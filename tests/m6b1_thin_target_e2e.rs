use std::fs::{self, FileTimes};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use shardc::cas::CasBlobKey;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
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
    GetCObjectResultResponse, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, UploadBlobResponse, execute_event,
};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::run_worker_with_shutdown;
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
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_HYDRATE_CRATES",
    "SHARDC_DISABLE_STUB_SWEEP",
    "SHARDC_DISABLE_STUB_RETRY",
    "SHARDC_REMOTE_RUSTDOC_TESTS",
    "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP",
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

    /// Builds a `shardc` command with sanitized environment, default-on thin ./target
    /// (does NOT set `SHARDC_THIN_TARGET=0`), and `SHARDC_COLOCATED_WORKER=1`.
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

struct CountingGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    execute_delay_ms: Arc<AtomicU64>,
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
        let execute_delay_ms = Arc::new(AtomicU64::new(0));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::clone(&downloaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            inlined_output_digests: Arc::clone(&inlined_output_digests),
            execute_delay_ms: Arc::clone(&execute_delay_ms),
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
            execute_delay_ms,
            task,
        }
    }

    fn set_execute_delay_ms(&self, ms: u64) {
        self.execute_delay_ms.store(ms, Ordering::Relaxed);
    }

    async fn downloaded_digests(&self) -> Vec<String> {
        self.downloaded_digests.lock().await.clone()
    }

    async fn inlined_output_digests(&self) -> Vec<String> {
        self.inlined_output_digests.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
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
        request: Request<shardc::proto::RenewSessionLeaseRequest>,
    ) -> Result<Response<shardc::proto::RenewSessionLeaseResponse>, Status> {
        self.client()
            .renew_session_lease(request.into_inner())
            .await
    }

    async fn release_session_lease(
        &self,
        request: Request<shardc::proto::ReleaseSessionLeaseRequest>,
    ) -> Result<Response<shardc::proto::ReleaseSessionLeaseResponse>, Status> {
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
    execute_delay_ms: Arc<AtomicU64>,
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
        self.client().get_cluster_status(request.into_inner()).await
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
        let delay_ms = self.execute_delay_ms.load(Ordering::Relaxed);
        let mut upstream = self.client().execute(request.into_inner()).await?.into_inner();
        let inlined_output_digests = Arc::clone(&self.inlined_output_digests);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            let mut delayed = false;
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if delay_ms > 0
                            && !delayed
                            && !matches!(ev.event, Some(execute_event::Event::AcceptedJobId(_)))
                        {
                            delayed = true;
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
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
        "expected hydrated/real artifact (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_default_isolation_stubs_and_zero_intermediate_downloads() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-t1"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crate_a\", \"crate_b\", \"app_bin\", \"crate_unused_lib\"]\n",
    );
    write_file(
        &ws.path().join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("crate_a/src/lib.rs"),
        "pub fn base_val() -> i32 { 21 }\n",
    );
    write_file(
        &ws.path().join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\n",
    );
    write_file(
        &ws.path().join("crate_b/src/lib.rs"),
        "pub fn doubled() -> i32 { crate_a::base_val() * 2 }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_b = { path = \"../crate_b\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"thin-target-ok:{}\", crate_b::doubled()); }\n",
    );
    write_file(
        &ws.path().join("crate_unused_lib/Cargo.toml"),
        "[package]\nname = \"crate_unused_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("crate_unused_lib/src/lib.rs"),
        "pub fn unused_fn() -> &'static str { \"unused-ok\" }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nexclude_crates = [\"app_bin\"]\n",
            proxy.proxy_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1a. Build all library crates only: zero intermediate .rlib/.rmeta downloads over the wire!
    let out_libs = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_libs, "default-on thin ./target cargo build --release --lib");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let crate_a_rlibs = find_crate_artifacts(&thin_target_profile, "crate_a", "rlib");
    let crate_a_rmetas = find_crate_artifacts(&thin_target_profile, "crate_a", "rmeta");
    let crate_b_rlibs = find_crate_artifacts(&thin_target_profile, "crate_b", "rlib");
    let crate_b_rmetas = find_crate_artifacts(&thin_target_profile, "crate_b", "rmeta");
    let unused_rlibs = find_crate_artifacts(&thin_target_profile, "crate_unused_lib", "rlib");
    let unused_rmetas = find_crate_artifacts(&thin_target_profile, "crate_unused_lib", "rmeta");
    assert!(
        !crate_a_rlibs.is_empty()
            && !crate_a_rmetas.is_empty()
            && !crate_b_rlibs.is_empty()
            && !crate_b_rmetas.is_empty()
            && !unused_rlibs.is_empty()
            && !unused_rmetas.is_empty(),
        "expected .rlib and .rmeta for all 3 libs under {}",
        thin_target_profile.display()
    );

    let mut all_lib_stub_digests = Vec::new();
    for p in crate_a_rlibs
        .iter()
        .chain(crate_a_rmetas.iter())
        .chain(crate_b_rlibs.iter())
        .chain(crate_b_rmetas.iter())
        .chain(unused_rlibs.iter())
        .chain(unused_rmetas.iter())
    {
        all_lib_stub_digests.push(assert_is_stub(p).digest);
    }

    let crate_a_rlib_digests: Vec<String> = crate_a_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();
    let crate_b_rlib_digests: Vec<String> = crate_b_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();
    let unused_stub_digests: Vec<String> = unused_rlibs
        .iter()
        .chain(unused_rmetas.iter())
        .map(|p| assert_is_stub(p).digest)
        .collect();

    let downloaded_after_libs = proxy.downloaded_digests().await;
    let inlined_after_libs = proxy.inlined_output_digests().await;
    for digest in &all_lib_stub_digests {
        assert!(
            !downloaded_after_libs.contains(digest),
            "intermediate stub digest {digest} must NOT be downloaded during --lib build"
        );
        assert!(
            !inlined_after_libs.contains(digest),
            "intermediate stub digest {digest} must NOT be inlined during --lib build"
        );
    }

    // 1b. Build app_bin: transparently hydrates crate_a and crate_b .rlibs on demand,
    // while crate_unused_lib remains unhydrated with 0 wire downloads.
    let out_bin = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "-p",
                "app_bin",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_bin, "default-on thin ./target cargo build --release -p app_bin");

    let thin_target_bin = ws.path().join("target/shardc/release/app_bin");
    assert!(thin_target_bin.is_file(), "expected binary at {}", thin_target_bin.display());
    assert!(
        !ws.path().join("target/release").exists(),
        "target/release must NOT exist when default thin ./target target isolation is active"
    );
    assert_eq!(run_binary_stdout(&thin_target_bin).await, "thin-target-ok:42");

    for p in crate_a_rlibs.iter().chain(crate_b_rlibs.iter()) {
        assert_is_stub(p);
    }
    let downloaded_after_bin = proxy.downloaded_digests().await;
    let inlined_after_bin = proxy.inlined_output_digests().await;
    for digest in crate_a_rlib_digests
        .iter()
        .chain(crate_b_rlib_digests.iter())
    {
        assert!(
            downloaded_after_bin.contains(digest),
            "expected on-demand CAS hydration download for {digest}"
        );
    }
    for p in unused_rlibs.iter().chain(unused_rmetas.iter()) {
        assert_is_stub(p);
    }
    for digest in &unused_stub_digests {
        assert!(
            !downloaded_after_bin.contains(digest),
            "crate_unused_lib digest {digest} must remain undownloaded"
        );
        assert!(
            !inlined_after_bin.contains(digest),
            "crate_unused_lib digest {digest} must remain uninlined"
        );
    }

    // 2. Second build must perform zero recompilations (preserved mtime keeps Cargo fingerprints).
    let out2 = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "second thin ./target cargo build --release");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        !stderr2.contains("Compiling "),
        "expected zero recompilations on second thin ./target build, got stderr:\n{stderr2}"
    );

    // 3. Explicit --no-thin-target builds into target/release with real (non-stub) .rlib files.
    let out3 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "--no-thin-target", "cargo", "build", "--release"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "--no-thin-target cargo build --release");

    let non_thin_target_bin = ws.path().join("target/release/app_bin");
    assert!(non_thin_target_bin.is_file());
    assert_eq!(run_binary_stdout(&non_thin_target_bin).await, "thin-target-ok:42");

    let non_thin_target_profile = ws.path().join("target/release");
    let non_thin_target_unused_rlibs = find_crate_artifacts(&non_thin_target_profile, "crate_unused_lib", "rlib");
    assert!(!non_thin_target_unused_rlibs.is_empty());
    for p in &non_thin_target_unused_rlibs {
        assert_is_real_artifact(p);
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_action_cache_sharing_with_non_thin_target_client() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-t2"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env1 = ClientTestEnv::new().await;
    let env2 = ClientTestEnv::new().await;
    let env3 = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn alpha() -> u32 { 17 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn beta() -> u32 { lib_a::alpha() + 25 }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // Client 1: cold default-on thin ./target build into target/shardc.
    let out1 = env1
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out1, "Client 1 thin ./target cargo build --release --lib");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_stubs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_b_stubs = find_crate_artifacts(&thin_target_profile, "lib_b", "rlib");
    assert!(!lib_a_stubs.is_empty() && !lib_b_stubs.is_empty());
    let mut stub_digests = Vec::new();
    for p in lib_a_stubs.iter().chain(lib_b_stubs.iter()) {
        stub_digests.push(assert_is_stub(p).digest);
    }

    let st1 = coord.status().await;
    assert!(
        st1.action_cache_entries >= 2,
        "expected >= 2 AC entries after Client 1 thin ./target build, got {}",
        st1.action_cache_entries
    );

    // Client 2: separate client data_dir/daemon_socket running --no-thin-target into target/release.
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
                "--lib",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out2, "Client 2 --no-thin-target cargo build --release --lib");

    let st2 = coord.status().await;
    assert!(
        st2.action_cache_hits >= st1.action_cache_hits + 2,
        "expected >= 2 AC hits from Client 2 (before={}, after={})",
        st1.action_cache_hits,
        st2.action_cache_hits
    );
    assert_eq!(
        st2.action_cache_misses, st1.action_cache_misses,
        "expected 0 new AC misses on Client 2 build (before={}, after={})",
        st1.action_cache_misses, st2.action_cache_misses
    );

    let non_thin_target_profile = ws.path().join("target/release");
    let lib_a_real = find_crate_artifacts(&non_thin_target_profile, "lib_a", "rlib");
    let lib_b_real = find_crate_artifacts(&non_thin_target_profile, "lib_b", "rlib");
    assert!(!lib_a_real.is_empty() && !lib_b_real.is_empty());
    for p in lib_a_real.iter().chain(lib_b_real.iter()) {
        assert_is_real_artifact(p);
    }

    // Client 3: fresh thin ./target client verifying GetActionResult hit with omit_output_blobs=true
    // (MRSTUB01 stubs emitted on disk, zero .rlib bytes downloaded or inlined).
    fs::remove_dir_all(ws.path().join("target/shardc")).unwrap();
    proxy.clear_observations().await;

    let out3 = env3
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "--lib"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out3, "Client 3 thin ./target AC-hit cargo build --release --lib");

    let st3 = coord.status().await;
    assert!(
        st3.action_cache_hits >= st2.action_cache_hits + 2,
        "expected >= 2 AC hits from Client 3 thin ./target rebuild (before={}, after={})",
        st2.action_cache_hits,
        st3.action_cache_hits
    );
    assert_eq!(
        st3.action_cache_misses, st2.action_cache_misses,
        "expected 0 new AC misses on Client 3 thin ./target rebuild (before={}, after={})",
        st2.action_cache_misses, st3.action_cache_misses
    );

    let lib_a_stubs3 = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_b_stubs3 = find_crate_artifacts(&thin_target_profile, "lib_b", "rlib");
    assert!(!lib_a_stubs3.is_empty() && !lib_b_stubs3.is_empty());
    for p in lib_a_stubs3.iter().chain(lib_b_stubs3.iter()) {
        assert_is_stub(p);
    }
    let downloaded3 = proxy.downloaded_digests().await;
    let inlined3 = proxy.inlined_output_digests().await;
    for digest in &stub_digests {
        assert!(
            !downloaded3.contains(digest),
            "Client 3 thin ./target AC hit must not download .rlib digest {digest}"
        );
        assert!(
            !inlined3.contains(digest),
            "Client 3 thin ./target AC hit must not inline .rlib digest {digest}"
        );
    }

    env1.shutdown_daemon().await;
    env2.shutdown_daemon().await;
    env3.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_cargo_check_clippy_doc_and_doctests() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-t3"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    // ext_lib_a and ext_lib_b are non-workspace path dependencies excluded from workspace members.
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_c\"]\nexclude = [\"ext_lib_a\", \"ext_lib_b\"]\n",
    );
    write_file(
        &ws.path().join("ext_lib_a/Cargo.toml"),
        "[package]\nname = \"ext_lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("ext_lib_a/src/lib.rs"),
        "pub fn base() -> i32 { 19 }\n",
    );
    write_file(
        &ws.path().join("ext_lib_b/Cargo.toml"),
        "[package]\nname = \"ext_lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_lib_a = { path = \"../ext_lib_a\" }\n",
    );
    write_file(
        &ws.path().join("ext_lib_b/src/lib.rs"),
        "pub fn compute() -> i32 { ext_lib_a::base() + 23 }\n",
    );
    write_file(
        &ws.path().join("lib_c/Cargo.toml"),
        "[package]\nname = \"lib_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_lib_b = { path = \"../ext_lib_b\" }\n",
    );
    write_file(
        &ws.path().join("lib_c/src/lib.rs"),
        r#"/// Computes the combined value from `ext_lib_b` and `ext_lib_a`.
///
/// ```
/// assert_eq!(lib_c::compute(), 42);
/// ```
pub fn compute() -> i32 {
    ext_lib_b::compute()
}
"#,
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let thin_target_debug_profile = ws.path().join("target/shardc/debug");

    // Step A: cargo check produces MRSTUB01 .rmeta stubs for ext_lib_a and ext_lib_b.
    let check_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "check"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&check_out, "shardc cargo check");

    let ext_a_rmetas = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_a", "rmeta");
    let ext_b_rmetas = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_b", "rmeta");
    assert!(!ext_a_rmetas.is_empty() && !ext_b_rmetas.is_empty());
    let mut ext_rmeta_digests = Vec::new();
    for p in ext_a_rmetas.iter().chain(ext_b_rmetas.iter()) {
        ext_rmeta_digests.push(assert_is_stub(p).digest);
    }

    // Step B: cargo doc --no-deps while ext_lib_a and ext_lib_b .rmetas are still stubs.
    let doc_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "doc", "--no-deps"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&doc_out, "shardc cargo doc --no-deps");

    for p in ext_a_rmetas.iter().chain(ext_b_rmetas.iter()) {
        assert_is_stub(p);
    }

    // Step C: Build .rlibs as MRSTUB01 stubs first, then run cargo test --doc with
    // SHARDC_REMOTE_RUSTDOC_TESTS=0 to exercise local-rustdoc thin ./target .rlib hydration
    // fallback (including transitive ext_lib_a).
    let lib_build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&lib_build_out, "shardc cargo build --lib before doctest");

    let ext_a_rlibs = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_a", "rlib");
    let ext_b_rlibs = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_b", "rlib");
    let lib_c_rlibs = find_crate_artifacts(&thin_target_debug_profile, "lib_c", "rlib");
    assert!(
        !ext_a_rlibs.is_empty() && !ext_b_rlibs.is_empty() && !lib_c_rlibs.is_empty(),
        "expected .rlib stubs after cargo build --lib"
    );
    for p in ext_a_rlibs
        .iter()
        .chain(ext_b_rlibs.iter())
        .chain(lib_c_rlibs.iter())
    {
        assert_is_stub(p);
    }

    let doctest_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "test", "--doc"])
        .env("SHARDC_REMOTE_RUSTDOC_TESTS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&doctest_out, "shardc cargo test --doc");
    let doctest_stdout = String::from_utf8_lossy(&doctest_out.stdout);
    assert!(
        doctest_stdout.contains("1 passed"),
        "expected doctest '1 passed' in stdout:\n{doctest_stdout}"
    );

    for p in ext_a_rlibs
        .iter()
        .chain(ext_b_rlibs.iter())
        .chain(lib_c_rlibs.iter())
    {
        assert_is_stub(p);
    }

    // Step D: cargo clippy if clippy-driver is installed on the host toolchain.
    let mut clippy_ver_cmd = Command::new("cargo");
    clippy_ver_cmd.args(["clippy", "--version"]);
    if env.pin_stable_toolchain {
        clippy_ver_cmd.env("RUSTUP_TOOLCHAIN", "stable");
    }
    let has_clippy = clippy_ver_cmd
        .output()
        .await
        .is_ok_and(|out| out.status.success());

    if has_clippy {
        let clean_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "clean"])
            .output()
            .await
            .unwrap();
        assert_output_ok(&clean_out, "shardc cargo clean before clippy");

        let st_before_clippy = coord.status().await;
        proxy.clear_observations().await;

        let clippy_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "clippy"])
            .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
            .env("SHARDC_REMOTE_CLIPPY", "0")
            .output()
            .await
            .unwrap();
        assert_output_ok(&clippy_out, "shardc cargo clippy");

        let st_after_clippy = coord.status().await;
        let lookups_before =
            st_before_clippy.action_cache_hits + st_before_clippy.action_cache_misses;
        let lookups_after =
            st_after_clippy.action_cache_hits + st_after_clippy.action_cache_misses;
        assert!(
            lookups_after >= lookups_before + 2,
            "expected >= 2 Coordinator AC lookups for ext_lib_a/ext_lib_b during cargo clippy (before={lookups_before}, after={lookups_after})"
        );

        let clippy_ext_a_rmetas = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_a", "rmeta");
        let clippy_ext_b_rmetas = find_crate_artifacts(&thin_target_debug_profile, "ext_lib_b", "rmeta");
        assert!(
            !clippy_ext_a_rmetas.is_empty() && !clippy_ext_b_rmetas.is_empty(),
            "expected ext_lib_a/ext_lib_b .rmeta files after cargo clippy"
        );
        for p in clippy_ext_a_rmetas
            .iter()
            .chain(clippy_ext_b_rmetas.iter())
        {
            assert_is_stub(p);
        }

        let clippy_downloads = proxy.downloaded_digests().await;
        assert!(
            clippy_downloads.is_empty(),
            "expected cargo clippy overlay hydration to hit daemon M3a client CAS without network downloads, got {clippy_downloads:?}"
        );
        for digest in &ext_rmeta_digests {
            assert!(
                !clippy_downloads.contains(digest),
                "expected no proxy CAS hydration download for already-cached ext_lib .rmeta digest {digest} during cargo clippy"
            );
        }
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_shardc_hydrate_materializes_all_stubs_preserving_mtime() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-t4"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn seed() -> i32 { 11 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn value() -> i32 { lib_a::seed() * 3 }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "cargo build --lib before hydrate");

    let thin_target_root = ws.path().join("target/shardc");
    let mut stub_paths = Vec::new();
    for entry in WalkDir::new(&thin_target_root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && read_stub_file(entry.path()).ok().flatten().is_some()
        {
            stub_paths.push(entry.into_path());
        }
    }
    stub_paths.sort();
    assert!(
        stub_paths.len() >= 4,
        "expected at least 4 MRSTUB01 stubs (.rlib/.rmeta for lib_a & lib_b), found {}: {:?}",
        stub_paths.len(),
        stub_paths
    );

    // Compute target mtime first so hardlinked top-level/deps files are not backdated twice.
    let target_mtimes: Vec<(PathBuf, SystemTime)> = stub_paths
        .iter()
        .map(|p| {
            let orig = fs::metadata(p).unwrap().modified().unwrap();
            (p.clone(), orig - Duration::from_secs(60))
        })
        .collect();

    for (p, backdated) in &target_mtimes {
        let f = fs::File::options().write(true).open(p).unwrap();
        f.set_times(FileTimes::new().set_modified(*backdated))
            .unwrap();
    }

    let recorded_mtimes: Vec<(PathBuf, SystemTime)> = stub_paths
        .iter()
        .map(|p| (p.clone(), fs::metadata(p).unwrap().modified().unwrap()))
        .collect();

    // Run `shardc hydrate` with NO [path] argument (auto-discovers target/shardc).
    let hydrate_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "hydrate"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&hydrate_out, "shardc hydrate");

    // Zero MRSTUB01 stubs must remain anywhere under target/shardc/.
    for entry in WalkDir::new(&thin_target_root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            assert!(
                read_stub_file(entry.path()).unwrap().is_none(),
                "stub remained after hydrate: {}",
                entry.path().display()
            );
        }
    }

    // Verify every previously stubbed file is materialized and kept its exact backdated mtime.
    for (p, expected_mtime) in &recorded_mtimes {
        assert_is_real_artifact(p);
        let actual_mtime = fs::metadata(p).unwrap().modified().unwrap();
        assert_eq!(
            actual_mtime,
            *expected_mtime,
            "hydration altered mtime for {}",
            p.display()
        );
    }

    // Follow-up cargo build --lib must do zero recompilations.
    let rebuild_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&rebuild_out, "follow-up cargo build --lib after hydrate");
    let rebuild_stderr = String::from_utf8_lossy(&rebuild_out.stderr);
    assert!(
        !rebuild_stderr.contains("Compiling "),
        "expected zero recompilations after mtime-preserving hydrate, got stderr:\n{rebuild_stderr}"
    );

    // Shut down daemon, worker, and coordinator completely, then link offline with plain rustc.
    env.shutdown_daemon().await;
    worker.shutdown().await;
    drop(coord);

    let offline_dir = TempDir::new().unwrap();
    let main_rs = offline_dir.path().join("main.rs");
    let out_bin = offline_dir.path().join("offline_app");
    write_file(
        &main_rs,
        "fn main() { println!(\"offline:{}\", lib_b::value()); }\n",
    );

    let thin_target_debug = ws.path().join("target/shardc/debug");
    let lib_b_rlib = thin_target_debug.join("liblib_b.rlib");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_debug, "lib_a", "rlib");
    assert!(!lib_a_rlibs.is_empty());

    let mut rustc_cmd = Command::new("rustc");
    rustc_cmd
        .current_dir(offline_dir.path())
        .args(["--edition", "2021"])
        .arg("--extern")
        .arg(format!("lib_b={}", lib_b_rlib.display()));
    let mut dep_dirs = vec![thin_target_debug.join("deps")];
    for rlib in &lib_a_rlibs {
        if let Some(parent) = rlib.parent() {
            let p = parent.to_path_buf();
            if !dep_dirs.contains(&p) {
                dep_dirs.push(p);
            }
        }
    }
    for dir in &dep_dirs {
        if dir.is_dir() {
            rustc_cmd
                .arg("-L")
                .arg(format!("dependency={}", dir.display()));
        }
    }
    rustc_cmd.arg("-o").arg(&out_bin).arg(&main_rs);
    for key in SANITIZED_ENV_VARS {
        rustc_cmd.env_remove(key);
    }
    rustc_cmd.env("SHARDC_COORDINATOR", "http://127.0.0.1:1");
    if env.pin_stable_toolchain {
        rustc_cmd.env("RUSTUP_TOOLCHAIN", "stable");
    }

    let rustc_out = rustc_cmd.output().await.unwrap();
    assert_output_ok(&rustc_out, "offline plain rustc link against hydrated artifacts");
    assert_eq!(run_binary_stdout(&out_bin).await, "offline:33");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_speculative_hedge_suppressed_on_stub_inputs() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-t5"), 2);
    coord.wait_for_worker_count(1).await;
    let proxy = CountingGrpcProxy::start(coord.channel.clone()).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn part() -> i32 { 7 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn whole() -> i32 { lib_a::part() * 6 }\n",
    );

    // Step 1: Compile lib_a with colocated_worker=1 and hedge=0 so lib_a is remotely built as stubs.
    let cfg_step1 = ws.path().join("cfg_step1.toml");
    write_file(
        &cfg_step1,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = true\nspeculative_hedge_delay_ms = 0\n",
            proxy.proxy_url
        ),
    );
    let out_a = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_step1.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_a",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "step 1 build lib_a as stubs");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&thin_target_profile, "lib_a", "rmeta");
    assert!(!lib_a_rlibs.is_empty() && !lib_a_rmetas.is_empty());
    let mut lib_a_digests = Vec::new();
    for p in lib_a_rlibs.iter().chain(lib_a_rmetas.iter()) {
        lib_a_digests.push(assert_is_stub(p).digest);
    }

    // Step 2: Hold lib_b's remote Execute stream for 450ms via the proxy while
    // colocated_worker=false (SHARDC_COLOCATED_WORKER=0) and speculative_hedge_delay_ms=20.
    proxy.clear_observations().await;
    proxy.set_execute_delay_ms(450);

    let cfg_step2 = ws.path().join("cfg_step2.toml");
    write_file(
        &cfg_step2,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = false\nthin_target_local_overflow = true\nspeculative_hedge_delay_ms = 20\n",
            proxy.proxy_url
        ),
    );
    let started_step2 = Instant::now();
    let out_b = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_step2.to_str().unwrap(),
                "cargo",
                "build",
                "--release",
                "-p",
                "lib_b",
            ],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .output()
        .await
        .unwrap();
    let elapsed_step2 = started_step2.elapsed();
    assert_output_ok(&out_b, "step 2 build lib_b with 450ms remote delay and 20ms hedge");
    assert!(
        elapsed_step2 >= Duration::from_millis(400),
        "expected delayed remote execution >= 400ms (observed {elapsed_step2:?})"
    );

    // lib_b was built remotely as a stub, and lib_a's .rlib/.rmeta remain unhydrated stubs
    // with zero CAS downloads (hedge never fired against stub inputs).
    let lib_b_rlibs = find_crate_artifacts(&thin_target_profile, "lib_b", "rlib");
    let lib_b_rmetas = find_crate_artifacts(&thin_target_profile, "lib_b", "rmeta");
    assert!(!lib_b_rlibs.is_empty() && !lib_b_rmetas.is_empty());
    for p in lib_b_rlibs.iter().chain(lib_b_rmetas.iter()) {
        assert_is_stub(p);
    }
    for p in lib_a_rlibs.iter().chain(lib_a_rmetas.iter()) {
        assert_is_stub(p);
    }
    let downloaded_step2 = proxy.downloaded_digests().await;
    for digest in &lib_a_digests {
        assert!(
            !downloaded_step2.contains(digest),
            "suppressed hedge must never download lib_a stub {digest}"
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_missing_cas_stub_exits_nonzero_with_diagnostic() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-m6b1-t6-1"), 2);
    coord1.wait_for_worker_count(1).await;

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
        "pub fn token() -> i32 { 99 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn wrap_token() -> i32 { lib_a::token() + 1 }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"{}\", lib_a::token()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_a = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_a"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_a, "build lib_a into stubs on coord1");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&thin_target_profile, "lib_a", "rmeta");
    assert!(!lib_a_rlibs.is_empty() && !lib_a_rmetas.is_empty());

    let mut lib_a_digests = Vec::new();
    let mut lib_a_snapshots: Vec<(PathBuf, Vec<u8>, SystemTime)> = Vec::new();
    for p in lib_a_rlibs.iter().chain(lib_a_rmetas.iter()) {
        let meta = assert_is_stub(p);
        let mtime = fs::metadata(p).unwrap().modified().unwrap();
        let raw_stub_bytes = fs::read(p).unwrap();
        let raw_stub_digest = blake3::hash(&raw_stub_bytes).to_hex().to_string();
        lib_a_digests.push((meta.digest, raw_stub_digest));
        lib_a_snapshots.push((p.clone(), raw_stub_bytes, mtime));
    }

    // Tear down coord1/worker1/daemon and spin up coord2 with a completely empty CAS.
    env.shutdown_daemon().await;
    worker1.shutdown().await;
    drop(coord1);

    let mut coord2 = TestCoordinator::start().await;
    let worker2 = RealWorkerHandle::spawn(&coord2.coord_url, Some("w-m6b1-t6-2"), 2);
    coord2.wait_for_worker_count(1).await;

    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord2.coord_url),
    );

    // Case A: Remote-eligible downstream crate lib_b must fail with missing-stub diagnostic
    // and must NEVER upload lib_a's stub bytes into coord2 CAS.
    // Disable client-side pre-flight sweep and 1-shot retry so this test verifies the
    // wrapper-level fail-closed guarantees directly.
    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .env("SHARDC_COORDINATOR", &coord2.coord_url)
        .env("SHARDC_DISABLE_STUB_SWEEP", "1")
        .env("SHARDC_DISABLE_STUB_RETRY", "1")
        .output()
        .await
        .unwrap();
    assert!(
        !out_b.status.success(),
        "expected non-zero exit for lib_b with missing CAS stubs"
    );
    let stderr_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        stderr_b.contains("missing CAS stub"),
        "expected clear missing-stub diagnostic in lib_b stderr:\n{stderr_b}"
    );
    assert!(
        stderr_b.contains("lib_a")
            || lib_a_digests
                .iter()
                .any(|(real_d, _)| stderr_b.contains(real_d)),
        "expected lib_b stderr to name missing stub lib_a or its digest:\n{stderr_b}"
    );
    assert!(
        !stderr_b.contains("invalid archive") && !stderr_b.contains("failed to read"),
        "rustc must NOT be invoked against unhydrated MRSTUB01 bytes for lib_b; got stderr:\n{stderr_b}"
    );
    for (real_digest, stub_bytes_digest) in &lib_a_digests {
        assert!(
            !coord2
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(real_digest, false)),
            "coord2 CAS must not contain missing lib_a real digest {real_digest}"
        );
        assert!(
            !coord2
                .state
                .cas
                .contains_and_touch(&CasBlobKey::new(stub_bytes_digest, false)),
            "coord2 CAS must NEVER receive uploaded MRSTUB01 stub bytes {stub_bytes_digest}"
        );
    }

    // Case A cleaned up lib_a's stale stubs from target/shardc/; restore both contents AND
    // original mtime so Cargo does not consider lib_a dirty and recompile it on coord2.
    for (p, bytes, mtime) in &lib_a_snapshots {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(p).unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f.set_times(FileTimes::new().set_modified(*mtime)).unwrap();
    }

    // Case B: Local-only binary app_bin must fail with missing-stub diagnostic
    // and must NOT invoke rustc against raw MRSTUB01 bytes.
    let out_bin = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .env("SHARDC_COORDINATOR", &coord2.coord_url)
        .env("SHARDC_DISABLE_STUB_SWEEP", "1")
        .env("SHARDC_DISABLE_STUB_RETRY", "1")
        .output()
        .await
        .unwrap();
    assert!(
        !out_bin.status.success(),
        "expected non-zero exit for app_bin with missing CAS stubs"
    );
    let stderr_bin = String::from_utf8_lossy(&out_bin.stderr);
    assert!(
        stderr_bin.contains("missing CAS stub"),
        "expected clear missing-stub diagnostic in app_bin stderr:\n{stderr_bin}"
    );
    assert!(
        stderr_bin.contains("lib_a")
            || lib_a_digests
                .iter()
                .any(|(real_d, _)| stderr_bin.contains(real_d)),
        "expected app_bin stderr to name missing stub lib_a or its digest:\n{stderr_bin}"
    );
    assert!(
        !stderr_bin.contains("invalid archive") && !stderr_bin.contains("failed to read"),
        "rustc must NOT be invoked against unhydrated MRSTUB01 bytes; got stderr:\n{stderr_bin}"
    );

    env.shutdown_daemon().await;
    worker2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_thin_target_hydrate_crates_materializes_rlib_for_matching_crate() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m6b1-hydrate"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn val() -> i32 { 42 }\n",
    );
    write_file(
        &ws.path().join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("lib_b/src/lib.rs"),
        "pub fn doubled() -> i32 { lib_a::val() * 2 }\n",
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

    let out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HYDRATE_CRATES", "lib-a")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "build lib_b with SHARDC_HYDRATE_CRATES=lib-a");

    let st = coord.status().await;
    assert!(
        st.action_cache_entries >= 2,
        "expected remote compilation for both lib_a and lib_b, got {} AC entries",
        st.action_cache_entries
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let lib_a_rlibs = find_crate_artifacts(&thin_target_profile, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&thin_target_profile, "lib_a", "rmeta");
    assert!(!lib_a_rlibs.is_empty() && !lib_a_rmetas.is_empty());
    for p in lib_a_rlibs.iter().chain(lib_a_rmetas.iter()) {
        assert_is_real_artifact(p);
    }

    let lib_b_rlibs = find_crate_artifacts(&thin_target_profile, "lib_b", "rlib");
    let lib_b_rmetas = find_crate_artifacts(&thin_target_profile, "lib_b", "rmeta");
    assert!(!lib_b_rlibs.is_empty() && !lib_b_rmetas.is_empty());
    for p in lib_b_rlibs.iter().chain(lib_b_rmetas.iter()) {
        assert_is_stub(p);
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
