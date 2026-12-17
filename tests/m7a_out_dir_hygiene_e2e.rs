#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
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
    GetCObjectResultResponse, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, UploadBlobResponse, execute_event,
};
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
    "RUSTUP_TOOLCHAIN",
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
    "SHARDC_TRACE_FILE",
    "SHARDC_OUT_DIR_HYGIENE",
    "SHARDC_DETERMINISTIC_BUILD_SCRIPTS",
    "SHARDC_MAX_SOURCE_BYTES",
    "ZERO_AR_DATE",
    "SOURCE_DATE_EPOCH",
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
    "LD_LIBRARY_PATH",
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
    data_dir: PathBuf,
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
            data_dir: Some(data_dir.clone()),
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
            data_dir,
            _owned_dir: owned,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn trees_dir(&self) -> PathBuf {
        self.data_dir.join("worker").join("cas").join("trees")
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
    input_paths: Vec<String>,
}

#[derive(Debug, Clone)]
struct RecordedExecuteCompletion {
    crate_name: Option<String>,
    is_test: bool,
    exit_code: i32,
}

struct CountingGrpcProxy {
    proxy_url: String,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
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

        let recorded_executes = Arc::new(Mutex::new(Vec::new()));
        let recorded_completions = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            recorded_executes: Arc::clone(&recorded_executes),
            recorded_completions: Arc::clone(&recorded_completions),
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
            recorded_executes,
            recorded_completions,
            task,
        }
    }

    async fn recorded_executes(&self) -> Vec<RecordedExecuteRequest> {
        self.recorded_executes.lock().await.clone()
    }

    async fn recorded_completions(&self) -> Vec<RecordedExecuteCompletion> {
        self.recorded_completions.lock().await.clone()
    }
}

struct ProxyCasService {
    upstream: Channel,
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
        let mut upstream = self
            .client()
            .download_blob(request.into_inner())
            .await?
            .into_inner();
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
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
    recorded_completions: Arc<Mutex<Vec<RecordedExecuteCompletion>>>,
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
        self.client()
            .get_action_result(request.into_inner())
            .await
    }

    async fn prepare_action(
        &self,
        request: Request<PrepareActionRequest>,
    ) -> Result<Response<PrepareActionResponse>, Status> {
        self.client().prepare_action(request.into_inner()).await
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
        let is_test = req.normalized_args.iter().any(|a| a == "--test");
        let input_paths = req
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.clone())
            .collect();
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: crate_name.clone(),
                is_test,
                input_paths,
            });
        let mut upstream = self.client().execute(req).await?.into_inner();
        let recorded_completions = Arc::clone(&self.recorded_completions);
        let (tx, rx) = mpsc::channel(32);
        tokio::spawn(async move {
            loop {
                match upstream.message().await {
                    Ok(Some(ev)) => {
                        if let Some(execute_event::Event::Completed(ref res)) = ev.event {
                            recorded_completions
                                .lock()
                                .await
                                .push(RecordedExecuteCompletion {
                                    crate_name: crate_name.clone(),
                                    is_test,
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

fn write_client_config(dir: &Path, coord_url: &str) -> PathBuf {
    let cfg_path = dir.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\ncolocated_worker = false\n"
        ),
    );
    cfg_path
}

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    raw.lines()
        .enumerate()
        .map(|(idx, line)| {
            serde_json::from_str::<TraceRecord>(line).unwrap_or_else(|e| {
                panic!(
                    "failed to parse TraceRecord on line {} of {}: {e}\nline={line}",
                    idx + 1,
                    path.display()
                )
            })
        })
        .collect()
}

fn create_c_sys_crate(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[package]\nname = \"m7a_sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    let c_path = out_dir.join("m7a.c");
    let obj_path = out_dir.join("tmp_m7a.o");
    let archive_path = out_dir.join("libm7a.a");
    fs::write(&c_path, "int m7a_val(void) { return 77; }\n").unwrap();

    let cc_st = Command::new("cc")
        .args(["-c", "-fPIC", "-O2"])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .status()
        .expect("spawn cc");
    assert!(cc_st.success(), "cc failed");

    let ar_st = Command::new("ar")
        .arg("rcs")
        .arg(&archive_path)
        .arg(&obj_path)
        .status()
        .expect("spawn ar");
    assert!(ar_st.success(), "ar failed");

    fs::write(out_dir.join("big_intermediate.o"), vec![0xAAu8; 2 * 1024 * 1024]).unwrap();
    fs::write(out_dir.join("foo.d"), "tmp_m7a.o: m7a.c\n").unwrap();
    fs::create_dir_all(out_dir.join("CMakeFiles")).unwrap();
    fs::write(out_dir.join("CMakeFiles/junk.o"), b"cmake-junk").unwrap();
    fs::write(out_dir.join("gen.rs"), "pub const GEN_OFFSET: i32 = 10;\n").unwrap();

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=m7a");
}
"#,
    );
    write_file(
        &root.join("src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));

extern "C" {
    fn m7a_val() -> i32;
}

pub fn value() -> i32 {
    unsafe { m7a_val() + GEN_OFFSET }
}

#[cfg(test)]
mod tests {
    #[test]
    fn links_and_computes() {
        assert_eq!(super::value(), 87);
    }
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_c_sys_out_dir_hygiene_compiles_remotely_under_tight_budget() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m7a-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_c_sys_crate(ws.path());

    let cfg_path = write_client_config(ws.path(), &client_proxy.proxy_url);
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "m7a_sys cargo build under 512 KiB budget");

    let executes = client_proxy.recorded_executes().await;
    let lib_exec = executes
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("m7a_sys") && !e.is_test)
        .expect("expected m7a_sys to be executed remotely");
    assert!(
        lib_exec.input_paths.iter().any(|p| p == "out"),
        "expected out TreeBundle in manifest, got {:?}",
        lib_exec.input_paths
    );
    assert!(
        lib_exec.input_paths.iter().any(|p| p == "native/0/libm7a.a"),
        "expected native/0/libm7a.a in manifest, got {:?}",
        lib_exec.input_paths
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions
            .iter()
            .any(|c| c.crate_name.as_deref() == Some("m7a_sys") && !c.is_test && c.exit_code == 0),
        "expected successful remote completion for m7a_sys, got {completions:?}"
    );

    let st = coord.status().await;
    assert!(
        st.action_cache_entries >= 1,
        "expected action_cache_entries >= 1, got {}",
        st.action_cache_entries
    );

    let extracted_trees = collect_extracted_tree_dirs(&worker.trees_dir());
    let out_tree = extracted_trees
        .iter()
        .find(|dir| dir.join("gen.rs").is_file())
        .expect("expected extracted OUT_DIR tree containing gen.rs in worker trees/");
    assert!(
        !out_tree.join("big_intermediate.o").exists(),
        "big_intermediate.o must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("tmp_m7a.o").exists(),
        "tmp_m7a.o must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("foo.d").exists(),
        "foo.d must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("CMakeFiles").exists(),
        "CMakeFiles/ must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("libm7a.a").exists(),
        "libm7a.a must be deduplicated from OUT_DIR tree"
    );

    let test_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "test"])
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .output()
        .await
        .unwrap();
    assert_output_ok(&test_out, "m7a_sys cargo test");
    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("links_and_computes ... ok"),
        "expected test output to report links_and_computes ... ok, got:\n{test_stdout}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_include_bytes_filtered_dot_o_falls_back_locally() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m7a-t2"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("embedded.o"), b"embedded-bytes-m7a").unwrap();
}
"#,
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"pub const EMBEDDED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded.o"));

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_bytes_present() {
        assert_eq!(super::EMBEDDED, b"embedded-bytes-m7a");
    }
}
"#,
    );

    let cfg_path = write_client_config(ws.path(), &client_proxy.proxy_url);
    let test_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "test"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&test_out, "m7a_inc cargo test with compile-error local fallback");

    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("embedded_bytes_present ... ok"),
        "expected embedded_bytes_present ... ok, got:\n{test_stdout}"
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions
            .iter()
            .any(|c| c.crate_name.as_deref() == Some("m7a_inc") && !c.is_test && c.exit_code != 0),
        "expected remote compile attempt for m7a_inc to fail due to filtered embedded.o before local fallback, got {completions:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_verbatim_dot_o_compiles_remotely_under_hygiene() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m7a-t3"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_verbatim\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let c_path = out_dir.join("verbatim.c");
    let tmp_o = out_dir.join("tmp_verbatim.o");
    let custom_o = out_dir.join("custom.o");
    fs::write(&c_path, "int m7a_verbatim_val(void) { return 42; }\n").unwrap();

    let cc_st = Command::new("cc")
        .args(["-c", "-fPIC", "-O2"])
        .arg(&c_path)
        .arg("-o")
        .arg(&tmp_o)
        .status()
        .expect("spawn cc");
    assert!(cc_st.success(), "cc failed");

    let ar_st = Command::new("ar")
        .arg("rcs")
        .arg(&custom_o)
        .arg(&tmp_o)
        .status()
        .expect("spawn ar");
    assert!(ar_st.success(), "ar failed");

    fs::write(out_dir.join("stray.o"), vec![0x55u8; 2 * 1024 * 1024]).unwrap();

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static:+verbatim=custom.o");
}
"#,
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"extern "C" {
    fn m7a_verbatim_val() -> i32;
}

pub fn verbatim_val() -> i32 {
    unsafe { m7a_verbatim_val() }
}

#[cfg(test)]
mod tests {
    #[test]
    fn verbatim_returns_42() {
        assert_eq!(super::verbatim_val(), 42);
    }
}
"#,
    );

    let cfg_path = write_client_config(ws.path(), &client_proxy.proxy_url);
    let test_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "test"],
        )
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .output()
        .await
        .unwrap();
    assert_output_ok(&test_out, "m7a_verbatim cargo test under 512 KiB budget");

    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("verbatim_returns_42 ... ok"),
        "expected verbatim_returns_42 ... ok, got:\n{test_stdout}"
    );

    let executes = client_proxy.recorded_executes().await;
    let lib_exec = executes
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("m7a_verbatim") && !e.is_test)
        .expect("expected m7a_verbatim library crate to compile remotely");
    assert!(
        lib_exec.input_paths.iter().any(|p| p == "native/0/custom.o"),
        "expected verbatim native/0/custom.o in manifest, got {:?}",
        lib_exec.input_paths
    );
    assert!(
        !lib_exec.input_paths.iter().any(|p| p.ends_with("stray.o")),
        "stray.o must not appear in manifest, got {:?}",
        lib_exec.input_paths
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("m7a_verbatim") && !c.is_test && c.exit_code == 0
        }),
        "expected successful remote completion for m7a_verbatim, got {completions:?}"
    );

    let st = coord.status().await;
    assert!(
        st.action_cache_entries >= 1,
        "expected action_cache_entries >= 1, got {}",
        st.action_cache_entries
    );

    for tree in collect_extracted_tree_dirs(&worker.trees_dir()) {
        assert!(
            !tree.join("stray.o").exists(),
            "stray.o must not be in any extracted tree: {}",
            tree.display()
        );
        assert!(
            !tree.join("custom.o").exists(),
            "custom.o must be collected via native/0/ rather than OUT_DIR tree: {}",
            tree.display()
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_out_dir_hygiene_opt_out_disables_filtering() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m7a-t4"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    create_c_sys_crate(ws.path());

    let cfg_path = write_client_config(ws.path(), &client_proxy.proxy_url);
    let build_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
        )
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .env("SHARDC_OUT_DIR_HYGIENE", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &build_out,
        "m7a_sys cargo build with SHARDC_OUT_DIR_HYGIENE=0 local fallback",
    );

    let executes = client_proxy.recorded_executes().await;
    assert!(
        !executes
            .iter()
            .any(|e| e.crate_name.as_deref() == Some("m7a_sys")),
        "expected 0 remote executions for m7a_sys when hygiene is disabled and OUT_DIR exceeds 512 KiB, got {executes:?}"
    );
    let st = coord.status().await;
    assert_eq!(
        st.action_cache_entries, 0,
        "expected action_cache_entries == 0 when unfiltered OUT_DIR forces local fallback"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_cargo_zero_ar_date_injection_and_overrides() {
    let coord = TestCoordinator::start().await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_ar_date\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"use std::env;
use std::fs;

fn main() {
    println!("cargo:rerun-if-env-changed=M7A_ZERO_AR_DATE_OUT");
    println!("cargo:rerun-if-env-changed=ZERO_AR_DATE");
    let out_path = env::var_os("M7A_ZERO_AR_DATE_OUT").expect("M7A_ZERO_AR_DATE_OUT must be set");
    let val = env::var("ZERO_AR_DATE").unwrap_or_else(|_| "UNSET".to_string());
    fs::write(out_path, val).unwrap();
}
"#,
    );
    write_file(&ws.path().join("src/lib.rs"), "pub fn ok() -> bool { true }\n");

    struct ZeroArDateCase<'a> {
        label: &'a str,
        extra_env: &'a [(&'a str, &'a str)],
        expected: &'a str,
    }

    let cases = [
        ZeroArDateCase {
            label: "default",
            extra_env: &[],
            expected: "1",
        },
        ZeroArDateCase {
            label: "caller_override",
            extra_env: &[("ZERO_AR_DATE", "0")],
            expected: "0",
        },
        ZeroArDateCase {
            label: "opt_out_deterministic",
            extra_env: &[("SHARDC_DETERMINISTIC_BUILD_SCRIPTS", "0")],
            expected: "UNSET",
        },
        ZeroArDateCase {
            label: "disabled",
            extra_env: &[("SHARDC_DISABLE", "1")],
            expected: "UNSET",
        },
    ];

    for case in cases {
        let target_dir = ws.path().join(format!("target_{}", case.label));
        let out_file = ws.path().join(format!("zero_ar_date_{}.txt", case.label));

        let mut cmd = env.shardc_command(ws.path(), &["cargo", "check"]);
        cmd.env("SHARDC_COORDINATOR", &coord.coord_url)
            .env("SHARDC_COLOCATED_WORKER", "0")
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("M7A_ZERO_AR_DATE_OUT", &out_file);
        for (k, v) in case.extra_env {
            cmd.env(k, v);
        }

        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, &format!("cargo check case {}", case.label));

        let observed = fs::read_to_string(&out_file).unwrap_or_else(|e| {
            panic!(
                "failed reading {} for case {}: {e}",
                out_file.display(),
                case.label
            )
        });
        assert_eq!(
            observed, case.expected,
            "unexpected ZERO_AR_DATE observed by build.rs for case {}",
            case.label
        );
    }

    env.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7a_cargo_source_date_epoch_injection_and_overrides() {
    let coord = TestCoordinator::start().await;
    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_sde\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"use std::env;
use std::fs;

fn main() {
    println!("cargo:rerun-if-env-changed=M7A_SDE_OUT");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let out_path = env::var_os("M7A_SDE_OUT").expect("M7A_SDE_OUT must be set");
    let val = env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "UNSET".to_string());
    fs::write(out_path, val).unwrap();
}
"#,
    );
    write_file(&ws.path().join("src/lib.rs"), "pub fn ok() -> bool { true }\n");

    struct SourceDateEpochCase<'a> {
        label: &'a str,
        extra_env: &'a [(&'a str, &'a str)],
        expected: &'a str,
    }

    let cases = [
        SourceDateEpochCase {
            label: "default",
            extra_env: &[],
            expected: "0",
        },
        SourceDateEpochCase {
            label: "caller_override",
            extra_env: &[("SOURCE_DATE_EPOCH", "1700000000")],
            expected: "1700000000",
        },
        SourceDateEpochCase {
            label: "opt_out_deterministic",
            extra_env: &[("SHARDC_DETERMINISTIC_BUILD_SCRIPTS", "0")],
            expected: "UNSET",
        },
        SourceDateEpochCase {
            label: "disabled",
            extra_env: &[("SHARDC_DISABLE", "1")],
            expected: "UNSET",
        },
    ];

    for case in cases {
        let target_dir = ws.path().join(format!("target_{}", case.label));
        let out_file = ws.path().join(format!("source_date_epoch_{}.txt", case.label));

        let mut cmd = env.shardc_command(ws.path(), &["cargo", "check"]);
        cmd.env("SHARDC_COORDINATOR", &coord.coord_url)
            .env("SHARDC_COLOCATED_WORKER", "0")
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("M7A_SDE_OUT", &out_file);
        for (k, v) in case.extra_env {
            cmd.env(k, v);
        }

        let out = cmd.output().await.unwrap();
        assert_output_ok(&out, &format!("cargo check case {}", case.label));

        let observed = fs::read_to_string(&out_file).unwrap_or_else(|e| {
            panic!(
                "failed reading {} for case {}: {e}",
                out_file.display(),
                case.label
            )
        });
        assert_eq!(
            observed, case.expected,
            "unexpected SOURCE_DATE_EPOCH observed by build.rs for case {}",
            case.label
        );
    }

    env.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_dir_hygiene_excludes_nested_archives_shared_libs_and_elf_binaries_and_reports_out_dir_budget() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m7a-p3"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    // Part 1: Nested .a, versioned .so.1, and ELF binary in OUT_DIR are excluded under 512 KiB budget.
    let ws1 = TempDir::new().unwrap();
    write_file(
        &ws1.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_hygiene_bins\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws1.path().join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("gen.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();

    fs::create_dir_all(out_dir.join("build/nested")).unwrap();
    fs::write(out_dir.join("build/nested/libbig.a"), vec![b'A'; 650 * 1024]).unwrap();

    fs::create_dir_all(out_dir.join("lib")).unwrap();
    fs::write(out_dir.join("lib/libfoo.so.1"), vec![b'B'; 650 * 1024]).unwrap();

    fs::create_dir_all(out_dir.join("bin")).unwrap();
    let mut elf = vec![0u8; 650 * 1024];
    elf[..4].copy_from_slice(b"\x7fELF");
    fs::write(out_dir.join("bin/protoc"), elf).unwrap();
}
"#,
    );
    write_file(
        &ws1.path().join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
    );

    let cfg1 = write_client_config(ws1.path(), &client_proxy.proxy_url);
    let p1_out = env
        .shardc_command(
            ws1.path(),
            &["--config", cfg1.to_str().unwrap(), "cargo", "build"],
        )
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .env("SHARDC_TRACE_FILE", "traces/p1.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&p1_out, "m7a_hygiene_bins cargo build under 512 KiB budget");

    let executes1 = client_proxy.recorded_executes().await;
    let lib_exec = executes1
        .iter()
        .find(|e| e.crate_name.as_deref() == Some("m7a_hygiene_bins") && !e.is_test)
        .expect("expected m7a_hygiene_bins to execute remotely");
    assert!(
        lib_exec.input_paths.iter().any(|p| p == "out"),
        "expected out TreeBundle in manifest, got {:?}",
        lib_exec.input_paths
    );

    let completions1 = client_proxy.recorded_completions().await;
    assert!(
        completions1.iter().any(|c| {
            c.crate_name.as_deref() == Some("m7a_hygiene_bins") && !c.is_test && c.exit_code == 0
        }),
        "expected successful remote completion for m7a_hygiene_bins, got {completions1:?}"
    );

    let p1_records = parse_trace_jsonl(&ws1.path().join("traces/p1.jsonl"));
    let p1_lib = p1_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("m7a_hygiene_bins"))
        .expect("expected m7a_hygiene_bins trace record");
    assert_eq!(p1_lib.outcome, "remote_miss");
    assert_eq!(p1_lib.fallback_reason, None);
    assert_eq!(p1_lib.exit_code, 0);

    let extracted_trees = collect_extracted_tree_dirs(&worker.trees_dir());
    let out_tree = extracted_trees
        .iter()
        .find(|dir| dir.join("gen.rs").is_file())
        .expect("expected extracted OUT_DIR tree containing gen.rs in worker trees/");
    assert!(
        !out_tree.join("build/nested/libbig.a").exists(),
        "nested .a must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("lib/libfoo.so.1").exists(),
        "versioned .so.1 must be excluded from OUT_DIR tree"
    );
    assert!(
        !out_tree.join("bin/protoc").exists(),
        "ELF binary must be excluded from OUT_DIR tree"
    );

    // Part 2: Oversized non-binary .dat file in OUT_DIR triggers input_collection_out_dir_budget_exceeded.
    let ws2 = TempDir::new().unwrap();
    write_file(
        &ws2.path().join("Cargo.toml"),
        "[package]\nname = \"m7a_out_budget\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws2.path().join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("oversized.dat"), vec![b'D'; 650 * 1024]).unwrap();
}
"#,
    );
    write_file(&ws2.path().join("src/lib.rs"), "pub fn ok() -> bool { true }\n");

    let cfg2 = write_client_config(ws2.path(), &client_proxy.proxy_url);
    let p2_out = env
        .shardc_command(
            ws2.path(),
            &["--config", cfg2.to_str().unwrap(), "cargo", "build"],
        )
        .env("SHARDC_MAX_SOURCE_BYTES", "524288")
        .env("SHARDC_TRACE_FILE", "traces/p2.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&p2_out, "m7a_out_budget cargo build local fallback");

    let executes2 = client_proxy.recorded_executes().await;
    assert!(
        !executes2
            .iter()
            .any(|e| e.crate_name.as_deref() == Some("m7a_out_budget")),
        "expected 0 remote executions for m7a_out_budget when OUT_DIR .dat exceeds budget, got {executes2:?}"
    );

    let p2_records = parse_trace_jsonl(&ws2.path().join("traces/p2.jsonl"));
    let p2_lib = p2_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("m7a_out_budget"))
        .expect("expected m7a_out_budget trace record");
    assert_eq!(p2_lib.outcome, "local_fallback");
    assert_eq!(
        p2_lib.fallback_reason.as_deref(),
        Some("input_collection_out_dir_budget_exceeded")
    );
    assert_eq!(p2_lib.exit_code, 0);

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
