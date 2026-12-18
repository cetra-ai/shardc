#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::{compute_action_key, compute_bitcode_sharded_action_key};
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
    GetCObjectResultResponse, GetClusterStatusRequest, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest,
    PutCObjectResultResponse, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse,
    RenewSessionLeaseRequest, RenewSessionLeaseResponse, UploadBlobLiveAck, UploadBlobResponse,
    WorkerSummary, execute_event,
};
use shardc::stub::{
    ExecStubMetadata, MAX_EXEC_STUB_BYTES, STUB_FILE_LEN, read_exec_stub_file, read_stub_file,
};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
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
    "SHARDC_THIN_BINARIES",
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
    use std::io::{Read as _, Write as _};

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
            toolchain_hint: pin_stable.then(|| "stable".to_string()),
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
    _owned_dir: TempDir,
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
    async fn start_with_config(configure: impl FnOnce(&mut Config)) -> Self {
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
            coord_task: Some(coord_task),
        }
    }

    async fn start() -> Self {
        Self::start_with_config(|_| {}).await
    }

    async fn wait_for_worker_sysroot_lld_ready(&mut self, worker_id: &str) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self
                .exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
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

struct RealWorkerHandle {
    _owned_dir: TempDir,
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
    fn spawn(coord_url: &str, worker_id: &str, max_concurrent_jobs: u32) -> Self {
        let owned = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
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
struct RecordedExecuteRequest {
    crate_name: Option<String>,
    is_test: bool,
    link_mode: i32,
}

struct ClientGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    inlined_output_digests: Arc<Mutex<Vec<String>>>,
    recorded_executes: Arc<Mutex<Vec<RecordedExecuteRequest>>>,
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

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.inlined_output_digests.lock().await.clear();
        self.recorded_executes.lock().await.clear();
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
}

impl ProxyExecutionService {
    fn client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.upstream.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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
        let resp = self.client().get_action_result(request.into_inner()).await?;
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
        _request: Request<shardc::proto::ExecuteCRequest>,
    ) -> Result<Response<shardc::proto::ExecuteCResponse>, Status> {
        Err(Status::unimplemented("ExecuteC not implemented"))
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
        let _ = (compute_action_key(&req), compute_bitcode_sharded_action_key(&req));
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name,
                is_test,
                link_mode,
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
                        if matches!(ev.event, Some(execute_event::Event::Completed(_))) {
                            // forwarded directly below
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

fn assert_is_exec_stub(path: &Path, expected_coordinator_url: &str) -> ExecStubMetadata {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > 0 && meta.len() <= MAX_EXEC_STUB_BYTES as u64,
        "expected SHARDC_EXEC_STUB_V1 stub (<= {MAX_EXEC_STUB_BYTES} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o755,
        "expected 0o755 mode on exec stub {}",
        path.display()
    );
    let parsed = read_exec_stub_file(path)
        .unwrap_or_else(|e| panic!("read_exec_stub_file({}) failed: {e}", path.display()))
        .unwrap_or_else(|| panic!("expected valid SHARDC_EXEC_STUB_V1 stub at {}", path.display()));
    assert_eq!(
        parsed.coordinator_url.trim_end_matches('/'),
        expected_coordinator_url.trim_end_matches('/'),
        "exec stub coordinator mismatch at {}",
        path.display()
    );
    parsed
}

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > MAX_EXEC_STUB_BYTES as u64,
        "expected real ELF executable (> {MAX_EXEC_STUB_BYTES} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path).unwrap().is_none(),
        "expected non-MRSTUB01 bytes at {}",
        path.display()
    );
    assert!(
        read_exec_stub_file(path).unwrap().is_none(),
        "expected non-SHARDC_EXEC_STUB_V1 bytes at {}",
        path.display()
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o755,
        "expected 0o755 executable permissions at {}",
        path.display()
    );
    let mut f = fs::File::open(path).unwrap();
    let mut header = [0u8; 5];
    f.read_exact(&mut header).unwrap();
    assert_eq!(&header[0..4], b"\x7fELF", "expected ELF magic at {}", path.display());
    assert_eq!(header[4], 2, "expected ELF64 at {}", path.display());
}

fn assert_is_elf64_et_dyn(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64 && meta.len() > MAX_EXEC_STUB_BYTES as u64,
        "expected real ELF shared library at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(read_stub_file(path).unwrap().is_none());
    assert!(read_exec_stub_file(path).unwrap().is_none());
    let mut f = fs::File::open(path).unwrap();
    let mut ehdr = [0u8; 18];
    f.read_exact(&mut ehdr).unwrap();
    assert_eq!(&ehdr[0..4], b"\x7fELF");
    assert_eq!(ehdr[4], 2);
    let e_type = match ehdr[5] {
        1 => u16::from_le_bytes([ehdr[16], ehdr[17]]),
        2 => u16::from_be_bytes([ehdr[16], ehdr[17]]),
        other => panic!("unexpected ELF EI_DATA={other}"),
    };
    assert_eq!(e_type, 3, "expected ET_DYN at {}", path.display());
}

fn blake3_file_digest(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    blake3::hash(&bytes).to_hex().to_string()
}

fn write_simple_app_and_test_workspace(root: &Path) {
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
        "#[inline(never)]\npub fn answer() -> i32 { 42 }\n",
    );
    write_file(
        &root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &root.join("app_bin/src/main.rs"),
        "fn main() { println!(\"m4-bin-ok:{}\", lib_dep::answer()); }\n",
    );
    write_file(
        &root.join("app_bin/tests/it_test.rs"),
        "#[test]\nfn it_works() {\n    assert_eq!(lib_dep::answer(), 42);\n    println!(\"m4-test-ok\");\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_e2e_default_tests_mode_stubs_test_bins_hydrates_on_exec_and_keeps_bin_cdylib_eager() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m4-t1", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m4-t1").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_dep\", \"cdylib_crate\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("lib_dep/Cargo.toml"),
        "[package]\nname = \"lib_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_dep/src/lib.rs"),
        "#[inline(never)]\npub fn answer() -> i32 { 42 }\n",
    );
    write_file(
        &ws.path().join("cdylib_crate/Cargo.toml"),
        "[package]\nname = \"cdylib_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    );
    write_file(
        &ws.path().join("cdylib_crate/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn m4_cdylib_val() -> i32 { 7 }\n",
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_dep = { path = \"../lib_dep\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"m4-bin-ok:{}\", lib_dep::answer()); }\n",
    );
    write_file(
        &ws.path().join("app_bin/tests/it_test.rs"),
        "#[test]\nfn it_works() {\n    assert_eq!(lib_dep::answer(), 42);\n    println!(\"m4-test-ok\");\n}\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_build = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build", "--release"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_build, "m4 t1 cargo build --release");

    let out_test_norun = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_test_norun, "m4 t1 cargo test --release --no-run");

    let execs = client_proxy.recorded_executes().await;
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("app_bin")
                && !r.is_test
                && r.link_mode == LinkMode::ClientVirtualSysroot as i32),
        "expected remote ClientVirtualSysroot execute for app_bin: {execs:?}"
    );
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("cdylib_crate")
                && !r.is_test
                && r.link_mode == LinkMode::ClientVirtualSysroot as i32),
        "expected remote ClientVirtualSysroot execute for cdylib_crate: {execs:?}"
    );
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("it_test")
                && r.is_test
                && r.link_mode == LinkMode::ClientVirtualSysroot as i32),
        "expected remote ClientVirtualSysroot execute for it_test: {execs:?}"
    );

    let profile_dir = ws.path().join("target/shardc/release");
    let app_bin = profile_dir.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(run_binary_stdout(&app_bin).await, "m4-bin-ok:42");

    let cdylib_so = profile_dir.join("libcdylib_crate.so");
    assert_is_elf64_et_dyn(&cdylib_so);

    let test_bins = find_test_binaries(&profile_dir, "it_test");
    assert_eq!(test_bins.len(), 1, "expected 1 it_test binary: {test_bins:?}");
    let it_test_path = &test_bins[0];
    let exec_meta = assert_is_exec_stub(it_test_path, &client_proxy.proxy_url);
    let orig_mtime = fs::symlink_metadata(it_test_path).unwrap().modified().unwrap();

    let downloaded_before = client_proxy.downloaded_digests().await;
    let inlined_before = client_proxy.inlined_output_digests().await;
    assert!(
        !downloaded_before.contains(&exec_meta.digest),
        "it_test digest {} must NOT be downloaded during --no-run",
        exec_meta.digest
    );
    assert!(
        !inlined_before.contains(&exec_meta.digest),
        "it_test digest {} must NOT be inlined during --no-run",
        exec_meta.digest
    );

    // Executing `cargo test --release --test it_test` hydrates `it_test` transparently via shardc-exec-stub.
    let out_run1 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "test",
                "--release",
                "--test",
                "it_test",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_run1, "m4 t1 first cargo test --release --test it_test");
    let stdout1 = String::from_utf8_lossy(&out_run1.stdout);
    assert!(stdout1.contains("1 passed"), "expected '1 passed', got:\n{stdout1}");

    assert_is_elf64_executable_0755(it_test_path);
    assert_eq!(blake3_file_digest(it_test_path), exec_meta.digest);
    assert_eq!(
        fs::symlink_metadata(it_test_path).unwrap().modified().unwrap(),
        orig_mtime,
        "hydration must preserve stub orig_mtime"
    );
    assert!(
        client_proxy
            .downloaded_digests()
            .await
            .contains(&exec_meta.digest),
        "expected CAS download for it_test on execution"
    );

    // Second run executes hydrated ELF directly with 0 recompilations and 0 CAS downloads.
    client_proxy.clear_observations().await;
    let out_run2 = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "test",
                "--release",
                "--test",
                "it_test",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_run2, "m4 t1 second cargo test --release --test it_test");
    let stdout2 = String::from_utf8_lossy(&out_run2.stdout);
    assert!(stdout2.contains("1 passed"), "expected '1 passed', got:\n{stdout2}");
    assert!(
        client_proxy.recorded_executes().await.is_empty(),
        "second run must not recompile"
    );
    assert!(
        client_proxy.downloaded_digests().await.is_empty(),
        "second run must perform 0 CAS downloads"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_e2e_all_mode_stubs_bin_symlink_non_utf8_and_shardc_hydrate_materializes() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m4-t2", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m4-t2").await;

    let client_proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/bin/app_bin.rs"),
        "fn main() { println!(\"m4-all-app-ok\"); }\n",
    );
    write_file(
        &ws.path().join("src/bin/non_utf8_arg.rs"),
        r#"use std::os::unix::ffi::OsStrExt;

fn main() {
    let argv0 = std::env::args_os().next().expect("argv[0]");
    let argv0_str = argv0.to_string_lossy();
    assert!(
        argv0_str.ends_with("my_symlink_alias"),
        "expected argv[0] to end with my_symlink_alias, got {argv0_str:?}"
    );
    let arg1 = std::env::args_os().nth(1).expect("argv[1]");
    assert_eq!(arg1.as_bytes(), &[0xff, 0xfe]);
    println!("non-utf8-ok");
}
"#,
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", client_proxy.proxy_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let mut build_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--release"],
    );
    build_cmd.env("SHARDC_THIN_BINARIES", "all");
    let out_build = build_cmd.output().await.unwrap();
    assert_output_ok(&out_build, "m4 t2 SHARDC_THIN_BINARIES=all cargo build --release");

    let profile_dir = ws.path().join("target/shardc/release");
    let app_bin_path = profile_dir.join("app_bin");
    let non_utf8_path = profile_dir.join("non_utf8_arg");
    let app_meta = assert_is_exec_stub(&app_bin_path, &client_proxy.proxy_url);
    let non_utf8_meta = assert_is_exec_stub(&non_utf8_path, &client_proxy.proxy_url);
    let orig_mtime_app = fs::symlink_metadata(&app_bin_path).unwrap().modified().unwrap();
    let orig_mtime_non_utf8 = fs::symlink_metadata(&non_utf8_path).unwrap().modified().unwrap();

    let downloaded_before = client_proxy.downloaded_digests().await;
    assert!(!downloaded_before.contains(&app_meta.digest));
    assert!(!downloaded_before.contains(&non_utf8_meta.digest));

    // Invoke `non_utf8_arg` via symlink with raw non-UTF-8 argument `[0xff, 0xfe]`.
    let alias_dir = TempDir::new().unwrap();
    let symlink_path = alias_dir.path().join("my_symlink_alias");
    std::os::unix::fs::symlink(&non_utf8_path, &symlink_path).unwrap();

    let raw_arg = OsStr::from_bytes(&[0xff, 0xfe]);
    let symlink_out = Command::new(&symlink_path)
        .arg(raw_arg)
        .env_remove("SHARDC_COORDINATOR")
        .env_remove("SHARDC_DISABLE")
        .env_remove("XDG_CONFIG_HOME")
        .env("SHARDC_CONFIG", &cfg_path)
        .env("SHARDC_DAEMON_SOCKET", &env.daemon_socket)
        .env("SHARDC_DATA_DIR", &env.client_data_dir)
        .output()
        .await
        .unwrap();
    assert_output_ok(&symlink_out, "executing my_symlink_alias stub directly");
    assert_eq!(
        String::from_utf8_lossy(&symlink_out.stdout).trim(),
        "non-utf8-ok"
    );

    assert!(
        fs::symlink_metadata(&symlink_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "my_symlink_alias must remain a symlink"
    );
    assert_is_elf64_executable_0755(&non_utf8_path);
    assert_eq!(blake3_file_digest(&non_utf8_path), non_utf8_meta.digest);
    assert_eq!(
        fs::symlink_metadata(&non_utf8_path).unwrap().modified().unwrap(),
        orig_mtime_non_utf8
    );

    // `app_bin` is still a stub until `shardc hydrate` materializes it.
    assert_is_exec_stub(&app_bin_path, &client_proxy.proxy_url);

    let out_hydrate = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "hydrate"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_hydrate, "m4 t2 shardc hydrate");

    assert_is_elf64_executable_0755(&app_bin_path);
    assert_eq!(blake3_file_digest(&app_bin_path), app_meta.digest);
    assert_eq!(
        fs::symlink_metadata(&app_bin_path).unwrap().modified().unwrap(),
        orig_mtime_app
    );
    assert_eq!(run_binary_stdout(&app_bin_path).await, "m4-all-app-ok");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_e2e_unconfirmed_retention_falls_back_to_eager_download() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.max_cached_binary_bytes = 0;
    })
    .await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m4-t3", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m4-t3").await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    write_simple_app_and_test_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_test = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_test, "m4 t3 cargo test --release --no-run");

    let profile_dir = ws.path().join("target/shardc/release");
    let test_bins = find_test_binaries(&profile_dir, "it_test");
    assert_eq!(test_bins.len(), 1);
    assert_is_elf64_executable_0755(&test_bins[0]);
    let test_out = run_binary_stdout(&test_bins[0]).await;
    assert!(test_out.contains("1 passed"), "got:\n{test_out}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_e2e_off_mode_downloads_test_binaries_eagerly() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m4-t4", 4);
    coord.wait_for_worker_sysroot_lld_ready("w-m4-t4").await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();
    write_simple_app_and_test_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let mut test_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "test", "--release", "--no-run"],
    );
    test_cmd.env("SHARDC_THIN_BINARIES", "off");
    let out_test = test_cmd.output().await.unwrap();
    assert_output_ok(&out_test, "m4 t4 SHARDC_THIN_BINARIES=off cargo test --release --no-run");

    let profile_dir = ws.path().join("target/shardc/release");
    let test_bins = find_test_binaries(&profile_dir, "it_test");
    assert_eq!(test_bins.len(), 1);
    assert_is_elf64_executable_0755(&test_bins[0]);
    let test_out = run_binary_stdout(&test_bins[0]).await;
    assert!(test_out.contains("1 passed"), "got:\n{test_out}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
