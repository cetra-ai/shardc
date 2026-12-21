#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::sysroot::build_client_base_sysroot;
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
use shardc::worker::toolchain::{detect_glibc_version, parse_rustc_vv};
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

    async fn host_target_triple(&self) -> String {
        let mut cmd = if self.pin_stable_toolchain {
            let mut c = Command::new("rustup");
            c.args(["run", "stable", "rustc", "-vV"]);
            c
        } else {
            let mut c = Command::new("rustc");
            c.arg("-vV");
            c
        };
        let out = cmd.output().await.expect("rustc -vV failed");
        assert_output_ok(&out, "rustc -vV");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (_, _, _, host_triple, _) =
            parse_rustc_vv(&stdout).expect("parse rustc -vV host triple");
        host_triple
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
    sysroot_digest: Option<String>,
}

#[derive(Debug, Clone)]
struct RecordedExecuteCompletion {
    crate_name: Option<String>,
    is_test: bool,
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
        self.recorded_executes
            .lock()
            .await
            .push(RecordedExecuteRequest {
                crate_name: crate_name.clone(),
                is_test,
                link_mode,
                has_sysroot_tree_bundle,
                sysroot_digest,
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
                                    is_test,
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
struct RecordedJobLinkFallback {
    crate_name: Option<String>,
    missing_native_libs: Vec<String>,
}

/// Proxies `CasService` + `WorkerService` for a `RealWorkerHandle`, spoofing **ONLY**
/// `Register.glibc_version` (never overwriting `JobCompleted.result.linked_glibc`),
/// and recording `JobLinkFallback` messages sent by the worker.
struct WorkerControlProxy {
    proxy_url: String,
    job_link_fallbacks: Arc<Mutex<Vec<RecordedJobLinkFallback>>>,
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

        let job_link_fallbacks = Arc::new(Mutex::new(Vec::new()));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::new(Mutex::new(Vec::new())),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker_svc = WorkerServiceServer::new(ProxyWorkerControlService {
            upstream: upstream_channel,
            register_glibc_override,
            job_link_fallbacks: Arc::clone(&job_link_fallbacks),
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
            task,
        }
    }

    async fn job_link_fallbacks(&self) -> Vec<RecordedJobLinkFallback> {
        self.job_link_fallbacks.lock().await.clone()
    }
}

struct ProxyWorkerControlService {
    upstream: Channel,
    register_glibc_override: Option<GlibcVersion>,
    job_link_fallbacks: Arc<Mutex<Vec<RecordedJobLinkFallback>>>,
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

        let glibc_override = self.register_glibc_override;
        let job_link_fallbacks = Arc::clone(&self.job_link_fallbacks);
        let job_crates_in = Arc::clone(&job_crates);
        tokio::spawn(async move {
            while let Ok(Some(mut msg)) = worker_in.message().await {
                match &mut msg.msg {
                    Some(worker_to_coordinator::Msg::Register(reg)) => {
                        if let Some(g) = glibc_override {
                            reg.glibc_version = Some(g);
                        }
                    }
                    Some(worker_to_coordinator::Msg::JobLinkFallback(fb)) => {
                        let crate_name = job_crates_in.lock().await.get(&fb.job_id).cloned().flatten();
                        job_link_fallbacks
                            .lock()
                            .await
                            .push(RecordedJobLinkFallback {
                                crate_name,
                                missing_native_libs: fb.missing_native_libs.clone(),
                            });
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
        let job_crates_out = Arc::clone(&job_crates);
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
                                .insert(assign.job_id.clone(), crate_name);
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

fn find_parent_dirs_containing(root: &Path, filename: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.file_name() == OsStr::new(filename)
            && let Some(parent) = entry.path().parent()
        {
            let p = parent.to_path_buf();
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    dirs.sort();
    dirs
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
    let mut header = [0u8; 18];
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

fn read_elf64_type(path: &Path) -> u16 {
    let mut f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
    let mut header = [0u8; 18];
    f.read_exact(&mut header)
        .unwrap_or_else(|e| panic!("read ELF header from {} failed: {e}", path.display()));
    assert_eq!(&header[0..4], b"\x7fELF");
    u16::from_le_bytes([header[16], header[17]])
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

fn compile_extver_and_nosoname(ext_dir: &Path, build_dir: &Path) {
    fs::create_dir_all(ext_dir).unwrap();
    fs::create_dir_all(build_dir).unwrap();

    // 1. Versioned shared library libextver.so.1 with version script EXTVER_1.0,
    //    exported global STT_OBJECT `extver_magic`, and exported function `extver_add`,
    //    plus GNU linker script `libextver.so`.
    let extver_c = build_dir.join("extver.c");
    write_file(
        &extver_c,
        r#"
int extver_magic = 17;
int extver_add(int a, int b) {
    return a + b + extver_magic;
}
"#,
    );
    let extver_ver = build_dir.join("extver.ver");
    write_file(
        &extver_ver,
        "EXTVER_1.0 {\n  global:\n    extver_magic;\n    extver_add;\n  local:\n    *;\n};\n",
    );
    let extver_so_1 = ext_dir.join("libextver.so.1");
    let out = std::process::Command::new("cc")
        .args([
            "-shared",
            "-fPIC",
            "-O2",
            "-Wl,-soname,libextver.so.1",
            &format!("-Wl,--version-script={}", extver_ver.display()),
        ])
        .arg(&extver_c)
        .arg("-o")
        .arg(&extver_so_1)
        .output()
        .expect("compile libextver.so.1");
    assert_output_ok(&out, "compile libextver.so.1");

    let extver_script = ext_dir.join("libextver.so");
    write_file(
        &extver_script,
        &format!("GROUP ( {} )\n", extver_so_1.display()),
    );

    // 2. Soname-less shared library libnosoname.so (compiled without -Wl,-soname).
    let nosoname_c = build_dir.join("nosoname.c");
    write_file(&nosoname_c, "int nosoname_val(void) { return 23; }\n");
    let nosoname_so = ext_dir.join("libnosoname.so");
    let out = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O2"])
        .arg(&nosoname_c)
        .arg("-o")
        .arg(&nosoname_so)
        .output()
        .expect("compile libnosoname.so");
    assert_output_ok(&out, "compile libnosoname.so");
}

fn compile_static_archive_pic(ext_dir: &Path, build_dir: &Path, lib_name: &str, c_src: &str) -> PathBuf {
    fs::create_dir_all(ext_dir).unwrap();
    fs::create_dir_all(build_dir).unwrap();

    let src_path = build_dir.join(format!("{lib_name}.c"));
    let obj_path = build_dir.join(format!("{lib_name}.o"));
    let archive_path = ext_dir.join(format!("lib{lib_name}.a"));

    write_file(&src_path, c_src);
    let out_cc = std::process::Command::new("cc")
        .args(["-c", "-fPIC", "-O2"])
        .arg(&src_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("cc -c -fPIC");
    assert_output_ok(&out_cc, &format!("compile {lib_name}.o"));

    let out_ar = std::process::Command::new("ar")
        .arg("rcs")
        .arg(&archive_path)
        .arg(&obj_path)
        .output()
        .expect("ar rcs");
    assert_output_ok(&out_ar, &format!("ar rcs lib{lib_name}.a"));
    archive_path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d2_external_dylib_versioned_copy_reloc_sonameless_script_and_in_target_precedence()
{
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d2-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path().join("ext_libs");
    let ext_build = ext_tmp.path().join("ext_build");
    compile_extver_and_nosoname(&ext_dir, &ext_build);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"sys_dep\", \"mid_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("sys_dep/Cargo.toml"),
        "[package]\nname = \"sys_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("sys_dep/build.rs"),
        &format!(
            r#"use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {{
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let so_c = out_dir.join("intarget_so.c");
    let a_c = out_dir.join("intarget_a.c");
    let a_o = out_dir.join("intarget_a.o");
    fs::write(&so_c, "int intarget_val(void) {{ return 100; }}\n").unwrap();
    fs::write(&a_c, "int intarget_val(void) {{ return 999; }}\n").unwrap();

    let st_so = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-Wl,-soname,libintarget.so"])
        .arg(&so_c)
        .arg("-o")
        .arg(out_dir.join("libintarget.so"))
        .status()
        .unwrap();
    assert!(st_so.success());

    let st_o = Command::new("cc")
        .args(["-c", "-fPIC", "-O2"])
        .arg(&a_c)
        .arg("-o")
        .arg(&a_o)
        .status()
        .unwrap();
    assert!(st_o.success());

    let st_ar = Command::new("ar")
        .arg("rcs")
        .arg(out_dir.join("libintarget.a"))
        .arg(&a_o)
        .status()
        .unwrap();
    assert!(st_ar.success());

    println!("cargo:rustc-link-search=native={{}}", out_dir.display());
    println!("cargo:rustc-link-search=native={ext_dir}");
    println!("cargo:rustc-link-lib=dylib=extver");
    println!("cargo:rustc-link-lib=dylib=nosoname");
    println!("cargo:rustc-link-lib=dylib=intarget");
}}
"#,
            ext_dir = ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("sys_dep/src/lib.rs"),
        r#"extern "C" {
    pub static extver_magic: i32;
    pub fn extver_add(a: i32, b: i32) -> i32;
    pub fn nosoname_val() -> i32;
    pub fn intarget_val() -> i32;
}

pub fn values() -> (i32, i32, i32, i32) {
    unsafe { (extver_magic, extver_add(10, 20), nosoname_val(), intarget_val()) }
}
"#,
    );
    write_file(
        &ws.path().join("mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsys_dep = { path = \"../sys_dep\" }\n",
    );
    write_file(
        &ws.path().join("mid_lib/src/lib.rs"),
        r#"pub fn summary() -> String {
    let (magic, add, nosoname, intarget) = sys_dep::values();
    format!("m6d2-ext:{magic}:{add}:{nosoname}:{intarget}")
}
"#,
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        r#"fn main() {
    println!("{}", mid_lib::summary());
}

#[cfg(test)]
mod tests {
    #[test]
    fn external_dylibs_work() {
        assert_eq!(mid_lib::summary(), "m6d2-ext:17:47:23:100");
    }
}
"#,
    );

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
    assert_output_ok(&out_build, "m6d2 test 1 cargo build --release");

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
    assert_output_ok(&out_test, "m6d2 test 1 cargo test --release --no-run");

    let execs = client_proxy.recorded_executes().await;
    let completions = client_proxy.recorded_completions().await;

    for crate_name in ["sys_dep", "mid_lib"] {
        assert!(
            completions.iter().any(|c| {
                c.crate_name.as_deref() == Some(crate_name)
                    && c.exit_code == 0
                    && c.link_mode == LinkMode::None as i32
            }),
            "expected remote exit_code==0 completion for {crate_name}, got {completions:?}"
        );
    }
    for is_test in [false, true] {
        let req = execs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin") && r.is_test == is_test)
            .unwrap_or_else(|| panic!("expected ExecuteRequest for app_bin is_test={is_test}"));
        assert_eq!(req.link_mode, LinkMode::ClientVirtualSysroot as i32);
        assert!(req.has_sysroot_tree_bundle);

        assert!(
            completions.iter().any(|c| {
                c.crate_name.as_deref() == Some("app_bin")
                    && c.is_test == is_test
                    && c.exit_code == 0
                    && c.link_mode == LinkMode::ClientVirtualSysroot as i32
            }),
            "expected remote ClientVirtualSysroot exit_code==0 completion for app_bin is_test={is_test}, got {completions:?}"
        );
    }

    let thin_target_profile = ws.path().join("target/shardc/release");
    let mut rlib_digests = Vec::new();
    for crate_name in ["sys_dep", "mid_lib"] {
        let rlibs = find_crate_artifacts(&thin_target_profile, crate_name, "rlib");
        assert!(!rlibs.is_empty(), "expected {crate_name} .rlib stub");
        for p in &rlibs {
            rlib_digests.push(assert_is_stub(p).digest);
        }
    }
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    let intarget_out_dirs = find_parent_dirs_containing(&thin_target_profile.join("build"), "libintarget.so");
    assert!(
        !intarget_out_dirs.is_empty(),
        "expected sys_dep OUT_DIR containing libintarget.so under {}",
        thin_target_profile.display()
    );
    let mut ld_paths = vec![ext_dir.clone()];
    ld_paths.extend(intarget_out_dirs);
    let ld_library_path = std::env::join_paths(&ld_paths).unwrap();

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, Some(&ld_library_path)).await,
        "m6d2-ext:17:47:23:100"
    );

    let test_bins = find_test_binaries(&thin_target_profile, "app_bin");
    assert_eq!(
        test_bins.len(),
        1,
        "expected exactly 1 compiled test binary for app_bin, got {test_bins:?}"
    );
    assert_is_elf64_executable_0755(&test_bins[0]);
    let test_stdout =
        run_binary_stdout_with_ld_library_path(&test_bins[0], Some(&ld_library_path)).await;
    assert!(
        test_stdout.contains("1 passed"),
        "expected test binary stdout to contain '1 passed', got:\n{test_stdout}"
    );

    // If host BaseSysrootBundle has non-PIE CRT objects, also verify a non-PIE build
    // (`-C relocation-model=static`) links & executes cleanly via ClientVirtualSysroot.
    let host_triple = env.host_target_triple().await;
    let base_bundle = build_client_base_sysroot(&host_triple).expect("build_client_base_sysroot");
    if base_bundle.metadata.has_non_pie_crt {
        client_proxy.clear_observations().await;
        let nonpie_target = ws.path().join("target_nonpie/shardc");
        let mut cmd_nonpie = env.shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release"],
        );
        cmd_nonpie
            .env("CARGO_TARGET_DIR", &nonpie_target)
            .env("RUSTFLAGS", "-C relocation-model=static");
        let out_nonpie = cmd_nonpie.output().await.unwrap();
        assert_output_ok(&out_nonpie, "m6d2 test 1 non-PIE cargo build --release");

        let execs_np = client_proxy.recorded_executes().await;
        let completions_np = client_proxy.recorded_completions().await;
        let app_np_req = execs_np
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin") && !r.is_test)
            .expect("expected remote ExecuteRequest for non-PIE app_bin");
        assert_eq!(app_np_req.link_mode, LinkMode::ClientVirtualSysroot as i32);
        assert!(app_np_req.has_sysroot_tree_bundle);
        assert!(
            completions_np.iter().any(|c| {
                c.crate_name.as_deref() == Some("app_bin")
                    && !c.is_test
                    && c.exit_code == 0
                    && c.link_mode == LinkMode::ClientVirtualSysroot as i32
            }),
            "expected remote ClientVirtualSysroot completion for non-PIE app_bin, got {completions_np:?}"
        );

        let nonpie_profile = nonpie_target.join("release");
        let mut np_rlib_digests = Vec::new();
        for crate_name in ["sys_dep", "mid_lib"] {
            let rlibs = find_crate_artifacts(&nonpie_profile, crate_name, "rlib");
            assert!(
                !rlibs.is_empty(),
                "expected non-PIE .rlib artifact for {crate_name}"
            );
            for p in rlibs {
                np_rlib_digests.push(assert_is_stub(&p).digest);
            }
        }
        assert_no_intermediate_rlib_downloads(&client_proxy, &np_rlib_digests).await;

        let app_np_bin = nonpie_profile.join("app_bin");
        assert_is_elf64_executable_0755(&app_np_bin);
        assert_eq!(
            read_elf64_type(&app_np_bin),
            2,
            "expected ET_EXEC (2) non-PIE ELF for -C relocation-model=static"
        );

        let np_out_dirs =
            find_parent_dirs_containing(&nonpie_profile.join("build"), "libintarget.so");
        assert!(
            !np_out_dirs.is_empty(),
            "expected non-PIE build OUT_DIR containing libintarget.so"
        );
        let mut np_ld_paths = vec![ext_dir.clone()];
        np_ld_paths.extend(np_out_dirs);
        let np_ld_path = std::env::join_paths(&np_ld_paths).unwrap();
        assert_eq!(
            run_binary_stdout_with_ld_library_path(&app_np_bin, Some(&np_ld_path)).await,
            "m6d2-ext:17:47:23:100"
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d2_external_static_archive_bin_and_proc_macro_within_cap() {
    let host_glibc = detect_glibc_version().expect("Linux glibc host required");
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d2-t2"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path().join("ext_libs");
    let ext_build = ext_tmp.path().join("ext_build");
    compile_static_archive_pic(
        &ext_dir,
        &ext_build,
        "extstat",
        "int extstat_val(void) { return 77; }\n",
    );

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"stat_macro\", \"stat_dep\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("stat_macro/Cargo.toml"),
        "[package]\nname = \"stat_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.path().join("stat_macro/build.rs"),
        &format!(
            "fn main() {{\n    println!(\"cargo:rustc-link-search=native={}\");\n    println!(\"cargo:rustc-link-lib=static=extstat\");\n}}\n",
            ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("stat_macro/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

extern "C" {
    fn extstat_val() -> i32;
}

#[proc_macro]
pub fn stat_num(_: TokenStream) -> TokenStream {
    let val = unsafe { extstat_val() };
    val.to_string().parse().unwrap()
}
"#,
    );
    write_file(
        &ws.path().join("stat_dep/Cargo.toml"),
        "[package]\nname = \"stat_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("stat_dep/build.rs"),
        &format!(
            "fn main() {{\n    println!(\"cargo:rustc-link-search=native={}\");\n    println!(\"cargo:rustc-link-lib=static:-bundle=extstat\");\n}}\n",
            ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("stat_dep/src/lib.rs"),
        r#"extern "C" {
    fn extstat_val() -> i32;
}

pub fn get() -> i32 {
    unsafe { extstat_val() }
}
"#,
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nstat_macro = { path = \"../stat_macro\" }\nstat_dep = { path = \"../stat_dep\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"stat:{}:{}\", stat_macro::stat_num!(), stat_dep::get()); }\n",
    );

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
    assert_output_ok(&out, "m6d2 test 2 cargo build --release");

    let execs = client_proxy.recorded_executes().await;
    let completions = client_proxy.recorded_completions().await;

    for crate_name in ["stat_macro", "app_bin"] {
        let req = execs
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(crate_name))
            .unwrap_or_else(|| panic!("expected ExecuteRequest for {crate_name}"));
        assert_eq!(req.link_mode, LinkMode::ClientVirtualSysroot as i32);
        assert!(req.has_sysroot_tree_bundle);

        assert!(
            completions.iter().any(|c| {
                c.crate_name.as_deref() == Some(crate_name)
                    && c.exit_code == 0
                    && c.link_mode == LinkMode::ClientVirtualSysroot as i32
            }),
            "expected remote ClientVirtualSysroot exit_code==0 completion for {crate_name}, got {completions:?}"
        );
    }
    let macro_completion = completions
        .iter()
        .find(|c| c.crate_name.as_deref() == Some("stat_macro"))
        .expect("expected ExecuteEvent::Completed for stat_macro");
    let expected_macro_glibc = macro_completion
        .linked_glibc
        .expect("stat_macro completion linked_glibc must be recorded");
    assert!(
        expected_macro_glibc.major == host_glibc.major
            && expected_macro_glibc.minor <= host_glibc.minor
            && expected_macro_glibc != GlibcVersion { major: 2, minor: 99 },
        "stat_macro completion linked_glibc must be <= real host glibc ({}.{}), not spoofed 2.99 (got {expected_macro_glibc:?})",
        host_glibc.major,
        host_glibc.minor
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let stat_dep_rlibs = find_crate_artifacts(&thin_target_profile, "stat_dep", "rlib");
    assert!(!stat_dep_rlibs.is_empty(), "expected stat_dep .rlib stub");
    let rlib_digests: Vec<String> = stat_dep_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    let macro_sos = find_crate_artifacts(&thin_target_profile, "stat_macro", "so");
    assert!(!macro_sos.is_empty(), "expected stat_macro .so stub");
    for p in &macro_sos {
        let meta = assert_is_stub(p);
        assert_eq!(
            meta.linked_glibc,
            Some((expected_macro_glibc.major, expected_macro_glibc.minor)),
            "stat_macro stub must record real host glibc, not spoofed 2.99"
        );
    }

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "stat:77:77"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d2_reactive_missing_native_libs_retry_for_in_source_link_attribute() {
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d2-t3"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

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
        "fn main() { println!(\"react:{}\", attr_lib::get_react()); }\n",
    );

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
    assert_output_ok(&out, "m6d2 test 3 cargo build --release");

    let fallbacks = worker_proxy.job_link_fallbacks().await;
    assert!(
        fallbacks.iter().any(|fb| {
            fb.crate_name.as_deref() == Some("app_bin")
                && fb.missing_native_libs == vec!["extreact".to_string()]
        }),
        "expected JobLinkFallback for app_bin with missing_native_libs=[\"extreact\"], got {fallbacks:?}"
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
        "reactive retry must upload an updated augmented sysroot TreeBundle digest"
    );

    let completions = client_proxy.recorded_completions().await;
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("app_bin")
                && c.exit_code == 0
                && c.link_mode == LinkMode::ClientVirtualSysroot as i32
        }),
        "expected remote ClientVirtualSysroot exit_code==0 completion for app_bin, got {completions:?}"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let attr_rlibs = find_crate_artifacts(&thin_target_profile, "attr_lib", "rlib");
    assert!(!attr_rlibs.is_empty(), "expected attr_lib .rlib stub");
    let rlib_digests: Vec<String> = attr_rlibs
        .iter()
        .map(|p| assert_is_stub(p).digest)
        .collect();
    assert_no_intermediate_rlib_downloads(&client_proxy, &rlib_digests).await;

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable_0755(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, Some(ext_dir.as_os_str())).await,
        "react:55"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d2_static_cap_exceeded_falls_back_cleanly_to_local_link() {
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d2-t4"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path().join("ext_libs");
    let ext_build = ext_tmp.path().join("ext_build");
    let big_c = r#"
const unsigned char big_blob[131072] = { 1, 2, 3, 4 };
int bigstat_val(void) {
    return (int)big_blob[0] + 40;
}
"#;
    let big_a = compile_static_archive_pic(&ext_dir, &ext_build, "bigstat", big_c);
    assert!(
        fs::metadata(&big_a).unwrap().len() >= 128 * 1024,
        "expected libbigstat.a >= 128 KiB, got {} bytes",
        fs::metadata(&big_a).unwrap().len()
    );

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep_lib\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("dep_lib/Cargo.toml"),
        "[package]\nname = \"dep_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("dep_lib/build.rs"),
        &format!(
            "fn main() {{\n    println!(\"cargo:rustc-link-search=native={}\");\n    println!(\"cargo:rustc-link-lib=static:-bundle=bigstat\");\n}}\n",
            ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("dep_lib/src/lib.rs"),
        r#"extern "C" {
    fn bigstat_val() -> i32;
}

pub fn get() -> i32 {
    unsafe { bigstat_val() }
}
"#,
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep_lib = { path = \"../dep_lib\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"bigstat:{}\", dep_lib::get()); }\n",
    );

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
    cmd.env("SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES", "4096");
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "m6d2 test 4 cargo build --release with 4096-byte cap");

    let execs = client_proxy.recorded_executes().await;
    let completions = client_proxy.recorded_completions().await;
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("dep_lib") && r.link_mode == LinkMode::None as i32),
        "expected dep_lib to compile remotely as rlib stub, got {execs:?}"
    );
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("dep_lib")
                && c.exit_code == 0
                && c.link_mode == LinkMode::None as i32
        }),
        "expected dep_lib remote stub completion with exit_code=0, got {completions:?}"
    );
    assert!(
        execs.iter().all(|r| r.crate_name.as_deref() != Some("app_bin")),
        "app_bin exceeding thin_target_max_external_static_bytes must fall back locally without sending ExecuteRequest, got {execs:?}"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let dep_rlibs = find_crate_artifacts(&thin_target_profile, "dep_lib", "rlib");
    assert!(!dep_rlibs.is_empty(), "expected dep_lib .rlib artifact");
    for p in &dep_rlibs {
        assert_is_stub(p);
    }
    assert!(
        !client_proxy.downloaded_digests().await.is_empty(),
        "expected CAS hydration download for dep_lib.rlib on local link fallback"
    );

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "bigstat:41"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_m6d2_proc_macro_external_dylib_rejected_and_falls_back_locally() {
    let newer_glibc = GlibcVersion {
        major: 2,
        minor: 99,
    };

    let mut coord = TestCoordinator::start().await;
    let worker_proxy = WorkerControlProxy::start(coord.channel.clone(), Some(newer_glibc)).await;
    let worker = RealWorkerHandle::spawn(&worker_proxy.proxy_url, Some("w-m6d2-t5"), 2);
    coord.wait_for_worker_count(1).await;

    let client_proxy = CountingGrpcProxy::start(coord.channel.clone()).await;
    let env = ClientTestEnv::new().await;

    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path().join("ext_libs");
    let ext_build = ext_tmp.path().join("ext_build");
    compile_extver_and_nosoname(&ext_dir, &ext_build);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dyn_dep\", \"dyn_macro\", \"app_bin\"]\n",
    );
    write_file(
        &ws.path().join("dyn_dep/Cargo.toml"),
        "[package]\nname = \"dyn_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("dyn_dep/build.rs"),
        &format!(
            "fn main() {{\n    println!(\"cargo:rustc-link-search=native={}\");\n    println!(\"cargo:rustc-link-lib=dylib=extver\");\n}}\n",
            ext_dir.display()
        ),
    );
    write_file(
        &ws.path().join("dyn_dep/src/lib.rs"),
        r#"extern "C" {
    fn extver_add(a: i32, b: i32) -> i32;
}

pub fn add_with_extver(a: i32, b: i32) -> i32 {
    unsafe { extver_add(a, b) }
}
"#,
    );
    write_file(
        &ws.path().join("dyn_macro/Cargo.toml"),
        "[package]\nname = \"dyn_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n\n[dependencies]\ndyn_dep = { path = \"../dyn_dep\" }\n",
    );
    write_file(
        &ws.path().join("dyn_macro/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn computed_val(_: TokenStream) -> TokenStream {
    let val = dyn_dep::add_with_extver(20, 5);
    val.to_string().parse().unwrap()
}
"#,
    );
    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndyn_macro = { path = \"../dyn_macro\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() { println!(\"pm-dylib-fallback:{}\", dyn_macro::computed_val!()); }\n",
    );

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
    // Safe: collect_normalized_env strips LD_LIBRARY_PATH before remote RPC,
    // so remote workers still lack libextver.so.1 while local rustc fallback can
    // dlopen(libdyn_macro.so).
    cmd.env("LD_LIBRARY_PATH", &ext_dir);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "m6d2 test 5 cargo build --release");

    let execs = client_proxy.recorded_executes().await;
    let completions = client_proxy.recorded_completions().await;
    assert!(
        execs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("dyn_dep") && r.link_mode == LinkMode::None as i32),
        "expected dyn_dep to compile remotely as rlib stub, got {execs:?}"
    );
    assert!(
        completions.iter().any(|c| {
            c.crate_name.as_deref() == Some("dyn_dep")
                && c.exit_code == 0
                && c.link_mode == LinkMode::None as i32
        }),
        "expected dyn_dep remote stub completion with exit_code=0, got {completions:?}"
    );
    assert!(
        !client_proxy.downloaded_digests().await.is_empty(),
        "expected CAS hydration download for dyn_dep.rlib before local dyn_macro fallback"
    );
    assert!(
        execs.iter().all(|r| r.crate_name.as_deref() != Some("dyn_macro")),
        "dyn_macro with transitive external dylib must be rejected locally BEFORE any ExecuteRequest RPC, got {execs:?}"
    );
    assert!(
        execs.iter().all(|r| r.crate_name.as_deref() != Some("app_bin")),
        "app_bin depending on non-portable local libdyn_macro.so must fall back locally BEFORE any ExecuteRequest RPC, got {execs:?}"
    );

    let thin_target_profile = ws.path().join("target/shardc/release");
    let macro_sos = find_crate_artifacts(&thin_target_profile, "dyn_macro", "so");
    assert!(!macro_sos.is_empty(), "expected local libdyn_macro.so");
    for p in &macro_sos {
        assert_is_real_artifact(p);
        let bytes = std::fs::read(p).unwrap();
        let needed = shardc::elf::parse_dt_needed(&bytes).unwrap();
        assert!(
            needed.iter().any(|n| n == "libextver.so.1"),
            "expected {} DT_NEEDED to contain libextver.so.1, got {needed:?}",
            p.display()
        );
    }

    let app_bin = thin_target_profile.join("app_bin");
    assert_is_elf64_executable(&app_bin);
    assert_eq!(
        run_binary_stdout_with_ld_library_path(&app_bin, None).await,
        "pm-dylib-fallback:42"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
