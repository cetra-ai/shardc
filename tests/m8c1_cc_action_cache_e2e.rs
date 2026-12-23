#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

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
    ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES,
    PrepareActionRequest, PrepareActionResponse, PutCObjectResultRequest, PutCObjectResultResponse,
    ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
    RenewSessionLeaseResponse, UploadBlobLiveAck, UploadBlobResponse,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const SANITIZED_ENV_VARS: &[&str] = &[
    // Standard Rust / Cargo / shardc variables (matching m8b_binary_action_cache_e2e.rs)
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
    // 13 C/C++-specific static env vars
    "CC",
    "CXX",
    "HOST_CC",
    "HOST_CXX",
    "TARGET_CC",
    "TARGET_CXX",
    "CFLAGS",
    "CXXFLAGS",
    "DEPENDENCIES_OUTPUT",
    "SUNPRO_DEPENDENCIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_REMOTE_C_COMPILES",
    "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS",
    "SHARDC_COORDINATOR_MAX_CACHED_C_OBJECT_BYTES",
    "SHARDC_COORDINATOR_ALLOW_CLIENT_C_CACHE_WRITES",
];

fn host_triple() -> &'static str {
    static TRIPLE: OnceLock<String> = OnceLock::new();
    TRIPLE.get_or_init(|| {
        let out = std::process::Command::new("rustc")
            .arg("-vV")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .output()
            .expect("failed to run `rustc -vV`");
        assert!(out.status.success(), "`rustc -vV` failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("host: ").map(|s| s.trim().to_string()))
            .expect("missing `host:` line in `rustc -vV` output")
    })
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
        let triple = host_triple();
        let triple_u = triple.replace('-', "_");
        for key in [
            format!("CC_{triple}"),
            format!("CC_{triple_u}"),
            format!("CXX_{triple}"),
            format!("CXX_{triple_u}"),
        ] {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "0")
            .env("SHARDC_THIN_TARGET", "0")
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
    state: Arc<CoordinatorState>,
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
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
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
            state,
            channel,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn start() -> Self {
        Self::start_with_config(|_| {}).await
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }
}

#[derive(Debug, Clone)]
struct RecordedGetCObject {
    cache_key: String,
    hit: bool,
    inline_object_present: bool,
    object_digest: Option<String>,
    object_size_bytes: Option<u64>,
    status_code: Option<Code>,
}

#[derive(Debug, Clone)]
struct RecordedPutCObject {
    cache_key: String,
    inline_object_present: bool,
    object_digest: Option<String>,
    object_size_bytes: Option<u64>,
    stored: bool,
    status_code: Option<Code>,
}

struct ClientGrpcProxy {
    proxy_url: String,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    uploaded_digests: Arc<Mutex<Vec<String>>>,
    recorded_get_c_objects: Arc<Mutex<Vec<RecordedGetCObject>>>,
    recorded_put_c_objects: Arc<Mutex<Vec<RecordedPutCObject>>>,
    unimplemented_c_cache: Arc<AtomicBool>,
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
        let uploaded_digests = Arc::new(Mutex::new(Vec::new()));
        let recorded_get_c_objects = Arc::new(Mutex::new(Vec::new()));
        let recorded_put_c_objects = Arc::new(Mutex::new(Vec::new()));
        let unimplemented_c_cache = Arc::new(AtomicBool::new(false));

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
            downloaded_digests: Arc::clone(&downloaded_digests),
            uploaded_digests: Arc::clone(&uploaded_digests),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            recorded_get_c_objects: Arc::clone(&recorded_get_c_objects),
            recorded_put_c_objects: Arc::clone(&recorded_put_c_objects),
            unimplemented_c_cache: Arc::clone(&unimplemented_c_cache),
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
            uploaded_digests,
            recorded_get_c_objects,
            recorded_put_c_objects,
            unimplemented_c_cache,
            task,
        }
    }

    fn set_unimplemented_c_cache(&self, value: bool) {
        self.unimplemented_c_cache.store(value, Ordering::SeqCst);
    }

    async fn downloaded_digests(&self) -> Vec<String> {
        self.downloaded_digests.lock().await.clone()
    }

    async fn uploaded_digests(&self) -> Vec<String> {
        self.uploaded_digests.lock().await.clone()
    }

    async fn recorded_get_c_objects(&self) -> Vec<RecordedGetCObject> {
        self.recorded_get_c_objects.lock().await.clone()
    }

    async fn recorded_put_c_objects(&self) -> Vec<RecordedPutCObject> {
        self.recorded_put_c_objects.lock().await.clone()
    }

    async fn clear_observations(&self) {
        self.downloaded_digests.lock().await.clear();
        self.uploaded_digests.lock().await.clear();
        self.recorded_get_c_objects.lock().await.clear();
        self.recorded_put_c_objects.lock().await.clear();
    }
}

struct ProxyCasService {
    upstream: Channel,
    downloaded_digests: Arc<Mutex<Vec<String>>>,
    uploaded_digests: Arc<Mutex<Vec<String>>>,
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
    recorded_get_c_objects: Arc<Mutex<Vec<RecordedGetCObject>>>,
    recorded_put_c_objects: Arc<Mutex<Vec<RecordedPutCObject>>>,
    unimplemented_c_cache: Arc<AtomicBool>,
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
        self.client().get_action_result(request.into_inner()).await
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
        let req = request.into_inner();
        let cache_key = req.cache_key.clone();
        if self.unimplemented_c_cache.load(Ordering::SeqCst) {
            self.recorded_get_c_objects
                .lock()
                .await
                .push(RecordedGetCObject {
                    cache_key,
                    hit: false,
                    inline_object_present: false,
                    object_digest: None,
                    object_size_bytes: None,
                    status_code: Some(Code::Unimplemented),
                });
            return Err(Status::unimplemented(
                "legacy coordinator does not support GetCObjectResult",
            ));
        }

        match self.client().get_c_object_result(req).await {
            Ok(resp) => {
                let inner = resp.get_ref();
                let obj = inner
                    .result
                    .as_ref()
                    .and_then(|r| r.object_file.as_ref());
                self.recorded_get_c_objects
                    .lock()
                    .await
                    .push(RecordedGetCObject {
                        cache_key,
                        hit: inner.hit,
                        inline_object_present: inner.inline_object.is_some(),
                        object_digest: obj.map(|o| o.digest.clone()),
                        object_size_bytes: obj.map(|o| o.size_bytes),
                        status_code: None,
                    });
                Ok(resp)
            }
            Err(status) => {
                self.recorded_get_c_objects
                    .lock()
                    .await
                    .push(RecordedGetCObject {
                        cache_key,
                        hit: false,
                        inline_object_present: false,
                        object_digest: None,
                        object_size_bytes: None,
                        status_code: Some(status.code()),
                    });
                Err(status)
            }
        }
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        let req = request.into_inner();
        let cache_key = req.cache_key.clone();
        let inline_object_present = req.inline_object.is_some();
        let obj = req
            .result
            .as_ref()
            .and_then(|r| r.object_file.as_ref())
            .cloned();
        if self.unimplemented_c_cache.load(Ordering::SeqCst) {
            self.recorded_put_c_objects
                .lock()
                .await
                .push(RecordedPutCObject {
                    cache_key,
                    inline_object_present,
                    object_digest: obj.as_ref().map(|o| o.digest.clone()),
                    object_size_bytes: obj.as_ref().map(|o| o.size_bytes),
                    stored: false,
                    status_code: Some(Code::Unimplemented),
                });
            return Err(Status::unimplemented(
                "legacy coordinator does not support PutCObjectResult",
            ));
        }

        match self.client().put_c_object_result(req).await {
            Ok(resp) => {
                let stored = resp.get_ref().stored;
                self.recorded_put_c_objects
                    .lock()
                    .await
                    .push(RecordedPutCObject {
                        cache_key,
                        inline_object_present,
                        object_digest: obj.as_ref().map(|o| o.digest.clone()),
                        object_size_bytes: obj.as_ref().map(|o| o.size_bytes),
                        stored,
                        status_code: None,
                    });
                Ok(resp)
            }
            Err(status) => {
                self.recorded_put_c_objects
                    .lock()
                    .await
                    .push(RecordedPutCObject {
                        cache_key,
                        inline_object_present,
                        object_digest: obj.as_ref().map(|o| o.digest.clone()),
                        object_size_bytes: obj.as_ref().map(|o| o.size_bytes),
                        stored: false,
                        status_code: Some(status.code()),
                    });
                Err(status)
            }
        }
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
        let mut upstream = self.client().execute(request.into_inner()).await?.into_inner();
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_config(ws: &Path, coord_url: &str, extra_client_toml: &str) -> PathBuf {
    let cfg_path = ws.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{coord_url}\"\nthin_target = false\n{extra_client_toml}"),
    );
    cfg_path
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

fn blake3_file_digest(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {} failed: {e}", path.display()));
    blake3::hash(&bytes).to_hex().to_string()
}

fn find_files_named(root: &Path, filename: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() && entry.file_name().to_str() == Some(filename) {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

/// Generates a Cargo `build.rs` that mirrors `cc-rs` host compiler lookup
/// (`CC_<target_u>`, `CC_<target>`, `HOST_CC`, `CC`, `"cc"`), compiles the
/// specified `(source_rel, obj_name, extra_args, use_depfile)` units in order,
/// and archives them into `libm8c1test.a` via `ar rcs`.
fn build_rs_source(units: &[(&str, &str, &[&str], bool)]) -> String {
    let mut compile_blocks = String::new();
    let mut obj_list = Vec::new();
    for (src_rel, obj_name, extra_args, use_depfile) in units {
        obj_list.push(format!("{obj_name}.o"));
        let extra_literal: Vec<String> = extra_args.iter().map(|a| format!("{a:?}")).collect();
        let depfile_snippet = if *use_depfile {
            format!(
                r#"
        let dep_path = out_dir.join("{obj_name}.d");
        cmd.arg("-MD").arg("-MF").arg(&dep_path);"#
            )
        } else {
            String::new()
        };
        compile_blocks.push_str(&format!(
            r#"    {{
        let src_path = manifest_dir.join({src_rel:?});
        let obj_path = out_dir.join("{obj_name}.o");
        let mut cmd = Command::new(&cc_bin);
        for flag in [{extra}] {{
            cmd.arg(flag);
        }}{depfile_snippet}
        cmd.arg("-c").arg(&src_path).arg("-o").arg(&obj_path);
        let status = cmd.status().expect("failed to spawn C compiler");
        assert!(status.success(), "C compiler failed for {src_rel}");
        println!("cargo:rerun-if-changed={{}}", src_path.display());
    }}
"#,
            extra = extra_literal.join(", "),
        ));
    }

    let obj_names_literal: Vec<String> = obj_list.iter().map(|o| format!("{o:?}")).collect();
    format!(
        r#"use std::env;
use std::path::PathBuf;
use std::process::Command;

fn env_nonempty(name: &str) -> Option<String> {{
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}}

fn resolve_host_cc() -> String {{
    let target = env::var("TARGET").unwrap();
    let host = env::var("HOST").unwrap();
    let target_u = target.replace('-', "_");
    let host_u = host.replace('-', "_");

    if env_nonempty("M8C1_ASSERT_NO_INJECTED_CC").is_some() {{
        assert!(
            env_nonempty("HOST_CC").is_none(),
            "unexpected HOST_CC injected: {{:?}}",
            env::var_os("HOST_CC")
        );
        assert!(
            env_nonempty(&format!("CC_{{host_u}}")).is_none(),
            "unexpected CC_{{host_u}} injected: {{:?}}",
            env::var_os(format!("CC_{{host_u}}"))
        );
        assert!(
            env_nonempty(&format!("CC_{{target_u}}")).is_none(),
            "unexpected CC_{{target_u}} injected: {{:?}}",
            env::var_os(format!("CC_{{target_u}}"))
        );
    }}

    env_nonempty(&format!("CC_{{target_u}}"))
        .or_else(|| env_nonempty(&format!("CC_{{target}}")))
        .or_else(|| env_nonempty("HOST_CC"))
        .or_else(|| env_nonempty("CC"))
        .unwrap_or_else(|| "cc".to_string())
}}

fn main() {{
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let cc_bin = resolve_host_cc();

{compile_blocks}
    let archive_path = out_dir.join("libm8c1test.a");
    let _ = std::fs::remove_file(&archive_path);
    let mut ar = Command::new("ar");
    ar.arg("rcs").arg(&archive_path);
    for obj in [{objs}] {{
        ar.arg(out_dir.join(obj));
    }}
    let ar_status = ar.status().expect("failed to spawn ar");
    assert!(ar_status.success(), "ar rcs failed");

    println!("cargo:rustc-link-search=native={{}}", out_dir.display());
    println!("cargo:rustc-link-lib=static=m8c1test");
}}
"#,
        objs = obj_names_literal.join(", "),
    )
}

fn write_single_c_project(ws: &Path, c_code: &str, main_rs: &str) {
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("c_src/hello.c"), c_code);
    write_file(
        &ws.join("build.rs"),
        &build_rs_source(&[("c_src/hello.c", "hello", &["-O2", "-g"], false)]),
    );
    write_file(&ws.join("src/main.rs"), main_rs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8c1_e2e_cc_warm_ac_hit_across_clean_target_dirs_and_isolated_from_rust_ac() {
    let mut coord = TestCoordinator::start().await;
    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_single_c_project(
        ws.path(),
        "#include <stdint.h>\nint32_t m8c1_compute(int32_t x) { return x * 3 + 7; }\n",
        "extern \"C\" { fn m8c1_compute(x: i32) -> i32; }\nfn main() {\n    println!(\"m8c1-ok:{}\", unsafe { m8c1_compute(11) });\n}\n",
    );
    let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build in target1/ populates c_action_cache and leaves Rust action_cache untouched.
    let target1 = ws.path().join("target1");
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1);
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8c1 t1 cold cargo build");

    let bin1 = target1.join("debug/app_bin");
    assert_eq!(run_binary_stdout(&bin1).await, "m8c1-ok:40");

    env1.shutdown_daemon().await;

    let gets1 = proxy.recorded_get_c_objects().await;
    let puts1 = proxy.recorded_put_c_objects().await;
    assert_eq!(gets1.len(), 1, "expected 1 GetCObjectResult on cold build, got {gets1:?}");
    assert!(!gets1[0].hit, "cold build must miss GetCObjectResult");
    assert_eq!(puts1.len(), 1, "expected 1 PutCObjectResult on cold build, got {puts1:?}");
    assert!(puts1[0].stored, "cold PutCObjectResult must store entry");
    assert!(puts1[0].inline_object_present, "small .o should use inline_object");

    assert_eq!(
        coord.state.action_cache.c_entry_count().unwrap(),
        1,
        "expected 1 entry in isolated c_action_cache"
    );
    assert_eq!(
        coord.state.action_cache.entry_count().unwrap(),
        0,
        "Rust action_cache must remain unaffected by C object caching"
    );
    let st1 = coord.status().await;
    assert_eq!(st1.action_cache_hits, 0);
    assert_eq!(st1.action_cache_misses, 0);

    // Explicitly verify the C cache key does not exist in Rust action_cache.
    let rust_ac_probe = coord
        .exec_client
        .get_action_result(GetActionResultRequest {
            action_key: puts1[0].cache_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !rust_ac_probe.hit,
        "C cache_key must NOT hit Rust GetActionResult"
    );

    // 2. Warm build in fresh target2/ with fresh daemon env2 hits C AC with zero PutCObjectResult.
    proxy.clear_observations().await;
    let target2 = ws.path().join("target2");
    let mut cmd2 = env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8c1 t1 warm cargo build");

    let bin2 = target2.join("debug/app_bin");
    assert_eq!(run_binary_stdout(&bin2).await, "m8c1-ok:40");

    let gets2 = proxy.recorded_get_c_objects().await;
    let puts2 = proxy.recorded_put_c_objects().await;
    assert_eq!(gets2.len(), 1, "expected 1 GetCObjectResult on warm build, got {gets2:?}");
    assert!(gets2[0].hit, "warm build in target2/ must hit GetCObjectResult");
    assert_eq!(gets2[0].cache_key, puts1[0].cache_key);
    assert!(gets2[0].inline_object_present);
    assert!(
        puts2.is_empty(),
        "warm AC hit must not call PutCObjectResult, got {puts2:?}"
    );
    assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 1);
    assert_eq!(coord.state.action_cache.entry_count().unwrap(), 0);

    env2.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8c1_e2e_large_c_object_over_256kib_streams_via_cas() {
    let coord = TestCoordinator::start().await;
    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    // Generate a non-zero-initialized > 256 KiB static array so it lands in .rodata, NOT .bss.
    let blob_len = 330_000usize;
    let mut c_src = String::with_capacity(blob_len * 4 + 512);
    c_src.push_str("#include <stddef.h>\n#include <stdint.h>\n\n");
    c_src.push_str(&format!("static const unsigned char BIG_BLOB[{blob_len}] = {{\n"));
    let mut x: u32 = 0x1357_2468;
    let mut expected_sum: u64 = 0;
    for i in 0..blob_len {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let byte = ((x >> 24) as u8) | 1; // strictly non-zero
        expected_sum = expected_sum.wrapping_add(u64::from(byte));
        c_src.push_str(&format!("{byte},"));
        if (i + 1) % 32 == 0 {
            c_src.push('\n');
        }
    }
    c_src.push_str("};\n\n");
    c_src.push_str(&format!(
        "uint64_t m8c1_big_sum(size_t offset) {{\n    uint64_t acc = 0;\n    for (size_t i = 0; i < {blob_len}; i++) {{\n        acc += BIG_BLOB[(i + offset) % {blob_len}];\n    }}\n    return acc;\n}}\n"
    ));

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.path().join("c_src/big.c"), &c_src);
    write_file(
        &ws.path().join("build.rs"),
        &build_rs_source(&[("c_src/big.c", "big", &["-O2"], false)]),
    );
    write_file(
        &ws.path().join("src/main.rs"),
        "extern \"C\" { fn m8c1_big_sum(offset: usize) -> u64; }\nfn main() {\n    let sum = unsafe { m8c1_big_sum(std::hint::black_box(7)) };\n    println!(\"m8c1-big-ok:{sum}\");\n}\n",
    );
    let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build compiles big.o > 256 KiB and uploads via CAS (inline_object == None).
    let target1 = ws.path().join("target1");
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1);
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8c1 t2 cold large C build");

    let objs1 = find_files_named(&target1, "big.o");
    assert_eq!(objs1.len(), 1, "expected 1 big.o in target1, got {objs1:?}");
    let obj1_size = fs::metadata(&objs1[0]).unwrap().len();
    assert!(
        obj1_size > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected big.o ({obj1_size} B) > MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES} B)"
    );
    let obj_digest = blake3_file_digest(&objs1[0]);

    env1.shutdown_daemon().await;

    let puts1 = proxy.recorded_put_c_objects().await;
    assert_eq!(puts1.len(), 1);
    assert!(puts1[0].stored);
    assert!(
        !puts1[0].inline_object_present,
        "large .o (> 256 KiB) must set inline_object == None in PutCObjectResult"
    );
    assert_eq!(puts1[0].object_digest.as_deref(), Some(obj_digest.as_str()));
    assert_eq!(puts1[0].object_size_bytes, Some(obj1_size));
    assert!(
        proxy.uploaded_digests().await.contains(&obj_digest),
        "expected large .o digest {obj_digest} to stream-upload via UploadBlob"
    );

    let expected_stdout = format!("m8c1-big-ok:{expected_sum}");
    assert_eq!(run_binary_stdout(&target1.join("debug/app_bin")).await, expected_stdout);

    // 2. Warm build in fresh target2/ downloads large .o via DownloadBlob (inline_object == None).
    proxy.clear_observations().await;
    let target2 = ws.path().join("target2");
    let mut cmd2 = env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8c1 t2 warm large C build");

    let gets2 = proxy.recorded_get_c_objects().await;
    assert_eq!(gets2.len(), 1);
    assert!(gets2[0].hit);
    assert!(
        !gets2[0].inline_object_present,
        "large .o (> 256 KiB) must return inline_object == None on GetCObjectResult"
    );
    assert_eq!(gets2[0].object_digest.as_deref(), Some(obj_digest.as_str()));
    assert_eq!(gets2[0].object_size_bytes, Some(obj1_size));
    assert!(proxy.recorded_put_c_objects().await.is_empty());
    assert!(
        proxy.downloaded_digests().await.contains(&obj_digest),
        "expected warm build to fetch large .o digest {obj_digest} via DownloadBlob"
    );

    let objs2 = find_files_named(&target2, "big.o");
    assert_eq!(objs2.len(), 1);
    assert_eq!(blake3_file_digest(&objs2[0]), obj_digest);
    assert_eq!(run_binary_stdout(&target2.join("debug/app_bin")).await, expected_stdout);

    env2.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8c1_e2e_date_time_asm_and_depfile_edge_cases() {
    let coord = TestCoordinator::start().await;
    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    let env1 = ClientTestEnv::new_with_stable_fallback().await;
    let env2 = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("c_src/date_macro.c"),
        "const char* m8c1_build_date(void) { return __DATE__; }\n",
    );
    // Arch-independent .S assembly (works on both x86_64 and aarch64).
    write_file(
        &ws.path().join("c_src/asm_data.S"),
        r#"#define ASM_MAGIC_VAL 0x12345678
#if defined(__APPLE__)
.section __TEXT,__const
.globl _m8c1_asm_magic
.p2align 2
_m8c1_asm_magic:
#else
.section .rodata
.globl m8c1_asm_magic
.p2align 2
m8c1_asm_magic:
#endif
    .long ASM_MAGIC_VAL
"#,
    );
    write_file(
        &ws.path().join("c_src/include/dep_hdr.h"),
        "#define DEP_HDR_VAL 99\n",
    );
    write_file(
        &ws.path().join("c_src/dep_unit.c"),
        "#include \"dep_hdr.h\"\n#include <stdint.h>\nint32_t m8c1_dep_val(void) { return DEP_HDR_VAL + 1; }\n",
    );

    let inc_dir = ws.path().join("c_src/include");
    let inc_arg = inc_dir.to_str().unwrap();
    write_file(
        &ws.path().join("build.rs"),
        &build_rs_source(&[
            ("c_src/date_macro.c", "date_macro", &["-w", "-O2"], false),
            ("c_src/asm_data.S", "asm_data", &["-O2"], false),
            ("c_src/dep_unit.c", "dep_unit", &["-O2", "-I", inc_arg], true),
        ]),
    );
    write_file(
        &ws.path().join("src/main.rs"),
        r#"use std::ffi::CStr;
use std::os::raw::c_char;

extern "C" {
    fn m8c1_build_date() -> *const c_char;
    static m8c1_asm_magic: u32;
    fn m8c1_dep_val() -> i32;
}

fn main() {
    let date = unsafe { CStr::from_ptr(m8c1_build_date()) }
        .to_str()
        .unwrap();
    let magic = unsafe { m8c1_asm_magic };
    let dep = unsafe { m8c1_dep_val() };
    assert!(!date.is_empty());
    println!("m8c1-edge-ok:{}:{:#x}:{}", date.len() > 4, magic, dep);
}
"#,
    );
    let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build in target1/:
    //    - date_macro.c (-w + __DATE__) bypasses cache completely (0 RPCs).
    //    - asm_data.S passes through locally (0 RPCs).
    //    - dep_unit.c (-MD -MF) misses GetCObjectResult, populates c_action_cache (1 Put),
    //      and writes accurate local depfile paths for target1/.
    let target1 = ws.path().join("target1");
    let mut cmd1 = env1.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd1.env("CARGO_TARGET_DIR", &target1);
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8c1 t3 cold build");
    assert_eq!(
        run_binary_stdout(&target1.join("debug/app_bin")).await,
        "m8c1-edge-ok:true:0x12345678:100"
    );

    env1.shutdown_daemon().await;

    let gets1 = proxy.recorded_get_c_objects().await;
    let puts1 = proxy.recorded_put_c_objects().await;
    assert_eq!(
        gets1.len(),
        1,
        "only dep_unit.c should query GetCObjectResult (date_macro.c and asm_data.S must bypass), got {gets1:?}"
    );
    assert!(!gets1[0].hit);
    assert_eq!(
        puts1.len(),
        1,
        "only dep_unit.c should call PutCObjectResult, got {puts1:?}"
    );
    assert!(puts1[0].stored);
    assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 1);

    let deps1 = find_files_named(&target1, "dep_unit.d");
    assert_eq!(deps1.len(), 1, "expected dep_unit.d in target1, got {deps1:?}");
    let objs1 = find_files_named(&target1, "dep_unit.o");
    assert_eq!(objs1.len(), 1);
    let dep1_text = fs::read_to_string(&deps1[0]).unwrap();
    let expected_target1 = format!("{}:", objs1[0].display());
    assert!(
        dep1_text.contains(&expected_target1),
        "cold depfile must contain local target `{expected_target1}`, got:\n{dep1_text}"
    );
    assert!(
        dep1_text.contains("dep_unit.c") && dep1_text.contains("dep_hdr.h"),
        "cold depfile missing source/header dependencies:\n{dep1_text}"
    );

    // 2. Warm build in fresh target2/:
    //    - dep_unit.c hits GetCObjectResult (0 PutCObjectResult) AND writes accurate local
    //      target2/ paths in target2/.../dep_unit.d during -E preprocessing!
    proxy.clear_observations().await;
    let target2 = ws.path().join("target2");
    let mut cmd2 = env2.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
    cmd2.env("CARGO_TARGET_DIR", &target2);
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8c1 t3 warm build");
    assert_eq!(
        run_binary_stdout(&target2.join("debug/app_bin")).await,
        "m8c1-edge-ok:true:0x12345678:100"
    );

    let gets2 = proxy.recorded_get_c_objects().await;
    let puts2 = proxy.recorded_put_c_objects().await;
    assert_eq!(gets2.len(), 1);
    assert!(gets2[0].hit, "dep_unit.c must hit GetCObjectResult in target2/");
    assert!(puts2.is_empty());

    let deps2 = find_files_named(&target2, "dep_unit.d");
    assert_eq!(deps2.len(), 1, "expected dep_unit.d in target2, got {deps2:?}");
    let objs2 = find_files_named(&target2, "dep_unit.o");
    assert_eq!(objs2.len(), 1);
    let dep2_text = fs::read_to_string(&deps2[0]).unwrap();
    let expected_target2 = format!("{}:", objs2[0].display());
    assert!(
        dep2_text.contains(&expected_target2),
        "warm depfile must contain target2 local `<obj>:` `{expected_target2}`, got:\n{dep2_text}"
    );
    assert!(
        !dep2_text.contains(&expected_target1),
        "warm depfile must not leak target1 `<obj>:` `{expected_target1}`:\n{dep2_text}"
    );
    assert!(
        dep2_text.contains("dep_unit.c") && dep2_text.contains("dep_hdr.h"),
        "warm depfile missing source/header dependencies:\n{dep2_text}"
    );

    env2.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8c1_e2e_policy_caps_client_opt_out_and_user_cc_preserved() {
    let c_code = "#include <stdint.h>\nint32_t m8c1_compute(int32_t x) { return x + 5; }\n";
    let main_rs = "extern \"C\" { fn m8c1_compute(x: i32) -> i32; }\nfn main() {\n    println!(\"m8c1-pol-ok:{}\", unsafe { m8c1_compute(37) });\n}\n";

    // 4a. allow_client_c_cache_writes = false
    {
        let coord = TestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.allow_client_c_cache_writes = false;
        })
        .await;
        let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
        let env = ClientTestEnv::new_with_stable_fallback().await;
        let ws = TempDir::new().unwrap();
        write_single_c_project(ws.path(), c_code, main_rs);
        let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");

        let out = env
            .shardc_command(
                ws.path(),
                &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
            )
            .output()
            .await
            .unwrap();
        assert_output_ok(&out, "m8c1 t4a allow_client_c_cache_writes=false");
        assert_eq!(
            run_binary_stdout(&ws.path().join("target/debug/app_bin")).await,
            "m8c1-pol-ok:42"
        );

        env.shutdown_daemon().await;

        let puts = proxy.recorded_put_c_objects().await;
        assert_eq!(puts.len(), 1);
        assert!(
            !puts[0].stored && puts[0].status_code.is_none(),
            "expected PutCObjectResult stored=false when writes disabled, got {puts:?}"
        );
        assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 0);
    }

    // 4b. max_cached_c_object_bytes = 64 (smaller than .o)
    {
        let coord = TestCoordinator::start_with_config(|cfg| {
            cfg.coordinator.max_cached_c_object_bytes = 64;
        })
        .await;
        let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
        let env = ClientTestEnv::new_with_stable_fallback().await;
        let ws = TempDir::new().unwrap();
        write_single_c_project(ws.path(), c_code, main_rs);
        let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");

        let out = env
            .shardc_command(
                ws.path(),
                &["--config", cfg_path.to_str().unwrap(), "cargo", "build"],
            )
            .output()
            .await
            .unwrap();
        assert_output_ok(&out, "m8c1 t4b max_cached_c_object_bytes=64");
        assert_eq!(
            run_binary_stdout(&ws.path().join("target/debug/app_bin")).await,
            "m8c1-pol-ok:42"
        );

        env.shutdown_daemon().await;

        let puts = proxy.recorded_put_c_objects().await;
        assert_eq!(puts.len(), 1);
        assert!(!puts[0].stored);
        assert_eq!(
            puts[0].status_code,
            Some(Code::InvalidArgument),
            "expected Coordinator to reject oversized .o with InvalidArgument, got {puts:?}"
        );
        assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 0);
    }

    // 4c. SHARDC_CLIENT_CACHE_C_COMPILES=0 & 4d. User-set CC=<custom_wrapper>
    {
        let coord = TestCoordinator::start().await;
        let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
        let env = ClientTestEnv::new_with_stable_fallback().await;
        let ws = TempDir::new().unwrap();
        write_single_c_project(ws.path(), c_code, main_rs);
        let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");
        let cfg_arg = cfg_path.to_str().unwrap();

        // 4c: SHARDC_CLIENT_CACHE_C_COMPILES=0
        let target_opt_out = ws.path().join("target_opt_out");
        let mut cmd_opt_out =
            env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
        cmd_opt_out
            .env("CARGO_TARGET_DIR", &target_opt_out)
            .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0")
            .env("SHARDC_CLIENT_REMOTE_C_COMPILES", "0")
            .env("M8C1_ASSERT_NO_INJECTED_CC", "1");
        let out_opt_out = cmd_opt_out.output().await.unwrap();
        assert_output_ok(&out_opt_out, "m8c1 t4c client opt-out");
        assert_eq!(
            run_binary_stdout(&target_opt_out.join("debug/app_bin")).await,
            "m8c1-pol-ok:42"
        );
        assert!(proxy.recorded_get_c_objects().await.is_empty());
        assert!(proxy.recorded_put_c_objects().await.is_empty());
        assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 0);

        // 4d: User-set CC=<custom_wrapper>
        let sentinel_script = ws.path().join("custom-cc.sh");
        let sentinel_log = ws.path().join("custom-cc.log");
        write_file(
            &sentinel_script,
            "#!/bin/sh\nprintf 'invoked:%s\\n' \"$*\" >> \"$M8C1_CUSTOM_CC_LOG\"\nexec cc \"$@\"\n",
        );
        fs::set_permissions(&sentinel_script, fs::Permissions::from_mode(0o755)).unwrap();

        let target_user_cc = ws.path().join("target_user_cc");
        let mut cmd_user_cc =
            env.shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"]);
        cmd_user_cc
            .env("CARGO_TARGET_DIR", &target_user_cc)
            .env("CC", &sentinel_script)
            .env("M8C1_CUSTOM_CC_LOG", &sentinel_log)
            .env("M8C1_ASSERT_NO_INJECTED_CC", "1");
        let out_user_cc = cmd_user_cc.output().await.unwrap();
        assert_output_ok(&out_user_cc, "m8c1 t4d user CC preserved");
        assert_eq!(
            run_binary_stdout(&target_user_cc.join("debug/app_bin")).await,
            "m8c1-pol-ok:42"
        );

        let log_contents = fs::read_to_string(&sentinel_log)
            .expect("expected user sentinel CC script to be invoked");
        assert!(
            log_contents.contains("invoked:") && log_contents.contains("hello.c"),
            "unexpected sentinel CC log:\n{log_contents}"
        );
        assert!(proxy.recorded_get_c_objects().await.is_empty());
        assert!(proxy.recorded_put_c_objects().await.is_empty());
        assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 0);

        env.shutdown_daemon().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8c1_e2e_legacy_coordinator_unimplemented_falls_back_locally() {
    let coord = TestCoordinator::start().await;
    let proxy = ClientGrpcProxy::start(coord.channel.clone()).await;
    proxy.set_unimplemented_c_cache(true);
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("c_src/unit1.c"),
        "int m8c1_u1(void) { return 10; }\n",
    );
    write_file(
        &ws.path().join("c_src/unit2.c"),
        "int m8c1_u2(void) { return 20; }\n",
    );
    write_file(
        &ws.path().join("c_src/unit3.c"),
        "int m8c1_u3(void) { return 12; }\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        &build_rs_source(&[
            ("c_src/unit1.c", "unit1", &["-O2"], false),
            ("c_src/unit2.c", "unit2", &["-O2"], false),
            ("c_src/unit3.c", "unit3", &["-O2"], false),
        ]),
    );
    write_file(
        &ws.path().join("src/main.rs"),
        r#"extern "C" {
    fn m8c1_u1() -> i32;
    fn m8c1_u2() -> i32;
    fn m8c1_u3() -> i32;
}

fn main() {
    let total = unsafe { m8c1_u1() + m8c1_u2() + m8c1_u3() };
    println!("m8c1-legacy-ok:{total}");
}
"#,
    );
    let cfg_path = write_config(ws.path(), &proxy.proxy_url, "");
    let cfg_arg = cfg_path.to_str().unwrap();

    let out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&out, "m8c1 t5 legacy UNIMPLEMENTED fallback");
    assert_eq!(
        run_binary_stdout(&ws.path().join("target/debug/app_bin")).await,
        "m8c1-legacy-ok:42"
    );

    env.shutdown_daemon().await;

    let gets = proxy.recorded_get_c_objects().await;
    let puts = proxy.recorded_put_c_objects().await;
    assert_eq!(
        gets.len(),
        1,
        "only the first C file should probe GetCObjectResult before c_object_cache_unsupported short-circuits subsequent files, got {gets:?}"
    );
    assert_eq!(gets[0].status_code, Some(Code::Unimplemented));
    assert!(
        puts.is_empty(),
        "PutCObjectResult should short-circuit once GetCObjectResult marks channel unsupported, got {puts:?}"
    );
    assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 0);
}

#[test]
fn m8c1_e2e_sync_cc_passthrough_fast_path_execs_and_strips_auth_token() {
    let tmp = TempDir::new().unwrap();
    let cc_wrap_dir = tmp.path().join("cc-wrap");
    let real_bin_dir = tmp.path().join("real-bin");
    let xdg_dir = tmp.path().join("xdg");
    fs::create_dir_all(&cc_wrap_dir).unwrap();
    fs::create_dir_all(&real_bin_dir).unwrap();
    fs::create_dir_all(&xdg_dir).unwrap();

    let shim_cc = cc_wrap_dir.join("cc");
    std::os::unix::fs::symlink(SHARDC_BIN, &shim_cc).unwrap();

    let real_cc = real_bin_dir.join("cc");
    write_file(
        &real_cc,
        "#!/bin/sh\nprintf 'AUTH=%s ARGS=%s\\n' \"${SHARDC_AUTH_TOKEN:-}\" \"$*\"\n",
    );
    fs::set_permissions(&real_cc, fs::Permissions::from_mode(0o755)).unwrap();

    let malformed_cfg = tmp.path().join("malformed.toml");
    write_file(&malformed_cfg, "not = [valid toml\n");

    let path_env = std::env::join_paths([&cc_wrap_dir, &real_bin_dir]).unwrap();

    for (extra_disable, args) in [
        (None, &["-c", "conftest.c", "-o", "conftest.o"][..]),
        (None, &["--version"][..]),
        (Some("1"), &["-c", "foo.c", "-o", "foo.o"][..]),
    ] {
        let mut cmd = std::process::Command::new(&shim_cc);
        cmd.current_dir(tmp.path())
            .args(args)
            .env("PATH", &path_env)
            .env("SHARDC_AUTH_TOKEN", "secret-token")
            .env("SHARDC_CONFIG", &malformed_cfg)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("SHARDC_WRAPPER_MODE");
        match extra_disable {
            Some(v) => {
                cmd.env("SHARDC_DISABLE", v);
            }
            None => {
                cmd.env_remove("SHARDC_DISABLE");
            }
        }
        let out = cmd.output().unwrap();
        assert_output_ok(&out, &format!("sync cc passthrough {args:?}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let expected_line = format!("AUTH= ARGS={}\n", args.join(" "));
        assert_eq!(
            stdout.as_ref(),
            expected_line,
            "unexpected stdout for {args:?} (SHARDC_DISABLE={extra_disable:?})"
        );
    }
}
