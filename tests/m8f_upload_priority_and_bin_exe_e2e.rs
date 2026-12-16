#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{CasBlobKey, decode_inline_blob};
use shardc::client::daemon::{DaemonClient, run_daemon_with_shutdown};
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
    MAX_INLINE_OUTPUT_FILE_BYTES, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobLiveAck, UploadBlobResponse,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Response, Status, Streaming};

struct TestCoordinator {
    _owned_dir: TempDir,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    coord_url: String,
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
    async fn start() -> Self {
        let owned_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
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
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            coord_url,
            state,
            channel,
            exec_client,
            coord_task: Some(coord_task),
        }
    }
}

struct SlowPutProxy {
    proxy_url: String,
    task: JoinHandle<()>,
}

impl Drop for SlowPutProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SlowPutProxy {
    async fn start(upstream_channel: Channel, put_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy_url = format!("http://{addr}");

        let cas_svc = CasServiceServer::new(ProxyCasService {
            upstream: upstream_channel.clone(),
        })
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let exec_svc = ExecutionServiceServer::new(ProxyExecutionService {
            upstream: upstream_channel,
            put_delay,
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

        Self { proxy_url, task }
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

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        Err(Status::unimplemented("not used in SlowPutProxy"))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        _request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        Err(Status::unimplemented("not used in SlowPutProxy"))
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
        _request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        Err(Status::unimplemented("not used in SlowPutProxy"))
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
    put_delay: Duration,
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
        self.client()
            .get_c_object_result(request.into_inner())
            .await
    }

    async fn put_c_object_result(
        &self,
        request: Request<PutCObjectResultRequest>,
    ) -> Result<Response<PutCObjectResultResponse>, Status> {
        tokio::time::sleep(self.put_delay).await;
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
        _request: Request<ExecuteRequest>,
    ) -> Result<Response<Self::ExecuteStream>, Status> {
        Err(Status::unimplemented("not used in SlowPutProxy"))
    }

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;

    async fn execute_shards(
        &self,
        _request: Request<ExecuteShardsRequest>,
    ) -> Result<Response<Self::ExecuteShardsStream>, Status> {
        Err(Status::unimplemented("not used in SlowPutProxy"))
    }
}

fn deterministic_bytes(len: usize, seed: u32) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut x = seed;
    for b in &mut out {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (x >> 24) as u8;
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8f_e2e_async_put_c_object_non_blocking_snapshot_and_drain() {
    let mut coord = TestCoordinator::start().await;
    let proxy = SlowPutProxy::start(coord.channel.clone(), Duration::from_millis(400)).await;

    let client_dir = TempDir::new().unwrap();
    let cfg = Config {
        data_dir: Some(client_dir.path().to_path_buf()),
        ..Config::default()
    };
    let sock_path = client_dir.path().join("d.sock");

    let (_shutdown_tx, shutdown_rx) = oneshot::channel();
    let daemon_cfg = cfg.clone();
    let daemon_sock = sock_path.clone();
    let daemon_task = tokio::spawn(async move {
        run_daemon_with_shutdown(
            &daemon_cfg,
            daemon_sock,
            Duration::from_secs(30),
            shutdown_rx,
        )
        .await
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
        assert!(Instant::now() < deadline, "daemon socket never became ready");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let dc = DaemonClient::for_socket(&sock_path);
    // Wait until the daemon's accept loop is actively serving requests before timing < 200ms.
    dc.hash_files(&[]).await.unwrap();

    let obj_dir = TempDir::new().unwrap();

    let large_bytes = deterministic_bytes(300 * 1024, 0x1234_5678);
    assert!(large_bytes.len() > MAX_INLINE_OUTPUT_FILE_BYTES);
    let large_digest = blake3::hash(&large_bytes).to_hex().to_string();
    let large_key = blake3::hash(b"m8f-large-key").to_hex().to_string();
    let large_path = obj_dir.path().join("large.o");
    fs::write(&large_path, &large_bytes).unwrap();

    let t0 = Instant::now();
    let stored_large = dc
        .put_c_object_with_mode(
            &proxy.proxy_url,
            &large_key,
            0,
            b"out".to_vec(),
            Vec::new(),
            &large_path,
            "large.o",
            true,
        )
        .await
        .unwrap();
    let large_elapsed = t0.elapsed();
    assert!(stored_large, "async PutCObject for large.o must return true");
    assert!(
        large_elapsed < Duration::from_millis(200),
        "async PutCObject for large.o blocked for {large_elapsed:?} (>= 200ms)"
    );
    fs::write(&large_path, b"mutated-after-ack").unwrap();
    fs::remove_file(&large_path).unwrap();

    let small_bytes = deterministic_bytes(1024, 0x9ABC_DEF0);
    let small_digest = blake3::hash(&small_bytes).to_hex().to_string();
    let small_key = blake3::hash(b"m8f-small-key").to_hex().to_string();
    let small_path = obj_dir.path().join("small.o");
    fs::write(&small_path, &small_bytes).unwrap();

    let t1 = Instant::now();
    let stored_small = dc
        .put_c_object_with_mode(
            &proxy.proxy_url,
            &small_key,
            0,
            b"out".to_vec(),
            Vec::new(),
            &small_path,
            "small.o",
            true,
        )
        .await
        .unwrap();
    let small_elapsed = t1.elapsed();
    assert!(stored_small, "async PutCObject for small.o must return true");
    assert!(
        small_elapsed < Duration::from_millis(200),
        "async PutCObject for small.o blocked for {small_elapsed:?} (>= 200ms)"
    );
    fs::write(&small_path, b"mutated-after-ack").unwrap();
    fs::remove_file(&small_path).unwrap();

    dc.shutdown().await.unwrap();
    daemon_task
        .await
        .expect("daemon task panicked")
        .expect("daemon exited with error");

    assert_eq!(
        coord.state.action_cache.c_entry_count().unwrap(),
        2,
        "Shutdown must drain both background PutCObject tasks"
    );

    let large_get = coord
        .exec_client
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: large_key,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(large_get.hit, "expected GetCObjectResult hit for large.o");
    assert!(
        large_get.inline_object.is_none(),
        "300 KiB object must not be inlined"
    );
    let large_meta = large_get
        .result
        .expect("missing CObjectResult for large.o")
        .object_file
        .expect("missing object_file for large.o");
    assert_eq!(large_meta.digest, large_digest);
    assert_eq!(large_meta.size_bytes, large_bytes.len() as u64);
    assert_eq!(large_meta.rel_path, "large.o");
    let cas_large = coord
        .state
        .cas
        .read_bytes(&CasBlobKey::new(&large_digest, false))
        .unwrap();
    assert_eq!(
        cas_large, large_bytes,
        "CAS bytes for large.o must match original snapshot"
    );

    let small_get = coord
        .exec_client
        .get_c_object_result(GetCObjectResultRequest {
            cache_key: small_key,
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(small_get.hit, "expected GetCObjectResult hit for small.o");
    let small_meta = small_get
        .result
        .expect("missing CObjectResult for small.o")
        .object_file
        .expect("missing object_file for small.o");
    assert_eq!(small_meta.digest, small_digest);
    assert_eq!(small_meta.size_bytes, small_bytes.len() as u64);
    assert_eq!(small_meta.rel_path, "small.o");
    let inline_obj = small_get
        .inline_object
        .expect("small.o must include inline_object");
    let (decoded_digest, decoded_bytes) =
        decode_inline_blob(inline_obj, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
    assert_eq!(decoded_digest, small_digest);
    assert_eq!(decoded_bytes, small_bytes);

    let staging_dir = cfg.client_staging_dir();
    if staging_dir.exists() {
        let leftover: Vec<PathBuf> = fs::read_dir(&staging_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".mr-stage-"))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "expected zero leftover .mr-stage- files in {}, found {leftover:?}",
            staging_dir.display()
        );
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod bin_exe_e2e {
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Output;
    use std::time::{Duration, Instant};

    use shardc::client::daemon::{DaemonClient, DaemonRequest};
    use shardc::client::trace::TraceRecord;
    use shardc::config::Config;
    use shardc::proto::{ClusterStatus, GetClusterStatusRequest, WorkerSummary};
    use shardc::worker::run_worker_with_shutdown_with_driver_exe;
    use tempfile::TempDir;
    use tokio::process::Command;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use walkdir::WalkDir;

    use super::TestCoordinator;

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
        "SHARDC_CLIENT_CACHE_C_COMPILES",
        "SHARDC_CLIENT_ASYNC_C_CACHE_PUTS",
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

    impl TestCoordinator {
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
                    && w.toolchains
                        .iter()
                        .any(|tc| tc.supports_sysroot_lld_linking)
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

    fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
        raw.lines()
            .filter(|line| !line.trim().is_empty())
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

    fn is_remote_outcome(outcome: &str) -> bool {
        matches!(outcome, "remote_miss" | "remote_hit" | "sharded")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn m8f_e2e_cargo_test_no_run_bin_exe_compiles_remotely() {
        let mut coord = TestCoordinator::start().await;
        let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m8f-bin-exe", 4, false);
        coord.wait_for_worker_sysroot_lld_ready("w-m8f-bin-exe").await;

        let env = ClientTestEnv::new_with_stable_fallback().await;
        let ws = TempDir::new().unwrap();

        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"bin_exe_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.path().join("src/main.rs"),
            "fn main() {\n    println!(\"bin-exe-hello:42\");\n}\n",
        );
        write_file(
            &ws.path().join("tests/cli_integration.rs"),
            r#"#[test]
fn invokes_bin_exe_and_checks_target_tmpdir() {
    let tmpdir = env!("CARGO_TARGET_TMPDIR");
    assert!(!tmpdir.is_empty(), "CARGO_TARGET_TMPDIR must be non-empty");
    let bin_exe = env!("CARGO_BIN_EXE_bin_exe_demo");
    let out = std::process::Command::new(bin_exe)
        .output()
        .expect("failed to spawn bin_exe_demo");
    assert!(
        out.status.success(),
        "bin_exe_demo failed ({:?}): stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "bin-exe-hello:42\n");
}
"#,
        );

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
        );
        let cfg_arg = cfg_path.to_str().unwrap();
        let trace_path = ws.path().join("traces/bin_exe.jsonl");

        let mut cmd_no_run = env.shardc_command(
            ws.path(),
            &["--config", cfg_arg, "--thin-target", "cargo", "test", "--no-run"],
        );
        cmd_no_run
            .env("SHARDC_TRACE_FILE", &trace_path)
            .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
        let out_no_run = cmd_no_run.output().await.unwrap();
        assert_output_ok(&out_no_run, "m8f cargo test --no-run");

        let records = parse_trace_jsonl(&trace_path);
        let integration_rec = records
            .iter()
            .find(|r| {
                r.crate_name.as_deref() == Some("cli_integration")
                    && r.crate_type.as_deref() == Some("test")
            })
            .unwrap_or_else(|| {
                panic!("missing TraceRecord for cli_integration (crate_type=test) in {records:?}")
            });
        assert!(
            is_remote_outcome(&integration_rec.outcome),
            "expected remote outcome for cli_integration, got {integration_rec:?}"
        );
        assert_eq!(integration_rec.exit_code, 0);
        assert!(
            integration_rec.fallback_reason.is_none(),
            "unexpected fallback_reason for cli_integration: {integration_rec:?}"
        );

        let bin_records: Vec<&TraceRecord> = records
            .iter()
            .filter(|r| r.crate_name.as_deref() == Some("bin_exe_demo"))
            .collect();
        assert!(
            bin_records
                .iter()
                .any(|r| r.crate_type.as_deref() == Some("bin")),
            "expected at least one bin_exe_demo TraceRecord with crate_type=bin in {records:?}"
        );
        for rec in &bin_records {
            assert!(
                is_remote_outcome(&rec.outcome),
                "expected remote outcome for bin_exe_demo, got {rec:?}"
            );
            assert_eq!(rec.exit_code, 0);
            assert!(
                rec.fallback_reason.is_none(),
                "unexpected fallback_reason for bin_exe_demo: {rec:?}"
            );
        }

        let out_test = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_arg,
                    "--thin-target",
                    "cargo",
                    "test",
                    "--test",
                    "cli_integration",
                ],
            )
            .output()
            .await
            .unwrap();
        assert_output_ok(&out_test, "m8f cargo test --test cli_integration");

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }
}
