#![cfg(unix)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shardc::binary_delta::{DeltaEncodeOptions, DeltaEncodeOutcome, encode_delta_to_file};
use shardc::cas::encode_blob_chunks;
use shardc::client::cache::{BinaryBaseLogicalKey, BinaryBaseStatEntry, BinaryFileIdentity};
use shardc::client::classify::RemoteLinkKind;
use shardc::client::daemon::{
    BinaryDeltaCandidate, DaemonClient, RemoteDaemonOutcome, run_daemon_with_shutdown,
};
use shardc::client::trace::TraceRecord;
use shardc::client::wrap::{derive_primary_binary_delta_candidate, run_wrap_with_daemon};
use shardc::config::Config;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::{
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BinaryDeltaDelivery, BlobChunk, ClusterStatus, ConfirmPresignedUploadsRequest,
    ConfirmPresignedUploadsResponse, DownloadBlobRequest, ExecuteCRequest, ExecuteCResponse,
    ExecuteEvent, ExecuteRequest, ExecuteShardsEvent, ExecuteShardsRequest,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetActionResultResponse, GetCObjectResultRequest, GetCObjectResultResponse,
    GetClusterStatusRequest, GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse,
    LinkMode, MAX_INLINE_DELTA_BYTES, MIN_BINARY_DELTA_BYTES, OutputFile, PrepareActionRequest,
    PrepareActionResponse, PutCObjectResultRequest, PutCObjectResultResponse,
    ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
    RenewSessionLeaseResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, UploadBlobLiveAck, UploadBlobResponse,
    VerifyAndPinOutputsRequest, VerifyAndPinOutputsResponse, WorkerSummary, binary_delta_delivery,
    execute_event,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;

struct MockCoordState {
    next_responses: Mutex<VecDeque<(ActionResult, Option<BinaryDeltaDelivery>)>>,
    cas_blobs: Mutex<HashMap<String, Vec<u8>>>,
    recorded_requests: Mutex<Vec<ExecuteRequest>>,
    download_blob_calls: Mutex<Vec<String>>,
}

impl MockCoordState {
    fn new() -> Self {
        Self {
            next_responses: Mutex::new(VecDeque::new()),
            cas_blobs: Mutex::new(HashMap::new()),
            recorded_requests: Mutex::new(Vec::new()),
            download_blob_calls: Mutex::new(Vec::new()),
        }
    }
}

#[derive(Clone)]
struct MockCoordService {
    shared: Arc<MockCoordState>,
}

#[tonic::async_trait]
impl ExecutionService for MockCoordService {
    async fn get_cluster_status(
        &self,
        _request: tonic::Request<GetClusterStatusRequest>,
    ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
        Ok(tonic::Response::new(ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "mock-bd-worker".to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                active_jobs: 0,
                toolchains: Vec::new(),
                glibc_version: None,
                speed_score: 1.0,
                auto_install_toolchains: false,
                last_heartbeat_ms_ago: 0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                supports_manifest_dir_mount: false,
                supports_out_dir_mount: false,
                supports_workspace_layout: false,
                supports_ws_manifest: false,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: true,
                supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: String::new(),
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: true,
            }],
            cluster_cores: 8,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
            advertised_burst_cores: 0,
            supports_auto_install: false,
            isolation_mode: String::new(),
            cas_max_bytes: None,
            latest_client_version: None,
            max_inline_input_file_bytes: 0,
            max_inline_input_total_bytes: 0,
            cas_eviction_seq: 0,
            cas_epoch: String::new(),
            supports_client_dtlto: false,
        }))
    }

    async fn get_action_result(
        &self,
        _request: tonic::Request<GetActionResultRequest>,
    ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
        Ok(tonic::Response::new(GetActionResultResponse {
            hit: false,
            result: None,
            inline_blobs: Vec::new(),
            matched_action_key: None,
        }))
    }

    async fn prepare_action(
        &self,
        _request: tonic::Request<PrepareActionRequest>,
    ) -> Result<tonic::Response<PrepareActionResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn verify_and_pin_outputs(
        &self,
        _request: tonic::Request<VerifyAndPinOutputsRequest>,
    ) -> Result<tonic::Response<VerifyAndPinOutputsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn get_c_object_result(
        &self,
        _request: tonic::Request<GetCObjectResultRequest>,
    ) -> Result<tonic::Response<GetCObjectResultResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn put_c_object_result(
        &self,
        _request: tonic::Request<PutCObjectResultRequest>,
    ) -> Result<tonic::Response<PutCObjectResultResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn execute_c(
        &self,
        _request: tonic::Request<ExecuteCRequest>,
    ) -> Result<tonic::Response<ExecuteCResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

    async fn execute(
        &self,
        request: tonic::Request<ExecuteRequest>,
    ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
        let req = request.into_inner();
        self.shared.recorded_requests.lock().unwrap().push(req);
        let (result, binary_delta) = self
            .shared
            .next_responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("MockCoordService missing queued response");
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _ = tx
                .send(Ok(ExecuteEvent {
                    event: Some(execute_event::Event::AcceptedJobId(
                        "job-e2e-bd".to_string(),
                    )),
                    inline_blobs: Vec::new(),
                    slow_spillover: false,
                    remote_duration_ms: 0,
                    is_sharded: false,
                    was_sharded: false,
                    executed_speed_score: 0.0,
                    direct_blob_hints: Vec::new(),
                    matched_action_key: None,
                    dtlto_telemetry: None,
                    binary_delta: None,
                    assigned_parallel_frontend_threads: 0,
                    assigned_cpu_slots: 0,
                    fast_rmeta_mismatch: false,
                }))
                .await;
            let _ = tx
                .send(Ok(ExecuteEvent {
                    event: Some(execute_event::Event::Completed(result)),
                    inline_blobs: Vec::new(),
                    slow_spillover: false,
                    remote_duration_ms: 15,
                    is_sharded: false,
                    was_sharded: false,
                    executed_speed_score: 1.0,
                    direct_blob_hints: Vec::new(),
                    matched_action_key: None,
                    dtlto_telemetry: None,
                    binary_delta,
                    assigned_parallel_frontend_threads: 0,
                    assigned_cpu_slots: 0,
                    fast_rmeta_mismatch: false,
                }))
                .await;
        });
        Ok(tonic::Response::new(ReceiverStream::new(rx)))
    }

    type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

    async fn execute_shards(
        &self,
        _request: tonic::Request<ExecuteShardsRequest>,
    ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }
}

#[tonic::async_trait]
impl CasService for MockCoordService {
    async fn find_missing_blobs(
        &self,
        _request: tonic::Request<FindMissingBlobsRequest>,
    ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
        Ok(tonic::Response::new(FindMissingBlobsResponse {
            missing_digests: Vec::new(),
        }))
    }

    async fn upload_blob(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;

    async fn upload_blob_live(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

    async fn download_blob(
        &self,
        request: tonic::Request<DownloadBlobRequest>,
    ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
        let digest = request.into_inner().digest;
        self.shared
            .download_blob_calls
            .lock()
            .unwrap()
            .push(digest.clone());
        let bytes = self
            .shared
            .cas_blobs
            .lock()
            .unwrap()
            .get(&digest)
            .cloned();
        let Some(bytes) = bytes else {
            return Err(tonic::Status::not_found(digest));
        };
        let chunks = encode_blob_chunks(&digest, &bytes)
            .map_err(|e| tonic::Status::internal(e.to_string()))?;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            for c in chunks {
                let _ = tx.send(Ok(c)).await;
            }
        });
        Ok(tonic::Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        _request: tonic::Request<tonic::Streaming<BlobChunk>>,
    ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

    async fn batch_download_blobs(
        &self,
        _request: tonic::Request<BatchDownloadBlobsRequest>,
    ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn renew_session_lease(
        &self,
        _request: tonic::Request<RenewSessionLeaseRequest>,
    ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn release_session_lease(
        &self,
        _request: tonic::Request<ReleaseSessionLeaseRequest>,
    ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn get_presigned_download_urls(
        &self,
        _request: tonic::Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<tonic::Response<GetPresignedDownloadUrlsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: tonic::Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<tonic::Response<RequestPresignedUploadUrlsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: tonic::Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<tonic::Response<ConfirmPresignedUploadsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unused"))
    }
}

async fn spawn_mock_coord(shared: Arc<MockCoordState>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let svc = MockCoordService { shared };
    let task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(ExecutionServiceServer::new(svc.clone()))
            .add_service(CasServiceServer::new(svc))
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), task)
}

async fn spawn_mock_s3_server(
    routes: HashMap<String, Vec<u8>>,
) -> (String, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            let hits = Arc::clone(&hits_c);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            req_buf.extend_from_slice(&tmp[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                                || req_buf.len() > 16 * 1024
                            {
                                break;
                            }
                        }
                    }
                }
                let req_line = String::from_utf8_lossy(&req_buf);
                let raw_target = req_line
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let path = raw_target.split('?').next().unwrap_or(raw_target);
                if let Some(body) = routes.get(path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (base_url, hits, task)
}

async fn spawn_test_daemon(
    cfg: &Config,
    sock_path: &Path,
) -> (DaemonClient, oneshot::Sender<()>, JoinHandle<anyhow::Result<()>>) {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let cfg_c = cfg.clone();
    let sock_c = sock_path.to_path_buf();
    let task = tokio::spawn(async move {
        run_daemon_with_shutdown(&cfg_c, sock_c, Duration::from_secs(30), shutdown_rx).await
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while tokio::net::UnixStream::connect(sock_path).await.is_err() {
        assert!(Instant::now() < deadline, "daemon socket never became ready");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (DaemonClient::for_socket(sock_path), shutdown_tx, task)
}

fn setup_fake_rustc_workspace(root: &Path) -> (PathBuf, PathBuf, PathBuf, HashMap<String, String>) {
    let sysroot_dir = root.join("sysroot");
    let bin_dir = sysroot_dir.join("bin");
    let pkg_dir = root.join("pkg");
    let emit_dir = root.join("target/debug/deps");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(pkg_dir.join("src")).unwrap();
    fs::create_dir_all(&emit_dir).unwrap();

    fs::write(
        pkg_dir.join("Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(pkg_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    let fake_rustc = bin_dir.join("rustc");
    let script = format!(
        r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    exit 0
    ;;
  "-vV")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    echo "binary: rustc"
    echo "commit-hash: 0123456789abcdef0123456789abcdef01234567"
    echo "commit-date: 2025-05-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.0"
    exit 0
    ;;
  "--print sysroot")
    echo "{}"
    exit 0
    ;;
esac
echo "unexpected local rustc invocation: $*" >&2
exit 1
"#,
        sysroot_dir.display()
    );
    fs::write(&fake_rustc, script).unwrap();
    fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = HashMap::new();
    env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
    env.insert(
        "CARGO_MANIFEST_DIR".to_string(),
        pkg_dir.to_string_lossy().into_owned(),
    );
    (pkg_dir, emit_dir, fake_rustc, env)
}

fn make_deterministic_binary(seed: u8, len: usize, patch_offset: usize, patch: &[u8]) -> Vec<u8> {
    let mut buf: Vec<u8> = (0..len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(seed as usize)) % 251) as u8)
        .collect();
    buf[patch_offset..patch_offset + patch.len()].copy_from_slice(patch);
    buf
}

fn make_incompressible_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed | 1;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn encode_test_delta(
    dir: &Path,
    name: &str,
    base_bytes: &[u8],
    target_bytes: &[u8],
) -> (String, String, Vec<u8>, shardc::binary_delta::EncodedDelta) {
    let base_path = dir.join(format!("{name}.base"));
    let target_path = dir.join(format!("{name}.target"));
    let delta_path = dir.join(format!("{name}.delta"));
    fs::write(&base_path, base_bytes).unwrap();
    fs::write(&target_path, target_bytes).unwrap();
    let base_digest = blake3::hash(base_bytes).to_hex().to_string();
    let target_digest = blake3::hash(target_bytes).to_hex().to_string();
    let outcome = encode_delta_to_file(
        &base_path,
        &base_digest,
        &target_path,
        &target_digest,
        &DeltaEncodeOptions::default(),
        &delta_path,
    )
    .unwrap();
    let DeltaEncodeOutcome::Encoded(encoded) = outcome else {
        panic!("expected Encoded delta for {name}");
    };
    let delta_bytes = fs::read(&delta_path).unwrap();
    (base_digest, target_digest, delta_bytes, encoded)
}

fn read_trace_records(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path).unwrap();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<TraceRecord>(l).unwrap())
        .collect()
}

fn make_wrap_args(extra_filename: &str, emit_dir: &Path) -> Vec<String> {
    vec![
        "--crate-name".to_string(),
        "app_bin".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--target".to_string(),
        "wasm32-unknown-unknown".to_string(),
        "-C".to_string(),
        format!("extra-filename={extra_filename}"),
        "--out-dir".to_string(),
        emit_dir.to_string_lossy().into_owned(),
        "src/main.rs".to_string(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_inline_delta_survives_cargo_hardlink_ctime_mutation() {
    let dir = TempDir::new().unwrap();
    let (pkg_dir, emit_dir, _fake_rustc, env) = setup_fake_rustc_workspace(dir.path());
    let shared = Arc::new(MockCoordState::new());
    let (coord_url, coord_task) = spawn_mock_coord(Arc::clone(&shared)).await;

    let trace_path = dir.path().join("trace.jsonl");
    let sock_path = dir.path().join("daemon.sock");
    let mut cfg = Config {
        data_dir: Some(dir.path().join("data")),
        ..Config::default()
    };
    cfg.client.coordinator_url = coord_url;
    cfg.client.thin_target = Some(true);
    cfg.client.speculative_hedge_delay_ms = 0;
    cfg.client.local_cas_max_bytes = 0; // force Tier-2 EmitFile base lookup
    cfg.client.trace_file = Some(trace_path.clone());

    let (dc, shutdown_tx, daemon_task) = spawn_test_daemon(&cfg, &sock_path).await;

    let bin_len = MIN_BINARY_DELTA_BYTES as usize;
    let b1 = make_deterministic_binary(3, bin_len, 4096, b"BUILD-1-WASM");
    let b2 = make_deterministic_binary(3, bin_len, 4096, b"BUILD-2-WASM");
    let b3 = make_deterministic_binary(3, bin_len, 4096, b"BUILD-3-WASM");

    let (d1, d2, delta_12, enc_12) = encode_test_delta(dir.path(), "inline12", &b1, &b2);
    let (_, d3, delta_23, enc_23) = encode_test_delta(dir.path(), "inline23", &b2, &b3);
    assert!(enc_12.delta_size <= MAX_INLINE_DELTA_BYTES as u64);
    assert!(enc_23.delta_size <= MAX_INLINE_DELTA_BYTES as u64);

    shared
        .cas_blobs
        .lock()
        .unwrap()
        .insert(d1.clone(), b1.clone());

    // Build #1: full download + RecordBinaryBase.
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-111.wasm".to_string(),
                digest: d1.clone(),
                size_bytes: b1.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        None,
    ));

    let out1 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-111", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(
        out1.exit_code,
        0,
        "out1 failed: stdout={}, stderr={}, trace={:?}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr),
        fs::read_to_string(&trace_path)
    );
    let emit_path1 = emit_dir.join("app_bin-111.wasm");
    assert_eq!(fs::read(&emit_path1).unwrap(), b1);
    assert_eq!(shared.recorded_requests.lock().unwrap()[0].delta_base_digest, "");

    // Simulate Cargo hard-link uplift (`target/debug/deps/app_bin-111.wasm` -> `target/debug/app_bin.wasm`),
    // mutating `st_ctime` on Unix while leaving `BinaryFileIdentity` unchanged.
    let id_before = BinaryFileIdentity::from_path_no_follow(&emit_path1)
        .unwrap()
        .unwrap();
    let meta_before = fs::symlink_metadata(&emit_path1).unwrap();
    let probe_path = emit_dir.join(".ctime-tick-probe");
    let mut advanced = false;
    for _ in 0..250 {
        std::thread::sleep(Duration::from_millis(10));
        fs::write(&probe_path, b"tick").unwrap();
        let probe_meta = fs::symlink_metadata(&probe_path).unwrap();
        if (probe_meta.ctime(), probe_meta.ctime_nsec())
            > (meta_before.ctime(), meta_before.ctime_nsec())
        {
            advanced = true;
            break;
        }
    }
    let _ = fs::remove_file(&probe_path);
    assert!(advanced, "filesystem ctime clock tick did not advance within 2.5s");
    let uplifted_path = emit_dir.parent().unwrap().join("app_bin.wasm");
    fs::hard_link(&emit_path1, &uplifted_path).unwrap();
    let meta_after = fs::symlink_metadata(&emit_path1).unwrap();
    assert_eq!(meta_after.nlink(), 2);
    assert!(
        (meta_after.ctime(), meta_after.ctime_nsec())
            > (meta_before.ctime(), meta_before.ctime_nsec()),
        "expected strict st_ctime advance on hard_link: before=({}, {}), after=({}, {})",
        meta_before.ctime(),
        meta_before.ctime_nsec(),
        meta_after.ctime(),
        meta_after.ctime_nsec()
    );
    let id_after = BinaryFileIdentity::from_path_no_follow(&emit_path1)
        .unwrap()
        .unwrap();
    assert_eq!(id_before, id_after);

    // Build #2: inline delta against Build #1 despite st_ctime mutation and `-C extra-filename` change.
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-222.wasm".to_string(),
                digest: d2.clone(),
                size_bytes: b2.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        Some(BinaryDeltaDelivery {
            target_digest: d2.clone(),
            base_digest: d1.clone(),
            delta_digest: enc_12.delta_digest.clone(),
            delta_size: enc_12.delta_size,
            encode_ms: 4,
            payload: Some(binary_delta_delivery::Payload::InlineBytes(delta_12)),
        }),
    ));

    let out2 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-222", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(out2.exit_code, 0);
    let emit_path2 = emit_dir.join("app_bin-222.wasm");
    assert_eq!(fs::read(&emit_path2).unwrap(), b2);
    assert_eq!(shared.recorded_requests.lock().unwrap()[1].delta_base_digest, d1);
    assert!(
        !shared.download_blob_calls.lock().unwrap().contains(&d2),
        "inline delta must not call DownloadBlob for target_2"
    );

    // Build #3: hits Build #2 as base!
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-333.wasm".to_string(),
                digest: d3.clone(),
                size_bytes: b3.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        Some(BinaryDeltaDelivery {
            target_digest: d3.clone(),
            base_digest: d2.clone(),
            delta_digest: enc_23.delta_digest.clone(),
            delta_size: enc_23.delta_size,
            encode_ms: 5,
            payload: Some(binary_delta_delivery::Payload::InlineBytes(delta_23)),
        }),
    ));

    let out3 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-333", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(out3.exit_code, 0);
    assert_eq!(fs::read(emit_dir.join("app_bin-333.wasm")).unwrap(), b3);
    assert_eq!(shared.recorded_requests.lock().unwrap()[2].delta_base_digest, d2);

    // Verify zero leftover `.mr-stage-` files in `emit_dir` and trace telemetry records.
    for entry in fs::read_dir(&emit_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".mr-stage-"), "leftover stage file {name}");
    }
    let traces = read_trace_records(&trace_path);
    assert_eq!(traces.len(), 3);
    assert!(!traces[0].delta_applied);
    assert!(traces[1].delta_applied);
    assert_eq!(traces[1].delta_bytes, enc_12.delta_size);
    assert_eq!(traces[1].delta_encode_ms, 4);
    assert!(traces[1].delta_fallback_reason.is_none());
    assert!(traces[2].delta_applied);
    assert_eq!(traces[2].delta_bytes, enc_23.delta_size);
    assert_eq!(traces[2].delta_encode_ms, 5);
    assert!(traces[2].delta_fallback_reason.is_none());

    let _ = shutdown_tx.send(());
    let _ = daemon_task.await;
    coord_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_transient_s3_delta_shifted_binary_and_extra_filename_change() {
    let dir = TempDir::new().unwrap();
    let (pkg_dir, emit_dir, _fake_rustc, env) = setup_fake_rustc_workspace(dir.path());
    let shared = Arc::new(MockCoordState::new());
    let (coord_url, coord_task) = spawn_mock_coord(Arc::clone(&shared)).await;

    let trace_path = dir.path().join("trace.jsonl");
    let sock_path = dir.path().join("daemon.sock");
    let mut cfg = Config {
        data_dir: Some(dir.path().join("data")),
        ..Config::default()
    };
    cfg.client.coordinator_url = coord_url;
    cfg.client.thin_target = Some(true);
    cfg.client.speculative_hedge_delay_ms = 0;
    cfg.client.local_cas_max_bytes = 256 * 1024 * 1024;
    cfg.client.trace_file = Some(trace_path.clone());

    let (dc, shutdown_tx, daemon_task) = spawn_test_daemon(&cfg, &sock_path).await;

    let base_bytes = make_deterministic_binary(9, MIN_BINARY_DELTA_BYTES as usize, 8192, b"BASE-SHIFT");
    // Prepend 5 MiB of incompressible data so the shifted binary produces a > 4 MiB delta.
    let mut shifted_bytes = make_incompressible_bytes(0xdead_beef_cafe_babe, 5 * 1024 * 1024);
    shifted_bytes.extend_from_slice(&base_bytes);

    let (d1, d2, delta_12, enc_12) =
        encode_test_delta(dir.path(), "shifted", &base_bytes, &shifted_bytes);
    assert!(
        enc_12.delta_size > MAX_INLINE_DELTA_BYTES as u64,
        "expected > 4 MiB delta for shifted binary, got {}",
        enc_12.delta_size
    );

    shared
        .cas_blobs
        .lock()
        .unwrap()
        .insert(d1.clone(), base_bytes.clone());

    let mut s3_routes = HashMap::new();
    s3_routes.insert("/delta-shifted".to_string(), delta_12);
    let (s3_base, s3_hits, s3_task) = spawn_mock_s3_server(s3_routes).await;

    // Build #1 (`-C extra-filename=-aaa`): full download seeds `local_cas` and `RecordBinaryBase`.
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-aaa.wasm".to_string(),
                digest: d1.clone(),
                size_bytes: base_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        None,
    ));

    let out1 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-aaa", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(
        out1.exit_code,
        0,
        "out1 failed: stdout={}, stderr={}, trace={:?}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr),
        fs::read_to_string(&trace_path)
    );
    let emit_path1 = emit_dir.join("app_bin-aaa.wasm");
    assert_eq!(fs::read(&emit_path1).unwrap(), base_bytes);

    // Delete on-disk emit_path1 to prove Build #2 resolves via `logical_key` + `local_cas`.
    fs::remove_file(&emit_path1).unwrap();

    // Build #2 (`-C extra-filename=-bbb`): resolves via logical key + local_cas, downloads > 4 MiB delta from mock S3.
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-bbb.wasm".to_string(),
                digest: d2.clone(),
                size_bytes: shifted_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        Some(BinaryDeltaDelivery {
            target_digest: d2.clone(),
            base_digest: d1.clone(),
            delta_digest: enc_12.delta_digest.clone(),
            delta_size: enc_12.delta_size,
            encode_ms: 19,
            payload: Some(binary_delta_delivery::Payload::PresignedGetUrl(format!(
                "{s3_base}/delta-shifted?X-Amz-Signature=secret"
            ))),
        }),
    ));

    let out2 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-bbb", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert_eq!(s3_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(emit_dir.join("app_bin-bbb.wasm")).unwrap(),
        shifted_bytes
    );
    assert_eq!(shared.recorded_requests.lock().unwrap()[1].delta_base_digest, d1);
    assert!(!shared.download_blob_calls.lock().unwrap().contains(&d2));

    let traces = read_trace_records(&trace_path);
    assert_eq!(traces.len(), 2);
    assert!(traces[1].delta_applied);
    assert_eq!(traces[1].delta_bytes, enc_12.delta_size);
    assert_eq!(traces[1].delta_encode_ms, 19);
    assert!(traces[1].delta_fallback_reason.is_none());

    let _ = shutdown_tx.send(());
    let _ = daemon_task.await;
    coord_task.abort();
    s3_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_omit_output_blobs_skips_delta_and_corrupt_delta_falls_back() {
    let dir = TempDir::new().unwrap();
    let (pkg_dir, emit_dir, _fake_rustc, env) = setup_fake_rustc_workspace(dir.path());
    let shared = Arc::new(MockCoordState::new());
    let (coord_url, coord_task) = spawn_mock_coord(Arc::clone(&shared)).await;

    let trace_path = dir.path().join("trace.jsonl");
    let sock_path = dir.path().join("daemon.sock");
    let mut cfg = Config {
        data_dir: Some(dir.path().join("data")),
        ..Config::default()
    };
    cfg.client.coordinator_url = coord_url.clone();
    cfg.client.thin_target = Some(true);
    cfg.client.speculative_hedge_delay_ms = 0;
    cfg.client.local_cas_max_bytes = 0;
    cfg.client.trace_file = Some(trace_path.clone());

    let (dc, shutdown_tx, daemon_task) = spawn_test_daemon(&cfg, &sock_path).await;

    let bin_len = MIN_BINARY_DELTA_BYTES as usize;
    let b1 = make_deterministic_binary(21, bin_len, 2048, b"FALLBACK-BASE");
    let b2 = make_deterministic_binary(21, bin_len, 2048, b"FALLBACK-TRGT");
    let (d1, d2, mut corrupt_delta, enc_12) =
        encode_test_delta(dir.path(), "corrupt", &b1, &b2);
    // Corrupt payload bytes while preserving length, and update delta_digest to match so
    // the pre-decode BLAKE3 check passes and `decode_delta_from_file` + `UnlinkOnDrop` run.
    let mid = corrupt_delta.len() / 2;
    corrupt_delta[mid] ^= 0xff;
    let corrupt_delta_digest = blake3::hash(&corrupt_delta).to_hex().to_string();

    {
        let mut blobs = shared.cas_blobs.lock().unwrap();
        blobs.insert(d1.clone(), b1.clone());
        blobs.insert(d2.clone(), b2.clone());
    }

    // 1. Verify omit_output_blobs = true returns None from derive_primary_binary_delta_candidate
    //    AND causes daemon to send empty delta_base_digest even when a base is recorded.
    assert!(
        derive_primary_binary_delta_candidate(
            &emit_dir,
            "app_bin",
            RemoteLinkKind::Bin,
            "wasm32-unknown-unknown",
            &make_wrap_args("-omit", &emit_dir),
            true,
        )
        .is_none()
    );

    let omit_base_path = emit_dir.join("omit_bin");
    fs::write(&omit_base_path, &b1).unwrap();
    let omit_id = BinaryFileIdentity::from_path_no_follow(&omit_base_path)
        .unwrap()
        .unwrap();
    let omit_key = BinaryBaseLogicalKey {
        emit_dir: emit_dir.clone(),
        crate_name: "omit_bin".to_string(),
        crate_type: "bin".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
    };
    dc.record_binary_base(&BinaryBaseStatEntry {
        emit_path: omit_base_path.clone(),
        logical_key: omit_key.clone(),
        identity: omit_id,
        digest: d1.clone(),
        size_bytes: b1.len() as u64,
        mutated_by_postprocess: false,
        is_executable: true,
        last_used_seq: 0,
    })
    .await
    .unwrap();

    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "omit_bin".to_string(),
                digest: d2.clone(),
                size_bytes: b2.len() as u64,
                is_executable: true,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        None,
    ));
    let omit_req = ExecuteRequest {
        protocol_version: shardc::proto::PROTOCOL_VERSION,
        rustc_release: "1.88.0".to_string(),
        rustc_commit_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
        rustc_commit_date: "2025-05-01".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "20.1.0".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "omit_bin".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
        link_mode: LinkMode::SelfContained as i32,
        omit_output_blobs: true,
        no_cache: true,
        ..Default::default()
    };
    let empty_map = HashMap::new();
    let empty_specs = HashMap::new();
    let omit_staging = dir.path().join("omit_staging");
    let omit_cand = BinaryDeltaCandidate {
        emit_path: omit_base_path,
        logical_key: omit_key,
        may_mutate_on_materialize: false,
    };
    let omit_out = dc
        .execute_remote_streaming_with_delta(
            &coord_url,
            &omit_req,
            &empty_map,
            &empty_specs,
            &empty_map,
            false,
            None,
            None,
            Some(&omit_staging),
            Some(&omit_cand),
        )
        .await
        .unwrap();
    assert!(matches!(omit_out, RemoteDaemonOutcome::Completed { .. }));
    {
        let reqs = shared.recorded_requests.lock().unwrap();
        assert!(reqs[0].omit_output_blobs);
        assert_eq!(reqs[0].delta_base_digest, "");
    }

    // 2. Full wrap flow: Build #1 records base; Build #2 gets corrupt delta -> falls back to full CAS download.
    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-c1.wasm".to_string(),
                digest: d1.clone(),
                size_bytes: b1.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        None,
    ));
    let out_c1 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-c1", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(
        out_c1.exit_code,
        0,
        "out_c1 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_c1.stdout),
        String::from_utf8_lossy(&out_c1.stderr)
    );
    assert_eq!(fs::read(emit_dir.join("app_bin-c1.wasm")).unwrap(), b1);

    shared.next_responses.lock().unwrap().push_back((
        ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "app_bin-c2.wasm".to_string(),
                digest: d2.clone(),
                size_bytes: b2.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        },
        Some(BinaryDeltaDelivery {
            target_digest: d2.clone(),
            base_digest: d1.clone(),
            delta_digest: corrupt_delta_digest,
            delta_size: enc_12.delta_size,
            encode_ms: 3,
            payload: Some(binary_delta_delivery::Payload::InlineBytes(corrupt_delta)),
        }),
    ));
    let out_c2 = run_wrap_with_daemon(
        &cfg,
        Path::new("rustc"),
        &make_wrap_args("-c2", &emit_dir),
        &pkg_dir,
        &env,
        Some(&dc),
    )
    .await
    .unwrap();
    assert_eq!(out_c2.exit_code, 0);
    assert_eq!(fs::read(emit_dir.join("app_bin-c2.wasm")).unwrap(), b2);
    assert_eq!(shared.recorded_requests.lock().unwrap()[2].delta_base_digest, d1);
    assert!(shared.download_blob_calls.lock().unwrap().contains(&d2));

    for entry in fs::read_dir(&emit_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".mr-stage-"), "leftover stage file {name}");
    }

    let traces = read_trace_records(&trace_path);
    assert_eq!(traces.len(), 2);
    assert!(!traces[1].delta_applied);
    assert!(
        traces[1]
            .delta_fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("binary delta decode failed")),
        "unexpected fallback reason: {:?}",
        traces[1].delta_fallback_reason
    );

    let _ = shutdown_tx.send(());
    let _ = daemon_task.await;
    coord_task.abort();
}
