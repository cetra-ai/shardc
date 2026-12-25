#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::dtlto_validate::DTLTO_CANONICAL_DIR;
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::worker_service_server::{WorkerService, WorkerServiceServer};
use shardc::proto::{
    AssignJob, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, CANONICAL_PREFIX, CancelJob, ConfirmPresignedUploadsRequest,
    ConfirmPresignedUploadsResponse, CoordinatorToWorker, DownloadBlobRequest, DrainWorkerSignal,
    ExecuteRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetPresignedDownloadUrlsRequest, GetPresignedDownloadUrlsResponse, InputFile, InputKind,
    LinkMode, ReleaseSessionLeaseRequest, ReleaseSessionLeaseResponse, RenewSessionLeaseRequest,
    RenewSessionLeaseResponse, RequestPresignedUploadUrlsRequest,
    RequestPresignedUploadUrlsResponse, ThinLtoBackendDone, ThinLtoBackendTask,
    ThinLtoImportInput, UploadBlobLiveAck, UploadBlobResponse, WorkerRegister, WorkerRegistered,
    WorkerToCoordinator, batch_download_blob_event, coordinator_to_worker,
    worker_to_coordinator,
};
use shardc::worker::bitcode::decompress_bitcode_inline;
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::{
    DiscoveredDtltoClang, discover_dtlto_clang_backends, is_valid_object_for_target,
};
use shardc::worker::run_worker_with_drain;
use shardc::worker::toolchain::discover_toolchains;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::{Request, Response, Status, Streaming};

type MockSession = (
    WorkerRegister,
    mpsc::Sender<Result<CoordinatorToWorker, Status>>,
    mpsc::UnboundedReceiver<WorkerToCoordinator>,
);

struct MockWorkerService {
    session_tx: mpsc::UnboundedSender<MockSession>,
}

#[tonic::async_trait]
impl WorkerService for MockWorkerService {
    type WorkerSessionStream = ReceiverStream<Result<CoordinatorToWorker, Status>>;

    async fn worker_session(
        &self,
        request: Request<Streaming<WorkerToCoordinator>>,
    ) -> Result<Response<Self::WorkerSessionStream>, Status> {
        let mut in_stream = request.into_inner();
        let first = in_stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("missing WorkerRegister"))?;
        let reg = match first.msg {
            Some(worker_to_coordinator::Msg::Register(r)) => r,
            other => {
                return Err(Status::invalid_argument(format!(
                    "expected WorkerRegister, got {other:?}"
                )));
            }
        };
        let (out_tx, out_rx) = mpsc::channel(32);
        let (obs_tx, obs_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok(Some(msg)) = in_stream.message().await {
                if obs_tx.send(msg).is_err() {
                    break;
                }
            }
        });
        let _ = self.session_tx.send((reg, out_tx, obs_rx));
        Ok(Response::new(ReceiverStream::new(out_rx)))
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

#[derive(Clone)]
struct MockDtltoCas {
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    uploaded_digests: Arc<Mutex<Vec<String>>>,
    batch_download_calls: Arc<AtomicUsize>,
    gate_rx: watch::Receiver<bool>,
    download_started_tx: Arc<Mutex<Option<oneshot::Sender<Vec<String>>>>>,
}

impl MockDtltoCas {
    fn new(blobs: HashMap<String, Vec<u8>>, gate_rx: watch::Receiver<bool>) -> Self {
        Self {
            blobs: Arc::new(Mutex::new(blobs)),
            uploaded_digests: Arc::new(Mutex::new(Vec::new())),
            batch_download_calls: Arc::new(AtomicUsize::new(0)),
            gate_rx,
            download_started_tx: Arc::new(Mutex::new(None)),
        }
    }

    fn with_download_started_tx(mut self, tx: oneshot::Sender<Vec<String>>) -> Self {
        self.download_started_tx = Arc::new(Mutex::new(Some(tx)));
        self
    }
}

#[tonic::async_trait]
impl CasService for MockDtltoCas {
    async fn find_missing_blobs(
        &self,
        request: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let req = request.into_inner();
        let blobs = self.blobs.lock().unwrap();
        let missing_digests = req
            .digests
            .into_iter()
            .filter(|d| !blobs.contains_key(d))
            .collect();
        Ok(Response::new(FindMissingBlobsResponse { missing_digests }))
    }

    async fn upload_blob(
        &self,
        request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<UploadBlobResponse>, Status> {
        let mut stream = request.into_inner();
        let mut digest = String::new();
        let mut buf = Vec::new();
        let mut first = true;
        while let Some(chunk) = stream.message().await? {
            if first {
                digest = chunk.digest.clone();
                first = false;
            }
            let decoded = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
            buf.extend_from_slice(&decoded);
        }
        let actual_digest = blake3::hash(&buf).to_hex().to_string();
        if actual_digest != digest {
            return Err(Status::invalid_argument(format!(
                "digest mismatch: expected {digest}, got {actual_digest}"
            )));
        }
        let committed_bytes = buf.len() as u64;
        self.blobs.lock().unwrap().insert(digest.clone(), buf);
        self.uploaded_digests.lock().unwrap().push(digest.clone());
        Ok(Response::new(UploadBlobResponse {
            digest,
            committed_bytes,
        }))
    }

    type UploadBlobLiveStream = ReceiverStream<Result<UploadBlobLiveAck, Status>>;

    async fn upload_blob_live(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<Self::UploadBlobLiveStream>, Status> {
        Err(Status::unimplemented("not used"))
    }

    type DownloadBlobStream = ReceiverStream<Result<BlobChunk, Status>>;

    async fn download_blob(
        &self,
        request: Request<DownloadBlobRequest>,
    ) -> Result<Response<Self::DownloadBlobStream>, Status> {
        let digest = request.into_inner().digest;
        let data = self
            .blobs
            .lock()
            .unwrap()
            .get(&digest)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("unknown digest {digest}")))?;
        let chunks = encode_blob_chunks(&digest, &data)
            .map_err(|e| Status::internal(e.to_string()))?;
        let (tx, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn batch_upload_blobs(
        &self,
        _request: Request<Streaming<BlobChunk>>,
    ) -> Result<Response<BatchUploadBlobsResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    type BatchDownloadBlobsStream = ReceiverStream<Result<BatchDownloadBlobEvent, Status>>;

    async fn batch_download_blobs(
        &self,
        request: Request<BatchDownloadBlobsRequest>,
    ) -> Result<Response<Self::BatchDownloadBlobsStream>, Status> {
        self.batch_download_calls.fetch_add(1, Ordering::SeqCst);
        let digests = request.into_inner().digests;
        if let Some(tx) = self.download_started_tx.lock().unwrap().take() {
            let _ = tx.send(digests.clone());
        }
        let blobs = Arc::clone(&self.blobs);
        let mut gate_rx = self.gate_rx.clone();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            if !*gate_rx.borrow() {
                tokio::select! {
                    _ = tx.closed() => return,
                    res = gate_rx.wait_for(|v| *v) => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
            }
            for d in digests {
                let maybe_data = blobs.lock().unwrap().get(&d).cloned();
                if let Some(data) = maybe_data {
                    let chunks = match encode_blob_chunks(&d, &data) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = tx.send(Err(Status::internal(e.to_string()))).await;
                            return;
                        }
                    };
                    for chunk in chunks {
                        if tx
                            .send(Ok(BatchDownloadBlobEvent {
                                event: Some(batch_download_blob_event::Event::Chunk(chunk)),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                } else if tx
                    .send(Ok(BatchDownloadBlobEvent {
                        event: Some(batch_download_blob_event::Event::NotFoundDigest(d)),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew_session_lease(
        &self,
        _request: Request<RenewSessionLeaseRequest>,
    ) -> Result<Response<RenewSessionLeaseResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn release_session_lease(
        &self,
        _request: Request<ReleaseSessionLeaseRequest>,
    ) -> Result<Response<ReleaseSessionLeaseResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_presigned_download_urls(
        &self,
        _request: Request<GetPresignedDownloadUrlsRequest>,
    ) -> Result<Response<GetPresignedDownloadUrlsResponse>, Status> {
        Err(Status::unimplemented(
            "presigned S3 CAS RPC not implemented",
        ))
    }

    async fn request_presigned_upload_urls(
        &self,
        _request: Request<RequestPresignedUploadUrlsRequest>,
    ) -> Result<Response<RequestPresignedUploadUrlsResponse>, Status> {
        Err(Status::unimplemented(
            "presigned S3 CAS RPC not implemented",
        ))
    }

    async fn confirm_presigned_uploads(
        &self,
        _request: Request<ConfirmPresignedUploadsRequest>,
    ) -> Result<Response<ConfirmPresignedUploadsResponse>, Status> {
        Err(Status::unimplemented(
            "presigned S3 CAS RPC not implemented",
        ))
    }
}

async fn spawn_mock_coordinator(
    mock_cas: MockDtltoCas,
) -> (
    std::net::SocketAddr,
    mpsc::UnboundedReceiver<MockSession>,
    tokio::task::JoinHandle<()>,
) {
    let (session_tx, session_rx) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let svc = MockWorkerService { session_tx };
    let server_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(WorkerServiceServer::new(svc))
            .add_service(CasServiceServer::new(mock_cas))
            .serve_with_incoming(incoming)
            .await;
    });
    (addr, session_rx, server_task)
}

async fn send_registered(
    reg: &WorkerRegister,
    out_tx: &mpsc::Sender<Result<CoordinatorToWorker, Status>>,
) {
    out_tx
        .send(Ok(CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::Registered(WorkerRegistered {
                worker_id: reg.worker_id.clone(),
                heartbeat_interval_ms: 100,
                direct_fetch_hmac_secret: Vec::new(),
            })),
        }))
        .await
        .unwrap();
}

async fn recv_dtlto_done(
    obs_rx: &mut mpsc::UnboundedReceiver<WorkerToCoordinator>,
    task_id: &str,
) -> ThinLtoBackendDone {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let msg = obs_rx
                .recv()
                .await
                .expect("worker outbound channel closed before ThinLtoBackendDone");
            if let Some(worker_to_coordinator::Msg::ThinLtoBackendDone(done)) = msg.msg
                && done.task_id == task_id
            {
                return done;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for ThinLtoBackendDone for {task_id}"))
}

fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

fn append_base_system_ro_mounts(args: &mut Vec<OsString>) -> Vec<PathBuf> {
    const BASE_SYSTEM_ENTRIES: &[&str] = &["/lib", "/lib64", "/bin", "/sbin"];
    const BASE_ETC_TRY_MOUNTS: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
    ];

    args.push(OsString::from("--ro-bind"));
    args.push(OsString::from("/usr"));
    args.push(OsString::from("/usr"));

    let mut mounted = vec![PathBuf::from("/usr")];
    for path_str in BASE_SYSTEM_ENTRIES {
        let p = Path::new(path_str);
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(p).unwrap();
                args.push(OsString::from("--symlink"));
                args.push(target.into_os_string());
                args.push(OsString::from(path_str));
                mounted.push(p.to_path_buf());
            } else if meta.is_dir() {
                args.push(OsString::from("--ro-bind"));
                args.push(OsString::from(path_str));
                args.push(OsString::from(path_str));
                mounted.push(p.to_path_buf());
            }
        }
    }
    for path_str in BASE_ETC_TRY_MOUNTS {
        args.push(OsString::from("--ro-bind-try"));
        args.push(OsString::from(path_str));
        args.push(OsString::from(path_str));
    }
    mounted
}

fn is_forbidden_mount_root(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/" | "/tmp" | "/var" | "/home" | "/opt" | "/usr" | "/etc" | "/run")
    ) || path.as_os_str().is_empty()
}

fn maybe_mount_ro_dir(args: &mut Vec<OsString>, mounted_ro: &mut Vec<PathBuf>, dir: &Path) {
    if dir == Path::new("/") || dir.as_os_str().is_empty() {
        return;
    }
    if mounted_ro.iter().any(|root| dir.starts_with(root)) {
        return;
    }
    if !dir.is_dir() {
        return;
    }
    args.push(OsString::from("--ro-bind"));
    args.push(dir.as_os_str().to_os_string());
    args.push(dir.as_os_str().to_os_string());
    mounted_ro.push(dir.to_path_buf());
}

fn push_tmpfs_tmp_mount(args: &mut Vec<OsString>, bwrap_bin: &Path, tmpfs_cap: u64) {
    let supports_size = Command::new(bwrap_bin)
        .arg("--help")
        .env_clear()
        .output()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout).contains("--size")
                || String::from_utf8_lossy(&out.stderr).contains("--size")
        })
        .unwrap_or(false);
    if supports_size {
        args.push(OsString::from("--size"));
        args.push(OsString::from(tmpfs_cap.to_string()));
    }
    args.push(OsString::from("--tmpfs"));
    args.push(OsString::from("/tmp"));
}

fn select_matching_clang_and_lld(
    host_triple: &str,
) -> Option<(DiscoveredDtltoClang, PathBuf, Option<PathBuf>)> {
    let lld_matches_major = |lld_bin: &Path, major: u32| -> bool {
        let Ok(out) = Command::new(lld_bin)
            .args(["-flavor", "gnu", "--version"])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout.contains(&format!("LLD {major}."))
    };

    let clangs = discover_dtlto_clang_backends();
    let toolchains = discover_toolchains();

    for clang in clangs {
        if !clang.info.supported_targets.iter().any(|t| t == host_triple) {
            continue;
        }
        let major = clang.info.llvm_major;
        if let Some((lld, sysroot)) = toolchains.iter().find_map(|tc| {
            let tc_major = tc
                .info
                .llvm_version
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())?;
            if tc_major != major {
                return None;
            }
            let lld = tc.lld_bin.as_ref()?;
            if lld_matches_major(lld, major) {
                Some((lld.clone(), tc.sysroot().map(Path::to_path_buf)))
            } else {
                None
            }
        }) {
            return Some((clang, lld, sysroot));
        }

        let candidate_names = [format!("ld.lld-{major}"), "ld.lld".to_string()];
        for name in &candidate_names {
            if let Some(lld) = find_executable_in_path(Path::new(name))
                && lld_matches_major(&lld, major)
            {
                return Some((clang, lld, None));
            }
        }
    }
    None
}

#[tokio::test]
async fn m2a1_peer_worker_executes_real_thinlto_backend_task_via_batch_download_and_bwrap() {
    let Ok(bwrap_bin) = probe_bwrap_sandbox(None) else {
        return;
    };
    #[cfg(target_arch = "x86_64")]
    let host_triple = "x86_64-unknown-linux-gnu";
    #[cfg(target_arch = "aarch64")]
    let host_triple = "aarch64-unknown-linux-gnu";
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return;

    let Some((clang, lld_bin, maybe_sysroot)) = select_matching_clang_and_lld(host_triple) else {
        return;
    };

    // 1. Generate 2-module ThinLTO bitcode + ThinLink index files inside writable bwrap
    //    `--bind <bc_dir> /__shardc__/dtlto` so MODULE_PATH entries embed `/__shardc__/dtlto/{a,b}.bc`.
    let bc_dir = tempfile::tempdir().unwrap();
    let a_c = bc_dir.path().join("a.c");
    let b_c = bc_dir.path().join("b.c");
    let a_bc = bc_dir.path().join("a.bc");
    let b_bc = bc_dir.path().join("b.bc");
    std::fs::write(
        &a_c,
        b"extern int helper(int x);\nint entry(int x) { return helper(x) * 2; }\n",
    )
    .unwrap();
    std::fs::write(&b_c, b"int helper(int x) { return x + 1; }\n").unwrap();

    for (src, dst) in [(&a_c, &a_bc), (&b_c, &b_bc)] {
        let out = Command::new(&clang.clang_bin)
            .args([
                "-flto=thin",
                "-c",
                "-O2",
                "-fpic",
                &format!("--target={host_triple}"),
            ])
            .arg(src)
            .arg("-o")
            .arg(dst)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang -flto=thin failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let canon_bc_dir = std::fs::canonicalize(bc_dir.path()).unwrap();
    let canon_lld = std::fs::canonicalize(&lld_bin).unwrap_or_else(|_| lld_bin.clone());
    let mut lld_args = vec![
        OsString::from("--unshare-all"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--hostname"),
        OsString::from("shardc"),
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--clearenv"),
    ];
    let mut mounted_ro = append_base_system_ro_mounts(&mut lld_args);
    push_tmpfs_tmp_mount(&mut lld_args, &bwrap_bin, 64 * 1024 * 1024);
    lld_args.extend([
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
    ]);
    if let Some(sysroot) = &maybe_sysroot {
        let canon_sysroot = std::fs::canonicalize(sysroot).unwrap_or_else(|_| sysroot.clone());
        if !is_forbidden_mount_root(sysroot) && !is_forbidden_mount_root(&canon_sysroot) {
            maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, sysroot);
            if canon_sysroot != *sysroot {
                maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, &canon_sysroot);
            }
        }
    }
    for dir in [lld_bin.parent(), canon_lld.parent()].into_iter().flatten() {
        let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !is_forbidden_mount_root(dir) && !is_forbidden_mount_root(&canon_dir) {
            maybe_mount_ro_dir(&mut lld_args, &mut mounted_ro, dir);
        }
    }
    lld_args.extend([
        OsString::from("--dir"),
        OsString::from(CANONICAL_PREFIX),
        OsString::from("--bind"),
        canon_bc_dir.into_os_string(),
        OsString::from(DTLTO_CANONICAL_DIR),
        OsString::from("--chdir"),
        OsString::from(DTLTO_CANONICAL_DIR),
        OsString::from("--setenv"),
        OsString::from("TMPDIR"),
        OsString::from("/tmp"),
        OsString::from("--setenv"),
        OsString::from("PATH"),
        OsString::from("/usr/bin:/bin"),
        OsString::from("--"),
        lld_bin.into_os_string(),
        OsString::from("-flavor"),
        OsString::from("gnu"),
        OsString::from("-r"),
        OsString::from("--thinlto-index-only"),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/a.bc")),
        OsString::from(format!("{DTLTO_CANONICAL_DIR}/b.bc")),
    ]);
    let thinlink_out = Command::new(&bwrap_bin)
        .args(&lld_args)
        .env_clear()
        .output()
        .unwrap();
    assert!(
        thinlink_out.status.success(),
        "bwrap ThinLink failed ({}): {}",
        thinlink_out.status,
        String::from_utf8_lossy(&thinlink_out.stderr)
    );

    let a_bc_bytes = std::fs::read(&a_bc).unwrap();
    let b_bc_bytes = std::fs::read(&b_bc).unwrap();
    let a_idx_bytes = std::fs::read(bc_dir.path().join("a.bc.thinlto.bc")).unwrap();
    let a_bc_digest = blake3::hash(&a_bc_bytes).to_hex().to_string();
    let b_bc_digest = blake3::hash(&b_bc_bytes).to_hex().to_string();
    let a_idx_digest = blake3::hash(&a_idx_bytes).to_hex().to_string();

    // 2. Serve bitcode + index blobs from mock CasService and connect real linux-ns worker.
    let mut blobs = HashMap::new();
    blobs.insert(a_bc_digest.clone(), a_bc_bytes);
    blobs.insert(b_bc_digest.clone(), b_bc_bytes);
    blobs.insert(a_idx_digest.clone(), a_idx_bytes);
    let (_gate_tx, gate_rx) = watch::channel(true);
    let mock_cas = MockDtltoCas::new(blobs, gate_rx);
    let cas_probe = mock_cas.clone();
    let (addr, mut session_rx, server_task) = spawn_mock_coordinator(mock_cas).await;

    let worker_dir = tempfile::tempdir().unwrap();
    let mut config = Config {
        data_dir: Some(worker_dir.path().to_path_buf()),
        ..Config::default()
    };
    config.worker.coordinator_url = format!("http://{addr}");
    config.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
    config.worker.max_concurrent_jobs = 2;
    config.worker.drain_timeout_secs = 15;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (_drain_tx, drain_rx) = mpsc::unbounded_channel();
    let worker_handle = tokio::spawn(async move {
        run_worker_with_drain(&config, shutdown_rx, drain_rx).await
    });

    let (reg, out_tx, mut obs_rx) = tokio::time::timeout(Duration::from_secs(10), session_rx.recv())
        .await
        .expect("timed out waiting for WorkerRegister")
        .expect("session channel closed");
    assert!(
        reg.dtlto_clang_backends.iter().any(|c| {
            c.llvm_major == clang.info.llvm_major
                && c.supported_targets.iter().any(|t| t == host_triple)
        }),
        "expected WorkerRegister.dtlto_clang_backends to include clang-{} for {host_triple}, got: {:?}",
        clang.info.llvm_major,
        reg.dtlto_clang_backends
    );
    send_registered(&reg, &out_tx).await;

    // 3. Dispatch real ThinLtoBackendTask and verify BatchDownloadBlobs + bwrap clang-<major> result.
    let task = ThinLtoBackendTask {
        task_id: "dtlto-e2e-real-1".to_string(),
        batch_id: "batch-e2e-1".to_string(),
        parent_job_id: "link-parent-1".to_string(),
        job_index: 0,
        llvm_major: clang.info.llvm_major,
        target_triple: host_triple.to_string(),
        common_backend_args: vec![
            format!("--target={host_triple}"),
            "-O2".to_string(),
            "-fpic".to_string(),
        ],
        primary_bc_name: "a.bc".to_string(),
        primary_bc_digest: a_bc_digest,
        index_bc_name: "a.bc.thinlto.bc".to_string(),
        index_bc_digest: a_idx_digest,
        imports: vec![ThinLtoImportInput {
            name: "b.bc".to_string(),
            digest: b_bc_digest,
        }],
        tenant_id: String::new(),
        min_memory_bytes: 0,
        s3_download_plans: Vec::new(),
        dwo_file_name: String::new(),
    };
    out_tx
        .send(Ok(CoordinatorToWorker {
            msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(task)),
        }))
        .await
        .unwrap();

    let done = recv_dtlto_done(&mut obs_rx, "dtlto-e2e-real-1").await;
    assert!(
        done.ok,
        "expected ThinLtoBackendDone ok=true, got error: {}",
        done.error
    );
    assert!(!done.oom_killed);
    assert!(done.obj_raw_size > 0);
    assert!(
        cas_probe.batch_download_calls.load(Ordering::SeqCst) >= 1,
        "expected WorkerCasPool to fetch DTLTO inputs via BatchDownloadBlobs"
    );

    let obj_bytes = if !done.obj_zstd_inline.is_empty() {
        decompress_bitcode_inline(&done.obj_zstd_inline, done.obj_raw_size as usize)
            .expect("valid zstd inline ThinLTO object")
    } else {
        cas_probe
            .blobs
            .lock()
            .unwrap()
            .get(&done.obj_digest)
            .cloned()
            .expect("expected non-inline ThinLTO object in mock CAS")
    };
    assert_eq!(obj_bytes.len() as u64, done.obj_raw_size);
    assert_eq!(blake3::hash(&obj_bytes).to_hex().to_string(), done.obj_digest);
    assert!(
        is_valid_object_for_target(&obj_bytes, host_triple),
        "expected valid ET_REL ELF64 object for {host_triple} ({} bytes)",
        obj_bytes.len()
    );

    let _ = shutdown_tx.send(());
    drop(out_tx);
    let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
        .await
        .expect("worker did not shut down cleanly")
        .unwrap();
    assert!(worker_res.is_ok(), "worker exited with error: {worker_res:?}");
    server_task.abort();
}

#[tokio::test]
async fn m2a1_peer_worker_rejects_invalid_flags_missing_clang_non_linux_ns_cancel_and_draining() {
    // Part A (always runs on linux-gnu): sandbox_mode = "none" rejects disallowed flags,
    // unsupported llvm_major, non-linux-ns mode, and racing ThinLtoBackendTask while draining.
    {
        let src_bytes = b"pub fn dtlto_drain_probe() -> i32 { 42 }\n".to_vec();
        let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
        let mut blobs = HashMap::new();
        blobs.insert(src_digest.clone(), src_bytes);

        let (gate_tx, gate_rx) = watch::channel(false);
        let (download_started_tx, download_started_rx) = oneshot::channel();
        let mock_cas = MockDtltoCas::new(blobs, gate_rx).with_download_started_tx(download_started_tx);
        let (addr, mut session_rx, server_task) = spawn_mock_coordinator(mock_cas).await;

        let worker_dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = format!("http://{addr}");
        config.worker.sandbox_mode = SANDBOX_MODE_NONE.to_string();
        config.worker.drain_timeout_secs = 15;
        config.worker.max_concurrent_jobs = 2;

        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_drain_tx, drain_rx) = mpsc::unbounded_channel();
        let worker_handle = tokio::spawn(async move {
            run_worker_with_drain(&config, shutdown_rx, drain_rx).await
        });

        let (reg, out_tx, mut obs_rx) =
            tokio::time::timeout(Duration::from_secs(10), session_rx.recv())
                .await
                .expect("timed out waiting for worker session")
                .expect("session channel closed");
        send_registered(&reg, &out_tx).await;

        let base_task = ThinLtoBackendTask {
            task_id: "dtlto-base".to_string(),
            batch_id: "batch-1".to_string(),
            parent_job_id: "parent-1".to_string(),
            job_index: 0,
            llvm_major: 22,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "a.bc".to_string(),
            primary_bc_digest: "a".repeat(64),
            index_bc_name: "a.bc.thinlto.bc".to_string(),
            index_bc_digest: "b".repeat(64),
            imports: Vec::new(),
            tenant_id: String::new(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
            dwo_file_name: String::new(),
        };

        // 1. Disallowed flag (-Xclang) -> ok=false.
        let mut bad_flag = base_task.clone();
        bad_flag.task_id = "dtlto-bad-flag".to_string();
        bad_flag.common_backend_args = vec!["-Xclang".to_string()];
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(bad_flag)),
            }))
            .await
            .unwrap();
        let done = recv_dtlto_done(&mut obs_rx, "dtlto-bad-flag").await;
        assert!(!done.ok);
        assert!(
            done.error.contains("invalid ThinLtoBackendTask"),
            "unexpected error for disallowed flag: {}",
            done.error
        );

        // 2. Unsupported llvm_major (99) -> ok=false.
        let mut bad_major = base_task.clone();
        bad_major.task_id = "dtlto-bad-major".to_string();
        bad_major.llvm_major = 99;
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(bad_major)),
            }))
            .await
            .unwrap();
        let done = recv_dtlto_done(&mut obs_rx, "dtlto-bad-major").await;
        assert!(!done.ok);

        // 3. Valid task on sandbox_mode = "none" -> ok=false requiring linux-ns.
        let mut non_linux_ns = base_task.clone();
        non_linux_ns.task_id = "dtlto-non-linux-ns".to_string();
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(non_linux_ns)),
            }))
            .await
            .unwrap();
        let done = recv_dtlto_done(&mut obs_rx, "dtlto-non-linux-ns").await;
        assert!(!done.ok);
        assert!(
            done.error.contains("linux-ns"),
            "expected linux-ns error on sandbox_mode=none, got: {}",
            done.error
        );

        // 4. Hold worker open with barrier-blocked AssignJob, Drain, then race ThinLtoBackendTask.
        let tc = reg
            .toolchains
            .first()
            .expect("expected at least one discovered rustc toolchain on host")
            .clone();
        let target_triple = tc
            .target_triples
            .first()
            .cloned()
            .unwrap_or_else(|| tc.host_triple.clone());
        let inflight_req = ExecuteRequest {
            rustc_release: tc.rustc_release.clone(),
            rustc_commit_hash: tc.commit_hash.clone(),
            host_triple: tc.host_triple.clone(),
            target_triple,
            llvm_version: tc.llvm_version.clone(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "dtlto_drain_probe".to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                format!("{CANONICAL_PREFIX}/src/lib.rs"),
            ],
            input_manifest: vec![InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            }],
            link_mode: LinkMode::None as i32,
            ..Default::default()
        };
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::AssignJob(AssignJob {
                    job_id: "job-hold-drain".to_string(),
                    request: Some(inflight_req),
                    ..Default::default()
                })),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), download_started_rx)
            .await
            .expect("in-flight AssignJob did not start CAS download")
            .unwrap();

        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::Drain(DrainWorkerSignal {})),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let msg = obs_rx.recv().await.expect("obs_rx closed before Draining");
                if matches!(msg.msg, Some(worker_to_coordinator::Msg::Draining(_))) {
                    break;
                }
            }
        })
        .await
        .expect("did not observe WorkerDraining");

        let mut racing = base_task;
        racing.task_id = "dtlto-race-drain".to_string();
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(racing)),
            }))
            .await
            .unwrap();

        let done = recv_dtlto_done(&mut obs_rx, "dtlto-race-drain").await;
        assert!(!done.ok);
        assert_eq!(done.error, "worker draining");

        gate_tx.send(true).unwrap();

        let mut inflight_finished = false;
        tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(msg) = obs_rx.recv().await {
                match msg.msg {
                    Some(worker_to_coordinator::Msg::JobCompleted(done))
                        if done.job_id == "job-hold-drain" =>
                    {
                        inflight_finished = true;
                    }
                    Some(worker_to_coordinator::Msg::JobError(err))
                        if err.job_id == "job-hold-drain" =>
                    {
                        panic!("in-flight AssignJob failed unexpectedly: {}", err.reason);
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for draining worker to close stream");
        assert!(inflight_finished);

        drop(out_tx);
        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker did not exit cleanly after drain")
            .unwrap();
        assert!(worker_res.is_ok(), "worker returned error: {worker_res:?}");
        server_task.abort();
    }

    // Part B (when host supports bwrap + clang-22+): linux-ns worker handles missing clang-<major>
    // and cancels an in-flight ThinLtoBackendTask blocked on BatchDownloadBlobs without emitting
    // ThinLtoBackendDone.
    let clangs = discover_dtlto_clang_backends();
    if probe_bwrap_sandbox(None).is_ok() && !clangs.is_empty() {
        let clang = &clangs[0];
        let target_triple = clang.info.supported_targets[0].clone();
        let primary_bytes = b"dummy primary bitcode for cancel test".to_vec();
        let index_bytes = b"dummy index bitcode for cancel test".to_vec();
        let primary_digest = blake3::hash(&primary_bytes).to_hex().to_string();
        let index_digest = blake3::hash(&index_bytes).to_hex().to_string();

        let mut blobs = HashMap::new();
        blobs.insert(primary_digest.clone(), primary_bytes);
        blobs.insert(index_digest.clone(), index_bytes);

        let (gate_tx, gate_rx) = watch::channel(false);
        let (download_started_tx, download_started_rx) = oneshot::channel();
        let mock_cas = MockDtltoCas::new(blobs, gate_rx).with_download_started_tx(download_started_tx);
        let (addr, mut session_rx, server_task) = spawn_mock_coordinator(mock_cas).await;

        let worker_dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        config.worker.coordinator_url = format!("http://{addr}");
        config.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        config.worker.max_concurrent_jobs = 1;
        config.worker.drain_timeout_secs = 15;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_drain_tx, drain_rx) = mpsc::unbounded_channel();
        let worker_handle = tokio::spawn(async move {
            run_worker_with_drain(&config, shutdown_rx, drain_rx).await
        });

        let (reg, out_tx, mut obs_rx) =
            tokio::time::timeout(Duration::from_secs(10), session_rx.recv())
                .await
                .expect("timed out waiting for linux-ns worker session")
                .expect("session channel closed");
        send_registered(&reg, &out_tx).await;

        // Also verify missing clang-<major> on a real linux-ns worker reports clang-99 error.
        let missing_clang_task = ThinLtoBackendTask {
            task_id: "dtlto-linux-ns-missing-clang".to_string(),
            batch_id: "batch-cancel".to_string(),
            parent_job_id: "parent-cancel".to_string(),
            job_index: 0,
            llvm_major: 99,
            target_triple: target_triple.clone(),
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "a.bc".to_string(),
            primary_bc_digest: primary_digest.clone(),
            index_bc_name: "a.bc.thinlto.bc".to_string(),
            index_bc_digest: index_digest.clone(),
            imports: Vec::new(),
            tenant_id: String::new(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
            dwo_file_name: String::new(),
        };
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(
                    missing_clang_task,
                )),
            }))
            .await
            .unwrap();
        let missing_done = recv_dtlto_done(&mut obs_rx, "dtlto-linux-ns-missing-clang").await;
        assert!(!missing_done.ok);
        assert!(
            missing_done.error.contains("clang-99"),
            "expected missing clang-99 error, got: {}",
            missing_done.error
        );

        // Dispatch valid task that blocks inside CAS BatchDownloadBlobs, then cancel it via CancelJob.
        let cancel_task = ThinLtoBackendTask {
            task_id: "dtlto-cancel-inflight".to_string(),
            batch_id: "batch-cancel".to_string(),
            parent_job_id: "parent-cancel".to_string(),
            job_index: 0,
            llvm_major: clang.info.llvm_major,
            target_triple,
            common_backend_args: vec!["-O2".to_string()],
            primary_bc_name: "a.bc".to_string(),
            primary_bc_digest: primary_digest,
            index_bc_name: "a.bc.thinlto.bc".to_string(),
            index_bc_digest: index_digest,
            imports: Vec::new(),
            tenant_id: String::new(),
            min_memory_bytes: 0,
            s3_download_plans: Vec::new(),
            dwo_file_name: String::new(),
        };
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(cancel_task)),
            }))
            .await
            .unwrap();

        let requested = tokio::time::timeout(Duration::from_secs(5), download_started_rx)
            .await
            .expect("linux-ns ThinLtoBackendTask did not reach BatchDownloadBlobs")
            .unwrap();
        assert!(!requested.is_empty());

        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::CancelJob(CancelJob {
                    job_id: "dtlto-cancel-inflight".to_string(),
                    reason: "cancelled by e2e test".to_string(),
                })),
            }))
            .await
            .unwrap();

        // Dispatch a follow-up sentinel task while the CAS barrier is STILL closed. Because
        // max_concurrent_jobs == 1, the sentinel can only acquire the semaphore permit and emit
        // ThinLtoBackendDone after `dtlto-cancel-inflight` cancels and drops its permit.
        let mut sentinel_task = cancel_task_for_sentinel(clang.info.llvm_major);
        sentinel_task.task_id = "dtlto-post-cancel-sentinel".to_string();
        out_tx
            .send(Ok(CoordinatorToWorker {
                msg: Some(coordinator_to_worker::Msg::ThinLtoBackendTask(sentinel_task)),
            }))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let msg = obs_rx
                    .recv()
                    .await
                    .expect("obs_rx closed before sentinel ThinLtoBackendDone");
                if let Some(worker_to_coordinator::Msg::ThinLtoBackendDone(done)) = msg.msg {
                    assert_ne!(
                        done.task_id, "dtlto-cancel-inflight",
                        "cancelled ThinLtoBackendTask must not emit ThinLtoBackendDone: {done:?}"
                    );
                    if done.task_id == "dtlto-post-cancel-sentinel" {
                        assert!(!done.ok);
                        break;
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for post-cancel sentinel");

        gate_tx.send(true).unwrap();

        let _ = shutdown_tx.send(());
        drop(out_tx);
        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("linux-ns worker did not shut down cleanly")
            .unwrap();
        assert!(worker_res.is_ok(), "worker returned error: {worker_res:?}");
        server_task.abort();
    }
}

fn cancel_task_for_sentinel(llvm_major: u32) -> ThinLtoBackendTask {
    ThinLtoBackendTask {
        task_id: String::new(),
        batch_id: "batch-cancel".to_string(),
        parent_job_id: "parent-cancel".to_string(),
        job_index: 0,
        llvm_major,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        common_backend_args: vec!["-Xclang".to_string()],
        primary_bc_name: "a.bc".to_string(),
        primary_bc_digest: "a".repeat(64),
        index_bc_name: "a.bc.thinlto.bc".to_string(),
        index_bc_digest: "b".repeat(64),
        imports: Vec::new(),
        tenant_id: String::new(),
        min_memory_bytes: 0,
        s3_download_plans: Vec::new(),
        dwo_file_name: String::new(),
    }
}
