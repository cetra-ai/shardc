use std::collections::HashMap;
use std::fs::{self, FileTimes};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use shardc::cas::encode_blob_chunks;
use shardc::client::daemon::{
    DaemonClient, DaemonRequest, HydrateOutcome, HydrateTarget, RemoteDaemonOutcome,
    run_daemon_with_shutdown,
};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_server::{CasService, CasServiceServer};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
use shardc::proto::{
    ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
    BlobChunk, ClusterStatus, DownloadBlobRequest, ExecuteEvent, ExecuteRequest,
    ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
    GetActionResultRequest, GetActionResultResponse, GetCObjectResultRequest,
    GetCObjectResultResponse, GetClusterStatusRequest, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    OutputFile, PROTOCOL_VERSION, PrepareActionRequest, PrepareActionResponse,
    PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
    ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
    UploadBlobResponse, execute_event,
};
use shardc::stub::{STUB_FILE_LEN, StubArtifactKind, StubMetadata, decode_stub, write_stub_atomic};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const STAGING_FILE_PREFIX: &str = ".mr-stage-";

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
    "SHARDC_MAX_SOURCE_BYTES",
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
    "SHARDC_CLIENT_CAS_POOL_SIZE",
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
        cmd.env("SHARDC_DATA_DIR", &self.client_data_dir)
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
    coord_addr: SocketAddr,
    coord_url: String,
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
        Self::start_with_hot_cache(Config::default().coordinator.hot_cache_max_bytes).await
    }

    async fn start_with_hot_cache(hot_cache_max_bytes: u64) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.hot_cache_max_bytes = hot_cache_max_bytes;
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{coord_addr}");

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
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            coord_addr,
            coord_url,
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

struct TestDaemonHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for TestDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl TestDaemonHandle {
    async fn spawn(config: Config, socket_path: PathBuf) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let sock_clone = socket_path.clone();
        let task = tokio::spawn(async move {
            run_daemon_with_shutdown(&config, sock_clone, Duration::from_secs(30), shutdown_rx)
                .await
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
                break;
            }
            if task.is_finished() {
                let res = task.await.expect("daemon task panicked");
                panic!("daemon exited before socket ready: {res:?}");
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for daemon socket {}",
                socket_path.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Self {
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
                .expect("daemon task panicked")
                .expect("daemon exited with error");
        }
    }
}

fn write_file_bytes(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_file(path: &Path, contents: &str) {
    write_file_bytes(path, contents.as_bytes());
}

fn make_pseudorandom_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        buf.extend_from_slice(&state.to_le_bytes());
    }
    buf.truncate(len);
    buf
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

fn assert_no_staging_files_in(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let mut leftover = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(STAGING_FILE_PREFIX))
        {
            leftover.push(entry.into_path());
        }
    }
    assert!(
        leftover.is_empty(),
        "expected zero {STAGING_FILE_PREFIX}* files under {}, found: {leftover:?}",
        dir.display()
    );
}

fn create_large_payload_workspace(ws_root: &Path, payload_len: usize) {
    let payload = make_pseudorandom_bytes(payload_len, 0x1234_5678_9abc_def0);
    write_file(
        &ws_root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"large_lib\", \"large_bin\"]\n",
    );
    write_file(
        &ws_root.join("large_lib/Cargo.toml"),
        "[package]\nname = \"large_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file_bytes(&ws_root.join("large_lib/src/payload.bin"), &payload);
    write_file(
        &ws_root.join("large_lib/src/lib.rs"),
        "pub static PAYLOAD: &[u8] = include_bytes!(\"payload.bin\");\npub fn payload_len() -> usize {\n    PAYLOAD.len()\n}\n",
    );
    write_file(
        &ws_root.join("large_bin/Cargo.toml"),
        "[package]\nname = \"large_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlarge_lib = { path = \"../large_lib\" }\n",
    );
    write_file(
        &ws_root.join("large_bin/src/main.rs"),
        "fn main() {\n    println!(\"{}\", large_lib::payload_len());\n}\n",
    );
}

fn find_rlib_files(dir: &Path, crate_prefix: &str) -> Vec<PathBuf> {
    let mut matches = Vec::new();
    for entry in WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && let Some(name) = entry.file_name().to_str()
            && name.starts_with(crate_prefix)
            && name.ends_with(".rlib")
        {
            matches.push(entry.into_path());
        }
    }
    matches.sort();
    matches
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_large_rlib_over_8mib_streams_end_to_end_with_hot_cache_disabled() {
    let mut coord = TestCoordinator::start_with_hot_cache(0).await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-stream-1"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    let payload_len = 9 * 1024 * 1024 + 512 * 1024; // 9.5 MiB = 9_961_472 bytes
    create_large_payload_workspace(ws.path(), payload_len);

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = false\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_TRACE_FILE", "traces/large.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "large >9.5MiB workspace build");

    let trace_path = ws.path().join("traces/large.jsonl");
    let records = parse_trace_jsonl(&trace_path);
    let lib_rec = records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("large_lib"))
        .expect("expected large_lib trace record");
    assert_eq!(lib_rec.outcome, "remote_miss");
    assert!(!lib_rec.from_action_cache);
    assert!(
        lib_rec.bytes_downloaded > 9 * 1024 * 1024,
        "expected bytes_downloaded > 9 MiB, got {}",
        lib_rec.bytes_downloaded
    );
    assert_eq!(lib_rec.exit_code, 0);

    let debug_dir = ws.path().join("target/debug");
    let rlibs = find_rlib_files(&debug_dir, "liblarge_lib");
    assert!(
        !rlibs.is_empty(),
        "expected materialized liblarge_lib*.rlib under {}",
        debug_dir.display()
    );
    for rlib in &rlibs {
        let len = fs::metadata(rlib).unwrap().len();
        assert!(
            len > 9 * 1024 * 1024,
            "expected {} size > 9 MiB, got {len}",
            rlib.display()
        );
    }

    let bin_path = ws.path().join("target/debug/large_bin");
    let bin_out = Command::new(&bin_path).output().await.unwrap();
    assert_output_ok(&bin_out, "running compiled large_bin");
    assert_eq!(
        String::from_utf8_lossy(&bin_out.stdout).trim(),
        payload_len.to_string()
    );

    assert_no_staging_files_in(&debug_dir.join("deps"));
    assert_no_staging_files_in(&ws.path().join("target"));
    assert_no_staging_files_in(&env.client_data_dir.join("client/staging"));

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_thin_target_large_stub_hydration_streams_and_preserves_mtime() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-stream-thin-target"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    let payload_len = 9 * 1024 * 1024 + 512 * 1024; // 9.5 MiB
    create_large_payload_workspace(ws.path(), payload_len);

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nthin_target = true\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "-p", "large_lib"],
        )
        .env("SHARDC_TRACE_FILE", "traces/thin_target.jsonl")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "thin_target large_lib build");

    let trace_records = parse_trace_jsonl(&ws.path().join("traces/thin_target.jsonl"));
    let lib_rec = trace_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("large_lib"))
        .expect("expected large_lib trace record");
    assert_eq!(lib_rec.outcome, "remote_miss");
    assert!(
        lib_rec.thin_target_bytes_avoided > 9 * 1024 * 1024,
        "expected thin_target_bytes_avoided > 9 MiB, got {}",
        lib_rec.thin_target_bytes_avoided
    );

    let thin_target_debug = ws.path().join("target/shardc/debug");
    let rlib_stubs = find_rlib_files(&thin_target_debug, "liblarge_lib");
    assert!(
        !rlib_stubs.is_empty(),
        "expected at least one liblarge_lib*.rlib stub under {}",
        thin_target_debug.display()
    );
    for rlib_stub in &rlib_stubs {
        let stub_bytes = fs::read(rlib_stub).unwrap();
        assert_eq!(
            stub_bytes.len(),
            STUB_FILE_LEN,
            "expected 108-byte MRSTUB01 stub before hydrate at {}",
            rlib_stub.display()
        );
        decode_stub(&stub_bytes).expect("expected valid MRSTUB01 stub");
    }

    // Compute target mtimes first so hardlinked top-level/deps files are not backdated twice.
    let target_mtimes: Vec<(PathBuf, SystemTime)> = rlib_stubs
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
    let recorded_mtimes: Vec<(PathBuf, SystemTime)> = rlib_stubs
        .iter()
        .map(|p| (p.clone(), fs::metadata(p).unwrap().modified().unwrap()))
        .collect();

    let hydrate_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "hydrate"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&hydrate_out, "shardc hydrate");

    for (rlib_stub, recorded_mtime) in &recorded_mtimes {
        let hydrated_len = fs::metadata(rlib_stub).unwrap().len();
        assert!(
            hydrated_len > 9 * 1024 * 1024,
            "expected hydrated {} size > 9 MiB, got {hydrated_len}",
            rlib_stub.display()
        );
        let hydrated_mtime = fs::metadata(rlib_stub).unwrap().modified().unwrap();
        assert_eq!(
            hydrated_mtime,
            *recorded_mtime,
            "hydration must preserve exact backdated mtime for {}",
            rlib_stub.display()
        );
    }

    assert_no_staging_files_in(&ws.path().join("target/shardc"));
    assert_no_staging_files_in(&env.client_data_dir.join("client/staging"));

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_legacy_coordinator_download_blob_fallback_hydrates_large_stub() {
    #[derive(Clone)]
    struct LegacyFallbackMockCas {
        digest: String,
        bytes: Arc<Vec<u8>>,
        batch_calls: Arc<AtomicUsize>,
        download_calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl CasService for LegacyFallbackMockCas {
        async fn find_missing_blobs(
            &self,
            _request: tonic::Request<FindMissingBlobsRequest>,
        ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }

        async fn upload_blob(
            &self,
            _request: tonic::Request<tonic::Streaming<BlobChunk>>,
        ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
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

        type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

        async fn download_blob(
            &self,
            request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            self.download_calls.fetch_add(1, Ordering::SeqCst);
            let digest = request.into_inner().digest;
            if digest != self.digest {
                return Err(tonic::Status::not_found(digest));
            }
            let chunks = encode_blob_chunks(&self.digest, &self.bytes)
                .map_err(|e| tonic::Status::internal(e.to_string()))?;
            let (tx, rx) = mpsc::channel(8);
            tokio::spawn(async move {
                for chunk in chunks {
                    let _ = tx.send(Ok(chunk)).await;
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

        type BatchDownloadBlobsStream =
            ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

        async fn batch_download_blobs(
            &self,
            _request: tonic::Request<BatchDownloadBlobsRequest>,
        ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
            self.batch_calls.fetch_add(1, Ordering::SeqCst);
            Err(tonic::Status::unimplemented(
                "legacy coordinator without BatchDownloadBlobs",
            ))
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
            _request: tonic::Request<shardc::proto::GetPresignedDownloadUrlsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::GetPresignedDownloadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: tonic::Request<shardc::proto::RequestPresignedUploadUrlsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::RequestPresignedUploadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: tonic::Request<shardc::proto::ConfirmPresignedUploadsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::ConfirmPresignedUploadsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }
    }

    let blob_bytes = make_pseudorandom_bytes(2 * 1024 * 1024 + 128 * 1024, 0xfeed_face_cafe_beef);
    let blob_digest = blake3::hash(&blob_bytes).to_hex().to_string();
    let batch_calls = Arc::new(AtomicUsize::new(0));
    let download_calls = Arc::new(AtomicUsize::new(0));

    let mock_cas = LegacyFallbackMockCas {
        digest: blob_digest.clone(),
        bytes: Arc::new(blob_bytes.clone()),
        batch_calls: Arc::clone(&batch_calls),
        download_calls: Arc::clone(&download_calls),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_url = format!("http://{}", listener.local_addr().unwrap());
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let server_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(CasServiceServer::new(mock_cas))
            .serve_with_incoming(incoming)
            .await;
    });

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("client_data");
    let socket_path = dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(data_dir),
        ..Config::default()
    };
    daemon_cfg.client.local_cas_max_bytes = 0;
    let staging_dir = daemon_cfg.client_staging_dir();
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let stub_meta = StubMetadata {
        digest: blob_digest,
        size_bytes: blob_bytes.len() as u64,
        is_executable: false,
        artifact_kind: StubArtifactKind::Rlib,
        linked_glibc: None,
    };
    let t_stub = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_123);

    // 1. Hydrate via daemon HydrateStubs RPC.
    let stub_via_daemon = dir.path().join("libdaemon_fallback.rlib");
    write_stub_atomic(&stub_via_daemon, &stub_meta).unwrap();
    fs::File::options()
        .write(true)
        .open(&stub_via_daemon)
        .unwrap()
        .set_times(FileTimes::new().set_modified(t_stub))
        .unwrap();

    let outcome_daemon = DaemonClient::for_socket(&socket_path)
        .hydrate_stubs(
            &coord_url,
            &[HydrateTarget {
                path: stub_via_daemon.clone(),
                stub: stub_meta.clone(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(
        outcome_daemon,
        HydrateOutcome::Ok {
            hydrated_count: 1,
            hydrated_bytes: blob_bytes.len() as u64,
        }
    );
    assert_eq!(fs::read(&stub_via_daemon).unwrap(), blob_bytes);
    assert_eq!(
        fs::metadata(&stub_via_daemon).unwrap().modified().unwrap(),
        t_stub
    );
    assert_no_staging_files_in(&staging_dir);

    // 2. Hydrate via direct DaemonClient::hydrate_stubs_direct fallback.
    let stub_direct = dir.path().join("libdirect_fallback.rlib");
    write_stub_atomic(&stub_direct, &stub_meta).unwrap();
    fs::File::options()
        .write(true)
        .open(&stub_direct)
        .unwrap()
        .set_times(FileTimes::new().set_modified(t_stub))
        .unwrap();

    let outcome_direct = DaemonClient::hydrate_stubs_direct(
        &coord_url,
        &[HydrateTarget {
            path: stub_direct.clone(),
            stub: stub_meta,
        }],
    )
    .await
    .unwrap();
    assert_eq!(
        outcome_direct,
        HydrateOutcome::Ok {
            hydrated_count: 1,
            hydrated_bytes: blob_bytes.len() as u64,
        }
    );
    assert_eq!(fs::read(&stub_direct).unwrap(), blob_bytes);
    assert_eq!(
        fs::metadata(&stub_direct).unwrap().modified().unwrap(),
        t_stub
    );
    assert_no_staging_files_in(&staging_dir);

    assert!(
        batch_calls.load(Ordering::SeqCst) >= 2,
        "expected both daemon and direct paths to probe BatchDownloadBlobs"
    );
    assert!(
        download_calls.load(Ordering::SeqCst) >= 2,
        "expected DownloadBlob fallback for both daemon and direct paths"
    );

    daemon.shutdown().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_uds_disconnect_unlinks_unclaimed_staged_files_immediately() {
    #[derive(Clone)]
    struct StagedMockCas {
        digest: String,
        bytes: Arc<Vec<u8>>,
    }

    #[tonic::async_trait]
    impl CasService for StagedMockCas {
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

        type DownloadBlobStream = ReceiverStream<Result<BlobChunk, tonic::Status>>;

        async fn download_blob(
            &self,
            request: tonic::Request<DownloadBlobRequest>,
        ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
            let d = request.into_inner().digest;
            if d != self.digest {
                return Err(tonic::Status::not_found(d));
            }
            let chunks = encode_blob_chunks(&self.digest, &self.bytes).unwrap();
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                for chunk in chunks {
                    let _ = tx.send(Ok(chunk)).await;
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

        type BatchDownloadBlobsStream =
            ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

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
            _request: tonic::Request<shardc::proto::GetPresignedDownloadUrlsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::GetPresignedDownloadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn request_presigned_upload_urls(
            &self,
            _request: tonic::Request<shardc::proto::RequestPresignedUploadUrlsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::RequestPresignedUploadUrlsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }

        async fn confirm_presigned_uploads(
            &self,
            _request: tonic::Request<shardc::proto::ConfirmPresignedUploadsRequest>,
        ) -> Result<
            tonic::Response<shardc::proto::ConfirmPresignedUploadsResponse>,
            tonic::Status,
        > {
            Err(tonic::Status::unimplemented(
                "presigned S3 CAS RPC not implemented",
            ))
        }
    }

    #[derive(Clone)]
    struct StagedMockExec {
        digest: String,
        size_bytes: u64,
    }

    #[tonic::async_trait]
    impl ExecutionService for StagedMockExec {
        async fn get_cluster_status(
            &self,
            _request: tonic::Request<GetClusterStatusRequest>,
        ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
            Ok(tonic::Response::new(ClusterStatus::default()))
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
            Err(tonic::Status::unimplemented(
                "PrepareAction not implemented",
            ))
        }

        async fn verify_and_pin_outputs(
            &self,
            _request: tonic::Request<shardc::proto::VerifyAndPinOutputsRequest>,
        ) -> Result<tonic::Response<shardc::proto::VerifyAndPinOutputsResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented(
                "VerifyAndPinOutputs not implemented",
            ))
        }

        async fn get_c_object_result(
            &self,
            _request: tonic::Request<GetCObjectResultRequest>,
        ) -> Result<tonic::Response<GetCObjectResultResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "GetCObjectResult not implemented",
            ))
        }

        async fn put_c_object_result(
            &self,
            _request: tonic::Request<PutCObjectResultRequest>,
        ) -> Result<tonic::Response<PutCObjectResultResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented(
                "PutCObjectResult not implemented",
            ))
        }

        async fn execute_c(
            &self,
            _request: tonic::Request<shardc::proto::ExecuteCRequest>,
        ) -> Result<tonic::Response<shardc::proto::ExecuteCResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("ExecuteC not implemented"))
        }

        type ExecuteStream = ReceiverStream<Result<ExecuteEvent, tonic::Status>>;

        async fn execute(
            &self,
            _request: tonic::Request<ExecuteRequest>,
        ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
            let (tx, rx) = mpsc::channel(4);
            let digest = self.digest.clone();
            let size_bytes = self.size_bytes;
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(ExecuteEvent {
                        event: Some(execute_event::Event::Completed(ActionResult {
                            exit_code: 0,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            outputs: vec![OutputFile {
                                rel_path: "liblarge_staged.rlib".to_string(),
                                digest,
                                size_bytes,
                                is_executable: false,
                            }],
                            linked_glibc: None,
                            orig_compile_ms: 0,
                            orig_worker_speed_score: 0.0,
                            embeds_canonical_src_path: false,
                            embeds_canonical_out_path: false,
                        })),
                        inline_blobs: Vec::new(),
                        slow_spillover: false,
                        remote_duration_ms: 5,
                        is_sharded: false,
                        was_sharded: false,
                        executed_speed_score: 1.0,
                        direct_blob_hints: Vec::new(),
                        matched_action_key: None,
                        dtlto_telemetry: None,
                        binary_delta: None,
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

    let large_bytes = make_pseudorandom_bytes(512 * 1024, 0xdead_beef_0001_0002);
    let large_digest = blake3::hash(&large_bytes).to_hex().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_url = format!("http://{}", listener.local_addr().unwrap());
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let mock_cas = StagedMockCas {
        digest: large_digest.clone(),
        bytes: Arc::new(large_bytes.clone()),
    };
    let mock_exec = StagedMockExec {
        digest: large_digest.clone(),
        size_bytes: large_bytes.len() as u64,
    };
    let server_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(CasServiceServer::new(mock_cas))
            .add_service(ExecutionServiceServer::new(mock_exec))
            .serve_with_incoming(incoming)
            .await;
    });

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("client_data");
    let socket_path = dir.path().join("daemon.sock");
    let mut daemon_cfg = Config {
        data_dir: Some(data_dir),
        ..Config::default()
    };
    daemon_cfg.client.local_cas_max_bytes = 0;
    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path.clone()).await;

    let tmp_staging = TempDir::new().unwrap();
    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.88.0".to_string(),
        rustc_commit_hash: "1c3a6506".to_string(),
        rustc_commit_date: "2026-11-02".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "23.1.5".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "staged_disconnect_lib".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        no_cache: false,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    };

    let outcome = DaemonClient::for_socket(&socket_path)
        .execute_remote_streaming(
            &coord_url,
            &req,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            false,
            None,
            None,
            Some(tmp_staging.path()),
        )
        .await
        .unwrap();

    let (staged_path, uds_claim_guard) = match outcome {
        RemoteDaemonOutcome::Completed {
            result,
            output_blobs,
            staged_output_files,
            uds_claim_guard,
            ..
        } => {
            assert_eq!(result.exit_code, 0);
            assert!(
                !output_blobs.contains_key(&large_digest),
                "large CAS output must not be buffered in output_blobs when staged"
            );
            let path = staged_output_files
                .get(&large_digest)
                .expect("staged_output_files should contain large output")
                .clone();
            assert_eq!(path.parent(), Some(tmp_staging.path()));
            assert_eq!(fs::read(&path).unwrap(), large_bytes);
            let guard = uds_claim_guard.expect("uds_claim_guard must be Some");
            (path, guard)
        }
        other => panic!("expected Completed, got {other:?}"),
    };

    assert!(staged_path.exists());
    drop(uds_claim_guard);

    let deadline = Instant::now() + Duration::from_secs(2);
    while staged_path.exists() {
        assert!(
            Instant::now() < deadline,
            "unclaimed staged file {} was not unlinked within 2s after dropping UdsClaimGuard",
            staged_path.display()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    daemon.shutdown().await;
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_daemon_startup_sweeps_dead_pid_staging_orphans() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("client_data");
    let socket_path = dir.path().join("daemon.sock");
    let daemon_cfg = Config {
        data_dir: Some(data_dir),
        ..Config::default()
    };

    let staging_dir = daemon_cfg.client_staging_dir();
    fs::create_dir_all(&staging_dir).unwrap();
    let orphan = staging_dir.join(".mr-stage-99999999-orphan");
    let live = staging_dir.join(format!(".mr-stage-{}-live", std::process::id()));
    fs::write(&orphan, b"dead-pid-orphan").unwrap();
    fs::write(&live, b"live-pid-staging").unwrap();

    let daemon = TestDaemonHandle::spawn(daemon_cfg, socket_path).await;

    let deadline = Instant::now() + Duration::from_secs(2);
    while orphan.exists() {
        assert!(
            Instant::now() < deadline,
            "daemon startup did not sweep dead-PID orphan {}",
            orphan.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        live.exists(),
        "live-PID staging file {} must be preserved on startup sweep",
        live.display()
    );

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7c1_e2e_cas_pool_size_config_and_env_forwarded_on_daemon_spawn() {
    struct TcpCountingProxy {
        proxy_url: String,
        accepted_conns: Arc<AtomicUsize>,
        task: JoinHandle<()>,
    }

    impl Drop for TcpCountingProxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TcpCountingProxy {
        async fn start(target_addr: SocketAddr) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let proxy_url = format!("http://{proxy_addr}");
            let accepted_conns = Arc::new(AtomicUsize::new(0));
            let accepted = Arc::clone(&accepted_conns);

            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut inbound, _)) = listener.accept().await else {
                        break;
                    };
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let _ = inbound.set_nodelay(true);
                    tokio::spawn(async move {
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(target_addr).await
                        {
                            let _ = outbound.set_nodelay(true);
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            });

            Self {
                proxy_url,
                accepted_conns,
                task,
            }
        }
    }

    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-pool-1"), 2);
    coord.wait_for_worker_count(1).await;

    let proxy = TcpCountingProxy::start(coord.coord_addr).await;

    // Sub-case A: [client] cas_pool_size = 2 in config.toml.
    {
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"pool_cfg_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.path().join("src/lib.rs"),
            "pub fn pool_cfg_val() -> i32 { 7 }\n",
        );

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!(
                "[client]\ncoordinator_url = \"{}\"\nthin_target = false\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\ncas_pool_size = 2\n",
                proxy.proxy_url
            ),
        );
        let cfg_arg = cfg_path.to_str().unwrap();

        let build_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
            .env("SHARDC_TRACE_FILE", "traces/subcase_a.jsonl")
            .output()
            .await
            .unwrap();
        assert_output_ok(&build_out, "sub-case A build with cas_pool_size = 2");

        let records = parse_trace_jsonl(&ws.path().join("traces/subcase_a.jsonl"));
        let rec = records
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("pool_cfg_lib"))
            .expect("expected pool_cfg_lib trace record in sub-case A");
        assert_eq!(rec.outcome, "remote_miss");

        let conns = proxy.accepted_conns.load(Ordering::SeqCst);
        assert!(
            (3..=4).contains(&conns),
            "expected 3..=4 proxy TCP connections for cas_pool_size=2 (control + main + 2 CAS, strictly < 6 for default 4), got {conns}"
        );

        env.shutdown_daemon().await;
    }

    // Sub-case B: fresh daemon socket/env, no cas_pool_size in TOML, env SHARDC_CLIENT_CAS_POOL_SIZE=2.
    {
        proxy.accepted_conns.store(0, Ordering::SeqCst);
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        write_file(
            &ws.path().join("Cargo.toml"),
            "[package]\nname = \"pool_env_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.path().join("src/lib.rs"),
            "pub fn pool_env_val() -> i32 { 11 }\n",
        );

        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!(
                "[client]\ncoordinator_url = \"{}\"\nthin_target = false\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
                proxy.proxy_url
            ),
        );
        let cfg_arg = cfg_path.to_str().unwrap();

        let build_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
            .env("SHARDC_TRACE_FILE", "traces/subcase_b.jsonl")
            .env("SHARDC_CLIENT_CAS_POOL_SIZE", "2")
            .output()
            .await
            .unwrap();
        assert_output_ok(
            &build_out,
            "sub-case B build with SHARDC_CLIENT_CAS_POOL_SIZE=2",
        );

        let records = parse_trace_jsonl(&ws.path().join("traces/subcase_b.jsonl"));
        let rec = records
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("pool_env_lib"))
            .expect("expected pool_env_lib trace record in sub-case B");
        assert_eq!(rec.outcome, "remote_miss");

        let conns = proxy.accepted_conns.load(Ordering::SeqCst);
        assert!(
            (3..=4).contains(&conns),
            "expected 3..=4 proxy TCP connections for env SHARDC_CLIENT_CAS_POOL_SIZE=2, got {conns}"
        );

        env.shutdown_daemon().await;
    }

    // Sub-case C: invalid SHARDC_CLIENT_CAS_POOL_SIZE=0 fails subprocess config validation.
    {
        let env = ClientTestEnv::new().await;
        let ws = TempDir::new().unwrap();
        let cfg_path = ws.path().join("shardc.toml");
        write_file(
            &cfg_path,
            &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
        );
        let cfg_arg = cfg_path.to_str().unwrap();

        let bad_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "status"])
            .env("SHARDC_CLIENT_CAS_POOL_SIZE", "0")
            .output()
            .await
            .unwrap();
        assert!(
            !bad_out.status.success(),
            "expected non-zero exit for SHARDC_CLIENT_CAS_POOL_SIZE=0"
        );
        let stderr = String::from_utf8_lossy(&bad_out.stderr);
        assert!(
            stderr.contains("cas_pool_size"),
            "expected cas_pool_size validation error in stderr, got:\n{stderr}"
        );
    }

    drop(proxy);
    worker.shutdown().await;
}
