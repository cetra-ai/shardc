use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::compute_action_key;
use shardc::client::dag::DagStore;
use shardc::client::daemon::{
    DaemonClient, DaemonRequest, RemoteDaemonOutcome, run_daemon_with_shutdown,
};
use shardc::client::hydrate::{
    ParsedLocalInputs, cleanup_stale_stubs, plan_local_hydration, run_hydrate,
};
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_NONE};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    ActionResult, ClusterStatus, ExecuteRequest, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    OutputFile, PROTOCOL_VERSION,
};
use shardc::stub::{STUB_FILE_LEN, StubArtifactKind, StubMetadata, read_stub_file, write_stub_atomic};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};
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
    "XDG_CONFIG_HOME",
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
    "SHARDC_REMOTE_CLIPPY",
    "SHARDC_TRACE_FILE",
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
    "CLIPPY_ARGS",
    "CLIPPY_CONF_DIR",
    "CLIPPY_DISABLE_DOCS_LINKS",
    "__CARGO_FIX_PLZ",
];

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

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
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
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.crates_io_fetch = false;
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
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_url,
            exec_client,
            coord_task,
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest {
                ..Default::default()
            })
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
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_NONE.to_string();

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

    fn apply_toolchain_env(&self, cmd: &mut Command) {
        if self.pin_stable_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", "stable");
        } else {
            cmd.env_remove("RUSTUP_TOOLCHAIN");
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
        self.apply_toolchain_env(&mut cmd);
        cmd
    }

    async fn has_clippy_driver(&self) -> bool {
        let mut cmd = Command::new("cargo");
        cmd.args(["clippy", "--version"]);
        self.apply_toolchain_env(&mut cmd);
        cmd.output().await.is_ok_and(|out| out.status.success())
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if !self.daemon_socket.exists()
                || UnixStream::connect(&self.daemon_socket).await.is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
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

fn write_stub_for_bytes(path: &Path, real_bytes: &[u8]) -> StubMetadata {
    let digest = blake3::hash(real_bytes).to_hex().to_string();
    let meta = StubMetadata {
        digest,
        size_bytes: real_bytes.len() as u64,
        is_executable: false,
        artifact_kind: StubArtifactKind::from_path(path),
        linked_glibc: None,
    };
    write_stub_atomic(path, &meta).unwrap();
    meta
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rcgu_o_thin_target_stubbing_skip_fallback_eviction_and_hydrate_e2e() {
    let coord = TestCoordinator::start().await;
    let tmp = TempDir::new().unwrap();
    let socket_path = tmp.path().join("daemon.sock");

    let mut daemon_cfg = Config {
        data_dir: Some(tmp.path().join("data")),
        ..Config::default()
    };
    daemon_cfg.client.daemon_socket = Some(socket_path.clone());
    daemon_cfg.client.coordinator_url = coord.coord_url.clone();

    let (daemon_sd_tx, daemon_sd_rx) = oneshot::channel::<()>();
    let daemon_cfg_clone = daemon_cfg.clone();
    let daemon_sock_clone = socket_path.clone();
    let daemon_task = tokio::spawn(async move {
        run_daemon_with_shutdown(
            &daemon_cfg_clone,
            daemon_sock_clone,
            Duration::from_secs(30),
            daemon_sd_rx,
        )
        .await
    });

    let sock_deadline = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&socket_path).await.is_err() {
        assert!(
            Instant::now() < sock_deadline,
            "daemon UDS socket did not come up"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.99.1".into(),
        rustc_commit_hash: "0".repeat(40),
        rustc_commit_date: "2026-01-01".into(),
        host_triple: "x86_64-unknown-linux-gnu".into(),
        target_triple: "aarch64-apple-darwin".into(),
        normalized_args: vec![
            "--crate-type".into(),
            "rlib".into(),
            "/__shardc__/src/lib.rs".into(),
        ],
        omit_output_blobs: true,
        ..Default::default()
    };
    let action_key = compute_action_key(&req);

    // 3. Seed Coordinator CAS and ActionCache with 4 distinct <= 32 KiB payloads.
    let rlib_bytes = b"real-libfoo-rlib-archive-payload-bytes".to_vec();
    let rmeta_bytes = b"real-libfoo-rmeta-metadata-payload-bytes".to_vec();
    let rcgu_bytes = b"real-foo-cgu0-rcgu-object-split-debuginfo-bytes".to_vec();
    let d_bytes = b"/__shardc__/emit/libfoo-abc.rlib: /__shardc__/src/lib.rs\n".to_vec();
    assert!(rlib_bytes.len() <= 32 * 1024);
    assert!(rmeta_bytes.len() <= 32 * 1024);
    assert!(rcgu_bytes.len() <= 32 * 1024);
    assert!(d_bytes.len() <= 32 * 1024);

    let grace = Duration::from_secs(120);
    let rlib_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rlib_bytes, grace)
        .unwrap();
    let rmeta_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rmeta_bytes, grace)
        .unwrap();
    let rcgu_digest = coord
        .state
        .cas
        .put_bytes(None, false, &rcgu_bytes, grace)
        .unwrap();
    let d_digest = coord
        .state
        .cas
        .put_bytes(None, false, &d_bytes, grace)
        .unwrap();

    let action_result = ActionResult {
        exit_code: 0,
        outputs: vec![
            OutputFile {
                rel_path: "libfoo-abc.rlib".into(),
                digest: rlib_digest.clone(),
                size_bytes: rlib_bytes.len() as u64,
                ..Default::default()
            },
            OutputFile {
                rel_path: "libfoo-abc.rmeta".into(),
                digest: rmeta_digest.clone(),
                size_bytes: rmeta_bytes.len() as u64,
                ..Default::default()
            },
            OutputFile {
                rel_path: "foo-abc.cgu0.rcgu.o".into(),
                digest: rcgu_digest.clone(),
                size_bytes: rcgu_bytes.len() as u64,
                ..Default::default()
            },
            OutputFile {
                rel_path: "foo-abc.d".into(),
                digest: d_digest.clone(),
                size_bytes: d_bytes.len() as u64,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    coord
        .state
        .action_cache
        .put(&action_key, &action_result)
        .unwrap();

    // 4. DaemonClient::execute_remote omits .rlib, .rmeta, and *.rcgu.o while downloading .d.
    let daemon_client = DaemonClient::for_socket(&socket_path);
    let empty_inputs = HashMap::new();
    let outcome = daemon_client
        .execute_remote(&coord.coord_url, &req, &empty_inputs, false)
        .await
        .unwrap();
    match outcome {
        RemoteDaemonOutcome::Completed {
            output_blobs,
            stats,
            ..
        } => {
            assert_eq!(output_blobs.len(), 1, "expected only .d blob downloaded");
            assert_eq!(
                output_blobs.get(&d_digest).map(Vec::as_slice),
                Some(d_bytes.as_slice())
            );
            let expected_avoided =
                rlib_bytes.len() as u64 + rmeta_bytes.len() as u64 + rcgu_bytes.len() as u64;
            assert_eq!(stats.thin_target_bytes_avoided, expected_avoided);
        }
        other => panic!("expected RemoteDaemonOutcome::Completed, got {other:?}"),
    }

    // 5. Write .rlib, .rmeta, and .rcgu.o stubs into target/shardc/debug/deps/.
    let thin_target_dir = tmp.path().join("target/shardc");
    let deps_dir = thin_target_dir.join("debug/deps");
    fs::create_dir_all(&deps_dir).unwrap();
    let rlib_path = deps_dir.join("libfoo-abc.rlib");
    let rmeta_path = deps_dir.join("libfoo-abc.rmeta");
    let rcgu_path = deps_dir.join("foo-abc.cgu0.rcgu.o");
    write_stub_for_bytes(&rlib_path, &rlib_bytes);
    write_stub_for_bytes(&rmeta_path, &rmeta_bytes);
    write_stub_for_bytes(&rcgu_path, &rcgu_bytes);

    // 6. plan_local_hydration with closure_complete == false skips *.rcgu.o stubs.
    let dag_store = DagStore::new(daemon_cfg.client_dag_dir());
    let parsed = ParsedLocalInputs {
        direct_externs: Vec::new(),
        search_dirs: vec![deps_dir.clone()],
        is_linking: true,
        has_untracked_externs: true,
    };
    let plan = plan_local_hydration(&parsed, &dag_store, None).await;
    assert!(plan.used_search_dir_fallback);
    let planned_paths: Vec<PathBuf> = plan.targets.iter().map(|t| t.path.clone()).collect();
    assert!(planned_paths.contains(&rlib_path));
    assert!(planned_paths.contains(&rmeta_path));
    assert!(
        !planned_paths.contains(&rcgu_path),
        "plan_local_hydration fallback scan must skip *.rcgu.o stubs, got {planned_paths:?}"
    );

    // 7. Explicit run_hydrate materializes all 3 stubs including foo-abc.cgu0.rcgu.o.
    let hydrate_code = run_hydrate(&daemon_cfg, Some(&thin_target_dir), false, false, tmp.path())
        .await
        .unwrap();
    assert_eq!(hydrate_code, 0);
    assert_eq!(fs::read(&rlib_path).unwrap(), rlib_bytes);
    assert_eq!(fs::read(&rmeta_path).unwrap(), rmeta_bytes);
    assert_eq!(fs::read(&rcgu_path).unwrap(), rcgu_bytes);
    assert!(read_stub_file(&rlib_path).unwrap().is_none());
    assert!(read_stub_file(&rmeta_path).unwrap().is_none());
    assert!(read_stub_file(&rcgu_path).unwrap().is_none());

    // 8. Re-write the 3 stubs + unrelated bar-def.cgu0.rcgu.o stub, then run cleanup_stale_stubs.
    write_stub_for_bytes(&rlib_path, &rlib_bytes);
    write_stub_for_bytes(&rmeta_path, &rmeta_bytes);
    write_stub_for_bytes(&rcgu_path, &rcgu_bytes);
    let unrelated_rcgu_path = deps_dir.join("bar-def.cgu0.rcgu.o");
    write_stub_for_bytes(&unrelated_rcgu_path, b"unrelated-bar-rcgu-o-bytes");

    let cleanup = cleanup_stale_stubs(&[(rlib_digest, rlib_path.clone())], &dag_store);
    assert!(!rlib_path.exists());
    assert!(!rmeta_path.exists());
    assert!(!rcgu_path.exists());
    assert!(
        read_stub_file(&unrelated_rcgu_path).unwrap().is_some(),
        "unrelated bar-def.cgu0.rcgu.o stub must be preserved"
    );
    assert!(cleanup.deleted_paths.contains(&rlib_path));
    assert!(cleanup.deleted_paths.contains(&rmeta_path));
    assert!(cleanup.deleted_paths.contains(&rcgu_path));
    assert!(!cleanup.deleted_paths.contains(&unrelated_rcgu_path));

    let _ = daemon_sd_tx.send(());
    let _ = daemon_client.shutdown().await;
    daemon_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clippy_build_script_and_clippy_fix_and_build_probe_e2e() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m14-qa-t2"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    // Two non-workspace path crates under external/ so Cargo compiles both via plain rustc
    // into remote thin ./target .rlib stubs even under `cargo clippy`.
    write_file(
        &ws.path().join("external/leaf_bdep/Cargo.toml"),
        "[package]\nname = \"leaf_bdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("external/leaf_bdep/src/lib.rs"),
        "pub fn leaf_val() -> i32 {\n    21\n}\n",
    );
    write_file(
        &ws.path().join("external/mid_bdep/Cargo.toml"),
        "[package]\nname = \"mid_bdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nleaf_bdep = { path = \"../leaf_bdep\" }\n",
    );
    write_file(
        &ws.path().join("external/mid_bdep/src/lib.rs"),
        "pub fn mid_val() -> i32 {\n    leaf_bdep::leaf_val() * 2\n}\n",
    );

    // Workspace root + unused_lib + app.
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"unused_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("unused_lib/Cargo.toml"),
        "[package]\nname = \"unused_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("unused_lib/src/lib.rs"),
        "pub fn unused_fn() -> &'static str {\n    \"unused-ok\"\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[build-dependencies]\nmid_bdep = { path = \"../external/mid_bdep\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"qa-ok:{}\", env!(\"APP_ANSWER\"));\n}\n",
    );
    write_file(
        &ws.path().join("app/build.rs"),
        r##"use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=PROBE_TEST_NONCE");
    let answer = mid_bdep::mid_val();
    println!("cargo:rustc-env=APP_ANSWER={answer}");

    if let Some(wrapper) = std::env::var_os("RUSTC_WRAPPER").filter(|v| !v.is_empty()) {
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let out_dir = std::env::var_os("OUT_DIR").expect("OUT_DIR must be set");
        let probe_dir = Path::new(&out_dir).join("probe");
        std::fs::create_dir_all(&probe_dir).unwrap();
        let probe_rs = probe_dir.join("probe.rs");
        std::fs::write(
            &probe_rs,
            "#![feature(nonexistent_probe_feature)]\npub fn probe_fn() {}\n",
        )
        .unwrap();
        let _ = Command::new(wrapper)
            .arg(rustc)
            .args([
                "--crate-name",
                "probe",
                "--crate-type=lib",
                "--emit=metadata",
                "--out-dir",
                probe_dir.to_str().unwrap(),
                probe_rs.to_str().unwrap(),
            ])
            .output();
    }
}
"##,
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let has_clippy = env.has_clippy_driver().await;

    // 3. MAJOR-1: fresh target/shardc `shardc cargo clippy --bin app` BEFORE any `cargo build`.
    if has_clippy {
        let clippy_out = env
            .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "clippy", "--bin", "app"])
            .output()
            .await
            .unwrap();
        assert_output_ok(&clippy_out, "fresh target/shardc shardc cargo clippy --bin app");
    }

    // 4. M2-A: `shardc cargo build --workspace` with PROBE_TEST_NONCE=1 + SHARDC_TRACE_FILE.
    let trace_path = ws.path().join("trace.jsonl");
    let build_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--workspace"],
        )
        .env("PROBE_TEST_NONCE", "1")
        .env("SHARDC_TRACE_FILE", &trace_path)
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "shardc cargo build --workspace");

    let thin_target_dir = ws.path().join("target/shardc");
    let thin_target_debug_dir = thin_target_dir.join("debug");
    let unused_rlibs = find_crate_artifacts(&thin_target_debug_dir, "unused_lib", "rlib");
    assert_eq!(
        unused_rlibs.len(),
        1,
        "expected exactly one unused_lib .rlib under {}, found {unused_rlibs:?}",
        thin_target_debug_dir.display()
    );
    let unused_rlib = &unused_rlibs[0];
    assert_is_stub(unused_rlib);

    let total_jobs_failed: u64 = coord
        .state
        .usage
        .snapshot_all_totals()
        .values()
        .map(|c| c.jobs_failed)
        .sum();
    assert_eq!(
        total_jobs_failed, 0,
        "build.rs capability probe must not increment coordinator jobs_failed"
    );

    let recs = parse_trace_jsonl(&trace_path);
    let probe_recs: Vec<&TraceRecord> = recs
        .iter()
        .filter(|r| r.crate_name.as_deref() == Some("probe"))
        .collect();
    assert!(
        !probe_recs.is_empty(),
        "expected local fast_probe trace record for build.rs capability probe: {recs:?}"
    );
    for r in &probe_recs {
        assert_eq!(
            r.outcome, "local_only",
            "build.rs capability probe must stay local_only: {r:?}"
        );
        assert_eq!(
            r.fallback_reason.as_deref(),
            Some("fast_probe"),
            "build.rs capability probe must record fast_probe reason: {r:?}"
        );
        assert_eq!(
            r.remote_exec_ms, 0,
            "build.rs capability probe must not execute remotely: {r:?}"
        );
    }
    assert!(
        !recs
            .iter()
            .any(|r| r.outcome == "error" || r.outcome == "local_fallback"),
        "expected no error/local_fallback trace records: {recs:?}"
    );
    assert!(
        !recs
            .iter()
            .any(|r| r.crate_name.as_deref() != Some("probe") && r.exit_code != 0),
        "expected no non-probe failing trace records: {recs:?}"
    );

    // 5. MAJOR-2A: `cargo clippy --fix` / `cargo fix` isolates from target/shardc, then
    //    `--target-dir <thin_target_dir> --workspace` silently pre-hydrates existing stubs.
    if has_clippy {
        let clippy_fix_out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_arg,
                    "cargo",
                    "clippy",
                    "--fix",
                    "--allow-no-vcs",
                    "--allow-dirty",
                    "--allow-staged",
                    "--bin",
                    "app",
                ],
            )
            .output()
            .await
            .unwrap();
        assert_output_ok(
            &clippy_fix_out,
            "shardc cargo clippy --fix --allow-no-vcs --allow-dirty --allow-staged --bin app",
        );
        assert_is_stub(unused_rlib);
    }

    let fix_out = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "fix",
                "--allow-no-vcs",
                "--allow-dirty",
                "--allow-staged",
                "--bin",
                "app",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &fix_out,
        "shardc cargo fix --allow-no-vcs --allow-dirty --allow-staged --bin app",
    );
    assert_is_stub(unused_rlib);

    let thin_target_arg = thin_target_dir.to_str().unwrap();
    let explicit_fix_args: Vec<&str> = if has_clippy {
        vec![
            "--config",
            cfg_arg,
            "cargo",
            "clippy",
            "--fix",
            "--target-dir",
            thin_target_arg,
            "--allow-no-vcs",
            "--allow-dirty",
            "--allow-staged",
            "--workspace",
        ]
    } else {
        vec![
            "--config",
            cfg_arg,
            "cargo",
            "fix",
            "--target-dir",
            thin_target_arg,
            "--allow-no-vcs",
            "--allow-dirty",
            "--allow-staged",
            "--workspace",
        ]
    };
    let explicit_fix_out = env
        .shardc_command(ws.path(), &explicit_fix_args)
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &explicit_fix_out,
        "explicit --target-dir shardc fix --workspace",
    );
    assert_is_real_artifact(unused_rlib);

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
