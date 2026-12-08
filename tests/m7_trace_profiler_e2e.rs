use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use many_rusts::client::daemon::{DaemonClient, DaemonRequest};
use many_rusts::client::trace::TraceRecord;
use many_rusts::config::Config;
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES};
use many_rusts::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

const MANY_RUSTS_BIN: &str = env!("CARGO_BIN_EXE_many-rusts");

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
    "MANY_RUSTS_DISABLE",
    "MANY_RUSTS_NO_CACHE",
    "MANY_RUSTS_CONFIG",
    "MANY_RUSTS_WRAPPER_MODE",
    "MANY_RUSTS_COLOCATED_WORKER",
    "MANY_RUSTS_MAX_LOCAL_JOBS",
    "MANY_RUSTS_MAX_CARGO_JOBS",
    "MANY_RUSTS_MAX_SOURCE_BYTES",
    "MANY_RUSTS_HEDGE_DELAY_MS",
    "MANY_RUSTS_COORDINATOR",
    "MANY_RUSTS_COORDINATOR_QUEUE_WAIT_MS",
    "MANY_RUSTS_WORKER_MAX_JOBS",
    "MANY_RUSTS_WORKER_AUTO_INSTALL",
    "MANY_RUSTS_WORKER_ID",
    "MANY_RUSTS_DATA_DIR",
    "MANY_RUSTS_DAEMON_SOCKET",
    "MANY_RUSTS_BWOB",
    "MANY_RUSTS_TRACE_FILE",
    "RUSTDOC",
    "MANY_RUSTS_REAL_RUSTDOC",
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

    fn many_rusts_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(MANY_RUSTS_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("MANY_RUSTS_DATA_DIR", &self.client_data_dir)
            .env("MANY_RUSTS_DAEMON_SOCKET", &self.daemon_socket)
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
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7_trace_workspace_cold_bwob_and_warm_ac_emits_valid_jsonl() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-trace-1"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"traced_lib\", \"traced_bin\"]\n",
    );
    write_file(
        &ws.path().join("traced_lib/Cargo.toml"),
        "[package]\nname = \"traced_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("traced_lib/build.rs"),
        "fn main() {\n    println!(\"cargo:rustc-env=TRACED_BUILD_NUM=42\");\n}\n",
    );
    write_file(
        &ws.path().join("traced_lib/src/lib.rs"),
        "pub fn traced_val() -> &'static str {\n    env!(\"TRACED_BUILD_NUM\")\n}\n",
    );
    write_file(
        &ws.path().join("traced_bin/Cargo.toml"),
        "[package]\nname = \"traced_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ntraced_lib = { path = \"../traced_lib\" }\n",
    );
    write_file(
        &ws.path().join("traced_bin/src/main.rs"),
        "fn main() {\n    println!(\"trace-ok:{}\", traced_lib::traced_val());\n}\n",
    );

    let cfg_path = ws.path().join("many-rusts.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Cold build with relative MANY_RUSTS_TRACE_FILE=traces/build.jsonl and BwoB enabled.
    let cold_out = env
        .many_rusts_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("MANY_RUSTS_TRACE_FILE", "traces/build.jsonl")
        .env("MANY_RUSTS_BWOB", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&cold_out, "cold workspace build");

    let trace_path = ws.path().join("traces/build.jsonl");
    assert!(
        trace_path.is_file(),
        "expected normalized trace file at {}",
        trace_path.display()
    );
    let cold_records = parse_trace_jsonl(&trace_path);
    assert!(
        !cold_records.is_empty(),
        "expected non-empty cold trace records"
    );

    let cold_build_script = cold_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("build_script_build"))
        .expect("expected build_script_build trace record in cold build");
    assert_eq!(cold_build_script.outcome, "local_only");
    assert!(cold_build_script.is_build_script);
    assert_eq!(
        cold_build_script.fallback_reason.as_deref(),
        Some("build script")
    );
    assert_eq!(cold_build_script.exit_code, 0);

    let cold_lib = cold_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("traced_lib"))
        .expect("expected traced_lib trace record in cold build");
    assert_eq!(cold_lib.outcome, "remote_miss");
    assert!(!cold_lib.from_action_cache);
    assert!(cold_lib.input_files > 0);
    assert!(cold_lib.bytes_uploaded > 0);
    assert!(cold_lib.bwob_bytes_avoided > 0);
    assert_eq!(cold_lib.exit_code, 0);

    let cold_count = cold_records.len();

    // 2. Plain cargo clean (without MANY_RUSTS_TRACE_FILE set), removing target/ including target/bwob.
    let mut clean_cmd = Command::new("cargo");
    clean_cmd.current_dir(ws.path()).arg("clean");
    for key in SANITIZED_ENV_VARS {
        clean_cmd.env_remove(key);
    }
    clean_cmd.env("CARGO_HOME", &env.cargo_home);
    if env.pin_stable_toolchain {
        clean_cmd.env("RUSTUP_TOOLCHAIN", "stable");
    }
    let clean_out = clean_cmd.output().await.unwrap();
    assert_output_ok(&clean_out, "plain cargo clean");
    assert!(!ws.path().join("target").exists());

    // 3. Warm rebuild appending to the same relative MANY_RUSTS_TRACE_FILE.
    let warm_out = env
        .many_rusts_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("MANY_RUSTS_TRACE_FILE", "traces/build.jsonl")
        .env("MANY_RUSTS_BWOB", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&warm_out, "warm workspace rebuild");

    let all_records = parse_trace_jsonl(&trace_path);
    assert!(
        all_records.len() > cold_count,
        "expected warm rebuild to append records (before={cold_count}, after={})",
        all_records.len()
    );
    let warm_records = &all_records[cold_count..];
    let warm_lib = warm_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("traced_lib"))
        .expect("expected traced_lib trace record in warm rebuild");
    assert_eq!(warm_lib.outcome, "remote_hit");
    assert!(warm_lib.from_action_cache);
    assert!(warm_lib.bwob_bytes_avoided > 0);
    assert_eq!(warm_lib.exit_code, 0);

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7_trace_forced_fallback_and_unset_zero_file() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-trace-2"), 1);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"tiny_fb_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        "pub fn hello_fallback() -> i32 { 12345 }\n",
    );

    let cfg_path = ws.path().join("many-rusts.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncgu_sharding = false\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Force input_collection_failed fallback with MANY_RUSTS_MAX_SOURCE_BYTES=1.
    let fb_out = env
        .many_rusts_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("MANY_RUSTS_TRACE_FILE", "traces/fallback.jsonl")
        .env("MANY_RUSTS_MAX_SOURCE_BYTES", "1")
        .env("MANY_RUSTS_BWOB", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&fb_out, "forced fallback build");

    let fb_trace = ws.path().join("traces/fallback.jsonl");
    assert!(
        fb_trace.is_file(),
        "expected fallback trace file at {}",
        fb_trace.display()
    );
    let fb_records = parse_trace_jsonl(&fb_trace);
    let lib_rec = fb_records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("tiny_fb_lib"))
        .expect("expected tiny_fb_lib record");
    assert_eq!(lib_rec.outcome, "local_fallback");
    assert_eq!(
        lib_rec.fallback_reason.as_deref(),
        Some("input_collection_failed")
    );
    assert_eq!(lib_rec.exit_code, 0);

    // 2. Clean and rebuild with MANY_RUSTS_TRACE_FILE unset: verify zero trace files created.
    fs::remove_dir_all(ws.path().join("target")).unwrap();
    fs::remove_dir_all(ws.path().join("traces")).unwrap();

    let unset_out = env
        .many_rusts_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("MANY_RUSTS_BWOB", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&unset_out, "unset trace_file build");
    assert!(
        !ws.path().join("traces").exists(),
        "expected no traces directory when MANY_RUSTS_TRACE_FILE is unset"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
