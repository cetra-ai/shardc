#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, WorkerSummary};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};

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
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_DIRECT_FETCH",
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

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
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
        let dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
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
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _owned_dir: dir,
            coord_url,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_ready(&mut self, worker_id: &str) -> WorkerSummary {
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
                "timed out waiting for worker {worker_id} readiness; last status: {st:?}"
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
    fn spawn_non_ns(coord_url: &str, worker_id: &str) -> Self {
        let owned = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = "none".to_string();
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
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    fn new() -> Self {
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

fn assert_output_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed (status={}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<TraceRecord>(l)
                .unwrap_or_else(|e| panic!("failed to parse trace line {l:?}: {e}"))
        })
        .collect()
}

fn create_workspace_fixture(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/direct-env-test",
    "crates/snap-macro",
    "crates/macro-env-test",
    "crates/inc-lib",
]
resolver = "2"
"#,
    );

    // 1. direct-env-test
    write_file(
        &ws.join("crates/direct-env-test/Cargo.toml"),
        r#"[package]
name = "direct-env-test"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/direct-env-test/src/lib.rs"),
        r#"#[test]
fn direct_manifest_dir_is_local() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let expected = std::env::var("EXPECTED_LOCAL_MANIFEST_DIR").unwrap();
    assert_eq!(dir, expected);
    assert!(std::path::Path::new(dir).join("Cargo.toml").is_file());
}
"#,
    );

    // 2. snap-macro
    write_file(
        &ws.join("crates/snap-macro/Cargo.toml"),
        r#"[package]
name = "snap-macro"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/snap-macro/src/lib.rs"),
        r#"#[macro_export]
macro_rules! snap_manifest_dir {
    () => {
        env!("CARGO_MANIFEST_DIR")
    };
}
"#,
    );

    // 3. macro-env-test (never mentions CARGO_MANIFEST_DIR in its own source!)
    write_file(
        &ws.join("crates/macro-env-test/Cargo.toml"),
        r#"[package]
name = "macro-env-test"
version = "0.1.0"
edition = "2021"

[dependencies]
snap-macro = { path = "../snap-macro" }
"#,
    );
    write_file(
        &ws.join("crates/macro-env-test/src/lib.rs"),
        r#"#[test]
fn macro_manifest_dir_is_local() {
    let dir = snap_macro::snap_manifest_dir!();
    let expected = std::env::var("EXPECTED_LOCAL_MANIFEST_DIR").unwrap();
    assert_eq!(dir, expected);
    assert!(std::path::Path::new(dir).join("Cargo.toml").is_file());
}
"#,
    );

    // 4. inc-lib
    write_file(
        &ws.join("crates/inc-lib/Cargo.toml"),
        r#"[package]
name = "inc-lib"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(&ws.join("crates/inc-lib/data.txt"), "hello from inc-lib\n");
    write_file(
        &ws.join("crates/inc-lib/src/lib.rs"),
        r#"pub fn embedded() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"))
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_crate_with_direct_manifest_dir_falls_back_locally_and_passes() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-manifest-direct");
    coord.wait_for_worker_ready("w-manifest-direct").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();
    create_workspace_fixture(ws.path());

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = true\nthin_target = true\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let trace_file = scratch.path().join("traces/direct_env_test.jsonl");
    let expected_manifest_dir = ws.path().join("crates/direct-env-test");

    let mut cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "test", "-p", "direct-env-test"],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("EXPECTED_LOCAL_MANIFEST_DIR", &expected_manifest_dir);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shardc cargo test -p direct-env-test");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("direct_manifest_dir_is_local ... ok"),
        "expected direct_manifest_dir_is_local to pass, stdout:\n{stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let test_rec = recs
        .iter()
        .find(|r| {
            r.crate_name.as_deref() == Some("direct_env_test")
                && r.crate_type.as_deref() == Some("test")
        })
        .unwrap_or_else(|| panic!("expected test trace record for direct_env_test, got {recs:?}"));
    assert_eq!(test_rec.outcome, "local_only", "got {test_rec:?}");
    assert_eq!(
        test_rec.fallback_reason.as_deref(),
        Some("test_manifest_env_dep:CARGO_MANIFEST_DIR"),
        "got {test_rec:?}"
    );
    assert_eq!(test_rec.remote_exec_ms, 0, "got {test_rec:?}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_crate_with_macro_hidden_manifest_dir_falls_back_reactively_and_passes() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-manifest-macro");
    coord.wait_for_worker_ready("w-manifest-macro").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();
    create_workspace_fixture(ws.path());

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = true\nthin_target = true\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let trace_file = scratch.path().join("traces/macro_env_test.jsonl");
    let expected_manifest_dir = ws.path().join("crates/macro-env-test");

    let mut cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "test", "-p", "macro-env-test"],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("EXPECTED_LOCAL_MANIFEST_DIR", &expected_manifest_dir);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shardc cargo test -p macro-env-test");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("macro_manifest_dir_is_local ... ok"),
        "expected macro_manifest_dir_is_local to pass, stdout:\n{stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let snap_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("snap_macro"))
        .unwrap_or_else(|| panic!("expected snap_macro trace record, got {recs:?}"));
    assert!(
        matches!(snap_rec.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected snap_macro to compile remotely, got {snap_rec:?}"
    );

    let test_rec = recs
        .iter()
        .find(|r| {
            r.crate_name.as_deref() == Some("macro_env_test")
                && r.crate_type.as_deref() == Some("test")
        })
        .unwrap_or_else(|| panic!("expected test trace record for macro_env_test, got {recs:?}"));
    assert_eq!(test_rec.outcome, "local_fallback", "got {test_rec:?}");
    assert_eq!(
        test_rec.fallback_reason.as_deref(),
        Some("test_manifest_env_dep:CARGO_MANIFEST_DIR"),
        "got {test_rec:?}"
    );
    assert!(!test_rec.cgu_sharded, "got {test_rec:?}");

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lib_crate_with_include_str_manifest_dir_still_compiles_remotely() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-manifest-inc-lib");
    coord.wait_for_worker_ready("w-manifest-inc-lib").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();
    create_workspace_fixture(ws.path());

    let cfg_path = scratch.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ncolocated_worker = true\nthin_target = true\nspeculative_hedge_delay_ms = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let trace_file = scratch.path().join("traces/inc_lib.jsonl");

    let mut cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--lib", "-p", "inc-lib"],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shardc cargo build --lib -p inc-lib");

    let recs = parse_trace_jsonl(&trace_file);
    let lib_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("inc_lib"))
        .unwrap_or_else(|| panic!("expected inc_lib trace record, got {recs:?}"));
    assert!(
        matches!(lib_rec.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected inc_lib to compile remotely, got {lib_rec:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
