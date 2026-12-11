#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::hydrate::HYDRATION_LOG_FILENAME;
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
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
    "SHARDC_BWOB",
    "SHARDC_BWOB_LOCAL_OVERFLOW",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_HYDRATION_RUN_ID",
    "SHARDC_SUMMARY",
    "RUSTDOC",
    "SHARDC_REAL_RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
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

    async fn wait_for_linux_ns_worker_ready(&mut self, worker_id: &str) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.supports_tree_bundles
                && w.toolchains
                    .iter()
                    .any(|tc| tc.supports_sysroot_lld_linking)
            {
                assert!(
                    w.supports_manifest_dir_mount,
                    "expected linux-ns worker {worker_id} to advertise supports_manifest_dir_mount=true, got {w:?}"
                );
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
    fn spawn_linux_ns(coord_url: &str, worker_id: &str) -> Self {
        let owned = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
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

fn write_client_config(scratch: &Path, coord_url: &str) -> PathBuf {
    let cfg_path = scratch.join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\ncolocated_worker = true\nbwob = true\nspeculative_hedge_delay_ms = 0\n"
        ),
    );
    cfg_path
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

fn find_trace_record<'a>(
    recs: &'a [TraceRecord],
    crate_name: &str,
    crate_type: &str,
) -> &'a TraceRecord {
    recs.iter()
        .find(|r| {
            r.crate_name.as_deref() == Some(crate_name)
                && r.crate_type.as_deref() == Some(crate_type)
        })
        .unwrap_or_else(|| {
            panic!("expected trace record for {crate_name} ({crate_type}), got {recs:?}")
        })
}

fn create_test1_workspace(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/test-helper",
    "crates/app-crate",
    "crates/expect-crate",
]
resolver = "2"
"#,
    );

    // 1. test-helper (.rlib)
    write_file(
        &ws.join("crates/test-helper/Cargo.toml"),
        r#"[package]
name = "test-helper"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(&ws.join("crates/test-helper/fixture.txt"), "hello-from-mount");
    write_file(
        &ws.join("crates/test-helper/src/lib.rs"),
        r#"use std::path::{Path, PathBuf};

pub fn project_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

pub fn embedded() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixture.txt"))
}
"#,
    );

    // 2. app-crate (--test depending on test-helper)
    write_file(
        &ws.join("crates/app-crate/Cargo.toml"),
        r#"[package]
name = "app-crate"
version = "0.1.0"
edition = "2021"

[dependencies]
test-helper = { path = "../test-helper" }
"#,
    );
    write_file(
        &ws.join("crates/app-crate/src/lib.rs"),
        r#"#[test]
fn app_and_helper_manifest_dir_work_remotely() {
    let expected_ws = std::path::PathBuf::from(
        std::env::var("EXPECTED_WORKSPACE_ROOT").unwrap(),
    );
    let expected_dir = std::env::var("EXPECTED_APP_MANIFEST_DIR").unwrap();
    let expected_path = std::env::var("EXPECTED_APP_MANIFEST_PATH").unwrap();

    assert_eq!(test_helper::project_root(), expected_ws);
    assert_eq!(test_helper::embedded(), "hello-from-mount");
    assert_eq!(env!("CARGO_MANIFEST_DIR"), expected_dir);
    assert_eq!(env!("CARGO_MANIFEST_PATH"), expected_path);
}
"#,
    );

    // 3. expect-crate (--test verifying file!() stays workspace-relative alongside env!("CARGO_MANIFEST_DIR"))
    write_file(
        &ws.join("crates/expect-crate/Cargo.toml"),
        r#"[package]
name = "expect-crate"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/expect-crate/src/lib.rs"),
        r#"#[test]
fn file_macro_stays_workspace_relative_with_manifest_dir() {
    let expected_dir = std::env::var("EXPECTED_EXPECT_MANIFEST_DIR").unwrap();
    assert_eq!(env!("CARGO_MANIFEST_DIR"), expected_dir);
    assert_eq!(file!(), "crates/expect-crate/src/lib.rs");
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ns_workspace_rlib_and_test_manifest_dir_compile_remotely_with_zero_hydration() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-rmdm-1");
    coord.wait_for_linux_ns_worker_ready("w-rmdm-1").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();
    create_test1_workspace(ws.path());

    let cfg_path = write_client_config(scratch.path(), &coord.coord_url);
    let cfg_arg = cfg_path.to_str().unwrap();

    let expected_app_dir = ws.path().join("crates/app-crate");
    let expected_app_path = expected_app_dir.join("Cargo.toml");
    let expected_expect_dir = ws.path().join("crates/expect-crate");

    // Cold run against empty target_dir_1.
    let target_1 = scratch.path().join("target_1");
    let trace_1 = scratch.path().join("traces/run1.jsonl");
    let mut cmd_1 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--bwob",
            "cargo",
            "test",
            "--lib",
            "--tests",
        ],
    );
    cmd_1
        .env("CARGO_TARGET_DIR", &target_1)
        .env("SHARDC_TRACE_FILE", &trace_1)
        .env("EXPECTED_WORKSPACE_ROOT", ws.path())
        .env("EXPECTED_APP_MANIFEST_DIR", &expected_app_dir)
        .env("EXPECTED_APP_MANIFEST_PATH", &expected_app_path)
        .env("EXPECTED_EXPECT_MANIFEST_DIR", &expected_expect_dir);
    let out_1 = cmd_1.output().await.unwrap();
    assert_output_ok(&out_1, "run 1: shardc --bwob cargo test --lib --tests");

    let stdout_1 = String::from_utf8_lossy(&out_1.stdout);
    assert!(
        stdout_1.contains("app_and_helper_manifest_dir_work_remotely ... ok"),
        "expected app_and_helper_manifest_dir_work_remotely to pass, stdout:\n{stdout_1}"
    );
    assert!(
        stdout_1.contains("file_macro_stays_workspace_relative_with_manifest_dir ... ok"),
        "expected file_macro_stays_workspace_relative_with_manifest_dir to pass, stdout:\n{stdout_1}"
    );

    let recs_1 = parse_trace_jsonl(&trace_1);
    let helper_rec_1 = find_trace_record(&recs_1, "test_helper", "lib");
    assert!(
        matches!(helper_rec_1.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected test_helper (.rlib) to compile remotely, got {helper_rec_1:?}"
    );
    let app_rec_1 = find_trace_record(&recs_1, "app_crate", "test");
    assert!(
        matches!(app_rec_1.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected app_crate (--test) to compile remotely, got {app_rec_1:?}"
    );
    let expect_rec_1 = find_trace_record(&recs_1, "expect_crate", "test");
    assert!(
        matches!(expect_rec_1.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected expect_crate (--test) to compile remotely, got {expect_rec_1:?}"
    );
    assert!(
        !target_1.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero stub hydrations on run 1, found {}",
        target_1.join(HYDRATION_LOG_FILENAME).display()
    );

    // Clean run against fresh target_dir_2 and warm Action Cache.
    let target_2 = scratch.path().join("target_2");
    let trace_2 = scratch.path().join("traces/run2.jsonl");
    let mut cmd_2 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--bwob",
            "cargo",
            "test",
            "--lib",
            "--tests",
        ],
    );
    cmd_2
        .env("CARGO_TARGET_DIR", &target_2)
        .env("SHARDC_TRACE_FILE", &trace_2)
        .env("EXPECTED_WORKSPACE_ROOT", ws.path())
        .env("EXPECTED_APP_MANIFEST_DIR", &expected_app_dir)
        .env("EXPECTED_APP_MANIFEST_PATH", &expected_app_path)
        .env("EXPECTED_EXPECT_MANIFEST_DIR", &expected_expect_dir);
    let out_2 = cmd_2.output().await.unwrap();
    assert_output_ok(&out_2, "run 2: shardc --bwob cargo test --lib --tests");

    let stdout_2 = String::from_utf8_lossy(&out_2.stdout);
    assert!(
        stdout_2.contains("app_and_helper_manifest_dir_work_remotely ... ok"),
        "expected app_and_helper_manifest_dir_work_remotely to pass on run 2, stdout:\n{stdout_2}"
    );
    assert!(
        stdout_2.contains("file_macro_stays_workspace_relative_with_manifest_dir ... ok"),
        "expected file_macro_stays_workspace_relative_with_manifest_dir to pass on run 2, stdout:\n{stdout_2}"
    );

    let recs_2 = parse_trace_jsonl(&trace_2);
    assert_eq!(
        find_trace_record(&recs_2, "test_helper", "lib").outcome,
        "remote_hit"
    );
    assert_eq!(
        find_trace_record(&recs_2, "app_crate", "test").outcome,
        "remote_hit"
    );
    assert_eq!(
        find_trace_record(&recs_2, "expect_crate", "test").outcome,
        "remote_hit"
    );
    assert!(
        !target_2.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero stub hydrations on run 2, found {}",
        target_2.join(HYDRATION_LOG_FILENAME).display()
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ns_macro_hidden_manifest_dir_retries_remotely_and_learns_for_next_build() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-rmdm-2");
    coord.wait_for_linux_ns_worker_ready("w-rmdm-2").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/path-macro",
    "crates/macro-consumer",
]
resolver = "2"
"#,
    );
    write_file(
        &ws.path().join("crates/path-macro/Cargo.toml"),
        r#"[package]
name = "path-macro"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("crates/path-macro/src/lib.rs"),
        r#"#[macro_export]
macro_rules! my_dir {
    () => {
        env!("CARGO_MANIFEST_DIR")
    };
}
"#,
    );
    write_file(
        &ws.path().join("crates/macro-consumer/Cargo.toml"),
        r#"[package]
name = "macro-consumer"
version = "0.1.0"
edition = "2021"

[dependencies]
path-macro = { path = "../path-macro" }
"#,
    );
    let consumer_lib_rs = ws.path().join("crates/macro-consumer/src/lib.rs");
    write_file(
        &consumer_lib_rs,
        r#"#[test]
fn macro_hidden_manifest_dir_runs_remotely() {
    let dir = path_macro::my_dir!();
    let expected = std::env::var("EXPECTED_MACRO_CONSUMER_DIR").unwrap();
    assert_eq!(dir, expected);
}
"#,
    );

    let cfg_path = write_client_config(scratch.path(), &coord.coord_url);
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let expected_consumer_dir = ws.path().join("crates/macro-consumer");

    // Build 1: macro-consumer has no literal CARGO_MANIFEST_DIR in its source, so it pays
    // one reactive remote retry and persists CARGO_MANIFEST_DIR into daemon learned_keys.
    let trace_1 = scratch.path().join("traces/build1.jsonl");
    let mut cmd_1 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--bwob",
            "cargo",
            "test",
            "--lib",
            "--tests",
        ],
    );
    cmd_1
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_1)
        .env("EXPECTED_MACRO_CONSUMER_DIR", &expected_consumer_dir);
    let out_1 = cmd_1.output().await.unwrap();
    assert_output_ok(&out_1, "build 1: shardc --bwob cargo test --lib --tests");

    let stdout_1 = String::from_utf8_lossy(&out_1.stdout);
    assert!(
        stdout_1.contains("macro_hidden_manifest_dir_runs_remotely ... ok"),
        "expected macro_hidden_manifest_dir_runs_remotely to pass on build 1, stdout:\n{stdout_1}"
    );

    let recs_1 = parse_trace_jsonl(&trace_1);
    let consumer_rec_1 = find_trace_record(&recs_1, "macro_consumer", "test");
    assert_eq!(
        consumer_rec_1.outcome, "remote_miss",
        "expected macro_consumer to complete remotely via reactive retry, got {consumer_rec_1:?}"
    );
    assert!(
        !target_dir.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero stub hydrations on build 1, found {}",
        target_dir.join(HYDRATION_LOG_FILENAME).display()
    );

    let entries_after_build1 = coord.status().await.action_cache_entries;

    // Modify macro-consumer/src/lib.rs so Cargo recompiles only macro-consumer and AC misses.
    let mut updated_src = fs::read_to_string(&consumer_lib_rs).unwrap();
    updated_src.push_str("\n// comment to trigger macro-consumer rebuild\n");
    fs::write(&consumer_lib_rs, updated_src).unwrap();

    // Build 2 against the same running daemon: learned_keys must bypass the canonical attempt
    // and insert exactly 1 new Action Cache entry.
    let trace_2 = scratch.path().join("traces/build2.jsonl");
    let mut cmd_2 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--bwob",
            "cargo",
            "test",
            "-p",
            "macro-consumer",
            "--lib",
        ],
    );
    cmd_2
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_2)
        .env("EXPECTED_MACRO_CONSUMER_DIR", &expected_consumer_dir);
    let out_2 = cmd_2.output().await.unwrap();
    assert_output_ok(&out_2, "build 2: shardc --bwob cargo test -p macro-consumer --lib");

    let stdout_2 = String::from_utf8_lossy(&out_2.stdout);
    assert!(
        stdout_2.contains("macro_hidden_manifest_dir_runs_remotely ... ok"),
        "expected macro_hidden_manifest_dir_runs_remotely to pass on build 2, stdout:\n{stdout_2}"
    );

    let recs_2 = parse_trace_jsonl(&trace_2);
    let consumer_rec_2 = find_trace_record(&recs_2, "macro_consumer", "test");
    assert_eq!(
        consumer_rec_2.outcome, "remote_miss",
        "expected macro_consumer to complete remotely on build 2, got {consumer_rec_2:?}"
    );
    assert!(
        !target_dir.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero stub hydrations on build 2, found {}",
        target_dir.join(HYDRATION_LOG_FILENAME).display()
    );

    let entries_after_build2 = coord.status().await.action_cache_entries;
    assert_eq!(
        entries_after_build2 - entries_after_build1,
        1,
        "expected Build 2 to insert exactly 1 AC entry using learned_keys (build1={entries_after_build1}, build2={entries_after_build2})"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_ns_parent_dir_escape_include_str_falls_back_locally_and_passes() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-rmdm-3");
    coord.wait_for_linux_ns_worker_ready("w-rmdm-3").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = ["crates/escape-crate"]
resolver = "2"
"#,
    );
    write_file(&ws.path().join("shared.txt"), "shared-outside-manifest\n");
    write_file(
        &ws.path().join("crates/escape-crate/Cargo.toml"),
        r#"[package]
name = "escape-crate"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("crates/escape-crate/src/lib.rs"),
        r#"#[test]
fn parent_dir_escape_include_str_works() {
    let s = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../shared.txt"));
    assert_eq!(s, "shared-outside-manifest\n");
}
"#,
    );

    let cfg_path = write_client_config(scratch.path(), &coord.coord_url);
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let trace_file = scratch.path().join("traces/escape.jsonl");

    let mut cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--bwob",
            "cargo",
            "test",
            "--lib",
            "--tests",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shardc --bwob cargo test --lib --tests (escape-crate)");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("parent_dir_escape_include_str_works ... ok"),
        "expected parent_dir_escape_include_str_works to pass, stdout:\n{stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let escape_rec = find_trace_record(&recs, "escape_crate", "test");
    assert_eq!(escape_rec.outcome, "local_fallback", "got {escape_rec:?}");
    assert_eq!(
        escape_rec.fallback_reason.as_deref(),
        Some("compile_error_local_fallback"),
        "got {escape_rec:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
