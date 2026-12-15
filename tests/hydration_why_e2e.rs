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
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, WorkerSummary};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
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

fn create_workspace_fixture(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/lib-used",
    "crates/lib-unused",
    "crates/env-test",
]
resolver = "2"
"#,
    );

    write_file(
        &ws.join("crates/lib-used/Cargo.toml"),
        r#"[package]
name = "lib-used"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/lib-used/src/lib.rs"),
        r#"pub fn used_value() -> &'static str {
    "used-ok"
}
"#,
    );

    write_file(
        &ws.join("crates/lib-unused/Cargo.toml"),
        r#"[package]
name = "lib-unused"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/lib-unused/src/lib.rs"),
        r#"pub fn unused_value() -> &'static str {
    "unused-ok"
}
"#,
    );

    write_file(
        &ws.join("crates/env-test/Cargo.toml"),
        r#"[package]
name = "env-test"
version = "0.1.0"
edition = "2021"

[dependencies]
lib-used = { path = "../lib-used" }
"#,
    );
    write_file(
        &ws.join("crates/env-test/src/lib.rs"),
        r#"#[test]
fn env_test_passes() {
    assert_eq!(lib_used::used_value(), "used-ok");
    let dir = env!("CARGO_MANIFEST_DIR");
    assert!(std::path::Path::new(dir).join("Cargo.toml").is_file());
}
"#,
    );
}

fn find_rlib_stub_with_prefix(deps_dir: &Path, prefix: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(deps_dir).ok()?;
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(prefix)
            && name.ends_with(".rlib")
            && fs::metadata(&path).is_ok_and(|m| m.len() == STUB_FILE_LEN as u64)
            && read_stub_file(&path).ok().flatten().is_some()
        {
            return Some(path);
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hydration_why_records_reasons_prints_summary_and_is_read_only() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-hydration-why");
    coord.wait_for_worker_ready("w-hydration-why").await;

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

    // 1. Build `lib-unused` remotely with thin ./target so an MRSTUB01 stub exists in target/debug/deps.
    let mut build_unused = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--thin-target",
            "cargo",
            "build",
            "--lib",
            "-p",
            "lib-unused",
        ],
    );
    build_unused.env("CARGO_TARGET_DIR", &target_dir);
    let unused_out = build_unused.output().await.unwrap();
    assert_output_ok(&unused_out, "shardc --thin-target cargo build --lib -p lib-unused");

    let deps_dir = target_dir.join("debug/deps");
    let unused_stub_path = find_rlib_stub_with_prefix(&deps_dir, "liblib_unused")
        .unwrap_or_else(|| panic!("expected MRSTUB01 .rlib stub for lib-unused in {}", deps_dir.display()));
    assert_eq!(
        fs::metadata(&unused_stub_path).unwrap().len(),
        STUB_FILE_LEN as u64
    );

    // 2. Run `cargo test -p env-test` with SHARDC_SUMMARY=1.
    // `env-test` uses env!("CARGO_MANIFEST_DIR") so it compiles locally and hydrates `lib-used`.
    let mut test_cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--thin-target",
            "cargo",
            "test",
            "-p",
            "env-test",
        ],
    );
    test_cmd
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_SUMMARY", "1");
    let test_out = test_cmd.output().await.unwrap();
    assert_output_ok(&test_out, "shardc --thin-target cargo test -p env-test");

    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("env_test_passes ... ok"),
        "expected env_test_passes to pass, stdout:\n{test_stdout}"
    );

    let test_stderr = String::from_utf8_lossy(&test_out.stderr);
    assert!(
        test_stderr.contains("shardc: hydrated "),
        "expected 1-line summary in stderr, got:\n{test_stderr}"
    );
    assert!(
        test_stderr.contains("test uses env!(\"CARGO_MANIFEST_DIR\")"),
        "expected reason in stderr summary, got:\n{test_stderr}"
    );
    assert!(
        test_stderr.contains("shardc hydrate --why"),
        "expected hydrate --why hint in stderr summary, got:\n{test_stderr}"
    );

    let log_path = target_dir.join(HYDRATION_LOG_FILENAME);
    assert!(
        log_path.is_file(),
        "expected hydration log at {}",
        log_path.display()
    );

    // 3. Shut down daemon, worker, and coordinator completely before running `--why`,
    // proving `--why` is strictly read-only and works offline without touching Coordinator CAS.
    env.shutdown_daemon().await;
    worker.shutdown().await;
    drop(coord);

    let target_arg = target_dir.to_str().unwrap();
    let mut why_json_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "hydrate", "--why", "--json", target_arg],
    );
    let why_json_out = why_json_cmd.output().await.unwrap();
    assert_output_ok(&why_json_out, "shardc hydrate --why --json");

    let report: serde_json::Value = serde_json::from_slice(&why_json_out.stdout)
        .unwrap_or_else(|e| {
            panic!(
                "expected valid JSON from `shardc hydrate --why --json`: {e}\nstdout: {}",
                String::from_utf8_lossy(&why_json_out.stdout)
            )
        });
    assert!(
        report["total_hydrated_count"].as_u64().unwrap_or(0) >= 1,
        "expected total_hydrated_count >= 1, got {report:?}"
    );
    assert!(
        report["total_hydrated_bytes"].as_u64().unwrap_or(0) > 0,
        "expected total_hydrated_bytes > 0, got {report:?}"
    );
    let entries = report["entries"].as_array().expect("entries array");
    assert!(
        entries.iter().any(|e| {
            e["crate_name"].as_str() == Some("env_test")
                && e["crate_kind"].as_str() == Some("test")
                && e["reason"].as_str() == Some("test uses env!(\"CARGO_MANIFEST_DIR\")")
                && e["hydrated_count"].as_u64().unwrap_or(0) >= 1
                && e["hydrated_bytes"].as_u64().unwrap_or(0) > 0
        }),
        "expected env_test hydration entry, got {entries:?}"
    );

    // `lib-unused` stub MUST remain an unhydrated 108-byte MRSTUB01 stub!
    assert_eq!(
        fs::metadata(&unused_stub_path).unwrap().len(),
        STUB_FILE_LEN as u64,
        "expected lib-unused stub to remain 108 bytes"
    );
    assert!(
        read_stub_file(&unused_stub_path).unwrap().is_some(),
        "expected lib-unused to remain an MRSTUB01 stub after `hydrate --why`"
    );

    // 4. Human-readable `shardc hydrate --why <target_dir>`.
    let mut why_text_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "hydrate", "--why", target_arg],
    );
    let why_text_out = why_text_cmd.output().await.unwrap();
    assert_output_ok(&why_text_out, "shardc hydrate --why");
    let why_text = String::from_utf8_lossy(&why_text_out.stdout);
    assert!(
        why_text.contains("Hydrated "),
        "expected 'Hydrated ' in human report, got:\n{why_text}"
    );
    assert!(
        why_text.contains("test uses env!(\"CARGO_MANIFEST_DIR\")"),
        "expected reason in human report, got:\n{why_text}"
    );
}
