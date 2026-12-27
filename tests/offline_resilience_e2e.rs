use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES};
use shardc::stub::{STUB_FILE_LEN, StubMetadata, read_stub_file};
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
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
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_DISABLE_STUB_SWEEP",
    "SHARDC_DISABLE_STUB_RETRY",
    "SHARDC_DISABLE_OFFLINE_FALLBACK",
    "SHARDC_TEST_SKIP_STARTUP_OFFLINE_CHECK",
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

fn path_without_shardc_shims() -> std::ffi::OsString {
    let orig = std::env::var_os("PATH").unwrap_or_default();
    let kept: Vec<PathBuf> = std::env::split_paths(&orig)
        .filter(|dir| {
            let cargo = dir.join("cargo");
            if let Ok(target) = fs::read_link(&cargo)
                && target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "shardc")
            {
                return false;
            }
            !dir.ends_with(".shardc/shims")
        })
        .collect();
    std::env::join_paths(kept).unwrap_or(orig)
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
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("PATH", path_without_shardc_shims())
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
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

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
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

async fn run_binary_stdout(bin_path: &Path) -> String {
    let out = Command::new(bin_path)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin_path.display()));
    assert_output_ok(&out, &format!("running {}", bin_path.display()));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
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

fn write_stub_recovery_workspace(ws_root: &Path) {
    write_file(
        &ws_root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"lib_b\", \"app_bin\"]\n",
    );
    write_file(
        &ws_root.join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws_root.join("lib_a/src/lib.rs"),
        "pub fn seed() -> i32 { 13 }\n",
    );
    write_file(
        &ws_root.join("lib_b/Cargo.toml"),
        "[package]\nname = \"lib_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws_root.join("lib_b/src/lib.rs"),
        "pub fn combined() -> i32 { lib_a::seed() + 29 }\n",
    );
    write_file(
        &ws_root.join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_b = { path = \"../lib_b\" }\n",
    );
    write_file(
        &ws_root.join("app_bin/src/main.rs"),
        "fn main() { println!(\"recovered:{}\", lib_b::combined()); }\n",
    );
}

fn collect_lib_a_b_stub_digests(profile_dir: &Path) -> Vec<String> {
    let lib_a_rlibs = find_crate_artifacts(profile_dir, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(profile_dir, "lib_a", "rmeta");
    let lib_b_rlibs = find_crate_artifacts(profile_dir, "lib_b", "rlib");
    let lib_b_rmetas = find_crate_artifacts(profile_dir, "lib_b", "rmeta");
    assert!(
        !lib_a_rlibs.is_empty()
            && !lib_a_rmetas.is_empty()
            && !lib_b_rlibs.is_empty()
            && !lib_b_rmetas.is_empty(),
        "expected .rlib and .rmeta stubs for both lib_a and lib_b under {}",
        profile_dir.display()
    );
    lib_a_rlibs
        .iter()
        .chain(lib_a_rmetas.iter())
        .chain(lib_b_rlibs.iter())
        .chain(lib_b_rmetas.iter())
        .map(|p| assert_is_stub(p).digest)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_offline_startup_falls_back_to_local_target_and_preserves_thin_stubs() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-offline-b1"), 2);
    coord1.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into MRSTUB01 stubs on coord1");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let stub_digests_before = collect_lib_a_b_stub_digests(&thin_target_profile);

    // Go offline while keeping the client daemon alive.
    worker1.shutdown().await;
    coord1.shutdown().await;

    let out_offline_1 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_offline_1, "offline startup local fallback build of app_bin");
    let stderr_1 = String::from_utf8_lossy(&out_offline_1.stderr);
    assert!(
        stderr_1.contains("coordinator unreachable — building locally in ./target"),
        "expected startup-offline local fallback message in stderr:\n{stderr_1}"
    );

    let local_bin = ws.path().join("target/release/app_bin");
    assert_eq!(run_binary_stdout(&local_bin).await, "recovered:42");

    let stub_digests_after = collect_lib_a_b_stub_digests(&thin_target_profile);
    assert_eq!(
        stub_digests_after, stub_digests_before,
        "expected target/shardc/release thin stubs to remain intact after offline ./target build"
    );

    // Second invocation while still offline must hit the open circuit breaker immediately (no 5s wait).
    let started_2 = Instant::now();
    let out_offline_2 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .output()
        .await
        .unwrap();
    let elapsed_2 = started_2.elapsed();
    assert_output_ok(&out_offline_2, "second offline startup build with open circuit breaker");
    let stderr_2 = String::from_utf8_lossy(&out_offline_2.stderr);
    assert!(
        stderr_2.contains("coordinator unreachable — building locally in ./target"),
        "expected startup-offline local fallback message on second run:\n{stderr_2}"
    );
    assert!(
        elapsed_2 < Duration::from_secs(3),
        "expected second offline invocation to short-circuit via open circuit breaker (< 3s), took {elapsed_2:?}"
    );

    env.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_offline_startup_with_explicit_target_dir_cleans_stubs_and_builds_locally() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-offline-td"), 2);
    coord1.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());
    let custom_td = ws.path().join("custom_target");

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();
    let custom_td_arg = custom_td.to_str().unwrap();

    let out_b = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "--target-dir",
                custom_td_arg,
                "-p",
                "lib_b",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into explicit --target-dir stubs on coord1");

    let custom_profile = custom_td.join("release");
    let _ = collect_lib_a_b_stub_digests(&custom_profile);

    // Go offline while keeping the client daemon alive.
    worker1.shutdown().await;
    coord1.shutdown().await;

    let out_offline = env
        .shardc_command(
            ws.path(),
            &[
                "--config",
                cfg_arg,
                "cargo",
                "build",
                "--release",
                "--target-dir",
                custom_td_arg,
                "-p",
                "app_bin",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &out_offline,
        "offline startup with explicit --target-dir cleaning stubs and building locally",
    );
    let stderr = String::from_utf8_lossy(&out_offline.stderr);
    assert!(
        stderr.contains("removed") && stderr.contains("unhydratable stub(s)"),
        "expected unhydratable stub cleanup message in stderr:\n{stderr}"
    );

    let custom_bin = custom_profile.join("app_bin");
    assert_eq!(run_binary_stdout(&custom_bin).await, "recovered:42");

    env.shutdown_daemon().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_mid_build_disconnect_triggers_single_local_retry() {
    let mut coord1 = TestCoordinator::start().await;
    let worker1 = RealWorkerHandle::spawn(&coord1.coord_url, Some("w-offline-b2"), 2);
    coord1.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();
    write_stub_recovery_workspace(ws.path());

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!("[client]\ncoordinator_url = \"{}\"\n", coord1.coord_url),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let out_b = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "lib_b"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b, "build lib_b into MRSTUB01 stubs on coord1");

    let thin_target_profile = ws.path().join("target/shardc/release");
    let stub_digests_before = collect_lib_a_b_stub_digests(&thin_target_profile);

    // Go offline while keeping the client daemon alive.
    worker1.shutdown().await;
    coord1.shutdown().await;

    // Skip startup B1 check to deterministically simulate a mid-build disconnect when
    // Cargo starts in thin-target mode and hits unhydratable stubs during build.
    let out_b2 = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "build", "--release", "-p", "app_bin"],
        )
        .env("SHARDC_TEST_SKIP_STARTUP_OFFLINE_CHECK", "1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&out_b2, "mid-build disconnect 1-shot local retry for app_bin");
    let stderr = String::from_utf8_lossy(&out_b2.stderr);
    assert!(
        stderr.contains("coordinator unreachable during build; retrying locally in ./target..."),
        "expected mid-build disconnect retry message in stderr:\n{stderr}"
    );

    let local_bin = ws.path().join("target/release/app_bin");
    assert_eq!(run_binary_stdout(&local_bin).await, "recovered:42");

    let stub_digests_after = collect_lib_a_b_stub_digests(&thin_target_profile);
    assert_eq!(
        stub_digests_after, stub_digests_before,
        "expected target/shardc/release thin stubs to remain intact after B2 local retry"
    );

    env.shutdown_daemon().await;
}
