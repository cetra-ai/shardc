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
    "SHARDC_HYDRATE_CRATES",
    "SHARDC_REMOTE_RUSTDOC_TESTS",
    "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP",
    "SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES",
    "SHARDC_LOCAL_OVERLAY_HYDRATION",
    "SHARDC_REMOTE_CLIPPY",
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
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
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
        "{context} failed with status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3b_e2e_local_rustc_build_rs_doc_and_doctest_keep_target_stubs_and_clean_dep_info() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m3b-t1"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"build_dep\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn base_val() -> i32 { 19 }\n",
    );
    write_file(
        &ws.path().join("build_dep/Cargo.toml"),
        "[package]\nname = \"build_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build_dep/src/lib.rs"),
        "pub fn build_val() -> i32 { 23 }\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n\n[build-dependencies]\nbuild_dep = { path = \"../build_dep\" }\n",
    );
    write_file(
        &ws.path().join("app/build.rs"),
        "fn main() {\n    println!(\"cargo:rustc-env=APP_BUILD_VAL={}\", build_dep::build_val());\n}\n",
    );
    write_file(
        &ws.path().join("app/src/lib.rs"),
        r#"/// Computes the combined value from `lib_a` and `build_dep`.
///
/// ```
/// assert_eq!(app::combined(), 42);
/// ```
pub fn combined() -> i32 {
    lib_a::base_val() + env!("APP_BUILD_VAL").parse::<i32>().unwrap()
}
"#,
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() { println!(\"m3b-ok:{}\", app::combined()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nexclude_crates = [\"app\"]\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Build workspace: lib_a and build_dep compile remotely as stubs; app (build.rs + lib + bin)
    //    compiles locally via ephemeral overlay.
    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "m3b shardc cargo build");

    let thin_debug = ws.path().join("target/shardc/debug");
    let app_bin = thin_debug.join("app");
    assert!(app_bin.is_file(), "expected binary at {}", app_bin.display());
    assert_eq!(run_binary_stdout(&app_bin).await, "m3b-ok:42");

    // 2. Document and doctest locally: rustdoc consumes stubs via ephemeral overlay.
    let doc_out = env
        .shardc_command(
            ws.path(),
            &["--config", cfg_arg, "cargo", "doc", "--no-deps"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&doc_out, "m3b shardc cargo doc --no-deps");

    let doctest_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "test", "--doc"])
        .env("SHARDC_REMOTE_RUSTDOC_TESTS", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&doctest_out, "m3b shardc cargo test --doc");
    let doctest_stdout = String::from_utf8_lossy(&doctest_out.stdout);
    assert!(
        doctest_stdout.contains("1 passed"),
        "expected doctest '1 passed' in stdout:\n{doctest_stdout}"
    );

    // 3. Every .rlib and .rmeta of lib_a and build_dep in ./target/shardc/*/deps/ must remain a stub!
    let deps_dir = thin_debug.join("deps");
    let lib_a_rlibs = find_crate_artifacts(&deps_dir, "lib_a", "rlib");
    let lib_a_rmetas = find_crate_artifacts(&deps_dir, "lib_a", "rmeta");
    let build_dep_rlibs = find_crate_artifacts(&deps_dir, "build_dep", "rlib");
    let build_dep_rmetas = find_crate_artifacts(&deps_dir, "build_dep", "rmeta");
    assert!(
        !lib_a_rlibs.is_empty() && !build_dep_rlibs.is_empty(),
        "expected .rlib stubs for lib_a and build_dep in {}",
        deps_dir.display()
    );
    for p in lib_a_rlibs
        .iter()
        .chain(lib_a_rmetas.iter())
        .chain(build_dep_rlibs.iter())
        .chain(build_dep_rmetas.iter())
    {
        assert_is_stub(p);
    }

    // 4. Every .d file under ./target/shardc/ must contain zero occurrences of "overlays-".
    let target_shardc = ws.path().join("target/shardc");
    let mut d_file_count = 0usize;
    for entry in WalkDir::new(&target_shardc)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.path().extension().is_some_and(|e| e == "d")
        {
            d_file_count += 1;
            let content = fs::read_to_string(entry.path()).unwrap_or_else(|e| {
                panic!("failed reading {}: {e}", entry.path().display())
            });
            assert!(
                !content.contains("overlays-"),
                "found leaked overlay path in {}:\n{content}",
                entry.path().display()
            );
        }
    }
    assert!(
        d_file_count > 0,
        "expected at least one .d file under {}",
        target_shardc.display()
    );

    // 5. Second `shardc cargo build` must perform 0 recompilations.
    let rebuild_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&rebuild_out, "second m3b shardc cargo build");
    let rebuild_stderr = String::from_utf8_lossy(&rebuild_out.stderr);
    assert!(
        !rebuild_stderr.contains("Compiling "),
        "expected 0 recompilations on second build, got stderr:\n{rebuild_stderr}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3b_e2e_local_cas_disabled_uses_overlays_direct_and_keeps_target_stubs_untouched() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m3b-t2"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn val() -> i32 { 77 }\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() { println!(\"direct-ok:{}\", lib_a::val()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nexclude_crates = [\"app\"]\nlocal_cas_max_bytes = 0\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "m3b overlays-direct cargo build");

    let thin_debug = ws.path().join("target/shardc/debug");
    let app_bin = thin_debug.join("app");
    assert!(app_bin.is_file(), "expected binary at {}", app_bin.display());
    assert_eq!(run_binary_stdout(&app_bin).await, "direct-ok:77");

    let lib_a_rlibs = find_crate_artifacts(&thin_debug.join("deps"), "lib_a", "rlib");
    assert!(!lib_a_rlibs.is_empty(), "expected lib_a .rlib stub");
    for p in &lib_a_rlibs {
        assert_is_stub(p);
    }

    let overlays_direct_dir = env.client_data_dir.join("client/overlays-direct");
    assert!(
        overlays_direct_dir.is_dir(),
        "expected overlays-direct dir at {}",
        overlays_direct_dir.display()
    );
    let leftover: Vec<_> = fs::read_dir(&overlays_direct_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover.is_empty(),
        "expected 0 leftover dirs in {} after exit, found {:?}",
        overlays_direct_dir.display(),
        leftover
            .iter()
            .map(|e| e.file_name())
            .collect::<Vec<_>>()
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3b_e2e_opt_out_env_restores_in_place_hydration() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, Some("w-m3b-t3"), 2);
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"lib_a\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("lib_a/Cargo.toml"),
        "[package]\nname = \"lib_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("lib_a/src/lib.rs"),
        "pub fn val() -> i32 { 88 }\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_a = { path = \"../lib_a\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() { println!(\"optout-ok:{}\", lib_a::val()); }\n",
    );

    let cfg_path = ws.path().join("shardc.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\nexclude_crates = [\"app\"]\n",
            coord.coord_url
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let build_out = env
        .shardc_command(ws.path(), &["--config", cfg_arg, "cargo", "build"])
        .env("SHARDC_LOCAL_OVERLAY_HYDRATION", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_out, "m3b opt-out in-place hydration cargo build");

    let thin_debug = ws.path().join("target/shardc/debug");
    let app_bin = thin_debug.join("app");
    assert!(app_bin.is_file(), "expected binary at {}", app_bin.display());
    assert_eq!(run_binary_stdout(&app_bin).await, "optout-ok:88");

    let lib_a_rlibs = find_crate_artifacts(&thin_debug.join("deps"), "lib_a", "rlib");
    assert!(!lib_a_rlibs.is_empty(), "expected lib_a .rlib in target");
    for p in &lib_a_rlibs {
        assert_is_real_artifact(p);
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
}
