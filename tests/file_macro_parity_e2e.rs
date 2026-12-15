#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::client::wrap::run_wrap_with_env;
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
members = [".", "crates/sub-member"]
resolver = "2"

[package]
name = "root_pkg"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("src/lib.rs"),
        r#"#[test]
fn root_file_matches() {
    assert_eq!(file!(), "src/lib.rs");
}
"#,
    );
    write_file(
        &ws.join("src/main.rs"),
        r#"fn main() {
    println!("{}", file!());
}
"#,
    );
    write_file(
        &ws.join("crates/sub-member/Cargo.toml"),
        r#"[package]
name = "sub_member"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.join("crates/sub-member/src/lib.rs"),
        r#"#[test]
fn member_file_matches() {
    assert_eq!(file!(), "crates/sub-member/src/lib.rs");
}
"#,
    );
    write_file(
        &ws.join("crates/sub-member/src/main.rs"),
        r#"fn main() {
    println!("{}", file!());
}
"#,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_workspace_file_macro_matches_local_for_member_and_root_and_user_remap() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-file-parity-1");
    coord.wait_for_worker_ready("w-file-parity-1").await;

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

    // 1. Run `shardc --config <cfg> cargo test` (daemon path) and verify both root & member file!() tests pass remotely.
    let trace_test = scratch.path().join("traces/cargo_test.jsonl");
    let mut test_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "test", "--workspace"],
    );
    test_cmd
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_test);
    let test_out = test_cmd.output().await.unwrap();
    assert_output_ok(&test_out, "shardc cargo test --workspace");

    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("root_file_matches ... ok"),
        "expected root_file_matches to run and pass, stdout:\n{test_stdout}"
    );
    assert!(
        test_stdout.contains("member_file_matches ... ok"),
        "expected member_file_matches to run and pass, stdout:\n{test_stdout}"
    );

    let test_recs = parse_trace_jsonl(&trace_test);
    let test_crate_recs: Vec<&TraceRecord> = test_recs
        .iter()
        .filter(|r| r.crate_type.as_deref() == Some("test"))
        .collect();
    assert!(
        test_crate_recs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("root_pkg")),
        "expected remote test trace record for root_pkg, got {test_recs:?}"
    );
    assert!(
        test_crate_recs
            .iter()
            .any(|r| r.crate_name.as_deref() == Some("sub_member")),
        "expected remote test trace record for sub_member, got {test_recs:?}"
    );
    for rec in &test_crate_recs {
        assert!(
            matches!(rec.outcome.as_str(), "remote_miss" | "remote_hit"),
            "expected remote execution for test record {}, got {:?}",
            rec.crate_name.as_deref().unwrap_or("<unknown>"),
            rec
        );
    }

    // 2. Run `shardc --config <cfg> cargo build --bin root_pkg` with user RUSTFLAGS `--remap-path-prefix <ws>=/custom-ws`.
    let trace_bin = scratch.path().join("traces/cargo_bin_remap.jsonl");
    let rustflags = format!("--remap-path-prefix {}=/custom-ws", ws.path().display());
    let mut bin_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "cargo", "build", "--bin", "root_pkg"],
    );
    bin_cmd
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_bin)
        .env("RUSTFLAGS", &rustflags);
    let bin_out = bin_cmd.output().await.unwrap();
    assert_output_ok(&bin_out, "shardc cargo build --bin root_pkg with RUSTFLAGS");

    let bin_recs = parse_trace_jsonl(&trace_bin);
    let root_bin_rec = bin_recs
        .iter()
        .find(|r| {
            r.crate_name.as_deref() == Some("root_pkg")
                && r.crate_type.as_deref() == Some("bin")
        })
        .unwrap_or_else(|| {
            panic!("expected root_pkg bin trace record, got {bin_recs:?}")
        });
    assert!(
        matches!(root_bin_rec.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected remote execution for root_pkg bin, got {root_bin_rec:?}"
    );

    let bin_exec = Command::new(target_dir.join("debug/root_pkg"))
        .output()
        .await
        .unwrap();
    assert_output_ok(&bin_exec, "execute root_pkg binary");
    assert_eq!(
        String::from_utf8_lossy(&bin_exec.stdout).trim(),
        "/custom-ws/src/main.rs"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

fn direct_client_env(manifest_dir: &Path) -> HashMap<String, String> {
    let mut env = HashMap::new();
    for key in [
        "HOME",
        "PATH",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "TMPDIR",
        "LD_LIBRARY_PATH",
    ] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    env.insert(
        "CARGO_MANIFEST_DIR".to_string(),
        manifest_dir.to_string_lossy().into_owned(),
    );
    env
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_direct_no_daemon_path_also_remaps_workspace_and_not_external() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-file-parity-2");
    coord.wait_for_worker_ready("w-file-parity-2").await;

    let ws = TempDir::new().unwrap();
    create_workspace_fixture(ws.path());

    let scratch = TempDir::new().unwrap();
    let client_data_dir = scratch.path().join("client_data");
    fs::create_dir_all(&client_data_dir).unwrap();

    // 1. Workspace member relative .rs via direct non-daemon path with thin_target = Some(true).
    let bin_out_dir = scratch.path().join("bin_out");
    fs::create_dir_all(&bin_out_dir).unwrap();
    let trace_bin = scratch.path().join("traces/direct_bin.jsonl");

    let mut cfg_bin = Config {
        data_dir: Some(client_data_dir.clone()),
        ..Config::default()
    };
    cfg_bin.client.coordinator_url = coord.coord_url.clone();
    cfg_bin.client.colocated_worker = true;
    cfg_bin.client.speculative_hedge_delay_ms = 0;
    cfg_bin.client.thin_target = Some(true);
    cfg_bin.client.trace_file = Some(trace_bin.clone());

    let args_bin = vec![
        "--crate-name".to_string(),
        "sub_member_bin".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--out-dir".to_string(),
        bin_out_dir.to_string_lossy().into_owned(),
        "crates/sub-member/src/main.rs".to_string(),
    ];
    let env_bin = direct_client_env(&ws.path().join("crates/sub-member"));
    let out_bin = run_wrap_with_env(&cfg_bin, Path::new("rustc"), &args_bin, ws.path(), &env_bin)
        .await
        .unwrap();
    assert_eq!(
        out_bin.exit_code,
        0,
        "direct remote bin failed: {}",
        String::from_utf8_lossy(&out_bin.stderr)
    );

    let bin_recs = parse_trace_jsonl(&trace_bin);
    assert_eq!(bin_recs.len(), 1, "expected 1 trace record, got {bin_recs:?}");
    assert_eq!(bin_recs[0].outcome, "remote_miss", "got {:?}", bin_recs[0]);

    let run_bin = Command::new(bin_out_dir.join("sub_member_bin"))
        .output()
        .await
        .unwrap();
    assert_output_ok(&run_bin, "execute direct-compiled sub_member_bin");
    assert_eq!(
        String::from_utf8_lossy(&run_bin.stdout).trim(),
        "crates/sub-member/src/main.rs"
    );

    // 2. External absolute-path crate (/tmp/.../ext/src/lib.rs) via direct non-daemon path
    //    with thin_target = Some(false) so the real .rlib is materialized on disk.
    let ext_dir = TempDir::new().unwrap();
    write_file(
        &ext_dir.path().join("Cargo.toml"),
        "[package]\nname = \"ext_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let ext_lib_rs = ext_dir.path().join("src/lib.rs");
    write_file(
        &ext_lib_rs,
        "pub fn where_am_i() -> &'static str { file!() }\n",
    );

    let ext_out_dir = scratch.path().join("ext_out");
    fs::create_dir_all(&ext_out_dir).unwrap();
    let trace_ext = scratch.path().join("traces/direct_ext.jsonl");

    let mut cfg_ext = Config {
        data_dir: Some(client_data_dir),
        ..Config::default()
    };
    cfg_ext.client.coordinator_url = coord.coord_url.clone();
    cfg_ext.client.colocated_worker = true;
    cfg_ext.client.speculative_hedge_delay_ms = 0;
    cfg_ext.client.thin_target = Some(false);
    cfg_ext.client.trace_file = Some(trace_ext.clone());

    let args_ext = vec![
        "--crate-name".to_string(),
        "ext_lib".to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--out-dir".to_string(),
        ext_out_dir.to_string_lossy().into_owned(),
        ext_lib_rs.to_string_lossy().into_owned(),
    ];
    let env_ext = direct_client_env(ext_dir.path());
    let out_ext = run_wrap_with_env(&cfg_ext, Path::new("rustc"), &args_ext, ws.path(), &env_ext)
        .await
        .unwrap();
    assert_eq!(
        out_ext.exit_code,
        0,
        "direct remote ext rlib failed: {}",
        String::from_utf8_lossy(&out_ext.stderr)
    );

    let ext_recs = parse_trace_jsonl(&trace_ext);
    assert_eq!(ext_recs.len(), 1, "expected 1 trace record, got {ext_recs:?}");
    assert_eq!(ext_recs[0].outcome, "remote_miss", "got {:?}", ext_recs[0]);

    let rlib_path = ext_out_dir.join("libext_lib.rlib");
    assert!(
        rlib_path.is_file(),
        "expected materialized .rlib at {}",
        rlib_path.display()
    );

    let harness_dir = scratch.path().join("harness");
    let harness_rs = harness_dir.join("main.rs");
    let harness_bin = harness_dir.join("harness");
    write_file(
        &harness_rs,
        "fn main() { println!(\"{}\", ext_lib::where_am_i()); }\n",
    );
    let link_out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--extern",
            &format!("ext_lib={}", rlib_path.display()),
            "-o",
            &harness_bin.to_string_lossy(),
            &harness_rs.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "link local harness against materialized ext_lib.rlib");

    let run_harness = Command::new(&harness_bin).output().await.unwrap();
    assert_output_ok(&run_harness, "execute harness binary");
    let ext_file_str = String::from_utf8_lossy(&run_harness.stdout).trim().to_string();
    assert_eq!(
        ext_file_str, "src/lib.rs",
        "expected universal portable remap 'src/lib.rs' for local absolute path dep, got {ext_file_str:?}"
    );
    assert!(
        !ext_file_str.contains("/__shardc__/"),
        "external crate file!() must not leak /__shardc__/ prefix, got {ext_file_str:?}"
    );
    assert!(
        !ext_file_str.contains(&*ext_dir.path().to_string_lossy()),
        "external crate file!() must not leak host path {}, got {ext_file_str:?}",
        ext_dir.path().display()
    );

    // 3. Simulated registry crate (<tmp>/registry/src/index.crates.io-test/reg_lib-0.1.0 with
    //    .cargo-ok so detect_is_workspace_crate == false) -> remaps to "reg_lib-0.1.0/src/lib.rs".
    let reg_dir = scratch
        .path()
        .join("registry/src/index.crates.io-test/reg_lib-0.1.0");
    write_file(&reg_dir.join(".cargo-ok"), "{}");
    write_file(
        &reg_dir.join("Cargo.toml"),
        "[package]\nname = \"reg_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let reg_lib_rs = reg_dir.join("src/lib.rs");
    write_file(
        &reg_lib_rs,
        "pub fn where_am_i() -> &'static str { file!() }\n",
    );

    let reg_out_dir = scratch.path().join("reg_out");
    fs::create_dir_all(&reg_out_dir).unwrap();
    let trace_reg = scratch.path().join("traces/direct_reg.jsonl");

    let mut cfg_reg = Config {
        data_dir: Some(scratch.path().join("client_data")),
        ..Config::default()
    };
    cfg_reg.client.coordinator_url = coord.coord_url.clone();
    cfg_reg.client.colocated_worker = true;
    cfg_reg.client.speculative_hedge_delay_ms = 0;
    cfg_reg.client.thin_target = Some(false);
    cfg_reg.client.trace_file = Some(trace_reg.clone());

    let args_reg = vec![
        "--crate-name".to_string(),
        "reg_lib".to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--out-dir".to_string(),
        reg_out_dir.to_string_lossy().into_owned(),
        reg_lib_rs.to_string_lossy().into_owned(),
    ];
    let env_reg = direct_client_env(&reg_dir);
    let out_reg = run_wrap_with_env(&cfg_reg, Path::new("rustc"), &args_reg, ws.path(), &env_reg)
        .await
        .unwrap();
    assert_eq!(
        out_reg.exit_code,
        0,
        "direct remote reg rlib failed: {}",
        String::from_utf8_lossy(&out_reg.stderr)
    );
    let reg_recs = parse_trace_jsonl(&trace_reg);
    assert_eq!(reg_recs.len(), 1, "expected 1 trace record, got {reg_recs:?}");
    assert_eq!(reg_recs[0].outcome, "remote_miss", "got {:?}", reg_recs[0]);

    let reg_rlib_path = reg_out_dir.join("libreg_lib.rlib");
    assert!(
        reg_rlib_path.is_file(),
        "expected materialized .rlib at {}",
        reg_rlib_path.display()
    );
    let reg_harness_dir = scratch.path().join("reg_harness");
    let reg_harness_rs = reg_harness_dir.join("main.rs");
    let reg_harness_bin = reg_harness_dir.join("harness");
    write_file(
        &reg_harness_rs,
        "fn main() { println!(\"{}\", reg_lib::where_am_i()); }\n",
    );
    let reg_link_out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--extern",
            &format!("reg_lib={}", reg_rlib_path.display()),
            "-o",
            &reg_harness_bin.to_string_lossy(),
            &reg_harness_rs.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert_output_ok(&reg_link_out, "link local harness against materialized reg_lib.rlib");

    let run_reg_harness = Command::new(&reg_harness_bin).output().await.unwrap();
    assert_output_ok(&run_reg_harness, "execute reg harness binary");
    let reg_file_str = String::from_utf8_lossy(&run_reg_harness.stdout)
        .trim()
        .to_string();
    assert_eq!(
        reg_file_str, "reg_lib-0.1.0/src/lib.rs",
        "expected sanitized crate dir prefix for simulated registry crate, got {reg_file_str:?}"
    );
    assert!(
        !reg_file_str.contains("/__shardc__/"),
        "registry crate file!() must not leak /__shardc__/ prefix, got {reg_file_str:?}"
    );

    worker.shutdown().await;
}
