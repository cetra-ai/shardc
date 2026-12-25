#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::WS_EXTRA_PREFIX;
use shardc::client::classify::lexical_normalize;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::hydrate::HYDRATION_LOG_FILENAME;
use shardc::client::trace::TraceRecord;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ClusterStatus, GetClusterStatusRequest, JobExecutionError, MAX_GRPC_MESSAGE_BYTES,
    WorkerRegister, WorkerSummary, WorkerToCoordinator, coordinator_to_worker,
    worker_to_coordinator,
};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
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
    "SHARDC_SPLIT_DEBUGINFO",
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
                assert!(
                    w.supports_workspace_layout,
                    "expected linux-ns worker {worker_id} to advertise supports_workspace_layout=true, got {w:?}"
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

    async fn wait_for_non_ns_worker_ready(&mut self, worker_id: &str) -> WorkerSummary {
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
                    !w.supports_manifest_dir_mount,
                    "expected non-ns worker {worker_id} to advertise supports_manifest_dir_mount=false, got {w:?}"
                );
                assert!(
                    !w.supports_out_dir_mount,
                    "expected non-ns worker {worker_id} to advertise supports_out_dir_mount=false, got {w:?}"
                );
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for non-ns worker {worker_id} readiness; last status: {st:?}"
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
    fn spawn_with_sandbox_mode(coord_url: &str, worker_id: &str, sandbox_mode: &str) -> Self {
        let owned = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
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

    fn spawn_linux_ns(coord_url: &str, worker_id: &str) -> Self {
        Self::spawn_with_sandbox_mode(coord_url, worker_id, SANDBOX_MODE_LINUX_NS)
    }

    fn spawn_non_ns(coord_url: &str, worker_id: &str) -> Self {
        Self::spawn_with_sandbox_mode(coord_url, worker_id, SANDBOX_MODE_NONE)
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
            .env("SHARDC_SPLIT_DEBUGINFO", "off")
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

fn write_client_config(scratch: &Path, name: &str, coord_url: &str, thin_target: bool) -> PathBuf {
    let cfg_path = scratch.join(name);
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{coord_url}\"\ncolocated_worker = true\nthin_target = {thin_target}\nspeculative_hedge_delay_ms = 0\n"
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
    crate_types: &[&str],
) -> &'a TraceRecord {
    recs.iter()
        .find(|r| {
            r.crate_name.as_deref() == Some(crate_name)
                && r.crate_type
                    .as_deref()
                    .is_some_and(|ct| crate_types.contains(&ct))
        })
        .unwrap_or_else(|| {
            panic!("expected trace record for {crate_name} ({crate_types:?}), got {recs:?}")
        })
}

fn find_rlib_stub_with_prefix(root_dir: &Path, prefix: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(root_dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            subdirs.push(path);
            continue;
        }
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
    for sub in subdirs {
        if let Some(found) = find_rlib_stub_with_prefix(&sub, prefix) {
            return Some(found);
        }
    }
    None
}

// Bug #2 (`askama`): workspace with a proc-macro reading Span::call_site().local_file()
// and CARGO_MANIFEST_DIR inside the proc-macro to load a template for a nested member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ws_layout_preserves_relative_span_local_file_for_proc_macro_member() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-m2-ws");
    coord.wait_for_linux_ns_worker_ready("w-m2-ws").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/askama-sim",
    "testing",
]
resolver = "2"
"#,
    );
    write_file(
        &ws.path().join("crates/askama-sim/Cargo.toml"),
        r#"[package]
name = "askama-sim"
version = "0.1.0"
edition = "2021"

[lib]
proc-macro = true
"#,
    );
    write_file(
        &ws.path().join("crates/askama-sim/src/lib.rs"),
        r#"use proc_macro::{Span, TokenStream};

#[proc_macro]
pub fn render_with_caller(_input: TokenStream) -> TokenStream {
    let caller = Span::call_site()
        .local_file()
        .expect("Span::call_site().local_file() must be Some")
        .to_string_lossy()
        .into_owned();
    let mdir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR in proc-macro");
    let tpl = std::fs::read_to_string(std::path::Path::new(&mdir).join("templates/hello.txt"))
        .expect("read template from CARGO_MANIFEST_DIR");
    format!("({caller:?}, {tpl:?})").parse().unwrap()
}
"#,
    );

    write_file(
        &ws.path().join("testing/Cargo.toml"),
        r#"[package]
name = "testing"
version = "0.1.0"
edition = "2021"

[dependencies]
askama-sim = { path = "../crates/askama-sim" }
"#,
    );
    write_file(
        &ws.path().join("testing/templates/hello.txt"),
        "hello-template-ok",
    );
    write_file(
        &ws.path().join("testing/src/lib.rs"),
        "pub fn marker() -> u32 { 1 }\n",
    );
    // Intentionally does NOT contain `env!("CARGO_MANIFEST_DIR")` so proactive
    // manifest-dir mounting stays off and `/__shardc__/ws/testing` is exercised.
    write_file(
        &ws.path().join("testing/tests/paths.rs"),
        r#"#[test]
fn span_local_file_is_workspace_relative_and_template_loads() {
    let (caller_file, template) = askama_sim::render_with_caller!();
    assert_eq!(caller_file, "testing/tests/paths.rs");
    assert_eq!(template, "hello-template-ok");
}
"#,
    );

    // Local baseline: plain `cargo test` without shardc.
    let local_target = scratch.path().join("target_local");
    let mut local_cmd = Command::new("cargo");
    local_cmd
        .current_dir(ws.path())
        .args(["test", "-p", "testing", "--test", "paths"]);
    for key in SANITIZED_ENV_VARS {
        local_cmd.env_remove(key);
    }
    local_cmd
        .env("CARGO_HOME", &env.cargo_home)
        .env("CARGO_TARGET_DIR", &local_target);
    let local_out = local_cmd.output().await.unwrap();
    assert_output_ok(&local_out, "local baseline cargo test -p testing --test paths");

    // Remote via shardc with `/__shardc__/ws` layout.
    let cfg_path = write_client_config(scratch.path(), "shardc.toml", &coord.coord_url, true);
    let cfg_arg = cfg_path.to_str().unwrap();
    let remote_target = scratch.path().join("target_remote");
    let trace_file = scratch.path().join("traces/ws_layout.jsonl");

    let mut remote_cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--thin-target",
            "cargo",
            "test",
            "-p",
            "testing",
            "--test",
            "paths",
        ],
    );
    remote_cmd
        .env("CARGO_TARGET_DIR", &remote_target)
        .env("SHARDC_TRACE_FILE", &trace_file);
    let remote_out = remote_cmd.output().await.unwrap();
    assert_output_ok(
        &remote_out,
        "remote shardc --thin-target cargo test -p testing --test paths",
    );

    let remote_stdout = String::from_utf8_lossy(&remote_out.stdout);
    assert!(
        remote_stdout.contains("span_local_file_is_workspace_relative_and_template_loads ... ok"),
        "expected test pass in stdout:\n{remote_stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let paths_rec = find_trace_record(&recs, "paths", &["test", "bin"]);
    assert!(
        matches!(paths_rec.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected paths integration test to compile remotely, got {paths_rec:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

// Bug #10 (`pathfinding`): universal portable `--remap-path-prefix` for local absolute-path
// dependencies (simulating `trybuild`) and simulated registry crates never leaks `/__shardc__/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_path_dep_and_registry_remap_never_leaks_shardc_prefix() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-m2-remap");
    coord.wait_for_linux_ns_worker_ready("w-m2-remap").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();
    let cfg_path = write_client_config(scratch.path(), "shardc.toml", &coord.coord_url, false);
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. Local path dependency outside workspace with absolute `input_rs` (like `trybuild`).
    let trybuild_dir = scratch.path().join("trybuild_case");
    write_file(
        &trybuild_dir.join("Cargo.toml"),
        "[package]\nname = \"trybuild_case\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let trybuild_rs = trybuild_dir.join("src/lib.rs");
    write_file(
        &trybuild_rs,
        r#"#[track_caller]
fn inner_caller_file() -> &'static str {
    std::panic::Location::caller().file()
}

pub fn caller_file() -> &'static str {
    inner_caller_file()
}

pub fn macro_file() -> &'static str {
    file!()
}

pub fn explode() -> ! {
    panic!("trybuild panic at {}", file!());
}
"#,
    );

    let trybuild_out_dir = scratch.path().join("trybuild_out");
    fs::create_dir_all(&trybuild_out_dir).unwrap();
    let trace_trybuild = scratch.path().join("traces/trybuild.jsonl");

    let mut cmd_tb = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "wrap",
            "rustc",
            "--crate-name",
            "trybuild_case",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=dep-info,link",
            "--out-dir",
            trybuild_out_dir.to_str().unwrap(),
            trybuild_rs.to_str().unwrap(),
        ],
    );
    cmd_tb
        .env("CARGO_MANIFEST_DIR", &trybuild_dir)
        .env("CARGO_MANIFEST_PATH", trybuild_dir.join("Cargo.toml"))
        .env("SHARDC_TRACE_FILE", &trace_trybuild);
    let out_tb = cmd_tb.output().await.unwrap();
    assert_output_ok(&out_tb, "wrap rustc trybuild_case");

    let tb_recs = parse_trace_jsonl(&trace_trybuild);
    assert_eq!(tb_recs[0].outcome, "remote_miss", "got {:?}", tb_recs[0]);

    // 2. Simulated registry crate under CARGO_HOME/registry/src/... with `.cargo-ok`.
    let reg_dir = env
        .cargo_home
        .join("registry/src/index.crates.io-test/pathfinding-4.9.1");
    write_file(&reg_dir.join(".cargo-ok"), "{}");
    write_file(
        &reg_dir.join("Cargo.toml"),
        "[package]\nname = \"pathfinding\"\nversion = \"4.9.1\"\nedition = \"2021\"\n",
    );
    let reg_rs = reg_dir.join("src/lib.rs");
    write_file(
        &reg_rs,
        r#"pub fn reg_file() -> &'static str {
    file!()
}

pub fn reg_panic() -> ! {
    panic!("registry panic");
}
"#,
    );

    let reg_out_dir = scratch.path().join("reg_out");
    fs::create_dir_all(&reg_out_dir).unwrap();
    let trace_reg = scratch.path().join("traces/reg.jsonl");

    let mut cmd_reg = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "wrap",
            "rustc",
            "--crate-name",
            "pathfinding",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=dep-info,link",
            "--out-dir",
            reg_out_dir.to_str().unwrap(),
            reg_rs.to_str().unwrap(),
        ],
    );
    cmd_reg
        .env("CARGO_MANIFEST_DIR", &reg_dir)
        .env("CARGO_MANIFEST_PATH", reg_dir.join("Cargo.toml"))
        .env("SHARDC_TRACE_FILE", &trace_reg);
    let out_reg = cmd_reg.output().await.unwrap();
    assert_output_ok(&out_reg, "wrap rustc pathfinding");

    let reg_recs = parse_trace_jsonl(&trace_reg);
    assert_eq!(reg_recs[0].outcome, "remote_miss", "got {:?}", reg_recs[0]);

    // Link and execute a local harness checking both file!() and panic location strings.
    let harness_rs = scratch.path().join("harness/main.rs");
    let harness_bin = scratch.path().join("harness/bin");
    write_file(
        &harness_rs,
        r#"use std::sync::{Arc, Mutex};

fn capture_panic_location<F: FnOnce() + std::panic::UnwindSafe>(f: F) -> String {
    let loc = Arc::new(Mutex::new(String::new()));
    let loc_c = Arc::clone(&loc);
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let s = match info.location() {
            Some(l) => l.file().to_string(),
            None => String::new(),
        };
        *loc_c.lock().unwrap() = s;
    }));
    let res = std::panic::catch_unwind(f);
    std::panic::set_hook(prev);
    assert!(res.is_err());
    let out = loc.lock().unwrap().clone();
    out
}

fn main() {
    let tb_file = trybuild_case::macro_file();
    let tb_caller = trybuild_case::caller_file();
    let tb_panic_loc = capture_panic_location(|| trybuild_case::explode());
    let pf_file = pathfinding::reg_file();
    let pf_panic_loc = capture_panic_location(|| pathfinding::reg_panic());
    println!("{tb_file}|{tb_caller}|{tb_panic_loc}|{pf_file}|{pf_panic_loc}");
}
"#,
    );
    let link_out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--extern",
            &format!(
                "trybuild_case={}",
                trybuild_out_dir.join("libtrybuild_case.rlib").display()
            ),
            "--extern",
            &format!(
                "pathfinding={}",
                reg_out_dir.join("libpathfinding.rlib").display()
            ),
            "-o",
            harness_bin.to_str().unwrap(),
            harness_rs.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_output_ok(&link_out, "link remap verification harness");

    let run_out = Command::new(&harness_bin).output().await.unwrap();
    assert_output_ok(&run_out, "run remap verification harness");
    let line = String::from_utf8_lossy(&run_out.stdout).trim().to_string();
    let parts: Vec<&str> = line.split('|').collect();
    assert_eq!(parts.len(), 5, "unexpected output: {line:?}");
    assert_eq!(parts[0], "src/lib.rs");
    assert_eq!(parts[1], "src/lib.rs");
    assert_eq!(parts[2], "src/lib.rs");
    assert_eq!(parts[3], "pathfinding-4.9.1/src/lib.rs");
    assert_eq!(parts[4], "pathfinding-4.9.1/src/lib.rs");
    assert!(!line.contains("/__shardc__/"), "leaked /__shardc__/: {line:?}");
    assert!(
        !line.contains(&*trybuild_dir.to_string_lossy()),
        "leaked trybuild host path: {line:?}"
    );
    assert!(
        !line.contains(&*reg_dir.to_string_lossy()),
        "leaked registry host path: {line:?}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

// Bugs #12 (`openssl-src`) & #8 (`rage` / `rust-embed`):
// 1. Crate A (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/msg.txt"))` + panic) in two
//    separate simulated registry directories stays cached across checkouts (`remote_miss` -> `remote_hit`).
// 2. Crate B (`env!("CARGO_MANIFEST_DIR")` baked into `.rodata`) in a simulated registry directory,
//    depended on by a downstream workspace test crate with parallel cargo jobs, triggers `.rodata`
//    leak reaction -> remote real-manifest retry without E0460 SVH race -> learns CARGO_MANIFEST_DIR
//    so Build 2 skips Attempt 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_rodata_src_path_leak_retries_remotely_and_learns_while_include_str_stays_cached() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-m2-rodata-src");
    coord.wait_for_linux_ns_worker_ready("w-m2-rodata-src").await;

    let env = ClientTestEnv::new();
    let scratch = TempDir::new().unwrap();
    let neutral_cwd = TempDir::new().unwrap();
    let cfg_no_thin_target = write_client_config(scratch.path(), "shardc_no_thin_target.toml", &coord.coord_url, false);
    let cfg_no_thin_target_arg = cfg_no_thin_target.to_str().unwrap();

    // Part 1: Crate A (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/msg.txt"))` + panic)
    // in two separate simulated registry checkouts with identical crate dir name `inc_crate-0.1.0`.
    let ch1 = scratch.path().join("cargo_home_1");
    let ch2 = scratch.path().join("cargo_home_2");
    let inc1 = ch1.join("registry/src/index.crates.io-test/inc_crate-0.1.0");
    let inc2 = ch2.join("registry/src/index.crates.io-test/inc_crate-0.1.0");
    let inc_src = r#"pub fn msg() -> &'static str {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/msg.txt"))
}

pub fn boom() -> ! {
    panic!("inc_crate panic");
}
"#;
    for (ch, inc_dir) in [(&ch1, &inc1), (&ch2, &inc2)] {
        fs::create_dir_all(ch).unwrap();
        write_file(&inc_dir.join(".cargo-ok"), "{}");
        write_file(
            &inc_dir.join("Cargo.toml"),
            "[package]\nname = \"inc_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(&inc_dir.join("msg.txt"), "cached-include-str-ok\n");
        write_file(&inc_dir.join("src/lib.rs"), inc_src);
    }

    let out_inc1 = scratch.path().join("inc_out_1");
    let out_inc2 = scratch.path().join("inc_out_2");
    fs::create_dir_all(&out_inc1).unwrap();
    fs::create_dir_all(&out_inc2).unwrap();
    let trace_inc1 = scratch.path().join("traces/inc1.jsonl");
    let trace_inc2 = scratch.path().join("traces/inc2.jsonl");

    let ac_before_inc1 = coord.status().await.action_cache_entries;
    let mut cmd_inc1 = env.shardc_command(
        neutral_cwd.path(),
        &[
            "--config",
            cfg_no_thin_target_arg,
            "wrap",
            "rustc",
            "--crate-name",
            "inc_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=dep-info,link",
            "--out-dir",
            out_inc1.to_str().unwrap(),
            inc1.join("src/lib.rs").to_str().unwrap(),
        ],
    );
    cmd_inc1
        .env("CARGO_HOME", &ch1)
        .env("CARGO_MANIFEST_DIR", &inc1)
        .env("CARGO_MANIFEST_PATH", inc1.join("Cargo.toml"))
        .env("SHARDC_TRACE_FILE", &trace_inc1);
    let res_inc1 = cmd_inc1.output().await.unwrap();
    assert_output_ok(&res_inc1, "Crate A checkout 1");
    let ac_after_inc1 = coord.status().await.action_cache_entries;
    assert_eq!(
        ac_after_inc1 - ac_before_inc1,
        1,
        "expected Crate A checkout 1 to insert exactly 1 AC entry (no retries)"
    );
    let recs_inc1 = parse_trace_jsonl(&trace_inc1);
    assert_eq!(recs_inc1[0].outcome, "remote_miss", "got {:?}", recs_inc1[0]);

    let mut cmd_inc2 = env.shardc_command(
        neutral_cwd.path(),
        &[
            "--config",
            cfg_no_thin_target_arg,
            "wrap",
            "rustc",
            "--crate-name",
            "inc_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--emit=dep-info,link",
            "--out-dir",
            out_inc2.to_str().unwrap(),
            inc2.join("src/lib.rs").to_str().unwrap(),
        ],
    );
    cmd_inc2
        .env("CARGO_HOME", &ch2)
        .env("CARGO_MANIFEST_DIR", &inc2)
        .env("CARGO_MANIFEST_PATH", inc2.join("Cargo.toml"))
        .env("SHARDC_TRACE_FILE", &trace_inc2);
    let res_inc2 = cmd_inc2.output().await.unwrap();
    assert_output_ok(&res_inc2, "Crate A checkout 2");
    let ac_after_inc2 = coord.status().await.action_cache_entries;
    assert_eq!(
        ac_after_inc2 - ac_after_inc1,
        0,
        "expected Crate A checkout 2 to hit Action Cache with 0 new entries"
    );
    let recs_inc2 = parse_trace_jsonl(&trace_inc2);
    assert_eq!(recs_inc2[0].outcome, "remote_hit", "got {:?}", recs_inc2[0]);

    // Part 2: Crate B (`env!("CARGO_MANIFEST_DIR")` baked into `.rodata`) in simulated registry
    // `<cargo_home>/registry/src/index.crates.io-test/src_leak-0.1.0` with `.cargo-ok`,
    // plus downstream workspace test crate `app_test` compiled under parallel Cargo jobs (`-j 4`)
    // to exercise pipelined `.rmeta` deferral (`defer_pipelined_metadata`) and learned env reuse.
    let src_leak_dir = env
        .cargo_home
        .join("registry/src/index.crates.io-test/src_leak-0.1.0");
    write_file(&src_leak_dir.join(".cargo-ok"), "{}");
    write_file(
        &src_leak_dir.join("Cargo.toml"),
        "[package]\nname = \"src_leak\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let src_leak_rs = src_leak_dir.join("src/lib.rs");
    write_file(
        &src_leak_rs,
        "pub fn dir() -> &'static str {\n    env!(\"CARGO_MANIFEST_DIR\")\n}\n",
    );

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        &format!(
            r#"[package]
name = "app_test"
version = "0.1.0"
edition = "2021"

[dependencies]
src_leak = {{ path = "{}" }}
"#,
            src_leak_dir.display()
        ),
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"#[test]
fn registry_crate_returns_real_manifest_dir_without_svh_race() {
    let expected = std::env::var("EXPECTED_SRC_LEAK_DIR").unwrap();
    assert_eq!(src_leak::dir(), expected);
}
"#,
    );

    let cfg_thin_target = write_client_config(scratch.path(), "shardc_thin_target.toml", &coord.coord_url, true);
    let cfg_thin_target_arg = cfg_thin_target.to_str().unwrap();
    let target_dir = scratch.path().join("target_ws");
    let trace_b1 = scratch.path().join("traces/build1.jsonl");

    let mut cmd_b1 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_thin_target_arg,
            "--thin-target",
            "cargo",
            "test",
            "--lib",
            "--tests",
            "-j",
            "4",
        ],
    );
    cmd_b1
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_b1)
        .env("EXPECTED_SRC_LEAK_DIR", &src_leak_dir);
    let out_b1 = cmd_b1.output().await.unwrap();
    assert_output_ok(&out_b1, "Build 1: cargo test with src_leak registry crate");

    let stdout_b1 = String::from_utf8_lossy(&out_b1.stdout);
    assert!(
        stdout_b1.contains("registry_crate_returns_real_manifest_dir_without_svh_race ... ok"),
        "expected test pass on Build 1, stdout:\n{stdout_b1}"
    );
    let recs_b1 = parse_trace_jsonl(&trace_b1);
    let src_leak_rec_1 = find_trace_record(&recs_b1, "src_leak", &["lib", "rlib"]);
    assert_eq!(
        src_leak_rec_1.outcome, "remote_miss",
        "expected src_leak to complete remotely via reactive retry, got {src_leak_rec_1:?}"
    );
    let app_rec_1 = find_trace_record(&recs_b1, "app_test", &["test", "bin"]);
    assert!(
        matches!(app_rec_1.outcome.as_str(), "remote_miss" | "remote_hit"),
        "expected app_test to compile remotely without E0460 SVH mismatch, got {app_rec_1:?}"
    );
    assert!(
        !target_dir.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero hydrations on Build 1"
    );

    let entries_after_build1 = coord.status().await.action_cache_entries;

    // Modify a comment in src_leak/src/lib.rs so only src_leak recompiles on Build 2.
    let mut updated_src = fs::read_to_string(&src_leak_rs).unwrap();
    updated_src.push_str("\n// comment to force src_leak rebuild\n");
    fs::write(&src_leak_rs, updated_src).unwrap();

    // Use a fresh CARGO_TARGET_DIR for Build 2 because Cargo skips dep-info mtime
    // re-checks for crates inside $CARGO_HOME/registry/src, while the comment edit
    // changes the source digest so Build 2 must execute remotely (rather than hitting AC).
    let target_dir_2 = scratch.path().join("target_ws_2");
    let trace_b2 = scratch.path().join("traces/build2.jsonl");
    let mut cmd_b2 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_thin_target_arg,
            "--thin-target",
            "cargo",
            "build",
            "--lib",
            "-p",
            "src_leak",
        ],
    );
    cmd_b2
        .env("CARGO_TARGET_DIR", &target_dir_2)
        .env("SHARDC_TRACE_FILE", &trace_b2);
    let out_b2 = cmd_b2.output().await.unwrap();
    assert_output_ok(&out_b2, "Build 2: cargo build --lib -p src_leak");

    let recs_b2 = parse_trace_jsonl(&trace_b2);
    let src_leak_rec_2 = find_trace_record(&recs_b2, "src_leak", &["lib", "rlib"]);
    assert_eq!(
        src_leak_rec_2.outcome, "remote_miss",
        "expected src_leak to complete remotely on Build 2, got {src_leak_rec_2:?}"
    );

    let entries_after_build2 = coord.status().await.action_cache_entries;
    assert_eq!(
        entries_after_build2 - entries_after_build1,
        1,
        "expected Build 2 to insert exactly 1 AC entry using learned CARGO_MANIFEST_DIR (before={entries_after_build1}, after={entries_after_build2})"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

// Bug #5 (`cxx` / `scratch`): `env!("OUT_DIR")` baked into `.rodata` sets
// `embeds_canonical_out_path = true`, triggering local fallback (`out_dir_path_baked_in_output`),
// hydrating thin ./target dependency stubs, and surfacing `"compiled output embeds OUT_DIR path"` in `hydrate --why`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_rodata_out_dir_path_leak_falls_back_locally_with_reason() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_non_ns(&coord.coord_url, "w-m2-rodata-out");
    coord.wait_for_non_ns_worker_ready("w-m2-rodata-out").await;

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/helper_dep",
    "crates/out_leak_crate",
]
resolver = "2"
"#,
    );
    write_file(
        &ws.path().join("crates/helper_dep/Cargo.toml"),
        "[package]\nname = \"helper_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("crates/helper_dep/src/lib.rs"),
        "pub fn dep_tag() -> &'static str {\n    \"helper-ok\"\n}\n",
    );

    write_file(
        &ws.path().join("crates/out_leak_crate/Cargo.toml"),
        r#"[package]
name = "out_leak_crate"
version = "0.1.0"
edition = "2021"

[dependencies]
helper_dep = { path = "../helper_dep" }
"#,
    );
    write_file(
        &ws.path().join("crates/out_leak_crate/build.rs"),
        r#"use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::write(out_dir.join("marker.txt"), "out-marker-ok").unwrap();
}
"#,
    );
    write_file(
        &ws.path().join("crates/out_leak_crate/src/lib.rs"),
        r#"pub fn leaked_out_dir() -> &'static str {
    env!("OUT_DIR")
}

#[test]
fn out_dir_fallback_reads_marker_and_calls_helper_dep() {
    assert_eq!(helper_dep::dep_tag(), "helper-ok");
    let marker = std::path::Path::new(leaked_out_dir()).join("marker.txt");
    assert_eq!(std::fs::read_to_string(marker).unwrap(), "out-marker-ok");
}
"#,
    );

    let cfg_path = write_client_config(scratch.path(), "shardc.toml", &coord.coord_url, true);
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");

    // 1. Build `helper_dep` remotely with thin ./target so its `.rlib` is an MRSTUB01 stub on disk.
    let mut build_dep = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--thin-target",
            "cargo",
            "build",
            "--lib",
            "-p",
            "helper_dep",
        ],
    );
    build_dep.env("CARGO_TARGET_DIR", &target_dir);
    let dep_out = build_dep.output().await.unwrap();
    assert_output_ok(&dep_out, "cargo build --lib -p helper_dep");

    let profile_dir = target_dir.join("debug");
    find_rlib_stub_with_prefix(&profile_dir, "libhelper_dep")
        .unwrap_or_else(|| panic!("expected MRSTUB01 stub for helper_dep under {}", profile_dir.display()));

    // 2. Run `cargo test -p out_leak_crate` with thin ./target enabled and trace recording.
    let trace_file = scratch.path().join("traces/out_leak.jsonl");
    let mut test_cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "--thin-target",
            "cargo",
            "test",
            "-p",
            "out_leak_crate",
        ],
    );
    test_cmd
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("SHARDC_SUMMARY", "1");
    let test_out = test_cmd.output().await.unwrap();
    assert_output_ok(&test_out, "cargo test -p out_leak_crate");

    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("out_dir_fallback_reads_marker_and_calls_helper_dep ... ok"),
        "expected test pass, stdout:\n{test_stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let leak_rec = find_trace_record(&recs, "out_leak_crate", &["lib", "rlib", "test"]);
    assert_eq!(leak_rec.outcome, "local_fallback", "got {leak_rec:?}");
    assert_eq!(
        leak_rec.fallback_reason.as_deref(),
        Some("out_dir_path_baked_in_output"),
        "got {leak_rec:?}"
    );
    assert!(
        target_dir.join(HYDRATION_LOG_FILENAME).is_file(),
        "expected hydration log to exist after local fallback"
    );

    // 3. Verify `shardc hydrate --why` explains `"compiled output embeds OUT_DIR path"`.
    let target_arg = target_dir.to_str().unwrap();
    let mut why_json_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "hydrate", "--why", "--json", target_arg],
    );
    let why_json_out = why_json_cmd.output().await.unwrap();
    assert_output_ok(&why_json_out, "shardc hydrate --why --json");
    let report: serde_json::Value = serde_json::from_slice(&why_json_out.stdout).unwrap();
    assert!(
        report["total_hydrated_bytes"].as_u64().unwrap_or(0) > 0,
        "expected total_hydrated_bytes > 0, got {report:?}"
    );
    let entries = report["entries"].as_array().expect("entries array");
    assert!(
        entries.iter().any(|e| {
            e["crate_name"].as_str() == Some("out_leak_crate")
                && e["reason"].as_str() == Some("compiled output embeds OUT_DIR path")
                && e["hydrated_bytes"].as_u64().unwrap_or(0) > 0
        }),
        "expected out_leak_crate hydration entry with OUT_DIR reason, got {entries:?}"
    );

    let mut why_text_cmd = env.shardc_command(
        ws.path(),
        &["--config", cfg_arg, "hydrate", "--why", target_arg],
    );
    let why_text_out = why_text_cmd.output().await.unwrap();
    assert_output_ok(&why_text_out, "shardc hydrate --why");
    let why_text = String::from_utf8_lossy(&why_text_out.stdout);
    assert!(
        why_text.contains("compiled output embeds OUT_DIR path"),
        "expected OUT_DIR baked path explanation in `hydrate --why`, got:\n{why_text}"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ws_manifest_enables_proc_macro_workspace_dependency_lookup() {
    let mut coord = TestCoordinator::start().await;
    let worker = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, "w-m5-ws");
    let worker_summary = coord.wait_for_linux_ns_worker_ready("w-m5-ws").await;
    assert!(
        worker_summary.supports_ws_manifest,
        "expected linux-ns worker to advertise supports_ws_manifest=true, got {worker_summary:?}"
    );

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/actual_dep",
    "crates/pm_lookup",
    "crates/nested/member",
    "crates/nested/leaky_member",
]
resolver = "2"

[workspace.package]
version = "0.1.0"

[workspace.dependencies]
renamed_dep = { package = "actual_dep", path = "crates/actual_dep" }
"#,
    );

    write_file(
        &ws.path().join("crates/actual_dep/Cargo.toml"),
        r#"[package]
name = "actual_dep"
version.workspace = true
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("crates/actual_dep/src/lib.rs"),
        "pub fn actual_value() -> &'static str {\n    \"actual-dep-ok\"\n}\n",
    );

    write_file(
        &ws.path().join("crates/pm_lookup/Cargo.toml"),
        r#"[package]
name = "pm_lookup"
version.workspace = true
edition = "2021"

[lib]
proc-macro = true
"#,
    );
    write_file(
        &ws.path().join("crates/pm_lookup/src/lib.rs"),
        r#"extern crate proc_macro;

use proc_macro::TokenStream;
use std::fs;
use std::path::Path;

#[proc_macro]
pub fn verify_workspace_dep(_input: TokenStream) -> TokenStream {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR must be set during proc-macro expansion");
    let member_toml = fs::read_to_string(Path::new(&manifest_dir).join("Cargo.toml"))
        .unwrap_or_else(|e| panic!("failed to read member Cargo.toml in {manifest_dir}: {e}"));
    assert!(
        member_toml.contains("renamed_dep = { workspace = true }"),
        "expected workspace dependency declaration in {manifest_dir}/Cargo.toml, got:\n{member_toml}"
    );

    let mut found_ws_toml = None;
    for anc in Path::new(&manifest_dir).ancestors().skip(1) {
        let candidate = anc.join("Cargo.toml");
        if let Ok(contents) = fs::read_to_string(&candidate) {
            if contents.contains("[workspace.dependencies]") {
                found_ws_toml = Some((candidate, contents));
                break;
            }
        }
    }
    let (ws_path, ws_toml) = found_ws_toml.unwrap_or_else(|| {
        panic!("failed to find ancestor workspace Cargo.toml from {manifest_dir}")
    });
    assert!(
        ws_toml.contains("package = \"actual_dep\""),
        "expected package = \"actual_dep\" in {}, got:\n{ws_toml}",
        ws_path.display()
    );

    "pub fn resolved_pkg() -> &'static str { \"actual_dep\" }"
        .parse()
        .unwrap()
}
"#,
    );

    write_file(
        &ws.path().join("crates/nested/member/Cargo.toml"),
        r#"[package]
name = "member"
version.workspace = true
edition = "2021"

[dependencies]
pm_lookup = { path = "../../pm_lookup" }
renamed_dep = { workspace = true }
"#,
    );
    write_file(
        &ws.path().join("crates/nested/member/src/lib.rs"),
        r#"pm_lookup::verify_workspace_dep!();

pub fn verify() -> (&'static str, &'static str) {
    (resolved_pkg(), renamed_dep::actual_value())
}
"#,
    );

    write_file(
        &ws.path().join("crates/nested/leaky_member/Cargo.toml"),
        r#"[package]
name = "leaky_member"
version.workspace = true
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("crates/nested/leaky_member/src/lib.rs"),
        r#"macro_rules! grab_env {
    ($k:literal) => {
        env!($k)
    };
}

pub fn leaked_dir() -> &'static str {
    grab_env!("CARGO_MANIFEST_DIR")
}
"#,
    );

    let cfg_path = write_client_config(scratch.path(), "shardc.toml", &coord.coord_url, true);
    let cfg_arg = cfg_path.to_str().unwrap();

    // 1. `crates/nested/member` compiles remotely with `ws_manifest/Cargo.toml` staged and hits AC
    //    on a second clean build.
    let target_dir_1 = scratch.path().join("target_1");
    let trace_1 = scratch.path().join("traces/member_1.jsonl");
    let mut build_1 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "cargo",
            "build",
            "--lib",
            "-p",
            "member",
        ],
    );
    build_1
        .env("CARGO_TARGET_DIR", &target_dir_1)
        .env("SHARDC_TRACE_FILE", &trace_1);
    let out_1 = build_1.output().await.unwrap();
    assert_output_ok(&out_1, "cargo build --lib -p member (cold)");
    let recs_1 = parse_trace_jsonl(&trace_1);
    let member_rec_1 = find_trace_record(&recs_1, "member", &["lib", "rlib"]);
    assert_eq!(member_rec_1.outcome, "remote_miss", "got {member_rec_1:?}");

    let target_dir_2 = scratch.path().join("target_2");
    let trace_2 = scratch.path().join("traces/member_2.jsonl");
    let mut build_2 = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "cargo",
            "build",
            "--lib",
            "-p",
            "member",
        ],
    );
    build_2
        .env("CARGO_TARGET_DIR", &target_dir_2)
        .env("SHARDC_TRACE_FILE", &trace_2);
    let out_2 = build_2.output().await.unwrap();
    assert_output_ok(&out_2, "cargo build --lib -p member (clean AC hit)");
    let recs_2 = parse_trace_jsonl(&trace_2);
    let member_rec_2 = find_trace_record(&recs_2, "member", &["lib", "rlib"]);
    assert_eq!(member_rec_2.outcome, "remote_hit", "got {member_rec_2:?}");

    // 2. `cargo check --lib -p leaky_member` runs Attempt 1 with `ws_manifest/Cargo.toml`
    //    attached, hits `ManifestEnvDep("CARGO_MANIFEST_DIR")`, triggers reactive
    //    `real_manifest_dir_mount` Attempt 2 (stripping `ws_manifest/Cargo.toml`), completes
    //    remotely, and increments `action_cache_entries` by 2.
    let ac_before_leaky = coord.status().await.action_cache_entries;
    let trace_leaky = scratch.path().join("traces/leaky_check.jsonl");
    let mut check_leaky = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "cargo",
            "check",
            "--lib",
            "-p",
            "leaky_member",
        ],
    );
    check_leaky
        .env("CARGO_TARGET_DIR", &target_dir_1)
        .env("SHARDC_TRACE_FILE", &trace_leaky);
    let leaky_out = check_leaky.output().await.unwrap();
    assert_output_ok(&leaky_out, "cargo check --lib -p leaky_member");
    let leaky_recs = parse_trace_jsonl(&trace_leaky);
    let leaky_rec = find_trace_record(&leaky_recs, "leaky_member", &["lib", "rlib"]);
    assert_eq!(leaky_rec.outcome, "remote_miss", "got {leaky_rec:?}");
    let ac_after_leaky = coord.status().await.action_cache_entries;
    assert_eq!(
        ac_after_leaky,
        ac_before_leaky + 2,
        "expected Attempt 1 + reactive Attempt 2 to add 2 AC entries (before={ac_before_leaky}, after={ac_after_leaky})"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    drop(coord);

    // 3. Simulated legacy worker (`supports_workspace_layout: true, supports_ws_manifest: false`):
    //    client activates workspace layout (`CARGO_MANIFEST_DIR=/__shardc__/ws/crates/nested/leaky_member`)
    //    but omits `ws_manifest/Cargo.toml` from `input_manifest`.
    let mut legacy_coord = TestCoordinator::start().await;
    let legacy_channel = Endpoint::from_shared(legacy_coord.coord_url.clone())
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
        .unwrap();
    let mut wrk_client = WorkerServiceClient::new(legacy_channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let (wrk_tx, wrk_rx) = mpsc::channel::<WorkerToCoordinator>(16);
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "legacy-no-ws-manifest".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: worker_summary.toolchains.clone(),
                glibc_version: worker_summary.glibc_version,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: "default".to_string(),
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: true,
                supports_workspace_layout: true,
                supports_ws_manifest: false,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                supports_out_dir_mount: true,
                max_job_memory_bytes: 0,
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: false,
                supports_dtlto_split_debuginfo: false,
            })),
        })
        .await
        .unwrap();
    let mut wrk_stream = wrk_client
        .worker_session(ReceiverStream::new(wrk_rx))
        .await
        .unwrap()
        .into_inner();
    let first = tokio::time::timeout(Duration::from_secs(5), wrk_stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker_session gRPC error")
        .expect("worker_session ended before WorkerRegistered");
    assert!(
        matches!(first.msg, Some(coordinator_to_worker::Msg::Registered(_))),
        "expected WorkerRegistered, got {first:?}"
    );
    let legacy_status = legacy_coord.status().await;
    assert!(
        legacy_status
            .workers
            .iter()
            .any(|w| w.worker_id == "legacy-no-ws-manifest" && !w.supports_ws_manifest),
        "expected legacy worker in cluster status, got {legacy_status:?}"
    );

    let legacy_env = ClientTestEnv::new();
    let legacy_cfg_path = write_client_config(
        scratch.path(),
        "shardc_legacy.toml",
        &legacy_coord.coord_url,
        true,
    );
    let legacy_target_dir = scratch.path().join("target_legacy");
    let mut legacy_cmd = legacy_env.shardc_command(
        ws.path(),
        &[
            "--config",
            legacy_cfg_path.to_str().unwrap(),
            "cargo",
            "build",
            "--lib",
            "-p",
            "leaky_member",
        ],
    );
    legacy_cmd.env("CARGO_TARGET_DIR", &legacy_target_dir);
    let cmd_task = tokio::spawn(async move { legacy_cmd.output().await.unwrap() });

    let assign = loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), wrk_stream.message())
            .await
            .expect("timed out waiting for AssignJob on legacy worker")
            .expect("worker stream gRPC error")
            .expect("worker stream ended before AssignJob");
        match msg.msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => break aj,
            Some(coordinator_to_worker::Msg::HeartbeatAck(_)) => continue,
            other => panic!("expected AssignJob on legacy worker, got {other:?}"),
        }
    };

    let req = assign
        .request
        .as_ref()
        .expect("AssignJob missing ExecuteRequest");
    assert!(
        req.normalized_env.iter().any(|ev| {
            ev.key == "CARGO_MANIFEST_DIR" && ev.value == "/__shardc__/ws/crates/nested/leaky_member"
        }),
        "expected workspace layout CARGO_MANIFEST_DIR on legacy worker, got {:?}",
        req.normalized_env
    );
    assert!(
        !req.input_manifest.iter().any(|f| {
            f.canonical_path == "ws_manifest" || f.canonical_path.starts_with("ws_manifest/")
        }),
        "expected legacy worker AssignJob to omit ws_manifest/Cargo.toml, got {:?}",
        req.input_manifest
    );

    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: assign.job_id,
                reason: "simulated".to_string(),
            })),
        })
        .await
        .unwrap();

    let legacy_out = cmd_task.await.unwrap();
    assert_output_ok(&legacy_out, "legacy worker fallback build");

    legacy_env.shutdown_daemon().await;
    drop(wrk_tx);
}

async fn run_cargo_locate_proc_macro_e2e(use_linux_ns: bool) {
    let mut coord = TestCoordinator::start().await;
    let worker_id = if use_linux_ns {
        "w-oc2-locate-linux-ns"
    } else {
        "w-oc2-locate-non-ns"
    };
    let worker = if use_linux_ns {
        let h = RealWorkerHandle::spawn_linux_ns(&coord.coord_url, worker_id);
        let summary = coord.wait_for_linux_ns_worker_ready(worker_id).await;
        assert!(
            summary.supports_ws_manifest,
            "expected linux-ns worker to advertise supports_ws_manifest=true, got {summary:?}"
        );
        h
    } else {
        let h = RealWorkerHandle::spawn_non_ns(&coord.coord_url, worker_id);
        let summary = coord.wait_for_non_ns_worker_ready(worker_id).await;
        assert!(
            summary.supports_ws_manifest,
            "expected non-ns worker to advertise supports_ws_manifest=true, got {summary:?}"
        );
        h
    };

    let env = ClientTestEnv::new();
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = [
    "crates/actual_dep",
    "crates/pm_locate",
    "crates/consumer",
]
resolver = "2"

[workspace.dependencies]
renamed_dep = { package = "actual_dep", path = "crates/actual_dep" }
"#,
    );

    write_file(
        &ws.path().join("crates/actual_dep/Cargo.toml"),
        r#"[package]
name = "actual_dep"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("crates/actual_dep/src/lib.rs"),
        "pub fn answer() -> u32 {\n    42\n}\n",
    );

    write_file(
        &ws.path().join("crates/pm_locate/Cargo.toml"),
        r#"[package]
name = "pm_locate"
version = "0.1.0"
edition = "2021"

[lib]
proc-macro = true
"#,
    );
    write_file(
        &ws.path().join("crates/pm_locate/src/lib.rs"),
        r#"extern crate proc_macro;

use proc_macro::TokenStream;
use std::fs;
use std::path::Path;
use std::process::Command;

#[proc_macro]
pub fn resolve(_input: TokenStream) -> TokenStream {
    let cargo = std::env::var("CARGO").expect("CARGO must be set inside worker sandbox");
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out = Command::new(&cargo)
        .args([
            "locate-project",
            "--workspace",
            "--message-format=plain",
            &format!("--manifest-path={manifest_dir}/Cargo.toml"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("failed spawning CARGO={cargo}: {e}"));
    assert!(
        out.status.success(),
        "cargo locate-project failed (status={}): stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let ws_manifest_path = String::from_utf8(out.stdout)
        .expect("utf8 locate-project stdout")
        .trim()
        .to_string();
    let ws_toml = fs::read_to_string(Path::new(&ws_manifest_path))
        .unwrap_or_else(|e| panic!("failed reading {ws_manifest_path}: {e}"));
    let alias = ws_toml
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            if trimmed.contains("package = \"actual_dep\"") {
                trimmed.split('=').next().map(str::trim).map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            panic!("failed resolving actual_dep alias in {ws_manifest_path}:\n{ws_toml}")
        });
    assert_eq!(alias, "renamed_dep");
    format!("pub fn resolved_via_cargo_locate() -> u32 {{ {alias}::answer() }}")
        .parse()
        .unwrap()
}
"#,
    );

    write_file(
        &ws.path().join("crates/consumer/Cargo.toml"),
        r#"[package]
name = "consumer"
version = "0.1.0"
edition = "2021"

[dependencies]
pm_locate = { path = "../pm_locate" }
renamed_dep = { workspace = true }
"#,
    );
    write_file(
        &ws.path().join("crates/consumer/src/lib.rs"),
        r#"pm_locate::resolve!();

#[test]
fn checks_resolved_via_cargo_locate() {
    assert_eq!(resolved_via_cargo_locate(), 42);
}
"#,
    );

    let cfg_path = write_client_config(scratch.path(), "shardc.toml", &coord.coord_url, true);
    let cfg_arg = cfg_path.to_str().unwrap();
    let target_dir = scratch.path().join("target");
    let trace_file = scratch.path().join("traces/cargo_locate.jsonl");

    let mut cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_arg,
            "cargo",
            "test",
            "--lib",
            "-p",
            "consumer",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, &format!("cargo test --lib -p consumer ({worker_id})"));

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("checks_resolved_via_cargo_locate ... ok"),
        "expected test pass for {worker_id}, stdout:\n{stdout}"
    );

    let recs = parse_trace_jsonl(&trace_file);
    let consumer_rec = find_trace_record(&recs, "consumer", &["test"]);
    assert_eq!(
        consumer_rec.outcome, "remote_miss",
        "expected remote_miss for consumer test ({worker_id}), got {consumer_rec:?}"
    );
    assert!(
        recs.iter().all(|r| r.outcome != "local_fallback"),
        "expected 0 local fallbacks ({worker_id}), got {recs:?}"
    );
    assert!(
        !target_dir.join(HYDRATION_LOG_FILENAME).exists(),
        "expected zero hydrations ({worker_id})"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ws_manifest_sets_cargo_locate_project_shim_for_proc_macro_crate() {
    run_cargo_locate_proc_macro_e2e(true).await;
    run_cargo_locate_proc_macro_e2e(false).await;
}

fn find_crate_depfiles(root_dir: &Path, crate_name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(".d")
                && (name == format!("{crate_name}.d")
                    || name.starts_with(&format!("{crate_name}-")))
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn split_dep_rule_target_deps(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b':' {
            let target = &line[..i];
            let deps = &line[i + 1..];
            if !target.trim().is_empty() {
                return Some((target, deps));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn split_makefile_tokens(raw: &str) -> Vec<String> {
    let bytes = raw.as_bytes();
    let mut tokens = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b' ' | b'\\' | b':' | b'#' => cur.push(next),
                _ => {
                    cur.push(b'\\');
                    cur.push(next);
                }
            }
            i += 2;
            continue;
        }
        if b.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(String::from_utf8(std::mem::take(&mut cur)).unwrap());
            }
            i += 1;
            continue;
        }
        cur.push(b);
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(String::from_utf8(cur).unwrap());
    }
    tokens
}

fn parse_depfile_dependencies(contents: &str) -> Vec<String> {
    let unfolded = contents.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut deps = Vec::new();
    for raw_line in unfolded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((_, deps_raw)) = split_dep_rule_target_deps(line) {
            deps.extend(split_makefile_tokens(deps_raw));
        }
    }
    deps
}

fn assert_ws_extra_depfiles_clean_and_resolve(target_dir: &Path, ws_root: &Path) {
    let depfiles = find_crate_depfiles(target_dir, "greptime");
    assert!(
        !depfiles.is_empty(),
        "expected greptime*.d depfile(s) under {}",
        target_dir.display()
    );

    let expected_readme = lexical_normalize(&ws_root.join("README.md"));
    let expected_data = lexical_normalize(&ws_root.join("shared/data.bin"));

    for depfile in &depfiles {
        let raw = fs::read_to_string(depfile)
            .unwrap_or_else(|e| panic!("failed reading depfile {}: {e}", depfile.display()));
        assert!(
            !raw.contains("/__shardc__"),
            "depfile {} leaked /__shardc__:\n{raw}",
            depfile.display()
        );

        let normalized_deps: Vec<PathBuf> = parse_depfile_dependencies(&raw)
            .into_iter()
            .map(|dep| lexical_normalize(&ws_root.join(dep)))
            .collect();
        assert!(
            normalized_deps.contains(&expected_readme),
            "depfile {} missing normalized README.md ({}); deps={normalized_deps:?}\nraw:\n{raw}",
            depfile.display(),
            expected_readme.display(),
        );
        assert!(
            normalized_deps.contains(&expected_data),
            "depfile {} missing normalized shared/data.bin ({}); deps={normalized_deps:?}\nraw:\n{raw}",
            depfile.display(),
            expected_data.display(),
        );
    }
}

async fn run_greptime_build(
    env: &ClientTestEnv,
    ws_root: &Path,
    cfg_path: &Path,
    target_dir: &Path,
    trace_file: &Path,
    label: &str,
) -> Vec<TraceRecord> {
    let mut cmd = env.shardc_command(
        ws_root,
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "cargo",
            "build",
            "--bin",
            "greptime",
            "-p",
            "cmd",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", target_dir)
        .env("SHARDC_TRACE_FILE", trace_file);
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, label);
    parse_trace_jsonl(trace_file)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_ws_extra_include_str_and_include_bytes_remote_compile_cache_and_invalidation() {
    let ws = TempDir::new().unwrap();
    let scratch = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        r#"[workspace]
members = ["src/cmd"]
resolver = "2"
"#,
    );
    write_file(
        &ws.path().join("README.md"),
        "# Greptime Synthetic Workspace\nInitial README content.\n",
    );
    let data_bin_path = ws.path().join("shared/data.bin");
    fs::create_dir_all(data_bin_path.parent().unwrap()).unwrap();
    fs::write(&data_bin_path, b"\x00\x01ws-extra-binary-payload\xff").unwrap();

    write_file(
        &ws.path().join("src/cmd/Cargo.toml"),
        r#"[package]
name = "cmd"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_file(
        &ws.path().join("src/cmd/src/bin/greptime.rs"),
        r#"#![doc = include_str!("../../../../README.md")]

pub const DATA: &[u8] = include_bytes!("../../../../shared/data.bin");

fn main() {
    println!("len={}", DATA.len());
}
"#,
    );

    // 1. linux-ns worker: Run 1 (remote_miss), Run 2 (remote_hit), Run 3 (invalidate README.md -> remote_miss).
    let mut coord_ns = TestCoordinator::start().await;
    let worker_ns = RealWorkerHandle::spawn_linux_ns(&coord_ns.coord_url, "w-p5-ws-extra-ns");
    let ns_summary = coord_ns
        .wait_for_linux_ns_worker_ready("w-p5-ws-extra-ns")
        .await;
    assert!(
        ns_summary.supports_ws_extra_files,
        "expected linux-ns worker to advertise supports_ws_extra_files=true, got {ns_summary:?}"
    );

    let env_ns = ClientTestEnv::new();
    let cfg_ns = write_client_config(scratch.path(), "shardc_ns.toml", &coord_ns.coord_url, true);

    let target_ns_1 = scratch.path().join("target_ns_1");
    let trace_ns_1 = scratch.path().join("traces/ns_1.jsonl");
    let recs_ns_1 = run_greptime_build(
        &env_ns,
        ws.path(),
        &cfg_ns,
        &target_ns_1,
        &trace_ns_1,
        "linux-ns Run 1 (cold)",
    )
    .await;
    let rec_ns_1 = find_trace_record(&recs_ns_1, "greptime", &["bin"]);
    assert_eq!(
        rec_ns_1.outcome, "remote_miss",
        "expected remote_miss on Run 1, got {rec_ns_1:?}"
    );
    assert_ne!(
        rec_ns_1.fallback_reason.as_deref(),
        Some("compile_error_local_fallback"),
        "unexpected compile_error_local_fallback on Run 1: {rec_ns_1:?}"
    );
    assert!(
        rec_ns_1.fallback_reason.is_none(),
        "expected no fallback_reason on Run 1, got {rec_ns_1:?}"
    );
    assert_ws_extra_depfiles_clean_and_resolve(&target_ns_1, ws.path());

    // Run 2: clean output dir, identical inputs -> AC remote_hit.
    let target_ns_2 = scratch.path().join("target_ns_2");
    let trace_ns_2 = scratch.path().join("traces/ns_2.jsonl");
    let recs_ns_2 = run_greptime_build(
        &env_ns,
        ws.path(),
        &cfg_ns,
        &target_ns_2,
        &trace_ns_2,
        "linux-ns Run 2 (clean AC hit)",
    )
    .await;
    let rec_ns_2 = find_trace_record(&recs_ns_2, "greptime", &["bin"]);
    assert_eq!(
        rec_ns_2.outcome, "remote_hit",
        "expected remote_hit on Run 2, got {rec_ns_2:?}"
    );
    assert_ws_extra_depfiles_clean_and_resolve(&target_ns_2, ws.path());

    // Run 3: modify README.md -> action_key changes -> remote_miss.
    write_file(
        &ws.path().join("README.md"),
        "# Greptime Synthetic Workspace\nUpdated README content.\n",
    );
    let target_ns_3 = scratch.path().join("target_ns_3");
    let trace_ns_3 = scratch.path().join("traces/ns_3.jsonl");
    let recs_ns_3 = run_greptime_build(
        &env_ns,
        ws.path(),
        &cfg_ns,
        &target_ns_3,
        &trace_ns_3,
        "linux-ns Run 3 (README.md invalidated)",
    )
    .await;
    let rec_ns_3 = find_trace_record(&recs_ns_3, "greptime", &["bin"]);
    assert_eq!(
        rec_ns_3.outcome, "remote_miss",
        "expected remote_miss after README.md edit on Run 3, got {rec_ns_3:?}"
    );
    assert!(
        rec_ns_3.fallback_reason.is_none(),
        "expected no fallback_reason on Run 3, got {rec_ns_3:?}"
    );
    assert_ws_extra_depfiles_clean_and_resolve(&target_ns_3, ws.path());

    env_ns.shutdown_daemon().await;
    worker_ns.shutdown().await;
    drop(coord_ns);

    // 2. non-ns worker (sandbox_mode = "none", supports_ws_extra_files = true): compiles remotely.
    let mut coord_non_ns = TestCoordinator::start().await;
    let worker_non_ns =
        RealWorkerHandle::spawn_non_ns(&coord_non_ns.coord_url, "w-p5-ws-extra-non-ns");
    let non_ns_summary = coord_non_ns
        .wait_for_non_ns_worker_ready("w-p5-ws-extra-non-ns")
        .await;
    assert!(
        non_ns_summary.supports_ws_extra_files,
        "expected non-ns worker to advertise supports_ws_extra_files=true, got {non_ns_summary:?}"
    );

    let env_non_ns = ClientTestEnv::new();
    let cfg_non_ns =
        write_client_config(scratch.path(), "shardc_non_ns.toml", &coord_non_ns.coord_url, true);
    let target_non_ns = scratch.path().join("target_non_ns");
    let trace_non_ns = scratch.path().join("traces/non_ns.jsonl");
    let recs_non_ns = run_greptime_build(
        &env_non_ns,
        ws.path(),
        &cfg_non_ns,
        &target_non_ns,
        &trace_non_ns,
        "non-ns worker remote compile",
    )
    .await;
    let rec_non_ns = find_trace_record(&recs_non_ns, "greptime", &["bin"]);
    assert_eq!(
        rec_non_ns.outcome, "remote_miss",
        "expected remote_miss on non-ns worker, got {rec_non_ns:?}"
    );
    assert!(
        rec_non_ns.fallback_reason.is_none(),
        "expected no fallback_reason on non-ns worker, got {rec_non_ns:?}"
    );
    assert_ws_extra_depfiles_clean_and_resolve(&target_non_ns, ws.path());

    env_non_ns.shutdown_daemon().await;
    worker_non_ns.shutdown().await;
    drop(coord_non_ns);

    // 3. Simulated legacy worker (supports_workspace_layout: true, supports_ws_extra_files: false):
    //    client omits ws_extra/ (no coordinator protocol rejection), falls back locally cleanly, and succeeds.
    let mut legacy_coord = TestCoordinator::start().await;
    let legacy_channel = Endpoint::from_shared(legacy_coord.coord_url.clone())
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
        .unwrap();
    let mut wrk_client = WorkerServiceClient::new(legacy_channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let (wrk_tx, wrk_rx) = mpsc::channel::<WorkerToCoordinator>(16);
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: "legacy-no-ws-extra".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                toolchains: ns_summary.toolchains.clone(),
                glibc_version: ns_summary.glibc_version,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: "default".to_string(),
                sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
                supports_manifest_dir_mount: true,
                supports_workspace_layout: true,
                supports_ws_manifest: true,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                supports_out_dir_mount: true,
                max_job_memory_bytes: 0,
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: false,
                supports_dtlto_split_debuginfo: false,
            })),
        })
        .await
        .unwrap();
    let mut wrk_stream = wrk_client
        .worker_session(ReceiverStream::new(wrk_rx))
        .await
        .unwrap()
        .into_inner();
    let first = tokio::time::timeout(Duration::from_secs(5), wrk_stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker_session gRPC error")
        .expect("worker_session ended before WorkerRegistered");
    assert!(
        matches!(first.msg, Some(coordinator_to_worker::Msg::Registered(_))),
        "expected WorkerRegistered, got {first:?}"
    );
    let legacy_status = legacy_coord.status().await;
    assert!(
        legacy_status
            .workers
            .iter()
            .any(|w| w.worker_id == "legacy-no-ws-extra"
                && w.supports_workspace_layout
                && !w.supports_ws_extra_files),
        "expected legacy worker in cluster status, got {legacy_status:?}"
    );

    let legacy_env = ClientTestEnv::new();
    let legacy_cfg_path = write_client_config(
        scratch.path(),
        "shardc_legacy_ws_extra.toml",
        &legacy_coord.coord_url,
        true,
    );
    let legacy_target_dir = scratch.path().join("target_legacy_ws_extra");
    let legacy_trace = scratch.path().join("traces/legacy_ws_extra.jsonl");
    let mut legacy_cmd = legacy_env.shardc_command(
        ws.path(),
        &[
            "--config",
            legacy_cfg_path.to_str().unwrap(),
            "cargo",
            "build",
            "--bin",
            "greptime",
            "-p",
            "cmd",
        ],
    );
    legacy_cmd
        .env("CARGO_TARGET_DIR", &legacy_target_dir)
        .env("SHARDC_TRACE_FILE", &legacy_trace);
    let cmd_task = tokio::spawn(async move { legacy_cmd.output().await.unwrap() });

    let assign = loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), wrk_stream.message())
            .await
            .expect("timed out waiting for AssignJob on legacy worker")
            .expect("worker stream gRPC error")
            .expect("worker stream ended before AssignJob");
        match msg.msg {
            Some(coordinator_to_worker::Msg::AssignJob(aj)) => break aj,
            Some(coordinator_to_worker::Msg::HeartbeatAck(_)) => continue,
            other => panic!("expected AssignJob on legacy worker, got {other:?}"),
        }
    };

    let req = assign
        .request
        .as_ref()
        .expect("AssignJob missing ExecuteRequest");
    assert!(
        req.normalized_env.iter().any(|ev| {
            ev.key == "CARGO_MANIFEST_DIR" && ev.value == "/__shardc__/ws/src/cmd"
        }),
        "expected workspace layout CARGO_MANIFEST_DIR on legacy worker, got {:?}",
        req.normalized_env
    );
    assert!(
        !req.input_manifest.iter().any(|f| {
            f.canonical_path == "ws_extra" || f.canonical_path.starts_with(WS_EXTRA_PREFIX)
        }),
        "expected legacy worker AssignJob to omit ws_extra/, got {:?}",
        req.input_manifest
    );

    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                job_id: assign.job_id,
                reason: "simulated".to_string(),
            })),
        })
        .await
        .unwrap();

    let legacy_out = cmd_task.await.unwrap();
    assert_output_ok(&legacy_out, "legacy worker fallback build");
    let legacy_recs = parse_trace_jsonl(&legacy_trace);
    let legacy_rec = find_trace_record(&legacy_recs, "greptime", &["bin"]);
    assert_eq!(
        legacy_rec.outcome, "local_fallback",
        "expected local_fallback on simulated legacy worker, got {legacy_rec:?}"
    );

    legacy_env.shutdown_daemon().await;
    drop(wrk_tx);
}
