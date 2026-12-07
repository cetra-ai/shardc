use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use many_rusts::client::daemon::{DaemonClient, DaemonRequest};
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

const SANITIZED_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "MANY_RUSTS_DISABLE",
    "MANY_RUSTS_NO_CACHE",
    "MANY_RUSTS_CONFIG",
    "MANY_RUSTS_WRAPPER_MODE",
    "MANY_RUSTS_COLOCATED_WORKER",
    "MANY_RUSTS_MAX_LOCAL_JOBS",
    "MANY_RUSTS_MAX_CARGO_JOBS",
    "MANY_RUSTS_HEDGE_DELAY_MS",
    "MANY_RUSTS_BWOB",
    "RUSTDOC",
    "MANY_RUSTS_REAL_RUSTDOC",
    "RUSTC_WORKSPACE_WRAPPER",
];

struct TestCluster {
    _coord_dir: TempDir,
    _worker_dir: TempDir,
    _client_dir: TempDir,
    client_data_dir: PathBuf,
    daemon_socket: PathBuf,
    xdg_config_home: PathBuf,
    cargo_home: PathBuf,
    pin_stable_toolchain: bool,
    coord_url: String,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
    worker_shutdown: Option<oneshot::Sender<()>>,
    worker_task: Option<JoinHandle<anyhow::Result<()>>>,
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

impl Drop for TestCluster {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
        if let Some(tx) = self.worker_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.worker_task.take() {
            handle.abort();
        }
        self.coord_task.abort();
    }
}

impl TestCluster {
    async fn shutdown(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
    }
    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn shutdown_worker(&mut self) {
        if let Some(tx) = self.worker_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.worker_task.take() {
            let res = handle.await.expect("worker task panicked");
            res.expect("worker exited with error");
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = self.status().await;
            if st.workers.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker unregister, still have {} workers",
                st.workers.len()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn cargo_command(&self, workspace_dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(workspace_dir)
            .args(args)
            .env("RUSTC_WRAPPER", env!("CARGO_BIN_EXE_many-rusts"))
            .env("MANY_RUSTS_COORDINATOR", &self.coord_url)
            .env("MANY_RUSTS_DATA_DIR", &self.client_data_dir)
            .env("MANY_RUSTS_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if self.pin_stable_toolchain {
            cmd.env("RUSTUP_TOOLCHAIN", "stable");
        }
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd
    }

    async fn run_cargo(&self, workspace_dir: &Path, args: &[&str]) -> Output {
        self.run_cargo_with_env(workspace_dir, args, &[]).await
    }

    async fn run_cargo_with_env(
        &self,
        workspace_dir: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = self.cargo_command(workspace_dir, args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output()
            .await
            .expect("failed to execute cargo subprocess")
    }
}

async fn start_test_cluster() -> TestCluster {
    let coord_dir = TempDir::new().unwrap();
    let worker_dir = TempDir::new().unwrap();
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

    let coord_cfg = Config {
        data_dir: Some(coord_dir.path().to_path_buf()),
        ..Config::default()
    };
    let state = CoordinatorState::open(&coord_cfg).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let coord_url = format!("http://{addr}");

    let coord_task = tokio::spawn(async move {
        let _ = serve_coordinator_on_listener(listener, Arc::clone(&state)).await;
    });

    let mut worker_cfg = Config {
        data_dir: Some(worker_dir.path().to_path_buf()),
        ..Config::default()
    };
    worker_cfg.worker.coordinator_url = coord_url.clone();
    worker_cfg.worker.max_concurrent_jobs = 1;
    worker_cfg.worker.allow_root = true;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let worker_task =
        tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

    let channel = Endpoint::from_shared(coord_url.clone())
        .unwrap()
        .connect_timeout(Duration::from_secs(5))
        .connect()
        .await
        .unwrap();
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if !st.workers.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker to register"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    TestCluster {
        _coord_dir: coord_dir,
        _worker_dir: worker_dir,
        _client_dir: client_dir,
        client_data_dir,
        daemon_socket,
        xdg_config_home,
        cargo_home,
        pin_stable_toolchain,
        coord_url,
        exec_client,
        coord_task,
        worker_shutdown: Some(shutdown_tx),
        worker_task: Some(worker_task),
    }
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn assert_cargo_ok(out: &Output, context: &str) {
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
    assert!(
        out.status.success(),
        "binary {} failed: {}",
        bin_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn create_standard_workspace(root: &Path) {
    write_file(
        &root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"mid_lib\", \"app\"]\n",
    );

    write_file(
        &root.join("core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &root.join("core_lib/src/lib.rs"),
        "pub fn core_val() -> i32 {\n    20\n}\n",
    );

    write_file(
        &root.join("mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    );
    write_file(
        &root.join("mid_lib/src/lib.rs"),
        "pub fn mid_val() -> i32 {\n    core_lib::core_val() + 22\n}\n",
    );

    write_file(
        &root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\n",
    );
    write_file(
        &root.join("app/src/main.rs"),
        "fn main() {\n    println!(\"ws:{}\", mid_lib::mid_val());\n}\n",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_workspace_release_build_and_cache_hit() {
    let mut cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();
    create_standard_workspace(ws.path());

    let out1 = cluster
        .run_cargo(ws.path(), &["build", "--release"])
        .await;
    assert_cargo_ok(&out1, "first cargo build --release");

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let st1 = cluster.status().await;
    assert!(
        st1.action_cache_entries >= 2,
        "expected action_cache_entries >= 2 (core_lib + mid_lib), got {}",
        st1.action_cache_entries
    );

    let clean_out = cluster.run_cargo(ws.path(), &["clean"]).await;
    assert_cargo_ok(&clean_out, "cargo clean");
    assert!(!app_bin.exists(), "expected cargo clean to remove app");

    cluster.shutdown_worker().await;

    let out2 = cluster
        .run_cargo(ws.path(), &["build", "--release"])
        .await;
    assert_cargo_ok(&out2, "cached cargo build --release with worker stopped");

    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let st2 = cluster.status().await;
    assert!(
        st2.action_cache_hits >= 2,
        "expected action_cache_hits >= 2, got {}",
        st2.action_cache_hits
    );
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_build_rs_out_dir_and_rustc_env() {
    let mut cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"gen_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("gen_lib/Cargo.toml"),
        "[package]\nname = \"gen_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("gen_lib/build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("gen.rs"), "pub const GENERATED_VAL: i32 = 1337;\n").unwrap();
    println!("cargo:rustc-env=MY_BUILD_TAG=from-build-rs");
}
"#,
    );
    write_file(
        &ws.path().join("gen_lib/src/sub/mod.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));

pub fn build_tag() -> &'static str {
    env!("MY_BUILD_TAG")
}
"#,
    );
    write_file(
        &ws.path().join("gen_lib/src/lib.rs"),
        "pub mod sub;\n\npub fn info() -> (&'static str, i32) {\n    (sub::build_tag(), sub::GENERATED_VAL)\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngen_lib = { path = \"../gen_lib\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    let (tag, val) = gen_lib::info();\n    println!(\"{tag}:{val}\");\n}\n",
    );

    let out = cluster
        .run_cargo(ws.path(), &["build", "--release"])
        .await;
    assert_cargo_ok(&out, "cargo build --release with build.rs");

    let st = cluster.status().await;
    assert!(
        st.action_cache_entries >= 1,
        "expected action_cache_entries >= 1 for gen_lib, got {}",
        st.action_cache_entries
    );

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "from-build-rs:1337");
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_proc_macro_local_and_consumer_remote() {
    let mut cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"my_macro\", \"consumer\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("my_macro/Cargo.toml"),
        "[package]\nname = \"my_macro\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.path().join("my_macro/src/lib.rs"),
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn answer(_input: TokenStream) -> TokenStream {
    "99".parse().unwrap()
}
"#,
    );
    write_file(
        &ws.path().join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmy_macro = { path = \"../my_macro\" }\n",
    );
    write_file(
        &ws.path().join("consumer/src/lib.rs"),
        "pub fn get_answer() -> i32 {\n    my_macro::answer!()\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nconsumer = { path = \"../consumer\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"macro:{}\", consumer::get_answer());\n}\n",
    );

    let out = cluster
        .run_cargo(ws.path(), &["build", "--release", "-p", "app"])
        .await;
    assert_cargo_ok(&out, "cargo build --release with proc-macro");

    let st = cluster.status().await;
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let expected_ac_entries = 2;
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let expected_ac_entries = 1;
    assert_eq!(
        st.action_cache_entries, expected_ac_entries,
        "expected {expected_ac_entries} remote action cache entries (consumer + global remote my_macro on Linux glibc), got {}",
        st.action_cache_entries
    );

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "macro:99");
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_incremental_dev_preserves_freshness() {
    let cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();
    create_standard_workspace(ws.path());

    let out1 = cluster.run_cargo(ws.path(), &["build"]).await;
    assert_cargo_ok(&out1, "first dev cargo build");

    let app_bin = ws.path().join("target/debug/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "ws:42");

    let out2 = cluster.run_cargo(ws.path(), &["build"]).await;
    assert_cargo_ok(&out2, "second dev cargo build");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        !stderr2.contains("Compiling "),
        "expected 0 recompiles on second dev build, got stderr:\n{stderr2}"
    );
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_check_remote_on_bin() {
    let mut cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();
    create_standard_workspace(ws.path());

    let out = cluster
        .run_cargo_with_env(ws.path(), &["check"], &[("CARGO_INCREMENTAL", "0")])
        .await;
    assert_cargo_ok(&out, "CARGO_INCREMENTAL=0 cargo check");

    let st = cluster.status().await;
    assert!(
        st.action_cache_entries >= 3,
        "expected action_cache_entries >= 3 (core_lib, mid_lib, app check), got {}",
        st.action_cache_entries
    );
    cluster.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cargo_option_env_mismatch_falls_back_cleanly() {
    let mut cluster = start_test_cluster().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"flag_lib\", \"app\"]\n",
    );
    write_file(
        &ws.path().join("flag_lib/Cargo.toml"),
        "[package]\nname = \"flag_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("flag_lib/src/lib.rs"),
        r#"pub fn flag_value() -> &'static str {
    option_env!("UNFORWARDED_TEST_FLAG").unwrap_or("unset")
}
"#,
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nflag_lib = { path = \"../flag_lib\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", flag_lib::flag_value());\n}\n",
    );

    let extra = &[("UNFORWARDED_TEST_FLAG", "secret_ok")];
    let out1 = cluster
        .run_cargo_with_env(ws.path(), &["build", "--release"], extra)
        .await;
    assert_cargo_ok(&out1, "first cargo build --release with UNFORWARDED_TEST_FLAG");

    let st1 = cluster.status().await;
    assert!(
        st1.action_cache_entries >= 1,
        "expected action_cache_entries >= 1 (proving remote flag_lib compile caught by env-dep), got {}",
        st1.action_cache_entries
    );

    let app_bin = ws.path().join("target/release/app");
    assert_eq!(run_binary_stdout(&app_bin).await, "secret_ok");

    let out2 = cluster
        .run_cargo_with_env(ws.path(), &["build", "--release"], extra)
        .await;
    assert_cargo_ok(&out2, "second cargo build --release with UNFORWARDED_TEST_FLAG");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        !stderr2.contains("Compiling "),
        "expected second build to stay fresh (no dirty loop), got stderr:\n{stderr2}"
    );
    cluster.shutdown().await;
}
