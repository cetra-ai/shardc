use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use many_rusts::client::wrap::run_wrap_captured;
use many_rusts::config::Config;
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::{ClusterStatus, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES};
use many_rusts::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};

struct TestCluster {
    _coord_dir: TempDir,
    worker_dir: TempDir,
    coord_url: String,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
    worker_shutdown: Option<oneshot::Sender<()>>,
    worker_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for TestCluster {
    fn drop(&mut self) {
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

    fn client_config(&self, no_cache: bool) -> Config {
        let mut cfg = Config::default();
        cfg.client.coordinator_url = self.coord_url.clone();
        cfg.client.no_cache = no_cache;
        cfg
    }
}

async fn start_test_cluster() -> TestCluster {
    let coord_dir = TempDir::new().unwrap();
    let worker_dir = TempDir::new().unwrap();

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
    worker_cfg.worker.allow_root = true;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let worker_task = tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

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
        worker_dir,
        coord_url,
        exec_client,
        coord_task,
        worker_shutdown: Some(shutdown_tx),
        worker_task: Some(worker_task),
    }
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

#[tokio::test]
async fn e2e_remote_rlib_compile_link_and_run() {
    let mut cluster = start_test_cluster().await;
    let cfg = cluster.client_config(false);

    // 1. Without --out-dir (writes to cwd)
    let dir1 = TempDir::new().unwrap();
    fs::write(
        dir1.path().join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    let out1 = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "mylib",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "lib.rs",
        ]),
        dir1.path(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out1.exit_code,
        0,
        "remote rlib compile without --out-dir failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rlib1 = dir1.path().join("libmylib.rlib");
    assert!(rlib1.is_file(), "expected {} on disk", rlib1.display());

    let st = cluster.status().await;
    assert!(
        st.action_cache_entries >= 1,
        "expected action_cache_entries >= 1 (proving remote execution), got {}",
        st.action_cache_entries
    );

    // 2. With --out-dir
    let dir2 = TempDir::new().unwrap();
    let out_dir2 = dir2.path().join("custom_out");
    fs::write(
        dir2.path().join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    let out_dir2_str = out_dir2.to_string_lossy().to_string();
    let out2 = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "mylib",
            "--crate-type=rlib",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir2_str,
            "lib.rs",
        ]),
        dir2.path(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out2.exit_code,
        0,
        "remote rlib compile with --out-dir failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let rlib2 = out_dir2.join("libmylib.rlib");
    assert!(rlib2.is_file(), "expected {} on disk", rlib2.display());

    // 3. Link local binary against remote .rlib, execute, assert stdout == "42"
    let bin_dir = TempDir::new().unwrap();
    let main_rs = bin_dir.path().join("main.rs");
    let bin_path = bin_dir.path().join("app");
    fs::write(
        &main_rs,
        "fn main() { println!(\"{}\", mylib::add(20, 22)); }\n",
    )
    .unwrap();

    let link_out = Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--extern",
            &format!("mylib={}", rlib2.display()),
            "-o",
            &bin_path.to_string_lossy(),
            &main_rs.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        link_out.status.success(),
        "local binary link failed: {}",
        String::from_utf8_lossy(&link_out.stderr)
    );

    let run_out = Command::new(&bin_path).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "42");
}

#[tokio::test]
async fn e2e_action_cache_hit_on_repeat() {
    let mut cluster = start_test_cluster().await;
    let cfg = cluster.client_config(false);

    let src = "pub fn mul(a: i32, b: i32) -> i32 { a * b }\n";

    let dir1 = TempDir::new().unwrap();
    fs::write(dir1.path().join("lib.rs"), src).unwrap();
    let out1 = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "mycache",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "lib.rs",
        ]),
        dir1.path(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(out1.exit_code, 0);
    assert!(dir1.path().join("libmycache.rlib").is_file());

    let st1 = cluster.status().await;
    assert_eq!(st1.action_cache_entries, 1);
    assert_eq!(st1.action_cache_hits, 0);

    // Shut down the worker and verify GetClusterStatus reports zero workers.
    cluster.shutdown_worker().await;

    // Repeat compile in a clean directory; must succeed purely from Coordinator Action Cache.
    let dir2 = TempDir::new().unwrap();
    fs::write(dir2.path().join("lib.rs"), src).unwrap();
    let out2 = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "mycache",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "lib.rs",
        ]),
        dir2.path(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(out2.exit_code, 0);
    assert!(dir2.path().join("libmycache.rlib").is_file());

    let st2 = cluster.status().await;
    assert_eq!(st2.action_cache_hits, 1);
}

#[tokio::test]
async fn e2e_no_cache_bypasses_read_and_write() {
    let mut cluster = start_test_cluster().await;

    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        "pub fn sub(a: i32, b: i32) -> i32 { a - b }\n",
    )
    .unwrap();
    let args = s(&[
        "--crate-name",
        "nocachelib",
        "--crate-type",
        "rlib",
        "--edition",
        "2021",
        "lib.rs",
    ]);

    // 1. no_cache = true -> bypasses write
    let cfg_no_cache = cluster.client_config(true);
    let out1 = run_wrap_captured(&cfg_no_cache, Path::new("rustc"), &args, dir.path(), None)
        .await
        .unwrap();
    assert_eq!(out1.exit_code, 0);

    let st1 = cluster.status().await;
    assert!(st1.cas_blob_count >= 1);
    assert_eq!(st1.action_cache_entries, 0);
    assert_eq!(st1.action_cache_hits, 0);

    // 2. no_cache = false -> populates Action Cache
    let cfg_cached = cluster.client_config(false);
    let out2 = run_wrap_captured(&cfg_cached, Path::new("rustc"), &args, dir.path(), None)
        .await
        .unwrap();
    assert_eq!(out2.exit_code, 0);

    let st2 = cluster.status().await;
    assert_eq!(st2.action_cache_entries, 1);
    assert_eq!(st2.action_cache_hits, 0);

    // 3. no_cache = true -> bypasses read
    let out3 = run_wrap_captured(&cfg_no_cache, Path::new("rustc"), &args, dir.path(), None)
        .await
        .unwrap();
    assert_eq!(out3.exit_code, 0);

    let st3 = cluster.status().await;
    assert_eq!(st3.action_cache_hits, 0);
}

#[tokio::test]
async fn e2e_compile_error_normalized_and_not_cached() {
    let mut cluster = start_test_cluster().await;
    let cfg = cluster.client_config(false);

    let dir = TempDir::new().unwrap();
    let broken_path = dir.path().join("broken.rs");
    fs::write(&broken_path, "pub fn broken() -> i32 { \"not_an_int\" }\n").unwrap();

    let out = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "broken",
            "--crate-type",
            "rlib",
            "--emit=dep-info,link",
            "--edition",
            "2021",
            "broken.rs",
        ]),
        dir.path(),
        None,
    )
    .await
    .unwrap();

    assert_ne!(out.exit_code, 0);

    let st = cluster.status().await;
    assert!(
        st.cas_blob_count >= 1,
        "expected input uploaded to CAS, proving remote execution"
    );
    assert_eq!(st.action_cache_entries, 0);

    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let broken_str = broken_path.to_string_lossy();
    let worker_dir_str = cluster.worker_dir.path().to_string_lossy();
    assert!(
        stderr_str.contains(broken_str.as_ref()),
        "stderr must contain client's real path {broken_str}, got:\n{stderr_str}"
    );
    assert!(
        !stderr_str.contains("/__many_rusts__"),
        "stderr must not leak /__many_rusts__, got:\n{stderr_str}"
    );
    assert!(
        !stderr_str.contains(worker_dir_str.as_ref()),
        "stderr must not leak worker dir {worker_dir_str}, got:\n{stderr_str}"
    );
    assert!(!dir.path().join("libbroken.rlib").exists());
}

#[tokio::test]
async fn e2e_fallback_when_coordinator_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);

    let mut cfg = Config::default();
    cfg.client.coordinator_url = format!("http://{closed_addr}");

    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        "pub fn fallback_ok() -> i32 { 7 }\n",
    )
    .unwrap();

    let out = run_wrap_captured(
        &cfg,
        Path::new("rustc"),
        &s(&[
            "--crate-name",
            "fallbacklib",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "lib.rs",
        ]),
        dir.path(),
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        out.exit_code,
        0,
        "local fallback failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join("libfallbacklib.rlib").is_file());
}
