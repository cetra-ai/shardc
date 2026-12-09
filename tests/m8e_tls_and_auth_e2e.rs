#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use many_rusts::client::daemon::{DaemonClient, DaemonRequest};
use many_rusts::client::trace::TraceRecord;
use many_rusts::config::Config;
use many_rusts::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use many_rusts::proto::cas_service_client::CasServiceClient;
use many_rusts::proto::execution_service_client::ExecutionServiceClient;
use many_rusts::proto::worker_service_client::WorkerServiceClient;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use many_rusts::proto::{MAX_INLINE_OUTPUT_FILE_BYTES, WorkerSummary};
use many_rusts::proto::{
    ClusterStatus, FindMissingBlobsRequest, GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES,
    WorkerToCoordinator,
};
use many_rusts::transport::{CoordinatorChannel, CoordinatorClientTransport};
use many_rusts::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use walkdir::WalkDir;

const MANY_RUSTS_BIN: &str = env!("CARGO_BIN_EXE_many-rusts");
const SECRET_TOKEN: &str = "m8e-secret-token-0123456789";
const WRONG_TOKEN: &str = "m8e-wrong-token-9876543210";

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
    "XDG_CONFIG_HOME",
    "MANY_RUSTS_DISABLE",
    "MANY_RUSTS_NO_CACHE",
    "MANY_RUSTS_CONFIG",
    "MANY_RUSTS_WRAPPER_MODE",
    "MANY_RUSTS_COLOCATED_WORKER",
    "MANY_RUSTS_MAX_LOCAL_JOBS",
    "MANY_RUSTS_MAX_CARGO_JOBS",
    "MANY_RUSTS_HEDGE_DELAY_MS",
    "MANY_RUSTS_CGU_SHARDING",
    "MANY_RUSTS_WORKER_CGU_SHARDING",
    "MANY_RUSTS_COORDINATOR",
    "MANY_RUSTS_COORDINATOR_QUEUE_WAIT_MS",
    "MANY_RUSTS_COORDINATOR_BWOB_QUEUE_WAIT_MS",
    "MANY_RUSTS_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "MANY_RUSTS_COORDINATOR_CGU_MAX_SHARDS",
    "MANY_RUSTS_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "MANY_RUSTS_CLIENT_CACHE_LINKED_BINARIES",
    "MANY_RUSTS_CLIENT_CACHE_C_COMPILES",
    "MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS",
    "MANY_RUSTS_TRACE_FILE",
    "MANY_RUSTS_WORKER_MAX_JOBS",
    "MANY_RUSTS_WORKER_AUTO_INSTALL",
    "MANY_RUSTS_WORKER_ID",
    "MANY_RUSTS_WORK_DIR",
    "MANY_RUSTS_DATA_DIR",
    "MANY_RUSTS_DAEMON_SOCKET",
    "MANY_RUSTS_BWOB",
    "MANY_RUSTS_BWOB_LOCAL_OVERFLOW",
    "MANY_RUSTS_BWOB_MAX_LOCAL_HYDRATE_BYTES",
    "MANY_RUSTS_BWOB_MAX_EXTERNAL_STATIC_BYTES",
    "MANY_RUSTS_DIRECT_FETCH",
    "MANY_RUSTS_COORDINATOR_TLS_CERT",
    "MANY_RUSTS_COORDINATOR_TLS_KEY",
    "MANY_RUSTS_COORDINATOR_AUTH_TOKEN_FILE",
    "MANY_RUSTS_TLS_CA_CERT",
    "MANY_RUSTS_CLIENT_TLS_CA_CERT",
    "MANY_RUSTS_WORKER_TLS_CA_CERT",
    "MANY_RUSTS_AUTH_TOKEN_FILE",
    "MANY_RUSTS_CLIENT_AUTH_TOKEN_FILE",
    "MANY_RUSTS_WORKER_AUTH_TOKEN_FILE",
    "MANY_RUSTS_AUTH_TOKEN",
    "MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN",
    "LD_LIBRARY_PATH",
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

fn run_openssl(args: &[&str], context: &str) {
    let out = std::process::Command::new("openssl")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke openssl ({context}): {e}"));
    assert!(
        out.status.success(),
        "openssl {context} failed (exit {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn generate_ephemeral_test_pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    fs::create_dir_all(dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let server_key = dir.join("server.key");
    let server_csr = dir.join("server.csr");
    let server_ext = dir.join("server.ext");
    let server_pem = dir.join("server.pem");

    run_openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=many-rusts-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        "generate test CA",
    );

    run_openssl(
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            server_key.to_str().unwrap(),
            "-out",
            server_csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ],
        "generate server CSR",
    );

    fs::write(
        &server_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    run_openssl(
        &[
            "x509",
            "-req",
            "-in",
            server_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            server_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            server_ext.to_str().unwrap(),
        ],
        "sign server leaf cert",
    );

    (ca_pem, server_pem, server_key)
}

fn write_auth_token_file(path: &Path, token: &str) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, format!("{token}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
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
        .filter(|line| !line.trim().is_empty())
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

#[cfg(all(target_os = "linux", target_env = "gnu"))]
async fn run_binary_stdout(bin: &Path) -> String {
    let out = Command::new(bin)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin.display()));
    assert_output_ok(&out, &format!("run binary {}", bin.display()));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    state: Arc<CoordinatorState>,
    exec_client: ExecutionServiceClient<CoordinatorChannel>,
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
    async fn start_configured(
        tls_pair: Option<(PathBuf, PathBuf)>,
        auth_token_file: Option<PathBuf>,
        client_ca_cert: Option<PathBuf>,
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        let is_tls = tls_pair.is_some();
        if let Some((cert, key)) = tls_pair {
            coord_cfg.coordinator.tls_cert = Some(cert);
            coord_cfg.coordinator.tls_key = Some(key);
        }
        coord_cfg.coordinator.auth_token_file = auth_token_file.clone();
        coord_cfg.coordinator.enable_bitcode_sharding = false;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let scheme = if is_tls { "https" } else { "http" };
        let coord_url = format!("{scheme}://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let client_transport = CoordinatorClientTransport::new(
            client_ca_cert.as_deref(),
            auth_token_file.as_deref(),
            None,
            !is_tls && auth_token_file.is_some(),
        )
        .unwrap();
        let channel = client_transport
            .connect_channel(&coord_url, Duration::from_secs(5), None)
            .await
            .unwrap();
        let exec_client = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _owned_dir: owned_dir,
            coord_url,
            state,
            exec_client,
            coord_task: Some(coord_task),
        }
    }

    async fn start_https_with_auth(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        auth_token_file: PathBuf,
    ) -> Self {
        Self::start_configured(
            Some((server_pem, server_key)),
            Some(auth_token_file),
            Some(ca_pem),
        )
        .await
    }

    async fn start_http_with_auth(auth_token_file: PathBuf) -> Self {
        Self::start_configured(None, Some(auth_token_file), None).await
    }

    async fn start_http_unauth() -> Self {
        Self::start_configured(None, None, None).await
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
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
        let deadline = Instant::now() + Duration::from_secs(30);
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

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    async fn wait_for_worker_sysroot_lld_ready(&mut self, worker_id: &str) -> WorkerSummary {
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
                "timed out waiting for worker {worker_id} sysroot lld readiness; last status: {st:?}"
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
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        cas_listen: Option<String>,
        cas_advertise: Option<String>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.cas_listen = cas_listen;
        worker_cfg.worker.cas_advertise = cas_advertise;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(
                &worker_cfg,
                shutdown_rx,
                Some(PathBuf::from(MANY_RUSTS_BIN)),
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
    toolchain_hint: Option<String>,
}

impl Drop for ClientTestEnv {
    fn drop(&mut self) {
        send_sync_daemon_shutdown(&self.daemon_socket);
    }
}

impl ClientTestEnv {
    async fn new_with_stable_fallback() -> Self {
        let pin_stable = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success());
        Self::new(pin_stable.then(|| "stable".to_string()))
    }

    fn new(toolchain_hint: Option<String>) -> Self {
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
            toolchain_hint,
        }
    }

    fn many_rusts_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(MANY_RUSTS_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("MANY_RUSTS_COLOCATED_WORKER", "1")
            .env("MANY_RUSTS_BWOB", "1")
            .env("MANY_RUSTS_DATA_DIR", &self.client_data_dir)
            .env("MANY_RUSTS_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        if let Some(ref hint) = self.toolchain_hint {
            cmd.env("RUSTUP_TOOLCHAIN", hint);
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

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8e_e2e_https_and_bearer_token_full_build_and_status() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let token_path = write_auth_token_file(&sec_dir.path().join("cluster.token"), SECRET_TOKEN);

    let mut coord = TestCoordinator::start_https_with_auth(
        ca_pem.clone(),
        server_pem,
        server_key,
        token_path.clone(),
    )
    .await;
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m8e-t1",
        Some(ca_pem.clone()),
        Some(token_path.clone()),
        None,
        None,
    );
    coord.wait_for_worker_sysroot_lld_ready("w-m8e-t1").await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"greeter\", \"app\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.path().join("greeter/Cargo.toml"),
        "[package]\nname = \"greeter\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("greeter/src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"m8e-tls-ok:42\"\n}\n",
    );
    write_file(
        &ws.path().join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngreeter = { path = \"../greeter\" }\n",
    );
    write_file(
        &ws.path().join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", greeter::greet());\n}\n",
    );

    let cfg_path = ws.path().join("many-rusts.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
            token_path.display(),
        ),
    );
    let cfg_arg = cfg_path.to_str().unwrap();

    let status_out = env
        .many_rusts_command(ws.path(), &["--config", cfg_arg, "status"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&status_out, "m8e t1 status");
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("Online workers: 1"),
        "expected Online workers: 1 in status stdout:\n{status_stdout}"
    );
    assert!(
        status_stdout.contains("w-m8e-t1"),
        "expected worker id w-m8e-t1 in status stdout:\n{status_stdout}"
    );

    let target1 = ws.path().join("target1");
    let trace1 = ws.path().join("traces/cold.jsonl");
    let mut cmd1 = env.many_rusts_command(
        ws.path(),
        &["--config", cfg_arg, "--bwob", "cargo", "build"],
    );
    cmd1.env("CARGO_TARGET_DIR", &target1)
        .env("MANY_RUSTS_TRACE_FILE", &trace1)
        .env("MANY_RUSTS_CLIENT_CACHE_C_COMPILES", "0");
    let out1 = cmd1.output().await.unwrap();
    assert_output_ok(&out1, "m8e t1 cold cargo build");

    let recs1 = parse_trace_jsonl(&trace1);
    for expected_crate in ["greeter", "app"] {
        let rec = recs1
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(expected_crate) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing TraceRecord for {expected_crate} in {recs1:?}"));
        assert_eq!(
            rec.outcome, "remote_miss",
            "expected cold remote_miss for {expected_crate}, got {rec:?}"
        );
        assert_eq!(rec.exit_code, 0);
        assert!(
            rec.fallback_reason.is_none(),
            "unexpected fallback_reason for {expected_crate}: {rec:?}"
        );
    }

    let bin1 = target1.join("debug/app");
    assert_eq!(run_binary_stdout(&bin1).await, "m8e-tls-ok:42\n");

    let target2 = ws.path().join("target2");
    let trace2 = ws.path().join("traces/warm.jsonl");
    let mut cmd2 = env.many_rusts_command(
        ws.path(),
        &["--config", cfg_arg, "--bwob", "cargo", "build"],
    );
    cmd2.env("CARGO_TARGET_DIR", &target2)
        .env("MANY_RUSTS_TRACE_FILE", &trace2)
        .env("MANY_RUSTS_CLIENT_CACHE_C_COMPILES", "0");
    let out2 = cmd2.output().await.unwrap();
    assert_output_ok(&out2, "m8e t1 warm cargo build");

    let recs2 = parse_trace_jsonl(&trace2);
    for expected_crate in ["greeter", "app"] {
        let rec = recs2
            .iter()
            .find(|r| r.crate_name.as_deref() == Some(expected_crate) && !r.is_build_script)
            .unwrap_or_else(|| panic!("missing warm TraceRecord for {expected_crate} in {recs2:?}"));
        assert_eq!(
            rec.outcome, "remote_hit",
            "expected warm remote_hit for {expected_crate}, got {rec:?}"
        );
        assert_eq!(rec.exit_code, 0);
        assert!(
            rec.fallback_reason.is_none(),
            "unexpected warm fallback_reason for {expected_crate}: {rec:?}"
        );
    }

    let bin2 = target2.join("debug/app");
    assert_eq!(run_binary_stdout(&bin2).await, "m8e-tls-ok:42\n");

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8e_e2e_rejects_missing_or_wrong_bearer_token() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let right_token_path =
        write_auth_token_file(&sec_dir.path().join("right.token"), SECRET_TOKEN);
    let wrong_token_path =
        write_auth_token_file(&sec_dir.path().join("wrong.token"), WRONG_TOKEN);

    let mut coord = TestCoordinator::start_https_with_auth(
        ca_pem.clone(),
        server_pem,
        server_key,
        right_token_path,
    )
    .await;

    // Start a worker with the wrong token up front so it has ample time to attempt
    // registration while client auth checks run.
    let wrong_worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m8e-wrong-token",
        Some(ca_pem.clone()),
        Some(wrong_token_path.clone()),
        None,
        None,
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    let no_auth_cfg = ws.path().join("no-auth.toml");
    write_file(
        &no_auth_cfg,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
        ),
    );
    let wrong_auth_cfg = ws.path().join("wrong-auth.toml");
    write_file(
        &wrong_auth_cfg,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
            wrong_token_path.display(),
        ),
    );

    // 1a. CLI status with no token must fail with Unauthenticated.
    let out_no_token = env
        .many_rusts_command(ws.path(), &["--config", no_auth_cfg.to_str().unwrap(), "status"])
        .output()
        .await
        .unwrap();
    assert!(
        !out_no_token.status.success(),
        "expected status with no token to fail"
    );
    let stderr_no_token = String::from_utf8_lossy(&out_no_token.stderr);
    assert!(
        stderr_no_token.contains("The request does not have valid authentication credentials")
            && stderr_no_token.contains("missing authorization header"),
        "expected Unauthenticated missing authorization header in stderr, got:\n{stderr_no_token}"
    );

    // 1b. Direct GetClusterStatus and FindMissingBlobs RPCs with no token must return Code::Unauthenticated.
    let no_auth_transport =
        CoordinatorClientTransport::new(Some(&ca_pem), None, None, false).unwrap();
    let no_auth_ch = no_auth_transport
        .connect_channel(&coord.coord_url, Duration::from_secs(5), None)
        .await
        .unwrap();
    let exec_err = ExecutionServiceClient::new(no_auth_ch.clone())
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap_err();
    assert_eq!(exec_err.code(), Code::Unauthenticated);
    let cas_err = CasServiceClient::new(no_auth_ch)
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![blake3::hash(b"").to_hex().to_string()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(cas_err.code(), Code::Unauthenticated);

    // 2a. CLI status with wrong token file must fail with Unauthenticated.
    let out_wrong_token = env
        .many_rusts_command(
            ws.path(),
            &["--config", wrong_auth_cfg.to_str().unwrap(), "status"],
        )
        .output()
        .await
        .unwrap();
    assert!(
        !out_wrong_token.status.success(),
        "expected status with wrong token to fail"
    );
    let stderr_wrong_token = String::from_utf8_lossy(&out_wrong_token.stderr);
    assert!(
        stderr_wrong_token.contains("The request does not have valid authentication credentials")
            && stderr_wrong_token.contains("invalid bearer token"),
        "expected Unauthenticated invalid bearer token in stderr for wrong token, got:\n{stderr_wrong_token}"
    );

    // 2b. Direct RPCs (including WorkerSession) with wrong token must return Code::Unauthenticated.
    let wrong_transport =
        CoordinatorClientTransport::new(Some(&ca_pem), Some(&wrong_token_path), None, false)
            .unwrap();
    let wrong_ch = wrong_transport
        .connect_channel(&coord.coord_url, Duration::from_secs(5), None)
        .await
        .unwrap();
    let wrong_exec_err = ExecutionServiceClient::new(wrong_ch.clone())
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap_err();
    assert_eq!(wrong_exec_err.code(), Code::Unauthenticated);
    let wrong_cas_err = CasServiceClient::new(wrong_ch.clone())
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![blake3::hash(b"").to_hex().to_string()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(wrong_cas_err.code(), Code::Unauthenticated);
    let (_tx, rx) = mpsc::channel::<WorkerToCoordinator>(4);
    let wrong_worker_err = WorkerServiceClient::new(wrong_ch)
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap_err();
    assert_eq!(wrong_worker_err.code(), Code::Unauthenticated);

    // 3. Wrong-token worker must still have 0 workers online in CoordinatorState after brief wait.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        coord.state.cluster_status(None).unwrap().workers.is_empty(),
        "wrong-token worker must never register in CoordinatorState"
    );
    assert!(
        coord.status().await.workers.is_empty(),
        "wrong-token worker must never appear in ClusterStatus"
    );

    wrong_worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8e_e2e_fail_closed_token_over_http_without_override() {
    let sec_dir = TempDir::new().unwrap();
    let token_path = write_auth_token_file(&sec_dir.path().join("cluster.token"), SECRET_TOKEN);

    let auth_http_coord = TestCoordinator::start_http_with_auth(token_path.clone()).await;
    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    let http_cfg = ws.path().join("http-client.toml");
    write_file(
        &http_cfg,
        &format!("[client]\ncoordinator_url = \"{}\"\n", auth_http_coord.coord_url),
    );
    let http_cfg_arg = http_cfg.to_str().unwrap();

    // Without override, sending MANY_RUSTS_AUTH_TOKEN over http:// must fail closed.
    let mut denied_cmd = env.many_rusts_command(ws.path(), &["--config", http_cfg_arg, "status"]);
    denied_cmd.env("MANY_RUSTS_AUTH_TOKEN", SECRET_TOKEN);
    let denied_out = denied_cmd.output().await.unwrap();
    assert!(
        !denied_out.status.success(),
        "expected token over plaintext http:// without override to fail"
    );
    let denied_stderr = String::from_utf8_lossy(&denied_out.stderr);
    assert!(
        denied_stderr.contains("refusing to send bearer auth token over plaintext http://"),
        "expected plaintext http:// refusal message in stderr, got:\n{denied_stderr}"
    );

    // With MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN=1, status succeeds.
    let mut allowed_cmd = env.many_rusts_command(ws.path(), &["--config", http_cfg_arg, "status"]);
    allowed_cmd
        .env("MANY_RUSTS_AUTH_TOKEN", SECRET_TOKEN)
        .env("MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN", "1");
    let allowed_out = allowed_cmd.output().await.unwrap();
    assert_output_ok(&allowed_out, "status with MANY_RUSTS_ALLOW_INSECURE_HTTP_TOKEN=1");
    let allowed_stdout = String::from_utf8_lossy(&allowed_out.stdout);
    assert!(
        allowed_stdout.contains(&auth_http_coord.coord_url),
        "expected coordinator URL in status stdout:\n{allowed_stdout}"
    );

    // Non-vacuous connect_or_spawn $XDG_CONFIG_HOME isolation check:
    // Write a decoy auth_token_file in $XDG_CONFIG_HOME/many-rusts/config.toml (with
    // allow_insecure_http_token = false). When `many-rusts --config <no-auth-http-cfg> cargo check`
    // spawns the daemon, the daemon must pass `--config /dev/null` and ignore the decoy XDG config,
    // allowing GetClusterStatus over http:// against an unauthenticated coordinator to return Ok(Some(_)).
    let unauth_coord = TestCoordinator::start_http_unauth().await;
    let env_iso = ClientTestEnv::new_with_stable_fallback().await;
    let decoy_xdg_cfg = env_iso.xdg_config_home.join("many-rusts/config.toml");
    write_file(
        &decoy_xdg_cfg,
        &format!(
            "[client]\ncoordinator_url = \"http://127.0.0.1:1\"\nauth_token_file = \"{}\"\nallow_insecure_http_token = false\n",
            token_path.display(),
        ),
    );

    let ws_iso = TempDir::new().unwrap();
    write_file(
        &ws_iso.path().join("Cargo.toml"),
        "[package]\nname = \"xdg_iso_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws_iso.path().join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n");
    let no_auth_http_cfg = ws_iso.path().join("no-auth-http.toml");
    write_file(
        &no_auth_http_cfg,
        &format!("[client]\ncoordinator_url = \"{}\"\n", unauth_coord.coord_url),
    );

    let check_out = env_iso
        .many_rusts_command(
            ws_iso.path(),
            &[
                "--config",
                no_auth_http_cfg.to_str().unwrap(),
                "cargo",
                "check",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&check_out, "cargo check for connect_or_spawn XDG isolation");

    let status_res = DaemonClient::for_socket(&env_iso.daemon_socket)
        .get_cluster_status(&unauth_coord.coord_url, None, Duration::from_secs(5))
        .await;
    assert!(
        matches!(status_res, Ok(Some(_))),
        "expected spawned daemon to ignore decoy $XDG_CONFIG_HOME/many-rusts/config.toml and return Ok(Some(_)), got {status_res:?}"
    );

    env_iso.shutdown_daemon().await;
    unauth_coord.shutdown().await;
    auth_http_coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8e_e2e_auth_token_stripped_from_build_rs_child_env() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let token_path = write_auth_token_file(&sec_dir.path().join("cluster.token"), SECRET_TOKEN);

    let mut coord = TestCoordinator::start_https_with_auth(
        ca_pem.clone(),
        server_pem,
        server_key,
        token_path.clone(),
    )
    .await;
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m8e-t4",
        Some(ca_pem.clone()),
        Some(token_path),
        None,
        None,
    );
    coord.wait_for_worker_count(1).await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"build_rs_scrub_check\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("build.rs"),
        r#"fn main() {
    assert!(
        std::env::var_os("MANY_RUSTS_AUTH_TOKEN").is_none(),
        "MANY_RUSTS_AUTH_TOKEN leaked into build.rs child environment!"
    );
    println!("cargo:rustc-cfg=m8e_build_rs_scrubbed");
}
"#,
    );
    write_file(
        &ws.path().join("src/lib.rs"),
        r#"#[cfg(not(m8e_build_rs_scrubbed))]
compile_error!("expected build.rs cfg m8e_build_rs_scrubbed");

pub fn value() -> u32 {
    77
}
"#,
    );

    // Intentionally omit auth_token_file from config.toml so authentication relies
    // solely on MANY_RUSTS_AUTH_TOKEN in the parent environment.
    let cfg_path = ws.path().join("many-rusts.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
        ),
    );
    let trace_path = ws.path().join("traces/build_rs_scrub.jsonl");

    let mut cmd = env.many_rusts_command(
        ws.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--bwob",
            "cargo",
            "build",
        ],
    );
    cmd.env("MANY_RUSTS_AUTH_TOKEN", SECRET_TOKEN)
        .env("MANY_RUSTS_TRACE_FILE", &trace_path)
        .env("MANY_RUSTS_CLIENT_CACHE_C_COMPILES", "0");
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "m8e t4 cargo build with MANY_RUSTS_AUTH_TOKEN");

    let records = parse_trace_jsonl(&trace_path);
    let lib_records: Vec<&TraceRecord> = records
        .iter()
        .filter(|rec| !rec.is_build_script && rec.crate_name.as_deref() == Some("build_rs_scrub_check"))
        .collect();
    assert!(
        !lib_records.is_empty(),
        "expected non-build-script TraceRecord for build_rs_scrub_check in {records:?}"
    );
    for rec in lib_records {
        assert_eq!(
            rec.outcome, "remote_miss",
            "expected remote_miss for build_rs_scrub_check, got {rec:?}"
        );
        assert_eq!(rec.exit_code, 0);
        assert!(
            rec.fallback_reason.is_none(),
            "unexpected fallback_reason for build_rs_scrub_check: {rec:?}"
        );
    }

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8e_e2e_https_coordinator_rejects_http_direct_blob_hint() {
    let canary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_addr = canary_listener.local_addr().unwrap();
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits_task = Arc::clone(&canary_hits);
    let canary_task = tokio::spawn(async move {
        while let Ok((_stream, _peer)) = canary_listener.accept().await {
            canary_hits_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let token_path = write_auth_token_file(&sec_dir.path().join("cluster.token"), SECRET_TOKEN);

    let mut coord = TestCoordinator::start_https_with_auth(
        ca_pem.clone(),
        server_pem,
        server_key,
        token_path.clone(),
    )
    .await;
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m8e-t5",
        Some(ca_pem.clone()),
        Some(token_path.clone()),
        Some("127.0.0.1:0".to_string()),
        Some(format!("http://{canary_addr}")),
    );
    coord.wait_for_worker_sysroot_lld_ready("w-m8e-t5").await;

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"canary_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        "fn main() {\n    println!(\"m8e-direct-hint-guard-ok\");\n}\n",
    );

    let cfg_path = ws.path().join("many-rusts.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\n",
            coord.coord_url,
            ca_pem.display(),
            token_path.display(),
        ),
    );
    let target1 = ws.path().join("target1");
    let trace_path = ws.path().join("traces/direct_guard.jsonl");

    let mut cmd = env.many_rusts_command(
        ws.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--bwob",
            "cargo",
            "build",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target1)
        .env("MANY_RUSTS_TRACE_FILE", &trace_path)
        .env("MANY_RUSTS_CLIENT_CACHE_C_COMPILES", "0");
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "m8e t5 cargo build");

    let built_bin = target1.join("debug/canary_bin");
    let bin_len = fs::metadata(&built_bin).unwrap().len();
    assert!(
        bin_len > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected built binary {} ({bin_len} bytes) to exceed MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES}) so DirectBlobHint is emitted",
        built_bin.display()
    );

    let records = parse_trace_jsonl(&trace_path);
    let bin_rec = records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("canary_bin") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for canary_bin in {records:?}"));
    assert_eq!(
        bin_rec.outcome, "remote_miss",
        "expected remote_miss for canary_bin, got {bin_rec:?}"
    );
    assert_eq!(bin_rec.exit_code, 0);
    assert!(
        bin_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for canary_bin: {bin_rec:?}"
    );

    assert_eq!(
        run_binary_stdout(&built_bin).await,
        "m8e-direct-hint-guard-ok\n"
    );
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "client must reject plaintext http:// DirectBlobHint when coordinator uses https://"
    );

    canary_task.abort();
    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
