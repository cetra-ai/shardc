#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::rustdoc_supports_merge_doctests;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, WorkerSummary};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains, probe_rustc_binary};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

const SANITIZED_ENV_VARS: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_JOBS",
    "RUSTUP_TOOLCHAIN",
    "XDG_CONFIG_HOME",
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
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_THIN_TARGET_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_COORDINATOR_MULTI_TENANT",
    "SHARDC_COORDINATOR_AUTH_DB",
    "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
    "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_DIRECT_FETCH",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_REMOTE_CLIPPY",
    "SHARDC_REMOTE_RUSTDOC_TESTS",
    "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORKER_TENANT_POOL",
    "SHARDC_WORKER_CAS_LISTEN",
    "SHARDC_WORKER_CAS_ADVERTISE",
    "SHARDC_WORKER_SANDBOX_MODE",
    "SHARDC_WORKER_BWRAP_PATH",
    "SHARDC_WORKER_MAX_JOB_FSIZE_BYTES",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
    "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
    "SHARDC_THIN_TARGET_MAX_EXTERNAL_STATIC_BYTES",
    "SHARDC_DIRECT_FETCH",
    "SHARDC_COORDINATOR_TLS_CERT",
    "SHARDC_COORDINATOR_TLS_KEY",
    "SHARDC_COORDINATOR_AUTH_TOKEN_FILE",
    "SHARDC_TLS_CA_CERT",
    "SHARDC_CLIENT_TLS_CA_CERT",
    "SHARDC_WORKER_TLS_CA_CERT",
    "SHARDC_AUTH_TOKEN_FILE",
    "SHARDC_CLIENT_AUTH_TOKEN_FILE",
    "SHARDC_WORKER_AUTH_TOKEN_FILE",
    "SHARDC_AUTH_TOKEN",
    "SHARDC_ALLOW_INSECURE_HTTP_TOKEN",
    "LD_LIBRARY_PATH",
    "RUSTDOC",
    "SHARDC_REAL_RUSTDOC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTC_BOOTSTRAP",
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
    "CLIPPY_ARGS",
    "CLIPPY_CONF_DIR",
    "CLIPPY_DISABLE_DOCS_LINKS",
    "__CARGO_FIX_PLZ",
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
            "/CN=shardc-m14b3-test-ca",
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

struct MultiTenantCoord {
    _owned_dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for MultiTenantCoord {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantCoord {
    async fn start_with_config(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;
        configure(&mut coord_cfg);

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: owned_dir,
            coord_url,
            ca_pem,
            state,
            coord_task: Some(coord_task),
        }
    }

    fn create_token(
        &self,
        role: AuthRole,
        tenant_id: Option<&str>,
        worker_id_prefix: Option<&str>,
        quotas: Option<TenantQuotas>,
        label: &str,
    ) -> AuthTokenSecret {
        self.state
            .auth_store
            .as_ref()
            .unwrap()
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(str::to_string),
                allowed_pools: if role == AuthRole::Admin {
                    Vec::new()
                } else {
                    vec!["default".to_string()]
                },
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    fn total_jobs_executed(&self) -> u64 {
        self.state
            .metrics_snapshot()
            .tenant_usage_totals
            .values()
            .map(|u| u.jobs_executed)
            .sum()
    }

    async fn connect(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn exec_client(ch: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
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
        auth_token: Option<AuthTokenSecret>,
    ) -> Self {
        let owned = WritableTempDir::new();
        let sandbox_mode = match probe_bwrap_sandbox(None) {
            Ok(_) => SANDBOX_MODE_LINUX_NS,
            Err(_) => SANDBOX_MODE_NONE,
        };
        let mut worker_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 2;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_env = auth_token;
        worker_cfg.worker.tenant_pool = "default".to_string();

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
    pin_stable_toolchain: bool,
    toolchain: DiscoveredToolchain,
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

        let stable_out = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await;
        let (pin_stable_toolchain, target_rustc) = match stable_out {
            Ok(out) if out.status.success() => {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if p.is_empty() {
                    (false, PathBuf::from("rustc"))
                } else {
                    (true, PathBuf::from(p))
                }
            }
            _ => (false, PathBuf::from("rustc")),
        };

        let probed = probe_rustc_binary(&target_rustc)
            .expect("failed to probe target rustc")
            .expect("expected valid rustc binary for E2E test");
        let toolchain = discover_toolchains()
            .into_iter()
            .find(|tc| tc.info.commit_hash == probed.info.commit_hash)
            .unwrap_or(probed);
        assert!(
            toolchain.info.rustdoc_supported && toolchain.info.supports_sysroot_lld_linking,
            "pinned toolchain {} must support rustdoc and sysroot-lld linking: {:?}",
            toolchain.info.rustc_release,
            toolchain.info
        );

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
            pin_stable_toolchain,
            toolchain,
        }
    }

    fn write_client_config(
        &self,
        path: &Path,
        coord_url: &str,
        ca_pem: &Path,
        token_file: &Path,
        thin_target: bool,
    ) {
        write_file(
            path,
            &format!(
                "data_dir = \"{}\"\n\n[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\ndaemon_socket = \"{}\"\ncolocated_worker = true\nthin_target = {}\ncache_linked_binaries = true\nremote_rustdoc_tests = true\nremote_rustdoc_merge_bootstrap = false\nupload_build_telemetry = false\n",
                self.client_data_dir.display(),
                coord_url,
                ca_pem.display(),
                token_file.display(),
                self.daemon_socket.display(),
                thin_target,
            ),
        );
    }

    fn shardc_cargo_command(&self, cwd: &Path, cfg_path: &Path, cargo_args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd)
            .arg("--config")
            .arg(cfg_path)
            .arg("cargo")
            .args(cargo_args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(k) = key.to_str()
                && k.starts_with("CARGO_TARGET_")
                && k.ends_with("_RUNNER")
            {
                cmd.env_remove(&key);
            }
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

async fn wait_for_workers(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    expected_count: usize,
    predicate: impl Fn(&WorkerSummary) -> bool,
    desc: &str,
) -> Vec<WorkerSummary> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        let matching: Vec<WorkerSummary> =
            st.workers.iter().filter(|w| predicate(w)).cloned().collect();
        if matching.len() >= expected_count {
            return matching;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_count} worker(s) matching ({desc}); last status: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Finds `lib<crate_name>-*.<ext>` artifacts under `profile_dir` across both
/// pre-1.100 (`<profile>/deps/`) and Cargo >= 1.100 (`<profile>/build/<crate>/<hash>/out/`) layouts.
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

fn find_all_rlibs(profile_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(profile_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|e| e.to_str()) == Some("rlib")
        {
            found.push(entry.into_path());
        }
    }
    found.sort();
    found
}

fn assert_is_stub(path: &Path) {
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
        .unwrap_or_else(|| panic!("expected valid MRSTUB01 stub at {}", path.display()));
}

fn assert_all_rlibs_are_stubs(profile_dir: &Path) {
    let rlibs = find_all_rlibs(profile_dir);
    assert!(
        !rlibs.is_empty(),
        "expected at least one .rlib under {}",
        profile_dir.display()
    );
    for p in &rlibs {
        assert_is_stub(p);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14b3_e2e_edition2024_thin_target_zero_hydration_and_cache_reexec() {
    let env = ClientTestEnv::new().await;
    let tc_commit = env.toolchain.info.commit_hash.clone();

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14b3-t1-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14b3-t1"),
        None,
        "m14b3-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14b3-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m14b3-t1-tenant",
    );
    let tenant_token_file = write_auth_token_file(
        &tmp.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14b3-t1",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|wt| {
                    wt.commit_hash == tc_commit
                        && wt.rustdoc_supported
                        && wt.supports_sysroot_lld_linking
                })
        },
        "worker with tree bundles, rustdoc_supported, and sysroot_lld_linking matching pinned toolchain",
    )
    .await;

    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(&cfg_path, &coord.coord_url, &ca_pem, &tenant_token_file, true);

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep_math\", \"app_lib\"]\n",
    );
    write_file(
        &ws.path().join("dep_math/Cargo.toml"),
        "[package]\nname = \"dep_math\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write_file(
        &ws.path().join("dep_math/src/lib.rs"),
        "pub fn mul(a: u32, b: u32) -> u32 {\n    a * b\n}\n",
    );
    write_file(
        &ws.path().join("app_lib/Cargo.toml"),
        "[package]\nname = \"app_lib\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\ndep_math = { path = \"../dep_math\" }\n",
    );
    write_file(
        &ws.path().join("app_lib/src/lib.rs"),
        r#"/// Calls `dep_math`, verifies `--test-run-directory`, and appends to `DOCTEST_STATE_FILE`.
///
/// ```
/// assert_eq!(app_lib::compute(6, 7), 42);
/// assert!(
///     std::env::current_dir()
///         .unwrap()
///         .ends_with("app_lib")
/// );
/// let state_path = std::env::var("DOCTEST_STATE_FILE").unwrap();
/// use std::io::Write as _;
/// let mut f = std::fs::OpenOptions::new()
///     .create(true)
///     .append(true)
///     .open(&state_path)
///     .unwrap();
/// writeln!(f, "executed").unwrap();
/// ```
pub fn compute(a: u32, b: u32) -> u32 {
    dep_math::mul(a, b)
}

/// Bare should_panic doctest:
///
/// ```should_panic
/// panic!("exact needle");
/// ```
pub fn panicky_example() {}

/// Compile-fail doctest:
///
/// ```compile_fail
/// let bad: u32 = "not_a_u32";
/// ```
pub fn compile_fail_example() {}

/// no_run doctest (must compile, never execute):
///
/// ```no_run
/// let sentinel = std::env::var("NO_RUN_SENTINEL").unwrap();
/// let _ = std::fs::write(sentinel, "executed");
/// panic!("MUST NEVER RUN");
/// ```
pub fn no_run_example() {}

/// Ignored doctest:
///
/// ```ignore
/// compile_error!("ignored doctest must not fail");
/// ```
pub fn ignored_example() {}

/// Doc-comment compile-time env!() discovery:
///
/// ```
/// assert_eq!(env!("DOC_COMPILE_TAG"), "v1");
/// ```
pub fn env_macro_doc_example() {}

/// Targeted doctest for `--test-args` filtering:
///
/// ```
/// assert_eq!(dep_math::mul(4, 5), 20);
/// if let Ok(p) = std::env::var("FILTERED_STATE_FILE") {
///     std::fs::write(p, "filtered_ran\n").unwrap();
/// }
/// ```
pub fn exact_filter_target() {}
"#,
    );

    // 1. Build libraries first under thin ./target and verify dep_math + app_lib .rlibs are MRSTUB01 stubs.
    let lib_out = env
        .shardc_cargo_command(ws.path(), &cfg_path, &["build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&lib_out, "shardc cargo build --lib");

    let thin_target_debug_profile = ws.path().join("target/shardc/debug");
    let dep_math_rlibs = find_crate_artifacts(&thin_target_debug_profile, "dep_math", "rlib");
    let app_lib_rlibs = find_crate_artifacts(&thin_target_debug_profile, "app_lib", "rlib");
    assert!(
        !dep_math_rlibs.is_empty() && !app_lib_rlibs.is_empty(),
        "expected MRSTUB01 .rlibs for dep_math and app_lib under {}",
        thin_target_debug_profile.display()
    );
    for p in dep_math_rlibs.iter().chain(app_lib_rlibs.iter()) {
        assert_is_stub(p);
    }

    let state_file = tmp.path().join("doctest_state.log");
    let no_run_sentinel = tmp.path().join("no_run_sentinel");
    let filtered_state_file = tmp.path().join("filtered_state.log");

    // 2. Cold remote `shardc cargo test --doc`: compiles & links remotely, executes locally,
    //    and leaves every .rlib under target/shardc/debug unhydrated.
    let jobs_before_cold = coord.total_jobs_executed();
    let cold_out = env
        .shardc_cargo_command(ws.path(), &cfg_path, &["test", "--doc"])
        .env("DOCTEST_STATE_FILE", &state_file)
        .env("NO_RUN_SENTINEL", &no_run_sentinel)
        .env("DOC_COMPILE_TAG", "v1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&cold_out, "cold remote shardc cargo test --doc");
    let cold_stdout = String::from_utf8_lossy(&cold_out.stdout);
    assert!(
        coord.total_jobs_executed() > jobs_before_cold,
        "expected Coordinator total_jobs_executed to increase on cold doctest run (before={jobs_before_cold}, after={})",
        coord.total_jobs_executed()
    );
    assert!(
        cold_stdout.contains("compile fail ... ok"),
        "expected 'compile fail ... ok' in cold stdout:\n{cold_stdout}"
    );
    assert!(
        cold_stdout.contains("should panic ... ok"),
        "expected 'should panic ... ok' in cold stdout:\n{cold_stdout}"
    );
    assert!(
        !no_run_sentinel.exists(),
        "no_run doctest must never be executed"
    );
    let state_after_cold = fs::read_to_string(&state_file).unwrap();
    assert_eq!(
        state_after_cold.lines().count(),
        1,
        "expected 1 execution line in DOCTEST_STATE_FILE after cold run, got:\n{state_after_cold}"
    );
    assert!(
        coord.total_jobs_executed() > jobs_before_cold,
        "expected Coordinator total_jobs_executed to increase on cold doctest run (before={jobs_before_cold}, after={})",
        coord.total_jobs_executed()
    );
    assert_all_rlibs_are_stubs(&thin_target_debug_profile);

    // 3. Second identical `shardc cargo test --doc`: Action Cache hit + fresh local re-execution.
    let hits_before_warm = coord.state.cache_hits();
    let jobs_before_warm = coord.total_jobs_executed();
    let warm_out = env
        .shardc_cargo_command(ws.path(), &cfg_path, &["test", "--doc"])
        .env("DOCTEST_STATE_FILE", &state_file)
        .env("NO_RUN_SENTINEL", &no_run_sentinel)
        .env("DOC_COMPILE_TAG", "v1")
        .env("SHARDC_CLIENT_LOCAL_AC_ENABLED", "0")
        .output()
        .await
        .unwrap();
    assert_output_ok(&warm_out, "warm AC-hit shardc cargo test --doc");
    assert!(
        coord.state.cache_hits() > hits_before_warm,
        "expected Coordinator action_cache_hits to increment (before={hits_before_warm}, after={})",
        coord.state.cache_hits()
    );
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_warm,
        "Action Cache hit must not execute a worker job"
    );
    let state_after_warm = fs::read_to_string(&state_file).unwrap();
    assert_eq!(
        state_after_warm.lines().count(),
        2,
        "expected 2 execution lines in DOCTEST_STATE_FILE after cached re-exec, got:\n{state_after_warm}"
    );
    assert!(!no_run_sentinel.exists());
    assert_all_rlibs_are_stubs(&thin_target_debug_profile);

    // 4. Filtered `shardc cargo test --doc -- exact_filter_target`: runs only the matching doctest.
    let filtered_out = env
        .shardc_cargo_command(
            ws.path(),
            &cfg_path,
            &["test", "--doc", "--", "exact_filter_target"],
        )
        .env("DOCTEST_STATE_FILE", &state_file)
        .env("NO_RUN_SENTINEL", &no_run_sentinel)
        .env("FILTERED_STATE_FILE", &filtered_state_file)
        .env("DOC_COMPILE_TAG", "v1")
        .output()
        .await
        .unwrap();
    assert_output_ok(&filtered_out, "filtered shardc cargo test --doc -- exact_filter_target");
    let filtered_stdout = String::from_utf8_lossy(&filtered_out.stdout);
    assert!(
        filtered_stdout.contains("1 passed; 0 failed"),
        "expected '1 passed; 0 failed' in filtered stdout:\n{filtered_stdout}"
    );
    assert!(
        filtered_state_file.is_file(),
        "expected exact_filter_target doctest to execute locally"
    );
    let state_after_filtered = fs::read_to_string(&state_file).unwrap();
    assert_eq!(
        state_after_filtered.lines().count(),
        2,
        "filtered run must not execute non-matching doctests (got {} lines)",
        state_after_filtered.lines().count()
    );
    assert!(!no_run_sentinel.exists());
    assert_all_rlibs_are_stubs(&thin_target_debug_profile);

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14b3_e2e_edition2021_standalone_merge_bootstrap_and_fallbacks() {
    let env = ClientTestEnv::new().await;
    let tc_release = env.toolchain.info.rustc_release.clone();
    let tc_commit = env.toolchain.info.commit_hash.clone();
    let is_nightly = tc_release.contains("-nightly");
    let supports_merge = rustdoc_supports_merge_doctests(&tc_release);

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14b3-t2-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14b3-t2"),
        None,
        "m14b3-t2-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14b3-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m14b3-t2-tenant",
    );
    let tenant_token_file = write_auth_token_file(
        &tmp.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14b3-t2",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|wt| {
                    wt.commit_hash == tc_commit
                        && wt.rustdoc_supported
                        && wt.supports_sysroot_lld_linking
                })
        },
        "worker with tree bundles, rustdoc_supported, and sysroot_lld_linking matching pinned toolchain",
    )
    .await;

    // thin ./target disabled (`thin_target = false`) to prove non-thin-target `shardc-rustdoc` wrapper activation.
    let cfg_path = tmp.path().join("shardc-client.toml");
    env.write_client_config(
        &cfg_path,
        &coord.coord_url,
        &ca_pem,
        &tenant_token_file,
        false,
    );

    // Nest Edition 2021 crate under a parent directory containing `README.md` (`../../README.md`
    // relative to `<crate>/src/lib.rs`).
    let parent_dir = TempDir::new().unwrap();
    write_file(
        &parent_dir.path().join("README.md"),
        "# Parent README\nhello from outside crate root\n",
    );
    let crate_dir = parent_dir.path().join("crate_21");
    let lib_rs = crate_dir.join("src/lib.rs");
    write_file(
        &crate_dir.join("Cargo.toml"),
        "[package]\nname = \"crate_21\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &lib_rs,
        r#"/// Normal runnable doctest:
///
/// ```
/// assert_eq!(crate_21::val(), 21);
/// ```
pub fn val() -> i32 {
    21
}

/// Compile-fail doctest:
///
/// ```compile_fail
/// let x: u32 = "not_u32";
/// ```
pub fn bad_doc() {}

/// no_run doctest (must compile, never execute):
///
/// ```no_run
/// let sentinel = std::env::var("NO_RUN_SENTINEL").unwrap();
/// let _ = std::fs::write(sentinel, "executed");
/// panic!("MUST NEVER RUN");
/// ```
pub fn no_run_doc() {}
"#,
    );

    let no_run_sentinel = tmp.path().join("ed2021_no_run_sentinel");

    // 1. Non-thin-target remote Edition 2021 doctests pass under default remote_rustdoc_merge_bootstrap=false.
    let build_1 = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_1, "non-thin-target build --lib step 1");

    let jobs_before_1 = coord.total_jobs_executed();
    let test_1 = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["test", "--doc"])
        .env("NO_RUN_SENTINEL", &no_run_sentinel)
        .output()
        .await
        .unwrap();
    assert_output_ok(&test_1, "non-thin-target Edition 2021 shardc cargo test --doc");
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_1 + 1,
        "expected remote rustdoc --test execution with thin_target=false"
    );
    assert!(
        !no_run_sentinel.exists(),
        "no_run doctest must never execute"
    );

    // 2. Add a failing standalone doctest (`assert_eq!(1, 2)`): must fail with non-zero exit and
    //    NOT mask failure with worker's optimistic `ok`.
    write_file(
        &lib_rs,
        r#"/// Normal runnable doctest:
///
/// ```
/// assert_eq!(crate_21::val(), 21);
/// ```
pub fn val() -> i32 {
    21
}

/// Failing standalone doctest:
///
/// ```
/// assert_eq!(1, 2);
/// ```
pub fn failing_doc() {}
"#,
    );
    let fail_out = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["test", "--doc"])
        .output()
        .await
        .unwrap();
    assert!(
        !fail_out.status.success(),
        "expected failing doctest to exit non-zero"
    );
    if !is_nightly {
        let fail_stdout = String::from_utf8_lossy(&fail_out.stdout);
        assert!(
            fail_stdout.contains("test result: FAILED."),
            "expected 'test result: FAILED.' in standalone failure output, got:\n{fail_stdout}"
        );
    }

    // 3. Replace failing test with bare `should_panic`, rebuild `.rlib` first, then test
    //    unmerged LinkFallback -> local fallback and SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP=1.
    write_file(
        &lib_rs,
        r#"/// Normal runnable doctest:
///
/// ```
/// assert_eq!(crate_21::val(), 21);
/// ```
pub fn val() -> i32 {
    21
}

/// Bare should_panic doctest under Edition 2021:
///
/// ```should_panic
/// panic!("boom21");
/// ```
pub fn should_panic_doc() {}
"#,
    );
    let build_3 = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_3, "build --lib before should_panic check");

    if !is_nightly {
        let jobs_before_sp = coord.total_jobs_executed();
        let sp_default = env
            .shardc_cargo_command(&crate_dir, &cfg_path, &["test", "--doc"])
            .output()
            .await
            .unwrap();
        assert_output_ok(
            &sp_default,
            "Edition 2021 unmerged should_panic fallback to local rustdoc",
        );
        assert_eq!(
            coord.total_jobs_executed(),
            jobs_before_sp,
            "unmerged should_panic LinkFallback must NOT increment jobs_executed"
        );

        if supports_merge {
            let jobs_before_boot = coord.total_jobs_executed();
            let sp_bootstrap = env
                .shardc_cargo_command(&crate_dir, &cfg_path, &["test", "--doc"])
                .env("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP", "1")
                .output()
                .await
                .unwrap();
            assert_output_ok(
                &sp_bootstrap,
                "Edition 2021 should_panic with SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP=1",
            );
            assert_eq!(
                coord.total_jobs_executed(),
                jobs_before_boot + 1,
                "SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP=1 must run merged doctests remotely"
            );
        }
    }

    // 4. Replace `should_panic` with normal doctest + `include_str!("../../README.md")`:
    //    `rustc` builds `.rlib` cleanly, worker `rustdoc --test` fails on missing `../../README.md`
    //    on stdout (`Completed { exit_code != 0 }`), and client recovers via local fallback.
    write_file(
        &lib_rs,
        r#"/// Normal runnable doctest:
///
/// ```
/// assert_eq!(crate_21::val(), 21);
/// ```
pub fn val() -> i32 {
    21
}

/// Out-of-tree include_str! doctest:
///
/// ```
/// assert!(!include_str!("../../README.md").is_empty());
/// ```
pub fn readme_doc() {}
"#,
    );
    let build_4 = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["build", "--lib"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&build_4, "build --lib before include_str fallback check");

    let jobs_before_inc = coord.total_jobs_executed();
    let inc_out = env
        .shardc_cargo_command(&crate_dir, &cfg_path, &["test", "--doc"])
        .output()
        .await
        .unwrap();
    assert_output_ok(
        &inc_out,
        "out-of-tree include_str!(../../README.md) dual-stream local fallback",
    );
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_inc + 1,
        "worker must execute and return compile error before client falls back locally"
    );

    env.shutdown_daemon().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
