#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES, RevokeTokenRequest};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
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
    "RUSTUP_TOOLCHAIN",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "LD_LIBRARY_PATH",
    "RUSTDOC",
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
            "/CN=shardc-test-ca",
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

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn write_auth_token_file(path: &Path, token: &str) -> PathBuf {
    write_file(path, &format!("{token}\n"));
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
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

struct IsolatedCliEnv {
    _root: TempDir,
    xdg_config_home: PathBuf,
    xdg_runtime_dir: PathBuf,
    cargo_home: PathBuf,
}

impl IsolatedCliEnv {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let xdg_config_home = root.path().join("xdg_config");
        let xdg_runtime_dir = root.path().join("xdg_runtime");
        let cargo_home = root.path().join("cargo_home");
        fs::create_dir_all(&xdg_config_home).unwrap();
        fs::create_dir_all(&xdg_runtime_dir).unwrap();
        fs::set_permissions(&xdg_runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();

        Self {
            _root: root,
            xdg_config_home,
            xdg_runtime_dir,
            cargo_home,
        }
    }

    fn config_path(&self) -> PathBuf {
        self.xdg_config_home.join("shardc/config.toml")
    }

    fn token_path(&self) -> PathBuf {
        self.xdg_config_home.join("shardc/token")
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Some(s) = key.to_str()
                && (s.starts_with("SHARDC_") || s.starts_with("CARGO_"))
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime_dir)
            .env("CARGO_HOME", &self.cargo_home);
        cmd
    }

    async fn run_with_stdin(&self, cwd: &Path, args: &[&str], stdin_data: &str) -> Output {
        let mut child = self
            .command(cwd, args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn shardc {args:?}: {e}"));
        {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(stdin_data.as_bytes()).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        child.wait_with_output().await.unwrap()
    }
}

struct TestCoordinator {
    _owned_dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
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
    async fn start_https_multitenant(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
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

    async fn connect_channel_with_secret(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn exec_client(channel: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn admin_client(channel: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_ready(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if st
                .workers
                .iter()
                .any(|w| w.worker_id == worker_id && !w.toolchains.is_empty())
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} readiness; last status: {st:?}"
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
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        tenant_pool: Option<String>,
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
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();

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

async fn spawn_live_daemon(env: &IsolatedCliEnv, cwd: &Path, socket_path: &Path) -> Child {
    let mut child = env
        .command(cwd, &["daemon", "--socket", socket_path.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("failed to spawn shardc daemon");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(socket_path).await.is_ok() {
            return child;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("daemon exited prematurely with status {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon socket {}",
            socket_path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9e1_e2e_login_validates_writes_0600_token_patches_config_and_stops_stale_daemon() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem.clone(), server_pem, server_key).await;

    let tenant_created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("acme".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::pro()),
            expires_at_unix_secs: None,
            label: "m9e1-login".to_string(),
        })
        .unwrap();
    let tenant_plaintext = tenant_created.plaintext_token.as_str().to_string();

    let env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();
    let daemon_sock = env._root.path().join("custom_daemon.sock");
    let config_path = env.config_path();
    let token_path = env.token_path();

    let initial_config = format!(
        "\
# Global client comment
[client]
# Preserve bwob setting
bwob = true
daemon_socket = \"{}\"
",
        daemon_sock.display()
    );
    write_file(&config_path, &initial_config);

    // 1. Invalid token must fail BEFORE touching disk or creating runtime directories.
    let bad_out = env
        .run_with_stdin(
            work_dir.path(),
            &[
                "login",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--token-stdin",
            ],
            "sc_live_invalid_token_should_fail\n",
        )
        .await;
    assert!(
        !bad_out.status.success(),
        "expected login with invalid token to fail, stdout={}\nstderr={}",
        String::from_utf8_lossy(&bad_out.stdout),
        String::from_utf8_lossy(&bad_out.stderr),
    );
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        initial_config,
        "failed login must leave existing config.toml untouched"
    );
    assert!(
        !token_path.exists(),
        "failed login must not write token file {}",
        token_path.display()
    );
    assert!(
        !env.xdg_runtime_dir.join("shardc").exists(),
        "failed login must not create runtime directory"
    );

    // 2. Spawn a live local daemon on the explicit daemon_socket configured in config.toml.
    let mut daemon_child = spawn_live_daemon(&env, work_dir.path(), &daemon_sock).await;

    // 3. Valid token login succeeds, writes 0600 token, patches config preserving comments, and stops daemon.
    let ok_out = env
        .run_with_stdin(
            work_dir.path(),
            &[
                "login",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--token-stdin",
                "--json",
            ],
            &format!("{tenant_plaintext}\n"),
        )
        .await;
    assert_output_ok(&ok_out, "shardc login --json");

    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    let stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        !stdout.contains(&tenant_plaintext) && !stderr.contains(&tenant_plaintext),
        "login output must never leak raw token"
    );

    let login_json: serde_json::Value =
        serde_json::from_str(&stdout).expect("parse login --json output");
    assert_eq!(login_json["coordinator_url"], coord.coord_url);
    assert_eq!(login_json["role"], "tenant");
    assert_eq!(login_json["tenant_id"], "acme");
    assert_eq!(login_json["multi_tenant"], true);
    assert_eq!(login_json["daemons_stopped"], 1);
    assert_eq!(
        login_json["config_path"],
        config_path.to_string_lossy().as_ref()
    );
    assert_eq!(
        login_json["token_file"],
        token_path.to_string_lossy().as_ref()
    );

    let token_meta = fs::metadata(&token_path).expect("token file exists");
    assert_eq!(
        token_meta.permissions().mode() & 0o777,
        0o600,
        "token file must have mode 0600"
    );
    let written_token = fs::read_to_string(&token_path).unwrap();
    assert_eq!(written_token.trim(), tenant_plaintext);

    let updated_config = fs::read_to_string(&config_path).unwrap();
    assert!(updated_config.contains("# Global client comment"));
    assert!(updated_config.contains("# Preserve bwob setting"));
    assert!(updated_config.contains("bwob = true"));
    let parsed_cfg: Config = toml::from_str(&updated_config).expect("parse updated config.toml");
    assert_eq!(parsed_cfg.client.bwob, Some(true));
    assert_eq!(parsed_cfg.client.coordinator_url, coord.coord_url);
    assert_eq!(parsed_cfg.client.auth_token_file, Some(token_path));
    assert_eq!(parsed_cfg.client.tls_ca_cert, Some(ca_pem));
    assert_eq!(parsed_cfg.client.daemon_socket, Some(daemon_sock.clone()));

    assert!(
        UnixStream::connect(&daemon_sock).await.is_err(),
        "stale daemon socket must refuse/fail connections immediately after login returns"
    );
    let daemon_exit = tokio::time::timeout(Duration::from_secs(3), daemon_child.wait())
        .await
        .expect("daemon process should exit promptly")
        .expect("wait on daemon child");
    assert!(
        daemon_exit.success(),
        "expected daemon clean shutdown exit, got {daemon_exit}"
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9e1_e2e_init_detects_workspace_and_patches_cargo_config_idempotently() {
    let env = IsolatedCliEnv::new();
    let ws = TempDir::new().unwrap();

    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"alpha\", \"beta\"]\nresolver = \"2\"\n",
    );
    write_file(
        &ws.path().join("alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.path().join("alpha/src/lib.rs"), "pub fn a() -> u32 { 1 }\n");
    write_file(
        &ws.path().join("beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.path().join("beta/src/lib.rs"), "pub fn b() -> u32 { 2 }\n");

    let cargo_config_path = ws.path().join(".cargo/config.toml");

    // 1. Read-only `init --dir <ws> --json`.
    let ro_out = env
        .command(
            ws.path(),
            &["init", "--dir", ws.path().to_str().unwrap(), "--json"],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&ro_out, "shardc init --json (read-only)");

    let ro_json: serde_json::Value =
        serde_json::from_slice(&ro_out.stdout).expect("parse init --json");
    let canonical_ws = fs::canonicalize(ws.path()).unwrap();
    assert_eq!(
        ro_json["workspace_root"],
        canonical_ws.to_string_lossy().as_ref()
    );
    assert_eq!(ro_json["member_crates"], serde_json::json!(["alpha", "beta"]));
    assert!(
        ro_json["rustc_release"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected non-empty rustc_release in {ro_json}"
    );
    assert_eq!(ro_json["auto_env_discovery"], true);
    assert_eq!(ro_json["cargo_config_written"], false);
    assert!(ro_json["cargo_config_path"].is_null());
    assert_eq!(ro_json["recommended_command"], "shardc cargo build");
    assert!(
        !cargo_config_path.exists(),
        "read-only init must not create .cargo/config.toml"
    );

    // 2. Patch existing .cargo/config.toml preserving comments and [env], then verify idempotency.
    let existing_cargo_cfg = "\
# Keep workspace cargo comment
[env]
FOO = \"bar\"
";
    write_file(&cargo_config_path, existing_cargo_cfg);

    let write_out = env
        .command(
            ws.path(),
            &[
                "init",
                "--dir",
                ws.path().to_str().unwrap(),
                "--write-cargo-config",
                "--json",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&write_out, "shardc init --write-cargo-config");
    let write_json: serde_json::Value =
        serde_json::from_slice(&write_out.stdout).expect("parse init --write-cargo-config");
    assert_eq!(write_json["cargo_config_written"], true);
    assert_eq!(
        write_json["cargo_config_path"],
        canonical_ws.join(".cargo/config.toml").to_string_lossy().as_ref()
    );

    let once_contents = fs::read_to_string(&cargo_config_path).unwrap();
    assert!(once_contents.contains("# Keep workspace cargo comment"));
    assert!(once_contents.contains("[env]\nFOO = \"bar\""));
    let once_toml: toml::Value = toml::from_str(&once_contents).unwrap();
    assert_eq!(once_toml["build"]["rustc-wrapper"].as_str(), Some("shardc"));
    assert_eq!(once_toml["build"]["incremental"].as_bool(), Some(false));
    assert_eq!(once_toml["env"]["FOO"].as_str(), Some("bar"));

    let rerun_out = env
        .command(
            ws.path(),
            &[
                "init",
                "--dir",
                ws.path().to_str().unwrap(),
                "--write-cargo-config",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&rerun_out, "shardc init --write-cargo-config (idempotent)");
    let twice_contents = fs::read_to_string(&cargo_config_path).unwrap();
    assert_eq!(
        twice_contents, once_contents,
        "re-running init --write-cargo-config must be byte-identical"
    );

    // 3. Conflicting rustc-wrapper = "sccache" fails without --force, succeeds with --force.
    let sccache_cfg = "\
# Keep workspace cargo comment
[build]
rustc-wrapper = \"sccache\"

[env]
FOO = \"bar\"
";
    write_file(&cargo_config_path, sccache_cfg);

    let conflict_out = env
        .command(
            ws.path(),
            &[
                "init",
                "--dir",
                ws.path().to_str().unwrap(),
                "--write-cargo-config",
            ],
        )
        .output()
        .await
        .unwrap();
    assert!(
        !conflict_out.status.success(),
        "init --write-cargo-config must refuse to overwrite sccache without --force"
    );
    assert_eq!(fs::read_to_string(&cargo_config_path).unwrap(), sccache_cfg);

    let force_out = env
        .command(
            ws.path(),
            &[
                "init",
                "--dir",
                ws.path().to_str().unwrap(),
                "--write-cargo-config",
                "--force",
            ],
        )
        .output()
        .await
        .unwrap();
    assert_output_ok(&force_out, "shardc init --write-cargo-config --force");

    let forced_contents = fs::read_to_string(&cargo_config_path).unwrap();
    assert!(forced_contents.contains("# Keep workspace cargo comment"));
    let forced_toml: toml::Value = toml::from_str(&forced_contents).unwrap();
    assert_eq!(
        forced_toml["build"]["rustc-wrapper"].as_str(),
        Some("shardc")
    );
    assert_eq!(forced_toml["build"]["incremental"].as_bool(), Some(false));
    assert_eq!(forced_toml["env"]["FOO"].as_str(), Some("bar"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9e1_e2e_doctor_json_reports_all_checks_healthy_and_diagnoses_failures() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem.clone(), server_pem, server_key).await;

    let auth_store = coord.state.auth_store.as_ref().unwrap();
    let admin_created = auth_store
        .create_token(CreateTokenParams {
            role: AuthRole::Admin,
            tenant_id: None,
            allowed_pools: Vec::new(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "m9e1-doc-admin".to_string(),
        })
        .unwrap();
    let worker_created = auth_store
        .create_token(CreateTokenParams {
            role: AuthRole::Worker,
            tenant_id: None,
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: "m9e1-doc-worker".to_string(),
        })
        .unwrap();
    let tenant_created = auth_store
        .create_token(CreateTokenParams {
            role: AuthRole::Tenant,
            tenant_id: Some("acme".to_string()),
            allowed_pools: vec!["default".to_string()],
            worker_id_prefix: None,
            quotas: Some(TenantQuotas::pro()),
            expires_at_unix_secs: None,
            label: "m9e1-doc-tenant".to_string(),
        })
        .unwrap();

    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_created.plaintext_token.as_str(),
    );
    let worker_id = "w-m9e1-doctor-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
    );

    let admin_ch = coord
        .connect_channel_with_secret(&admin_created.plaintext_token)
        .await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch.clone());
    coord.wait_for_worker_ready(&mut admin_exec, worker_id).await;

    let env = IsolatedCliEnv::new();
    let work_dir = TempDir::new().unwrap();

    // Log in using the Tenant token so config.toml + 0600 token file are populated.
    let login_out = env
        .run_with_stdin(
            work_dir.path(),
            &[
                "login",
                "--coordinator",
                &coord.coord_url,
                "--tls-ca-cert",
                ca_pem.to_str().unwrap(),
                "--token-stdin",
                "--json",
            ],
            &format!("{}\n", tenant_created.plaintext_token.as_str()),
        )
        .await;
    assert_output_ok(&login_out, "login before doctor");

    // 1. All 8 checks healthy -> exit 0, ok == true (first 7 pass, cluster_clippy pass/warn).
    let doc_ok_out = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_output_ok(&doc_ok_out, "shardc doctor --json (healthy)");
    let doc_ok_json: serde_json::Value =
        serde_json::from_slice(&doc_ok_out.stdout).expect("parse healthy doctor json");
    assert_eq!(doc_ok_json["ok"], true);
    let checks = doc_ok_json["checks"].as_array().expect("checks array");
    let expected_names = [
        "config",
        "token_file",
        "local_toolchain",
        "coordinator_auth",
        "cluster_workers",
        "cas_access",
        "local_daemon",
        "cluster_clippy",
    ];
    assert_eq!(checks.len(), expected_names.len());
    for (idx, name) in expected_names.iter().enumerate() {
        assert_eq!(checks[idx]["name"], *name);
        if *name == "cluster_clippy" {
            assert!(
                matches!(checks[idx]["status"].as_str(), Some("pass" | "warn")),
                "expected cluster_clippy to be pass or warn, got {:?}",
                checks[idx]
            );
        } else {
            assert_eq!(
                checks[idx]["status"], "pass",
                "expected {name} to pass, got {:?}",
                checks[idx]
            );
        }
    }

    // 2. Revoke the tenant token -> exit 1, ok == false, coordinator_auth == "fail".
    let mut admin_client = TestCoordinator::admin_client(admin_ch);
    admin_client
        .revoke_token(RevokeTokenRequest {
            token_id: tenant_created.record.token_id.clone(),
        })
        .await
        .unwrap();

    let doc_revoked_out = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        doc_revoked_out.status.code(),
        Some(1),
        "doctor after token revocation must exit 1, stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_revoked_out.stdout),
        String::from_utf8_lossy(&doc_revoked_out.stderr),
    );
    let doc_revoked_json: serde_json::Value =
        serde_json::from_slice(&doc_revoked_out.stdout).expect("parse revoked doctor json");
    assert_eq!(doc_revoked_json["ok"], false);
    let revoked_auth = doc_revoked_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "coordinator_auth")
        .expect("coordinator_auth check present");
    assert_eq!(revoked_auth["status"], "fail");

    // 3. Corrupt config.toml -> exit 1, ok == false, config == "fail", local_toolchain == "pass".
    write_file(&env.config_path(), "this is = [broken toml\n");

    let doc_bad_cfg_out = env
        .command(work_dir.path(), &["doctor", "--json"])
        .output()
        .await
        .unwrap();
    assert_eq!(
        doc_bad_cfg_out.status.code(),
        Some(1),
        "doctor with corrupt config must exit 1, stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_bad_cfg_out.stdout),
        String::from_utf8_lossy(&doc_bad_cfg_out.stderr),
    );
    let doc_bad_cfg_json: serde_json::Value =
        serde_json::from_slice(&doc_bad_cfg_out.stdout).expect("parse corrupt-config doctor json");
    assert_eq!(doc_bad_cfg_json["ok"], false);
    let bad_cfg_checks = doc_bad_cfg_json["checks"].as_array().unwrap();
    let cfg_check = bad_cfg_checks
        .iter()
        .find(|c| c["name"] == "config")
        .expect("config check present");
    assert_eq!(cfg_check["status"], "fail");
    let tc_check = bad_cfg_checks
        .iter()
        .find(|c| c["name"] == "local_toolchain")
        .expect("local_toolchain check present");
    assert_eq!(tc_check["status"], "pass");

    worker.shutdown().await;
    coord.shutdown().await;
}
