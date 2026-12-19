#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use shardc::client::build_script_cache::{
    compute_tier1_concrete_key, compute_tier1_manifest_key,
};
use shardc::client::build_script_observer::{ObserverSupportStatus, probe_observer_support};
use shardc::client::cargo_cmd::EXEC_STUB_BIN_NAME;
use shardc::client::daemon::{
    BuildScriptHitSource, DaemonClient, DaemonInfo, run_daemon_with_shutdown,
};
use shardc::client::local_ac::LocalActionCache;
use shardc::client::wrap::run_wrap_with_daemon;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::{
    MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, PurgeTenantCacheRequest,
};
use shardc::stub::{BuildScriptStubMetadata, read_build_script_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

struct TestCoordinator {
    state: Arc<CoordinatorState>,
    coord_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl TestCoordinator {
    async fn start_multitenant(root: &Path) -> Self {
        let coord_dir = root.join("coord");
        fs::create_dir_all(&coord_dir).unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener_with_shutdown(listener, server_state, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });

        Self {
            state,
            coord_url,
            shutdown_tx: Some(shutdown_tx),
            coord_task: Some(coord_task),
        }
    }

    fn create_token(
        &self,
        role: AuthRole,
        tenant_id: Option<&str>,
        label: &str,
    ) -> AuthTokenSecret {
        let quotas = match role {
            AuthRole::Tenant => Some(TenantQuotas::starter()),
            _ => None,
        };
        let allowed_pools = match role {
            AuthRole::Admin => Vec::new(),
            _ => vec!["default".to_string()],
        };
        self.state
            .auth_store
            .as_ref()
            .expect("multi-tenant coordinator must have auth_store")
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(str::to_string),
                allowed_pools,
                worker_id_prefix: None,
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn admin_client(
        &self,
        admin_secret: &AuthTokenSecret,
    ) -> AdminServiceClient<CoordinatorChannel> {
        let transport =
            CoordinatorClientTransport::new(None, None, Some(admin_secret), true).unwrap();
        let channel = transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap();
        AdminServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.coord_task.take() {
            let _ = task.await;
        }
    }
}

struct WrappedBuildScript {
    manifest_dir: PathBuf,
    stub_path: PathBuf,
    crate_name: String,
    meta: BuildScriptStubMetadata,
}

struct TestDaemonClient {
    dir: PathBuf,
    config_path: PathBuf,
    config: Config,
    daemon_client: DaemonClient,
    tenant_scope: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    daemon_task: Option<JoinHandle<()>>,
}

impl Drop for TestDaemonClient {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.daemon_task.take() {
            task.abort();
        }
    }
}

impl TestDaemonClient {
    async fn start(root: &Path, name: &str, coord_url: &str, token: &AuthTokenSecret) -> Self {
        let dir = root.join(name);
        let data_dir = dir.join("data");
        let sock_path = dir.join("d.sock");
        let token_file = dir.join("auth.tok");
        let config_path = dir.join("shardc.toml");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(&token_file, format!("{}\n", token.as_str())).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

        let toml_text = format!(
            "data_dir = {}\n[client]\ncoordinator_url = {}\nauth_token_file = {}\nallow_insecure_http_token = true\ndaemon_socket = {}\ncache_build_scripts = true\n",
            serde_json::to_string(&data_dir.to_string_lossy()).unwrap(),
            serde_json::to_string(coord_url).unwrap(),
            serde_json::to_string(&token_file.to_string_lossy()).unwrap(),
            serde_json::to_string(&sock_path.to_string_lossy()).unwrap(),
        );
        fs::write(&config_path, toml_text).unwrap();

        let mut config = Config::default();
        config.data_dir = Some(data_dir);
        config.client.coordinator_url = coord_url.to_string();
        config.client.auth_token_file = Some(token_file);
        config.client.allow_insecure_http_token = true;
        config.client.daemon_socket = Some(sock_path.clone());
        config.client.cache_build_scripts = true;

        let tenant_scope =
            CoordinatorClientTransport::from_client_config(&config.client)
                .unwrap()
                .tenant_scope();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let daemon_cfg = config.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            let _ = run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(60),
                shutdown_rx,
            )
            .await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let daemon_client = loop {
            match DaemonClient::connect_existing_readonly(&config).await {
                Ok(dc) => break dc,
                Err(err) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for daemon socket {}: {err}",
                        sock_path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };

        Self {
            dir,
            config_path,
            config,
            daemon_client,
            tenant_scope,
            shutdown_tx: Some(shutdown_tx),
            daemon_task: Some(daemon_task),
        }
    }

    async fn compile_and_wrap_crate(
        &self,
        crate_name: &str,
        manifest_dir: &Path,
        extra_filename: &str,
    ) -> WrappedBuildScript {
        let compile_out_dir = self
            .dir
            .join("target")
            .join("debug")
            .join("build")
            .join(format!("{crate_name}-{extra_filename}"));
        fs::create_dir_all(&compile_out_dir).unwrap();

        let mut wrap_env: HashMap<String, String> = HashMap::new();
        wrap_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        wrap_env.insert("CARGO_PKG_NAME".to_string(), crate_name.to_string());
        wrap_env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
        for key in [
            "PATH",
            "HOME",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "RUSTUP_TOOLCHAIN",
            "TMPDIR",
        ] {
            if let Ok(val) = std::env::var(key) {
                wrap_env.insert(key.to_string(), val);
            }
        }

        let args = vec![
            "--crate-name".to_string(),
            "build_script_build".to_string(),
            "--edition=2021".to_string(),
            manifest_dir.join("build.rs").to_string_lossy().into_owned(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--emit=dep-info,link".to_string(),
            "-C".to_string(),
            format!("extra-filename=-{extra_filename}"),
            "--out-dir".to_string(),
            compile_out_dir.to_string_lossy().into_owned(),
        ];

        let wrap_out = Box::pin(run_wrap_with_daemon(
            &self.config,
            Path::new("rustc"),
            &args,
            manifest_dir,
            &wrap_env,
            Some(&self.daemon_client),
        ))
        .await
        .unwrap();
        assert_eq!(
            wrap_out.exit_code,
            0,
            "build.rs compile failed for {crate_name}: {}",
            String::from_utf8_lossy(&wrap_out.stderr)
        );

        let stub_path = compile_out_dir.join(format!("build_script_build-{extra_filename}"));
        let real_path =
            compile_out_dir.join(format!("build_script_build-{extra_filename}.shardc-real"));
        assert!(
            real_path.is_file(),
            "expected .shardc-real at {}",
            real_path.display()
        );
        let meta = read_build_script_stub_file(&stub_path)
            .unwrap()
            .expect("expected SHARDC_BUILD_SCRIPT_STUB_V1 at stub_path");

        // `run_wrap_with_daemon` symlinks `shardc-exec-stub` to `current_exe()`, which is
        // the libtest binary inside integration tests. Repoint it to the `shardc` binary.
        let shebang_path = self.config.client_bin_dir().join(EXEC_STUB_BIN_NAME);
        assert!(
            shebang_path.to_string_lossy().len() <= 120,
            "shebang path {} exceeds 120-byte safety margin",
            shebang_path.display()
        );
        let _ = fs::remove_file(&shebang_path);
        std::os::unix::fs::symlink(SHARDC_BIN, &shebang_path).unwrap();

        WrappedBuildScript {
            manifest_dir: manifest_dir.to_path_buf(),
            stub_path,
            crate_name: crate_name.to_string(),
            meta,
        }
    }

    fn base_exec_env(&self, wrapped: &WrappedBuildScript, out_dir: &Path) -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            out_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            wrapped.manifest_dir.to_string_lossy().into_owned(),
        );
        env.insert("CARGO_PKG_NAME".to_string(), wrapped.crate_name.clone());
        env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
        env.insert("TARGET".to_string(), wrapped.meta.host_triple.clone());
        env.insert("HOST".to_string(), wrapped.meta.host_triple.clone());
        env.insert("PROFILE".to_string(), "debug".to_string());
        env.insert("OPT_LEVEL".to_string(), "0".to_string());
        env.insert("DEBUG".to_string(), "true".to_string());
        env
    }

    fn tier1_manifest_key(&self, wrapped: &WrappedBuildScript, out_dir: &Path) -> String {
        let host_profile = PathBuf::from(&wrapped.meta.host_target_profile_dir);
        let lib_dirs = vec![host_profile.join("deps"), host_profile];
        compute_tier1_manifest_key(
            &wrapped.meta,
            &self.base_exec_env(wrapped, out_dir),
            &lib_dirs,
        )
        .unwrap()
    }

    async fn run_stub(
        &self,
        wrapped: &WrappedBuildScript,
        out_dir: &Path,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = std::process::Command::new(&wrapped.stub_path);
        cmd.current_dir(&wrapped.manifest_dir);
        for (k, _) in std::env::vars_os() {
            if k.as_bytes().starts_with(b"SHARDC_") {
                cmd.env_remove(&k);
            }
        }
        for key in [
            "XDG_CONFIG_HOME",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_WRAPPER",
        ] {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_CONFIG", &self.config_path);
        for (k, v) in self.base_exec_env(wrapped, out_dir) {
            cmd.env(k, v);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap()
    }

    async fn info(&self) -> DaemonInfo {
        self.daemon_client
            .get_info(Duration::from_secs(5))
            .await
            .unwrap()
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.daemon_task.take() {
            let _ = task.await;
        }
    }
}

fn create_synthetic_crates_io_crate(root: &Path, crate_name: &str, build_rs_source: &str) -> PathBuf {
    let reg_name = "index.crates.io-0123456789abcdef";
    let pkg_dir_name = format!("{crate_name}-1.0.0");
    let manifest_dir = root
        .join("registry")
        .join("src")
        .join(reg_name)
        .join(&pkg_dir_name);
    let cache_dir = root.join("registry").join("cache").join(reg_name);
    fs::create_dir_all(&manifest_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(manifest_dir.join(".cargo-ok"), b"{}").unwrap();
    fs::write(
        manifest_dir.join("Cargo.toml"),
        format!("[package]\nname = \"{crate_name}\"\nversion = \"1.0.0\"\n"),
    )
    .unwrap();
    fs::write(manifest_dir.join("build.rs"), build_rs_source).unwrap();
    fs::write(
        cache_dir.join(format!("{pkg_dir_name}.crate")),
        format!("synthetic-archive-{crate_name}"),
    )
    .unwrap();
    manifest_dir
}

#[test]
fn prewarmer_seeds_public_tier1_build_script_and_fresh_tenant_hits_in_1rtt_with_bit_identical_out_dir()
{
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(Box::pin(run_remote_e2e_suite()));
        })
        .unwrap();
    handle.join().unwrap();
}

async fn run_remote_e2e_suite() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script remote E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("scbs").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;

    let admin_tok = coord.create_token(AuthRole::Admin, None, "admin");
    let pw_tok = coord.create_token(AuthRole::Prewarmer, None, "prewarmer");
    let tenant_a_tok = coord.create_token(AuthRole::Tenant, Some("tenant-a"), "tenant-a");
    let tenant_b_tok = coord.create_token(AuthRole::Tenant, Some("tenant-b"), "tenant-b");
    assert!(pw_tok.as_str().starts_with("sc_pw_"));
    assert!(tenant_a_tok.as_str().starts_with("sc_live_"));
    assert!(tenant_b_tok.as_str().starts_with("sc_live_"));

    let pw = TestDaemonClient::start(root.path(), "pw", &coord.coord_url, &pw_tok).await;
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_a_tok).await;
    let tb = TestDaemonClient::start(root.path(), "tb", &coord.coord_url, &tenant_b_tok).await;

    // 1. Prewarmer seeds PUBLIC_NAMESPACE with a non-deterministic Tier 1 build script;
    //    fresh Tenant A daemon hits in 1 RTT with bit-identical OUT_DIR/gen.rs and rewritten stdout.
    let nondet_build_rs = r#"
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let gen_path = out_dir.join("gen.rs");
    fs::write(
        &gen_path,
        format!("pub const NONCE: u128 = {nonce};\npub const PID: u32 = {pid};\n"),
    )
    .unwrap();
    println!("cargo::rustc-cfg=seeded_by_pw");
    println!("cargo::rustc-env=OUT_FILE={}", gen_path.display());
}
"#;
    let nondet_manifest = create_synthetic_crates_io_crate(root.path(), "nondet_pub", nondet_build_rs);
    let pw_nondet = pw
        .compile_and_wrap_crate("nondet_pub", &nondet_manifest, "pw01")
        .await;
    let ta_nondet = ta
        .compile_and_wrap_crate("nondet_pub", &nondet_manifest, "ta01")
        .await;

    let out_pw = root.path().join("out_pw");
    let out_a = root.path().join("out_a");
    fs::create_dir_all(&out_pw).unwrap();
    fs::create_dir_all(&out_a).unwrap();

    let res_pw = pw.run_stub(&pw_nondet, &out_pw, &[]).await;
    assert!(
        res_pw.status.success(),
        "prewarmer trampoline failed: {}",
        String::from_utf8_lossy(&res_pw.stderr)
    );
    let stdout_pw = String::from_utf8(res_pw.stdout).unwrap();
    let gen_pw = fs::read(out_pw.join("gen.rs")).unwrap();
    assert!(stdout_pw.contains("cargo::rustc-cfg=seeded_by_pw\n"));
    assert!(stdout_pw.contains(&format!("cargo::rustc-env=OUT_FILE={}/gen.rs\n", out_pw.display())));

    let pw_stats = pw.info().await.build_script_stats;
    assert_eq!(pw_stats.misses, 1);
    assert_eq!(pw_stats.published, 1);
    assert_eq!(pw_stats.local_hits, 0);
    assert_eq!(pw_stats.remote_hits, 0);

    tokio::time::sleep(Duration::from_millis(5)).await;

    let res_a = ta.run_stub(&ta_nondet, &out_a, &[]).await;
    assert!(
        res_a.status.success(),
        "tenant A trampoline failed: {}",
        String::from_utf8_lossy(&res_a.stderr)
    );
    let stdout_a = String::from_utf8(res_a.stdout).unwrap();
    let gen_a = fs::read(out_a.join("gen.rs")).unwrap();
    assert_eq!(gen_a, gen_pw, "Tenant A OUT_DIR/gen.rs must be bit-identical to Prewarmer");
    assert_eq!(
        stdout_a,
        stdout_pw.replace(&out_pw.display().to_string(), &out_a.display().to_string()),
        "Tenant A stdout must be rewritten to OUT_DIR_A"
    );

    let ta_stats_1 = ta.info().await.build_script_stats;
    assert_eq!(ta_stats_1.remote_hits, 1);
    assert_eq!(ta_stats_1.inline_fast_path_hits, 1);
    assert_eq!(ta_stats_1.misses, 0);
    assert_eq!(ta_stats_1.local_hits, 0);
    assert_eq!(ta_stats_1.published, 0);

    // 2. Tenant A private watched-env publish stays isolated from Tenant B, while a second
    //    Tenant A daemon hits Tenant A's private cache.
    let priv_build_rs = r#"
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo::rerun-if-env-changed=TENANT_SECRET_MODE");
    let mode = std::env::var("TENANT_SECRET_MODE").unwrap_or_else(|_| "unset".to_string());
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let priv_path = out_dir.join("priv.rs");
    fs::write(
        &priv_path,
        format!("pub const MODE: &str = {mode:?};\npub const NONCE: u128 = {nonce};\npub const PID: u32 = {pid};\n"),
    )
    .unwrap();
    println!("cargo::rustc-env=PRIV_FILE={}", priv_path.display());
}
"#;
    let priv_manifest = create_synthetic_crates_io_crate(root.path(), "priv_env", priv_build_rs);
    let ta_priv = ta
        .compile_and_wrap_crate("priv_env", &priv_manifest, "ta02")
        .await;
    let tb_priv = tb
        .compile_and_wrap_crate("priv_env", &priv_manifest, "tb02")
        .await;

    let out_a_priv = root.path().join("out_ap");
    let out_b_priv = root.path().join("out_bp");
    let out_a2_priv = root.path().join("out_a2p");
    fs::create_dir_all(&out_a_priv).unwrap();
    fs::create_dir_all(&out_b_priv).unwrap();
    fs::create_dir_all(&out_a2_priv).unwrap();

    let res_a_priv = ta
        .run_stub(&ta_priv, &out_a_priv, &[("TENANT_SECRET_MODE", "alpha")])
        .await;
    assert!(
        res_a_priv.status.success(),
        "tenant A private trampoline failed: {}",
        String::from_utf8_lossy(&res_a_priv.stderr)
    );
    let priv_a_bytes = fs::read(out_a_priv.join("priv.rs")).unwrap();
    let ta_stats_2 = ta.info().await.build_script_stats;
    assert_eq!(ta_stats_2.misses, 1);
    assert_eq!(ta_stats_2.published, 1);

    tokio::time::sleep(Duration::from_millis(5)).await;

    // Tenant B runs the identical watched-env key, must NOT see Tenant A's private cache.
    let res_b_priv = tb
        .run_stub(&tb_priv, &out_b_priv, &[("TENANT_SECRET_MODE", "alpha")])
        .await;
    assert!(
        res_b_priv.status.success(),
        "tenant B private trampoline failed: {}",
        String::from_utf8_lossy(&res_b_priv.stderr)
    );
    let priv_b_bytes = fs::read(out_b_priv.join("priv.rs")).unwrap();
    assert_ne!(
        priv_b_bytes, priv_a_bytes,
        "Tenant B must miss Tenant A's private watched-env entry and produce its own nonce"
    );
    let tb_stats_1 = tb.info().await.build_script_stats;
    assert_eq!(tb_stats_1.misses, 1);
    assert_eq!(tb_stats_1.published, 1);
    assert_eq!(tb_stats_1.remote_hits, 0);
    assert_eq!(tb_stats_1.local_hits, 0);

    // A fresh Tenant A daemon (ta2) hits Tenant A's private watched-env entry remotely
    // (watched_env_vars non-empty -> FetchBuildScriptResult, not inline fast path).
    let ta2 = TestDaemonClient::start(root.path(), "ta2", &coord.coord_url, &tenant_a_tok).await;
    let ta2_priv = ta2
        .compile_and_wrap_crate("priv_env", &priv_manifest, "ta202")
        .await;
    let res_a2_priv = ta2
        .run_stub(&ta2_priv, &out_a2_priv, &[("TENANT_SECRET_MODE", "alpha")])
        .await;
    assert!(
        res_a2_priv.status.success(),
        "tenant A2 private trampoline failed: {}",
        String::from_utf8_lossy(&res_a2_priv.stderr)
    );
    assert_eq!(
        fs::read(out_a2_priv.join("priv.rs")).unwrap(),
        priv_a_bytes,
        "second Tenant A daemon must hit Tenant A's private watched-env cache"
    );
    let ta2_stats = ta2.info().await.build_script_stats;
    assert_eq!(ta2_stats.remote_hits, 1);
    assert_eq!(ta2_stats.inline_fast_path_hits, 0);
    assert_eq!(ta2_stats.misses, 0);
    assert_eq!(ta2_stats.local_hits, 0);
    ta2.shutdown().await;

    // 3. PurgeTenantCache rotates Tenant A's cache_epoch and invalidates Tenant A's local cache
    //    while preserving PUBLIC_NAMESPACE.
    let priv_t1_key = ta.tier1_manifest_key(&ta_priv, &out_a_priv);
    let mut priv_env_map = ta.base_exec_env(&ta_priv, &out_a_priv);
    priv_env_map.insert("TENANT_SECRET_MODE".to_string(), "alpha".to_string());
    let priv_concrete_key = compute_tier1_concrete_key(
        &priv_t1_key,
        &["TENANT_SECRET_MODE".to_string()],
        &priv_env_map,
        Path::new(SHARDC_BIN),
        ta.config.data_dir.as_deref().unwrap(),
    );
    let lac_a = LocalActionCache::open(
        &ta.config.client_local_ac_path(),
        1024,
        64 * 1024 * 1024,
    )
    .unwrap();
    let epoch_before = lac_a
        .get_scope_meta(&coord.coord_url, &ta.tenant_scope)
        .unwrap()
        .expect("Tenant A local scope_meta must exist before purge")
        .cache_epoch;
    assert!(
        !lac_a
            .get_build_script_manifest(&coord.coord_url, &ta.tenant_scope, &priv_t1_key)
            .unwrap()
            .is_empty(),
        "Tenant A local_bs_manifests must contain private manifest before purge"
    );
    assert!(
        lac_a
            .get_build_script_result(&coord.coord_url, &ta.tenant_scope, &priv_concrete_key)
            .unwrap()
            .is_some(),
        "Tenant A local_bs_results must contain private result before purge"
    );
    // Insert a sentinel result under `epoch_before` to directly verify local_bs_results purge.
    let sentinel_ck = blake3::hash(b"purge-sentinel-concrete-key")
        .to_hex()
        .to_string();
    assert!(
        lac_a
            .put_build_script_result_if_epoch_matches(
                &coord.coord_url,
                &ta.tenant_scope,
                &epoch_before,
                &sentinel_ck,
                b"sentinel",
            )
            .unwrap()
    );

    let mut admin = coord.admin_client(&admin_tok).await;
    admin
        .purge_tenant_cache(PurgeTenantCacheRequest {
            tenant_id: "tenant-a".to_string(),
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(5)).await;

    let out_a_purged = root.path().join("out_ap2");
    fs::create_dir_all(&out_a_purged).unwrap();
    let res_a_purged = ta
        .run_stub(&ta_priv, &out_a_purged, &[("TENANT_SECRET_MODE", "alpha")])
        .await;
    assert!(
        res_a_purged.status.success(),
        "tenant A post-purge private trampoline failed: {}",
        String::from_utf8_lossy(&res_a_purged.stderr)
    );
    let priv_a_purged_bytes = fs::read(out_a_purged.join("priv.rs")).unwrap();
    assert_ne!(
        priv_a_purged_bytes, priv_a_bytes,
        "PurgeTenantCache must invalidate Tenant A private entry and force re-execution"
    );

    let epoch_after = lac_a
        .get_scope_meta(&coord.coord_url, &ta.tenant_scope)
        .unwrap()
        .expect("Tenant A local scope_meta must exist after purge")
        .cache_epoch;
    assert_ne!(
        epoch_after, epoch_before,
        "PurgeTenantCache must rotate Tenant A's cache_epoch"
    );
    assert!(
        lac_a
            .get_build_script_result(&coord.coord_url, &ta.tenant_scope, &sentinel_ck)
            .unwrap()
            .is_none(),
        "epoch rotation must purge stale Tenant A local_bs_results rows"
    );
    let ta_stats_3 = ta.info().await.build_script_stats;
    assert_eq!(ta_stats_3.misses, 2);
    assert_eq!(ta_stats_3.published, 2);
    assert_eq!(ta_stats_3.local_hits, 0);
    assert_eq!(ta_stats_3.remote_hits, 1);

    // PUBLIC_NAMESPACE entry remains available after Tenant A purge.
    let out_a_pub_after = root.path().join("out_a_pub2");
    fs::create_dir_all(&out_a_pub_after).unwrap();
    let res_a_pub_after = ta.run_stub(&ta_nondet, &out_a_pub_after, &[]).await;
    assert!(
        res_a_pub_after.status.success(),
        "tenant A post-purge public trampoline failed: {}",
        String::from_utf8_lossy(&res_a_pub_after.stderr)
    );
    assert_eq!(fs::read(out_a_pub_after.join("gen.rs")).unwrap(), gen_pw);
    let ta_stats_4 = ta.info().await.build_script_stats;
    assert_eq!(ta_stats_4.remote_hits, 2);
    assert_eq!(ta_stats_4.inline_fast_path_hits, 2);

    // 4. > 256 KiB OUT_DIR round-trips cleanly via CasService::UploadBlob + DownloadBlob.
    let large_build_rs = r#"
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let mut payload = Vec::with_capacity(384 * 1024);
    let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..(384 * 1024) {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        payload.push((rng >> 24) as u8);
    }
    fs::write(out_dir.join("large.bin"), &payload).unwrap();
    println!("cargo::rustc-cfg=large_cas_ok");
}
"#;
    let large_manifest = create_synthetic_crates_io_crate(root.path(), "large_cas", large_build_rs);
    let pw_large = pw
        .compile_and_wrap_crate("large_cas", &large_manifest, "pw03")
        .await;
    let tb_large = tb
        .compile_and_wrap_crate("large_cas", &large_manifest, "tb03")
        .await;

    let out_pw_large = root.path().join("out_pw_lg");
    let out_b_large = root.path().join("out_b_lg");
    fs::create_dir_all(&out_pw_large).unwrap();
    fs::create_dir_all(&out_b_large).unwrap();

    let res_pw_large = pw.run_stub(&pw_large, &out_pw_large, &[]).await;
    assert!(
        res_pw_large.status.success(),
        "prewarmer large CAS trampoline failed: {}",
        String::from_utf8_lossy(&res_pw_large.stderr)
    );
    let large_pw_bytes = fs::read(out_pw_large.join("large.bin")).unwrap();
    assert_eq!(large_pw_bytes.len(), 384 * 1024);
    let pw_stats_2 = pw.info().await.build_script_stats;
    assert_eq!(pw_stats_2.misses, 2);
    assert_eq!(pw_stats_2.published, 2);

    // Tenant B hits > 256 KiB blob remotely via GetBuildScriptManifest + lazy CasService::DownloadBlob.
    let res_b_large = tb.run_stub(&tb_large, &out_b_large, &[]).await;
    assert!(
        res_b_large.status.success(),
        "tenant B large CAS trampoline failed: {}",
        String::from_utf8_lossy(&res_b_large.stderr)
    );
    assert_eq!(String::from_utf8(res_b_large.stdout).unwrap(), "cargo::rustc-cfg=large_cas_ok\n");
    assert_eq!(fs::read(out_b_large.join("large.bin")).unwrap(), large_pw_bytes);
    let tb_stats_2 = tb.info().await.build_script_stats;
    assert_eq!(tb_stats_2.remote_hits, 1);
    assert_eq!(tb_stats_2.inline_fast_path_hits, 1);
    assert_eq!(tb_stats_2.misses, 1);
    assert_eq!(tb_stats_2.local_hits, 0);

    // Verify compressed MRTB0001 blob strictly exceeded MAX_INLINE_OUTPUT_FILE_BYTES (256 KiB)
    // and was written through to Tenant B's local_cas.
    let large_t1_key = tb.tier1_manifest_key(&tb_large, &out_b_large);
    let large_ck = compute_tier1_concrete_key(
        &large_t1_key,
        &[],
        &tb.base_exec_env(&tb_large, &out_b_large),
        Path::new(SHARDC_BIN),
        tb.config.data_dir.as_deref().unwrap(),
    );
    let lac_b = LocalActionCache::open(
        &tb.config.client_local_ac_path(),
        1024,
        64 * 1024 * 1024,
    )
    .unwrap();
    let tb_epoch = lac_b
        .get_scope_meta(&coord.coord_url, &tb.tenant_scope)
        .unwrap()
        .expect("Tenant B local scope_meta must exist")
        .cache_epoch;
    let fetched_local = tb
        .daemon_client
        .fetch_build_script_result(&coord.coord_url, &tb_epoch, &large_ck)
        .await
        .unwrap()
        .expect("expected local write-through hit on Tenant B for >256 KiB CAS blob");
    assert_eq!(fetched_local.source, BuildScriptHitSource::Local);
    assert!(
        fetched_local.blob.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "expected >256 KiB zstd tree blob to exercise CasService::UploadBlob + DownloadBlob, got {} bytes",
        fetched_local.blob.size_bytes
    );
    drop(fetched_local);
    drop(lac_b);

    drop(lac_a);
    tb.shutdown().await;
    ta.shutdown().await;
    pw.shutdown().await;
    coord.shutdown().await;
}
