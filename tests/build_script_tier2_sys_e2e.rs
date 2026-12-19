#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use shardc::client::build_script_observer::{ObserverSupportStatus, probe_observer_support};
use shardc::client::cargo_cmd::{EXEC_STUB_BIN_NAME, ensure_cc_wrapper_symlinks};
use shardc::client::cc_wrap::{probe_compiler_identity, resolve_real_compiler};
use shardc::client::daemon::{DaemonClient, DaemonInfo, run_daemon_with_shutdown};
use shardc::client::wrap::run_wrap_with_daemon;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::stub::{BuildScriptStubMetadata, read_build_script_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorClientTransport};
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

        let _ = CoordinatorClientTransport::from_client_config(&config.client).unwrap();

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

    fn base_exec_env(
        &self,
        wrapped: &WrappedBuildScript,
        out_dir: &Path,
    ) -> HashMap<String, String> {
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

    async fn run_stub(
        &self,
        wrapped: &WrappedBuildScript,
        out_dir: &Path,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = Command::new(&wrapped.stub_path);
        cmd.current_dir(&wrapped.manifest_dir);
        // Hermetic child env: strips all inherited SHARDC_*, CC/CXX/AR/CFLAGS/LD_*,
        // and XDG_CONFIG_HOME overrides before populating explicit per-run vars.
        cmd.env_clear();
        for key in [
            "PATH",
            "HOME",
            "TMPDIR",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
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

fn create_synthetic_crates_io_crate(
    root: &Path,
    crate_name: &str,
    build_rs_source: &str,
) -> PathBuf {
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

fn run_with_large_stack<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(Box::pin(fut));
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn tier2_sys_crate_staticlib_caches_locally_and_remotely_and_rebuilds_on_header_or_cflags_change()
{
    run_with_large_stack(run_tier2_sys_staticlib_e2e());
}

async fn run_tier2_sys_staticlib_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 -sys E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2s1").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-sys1"), "tenant-sys1");
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    let ext_inc_dir = root.path().join("ext_inc");
    fs::create_dir_all(&ext_inc_dir).unwrap();
    let foo_h = ext_inc_dir.join("foo.h");
    fs::write(&foo_h, "#define FOO_VAL 42\n").unwrap();

    let build_rs = format!(
        r#"use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{{SystemTime, UNIX_EPOCH}};

fn main() {{
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let cflags = std::env::var("CFLAGS").unwrap_or_default();

    let obj_path = out_dir.join("foo.o");
    let lib_path = out_dir.join("libmyfoo.a");

    let mut cc_cmd = Command::new("cc");
    cc_cmd
        .arg("-g")
        .arg("-c")
        .arg(format!("-I{{}}", {ext_inc:?}))
        .args(cflags.split_ascii_whitespace())
        .arg(manifest_dir.join("foo.c"))
        .arg("-o")
        .arg(&obj_path);
    let cc_status = cc_cmd.status().unwrap();
    assert!(cc_status.success(), "cc failed compiling foo.c");

    let ar_status = Command::new("ar")
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .unwrap();
    assert!(ar_status.success(), "ar failed archiving libmyfoo.a");

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    fs::write(
        out_dir.join("bindings.rs"),
        format!("pub const NONCE: u128 = {{nonce}};\n"),
    )
    .unwrap();
    println!("cargo::rustc-link-search=native={{}}", out_dir.display());
    println!("cargo::rustc-link-lib=static=myfoo");
}}
"#,
        ext_inc = ext_inc_dir.to_string_lossy(),
    );

    let manifest_dir = create_synthetic_crates_io_crate(root.path(), "myfoo_sys", &build_rs);
    fs::write(
        manifest_dir.join("foo.c"),
        r#"#include "foo.h"
int myfoo_compute(int x) {
#ifdef FOO_FLAG
    return x + FOO_VAL + 100;
#else
    return x + FOO_VAL;
#endif
}
"#,
    )
    .unwrap();

    let ta_wrapped = ta
        .compile_and_wrap_crate("myfoo_sys", &manifest_dir, "s1a")
        .await;

    // Run 1 (Daemon A, miss): observes external foo.h + cc + ar, passes DWARF-safe path_leak, publishes.
    let out_1 = root.path().join("out_1");
    fs::create_dir_all(&out_1).unwrap();
    let res_1 = ta.run_stub(&ta_wrapped, &out_1, &[]).await;
    assert!(
        res_1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&res_1.stderr)
    );
    let lib_1 = fs::read(out_1.join("libmyfoo.a")).unwrap();
    let bindings_1 = fs::read(out_1.join("bindings.rs")).unwrap();
    let stdout_1 = String::from_utf8(res_1.stdout).unwrap();
    assert!(!lib_1.is_empty());
    assert!(stdout_1.contains(&format!("cargo::rustc-link-search=native={}", out_1.display())));
    assert!(stdout_1.contains("cargo::rustc-link-lib=static=myfoo"));
    let s1 = ta.info().await.build_script_stats;
    assert_eq!(s1.misses, 1);
    assert_eq!(s1.published, 1);
    assert_eq!(s1.local_hits, 0);
    assert_eq!(s1.disqualifications, 0);

    // Run 2a (Daemon A, fresh empty OUT_DIR_2, with HOST_CC=<data_dir>/client/bin/cc-wrap/cc):
    // hits local Tier 2 cache, replays bit-identical libmyfoo.a & bindings.rs and rewritten stdout.
    let (cc_shim, _cxx_shim) =
        ensure_cc_wrapper_symlinks(&ta.config.client_bin_dir(), Path::new(SHARDC_BIN)).unwrap();
    let cc_shim_str = cc_shim.to_string_lossy().into_owned();
    let out_2 = root.path().join("out_2");
    fs::create_dir_all(&out_2).unwrap();
    let res_2a = ta
        .run_stub(&ta_wrapped, &out_2, &[("HOST_CC", &cc_shim_str)])
        .await;
    assert!(
        res_2a.status.success(),
        "run 2a failed: {}",
        String::from_utf8_lossy(&res_2a.stderr)
    );
    assert_eq!(fs::read(out_2.join("libmyfoo.a")).unwrap(), lib_1);
    assert_eq!(fs::read(out_2.join("bindings.rs")).unwrap(), bindings_1);
    assert_eq!(
        String::from_utf8(res_2a.stdout).unwrap(),
        stdout_1.replace(&out_1.display().to_string(), &out_2.display().to_string())
    );
    let s2a = ta.info().await.build_script_stats;
    assert_eq!(s2a.misses, 1);
    assert_eq!(s2a.local_hits, 1);
    assert_eq!(s2a.published, 1);

    // Run 2b (fresh Daemon B with empty local cache & CAS, fresh empty OUT_DIR_2B):
    // hits remote Tier 2 cache and replays bit-identical libmyfoo.a & bindings.rs.
    let tb = TestDaemonClient::start(root.path(), "tb", &coord.coord_url, &tenant_tok).await;
    let tb_wrapped = tb
        .compile_and_wrap_crate("myfoo_sys", &manifest_dir, "s1b")
        .await;
    let out_2b = root.path().join("out_2b");
    fs::create_dir_all(&out_2b).unwrap();
    let res_2b = tb.run_stub(&tb_wrapped, &out_2b, &[]).await;
    assert!(
        res_2b.status.success(),
        "run 2b failed: {}",
        String::from_utf8_lossy(&res_2b.stderr)
    );
    assert_eq!(fs::read(out_2b.join("libmyfoo.a")).unwrap(), lib_1);
    assert_eq!(fs::read(out_2b.join("bindings.rs")).unwrap(), bindings_1);
    assert_eq!(
        String::from_utf8(res_2b.stdout).unwrap(),
        stdout_1.replace(&out_1.display().to_string(), &out_2b.display().to_string())
    );
    let s2b = tb.info().await.build_script_stats;
    assert_eq!(s2b.remote_hits, 1);
    assert_eq!(s2b.misses, 0);

    // Run 3 (Daemon A, fresh empty OUT_DIR_3, CFLAGS=-O2 -DFOO_FLAG=1):
    // misses (tier2_manifest_key changed) and rebuilds.
    let out_3 = root.path().join("out_3");
    fs::create_dir_all(&out_3).unwrap();
    let res_3 = ta
        .run_stub(&ta_wrapped, &out_3, &[("CFLAGS", "-O2 -DFOO_FLAG=1")])
        .await;
    assert!(
        res_3.status.success(),
        "run 3 failed: {}",
        String::from_utf8_lossy(&res_3.stderr)
    );
    let lib_3 = fs::read(out_3.join("libmyfoo.a")).unwrap();
    let bindings_3 = fs::read(out_3.join("bindings.rs")).unwrap();
    assert_ne!(lib_3, lib_1, "CFLAGS change must produce new libmyfoo.a");
    assert_ne!(
        bindings_3, bindings_1,
        "CFLAGS change must rebuild bindings.rs"
    );
    let s3 = ta.info().await.build_script_stats;
    assert_eq!(s3.misses, 2);
    assert_eq!(s3.published, 2);
    assert_eq!(s3.local_hits, 1);

    // Run 4 (Daemon A, fresh empty OUT_DIR_4, modify external foo.h):
    // misses (FileExists digest changed) and rebuilds.
    fs::write(&foo_h, "#define FOO_VAL 99\n").unwrap();
    let out_4 = root.path().join("out_4");
    fs::create_dir_all(&out_4).unwrap();
    let res_4 = ta
        .run_stub(&ta_wrapped, &out_4, &[("CFLAGS", "-O2 -DFOO_FLAG=1")])
        .await;
    assert!(
        res_4.status.success(),
        "run 4 failed: {}",
        String::from_utf8_lossy(&res_4.stderr)
    );
    let lib_4 = fs::read(out_4.join("libmyfoo.a")).unwrap();
    let bindings_4 = fs::read(out_4.join("bindings.rs")).unwrap();
    assert_ne!(lib_4, lib_3, "foo.h change must produce new libmyfoo.a");
    assert_ne!(
        bindings_4, bindings_3,
        "foo.h change must rebuild bindings.rs"
    );
    let s4 = ta.info().await.build_script_stats;
    assert_eq!(s4.misses, 3);
    assert_eq!(s4.published, 3);
    assert_eq!(s4.local_hits, 1);

    tb.shutdown().await;
    ta.shutdown().await;
    coord.shutdown().await;
}

#[test]
fn tier2_sys_crate_embedding_raw_out_dir_in_rodata_fails_closed() {
    run_with_large_stack(run_tier2_sys_rodata_leak_e2e());
}

async fn run_tier2_sys_rodata_leak_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 -sys E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2s2").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-sys2"), "tenant-sys2");
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    let build_rs = r#"use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let leak_c = out_dir.join("leak.c");
    let leak_o = out_dir.join("leak.o");
    let leak_a = out_dir.join("libleak.a");

    fs::write(
        &leak_c,
        format!(
            "const char *leak_path(void) {{ return {:?}; }}\n",
            out_dir.to_string_lossy()
        ),
    )
    .unwrap();

    let cc_status = Command::new("cc")
        .arg("-c")
        .arg(&leak_c)
        .arg("-o")
        .arg(&leak_o)
        .status()
        .unwrap();
    assert!(cc_status.success(), "cc failed compiling leak.c");

    let ar_status = Command::new("ar")
        .arg("rcs")
        .arg(&leak_a)
        .arg(&leak_o)
        .status()
        .unwrap();
    assert!(ar_status.success(), "ar failed archiving libleak.a");

    println!("cargo::rustc-link-search=native={}", out_dir.display());
    println!("cargo::rustc-link-lib=static=leak");
}
"#;
    let manifest_dir = create_synthetic_crates_io_crate(root.path(), "leak_sys", build_rs);
    let ta_wrapped = ta
        .compile_and_wrap_crate("leak_sys", &manifest_dir, "s2")
        .await;

    let out_1 = root.path().join("out_1");
    let out_2 = root.path().join("out_2");
    fs::create_dir_all(&out_1).unwrap();
    fs::create_dir_all(&out_2).unwrap();

    let res_1 = ta.run_stub(&ta_wrapped, &out_1, &[]).await;
    assert!(
        res_1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&res_1.stderr)
    );
    assert!(out_1.join("libleak.a").is_file());

    let res_2 = ta.run_stub(&ta_wrapped, &out_2, &[]).await;
    assert!(
        res_2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&res_2.stderr)
    );
    assert!(out_2.join("libleak.a").is_file());

    let stats = ta.info().await.build_script_stats;
    assert_eq!(stats.disqualifications, 2);
    assert_eq!(
        stats
            .disqualification_reasons
            .get("native_artifact_path_leak"),
        Some(&2)
    );
    assert_eq!(stats.published, 0);
    assert_eq!(stats.local_hits, 0);
    assert_eq!(stats.remote_hits, 0);

    ta.shutdown().await;
    coord.shutdown().await;
}

#[test]
fn tier2_sys_crate_cc_wrap_macro_prefix_map_prevents_file_macro_rodata_leak() {
    run_with_large_stack(run_tier2_sys_cc_wrap_macro_prefix_map_e2e());
}

async fn run_tier2_sys_cc_wrap_macro_prefix_map_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 -sys E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2s3").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-sys3"), "tenant-sys3");
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    let build_rs = r#"use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let src = manifest_dir.join("macro_file.c");
    let obj = out_dir.join("macro_file.o");
    let lib = out_dir.join("libmacro.a");

    let cc_status = Command::new(&cc)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap();
    assert!(cc_status.success(), "cc failed compiling macro_file.c");

    let ar_status = Command::new("ar")
        .arg("rcs")
        .arg(&lib)
        .arg(&obj)
        .status()
        .unwrap();
    assert!(ar_status.success(), "ar failed archiving libmacro.a");

    println!("cargo::rustc-link-search=native={}", out_dir.display());
    println!("cargo::rustc-link-lib=static=macro");
}
"#;
    let manifest_dir = create_synthetic_crates_io_crate(root.path(), "macro_sys", build_rs);
    fs::write(
        manifest_dir.join("macro_file.c"),
        "const char *src_path(void) { return __FILE__; }\n",
    )
    .unwrap();

    let ta_wrapped = ta
        .compile_and_wrap_crate("macro_sys", &manifest_dir, "s3")
        .await;

    // 1. Direct host `cc` (without cc-wrap) expands __FILE__ to <manifest_dir>/macro_file.c
    //    in .rodata -> fails closed with `native_artifact_path_leak`.
    let out_direct = root.path().join("out_direct");
    fs::create_dir_all(&out_direct).unwrap();
    let res_direct = ta.run_stub(&ta_wrapped, &out_direct, &[]).await;
    assert!(
        res_direct.status.success(),
        "direct cc run failed: {}",
        String::from_utf8_lossy(&res_direct.stderr)
    );
    assert!(out_direct.join("libmacro.a").is_file());
    let s_direct = ta.info().await.build_script_stats;
    assert_eq!(s_direct.disqualifications, 1);
    assert_eq!(
        s_direct
            .disqualification_reasons
            .get("native_artifact_path_leak"),
        Some(&1)
    );
    assert_eq!(s_direct.published, 0);

    // 2. Probe host `cc` for `-fmacro-prefix-map` support; skip cc-wrap sub-assertion if unsupported.
    let real_cc = resolve_real_compiler(
        false,
        &manifest_dir,
        &ta.config.client_bin_dir(),
        Path::new(SHARDC_BIN),
        std::env::var_os("PATH").as_deref(),
    )
    .unwrap();
    let identity = probe_compiler_identity(&ta.config, &real_cc, "c", &manifest_dir)
        .await
        .unwrap();
    if !identity.supports_macro_prefix_map {
        eprintln!(
            "skipping cc-wrap -fmacro-prefix-map sub-assertion: compiler {} lacks -fmacro-prefix-map",
            real_cc.display()
        );
        ta.shutdown().await;
        coord.shutdown().await;
        return;
    }

    // 3. With CC=<data_dir>/client/bin/cc-wrap/cc, cc-wrap injects -fmacro-prefix-map so __FILE__
    //    becomes `/__mr_manifest__/macro_file.c`, path_leak passes, Run 1 publishes Tier2Observed,
    //    and Run 2 hits cache with bit-identical libmacro.a.
    let (cc_shim, _cxx_shim) =
        ensure_cc_wrapper_symlinks(&ta.config.client_bin_dir(), Path::new(SHARDC_BIN)).unwrap();
    let cc_shim_str = cc_shim.to_string_lossy().into_owned();

    let out_wrap_1 = root.path().join("out_wrap_1");
    let out_wrap_2 = root.path().join("out_wrap_2");
    fs::create_dir_all(&out_wrap_1).unwrap();
    fs::create_dir_all(&out_wrap_2).unwrap();

    let res_w1 = ta
        .run_stub(&ta_wrapped, &out_wrap_1, &[("CC", &cc_shim_str)])
        .await;
    assert!(
        res_w1.status.success(),
        "cc-wrap run 1 failed: {}",
        String::from_utf8_lossy(&res_w1.stderr)
    );
    let lib_w1 = fs::read(out_wrap_1.join("libmacro.a")).unwrap();
    let expected_macro_path = b"/__mr_manifest__/macro_file.c";
    assert!(
        lib_w1
            .windows(expected_macro_path.len())
            .any(|w| w == expected_macro_path),
        "expected cc-wrap -fmacro-prefix-map to rewrite __FILE__ to /__mr_manifest__/macro_file.c"
    );
    let manifest_bytes = manifest_dir.to_string_lossy().into_owned().into_bytes();
    assert!(
        !lib_w1
            .windows(manifest_bytes.len())
            .any(|w| w == manifest_bytes.as_slice()),
        "libmacro.a must not contain raw manifest_dir bytes when built via cc-wrap"
    );
    let s_w1 = ta.info().await.build_script_stats;
    assert_eq!(s_w1.misses, 1);
    assert_eq!(s_w1.published, 1);
    assert_eq!(s_w1.disqualifications, 1);

    let res_w2 = ta
        .run_stub(&ta_wrapped, &out_wrap_2, &[("CC", &cc_shim_str)])
        .await;
    assert!(
        res_w2.status.success(),
        "cc-wrap run 2 failed: {}",
        String::from_utf8_lossy(&res_w2.stderr)
    );
    assert_eq!(fs::read(out_wrap_2.join("libmacro.a")).unwrap(), lib_w1);
    let s_w2 = ta.info().await.build_script_stats;
    assert_eq!(s_w2.misses, 1);
    assert_eq!(s_w2.local_hits, 1);
    assert_eq!(s_w2.published, 1);

    ta.shutdown().await;
    coord.shutdown().await;
}
