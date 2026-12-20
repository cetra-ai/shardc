#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use shardc::client::build_script_cache::{
    BuildScriptCacheBackend, ManifestLookupResult, compute_tier1_manifest_key,
    compute_tier2_manifest_key, decode_manifest_variant_zstd, probe_host_toolchain_fingerprint,
};
use shardc::client::build_script_observer::{ObserverSupportStatus, probe_observer_support};
use shardc::client::cargo_cmd::{EXEC_STUB_BIN_NAME, ensure_cc_wrapper_symlinks};
use shardc::client::daemon::{
    BuildScriptHitSource, BuildScriptTelemetryEvent, DaemonClient, DaemonInfo,
    run_daemon_with_shutdown,
};
use shardc::client::wrap::run_wrap_with_daemon;
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::proto::{BuildScriptResult, BuildScriptTier};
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

    fn tier1_manifest_key(
        &self,
        wrapped: &WrappedBuildScript,
        out_dir: &Path,
        extra_env: &[(&str, &str)],
    ) -> Option<String> {
        let host_profile = PathBuf::from(&wrapped.meta.host_target_profile_dir);
        let lib_dirs = vec![host_profile.join("deps"), host_profile];
        let mut env = self.base_exec_env(wrapped, out_dir);
        for (k, v) in extra_env {
            env.insert((*k).to_string(), (*v).to_string());
        }
        compute_tier1_manifest_key(&wrapped.meta, &env, &lib_dirs)
    }

    async fn run_stub(
        &self,
        wrapped: &WrappedBuildScript,
        out_dir: &Path,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = Command::new(&wrapped.stub_path);
        cmd.current_dir(&wrapped.manifest_dir);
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

fn compile_helper_binary(src_dir: &Path, name: &str, output_bin: &Path, message: &str) {
    let src_path = src_dir.join(format!("{name}.rs"));
    fs::write(
        &src_path,
        format!("fn main() {{ println!(\"{message}\"); }}\n"),
    )
    .unwrap();
    let status = Command::new("rustc")
        .arg("--edition=2021")
        .arg(&src_path)
        .arg("-o")
        .arg(output_bin)
        .status()
        .unwrap();
    assert!(status.success(), "failed to compile helper binary {name}");
}

fn build_strict_abs_path(prefix_dirs: &[&Path]) -> String {
    let mut entries: Vec<PathBuf> = Vec::new();
    for dir in prefix_dirs {
        assert!(
            dir.is_absolute(),
            "PATH prefix dir must be strictly absolute: {}",
            dir.display()
        );
        if !entries.contains(&dir.to_path_buf()) {
            entries.push(dir.to_path_buf());
        }
    }
    if let Some(inherited) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&inherited) {
            if dir.is_absolute() && !entries.contains(&dir) {
                entries.push(dir);
            }
        }
    }
    for fallback in [Path::new("/usr/bin"), Path::new("/bin")] {
        if !entries.iter().any(|p| p == fallback) {
            entries.push(fallback.to_path_buf());
        }
    }
    assert!(
        entries.iter().all(|p| p.is_absolute() && !p.as_os_str().is_empty()),
        "all PATH segments must be strictly absolute"
    );
    std::env::join_paths(entries)
        .unwrap()
        .into_string()
        .unwrap()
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
fn tier2_external_xml_dir_listing_symlink_path_missing_and_path_shadowing_e2e() {
    run_with_large_stack(run_tier2_external_deps_and_path_shadowing_e2e());
}

async fn run_tier2_external_deps_and_path_shadowing_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2e1").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-t2a"), "tenant-t2a");
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    // External host fixtures (strictly outside manifest_dir / out_dir).
    let ext_dir = root.path().join("ext");
    let proto_dir = ext_dir.join("protocols");
    let bin_dir1 = root.path().join("b1");
    let bin_dir2 = root.path().join("b2");
    let staged_dir = root.path().join("staged");
    let custom_lib_dir = root.path().join("custom_lib");
    for d in [
        &ext_dir,
        &proto_dir,
        &bin_dir1,
        &bin_dir2,
        &staged_dir,
        &custom_lib_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let xml_path = ext_dir.join("proto.xml");
    fs::write(&xml_path, "<protocol name=\"xdg_shell_v1\"/>\n").unwrap();
    fs::write(proto_dir.join("a.xml"), "<a>1</a>\n").unwrap();

    let sym_target_v1 = ext_dir.join("target_v1.txt");
    let sym_target_v2 = ext_dir.join("target_v2.txt");
    fs::write(&sym_target_v1, "t1\n").unwrap();
    fs::write(&sym_target_v2, "t2\n").unwrap();
    let sym_path = ext_dir.join("active.link");
    std::os::unix::fs::symlink("target_v1.txt", &sym_path).unwrap();

    let dangling_sym = ext_dir.join("dangling.link");
    std::os::unix::fs::symlink(ext_dir.join("missing_target.txt"), &dangling_sym).unwrap();
    let probe_missing_path = ext_dir.join("probe_missing.txt");

    // Compile outer-$PATH helpers upfront so Runs 7 & 8 only place them into bin_dir1.
    compile_helper_binary(&staged_dir, "codegen_v1", &bin_dir2.join("my_codegen"), "codegen-v1");
    compile_helper_binary(
        &staged_dir,
        "codegen_v2",
        &staged_dir.join("my_codegen_v2"),
        "codegen-v2",
    );
    compile_helper_binary(
        &staged_dir,
        "opt_codegen",
        &staged_dir.join("my_optional_codegen"),
        "opt-v1",
    );

    let strict_path = build_strict_abs_path(&[&bin_dir1, &bin_dir2]);

    let build_rs = format!(
        r#"use std::fs;
use std::path::{{Path, PathBuf}};
use std::process::Command;
use std::time::{{SystemTime, UNIX_EPOCH}};

fn main() {{
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let xml = fs::read_to_string({xml_path:?}).unwrap();

    let mut entries: Vec<String> = fs::read_dir({proto_dir:?})
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();

    let link_target = fs::read_link({sym_path:?}).unwrap();
    let link_body = fs::read_to_string({sym_path:?}).unwrap();

    let dangling_follow = fs::metadata({dangling_sym:?}).is_ok();
    let dangling_nofollow = fs::symlink_metadata({dangling_sym:?}).is_ok();
    let missing_follow = fs::metadata({probe_missing_path:?}).is_ok();
    let missing_nofollow = fs::symlink_metadata({probe_missing_path:?}).is_ok();

    let codegen = Command::new("my_codegen").output().unwrap();
    assert!(codegen.status.success());
    let codegen_stdout = String::from_utf8(codegen.stdout).unwrap();

    let opt_out = Command::new("my_optional_codegen")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8(o.stdout).unwrap());

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let gen_path = out_dir.join("wayland.rs");
    fs::write(
        &gen_path,
        format!(
            "xml={{xml:?}}\nentries={{entries:?}}\nlink_target={{}}\nlink_body={{link_body:?}}\ndangling=({{dangling_follow}},{{dangling_nofollow}})\nmissing=({{missing_follow}},{{missing_nofollow}})\ncodegen={{codegen_stdout:?}}\nopt={{opt_out:?}}\nnonce={{nonce}}\npid={{pid}}\n",
            Path::new(&link_target).display(),
        ),
    )
    .unwrap();
    println!("cargo::rustc-env=OUT_WAYLAND={{}}", gen_path.display());
}}
"#,
        xml_path = xml_path,
        proto_dir = proto_dir,
        sym_path = sym_path,
        dangling_sym = dangling_sym,
        probe_missing_path = probe_missing_path,
    );

    let manifest_dir = create_synthetic_crates_io_crate(root.path(), "wayland_ext", &build_rs);
    let wrapped = ta
        .compile_and_wrap_crate("wayland_ext", &manifest_dir, "t2w1")
        .await;

    async fn run_wayland_case(
        ta: &TestDaemonClient,
        wrapped: &WrappedBuildScript,
        root_path: &Path,
        idx: usize,
        extra: &[(&str, &str)],
    ) -> (PathBuf, String, Vec<u8>) {
        let out = root_path.join(format!("out_{idx}"));
        fs::create_dir_all(&out).unwrap();
        let res = ta.run_stub(wrapped, &out, extra).await;
        assert!(
            res.status.success(),
            "run {idx} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let stdout = String::from_utf8(res.stdout).unwrap();
        let file_bytes = fs::read(out.join("wayland.rs")).unwrap();
        (out, stdout, file_bytes)
    }

    // Run 1: miss -> qualifies as Tier2Observed and publishes.
    let (out_1, stdout_1, bytes_1) =
        run_wayland_case(&ta, &wrapped, root.path(), 1, &[("PATH", strict_path.as_str())]).await;
    let body_1 = String::from_utf8(bytes_1.clone()).unwrap();
    assert!(body_1.contains("xdg_shell_v1"));
    assert!(body_1.contains("dangling=(false,true)"));
    assert!(body_1.contains("missing=(false,false)"));
    assert!(body_1.contains("codegen=\"codegen-v1\\n\""));
    assert!(body_1.contains("opt=None"));
    let s1 = ta.info().await.build_script_stats;
    assert_eq!(s1.misses, 1);
    assert_eq!(s1.published, 1);
    assert_eq!(s1.local_hits, 0);

    // Run 2: fresh OUT_DIR_2, same host files -> Tier 2 cache hit with bit-identical output.
    let (out_2, stdout_2, bytes_2) =
        run_wayland_case(&ta, &wrapped, root.path(), 2, &[("PATH", strict_path.as_str())]).await;
    assert_eq!(bytes_2, bytes_1, "Run 2 must hit cache with bit-identical wayland.rs");
    assert_eq!(
        stdout_2,
        stdout_1.replace(&out_1.display().to_string(), &out_2.display().to_string()),
        "Run 2 stdout must rewrite OUT_DIR cleanly"
    );
    let s2 = ta.info().await.build_script_stats;
    assert_eq!(s2.misses, 1);
    assert_eq!(s2.local_hits, 1);

    // Run 3: modify external .xml content -> misses and regenerates.
    fs::write(&xml_path, "<protocol name=\"xdg_shell_v2\"/>\n").unwrap();
    let (_out_3, _stdout_3, bytes_3) =
        run_wayland_case(&ta, &wrapped, root.path(), 3, &[("PATH", strict_path.as_str())]).await;
    let body_3 = String::from_utf8(bytes_3).unwrap();
    assert!(body_3.contains("xdg_shell_v2"));
    let s3 = ta.info().await.build_script_stats;
    assert_eq!(s3.misses, 2);
    assert_eq!(s3.published, 2);

    // Run 4: add a new file into the enumerated dir -> DirListing miss.
    fs::write(proto_dir.join("b.xml"), "<b>2</b>\n").unwrap();
    let (_out_4, _stdout_4, bytes_4) =
        run_wayland_case(&ta, &wrapped, root.path(), 4, &[("PATH", strict_path.as_str())]).await;
    let body_4 = String::from_utf8(bytes_4).unwrap();
    assert!(body_4.contains("[\"a.xml\", \"b.xml\"]"));
    let s4 = ta.info().await.build_script_stats;
    assert_eq!(s4.misses, 3);
    assert_eq!(s4.published, 3);

    // Run 5: retarget external symlink -> SymlinkTarget miss.
    fs::remove_file(&sym_path).unwrap();
    std::os::unix::fs::symlink("target_v2.txt", &sym_path).unwrap();
    let (_out_5, _stdout_5, bytes_5) =
        run_wayland_case(&ta, &wrapped, root.path(), 5, &[("PATH", strict_path.as_str())]).await;
    let body_5 = String::from_utf8(bytes_5).unwrap();
    assert!(body_5.contains("link_target=target_v2.txt"));
    assert!(body_5.contains("link_body=\"t2\\n\""));
    let s5 = ta.info().await.build_script_stats;
    assert_eq!(s5.misses, 4);
    assert_eq!(s5.published, 4);

    // Run 6: create the probed missing file -> PathMissing miss.
    fs::write(&probe_missing_path, "present\n").unwrap();
    let (_out_6, _stdout_6, bytes_6) =
        run_wayland_case(&ta, &wrapped, root.path(), 6, &[("PATH", strict_path.as_str())]).await;
    let body_6 = String::from_utf8(bytes_6).unwrap();
    assert!(body_6.contains("missing=(true,true)"));
    let s6 = ta.info().await.build_script_stats;
    assert_eq!(s6.misses, 5);
    assert_eq!(s6.published, 5);

    // Run 7: place a shadowing my_codegen earlier in $PATH -> positive PathExecutable miss.
    fs::copy(staged_dir.join("my_codegen_v2"), bin_dir1.join("my_codegen")).unwrap();
    let (_out_7, _stdout_7, bytes_7) =
        run_wayland_case(&ta, &wrapped, root.path(), 7, &[("PATH", strict_path.as_str())]).await;
    let body_7 = String::from_utf8(bytes_7).unwrap();
    assert!(body_7.contains("codegen=\"codegen-v2\\n\""));
    let s7 = ta.info().await.build_script_stats;
    assert_eq!(s7.misses, 6);
    assert_eq!(s7.published, 6);

    // Run 8: create executable my_optional_codegen in $PATH -> negative PathExecutable miss.
    fs::copy(
        staged_dir.join("my_optional_codegen"),
        bin_dir1.join("my_optional_codegen"),
    )
    .unwrap();
    let (_out_8, _stdout_8, bytes_8) =
        run_wayland_case(&ta, &wrapped, root.path(), 8, &[("PATH", strict_path.as_str())]).await;
    let body_8 = String::from_utf8(bytes_8).unwrap();
    assert!(body_8.contains("opt=Some(\"opt-v1\\n\")"));
    let s8 = ta.info().await.build_script_stats;
    assert_eq!(s8.misses, 7);
    assert_eq!(s8.published, 7);

    // Run 9: user-supplied LD_LIBRARY_PATH bypasses Tier 1 and caches under a new tier2_manifest_key.
    let custom_ld = custom_lib_dir.to_string_lossy().into_owned();
    let ld_extra = vec![
        ("PATH", strict_path.as_str()),
        ("LD_LIBRARY_PATH", custom_ld.as_str()),
    ];
    let (out_9, stdout_9, bytes_9) =
        run_wayland_case(&ta, &wrapped, root.path(), 9, &ld_extra).await;
    assert_eq!(
        ta.tier1_manifest_key(&wrapped, &out_9, &ld_extra),
        None,
        "user LD_LIBRARY_PATH must disable tier1_manifest_key"
    );
    let s9 = ta.info().await.build_script_stats;
    assert_eq!(s9.misses, 8);
    assert_eq!(s9.published, 8);

    // Run 10: identical user LD_LIBRARY_PATH hits under Tier 2!
    let (out_10, stdout_10, bytes_10) =
        run_wayland_case(&ta, &wrapped, root.path(), 10, &ld_extra).await;
    assert_eq!(bytes_10, bytes_9, "Run 10 must hit Tier 2 cache under user LD_LIBRARY_PATH");
    assert_eq!(
        stdout_10,
        stdout_9.replace(&out_9.display().to_string(), &out_10.display().to_string())
    );
    let s10 = ta.info().await.build_script_stats;
    assert_eq!(s10.misses, 8);
    assert_eq!(s10.local_hits, 2);

    // Fresh Tenant A daemon verifies remote Tier 2 hit with user LD_LIBRARY_PATH across daemons.
    let ta2 = TestDaemonClient::start(root.path(), "ta2", &coord.coord_url, &tenant_tok).await;
    let ta2_wrapped = ta2
        .compile_and_wrap_crate("wayland_ext", &manifest_dir, "t2w1b")
        .await;
    let out_11 = root.path().join("out_11");
    fs::create_dir_all(&out_11).unwrap();
    let res_11 = ta2.run_stub(&ta2_wrapped, &out_11, &ld_extra).await;
    assert!(
        res_11.status.success(),
        "run 11 on fresh daemon failed: {}",
        String::from_utf8_lossy(&res_11.stderr)
    );
    assert_eq!(fs::read(out_11.join("wayland.rs")).unwrap(), bytes_9);
    let s11 = ta2.info().await.build_script_stats;
    assert_eq!(s11.remote_hits, 1);
    assert_eq!(s11.inline_fast_path_hits, 0);
    assert_eq!(s11.misses, 0);

    ta2.shutdown().await;
    ta.shutdown().await;
    coord.shutdown().await;
}

#[test]
fn tier2_dep_root_relocation_shim_parity_non_shadowing_and_native_gate_e2e() {
    run_with_large_stack(run_tier2_dep_root_shim_non_shadowing_and_gate_e2e());
}

async fn run_tier2_dep_root_shim_non_shadowing_and_gate_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2e2").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let pw_tok = coord.create_token(AuthRole::Prewarmer, None, "pw");
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-t2b"), "tenant-t2b");

    let pw = TestDaemonClient::start(root.path(), "pw", &coord.coord_url, &pw_tok).await;
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    // 1. Cargo `build/` DepRoot relocation + 3. `cc-wrap` shim parity:
    let mylib_inc_1 = root
        .path()
        .join("target/debug/build/mylib-0123456789abcdef/out/include");
    let mylib_inc_2 = root
        .path()
        .join("target/debug/build/mylib-fedcba9876543210/out/include");
    fs::create_dir_all(&mylib_inc_1).unwrap();
    fs::create_dir_all(&mylib_inc_2).unwrap();
    fs::write(mylib_inc_1.join("mylib.h"), "#define MYLIB_VER 42\n").unwrap();
    fs::write(mylib_inc_2.join("mylib.h"), "#define MYLIB_VER 42\n").unwrap();

    let dep_build_rs = r#"use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let inc = PathBuf::from(std::env::var_os("DEP_MYLIB_INCLUDE").unwrap());
    assert!(fs::metadata(&inc).unwrap().is_dir());
    let hdr = fs::read_to_string(inc.join("mylib.h")).unwrap();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let gen = out_dir.join("gen.rs");
    fs::write(
        &gen,
        format!(
            "pub const HDR: &str = {hdr:?};\npub const INC: &str = {:?};\npub const OUT: &str = {:?};\npub const NONCE: u128 = {nonce};\npub const PID: u32 = {pid};\n",
            inc.display().to_string(),
            out_dir.display().to_string(),
        ),
    )
    .unwrap();
    println!("cargo::rustc-env=MYLIB_INC={}", inc.display());
    println!("cargo::rustc-env=OUT_GEN={}", gen.display());
}
"#;
    let dep_manifest = create_synthetic_crates_io_crate(root.path(), "dep_build_root", dep_build_rs);
    let ta_dep = ta
        .compile_and_wrap_crate("dep_build_root", &dep_manifest, "db1")
        .await;

    let out_b1 = root.path().join("out_b1");
    let out_b2 = root.path().join("out_b2");
    let out_b3 = root.path().join("out_b3");
    for d in [&out_b1, &out_b2, &out_b3] {
        fs::create_dir_all(d).unwrap();
    }

    let inc_1_str = mylib_inc_1.to_string_lossy().into_owned();
    let inc_2_str = mylib_inc_2.to_string_lossy().into_owned();
    let res_b1 = ta
        .run_stub(&ta_dep, &out_b1, &[("DEP_MYLIB_INCLUDE", &inc_1_str)])
        .await;
    assert!(
        res_b1.status.success(),
        "Cargo build DepRoot run 1 failed: {}",
        String::from_utf8_lossy(&res_b1.stderr)
    );
    let stdout_b1 = String::from_utf8(res_b1.stdout).unwrap();
    let gen_b1 = String::from_utf8(fs::read(out_b1.join("gen.rs")).unwrap()).unwrap();
    let s_b1 = ta.info().await.build_script_stats;
    assert_eq!(s_b1.misses, 1);
    assert_eq!(s_b1.published, 1);

    // Relocate DEP_MYLIB_INCLUDE -> .../build/mylib-fedcba9876543210/out/include -> Tier 2 hit!
    let res_b2 = ta
        .run_stub(&ta_dep, &out_b2, &[("DEP_MYLIB_INCLUDE", &inc_2_str)])
        .await;
    assert!(
        res_b2.status.success(),
        "Cargo build DepRoot run 2 failed: {}",
        String::from_utf8_lossy(&res_b2.stderr)
    );
    let stdout_b2 = String::from_utf8(res_b2.stdout).unwrap();
    let gen_b2 = String::from_utf8(fs::read(out_b2.join("gen.rs")).unwrap()).unwrap();
    assert_eq!(
        stdout_b2,
        stdout_b1
            .replace(&inc_1_str, &inc_2_str)
            .replace(&out_b1.display().to_string(), &out_b2.display().to_string()),
        "Cargo build DepRoot stdout must rewrite DEP_MYLIB_INCLUDE and OUT_DIR"
    );
    assert_eq!(
        gen_b2,
        gen_b1
            .replace(&inc_1_str, &inc_2_str)
            .replace(&out_b1.display().to_string(), &out_b2.display().to_string()),
        "Cargo build DepRoot OUT_DIR/gen.rs must preserve nonce while rewriting paths"
    );
    let s_b2 = ta.info().await.build_script_stats;
    assert_eq!(s_b2.misses, 1);
    assert_eq!(s_b2.local_hits, 1);

    // `cc-wrap` shim parity: HOST_CC=<data_dir>/client/bin/cc-wrap/cc hits exact Tier 2 entry!
    let (cc_shim, _cxx_shim) =
        ensure_cc_wrapper_symlinks(&ta.config.client_bin_dir(), Path::new(SHARDC_BIN)).unwrap();
    let cc_shim_str = cc_shim.to_string_lossy().into_owned();
    let res_b3 = ta
        .run_stub(
            &ta_dep,
            &out_b3,
            &[
                ("DEP_MYLIB_INCLUDE", &inc_2_str),
                ("HOST_CC", &cc_shim_str),
            ],
        )
        .await;
    assert!(
        res_b3.status.success(),
        "cc-wrap shim parity run failed: {}",
        String::from_utf8_lossy(&res_b3.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_b3.join("gen.rs")).unwrap(),
        gen_b2.replace(&out_b2.display().to_string(), &out_b3.display().to_string()),
        "cc-wrap shim HOST_CC must hit the exact Tier 2 entry published with unset HOST_CC"
    );
    let s_b3 = ta.info().await.build_script_stats;
    assert_eq!(s_b3.misses, 1);
    assert_eq!(s_b3.local_hits, 2);

    // 2. Registry source `DepRoot` relocation:
    let reg_src_1 = root
        .path()
        .join("registry/src/index.crates.io-1111111111111111/mylib-1.0.0/include");
    let reg_src_2 = root
        .path()
        .join("registry/src/index.crates.io-2222222222222222/mylib-1.0.0/include");
    fs::create_dir_all(&reg_src_1).unwrap();
    fs::create_dir_all(&reg_src_2).unwrap();
    fs::write(reg_src_1.join("spec.h"), "#define SPEC_REV 7\n").unwrap();
    fs::write(reg_src_2.join("spec.h"), "#define SPEC_REV 7\n").unwrap();

    let reg_build_rs = r#"use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let src = PathBuf::from(std::env::var_os("DEP_MYLIB_SRC").unwrap());
    assert!(fs::metadata(&src).unwrap().is_dir());
    let spec = fs::read_to_string(src.join("spec.h")).unwrap();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    fs::write(
        out_dir.join("spec.rs"),
        format!("pub const SPEC: &str = {spec:?};\npub const NONCE: u128 = {nonce};\n"),
    )
    .unwrap();
    println!("cargo::rustc-env=MYLIB_SRC={}", src.display());
}
"#;
    let reg_manifest = create_synthetic_crates_io_crate(root.path(), "dep_reg_src", reg_build_rs);
    let ta_reg = ta
        .compile_and_wrap_crate("dep_reg_src", &reg_manifest, "dr1")
        .await;

    let out_r1 = root.path().join("out_r1");
    let out_r2 = root.path().join("out_r2");
    fs::create_dir_all(&out_r1).unwrap();
    fs::create_dir_all(&out_r2).unwrap();

    let reg_1_str = reg_src_1.to_string_lossy().into_owned();
    let reg_2_str = reg_src_2.to_string_lossy().into_owned();
    let res_r1 = ta
        .run_stub(&ta_reg, &out_r1, &[("DEP_MYLIB_SRC", &reg_1_str)])
        .await;
    assert!(res_r1.status.success());
    let stdout_r1 = String::from_utf8(res_r1.stdout).unwrap();
    let spec_r1 = fs::read(out_r1.join("spec.rs")).unwrap();
    let s_r1 = ta.info().await.build_script_stats;
    assert_eq!(s_r1.misses, 2);
    assert_eq!(s_r1.published, 2);

    let res_r2 = ta
        .run_stub(&ta_reg, &out_r2, &[("DEP_MYLIB_SRC", &reg_2_str)])
        .await;
    assert!(res_r2.status.success());
    let stdout_r2 = String::from_utf8(res_r2.stdout).unwrap();
    assert_eq!(
        fs::read(out_r2.join("spec.rs")).unwrap(),
        spec_r1,
        "registry source DepRoot relocation must hit Tier 2 cache"
    );
    assert_eq!(stdout_r2, stdout_r1.replace(&reg_1_str, &reg_2_str));
    let s_r2 = ta.info().await.build_script_stats;
    assert_eq!(s_r2.misses, 2);
    assert_eq!(s_r2.local_hits, 3);

    // 4. Tier 1 + Tier 2 non-shadowing:
    //    `ta` publishes a Tier 2 variant under `tier2_manifest_key` (in tenant scope),
    //    `pw` publishes a pure Tier 1 variant under `tier1_manifest_key` (in PUBLIC scope),
    //    and a fresh `ta2` daemon receives BOTH variants from the coordinator in 1 RTT and hits
    //    Tier 1 (inline fast path) without being shadowed by Tier 2!
    let hybrid_ext = root.path().join("hybrid_ext.txt");
    fs::write(&hybrid_ext, "ext-data\n").unwrap();
    let hybrid_build_rs = format!(
        r#"use std::fs;
use std::path::PathBuf;

fn main() {{
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    if std::env::var_os("TEST_TIER_BRANCH").as_deref() == Some(std::ffi::OsStr::new("2")) {{
        let data = fs::read_to_string({hybrid_ext:?}).unwrap();
        fs::write(out_dir.join("mode.txt"), format!("from-tier2:{{data}}")).unwrap();
        println!("cargo::rustc-cfg=branch_tier2");
    }} else {{
        fs::write(out_dir.join("mode.txt"), "from-tier1\n").unwrap();
        println!("cargo::rustc-cfg=branch_tier1");
    }}
}}
"#,
        hybrid_ext = hybrid_ext,
    );
    let hybrid_manifest =
        create_synthetic_crates_io_crate(root.path(), "hybrid_nonshadow", &hybrid_build_rs);
    let ta_hybrid = ta
        .compile_and_wrap_crate("hybrid_nonshadow", &hybrid_manifest, "hy_ta")
        .await;
    let pw_hybrid = pw
        .compile_and_wrap_crate("hybrid_nonshadow", &hybrid_manifest, "hy_pw")
        .await;

    let out_hy_t2 = root.path().join("out_hy_t2");
    let out_hy_t1 = root.path().join("out_hy_t1");
    let out_hy_check = root.path().join("out_hy_chk");
    for d in [&out_hy_t2, &out_hy_t1, &out_hy_check] {
        fs::create_dir_all(d).unwrap();
    }

    let res_hy_t2 = ta
        .run_stub(&ta_hybrid, &out_hy_t2, &[("TEST_TIER_BRANCH", "2")])
        .await;
    assert!(res_hy_t2.status.success());
    assert!(fs::read_to_string(out_hy_t2.join("mode.txt")).unwrap().starts_with("from-tier2:"));

    let res_hy_t1 = pw.run_stub(&pw_hybrid, &out_hy_t1, &[]).await;
    assert!(res_hy_t1.status.success());
    assert_eq!(fs::read_to_string(out_hy_t1.join("mode.txt")).unwrap(), "from-tier1\n");

    let ta2 = TestDaemonClient::start(root.path(), "ta2", &coord.coord_url, &tenant_tok).await;
    let ta2_hybrid = ta2
        .compile_and_wrap_crate("hybrid_nonshadow", &hybrid_manifest, "hy_ta2")
        .await;
    let res_hy_check = ta2.run_stub(&ta2_hybrid, &out_hy_check, &[]).await;
    assert!(res_hy_check.status.success());
    assert_eq!(
        String::from_utf8(res_hy_check.stdout).unwrap(),
        "cargo::rustc-cfg=branch_tier1\n"
    );
    assert_eq!(
        fs::read_to_string(out_hy_check.join("mode.txt")).unwrap(),
        "from-tier1\n",
        "Tier 1 entry must not be shadowed by Tier 2 entry for the same crate"
    );
    let s_ta2 = ta2.info().await.build_script_stats;
    assert_eq!(s_ta2.remote_hits, 1);
    assert_eq!(s_ta2.inline_fast_path_hits, 1);
    assert_eq!(s_ta2.misses, 0);

    // Confirm coordinator dual-key lookup returns BOTH Tier 1 and Tier 2 variants.
    struct TestProbeBackend<'a>(&'a DaemonClient);

    #[async_trait::async_trait]
    impl BuildScriptCacheBackend for TestProbeBackend<'_> {
        async fn lookup_manifest(
            &self,
            _tier1_manifest_key: Option<&str>,
            _tier2_manifest_key: Option<&str>,
        ) -> anyhow::Result<ManifestLookupResult> {
            unreachable!()
        }

        async fn fetch_result(
            &self,
            _cache_epoch: &str,
            _concrete_key: &str,
        ) -> anyhow::Result<Option<(BuildScriptResult, Vec<u8>, BuildScriptHitSource)>> {
            unreachable!()
        }

        async fn publish(
            &self,
            _cache_epoch: &str,
            _manifest_key: &str,
            _variant_zstd: Vec<u8>,
            _concrete_key: &str,
            _result: BuildScriptResult,
            _zstd_tree_bytes: Vec<u8>,
        ) -> anyhow::Result<(bool, bool)> {
            unreachable!()
        }

        async fn record_event(&self, _event: BuildScriptTelemetryEvent) {}

        async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
            self.0.hash_files(paths).await
        }

        async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
            self.0.get_host_glibc().await
        }
    }

    let hy_t1_key = ta2.tier1_manifest_key(&ta2_hybrid, &out_hy_check, &[]).unwrap();
    let host_profile = PathBuf::from(&ta2_hybrid.meta.host_target_profile_dir);
    let lib_dirs = vec![host_profile.join("deps"), host_profile];
    let mut hy_env = ta2.base_exec_env(&ta2_hybrid, &out_hy_check);
    if let Ok(path_val) = std::env::var("PATH") {
        hy_env.insert("PATH".to_string(), path_val);
    }
    let fp = probe_host_toolchain_fingerprint(
        &ta2.config,
        &ta2_hybrid.meta,
        &hy_env,
        &ta2_hybrid.manifest_dir,
        &TestProbeBackend(&ta2.daemon_client),
        &ta2.config.client_bin_dir(),
        Path::new(SHARDC_BIN),
    )
    .await;
    let hy_t2_key = compute_tier2_manifest_key(
        &ta2_hybrid.meta,
        &hy_env,
        &lib_dirs,
        &fp,
        &ta2.config.client_bin_dir(),
        Path::new(SHARDC_BIN),
    )
    .unwrap();
    let dual_res = ta2
        .daemon_client
        .lookup_build_script_manifest(&coord.coord_url, &hy_t1_key, &hy_t2_key)
        .await
        .unwrap();
    assert_eq!(dual_res.tier1_variants_zstd.len(), 1);
    assert_eq!(dual_res.tier2_variants_zstd.len(), 1);
    let decoded_t1 = decode_manifest_variant_zstd(&dual_res.tier1_variants_zstd[0]).unwrap();
    let decoded_t2 = decode_manifest_variant_zstd(&dual_res.tier2_variants_zstd[0]).unwrap();
    assert_eq!(decoded_t1.tier, BuildScriptTier::Tier1Portable as i32);
    assert_eq!(decoded_t2.tier, BuildScriptTier::Tier2Observed as i32);

    // 5a. Pure Tier 1 -> Tier 2 promotion for zero-dep native artifacts:
    // a pure Tier 1 build.rs writing clean `libfoo.a` enters Case A, triggers
    // `native_artifact_in_tier1` capture, promotes to Tier 2 (`allow_native_artifacts = true`),
    // publishes under the Tier 2 manifest (not Tier 1) with 0 disqualifications,
    // and hits cache cleanly on Run 2.
    let tier1_native_build_rs = r#"use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("libfoo.a"), b"!<arch>\n").unwrap();
    println!("cargo::rustc-link-lib=static=foo");
}
"#;
    let tier1_native_manifest =
        create_synthetic_crates_io_crate(root.path(), "tier1_native_gate", tier1_native_build_rs);
    let ta_t1_native = ta
        .compile_and_wrap_crate("tier1_native_gate", &tier1_native_manifest, "t1ng")
        .await;

    let out_t1n_1 = root.path().join("out_t1n_1");
    let out_t1n_2 = root.path().join("out_t1n_2");
    fs::create_dir_all(&out_t1n_1).unwrap();
    fs::create_dir_all(&out_t1n_2).unwrap();

    let s_before_t1_gate = ta.info().await.build_script_stats;
    let res_t1n_1 = ta.run_stub(&ta_t1_native, &out_t1n_1, &[]).await;
    assert!(
        res_t1n_1.status.success(),
        "tier1 native promote run 1 failed: {}",
        String::from_utf8_lossy(&res_t1n_1.stderr)
    );
    assert_eq!(fs::read(out_t1n_1.join("libfoo.a")).unwrap(), b"!<arch>\n");
    let stdout_t1n_1 = String::from_utf8(res_t1n_1.stdout).unwrap();
    let s_after_t1_gate_1 = ta.info().await.build_script_stats;
    assert_eq!(
        s_after_t1_gate_1.disqualifications,
        s_before_t1_gate.disqualifications
    );
    assert_eq!(s_after_t1_gate_1.misses, s_before_t1_gate.misses + 1);
    assert_eq!(s_after_t1_gate_1.published, s_before_t1_gate.published + 1);

    let t1n_t1_key = ta
        .tier1_manifest_key(&ta_t1_native, &out_t1n_1, &[])
        .unwrap();
    let t1n_host_profile = PathBuf::from(&ta_t1_native.meta.host_target_profile_dir);
    let t1n_lib_dirs = vec![t1n_host_profile.join("deps"), t1n_host_profile];
    let mut t1n_env = ta.base_exec_env(&ta_t1_native, &out_t1n_1);
    if let Ok(path_val) = std::env::var("PATH") {
        t1n_env.insert("PATH".to_string(), path_val);
    }
    let t1n_fp = probe_host_toolchain_fingerprint(
        &ta.config,
        &ta_t1_native.meta,
        &t1n_env,
        &ta_t1_native.manifest_dir,
        &TestProbeBackend(&ta.daemon_client),
        &ta.config.client_bin_dir(),
        Path::new(SHARDC_BIN),
    )
    .await;
    let t1n_t2_key = compute_tier2_manifest_key(
        &ta_t1_native.meta,
        &t1n_env,
        &t1n_lib_dirs,
        &t1n_fp,
        &ta.config.client_bin_dir(),
        Path::new(SHARDC_BIN),
    )
    .unwrap();
    let t1n_lookup = ta
        .daemon_client
        .lookup_build_script_manifest(&coord.coord_url, &t1n_t1_key, &t1n_t2_key)
        .await
        .unwrap();
    assert!(
        t1n_lookup.tier1_variants_zstd.is_empty(),
        "promoted native artifact must NOT publish under Tier 1 manifest"
    );
    assert_eq!(t1n_lookup.tier2_variants_zstd.len(), 1);
    let decoded_t1n_t2 = decode_manifest_variant_zstd(&t1n_lookup.tier2_variants_zstd[0]).unwrap();
    assert_eq!(decoded_t1n_t2.tier, BuildScriptTier::Tier2Observed as i32);
    assert!(decoded_t1n_t2.observed_external_deps.is_empty());

    let res_t1n_2 = ta.run_stub(&ta_t1_native, &out_t1n_2, &[]).await;
    assert!(
        res_t1n_2.status.success(),
        "tier1 native promote run 2 failed: {}",
        String::from_utf8_lossy(&res_t1n_2.stderr)
    );
    assert_eq!(fs::read(out_t1n_2.join("libfoo.a")).unwrap(), b"!<arch>\n");
    assert_eq!(String::from_utf8(res_t1n_2.stdout).unwrap(), stdout_t1n_1);
    let s_after_t1_gate_2 = ta.info().await.build_script_stats;
    assert_eq!(
        s_after_t1_gate_2.disqualifications,
        s_after_t1_gate_1.disqualifications
    );
    assert_eq!(s_after_t1_gate_2.misses, s_after_t1_gate_1.misses);
    assert_eq!(s_after_t1_gate_2.published, s_after_t1_gate_1.published);
    assert_eq!(
        s_after_t1_gate_2.local_hits,
        s_after_t1_gate_1.local_hits + 1
    );
    assert_eq!(s_after_t1_gate_2.remote_hits, s_before_t1_gate.remote_hits);

    // 5b. Tier 2 native-artifact gate lifted: a Tier 2 build.rs writing a clean compiled
    // `libfoo.a` into OUT_DIR enters Case B (`allow_native_artifacts = true`), publishes
    // cleanly, and hits cache on Run 2.
    let native_ext = root.path().join("native_ext.h");
    fs::write(&native_ext, "#define NATIVE_HDR 1\n").unwrap();
    let native_build_rs = format!(
        r#"use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {{
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let _hdr = fs::read_to_string({native_ext:?}).unwrap();
    let obj_path = out_dir.join("foo.o");
    let lib_path = out_dir.join("libfoo.a");
    let cc_status = Command::new("cc")
        .args(["-g", "-c", "foo.c", "-o"])
        .arg(&obj_path)
        .status()
        .unwrap();
    assert!(cc_status.success(), "cc failed compiling foo.c");
    let ar_status = Command::new("ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .unwrap();
    assert!(ar_status.success(), "ar failed creating libfoo.a");
    println!("cargo::rustc-link-search=native={{}}", out_dir.display());
    println!("cargo::rustc-link-lib=static=foo");
}}
"#,
        native_ext = native_ext,
    );
    let native_manifest =
        create_synthetic_crates_io_crate(root.path(), "native_gate", &native_build_rs);
    fs::write(
        native_manifest.join("foo.c"),
        "int foo_val(void) { return 7; }\n",
    )
    .unwrap();
    let ta_native = ta
        .compile_and_wrap_crate("native_gate", &native_manifest, "ng1")
        .await;

    let out_n1 = root.path().join("out_n1");
    let out_n2 = root.path().join("out_n2");
    fs::create_dir_all(&out_n1).unwrap();
    fs::create_dir_all(&out_n2).unwrap();

    let res_n1 = ta.run_stub(&ta_native, &out_n1, &[]).await;
    assert!(
        res_n1.status.success(),
        "tier2 native gate run 1 failed: {}",
        String::from_utf8_lossy(&res_n1.stderr)
    );
    let lib_n1 = fs::read(out_n1.join("libfoo.a")).unwrap();
    let stdout_n1 = String::from_utf8(res_n1.stdout).unwrap();
    let s_after_gate_1 = ta.info().await.build_script_stats;
    assert_eq!(s_after_gate_1.misses, s_after_t1_gate_2.misses + 1);
    assert_eq!(s_after_gate_1.published, s_after_t1_gate_2.published + 1);
    assert_eq!(
        s_after_gate_1.disqualifications,
        s_after_t1_gate_2.disqualifications
    );

    let res_n2 = ta.run_stub(&ta_native, &out_n2, &[]).await;
    assert!(
        res_n2.status.success(),
        "tier2 native gate run 2 failed: {}",
        String::from_utf8_lossy(&res_n2.stderr)
    );
    assert_eq!(fs::read(out_n2.join("libfoo.a")).unwrap(), lib_n1);
    assert_eq!(
        String::from_utf8(res_n2.stdout).unwrap(),
        stdout_n1.replace(&out_n1.display().to_string(), &out_n2.display().to_string()),
    );
    let s_after_gate_2 = ta.info().await.build_script_stats;
    assert_eq!(s_after_gate_2.misses, s_after_gate_1.misses);
    assert_eq!(s_after_gate_2.local_hits, s_after_gate_1.local_hits + 1);
    assert_eq!(s_after_gate_2.remote_hits, s_after_t1_gate_2.remote_hits);

    ta2.shutdown().await;
    ta.shutdown().await;
    pw.shutdown().await;
    coord.shutdown().await;
}

#[test]
fn tier2_proc_self_fd_dir_listing_hits_across_runs_e2e() {
    run_with_large_stack(run_tier2_proc_self_fd_dir_listing_hits_across_runs_e2e());
}

async fn run_tier2_proc_self_fd_dir_listing_hits_across_runs_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script Tier 2 E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("t2fd").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_token(AuthRole::Tenant, Some("tenant-t2fd"), "tenant-t2fd");
    let ta = TestDaemonClient::start(root.path(), "ta", &coord.coord_url, &tenant_tok).await;

    let ext_file = root.path().join("ext_config.txt");
    fs::write(&ext_file, "rev=1\n").unwrap();

    let build_rs = format!(
        r#"use std::fs;
use std::path::PathBuf;
use std::time::{{SystemTime, UNIX_EPOCH}};

fn main() {{
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let fd_count = fs::read_dir("/proc/self/fd").unwrap().count();
    assert!(fd_count > 0);
    let tfd_count = fs::read_dir("/proc/thread-self/fd").unwrap().count();
    assert!(tfd_count > 0);
    let ext_data = fs::read_to_string({ext_file:?}).unwrap();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let gen_path = out_dir.join("fd_probe.rs");
    fs::write(
        &gen_path,
        format!("ext={{ext_data:?}}\nnonce={{nonce}}\npid={{pid}}\n"),
    )
    .unwrap();
    println!("cargo::rustc-env=OUT_FD_PROBE={{}}", gen_path.display());
}}
"#,
        ext_file = ext_file,
    );

    let manifest_dir = create_synthetic_crates_io_crate(root.path(), "proc_fd_ext", &build_rs);
    let wrapped = ta
        .compile_and_wrap_crate("proc_fd_ext", &manifest_dir, "pfd1")
        .await;

    let out_1 = root.path().join("out_1");
    let out_2 = root.path().join("out_2");
    let out_3 = root.path().join("out_3");
    for d in [&out_1, &out_2, &out_3] {
        fs::create_dir_all(d).unwrap();
    }

    // Run 1: misses and publishes a Tier 2 manifest (external file only, no /proc/<pid>/fd).
    let res_1 = ta.run_stub(&wrapped, &out_1, &[]).await;
    assert!(
        res_1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&res_1.stderr)
    );
    let stdout_1 = String::from_utf8(res_1.stdout).unwrap();
    let bytes_1 = fs::read(out_1.join("fd_probe.rs")).unwrap();
    let body_1 = String::from_utf8(bytes_1.clone()).unwrap();
    assert!(body_1.contains("ext=\"rev=1\\n\""));
    let s1 = ta.info().await.build_script_stats;
    assert_eq!(s1.misses, 1);
    assert_eq!(s1.published, 1);
    assert_eq!(s1.local_hits, 0);
    assert_eq!(s1.disqualifications, 0);

    // Run 2: fresh OUT_DIR and new child process PID -> MUST hit cache without re-executing.
    let res_2 = ta.run_stub(&wrapped, &out_2, &[]).await;
    assert!(
        res_2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&res_2.stderr)
    );
    let stdout_2 = String::from_utf8(res_2.stdout).unwrap();
    let bytes_2 = fs::read(out_2.join("fd_probe.rs")).unwrap();
    assert_eq!(
        bytes_2, bytes_1,
        "Run 2 must hit cache with bit-identical fd_probe.rs (no re-execution)"
    );
    assert_eq!(
        stdout_2,
        stdout_1.replace(&out_1.display().to_string(), &out_2.display().to_string()),
        "Run 2 stdout must rewrite OUT_DIR cleanly"
    );
    let s2 = ta.info().await.build_script_stats;
    assert_eq!(s2.misses, 1);
    assert_eq!(s2.local_hits, 1);
    assert_eq!(s2.disqualifications, 0);

    // Run 3: modify the external file -> MUST miss and re-execute.
    fs::write(&ext_file, "rev=2\n").unwrap();
    let res_3 = ta.run_stub(&wrapped, &out_3, &[]).await;
    assert!(
        res_3.status.success(),
        "run 3 failed: {}",
        String::from_utf8_lossy(&res_3.stderr)
    );
    let bytes_3 = fs::read(out_3.join("fd_probe.rs")).unwrap();
    let body_3 = String::from_utf8(bytes_3.clone()).unwrap();
    assert!(body_3.contains("ext=\"rev=2\\n\""));
    assert_ne!(bytes_3, bytes_1);
    let s3 = ta.info().await.build_script_stats;
    assert_eq!(s3.misses, 2);
    assert_eq!(s3.published, 2);
    assert_eq!(s3.local_hits, 1);
    assert_eq!(s3.disqualifications, 0);

    ta.shutdown().await;
    coord.shutdown().await;
}
