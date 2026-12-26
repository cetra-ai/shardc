#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shardc::client::build_script_cache::{
    DaemonBuildScriptBackend, run_build_script_trampoline_with_backend,
};
use shardc::client::build_script_observer::{
    ObserverConfig, ObserverSupportStatus, probe_observer_support,
};
use shardc::client::daemon::{DaemonClient, run_daemon_with_shutdown};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener_with_shutdown};
use shardc::proto::build_telemetry_service_client::BuildTelemetryServiceClient;
use shardc::proto::{
    BuildScriptOutcomeProto, BuildScriptTier, BuildSourceProto, GetBuildRequest,
    ListBuildsRequest, MAX_GRPC_MESSAGE_BYTES,
};
use shardc::stub::BuildScriptStubMetadata;
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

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

    fn create_tenant_token(&self, tenant_id: &str, label: &str) -> AuthTokenSecret {
        self.state
            .auth_store
            .as_ref()
            .expect("multi-tenant coordinator must have auth_store")
            .create_token(CreateTokenParams {
                role: AuthRole::Tenant,
                tenant_id: Some(tenant_id.to_string()),
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: None,
                quotas: Some(TenantQuotas::starter()),
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn telemetry_client(
        &self,
        secret: &AuthTokenSecret,
    ) -> BuildTelemetryServiceClient<CoordinatorChannel> {
        let transport =
            CoordinatorClientTransport::new(None, None, Some(secret), true).unwrap();
        let channel = transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap();
        BuildTelemetryServiceClient::new(channel)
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

struct TestDaemon {
    config: Config,
    sock_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    daemon_task: Option<JoinHandle<()>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.daemon_task.take() {
            task.abort();
        }
    }
}

impl TestDaemon {
    async fn start(root: &Path, coord_url: &str, token: &AuthTokenSecret) -> Self {
        let dir = root.join("daemon");
        let data_dir = dir.join("data");
        let sock_path = dir.join("d.sock");
        let token_file = dir.join("auth.tok");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(&token_file, format!("{}\n", token.as_str())).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

        let mut config = Config::default();
        config.data_dir = Some(data_dir);
        config.client.coordinator_url = coord_url.to_string();
        config.client.auth_token_file = Some(token_file);
        config.client.allow_insecure_http_token = true;
        config.client.daemon_socket = Some(sock_path.clone());
        config.client.cache_build_scripts = true;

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
        loop {
            match DaemonClient::connect_existing_readonly(&config).await {
                Ok(_) => break,
                Err(err) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for daemon socket {}: {err}",
                        sock_path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }

        Self {
            config,
            sock_path,
            shutdown_tx: Some(shutdown_tx),
            daemon_task: Some(daemon_task),
        }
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

fn stub_meta(
    crate_name: &str,
    crate_version: &str,
    compile_digest: &str,
    package_sha256: &str,
    host_profile_dir: &Path,
) -> BuildScriptStubMetadata {
    BuildScriptStubMetadata {
        barrier_only: false,
        real_sibling_filename: format!("build_script_build-{crate_name}.shardc-real"),
        original_real_abs_path: format!(
            "/tmp/target/debug/build/{crate_name}/build_script_build.shardc-real"
        ),
        real_binary_digest: "aa".repeat(32),
        build_script_compile_digest: compile_digest.to_string(),
        package_sha256: package_sha256.to_string(),
        crate_name: crate_name.to_string(),
        crate_version: crate_version.to_string(),
        rustc_release: "1.86.0".to_string(),
        rustc_commit_hash: "05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string(),
        host_triple: std::env::consts::ARCH.to_string() + "-unknown-linux-gnu",
        host_target_profile_dir: host_profile_dir.to_string_lossy().into_owned(),
        rustc_sysroot: None,
    }
}

fn compile_probe(src_path: &Path, bin_path: &Path, src: &str) {
    fs::write(src_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .arg(src_path)
        .arg("-o")
        .arg(bin_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "failed to compile {}: {}",
        src_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_script_telemetry_flows_from_trampoline_through_daemon_to_coordinator_get_build() {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(Box::pin(run_telemetry_e2e()));
        })
        .unwrap();
    handle.join().unwrap();
}

async fn run_telemetry_e2e() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "Linux SECCOMP_RET_USER_NOTIF observer must be supported for build-script telemetry E2E"
    );

    let root: TempDir = tempfile::Builder::new().prefix("scbst").tempdir().unwrap();
    let coord = TestCoordinator::start_multitenant(root.path()).await;
    let tenant_tok = coord.create_tenant_token("tenant-bs-e2e", "telemetry-e2e");
    let daemon = TestDaemon::start(root.path(), &coord.coord_url, &tenant_tok).await;

    let ws_dir = root.path().join("workspace");
    let manifest_dir = ws_dir.join("crate");
    let host_profile_dir = root.path().join("target/debug");
    let priv_dir = daemon.config.resolved_data_dir().join("client").join("tmp");
    let out_alpha_1 = root.path().join("out_alpha_1");
    let out_alpha_2 = root.path().join("out_alpha_2");
    let out_dirty = root.path().join("out_dirty");
    let out_prepop = root.path().join("out_prepop");
    let outside_dir = root.path().join("outside");
    for d in [
        &manifest_dir,
        &host_profile_dir,
        &priv_dir,
        &out_alpha_1,
        &out_alpha_2,
        &out_dirty,
        &out_prepop,
        &outside_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(out_prepop.join("stale.txt"), b"pre-existing").unwrap();

    let probe_bin = root.path().join("bs_probe");
    compile_probe(
        &root.path().join("bs_probe.rs"),
        &probe_bin,
        r#"
use std::{fs, path::PathBuf};
fn main() {
    match std::env::var("BS_MODE").as_deref() {
        Ok("clean") => {
            let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
            fs::write(out.join("gen.rs"), b"pub const VAL: u32 = 42;\n").unwrap();
            println!("cargo::rustc-cfg=alpha_ok");
        }
        Ok("dirty") => {
            let outside = PathBuf::from(std::env::var_os("OUTSIDE_PATH").unwrap());
            fs::write(outside, b"outside-write").unwrap();
        }
        Ok("bypass") => {}
        other => panic!("unexpected BS_MODE={other:?}"),
    }
}
"#,
    );

    let build_id = "bld-e2e-1";
    let dc = DaemonClient::for_socket(&daemon.sock_path).with_build_id(Some(build_id.to_string()));
    let started_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    dc.start_build(
        build_id.to_string(),
        coord.coord_url.clone(),
        ws_dir.clone(),
        "many-rusts-e2e".to_string(),
        "main".to_string(),
        "0123456789abcdef".to_string(),
        "shardc cargo build".to_string(),
        BuildSourceProto::BuildSourceLaptop as i32,
        started_at_unix_ms,
        4,
        "ws-key-telemetry-e2e".to_string(),
        true,
        true,
    )
    .await
    .unwrap();

    let backend = DaemonBuildScriptBackend::new(
        &dc,
        coord.coord_url.clone(),
        daemon.config.client_staging_dir(),
    );
    let data_dir = daemon.config.resolved_data_dir();
    let self_exe = root.path().join("shardc-self");
    let client_bin_dir = daemon.config.client_bin_dir();

    let make_obs_cfg = |out_dir: &Path, real_bin: &Path| ObserverConfig {
        manifest_dir: manifest_dir.clone(),
        out_dir: out_dir.to_path_buf(),
        private_tmp_parent: priv_dir.clone(),
        real_binary_path: real_bin.to_path_buf(),
        rustc_sysroot: None,
        cargo_host_target_lib_dirs: Vec::new(),
        relocatable_dep_roots: Vec::new(),
        shardc_readonly_paths: Vec::new(),
        shardc_rw_dirs: vec![data_dir.clone()],
        shardc_staging_dir: Some(daemon.config.client_staging_dir()),
        daemon_socket_path: Some(daemon.sock_path.clone()),
        daemon_socket_parent_dir: daemon.sock_path.parent().map(Path::to_path_buf),
        outer_path_entries: Vec::new(),
        allow_tier2: false,
        allow_failed_git_probe: false,
        private_jobserver_tokens: None,
    };

    // 1. Clean Tier 1 build script -> Miss + Published
    let meta_alpha = stub_meta(
        "alpha_gen",
        "1.0.0",
        &"11".repeat(32),
        &"12".repeat(32),
        &host_profile_dir,
    );
    let mut env_alpha = HashMap::new();
    env_alpha.insert("BS_MODE".to_string(), "clean".to_string());
    let raw_alpha_1 = vec![
        (OsString::from("BS_MODE"), OsString::from("clean")),
        (
            OsString::from("OUT_DIR"),
            out_alpha_1.as_os_str().to_os_string(),
        ),
    ];
    let code1 = run_build_script_trampoline_with_backend(
        &backend,
        &meta_alpha,
        &probe_bin,
        &probe_bin,
        &[],
        &manifest_dir,
        &out_alpha_1,
        &manifest_dir,
        &env_alpha,
        &raw_alpha_1,
        &self_exe,
        &data_dir,
        &[],
        make_obs_cfg(&out_alpha_1, &probe_bin),
        None,
        &client_bin_dir,
    )
    .await
    .unwrap();
    assert_eq!(code1, 0);
    assert_eq!(
        fs::read_to_string(out_alpha_1.join("gen.rs")).unwrap(),
        "pub const VAL: u32 = 42;\n"
    );

    // 2. Same alpha_gen into a fresh OUT_DIR -> LocalHit (Tier1Portable)
    let raw_alpha_2 = vec![
        (OsString::from("BS_MODE"), OsString::from("clean")),
        (
            OsString::from("OUT_DIR"),
            out_alpha_2.as_os_str().to_os_string(),
        ),
    ];
    let code2 = run_build_script_trampoline_with_backend(
        &backend,
        &meta_alpha,
        Path::new("/bin/false"),
        Path::new("/bin/false"),
        &[],
        &manifest_dir,
        &out_alpha_2,
        &manifest_dir,
        &env_alpha,
        &raw_alpha_2,
        &self_exe,
        &data_dir,
        &[],
        make_obs_cfg(&out_alpha_2, Path::new("/bin/false")),
        None,
        &client_bin_dir,
    )
    .await
    .unwrap();
    assert_eq!(code2, 0);
    assert_eq!(
        fs::read_to_string(out_alpha_2.join("gen.rs")).unwrap(),
        "pub const VAL: u32 = 42;\n"
    );

    // 3. dirty_writer writes outside OUT_DIR -> Disqualified (side_effect_outside_out_dir)
    let meta_dirty = stub_meta(
        "dirty_writer",
        "0.2.0",
        &"21".repeat(32),
        &"22".repeat(32),
        &host_profile_dir,
    );
    let outside_file = outside_dir.join("secret_path_leak.txt");
    let mut env_dirty = HashMap::new();
    env_dirty.insert("BS_MODE".to_string(), "dirty".to_string());
    env_dirty.insert(
        "OUTSIDE_PATH".to_string(),
        outside_file.to_string_lossy().into_owned(),
    );
    let raw_dirty = vec![
        (OsString::from("BS_MODE"), OsString::from("dirty")),
        (
            OsString::from("OUTSIDE_PATH"),
            outside_file.as_os_str().to_os_string(),
        ),
        (
            OsString::from("OUT_DIR"),
            out_dirty.as_os_str().to_os_string(),
        ),
    ];
    let code3 = run_build_script_trampoline_with_backend(
        &backend,
        &meta_dirty,
        &probe_bin,
        &probe_bin,
        &[],
        &manifest_dir,
        &out_dirty,
        &manifest_dir,
        &env_dirty,
        &raw_dirty,
        &self_exe,
        &data_dir,
        &[],
        make_obs_cfg(&out_dirty, &probe_bin),
        None,
        &client_bin_dir,
    )
    .await
    .unwrap();
    assert_eq!(code3, 0);

    // 4. Distinct uncached crate with non-empty OUT_DIR -> Bypass (non_empty_out_dir)
    let meta_prepop = stub_meta(
        "prepopulated_crate",
        "0.3.0",
        &"31".repeat(32),
        &"32".repeat(32),
        &host_profile_dir,
    );
    let mut env_prepop = HashMap::new();
    env_prepop.insert("BS_MODE".to_string(), "bypass".to_string());
    let raw_prepop = vec![
        (OsString::from("BS_MODE"), OsString::from("bypass")),
        (
            OsString::from("OUT_DIR"),
            out_prepop.as_os_str().to_os_string(),
        ),
    ];
    let code4 = run_build_script_trampoline_with_backend(
        &backend,
        &meta_prepop,
        &probe_bin,
        &probe_bin,
        &[],
        &manifest_dir,
        &out_prepop,
        &manifest_dir,
        &env_prepop,
        &raw_prepop,
        &self_exe,
        &data_dir,
        &[],
        make_obs_cfg(&out_prepop, &probe_bin),
        None,
        &client_bin_dir,
    )
    .await
    .unwrap();
    assert_eq!(code4, 0);

    // Finish build with 0 rustc spans — verifies zero-rustc-spans upload path.
    dc.finish_build(build_id.to_string(), 0, 250).await.unwrap();

    let mut telemetry_client = coord.telemetry_client(&tenant_tok).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    let listed = loop {
        let resp = telemetry_client
            .list_builds(ListBuildsRequest::default())
            .await
            .unwrap()
            .into_inner();
        if !resp.builds.is_empty() {
            break resp;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for reported build in ListBuilds"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(listed.builds.len(), 1);
    let summary = &listed.builds[0];
    assert_eq!(summary.total_crates, 0);
    let bs_summary = summary
        .build_script_summary
        .as_ref()
        .expect("build_script_summary must be present");
    assert_eq!(bs_summary.local_hits, 1);
    assert_eq!(bs_summary.remote_hits, 0);
    assert_eq!(bs_summary.inline_fast_path_hits, 0);
    assert_eq!(bs_summary.misses, 1);
    assert_eq!(bs_summary.published, 1);
    assert_eq!(bs_summary.disqualifications, 1);
    assert_eq!(bs_summary.bypasses, 1);
    assert_eq!(bs_summary.tier1_hits, 1);
    assert_eq!(bs_summary.tier2_hits, 0);
    assert_eq!(
        bs_summary
            .disqualification_reasons
            .get("side_effect_outside_out_dir"),
        Some(&1)
    );
    assert_eq!(
        bs_summary.bypass_reasons.get("non_empty_out_dir"),
        Some(&1)
    );

    let detail = telemetry_client
        .get_build(GetBuildRequest {
            tenant_id: None,
            build_id: summary.build_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(detail.spans.len(), 0);
    assert_eq!(detail.build_script_events.len(), 4);

    // Priority ordering: Disqualified / Bypass first (bucket 0), then Published (bucket 1), then LocalHit (bucket 2).
    let bucket_0_outcomes = [
        BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32,
        BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
    ];
    assert!(bucket_0_outcomes.contains(&detail.build_script_events[0].outcome));
    assert!(bucket_0_outcomes.contains(&detail.build_script_events[1].outcome));
    assert_eq!(
        detail.build_script_events[2].outcome,
        BuildScriptOutcomeProto::BuildScriptOutcomePublished as i32
    );
    assert_eq!(
        detail.build_script_events[3].outcome,
        BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32
    );

    for ev in &detail.build_script_events {
        assert!(
            !ev.reason_code.contains('/'),
            "reason_code must not leak paths: {:?}",
            ev.reason_code
        );
    }

    let dirty_ev = detail
        .build_script_events
        .iter()
        .find(|e| e.crate_name == "dirty_writer")
        .expect("dirty_writer event missing");
    assert_eq!(dirty_ev.crate_version, "0.2.0");
    assert_eq!(dirty_ev.tier, BuildScriptTier::Unspecified as i32);
    assert_eq!(
        dirty_ev.outcome,
        BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32
    );
    assert_eq!(dirty_ev.reason_code, "side_effect_outside_out_dir");

    let prepop_ev = detail
        .build_script_events
        .iter()
        .find(|e| e.crate_name == "prepopulated_crate")
        .expect("prepopulated_crate event missing");
    assert_eq!(prepop_ev.crate_version, "0.3.0");
    assert_eq!(prepop_ev.tier, BuildScriptTier::Unspecified as i32);
    assert_eq!(
        prepop_ev.outcome,
        BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32
    );
    assert_eq!(prepop_ev.reason_code, "non_empty_out_dir");

    let pub_ev = &detail.build_script_events[2];
    assert_eq!(pub_ev.crate_name, "alpha_gen");
    assert_eq!(pub_ev.crate_version, "1.0.0");
    assert_eq!(pub_ev.tier, BuildScriptTier::Tier1Portable as i32);
    assert_eq!(pub_ev.reason_code, "");

    let hit_ev = &detail.build_script_events[3];
    assert_eq!(hit_ev.crate_name, "alpha_gen");
    assert_eq!(hit_ev.crate_version, "1.0.0");
    assert_eq!(hit_ev.tier, BuildScriptTier::Tier1Portable as i32);
    assert_eq!(hit_ev.reason_code, "");

    daemon.shutdown().await;
    coord.shutdown().await;
}
