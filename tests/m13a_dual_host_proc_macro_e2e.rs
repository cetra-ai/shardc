#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_cache::PUBLIC_NAMESPACE;
use shardc::action_key::compute_action_key;
use shardc::cas::{CasBlobKey, decompress_chunk};
use shardc::client::daemon::{DaemonClient, run_daemon_with_shutdown};
use shardc::client::dag::{
    ArtifactKind, BUILD_RECIPE_VERSION, BuildRecipe, DagStore, RecipeExtern, ResolvedDepFile,
    ResolvedDeps, ShadowMapping,
};
use shardc::client::shadow::{
    ShadowResolveContext, apply_shadow_substitutions_to_resolved_deps, resolve_shadow_proc_macros,
};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::usage::UsageCounters;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::path_leak::{
    CanonicalPathLeaks, PathLeakNeedles, scan_bytes_for_canonical_path_leaks,
    scan_file_for_canonical_path_leaks,
};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    CANONICAL_PREFIX, DownloadBlobRequest, FindMissingBlobsRequest, GetActionResultRequest,
    GetClusterStatusRequest, GlibcVersion, MAX_GRPC_MESSAGE_BYTES,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown;
use shardc::worker::toolchain::{detect_glibc_version, parse_rustc_vv};
use tempfile::{NamedTempFile, TempDir};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::Code;
use tonic::transport::Endpoint;

struct HostRustcInfo {
    release: String,
    commit_hash: String,
    commit_date: String,
    host_triple: String,
    llvm_version: String,
    glibc: GlibcVersion,
}

fn probe_host_rustc_and_glibc() -> HostRustcInfo {
    let out = std::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("failed to invoke host rustc -vV");
    assert!(
        out.status.success(),
        "rustc -vV failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let (release, commit_hash, commit_date, host_triple, llvm_version) =
        parse_rustc_vv(&stdout).expect("parse_rustc_vv failed on host rustc -vV");
    let glibc = detect_glibc_version().expect("detect_glibc_version must succeed on Linux");
    HostRustcInfo {
        release,
        commit_hash,
        commit_date,
        host_triple,
        llvm_version,
        glibc,
    }
}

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
            "/CN=shardc-m13a-test-ca",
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

struct TestCoordinator {
    owned_dir: TempDir,
    coord_url: String,
    ca_pem: Option<PathBuf>,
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
    async fn start_http() -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            owned_dir,
            coord_url,
            ca_pem: None,
            state,
            coord_task: Some(coord_task),
        }
    }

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
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.queue_wait_ms = 500;
        coord_cfg.coordinator.cgu_shard_min_duration_ms = 60_000;

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            owned_dir,
            coord_url,
            ca_pem: Some(ca_pem),
            state,
            coord_task: Some(coord_task),
        }
    }

    fn cas_dir(&self) -> PathBuf {
        self.owned_dir.path().join("coordinator").join("cas")
    }

    fn total_jobs_executed(&self) -> u64 {
        self.state
            .metrics_snapshot()
            .tenant_usage_totals
            .values()
            .map(|u| u.jobs_executed)
            .sum()
    }

    fn tenant_usage(&self, tenant_id: &str) -> UsageCounters {
        self.state
            .metrics_snapshot()
            .tenant_usage_totals
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    async fn connect_channel_with_secret(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(self.ca_pem.as_deref(), None, Some(secret), false)
                .unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    async fn wait_for_worker_count(&self, expected: usize, secret: Option<&AuthTokenSecret>) {
        let deadline = Instant::now() + Duration::from_secs(15);
        match secret {
            Some(tok) => {
                let channel = self.connect_channel_with_secret(tok).await;
                let mut client = ExecutionServiceClient::new(channel)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
                loop {
                    let st = client
                        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                        .await
                        .expect("get_cluster_status failed")
                        .into_inner();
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
            None => {
                let channel = Endpoint::from_shared(self.coord_url.clone())
                    .unwrap()
                    .connect_timeout(Duration::from_secs(5))
                    .connect()
                    .await
                    .unwrap();
                let mut client = ExecutionServiceClient::new(channel)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
                loop {
                    let st = client
                        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                        .await
                        .expect("get_cluster_status failed")
                        .into_inner();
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
        }
    }

    async fn shutdown(mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    worker_id_prefix: Option<&str>,
    quotas: Option<TenantQuotas>,
    label: &str,
) -> AuthTokenSecret {
    let created = coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
            worker_id_prefix: worker_id_prefix.map(str::to_string),
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap();
    created.plaintext_token
}

struct RealWorkerHandle {
    _worker_dir: TempDir,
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
        let worker_dir = TempDir::new().unwrap();
        let sandbox_mode = match probe_bwrap_sandbox(None) {
            Ok(_) => SANDBOX_MODE_LINUX_NS,
            Err(_) => SANDBOX_MODE_NONE,
        };
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = 2;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_env = auth_token;
        worker_cfg.worker.tenant_pool = "default".to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        Self {
            _worker_dir: worker_dir,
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

struct TestDaemonHandle {
    _daemon_dir: TempDir,
    config: Config,
    dag_store: DagStore,
    client: DaemonClient,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for TestDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl TestDaemonHandle {
    async fn spawn(
        coord_url: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token: Option<AuthTokenSecret>,
    ) -> Self {
        let daemon_dir = TempDir::new().unwrap();
        let data_dir = daemon_dir.path().join("data");
        let sock_path = daemon_dir.path().join("daemon.sock");

        let mut config = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        config.client.coordinator_url = coord_url.to_string();
        config.client.tls_ca_cert = tls_ca_cert;
        config.client.auth_token_env = auth_token;
        config.client.daemon_socket = Some(sock_path.clone());

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = config.clone();
        let daemon_sock = sock_path.clone();
        let task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if StdUnixStream::connect(&sock_path).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            sock_path.exists(),
            "daemon socket {} failed to become ready",
            sock_path.display()
        );

        let dag_store = DagStore::new(config.client_dag_dir());
        let client = DaemonClient::for_socket(&sock_path);

        Self {
            _daemon_dir: daemon_dir,
            config,
            dag_store,
            client,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

fn write_crate(ws_dir: &Path, name: &str, lib_rs_body: &str) -> (PathBuf, PathBuf) {
    let mdir = ws_dir.join(name);
    fs::create_dir_all(mdir.join("src")).unwrap();
    let lib_rs = mdir.join("src/lib.rs");
    fs::write(&lib_rs, lib_rs_body).unwrap();
    (mdir, lib_rs)
}

#[allow(clippy::too_many_arguments)]
fn make_macos_recipe(
    host_info: &HostRustcInfo,
    crate_name: &str,
    is_proc_macro: bool,
    meta_tag: &str,
    mdir: PathBuf,
    lib_rs: PathBuf,
    cwd: PathBuf,
    externs: Vec<(&str, &str, &str, ArtifactKind)>,
    extra_args: &[&str],
) -> BuildRecipe {
    let mut args = vec![
        "--crate-name".to_string(),
        crate_name.to_string(),
        "--edition=2021".to_string(),
        "--crate-type".to_string(),
        if is_proc_macro {
            "proc-macro".to_string()
        } else {
            "rlib".to_string()
        },
        "--emit=dep-info,metadata,link".to_string(),
        "-C".to_string(),
        format!("metadata={meta_tag}"),
        "-C".to_string(),
        format!("extra-filename=-{meta_tag}"),
        "-C".to_string(),
        "split-debuginfo=unpacked".to_string(),
        "--out-dir".to_string(),
        format!("{CANONICAL_PREFIX}/emit"),
    ];
    for extra in extra_args {
        args.push((*extra).to_string());
    }

    let mut direct_externs = Vec::with_capacity(externs.len());
    for (ext_crate, filename, digest, kind) in externs {
        args.push("--extern".to_string());
        let arg_idx = args.len();
        args.push(format!("{ext_crate}={CANONICAL_PREFIX}/deps/0/{filename}"));
        direct_externs.push(RecipeExtern {
            arg_idx,
            attached_eq: false,
            prefix_with_eq: format!("{ext_crate}="),
            filename: filename.to_string(),
            digest: digest.to_string(),
            artifact_kind: kind,
        });
    }

    let input_rs_arg_idx = args.len();
    args.push(lib_rs.to_string_lossy().into_owned());

    BuildRecipe {
        version: BUILD_RECIPE_VERSION,
        crate_name: crate_name.to_string(),
        is_proc_macro,
        host_triple: "aarch64-apple-darwin".to_string(),
        target_triple: "aarch64-apple-darwin".to_string(),
        rustc_release: host_info.release.clone(),
        rustc_commit_hash: host_info.commit_hash.clone(),
        rustc_commit_date: host_info.commit_date.clone(),
        llvm_version: host_info.llvm_version.clone(),
        normalized_args: args,
        input_rs_abs: lib_rs,
        input_rs_arg_idx,
        input_rs_is_relative: true,
        manifest_dir: Some(mdir),
        cwd,
        out_dir_env: None,
        normalized_env: vec![
            ("CARGO_CFG_TARGET_OS".to_string(), "macos".to_string()),
            ("CARGO_CFG_MACOS".to_string(), String::new()),
            ("CARGO_CFG_TARGET_ARCH".to_string(), "aarch64".to_string()),
            ("CARGO_CFG_TARGET_VENDOR".to_string(), "apple".to_string()),
        ],
        direct_externs,
        cli_native_libs: Vec::new(),
        has_untracked_externs: false,
        has_native_search_dirs: false,
    }
}

fn make_dylib_resolved_deps(ws_dir: &Path, filename: &str, macos_digest: &str) -> ResolvedDeps {
    let local_path = ws_dir.join("target/debug/deps").join(filename);
    let canonical_path = format!("deps/0/{filename}");
    let mut direct_extern_canonical = HashMap::new();
    direct_extern_canonical.insert(
        local_path.clone(),
        format!("{CANONICAL_PREFIX}/{canonical_path}"),
    );
    ResolvedDeps {
        files: vec![ResolvedDepFile {
            local_path,
            canonical_path,
            digest: macos_digest.to_string(),
            size_bytes: 4096,
            is_executable: true,
            is_so: false,
            is_stub: false,
            linked_glibc: None,
        }],
        direct_dep_entries: Vec::new(),
        direct_extern_canonical,
        extra_dep_dirs: Vec::new(),
        has_so_inputs: false,
        has_dylib_inputs: true,
        stub_bytes_to_hydrate: 0,
        native_libs: Vec::new(),
        has_shadow_tainted_inputs: false,
    }
}

fn load_mapping_or_panic(
    dag_store: &DagStore,
    macos_digest: &str,
    worker_host_triple: &str,
) -> ShadowMapping {
    dag_store
        .load_shadow_mapping(macos_digest, worker_host_triple)
        .unwrap()
        .unwrap_or_else(|| {
            panic!(
                "expected persisted ShadowMapping for {macos_digest} on {worker_host_triple}"
            )
        })
}

async fn download_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    digest: &str,
) -> Result<Vec<u8>, tonic::Status> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await? {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .map_err(|e| tonic::Status::internal(format!("decompress chunk failed: {e}")))?;
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

struct SyntheticMachoSection<'a> {
    segname: &'a [u8],
    sectname: &'a [u8],
    flags: u32,
    data: &'a [u8],
}

fn write_fixed_16(out: &mut Vec<u8>, name: &[u8]) {
    let mut buf = [0u8; 16];
    let n = name.len().min(16);
    buf[..n].copy_from_slice(&name[..n]);
    out.extend_from_slice(&buf);
}

fn build_synthetic_macho64_le(sections: &[SyntheticMachoSection<'_>]) -> Vec<u8> {
    const MACHO_MAGIC_64_LE: &[u8; 4] = &[0xcf, 0xfa, 0xed, 0xfe];
    const MACHO_HEADER_64_LEN: usize = 32;
    const LC_SEGMENT_64: u32 = 0x19;
    const SEGMENT_COMMAND_64_LEN: usize = 72;
    const SECTION_64_LEN: usize = 80;

    let cmdsize = SEGMENT_COMMAND_64_LEN + sections.len() * SECTION_64_LEN;
    let data_start = MACHO_HEADER_64_LEN + cmdsize;

    let mut out = Vec::new();
    out.extend_from_slice(MACHO_MAGIC_64_LE);
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    out.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    out.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    out.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    out.extend_from_slice(&(cmdsize as u32).to_le_bytes()); // sizeofcmds
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
    write_fixed_16(&mut out, b"");
    out.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
    out.extend_from_slice(&0u64.to_le_bytes()); // vmsize
    out.extend_from_slice(&(data_start as u64).to_le_bytes()); // fileoff
    let total_data: usize = sections.iter().map(|s| s.data.len()).sum();
    out.extend_from_slice(&(total_data as u64).to_le_bytes()); // filesize
    out.extend_from_slice(&0u32.to_le_bytes()); // maxprot
    out.extend_from_slice(&0u32.to_le_bytes()); // initprot
    out.extend_from_slice(&(sections.len() as u32).to_le_bytes()); // nsects
    out.extend_from_slice(&0u32.to_le_bytes()); // flags

    let mut cur_off = data_start;
    for s in sections {
        write_fixed_16(&mut out, s.sectname);
        write_fixed_16(&mut out, s.segname);
        out.extend_from_slice(&0u64.to_le_bytes()); // addr
        out.extend_from_slice(&(s.data.len() as u64).to_le_bytes()); // size
        out.extend_from_slice(&(cur_off as u32).to_le_bytes()); // offset
        out.extend_from_slice(&0u32.to_le_bytes()); // align
        out.extend_from_slice(&0u32.to_le_bytes()); // reloff
        out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        out.extend_from_slice(&s.flags.to_le_bytes()); // flags
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
        cur_off += s.data.len();
    }

    for s in sections {
        out.extend_from_slice(s.data);
    }
    out
}

fn push_ar_member(archive: &mut Vec<u8>, name_field: &[u8; 16], body: &[u8]) {
    archive.extend_from_slice(name_field);
    archive.extend_from_slice(b"0           "); // mtime (12)
    archive.extend_from_slice(b"0     "); // uid (6)
    archive.extend_from_slice(b"0     "); // gid (6)
    archive.extend_from_slice(b"100644  "); // mode (8)
    let size_str = format!("{:<10}", body.len());
    archive.extend_from_slice(size_str.as_bytes());
    archive.extend_from_slice(b"\x60\n");
    archive.extend_from_slice(body);
    if body.len() & 1 == 1 {
        archive.push(b'\n');
    }
}

fn build_bsd_macho_rlib(symdef_obj: &[u8], rmeta_obj: &[u8], rcgu_obj: &[u8]) -> Vec<u8> {
    let mut archive = b"!<arch>\n".to_vec();

    let symdef_name = b"__.SYMDEF SORTED";
    let mut symdef_member = symdef_name.to_vec();
    symdef_member.extend_from_slice(symdef_obj);
    push_ar_member(&mut archive, b"#1/16           ", &symdef_member);

    push_ar_member(&mut archive, b"lib.rmeta/      ", rmeta_obj);

    let obj_name = b"very_long_crate-01234.rcgu.o";
    assert_eq!(obj_name.len(), 28);
    let mut obj_member = obj_name.to_vec();
    obj_member.extend_from_slice(rcgu_obj);
    push_ar_member(&mut archive, b"#1/28           ", &obj_member);

    archive
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13a_e2e_shadow_proc_macro_and_nested_proc_macro_offload_and_eviction_recovery() {
    let host_info = probe_host_rustc_and_glibc();
    let coord = TestCoordinator::start_http().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m13a-t1", None, None);
    coord.wait_for_worker_count(1, None).await;
    let daemon = TestDaemonHandle::spawn(&coord.coord_url, None, None).await;

    let ws_tmp = TempDir::new().unwrap();
    let ws_dir = ws_tmp.path().to_path_buf();

    // 4-crate DAG:
    //   dep_lib (rlib) -> asserts CARGO_CFG_TARGET_OS == "linux"
    //   mid_lib (rlib) -> depends on dep_lib
    //   inner_macro (proc-macro) -> depends on dep_lib
    //   outer_macro (proc-macro) -> depends on mid_lib AND inner_macro
    let (dep_mdir, dep_rs) = write_crate(
        &ws_dir,
        "dep_lib",
        r#"
const _: () = assert!(match option_env!("CARGO_CFG_TARGET_OS") {
    Some(s) => matches!(s.as_bytes(), b"linux"),
    None => false,
});
pub fn dep_val() -> u32 { 7 }
"#,
    );
    let (mid_mdir, mid_rs) = write_crate(
        &ws_dir,
        "mid_lib",
        r#"
pub fn mid_val() -> u32 { dep_lib::dep_val() + 1 }
"#,
    );
    let (inner_mdir, inner_rs) = write_crate(
        &ws_dir,
        "inner_macro",
        r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn inner_mac(_input: TokenStream) -> TokenStream {
    let _ = dep_lib::dep_val();
    "1u32".parse().unwrap()
}
"#,
    );
    let (outer_mdir, outer_rs) = write_crate(
        &ws_dir,
        "outer_macro",
        r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn outer_mac(_input: TokenStream) -> TokenStream {
    let x: u32 = inner_macro::inner_mac!();
    let _ = mid_lib::mid_val() + x;
    "42u32".parse().unwrap()
}
"#,
    );

    let dep_macos = blake3::hash(b"m13a-t1-dep-macos").to_hex().to_string();
    let mid_macos = blake3::hash(b"m13a-t1-mid-macos").to_hex().to_string();
    let inner_macos = blake3::hash(b"m13a-t1-inner-macos").to_hex().to_string();
    let outer_macos = blake3::hash(b"m13a-t1-outer-macos").to_hex().to_string();

    let dep_recipe = make_macos_recipe(
        &host_info,
        "dep_lib",
        false,
        "1111",
        dep_mdir,
        dep_rs,
        ws_dir.clone(),
        Vec::new(),
        &[],
    );
    let mid_recipe = make_macos_recipe(
        &host_info,
        "mid_lib",
        false,
        "2222",
        mid_mdir,
        mid_rs,
        ws_dir.clone(),
        vec![("dep_lib", "libdep_lib-1111.rlib", &dep_macos, ArtifactKind::Rlib)],
        &[],
    );
    let inner_recipe = make_macos_recipe(
        &host_info,
        "inner_macro",
        true,
        "3333",
        inner_mdir,
        inner_rs,
        ws_dir.clone(),
        vec![("dep_lib", "libdep_lib-1111.rlib", &dep_macos, ArtifactKind::Rlib)],
        &[],
    );
    let outer_recipe = make_macos_recipe(
        &host_info,
        "outer_macro",
        true,
        "4444",
        outer_mdir,
        outer_rs,
        ws_dir.clone(),
        vec![
            ("mid_lib", "libmid_lib-2222.rlib", &mid_macos, ArtifactKind::Rlib),
            (
                "inner_macro",
                "libinner_macro-3333.dylib",
                &inner_macos,
                ArtifactKind::Dylib,
            ),
        ],
        &[],
    );

    daemon.dag_store.record_build_recipe(&dep_macos, &dep_recipe).unwrap();
    daemon.dag_store.record_build_recipe(&mid_macos, &mid_recipe).unwrap();
    daemon
        .dag_store
        .record_build_recipe(&inner_macos, &inner_recipe)
        .unwrap();
    daemon
        .dag_store
        .record_build_recipe(&outer_macos, &outer_recipe)
        .unwrap();

    let selection = daemon
        .client
        .resolve_shadow_host(
            &coord.coord_url,
            &host_info.release,
            &host_info.commit_hash,
            &host_info.llvm_version,
            &host_info.host_triple,
        )
        .await
        .unwrap()
        .expect("resolve_shadow_host must select real Linux worker");
    assert_eq!(selection.worker_host_triple, host_info.host_triple);
    assert_eq!(
        selection.min_native_linking_glibc,
        (host_info.glibc.major, host_info.glibc.minor)
    );

    let ctx = ShadowResolveContext {
        config: &daemon.config,
        daemon: &daemon.client,
        dag_store: &daemon.dag_store,
        coordinator_url: &coord.coord_url,
        selection: &selection,
        rustc_release: &host_info.release,
        rustc_commit_hash: &host_info.commit_hash,
    };
    let resolved_deps_orig = make_dylib_resolved_deps(&ws_dir, "libouter_macro-4444.dylib", &outer_macos);

    // 1. First resolution: compiles 4 crates bottom-up (dep_lib once via diamond memoization).
    let subs1 = resolve_shadow_proc_macros(&ctx, &resolved_deps_orig)
        .await
        .unwrap_or_else(|e| {
            let dep_ok = daemon.dag_store.load_shadow_mapping(&dep_macos, &selection.worker_host_triple).unwrap().is_some();
            let mid_ok = daemon.dag_store.load_shadow_mapping(&mid_macos, &selection.worker_host_triple).unwrap().is_some();
            let inner_ok = daemon.dag_store.load_shadow_mapping(&inner_macos, &selection.worker_host_triple).unwrap().is_some();
            let outer_ok = daemon.dag_store.load_shadow_mapping(&outer_macos, &selection.worker_host_triple).unwrap().is_some();
            panic!(
                "initial nested shadow proc-macro resolution failed: {e} (jobs={}, dep={dep_ok}, mid={mid_ok}, inner={inner_ok}, outer={outer_ok})",
                coord.total_jobs_executed()
            );
        });
    assert_eq!(
        coord.total_jobs_executed(),
        4,
        "diamond dep_lib must compile once (4 total jobs for 4 crates)"
    );
    let (outer_so, outer_glibc) = subs1.get(&outer_macos).unwrap();
    assert_eq!(outer_so.filename, "libouter_macro-4444.so");
    assert_eq!(outer_so.artifact_kind, ArtifactKind::So);
    assert_eq!(outer_so.source_macos_digest, outer_macos);
    let outer_blob_path_initial = coord
        .state
        .cas
        .blob_path(&CasBlobKey::new(&outer_so.digest, false))
        .unwrap();
    let expected_outer_glibc = shardc::elf::parse_max_glibc_version_file(&outer_blob_path_initial)
        .ok()
        .flatten()
        .unwrap_or((host_info.glibc.major, host_info.glibc.minor));
    assert!(
        expected_outer_glibc.0 == host_info.glibc.major
            && expected_outer_glibc.1 <= host_info.glibc.minor,
        "expected_outer_glibc ({}.{}) must not exceed host_info.glibc ({}.{})",
        expected_outer_glibc.0,
        expected_outer_glibc.1,
        host_info.glibc.major,
        host_info.glibc.minor
    );
    assert_eq!(*outer_glibc, expected_outer_glibc);

    // Verify omit_output_blobs=true (outputs exist in Coordinator CAS, not materialized locally).
    assert!(
        !ws_dir
            .join("target/debug/deps/libouter_macro-4444.so")
            .exists()
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&outer_so.digest, false))
    );

    let mut substituted = resolved_deps_orig.clone();
    let sub_entries = apply_shadow_substitutions_to_resolved_deps(&mut substituted, &subs1)
        .expect("apply_shadow_substitutions_to_resolved_deps should succeed");
    assert_eq!(sub_entries.len(), 1);
    assert_eq!(sub_entries[0].macos_digest, outer_macos);
    assert_eq!(sub_entries[0].shadow_so_digest, outer_so.digest);
    assert!(!substituted.has_dylib_inputs);
    assert!(substituted.has_so_inputs);
    assert_eq!(
        substituted.files[0].canonical_path,
        "deps/0/libouter_macro-4444.so"
    );
    assert!(substituted.files[0].is_so);
    assert!(substituted.files[0].is_stub);
    assert!(substituted.files[0].is_executable);
    assert_eq!(
        substituted.files[0].linked_glibc,
        Some(expected_outer_glibc)
    );
    assert_eq!(
        substituted.min_worker_glibc(None),
        Some(GlibcVersion {
            major: expected_outer_glibc.0,
            minor: expected_outer_glibc.1,
        })
    );
    assert_eq!(
        substituted.direct_extern_canonical.values().next().unwrap(),
        &format!("{CANONICAL_PREFIX}/deps/0/libouter_macro-4444.so")
    );

    // Verify persisted ShadowMappings on disk, including transitive_rlibs [mid_lib, dep_lib].
    let dep_map = load_mapping_or_panic(&daemon.dag_store, &dep_macos, &selection.worker_host_triple);
    let dep_rlib = dep_map.rlib.as_ref().expect("dep_lib shadow .rlib");
    assert_eq!(dep_rlib.source_macos_digest, dep_macos);

    let mid_map = load_mapping_or_panic(&daemon.dag_store, &mid_macos, &selection.worker_host_triple);
    let mid_rlib = mid_map.rlib.as_ref().expect("mid_lib shadow .rlib");
    assert_eq!(mid_rlib.source_macos_digest, mid_macos);
    assert_eq!(mid_map.transitive_rlibs.len(), 1);
    assert_eq!(mid_map.transitive_rlibs[0].digest, dep_rlib.digest);
    assert_eq!(mid_map.transitive_rlibs[0].source_macos_digest, dep_macos);

    let outer_map =
        load_mapping_or_panic(&daemon.dag_store, &outer_macos, &selection.worker_host_triple);
    assert_eq!(outer_map.linked_glibc, Some(expected_outer_glibc));
    assert_eq!(outer_map.transitive_rlibs.len(), 2);
    assert!(
        outer_map
            .transitive_rlibs
            .iter()
            .any(|e| e.digest == mid_rlib.digest && e.source_macos_digest == mid_macos),
        "outer_macro transitive_rlibs must include mid_lib with source_macos_digest"
    );
    assert!(
        outer_map
            .transitive_rlibs
            .iter()
            .any(|e| e.digest == dep_rlib.digest && e.source_macos_digest == dep_macos),
        "outer_macro transitive_rlibs must include dep_lib with source_macos_digest"
    );

    // 2. Second call hits persisted ShadowMapping with zero new remote executions or AC lookups.
    let jobs_before_hit = coord.total_jobs_executed();
    let hits_before = coord.state.cache_hits();
    let misses_before = coord.state.cache_misses();

    let subs2 = resolve_shadow_proc_macros(&ctx, &resolved_deps_orig)
        .await
        .expect("cached shadow resolution should succeed");
    assert_eq!(subs2, subs1);
    assert_eq!(coord.total_jobs_executed(), jobs_before_hit);
    assert_eq!(coord.state.cache_hits(), hits_before);
    assert_eq!(coord.state.cache_misses(), misses_before);

    // 3. Eviction recovery: delete BOTH dep_lib's indirect shadow .rlib AND outer_macro's shadow .so
    //    from Coordinator CAS (cas_dir), remove ONLY outer_macro's ShadowMapping from dag_store,
    //    leaving mid_lib/inner_macro/dep_lib ShadowMappings on disk.
    let cas_dir = coord.cas_dir();
    let dep_blob_path = coord
        .state
        .cas
        .blob_path(&CasBlobKey::new(&dep_rlib.digest, false))
        .unwrap();
    let outer_blob_path = coord
        .state
        .cas
        .blob_path(&CasBlobKey::new(&outer_so.digest, false))
        .unwrap();
    assert!(dep_blob_path.starts_with(&cas_dir));
    assert!(outer_blob_path.starts_with(&cas_dir));
    fs::remove_file(&dep_blob_path).expect("delete dep_lib shadow .rlib from Coordinator CAS");
    fs::remove_file(&outer_blob_path).expect("delete outer_macro shadow .so from Coordinator CAS");

    daemon
        .dag_store
        .remove_shadow_mapping(&outer_macos, &selection.worker_host_triple)
        .unwrap();
    assert!(
        daemon
            .dag_store
            .load_shadow_mapping(&mid_macos, &selection.worker_host_triple)
            .unwrap()
            .is_some()
    );
    assert!(
        daemon
            .dag_store
            .load_shadow_mapping(&inner_macos, &selection.worker_host_triple)
            .unwrap()
            .is_some()
    );
    assert!(
        daemon
            .dag_store
            .load_shadow_mapping(&dep_macos, &selection.worker_host_triple)
            .unwrap()
            .is_some()
    );

    let subs3 = resolve_shadow_proc_macros(&ctx, &resolved_deps_orig)
        .await
        .expect("MissingStubs eviction recovery must invalidate mid_lib+dep_lib and rebuild");
    let (outer_so3, _) = subs3.get(&outer_macos).unwrap();
    assert!(
        coord.total_jobs_executed() > jobs_before_hit,
        "eviction recovery must re-execute evicted crates remotely"
    );
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&outer_so3.digest, false)),
        "restored outer_macro shadow .so must exist in Coordinator CAS"
    );
    let dep_map_after =
        load_mapping_or_panic(&daemon.dag_store, &dep_macos, &selection.worker_host_triple);
    let dep_rlib_after = dep_map_after.rlib.as_ref().unwrap();
    assert!(
        coord
            .state
            .cas
            .contains_and_touch(&CasBlobKey::new(&dep_rlib_after.digest, false)),
        "restored dep_lib shadow .rlib must exist in Coordinator CAS"
    );
    assert!(
        daemon
            .dag_store
            .load_shadow_mapping(&mid_macos, &selection.worker_host_triple)
            .unwrap()
            .is_some(),
        "mid_lib ShadowMapping must be rebuilt after transitive invalidation"
    );

    daemon.shutdown().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13a_e2e_incompatible_proc_macro_negative_cached_and_falls_back_cleanly() {
    let host_info = probe_host_rustc_and_glibc();
    let coord = TestCoordinator::start_http().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m13a-t2", None, None);
    coord.wait_for_worker_count(1, None).await;
    let daemon = TestDaemonHandle::spawn(&coord.coord_url, None, None).await;

    let ws_tmp = TempDir::new().unwrap();
    let ws_dir = ws_tmp.path().to_path_buf();

    let (cfg_mdir, cfg_rs) = write_crate(
        &ws_dir,
        "bad_cfg_macro",
        r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn bad_cfg(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#,
    );
    let (err_mdir, err_rs) = write_crate(
        &ws_dir,
        "compile_err_macro",
        r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[cfg(target_os = "linux")]
compile_error!("intentional linux shadow compile error");

#[proc_macro]
pub fn err_mac(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#,
    );

    let cfg_macos = blake3::hash(b"m13a-t2-bad-cfg").to_hex().to_string();
    let err_macos = blake3::hash(b"m13a-t2-compile-err").to_hex().to_string();

    let cfg_recipe = make_macos_recipe(
        &host_info,
        "bad_cfg_macro",
        true,
        "5555",
        cfg_mdir,
        cfg_rs,
        ws_dir.clone(),
        Vec::new(),
        &["--cfg", "macos_only"],
    );
    let err_recipe = make_macos_recipe(
        &host_info,
        "compile_err_macro",
        true,
        "6666",
        err_mdir,
        err_rs,
        ws_dir.clone(),
        Vec::new(),
        &[],
    );

    daemon
        .dag_store
        .record_build_recipe(&cfg_macos, &cfg_recipe)
        .unwrap();
    daemon
        .dag_store
        .record_build_recipe(&err_macos, &err_recipe)
        .unwrap();

    let selection = daemon
        .client
        .resolve_shadow_host(
            &coord.coord_url,
            &host_info.release,
            &host_info.commit_hash,
            &host_info.llvm_version,
            &host_info.host_triple,
        )
        .await
        .unwrap()
        .expect("resolve_shadow_host must select Linux worker");

    let ctx = ShadowResolveContext {
        config: &daemon.config,
        daemon: &daemon.client,
        dag_store: &daemon.dag_store,
        coordinator_url: &coord.coord_url,
        selection: &selection,
        rustc_release: &host_info.release,
        rustc_commit_hash: &host_info.commit_hash,
    };

    // 1. Pre-dispatch rejection: --cfg macos_only
    let cfg_deps = make_dylib_resolved_deps(&ws_dir, "libbad_cfg_macro-5555.dylib", &cfg_macos);
    let jobs_0 = coord.total_jobs_executed();
    let misses_0 = coord.state.cache_misses();

    let cfg_err1 = resolve_shadow_proc_macros(&ctx, &cfg_deps)
        .await
        .expect_err("--cfg macos_only must be rejected pre-dispatch");
    assert_eq!(cfg_err1, "darwin_specific_cfg_or_link_arg");
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_0,
        "pre-dispatch rejection must not execute on Coordinator"
    );
    assert_eq!(coord.state.cache_misses(), misses_0);
    assert_eq!(
        daemon
            .client
            .check_shadow_negative(&coord.coord_url, &cfg_macos, &selection.worker_host_triple)
            .await
            .unwrap()
            .as_deref(),
        Some("darwin_specific_cfg_or_link_arg")
    );

    let cfg_err2 = resolve_shadow_proc_macros(&ctx, &cfg_deps)
        .await
        .expect_err("negative-cached macos_only must fail open cleanly");
    assert_eq!(cfg_err2, cfg_err1);
    assert_eq!(coord.total_jobs_executed(), jobs_0);
    assert_eq!(coord.state.cache_misses(), misses_0);

    // 2. Post-dispatch rejection: deliberate Linux compile error
    let err_deps =
        make_dylib_resolved_deps(&ws_dir, "libcompile_err_macro-6666.dylib", &err_macos);
    let jobs_before_err = coord.total_jobs_executed();
    let post_err1 = resolve_shadow_proc_macros(&ctx, &err_deps)
        .await
        .expect_err("Linux compile error must fail shadow compilation");
    assert_eq!(post_err1, "shadow_compile_failed_exit_1");
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_before_err + 1,
        "post-dispatch failure must execute once on Linux worker"
    );
    assert_eq!(
        daemon
            .client
            .check_shadow_negative(&coord.coord_url, &err_macos, &selection.worker_host_triple)
            .await
            .unwrap()
            .as_deref(),
        Some("shadow_compile_failed_exit_1")
    );

    let jobs_after_err1 = coord.total_jobs_executed();
    let hits_after_err1 = coord.state.cache_hits();
    let misses_after_err1 = coord.state.cache_misses();

    let post_err2 = resolve_shadow_proc_macros(&ctx, &err_deps)
        .await
        .expect_err("negative-cached compile error must short-circuit");
    assert_eq!(post_err2, post_err1);
    assert_eq!(
        coord.total_jobs_executed(),
        jobs_after_err1,
        "second call must short-circuit without executing on Coordinator"
    );
    assert_eq!(coord.state.cache_hits(), hits_after_err1);
    assert_eq!(coord.state.cache_misses(), misses_after_err1);

    // Original ResolvedDeps remains untouched for local fallback.
    assert!(err_deps.has_dylib_inputs);
    assert!(!err_deps.has_so_inputs);

    daemon.shutdown().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13a_e2e_macho_rlib_path_leak_detection_and_multi_tenant_isolation() {
    // Part A: Mach-O 64-bit LE inside BSD ar .rlib path-leak scanning (bytes & file).
    let needles = PathLeakNeedles::canonical_bwrap();

    let symdef_leaked = build_synthetic_macho64_le(&[SyntheticMachoSection {
        segname: b"__TEXT",
        sectname: b"__cstring",
        flags: 0x02,
        data: b"/__shardc__/src/ignored_symdef.rs\0/__shardc__/out/ignored_symdef.rs\0",
    }]);
    let rmeta_leaked = build_synthetic_macho64_le(&[SyntheticMachoSection {
        segname: b"__TEXT",
        sectname: b"__cstring",
        flags: 0x02,
        data: b"/__shardc__/src/ignored_rmeta.rs\0/__shardc__/out/ignored_rmeta.rs\0",
    }]);
    let rcgu_leaked = build_synthetic_macho64_le(&[
        SyntheticMachoSection {
            segname: b"__TEXT",
            sectname: b"__cstring",
            flags: 0x02,
            data: b"msg=/__shardc__/src/lib.rs\0",
        },
        SyntheticMachoSection {
            segname: b"__DATA_CONST",
            sectname: b"__const",
            flags: 0,
            data: b"gen=/__shardc__/out/generated.rs\0",
        },
    ]);
    let leaked_rlib = build_bsd_macho_rlib(&symdef_leaked, &rmeta_leaked, &rcgu_leaked);

    assert_eq!(
        scan_bytes_for_canonical_path_leaks(&leaked_rlib, &needles),
        CanonicalPathLeaks {
            embeds_src: true,
            embeds_out: true,
        }
    );
    let mut tmp_leaked = NamedTempFile::new().unwrap();
    tmp_leaked.write_all(&leaked_rlib).unwrap();
    tmp_leaked.flush().unwrap();
    let leaked_file = tmp_leaked.reopen().unwrap();
    let leaked_len = leaked_file.metadata().unwrap().len();
    assert_eq!(
        scan_file_for_canonical_path_leaks(&leaked_file, leaked_len, &needles),
        CanonicalPathLeaks {
            embeds_src: true,
            embeds_out: true,
        }
    );

    let rcgu_clean = build_synthetic_macho64_le(&[
        SyntheticMachoSection {
            segname: b"__TEXT",
            sectname: b"__cstring",
            flags: 0x02,
            data: b"clean_crate/src/lib.rs\0out/generated.rs\0",
        },
        SyntheticMachoSection {
            segname: b"__DWARF",
            sectname: b"__debug_str",
            flags: 0,
            data: b"/__shardc__/src/debug_only.rs\0/__shardc__/out/debug_only.rs\0",
        },
    ]);
    let clean_rlib = build_bsd_macho_rlib(&symdef_leaked, &rmeta_leaked, &rcgu_clean);
    assert_eq!(
        scan_bytes_for_canonical_path_leaks(&clean_rlib, &needles),
        CanonicalPathLeaks::default()
    );
    let mut tmp_clean = NamedTempFile::new().unwrap();
    tmp_clean.write_all(&clean_rlib).unwrap();
    tmp_clean.flush().unwrap();
    let clean_file = tmp_clean.reopen().unwrap();
    let clean_len = clean_file.metadata().unwrap().len();
    assert_eq!(
        scan_file_for_canonical_path_leaks(&clean_file, clean_len, &needles),
        CanonicalPathLeaks::default()
    );

    // Part B: Ephemeral TLS + --multi-tenant isolation between tenant-a and tenant-b.
    let host_info = probe_host_rustc_and_glibc();
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem.clone(), server_pem, server_key).await;

    let tenant_a_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m13a-tenant-a",
    );
    let tenant_b_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m13a-tenant-b",
    );
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-m13a"),
        None,
        "m13a-worker",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m13a-mt",
        Some(ca_pem.clone()),
        Some(worker_secret),
    );
    coord.wait_for_worker_count(1, Some(&tenant_a_secret)).await;

    let daemon_a =
        TestDaemonHandle::spawn(&coord.coord_url, Some(ca_pem.clone()), Some(tenant_a_secret.clone()))
            .await;
    let daemon_b =
        TestDaemonHandle::spawn(&coord.coord_url, Some(ca_pem.clone()), Some(tenant_b_secret.clone()))
            .await;

    let ws_tmp = TempDir::new().unwrap();
    let ws_dir = ws_tmp.path().to_path_buf();
    let (iso_mdir, iso_rs) = write_crate(
        &ws_dir,
        "iso_macro",
        r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn iso_mac(_input: TokenStream) -> TokenStream {
    "7u32".parse().unwrap()
}
"#,
    );
    let iso_macos = blake3::hash(b"m13a-t3-iso-macro").to_hex().to_string();
    let iso_recipe = make_macos_recipe(
        &host_info,
        "iso_macro",
        true,
        "7777",
        iso_mdir,
        iso_rs,
        ws_dir.clone(),
        Vec::new(),
        &[],
    );

    daemon_a
        .dag_store
        .record_build_recipe(&iso_macos, &iso_recipe)
        .unwrap();
    daemon_b
        .dag_store
        .record_build_recipe(&iso_macos, &iso_recipe)
        .unwrap();

    let sel_a = daemon_a
        .client
        .resolve_shadow_host(
            &coord.coord_url,
            &host_info.release,
            &host_info.commit_hash,
            &host_info.llvm_version,
            &host_info.host_triple,
        )
        .await
        .unwrap()
        .expect("tenant-a must resolve shadow host");
    let ctx_a = ShadowResolveContext {
        config: &daemon_a.config,
        daemon: &daemon_a.client,
        dag_store: &daemon_a.dag_store,
        coordinator_url: &coord.coord_url,
        selection: &sel_a,
        rustc_release: &host_info.release,
        rustc_commit_hash: &host_info.commit_hash,
    };
    let deps_a = make_dylib_resolved_deps(&ws_dir, "libiso_macro-7777.dylib", &iso_macos);
    let subs_a = resolve_shadow_proc_macros(&ctx_a, &deps_a)
        .await
        .expect("tenant-a shadow proc-macro compile must succeed");
    let (so_a, _) = subs_a.get(&iso_macos).unwrap();

    // Verify CAS visibility and Action Cache isolation on Coordinator.
    let vis = coord.state.cas_visibility.as_ref().unwrap();
    assert!(vis.is_visible("tenant-a", &so_a.digest));
    assert!(!vis.is_visible("tenant-b", &so_a.digest));
    assert!(!vis.is_public(&so_a.digest));
    assert_eq!(coord.state.action_cache.entry_count_in("tenant-a").unwrap(), 1);
    assert_eq!(coord.state.action_cache.entry_count_in("tenant-b").unwrap(), 0);
    assert_eq!(
        coord
            .state
            .action_cache
            .entry_count_in(PUBLIC_NAMESPACE)
            .unwrap(),
        0
    );

    // Verify tenant-b cannot see or download tenant-a's shadow .so via CAS gRPC,
    // and gets a GetActionResult miss even on the exact same action_key.
    let tb_ch = coord.connect_channel_with_secret(&tenant_b_secret).await;
    let mut tb_cas = CasServiceClient::new(tb_ch.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut tb_exec = ExecutionServiceClient::new(tb_ch)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let fmb = tb_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![so_a.digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fmb.missing_digests, vec![so_a.digest.clone()]);

    let dl_err = download_cas_bytes(&mut tb_cas, &so_a.digest)
        .await
        .unwrap_err();
    assert_eq!(dl_err.code(), Code::NotFound);

    // Probe a deterministic action_key built from an ExecuteRequest matching tenant-a's shadow build.
    let dummy_req = shardc::proto::ExecuteRequest {
        protocol_version: shardc::proto::PROTOCOL_VERSION,
        rustc_release: host_info.release.clone(),
        rustc_commit_hash: host_info.commit_hash.clone(),
        rustc_commit_date: host_info.commit_date.clone(),
        host_triple: sel_a.worker_host_triple.clone(),
        target_triple: sel_a.worker_host_triple.clone(),
        llvm_version: host_info.llvm_version.clone(),
        normalized_args: iso_recipe.normalized_args.clone(),
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        no_cache: false,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: true,
        session_id: String::new(),
        prefer_remote_queue: true,
        link_mode: shardc::proto::LinkMode::WorkerNativeLibc as i32,
        min_worker_glibc: None,
        max_worker_glibc: Some(host_info.glibc),
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    };
    let dummy_key = compute_action_key(&dummy_req);
    assert!(
        !tb_exec
            .get_action_result(GetActionResultRequest {
                action_key: dummy_key,
                secondary_action_key: None,
                omit_output_blobs: true,
                session_id: String::new(),
                max_worker_glibc: Some(host_info.glibc),
                bitcode_action_key: None,
                is_linked_binary: false,
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );

    // Running identical shadow resolution as tenant-b must miss AC and execute in tenant-b's own namespace.
    let sel_b = daemon_b
        .client
        .resolve_shadow_host(
            &coord.coord_url,
            &host_info.release,
            &host_info.commit_hash,
            &host_info.llvm_version,
            &host_info.host_triple,
        )
        .await
        .unwrap()
        .expect("tenant-b must resolve shadow host");
    let ctx_b = ShadowResolveContext {
        config: &daemon_b.config,
        daemon: &daemon_b.client,
        dag_store: &daemon_b.dag_store,
        coordinator_url: &coord.coord_url,
        selection: &sel_b,
        rustc_release: &host_info.release,
        rustc_commit_hash: &host_info.commit_hash,
    };
    let _subs_b = resolve_shadow_proc_macros(&ctx_b, &deps_a)
        .await
        .expect("tenant-b shadow proc-macro compile must succeed in its own namespace");

    let tb_usage = coord.tenant_usage("tenant-b");
    assert_eq!(tb_usage.jobs_executed, 1);
    assert_eq!(tb_usage.private_ac_hits, 0);
    assert_eq!(tb_usage.public_ac_hits, 0);
    // 1 miss from explicit GetActionResult above + 1 miss from resolve_shadow_proc_macros Execute.
    assert_eq!(tb_usage.ac_misses, 2);
    assert_eq!(coord.state.action_cache.entry_count_in("tenant-b").unwrap(), 1);
    assert_eq!(
        coord
            .state
            .action_cache
            .entry_count_in(PUBLIC_NAMESPACE)
            .unwrap(),
        0
    );

    daemon_a.shutdown().await;
    daemon_b.shutdown().await;
    worker.shutdown().await;
    coord.shutdown().await;
}
