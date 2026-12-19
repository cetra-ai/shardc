#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use shardc::action_cache::LEGACY_NAMESPACE;
use shardc::cas::{decode_inline_blob, decompress_chunk, encode_inline_blob};
use shardc::client::cc_wrap::run_cc_wrapper;
use shardc::client::daemon::{
    DaemonClient, ExecuteCRemoteOutcome, run_daemon_with_shutdown,
};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::path_leak::{PathLeakNeedles, scan_bytes_for_canonical_path_leaks};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    DownloadBlobRequest, ExecuteCRequest, FindMissingBlobsRequest, GetClusterStatusRequest,
    MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, PROTOCOL_VERSION, WorkerSummary,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::is_valid_object_for_target;
use shardc::worker::run_worker_with_shutdown;
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};
use walkdir::WalkDir;

const REMOTE_CLANG_TIMEOUT: Duration = Duration::from_secs(30);

fn host_triple() -> &'static str {
    static TRIPLE: OnceLock<String> = OnceLock::new();
    TRIPLE.get_or_init(|| {
        let out = std::process::Command::new("rustc")
            .arg("-vV")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .output()
            .expect("failed to run `rustc -vV`");
        assert!(out.status.success(), "`rustc -vV` failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .find_map(|line| line.strip_prefix("host: ").map(|s| s.trim().to_string()))
            .expect("missing `host:` line in `rustc -vV` output")
    })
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

struct TestCoordinator {
    _owned_dir: WritableTempDir,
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
        let owned_dir = WritableTempDir::new();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.require_sandboxed_workers = Some(probe_bwrap_sandbox(None).is_ok());

        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _owned_dir: owned_dir,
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
        let owned_dir = WritableTempDir::new();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.require_sandboxed_workers = if probe_bwrap_sandbox(None).is_ok() {
            Some(true)
        } else {
            Some(false)
        };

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
            ca_pem: Some(ca_pem),
            state,
            coord_task: Some(coord_task),
        }
    }

    async fn connect_http_exec_client(&self) -> ExecutionServiceClient<Channel> {
        let channel = Endpoint::from_shared(self.coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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

    fn exec_client(channel: CoordinatorChannel) -> ExecutionServiceClient<CoordinatorChannel> {
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(channel: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_clang_worker_ready<T>(
        &self,
        exec_client: &mut ExecutionServiceClient<T>,
        worker_id: &str,
    ) -> WorkerSummary
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        let deadline = Instant::now() + REMOTE_CLANG_TIMEOUT;
        loop {
            let st = exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.clang.is_some()
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for clang worker {worker_id} readiness; last status: {st:?}"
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
        tenant_pool: Option<&str>,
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
        worker_cfg.worker.max_concurrent_jobs = 4;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = false;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.sandbox_mode = sandbox_mode.to_string();
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_env = auth_token;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default().to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown(&worker_cfg, shutdown_rx).await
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

struct TestDaemonHandle {
    _owned_dir: WritableTempDir,
    sock_path: PathBuf,
    client_cfg: Config,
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
    async fn start(coord_url: &str, cache_c_compiles: bool) -> Self {
        let owned = WritableTempDir::new();
        let sock_path = owned.path().join("daemon.sock");
        let mut client_cfg = Config {
            data_dir: Some(owned.path().to_path_buf()),
            ..Config::default()
        };
        client_cfg.client.coordinator_url = coord_url.to_string();
        client_cfg.client.daemon_socket = Some(sock_path.clone());
        client_cfg.client.colocated_worker = false;
        client_cfg.client.remote_c_compiles = true;
        client_cfg.client.cache_c_compiles = cache_c_compiles;

        let daemon_cfg = client_cfg.clone();
        let daemon_sock = sock_path.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(60),
                shutdown_rx,
            )
            .await
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if UnixStream::connect(&sock_path).await.is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for in-process daemon socket {}",
                sock_path.display()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        Self {
            _owned_dir: owned,
            sock_path,
            client_cfg,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn client(&self) -> DaemonClient {
        DaemonClient::for_socket(self.sock_path.clone())
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("daemon task panicked")
                .expect("daemon exited with error");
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

fn make_execute_c_request(
    target_triple: &str,
    deployment_target: &str,
    language: &str,
    compile_flags: &[&str],
    preprocessed: &[u8],
    output_rel_path: &str,
    include_inline: bool,
) -> ExecuteCRequest {
    let digest = blake3::hash(preprocessed).to_hex().to_string();
    ExecuteCRequest {
        protocol_version: PROTOCOL_VERSION,
        target_triple: target_triple.to_string(),
        deployment_target: deployment_target.to_string(),
        language: language.to_string(),
        compile_flags: compile_flags.iter().map(|s| (*s).to_string()).collect(),
        preprocessed_digest: digest.clone(),
        preprocessed_size_bytes: preprocessed.len() as u64,
        inline_preprocessed: include_inline
            .then(|| encode_inline_blob(digest, preprocessed.to_vec())),
        output_rel_path: output_rel_path.to_string(),
        no_cache: false,
        session_id: String::new(),
        local_idle_slots: 0,
        prefer_remote_queue: false,
        msvc_compat_version: String::new(),
    }
}

fn assert_macho_arm64_object_no_leaks(bytes: &[u8]) {
    assert!(
        bytes.len() >= 32,
        "Mach-O object too short ({} bytes)",
        bytes.len()
    );
    assert_eq!(
        &bytes[0..4],
        &[0xcf, 0xfa, 0xed, 0xfe],
        "expected 64-bit LE Mach-O magic MH_MAGIC_64"
    );
    assert_eq!(
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        0x0100_000c,
        "expected CPU_TYPE_ARM64"
    );
    assert_eq!(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        1,
        "expected MH_OBJECT filetype"
    );
    assert!(
        is_valid_object_for_target(bytes, "aarch64-apple-darwin"),
        "object failed is_valid_object_for_target for aarch64-apple-darwin"
    );
    let leaks = scan_bytes_for_canonical_path_leaks(
        bytes,
        &PathLeakNeedles {
            src_needles: vec![b"/__shardc__".to_vec()],
            out_needles: Vec::new(),
        },
    );
    assert!(
        !leaks.any(),
        "Mach-O object unexpectedly leaked canonical /__shardc__ path"
    );
    assert!(
        !bytes.windows(b"/__shardc__".len()).any(|w| w == b"/__shardc__"),
        "Mach-O object raw bytes contain /__shardc__"
    );
}

fn assert_elf_rel_object_no_leaks(bytes: &[u8], target_triple: &str) {
    assert!(
        is_valid_object_for_target(bytes, target_triple),
        "object failed is_valid_object_for_target for {target_triple}"
    );
    assert!(bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF");
    assert_eq!(
        u16::from_le_bytes(bytes[16..18].try_into().unwrap()),
        1,
        "expected ELF ET_REL"
    );
    let leaks = scan_bytes_for_canonical_path_leaks(
        bytes,
        &PathLeakNeedles {
            src_needles: vec![b"/__shardc__".to_vec()],
            out_needles: Vec::new(),
        },
    );
    assert!(
        !leaks.any(),
        "ELF object unexpectedly leaked canonical /__shardc__ path"
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13c_e2e_remote_clang_compiles_arm64_macho_c_cpp_objc_and_hits_remote_cache() {
    let coord = TestCoordinator::start_http().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m13c-1", None, None, None);

    let mut exec_client = coord.connect_http_exec_client().await;
    let worker_summary = coord
        .wait_for_clang_worker_ready(&mut exec_client, "w-m13c-1")
        .await;
    let clang_info = worker_summary
        .clang
        .as_ref()
        .expect("worker must advertise ClangToolchainInfo");
    let clang_major: u32 = clang_info
        .clang_version
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .expect("clang_version must start with major version");
    assert!(
        clang_major >= 19,
        "expected clang major >= 19, got {}",
        clang_info.clang_version
    );
    assert!(
        clang_info
            .supported_targets
            .iter()
            .any(|t| t == "aarch64-apple-darwin"),
        "expected aarch64-apple-darwin in {:?}",
        clang_info.supported_targets
    );
    let linux_target = host_triple();
    assert!(
        clang_info
            .supported_targets
            .iter()
            .any(|t| t == linux_target),
        "expected {linux_target} in {:?}",
        clang_info.supported_targets
    );
    for lang in ["c", "c++", "objective-c", "objective-c++"] {
        assert!(
            clang_info.supported_languages.iter().any(|l| l == lang),
            "expected {lang} in {:?}",
            clang_info.supported_languages
        );
    }

    let daemon = TestDaemonHandle::start(&coord.coord_url, true).await;
    let dc = daemon.client();
    assert!(
        dc.has_clang_worker(&coord.coord_url, "aarch64-apple-darwin", "objective-c")
            .await
            .unwrap()
    );
    assert!(
        dc.has_clang_worker(&coord.coord_url, linux_target, "c")
            .await
            .unwrap()
    );
    assert!(
        !dc.has_clang_worker(&coord.coord_url, "aarch64-apple-darwin", "fortran")
            .await
            .unwrap()
    );

    let staging_dir = daemon._owned_dir.path().join("staging");
    fs::create_dir_all(&staging_dir).unwrap();

    // 1. Preprocessed C -> aarch64-apple-darwin Mach-O MH_OBJECT
    let c_pp = b"# 1 \"src/demo_c.c\"\nint shardc_c_add(int a, int b) { return a + b; }\n";
    let c_req = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        c_pp,
        "demo_c.o",
        false,
    );
    match dc
        .execute_c_remote(&coord.coord_url, &c_req, c_pp, &staging_dir)
        .await
        .unwrap()
    {
        ExecuteCRemoteOutcome::Completed { hit, cache_hit } => {
            assert!(!cache_hit);
            assert_eq!(hit.exit_code, 0);
            let bytes = fs::read(&hit.staged_path).unwrap();
            assert_macho_arm64_object_no_leaks(&bytes);
        }
        other => panic!("expected C Mach-O completion, got {other:?}"),
    }

    // 2. Preprocessed C++ -> aarch64-apple-darwin Mach-O MH_OBJECT
    let cpp_pp = b"# 1 \"src/demo_cpp.cpp\"\nnamespace shardc_ns {\nstruct Pair { int a; int b; };\nextern \"C\" int shardc_cpp_add(Pair p) { return p.a + p.b; }\n}\n";
    let cpp_req = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c++",
        &["-O2", "-std=c++17"],
        cpp_pp,
        "demo_cpp.o",
        false,
    );
    match dc
        .execute_c_remote(&coord.coord_url, &cpp_req, cpp_pp, &staging_dir)
        .await
        .unwrap()
    {
        ExecuteCRemoteOutcome::Completed { hit, cache_hit } => {
            assert!(!cache_hit);
            assert_eq!(hit.exit_code, 0);
            let bytes = fs::read(&hit.staged_path).unwrap();
            assert_macho_arm64_object_no_leaks(&bytes);
        }
        other => panic!("expected C++ Mach-O completion, got {other:?}"),
    }

    // 3. Preprocessed Objective-C -> aarch64-apple-darwin Mach-O MH_OBJECT
    let objc_pp = b"# 1 \"src/demo_objc.m\"\n__attribute__((objc_root_class))\n@interface ShardcBox { int val; }\n- (int)getVal;\n@end\n@implementation ShardcBox\n- (int)getVal { return self->val + 42; }\n@end\nint shardc_objc_entry(void) { return 7; }\n";
    let objc_req = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "objective-c",
        &["-O2", "-fobjc-arc"],
        objc_pp,
        "demo_objc.o",
        false,
    );
    let objc_bytes = match dc
        .execute_c_remote(&coord.coord_url, &objc_req, objc_pp, &staging_dir)
        .await
        .unwrap()
    {
        ExecuteCRemoteOutcome::Completed { hit, cache_hit } => {
            assert!(!cache_hit);
            assert_eq!(hit.exit_code, 0);
            let bytes = fs::read(&hit.staged_path).unwrap();
            assert_macho_arm64_object_no_leaks(&bytes);
            bytes
        }
        other => panic!("expected Objective-C Mach-O completion, got {other:?}"),
    };

    assert_eq!(coord.state.action_cache.c_entry_count().unwrap(), 3);
    let usage_before_hit = coord
        .state
        .usage
        .snapshot_all_totals()
        .get(LEGACY_NAMESPACE)
        .cloned()
        .unwrap_or_default();
    assert_eq!(usage_before_hit.jobs_executed, 3);
    assert_eq!(usage_before_hit.c_ac_hits, 0);

    // 4. Second identical Objective-C ExecuteC must hit c_action_cache without running a worker job.
    match dc
        .execute_c_remote(&coord.coord_url, &objc_req, objc_pp, &staging_dir)
        .await
        .unwrap()
    {
        ExecuteCRemoteOutcome::Completed { hit, cache_hit } => {
            assert!(cache_hit, "second identical ExecuteC must hit c_action_cache");
            assert_eq!(hit.exit_code, 0);
            let bytes = fs::read(&hit.staged_path).unwrap();
            assert_eq!(bytes, objc_bytes);
            assert_macho_arm64_object_no_leaks(&bytes);
        }
        other => panic!("expected Objective-C cache hit, got {other:?}"),
    }

    let usage_after_hit = coord
        .state
        .usage
        .snapshot_all_totals()
        .get(LEGACY_NAMESPACE)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        usage_after_hit.jobs_executed, usage_before_hit.jobs_executed,
        "cache hit must not execute a second worker job"
    );
    assert_eq!(usage_after_hit.c_ac_hits, usage_before_hit.c_ac_hits + 1);

    // 5. Native Linux C TU -> ELF ET_REL
    let linux_pp = b"# 1 \"src/demo_linux.c\"\nint shardc_linux_mul(int a, int b) { return a * b; }\n";
    let linux_req = make_execute_c_request(
        linux_target,
        "",
        "c",
        &["-O2", "-fPIC"],
        linux_pp,
        "demo_linux.o",
        false,
    );
    match dc
        .execute_c_remote(&coord.coord_url, &linux_req, linux_pp, &staging_dir)
        .await
        .unwrap()
    {
        ExecuteCRemoteOutcome::Completed { hit, cache_hit } => {
            assert!(!cache_hit);
            assert_eq!(hit.exit_code, 0);
            let bytes = fs::read(&hit.staged_path).unwrap();
            assert_elf_rel_object_no_leaks(&bytes, linux_target);
        }
        other => panic!("expected native Linux ELF completion, got {other:?}"),
    }

    daemon.shutdown().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13c_e2e_remote_clang_dialect_error_and_path_leak_fall_back_cleanly() {
    let coord = TestCoordinator::start_http().await;
    let worker = RealWorkerHandle::spawn(&coord.coord_url, "w-m13c-2", None, None, None);

    let mut exec_client = coord.connect_http_exec_client().await;
    coord
        .wait_for_clang_worker_ready(&mut exec_client, "w-m13c-2")
        .await;

    // 1. Deliberate #error "apple_only_extension" via ExecuteC -> non-zero exit, no c_action_cache entry.
    let err_pp = b"# 1 \"src/dialect_err.c\"\n#error \"apple_only_extension\"\n";
    let err_req = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        err_pp,
        "dialect_err.o",
        true,
    );
    let err_resp = exec_client.execute_c(err_req).await.unwrap().into_inner();
    assert!(
        err_resp.fallback_reason.is_empty(),
        "compile error should return CObjectResult, got fallback {:?}",
        err_resp.fallback_reason
    );
    let err_res = err_resp.result.expect("expected CObjectResult for #error");
    assert_ne!(err_res.exit_code, 0);
    assert!(err_res.object_file.is_none());
    assert!(
        String::from_utf8_lossy(&err_res.stderr).contains("apple_only_extension"),
        "expected diagnostic in stderr, got: {}",
        String::from_utf8_lossy(&err_res.stderr)
    );
    assert_eq!(
        coord.state.action_cache.c_entry_count().unwrap(),
        0,
        "failed compile must not pollute c_action_cache"
    );

    // 2. Canonical /__shardc__/in/leak.i literal -> Mach-O path_leak caught, embeds_canonical_path, not cached.
    let leak_src = b"const char *shardc_leak(void) { return \"/__shardc__/in/leak.i\"; }\n";
    let leak_req = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        leak_src,
        "leak.o",
        true,
    );
    let leak_resp = exec_client.execute_c(leak_req).await.unwrap().into_inner();
    assert_eq!(leak_resp.fallback_reason, "embeds_canonical_path");
    assert!(leak_resp.result.is_none());
    assert_eq!(
        coord.state.action_cache.c_entry_count().unwrap(),
        0,
        "canonical path leak must not populate c_action_cache"
    );

    // 3. End-to-end silent local fallback through run_cc_wrapper on leak.c:
    //    local -E succeeds -> remote ExecuteC returns embeds_canonical_path -> local cc produces valid .o & exit 0.
    let daemon = TestDaemonHandle::start(&coord.coord_url, true).await;
    let project_dir = WritableTempDir::new();
    let leak_c_path = project_dir.path().join("leak.c");
    let leak_o_path = project_dir.path().join("leak.o");
    fs::write(&leak_c_path, leak_src).unwrap();

    let usage_before = coord
        .state
        .usage
        .snapshot_all_totals()
        .get(LEGACY_NAMESPACE)
        .cloned()
        .unwrap_or_default();

    let args = vec![
        "-O2".to_string(),
        "-c".to_string(),
        "leak.c".to_string(),
        "-o".to_string(),
        "leak.o".to_string(),
    ];
    let exit_code = run_cc_wrapper(&daemon.client_cfg, false, &args, project_dir.path())
        .await
        .expect("run_cc_wrapper must succeed via silent local fallback");
    assert_eq!(exit_code, 0);
    let local_obj = fs::read(&leak_o_path).expect("local fallback must produce leak.o");
    assert!(
        is_valid_object_for_target(&local_obj, host_triple()),
        "local fallback leak.o must be a valid {} ELF object",
        host_triple()
    );

    let usage_after = coord
        .state
        .usage
        .snapshot_all_totals()
        .get(LEGACY_NAMESPACE)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        usage_after.jobs_executed,
        usage_before.jobs_executed + 1,
        "run_cc_wrapper must attempt remote ExecuteC before local fallback"
    );
    assert_eq!(
        usage_after.jobs_failed,
        usage_before.jobs_failed + 1,
        "remote ExecuteC must flag embeds_canonical_path as failed remote job"
    );

    daemon.shutdown().await;
    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m13c_e2e_remote_clang_multi_tenant_cas_and_ac_isolation() {
    let sec_dir = WritableTempDir::new();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord =
        TestCoordinator::start_https_multitenant(ca_pem.clone(), server_pem, server_key).await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], None, None, "m13c-admin");
    let tenant_a_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m13c-tenant-a",
    );
    let tenant_b_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        None,
        Some(TenantQuotas::pro()),
        "m13c-tenant-b",
    );
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w-m13c-mt"),
        None,
        "m13c-worker",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m13c-mt-1",
        Some(ca_pem),
        Some(worker_secret),
        Some("default"),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_secret).await);
    let worker_summary = coord
        .wait_for_clang_worker_ready(&mut admin_exec, "w-m13c-mt-1")
        .await;
    assert!(worker_summary.clang.is_some());

    let tenant_a_ch = coord.connect_channel_with_secret(&tenant_a_secret).await;
    let mut tenant_a_exec = TestCoordinator::exec_client(tenant_a_ch);

    let tenant_b_ch = coord.connect_channel_with_secret(&tenant_b_secret).await;
    let mut tenant_b_cas = TestCoordinator::cas_client(tenant_b_ch.clone());
    let mut tenant_b_exec = TestCoordinator::exec_client(tenant_b_ch);

    // Step 1: tenant-a runs ExecuteC, populating tenant-a's private c_action_cache + cas-visibility.db.
    let pp_bytes = b"# 1 \"src/mt.c\"\nint mt_isolated_fn(int x) { return x + 13; }\n";
    let p_digest = blake3::hash(pp_bytes).to_hex().to_string();
    let req_a = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        pp_bytes,
        "mt.o",
        true,
    );
    let resp_a = tenant_a_exec.execute_c(req_a).await.unwrap().into_inner();
    assert!(
        resp_a.fallback_reason.is_empty(),
        "tenant-a ExecuteC unexpected fallback: {}",
        resp_a.fallback_reason
    );
    assert!(!resp_a.cache_hit);
    let res_a = resp_a.result.expect("tenant-a CObjectResult");
    assert_eq!(res_a.exit_code, 0);
    let o_digest = res_a
        .object_file
        .as_ref()
        .expect("tenant-a object_file")
        .digest
        .clone();
    let inline_a = resp_a
        .inline_object
        .expect("small Mach-O object should be returned inline");
    let (decoded_digest_a, obj_bytes_a) =
        decode_inline_blob(inline_a, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
    assert_eq!(decoded_digest_a, o_digest);
    assert_macho_arm64_object_no_leaks(&obj_bytes_a);

    // Step 2 (BEFORE tenant-b submits inline_preprocessed or runs ExecuteC):
    // tenant-b must see zero visibility of P and O across CAS and ExecuteC.
    let fmb = tenant_b_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![p_digest.clone(), o_digest.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        fmb.missing_digests,
        vec![p_digest.clone(), o_digest.clone()],
        "tenant-b FindMissingBlobs must report both P and O missing"
    );

    let dl_p_err = download_cas_bytes(&mut tenant_b_cas, &p_digest)
        .await
        .unwrap_err();
    assert_eq!(dl_p_err.code(), Code::NotFound);
    let dl_o_err = download_cas_bytes(&mut tenant_b_cas, &o_digest)
        .await
        .unwrap_err();
    assert_eq!(dl_o_err.code(), Code::NotFound);

    let req_b_no_inline = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        pp_bytes,
        "mt.o",
        false,
    );
    let resp_b_no_inline = tenant_b_exec
        .execute_c(req_b_no_inline)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        resp_b_no_inline.fallback_reason, "missing_preprocessed_blob",
        "tenant-b must not access tenant-a's preprocessed blob P without uploading"
    );
    assert!(!resp_b_no_inline.cache_hit);

    // Step 3: tenant-b submits inline_preprocessed for the identical TU and must execute its own job.
    let req_b_inline = make_execute_c_request(
        "aarch64-apple-darwin",
        "14.0",
        "c",
        &["-O2"],
        pp_bytes,
        "mt.o",
        true,
    );
    let resp_b_inline = tenant_b_exec
        .execute_c(req_b_inline.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(
        resp_b_inline.fallback_reason.is_empty(),
        "tenant-b inline ExecuteC unexpected fallback: {}",
        resp_b_inline.fallback_reason
    );
    assert!(
        !resp_b_inline.cache_hit,
        "tenant-b must NOT hit tenant-a's private c_action_cache"
    );
    let res_b = resp_b_inline.result.expect("tenant-b CObjectResult");
    assert_eq!(res_b.exit_code, 0);
    let inline_b = resp_b_inline
        .inline_object
        .expect("tenant-b Mach-O object should be returned inline");
    let (_, obj_bytes_b) = decode_inline_blob(inline_b, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
    assert_macho_arm64_object_no_leaks(&obj_bytes_b);

    let tenant_b_usage = coord
        .state
        .usage
        .snapshot_all_totals()
        .get("tenant-b")
        .cloned()
        .unwrap_or_default();
    assert_eq!(tenant_b_usage.jobs_executed, 1);
    assert_eq!(tenant_b_usage.c_ac_hits, 0);
    assert_eq!(tenant_b_usage.c_ac_misses, 1);

    // Subsequent identical ExecuteC by tenant-b hits tenant-b's own private c_action_cache.
    let resp_b_hit = tenant_b_exec
        .execute_c(req_b_inline)
        .await
        .unwrap()
        .into_inner();
    assert!(resp_b_hit.cache_hit);

    worker.shutdown().await;
    coord.shutdown().await;
}
