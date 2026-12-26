#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::{CGROUP_CPU_MODE_REQUIRED, Config, SANDBOX_MODE_LINUX_NS, WorkerConfig};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    ActionResult, DownloadBlobRequest, ExecuteEvent, ExecuteRequest, GetClusterStatusRequest,
    InputFile, InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, ToolchainInfo,
    WorkerSummary, execute_event,
};
use shardc::stub::{STUB_FILE_LEN, read_stub_file};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::cgroup::CgroupCpuController;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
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
    "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING",
    "SHARDC_COORDINATOR_MAX_CACHED_BINARY_BYTES",
    "SHARDC_COORDINATOR_MULTI_TENANT",
    "SHARDC_COORDINATOR_AUTH_DB",
    "SHARDC_COORDINATOR_ALLOW_DIRECT_FETCH_IN_MULTI_TENANT",
    "SHARDC_COORDINATOR_REQUIRE_SANDBOXED_WORKERS",
    "SHARDC_COORDINATOR_MAX_CPU_SLOTS_PER_JOB",
    "SHARDC_CLIENT_CACHE_LINKED_BINARIES",
    "SHARDC_CLIENT_CACHE_C_COMPILES",
    "SHARDC_CLIENT_DIRECT_FETCH",
    "SHARDC_CLIENT_AUTO_ENV_DISCOVERY",
    "SHARDC_TRACE_FILE",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORKER_TENANT_POOL",
    "SHARDC_WORKER_CAS_LISTEN",
    "SHARDC_WORKER_CAS_ADVERTISE",
    "SHARDC_WORKER_SANDBOX_MODE",
    "SHARDC_WORKER_BWRAP_PATH",
    "SHARDC_WORKER_CGROUP_CPU_MODE",
    "SHARDC_WORKER_CGROUP_ROOT",
    "SHARDC_WORKER_MAX_JOB_FSIZE_BYTES",
    "SHARDC_WORKER_JOB_MEMORY_BASE_BYTES",
    "SHARDC_WORKER_JOB_MEMORY_PER_SLOT_BYTES",
    "SHARDC_WORKER_MAX_JOB_MEMORY_BYTES",
    "SHARDC_WORKER_BITCODE_JOB_MEMORY_BYTES",
    "SHARDC_WORKER_JOBS_MEMORY_MAX_FRACTION",
    "SHARDC_WORKER_JOB_PIDS_BASE",
    "SHARDC_WORKER_JOB_PIDS_PER_SLOT",
    "SHARDC_WORKER_MAX_JOB_PIDS",
    "SHARDC_WORKER_BITCODE_JOB_PIDS",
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
    "MAKEFLAGS",
    "CARGO_MAKEFLAGS",
    "MFLAGS",
    "CARGO_MANIFEST_DIR",
    "OUT_DIR",
];

fn require_bwrap_or_skip(test_name: &str) -> Option<PathBuf> {
    match probe_bwrap_sandbox(None) {
        Ok(bwrap_bin) => {
            eprintln!("[{test_name}] bwrap probe succeeded: {}", bwrap_bin.display());
            Some(bwrap_bin)
        }
        Err(err) => {
            eprintln!("SKIPPING {test_name}: bwrap sandbox probe unavailable: {err:#}");
            None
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

fn assert_is_elf64_executable_0755(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("stat {} failed: {e}", path.display()));
    assert!(
        meta.len() > STUB_FILE_LEN as u64,
        "expected real non-stub executable (> {STUB_FILE_LEN} bytes) at {}, got {} bytes",
        path.display(),
        meta.len()
    );
    assert!(
        read_stub_file(path)
            .unwrap_or_else(|e| panic!("read_stub_file({}) failed: {e}", path.display()))
            .is_none(),
        "expected real non-stub bytes at {}",
        path.display()
    );
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o755,
        "expected 0o755 executable permissions at {}, got {mode:o}",
        path.display()
    );
    let mut f = fs::File::open(path)
        .unwrap_or_else(|e| panic!("open {} failed: {e}", path.display()));
    let mut header = [0u8; 5];
    f.read_exact(&mut header)
        .unwrap_or_else(|e| panic!("read ELF header from {} failed: {e}", path.display()));
    assert_eq!(
        &header[0..4],
        b"\x7fELF",
        "expected ELF magic at {}",
        path.display()
    );
    assert_eq!(
        header[4],
        2,
        "expected ELF64 (EI_CLASS=2) at {}",
        path.display()
    );
}

async fn run_binary_stdout(bin: &Path) -> String {
    let out = Command::new(bin)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", bin.display()));
    assert_output_ok(&out, &format!("run binary {}", bin.display()));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn upload_cas_bytes(cas: &mut CasServiceClient<CoordinatorChannel>, data: &[u8]) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    assert_eq!(resp.committed_bytes, data.len() as u64);
    digest
}

async fn download_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    digest: &str,
) -> Vec<u8> {
    let mut stream = cas
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await.unwrap() {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
        out.extend_from_slice(&raw);
    }
    out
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
    async fn start_https_multitenant_with_config(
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
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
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

    fn cas_client(channel: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_matching(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
        predicate: impl Fn(&WorkerSummary) -> bool,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && predicate(w)
            {
                return w.clone();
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

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    label: &str,
) -> AuthTokenSecret {
    coord
        .state
        .auth_store
        .as_ref()
        .unwrap()
        .create_token(CreateTokenParams {
            role,
            tenant_id: tenant_id.map(str::to_string),
            allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
            worker_id_prefix: None,
            quotas: None,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap()
        .plaintext_token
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
    _owned_dir: Option<WritableTempDir>,
    data_dir: PathBuf,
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
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        coord_url: &str,
        worker_id: &str,
        tls_ca_cert: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        tenant_pool: Option<String>,
        max_concurrent_jobs: u32,
        enable_cgu_sharding: bool,
        cgroup_cpu_mode: &str,
        driver_target_exe: Option<PathBuf>,
        configure_worker: impl FnOnce(&mut WorkerConfig),
    ) -> Self {
        let owned = WritableTempDir::new();
        let data_dir = owned.path().to_path_buf();
        let mut worker_cfg = Config {
            data_dir: Some(data_dir.clone()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = enable_cgu_sharding;
        worker_cfg.worker.auto_install_toolchains = false;
        worker_cfg.worker.tls_ca_cert = tls_ca_cert;
        worker_cfg.worker.auth_token_file = auth_token_file;
        worker_cfg.worker.tenant_pool = tenant_pool.unwrap_or_default();
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_LINUX_NS.to_string();
        worker_cfg.worker.cgroup_cpu_mode = cgroup_cpu_mode.to_string();
        configure_worker(&mut worker_cfg.worker);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(&worker_cfg, shutdown_rx, driver_target_exe)
                .await
        });

        Self {
            _owned_dir: Some(owned),
            data_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn shutdown(mut self) -> WritableTempDir {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("real worker task panicked")
                .expect("real worker exited with error");
        }
        self._owned_dir
            .take()
            .expect("RealWorkerHandle already shut down")
    }
}

struct TestDirectCgroupRoot {
    root: Option<PathBuf>,
}

impl TestDirectCgroupRoot {
    fn new(test_name: &str) -> Self {
        static TEST_CG_SEQ: AtomicU64 = AtomicU64::new(1);
        let controller = CgroupCpuController::probe(CGROUP_CPU_MODE_REQUIRED, None)
            .expect("CgroupCpuController::probe(required, None) must succeed");
        let root = match controller {
            CgroupCpuController::Direct { jobs_dir, .. } => {
                let seq = TEST_CG_SEQ.fetch_add(1, Ordering::Relaxed);
                let dir = jobs_dir.join(format!("e2e-{test_name}-{}-{seq}", std::process::id()));
                fs::create_dir(&dir).unwrap_or_else(|e| {
                    panic!(
                        "failed to create isolated cgroup root {}: {e}",
                        dir.display()
                    )
                });
                Some(dir)
            }
            CgroupCpuController::SystemdUserScope { .. } => None,
            CgroupCpuController::Disabled => {
                panic!("CgroupCpuController::probe(required, None) returned Disabled")
            }
        };
        Self { root }
    }

    fn root_opt(&self) -> Option<&Path> {
        self.root.as_deref()
    }
}

impl Drop for TestDirectCgroupRoot {
    fn drop(&mut self) {
        let Some(root) = self.root.take() else {
            return;
        };
        let jobs = root.join("jobs");
        for _ in 0..20 {
            if !jobs.exists() || fs::remove_dir(&jobs).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..20 {
            if !root.exists() || fs::remove_dir(&root).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

async fn assert_no_leftover_job_cgroups(test_cgroup_root: Option<&Path>) {
    let Some(root) = test_cgroup_root else {
        return;
    };
    let jobs_dir = root.join("jobs");
    if !jobs_dir.exists() {
        return;
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let leftover: Vec<PathBuf> = fs::read_dir(&jobs_dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", jobs_dir.display()))
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let path = entry.path();
                let name = path.file_name()?.to_str()?;
                (path.is_dir() && name.starts_with("job-")).then_some(path)
            })
            .collect();
        if leftover.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected zero leftover job-* cgroup dirs in {}, found {leftover:?}",
            jobs_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn assert_worker_data_dir_clean(worker_data_dir: &Path) {
    assert!(
        worker_data_dir.exists(),
        "expected worker_data_dir {} to exist after shutdown",
        worker_data_dir.display()
    );
    let work_dir = worker_data_dir.join("worker").join("work");
    assert!(
        work_dir.exists(),
        "expected work_dir {} to exist after shutdown",
        work_dir.display()
    );
    for entry in fs::read_dir(&work_dir).unwrap() {
        let path = entry.expect("read_dir work_dir entry").path();
        if path.file_name().and_then(|n| n.to_str()) == Some(".upload-staging") {
            assert!(
                path.is_dir(),
                "expected .upload-staging to be a directory at {}",
                path.display()
            );
            let staged: Vec<_> = fs::read_dir(&path)
                .unwrap()
                .map(|e| e.expect("read_dir .upload-staging entry").path())
                .collect();
            assert!(
                staged.is_empty(),
                "expected zero staged files in {}, found {staged:?}",
                path.display()
            );
        } else {
            panic!(
                "expected zero leftover job sandbox dirs in {}, found {}",
                work_dir.display(),
                path.display()
            );
        }
    }
    let jobserver_dir = worker_data_dir.join("worker").join("jobserver");
    if jobserver_dir.exists() {
        let leftover_jobserver: Vec<_> = fs::read_dir(&jobserver_dir)
            .unwrap()
            .map(|e| e.expect("read_dir jobserver_dir entry").path())
            .collect();
        assert!(
            leftover_jobserver.is_empty(),
            "expected zero leftover jobserver FIFOs in {}, found {leftover_jobserver:?}",
            jobserver_dir.display()
        );
    }
    for entry in WalkDir::new(worker_data_dir).follow_links(false) {
        let entry = entry.unwrap_or_else(|e| {
            panic!(
                "WalkDir error in {}: {e}",
                worker_data_dir.display()
            )
        });
        assert_ne!(
            entry.file_name().to_str(),
            Some("jobserver.fifo"),
            "found leftover jobserver.fifo at {}",
            entry.path().display()
        );
        assert!(
            !entry.file_type().is_fifo(),
            "found leftover FIFO at {}",
            entry.path().display()
        );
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
        let default_ok = Command::new("rustup")
            .args(["which", "cargo"])
            .output()
            .await
            .is_ok_and(|out| out.status.success())
            && Command::new("rustup")
                .args(["which", "rustc"])
                .output()
                .await
                .is_ok_and(|out| out.status.success());
        if default_ok {
            return Self::new(None);
        }
        let pin_stable = Command::new("rustup")
            .args(["which", "--toolchain", "stable", "rustc"])
            .output()
            .await
            .is_ok_and(|out| out.status.success())
            && Command::new("rustup")
                .args(["which", "--toolchain", "stable", "cargo"])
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

    async fn active_rustc_commit(&self) -> String {
        let mut cmd_vv = Command::new("rustc");
        cmd_vv.arg("-vV");
        if let Some(ref hint) = self.toolchain_hint {
            cmd_vv.env("RUSTUP_TOOLCHAIN", hint);
        } else {
            cmd_vv.env_remove("RUSTUP_TOOLCHAIN");
        }
        let vv_out = cmd_vv.output().await.expect("rustc -vV failed");
        assert_output_ok(&vv_out, "rustc -vV");
        let vv_str = String::from_utf8_lossy(&vv_out.stdout);
        vv_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == "commit-hash").then(|| v.trim().to_string())
            })
            .expect("commit-hash missing in rustc -vV")
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_COLOCATED_WORKER", "1")
            .env("SHARDC_THIN_TARGET", "1")
            .env("SHARDC_HEDGE_DELAY_MS", "0")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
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

async fn recv_execute_terminal_event(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(terminal) => return terminal,
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
    extra_args: Vec<String>,
    extra_inputs: Vec<InputFile>,
) -> ExecuteRequest {
    let mut normalized_args = vec![
        "--crate-name".to_string(),
        crate_name.to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
    ];
    normalized_args.extend(extra_args);
    normalized_args.extend([
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/lib.rs".to_string(),
    ]);

    let mut input_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: src_digest,
        symlink_target: String::new(),
    }];
    input_manifest.extend(extra_inputs);

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple.clone(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args,
        normalized_env: Vec::new(),
        input_manifest,
        no_cache: true,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

fn compile_proc_macro_so(
    rustc_bin: &Path,
    dir: &Path,
    crate_name: &str,
    source: &str,
) -> Vec<u8> {
    let rs_path = dir.join(format!("{crate_name}.rs"));
    let so_path = dir.join(format!("lib{crate_name}.so"));
    fs::write(&rs_path, source).unwrap();
    let out = std::process::Command::new(rustc_bin)
        .args([
            "--crate-name",
            crate_name,
            "--crate-type",
            "proc-macro",
            "--edition",
            "2021",
        ])
        .arg(&rs_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke rustc for {crate_name}: {e}"));
    assert_output_ok(&out, &format!("compile proc-macro {crate_name}"));
    fs::read(&so_path).unwrap()
}

fn multi_module_functions_src(mod_prefix: &str, fn_name: &str) -> String {
    format!(
        r#"
mod {mod_prefix}1 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(3).wrapping_add(10)
    }}
}}
mod {mod_prefix}2 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(5).wrapping_add(20)
    }}
}}
mod {mod_prefix}3 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(7).wrapping_add(30)
    }}
}}
mod {mod_prefix}4 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(11).wrapping_add(40)
    }}
}}
mod {mod_prefix}5 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(13).wrapping_add(50)
    }}
}}
mod {mod_prefix}6 {{
    #[inline(never)]
    pub fn f(x: u64) -> u64 {{
        x.wrapping_mul(17).wrapping_add(60)
    }}
}}

#[inline(never)]
pub fn {fn_name}(x: u64) -> u64 {{
    {mod_prefix}1::f(x)
        .wrapping_add({mod_prefix}2::f(x))
        .wrapping_add({mod_prefix}3::f(x))
        .wrapping_add({mod_prefix}4::f(x))
        .wrapping_add({mod_prefix}5::f(x))
        .wrapping_add({mod_prefix}6::f(x))
}}
"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_proc_macro_returns_clean_diagnostic_and_worker_stays_healthy() {
    let Some(_bwrap) =
        require_bwrap_or_skip("oom_proc_macro_returns_clean_diagnostic_and_worker_stays_healthy")
    else {
        return;
    };

    let test_cg = TestDirectCgroupRoot::new("oom_pm");

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "oom-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        "oom-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        "oom-acme",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_id = "w-oom-proc-macro";
    let test_cg_root = test_cg.root_opt().map(Path::to_path_buf);
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        4,
        false,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
        move |w| {
            w.max_job_memory_bytes = 256 * 1024 * 1024;
            w.job_memory_base_bytes = 256 * 1024 * 1024;
            w.job_memory_per_slot_bytes = 0;
            w.cgroup_root = test_cg_root;
        },
    );
    let worker_data_dir = worker.data_dir.clone();

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let worker_summary = coord
        .wait_for_worker_matching(&mut admin_exec, worker_id, |w| {
            w.supports_tree_bundles && !w.toolchains.is_empty()
        })
        .await;

    let local_tcs = discover_toolchains();
    let dt = local_tcs
        .iter()
        .find(|d| {
            worker_summary
                .toolchains
                .iter()
                .any(|wt| wt.commit_hash == d.info.commit_hash && wt.host_triple == d.info.host_triple)
        })
        .expect("matching local DiscoveredToolchain for worker");

    let oom_pm_src = r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn blow_up(_item: TokenStream) -> TokenStream {
    let mut v = vec![0u8; 400 * 1024 * 1024];
    for b in v.iter_mut().step_by(4096) {
        *b = 1;
    }
    std::hint::black_box(&v);
    "pub fn unreachable_after_oom() -> u32 { 0 }".parse().unwrap()
}
"#;
    let oom_pm_bytes = compile_proc_macro_so(&dt.rustc_bin, sec_dir.path(), "oom_macro", oom_pm_src);

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    let oom_pm_digest = upload_cas_bytes(&mut tenant_cas, &oom_pm_bytes).await;
    let consumer_src = b"oom_macro::blow_up!();\npub fn consumer() -> u32 { 1 }\n";
    let consumer_digest = upload_cas_bytes(&mut tenant_cas, consumer_src).await;

    let oom_req = make_rlib_execute_request(
        &dt.info,
        "oom_consumer",
        consumer_digest,
        vec![
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            "oom_macro=/__shardc__/deps/liboom_macro.so".to_string(),
        ],
        vec![InputFile {
            canonical_path: "deps/liboom_macro.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: oom_pm_digest,
            symlink_target: String::new(),
        }],
    );

    let mut oom_stream = tenant_exec.execute(oom_req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut oom_stream, Duration::from_secs(60)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code, stderr, ..
        }) => {
            assert_eq!(
                exit_code,
                137,
                "expected OOM exit_code 137, stderr={}",
                String::from_utf8_lossy(&stderr)
            );
            let stderr_str = String::from_utf8_lossy(&stderr);
            assert!(
                stderr_str.contains("shardc: compilation exceeded worker memory limit (256 MiB)"),
                "expected clean OOM diagnostic in stderr, got: {stderr_str}"
            );
        }
        other => panic!("expected Completed(137) for OOM proc-macro job, got {other:?}"),
    }

    // Worker must stay connected and healthy for subsequent normal compiles.
    let ok_src = b"pub fn ok() -> u32 { 42 }\n";
    let ok_digest = upload_cas_bytes(&mut tenant_cas, ok_src).await;
    let ok_req = make_rlib_execute_request(&dt.info, "ok_after_oom", ok_digest, Vec::new(), Vec::new());
    let mut ok_stream = tenant_exec.execute(ok_req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut ok_stream, Duration::from_secs(30)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code,
            stderr,
            outputs,
            ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "healthy compile after OOM failed: {}",
                String::from_utf8_lossy(&stderr)
            );
            let rlib = outputs
                .iter()
                .find(|o| o.rel_path.ends_with(".rlib"))
                .unwrap_or_else(|| panic!("missing .rlib output after OOM: {outputs:?}"));
            let bytes = download_cas_bytes(&mut tenant_cas, &rlib.digest).await;
            assert!(!bytes.is_empty(), "expected non-empty .rlib output");
        }
        other => panic!("expected Completed(0) for healthy crate after OOM, got {other:?}"),
    }

    let _worker_dir = worker.shutdown().await;
    coord.shutdown().await;

    assert_worker_data_dir_clean(&worker_data_dir);
    assert_no_leftover_job_cgroups(test_cg.root_opt()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fork_bomb_proc_macro_is_contained_by_pids_max_and_worker_stays_healthy() {
    let Some(_bwrap) = require_bwrap_or_skip(
        "fork_bomb_proc_macro_is_contained_by_pids_max_and_worker_stays_healthy",
    ) else {
        return;
    };

    let test_cg = TestDirectCgroupRoot::new("fork_pm");

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "pids-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        "pids-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        "pids-acme",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_id = "w-fork-proc-macro";
    let test_cg_root = test_cg.root_opt().map(Path::to_path_buf);
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        2,
        false,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
        move |w| {
            w.job_pids_base = 24;
            w.job_pids_per_slot = 8;
            w.max_job_pids = 32;
            w.cgroup_root = test_cg_root;
        },
    );
    let worker_data_dir = worker.data_dir.clone();

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let worker_summary = coord
        .wait_for_worker_matching(&mut admin_exec, worker_id, |w| {
            w.supports_tree_bundles && !w.toolchains.is_empty()
        })
        .await;

    let local_tcs = discover_toolchains();
    let dt = local_tcs
        .iter()
        .find(|d| {
            worker_summary
                .toolchains
                .iter()
                .any(|wt| wt.commit_hash == d.info.commit_hash && wt.host_triple == d.info.host_triple)
        })
        .expect("matching local DiscoveredToolchain for worker");

    let fork_pm_src = r#"extern crate proc_macro;
use std::sync::{Arc, Condvar, Mutex};
use proc_macro::TokenStream;

#[proc_macro]
pub fn fork_bomb(_item: TokenStream) -> TokenStream {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut handles = Vec::new();
    let mut spawned = 0usize;
    let mut failed = 0usize;
    for _ in 0..80 {
        let g = Arc::clone(&gate);
        match std::thread::Builder::new().spawn(move || {
            let (lock, cvar) = &*g;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = cvar.wait(done).unwrap();
            }
        }) {
            Ok(h) => {
                spawned += 1;
                handles.push(h);
            }
            Err(_) => {
                failed += 1;
            }
        }
    }
    {
        let (lock, cvar) = &*gate;
        let mut done = lock.lock().unwrap();
        *done = true;
        cvar.notify_all();
    }
    for h in handles {
        let _ = h.join();
    }
    format!("compile_error!(\"PIDS_LIMITED: spawned={spawned} failed={failed}\");")
        .parse()
        .unwrap()
}
"#;
    let fork_pm_bytes = compile_proc_macro_so(&dt.rustc_bin, sec_dir.path(), "fork_macro", fork_pm_src);

    let tenant_ch = coord.connect_channel_with_secret(&tenant_secret).await;
    let mut tenant_cas = TestCoordinator::cas_client(tenant_ch.clone());
    let mut tenant_exec = TestCoordinator::exec_client(tenant_ch);

    let fork_pm_digest = upload_cas_bytes(&mut tenant_cas, &fork_pm_bytes).await;
    let consumer_src = b"fork_macro::fork_bomb!();\npub fn consumer() -> u32 { 1 }\n";
    let consumer_digest = upload_cas_bytes(&mut tenant_cas, consumer_src).await;

    let fork_req = make_rlib_execute_request(
        &dt.info,
        "fork_consumer",
        consumer_digest,
        vec![
            "-C".to_string(),
            "codegen-units=1".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            "fork_macro=/__shardc__/deps/libfork_macro.so".to_string(),
        ],
        vec![InputFile {
            canonical_path: "deps/libfork_macro.so".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: fork_pm_digest,
            symlink_target: String::new(),
        }],
    );

    let mut fork_stream = tenant_exec.execute(fork_req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut fork_stream, Duration::from_secs(60)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code, stderr, ..
        }) => {
            assert_ne!(exit_code, 0, "expected non-zero exit_code from compile_error!");
            let stderr_str = String::from_utf8_lossy(&stderr);
            let marker = stderr_str
                .find("PIDS_LIMITED:")
                .unwrap_or_else(|| panic!("expected PIDS_LIMITED: marker in stderr, got:\n{stderr_str}"));
            let tail = &stderr_str[marker..];
            let failed_val: usize = tail
                .split("failed=")
                .nth(1)
                .and_then(|s| {
                    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
                    digits.parse().ok()
                })
                .unwrap_or_else(|| panic!("failed to parse failed=<n> from {tail:?}"));
            assert!(
                failed_val > 0,
                "expected pids.max to reject thread spawns (failed > 0), got stderr:\n{stderr_str}"
            );
        }
        other => panic!("expected Completed for pids-limited proc-macro job, got {other:?}"),
    }

    // Worker must stay connected and compile a normal crate cleanly.
    let ok_src = b"pub fn ok_after_pids() -> u32 { 7 }\n";
    let ok_digest = upload_cas_bytes(&mut tenant_cas, ok_src).await;
    let ok_req = make_rlib_execute_request(
        &dt.info,
        "ok_after_pids",
        ok_digest,
        vec!["-C".to_string(), "codegen-units=1".to_string()],
        Vec::new(),
    );
    let mut ok_stream = tenant_exec.execute(ok_req).await.unwrap().into_inner();
    match recv_execute_terminal_event(&mut ok_stream, Duration::from_secs(30)).await {
        execute_event::Event::Completed(ActionResult {
            exit_code, stderr, ..
        }) => {
            assert_eq!(
                exit_code,
                0,
                "healthy compile after fork bomb failed: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        other => panic!("expected Completed(0) for healthy crate after fork bomb, got {other:?}"),
    }

    let _worker_dir = worker.shutdown().await;
    coord.shutdown().await;

    assert_worker_data_dir_clean(&worker_data_dir);
    assert_no_leftover_job_cgroups(test_cg.root_opt()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_parent_jobs_memory_shield_and_healthy_build_with_zero_leaks() {
    let Some(_bwrap) = require_bwrap_or_skip(
        "direct_parent_jobs_memory_shield_and_healthy_build_with_zero_leaks",
    ) else {
        return;
    };

    let test_cg = TestDirectCgroupRoot::new("shield_build");

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;

    let admin_secret = create_token(&coord, AuthRole::Admin, None, &[], "shield-admin");
    let worker_secret = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        "shield-worker",
    );
    let tenant_secret = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        "shield-acme",
    );
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );
    let tenant_token_file = write_auth_token_file(
        &sec_dir.path().join("tenant.token"),
        tenant_secret.as_str(),
    );

    let env = ClientTestEnv::new_with_stable_fallback().await;
    let active_commit = env.active_rustc_commit().await;

    let worker_id = "w-shield-build";
    let test_cg_root = test_cg.root_opt().map(Path::to_path_buf);
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem.clone()),
        Some(worker_token_file),
        Some("default".to_string()),
        4,
        false,
        CGROUP_CPU_MODE_REQUIRED,
        Some(PathBuf::from(SHARDC_BIN)),
        move |w| {
            w.jobs_memory_max_fraction = 0.85;
            w.cgroup_root = test_cg_root;
        },
    );
    let worker_data_dir = worker.data_dir.clone();

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    coord
        .wait_for_worker_matching(&mut admin_exec, worker_id, |w| {
            w.supports_tree_bundles
                && w.toolchains.iter().any(|tc| {
                    tc.commit_hash == active_commit && tc.supports_sysroot_lld_linking
                })
        })
        .await;

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[package]\nname = \"shield_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.path().join("src/main.rs"),
        &format!(
            "{}\nfn main() {{\n    println!(\"shield-build:{{}}\", sum_modules(2));\n}}\n",
            multi_module_functions_src("m", "sum_modules")
        ),
    );

    let cfg_path = sec_dir.path().join("shardc-client.toml");
    write_file(
        &cfg_path,
        &format!(
            "[client]\ncoordinator_url = \"{}\"\ntls_ca_cert = \"{}\"\nauth_token_file = \"{}\"\nthin_target = true\n",
            coord.coord_url,
            ca_pem.display(),
            tenant_token_file.display(),
        ),
    );

    let target_dir = ws.path().join("target");
    let trace_file = ws.path().join("trace.jsonl");
    let mut cmd = env.shardc_command(
        ws.path(),
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--thin-target",
            "cargo",
            "build",
        ],
    );
    cmd.env("CARGO_TARGET_DIR", &target_dir)
        .env("SHARDC_TRACE_FILE", &trace_file)
        .env("RUSTFLAGS", "-C codegen-units=4")
        .env("SHARDC_CLIENT_CACHE_C_COMPILES", "0");
    let out = cmd.output().await.unwrap();
    assert_output_ok(&out, "shield_bin ClientVirtualSysroot build");

    let recs = parse_trace_jsonl(&trace_file);
    let bin_rec = recs
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("shield_bin") && !r.is_build_script)
        .unwrap_or_else(|| panic!("missing TraceRecord for shield_bin in {recs:?}"));
    assert_eq!(bin_rec.exit_code, 0);
    assert!(
        bin_rec.fallback_reason.is_none(),
        "unexpected fallback_reason for shield_bin: {bin_rec:?}"
    );
    assert_eq!(
        bin_rec.link_mode.as_deref(),
        Some("client_virtual_sysroot"),
        "expected ClientVirtualSysroot for shield_bin, got {bin_rec:?}"
    );

    let built_bin = target_dir.join("debug/shield_bin");
    assert_is_elf64_executable_0755(&built_bin);
    assert_eq!(
        run_binary_stdout(&built_bin).await,
        "shield-build:322\n"
    );

    if let Some(root) = test_cg.root_opt() {
        let jobs_mem_max_path = root.join("jobs").join("memory.max");
        let raw = fs::read_to_string(&jobs_mem_max_path).unwrap_or_else(|e| {
            panic!(
                "failed to read parent jobs memory shield {}: {e}",
                jobs_mem_max_path.display()
            )
        });
        let trimmed = raw.trim();
        assert_ne!(
            trimmed, "max",
            "expected finite parent jobs/memory.max in {}, got \"max\"",
            jobs_mem_max_path.display()
        );
        let parsed: u64 = trimmed.parse().unwrap_or_else(|e| {
            panic!(
                "expected u64 in {}, got {trimmed:?}: {e}",
                jobs_mem_max_path.display()
            )
        });
        assert!(
            parsed > 0,
            "expected positive parent jobs/memory.max in {}, got {parsed}",
            jobs_mem_max_path.display()
        );
    }

    assert_eq!(coord.state.metrics_snapshot().active_jobs, 0);
    assert_eq!(coord.state.tenant_active_job_count("acme"), 0);

    env.shutdown_daemon().await;
    let _worker_dir = worker.shutdown().await;
    coord.shutdown().await;

    assert_worker_data_dir_clean(&worker_data_dir);
    assert_no_leftover_job_cgroups(test_cg.root_opt()).await;
}
