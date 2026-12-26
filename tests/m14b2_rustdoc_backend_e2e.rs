#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{decode_inline_blob, decompress_chunk, encode_blob_chunks};
use shardc::client::daemon::ClusterCapabilities;
use shardc::client::sysroot::build_client_base_sysroot;
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::doctest::{
    DOCTEST_MANIFEST_FILENAME, DoctestExecutableEntry, DoctestManifest,
    UNMERGED_SHOULD_PANIC_FALLBACK_REASON,
};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, DownloadBlobRequest, DriverKind, EnvVar, ExecuteEvent, ExecuteRequest,
    ExecuteShardsRequest, GetClusterStatusRequest, GlibcVersion, InlineBlob, InputFile, InputKind,
    JobCompleted, LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile,
    PROTOCOL_VERSION, RustdocMergeMode, ToolchainInfo, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use walkdir::WalkDir;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");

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
            "/CN=shardc-m14b2-test-ca",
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

    fn cas_client(ch: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
        CasServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client(ch: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(ch)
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

fn parse_rustc_major_minor(rustc_release: &str) -> Option<(u32, u32)> {
    let core = rustc_release.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor))
}

fn find_rustdoc_toolchain() -> DiscoveredToolchain {
    let candidates: Vec<DiscoveredToolchain> = discover_toolchains()
        .into_iter()
        .filter(|tc| {
            tc.info.rustdoc_supported
                && tc.rustdoc_bin.as_ref().is_some_and(|p| p.is_file())
                && tc.info.supports_sysroot_lld_linking
        })
        .collect();
    assert!(
        !candidates.is_empty(),
        "expected a local toolchain with rustdoc and sysroot-lld support on big-server-vm"
    );
    // Prefer a non-nightly toolchain >= 1.95 so Edition 2024 merged doctests and
    // RustdocMergeForceMerged (+ RUSTC_BOOTSTRAP=1) are both exercised directly.
    candidates
        .iter()
        .find(|tc| {
            !tc.info.rustc_release.contains("-nightly")
                && parse_rustc_major_minor(&tc.info.rustc_release)
                    .is_some_and(|v| v >= (1, 95))
        })
        .or_else(|| {
            candidates.iter().find(|tc| {
                parse_rustc_major_minor(&tc.info.rustc_release).is_some_and(|v| v >= (1, 88))
            })
        })
        .cloned()
        .unwrap_or_else(|| candidates.into_iter().next().unwrap())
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

async fn upload_cas_bytes(cas: &mut CasServiceClient<CoordinatorChannel>, data: &[u8]) -> String {
    let digest = blake3::hash(data).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, data).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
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
        .expect("cas.download_blob failed")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = stream.message().await.unwrap() {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize)
            .expect("decompress chunk failed");
        out.extend_from_slice(&raw);
    }
    assert_eq!(blake3::hash(&out).to_hex().as_str(), digest);
    out
}

async fn fetch_output_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    inline_blobs: &[InlineBlob],
    output: &OutputFile,
) -> Vec<u8> {
    if let Some(blob) = inline_blobs.iter().find(|b| b.digest == output.digest) {
        let (digest, raw) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_FILE_BYTES)
            .expect("decoding inline output blob failed");
        assert_eq!(digest, output.digest);
        return raw;
    }
    download_cas_bytes(cas, &output.digest).await
}

struct ExecuteStreamOutcome {
    accepted_count: usize,
    terminal: execute_event::Event,
    inline_blobs: Vec<InlineBlob>,
    remote_duration_ms: u64,
}

async fn run_execute(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    req: ExecuteRequest,
    timeout: Duration,
) -> ExecuteStreamOutcome {
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut accepted_count = 0usize;
    loop {
        let ev: ExecuteEvent = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => {
                accepted_count += 1;
            }
            Some(execute_event::Event::PipelinedMetadata(_)) => {}
            Some(other) => {
                return ExecuteStreamOutcome {
                    accepted_count,
                    terminal: other,
                    inline_blobs: ev.inline_blobs,
                    remote_duration_ms: ev.remote_duration_ms,
                };
            }
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

fn unwrap_completed(outcome: ExecuteStreamOutcome) -> (ActionResult, Vec<InlineBlob>, usize, u64) {
    let accepted_count = outcome.accepted_count;
    let inline_blobs = outcome.inline_blobs;
    let remote_duration_ms = outcome.remote_duration_ms;
    match outcome.terminal {
        execute_event::Event::Completed(res) => {
            (res, inline_blobs, accepted_count, remote_duration_ms)
        }
        other => panic!("expected Completed event, got {other:?}"),
    }
}

async fn compile_rlib_and_upload(
    tc: &DiscoveredToolchain,
    cas: &mut CasServiceClient<CoordinatorChannel>,
    dir: &Path,
    edition: &str,
    crate_name: &str,
    src_bytes: &[u8],
) -> (String, String) {
    let src_digest = upload_cas_bytes(cas, src_bytes).await;
    let src_path = dir.join(format!("{crate_name}.rs"));
    let rlib_path = dir.join(format!("lib{crate_name}.rlib"));
    fs::write(&src_path, src_bytes).unwrap();
    let out = Command::new(&tc.rustc_bin)
        .arg("--edition")
        .arg(edition)
        .arg("--crate-name")
        .arg(crate_name)
        .arg("--crate-type")
        .arg("lib")
        .arg("--emit=metadata,link")
        .arg("-o")
        .arg(&rlib_path)
        .arg(&src_path)
        .output()
        .await
        .expect("failed running local rustc to build rlib for doctest");
    assert!(
        out.status.success(),
        "local rustc failed building lib{crate_name}.rlib:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let rlib_bytes = fs::read(&rlib_path).unwrap();
    let rlib_digest = upload_cas_bytes(cas, &rlib_bytes).await;
    (src_digest, rlib_digest)
}

#[allow(clippy::too_many_arguments)]
fn build_rustdoc_execute_request(
    tc: &DiscoveredToolchain,
    edition: &str,
    crate_name: &str,
    src_digest: &str,
    rlib_digest: &str,
    link_mode: LinkMode,
    sysroot_bundle_digest: Option<&str>,
    merge_mode: RustdocMergeMode,
) -> ExecuteRequest {
    let rlib_name = format!("lib{crate_name}.rlib");
    let mut input_manifest = vec![
        InputFile {
            canonical_path: "src/src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest.to_string(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: format!("deps/{rlib_name}"),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: rlib_digest.to_string(),
            symlink_target: String::new(),
        },
    ];
    let (client_glibc, max_worker_glibc) = match link_mode {
        LinkMode::ClientVirtualSysroot => {
            let sysroot_digest = sysroot_bundle_digest
                .expect("ClientVirtualSysroot request requires sysroot_bundle_digest");
            input_manifest.push(InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: sysroot_digest.to_string(),
                symlink_target: String::new(),
            });
            (detect_glibc_version(), None)
        }
        LinkMode::WorkerNativeLibc => {
            let glibc = detect_glibc_version()
                .expect("expected detect_glibc_version() to succeed on Linux gnu");
            (Some(glibc), Some(glibc))
        }
        LinkMode::None | LinkMode::SelfContained => (None, None),
    };

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.info.rustc_release.clone(),
        rustc_commit_hash: tc.info.commit_hash.clone(),
        rustc_commit_date: tc.info.commit_date.clone(),
        host_triple: tc.info.host_triple.clone(),
        target_triple: tc.info.host_triple.clone(),
        llvm_version: tc.info.llvm_version.clone(),
        normalized_args: vec![
            "--edition".to_string(),
            edition.to_string(),
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--test".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            format!("{crate_name}=/__shardc__/deps/{rlib_name}"),
            "--".to_string(),
            "src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest,
        no_cache: false,
        client_glibc,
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
        link_mode: link_mode as i32,
        min_worker_glibc: None,
        max_worker_glibc,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: DriverKind::RustdocTest as i32,
        rustdoc_merge_mode: merge_mode as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

async fn read_doctest_manifest(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    res: &ActionResult,
    inline_blobs: &[InlineBlob],
) -> DoctestManifest {
    let manifest_out = res
        .outputs
        .iter()
        .find(|o| o.rel_path == DOCTEST_MANIFEST_FILENAME)
        .unwrap_or_else(|| {
            panic!(
                "missing {DOCTEST_MANIFEST_FILENAME} in outputs: {:?}",
                res.outputs
            )
        });
    assert!(!manifest_out.is_executable);
    let raw = fetch_output_bytes(cas, inline_blobs, manifest_out).await;
    let manifest: DoctestManifest =
        serde_json::from_slice(&raw).expect("failed parsing DoctestManifest JSON");
    shardc::doctest::validate_doctest_manifest(&manifest)
        .expect("DoctestManifest failed validation");
    manifest
}

async fn run_downloaded_doctest_exe(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    res: &ActionResult,
    inline_blobs: &[InlineBlob],
    entry: &DoctestExecutableEntry,
    dir: &Path,
    filename: &str,
) -> std::process::Output {
    let out_file = res
        .outputs
        .iter()
        .find(|o| o.rel_path == entry.rel_path)
        .unwrap_or_else(|| {
            panic!(
                "missing output {:?} in {:?}",
                entry.rel_path, res.outputs
            )
        });
    assert!(
        out_file.is_executable,
        "doctest output {:?} must be executable",
        entry.rel_path
    );
    assert_eq!(out_file.digest, entry.digest);

    let bytes = fetch_output_bytes(cas, inline_blobs, out_file).await;
    let exe_path = dir.join(filename);
    fs::write(&exe_path, &bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cmd = Command::new(&exe_path);
    if entry.is_merged {
        cmd.env("RUSTDOC_DOCTEST_BIN_PATH", &exe_path);
    } else {
        cmd.env_remove("RUSTDOC_DOCTEST_BIN_PATH");
    }
    cmd.output()
        .await
        .unwrap_or_else(|e| panic!("failed running downloaded doctest exe {}: {e}", exe_path.display()))
}

fn sample_rustdoc_test_toolchain(commit_hash: &str, rustdoc_supported: bool) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.99.1".to_string(),
        commit_hash: commit_hash.to_string(),
        commit_date: "2026-10-13".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "22.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: true,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

async fn connect_mock_worker(
    coord: &MultiTenantCoord,
    secret: &AuthTokenSecret,
    worker_id: &str,
    toolchain: ToolchainInfo,
    auto_install_toolchains: bool,
    speed_score: f64,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect(secret).await;
    let mut wrk = MultiTenantCoord::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![toolchain],
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            auto_install_toolchains,
            speed_score,
            rtt_ms: 1.0,
            supports_tree_bundles: true,
            supports_native_linking: true,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload: false,
            tenant_pool: "default".to_string(),
            sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            max_job_memory_bytes: 0,
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
            supports_dtlto_split_debuginfo: false,
        })),
    })
    .await
    .unwrap();
    let mut inbound = wrk
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let reg = inbound.message().await.unwrap().unwrap();
    assert!(matches!(
        reg.msg,
        Some(coordinator_to_worker::Msg::Registered(_))
    ));
    (tx, inbound)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14b2_e2e_rustdoc_ed2024_merged_no_run_compile_fail_zero_exe_and_action_cache() {
    let tc = find_rustdoc_toolchain();

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14b2-t1-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14b2-t1"),
        None,
        "m14b2-t1-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14b2-t1"),
        None,
        Some(TenantQuotas::pro()),
        "m14b2-t1-tenant",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14b2-t1",
        Some(ca_pem),
        Some(worker_secret),
    );

    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.toolchains.iter().any(|wt| {
                wt.commit_hash == tc.info.commit_hash
                    && wt.rustdoc_supported
                    && wt.supports_sysroot_lld_linking
            })
        },
        "worker with rustdoc_supported + supports_sysroot_lld_linking matching local toolchain",
    )
    .await;

    let tenant_ch = coord.connect(&tenant_secret).await;
    let mut tenant_cas = MultiTenantCoord::cas_client(tenant_ch.clone());
    let mut tenant_exec = MultiTenantCoord::exec_client(tenant_ch);

    let sysroot_bundle = build_client_base_sysroot(&tc.info.host_triple)
        .expect("build_client_base_sysroot must succeed");
    let uploaded_sysroot_digest = upload_cas_bytes(&mut tenant_cas, &sysroot_bundle.bytes).await;
    assert_eq!(uploaded_sysroot_digest, sysroot_bundle.digest);

    // 1. Edition 2024 mixed crate (runnable, bare should_panic, no_run, ignore, compile_fail)
    //    under ClientVirtualSysroot.
    let mixed_src = br#"
/// Runnable doctest:
/// ```
/// assert_eq!(ed2024_mixed::add(2, 3), 5);
/// ```
///
/// Bare should_panic doctest:
/// ```should_panic
/// panic!("kaboom");
/// ```
///
/// no_run doctest (must compile, never execute):
/// ```no_run
/// panic!("MUST NEVER RUN");
/// ```
///
/// ignore doctest:
/// ```ignore
/// compile_error!("ignored doctest");
/// ```
///
/// compile_fail doctest (checked by rustdoc on worker):
/// ```compile_fail
/// let x: u32 = "not_a_u32";
/// ```
pub fn add(a: u32, b: u32) -> u32 {
    a + b
}
"#;
    let (mixed_src_digest, mixed_rlib_digest) = compile_rlib_and_upload(
        &tc,
        &mut tenant_cas,
        tmp.path(),
        "2024",
        "ed2024_mixed",
        mixed_src,
    )
    .await;
    let mixed_vsys_req = build_rustdoc_execute_request(
        &tc,
        "2024",
        "ed2024_mixed",
        &mixed_src_digest,
        &mixed_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeDefault,
    );

    let jobs_before_1 = coord.total_jobs_executed();
    let hits_before_1 = coord.state.cache_hits();
    let (res1, blobs1, accepted1, _dur1) = unwrap_completed(
        run_execute(&mut tenant_exec, mixed_vsys_req.clone(), Duration::from_secs(60)).await,
    );
    assert_eq!(accepted1, 1, "cold ClientVirtualSysroot run must execute remotely");
    assert_eq!(coord.total_jobs_executed(), jobs_before_1 + 1);
    assert_eq!(coord.state.cache_hits(), hits_before_1);
    assert_eq!(
        res1.exit_code,
        0,
        "rustdoc --test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&res1.stdout),
        String::from_utf8_lossy(&res1.stderr),
    );
    let rustdoc_stdout_1 = String::from_utf8_lossy(&res1.stdout);
    assert!(
        rustdoc_stdout_1.contains("compile fail") && rustdoc_stdout_1.contains("ok"),
        "expected compile fail ... ok in rustdoc stdout, got:\n{rustdoc_stdout_1}"
    );
    assert!(
        !rustdoc_stdout_1.contains("MUST NEVER RUN"),
        "no_run doctest must never run on worker:\n{rustdoc_stdout_1}"
    );

    let manifest1 = read_doctest_manifest(&mut tenant_cas, &res1, &blobs1).await;
    assert_eq!(
        manifest1.executables.len(),
        1,
        "Edition 2024 mixed crate must consolidate into 1 merged runner: {manifest1:?}"
    );
    assert_eq!(manifest1.executables[0].rel_path, "doctests/0/rust_out");
    assert!(
        manifest1.executables[0].is_merged,
        "Edition 2024 runner must have is_merged == true"
    );

    let local_run_dir = tmp.path().join("local_runs");
    fs::create_dir_all(&local_run_dir).unwrap();
    let run1 = run_downloaded_doctest_exe(
        &mut tenant_cas,
        &res1,
        &blobs1,
        &manifest1.executables[0],
        &local_run_dir,
        "ed2024_merged_1",
    )
    .await;
    let run1_stdout = String::from_utf8_lossy(&run1.stdout);
    let run1_stderr = String::from_utf8_lossy(&run1.stderr);
    assert!(
        run1.status.success(),
        "merged doctest runner exited {:?}:\nstdout:\n{run1_stdout}\nstderr:\n{run1_stderr}",
        run1.status.code(),
    );
    assert!(
        run1_stdout.contains("0 failed"),
        "expected '0 failed' in merged runner stdout, got:\n{run1_stdout}"
    );
    assert!(
        run1_stdout.contains("should panic ... ok"),
        "expected '- should panic ... ok' in merged runner stdout, got:\n{run1_stdout}"
    );
    assert!(
        !run1_stdout.contains("MUST NEVER RUN") && !run1_stderr.contains("MUST NEVER RUN"),
        "no_run doctest must never execute locally:\nstdout:\n{run1_stdout}\nstderr:\n{run1_stderr}"
    );

    // 2. Re-submit exact same ClientVirtualSysroot request -> Action Cache hit!
    let hits_before_hit = coord.state.cache_hits();
    let jobs_before_hit = coord.total_jobs_executed();
    let (res2, blobs2, accepted2, remote_dur2) = unwrap_completed(
        run_execute(&mut tenant_exec, mixed_vsys_req, Duration::from_secs(30)).await,
    );
    assert_eq!(
        accepted2, 0,
        "Action Cache hit must NOT emit AcceptedJobId"
    );
    assert_eq!(remote_dur2, 0, "Action Cache hit must report remote_duration_ms == 0");
    assert_eq!(coord.state.cache_hits(), hits_before_hit + 1);
    assert_eq!(coord.total_jobs_executed(), jobs_before_hit);
    assert_eq!(res2.exit_code, 0);
    let manifest2 = read_doctest_manifest(&mut tenant_cas, &res2, &blobs2).await;
    assert_eq!(manifest2, manifest1);

    // 3. 0-executable crate (only ignore + compile_fail doctests under Edition 2021,
    //    and compile_fail-only under Edition 2024) -> still emits empty manifest.
    let zero_exe_src = br#"
/// ```ignore
/// compile_error!("ignored");
/// ```
///
/// ```compile_fail
/// let bad: usize = "oops";
/// ```
pub fn only_compile_fail() {}
"#;
    let (zero_exe_digest, zero_exe_rlib_digest) = compile_rlib_and_upload(
        &tc,
        &mut tenant_cas,
        tmp.path(),
        "2021",
        "zero_exe_ed2021",
        zero_exe_src,
    )
    .await;
    let zero_exe_req = build_rustdoc_execute_request(
        &tc,
        "2021",
        "zero_exe_ed2021",
        &zero_exe_digest,
        &zero_exe_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeDefault,
    );
    let (zero_res, zero_blobs, zero_accepted, _) = unwrap_completed(
        run_execute(&mut tenant_exec, zero_exe_req, Duration::from_secs(60)).await,
    );
    assert_eq!(zero_accepted, 1);
    assert_eq!(
        zero_res.exit_code,
        0,
        "0-exe rustdoc failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&zero_res.stdout),
        String::from_utf8_lossy(&zero_res.stderr),
    );
    let zero_manifest = read_doctest_manifest(&mut tenant_cas, &zero_res, &zero_blobs).await;
    assert!(
        zero_manifest.executables.is_empty(),
        "0-exe crate manifest must have empty executables: {zero_manifest:?}"
    );
    assert_eq!(
        zero_res.outputs.len(),
        1,
        "0-exe crate must emit only doctest-manifest.json: {:?}",
        zero_res.outputs
    );

    let zero_ed2024_src = br#"
/// ```compile_fail
/// let bad: usize = "oops";
/// ```
pub fn only_compile_fail_2024() {}
"#;
    let (zero_ed2024_digest, zero_ed2024_rlib_digest) = compile_rlib_and_upload(
        &tc,
        &mut tenant_cas,
        tmp.path(),
        "2024",
        "zero_exe_ed2024",
        zero_ed2024_src,
    )
    .await;
    let zero_ed2024_req = build_rustdoc_execute_request(
        &tc,
        "2024",
        "zero_exe_ed2024",
        &zero_ed2024_digest,
        &zero_ed2024_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeDefault,
    );
    let (zero24_res, zero24_blobs, zero24_accepted, _) = unwrap_completed(
        run_execute(&mut tenant_exec, zero_ed2024_req, Duration::from_secs(60)).await,
    );
    assert_eq!(zero24_accepted, 1);
    assert_eq!(zero24_res.exit_code, 0);
    let zero24_manifest = read_doctest_manifest(&mut tenant_cas, &zero24_res, &zero24_blobs).await;
    assert!(
        zero24_manifest.executables.is_empty(),
        "0-exe Edition 2024 crate manifest must have empty executables: {zero24_manifest:?}"
    );
    assert_eq!(zero24_res.outputs.len(), 1);

    // 4. WorkerNativeLibc AC bypass: submitting twice executes remotely BOTH times (0 AC hits).
    let native_req = build_rustdoc_execute_request(
        &tc,
        "2024",
        "ed2024_mixed",
        &mixed_src_digest,
        &mixed_rlib_digest,
        LinkMode::WorkerNativeLibc,
        None,
        RustdocMergeMode::RustdocMergeDefault,
    );
    let hits_before_native = coord.state.cache_hits();
    let jobs_before_native = coord.total_jobs_executed();

    let (nat_res_1, nat_blobs_1, nat_acc_1, _) = unwrap_completed(
        run_execute(&mut tenant_exec, native_req.clone(), Duration::from_secs(60)).await,
    );
    assert_eq!(nat_acc_1, 1);
    assert_eq!(nat_res_1.exit_code, 0);

    let (nat_res_2, nat_blobs_2, nat_acc_2, _) =
        unwrap_completed(run_execute(&mut tenant_exec, native_req, Duration::from_secs(60)).await);
    assert_eq!(
        nat_acc_2, 1,
        "second WorkerNativeLibc rustdoc run must bypass Action Cache and emit AcceptedJobId"
    );
    assert_eq!(nat_res_2.exit_code, 0);
    assert_eq!(coord.state.cache_hits(), hits_before_native);
    assert_eq!(coord.total_jobs_executed(), jobs_before_native + 2);

    let nat_manifest = read_doctest_manifest(&mut tenant_cas, &nat_res_2, &nat_blobs_2).await;
    assert_eq!(nat_manifest.executables.len(), 1);
    assert!(nat_manifest.executables[0].is_merged);
    let nat_run = run_downloaded_doctest_exe(
        &mut tenant_cas,
        &nat_res_2,
        &nat_blobs_2,
        &nat_manifest.executables[0],
        &local_run_dir,
        "ed2024_native_merged",
    )
    .await;
    assert!(
        nat_run.status.success(),
        "WorkerNativeLibc merged runner failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&nat_run.stdout),
        String::from_utf8_lossy(&nat_run.stderr),
    );
    assert!(String::from_utf8_lossy(&nat_run.stdout).contains("0 failed"));
    drop(nat_blobs_1);

    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14b2_e2e_rustdoc_ed2021_standalone_force_merged_and_unmerged_should_panic_fallback() {
    let tc = find_rustdoc_toolchain();
    let supports_merge_doctests =
        parse_rustc_major_minor(&tc.info.rustc_release).is_some_and(|v| v >= (1, 95));

    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord =
        MultiTenantCoord::start_with_config(ca_pem.clone(), server_pem, server_key, |_| {}).await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, None, None, "m14b2-t2-admin");
    let worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-m14b2-t2"),
        None,
        "m14b2-t2-worker",
    );
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-m14b2-t2"),
        None,
        Some(TenantQuotas::pro()),
        "m14b2-t2-tenant",
    );

    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        "w-m14b2-t2",
        Some(ca_pem),
        Some(worker_secret),
    );

    let mut admin_exec = MultiTenantCoord::exec_client(coord.connect(&admin_secret).await);
    wait_for_workers(
        &mut admin_exec,
        1,
        |w| {
            w.toolchains.iter().any(|wt| {
                wt.commit_hash == tc.info.commit_hash
                    && wt.rustdoc_supported
                    && wt.supports_sysroot_lld_linking
            })
        },
        "worker with rustdoc_supported + supports_sysroot_lld_linking matching local toolchain",
    )
    .await;

    let tenant_ch = coord.connect(&tenant_secret).await;
    let mut tenant_cas = MultiTenantCoord::cas_client(tenant_ch.clone());
    let mut tenant_exec = MultiTenantCoord::exec_client(tenant_ch);

    let sysroot_bundle = build_client_base_sysroot(&tc.info.host_triple)
        .expect("build_client_base_sysroot must succeed");
    upload_cas_bytes(&mut tenant_cas, &sysroot_bundle.bytes).await;

    let local_run_dir = tmp.path().join("local_runs");
    fs::create_dir_all(&local_run_dir).unwrap();

    // 1. Edition 2021 default (RustdocMergeDefault): 2 standalone runnable doctests.
    let ed2021_two_src = br#"
/// First doctest:
/// ```
/// assert_eq!(ed2021_two::double(3), 6);
/// ```
pub fn double(x: u32) -> u32 {
    x * 2
}

/// Second doctest:
/// ```
/// assert_eq!(ed2021_two::triple(3), 9);
/// ```
pub fn triple(x: u32) -> u32 {
    x * 3
}
"#;
    let (ed2021_two_digest, ed2021_two_rlib_digest) = compile_rlib_and_upload(
        &tc,
        &mut tenant_cas,
        tmp.path(),
        "2021",
        "ed2021_two",
        ed2021_two_src,
    )
    .await;
    let default_req = build_rustdoc_execute_request(
        &tc,
        "2021",
        "ed2021_two",
        &ed2021_two_digest,
        &ed2021_two_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeDefault,
    );
    let (def_res, def_blobs, def_acc, _) = unwrap_completed(
        run_execute(&mut tenant_exec, default_req, Duration::from_secs(60)).await,
    );
    assert_eq!(def_acc, 1);
    assert_eq!(
        def_res.exit_code,
        0,
        "Edition 2021 default rustdoc failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&def_res.stdout),
        String::from_utf8_lossy(&def_res.stderr),
    );
    let def_manifest = read_doctest_manifest(&mut tenant_cas, &def_res, &def_blobs).await;
    assert_eq!(
        def_manifest.executables.len(),
        2,
        "Edition 2021 default must produce 2 standalone executables: {def_manifest:?}"
    );
    for (idx, entry) in def_manifest.executables.iter().enumerate() {
        assert_eq!(entry.rel_path, format!("doctests/{idx}/rust_out"));
        assert!(
            !entry.is_merged,
            "Edition 2021 standalone doctest {idx} must have is_merged == false"
        );
        let run = run_downloaded_doctest_exe(
            &mut tenant_cas,
            &def_res,
            &def_blobs,
            entry,
            &local_run_dir,
            &format!("ed2021_standalone_{idx}"),
        )
        .await;
        assert!(
            run.status.success(),
            "standalone doctest {idx} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr),
        );
    }

    // 2. Edition 2021 RustdocMergeForceMerged: 1 merged executable on Rust >= 1.95
    //    (or clean default-mode fallback on < 1.95).
    let forced_req = build_rustdoc_execute_request(
        &tc,
        "2021",
        "ed2021_two",
        &ed2021_two_digest,
        &ed2021_two_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeForceMerged,
    );
    let (forced_res, forced_blobs, forced_acc, _) = unwrap_completed(
        run_execute(&mut tenant_exec, forced_req, Duration::from_secs(60)).await,
    );
    assert_eq!(forced_acc, 1);
    assert_eq!(
        forced_res.exit_code,
        0,
        "Edition 2021 RustdocMergeForceMerged failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&forced_res.stdout),
        String::from_utf8_lossy(&forced_res.stderr),
    );
    let forced_manifest = read_doctest_manifest(&mut tenant_cas, &forced_res, &forced_blobs).await;
    if supports_merge_doctests {
        assert_eq!(
            forced_manifest.executables.len(),
            1,
            "Edition 2021 RustdocMergeForceMerged on >= 1.95 must emit 1 merged runner: {forced_manifest:?}"
        );
        assert!(forced_manifest.executables[0].is_merged);
        let run = run_downloaded_doctest_exe(
            &mut tenant_cas,
            &forced_res,
            &forced_blobs,
            &forced_manifest.executables[0],
            &local_run_dir,
            "ed2021_forced_merged",
        )
        .await;
        assert!(
            run.status.success(),
            "forced merged runner failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr),
        );
        assert!(String::from_utf8_lossy(&run.stdout).contains("0 failed"));
    } else {
        assert_eq!(forced_manifest.executables.len(), 2);
        assert!(forced_manifest.executables.iter().all(|e| !e.is_merged));
    }

    // 3. Edition 2021 unmerged should_panic -> non-retryable LinkFallbackEvent with 0 AC writes.
    let should_panic_src = br#"
/// ```should_panic
/// panic!("expected panic under unmerged edition 2021");
/// ```
pub fn panics_in_doctest() {}
"#;
    let (should_panic_digest, should_panic_rlib_digest) = compile_rlib_and_upload(
        &tc,
        &mut tenant_cas,
        tmp.path(),
        "2021",
        "ed2021_should_panic",
        should_panic_src,
    )
    .await;
    let sp_req = build_rustdoc_execute_request(
        &tc,
        "2021",
        "ed2021_should_panic",
        &should_panic_digest,
        &should_panic_rlib_digest,
        LinkMode::ClientVirtualSysroot,
        Some(&sysroot_bundle.digest),
        RustdocMergeMode::RustdocMergeDefault,
    );
    let ac_entries_before = coord.state.action_cache.entry_count().unwrap();
    let sp_outcome = run_execute(&mut tenant_exec, sp_req, Duration::from_secs(60)).await;
    assert_eq!(
        sp_outcome.accepted_count, 1,
        "unmerged should_panic LinkFallback must NOT retry on Coordinator"
    );
    match sp_outcome.terminal {
        execute_event::Event::LinkFallback(fb) => {
            assert_eq!(fb.reason, UNMERGED_SHOULD_PANIC_FALLBACK_REASON);
            assert!(
                fb.missing_native_libs.is_empty(),
                "expected empty missing_native_libs, got {:?}",
                fb.missing_native_libs
            );
        }
        other => panic!("expected LinkFallback terminal event, got {other:?}"),
    }
    assert_eq!(
        coord.state.action_cache.entry_count().unwrap(),
        ac_entries_before,
        "unmerged should_panic LinkFallback must write 0 Action Cache entries"
    );

    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m14b2_e2e_rustdoc_coordinator_security_validation_and_multitenant_routing() {
    let tmp = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(&tmp.path().join("pki"));
    let coord = MultiTenantCoord::start_with_config(ca_pem, server_pem, server_key, |cfg| {
        cfg.coordinator.queue_wait_ms = 200;
    })
    .await;

    let worker_secret = coord.create_token(AuthRole::Worker, None, None, None, "m14b2-t3-worker");
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("acme-m14b2"),
        None,
        Some(TenantQuotas::pro()),
        "m14b2-t3-tenant",
    );

    let tc_no_rustdoc = sample_rustdoc_test_toolchain("commit-m14b2-match", false);
    let tc_with_rustdoc = sample_rustdoc_test_toolchain("commit-m14b2-match", true);

    // Register 2 workers:
    // - w-m14b2-no-rustdoc: rustdoc_supported=false, auto_install=true, higher speed_score
    // - w-m14b2-rustdoc-ok: rustdoc_supported=true, auto_install=false, lower speed_score
    let (_w1_tx, mut w1_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14b2-no-rustdoc",
        tc_no_rustdoc,
        true,
        20.0,
    )
    .await;
    let (w2_tx, mut w2_rx) = connect_mock_worker(
        &coord,
        &worker_secret,
        "w-m14b2-rustdoc-ok",
        tc_with_rustdoc.clone(),
        false,
        10.0,
    )
    .await;

    let tenant_ch = coord.connect(&tenant_secret).await;
    let mut tenant_cas = MultiTenantCoord::cas_client(tenant_ch.clone());
    let mut tenant_exec = MultiTenantCoord::exec_client(tenant_ch);

    // Wait for anonymized tenant ClusterStatus to report both distinct workers.
    let deadline = Instant::now() + Duration::from_secs(10);
    let tenant_status = loop {
        let st = tenant_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if st.workers.len() == 2 {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 2 anonymized workers in tenant ClusterStatus: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    assert_eq!(tenant_status.workers.len(), 2);
    assert!(
        tenant_status
            .workers
            .iter()
            .all(|w| w.worker_id.starts_with("pool-")),
        "multi-tenant status must anonymize worker IDs: {:?}",
        tenant_status.workers
    );
    let rustdoc_flags: Vec<bool> = tenant_status
        .workers
        .iter()
        .map(|w| w.toolchains.iter().any(|tc| tc.rustdoc_supported))
        .collect();
    assert!(
        rustdoc_flags.contains(&false) && rustdoc_flags.contains(&true),
        "expected distinct rustdoc_supported summaries preserved in anonymized status: {rustdoc_flags:?}"
    );
    let caps = ClusterCapabilities::from_status(&tenant_status);
    assert!(caps.has_rustdoc_worker);

    let src_digest = upload_cas_bytes(&mut tenant_cas, b"pub fn ok() -> u32 { 1 }\n").await;
    let sysroot_bundle = build_client_base_sysroot(&tc_with_rustdoc.host_triple)
        .expect("build_client_base_sysroot must succeed");
    upload_cas_bytes(&mut tenant_cas, &sysroot_bundle.bytes).await;

    let base_rustdoc_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc_with_rustdoc.rustc_release.clone(),
        rustc_commit_hash: tc_with_rustdoc.commit_hash.clone(),
        rustc_commit_date: tc_with_rustdoc.commit_date.clone(),
        host_triple: tc_with_rustdoc.host_triple.clone(),
        target_triple: tc_with_rustdoc.host_triple.clone(),
        llvm_version: tc_with_rustdoc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "rustdoc_route".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2024".to_string(),
            "--test".to_string(),
            "--".to_string(),
            "src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![
            InputFile {
                canonical_path: "src/src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: src_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: sysroot_bundle.digest,
                symlink_target: String::new(),
            },
        ],
        link_mode: LinkMode::ClientVirtualSysroot as i32,
        driver_kind: DriverKind::RustdocTest as i32,
        rustdoc_merge_mode: RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        ..Default::default()
    };

    let mut invalid_cases: Vec<(String, ExecuteRequest)> = Vec::new();
    {
        let mut r = base_rustdoc_req.clone();
        r.normalized_args.retain(|a| a != "--test");
        invalid_cases.push(("missing --test".to_string(), r));
    }
    {
        let mut r = base_rustdoc_req.clone();
        r.normalized_args = vec![
            "--crate-name".to_string(),
            "rustdoc_route".to_string(),
            "--".to_string(),
            "--test".to_string(),
        ];
        invalid_cases.push(("[\"--\", \"--test\"]".to_string(), r));
    }
    {
        let mut r = base_rustdoc_req.clone();
        r.link_mode = LinkMode::None as i32;
        invalid_cases.push(("LinkMode::None".to_string(), r));
    }
    for bad_flag_pair in [
        vec!["--target", "x86_64-unknown-linux-gnu"],
        vec!["-Z", "unstable-options"],
        vec!["--merge-doctests=yes"],
        vec!["--test-runtool", "/bin/sh"],
        vec!["--persist-doctests", "/__shardc__/emit"],
        vec!["--no-run"],
        vec!["--html-in-header", "/__shardc__/src/h.html"],
        vec!["--remap-path-scope", "diagnostics"],
        vec!["--test-args", "--logfile=/tmp/x"],
        vec!["--test-args", "foo\u{3000}--logfile=x"],
    ] {
        let mut r = base_rustdoc_req.clone();
        let pos = r.normalized_args.iter().position(|a| a == "--").unwrap();
        let inserted: Vec<String> = bad_flag_pair.iter().map(|s| (*s).to_string()).collect();
        let label = format!("arg {:?}", bad_flag_pair);
        r.normalized_args.splice(pos..pos, inserted);
        invalid_cases.push((label, r));
    }
    {
        let mut r = base_rustdoc_req.clone();
        r.rustc_release = "1.95.0".to_string();
        let pos = r.normalized_args.iter().position(|a| a == "--").unwrap();
        r.normalized_args.splice(
            pos..pos,
            [
                "--remap-path-prefix".to_string(),
                "/__shardc__/src=/src".to_string(),
            ],
        );
        invalid_cases.push(("--remap-path-prefix on 1.95.0".to_string(), r));
    }
    for env_key in [
        "RUSTDOC_DOCTEST_BIN_PATH",
        "RUSTDOC",
        "RUSTDOCFLAGS",
        "RUSTC_BOOTSTRAP",
    ] {
        let mut r = base_rustdoc_req.clone();
        r.normalized_env = vec![EnvVar {
            key: env_key.to_string(),
            value: "1".to_string(),
        }];
        invalid_cases.push((format!("env {env_key}"), r));
    }

    for (label, req) in invalid_cases {
        let err = tenant_exec
            .execute(req)
            .await
            .expect_err(&format!("Execute unexpectedly accepted {label}"));
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "Execute for {label} returned {:?}: {}",
            err.code(),
            err.message()
        );
    }

    let shards_err = tenant_exec
        .execute_shards(ExecuteShardsRequest {
            base_request: Some(base_rustdoc_req.clone()),
            max_remote_shards: 2,
            ..Default::default()
        })
        .await
        .expect_err("ExecuteShards unexpectedly accepted DriverKind::RustdocTest");
    assert_eq!(
        shards_err.code(),
        Code::InvalidArgument,
        "ExecuteShards for RustdocTest returned {:?}: {}",
        shards_err.code(),
        shards_err.message()
    );

    assert!(
        tokio::time::timeout(Duration::from_millis(60), w1_rx.message())
            .await
            .is_err(),
        "w1 must receive 0 messages for rejected requests"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), w2_rx.message())
            .await
            .is_err(),
        "w2 must receive 0 messages for rejected requests"
    );

    // Valid DriverKind::RustdocTest request must route exclusively to w-m14b2-rustdoc-ok (w2),
    // even though w1 has higher speed_score and auto_install_toolchains=true.
    let mut exec_stream = tenant_exec
        .execute(base_rustdoc_req)
        .await
        .unwrap()
        .into_inner();

    let assigned = tokio::time::timeout(Duration::from_secs(5), w2_rx.message())
        .await
        .expect("timed out waiting for AssignJob on rustdoc_supported=true worker")
        .unwrap()
        .unwrap();
    let job_id = match assigned.msg {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => {
            assert_eq!(
                aj.request.as_ref().map(|r| r.driver_kind),
                Some(DriverKind::RustdocTest as i32)
            );
            aj.job_id
        }
        other => panic!("expected AssignJob on w2, got {other:?}"),
    };

    assert!(
        tokio::time::timeout(Duration::from_millis(80), w1_rx.message())
            .await
            .is_err(),
        "rustdoc_supported=false worker must receive 0 dispatches/auto-installs when rustdoc_supported=true worker is available"
    );

    w2_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 10,
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();

    let outcome = loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), exec_stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .unwrap()
            .unwrap();
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(other) => break other,
            None => panic!("empty ExecuteEvent"),
        }
    };
    match outcome {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed for routed RustdocTest job, got {other:?}"),
    }

    coord.shutdown().await;
}
