#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use shardc::cas::encode_blob_chunks;
use shardc::client::classify::{
    Classification, DirectExtern, SearchDir, classify_rustc_args_for_host,
};
use shardc::client::daemon::{ClusterCapabilities, linked_glibc_compatible_for_request};
use shardc::client::dag::{
    ArtifactKind, DagStore, DepEntry, NativeLibKind, NativeLibSpec,
    filter_native_libs_for_dag_record, is_standard_os_runtime_lib_for_target,
};
use shardc::client::sysroot::{
    SYSROOT_METADATA_VERSION, SysrootFlavor, SysrootMetadata, load_sysroot_metadata,
    validate_sysroot_flavor_matches_target,
};
use shardc::config::{Config, SANDBOX_MODE_LINUX_NS};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, ExecuteEvent, ExecuteRequest, GetClusterStatusRequest, GlibcVersion, InputFile,
    InputKind, JobCompleted, LinkMode, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION,
    ToolchainInfo, WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
use shardc::worker::sandbox::SandboxManager;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use walkdir::WalkDir;

const RUSTC_RELEASE: &str = "1.99.1";
const RUSTC_COMMIT: &str = "4d91de4e48198da2e33413efdcd9cd2cc0c46688";
const RUSTC_DATE: &str = "2025-02-17";
const LLVM_VERSION: &str = "19.1.7";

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
            "/CN=shardc-m13b1-test-ca",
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
    async fn start(ca_pem: PathBuf, server_pem: PathBuf, server_key: PathBuf) -> Self {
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
                allowed_pools: vec!["default".to_string()],
                worker_id_prefix: worker_id_prefix.map(str::to_string),
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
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
}

fn toolchain_with_lld(
    supports_sysroot_lld_linking: bool,
    supports_darwin_lld_linking: bool,
) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: RUSTC_RELEASE.to_string(),
        commit_hash: RUSTC_COMMIT.to_string(),
        commit_date: RUSTC_DATE.to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: LLVM_VERSION.to_string(),
        target_triples: vec![
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-apple-darwin".to_string(),
        ],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking,
        bitcode_sharding_supported: false,
        llvm_targets: vec!["X86".to_string(), "AArch64".to_string()],
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

async fn register_mock_worker(
    mut wrk: WorkerServiceClient<CoordinatorChannel>,
    worker_id: &str,
    toolchain: ToolchainInfo,
    speed_score: f64,
    max_concurrent_jobs: u32,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs,
            toolchains: vec![toolchain],
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 36,
            }),
            auto_install_toolchains: false,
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

    let mut stream = wrk
        .worker_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let first = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("timed out waiting for WorkerRegistered")
        .expect("worker_session gRPC error")
        .expect("worker_session ended before WorkerRegistered");
    assert!(
        matches!(first.msg, Some(coordinator_to_worker::Msg::Registered(_))),
        "expected WorkerRegistered, got {first:?}"
    );
    (tx, stream)
}

async fn upload_cas_blob(cas: &mut CasServiceClient<CoordinatorChannel>, bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes).to_hex().to_string();
    let chunks = encode_blob_chunks(&digest, bytes).unwrap();
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
}

fn make_tree_bundle_bytes(rel_path: &str, contents: &[u8]) -> (Vec<u8>, String) {
    let mut entries = vec![TreeEntry {
        rel_path: rel_path.to_string(),
        kind: TreeEntryKind::Regular {
            is_executable: false,
            data: contents.to_vec(),
        },
    }];
    let bytes = encode_tree_bundle(&mut entries).unwrap();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    (bytes, digest)
}

fn tree_manifest_entry(canonical_path: &str, digest: &str) -> InputFile {
    InputFile {
        canonical_path: canonical_path.to_string(),
        kind: InputKind::TreeBundle as i32,
        is_executable: false,
        digest: digest.to_string(),
        symlink_target: String::new(),
    }
}

fn regular_manifest_entry(canonical_path: &str, digest: &str) -> InputFile {
    InputFile {
        canonical_path: canonical_path.to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: digest.to_string(),
        symlink_target: String::new(),
    }
}

fn sample_sysroot_execute_request(
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    manifest: Vec<InputFile>,
    args: Vec<String>,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: RUSTC_RELEASE.to_string(),
        rustc_commit_hash: RUSTC_COMMIT.to_string(),
        rustc_commit_date: RUSTC_DATE.to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: target_triple.to_string(),
        llvm_version: LLVM_VERSION.to_string(),
        normalized_args: args,
        normalized_env: Vec::new(),
        input_manifest: manifest,
        no_cache: true,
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
        link_mode: LinkMode::ClientVirtualSysroot as i32,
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

fn valid_darwin_metadata() -> SysrootMetadata {
    SysrootMetadata {
        version: SYSROOT_METADATA_VERSION,
        flavor: SysrootFlavor::Darwin,
        target_triple: "aarch64-apple-darwin".to_string(),
        client_glibc: None,
        pt_interp: None,
        has_pie_crt: false,
        has_non_pie_crt: false,
        sdk_version: Some("14.5".to_string()),
        min_macos_version: Some("13.0".to_string()),
        arch: Some("arm64".to_string()),
        ext_dirs: vec!["ext/0".to_string()],
        framework_dirs: vec!["ext/frameworks/0".to_string()],
        msvc_version: None,
        sdk_lib_dirs: Vec::new(),
    }
}

fn valid_linux_metadata() -> SysrootMetadata {
    SysrootMetadata {
        version: SYSROOT_METADATA_VERSION,
        flavor: SysrootFlavor::Linux,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        client_glibc: Some((2, 36)),
        pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
        has_pie_crt: true,
        has_non_pie_crt: true,
        sdk_version: None,
        min_macos_version: None,
        arch: None,
        ext_dirs: Vec::new(),
        framework_dirs: Vec::new(),
        msvc_version: None,
        sdk_lib_dirs: Vec::new(),
    }
}

async fn recv_assign_job(
    stream: &mut tonic::Streaming<shardc::proto::CoordinatorToWorker>,
    worker_label: &str,
) -> shardc::proto::AssignJob {
    let msg = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for AssignJob on {worker_label}"))
        .expect("worker stream gRPC error")
        .expect("worker stream ended before AssignJob");
    match msg.msg {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj,
        other => panic!("expected AssignJob on {worker_label}, got {other:?}"),
    }
}

async fn recv_execute_completed(stream: &mut tonic::Streaming<ExecuteEvent>) -> ActionResult {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended before Completed");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(execute_event::Event::Completed(res)) => return res,
            Some(other) => panic!("expected Completed event, got {other:?}"),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

async fn complete_mock_job(
    wrk_tx: &mpsc::Sender<WorkerToCoordinator>,
    job_id: String,
    out_rel_path: &str,
    out_digest: &str,
    out_len: u64,
    linked_glibc: Option<GlibcVersion>,
) {
    wrk_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: out_rel_path.to_string(),
                        digest: out_digest.to_string(),
                        size_bytes: out_len,
                        is_executable: true,
                    }],
                    linked_glibc,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                duration_ms: 10,
                inline_outputs: Vec::new(),
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13b1_e2e_worker_darwin_lld_capability_routing_and_anonymized_cluster_status() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = MultiTenantCoord::start(ca_pem, server_pem, server_key).await;

    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-a"),
        None,
        Some(TenantQuotas::pro()),
        "m13b1-t1-tenant",
    );
    let gnu_worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-gnu-only"),
        None,
        "m13b1-t1-w-gnu",
    );
    let darwin_worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-darwin-lld"),
        None,
        "m13b1-t1-w-darwin",
    );

    // Register GNU-only worker first with higher speed_score so it would win tie-break if eligible.
    let (gnu_tx, mut gnu_rx) = register_mock_worker(
        MultiTenantCoord::worker_client(coord.connect(&gnu_worker_secret).await),
        "w-gnu-only",
        toolchain_with_lld(true, false),
        20.0,
        1,
    )
    .await;

    let (darwin_tx, mut darwin_rx) = register_mock_worker(
        MultiTenantCoord::worker_client(coord.connect(&darwin_worker_secret).await),
        "w-darwin-lld",
        toolchain_with_lld(true, true),
        10.0,
        2,
    )
    .await;

    let mut tenant_exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut tenant_cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);
    let mut gnu_cas = MultiTenantCoord::cas_client(coord.connect(&gnu_worker_secret).await);
    let mut darwin_cas = MultiTenantCoord::cas_client(coord.connect(&darwin_worker_secret).await);

    // Verify anonymized tenant GetClusterStatus preserves supports_darwin_lld_linking.
    let status = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.workers.len(), 2);
    assert!(
        status
            .workers
            .iter()
            .all(|w| w.worker_id.starts_with("pool-")),
        "multi-tenant status must anonymize worker IDs, got {:?}",
        status
            .workers
            .iter()
            .map(|w| &w.worker_id)
            .collect::<Vec<_>>()
    );
    assert!(status.workers.iter().any(|w| {
        w.toolchains
            .iter()
            .any(|tc| tc.supports_sysroot_lld_linking && !tc.supports_darwin_lld_linking)
    }));
    assert!(status.workers.iter().any(|w| {
        w.toolchains
            .iter()
            .any(|tc| tc.supports_sysroot_lld_linking && tc.supports_darwin_lld_linking)
    }));

    let caps = ClusterCapabilities::from_status(&status);
    assert!(caps.has_tree_bundle_worker);
    assert!(caps.has_sysroot_lld_worker);
    assert!(caps.has_darwin_lld_worker);

    // Prepare Darwin two-mount inputs and Linux single-mount inputs in CAS.
    let src_digest = upload_cas_blob(&mut tenant_cas, b"fn main() {}\n").await;
    let (sdk_bytes, sdk_digest) = make_tree_bundle_bytes("usr/lib/libSystem.tbd", b"--- !tapi-tbd\n");
    upload_cas_blob(&mut tenant_cas, &sdk_bytes).await;
    let darwin_meta_bytes = serde_json::to_vec(&valid_darwin_metadata()).unwrap();
    let darwin_meta_digest = upload_cas_blob(&mut tenant_cas, &darwin_meta_bytes).await;

    let (linux_sysroot_bytes, linux_sysroot_digest) =
        make_tree_bundle_bytes("lib/libc.so", b"GROUP ( /lib/libc.so.6 )\n");
    upload_cas_blob(&mut tenant_cas, &linux_sysroot_bytes).await;

    let darwin_manifest = vec![
        regular_manifest_entry("src/main.rs", &src_digest),
        tree_manifest_entry("sysroot/sdk", &sdk_digest),
        regular_manifest_entry("sysroot/metadata.json", &darwin_meta_digest),
    ];
    let darwin_args = vec![
        "--crate-name".to_string(),
        "darwin_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/main.rs".to_string(),
    ];

    let mach_o_out = b"mach-o-bin";
    let mach_o_digest = upload_cas_blob(&mut darwin_cas, mach_o_out).await;

    // Two Darwin ClientVirtualSysroot requests must both route exclusively to w-darwin-lld.
    for _ in 0..2 {
        let req = sample_sysroot_execute_request(
            "aarch64-apple-darwin",
            None,
            darwin_manifest.clone(),
            darwin_args.clone(),
        );
        let mut stream = tenant_exec.execute(req).await.unwrap().into_inner();
        let aj = recv_assign_job(&mut darwin_rx, "w-darwin-lld").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(75), gnu_rx.message())
                .await
                .is_err(),
            "GNU-only worker must NOT receive Darwin ClientVirtualSysroot job"
        );
        complete_mock_job(
            &darwin_tx,
            aj.job_id,
            "darwin_app",
            &mach_o_digest,
            mach_o_out.len() as u64,
            None,
        )
        .await;
        let res = recv_execute_completed(&mut stream).await;
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.linked_glibc, None);
    }

    // Verify Linux ClientVirtualSysroot can match either worker:
    // 1) First Linux request goes to w-gnu-only (higher speed_score), held open to occupy its 1 slot.
    let linux_manifest = vec![
        regular_manifest_entry("src/main.rs", &src_digest),
        tree_manifest_entry("sysroot", &linux_sysroot_digest),
    ];
    let linux_args = vec![
        "--crate-name".to_string(),
        "linux_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/main.rs".to_string(),
    ];
    let elf_out = b"elf64-bin";
    let elf_digest_gnu = upload_cas_blob(&mut gnu_cas, elf_out).await;
    let elf_digest_darwin = upload_cas_blob(&mut darwin_cas, elf_out).await;
    let client_glibc = GlibcVersion {
        major: 2,
        minor: 35,
    };

    let mut linux_stream_1 = tenant_exec
        .execute(sample_sysroot_execute_request(
            "x86_64-unknown-linux-gnu",
            Some(client_glibc),
            linux_manifest.clone(),
            linux_args.clone(),
        ))
        .await
        .unwrap()
        .into_inner();
    let aj_linux_1 = recv_assign_job(&mut gnu_rx, "w-gnu-only").await;

    // 2) While w-gnu-only is busy, a second Linux request routes to w-darwin-lld.
    let mut linux_stream_2 = tenant_exec
        .execute(sample_sysroot_execute_request(
            "x86_64-unknown-linux-gnu",
            Some(client_glibc),
            linux_manifest,
            linux_args,
        ))
        .await
        .unwrap()
        .into_inner();
    let aj_linux_2 = recv_assign_job(&mut darwin_rx, "w-darwin-lld").await;

    complete_mock_job(
        &gnu_tx,
        aj_linux_1.job_id,
        "linux_app",
        &elf_digest_gnu,
        elf_out.len() as u64,
        Some(client_glibc),
    )
    .await;
    complete_mock_job(
        &darwin_tx,
        aj_linux_2.job_id,
        "linux_app",
        &elf_digest_darwin,
        elf_out.len() as u64,
        Some(client_glibc),
    )
    .await;

    let res1 = recv_execute_completed(&mut linux_stream_1).await;
    let res2 = recv_execute_completed(&mut linux_stream_2).await;
    assert_eq!(res1.exit_code, 0);
    assert_eq!(res2.exit_code, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13b1_e2e_darwin_two_mount_manifest_validation_sandbox_and_flavor_mismatch() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = MultiTenantCoord::start(ca_pem, server_pem, server_key).await;

    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("tenant-b"),
        None,
        Some(TenantQuotas::pro()),
        "m13b1-t2-tenant",
    );
    let darwin_worker_secret = coord.create_token(
        AuthRole::Worker,
        None,
        Some("w-darwin"),
        None,
        "m13b1-t2-worker",
    );

    let (darwin_tx, mut darwin_rx) = register_mock_worker(
        MultiTenantCoord::worker_client(coord.connect(&darwin_worker_secret).await),
        "w-darwin",
        toolchain_with_lld(true, true),
        10.0,
        2,
    )
    .await;

    let mut tenant_exec = MultiTenantCoord::exec_client(coord.connect(&tenant_secret).await);
    let mut tenant_cas = MultiTenantCoord::cas_client(coord.connect(&tenant_secret).await);
    let mut darwin_cas = MultiTenantCoord::cas_client(coord.connect(&darwin_worker_secret).await);

    let src_digest = upload_cas_blob(&mut tenant_cas, b"fn main() {}\n").await;
    let (sdk_bytes, sdk_digest) = make_tree_bundle_bytes("usr/lib/libSystem.tbd", b"--- !tapi-tbd\n");
    upload_cas_blob(&mut tenant_cas, &sdk_bytes).await;
    let (ext_bytes, ext_digest) = make_tree_bundle_bytes("0/libfoo.tbd", b"--- !tapi-tbd\n");
    upload_cas_blob(&mut tenant_cas, &ext_bytes).await;
    let darwin_meta_bytes = serde_json::to_vec(&valid_darwin_metadata()).unwrap();
    let darwin_meta_digest = upload_cas_blob(&mut tenant_cas, &darwin_meta_bytes).await;
    let (linux_sysroot_bytes, linux_sysroot_digest) =
        make_tree_bundle_bytes("lib/libc.so", b"GROUP ( /lib/libc.so.6 )\n");
    upload_cas_blob(&mut tenant_cas, &linux_sysroot_bytes).await;

    let valid_darwin_manifest = vec![
        regular_manifest_entry("src/main.rs", &src_digest),
        tree_manifest_entry("sysroot/sdk", &sdk_digest),
        regular_manifest_entry("sysroot/metadata.json", &darwin_meta_digest),
        tree_manifest_entry("sysroot/ext", &ext_digest),
    ];
    let valid_darwin_args = vec![
        "--crate-name".to_string(),
        "darwin_fw_app".to_string(),
        "--crate-type".to_string(),
        "bin".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "-l".to_string(),
        "framework=CoreFoundation".to_string(),
        "-C".to_string(),
        "link-arg=-framework".to_string(),
        "-C".to_string(),
        "link-arg=Security".to_string(),
        "-C".to_string(),
        "link-arg=-rpath".to_string(),
        "-C".to_string(),
        "link-arg=@loader_path/../lib".to_string(),
        "/__shardc__/src/main.rs".to_string(),
    ];

    // 1. Coordinator accepts valid Darwin two-mount + optional sysroot/ext + stateful Darwin args.
    let mut valid_stream = tenant_exec
        .execute(sample_sysroot_execute_request(
            "aarch64-apple-darwin",
            None,
            valid_darwin_manifest.clone(),
            valid_darwin_args.clone(),
        ))
        .await
        .expect("Coordinator must accept valid Darwin ClientVirtualSysroot request")
        .into_inner();

    let aj = recv_assign_job(&mut darwin_rx, "w-darwin").await;
    let out_bytes = b"mach-o-fw-bin";
    let out_digest = upload_cas_blob(&mut darwin_cas, out_bytes).await;
    complete_mock_job(
        &darwin_tx,
        aj.job_id,
        "darwin_fw_app",
        &out_digest,
        out_bytes.len() as u64,
        None,
    )
    .await;
    let completed = recv_execute_completed(&mut valid_stream).await;
    assert_eq!(completed.exit_code, 0);

    // 2. Coordinator rejects mixed "sysroot" + "sysroot/sdk" layout.
    let mixed_manifest = vec![
        regular_manifest_entry("src/main.rs", &src_digest),
        tree_manifest_entry("sysroot", &linux_sysroot_digest),
        tree_manifest_entry("sysroot/sdk", &sdk_digest),
        regular_manifest_entry("sysroot/metadata.json", &darwin_meta_digest),
    ];
    let err = tenant_exec
        .execute(sample_sysroot_execute_request(
            "aarch64-apple-darwin",
            None,
            mixed_manifest,
            valid_darwin_args.clone(),
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message()
            .contains("TreeBundle \"sysroot\" cannot be combined with \"sysroot/sdk\" or \"sysroot/ext\""),
        "unexpected error message for mixed layout: {}",
        err.message()
    );

    // 3. Coordinator rejects Linux ClientVirtualSysroot with "sysroot/sdk".
    let linux_with_sdk_manifest = vec![
        regular_manifest_entry("src/main.rs", &src_digest),
        tree_manifest_entry("sysroot/sdk", &sdk_digest),
        regular_manifest_entry("sysroot/metadata.json", &darwin_meta_digest),
    ];
    let err = tenant_exec
        .execute(sample_sysroot_execute_request(
            "x86_64-unknown-linux-gnu",
            Some(GlibcVersion {
                major: 2,
                minor: 36,
            }),
            linux_with_sdk_manifest,
            vec![
                "--crate-name".to_string(),
                "linux_bad".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/__shardc__/src/main.rs".to_string(),
            ],
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert!(
        err.message()
            .contains("Linux CLIENT_VIRTUAL_SYSROOT does not allow \"sysroot/sdk\", \"sysroot/ext\", or \"sysroot/metadata.json\""),
        "unexpected error message for Linux sysroot/sdk: {}",
        err.message()
    );

    // 4. Coordinator rejects forbidden Darwin link args (-syslibroot, @evil.rsp, -exported_symbols_list).
    for (forbidden_flag, expected_substr) in [
        ("-syslibroot", "forbidden Darwin link-arg flag"),
        ("@evil.rsp", "disallowed Darwin link-arg token"),
        ("-exported_symbols_list", "forbidden Darwin link-arg flag"),
    ] {
        let mut bad_args = valid_darwin_args.clone();
        bad_args.push("-C".to_string());
        bad_args.push(format!("link-arg={forbidden_flag}"));
        let err = tenant_exec
            .execute(sample_sysroot_execute_request(
                "aarch64-apple-darwin",
                None,
                valid_darwin_manifest.clone(),
                bad_args,
            ))
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            Code::InvalidArgument,
            "expected InvalidArgument for forbidden Darwin link-arg {forbidden_flag}"
        );
        assert!(
            err.message().contains(expected_substr) && err.message().contains(forbidden_flag),
            "unexpected error message for forbidden Darwin link-arg {forbidden_flag}: {}",
            err.message()
        );
    }

    // 5. Worker SandboxManager materializes sysroot/{sdk,metadata.json,ext} and validates flavor/target.
    let sb_root = WritableTempDir::new();
    let mgr = SandboxManager::new(
        sb_root.path().join("cas"),
        sb_root.path().join("work"),
        16 * 1024 * 1024,
        true,
    )
    .unwrap();
    let _src_digest = mgr
        .cas
        .put_bytes(None, false, b"fn main() {}\n", Duration::from_secs(60))
        .unwrap();
    let _sdk_pin = mgr
        .tree_cache
        .put_bundle(&sdk_digest, &sdk_bytes, Duration::from_secs(60), &mgr.cas)
        .unwrap();
    let _ext_pin = mgr
        .tree_cache
        .put_bundle(&ext_digest, &ext_bytes, Duration::from_secs(60), &mgr.cas)
        .unwrap();
    let meta_digest_in_worker = mgr
        .cas
        .put_bytes(None, false, &darwin_meta_bytes, Duration::from_secs(60))
        .unwrap();
    assert_eq!(meta_digest_in_worker, darwin_meta_digest);

    let materialized = mgr
        .materialize("m13b1-darwin-job", &valid_darwin_manifest)
        .expect("SandboxManager::materialize must succeed for Darwin two-mount layout");
    assert_eq!(
        fs::read(
            materialized
                .job_dir
                .join("sysroot/sdk/usr/lib/libSystem.tbd")
        )
        .unwrap(),
        b"--- !tapi-tbd\n"
    );
    assert_eq!(
        fs::read(materialized.job_dir.join("sysroot/ext/0/libfoo.tbd")).unwrap(),
        b"--- !tapi-tbd\n"
    );
    let loaded_darwin_meta =
        load_sysroot_metadata(&materialized.job_dir.join("sysroot")).unwrap();
    assert_eq!(loaded_darwin_meta, valid_darwin_metadata());
    assert!(
        validate_sysroot_flavor_matches_target(&loaded_darwin_meta, "aarch64-apple-darwin").is_ok()
    );
    assert!(
        validate_sysroot_flavor_matches_target(&loaded_darwin_meta, "x86_64-unknown-linux-gnu")
            .is_err(),
        "Darwin metadata.json must be rejected for Linux target"
    );

    // Also verify Linux metadata.json is rejected for aarch64-apple-darwin.
    let linux_meta_bytes = serde_json::to_vec(&valid_linux_metadata()).unwrap();
    let linux_meta_digest = mgr
        .cas
        .put_bytes(None, false, &linux_meta_bytes, Duration::from_secs(60))
        .unwrap();
    let linux_sb = mgr
        .materialize(
            "m13b1-linux-meta-job",
            &[regular_manifest_entry(
                "sysroot/metadata.json",
                &linux_meta_digest,
            )],
        )
        .unwrap();
    let loaded_linux_meta = load_sysroot_metadata(&linux_sb.job_dir.join("sysroot")).unwrap();
    assert!(
        validate_sysroot_flavor_matches_target(&loaded_linux_meta, "x86_64-unknown-linux-gnu")
            .is_ok()
    );
    assert!(
        validate_sysroot_flavor_matches_target(&loaded_linux_meta, "aarch64-apple-darwin")
            .is_err(),
        "Linux metadata.json must be rejected for aarch64-apple-darwin"
    );
}

fn write_and_hash(path: &Path, bytes: &[u8]) -> String {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    DagStore::hash_file(path).unwrap()
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod linux_thin_target_regression {
    use std::fs;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use shardc::client::daemon::{DaemonClient, DaemonRequest};
    use shardc::client::trace::TraceRecord;
    use shardc::config::Config;
    use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
    use shardc::proto::execution_service_client::ExecutionServiceClient;
    use shardc::proto::{GetClusterStatusRequest, MAX_GRPC_MESSAGE_BYTES};
    use shardc::stub::{STUB_FILE_LEN, read_stub_file};
    use shardc::worker::run_worker_with_shutdown_with_driver_exe;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::process::Command;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tonic::transport::{Channel, Endpoint};
    use walkdir::WalkDir;

    use super::WritableTempDir;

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
        "SHARDC_DISABLE",
        "SHARDC_NO_CACHE",
        "SHARDC_CONFIG",
        "SHARDC_TRACE_FILE",
        "SHARDC_WRAPPER_MODE",
        "SHARDC_COLOCATED_WORKER",
        "SHARDC_MAX_LOCAL_JOBS",
        "SHARDC_MAX_CARGO_JOBS",
        "SHARDC_HEDGE_DELAY_MS",
        "SHARDC_CGU_SHARDING",
        "SHARDC_WORKER_CGU_SHARDING",
        "SHARDC_COORDINATOR",
        "SHARDC_WORKER_MAX_JOBS",
        "SHARDC_WORKER_AUTO_INSTALL",
        "SHARDC_WORKER_ID",
        "SHARDC_WORK_DIR",
        "SHARDC_DATA_DIR",
        "SHARDC_DAEMON_SOCKET",
        "SHARDC_THIN_TARGET",
        "SHARDC_THIN_TARGET_LOCAL_OVERFLOW",
        "SHARDC_THIN_TARGET_MAX_LOCAL_HYDRATE_BYTES",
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
        if stream.write_all(&len.to_be_bytes()).is_err()
            || stream.write_all(&payload).is_err()
            || stream.flush().is_err()
        {
            return;
        }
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

            let pin_stable_toolchain = Command::new("rustup")
                .args(["which", "--toolchain", "stable", "cargo"])
                .output()
                .await
                .is_ok_and(|out| out.status.success())
                && Command::new("rustup")
                    .args(["which", "--toolchain", "stable", "rustc"])
                    .output()
                    .await
                    .is_ok_and(|out| out.status.success());

            Self {
                _client_dir: client_dir,
                client_data_dir,
                daemon_socket,
                xdg_config_home,
                cargo_home,
                pin_stable_toolchain,
            }
        }

        fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
            let mut cmd = Command::new(SHARDC_BIN);
            cmd.current_dir(cwd).args(args);
            for key in SANITIZED_ENV_VARS {
                cmd.env_remove(key);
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
            let deadline = Instant::now() + Duration::from_secs(3);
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

    struct AbortOnDrop(JoinHandle<()>);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct RealWorkerGuard {
        shutdown_tx: Option<oneshot::Sender<()>>,
        task: Option<JoinHandle<anyhow::Result<()>>>,
        _dir: WritableTempDir,
    }

    impl Drop for RealWorkerGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.task.take() {
                handle.abort();
            }
        }
    }

    impl RealWorkerGuard {
        fn spawn(coord_url: &str) -> Self {
            let dir = WritableTempDir::new();
            let mut worker_cfg = Config {
                data_dir: Some(dir.path().to_path_buf()),
                ..Config::default()
            };
            worker_cfg.worker.coordinator_url = coord_url.to_string();
            worker_cfg.worker.worker_id = Some("w-m13b1-linux-thin-target".to_string());
            worker_cfg.worker.max_concurrent_jobs = 2;
            worker_cfg.worker.allow_root = true;
            worker_cfg.worker.enable_cgu_sharding = false;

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
                shutdown_tx: Some(shutdown_tx),
                task: Some(task),
                _dir: dir,
            }
        }

        async fn shutdown(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.task.take() {
                handle.await.unwrap().unwrap();
            }
        }
    }

    pub async fn verify_linux_thin_target_virtual_sysroot_build() {
        let coord_dir = TempDir::new().unwrap();
        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let _coord_task = AbortOnDrop(tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, Arc::clone(&state)).await;
        }));

        let channel: Channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();
        let mut exec = ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let worker = RealWorkerGuard::spawn(&coord_url);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if st.workers.len() == 1 {
                assert!(
                    st.workers[0]
                        .toolchains
                        .iter()
                        .any(|tc| tc.supports_sysroot_lld_linking),
                    "Linux worker must advertise supports_sysroot_lld_linking=true"
                );
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for worker");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let ws = TempDir::new().unwrap();
        fs::write(
            ws.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"core_lib\", \"app_bin\"]\n",
        )
        .unwrap();
        fs::create_dir_all(ws.path().join("core_lib/src")).unwrap();
        fs::write(
            ws.path().join("core_lib/Cargo.toml"),
            "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("core_lib/src/lib.rs"),
            "pub fn value() -> i32 { 42 }\n",
        )
        .unwrap();
        fs::create_dir_all(ws.path().join("app_bin/src")).unwrap();
        fs::write(
            ws.path().join("app_bin/Cargo.toml"),
            "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
        )
        .unwrap();
        fs::write(
            ws.path().join("app_bin/src/main.rs"),
            "fn main() { println!(\"m13b1-linux-thin-target:{}\", core_lib::value()); }\n",
        )
        .unwrap();
        let env = ClientTestEnv::new().await;
        let trace_path = env.client_data_dir.parent().unwrap().join("trace.jsonl");
        let cfg_path = ws.path().join("shardc.toml");
        fs::write(
            &cfg_path,
            format!(
                "[client]\ncoordinator_url = \"{coord_url}\"\ntrace_file = \"{}\"\n",
                trace_path.display()
            ),
        )
        .unwrap();

        let out = env
            .shardc_command(
                ws.path(),
                &[
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "cargo",
                    "build",
                    "--release",
                ],
            )
            .output()
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "Linux thin ./target regression build failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let thin_target_release = ws.path().join("target/shardc/release");
        let rlib_stubs: Vec<PathBuf> = WalkDir::new(&thin_target_release)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file()
                    && e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("libcore_lib-") && n.ends_with(".rlib"))
            })
            .map(|e| e.into_path())
            .collect();
        assert!(!rlib_stubs.is_empty(), "expected core_lib .rlib thin ./target stub");
        for stub in rlib_stubs {
            assert_eq!(fs::symlink_metadata(&stub).unwrap().len(), STUB_FILE_LEN as u64);
            assert!(read_stub_file(&stub).unwrap().is_some());
        }

        let app_bin = thin_target_release.join("app_bin");
        let bin_out = Command::new(&app_bin).output().await.unwrap();
        assert!(bin_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&bin_out.stdout).trim(),
            "m13b1-linux-thin-target:42"
        );

        let trace_contents =
            fs::read_to_string(&trace_path).expect("trace_file must be written by cargo build");
        let records: Vec<TraceRecord> = trace_contents
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<TraceRecord>(l).expect("valid TraceRecord JSONL line"))
            .collect();
        let app_rec = records
            .iter()
            .find(|r| r.crate_name.as_deref() == Some("app_bin"))
            .unwrap_or_else(|| panic!("expected TraceRecord for app_bin in {records:?}"));
        assert!(
            matches!(app_rec.outcome.as_str(), "remote_miss" | "remote_hit"),
            "expected app_bin to execute remotely, got outcome={:?} (fallback_reason={:?})",
            app_rec.outcome,
            app_rec.fallback_reason,
        );
        assert_eq!(
            app_rec.link_mode.as_deref(),
            Some("client_virtual_sysroot"),
            "expected app_bin to link with ClientVirtualSysroot"
        );

        env.shutdown_daemon().await;
        worker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m13b1_e2e_framework_dag_propagation_and_linux_thin_target_regression_check() {
    // 1. Target-aware OS runtime library classification for Darwin vs Linux.
    assert!(is_standard_os_runtime_lib_for_target(
        "System",
        "aarch64-apple-darwin"
    ));
    assert!(!is_standard_os_runtime_lib_for_target(
        "System",
        "x86_64-unknown-linux-gnu"
    ));
    for linux_rt in ["c", "m", "pthread"] {
        assert!(is_standard_os_runtime_lib_for_target(
            linux_rt,
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!is_standard_os_runtime_lib_for_target(
            linux_rt,
            "aarch64-apple-darwin"
        ));
    }
    assert!(!is_standard_os_runtime_lib_for_target(
        "CoreFoundation",
        "aarch64-apple-darwin"
    ));

    // 2. DagStore dependency chain: app -> mid -> sys_crate (-l framework=CoreFoundation -l dylib=System).
    let tmp = TempDir::new().unwrap();
    let dag = DagStore::new(tmp.path().join("dag"));
    let sys_src_dir = tmp.path().join("sys_src");
    fs::create_dir_all(&sys_src_dir).unwrap();
    fs::write(sys_src_dir.join("lib.rs"), "pub fn init() {}\n").unwrap();

    let sys_args: Vec<String> = [
        "--crate-name",
        "sys_crate",
        "--crate-type",
        "rlib",
        "-l",
        "framework=CoreFoundation",
        "-l",
        "dylib=System",
        "lib.rs",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    let sys_cli_libs = match classify_rustc_args_for_host(
        &sys_args,
        &sys_src_dir,
        Some(&sys_src_dir),
        None,
        None,
        &[],
        Some("aarch64-apple-darwin"),
    ) {
        Classification::RemoteEligible(remote) => remote.cli_native_libs,
        other => panic!("expected RemoteEligible for Darwin rlib sys_crate, got {other:?}"),
    };
    let expected_cf = NativeLibSpec {
        kind: NativeLibKind::Framework,
        name: "CoreFoundation".to_string(),
        verbatim: false,
        bundle: false,
    };
    let expected_sys = NativeLibSpec {
        kind: NativeLibKind::Dylib,
        name: "System".to_string(),
        verbatim: false,
        bundle: false,
    };
    assert_eq!(sys_cli_libs, vec![expected_cf.clone(), expected_sys.clone()]);

    let deps0 = tmp.path().join("deps0");
    let deps1 = tmp.path().join("deps1");
    let sys_rlib = deps0.join("libsys_crate-111.rlib");
    let sys_rmeta = deps0.join("libsys_crate-111.rmeta");
    let sys_rlib_digest = write_and_hash(&sys_rlib, b"sys_crate rlib");
    let sys_rmeta_digest = write_and_hash(&sys_rmeta, b"sys_crate rmeta");
    dag.record(&sys_rlib_digest, &[]).unwrap();
    dag.record(&sys_rmeta_digest, &[]).unwrap();
    dag.record_bidirectional_pair(
        "libsys_crate-111.rlib",
        &sys_rlib_digest,
        "libsys_crate-111.rmeta",
        &sys_rmeta_digest,
    )
    .unwrap();
    let recorded_sys_libs = filter_native_libs_for_dag_record(&sys_cli_libs, false);
    dag.record_native_libs(&sys_rlib_digest, &recorded_sys_libs)
        .unwrap();

    let mid_rlib = deps1.join("libmid-222.rlib");
    let mid_rmeta = deps1.join("libmid-222.rmeta");
    let mid_rlib_digest = write_and_hash(&mid_rlib, b"mid rlib");
    let mid_rmeta_digest = write_and_hash(&mid_rmeta, b"mid rmeta");
    let mid_deps = vec![DepEntry {
        filename: "libsys_crate-111.rlib".to_string(),
        digest: sys_rlib_digest,
        artifact_kind: ArtifactKind::Rlib,
    }];
    dag.record(&mid_rlib_digest, &mid_deps).unwrap();
    dag.record(&mid_rmeta_digest, &mid_deps).unwrap();
    dag.record_bidirectional_pair(
        "libmid-222.rlib",
        &mid_rlib_digest,
        "libmid-222.rmeta",
        &mid_rmeta_digest,
    )
    .unwrap();

    let app_externs = vec![DirectExtern {
        arg_idx: 0,
        attached_eq: false,
        prefix_with_eq: "mid=".to_string(),
        crate_name: "mid".to_string(),
        path: mid_rlib,
    }];
    let search_dirs = vec![
        SearchDir { path: deps0, idx: 0 },
        SearchDir { path: deps1, idx: 1 },
    ];
    for prefer_rmeta in [false, true] {
        let resolved = dag
            .resolve_transitive_closure_with_mode(&app_externs, &search_dirs, prefer_rmeta)
            .unwrap();
        assert_eq!(
            resolved.native_libs,
            vec![expected_cf.clone(), expected_sys.clone()],
            "prefer_rmeta={prefer_rmeta}"
        );
    }

    // 3. linked_glibc_compatible_for_request: accepts (None, None) for Darwin, fails closed on Linux.
    let g235 = GlibcVersion {
        major: 2,
        minor: 35,
    };
    let g239 = GlibcVersion {
        major: 2,
        minor: 39,
    };
    let darwin_req_none =
        sample_sysroot_execute_request("aarch64-apple-darwin", None, Vec::new(), Vec::new());
    let darwin_req_some = sample_sysroot_execute_request(
        "aarch64-apple-darwin",
        Some(g235),
        Vec::new(),
        Vec::new(),
    );
    let linux_req_some = sample_sysroot_execute_request(
        "x86_64-unknown-linux-gnu",
        Some(g235),
        Vec::new(),
        Vec::new(),
    );
    let linux_req_none =
        sample_sysroot_execute_request("x86_64-unknown-linux-gnu", None, Vec::new(), Vec::new());

    let res_with_glibc = |linked_glibc: Option<GlibcVersion>| ActionResult {
        exit_code: 0,
        stdout: Vec::new(),
        stderr: Vec::new(),
        outputs: Vec::new(),
        linked_glibc,
        orig_compile_ms: 0,
        orig_worker_speed_score: 0.0,
        embeds_canonical_src_path: false,
        embeds_canonical_out_path: false,
    };

    assert!(linked_glibc_compatible_for_request(
        &darwin_req_none,
        &res_with_glibc(None)
    ));
    assert!(!linked_glibc_compatible_for_request(
        &darwin_req_none,
        &res_with_glibc(Some(g235))
    ));
    assert!(!linked_glibc_compatible_for_request(
        &darwin_req_some,
        &res_with_glibc(None)
    ));

    assert!(linked_glibc_compatible_for_request(
        &linux_req_some,
        &res_with_glibc(Some(g235))
    ));
    assert!(!linked_glibc_compatible_for_request(
        &linux_req_some,
        &res_with_glibc(Some(g239))
    ));
    assert!(!linked_glibc_compatible_for_request(
        &linux_req_some,
        &res_with_glibc(None)
    ));
    assert!(!linked_glibc_compatible_for_request(
        &linux_req_none,
        &res_with_glibc(Some(g235))
    ));
    assert!(!linked_glibc_compatible_for_request(
        &linux_req_none,
        &res_with_glibc(None)
    ));

    // 4. Genuine Linux ClientVirtualSysroot thin ./target regression check.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    linux_thin_target_regression::verify_linux_thin_target_virtual_sysroot_build().await;
}
