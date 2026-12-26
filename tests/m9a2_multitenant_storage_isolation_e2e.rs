#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use shardc::action_cache::PUBLIC_NAMESPACE;
use shardc::action_key::compute_action_key;
use shardc::cas::{decompress_chunk, encode_blob_chunks};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BatchDownloadBlobsRequest, BlobChunk, CObjectResult, CratesIoHint,
    DownloadBlobRequest, ExecuteEvent, ExecuteRequest, ExecuteShardsRequest,
    FindMissingBlobsRequest, GetActionResultRequest, GetCObjectResultRequest,
    GetClusterStatusRequest, GlibcVersion, InputFile, InputKind, JobCompleted, LinkMode,
    MAX_GRPC_MESSAGE_BYTES, MissingBlobsEvent, OutputFile, PROTOCOL_VERSION, PrepareActionRequest,
    PutCObjectResultRequest, ReleaseSessionLeaseRequest, RenewSessionLeaseRequest, ToolchainInfo,
    UploadBlobLiveStage, WorkerRegister, WorkerSummary, WorkerToCoordinator,
    batch_download_blob_event, coordinator_to_worker, execute_event, execute_shards_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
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
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);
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

    fn worker_client(channel: CoordinatorChannel) -> WorkerServiceClient<CoordinatorChannel> {
        WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_worker_ready(
        &self,
        admin_exec_client: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = admin_exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && !w.toolchains.is_empty()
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

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    worker_id_prefix: Option<&str>,
    label: &str,
) -> (String, AuthTokenSecret) {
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
            quotas: None,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap();
    (created.record.token_id, created.plaintext_token)
}

async fn upload_cas_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    data: &[u8],
) -> String {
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

fn sample_toolchain(commit_hash: &str) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.85.0".to_string(),
        commit_hash: commit_hash.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: false,
        cranelift_supported: false,
        supports_darwin_lld_linking: false,
        supports_msvc_lld_linking: false,
        clippy_supported: false,
        rustdoc_supported: false,
        supports_bundled_rust_lld: false,
        supports_dtlto_leader: false,
        supports_fast_rmeta: false,
    }
}

fn make_mock_bin_execute_request(commit_hash: &str) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.85.0".to_string(),
        rustc_commit_hash: commit_hash.to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1".to_string(),
        normalized_args: vec![
            "--crate-type".to_string(),
            "bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
        ],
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
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::WorkerNativeLibc as i32,
        min_worker_glibc: None,
        max_worker_glibc: Some(GlibcVersion {
            major: 2,
            minor: 39,
        }),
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

fn make_real_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.commit_hash.clone(),
        rustc_commit_date: tc.commit_date.clone(),
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple.clone(),
        llvm_version: tc.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }],
        no_cache: false,
        client_glibc: None,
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

fn make_garbage_chunk0(digest: &str, total_size: u64, byte: u8) -> BlobChunk {
    BlobChunk {
        digest: digest.to_string(),
        total_size,
        offset: 0,
        zstd_data: zstd::bulk::compress(&[byte], 1).unwrap(),
        raw_len: 1,
        session_id: String::new(),
    }
}

async fn connect_mock_worker(
    coord: &TestCoordinator,
    secret: &AuthTokenSecret,
    worker_id: &str,
    commit_hash: &str,
    tenant_pool: &str,
    supports_conditional_overlapped_upload: bool,
) -> (
    mpsc::Sender<WorkerToCoordinator>,
    tonic::Streaming<shardc::proto::CoordinatorToWorker>,
) {
    let ch = coord.connect_channel_with_secret(secret).await;
    let mut wrk = TestCoordinator::worker_client(ch);
    let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(16);
    tx.send(WorkerToCoordinator {
        msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
            worker_id: worker_id.to_string(),
            cpu_cores: 4,
            max_concurrent_jobs: 4,
            toolchains: vec![sample_toolchain(commit_hash)],
            glibc_version: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            auto_install_toolchains: false,
            speed_score: 1.0,
            rtt_ms: 0.0,
            supports_tree_bundles: false,
            supports_native_linking: true,
            cas_advertise_url: String::new(),
            supports_conditional_overlapped_upload,
            tenant_pool: tenant_pool.to_string(),
            ..Default::default()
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

async fn recv_execute_terminal(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> (ActionResult, Vec<shardc::proto::InlineBlob>) {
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
            Some(execute_event::Event::Completed(res)) => return (res, ev.inline_blobs),
            other => panic!("expected ExecuteEvent::Completed, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a2_e2e_zero_oracle_pop_cas_and_partitioned_action_cache() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.crates_io_fetch = false;
            cfg.coordinator.queue_wait_ms = 2000;
            cfg.coordinator.cgu_shard_min_duration_ms = 2000;
        },
    )
    .await;

    let (_adm_id, admin_secret) =
        create_token(&coord, AuthRole::Admin, None, &[], None, "t1-admin");
    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["shared"],
        None,
        "t1-acme",
    );
    let (_globex_id, globex_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("globex"),
        &["shared"],
        None,
        "t1-globex",
    );
    let (_pw_id, pw_secret) =
        create_token(&coord, AuthRole::Prewarmer, None, &["shared"], None, "t1-pw");
    let (_wrk_id, worker_secret) =
        create_token(&coord, AuthRole::Worker, None, &["shared"], None, "t1-worker");
    let worker_token_file = write_auth_token_file(
        &sec_dir.path().join("worker.token"),
        worker_secret.as_str(),
    );

    let worker_id = "w-m9a2-shared-1";
    let worker = RealWorkerHandle::spawn(
        &coord.coord_url,
        worker_id,
        Some(ca_pem),
        Some(worker_token_file),
        Some("shared".to_string()),
    );

    let admin_ch = coord.connect_channel_with_secret(&admin_secret).await;
    let mut admin_exec = TestCoordinator::exec_client(admin_ch);
    let worker_summary = coord
        .wait_for_worker_ready(&mut admin_exec, worker_id)
        .await;
    let tc = worker_summary.toolchains[0].clone();

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch);

    let globex_ch = coord.connect_channel_with_secret(&globex_secret).await;
    let mut globex_cas = TestCoordinator::cas_client(globex_ch.clone());
    let mut globex_exec = TestCoordinator::exec_client(globex_ch);

    let pw_ch = coord.connect_channel_with_secret(&pw_secret).await;
    let mut pw_cas = TestCoordinator::cas_client(pw_ch.clone());
    let mut pw_exec = TestCoordinator::exec_client(pw_ch);

    // Tenant A uploads private blob D_secret, runs a real remote build, and populates C-AC.
    let secret_bytes = b"acme-confidential-secret-blob-payload-0123456789abcdef".to_vec();
    let d_secret = upload_cas_bytes(&mut acme_cas, &secret_bytes).await;
    let missing_digest = blake3::hash(b"never-uploaded-anywhere").to_hex().to_string();

    let acme_src = b"pub fn acme_secret_fn() -> u32 { 77 }\n";
    let acme_src_digest = upload_cas_bytes(&mut acme_cas, acme_src).await;
    let acme_req = make_real_rlib_execute_request(&tc, "acme_secret_crate", acme_src_digest);
    let acme_action_key = compute_action_key(&acme_req);

    let mut acme_stream = acme_exec
        .execute(acme_req)
        .await
        .unwrap()
        .into_inner();
    let (acme_res, _) = recv_execute_terminal(&mut acme_stream, Duration::from_secs(30)).await;
    assert_eq!(acme_res.exit_code, 0);
    assert!(!acme_res.outputs.is_empty());

    let acme_ac_hit = acme_exec
        .get_action_result(GetActionResultRequest {
            action_key: acme_action_key.clone(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(acme_ac_hit.hit);

    let c_key = blake3::hash(b"acme-c-object-key-1").to_hex().to_string();
    let acme_c_obj = CObjectResult {
        exit_code: 0,
        stdout: Vec::new(),
        stderr: Vec::new(),
        object_file: Some(OutputFile {
            rel_path: "secret.o".to_string(),
            digest: d_secret.clone(),
            size_bytes: secret_bytes.len() as u64,
            is_executable: false,
        }),
    };
    assert!(
        acme_exec
            .put_c_object_result(PutCObjectResultRequest {
                cache_key: c_key.clone(),
                result: Some(acme_c_obj.clone()),
                inline_object: None,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .stored
    );
    assert!(
        acme_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key.clone(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );

    // Tenant B receives uniform missing/not-found across all 7 blob-referencing RPCs + AC/C-AC RPCs.
    // 1. FindMissingBlobs([D_secret])
    let globex_fmb = globex_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![d_secret.clone()],
            crates_io_hints: Vec::new(),
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(globex_fmb.missing_digests, vec![d_secret.clone()]);

    // 2. DownloadBlob(D_secret) -> Code::NotFound
    let dl_err = download_cas_bytes(&mut globex_cas, &d_secret)
        .await
        .unwrap_err();
    assert_eq!(dl_err.code(), Code::NotFound);

    // 3. BatchDownloadBlobs([D_secret]) -> NotFoundDigest(D_secret)
    let mut bdl = globex_cas
        .batch_download_blobs(BatchDownloadBlobsRequest {
            digests: vec![d_secret.clone()],
            preferred_zstd_level: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let bdl_ev = bdl.message().await.unwrap().unwrap();
    assert!(matches!(
        bdl_ev.event,
        Some(batch_download_blob_event::Event::NotFoundDigest(ref d)) if d == &d_secret
    ));
    assert!(bdl.message().await.unwrap().is_none());

    // 4. PrepareAction referencing D_secret + acme_action_key -> hit = false, missing_digests = [D_secret]
    let prep = globex_exec
        .prepare_action(PrepareActionRequest {
            skip_action_cache: false,
            action_key: acme_action_key.clone(),
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
            digests: vec![d_secret.clone()],
            crates_io_hints: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!prep.hit);
    assert_eq!(prep.missing_digests, vec![d_secret.clone()]);

    // 5. Execute referencing D_secret in manifest -> MissingBlobsEvent([D_secret])
    let mut globex_exec_req =
        make_real_rlib_execute_request(&tc, "globex_probe", d_secret.clone());
    let mut ex_stream = globex_exec
        .execute(globex_exec_req.clone())
        .await
        .unwrap()
        .into_inner();
    let ex_ev = ex_stream.message().await.unwrap().unwrap();
    assert!(matches!(
        ex_ev.event,
        Some(execute_event::Event::MissingBlobs(MissingBlobsEvent { ref digests }))
            if digests == &vec![d_secret.clone()]
    ));

    // 6. ExecuteShards referencing D_secret (with max_remote_shards = 2, valid commit hash,
    //    estimated_duration_ms >= cgu_shard_min_duration_ms) -> MissingBlobsEvent([D_secret])
    globex_exec_req.estimated_duration_ms = 5_000;
    assert!(!globex_exec_req.rustc_commit_hash.is_empty());
    assert_ne!(globex_exec_req.rustc_commit_hash, "unknown");
    let mut shards_stream = globex_exec
        .execute_shards(ExecuteShardsRequest {
            base_request: Some(globex_exec_req),
            exclude_worker_id: None,
            max_remote_shards: 2,
            explicit_codegen_units: None,
            inject_lto_off: false,
            remap_overrides: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let shards_ev = shards_stream.message().await.unwrap().unwrap();
    assert!(matches!(
        shards_ev.event,
        Some(execute_shards_event::Event::MissingBlobs(MissingBlobsEvent { ref digests }))
            if digests == &vec![d_secret.clone()]
    ));

    // 7. PutCObjectResult with wrong size AND right size BOTH match nonexistent digest error.
    let put_c_err_missing = globex_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: c_key.clone(),
            result: Some(CObjectResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                object_file: Some(OutputFile {
                    rel_path: "probe.o".to_string(),
                    digest: missing_digest,
                    size_bytes: 123,
                    is_executable: false,
                }),
            }),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    let put_c_err_wrong_size = globex_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: c_key.clone(),
            result: Some(CObjectResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                object_file: Some(OutputFile {
                    rel_path: "probe.o".to_string(),
                    digest: d_secret.clone(),
                    size_bytes: secret_bytes.len() as u64 + 77,
                    is_executable: false,
                }),
            }),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    let put_c_err_right_size = globex_exec
        .put_c_object_result(PutCObjectResultRequest {
            cache_key: c_key.clone(),
            result: Some(acme_c_obj),
            inline_object: None,
            session_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(put_c_err_missing.code(), Code::FailedPrecondition);
    assert_eq!(put_c_err_missing.message(), "object blob missing from CAS");
    assert_eq!(put_c_err_wrong_size.code(), put_c_err_missing.code());
    assert_eq!(put_c_err_wrong_size.message(), put_c_err_missing.message());
    assert_eq!(put_c_err_right_size.code(), put_c_err_missing.code());
    assert_eq!(put_c_err_right_size.message(), put_c_err_missing.message());

    // 8. GetActionResult & GetCObjectResult with Tenant A's keys return hit: false for Tenant B.
    assert!(
        !globex_exec
            .get_action_result(GetActionResultRequest {
                action_key: acme_action_key.clone(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );
    assert!(
        !globex_exec
            .get_c_object_result(GetCObjectResultRequest {
                cache_key: c_key,
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );

    // Proof-of-Possession deduplication: Tenant B uploads real bytes of D_secret;
    // DownloadBlob(D_secret) now succeeds for Tenant B without duplicating physical CAS files.
    let physical_blobs_before = coord.state.cas.stats().blob_count;
    let uploaded_digest = upload_cas_bytes(&mut globex_cas, &secret_bytes).await;
    assert_eq!(uploaded_digest, d_secret);
    assert_eq!(
        coord.state.cas.stats().blob_count,
        physical_blobs_before,
        "PoP upload must deduplicate physical blob on disk"
    );
    assert_eq!(
        download_cas_bytes(&mut globex_cas, &d_secret).await.unwrap(),
        secret_bytes
    );

    // "public" tier: Prewarmer uploads D_pub + writes Rust AC entry via real Execute.
    let pub_bytes = b"public-prewarmed-shared-blob-0123456789".to_vec();
    let d_pub = upload_cas_bytes(&mut pw_cas, &pub_bytes).await;

    let pw_src = b"pub fn public_shared_helper() -> u32 { 42 }\n";
    let pw_src_digest = upload_cas_bytes(&mut pw_cas, pw_src).await;
    let pw_req = make_real_rlib_execute_request(&tc, "public_shared_crate", pw_src_digest);
    let pub_action_key = compute_action_key(&pw_req);

    let mut pw_stream = pw_exec.execute(pw_req).await.unwrap().into_inner();
    let (pw_res, _) = recv_execute_terminal(&mut pw_stream, Duration::from_secs(30)).await;
    assert_eq!(pw_res.exit_code, 0);
    assert!(!pw_res.outputs.is_empty());

    for (name, cas, exec) in [
        ("acme", &mut acme_cas, &mut acme_exec),
        ("globex", &mut globex_cas, &mut globex_exec),
    ] {
        let fmb = cas
            .find_missing_blobs(FindMissingBlobsRequest {
                digests: vec![d_pub.clone()],
                crates_io_hints: Vec::new(),
                session_id: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            fmb.missing_digests.is_empty(),
            "{name} should see public blob {d_pub} as present, missing={:?}",
            fmb.missing_digests
        );
        assert_eq!(download_cas_bytes(cas, &d_pub).await.unwrap(), pub_bytes);
        let ac_hit = exec
            .get_action_result(GetActionResultRequest {
                action_key: pub_action_key.clone(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(ac_hit.hit, "{name} should hit public Rust AC entry");
    }

    // GetClusterStatus reports strictly private counts for Tenant A and Tenant B.
    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let acme_status = acme_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let globex_status = globex_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let pw_status = pw_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(globex_status.cas_blob_count, 1);
    assert_eq!(globex_status.cas_total_bytes, secret_bytes.len() as u64);
    assert_eq!(globex_status.action_cache_entries, 0);

    assert_eq!(acme_status.action_cache_entries, 1);
    assert_eq!(pw_status.action_cache_entries, 1);
    assert_eq!(admin_status.action_cache_entries, 2);
    assert!(acme_status.cas_blob_count >= 3);
    assert!(acme_status.cas_blob_count < admin_status.cas_blob_count);
    assert!(acme_status.cas_total_bytes < admin_status.cas_total_bytes);
    assert!(pw_status.cas_blob_count >= 3);

    worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a2_e2e_crates_io_hint_cannot_promote_private_blob_to_public() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_hits = Arc::new(AtomicUsize::new(0));
    let mock_hits_task = Arc::clone(&mock_hits);
    let mock_server_task = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = mock_listener.accept().await {
            mock_hits_task.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.crates_io_fetch = true;
            cfg.coordinator.crates_io_base_url = format!("http://{mock_addr}/crates");
        },
    )
    .await;

    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "t2-acme",
    );
    let (_globex_id, globex_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("globex"),
        &["default"],
        None,
        "t2-globex",
    );

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch);

    let globex_ch = coord.connect_channel_with_secret(&globex_secret).await;
    let mut globex_cas = TestCoordinator::cas_client(globex_ch.clone());
    let mut globex_exec = TestCoordinator::exec_client(globex_ch);

    // Tenant A uploads private blob D_priv (not in "public").
    let priv_bytes = b"tenant-a-private-source-bundle-bytes".to_vec();
    let d_priv = upload_cas_bytes(&mut acme_cas, &priv_bytes).await;
    let vis = coord.state.cas_visibility.as_ref().unwrap();
    assert!(!vis.is_public(&d_priv));
    assert!(vis.is_visible("acme", &d_priv));
    assert!(!vis.is_visible("globex", &d_priv));

    let forged_hint = CratesIoHint {
        bundle_digest: d_priv.clone(),
        crate_name: "forged-private-crate".to_string(),
        crate_version: "1.2.3".to_string(),
        package_sha256: "a".repeat(64),
    };

    // Tenant B calls FindMissingBlobs([D_priv]) with a forged CratesIoHint.
    let fmb = globex_cas
        .find_missing_blobs(FindMissingBlobsRequest {
            digests: vec![d_priv.clone()],
            crates_io_hints: vec![forged_hint.clone()],
            session_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fmb.missing_digests, vec![d_priv.clone()]);

    // Tenant B calls Execute referencing D_priv with the same forged CratesIoHint.
    let mut exec_req = make_mock_bin_execute_request("commit-t2");
    exec_req.input_manifest = vec![InputFile {
        canonical_path: "src".to_string(),
        kind: InputKind::TreeBundle as i32,
        is_executable: false,
        digest: d_priv.clone(),
        symlink_target: String::new(),
    }];
    exec_req.crates_io_hints = vec![forged_hint];
    let mut ex_stream = globex_exec.execute(exec_req).await.unwrap().into_inner();
    let ex_ev = ex_stream.message().await.unwrap().unwrap();
    assert!(matches!(
        ex_ev.event,
        Some(execute_event::Event::MissingBlobs(MissingBlobsEvent { ref digests }))
            if digests == &vec![d_priv.clone()]
    ));

    // D_priv stays missing for Tenant B and is NOT promoted to "public".
    let dl_err = download_cas_bytes(&mut globex_cas, &d_priv)
        .await
        .unwrap_err();
    assert_eq!(dl_err.code(), Code::NotFound);
    assert!(!vis.is_public(&d_priv));
    assert!(
        mock_hits.load(Ordering::SeqCst) >= 2,
        "expected CratesIoFetcher to query mock HTTP server instead of short-circuiting on physical CAS"
    );

    mock_server_task.abort();
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a2_e2e_worker_cas_download_scoping_and_output_provenance_blocks_exfil() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.queue_wait_ms = 500;
        },
    )
    .await;

    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["shared"],
        None,
        "t3-acme",
    );
    let (_globex_id, globex_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("globex"),
        &["shared"],
        None,
        "t3-globex",
    );
    let (_rogue_id, rogue_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["shared"],
        Some("rogue-"),
        "t3-rogue-worker",
    );

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch);

    let globex_ch = coord.connect_channel_with_secret(&globex_secret).await;
    let mut globex_cas = TestCoordinator::cas_client(globex_ch.clone());
    let mut globex_exec = TestCoordinator::exec_client(globex_ch);

    let rogue_ch = coord.connect_channel_with_secret(&rogue_secret).await;
    let mut rogue_cas = TestCoordinator::cas_client(rogue_ch);

    // Tenant A uploads secret blob D_secret (<= 4 MiB, and <= MAX_INLINE_OUTPUT_FILE_BYTES).
    let secret_bytes = b"tenant-a-secret-linked-binary-payload-9876543210".to_vec();
    let d_secret = upload_cas_bytes(&mut acme_cas, &secret_bytes).await;

    let (rogue_tx, mut rogue_in) = connect_mock_worker(
        &coord,
        &rogue_secret,
        "rogue-1",
        "commit-rogue",
        "shared",
        false,
    )
    .await;

    // Idle rogue worker cannot download Tenant A's private blob.
    let rogue_dl_err = download_cas_bytes(&mut rogue_cas, &d_secret)
        .await
        .unwrap_err();
    assert_eq!(rogue_dl_err.code(), Code::NotFound);

    // Attack (a): UploadBlobLive abort attack.
    let (abort_up_tx, abort_up_rx) = mpsc::channel::<BlobChunk>(4);
    abort_up_tx
        .send(make_garbage_chunk0(
            &d_secret,
            secret_bytes.len() as u64,
            0xFF,
        ))
        .await
        .unwrap();
    let mut abort_ack = rogue_cas
        .upload_blob_live(ReceiverStream::new(abort_up_rx))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        abort_ack.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );
    drop(abort_up_tx);
    while matches!(abort_ack.message().await, Ok(Some(_))) {}
    tokio::time::sleep(Duration::from_millis(50)).await;

    let abort_req = make_mock_bin_execute_request("commit-rogue");
    let abort_key = compute_action_key(&abort_req);
    let mut abort_exec_stream = globex_exec.execute(abort_req).await.unwrap().into_inner();
    let abort_job_id = match tokio::time::timeout(Duration::from_secs(5), rogue_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
        other => panic!("expected AssignJob for abort attack, got {other:?}"),
    };
    rogue_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: abort_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "app".to_string(),
                        digest: d_secret.clone(),
                        size_bytes: secret_bytes.len() as u64,
                        is_executable: true,
                    }],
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

    let mut saw_unavailable = false;
    while let Some(ev) = abort_exec_stream.message().await.unwrap() {
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => {}
            Some(execute_event::Event::UnavailableReason(_)) => {
                saw_unavailable = true;
                break;
            }
            other => panic!("expected UnavailableReason on aborted UploadBlobLive attack, got {other:?}"),
        }
    }
    assert!(saw_unavailable);
    assert_eq!(
        download_cas_bytes(&mut globex_cas, &d_secret)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert!(
        !globex_exec
            .get_action_result(GetActionResultRequest {
                action_key: abort_key,
                is_linked_binary: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );

    // Attack (b): Open-live inline_blobs exfil attack.
    let (open_up_tx, open_up_rx) = mpsc::channel::<BlobChunk>(4);
    open_up_tx
        .send(make_garbage_chunk0(
            &d_secret,
            secret_bytes.len() as u64,
            0xAA,
        ))
        .await
        .unwrap();
    let mut open_ack = rogue_cas
        .upload_blob_live(ReceiverStream::new(open_up_rx))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        open_ack.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );

    let exfil_req = make_mock_bin_execute_request("commit-rogue");
    let exfil_key = compute_action_key(&exfil_req);
    let mut exfil_exec_stream = globex_exec.execute(exfil_req).await.unwrap().into_inner();
    let exfil_job_id = match tokio::time::timeout(Duration::from_secs(5), rogue_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
        other => panic!("expected AssignJob for exfil attack, got {other:?}"),
    };
    rogue_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: exfil_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "app".to_string(),
                        digest: d_secret.clone(),
                        size_bytes: secret_bytes.len() as u64,
                        is_executable: true,
                    }],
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

    let (_exfil_res, inline_blobs) =
        recv_execute_terminal(&mut exfil_exec_stream, Duration::from_secs(5)).await;
    assert!(
        !inline_blobs.iter().any(|b| b.digest == d_secret),
        "open garbage UploadBlobLive must NOT exfiltrate D_secret via inline_blobs: {inline_blobs:?}"
    );
    assert!(inline_blobs.is_empty());

    // Abort/close the garbage UploadBlobLive stream before asserting DownloadBlob returns NotFound.
    drop(open_up_tx);
    while matches!(open_ack.message().await, Ok(Some(_))) {}
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(
        download_cas_bytes(&mut globex_cas, &d_secret)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert!(
        !globex_exec
            .get_action_result(GetActionResultRequest {
                action_key: exfil_key.clone(),
                is_linked_binary: true,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .hit
    );
    assert!(
        coord
            .state
            .action_cache
            .get_in("globex", &exfil_key)
            .unwrap()
            .is_none()
    );

    drop(rogue_tx);
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m9a2_e2e_live_upload_namespace_binding_public_eviction_budget_and_scoped_leases() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());

    // Coordinator 1: Live upload isolation + anti-piggyback + scoped session leases (max_sessions_per_tenant = 2).
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.max_sessions_per_tenant = 2;
            cfg.coordinator.max_cached_binary_bytes = 128 * 1024;
            cfg.coordinator.queue_wait_ms = 500;
        },
    )
    .await;

    let (_acme_id, acme_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "t4-acme",
    );
    let (_globex_id, globex_secret) = create_token(
        &coord,
        AuthRole::Tenant,
        Some("globex"),
        &["default"],
        None,
        "t4-globex",
    );
    let (_w1_id, w1_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w1-"),
        "t4-w1",
    );
    let (_w2_id, w2_secret) = create_token(
        &coord,
        AuthRole::Worker,
        None,
        &["default"],
        Some("w2-"),
        "t4-w2",
    );

    let acme_ch = coord.connect_channel_with_secret(&acme_secret).await;
    let mut acme_cas = TestCoordinator::cas_client(acme_ch.clone());
    let mut acme_exec = TestCoordinator::exec_client(acme_ch);

    let globex_ch = coord.connect_channel_with_secret(&globex_secret).await;
    let mut globex_cas = TestCoordinator::cas_client(globex_ch.clone());
    let mut globex_exec = TestCoordinator::exec_client(globex_ch);

    let w1_ch = coord.connect_channel_with_secret(&w1_secret).await;
    let mut w1_cas = TestCoordinator::cas_client(w1_ch);
    let (w1_tx, mut w1_in) =
        connect_mock_worker(&coord, &w1_secret, "w1-live", "commit-w1", "default", true).await;

    let w2_ch = coord.connect_channel_with_secret(&w2_secret).await;
    let mut w2_cas = TestCoordinator::cas_client(w2_ch);
    let (w2_tx, mut w2_in) =
        connect_mock_worker(&coord, &w2_secret, "w2-rogue", "commit-w2", "default", false).await;

    // 1. Live upload isolation & anti-piggyback.
    let live_size = 300 * 1024usize;
    let live_bytes: Vec<u8> = (0..live_size)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let d_live = blake3::hash(&live_bytes).to_hex().to_string();
    let split = 64 * 1024usize;
    let w1_chunk0 = BlobChunk {
        digest: d_live.clone(),
        total_size: live_bytes.len() as u64,
        offset: 0,
        zstd_data: zstd::bulk::compress(&live_bytes[..split], 1).unwrap(),
        raw_len: split as u32,
        session_id: String::new(),
    };
    let w1_chunk1 = BlobChunk {
        digest: String::new(),
        total_size: 0,
        offset: split as u64,
        zstd_data: zstd::bulk::compress(&live_bytes[split..], 1).unwrap(),
        raw_len: (live_bytes.len() - split) as u32,
        session_id: String::new(),
    };

    let (w1_live_tx, w1_live_rx) = mpsc::channel::<BlobChunk>(4);
    w1_live_tx.send(w1_chunk0).await.unwrap();
    let mut w1_live_ack = w1_cas
        .upload_blob_live(ReceiverStream::new(w1_live_rx))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        w1_live_ack.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );

    // Tenant A submits oversized linked-binary job routed to W1 ("commit-w1").
    let mut acme_live_stream = acme_exec
        .execute(make_mock_bin_execute_request("commit-w1"))
        .await
        .unwrap()
        .into_inner();
    let w1_job_id = match tokio::time::timeout(Duration::from_secs(5), w1_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
        other => panic!("expected AssignJob on W1, got {other:?}"),
    };
    w1_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: w1_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "app".to_string(),
                        digest: d_live.clone(),
                        size_bytes: live_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 15,
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let (_acme_res, acme_inlines) =
        recv_execute_terminal(&mut acme_live_stream, Duration::from_secs(5)).await;
    assert!(acme_inlines.is_empty());

    // W2 opens concurrent UploadBlobLive with garbage for D_live and completes Tenant B's job.
    let (w2_live_tx, w2_live_rx) = mpsc::channel::<BlobChunk>(4);
    w2_live_tx
        .send(make_garbage_chunk0(
            &d_live,
            live_bytes.len() as u64,
            0x55,
        ))
        .await
        .unwrap();
    let mut w2_live_ack = w2_cas
        .upload_blob_live(ReceiverStream::new(w2_live_rx))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        w2_live_ack.message().await.unwrap().unwrap().stage,
        UploadBlobLiveStage::Registered as i32
    );

    let mut globex_live_stream = globex_exec
        .execute(make_mock_bin_execute_request("commit-w2"))
        .await
        .unwrap()
        .into_inner();
    let w2_job_id = match tokio::time::timeout(Duration::from_secs(5), w2_in.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .msg
    {
        Some(coordinator_to_worker::Msg::AssignJob(aj)) => aj.job_id,
        other => panic!("expected AssignJob on W2, got {other:?}"),
    };
    w2_tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                job_id: w2_job_id,
                result: Some(ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "app".to_string(),
                        digest: d_live.clone(),
                        size_bytes: live_bytes.len() as u64,
                        is_executable: true,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                }),
                inline_outputs: Vec::new(),
                duration_ms: 15,
                dtlto_telemetry: None,
                dtlto_fallback: false,
                binary_delta: None,
                fast_rmeta_mismatch: false,
            })),
        })
        .await
        .unwrap();
    let _ = recv_execute_terminal(&mut globex_live_stream, Duration::from_secs(5)).await;

    // Tenant A starts streaming D_live live WHILE W1's upload is still open.
    let mut acme_cas_dl = acme_cas.clone();
    let d_live_acme = d_live.clone();
    let acme_dl_handle =
        tokio::spawn(async move { download_cas_bytes(&mut acme_cas_dl, &d_live_acme).await });

    // Tenant B attempts to read D_live concurrently while W2 is open, then W2 aborts.
    let mut globex_cas_dl = globex_cas.clone();
    let d_live_globex = d_live.clone();
    let globex_dl_handle =
        tokio::spawn(async move { download_cas_bytes(&mut globex_cas_dl, &d_live_globex).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(w2_live_tx);
    while matches!(w2_live_ack.message().await, Ok(Some(_))) {}
    let globex_dl_err = globex_dl_handle.await.unwrap().unwrap_err();
    assert!(
        matches!(globex_dl_err.code(), Code::DataLoss | Code::NotFound),
        "expected Tenant B download to abort/not-found without reading W1's stream, got {globex_dl_err:?}"
    );

    // W1 completes its live upload; Tenant A receives exact bytes and Tenant B still gets NotFound.
    w1_live_tx.send(w1_chunk1).await.unwrap();
    drop(w1_live_tx);
    let w1_commit_ack = w1_live_ack.message().await.unwrap().unwrap();
    assert_eq!(w1_commit_ack.stage, UploadBlobLiveStage::Committed as i32);

    let acme_got_live = acme_dl_handle.await.unwrap().unwrap();
    assert_eq!(acme_got_live, live_bytes);
    assert_eq!(
        download_cas_bytes(&mut globex_cas, &d_live)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // 2. Scoped session leases (max_sessions_per_tenant = 2).
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-1".to_string(),
        })
        .await
        .unwrap();
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-2".to_string(),
        })
        .await
        .unwrap();
    // Tenant B can independently renew identical session_id = "sess-1".
    globex_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-1".to_string(),
        })
        .await
        .unwrap();

    // Tenant A's 3rd active session fails with Code::ResourceExhausted.
    let acme_cap_err = acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-3".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(acme_cap_err.code(), Code::ResourceExhausted);

    // Tenant B can still open its own 2nd session ("sess-2") while Tenant A is at capacity.
    globex_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-2".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(
        globex_cas
            .renew_session_lease(RenewSessionLeaseRequest {
                session_id: "sess-3".to_string(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );

    // Releasing Tenant A's "sess-1" frees Tenant A's slot without releasing Tenant B's "sess-1".
    acme_cas
        .release_session_lease(ReleaseSessionLeaseRequest {
            session_id: "sess-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(
        globex_cas
            .renew_session_lease(RenewSessionLeaseRequest {
                session_id: "sess-3".to_string(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted,
        "releasing Tenant A's sess-1 must NOT release Tenant B's sess-1"
    );
    acme_cas
        .renew_session_lease(RenewSessionLeaseRequest {
            session_id: "sess-3".to_string(),
        })
        .await
        .unwrap();

    drop(w1_tx);
    drop(w2_tx);
    coord.shutdown().await;

    // 3. Protected "public" CAS budget on a small-CAS Coordinator.
    let cas_max_bytes = 256 * 1024u64;
    let cas_public_reserved_bytes = 128 * 1024u64;
    let coord_budget = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.cas_max_bytes = cas_max_bytes;
            cfg.coordinator.cas_public_reserved_bytes = cas_public_reserved_bytes;
        },
    )
    .await;

    let (_pw2_id, pw2_secret) = create_token(
        &coord_budget,
        AuthRole::Prewarmer,
        None,
        &["default"],
        None,
        "t4-pw-budget",
    );
    let (_acme2_id, acme2_secret) = create_token(
        &coord_budget,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        None,
        "t4-acme-budget",
    );

    let pw2_ch = coord_budget.connect_channel_with_secret(&pw2_secret).await;
    let mut pw2_cas = TestCoordinator::cas_client(pw2_ch);
    let acme2_ch = coord_budget.connect_channel_with_secret(&acme2_secret).await;
    let mut acme2_cas = TestCoordinator::cas_client(acme2_ch);

    // Prewarmer uploads 64 KiB D_pub FIRST (making it oldest in LRU).
    let pub_bytes = vec![0x42u8; 64 * 1024];
    let d_pub = upload_cas_bytes(&mut pw2_cas, &pub_bytes).await;

    // Tenant A uploads 300 KiB of private blobs (5 x 60 KiB).
    let mut priv_digests = Vec::new();
    for idx in 0..5u8 {
        let blob = vec![idx.wrapping_add(1); 60 * 1024];
        priv_digests.push(upload_cas_bytes(&mut acme2_cas, &blob).await);
    }

    // Advance past the 60s CAS_PIN_GRACE and evict to cas_max_bytes.
    let evicted = coord_budget
        .state
        .cas
        .evict_to_bytes_at(cas_max_bytes, Instant::now() + Duration::from_secs(120));
    assert!(evicted >= 2, "expected private blobs to be evicted, got {evicted}");
    assert!(coord_budget.state.cas.stats().total_bytes <= cas_max_bytes);

    let vis = coord_budget.state.cas_visibility.as_ref().unwrap();
    assert!(vis.is_public(&d_pub));
    assert_eq!(
        vis.namespace_stats(PUBLIC_NAMESPACE),
        (1, pub_bytes.len() as u64)
    );
    assert_eq!(download_cas_bytes(&mut pw2_cas, &d_pub).await.unwrap(), pub_bytes);
    assert_eq!(
        download_cas_bytes(&mut acme2_cas, &d_pub).await.unwrap(),
        pub_bytes
    );

    // Oldest private blobs were evicted and pruned from CasVisibilityStore.
    let (acme_count, _) = vis.namespace_stats("acme");
    assert!(
        acme_count < priv_digests.len() as u64,
        "expected evicted private blobs pruned from CasVisibilityStore, remaining count={acme_count}"
    );
    for evicted_digest in &priv_digests[..2] {
        assert!(!vis.is_visible("acme", evicted_digest));
        assert_eq!(
            download_cas_bytes(&mut acme2_cas, evicted_digest)
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
    }

    coord_budget.shutdown().await;
}
