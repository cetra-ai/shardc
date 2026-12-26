use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_cache::LEGACY_NAMESPACE;
use shardc::action_key::{analyze_bitcode_sharding, compute_action_key};
use shardc::cas::{encode_blob_chunks, encode_inline_blob};
use shardc::config::Config;
use shardc::coordinator::auth::{AuthRole, CreateTokenParams};
use shardc::coordinator::metrics::render_prometheus_metrics;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignCJob, AssignJob, CJobCompleted, CObjectResult, ClangToolchainInfo,
    CoordinatorToWorker, DriverKind, ExecuteCRequest, ExecuteEvent, ExecuteRequest, GlibcVersion,
    InlineBlob, InputFile, InputKind, JobCompleted, JobExecutionError, JobPipelinedMetadata,
    LinkMode, MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION, RenewSessionLeaseRequest,
    RustdocMergeMode, ToolchainInfo, WorkerRegister, WorkerToCoordinator, coordinator_to_worker,
    execute_event, worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_TIMEOUT: Duration = Duration::from_secs(2);
const NO_DISPATCH_WINDOW_MS: u64 = 80;
const TEST_COMMIT_HASH: &str = "4d91de4e48198da2e33413efdcd9cd2cc0c46688";

fn run_openssl(args: &[&str], context: &str) {
    let out = Command::new("openssl")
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
            "/CN=shardc-singleflight-test-ca",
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
    _owned_dir: TempDir,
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
    async fn start_http_legacy() -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.enable_bitcode_sharding = false;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);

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
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.tls_cert = Some(server_pem);
        coord_cfg.coordinator.tls_key = Some(server_key);
        coord_cfg.coordinator.multi_tenant = true;
        coord_cfg.coordinator.crates_io_fetch = false;
        coord_cfg.coordinator.require_sandboxed_workers = Some(false);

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

    async fn connect_http_channel(&self) -> Channel {
        Endpoint::from_shared(self.coord_url.clone())
            .unwrap()
            .connect_timeout(TEST_TIMEOUT)
            .connect()
            .await
            .unwrap()
    }

    async fn connect_channel_with_secret(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(self.ca_pem.as_deref(), None, Some(secret), false)
                .unwrap();
        transport
            .connect_channel(&self.coord_url, TEST_TIMEOUT, None)
            .await
            .unwrap()
    }

    fn exec_client<T>(channel: T) -> ExecutionServiceClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        ExecutionServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client<T>(channel: T) -> CasServiceClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        CasServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn worker_client<T>(channel: T) -> WorkerServiceClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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

fn sample_toolchain() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.85.0".to_string(),
        commit_hash: TEST_COMMIT_HASH.to_string(),
        commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1.7".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: true,
        llvm_targets: vec!["x86_64".to_string()],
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

fn sample_clang() -> ClangToolchainInfo {
    ClangToolchainInfo {
        clang_version: "19.1.7".to_string(),
        version_banner: "clang version 19.1.7".to_string(),
        supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
        supported_languages: vec!["c".to_string()],
        target_capabilities: Vec::new(),
    }
}

struct MockWorker {
    tx: mpsc::Sender<WorkerToCoordinator>,
    inbound: tonic::Streaming<CoordinatorToWorker>,
}

impl MockWorker {
    async fn connect<T>(
        channel: T,
        worker_id: &str,
        max_concurrent_jobs: u32,
        glibc_minor: u32,
        supports_native_linking: bool,
    ) -> Self
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        let mut wrk = TestCoordinator::worker_client(channel);
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(64);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: max_concurrent_jobs.max(1),
                max_concurrent_jobs,
                toolchains: vec![sample_toolchain()],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: glibc_minor,
                }),
                auto_install_toolchains: false,
                speed_score: 5.0,
                rtt_ms: 1.0,
                supports_tree_bundles: false,
                supports_native_linking,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: "default".to_string(),
                sandbox_mode: String::new(),
                supports_manifest_dir_mount: false,
                supports_out_dir_mount: false,
                supports_workspace_layout: false,
                supports_ws_manifest: false,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_ws_extra_files: false,
                clang: Some(sample_clang()),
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
        let reg = tokio::time::timeout(TEST_TIMEOUT, inbound.message())
            .await
            .expect("timed out waiting for WorkerRegistered")
            .unwrap()
            .unwrap();
        assert!(matches!(
            reg.msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));
        Self { tx, inbound }
    }

    async fn recv_msg(&mut self) -> coordinator_to_worker::Msg {
        tokio::time::timeout(TEST_TIMEOUT, self.inbound.message())
            .await
            .expect("timed out waiting for CoordinatorToWorker")
            .unwrap()
            .expect("worker session ended unexpectedly")
            .msg
            .expect("CoordinatorToWorker missing msg")
    }

    async fn recv_assign_job(&mut self) -> AssignJob {
        match self.recv_msg().await {
            coordinator_to_worker::Msg::AssignJob(aj) => aj,
            other => panic!("expected AssignJob, got {other:?}"),
        }
    }

    async fn recv_assign_c_job(&mut self) -> AssignCJob {
        match self.recv_msg().await {
            coordinator_to_worker::Msg::AssignCJob(aj) => aj,
            other => panic!("expected AssignCJob, got {other:?}"),
        }
    }

    async fn recv_cancel_job(&mut self) -> String {
        match self.recv_msg().await {
            coordinator_to_worker::Msg::CancelJob(cj) => cj.job_id,
            other => panic!("expected CancelJob, got {other:?}"),
        }
    }

    async fn assert_no_message_within(&mut self, wait_ms: u64) {
        let res = tokio::time::timeout(Duration::from_millis(wait_ms), self.inbound.message()).await;
        assert!(
            res.is_err(),
            "expected no worker message within {wait_ms}ms, got {res:?}"
        );
    }

    async fn send_job_completed(
        &self,
        job_id: &str,
        exit_code: i32,
        stderr: Vec<u8>,
        outputs: Vec<OutputFile>,
        inline_outputs: Vec<InlineBlob>,
    ) {
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id.to_string(),
                    result: Some(ActionResult {
                        exit_code,
                        stdout: Vec::new(),
                        stderr,
                        outputs,
                        linked_glibc: None,
                        orig_compile_ms: 10,
                        orig_worker_speed_score: 5.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 10,
                    inline_outputs,
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();
    }

    async fn send_pipelined_rmeta(&self, job_id: &str, rel_path: &str, rmeta_bytes: &[u8]) -> OutputFile {
        let (out_file, inline_blob) = make_output_file_and_blob(rel_path, rmeta_bytes);
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                    JobPipelinedMetadata {
                        job_id: job_id.to_string(),
                        metadata: Some(out_file.clone()),
                        json_artifact_line: format!("{{\"artifact\":\"{rel_path}\"}}\n")
                            .into_bytes(),
                        inline_blob: Some(inline_blob),
                        defer_slot_release: false,
                    },
                )),
            })
            .await
            .unwrap();
        out_file
    }

    async fn send_job_error(&self, job_id: &str, reason: &str) {
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobError(JobExecutionError {
                    job_id: job_id.to_string(),
                    reason: reason.to_string(),
                })),
            })
            .await
            .unwrap();
    }

    async fn send_c_job_completed(
        &self,
        job_id: &str,
        rel_path: &str,
        obj_bytes: &[u8],
    ) -> OutputFile {
        let (out_file, inline_blob) = make_output_file_and_blob(rel_path, obj_bytes);
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::CJobCompleted(CJobCompleted {
                    job_id: job_id.to_string(),
                    result: Some(CObjectResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        object_file: Some(out_file.clone()),
                    }),
                    duration_ms: 12,
                    inline_object: Some(inline_blob),
                    embeds_canonical_path: false,
                })),
            })
            .await
            .unwrap();
        out_file
    }
}

fn make_output_file_and_blob(rel_path: &str, bytes: &[u8]) -> (OutputFile, InlineBlob) {
    let digest = blake3::hash(bytes).to_hex().to_string();
    let out_file = OutputFile {
        rel_path: rel_path.to_string(),
        digest: digest.clone(),
        size_bytes: bytes.len() as u64,
        is_executable: false,
    };
    let inline = encode_inline_blob(digest, bytes.to_vec());
    (out_file, inline)
}

async fn upload_cas_bytes<T>(
    cas: &mut CasServiceClient<T>,
    data: &[u8],
    session_id: &str,
) -> String
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    let digest = blake3::hash(data).to_hex().to_string();
    let mut chunks = encode_blob_chunks(&digest, data).unwrap();
    if !session_id.is_empty()
        && let Some(first) = chunks.first_mut()
    {
        first.session_id = session_id.to_string();
    }
    let resp = cas
        .upload_blob(tokio_stream::iter(chunks))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.digest, digest);
    digest
}

async fn renew_session<T>(cas: &mut CasServiceClient<T>, session_id: &str)
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<tonic::codegen::StdError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    cas.renew_session_lease(RenewSessionLeaseRequest {
        session_id: session_id.to_string(),
    })
    .await
    .unwrap();
}

fn make_rust_exec_request(
    crate_name: &str,
    src_digest: &str,
    session_id: &str,
    omit_output_blobs: bool,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.85.0".to_string(),
        rustc_commit_hash: TEST_COMMIT_HASH.to_string(),
        rustc_commit_date: "2025-02-17".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "19.1.7".to_string(),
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
            digest: src_digest.to_string(),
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
        omit_output_blobs,
        session_id: session_id.to_string(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: DriverKind::Rustc as i32,
        rustdoc_merge_mode: RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

fn make_c_exec_request(tag: &str, session_id: &str) -> ExecuteCRequest {
    let pp_bytes = format!("# 1 \"{tag}.c\"\nint fn_{tag}(void) {{ return 7; }}\n").into_bytes();
    let pp_digest = blake3::hash(&pp_bytes).to_hex().to_string();
    let pp_len = pp_bytes.len() as u64;
    ExecuteCRequest {
        protocol_version: PROTOCOL_VERSION,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        deployment_target: String::new(),
        language: "c".to_string(),
        compile_flags: vec!["-O2".to_string()],
        preprocessed_digest: pp_digest.clone(),
        preprocessed_size_bytes: pp_len,
        inline_preprocessed: Some(encode_inline_blob(pp_digest, pp_bytes)),
        output_rel_path: format!("{tag}.o"),
        no_cache: false,
        session_id: session_id.to_string(),
        local_idle_slots: 0,
        prefer_remote_queue: false,
        msvc_compat_version: String::new(),
    }
}

async fn poll_waiters_eq(state: &CoordinatorState, expected: usize) {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let actual = state.in_flight_compiles.metrics().waiters;
        if actual == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for singleflight waiters == {expected}, last {actual}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn poll_in_flight_eq(state: &CoordinatorState, expected: usize) {
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let actual = state.in_flight_compiles.metrics().in_flight;
        if actual == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for singleflight in_flight == {expected}, last {actual}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn recv_execute_event(stream: &mut tonic::Streaming<ExecuteEvent>) -> ExecuteEvent {
    tokio::time::timeout(TEST_TIMEOUT, stream.message())
        .await
        .expect("timed out waiting for ExecuteEvent")
        .expect("Execute stream returned gRPC error")
        .expect("Execute stream ended unexpectedly")
}

async fn recv_completed_event(
    stream: &mut tonic::Streaming<ExecuteEvent>,
) -> (ActionResult, Vec<InlineBlob>) {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for Completed event")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without Completed");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(execute_event::Event::Completed(res)) => return (res, ev.inline_blobs),
            other => panic!("expected Completed, got {other:?}"),
        }
    }
}

async fn recv_terminal_event(stream: &mut tonic::Streaming<ExecuteEvent>) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for terminal ExecuteEvent")
            .expect("Execute stream returned error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return other,
            None => panic!("empty ExecuteEvent"),
        }
    }
}

async fn recv_assign_from_two(
    w0: &mut MockWorker,
    w1: &mut MockWorker,
) -> (usize, AssignJob) {
    tokio::select! {
        msg0 = w0.inbound.message() => {
            let msg = msg0.unwrap().unwrap().msg.unwrap();
            match msg {
                coordinator_to_worker::Msg::AssignJob(aj) => (0, aj),
                other => panic!("expected AssignJob on w0, got {other:?}"),
            }
        }
        msg1 = w1.inbound.message() => {
            let msg = msg1.unwrap().unwrap().msg.unwrap();
            match msg {
                coordinator_to_worker::Msg::AssignJob(aj) => (1, aj),
                other => panic!("expected AssignJob on w1, got {other:?}"),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_execute_coalesces_concurrent_misses_and_serves_both_with_per_caller_inline_blobs_and_session_pins()
 {
    let coord = TestCoordinator::start_http_legacy().await;
    let mut worker = MockWorker::connect(coord.connect_http_channel().await, "w-sf-1", 2, 35, false).await;
    let mut cas = TestCoordinator::cas_client(coord.connect_http_channel().await);
    let mut exec1 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let mut exec2 = TestCoordinator::exec_client(coord.connect_http_channel().await);

    let src_digest = upload_cas_bytes(&mut cas, b"pub fn alpha() -> u32 { 1 }\n", "").await;
    renew_session(&mut cas, "sess-1").await;
    renew_session(&mut cas, "sess-2").await;

    let req1 = make_rust_exec_request("sf_basic", &src_digest, "sess-1", true);
    let req2 = make_rust_exec_request("sf_basic", &src_digest, "sess-2", false);
    assert_eq!(compute_action_key(&req1), compute_action_key(&req2));

    let mut s1 = exec1.execute(req1).await.unwrap().into_inner();
    let assign = worker.recv_assign_job().await;

    let mut s2 = exec2.execute(req2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;

    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;
    let metrics = coord.state.in_flight_compiles.metrics();
    assert_eq!(metrics.in_flight, 1);
    assert_eq!(metrics.waiters, 1);
    assert_eq!(metrics.coalesced_total, 1);

    let (rlib_out, rlib_inline) = make_output_file_and_blob("libsf_basic.rlib", b"rlib-payload-bytes");
    let (d_out, d_inline) = make_output_file_and_blob("sf_basic.d", b"sf_basic.rlib: src/lib.rs\n");
    let rlib_digest = rlib_out.digest.clone();
    let d_digest = d_out.digest.clone();

    worker
        .send_job_completed(
            &assign.job_id,
            0,
            Vec::new(),
            vec![rlib_out, d_out],
            vec![rlib_inline, d_inline],
        )
        .await;

    let (res1, blobs1) = recv_completed_event(&mut s1).await;
    let (res2, blobs2) = recv_completed_event(&mut s2).await;
    assert_eq!(res1.exit_code, 0);
    assert_eq!(res2.exit_code, 0);

    let digests1: HashSet<String> = blobs1.into_iter().map(|b| b.digest).collect();
    let digests2: HashSet<String> = blobs2.into_iter().map(|b| b.digest).collect();
    assert!(
        !digests1.contains(&rlib_digest),
        "omit_output_blobs=true caller should omit .rlib inline blob"
    );
    assert!(
        digests1.contains(&d_digest),
        "omit_output_blobs=true caller should keep non-stub .d inline blob"
    );
    assert!(
        digests2.contains(&rlib_digest) && digests2.contains(&d_digest),
        "omit_output_blobs=false caller should receive both .rlib and .d inline blobs"
    );

    assert!(
        coord
            .state
            .session_has_pinned_digest_in(LEGACY_NAMESPACE, "sess-1", &rlib_digest)
    );
    assert!(
        coord
            .state
            .session_has_pinned_digest_in(LEGACY_NAMESPACE, "sess-2", &rlib_digest)
    );

    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;

    let prom = render_prometheus_metrics(&coord.state);
    assert!(
        prom.contains("shardc_singleflight_coalesced_total 1"),
        "missing coalesced_total in:\n{prom}"
    );
    assert!(
        prom.contains("shardc_singleflight_in_flight 0"),
        "missing in_flight 0 in:\n{prom}"
    );
    assert!(
        prom.contains("shardc_singleflight_waiters 0"),
        "missing waiters 0 in:\n{prom}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_execute_replays_accepted_and_pipelined_rmeta_to_live_and_late_joining_followers() {
    let coord = TestCoordinator::start_http_legacy().await;
    let mut worker = MockWorker::connect(coord.connect_http_channel().await, "w-sf-2", 2, 35, false).await;
    let mut cas = TestCoordinator::cas_client(coord.connect_http_channel().await);
    let mut exec1 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let mut exec2 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let mut exec3 = TestCoordinator::exec_client(coord.connect_http_channel().await);

    let src_digest = upload_cas_bytes(&mut cas, b"pub fn pipe() -> u32 { 2 }\n", "").await;
    let req1 = make_rust_exec_request("sf_pipe", &src_digest, "", false);
    let req2 = make_rust_exec_request("sf_pipe", &src_digest, "", false);
    let req3 = make_rust_exec_request("sf_pipe", &src_digest, "", false);

    let mut s1 = exec1.execute(req1).await.unwrap().into_inner();
    let assign = worker.recv_assign_job().await;

    let s1_ev1 = recv_execute_event(&mut s1).await;
    assert!(matches!(
        s1_ev1.event,
        Some(execute_event::Event::AcceptedJobId(ref id)) if id == &assign.job_id
    ));

    // Caller 2 joins before JobPipelinedMetadata.
    let mut s2 = exec2.execute(req2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;
    let s2_ev1 = recv_execute_event(&mut s2).await;
    assert!(matches!(
        s2_ev1.event,
        Some(execute_event::Event::AcceptedJobId(ref id)) if id == &assign.job_id
    ));

    let rmeta_bytes = b"mock-rmeta-pipelined-bytes";
    let rmeta_out = worker
        .send_pipelined_rmeta(&assign.job_id, "libsf_pipe.rmeta", rmeta_bytes)
        .await;
    let rmeta_digest = rmeta_out.digest.clone();

    let s1_ev2 = recv_execute_event(&mut s1).await;
    assert!(matches!(
        s1_ev2.event,
        Some(execute_event::Event::PipelinedMetadata(_))
    ));
    assert!(s1_ev2.inline_blobs.iter().any(|b| b.digest == rmeta_digest));

    let s2_ev2 = recv_execute_event(&mut s2).await;
    assert!(matches!(
        s2_ev2.event,
        Some(execute_event::Event::PipelinedMetadata(_))
    ));
    assert!(s2_ev2.inline_blobs.iter().any(|b| b.digest == rmeta_digest));

    // Caller 3 (late-joining follower) joins AFTER .rmeta was emitted and BEFORE JobCompleted.
    let mut s3 = exec3.execute(req3).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 2).await;

    let s3_ev1 = recv_execute_event(&mut s3).await;
    assert!(matches!(
        s3_ev1.event,
        Some(execute_event::Event::AcceptedJobId(ref id)) if id == &assign.job_id
    ));
    let s3_ev2 = recv_execute_event(&mut s3).await;
    assert!(matches!(
        s3_ev2.event,
        Some(execute_event::Event::PipelinedMetadata(_))
    ));
    assert!(
        s3_ev2.inline_blobs.iter().any(|b| b.digest == rmeta_digest),
        "late-joining follower must receive .rmeta inline blob on replay"
    );

    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    let (rlib_out, rlib_inline) = make_output_file_and_blob("libsf_pipe.rlib", b"rlib-final-bytes");
    let rlib_digest = rlib_out.digest.clone();
    let rmeta_inline = encode_inline_blob(rmeta_digest.clone(), rmeta_bytes.to_vec());

    worker
        .send_job_completed(
            &assign.job_id,
            0,
            Vec::new(),
            vec![rlib_out, rmeta_out],
            vec![rlib_inline, rmeta_inline],
        )
        .await;

    let (res1, _) = recv_completed_event(&mut s1).await;
    let (res2, blobs2) = recv_completed_event(&mut s2).await;
    let (res3, blobs3) = recv_completed_event(&mut s3).await;
    assert_eq!(res1.exit_code, 0);
    assert_eq!(res2.exit_code, 0);
    assert_eq!(res3.exit_code, 0);

    let d2: HashSet<String> = blobs2.into_iter().map(|b| b.digest).collect();
    let d3: HashSet<String> = blobs3.into_iter().map(|b| b.digest).collect();
    assert!(d2.contains(&rlib_digest) && !d2.contains(&rmeta_digest));
    assert!(d3.contains(&rlib_digest) && !d3.contains(&rmeta_digest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_execute_leader_disconnect_keeps_worker_job_alive_for_follower_and_all_disconnect_cancels()
 {
    let coord = TestCoordinator::start_http_legacy().await;
    let mut worker = MockWorker::connect(coord.connect_http_channel().await, "w-sf-3", 2, 35, false).await;
    let mut cas = TestCoordinator::cas_client(coord.connect_http_channel().await);
    let mut exec1 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let mut exec2 = TestCoordinator::exec_client(coord.connect_http_channel().await);

    let src_digest = upload_cas_bytes(&mut cas, b"pub fn disc() -> u32 { 3 }\n", "").await;

    // Part A: leader drops, follower stays -> worker finishes job and follower succeeds.
    let req_a1 = make_rust_exec_request("sf_disc_a", &src_digest, "", false);
    let req_a2 = make_rust_exec_request("sf_disc_a", &src_digest, "", false);

    let s1_a = exec1.execute(req_a1).await.unwrap().into_inner();
    let assign_a = worker.recv_assign_job().await;

    let mut s2_a = exec2.execute(req_a2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;

    drop(s1_a);
    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    let (rlib_a, inline_a) = make_output_file_and_blob("libsf_disc_a.rlib", b"rlib-disc-a");
    worker
        .send_job_completed(&assign_a.job_id, 0, Vec::new(), vec![rlib_a], vec![inline_a])
        .await;

    let (res_a2, _) = recv_completed_event(&mut s2_a).await;
    assert_eq!(res_a2.exit_code, 0);
    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;

    // Part B: leader drops (no CancelJob), then follower drops -> CancelJob and registry clean.
    let req_b1 = make_rust_exec_request("sf_disc_b", &src_digest, "", false);
    let req_b2 = make_rust_exec_request("sf_disc_b", &src_digest, "", false);

    let s1_b = exec1.execute(req_b1).await.unwrap().into_inner();
    let assign_b = worker.recv_assign_job().await;

    let s2_b = exec2.execute(req_b2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;

    drop(s1_b);
    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    drop(s2_b);
    let canceled_id = worker.recv_cancel_job().await;
    assert_eq!(canceled_id, assign_b.job_id);
    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_execute_transient_worker_failure_releases_follower_to_fallback_while_compile_error_is_shared()
 {
    let coord = TestCoordinator::start_http_legacy().await;
    let mut worker = MockWorker::connect(coord.connect_http_channel().await, "w-sf-4", 1, 35, false).await;
    let mut cas = TestCoordinator::cas_client(coord.connect_http_channel().await);
    let mut exec1 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let mut exec2 = TestCoordinator::exec_client(coord.connect_http_channel().await);

    let src_digest = upload_cas_bytes(&mut cas, b"pub fn fail_test() {}\n", "").await;

    // Part A: deterministic compile error (exit_code = 1) is shared across leader and follower.
    let req_err1 = make_rust_exec_request("sf_err", &src_digest, "", false);
    let req_err2 = make_rust_exec_request("sf_err", &src_digest, "", false);
    let mut s1_err = exec1.execute(req_err1).await.unwrap().into_inner();
    let assign_err = worker.recv_assign_job().await;

    let mut s2_err = exec2.execute(req_err2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;
    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    worker
        .send_job_completed(
            &assign_err.job_id,
            1,
            b"error[E0425]".to_vec(),
            Vec::new(),
            Vec::new(),
        )
        .await;

    let (r1, _) = recv_completed_event(&mut s1_err).await;
    let (r2, _) = recv_completed_event(&mut s2_err).await;
    assert_eq!(r1.exit_code, 1);
    assert_eq!(r1.stderr, b"error[E0425]");
    assert_eq!(r2.exit_code, 1);
    assert_eq!(r2.stderr, b"error[E0425]");

    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;

    // Part B: transient worker JobError -> leader fails after excluding worker, follower falls back and succeeds.
    let req_fb1 = make_rust_exec_request("sf_fallback", &src_digest, "", false);
    let req_fb2 = make_rust_exec_request("sf_fallback", &src_digest, "", false);
    let mut s1_fb = exec1.execute(req_fb1).await.unwrap().into_inner();
    let assign_fb1 = worker.recv_assign_job().await;

    let mut s2_fb = exec2.execute(req_fb2).await.unwrap().into_inner();
    poll_waiters_eq(&coord.state, 1).await;

    worker
        .send_job_error(&assign_fb1.job_id, "transient sandbox failure")
        .await;

    let term1 = recv_terminal_event(&mut s1_fb).await;
    assert!(
        matches!(term1, execute_event::Event::UnavailableReason(_)),
        "leader should receive UnavailableReason after single-worker retry exclusion, got {term1:?}"
    );

    let assign_fb2 = worker.recv_assign_job().await;
    assert_ne!(assign_fb2.job_id, assign_fb1.job_id);

    let (rlib_fb, inline_fb) = make_output_file_and_blob("libsf_fallback.rlib", b"rlib-fallback-ok");
    worker
        .send_job_completed(&assign_fb2.job_id, 0, Vec::new(), vec![rlib_fb], vec![inline_fb])
        .await;

    let (r_fb2, _) = recv_completed_event(&mut s2_fb).await;
    assert_eq!(r_fb2.exit_code, 0);
    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_execute_isolates_tenants_no_cache_and_cross_glibc_bounds_and_evicts_on_purge() {
    let pki_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(pki_dir.path());
    let coord = TestCoordinator::start_https_multitenant(ca_pem, server_pem, server_key).await;

    let tok_a = create_token(&coord, AuthRole::Tenant, Some("tenant-a"), &["default"], "ta");
    let tok_b = create_token(&coord, AuthRole::Tenant, Some("tenant-b"), &["default"], "tb");
    let tok_w = create_token(&coord, AuthRole::Worker, None, &["default"], "wrk");

    let mut w_235 = MockWorker::connect(
        coord.connect_channel_with_secret(&tok_w).await,
        "w-glibc-235",
        1,
        35,
        true,
    )
    .await;
    let mut w_239 = MockWorker::connect(
        coord.connect_channel_with_secret(&tok_w).await,
        "w-glibc-239",
        1,
        39,
        true,
    )
    .await;

    let mut exec_a1 = TestCoordinator::exec_client(coord.connect_channel_with_secret(&tok_a).await);
    let mut exec_a2 = TestCoordinator::exec_client(coord.connect_channel_with_secret(&tok_a).await);
    let mut exec_b = TestCoordinator::exec_client(coord.connect_channel_with_secret(&tok_b).await);

    let src_bytes = b"pub fn multi() -> u32 { 42 }\n".to_vec();
    let src_digest = blake3::hash(&src_bytes).to_hex().to_string();
    let inline_src = encode_inline_blob(src_digest.clone(), src_bytes);

    let make_inline_req = |crate_name: &str| {
        let mut r = make_rust_exec_request(crate_name, &src_digest, "", false);
        r.inline_inputs = vec![inline_src.clone()];
        r
    };

    // 1. Tenant isolation: Tenant A and Tenant B submit identical action_key -> 2 distinct AssignJobs.
    let req_ta = make_inline_req("sf_tenant_iso");
    let req_tb = make_inline_req("sf_tenant_iso");
    assert_eq!(compute_action_key(&req_ta), compute_action_key(&req_tb));

    let mut s_ta = exec_a1.execute(req_ta).await.unwrap().into_inner();
    let (idx_1, job_1) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    let mut s_tb = exec_b.execute(req_tb).await.unwrap().into_inner();
    let (idx_2, job_2) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    assert_ne!(idx_1, idx_2);
    assert_ne!(job_1.job_id, job_2.job_id);
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 0);

    let (out_t, inl_t) = make_output_file_and_blob("libsf_tenant_iso.rlib", b"tenant-rlib");
    let workers = [&mut w_235, &mut w_239];
    workers[idx_1]
        .send_job_completed(&job_1.job_id, 0, Vec::new(), vec![out_t.clone()], vec![inl_t.clone()])
        .await;
    workers[idx_2]
        .send_job_completed(&job_2.job_id, 0, Vec::new(), vec![out_t], vec![inl_t])
        .await;
    assert_eq!(recv_completed_event(&mut s_ta).await.0.exit_code, 0);
    assert_eq!(recv_completed_event(&mut s_tb).await.0.exit_code, 0);

    // 2. --no-cache isolation: Tenant A submits cacheable + no_cache=true concurrently -> 2 AssignJobs.
    let req_nc_1 = make_inline_req("sf_no_cache_iso");
    let mut req_nc_2 = make_inline_req("sf_no_cache_iso");
    req_nc_2.no_cache = true;

    let mut s_nc1 = exec_a1.execute(req_nc_1).await.unwrap().into_inner();
    let (idx_nc1, job_nc1) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    let mut s_nc2 = exec_a2.execute(req_nc_2).await.unwrap().into_inner();
    let (idx_nc2, job_nc2) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    assert_ne!(idx_nc1, idx_nc2);
    assert_ne!(job_nc1.job_id, job_nc2.job_id);
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 0);

    let (out_nc, inl_nc) = make_output_file_and_blob("libsf_no_cache_iso.rlib", b"nc-rlib");
    let workers = [&mut w_235, &mut w_239];
    workers[idx_nc1]
        .send_job_completed(&job_nc1.job_id, 0, Vec::new(), vec![out_nc.clone()], vec![inl_nc.clone()])
        .await;
    workers[idx_nc2]
        .send_job_completed(&job_nc2.job_id, 0, Vec::new(), vec![out_nc], vec![inl_nc])
        .await;
    assert_eq!(recv_completed_event(&mut s_nc1).await.0.exit_code, 0);
    assert_eq!(recv_completed_event(&mut s_nc2).await.0.exit_code, 0);

    // 3. Cross-glibc proc-macro isolation: max_worker_glibc (2,35) then (2,39).
    let mut req_pm_235 = make_inline_req("sf_proc_macro");
    req_pm_235.link_mode = LinkMode::WorkerNativeLibc as i32;
    req_pm_235.normalized_args = vec![
        "--crate-name".to_string(),
        "sf_proc_macro".to_string(),
        "--crate-type".to_string(),
        "proc-macro".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/lib.rs".to_string(),
    ];
    let mut req_pm_239 = req_pm_235.clone();
    req_pm_235.max_worker_glibc = Some(GlibcVersion {
        major: 2,
        minor: 35,
    });
    req_pm_239.max_worker_glibc = Some(GlibcVersion {
        major: 2,
        minor: 39,
    });
    assert_eq!(
        compute_action_key(&req_pm_235),
        compute_action_key(&req_pm_239)
    );

    let mut s_pm1 = exec_a1.execute(req_pm_235).await.unwrap().into_inner();
    let job_pm1 = w_235.recv_assign_job().await;

    let mut s_pm2 = exec_a2.execute(req_pm_239).await.unwrap().into_inner();
    let job_pm2 = w_239.recv_assign_job().await;
    assert_ne!(job_pm1.job_id, job_pm2.job_id);
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 0);

    let (out_pm, inl_pm) = make_output_file_and_blob("libsf_proc_macro.so", b"proc-macro-so");
    w_235
        .send_job_completed(&job_pm1.job_id, 0, Vec::new(), vec![out_pm.clone()], vec![inl_pm.clone()])
        .await;
    w_239
        .send_job_completed(&job_pm2.job_id, 0, Vec::new(), vec![out_pm], vec![inl_pm])
        .await;
    assert_eq!(recv_completed_event(&mut s_pm1).await.0.exit_code, 0);
    assert_eq!(recv_completed_event(&mut s_pm2).await.0.exit_code, 0);

    // 4. Sharding eligibility isolation: allow_cgu_sharding=true vs false -> 2 distinct AssignJobs.
    let mut req_sh_yes = make_inline_req("sf_sharding_iso");
    req_sh_yes.normalized_args = vec![
        "--crate-name".to_string(),
        "sf_sharding_iso".to_string(),
        "--crate-type".to_string(),
        "rlib".to_string(),
        "-C".to_string(),
        "opt-level=2".to_string(),
        "--edition".to_string(),
        "2021".to_string(),
        "--out-dir".to_string(),
        "/__shardc__/emit".to_string(),
        "/__shardc__/src/lib.rs".to_string(),
    ];
    req_sh_yes.allow_cgu_sharding = true;
    let mut req_sh_no = req_sh_yes.clone();
    req_sh_no.allow_cgu_sharding = false;
    assert!(analyze_bitcode_sharding(&req_sh_yes).eligible);
    assert!(!analyze_bitcode_sharding(&req_sh_no).eligible);
    assert_eq!(
        compute_action_key(&req_sh_yes),
        compute_action_key(&req_sh_no)
    );

    let mut s_sh1 = exec_a1.execute(req_sh_yes).await.unwrap().into_inner();
    let (idx_sh1, job_sh1) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    let mut s_sh2 = exec_a2.execute(req_sh_no).await.unwrap().into_inner();
    let (idx_sh2, job_sh2) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    assert_ne!(idx_sh1, idx_sh2);
    assert_ne!(job_sh1.job_id, job_sh2.job_id);
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 0);

    let (out_sh, inl_sh) = make_output_file_and_blob("libsf_sharding_iso.rlib", b"sh-rlib");
    let workers = [&mut w_235, &mut w_239];
    workers[idx_sh1]
        .send_job_completed(&job_sh1.job_id, 0, Vec::new(), vec![out_sh.clone()], vec![inl_sh.clone()])
        .await;
    workers[idx_sh2]
        .send_job_completed(&job_sh2.job_id, 0, Vec::new(), vec![out_sh], vec![inl_sh])
        .await;
    assert_eq!(recv_completed_event(&mut s_sh1).await.0.exit_code, 0);
    assert_eq!(recv_completed_event(&mut s_sh2).await.0.exit_code, 0);

    // 5. Purge eviction: purge_tenant_cache evicts in-flight entry so new request dispatches separately.
    let req_p1 = make_inline_req("sf_purge_evict");
    let req_p2 = make_inline_req("sf_purge_evict");

    let mut s_p1 = exec_a1.execute(req_p1).await.unwrap().into_inner();
    let (idx_p1, job_p1) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    assert_eq!(coord.state.in_flight_compiles.metrics().in_flight, 1);

    coord.state.purge_tenant_cache("tenant-a").unwrap();
    assert_eq!(coord.state.in_flight_compiles.metrics().in_flight, 0);

    let mut s_p2 = exec_a2.execute(req_p2).await.unwrap().into_inner();
    let (idx_p2, job_p2) = recv_assign_from_two(&mut w_235, &mut w_239).await;
    assert_ne!(idx_p1, idx_p2);
    assert_ne!(job_p1.job_id, job_p2.job_id);
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 0);

    let (out_p, inl_p) = make_output_file_and_blob("libsf_purge_evict.rlib", b"purge-rlib");
    let workers = [&mut w_235, &mut w_239];
    workers[idx_p1]
        .send_job_completed(&job_p1.job_id, 0, Vec::new(), vec![out_p.clone()], vec![inl_p.clone()])
        .await;
    workers[idx_p2]
        .send_job_completed(&job_p2.job_id, 0, Vec::new(), vec![out_p], vec![inl_p])
        .await;
    assert_eq!(recv_completed_event(&mut s_p1).await.0.exit_code, 0);
    assert_eq!(recv_completed_event(&mut s_p2).await.0.exit_code, 0);
    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_c_coalesces_concurrent_misses_and_handles_leader_drop_and_all_drop_cancellation() {
    let coord = TestCoordinator::start_http_legacy().await;
    let mut worker = MockWorker::connect(coord.connect_http_channel().await, "w-sf-c", 2, 35, false).await;
    let mut cas = TestCoordinator::cas_client(coord.connect_http_channel().await);
    let exec1 = TestCoordinator::exec_client(coord.connect_http_channel().await);
    let exec2 = TestCoordinator::exec_client(coord.connect_http_channel().await);

    renew_session(&mut cas, "sess-c1").await;
    renew_session(&mut cas, "sess-c2").await;

    // 1. Coalescing: Caller 1 (cache_hit=false) + Caller 2 (cache_hit=true), both pin object digest.
    let req1 = make_c_exec_request("c_coalesce", "sess-c1");
    let req2 = make_c_exec_request("c_coalesce", "sess-c2");

    let mut c1_client = exec1.clone();
    let mut c2_client = exec2.clone();
    let c1_task = tokio::spawn(async move { c1_client.execute_c(req1).await.unwrap().into_inner() });
    let assign_1 = worker.recv_assign_c_job().await;

    let c2_task = tokio::spawn(async move { c2_client.execute_c(req2).await.unwrap().into_inner() });
    poll_waiters_eq(&coord.state, 1).await;
    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    let obj_bytes_1 = b"\x7fELF-mock-c-obj-1";
    let obj_out_1 = worker
        .send_c_job_completed(&assign_1.job_id, "c_coalesce.o", obj_bytes_1)
        .await;

    let resp_1 = tokio::time::timeout(TEST_TIMEOUT, c1_task)
        .await
        .expect("timed out waiting for c1")
        .unwrap();
    let resp_2 = tokio::time::timeout(TEST_TIMEOUT, c2_task)
        .await
        .expect("timed out waiting for c2")
        .unwrap();

    assert!(!resp_1.cache_hit);
    assert!(resp_1.fallback_reason.is_empty());
    assert_eq!(
        resp_1.result.as_ref().unwrap().object_file.as_ref().unwrap().digest,
        obj_out_1.digest
    );
    assert_eq!(resp_1.inline_object.as_ref().unwrap().digest, obj_out_1.digest);

    assert!(resp_2.cache_hit);
    assert!(resp_2.fallback_reason.is_empty());
    assert_eq!(
        resp_2.result.as_ref().unwrap().object_file.as_ref().unwrap().digest,
        obj_out_1.digest
    );
    assert_eq!(resp_2.inline_object.as_ref().unwrap().digest, obj_out_1.digest);

    assert!(
        coord
            .state
            .session_has_pinned_digest_in(LEGACY_NAMESPACE, "sess-c1", &obj_out_1.digest)
    );
    assert!(
        coord
            .state
            .session_has_pinned_digest_in(LEGACY_NAMESPACE, "sess-c2", &obj_out_1.digest)
    );
    assert_eq!(coord.state.in_flight_compiles.metrics().coalesced_total, 1);

    // 2. Leader drop with live follower: job stays alive and follower succeeds.
    let req_ld1 = make_c_exec_request("c_leader_drop", "sess-c1");
    let req_ld2 = make_c_exec_request("c_leader_drop", "sess-c2");

    let mut ld1_client = exec1.clone();
    let mut ld2_client = exec2.clone();
    let ld1_task = tokio::spawn(async move { ld1_client.execute_c(req_ld1).await });
    let assign_2 = worker.recv_assign_c_job().await;

    let ld2_task = tokio::spawn(async move { ld2_client.execute_c(req_ld2).await.unwrap().into_inner() });
    poll_waiters_eq(&coord.state, 1).await;

    ld1_task.abort();
    let _ = ld1_task.await;
    worker.assert_no_message_within(NO_DISPATCH_WINDOW_MS).await;

    let obj_bytes_2 = b"\x7fELF-mock-c-obj-2";
    let obj_out_2 = worker
        .send_c_job_completed(&assign_2.job_id, "c_leader_drop.o", obj_bytes_2)
        .await;

    let resp_ld2 = tokio::time::timeout(TEST_TIMEOUT, ld2_task)
        .await
        .expect("timed out waiting for follower after leader drop")
        .unwrap();
    assert!(resp_ld2.cache_hit);
    assert!(resp_ld2.fallback_reason.is_empty());
    assert_eq!(resp_ld2.inline_object.as_ref().unwrap().digest, obj_out_2.digest);

    // 3. All-drop cancellation: abort both tasks -> worker receives CancelJob and metrics return to 0.
    let req_ad1 = make_c_exec_request("c_all_drop", "sess-c1");
    let req_ad2 = make_c_exec_request("c_all_drop", "sess-c2");

    let mut ad1_client = exec1;
    let mut ad2_client = exec2;
    let ad1_task = tokio::spawn(async move { ad1_client.execute_c(req_ad1).await });
    let assign_3 = worker.recv_assign_c_job().await;

    let ad2_task = tokio::spawn(async move { ad2_client.execute_c(req_ad2).await });
    poll_waiters_eq(&coord.state, 1).await;

    ad1_task.abort();
    ad2_task.abort();
    let _ = ad1_task.await;
    let _ = ad2_task.await;

    let canceled_id = worker.recv_cancel_job().await;
    assert_eq!(canceled_id, assign_3.job_id);
    poll_in_flight_eq(&coord.state, 0).await;
    poll_waiters_eq(&coord.state, 0).await;
}
