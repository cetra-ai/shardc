#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::{encode_blob_chunks, encode_inline_blob};
use shardc::config::{
    Config, SANDBOX_MODE_KVM_MICROVM, SANDBOX_MODE_LINUX_NS, SANDBOX_MODE_NONE,
};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, BitcodeCguDone, BitcodeCguEmit, CJobCompleted, CObjectResult, ClangToolchainInfo,
    CoordinatorToWorker, ExecuteCRequest, ExecuteEvent, ExecuteRequest, GetClusterStatusRequest,
    GlibcVersion, HeartbeatAck, InputFile, InputKind, JobCompleted, LinkMode, ListWorkersRequest,
    MAX_GRPC_MESSAGE_BYTES, OutputFile, PROTOCOL_VERSION, ToolchainInfo, WorkerHeartbeat,
    WorkerRegister, WorkerToCoordinator, coordinator_to_worker, execute_event,
    worker_to_coordinator,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::bitcode::compress_bitcode_inline;
use shardc::worker::toolchain::{detect_glibc_version, discover_toolchains};
use shardc::worker::{WarmTenantsTracker, run_worker_with_warm_tenants};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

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
            "/CN=shardc-b1-test-ca",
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
    async fn start_http_legacy_with_config(configure: impl FnOnce(&mut Config)) -> Self {
        let owned_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(owned_dir.path().to_path_buf()),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        configure(&mut coord_cfg);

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
            ca_pem: Some(ca_pem),
            state,
            coord_task: Some(coord_task),
        }
    }

    async fn connect_http_channel(&self) -> Channel {
        Endpoint::from_shared(self.coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap()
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

    fn admin_client<T>(channel: T) -> AdminServiceClient<T>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        AdminServiceClient::new(channel)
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
}

fn create_token(
    coord: &TestCoordinator,
    role: AuthRole,
    tenant_id: Option<&str>,
    allowed_pools: &[&str],
    max_concurrent_jobs: Option<u32>,
    label: &str,
) -> AuthTokenSecret {
    let quotas = max_concurrent_jobs.map(|cap| TenantQuotas {
        max_concurrent_jobs: cap,
        ..TenantQuotas::starter()
    });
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
            quotas,
            expires_at_unix_secs: None,
            label: label.to_string(),
        })
        .unwrap()
        .plaintext_token
}

fn sample_toolchain(bitcode_supported: bool) -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.99.0".to_string(),
        commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
        commit_date: "2026-11-03".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "21.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: bitcode_supported,
        llvm_targets: if bitcode_supported {
            vec!["x86_64".to_string()]
        } else {
            Vec::new()
        },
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
    async fn connect_channel<T>(
        channel: T,
        worker_id: &str,
        tenant_pool: &str,
        sandbox_mode: &str,
        max_concurrent_jobs: u32,
        speed_score: f64,
        bitcode_supported: bool,
    ) -> Self
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<tonic::codegen::StdError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
    {
        let mut wrk = TestCoordinator::worker_client(channel);
        let (tx, rx) = mpsc::channel::<WorkerToCoordinator>(32);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores: 4,
                max_concurrent_jobs,
                toolchains: vec![sample_toolchain(bitcode_supported)],
                glibc_version: Some(GlibcVersion {
                    major: 2,
                    minor: 35,
                }),
                auto_install_toolchains: false,
                speed_score,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                tenant_pool: tenant_pool.to_string(),
                sandbox_mode: sandbox_mode.to_string(),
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
        let first = tokio::time::timeout(TEST_TIMEOUT, inbound.message())
            .await
            .expect("timed out waiting for WorkerRegistered")
            .unwrap()
            .unwrap();
        assert!(matches!(
            first.msg,
            Some(coordinator_to_worker::Msg::Registered(_))
        ));
        Self { tx, inbound }
    }

    async fn send_heartbeat(&self, ping_seq: u64, warm_tenants: Vec<String>) {
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                    active_jobs: 0,
                    speed_score: 5.0,
                    rtt_ms: 1.0,
                    ping_seq,
                    warm_tenants,
                })),
            })
            .await
            .unwrap();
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

    async fn recv_heartbeat_ack(&mut self, expected_seq: u64) -> HeartbeatAck {
        match self.recv_msg().await {
            coordinator_to_worker::Msg::HeartbeatAck(ack) => {
                assert_eq!(ack.ping_seq, expected_seq);
                ack
            }
            other => panic!("expected HeartbeatAck({expected_seq}), got {other:?}"),
        }
    }

    async fn complete_rust_job(&self, job_id: &str) {
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id: job_id.to_string(),
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: Vec::new(),
                        linked_glibc: None,
                        orig_compile_ms: 5,
                        orig_worker_speed_score: 5.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    duration_ms: 5,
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

    async fn complete_c_job(&self, job_id: &str) {
        let obj = b"\x7fELF-mock-c-obj".to_vec();
        let digest = blake3::hash(&obj).to_hex().to_string();
        let inline = encode_inline_blob(digest.clone(), obj.clone());
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::CJobCompleted(CJobCompleted {
                    job_id: job_id.to_string(),
                    result: Some(CObjectResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        object_file: Some(OutputFile {
                            rel_path: "unit.o".to_string(),
                            digest,
                            size_bytes: obj.len() as u64,
                            is_executable: false,
                        }),
                    }),
                    duration_ms: 5,
                    inline_object: Some(inline),
                    embeds_canonical_path: false,
                })),
            })
            .await
            .unwrap();
    }
}

fn sample_rust_execute_request(
    allow_bitcode_sharding: bool,
    estimated_duration_ms: u64,
    unique_tag: &str,
) -> ExecuteRequest {
    let tc = sample_toolchain(allow_bitcode_sharding);
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.rustc_release,
        rustc_commit_hash: tc.commit_hash,
        rustc_commit_date: tc.commit_date,
        host_triple: tc.host_triple.clone(),
        target_triple: tc.host_triple,
        llvm_version: tc.llvm_version,
        normalized_args: vec![
            "--crate-name".to_string(),
            format!("crate_{unique_tag}"),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        no_cache: true,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms,
        allow_cgu_sharding: allow_bitcode_sharding,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: true,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: 0,
        rustdoc_merge_mode: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

fn sample_c_execute_request(unique_tag: &str) -> ExecuteCRequest {
    let src = format!("int b1_fn_{unique_tag}(void) {{ return 7; }}\n");
    let bytes = src.into_bytes();
    let digest = blake3::hash(&bytes).to_hex().to_string();
    ExecuteCRequest {
        protocol_version: PROTOCOL_VERSION,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        deployment_target: String::new(),
        language: "c".to_string(),
        compile_flags: vec!["-O2".to_string()],
        preprocessed_digest: digest.clone(),
        preprocessed_size_bytes: bytes.len() as u64,
        inline_preprocessed: Some(encode_inline_blob(digest, bytes)),
        output_rel_path: "unit.o".to_string(),
        no_cache: true,
        session_id: String::new(),
        local_idle_slots: 0,
        prefer_remote_queue: true,
        msvc_compat_version: String::new(),
    }
}

async fn recv_execute_terminal(stream: &mut tonic::Streaming<ExecuteEvent>) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return other,
            None => panic!("ExecuteEvent had empty event"),
        }
    }
}

async fn verify_principal_tenant_id_propagation<T>(
    mut exec: ExecutionServiceClient<T>,
    w_s0: &mut MockWorker,
    w_peer: &mut MockWorker,
    expected_tenant_id: &str,
    run_c_job: bool,
    tag: &str,
) where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone + Send + 'static,
    T::Error: Into<tonic::codegen::StdError>,
    T::Future: Send,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<tonic::codegen::StdError> + Send,
{
    // 1. Unsharded Rust AssignJob
    let mut rust_stream = exec
        .execute(sample_rust_execute_request(false, 100, &format!("{tag}_rust")))
        .await
        .unwrap()
        .into_inner();
    let assign = match w_s0.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected unsharded AssignJob on w_s0, got {other:?}"),
    };
    assert_eq!(assign.tenant_id, expected_tenant_id);
    assert!(assign.bitcode_shard_spec.is_none());
    w_s0.complete_rust_job(&assign.job_id).await;
    match recv_execute_terminal(&mut rust_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed, got {other:?}"),
    }

    // 2. C AssignCJob (when role permits ExecuteC)
    if run_c_job {
        let mut exec_c = exec.clone();
        let req_c = sample_c_execute_request(tag);
        let c_task = tokio::spawn(async move { exec_c.execute_c(req_c).await });
        let assign_c = match w_s0.recv_msg().await {
            coordinator_to_worker::Msg::AssignCJob(ac) => ac,
            other => panic!("expected AssignCJob on w_s0, got {other:?}"),
        };
        assert_eq!(assign_c.tenant_id, expected_tenant_id);
        w_s0.complete_c_job(&assign_c.job_id).await;
        let resp = c_task.await.unwrap().unwrap().into_inner();
        assert_eq!(resp.fallback_reason, "");
        assert_eq!(resp.result.unwrap().exit_code, 0);
    }

    // 3. Bitcode Shard 0 AssignJob + BitcodeCguTask
    let mut bc_stream = exec
        .execute(sample_rust_execute_request(true, 5_000, &format!("{tag}_bc")))
        .await
        .unwrap()
        .into_inner();
    let shard0 = match w_s0.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected bitcode Shard 0 AssignJob on w_s0, got {other:?}"),
    };
    assert_eq!(shard0.tenant_id, expected_tenant_id);
    assert!(shard0.bitcode_shard_spec.is_some());

    let bc_raw = b"BC\xc0\xde-phase-b1-test".to_vec();
    let bc_digest = blake3::hash(&bc_raw).to_hex().to_string();
    let bc_zstd = compress_bitcode_inline(&bc_raw).unwrap().unwrap();
    w_s0.tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguEmit(BitcodeCguEmit {
                parent_job_id: shard0.job_id.clone(),
                cgu_id: "cgu.0".to_string(),
                bc_digest,
                bc_raw_size: bc_raw.len() as u64,
                bc_zstd_inline: bc_zstd,
            })),
        })
        .await
        .unwrap();

    let cgu_task = match w_peer.recv_msg().await {
        coordinator_to_worker::Msg::BitcodeCguTask(t) => t,
        other => panic!("expected BitcodeCguTask on w_peer, got {other:?}"),
    };
    assert_eq!(cgu_task.tenant_id, expected_tenant_id);
    assert_eq!(cgu_task.parent_job_id, shard0.job_id);

    let obj_raw = b"\x7fELF-phase-b1-cgu0".to_vec();
    let obj_digest = blake3::hash(&obj_raw).to_hex().to_string();
    let obj_zstd = compress_bitcode_inline(&obj_raw).unwrap().unwrap();
    w_peer
        .tx
        .send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::BitcodeCguDone(BitcodeCguDone {
                task_id: cgu_task.task_id,
                parent_job_id: shard0.job_id.clone(),
                cgu_id: "cgu.0".to_string(),
                ok: true,
                error: String::new(),
                obj_digest,
                obj_raw_size: obj_raw.len() as u64,
                obj_zstd_inline: obj_zstd,
                duration_ms: 4,
            })),
        })
        .await
        .unwrap();

    match w_s0.recv_msg().await {
        coordinator_to_worker::Msg::BitcodeCguResult(res) => {
            assert_eq!(res.parent_job_id, shard0.job_id);
            assert!(!res.compile_locally);
        }
        other => panic!("expected BitcodeCguResult on w_s0, got {other:?}"),
    }
    w_s0.complete_rust_job(&shard0.job_id).await;
    match recv_execute_terminal(&mut bc_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected bitcode Completed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_authoritative_tenant_id_propagated_on_rust_c_and_bitcode_assignments() {
    // Part 1: Multi-tenant HTTPS mode (Tenant -> "tenant-acme", Prewarmer -> "public").
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let mt_coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.require_sandboxed_workers = Some(true);
            cfg.coordinator.require_microvm_workers = true;
        },
    )
    .await;

    let worker_tok = create_token(&mt_coord, AuthRole::Worker, None, &["default"], None, "w");
    let tenant_tok = create_token(
        &mt_coord,
        AuthRole::Tenant,
        Some("tenant-acme"),
        &["default"],
        None,
        "acme",
    );
    let prewarmer_tok =
        create_token(&mt_coord, AuthRole::Prewarmer, None, &["default"], None, "pw");

    let mut w_s0 = MockWorker::connect_channel(
        mt_coord.connect_channel_with_secret(&worker_tok).await,
        "w-mt-s0",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        20.0,
        true,
    )
    .await;
    let mut w_peer = MockWorker::connect_channel(
        mt_coord.connect_channel_with_secret(&worker_tok).await,
        "w-mt-peer",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        true,
    )
    .await;

    let tenant_exec =
        TestCoordinator::exec_client(mt_coord.connect_channel_with_secret(&tenant_tok).await);
    verify_principal_tenant_id_propagation(
        tenant_exec,
        &mut w_s0,
        &mut w_peer,
        "tenant-acme",
        true,
        "mt_acme",
    )
    .await;

    let mut pw_exec =
        TestCoordinator::exec_client(mt_coord.connect_channel_with_secret(&prewarmer_tok).await);
    // Prewarmer is intentionally rejected by ExecuteC (D13-7), while Execute + bitcode use "public".
    let pw_c_err = pw_exec
        .execute_c(sample_c_execute_request("pw_denied"))
        .await
        .expect_err("Prewarmer must not call ExecuteC");
    assert_eq!(pw_c_err.code(), Code::PermissionDenied);
    verify_principal_tenant_id_propagation(
        pw_exec,
        &mut w_s0,
        &mut w_peer,
        "public",
        false,
        "mt_pw",
    )
    .await;

    // Part 2: Legacy LAN HTTP mode -> "legacy".
    let legacy_coord = TestCoordinator::start_http_legacy_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = true;
        cfg.coordinator.cgu_shard_min_duration_ms = 0;
        cfg.coordinator.require_sandboxed_workers = Some(false);
    })
    .await;

    let mut w_leg_s0 = MockWorker::connect_channel(
        legacy_coord.connect_http_channel().await,
        "w-leg-s0",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        20.0,
        true,
    )
    .await;
    let mut w_leg_peer = MockWorker::connect_channel(
        legacy_coord.connect_http_channel().await,
        "w-leg-peer",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        true,
    )
    .await;

    let leg_exec = TestCoordinator::exec_client(legacy_coord.connect_http_channel().await);
    verify_principal_tenant_id_propagation(
        leg_exec,
        &mut w_leg_s0,
        &mut w_leg_peer,
        "legacy",
        true,
        "legacy",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_require_microvm_workers_filters_dispatch_and_status_while_keeping_admin_unfiltered()
{
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = true;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "worker");
    let tenant_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(16),
        "acme",
    );

    // Give "none" and "linux-ns" much higher speed_score so only policy filtering can keep them
    // from winning dispatch over "w-kvm".
    let mut w_none = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_tok).await,
        "w-none",
        "default",
        SANDBOX_MODE_NONE,
        4,
        50.0,
        false,
    )
    .await;
    let mut w_ns = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_tok).await,
        "w-ns",
        "default",
        SANDBOX_MODE_LINUX_NS,
        4,
        50.0,
        false,
    )
    .await;
    let mut w_kvm = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_tok).await,
        "w-kvm",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        1.0,
        false,
    )
    .await;

    let mut admin_svc =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_tok).await);
    let list_resp = admin_svc
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list_resp.workers.len(), 3);
    let list_modes: HashMap<String, String> = list_resp
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(list_modes.get("w-none").map(String::as_str), Some("none"));
    assert_eq!(list_modes.get("w-ns").map(String::as_str), Some("linux-ns"));
    assert_eq!(
        list_modes.get("w-kvm").map(String::as_str),
        Some("kvm-microvm")
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_tok).await);
    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_status.workers.len(), 3);
    let summary_modes: HashMap<String, String> = admin_status
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(summary_modes.get("w-none").map(String::as_str), Some("none"));
    assert_eq!(summary_modes.get("w-ns").map(String::as_str), Some("linux-ns"));
    assert_eq!(
        summary_modes.get("w-kvm").map(String::as_str),
        Some("kvm-microvm")
    );

    let mut tenant_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_tok).await);
    let tenant_status = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tenant_status.workers.len(), 1);
    assert_eq!(tenant_status.workers[0].max_concurrent_jobs, 4);
    assert_eq!(tenant_status.workers[0].sandbox_mode, "");

    // Execute and ExecuteC must dispatch strictly to w-kvm.
    for round in 0..2 {
        let mut rust_stream = tenant_exec
            .execute(sample_rust_execute_request(
                false,
                100,
                &format!("microvm_{round}"),
            ))
            .await
            .unwrap()
            .into_inner();
        let assign = match w_kvm.recv_msg().await {
            coordinator_to_worker::Msg::AssignJob(aj) => aj,
            other => panic!("expected AssignJob on w-kvm, got {other:?}"),
        };
        assert_eq!(assign.tenant_id, "acme");
        w_kvm.complete_rust_job(&assign.job_id).await;
        match recv_execute_terminal(&mut rust_stream).await {
            execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
            other => panic!("expected Completed, got {other:?}"),
        }

        let mut c_client = tenant_exec.clone();
        let c_req = sample_c_execute_request(&format!("microvm_c_{round}"));
        let c_task = tokio::spawn(async move { c_client.execute_c(c_req).await });
        let assign_c = match w_kvm.recv_msg().await {
            coordinator_to_worker::Msg::AssignCJob(ac) => ac,
            other => panic!("expected AssignCJob on w-kvm, got {other:?}"),
        };
        assert_eq!(assign_c.tenant_id, "acme");
        w_kvm.complete_c_job(&assign_c.job_id).await;
        let c_resp = c_task.await.unwrap().unwrap().into_inner();
        assert_eq!(c_resp.fallback_reason, "");
        assert_eq!(c_resp.result.unwrap().exit_code, 0);
    }

    assert!(
        workers_stay_idle(&mut w_none, &mut w_ns).await,
        "w-none and w-ns must receive zero dispatches under require_microvm_workers=true"
    );
}

async fn workers_stay_idle(w1: &mut MockWorker, w2: &mut MockWorker) -> bool {
    let a = tokio::time::timeout(Duration::from_millis(50), w1.inbound.message()).await;
    let b = tokio::time::timeout(Duration::from_millis(50), w2.inbound.message()).await;
    a.is_err() && b.is_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_admin_legacy_vs_anonymized_tenant_sandbox_mode_visibility() {
    // Part 1: Multi-tenant coordinator with require_microvm_workers = false.
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let mt_coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = false;
        },
    )
    .await;

    let admin_tok = create_token(&mt_coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&mt_coord, AuthRole::Worker, None, &["default"], None, "w");
    let tenant_tok = create_token(
        &mt_coord,
        AuthRole::Tenant,
        Some("acme"),
        &["default"],
        Some(16),
        "acme",
    );

    let _w_ns = MockWorker::connect_channel(
        mt_coord.connect_channel_with_secret(&worker_tok).await,
        "w-vis-ns",
        "default",
        SANDBOX_MODE_LINUX_NS,
        4,
        5.0,
        false,
    )
    .await;
    let _w_kvm = MockWorker::connect_channel(
        mt_coord.connect_channel_with_secret(&worker_tok).await,
        "w-vis-kvm",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        false,
    )
    .await;

    let mut admin_svc =
        TestCoordinator::admin_client(mt_coord.connect_channel_with_secret(&admin_tok).await);
    let admin_list = admin_svc
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_list.workers.len(), 2);
    let list_modes: HashMap<String, String> = admin_list
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(
        list_modes.get("w-vis-ns").map(String::as_str),
        Some("linux-ns")
    );
    assert_eq!(
        list_modes.get("w-vis-kvm").map(String::as_str),
        Some("kvm-microvm")
    );

    let mut admin_exec =
        TestCoordinator::exec_client(mt_coord.connect_channel_with_secret(&admin_tok).await);
    let admin_st = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_st.workers.len(), 2);
    let admin_modes: HashMap<String, String> = admin_st
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(
        admin_modes.get("w-vis-ns").map(String::as_str),
        Some("linux-ns")
    );
    assert_eq!(
        admin_modes.get("w-vis-kvm").map(String::as_str),
        Some("kvm-microvm")
    );

    let mut tenant_exec =
        TestCoordinator::exec_client(mt_coord.connect_channel_with_secret(&tenant_tok).await);
    let tenant_st = tenant_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tenant_st.workers.len(), 1);
    assert_eq!(tenant_st.workers[0].max_concurrent_jobs, 8);
    assert_eq!(tenant_st.workers[0].sandbox_mode, "");

    // Part 2: Legacy LAN HTTP coordinator exposes sandbox_mode in GetClusterStatus and ListWorkers.
    let legacy_coord = TestCoordinator::start_http_legacy_with_config(|cfg| {
        cfg.coordinator.enable_bitcode_sharding = false;
        cfg.coordinator.require_microvm_workers = false;
    })
    .await;
    let _leg_ns = MockWorker::connect_channel(
        legacy_coord.connect_http_channel().await,
        "w-leg-ns",
        "default",
        SANDBOX_MODE_LINUX_NS,
        4,
        5.0,
        false,
    )
    .await;
    let _leg_kvm = MockWorker::connect_channel(
        legacy_coord.connect_http_channel().await,
        "w-leg-kvm",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        false,
    )
    .await;

    let mut leg_exec = TestCoordinator::exec_client(legacy_coord.connect_http_channel().await);
    let leg_st = leg_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    let leg_modes: HashMap<String, String> = leg_st
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(
        leg_modes.get("w-leg-ns").map(String::as_str),
        Some("linux-ns")
    );
    assert_eq!(
        leg_modes.get("w-leg-kvm").map(String::as_str),
        Some("kvm-microvm")
    );

    let mut leg_admin = TestCoordinator::admin_client(legacy_coord.connect_http_channel().await);
    let leg_list = leg_admin
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    let leg_list_modes: HashMap<String, String> = leg_list
        .workers
        .into_iter()
        .map(|w| (w.worker_id, w.sandbox_mode))
        .collect();
    assert_eq!(
        leg_list_modes.get("w-leg-ns").map(String::as_str),
        Some("linux-ns")
    );
    assert_eq!(
        leg_list_modes.get("w-leg-kvm").map(String::as_str),
        Some("kvm-microvm")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_warm_vm_affinity_and_parallel_fanout() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = true;
        },
    )
    .await;

    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "worker");
    let tenant_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-alpha"),
        &["default"],
        Some(16),
        "alpha",
    );

    let mut w_a = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_tok).await,
        "w-a",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        false,
    )
    .await;
    let mut w_b = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_tok).await,
        "w-b",
        "default",
        SANDBOX_MODE_KVM_MICROVM,
        4,
        5.0,
        false,
    )
    .await;

    w_b.send_heartbeat(0, vec!["tenant-alpha".to_string()])
        .await;
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if coord.state.worker_warm_tenants("w-b") == Some(vec!["tenant-alpha".to_string()]) {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for w-b warm_tenants");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut tenant_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_tok).await);

    // 1. Single Rust Execute prefers warm w-b over lexicographically earlier cold w-a.
    let mut rust_stream = tenant_exec
        .execute(sample_rust_execute_request(false, 5_000, "affinity_rust"))
        .await
        .unwrap()
        .into_inner();
    let assign = match w_b.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected AssignJob on warm w-b, got {other:?}"),
    };
    assert_eq!(assign.tenant_id, "tenant-alpha");
    w_b.complete_rust_job(&assign.job_id).await;
    match recv_execute_terminal(&mut rust_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed, got {other:?}"),
    }

    // 2. ExecuteC prefers warm w-b over cold w-a.
    let mut c_client = tenant_exec.clone();
    let c_req = sample_c_execute_request("affinity_c");
    let c_task = tokio::spawn(async move { c_client.execute_c(c_req).await });
    let assign_c = match w_b.recv_msg().await {
        coordinator_to_worker::Msg::AssignCJob(ac) => ac,
        other => panic!("expected AssignCJob on warm w-b, got {other:?}"),
    };
    assert_eq!(assign_c.tenant_id, "tenant-alpha");
    w_b.complete_c_job(&assign_c.job_id).await;
    let c_resp = c_task.await.unwrap().unwrap().into_inner();
    assert_eq!(c_resp.fallback_reason, "");
    assert_eq!(c_resp.result.unwrap().exit_code, 0);

    // 3. Parallel fan-out: hold one heavy Execute job on w-b, submit a second heavy Execute job,
    // and verify it fans out to idle cold w-a instead of piling onto w-b.
    let mut heavy1_stream = tenant_exec
        .execute(sample_rust_execute_request(false, 5_000, "heavy1"))
        .await
        .unwrap()
        .into_inner();
    let heavy1 = match w_b.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected heavy1 on warm w-b, got {other:?}"),
    };

    let mut heavy2_stream = tenant_exec
        .execute(sample_rust_execute_request(false, 5_000, "heavy2"))
        .await
        .unwrap()
        .into_inner();
    let heavy2 = match w_a.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected heavy2 fan-out to idle w-a, got {other:?}"),
    };

    w_b.complete_rust_job(&heavy1.job_id).await;
    w_a.complete_rust_job(&heavy2.job_id).await;
    match recv_execute_terminal(&mut heavy1_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected heavy1 Completed, got {other:?}"),
    }
    match recv_execute_terminal(&mut heavy2_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected heavy2 Completed, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_heartbeat_ack_other_tenants_queued_scoped_by_pool_and_warm_set() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem,
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = true;
            cfg.coordinator.queue_wait_ms = 10_000;
            cfg.coordinator.thin_target_queue_wait_ms = 10_000;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_a_tok = create_token(&coord, AuthRole::Worker, None, &["pool-a"], None, "wa");
    let worker_b_tok = create_token(&coord, AuthRole::Worker, None, &["pool-b"], None, "wb");
    let alpha_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-alpha"),
        &["pool-a"],
        Some(16),
        "alpha",
    );
    let beta_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-beta"),
        &["pool-a"],
        Some(16),
        "beta",
    );

    let mut w_a1 = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_a_tok).await,
        "w-a1",
        "pool-a",
        SANDBOX_MODE_KVM_MICROVM,
        1,
        5.0,
        false,
    )
    .await;
    let mut w_a2 = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_a_tok).await,
        "w-a2",
        "pool-a",
        SANDBOX_MODE_KVM_MICROVM,
        1,
        5.0,
        false,
    )
    .await;
    let mut w_b1 = MockWorker::connect_channel(
        coord.connect_channel_with_secret(&worker_b_tok).await,
        "w-b1",
        "pool-b",
        SANDBOX_MODE_KVM_MICROVM,
        1,
        5.0,
        false,
    )
    .await;

    w_a1.send_heartbeat(0, vec!["tenant-alpha".to_string()])
        .await;
    w_a2.send_heartbeat(
        0,
        vec!["tenant-alpha".to_string(), "tenant-beta".to_string()],
    )
    .await;
    w_b1.send_heartbeat(0, Vec::new()).await;

    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        if coord.state.worker_warm_tenants("w-a1") == Some(vec!["tenant-alpha".to_string()])
            && coord.state.worker_warm_tenants("w-a2")
                == Some(vec!["tenant-alpha".to_string(), "tenant-beta".to_string()])
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial warm_tenants sync: w-a1={:?}, w-a2={:?}",
            coord.state.worker_warm_tenants("w-a1"),
            coord.state.worker_warm_tenants("w-a2"),
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut alpha_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&alpha_tok).await);
    let mut beta_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&beta_tok).await);
    let mut admin_svc =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_tok).await);

    // Occupy both pool-a workers (max_concurrent_jobs = 1 each) with tenant-alpha jobs.
    let mut alpha_stream_1 = alpha_exec
        .execute(sample_rust_execute_request(false, 500, "occ1"))
        .await
        .unwrap()
        .into_inner();
    let mut alpha_stream_2 = alpha_exec
        .execute(sample_rust_execute_request(false, 500, "occ2"))
        .await
        .unwrap()
        .into_inner();

    let job_a1 = match w_a1.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected AssignJob on w-a1, got {other:?}"),
    };
    let job_a2 = match w_a2.recv_msg().await {
        coordinator_to_worker::Msg::AssignJob(aj) => aj,
        other => panic!("expected AssignJob on w-a2, got {other:?}"),
    };

    // Enqueue a tenant-beta job in pool-a (all pool-a workers are busy).
    let beta_stream = beta_exec
        .execute(sample_rust_execute_request(false, 500, "queued_beta"))
        .await
        .unwrap()
        .into_inner();

    let q_deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        let snap = admin_svc
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if snap.wait_queue_depth >= 1 {
            break;
        }
        assert!(
            Instant::now() < q_deadline,
            "timed out waiting for tenant-beta waiter in wait_queue"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Periodic heartbeat (ping_seq > 0) checks scoped other_tenants_queued.
    w_a1.send_heartbeat(11, vec!["tenant-alpha".to_string()])
        .await;
    let ack_a1 = w_a1.recv_heartbeat_ack(11).await;
    assert!(
        ack_a1.other_tenants_queued,
        "w-a1 in pool-a without tenant-beta warm must see other_tenants_queued == true"
    );

    w_a2.send_heartbeat(
        12,
        vec!["tenant-alpha".to_string(), "tenant-beta".to_string()],
    )
    .await;
    let ack_a2 = w_a2.recv_heartbeat_ack(12).await;
    assert!(
        !ack_a2.other_tenants_queued,
        "w-a2 already has tenant-beta warm so must see other_tenants_queued == false"
    );

    w_b1.send_heartbeat(13, Vec::new()).await;
    let ack_b1 = w_b1.recv_heartbeat_ack(13).await;
    assert!(
        !ack_b1.other_tenants_queued,
        "w-b1 in pool-b must see other_tenants_queued == false for pool-a waiter"
    );

    // Clean up queued waiter and active jobs.
    drop(beta_stream);
    w_a1.complete_rust_job(&job_a1.job_id).await;
    w_a2.complete_rust_job(&job_a2.job_id).await;
    let _ = recv_execute_terminal(&mut alpha_stream_1).await;
    let _ = recv_execute_terminal(&mut alpha_stream_2).await;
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

fn build_blocking_proc_macro(rustc_bin: &Path, dir: &Path) -> Vec<u8> {
    let src_path = dir.join("hold_pm.rs");
    let so_path = dir.join("libhold_pm.so");
    fs::write(
        &src_path,
        r#"extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn hold(item: TokenStream) -> TokenStream {
    let raw = item.to_string();
    let addr = raw.trim().trim_matches('"');
    if let Ok(mut stream) = std::net::TcpStream::connect(addr) {
        let mut buf = [0u8; 1];
        let _ = std::io::Read::read(&mut stream, &mut buf);
    }
    TokenStream::new()
}
"#,
    )
    .unwrap();

    let out = std::process::Command::new(rustc_bin)
        .arg("--crate-name")
        .arg("hold_pm")
        .arg("--crate-type")
        .arg("proc-macro")
        .arg("--edition")
        .arg("2021")
        .arg("-O")
        .arg("-o")
        .arg(&so_path)
        .arg(&src_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to compile blocking proc-macro: {e}"));
    assert!(
        out.status.success(),
        "rustc proc-macro build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    fs::read(&so_path).unwrap()
}

struct LiveWorkerGuard {
    _dir: TempDir,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for LiveWorkerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl LiveWorkerGuard {
    fn spawn(
        coord_url: &str,
        ca_pem: PathBuf,
        worker_secret: AuthTokenSecret,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tracker: Arc<WarmTenantsTracker>,
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.worker.coordinator_url = coord_url.to_string();
        cfg.worker.worker_id = Some(worker_id.to_string());
        cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        cfg.worker.allow_root = true;
        cfg.worker.enable_cgu_sharding = false;
        cfg.worker.auto_install_toolchains = false;
        cfg.worker.sandbox_mode = SANDBOX_MODE_NONE.to_string();
        cfg.worker.tls_ca_cert = Some(ca_pem);
        cfg.worker.auth_token_env = Some(worker_secret);
        cfg.worker.tenant_pool = "default".to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_warm_tenants(&cfg, shutdown_rx, tracker).await
        });

        Self {
            _dir: dir,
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
                .expect("live worker task panicked")
                .expect("live worker exited with error");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_e2e_live_worker_debounced_warm_tenants_heartbeat_and_pressure_ack() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());

    // Part A: debounced immediate ping_seq = 0 heartbeat fires in < 1s despite 30s interval.
    let coord_a = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem.clone(),
        server_key.clone(),
        |cfg| {
            cfg.coordinator.heartbeat_interval_secs = 30;
            cfg.coordinator.require_sandboxed_workers = Some(false);
            cfg.coordinator.enable_bitcode_sharding = false;
        },
    )
    .await;
    let worker_tok_a = create_token(&coord_a, AuthRole::Worker, None, &["default"], None, "wa");
    let tracker_a = Arc::new(WarmTenantsTracker::new());
    // Pre-seed an initial entry so waiting for it proves the post-register initial heartbeat
    // landed before we test the debounced `select!` arm with `"tenant-live"`.
    assert!(tracker_a.add_warm_tenant("tenant-init"));
    let worker_id_a = "w-live-debounce";
    let worker_a = LiveWorkerGuard::spawn(
        &coord_a.coord_url,
        ca_pem.clone(),
        worker_tok_a,
        worker_id_a,
        1,
        Arc::clone(&tracker_a),
    );

    let reg_deadline = Instant::now() + TEST_TIMEOUT;
    while coord_a.state.worker_warm_tenants(worker_id_a) != Some(vec!["tenant-init".to_string()]) {
        assert!(
            Instant::now() < reg_deadline,
            "timed out waiting for initial post-register heartbeat in Part A (got {:?})",
            coord_a.state.worker_warm_tenants(worker_id_a)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(!tracker_a.other_tenants_queued());
    let changed_at = Instant::now();
    assert!(tracker_a.add_warm_tenant("tenant-live"));
    loop {
        if coord_a.state.worker_warm_tenants(worker_id_a)
            == Some(vec!["tenant-init".to_string(), "tenant-live".to_string()])
        {
            break;
        }
        assert!(
            changed_at.elapsed() < Duration::from_secs(1),
            "debounced warm_tenants heartbeat took >= 1s (elapsed={:?})",
            changed_at.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    worker_a.shutdown().await;
    drop(coord_a);

    // Part B: live HeartbeatAck.other_tenants_queued flips true when matching waiter queues and
    // back to false once the waiter is drained/cancelled.
    let discovered = discover_toolchains();
    let dt = discovered
        .first()
        .expect("expected at least one installed rustc toolchain on test host");

    let coord_b = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.heartbeat_interval_secs = 0; // runner.rs clamps to 100ms
            cfg.coordinator.require_sandboxed_workers = Some(false);
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.queue_wait_ms = 15_000;
            cfg.coordinator.thin_target_queue_wait_ms = 15_000;
        },
    )
    .await;

    let admin_tok_b = create_token(&coord_b, AuthRole::Admin, None, &[], None, "admin-b");
    let worker_tok_b = create_token(&coord_b, AuthRole::Worker, None, &["default"], None, "wb");
    let alpha_tok_b = create_token(
        &coord_b,
        AuthRole::Tenant,
        Some("tenant-alpha"),
        &["default"],
        Some(8),
        "alpha-b",
    );
    let beta_tok_b = create_token(
        &coord_b,
        AuthRole::Tenant,
        Some("tenant-beta"),
        &["default"],
        Some(8),
        "beta-b",
    );

    let tracker_b = Arc::new(WarmTenantsTracker::new());
    let worker_id_b = "w-live-pressure";
    let worker_b = LiveWorkerGuard::spawn(
        &coord_b.coord_url,
        ca_pem,
        worker_tok_b,
        worker_id_b,
        1,
        Arc::clone(&tracker_b),
    );

    let mut admin_svc =
        TestCoordinator::admin_client(coord_b.connect_channel_with_secret(&admin_tok_b).await);
    let mut admin_exec =
        TestCoordinator::exec_client(coord_b.connect_channel_with_secret(&admin_tok_b).await);
    let ready_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st = admin_exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id_b)
            && !w.toolchains.is_empty()
        {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "timed out waiting for live worker B toolchain readiness"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(tracker_b.add_warm_tenant("tenant-alpha"));
    let warm_deadline = Instant::now() + Duration::from_secs(2);
    while coord_b.state.worker_warm_tenants(worker_id_b)
        != Some(vec!["tenant-alpha".to_string()])
    {
        assert!(
            Instant::now() < warm_deadline,
            "timed out waiting for tenant-alpha warm state on worker B"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Build a tiny proc-macro that holds the worker's single slot open until we release TCP.
    let gate_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_addr = gate_listener.local_addr().unwrap();
    let pm_dir = TempDir::new().unwrap();
    let pm_bytes = build_blocking_proc_macro(&dt.rustc_bin, pm_dir.path());

    let mut alpha_cas =
        TestCoordinator::cas_client(coord_b.connect_channel_with_secret(&alpha_tok_b).await);
    let pm_digest = upload_cas_bytes(&mut alpha_cas, &pm_bytes).await;
    let alpha_src = format!("hold_pm::hold!(\"{gate_addr}\");\npub fn held() -> u32 {{ 1 }}\n");
    let alpha_src_digest = upload_cas_bytes(&mut alpha_cas, alpha_src.as_bytes()).await;

    let alpha_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: dt.info.rustc_release.clone(),
        rustc_commit_hash: dt.info.commit_hash.clone(),
        rustc_commit_date: dt.info.commit_date.clone(),
        host_triple: dt.info.host_triple.clone(),
        target_triple: dt.info.host_triple.clone(),
        llvm_version: dt.info.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "alpha_holder".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "-L".to_string(),
            "dependency=/__shardc__/deps".to_string(),
            "--extern".to_string(),
            "hold_pm=/__shardc__/deps/libhold_pm.so".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ],
        normalized_env: Vec::new(),
        input_manifest: vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: alpha_src_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "deps/libhold_pm.so".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: true,
                digest: pm_digest,
                symlink_target: String::new(),
            },
        ],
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
        prefer_remote_queue: true,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: 0,
        rustdoc_merge_mode: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    };

    let mut alpha_exec =
        TestCoordinator::exec_client(coord_b.connect_channel_with_secret(&alpha_tok_b).await);
    let mut alpha_stream = alpha_exec.execute(alpha_req).await.unwrap().into_inner();

    // Wait until the live worker has invoked our proc-macro and is holding its single slot.
    let (mut gate_conn, _) = tokio::time::timeout(Duration::from_secs(15), gate_listener.accept())
        .await
        .expect("timed out waiting for live worker to execute blocking proc-macro")
        .unwrap();

    // Now queue a matching tenant-beta waiter on the Coordinator.
    let beta_src = b"pub fn beta_waiter() -> u32 { 2 }\n";
    let mut beta_cas =
        TestCoordinator::cas_client(coord_b.connect_channel_with_secret(&beta_tok_b).await);
    let beta_src_digest = upload_cas_bytes(&mut beta_cas, beta_src).await;
    let beta_req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: dt.info.rustc_release.clone(),
        rustc_commit_hash: dt.info.commit_hash.clone(),
        rustc_commit_date: dt.info.commit_date.clone(),
        host_triple: dt.info.host_triple.clone(),
        target_triple: dt.info.host_triple.clone(),
        llvm_version: dt.info.llvm_version.clone(),
        normalized_args: vec![
            "--crate-name".to_string(),
            "beta_queued".to_string(),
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
            digest: beta_src_digest,
            symlink_target: String::new(),
        }],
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
        prefer_remote_queue: true,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: false,
        parallel_frontend_threads: 0,
        driver_kind: 0,
        rustdoc_merge_mode: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    };

    let mut beta_exec =
        TestCoordinator::exec_client(coord_b.connect_channel_with_secret(&beta_tok_b).await);
    let beta_stream = beta_exec.execute(beta_req).await.unwrap().into_inner();

    let wait_deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        let snap = admin_svc
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if snap.wait_queue_depth >= 1 {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for tenant-beta waiter in Part B"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let true_deadline = Instant::now() + Duration::from_secs(3);
    while !tracker_b.other_tenants_queued() {
        assert!(
            Instant::now() < true_deadline,
            "timed out waiting for tracker.other_tenants_queued() == true"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Cancel/drop the tenant-beta waiter and verify pressure hint flips back to false.
    drop(beta_stream);
    let clear_deadline = Instant::now() + Duration::from_secs(3);
    while tracker_b.other_tenants_queued() {
        assert!(
            Instant::now() < clear_deadline,
            "timed out waiting for tracker.other_tenants_queued() == false after waiter cancelled"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Release the blocking proc-macro and verify tenant-alpha completes cleanly.
    let _ = gate_conn.write_all(&[1u8]).await;
    drop(gate_conn);
    match recv_execute_terminal(&mut alpha_stream).await {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected alpha Completed, got {other:?}"),
    }

    worker_b.shutdown().await;
}
