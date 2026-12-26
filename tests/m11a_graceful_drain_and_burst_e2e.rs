#![cfg(unix)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::cas::encode_blob_chunks;
use shardc::client::cargo_cmd::effective_cluster_cores_for_build;
use shardc::config::{Config, SANDBOX_MODE_NONE};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    DrainWorkerRequest, ExecuteEvent, ExecuteRequest, GetClusterStatusRequest, InputFile,
    InputKind, LinkMode, ListWorkersRequest, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION,
    ToolchainInfo, execute_event,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::worker::run_worker_with_drain;
use shardc::worker::toolchain::detect_glibc_version;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint};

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
            "/CN=shardc-m11a-test-ca",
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

struct LegacyTestCoordinator {
    _dir: TempDir,
    coord_url: String,
    state: Arc<CoordinatorState>,
    channel: Channel,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for LegacyTestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl LegacyTestCoordinator {
    async fn start_with_config(configure: impl FnOnce(&mut Config)) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        configure(&mut cfg);
        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("http://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .connect()
            .await
            .unwrap();

        Self {
            _dir: dir,
            coord_url,
            state,
            channel,
            coord_task: Some(coord_task),
        }
    }

    fn admin_client(&self) -> AdminServiceClient<Channel> {
        AdminServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn exec_client(&self) -> ExecutionServiceClient<Channel> {
        ExecutionServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn cas_client(&self) -> CasServiceClient<Channel> {
        CasServiceClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    async fn wait_for_metrics_addr(&self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(addr) = self.state.metrics_local_addr() {
                return addr;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for metrics listener"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_for_worker_ready(&self, worker_id: &str) -> ToolchainInfo {
        let mut exec = self.exec_client();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("get_cluster_status failed")
                .into_inner();
            if let Some(tc) = st
                .workers
                .iter()
                .find(|w| w.worker_id == worker_id)
                .and_then(|w| w.toolchains.first())
                .cloned()
            {
                return tc;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} readiness; status={st:?}"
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

struct MultiTenantTestCoordinator {
    _dir: TempDir,
    coord_url: String,
    ca_pem: PathBuf,
    state: Arc<CoordinatorState>,
    coord_task: Option<JoinHandle<()>>,
}

impl Drop for MultiTenantTestCoordinator {
    fn drop(&mut self) {
        if let Some(task) = self.coord_task.take() {
            task.abort();
        }
    }
}

impl MultiTenantTestCoordinator {
    async fn start_https_with_config(
        ca_pem: PathBuf,
        server_pem: PathBuf,
        server_key: PathBuf,
        configure: impl FnOnce(&mut Config),
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.coordinator.tls_cert = Some(server_pem);
        cfg.coordinator.tls_key = Some(server_key);
        cfg.coordinator.multi_tenant = true;
        cfg.coordinator.require_sandboxed_workers = Some(false);
        cfg.coordinator.enable_bitcode_sharding = false;
        configure(&mut cfg);

        let state = CoordinatorState::open(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let coord_url = format!("https://{addr}");

        let server_state = Arc::clone(&state);
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, server_state).await;
        });

        Self {
            _dir: dir,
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
        allowed_pools: &[&str],
        quotas: Option<TenantQuotas>,
        label: &str,
    ) -> AuthTokenSecret {
        let store = self
            .state
            .auth_store
            .as_ref()
            .expect("auth_store initialized in multi-tenant mode");
        store
            .create_token(CreateTokenParams {
                role,
                tenant_id: tenant_id.map(ToString::to_string),
                allowed_pools: allowed_pools.iter().map(|s| (*s).to_string()).collect(),
                worker_id_prefix: None,
                quotas,
                expires_at_unix_secs: None,
                label: label.to_string(),
            })
            .unwrap()
            .plaintext_token
    }

    async fn connect_channel(&self, secret: &AuthTokenSecret) -> CoordinatorChannel {
        let transport =
            CoordinatorClientTransport::new(Some(&self.ca_pem), None, Some(secret), false).unwrap();
        transport
            .connect_channel(&self.coord_url, Duration::from_secs(5), None)
            .await
            .unwrap()
    }

    fn admin_client(ch: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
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

    async fn wait_for_worker_ready(
        &self,
        admin_exec: &mut ExecutionServiceClient<CoordinatorChannel>,
        worker_id: &str,
    ) -> ToolchainInfo {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let st = admin_exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .expect("admin get_cluster_status failed")
                .into_inner();
            if let Some(tc) = st
                .workers
                .iter()
                .find(|w| w.worker_id == worker_id)
                .and_then(|w| w.toolchains.first())
                .cloned()
            {
                return tc;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} readiness; status={st:?}"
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

struct RealDrainWorkerHandle {
    _worker_dir: TempDir,
    drain_tx: mpsc::UnboundedSender<&'static str>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for RealDrainWorkerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl RealDrainWorkerHandle {
    fn spawn_legacy(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        drain_timeout_secs: u64,
    ) -> Self {
        Self::spawn_inner(
            coord_url,
            worker_id,
            max_concurrent_jobs,
            drain_timeout_secs,
            None,
            None,
            None,
        )
    }

    fn spawn_multitenant(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        drain_timeout_secs: u64,
        ca_pem: PathBuf,
        auth_token: AuthTokenSecret,
        tenant_pool: &str,
    ) -> Self {
        Self::spawn_inner(
            coord_url,
            worker_id,
            max_concurrent_jobs,
            drain_timeout_secs,
            Some(ca_pem),
            Some(auth_token),
            Some(tenant_pool.to_string()),
        )
    }

    fn spawn_inner(
        coord_url: &str,
        worker_id: &str,
        max_concurrent_jobs: u32,
        drain_timeout_secs: u64,
        ca_pem: Option<PathBuf>,
        auth_token: Option<AuthTokenSecret>,
        tenant_pool: Option<String>,
    ) -> Self {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.to_string();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.sandbox_mode = SANDBOX_MODE_NONE.to_string();
        worker_cfg.worker.drain_timeout_secs = drain_timeout_secs;
        worker_cfg.worker.tls_ca_cert = ca_pem;
        worker_cfg.worker.auth_token_env = auth_token;
        if let Some(pool) = tenant_pool {
            worker_cfg.worker.tenant_pool = pool;
        }

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (drain_tx, drain_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_worker_with_drain(&worker_cfg, shutdown_rx, drain_rx).await
        });

        Self {
            _worker_dir: worker_dir,
            drain_tx,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn trigger_drain(&self, reason: &'static str) {
        let _ = self.drain_tx.send(reason);
    }

    async fn wait_clean_exit(&mut self, timeout: Duration) {
        let handle = self
            .task
            .take()
            .expect("worker task already awaited or dropped");
        let res = tokio::time::timeout(timeout, handle)
            .await
            .expect("timed out waiting for draining worker to exit cleanly")
            .expect("worker task panicked");
        res.expect("worker exited with error during graceful drain");
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle
                .await
                .expect("worker task panicked")
                .expect("worker exited with error");
        }
    }
}

async fn http_get_metrics(addr: SocketAddr, bearer: Option<&str>) -> (u16, String) {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("timed out connecting to metrics endpoint")
        .expect("failed to connect to metrics endpoint");

    let mut req = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("timed out reading /metrics HTTP response")
        .unwrap();

    let text = String::from_utf8(raw).expect("non-UTF8 /metrics response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("malformed HTTP response from /metrics");
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status line in {head:?}"));
    (status_code, body.to_string())
}

async fn upload_cas_bytes_legacy(cas: &mut CasServiceClient<Channel>, data: &[u8]) -> String {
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

async fn upload_cas_bytes_mt(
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
    digest
}

fn slow_const_rlib_src(iterations: u64, tag: u64) -> Vec<u8> {
    format!(
        "#[allow(long_running_const_eval)]\n\
         pub const SLOW_VAL: u64 = {{\n\
             let mut x = {tag}u64.wrapping_add(1);\n\
             let mut i = 0u64;\n\
             while i < {iterations} {{\n\
                 x = x.wrapping_mul(6364136223846793005).wrapping_add(1);\n\
                 i += 1;\n\
             }}\n\
             x\n\
         }};\n\
         pub fn value() -> u64 {{ SLOW_VAL }}\n"
    )
    .into_bytes()
}

fn make_rlib_execute_request(
    tc: &ToolchainInfo,
    crate_name: &str,
    src_digest: String,
    no_cache: bool,
    prefer_remote_queue: bool,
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
        no_cache,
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
        prefer_remote_queue,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes: 0,
        is_workspace_crate: true,
        parallel_frontend_threads: 0,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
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
            .expect("Execute stream returned gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(terminal) => return terminal,
            None => panic!("empty ExecuteEvent"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_drain_worker_completes_inflight_compile_routes_new_jobs_to_replacement_and_exits() {
    let coord = LegacyTestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 10_000;
        cfg.coordinator.metrics_listen_addr = Some("127.0.0.1:0".to_string());
    })
    .await;
    let metrics_addr = coord.wait_for_metrics_addr().await;

    let mut admin = coord.admin_client();
    let mut exec_status = coord.exec_client();
    let mut cas = coord.cas_client();

    // Start BOTH workers before submitting Job 1 so no cold-boot latency occurs while Job 1 runs.
    let w1 = RealDrainWorkerHandle::spawn_legacy(&coord.coord_url, "w-base-1", 4, 30);
    let tc = coord.wait_for_worker_ready("w-base-1").await;
    let w2 = RealDrainWorkerHandle::spawn_legacy(&coord.coord_url, "w-burst-2", 8, 30);
    let _ = coord.wait_for_worker_ready("w-burst-2").await;

    let slow_src = slow_const_rlib_src(6_000_000, 1);
    let slow_digest = upload_cas_bytes_legacy(&mut cas, &slow_src).await;
    let req1 = make_rlib_execute_request(&tc, "inflight_drain_crate", slow_digest, true, true);

    let mut exec1 = coord.exec_client();
    let mut stream1 = exec1.execute(req1).await.unwrap().into_inner();
    let job1_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut stream1, Duration::from_secs(30)).await
    });

    // Identify whichever worker picked up Job 1 so we drain it while Job 1 is actively compiling.
    let active_deadline = Instant::now() + Duration::from_secs(10);
    let draining_wid = loop {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if let Some(active_w) = lw.workers.iter().find(|w| w.active_jobs == 1) {
            break active_w.worker_id.clone();
        }
        assert!(
            Instant::now() < active_deadline,
            "timed out waiting for active_jobs == 1 on a connected worker: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };

    let (mut draining_worker, other_worker, draining_wid, other_wid, expected_ready_cores) =
        if draining_wid == "w-base-1" {
            (w1, w2, "w-base-1", "w-burst-2", 8u32)
        } else {
            (w2, w1, "w-burst-2", "w-base-1", 4u32)
        };

    // Drain the active worker via AdminService::DrainWorker while Job 1 is still in flight.
    let drain_resp = admin
        .drain_worker(DrainWorkerRequest {
            worker_id: draining_wid.to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(drain_resp.found);
    assert!(drain_resp.draining);
    assert_eq!(drain_resp.active_jobs, 1);

    // ListWorkers reports draining_wid draining=true, other_wid draining=false, ready_occupied_slots=0.
    let lw_draining = admin
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lw_draining.workers.len(), 2);
    let draining_info = lw_draining
        .workers
        .iter()
        .find(|w| w.worker_id == draining_wid)
        .unwrap();
    let other_info = lw_draining
        .workers
        .iter()
        .find(|w| w.worker_id == other_wid)
        .unwrap();
    assert!(draining_info.draining);
    assert!(!other_info.draining);
    assert_eq!(lw_draining.ready_occupied_slots, 0);

    // Prometheus /metrics reports draining=1 and ready-only cluster_cores.
    let (code, body) = http_get_metrics(metrics_addr, None).await;
    assert_eq!(code, 200);
    assert!(
        body.contains("shardc_workers_connected 2\n"),
        "expected shardc_workers_connected 2 in:\n{body}"
    );
    assert!(
        body.contains("shardc_workers_draining 1\n"),
        "expected shardc_workers_draining 1 in:\n{body}"
    );
    let expected_cores_line = format!("shardc_cluster_cores {expected_ready_cores}\n");
    assert!(
        body.contains(&expected_cores_line),
        "expected ready-only {expected_cores_line:?} in:\n{body}"
    );
    assert!(
        body.contains("shardc_pool_workers{pool=\"default\",state=\"ready\"} 1\n")
            && body.contains("shardc_pool_workers{pool=\"default\",state=\"draining\"} 1\n"),
        "expected pool ready=1 and draining=1 in:\n{body}"
    );

    // GetClusterStatus excludes the draining worker.
    let st = exec_status
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(st.workers.len(), 1);
    assert_eq!(st.workers[0].worker_id, other_wid);
    assert_eq!(st.cluster_cores, expected_ready_cores);

    // Submit 2 new jobs while draining_wid is still draining -> must never run on draining_wid.
    let new_src_a = slow_const_rlib_src(2_000_000, 10);
    let new_src_b = slow_const_rlib_src(2_000_000, 20);
    let new_dig_a = upload_cas_bytes_legacy(&mut cas, &new_src_a).await;
    let new_dig_b = upload_cas_bytes_legacy(&mut cas, &new_src_b).await;

    let mut exec2 = coord.exec_client();
    let mut exec3 = coord.exec_client();
    let mut s2 = exec2
        .execute(make_rlib_execute_request(&tc, "new_job_a", new_dig_a, true, true))
        .await
        .unwrap()
        .into_inner();
    let mut s3 = exec3
        .execute(make_rlib_execute_request(&tc, "new_job_b", new_dig_b, true, true))
        .await
        .unwrap()
        .into_inner();

    let job2_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut s2, Duration::from_secs(30)).await
    });
    let job3_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut s3, Duration::from_secs(30)).await
    });

    // Poll while new_job_a / new_job_b run to verify draining_wid never receives >1 active job
    // (without failing if the two jobs complete faster than a poll interval).
    let observe_deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < observe_deadline && (!job2_task.is_finished() || !job3_task.is_finished())
    {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if let Some(draining_row) = lw.workers.iter().find(|w| w.worker_id == draining_wid) {
            assert!(
                draining_row.active_jobs <= 1,
                "draining {draining_wid} must not receive new jobs: {draining_row:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    match job2_task.await.unwrap() {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed for new_job_a, got {other:?}"),
    }
    match job3_task.await.unwrap() {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed for new_job_b, got {other:?}"),
    }

    // Draining worker finishes its in-flight compile cleanly and exits Ok(()) without reconnecting.
    match job1_task.await.unwrap() {
        execute_event::Event::Completed(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(!res.outputs.is_empty());
        }
        other => panic!("expected Completed for inflight job1, got {other:?}"),
    }
    draining_worker.wait_clean_exit(Duration::from_secs(10)).await;

    // Wait for coordinator to unregister the exited worker, then confirm it does not reconnect.
    let disappear_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if !lw.workers.iter().any(|w| w.worker_id == draining_wid) {
            break;
        }
        assert!(
            Instant::now() < disappear_deadline,
            "timed out waiting for {draining_wid} to disappear from ListWorkers: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let lw_after = admin
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lw_after.workers.len(), 1);
    assert_eq!(lw_after.workers[0].worker_id, other_wid);

    let (code_after, body_after) = http_get_metrics(metrics_addr, None).await;
    assert_eq!(code_after, 200);
    assert!(
        body_after.contains("shardc_workers_connected 1\n")
            && body_after.contains("shardc_workers_draining 0\n"),
        "expected connected=1, draining=0 after draining worker exit:\n{body_after}"
    );

    other_worker.shutdown().await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_worker_local_drain_trigger_notifies_coordinator_and_drains_cleanly() {
    let coord = LegacyTestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.queue_wait_ms = 5_000;
    })
    .await;

    let mut admin = coord.admin_client();
    let mut exec_status = coord.exec_client();
    let mut cas = coord.cas_client();

    let mut worker = RealDrainWorkerHandle::spawn_legacy(&coord.coord_url, "w-local-spot", 2, 30);
    let tc = coord.wait_for_worker_ready("w-local-spot").await;

    let slow_src = slow_const_rlib_src(5_000_000, 7);
    let slow_digest = upload_cas_bytes_legacy(&mut cas, &slow_src).await;
    let req = make_rlib_execute_request(&tc, "local_drain_crate", slow_digest, true, true);

    let mut exec = coord.exec_client();
    let mut stream = exec.execute(req).await.unwrap().into_inner();
    let job_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut stream, Duration::from_secs(30)).await
    });

    // Wait until compile is actively running on w-local-spot.
    let active_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw
            .workers
            .iter()
            .any(|w| w.worker_id == "w-local-spot" && w.active_jobs == 1)
        {
            break;
        }
        assert!(
            Instant::now() < active_deadline,
            "timed out waiting for w-local-spot active_jobs == 1: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Trigger local worker drain (simulating SIGTERM or IMDSv2 Spot interruption notice).
    worker.trigger_drain("imds_spot_notice");

    // Coordinator marks worker draining=true via WorkerToCoordinator::Draining and excludes it from GetClusterStatus.
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw
            .workers
            .iter()
            .any(|w| w.worker_id == "w-local-spot" && w.draining)
        {
            break;
        }
        assert!(
            Instant::now() < drain_deadline,
            "timed out waiting for w-local-spot draining=true in ListWorkers: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let st = exec_status
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert!(
        st.workers.is_empty(),
        "draining worker must be excluded from GetClusterStatus: {st:?}"
    );
    assert_eq!(st.cluster_cores, 0);

    // In-flight compile completes cleanly and worker exits Ok(()) without reconnecting.
    match job_task.await.unwrap() {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed, got {other:?}"),
    }
    worker.wait_clean_exit(Duration::from_secs(10)).await;

    let disappear_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let lw = admin
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw.workers.is_empty() {
            break;
        }
        assert!(
            Instant::now() < disappear_deadline,
            "timed out waiting for w-local-spot to disappear from ListWorkers: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    let lw_after = admin
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(
        lw_after.workers.is_empty(),
        "locally drained worker must not reconnect: {lw_after:?}"
    );

    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_advertised_burst_cores_clamped_by_tenant_plan_and_zero_when_draining() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());

    let coord = MultiTenantTestCoordinator::start_https_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(false);
            cfg.coordinator.advertised_burst_cores = 128;
        },
    )
    .await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, &[], None, "m11a-admin");
    let worker_secret =
        coord.create_token(AuthRole::Worker, None, &["default"], None, "m11a-worker");
    let starter_secret = coord.create_token(
        AuthRole::Tenant,
        Some("starter-co"),
        &["default"],
        Some(TenantQuotas::starter()),
        "m11a-starter",
    );
    let pro_secret = coord.create_token(
        AuthRole::Tenant,
        Some("pro-co"),
        &["default"],
        Some(TenantQuotas::pro()),
        "m11a-pro",
    );

    let admin_ch = coord.connect_channel(&admin_secret).await;
    let starter_ch = coord.connect_channel(&starter_secret).await;
    let pro_ch = coord.connect_channel(&pro_secret).await;

    let mut admin_cli = MultiTenantTestCoordinator::admin_client(admin_ch.clone());
    let mut admin_exec = MultiTenantTestCoordinator::exec_client(admin_ch);
    let mut starter_exec = MultiTenantTestCoordinator::exec_client(starter_ch);
    let mut pro_cas = MultiTenantTestCoordinator::cas_client(pro_ch.clone());
    let mut pro_exec = MultiTenantTestCoordinator::exec_client(pro_ch);

    let mut worker = RealDrainWorkerHandle::spawn_multitenant(
        &coord.coord_url,
        "w-burst-base",
        4,
        30,
        ca_pem,
        worker_secret,
        "default",
    );
    let tc = coord
        .wait_for_worker_ready(&mut admin_exec, "w-burst-base")
        .await;

    let starter_status = starter_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(starter_status.cluster_cores, 32);
    assert_eq!(starter_status.advertised_burst_cores, 32);
    assert_eq!(
        effective_cluster_cores_for_build(&starter_status, &tc.host_triple),
        32
    );

    let pro_status = pro_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pro_status.cluster_cores, 128);
    assert_eq!(pro_status.advertised_burst_cores, 128);
    assert_eq!(
        effective_cluster_cores_for_build(&pro_status, &tc.host_triple),
        128
    );

    let admin_status = admin_exec
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(admin_status.cluster_cores, 4);
    assert_eq!(admin_status.advertised_burst_cores, 128);

    // Hold w-burst-base draining with an in-flight compile so GetClusterStatus is verified while
    // w-burst-base is still connected and draining in ListWorkers.
    let slow_src = slow_const_rlib_src(6_000_000, 31);
    let slow_digest = upload_cas_bytes_mt(&mut pro_cas, &slow_src).await;
    let mut inflight_stream = pro_exec
        .execute(make_rlib_execute_request(&tc, "burst_hold_drain", slow_digest, true, true))
        .await
        .unwrap()
        .into_inner();
    let inflight_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut inflight_stream, Duration::from_secs(30)).await
    });

    let active_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let lw = admin_cli
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw
            .workers
            .iter()
            .any(|w| w.worker_id == "w-burst-base" && w.active_jobs == 1)
        {
            break;
        }
        assert!(
            Instant::now() < active_deadline,
            "timed out waiting for w-burst-base active_jobs == 1: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Drain the sole worker -> cluster_cores == 0 and advertised_burst_cores == 0 for all roles.
    let drain_resp = admin_cli
        .drain_worker(DrainWorkerRequest {
            worker_id: "w-burst-base".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(drain_resp.found);
    assert!(drain_resp.draining);
    assert_eq!(drain_resp.active_jobs, 1);

    for (label, status) in [
        (
            "starter",
            starter_exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner(),
        ),
        (
            "pro",
            pro_exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner(),
        ),
        (
            "admin",
            admin_exec
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner(),
        ),
    ] {
        assert!(
            status.workers.is_empty(),
            "{label} must see 0 workers while sole worker is draining: {status:?}"
        );
        assert_eq!(status.cluster_cores, 0, "{label} cluster_cores");
        assert_eq!(
            status.advertised_burst_cores, 0,
            "{label} advertised_burst_cores"
        );
        assert_eq!(
            effective_cluster_cores_for_build(&status, &tc.host_triple),
            0
        );
    }

    let lw_while_draining = admin_cli
        .list_workers(ListWorkersRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lw_while_draining.workers.len(), 1);
    assert_eq!(lw_while_draining.workers[0].worker_id, "w-burst-base");
    assert!(lw_while_draining.workers[0].draining);

    match inflight_task.await.unwrap() {
        execute_event::Event::Completed(res) => assert_eq!(res.exit_code, 0),
        other => panic!("expected Completed for burst_hold_drain, got {other:?}"),
    }

    worker.wait_clean_exit(Duration::from_secs(10)).await;
    coord.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_list_workers_dispatchable_queue_depth_respects_tenant_cap() {
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());

    let coord = MultiTenantTestCoordinator::start_https_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.require_sandboxed_workers = Some(false);
            cfg.coordinator.queue_wait_ms = 15_000;
        },
    )
    .await;

    let admin_secret = coord.create_token(AuthRole::Admin, None, &[], None, "cap-admin");
    let worker_secret =
        coord.create_token(AuthRole::Worker, None, &["default"], None, "cap-worker");
    let capped_starter_quotas = TenantQuotas {
        max_concurrent_jobs: 1,
        ..TenantQuotas::starter()
    };
    let tenant_secret = coord.create_token(
        AuthRole::Tenant,
        Some("capped-starter"),
        &["default"],
        Some(capped_starter_quotas),
        "cap-tenant",
    );

    let admin_ch = coord.connect_channel(&admin_secret).await;
    let tenant_ch = coord.connect_channel(&tenant_secret).await;

    let mut admin_cli = MultiTenantTestCoordinator::admin_client(admin_ch.clone());
    let mut admin_exec = MultiTenantTestCoordinator::exec_client(admin_ch);
    let mut tenant_cas = MultiTenantTestCoordinator::cas_client(tenant_ch.clone());

    // 4-slot worker so 3 slots remain physically idle while tenant cap=1 saturates.
    let worker = RealDrainWorkerHandle::spawn_multitenant(
        &coord.coord_url,
        "w-cap-e2e",
        4,
        30,
        ca_pem,
        worker_secret,
        "default",
    );
    let tc = coord
        .wait_for_worker_ready(&mut admin_exec, "w-cap-e2e")
        .await;

    let d1 = upload_cas_bytes_mt(&mut tenant_cas, &slow_const_rlib_src(6_000_000, 101)).await;
    let d2 = upload_cas_bytes_mt(&mut tenant_cas, &slow_const_rlib_src(100_000, 102)).await;
    let d3 = upload_cas_bytes_mt(&mut tenant_cas, &slow_const_rlib_src(100_000, 103)).await;

    let mut exec1 = MultiTenantTestCoordinator::exec_client(tenant_ch.clone());
    let mut stream1 = exec1
        .execute(make_rlib_execute_request(&tc, "cap_active", d1, true, true))
        .await
        .unwrap()
        .into_inner();
    let j1_task = tokio::spawn(async move {
        recv_execute_terminal_event(&mut stream1, Duration::from_secs(30)).await
    });

    // Wait until Job 1 is actively running on w-cap-e2e (tenant active count == 1 == cap).
    let active_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let lw = admin_cli
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw
            .workers
            .iter()
            .any(|w| w.worker_id == "w-cap-e2e" && w.active_jobs == 1)
        {
            break;
        }
        assert!(
            Instant::now() < active_deadline,
            "timed out waiting for cap_active on w-cap-e2e: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Submit 2 more jobs -> both must queue behind the tenant cap=1 even though worker has 3 free slots.
    let mut exec2 = MultiTenantTestCoordinator::exec_client(tenant_ch.clone());
    let mut exec3 = MultiTenantTestCoordinator::exec_client(tenant_ch);
    let req2 = make_rlib_execute_request(&tc, "cap_q1", d2, true, true);
    let req3 = make_rlib_execute_request(&tc, "cap_q2", d3, true, true);
    let j2_task = tokio::spawn(async move {
        let mut s = exec2.execute(req2).await.unwrap().into_inner();
        recv_execute_terminal_event(&mut s, Duration::from_secs(30)).await
    });
    let j3_task = tokio::spawn(async move {
        let mut s = exec3.execute(req3).await.unwrap().into_inner();
        recv_execute_terminal_event(&mut s, Duration::from_secs(30)).await
    });

    let q_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let lw = admin_cli
            .list_workers(ListWorkersRequest {})
            .await
            .unwrap()
            .into_inner();
        if lw.wait_queue_depth == 2 {
            assert_eq!(lw.workers.len(), 1);
            assert_eq!(lw.workers[0].active_jobs, 1);
            assert_eq!(lw.ready_occupied_slots, 1);
            assert_eq!(
                lw.dispatchable_wait_queue_depth, 0,
                "saturated tenant (1/1) must report 0 dispatchable queued jobs: {lw:?}"
            );
            break;
        }
        assert!(
            Instant::now() < q_deadline,
            "timed out waiting for wait_queue_depth == 2: {lw:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    for (name, ev) in [
        ("cap_active", j1_task.await.unwrap()),
        ("cap_q1", j2_task.await.unwrap()),
        ("cap_q2", j3_task.await.unwrap()),
    ] {
        match ev {
            execute_event::Event::Completed(res) => {
                assert_eq!(res.exit_code, 0, "{name} failed: {res:?}");
            }
            other => panic!("expected Completed for {name}, got {other:?}"),
        }
    }

    worker.shutdown().await;
    coord.shutdown().await;
}
