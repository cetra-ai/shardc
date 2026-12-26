use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shardc::action_key::compute_action_key;
use shardc::cas::encode_inline_blob;
use shardc::client::daemon::{DaemonClient, DaemonRequest};
use shardc::client::trace::TraceRecord;
use shardc::config::Config;
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::worker_service_client::WorkerServiceClient;
use shardc::proto::{
    ActionResult, AssignJob, ClusterStatus, ExecuteEvent, ExecuteRequest, GetActionResultRequest,
    GetClusterStatusRequest, JobCompleted, JobPipelinedMetadata, LinkMode, MAX_GRPC_MESSAGE_BYTES,
    OutputFile, PROTOCOL_VERSION, ToolchainInfo, WorkerHeartbeat, WorkerRegister, WorkerSummary,
    WorkerToCoordinator, coordinator_to_worker, execute_event, worker_to_coordinator,
};
use shardc::worker::codegen_plugin::is_nightly_release;
use shardc::worker::run_worker_with_shutdown_with_driver_exe;
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;
use tonic::transport::{Channel, Endpoint};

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
    "SHARDC_WRAPPER_MODE",
    "SHARDC_COLOCATED_WORKER",
    "SHARDC_MAX_LOCAL_JOBS",
    "SHARDC_MAX_CARGO_JOBS",
    "SHARDC_HEDGE_DELAY_MS",
    "SHARDC_CGU_SHARDING",
    "SHARDC_WORKER_CGU_SHARDING",
    "SHARDC_COORDINATOR",
    "SHARDC_COORDINATOR_QUEUE_WAIT_MS",
    "SHARDC_COORDINATOR_CGU_SHARD_MIN_DURATION_MS",
    "SHARDC_COORDINATOR_CGU_MAX_SHARDS",
    "SHARDC_COORDINATOR_ENABLE_BITCODE_SHARDING",
    "SHARDC_COORDINATOR_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES",
    "SHARDC_COORDINATOR_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES",
    "SHARDC_COORDINATOR_PARALLEL_FRONTEND_THREADS",
    "SHARDC_CLIENT_PARALLEL_FRONTEND_THREADS",
    "SHARDC_WORKER_MAX_JOBS",
    "SHARDC_WORKER_AUTO_INSTALL",
    "SHARDC_WORKER_ID",
    "SHARDC_WORK_DIR",
    "SHARDC_DATA_DIR",
    "SHARDC_DAEMON_SOCKET",
    "SHARDC_THIN_TARGET",
    "SHARDC_TRACE_FILE",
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

fn find_stable_bitcode_toolchain() -> Option<DiscoveredToolchain> {
    if !cfg!(all(target_os = "linux", target_env = "gnu")) {
        return None;
    }
    let has_bitcode_and_cargo = |tc: &DiscoveredToolchain| {
        tc.info.bitcode_sharding_supported
            && tc.llvm_lib_path.as_ref().is_some_and(|p| p.is_file())
            && tc.rustc_bin.with_file_name("cargo").is_file()
    };
    let all = discover_toolchains();
    if let Ok(env_tc) = std::env::var("RUSTUP_TOOLCHAIN")
        && !env_tc.is_empty()
        && let Some(matched) = all.iter().find(|tc| {
            tc.rustup_toolchain_name.as_deref() == Some(env_tc.as_str())
                && has_bitcode_and_cargo(tc)
        })
    {
        return Some(matched.clone());
    }
    all.iter()
        .find(|tc| {
            !is_nightly_release(&tc.info.rustc_release)
                && !tc.info.rustc_release.contains("-beta")
                && has_bitcode_and_cargo(tc)
        })
        .cloned()
        .or_else(|| all.into_iter().find(has_bitcode_and_cargo))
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

async fn run_binary_stdout(bin_path: &Path) -> String {
    let out = Command::new(bin_path)
        .output()
        .await
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin_path.display()));
    assert_output_ok(&out, &format!("running {}", bin_path.display()));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn parse_trace_jsonl(path: &Path) -> Vec<TraceRecord> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read trace file {}: {e}", path.display()));
    raw.lines()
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

        Self {
            _client_dir: client_dir,
            client_data_dir,
            daemon_socket,
            xdg_config_home,
            cargo_home,
        }
    }

    fn shardc_command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(SHARDC_BIN);
        cmd.current_dir(cwd).args(args);
        for key in SANITIZED_ENV_VARS {
            cmd.env_remove(key);
        }
        cmd.env("SHARDC_THIN_TARGET", "0")
            .env("SHARDC_DATA_DIR", &self.client_data_dir)
            .env("SHARDC_DAEMON_SOCKET", &self.daemon_socket)
            .env("XDG_CONFIG_HOME", &self.xdg_config_home)
            .env("CARGO_HOME", &self.cargo_home);
        cmd
    }

    async fn shutdown_daemon(&self) {
        let _ = DaemonClient::for_socket(&self.daemon_socket)
            .shutdown()
            .await;
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

async fn spawn_daemon_and_wait(
    env: &ClientTestEnv,
    cwd: &Path,
    extra_env: &[(&str, &str)],
) -> ChildGuard {
    let mut cmd = env.shardc_command(
        cwd,
        &[
            "daemon",
            "--socket",
            env.daemon_socket.to_str().unwrap(),
            "--idle-timeout",
            "60",
        ],
    );
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut guard = ChildGuard(Some(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap(),
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(&env.daemon_socket).await.is_ok() {
            break;
        }
        if let Some(status) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            panic!("daemon exited unexpectedly before socket ready: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon socket {}",
            env.daemon_socket.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    guard
}

struct TestCoordinator {
    _coord_dir: TempDir,
    state: Arc<CoordinatorState>,
    coord_url: String,
    channel: Channel,
    exec_client: ExecutionServiceClient<Channel>,
    coord_task: JoinHandle<()>,
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        self.coord_task.abort();
    }
}

impl TestCoordinator {
    async fn start_with_config(mutate: impl FnOnce(&mut Config)) -> Self {
        let coord_dir = TempDir::new().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        mutate(&mut coord_cfg);
        let state = CoordinatorState::open(&coord_cfg).unwrap();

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
        let exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        Self {
            _coord_dir: coord_dir,
            state,
            coord_url,
            channel,
            exec_client,
            coord_task,
        }
    }

    async fn status(&mut self) -> ClusterStatus {
        self.exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .expect("get_cluster_status failed")
            .into_inner()
    }

    async fn wait_for_worker_bitcode_ready(
        &mut self,
        worker_id: &str,
        tc: &DiscoveredToolchain,
    ) -> WorkerSummary {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            let st = self.status().await;
            if let Some(w) = st.workers.iter().find(|w| w.worker_id == worker_id)
                && w.toolchains.iter().any(|info| {
                    info.commit_hash == tc.info.commit_hash
                        && info.host_triple == tc.info.host_triple
                        && info.bitcode_sharding_supported
                })
            {
                return w.clone();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker {worker_id} to advertise bitcode_sharding_supported=true; last status: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_worker_count(&mut self, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = self.status().await;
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

    async fn wait_for_zero_active_jobs(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = self.status().await;
            if st.total_active_jobs == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for active jobs to drop to 0: {st:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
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
    async fn spawn_and_wait_bitcode_ready(
        coord: &mut TestCoordinator,
        worker_id: &str,
        max_concurrent_jobs: u32,
        tc: &DiscoveredToolchain,
    ) -> (Self, WorkerSummary) {
        let worker_dir = TempDir::new().unwrap();
        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord.coord_url.clone();
        worker_cfg.worker.worker_id = Some(worker_id.to_string());
        worker_cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        worker_cfg.worker.allow_root = true;
        worker_cfg.worker.enable_cgu_sharding = true;
        worker_cfg.worker.auto_install_toolchains = false;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_shutdown_with_driver_exe(
                &worker_cfg,
                shutdown_rx,
                Some(PathBuf::from(SHARDC_BIN)),
            )
            .await
        });

        let handle = Self {
            _worker_dir: worker_dir,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        };
        let summary = coord.wait_for_worker_bitcode_ready(worker_id, tc).await;
        (handle, summary)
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

struct MockNightlyWorker {
    tx: mpsc::Sender<WorkerToCoordinator>,
    rx: Streaming<shardc::proto::CoordinatorToWorker>,
    hb_task: JoinHandle<()>,
}

impl Drop for MockNightlyWorker {
    fn drop(&mut self) {
        self.hb_task.abort();
    }
}

impl MockNightlyWorker {
    async fn connect(
        channel: Channel,
        worker_id: &str,
        cpu_cores: u32,
        max_concurrent_jobs: u32,
        toolchains: Vec<ToolchainInfo>,
    ) -> Self {
        let mut client = WorkerServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let (tx, rx_out) = mpsc::channel::<WorkerToCoordinator>(64);
        tx.send(WorkerToCoordinator {
            msg: Some(worker_to_coordinator::Msg::Register(WorkerRegister {
                worker_id: worker_id.to_string(),
                cpu_cores,
                max_concurrent_jobs,
                toolchains,
                glibc_version: None,
                auto_install_toolchains: false,
                speed_score: 10.0,
                rtt_ms: 0.0,
                supports_tree_bundles: false,
                supports_native_linking: false,
                cas_advertise_url: String::new(),
                supports_conditional_overlapped_upload: false,
                ..Default::default()
            })),
        })
        .await
        .unwrap();

        let mut inbound = client
            .worker_session(ReceiverStream::new(rx_out))
            .await
            .unwrap()
            .into_inner();
        let first = inbound.message().await.unwrap().unwrap();
        let reg = match first.msg {
            Some(coordinator_to_worker::Msg::Registered(reg)) => reg,
            other => panic!("expected WorkerRegistered, got {other:?}"),
        };
        assert_eq!(reg.worker_id, worker_id);

        let hb_ms = reg.heartbeat_interval_ms.clamp(100, 2_000);
        let hb_tx = tx.clone();
        let hb_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(hb_ms));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if hb_tx
                    .send(WorkerToCoordinator {
                        msg: Some(worker_to_coordinator::Msg::Heartbeat(WorkerHeartbeat {
                            active_jobs: 0,
                            speed_score: 10.0,
                            rtt_ms: 0.0,
                            ping_seq: 0,
                            warm_tenants: Vec::new(),
                        })),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Self {
            tx,
            rx: inbound,
            hb_task,
        }
    }

    async fn recv_assign_job(&mut self) -> AssignJob {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), self.rx.message())
                .await
                .expect("timed out waiting for worker message")
                .expect("worker stream error")
                .expect("worker stream ended")
                .msg;
            match msg {
                Some(coordinator_to_worker::Msg::AssignJob(aj)) => return aj,
                Some(coordinator_to_worker::Msg::HeartbeatAck(_)) => continue,
                other => panic!("expected AssignJob, got {other:?}"),
            }
        }
    }

    async fn assert_no_assign_job(&mut self, wait: Duration) {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, self.rx.message()).await {
                Err(_) => return,
                Ok(Ok(Some(msg))) => match msg.msg {
                    Some(coordinator_to_worker::Msg::HeartbeatAck(_)) => continue,
                    other => panic!("did not expect worker message, got {other:?}"),
                },
                Ok(other) => panic!("unexpected worker stream termination: {other:?}"),
            }
        }
    }

    async fn send_completed_ok(&self, job_id: String, rel_path: &str, bytes: &[u8]) {
        let digest = blake3::hash(bytes).to_hex().to_string();
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        outputs: vec![OutputFile {
                            rel_path: rel_path.to_string(),
                            digest: digest.clone(),
                            size_bytes: bytes.len() as u64,
                            is_executable: false,
                        }],
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    }),
                    inline_outputs: vec![encode_inline_blob(digest, bytes.to_vec())],
                    duration_ms: 15,
                    dtlto_telemetry: None,
                    dtlto_fallback: false,
                    binary_delta: None,
                    fast_rmeta_mismatch: false,
                })),
            })
            .await
            .unwrap();
    }

    async fn send_completed_err(&self, job_id: String, exit_code: i32, stderr: &[u8]) {
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobCompleted(JobCompleted {
                    job_id,
                    result: Some(ActionResult {
                        exit_code,
                        stdout: Vec::new(),
                        stderr: stderr.to_vec(),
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
    }

    async fn send_pipelined_metadata(&self, job_id: String, rel_path: &str, bytes: &[u8]) {
        let digest = blake3::hash(bytes).to_hex().to_string();
        self.tx
            .send(WorkerToCoordinator {
                msg: Some(worker_to_coordinator::Msg::JobPipelinedMetadata(
                    JobPipelinedMetadata {
                        job_id,
                        metadata: Some(OutputFile {
                            rel_path: rel_path.to_string(),
                            digest: digest.clone(),
                            size_bytes: bytes.len() as u64,
                            is_executable: false,
                        }),
                        json_artifact_line: Vec::new(),
                        inline_blob: Some(encode_inline_blob(digest, bytes.to_vec())),
                        defer_slot_release: false,
                    },
                )),
            })
            .await
            .unwrap();
    }
}

async fn recv_execute_completion(
    stream: &mut Streaming<ExecuteEvent>,
    timeout: Duration,
) -> (Vec<(String, bool)>, ActionResult, bool) {
    let mut accepted = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(id)) => {
                accepted.push((id, ev.is_sharded));
            }
            Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(execute_event::Event::Completed(result)) => {
                return (accepted, result, ev.was_sharded);
            }
            Some(other) => panic!("unexpected terminal ExecuteEvent: {other:?}"),
            None => panic!("ExecuteEvent with None"),
        }
    }
}

fn generate_large_crate_a(crate_a_dir: &Path) -> u64 {
    write_file(
        &crate_a_dir.join("Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );

    let mut total_bytes = 0u64;
    let mut lib_rs = String::new();
    for m in 0..8 {
        lib_rs.push_str(&format!("pub mod m{m};\n"));
        let mut mod_src = String::new();
        for f in 0..64 {
            let k1 = (m * 64 + f + 3) as u64;
            let k2 = ((m + 1) * 17 + f * 5) as u64;
            mod_src.push_str(&format!(
                "#[inline(never)]\npub fn op_{f}(x: u64) -> u64 {{\n    let a = x.wrapping_mul({k1}).wrapping_add({k2});\n    let b = a.rotate_left({});\n    a ^ b ^ x.wrapping_add({})\n}}\n\n",
                (f % 31) + 1,
                k1 + k2
            ));
        }
        mod_src.push_str("#[inline(never)]\npub fn sum_mod(x: u64) -> u64 {\n    let mut acc = 0u64;\n");
        for f in 0..64 {
            mod_src.push_str(&format!("    acc = acc.wrapping_add(op_{f}(x));\n"));
        }
        mod_src.push_str("    acc\n}\n");

        total_bytes += mod_src.len() as u64;
        write_file(&crate_a_dir.join(format!("src/m{m}.rs")), &mod_src);
    }

    lib_rs.push_str("\n#[inline(never)]\npub fn compute(x: u64) -> u64 {\n    0u64\n");
    for m in 0..8 {
        lib_rs.push_str(&format!("        .wrapping_add(m{m}::sum_mod(x))\n"));
    }
    lib_rs.push_str("}\n");
    total_bytes += lib_rs.len() as u64;
    write_file(&crate_a_dir.join("src/lib.rs"), &lib_rs);

    assert!(
        total_bytes >= 64 * 1024,
        "expected crate_a source >= 64 KiB, got {total_bytes}"
    );
    total_bytes
}

fn nightly_toolchain_info() -> ToolchainInfo {
    ToolchainInfo {
        rustc_release: "1.87.0-nightly".to_string(),
        commit_hash: "deadbeef1234567890abcdef1234567890abcdef".to_string(),
        commit_date: "2025-03-01".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "20.1".to_string(),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
        cgu_sharding_supported: false,
        supports_sysroot_lld_linking: false,
        bitcode_sharding_supported: false,
        llvm_targets: Vec::new(),
        parallel_frontend_supported: true,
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

fn make_nightly_execute_request(
    crate_name: &str,
    is_workspace_crate: bool,
    source_bytes: u64,
    parallel_frontend_threads: u32,
) -> ExecuteRequest {
    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: "1.87.0-nightly".to_string(),
        rustc_commit_hash: "deadbeef1234567890abcdef1234567890abcdef".to_string(),
        rustc_commit_date: "2025-03-01".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        llvm_version: "20.1".to_string(),
        normalized_args: vec![
            "--crate-name".to_string(),
            crate_name.to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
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
        allow_cgu_sharding: true,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: false,
        link_mode: LinkMode::None as i32,
        min_worker_glibc: None,
        max_worker_glibc: None,
        source_bytes,
        is_workspace_crate,
        parallel_frontend_threads,
        driver_kind: shardc::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: shardc::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8d_cold_start_workspace_crate_triggers_bitcode_sharding_on_run1_and_small_crate_stays_unsharded()
 {
    let Some(tc) = find_stable_bitcode_toolchain() else {
        eprintln!(
            "skipping m8d_cold_start_workspace_crate_triggers_bitcode_sharding_on_run1_and_small_crate_stays_unsharded: no Linux bitcode-capable toolchain found"
        );
        return;
    };
    let toolchain_hint = tc.rustup_toolchain_name.as_deref();
    eprintln!(
        "running cold-start bitcode sharding E2E on {} ({})",
        tc.info.rustc_release, tc.info.host_triple
    );

    // Keep default cgu_shard_min_duration_ms = 2000 and enable_bitcode_sharding = true.
    let mut coord = TestCoordinator::start_with_config(|_| {}).await;
    assert_eq!(coord.state.config.cgu_shard_min_duration_ms, 2000);
    assert!(coord.state.config.enable_bitcode_sharding);
    assert_eq!(
        coord.state.config.cold_shard_min_workspace_source_bytes,
        64 * 1024
    );

    // Two bitcode-capable workers with max_concurrent_jobs >= 2 so concurrent Cargo jobs
    // do not populate wait_queue and suppress try_assign_bitcode_shard0.
    let (w1, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "m8d-real-w1", 4, &tc).await;
    let (w2, _) =
        RealWorkerHandle::spawn_and_wait_bitcode_ready(&mut coord, "m8d-real-w2", 4, &tc).await;
    coord.wait_for_worker_count(2).await;

    let env = ClientTestEnv::new().await;
    assert!(
        !env.client_data_dir.join("crate_times.json").exists(),
        "SHARDC_DATA_DIR must start brand-new without crate_times.json"
    );

    let ws = TempDir::new().unwrap();
    write_file(
        &ws.path().join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crate_a\", \"crate_b\", \"app_bin\"]\n\n[profile.release]\nopt-level = 2\n",
    );
    let crate_a_bytes = generate_large_crate_a(&ws.path().join("crate_a"));
    eprintln!("generated crate_a source tree: {crate_a_bytes} bytes");

    write_file(
        &ws.path().join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let crate_b_src = "#[inline(never)]\npub fn add_b(x: u64) -> u64 {\n    x.wrapping_add(42)\n}\n";
    assert!(crate_b_src.len() < 4 * 1024);
    write_file(&ws.path().join("crate_b/src/lib.rs"), crate_b_src);

    write_file(
        &ws.path().join("app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncrate_a = { path = \"../crate_a\" }\ncrate_b = { path = \"../crate_b\" }\n",
    );
    write_file(
        &ws.path().join("app_bin/src/main.rs"),
        "fn main() {\n    let a = crate_a::compute(5);\n    let b = crate_b::add_b(a);\n    println!(\"{b}\");\n}\n",
    );

    let mut daemon_env = vec![
        ("SHARDC_COORDINATOR", coord.coord_url.as_str()),
        ("SHARDC_THIN_TARGET", "0"),
        ("SHARDC_COLOCATED_WORKER", "0"),
        ("SHARDC_HEDGE_DELAY_MS", "0"),
        ("SHARDC_CGU_SHARDING", "1"),
    ];
    if let Some(hint) = toolchain_hint {
        daemon_env.push(("RUSTUP_TOOLCHAIN", hint));
    }
    let _daemon_guard = spawn_daemon_and_wait(&env, ws.path(), &daemon_env).await;

    let mut build_cmd = env.shardc_command(ws.path(), &["cargo", "build", "--release"]);
    build_cmd
        .env("SHARDC_COORDINATOR", &coord.coord_url)
        .env("SHARDC_THIN_TARGET", "0")
        .env("SHARDC_COLOCATED_WORKER", "0")
        .env("SHARDC_HEDGE_DELAY_MS", "0")
        .env("SHARDC_CGU_SHARDING", "1")
        .env("SHARDC_TRACE_FILE", "traces/cold.jsonl");
    if let Some(hint) = toolchain_hint {
        build_cmd.env("RUSTUP_TOOLCHAIN", hint);
    }
    let build_out = build_cmd.output().await.unwrap();
    assert_output_ok(
        &build_out,
        "cold release build of crate_a (>=64KiB) + crate_b (<4KiB) + app_bin",
    );

    let trace_path = ws.path().join("traces/cold.jsonl");
    let records = parse_trace_jsonl(&trace_path);

    let rec_a = records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("crate_a"))
        .unwrap_or_else(|| panic!("missing crate_a TraceRecord in {records:?}"));
    assert_eq!(rec_a.exit_code, 0);
    assert!(!rec_a.from_action_cache);
    assert!(
        rec_a.cgu_sharded,
        "expected crate_a (>=64KiB workspace crate) to be CGU-sharded on cold run #1, got {rec_a:?}"
    );
    assert_eq!(
        rec_a.outcome, "sharded",
        "expected crate_a outcome == \"sharded\", got {rec_a:?}"
    );

    let rec_b = records
        .iter()
        .find(|r| r.crate_name.as_deref() == Some("crate_b"))
        .unwrap_or_else(|| panic!("missing crate_b TraceRecord in {records:?}"));
    assert_eq!(rec_b.exit_code, 0);
    assert!(!rec_b.from_action_cache);
    assert!(
        !rec_b.cgu_sharded,
        "expected crate_b (<4KiB workspace crate) to stay unsharded on cold run #1, got {rec_b:?}"
    );
    assert_eq!(
        rec_b.outcome, "remote_miss",
        "expected crate_b outcome == \"remote_miss\", got {rec_b:?}"
    );

    let bin_path = ws.path().join("target/release/app_bin");
    let stdout = run_binary_stdout(&bin_path).await;
    let parsed: u64 = stdout
        .parse()
        .unwrap_or_else(|e| panic!("expected integer stdout from app_bin, got {stdout:?}: {e}"));
    assert_ne!(parsed, 0);

    env.shutdown_daemon().await;
    w1.shutdown().await;
    w2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m8d_parallel_frontend_non_keyed_ac_sharing_and_ice_retry() {
    let mut coord = TestCoordinator::start_with_config(|cfg| {
        cfg.coordinator.parallel_frontend_threads = 4;
    })
    .await;

    let mut worker = MockNightlyWorker::connect(
        coord.channel.clone(),
        "mock-nightly-w1",
        8,
        4,
        vec![nightly_toolchain_info()],
    )
    .await;
    coord.wait_for_worker_count(1).await;

    let mut exec = coord.exec_client.clone();

    // 1. Non-keyed Action Cache sharing + slot-budgeted assignment (4 free slots -> threads == 4).
    let req_threads4 = make_nightly_execute_request("ac_shared_crate", true, 128 * 1024, 4);
    let req_threads0 = make_nightly_execute_request("ac_shared_crate", false, 0, 0);
    let key4 = compute_action_key(&req_threads4);
    let key0 = compute_action_key(&req_threads0);
    assert_eq!(
        key4, key0,
        "parallel_frontend_threads, source_bytes, and is_workspace_crate must be non-keyed"
    );

    let mut stream1 = exec.execute(req_threads4).await.unwrap().into_inner();
    let assign1 = worker.recv_assign_job().await;
    assert_eq!(assign1.parallel_frontend_threads, 4);
    assert_eq!(
        coord.status().await.total_active_jobs,
        4,
        "expected 1 active job + 3 reserved_extra_slots == 4"
    );
    worker
        .send_completed_ok(assign1.job_id, "libac_shared_crate.rlib", b"rlib-ac-payload")
        .await;
    let (_, res1, _) = recv_execute_completion(&mut stream1, Duration::from_secs(5)).await;
    assert_eq!(res1.exit_code, 0);
    coord.wait_for_zero_active_jobs().await;

    let ac_lookup = exec
        .get_action_result(GetActionResultRequest {
            action_key: key0,
            secondary_action_key: None,
            omit_output_blobs: false,
            session_id: String::new(),
            max_worker_glibc: None,
            bitcode_action_key: None,
            is_linked_binary: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        ac_lookup.hit,
        "job run with parallel_frontend_threads=4 must populate Action Cache for parallel_frontend_threads=0"
    );

    let mut stream_hit = exec.execute(req_threads0).await.unwrap().into_inner();
    let (accepted_hit, res_hit, _) =
        recv_execute_completion(&mut stream_hit, Duration::from_secs(5)).await;
    assert!(
        accepted_hit.is_empty(),
        "AC hit with parallel_frontend_threads=0 must not dispatch to worker"
    );
    assert_eq!(res_hit.exit_code, 0);
    worker.assert_no_assign_job(Duration::from_millis(100)).await;

    // 2. Clamping to free slots: occupy 1 slot with a small held job so 3 free slots remain.
    let req_hold = make_nightly_execute_request("small_held_crate", false, 1024, 0);
    let mut stream_hold = exec.execute(req_hold).await.unwrap().into_inner();
    let assign_hold = worker.recv_assign_job().await;
    assert_eq!(assign_hold.parallel_frontend_threads, 0);

    let req_clamped = make_nightly_execute_request("clamped_heavy_crate", true, 128 * 1024, 4);
    let mut stream_clamped = exec.execute(req_clamped).await.unwrap().into_inner();
    let assign_clamped = worker.recv_assign_job().await;
    assert_eq!(
        assign_clamped.parallel_frontend_threads, 3,
        "expected parallel_frontend_threads clamped to 3 free slots"
    );
    assert_eq!(coord.status().await.total_active_jobs, 4);

    worker
        .send_completed_ok(assign_hold.job_id, "libsmall_held_crate.rlib", b"held")
        .await;
    worker
        .send_completed_ok(
            assign_clamped.job_id,
            "libclamped_heavy_crate.rlib",
            b"clamped",
        )
        .await;
    let (_, res_hold, _) = recv_execute_completion(&mut stream_hold, Duration::from_secs(5)).await;
    let (_, res_clamped, _) =
        recv_execute_completion(&mut stream_clamped, Duration::from_secs(5)).await;
    assert_eq!(res_hold.exit_code, 0);
    assert_eq!(res_clamped.exit_code, 0);
    coord.wait_for_zero_active_jobs().await;

    // 3. Pre-pipelining ICE (exit_code == 101) automatically retries once with threads == 0 and succeeds.
    let req_ice_pre = make_nightly_execute_request("ice_pre_crate", true, 128 * 1024, 4);
    let mut stream_ice_pre = exec.execute(req_ice_pre).await.unwrap().into_inner();
    let assign_ice1 = worker.recv_assign_job().await;
    assert_eq!(assign_ice1.parallel_frontend_threads, 4);

    worker
        .send_completed_err(assign_ice1.job_id, 101, b"error: internal compiler error")
        .await;

    let assign_ice2 = worker.recv_assign_job().await;
    assert_eq!(
        assign_ice2.parallel_frontend_threads, 0,
        "ICE retry must disable -Z threads (parallel_frontend_threads == 0)"
    );
    worker
        .send_completed_ok(assign_ice2.job_id, "libice_pre_crate.rlib", b"recovered")
        .await;
    let (accepted_ice, res_ice_pre, _) =
        recv_execute_completion(&mut stream_ice_pre, Duration::from_secs(5)).await;
    assert_eq!(accepted_ice.len(), 2);
    assert_eq!(res_ice_pre.exit_code, 0);
    coord.wait_for_zero_active_jobs().await;

    // 4. Post-pipelining ICE (JobPipelinedMetadata followed by exit_code == 101) does NOT retry.
    let mut req_ice_post = make_nightly_execute_request("ice_post_crate", true, 128 * 1024, 4);
    req_ice_post
        .normalized_args
        .extend(["-C".to_string(), "codegen-units=1".to_string()]);
    let mut stream_ice_post = exec.execute(req_ice_post).await.unwrap().into_inner();
    let assign_post = worker.recv_assign_job().await;
    assert_eq!(assign_post.parallel_frontend_threads, 4);
    assert_eq!(coord.status().await.total_active_jobs, 4);

    worker
        .send_pipelined_metadata(
            assign_post.job_id.clone(),
            "libice_post_crate.rmeta",
            b"rmeta",
        )
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let ev = tokio::time::timeout_at(deadline, stream_ice_post.message())
            .await
            .expect("timed out waiting for PipelinedMetadata")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended before PipelinedMetadata");
        if matches!(ev.event, Some(execute_event::Event::PipelinedMetadata(_))) {
            break;
        }
    }
    assert_eq!(
        coord.status().await.total_active_jobs,
        1,
        "JobPipelinedMetadata must release reserved_extra_slots early"
    );

    worker
        .send_completed_err(assign_post.job_id, 101, b"ice after metadata")
        .await;
    let (_, res_ice_post, _) =
        recv_execute_completion(&mut stream_ice_post, Duration::from_secs(5)).await;
    assert_eq!(res_ice_post.exit_code, 101);
    worker.assert_no_assign_job(Duration::from_millis(100)).await;
    coord.wait_for_zero_active_jobs().await;
}
