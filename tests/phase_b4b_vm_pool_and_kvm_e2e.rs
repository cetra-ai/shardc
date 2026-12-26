#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use shardc::cas::{decode_inline_blob, decompress_chunk, encode_blob_chunks, encode_inline_blob};
use shardc::config::{
    Config, DEFAULT_VMM_MEMORY_MAX_FRACTION, DEFAULT_VMM_OVERHEAD_MIB, DEFAULT_VM_UID_BASE,
    SANDBOX_MODE_KVM_MICROVM,
};
use shardc::coordinator::auth::{AuthRole, CreateTokenParams, TenantQuotas};
use shardc::coordinator::{CoordinatorState, serve_coordinator_on_listener};
use shardc::guest::init::{GuestInitOps, RealGuestInitOps};
use shardc::guest::{GuestWorkerConfig, run_guest_worker_server};
use shardc::guest_proto::{GuestCapabilities, GuestListenAddr, GuestStream};
use shardc::proto::admin_service_client::AdminServiceClient;
use shardc::proto::cas_service_client::CasServiceClient;
use shardc::proto::execution_service_client::ExecutionServiceClient;
use shardc::proto::{
    ActionResult, CANONICAL_PREFIX, DownloadBlobRequest, DrainWorkerRequest, ExecuteCRequest,
    ExecuteEvent, ExecuteRequest, GetClusterStatusRequest, GlibcVersion, InlineBlob, InputFile,
    InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile,
    PROTOCOL_VERSION, execute_event,
};
use shardc::transport::{AuthTokenSecret, CoordinatorChannel, CoordinatorClientTransport};
use shardc::vmm_launcher::{
    DEFAULT_API_SOCK_READY_TIMEOUT, RealVmmLauncherOps, VmmLauncherConfig, run_vmm_launcher_server,
};
use shardc::worker::bwrap::{WorkerSandboxMode, probe_bwrap_sandbox_with_seccomp};
use shardc::worker::cgroup::CgroupCpuController;
use shardc::worker::erofs_store::{
    ErofsMountGuard, ErofsPacker, ErofsToolchainStore, canonical_toolchain_key,
    compute_toolchain_erofs_hash,
};
use shardc::worker::guest_client::GuestDataClient;
use shardc::worker::kvm_probe::{KvmHostProbeConfig, probe_kvm_host_prerequisites};
use shardc::worker::seccomp::SeccompMode;
use shardc::worker::toolchain::{DiscoveredToolchain, detect_glibc_version, discover_toolchains};
use shardc::worker::vm_driver::{BaseSnapshotInfo, MicroVmDriverConfig, SingleVmFirecrackerDriver};
use shardc::worker::vm_pool::{
    FirecrackerVmBackend, HostMemorySnapshot, MAX_TOOLCHAIN_SLOTS, ManagedVm, MicroVmPool,
    MicroVmPoolConfig, VmBackend,
};
use shardc::worker::vmm_launcher_proto::VmCgroupStatus;
use shardc::worker::{WarmTenantsTracker, run_worker_with_shutdown, run_worker_with_vm_pool};
use tempfile::TempDir;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const JOB_TIMEOUT: Duration = Duration::from_secs(60);

fn short_tmp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("failed creating short TempDir under /tmp")
}

fn first_host_toolchain() -> DiscoveredToolchain {
    let mut toolchains = discover_toolchains();
    assert!(
        !toolchains.is_empty(),
        "test host must have at least one discoverable rustc toolchain"
    );
    toolchains.remove(0)
}

struct TestErofsPacker;

impl ErofsPacker for TestErofsPacker {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
        let payload = format!("mock-erofs:{}", source_dir.display());
        fs::write(output_file, payload.as_bytes())?;
        Ok(())
    }
}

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
            "/CN=shardc-b4b-test-ca",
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
        coord_cfg.coordinator.require_microvm_workers = true;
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

    fn admin_client(channel: CoordinatorChannel) -> AdminServiceClient<CoordinatorChannel> {
        AdminServiceClient::new(channel)
    }

    fn cas_client(channel: CoordinatorChannel) -> CasServiceClient<CoordinatorChannel> {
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

async fn fetch_output_bytes(
    cas: &mut CasServiceClient<CoordinatorChannel>,
    inline_blobs: &[InlineBlob],
    output: &OutputFile,
) -> Vec<u8> {
    if let Some(inline) = inline_blobs.iter().find(|b| b.digest == output.digest) {
        let (digest, raw) =
            decode_inline_blob(inline.clone(), MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
        assert_eq!(digest, output.digest);
        return raw;
    }
    let mut dl = cas
        .download_blob(DownloadBlobRequest {
            digest: output.digest.clone(),
            preferred_zstd_level: 0,
        })
        .await
        .expect("CAS download_blob failed")
        .into_inner();
    let mut out = Vec::new();
    while let Some(chunk) = dl.message().await.expect("CAS chunk stream failed") {
        let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
        out.extend_from_slice(&raw);
    }
    assert_eq!(blake3::hash(&out).to_hex().to_string(), output.digest);
    out
}

struct CollectedExecuteOutcome {
    pipelined_count: usize,
    result: ActionResult,
    inline_blobs: Vec<InlineBlob>,
    was_sharded: bool,
}

async fn recv_execute_completed(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> CollectedExecuteOutcome {
    let mut pipelined_count = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_)) => continue,
            Some(execute_event::Event::PipelinedMetadata(_)) => {
                pipelined_count += 1;
            }
            Some(execute_event::Event::Completed(result)) => {
                return CollectedExecuteOutcome {
                    pipelined_count,
                    result,
                    inline_blobs: ev.inline_blobs,
                    was_sharded: ev.was_sharded,
                };
            }
            Some(other) => panic!("expected ExecuteEvent::Completed, got {other:?}"),
            None => panic!("ExecuteEvent missing event"),
        }
    }
}

async fn recv_execute_terminal(
    stream: &mut tonic::Streaming<ExecuteEvent>,
    timeout: Duration,
) -> execute_event::Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = tokio::time::timeout_at(deadline, stream.message())
            .await
            .expect("timed out waiting for ExecuteEvent")
            .expect("Execute stream gRPC error")
            .expect("Execute stream ended without terminal event");
        match ev.event {
            Some(execute_event::Event::AcceptedJobId(_))
            | Some(execute_event::Event::PipelinedMetadata(_)) => continue,
            Some(other) => return other,
            None => panic!("ExecuteEvent missing event"),
        }
    }
}

fn build_rust_execute_request(
    tc: &DiscoveredToolchain,
    crate_name: &str,
    crate_type: &str,
    src_rel_path: &str,
    src_digest: String,
    extra_args: &[&str],
    link_mode: LinkMode,
) -> ExecuteRequest {
    let mut normalized_args = vec![
        "--crate-name".to_string(),
        crate_name.to_string(),
        "--crate-type".to_string(),
        crate_type.to_string(),
        "--edition".to_string(),
        "2021".to_string(),
    ];
    normalized_args.extend(extra_args.iter().map(|s| (*s).to_string()));
    normalized_args.push("--out-dir".to_string());
    normalized_args.push(format!("{CANONICAL_PREFIX}/emit"));
    normalized_args.push(format!("{CANONICAL_PREFIX}/{src_rel_path}"));

    ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: tc.info.rustc_release.clone(),
        rustc_commit_hash: tc.info.commit_hash.clone(),
        rustc_commit_date: tc.info.commit_date.clone(),
        host_triple: tc.info.host_triple.clone(),
        target_triple: tc.info.host_triple.clone(),
        llvm_version: tc.info.llvm_version.clone(),
        normalized_args,
        normalized_env: Vec::new(),
        input_manifest: vec![InputFile {
            canonical_path: src_rel_path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }],
        no_cache: true,
        client_glibc: detect_glibc_version(),
        local_idle_slots: 0,
        rustup_toolchain_hint: tc.rustup_toolchain_name.clone(),
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: false,
        session_id: String::new(),
        prefer_remote_queue: true,
        link_mode: link_mode as i32,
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

fn generate_cgu_module_src(mod_name: &str, fn_count: usize, ops_per_fn: usize) -> String {
    let mut src = format!("pub mod {mod_name} {{\n");
    for idx in 0..fn_count {
        src.push_str(&format!(
            "    #[inline(never)]\n    pub fn compute_{idx}(mut x: u64) -> u64 {{\n"
        ));
        for step in 0..ops_per_fn {
            let salt = ((idx + 1) * (step + 3)) as u64;
            src.push_str(&format!(
                "        x = x.wrapping_mul({}u64).rotate_left({}).wrapping_add({salt}u64);\n",
                (salt | 1) + 0x9e37_79b9,
                (step % 61) + 1
            ));
        }
        src.push_str("        x\n    }\n");
    }
    src.push_str("}\n");
    src
}

struct UdsGuestManagedVm {
    vm_id: String,
    tenant_id: String,
    data_client: GuestDataClient,
    toolchain_mount_base: PathBuf,
    hash_to_sysroot: Arc<HashMap<String, PathBuf>>,
    slots: Mutex<[Option<ErofsMountGuard>; MAX_TOOLCHAIN_SLOTS]>,
    vm_dir: PathBuf,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    server_task: Mutex<Option<JoinHandle<anyhow::Result<()>>>>,
    proxy_task: Mutex<Option<JoinHandle<()>>>,
    tainted: AtomicBool,
    oom_killed: AtomicBool,
    destroyed: AtomicBool,
    mount_calls: AtomicU64,
    unmount_calls: AtomicU64,
    drop_caches_calls: AtomicU64,
    cpu_max_updates: Mutex<Vec<u32>>,
}

impl UdsGuestManagedVm {
    fn set_oom_killed(&self, oom: bool) {
        self.oom_killed.store(oom, Ordering::Release);
    }

    fn trigger_guest_crash(&self) {
        self.tainted.store(true, Ordering::Release);
        if let Some(proxy) = self.proxy_task.lock().unwrap().take() {
            proxy.abort();
        }
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.server_task.lock().unwrap().take() {
            task.abort();
        }
    }

    fn drop_caches_count(&self) -> u64 {
        self.drop_caches_calls.load(Ordering::Acquire)
    }

    fn unmount_count(&self) -> u64 {
        self.unmount_calls.load(Ordering::Acquire)
    }

    fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::Acquire)
    }
}

#[async_trait::async_trait]
impl ManagedVm for UdsGuestManagedVm {
    fn vm_id(&self) -> &str {
        &self.vm_id
    }

    fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    fn data_client(&self) -> GuestDataClient {
        self.data_client.clone()
    }

    fn is_tainted(&self) -> bool {
        self.tainted.load(Ordering::Acquire) || self.data_client.is_tainted()
    }

    async fn mount_toolchain_slot(
        &self,
        slot: u8,
        guard: ErofsMountGuard,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(
            usize::from(slot) < MAX_TOOLCHAIN_SLOTS,
            "invalid toolchain slot {slot}"
        );
        let sysroot = self
            .hash_to_sysroot
            .get(guard.hash())
            .with_context(|| format!("missing sysroot mapping for EROFS hash {}", guard.hash()))?
            .clone();
        let mount_path = self.toolchain_mount_base.join(format!("tc{slot}"));
        if fs::symlink_metadata(&mount_path).is_ok() {
            let _ = fs::remove_file(&mount_path).or_else(|_| fs::remove_dir_all(&mount_path));
        }
        symlink(&sysroot, &mount_path).with_context(|| {
            format!(
                "failed symlinking {} -> {}",
                mount_path.display(),
                sysroot.display()
            )
        })?;

        let mut slots = self.slots.lock().unwrap();
        let idx = usize::from(slot);
        anyhow::ensure!(slots[idx].is_none(), "slot {slot} already mounted");
        slots[idx] = Some(guard);
        self.mount_calls.fetch_add(1, Ordering::SeqCst);
        Ok(mount_path.to_string_lossy().into_owned())
    }

    async fn unmount_toolchain_slot(&self, slot: u8) -> anyhow::Result<()> {
        anyhow::ensure!(
            usize::from(slot) < MAX_TOOLCHAIN_SLOTS,
            "invalid toolchain slot {slot}"
        );
        let guard = {
            let mut slots = self.slots.lock().unwrap();
            let idx = usize::from(slot);
            slots[idx]
                .take()
                .ok_or_else(|| anyhow::anyhow!("slot {slot} is not mounted"))?
        };
        let mount_path = self.toolchain_mount_base.join(format!("tc{slot}"));
        let _ = fs::remove_file(&mount_path);
        drop(guard);
        self.unmount_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()> {
        self.cpu_max_updates.lock().unwrap().push(cpu_slots);
        Ok(())
    }

    async fn drop_caches(&self) -> anyhow::Result<()> {
        self.drop_caches_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
        let oom = self.oom_killed.load(Ordering::Acquire);
        let destroyed = self.destroyed.load(Ordering::Acquire);
        Ok(VmCgroupStatus {
            oom_killed: oom,
            alive: !oom && !destroyed,
        })
    }

    async fn destroy(&self) -> anyhow::Result<()> {
        self.destroyed.store(true, Ordering::Release);
        let proxy = self.proxy_task.lock().unwrap().take();
        if let Some(p) = proxy {
            p.abort();
            let _ = p.await;
        }
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let task = self.server_task.lock().unwrap().take();
        if let Some(t) = task {
            t.abort();
            let _ = t.await;
        }
        {
            let mut slots = self.slots.lock().unwrap();
            for s in slots.iter_mut() {
                s.take();
            }
        }
        let _ = fs::remove_dir_all(&self.vm_dir);
        Ok(())
    }
}

struct UdsGuestVmBackend {
    id_prefix: String,
    root_dir: PathBuf,
    sandbox_mode: WorkerSandboxMode,
    base_caps: GuestCapabilities,
    hash_to_sysroot: Arc<HashMap<String, PathBuf>>,
    next_id: AtomicU64,
    restored_vms: Mutex<Vec<Arc<UdsGuestManagedVm>>>,
    host_memory: Mutex<Option<HostMemorySnapshot>>,
}

impl UdsGuestVmBackend {
    fn new(id_prefix: &str, root_dir: PathBuf) -> Arc<Self> {
        let bwrap_bin = probe_bwrap_sandbox_with_seccomp(None, SeccompMode::Enforce)
            .expect("bwrap with seccomp required on Linux test host");
        let sandbox_mode = WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes: shardc::config::DEFAULT_MAX_JOB_FSIZE_BYTES,
            helper_exe: Some(PathBuf::from(SHARDC_BIN)),
            cgroup_cpu: CgroupCpuController::Disabled,
            seccomp_mode: SeccompMode::Enforce,
        };
        let base_caps = RealGuestInitOps { no_sys_setup: true }
            .probe_capabilities()
            .expect("probe_capabilities must succeed on Linux test host");

        let mut map = HashMap::new();
        for tc in discover_toolchains() {
            if let Some(sysroot) = tc.sysroot() {
                let hash = compute_toolchain_erofs_hash(&tc);
                map.insert(hash, sysroot.to_path_buf());
            }
        }

        Arc::new(Self {
            id_prefix: id_prefix.to_string(),
            root_dir,
            sandbox_mode,
            base_caps,
            hash_to_sysroot: Arc::new(map),
            next_id: AtomicU64::new(1),
            restored_vms: Mutex::new(Vec::new()),
            host_memory: Mutex::new(Some(HostMemorySnapshot {
                mem_total_bytes: 32 * 1024 * 1024 * 1024,
                mem_available_bytes: 24 * 1024 * 1024 * 1024,
            })),
        })
    }

    fn restored_vms_snapshot(&self) -> Vec<Arc<UdsGuestManagedVm>> {
        self.restored_vms.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl VmBackend for UdsGuestVmBackend {
    async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
        Ok(BaseSnapshotInfo {
            capabilities: self.base_caps.clone(),
            vcpu_count: 4,
            mem_size_mib: 1024,
            boot_duration_ms: 5,
        })
    }

    async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        _initial_cpu_slots: u32,
    ) -> anyhow::Result<Arc<dyn ManagedVm>> {
        let idx = self.next_id.fetch_add(1, Ordering::SeqCst);
        let vm_id = format!("{}-vm-{idx}", self.id_prefix);
        let vm_dir = self.root_dir.join(&vm_id);
        let scratch_dir = vm_dir.join("scr");
        let toolchain_mount_base = vm_dir.join("tc");
        let staging_dir = vm_dir.join("stg");
        fs::create_dir_all(&scratch_dir)?;
        fs::create_dir_all(&toolchain_mount_base)?;
        fs::create_dir_all(&staging_dir)?;

        let sock_path = vm_dir.join("d.sock");
        let _ = fs::remove_file(&sock_path);

        let cfg = GuestWorkerConfig {
            listen: GuestListenAddr::Unix {
                path: sock_path.clone(),
            },
            scratch_dir,
            scratch_cas_max_bytes: 512 * 1024 * 1024,
            toolchain_mount_base: toolchain_mount_base.clone(),
            sandbox_mode: self.sandbox_mode.clone(),
            driver_bin: Some(PathBuf::from(SHARDC_BIN)),
            clang_bin: None,
            dsymutil_bin: None,
            llvm_ar_bin: None,
            allow_toolchain_dir_override: false,
            ready_fd: None,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(run_guest_worker_server(cfg, shutdown_rx));

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut guest_stream = loop {
            match UnixStream::connect(&sock_path).await {
                Ok(s) => break s,
                Err(err) => {
                    if server_task.is_finished() {
                        let task_res = server_task.await;
                        anyhow::bail!(
                            "guest worker server for {vm_id} exited before UDS connect: {task_res:?}"
                        );
                    }
                    anyhow::ensure!(
                        Instant::now() < deadline,
                        "timed out connecting to UDS guest worker {}: {err}",
                        sock_path.display()
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };

        let (client_stream, mut proxy_stream) = UnixStream::pair()?;
        let proxy_task = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut proxy_stream, &mut guest_stream).await;
        });

        let data_client =
            GuestDataClient::from_stream(GuestStream::Unix(client_stream), Some(staging_dir));
        let vm = Arc::new(UdsGuestManagedVm {
            vm_id,
            tenant_id: tenant_id.to_string(),
            data_client,
            toolchain_mount_base,
            hash_to_sysroot: Arc::clone(&self.hash_to_sysroot),
            slots: Mutex::new(Default::default()),
            vm_dir,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            server_task: Mutex::new(Some(server_task)),
            proxy_task: Mutex::new(Some(proxy_task)),
            tainted: AtomicBool::new(false),
            oom_killed: AtomicBool::new(false),
            destroyed: AtomicBool::new(false),
            mount_calls: AtomicU64::new(0),
            unmount_calls: AtomicU64::new(0),
            drop_caches_calls: AtomicU64::new(0),
            cpu_max_updates: Mutex::new(Vec::new()),
        });
        self.restored_vms.lock().unwrap().push(Arc::clone(&vm));
        Ok(vm)
    }

    fn read_host_memory(&self) -> Option<HostMemorySnapshot> {
        *self.host_memory.lock().unwrap()
    }
}

struct KvmWorkerGuard {
    _data_dir: Option<TempDir>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for KvmWorkerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl KvmWorkerGuard {
    fn spawn_with_pool(
        coord_url: &str,
        ca_pem: PathBuf,
        worker_secret: AuthTokenSecret,
        worker_id: &str,
        max_concurrent_jobs: u32,
        enable_cgu_sharding: bool,
        pool: Arc<MicroVmPool>,
    ) -> Self {
        let data_dir = TempDir::new().unwrap();
        let mut cfg = Config {
            data_dir: Some(data_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.worker.coordinator_url = coord_url.to_string();
        cfg.worker.worker_id = Some(worker_id.to_string());
        cfg.worker.max_concurrent_jobs = max_concurrent_jobs;
        cfg.worker.vm_max_vcpus = 4;
        cfg.worker.allow_root = unsafe { libc::geteuid() == 0 };
        cfg.worker.enable_cgu_sharding = enable_cgu_sharding;
        cfg.worker.auto_install_toolchains = false;
        cfg.worker.sandbox_mode = SANDBOX_MODE_KVM_MICROVM.to_string();
        cfg.worker.tls_ca_cert = Some(ca_pem);
        cfg.worker.auth_token_env = Some(worker_secret);
        cfg.worker.tenant_pool = "default".to_string();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            run_worker_with_vm_pool(&cfg, shutdown_rx, None, None, None, pool).await
        });

        Self {
            _data_dir: Some(data_dir),
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    fn spawn_production(cfg: Config) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move { run_worker_with_shutdown(&cfg, shutdown_rx).await });

        Self {
            _data_dir: None,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn wait_exited_ok(mut self, timeout: Duration) {
        if let Some(handle) = self.task.take() {
            let res = tokio::time::timeout(timeout, handle)
                .await
                .expect("timed out waiting for draining worker exit")
                .expect("worker task panicked");
            res.expect("worker exited with error");
        }
        self.shutdown_tx.take();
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

async fn wait_for_worker_ready(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    worker_id: &str,
) -> shardc::proto::WorkerSummary {
    wait_for_worker_ready_timeout(exec, worker_id, TEST_TIMEOUT).await
}

async fn wait_for_worker_ready_timeout(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    worker_id: &str,
    timeout: Duration,
) -> shardc::proto::WorkerSummary {
    let deadline = Instant::now() + timeout;
    loop {
        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if let Some(w) = status.workers.into_iter().find(|w| w.worker_id == worker_id)
            && !w.toolchains.is_empty()
        {
            return w;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for worker {worker_id} registration"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_live_worker_ready(
    exec: &mut ExecutionServiceClient<CoordinatorChannel>,
    worker_id: &str,
    worker: &mut KvmWorkerGuard,
    timeout: Duration,
) -> shardc::proto::WorkerSummary {
    let deadline = Instant::now() + timeout;
    loop {
        if worker.task.as_ref().is_some_and(|t| t.is_finished()) {
            let res = worker
                .task
                .take()
                .unwrap()
                .await
                .expect("live worker task panicked");
            panic!("live worker {worker_id} exited prematurely before registration: {res:?}");
        }
        let status = exec
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        if let Some(w) = status.workers.into_iter().find(|w| w.worker_id == worker_id)
            && !w.toolchains.is_empty()
        {
            return w;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for live worker {worker_id} registration"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4b_e2e_multi_tenant_rustc_pipelining_clang_and_bitcode_cgu_through_coordinator() {
    let tc = first_host_toolchain();
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.require_microvm_workers = true;
            cfg.coordinator.heartbeat_interval_secs = 1;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "wrk");
    let tenant_a_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        Some(16),
        "ta",
    );
    let tenant_b_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        Some(16),
        "tb",
    );

    let erofs_dir_1 = TempDir::new().unwrap();
    let store_1 = Arc::new(
        ErofsToolchainStore::with_packer(
            erofs_dir_1.path().to_path_buf(),
            Arc::new(TestErofsPacker),
        )
        .unwrap(),
    );
    let vm_root_1 = short_tmp_dir("b4b-uds1-");
    let backend_1 = UdsGuestVmBackend::new("w1", vm_root_1.path().to_path_buf());
    let expected_caps = backend_1.base_caps.clone();
    let warm_1 = Arc::new(WarmTenantsTracker::new());
    let pool_cfg = MicroVmPoolConfig {
        vm_vcpus: 4,
        max_warm_vms: 8,
        max_total_vms: 16,
        idle_ttl: Duration::from_secs(120),
        drop_caches_grace: Duration::from_secs(60),
        pressure_evict_grace: Duration::from_secs(30),
        free_ram_watermark_fraction: 0.20,
        max_lifetime: Duration::from_secs(3600),
        max_jobs: 5000,
        sweeper_interval: Duration::from_millis(25),
    };
    let pool_1 = MicroVmPool::new(
        pool_cfg.clone(),
        backend_1.clone(),
        store_1,
        Arc::clone(&warm_1),
    );
    let worker_1 = KvmWorkerGuard::spawn_with_pool(
        &coord.coord_url,
        ca_pem.clone(),
        worker_tok.clone(),
        "w-kvm-1",
        4,
        true,
        Arc::clone(&pool_1),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_tok).await);
    let summary_1 = wait_for_worker_ready(&mut admin_exec, "w-kvm-1").await;
    assert_eq!(summary_1.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
    assert_eq!(
        summary_1.glibc_version,
        expected_caps.has_glibc.then_some(GlibcVersion {
            major: expected_caps.glibc_major,
            minor: expected_caps.glibc_minor,
        })
    );
    assert!(
        summary_1.toolchains.iter().all(|t| !t.rustdoc_supported),
        "kvm-microvm worker must advertise rustdoc_supported == false"
    );
    assert_eq!(summary_1.clang, expected_caps.clang);

    let mut exec_a =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut cas_a =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut exec_b =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_tok).await);
    let mut cas_b =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_b_tok).await);

    // 1. Concurrent Tenant A (rlib with .rmeta pipelining) and Tenant B (linked bin with WorkerNativeLibc).
    let lib_a_src = b"pub fn alpha_mul(x: i32) -> i32 { x * 7 }\n";
    let lib_a_digest = upload_cas_bytes(&mut cas_a, lib_a_src).await;
    let bin_b_src = b"fn main() { println!(\"b4b-tenant-b|{}\", file!()); }\n";
    let bin_b_digest = upload_cas_bytes(&mut cas_b, bin_b_src).await;

    let req_a = build_rust_execute_request(
        &tc,
        "b4b_alpha_lib",
        "rlib",
        "src/lib.rs",
        lib_a_digest,
        &[
            "--emit=dep-info,metadata,link",
            "--error-format=json",
            "--json=artifacts",
        ],
        LinkMode::None,
    );
    let mut req_b = build_rust_execute_request(
        &tc,
        "b4b_beta_bin",
        "bin",
        "src/main.rs",
        bin_b_digest,
        &["--emit=dep-info,link"],
        LinkMode::WorkerNativeLibc,
    );
    req_b.max_worker_glibc = detect_glibc_version();

    let (mut stream_a, mut stream_b) = tokio::join!(
        async { exec_a.execute(req_a).await.unwrap().into_inner() },
        async { exec_b.execute(req_b).await.unwrap().into_inner() },
    );
    let (out_a, out_b) = tokio::join!(
        recv_execute_completed(&mut stream_a, JOB_TIMEOUT),
        recv_execute_completed(&mut stream_b, JOB_TIMEOUT),
    );

    assert_eq!(out_a.result.exit_code, 0);
    assert_eq!(out_a.pipelined_count, 1, "expected 1 pipelined .rmeta emit");
    assert_eq!(out_b.result.exit_code, 0);

    let exe_out = out_b
        .result
        .outputs
        .iter()
        .find(|o| o.rel_path == "b4b_beta_bin" && o.is_executable)
        .expect("expected executable b4b_beta_bin output");
    let exe_bytes = fetch_output_bytes(&mut cas_b, &out_b.inline_blobs, exe_out).await;
    let exe_dir = TempDir::new().unwrap();
    let exe_path = exe_dir.path().join("b4b_beta_bin");
    fs::write(&exe_path, &exe_bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
    let run_out = Command::new(&exe_path).output().unwrap();
    assert!(run_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        "b4b-tenant-b|/__shardc__/src/main.rs"
    );

    // 2. Verify 1:1 tenant VM isolation & WarmTenantsTracker on w-kvm-1.
    let vms_1 = backend_1.restored_vms_snapshot();
    let vm_a = vms_1
        .iter()
        .find(|v| v.tenant_id == "tenant-a")
        .expect("tenant-a VM must be restored");
    let vm_b = vms_1
        .iter()
        .find(|v| v.tenant_id == "tenant-b")
        .expect("tenant-b VM must be restored");
    assert_ne!(vm_a.vm_id, vm_b.vm_id, "tenants must never share a microVM");
    let warm_snap = warm_1.snapshot();
    assert_eq!(
        warm_snap,
        vec!["tenant-a".to_string(), "tenant-b".to_string()]
    );

    // 3. Remote clang C compile (if clang 19+ is present in guest capabilities).
    if let Some(ref clang_caps) = expected_caps.clang
        && clang_caps
            .supported_targets
            .iter()
            .any(|t| t == &tc.info.host_triple)
    {
        let c_src = b"int b4b_c_add(int a, int b) { return a + b; }\n".to_vec();
        let c_digest = blake3::hash(&c_src).to_hex().to_string();
        let c_resp = exec_a
            .execute_c(ExecuteCRequest {
                protocol_version: PROTOCOL_VERSION,
                target_triple: tc.info.host_triple.clone(),
                deployment_target: String::new(),
                language: "c".to_string(),
                compile_flags: vec!["-O2".to_string()],
                preprocessed_digest: c_digest.clone(),
                preprocessed_size_bytes: c_src.len() as u64,
                inline_preprocessed: Some(encode_inline_blob(c_digest, c_src)),
                output_rel_path: "b4b_unit.o".to_string(),
                no_cache: true,
                session_id: String::new(),
                local_idle_slots: 0,
                prefer_remote_queue: true,
                msvc_compat_version: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(c_resp.fallback_reason, "");
        let c_res = c_resp.result.expect("expected CObjectResult");
        assert_eq!(c_res.exit_code, 0);
        assert!(c_res.object_file.is_some());
    }

    // 4. Bitcode CGU Shard 0 + standalone BitcodeCguTask across two KVM workers.
    if tc.info.bitcode_sharding_supported {
        let erofs_dir_2 = TempDir::new().unwrap();
        let store_2 = Arc::new(
            ErofsToolchainStore::with_packer(
                erofs_dir_2.path().to_path_buf(),
                Arc::new(TestErofsPacker),
            )
            .unwrap(),
        );
        let vm_root_2 = short_tmp_dir("b4b-uds2-");
        let backend_2 = UdsGuestVmBackend::new("w2", vm_root_2.path().to_path_buf());
        let warm_2 = Arc::new(WarmTenantsTracker::new());
        let pool_2 = MicroVmPool::new(pool_cfg, backend_2.clone(), store_2, warm_2);
        let worker_2 = KvmWorkerGuard::spawn_with_pool(
            &coord.coord_url,
            ca_pem,
            worker_tok,
            "w-kvm-2",
            4,
            true,
            pool_2,
        );
        let summary_2 = wait_for_worker_ready(&mut admin_exec, "w-kvm-2").await;
        assert!(
            summary_2
                .toolchains
                .iter()
                .any(|t| t.bitcode_sharding_supported),
            "expected w-kvm-2 to advertise bitcode_sharding_supported"
        );

        let mut bc_src = String::new();
        for m in 0..8usize {
            bc_src.push_str(&format!(
                "pub mod m{m} {{\n    #[inline(never)]\n    pub fn f(x: i32) -> i32 {{ x.wrapping_mul({}) + {} }}\n}}\n",
                m + 3,
                m * 11 + 1
            ));
        }
        let bc_digest = upload_cas_bytes(&mut cas_a, bc_src.as_bytes()).await;
        let mut bc_req = build_rust_execute_request(
            &tc,
            "b4b_bc_math",
            "rlib",
            "src/lib.rs",
            bc_digest,
            &["-C", "opt-level=2", "-C", "codegen-units=4", "--emit=dep-info,link"],
            LinkMode::None,
        );
        bc_req.allow_cgu_sharding = true;
        bc_req.estimated_duration_ms = 5_000;
        let mut bc_stream = exec_a.execute(bc_req).await.unwrap().into_inner();
        let bc_out = recv_execute_completed(&mut bc_stream, JOB_TIMEOUT).await;
        assert_eq!(bc_out.result.exit_code, 0);
        assert!(bc_out.was_sharded, "expected bitcode job to run sharded");
        assert!(
            bc_out
                .result
                .outputs
                .iter()
                .any(|o| o.rel_path == "libb4b_bc_math.rlib"),
            "expected repacked libb4b_bc_math.rlib output"
        );
        // Both workers should have hosted tenant-a VMs (Shard 0 on one, BitcodeCguTask on peer).
        assert!(
            !backend_2.restored_vms_snapshot().is_empty(),
            "peer KVM worker must have restored a tenant VM for BitcodeCguTask"
        );

        worker_2.shutdown().await;
    }

    worker_1.shutdown().await;
    assert_eq!(pool_1.stats_snapshot().total_vms, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4b_e2e_pressure_eviction_drop_caches_and_proactive_erofs_gc_unmount() {
    let tc = first_host_toolchain();
    let tc_key = canonical_toolchain_key(&tc);
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = true;
            cfg.coordinator.heartbeat_interval_secs = 60;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "wrk");
    let tenant_a_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        Some(16),
        "ta",
    );

    let erofs_dir = TempDir::new().unwrap();
    let store = Arc::new(
        ErofsToolchainStore::with_packer(erofs_dir.path().to_path_buf(), Arc::new(TestErofsPacker))
            .unwrap(),
    );
    let vm_root = short_tmp_dir("b4b-pres-");
    let backend = UdsGuestVmBackend::new("pres", vm_root.path().to_path_buf());
    let warm = Arc::new(WarmTenantsTracker::new());
    let pool = MicroVmPool::new(
        MicroVmPoolConfig {
            vm_vcpus: 4,
            max_warm_vms: 8,
            max_total_vms: 16,
            idle_ttl: Duration::from_secs(60),
            drop_caches_grace: Duration::from_millis(50),
            pressure_evict_grace: Duration::from_millis(50),
            free_ram_watermark_fraction: 0.0,
            max_lifetime: Duration::from_secs(3600),
            max_jobs: 5000,
            sweeper_interval: Duration::from_millis(25),
        },
        backend.clone(),
        Arc::clone(&store),
        Arc::clone(&warm),
    );
    let worker = KvmWorkerGuard::spawn_with_pool(
        &coord.coord_url,
        ca_pem,
        worker_tok,
        "w-kvm-pres",
        2,
        false,
        Arc::clone(&pool),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_tok).await);
    wait_for_worker_ready(&mut admin_exec, "w-kvm-pres").await;

    let mut exec_a =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut cas_a =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let src_digest = upload_cas_bytes(&mut cas_a, b"pub fn pres_ok() -> i32 { 1 }\n").await;
    let req = build_rust_execute_request(
        &tc,
        "b4b_pres",
        "rlib",
        "src/lib.rs",
        src_digest,
        &["--emit=dep-info,link"],
        LinkMode::None,
    );
    let mut stream = exec_a.execute(req).await.unwrap().into_inner();
    let out = recv_execute_completed(&mut stream, JOB_TIMEOUT).await;
    assert_eq!(out.result.exit_code, 0);

    let vms = backend.restored_vms_snapshot();
    assert_eq!(vms.len(), 1);
    let vm_a = Arc::clone(&vms[0]);
    assert_eq!(warm.snapshot(), vec!["tenant-a".to_string()]);

    // 1. Wait for idle drop_caches to fire once and verify it does not repeat.
    let dc_deadline = Instant::now() + Duration::from_secs(3);
    while vm_a.drop_caches_count() == 0 {
        assert!(Instant::now() < dc_deadline, "timed out waiting for idle drop_caches");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        vm_a.drop_caches_count(),
        1,
        "drop_caches must fire exactly once per idle period"
    );
    assert_eq!(pool.stats_snapshot().total_drop_caches, 1);

    // 2. Proactive EROFS GC unmount when toolchain image is evicted.
    let img = store
        .image_for_toolchain(&tc_key)
        .expect("reconciled toolchain image must exist in EROFS store");
    assert_eq!(store.active_mount_count(&img.hash), 1);
    assert!(img.path.is_file());
    assert!(store.mark_toolchain_evicted(&tc_key).is_some());

    let gc_deadline = Instant::now() + Duration::from_secs(3);
    while vm_a.unmount_count() == 0 || img.path.exists() {
        assert!(
            Instant::now() < gc_deadline,
            "timed out waiting for proactive EROFS GC unmount (unmounts={}, exists={})",
            vm_a.unmount_count(),
            img.path.exists()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(store.active_mount_count(&img.hash), 0);
    assert_eq!(pool.stats_snapshot().total_gc_unmounts, 1);

    // 3. Queue-pressure LRU eviction removes idle Tenant A VM promptly (< idle_ttl) and updates warm_tenants.
    warm.set_other_tenants_queued(true);
    let evict_deadline = Instant::now() + Duration::from_secs(3);
    while pool.stats_snapshot().total_vms > 0 || !warm.snapshot().is_empty() {
        assert!(
            Instant::now() < evict_deadline,
            "timed out waiting for pressure eviction (stats={:?}, warm={:?})",
            pool.stats_snapshot(),
            warm.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(vm_a.is_destroyed());
    assert_eq!(pool.stats_snapshot().total_destroys, 1);

    // Wait for debounced empty warm_tenants heartbeat to reach Coordinator.
    let coord_deadline = Instant::now() + Duration::from_secs(2);
    while coord.state.worker_warm_tenants("w-kvm-pres") != Some(Vec::new()) {
        assert!(Instant::now() < coord_deadline);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4b_e2e_taint_oom_recovery_clean_cancel_and_graceful_drain_teardown() {
    let tc = first_host_toolchain();
    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = false;
            cfg.coordinator.require_microvm_workers = true;
            cfg.coordinator.queue_wait_ms = 0;
            cfg.coordinator.heartbeat_interval_secs = 1;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "wrk");
    let tenant_a_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        Some(16),
        "ta",
    );

    let erofs_dir = TempDir::new().unwrap();
    let store = Arc::new(
        ErofsToolchainStore::with_packer(erofs_dir.path().to_path_buf(), Arc::new(TestErofsPacker))
            .unwrap(),
    );
    let vm_root = short_tmp_dir("b4b-rec-");
    let backend = UdsGuestVmBackend::new("rec", vm_root.path().to_path_buf());
    let warm = Arc::new(WarmTenantsTracker::new());
    let pool = MicroVmPool::new(
        MicroVmPoolConfig {
            vm_vcpus: 4,
            max_warm_vms: 8,
            max_total_vms: 16,
            idle_ttl: Duration::from_secs(120),
            drop_caches_grace: Duration::from_secs(60),
            pressure_evict_grace: Duration::from_secs(30),
            free_ram_watermark_fraction: 0.0,
            max_lifetime: Duration::from_secs(3600),
            max_jobs: 5000,
            sweeper_interval: Duration::from_millis(25),
        },
        backend.clone(),
        store,
        Arc::clone(&warm),
    );
    let worker = KvmWorkerGuard::spawn_with_pool(
        &coord.coord_url,
        ca_pem,
        worker_tok,
        "w-kvm-rec",
        4,
        false,
        Arc::clone(&pool),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_tok).await);
    let mut admin_svc =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_tok).await);
    wait_for_worker_ready(&mut admin_exec, "w-kvm-rec").await;

    let mut exec_a =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut cas_a =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_tok).await);

    // 1. Run Job 1 -> succeeds and establishes vm_1.
    let fast_digest = upload_cas_bytes(&mut cas_a, b"pub fn fast1() -> i32 { 11 }\n").await;
    let fast_req = build_rust_execute_request(
        &tc,
        "b4b_fast1",
        "rlib",
        "src/lib.rs",
        fast_digest,
        &["--emit=dep-info,link"],
        LinkMode::None,
    );
    let mut s1 = exec_a.execute(fast_req).await.unwrap().into_inner();
    assert_eq!(
        recv_execute_completed(&mut s1, JOB_TIMEOUT).await.result.exit_code,
        0
    );
    let vm_1 = backend.restored_vms_snapshot()[0].clone();
    let vm_1_id = vm_1.vm_id.clone();

    // 2. Start a heavy Job 2, wait until active in VM, then cancel cleanly via client disconnect.
    let heavy_src = generate_cgu_module_src("heavy_cancel_b4b", 180, 150);
    let heavy_digest = upload_cas_bytes(&mut cas_a, heavy_src.as_bytes()).await;
    let heavy_req = build_rust_execute_request(
        &tc,
        "b4b_heavy_cancel",
        "rlib",
        "src/lib.rs",
        heavy_digest.clone(),
        &["-C", "opt-level=3", "--emit=dep-info,link"],
        LinkMode::None,
    );
    let s2 = exec_a.execute(heavy_req.clone()).await.unwrap().into_inner();
    let active_deadline = Instant::now() + Duration::from_secs(10);
    while pool.stats_snapshot().active_vms == 0 {
        assert!(Instant::now() < active_deadline, "timed out waiting for Job 2 to become active");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(s2);

    let idle_deadline = Instant::now() + Duration::from_secs(10);
    while pool.stats_snapshot().active_vms > 0 {
        assert!(Instant::now() < idle_deadline, "timed out waiting for cancelled Job 2 release");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!vm_1.is_tainted(), "clean CancelJob must NOT taint the microVM");
    assert!(!vm_1.is_destroyed());
    assert_eq!(pool.stats_snapshot().total_vms, 1);

    // 3. Job 3 reuses the exact same vm_1 without restoring a new VM.
    let fast3_digest = upload_cas_bytes(&mut cas_a, b"pub fn fast3() -> i32 { 33 }\n").await;
    let fast3_req = build_rust_execute_request(
        &tc,
        "b4b_fast3",
        "rlib",
        "src/lib.rs",
        fast3_digest,
        &["--emit=dep-info,link"],
        LinkMode::None,
    );
    let mut s3 = exec_a.execute(fast3_req).await.unwrap().into_inner();
    assert_eq!(
        recv_execute_completed(&mut s3, JOB_TIMEOUT).await.result.exit_code,
        0
    );
    assert_eq!(pool.stats_snapshot().total_restores, 1);

    // 4. Simulate OOM kill mid-job on vm_1 -> immediate taint/destroy + transparent recovery on fresh VM.
    let mut s4 = exec_a.execute(heavy_req).await.unwrap().into_inner();
    let active_deadline_4 = Instant::now() + Duration::from_secs(10);
    while pool.stats_snapshot().active_vms == 0 {
        assert!(Instant::now() < active_deadline_4);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    vm_1.set_oom_killed(true);
    vm_1.trigger_guest_crash();

    match recv_execute_terminal(&mut s4, JOB_TIMEOUT).await {
        execute_event::Event::UnavailableReason(reason) => {
            assert!(
                reason.contains("microVM OOM-killed"),
                "expected 'microVM OOM-killed' in failure reason, got {reason:?}"
            );
        }
        other => panic!("expected UnavailableReason with microVM OOM-killed, got {other:?}"),
    }

    let destroy_deadline = Instant::now() + Duration::from_secs(5);
    while pool.stats_snapshot().total_vms > 0 || !vm_1.is_destroyed() {
        assert!(Instant::now() < destroy_deadline, "tainted OOM VM must be immediately destroyed");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Next job for Tenant A transparently restores a fresh VM (vm_2 != vm_1) and succeeds.
    let fast5_digest = upload_cas_bytes(&mut cas_a, b"pub fn recovered() -> i32 { 55 }\n").await;
    let fast5_req = build_rust_execute_request(
        &tc,
        "b4b_recovered",
        "rlib",
        "src/lib.rs",
        fast5_digest,
        &["--emit=dep-info,link"],
        LinkMode::None,
    );
    let mut s5 = exec_a.execute(fast5_req).await.unwrap().into_inner();
    assert_eq!(
        recv_execute_completed(&mut s5, JOB_TIMEOUT).await.result.exit_code,
        0
    );
    let vms_after = backend.restored_vms_snapshot();
    assert_eq!(vms_after.len(), 2);
    let vm_2 = Arc::clone(&vms_after[1]);
    assert_ne!(vm_2.vm_id, vm_1_id);
    assert_eq!(pool.stats_snapshot().total_vms, 1);

    // 5. M11a DrainWorkerSignal -> clean worker exit and full pool shutdown_all cleanup.
    let drain_resp = admin_svc
        .drain_worker(DrainWorkerRequest {
            worker_id: "w-kvm-rec".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(drain_resp.found);
    assert!(drain_resp.draining);

    worker.wait_exited_ok(Duration::from_secs(10)).await;
    assert_eq!(pool.stats_snapshot().total_vms, 0);
    assert!(warm.snapshot().is_empty());
    assert!(vm_2.is_destroyed());
}

#[ignore = "requires /dev/kvm, root/sudo jailer, Firecracker >= 1.16.2, and B2 kernel/rootfs artifacts (run with SHARDC_KVM_E2E=1)"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4b_live_kvm_multi_tenant_pool_rustc_clang_bitcode_and_drain() {
    assert_eq!(
        std::env::var("SHARDC_KVM_E2E").as_deref(),
        Ok("1"),
        "set SHARDC_KVM_E2E=1 along with SHARDC_KVM_KERNEL, SHARDC_KVM_ROOTFS, SHARDC_FIRECRACKER, SHARDC_JAILER"
    );

    let kernel_path = PathBuf::from(
        std::env::var("SHARDC_KVM_KERNEL")
            .expect("SHARDC_KVM_KERNEL must be set to B2 guest kernel path"),
    );
    let rootfs_path = PathBuf::from(
        std::env::var("SHARDC_KVM_ROOTFS")
            .expect("SHARDC_KVM_ROOTFS must be set to B2 guest rootfs.erofs path"),
    );
    let explicit_fc = std::env::var_os("SHARDC_FIRECRACKER").map(PathBuf::from);
    let explicit_jailer = std::env::var_os("SHARDC_JAILER").map(PathBuf::from);
    let explicit_mkfs_erofs = std::env::var_os("SHARDC_MKFS_EROFS").map(PathBuf::from);
    let explicit_mkfs_ext4 = std::env::var_os("SHARDC_MKFS_EXT4").map(PathBuf::from);

    let tmp = short_tmp_dir("b4b-kvm-");
    let kvm_data_dir = std::env::var_os("SHARDC_KVM_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp.path().join("k"));
    let session_root = kvm_data_dir.join(format!("b4b-live-{}", std::process::id()));
    let k1_dir = session_root.join("w1");
    let k2_dir = session_root.join("w2");
    for d in [&k1_dir, &k2_dir] {
        fs::create_dir_all(d.join("toolchains")).unwrap();
        fs::create_dir_all(d.join("base")).unwrap();
        fs::create_dir_all(d.join("chroots")).unwrap();
    }

    let probe = probe_kvm_host_prerequisites(&KvmHostProbeConfig {
        toolchains_dir: &k1_dir.join("toolchains"),
        base_dir: &k1_dir.join("base"),
        chroot_base_dir: &k1_dir.join("chroots"),
        kernel_path: &kernel_path,
        rootfs_path: &rootfs_path,
        explicit_firecracker: explicit_fc.as_deref(),
        explicit_jailer: explicit_jailer.as_deref(),
        explicit_mkfs_erofs: explicit_mkfs_erofs.as_deref(),
        explicit_mkfs_ext4: explicit_mkfs_ext4.as_deref(),
        check_kvm_device: true,
    })
    .expect("live KVM host prerequisites failed");

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let cg_rel_1 = format!("shardc-vmm-b4b-w1-{}", std::process::id());
    let cg_rel_2 = format!("shardc-vmm-b4b-w2-{}", std::process::id());

    let launcher_cfg_1 = VmmLauncherConfig {
        socket_path: tmp.path().join("vmm1.sock"),
        kvm_data_dir: k1_dir.clone(),
        kernel_path: probe.kernel_path.clone(),
        rootfs_path: probe.rootfs_path.clone(),
        firecracker_path: probe.firecracker_path.clone(),
        jailer_path: probe.jailer_path.clone(),
        mkfs_ext4_path: probe.mkfs_ext4_path.clone(),
        allowed_worker_uid: uid,
        allowed_worker_gid: gid,
        allow_root_worker: uid == 0,
        vm_uid_base: DEFAULT_VM_UID_BASE,
        vm_uid_count: 16,
        parent_cgroup_rel: cg_rel_1.clone(),
        vmm_memory_max_fraction: DEFAULT_VMM_MEMORY_MAX_FRACTION,
        vmm_overhead_mib: DEFAULT_VMM_OVERHEAD_MIB,
        api_sock_ready_timeout: DEFAULT_API_SOCK_READY_TIMEOUT,
    };
    let launcher_cfg_2 = VmmLauncherConfig {
        socket_path: tmp.path().join("vmm2.sock"),
        kvm_data_dir: k2_dir.clone(),
        vm_uid_base: DEFAULT_VM_UID_BASE + 16,
        parent_cgroup_rel: cg_rel_2.clone(),
        ..launcher_cfg_1.clone()
    };

    type LauncherHandle = (Option<oneshot::Sender<()>>, JoinHandle<anyhow::Result<()>>);

    struct LiveKvmSessionGuard {
        launchers: Vec<LauncherHandle>,
        cgroup_rels: Vec<String>,
        session_root: PathBuf,
        cleaned: bool,
    }

    impl LiveKvmSessionGuard {
        async fn cleanup(mut self) {
            for (tx, _) in &mut self.launchers {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(());
                }
            }
            for (_, handle) in self.launchers.drain(..) {
                let _ = handle.await;
            }
            for cg in self.cgroup_rels.drain(..) {
                let _ = fs::remove_dir(Path::new("/sys/fs/cgroup").join(cg));
            }
            let _ = fs::remove_dir_all(&self.session_root);
            self.cleaned = true;
        }
    }

    impl Drop for LiveKvmSessionGuard {
        fn drop(&mut self) {
            if self.cleaned {
                return;
            }
            for (tx, handle) in self.launchers.drain(..) {
                if let Some(sender) = tx {
                    let _ = sender.send(());
                }
                handle.abort();
            }
            for cg in self.cgroup_rels.drain(..) {
                let _ = fs::remove_dir(Path::new("/sys/fs/cgroup").join(cg));
            }
            let _ = fs::remove_dir_all(&self.session_root);
        }
    }

    let (l1_tx, l1_rx) = oneshot::channel();
    let l1_handle = tokio::spawn(run_vmm_launcher_server(
        launcher_cfg_1.clone(),
        Arc::new(RealVmmLauncherOps),
        l1_rx,
    ));
    let (l2_tx, l2_rx) = oneshot::channel();
    let l2_handle = tokio::spawn(run_vmm_launcher_server(
        launcher_cfg_2.clone(),
        Arc::new(RealVmmLauncherOps),
        l2_rx,
    ));
    let session_guard = LiveKvmSessionGuard {
        launchers: vec![(Some(l1_tx), l1_handle), (Some(l2_tx), l2_handle)],
        cgroup_rels: vec![cg_rel_1, cg_rel_2],
        session_root: session_root.clone(),
        cleaned: false,
    };
    for sock in [&launcher_cfg_1.socket_path, &launcher_cfg_2.socket_path] {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() {
            assert!(Instant::now() < deadline, "timed out waiting for {}", sock.display());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    let sec_dir = TempDir::new().unwrap();
    let (ca_pem, server_pem, server_key) = generate_ephemeral_test_pki(sec_dir.path());
    let coord = TestCoordinator::start_https_multitenant_with_config(
        ca_pem.clone(),
        server_pem,
        server_key,
        |cfg| {
            cfg.coordinator.enable_bitcode_sharding = true;
            cfg.coordinator.cgu_shard_min_duration_ms = 0;
            cfg.coordinator.require_microvm_workers = true;
            cfg.coordinator.heartbeat_interval_secs = 1;
        },
    )
    .await;

    let admin_tok = create_token(&coord, AuthRole::Admin, None, &[], None, "admin");
    let worker_tok = create_token(&coord, AuthRole::Worker, None, &["default"], None, "wrk");
    let tenant_a_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-a"),
        &["default"],
        Some(16),
        "ta",
    );
    let tenant_b_tok = create_token(
        &coord,
        AuthRole::Tenant,
        Some("tenant-b"),
        &["default"],
        Some(16),
        "tb",
    );

    let store_1 = Arc::new(
        ErofsToolchainStore::open(k1_dir.join("toolchains"), Some(&probe.mkfs_erofs_path))
            .expect("open EROFS store 1"),
    );
    let warm_1 = Arc::new(WarmTenantsTracker::new());
    let staging_1 = k1_dir.join("staging");
    fs::create_dir_all(&staging_1).unwrap();
    let driver_1 = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
        launcher_socket: launcher_cfg_1.socket_path.clone(),
        vcpu_count: 2,
        mem_size_mib: 512,
        scratch_size_mib: 512,
        scratch_cas_max_bytes: 256 * 1024 * 1024,
        staging_dir: Some(staging_1),
        rpc_timeout: Duration::from_secs(15),
        boot_timeout: Duration::from_secs(30),
    });
    let pool_cfg = MicroVmPoolConfig {
        vm_vcpus: 2,
        max_warm_vms: 4,
        max_total_vms: 8,
        idle_ttl: Duration::from_secs(120),
        drop_caches_grace: Duration::from_millis(300),
        pressure_evict_grace: Duration::from_secs(30),
        free_ram_watermark_fraction: 0.0,
        max_lifetime: Duration::from_secs(3600),
        max_jobs: 5000,
        sweeper_interval: Duration::from_millis(50),
    };
    let pool_1 = MicroVmPool::new(
        pool_cfg.clone(),
        Arc::new(FirecrackerVmBackend::new(driver_1)),
        store_1,
        Arc::clone(&warm_1),
    );
    let mut worker_1 = KvmWorkerGuard::spawn_with_pool(
        &coord.coord_url,
        ca_pem.clone(),
        worker_tok.clone(),
        "w-live-1",
        4,
        true,
        Arc::clone(&pool_1),
    );

    let mut admin_exec =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&admin_tok).await);
    let mut admin_svc =
        TestCoordinator::admin_client(coord.connect_channel_with_secret(&admin_tok).await);
    let live_startup_timeout = Duration::from_secs(180);
    let w1_summary = wait_for_live_worker_ready(
        &mut admin_exec,
        "w-live-1",
        &mut worker_1,
        live_startup_timeout,
    )
    .await;
    assert_eq!(w1_summary.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);

    let tc = first_host_toolchain();
    let mut exec_a =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut cas_a =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_a_tok).await);
    let mut exec_b =
        TestCoordinator::exec_client(coord.connect_channel_with_secret(&tenant_b_tok).await);
    let mut cas_b =
        TestCoordinator::cas_client(coord.connect_channel_with_secret(&tenant_b_tok).await);

    // 1. Concurrent Rust crates for Tenant A and Tenant B in live Firecracker VMs.
    let src_a = upload_cas_bytes(&mut cas_a, b"pub fn live_a() -> i32 { 101 }\n").await;
    let src_b = upload_cas_bytes(
        &mut cas_b,
        b"fn main() { println!(\"live-kvm-b|{}\", file!()); }\n",
    )
    .await;
    let req_a = build_rust_execute_request(
        &tc,
        "live_a_lib",
        "rlib",
        "src/lib.rs",
        src_a,
        &["--emit=dep-info,link"],
        LinkMode::None,
    );
    let mut req_b = build_rust_execute_request(
        &tc,
        "live_b_bin",
        "bin",
        "src/main.rs",
        src_b,
        &["--emit=dep-info,link"],
        LinkMode::WorkerNativeLibc,
    );
    req_b.client_glibc = w1_summary.glibc_version;
    req_b.max_worker_glibc = w1_summary.glibc_version;
    let (mut s_a, mut s_b) = tokio::join!(
        async { exec_a.execute(req_a).await.unwrap().into_inner() },
        async { exec_b.execute(req_b).await.unwrap().into_inner() },
    );
    let (res_a, res_b) = tokio::join!(
        recv_execute_completed(&mut s_a, JOB_TIMEOUT),
        recv_execute_completed(&mut s_b, JOB_TIMEOUT),
    );
    assert_eq!(res_a.result.exit_code, 0);
    assert_eq!(res_b.result.exit_code, 0);

    // Verify two separate jailed Firecracker chroots with distinct vm_uid ownership + warm_tenants.
    let exec_name = probe.firecracker_path.file_name().unwrap();
    let chroots_1 = k1_dir.join("chroots").join(exec_name);
    let mut vm_uids: Vec<u32> = fs::read_dir(&chroots_1)
        .unwrap()
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter_map(|p| fs::metadata(p.join("root/run")).ok().map(|m| m.uid()))
        .collect();
    vm_uids.sort_unstable();
    vm_uids.dedup();
    assert_eq!(
        vm_uids.len(),
        2,
        "expected 2 separate jailed Firecracker microVMs with distinct vm_uids on w-live-1"
    );
    assert_eq!(
        warm_1.snapshot(),
        vec!["tenant-a".to_string(), "tenant-b".to_string()]
    );

    // 2. Remote clang compile inside Firecracker (if advertised by guest).
    if let Some(ref clang_caps) = w1_summary.clang
        && clang_caps
            .supported_targets
            .iter()
            .any(|t| t == &tc.info.host_triple)
    {
        let c_src = b"int live_kvm_c(int x) { return x + 9; }\n".to_vec();
        let c_digest = blake3::hash(&c_src).to_hex().to_string();
        let c_resp = exec_a
            .execute_c(ExecuteCRequest {
                protocol_version: PROTOCOL_VERSION,
                target_triple: tc.info.host_triple.clone(),
                deployment_target: String::new(),
                language: "c".to_string(),
                compile_flags: vec!["-O2".to_string()],
                preprocessed_digest: c_digest.clone(),
                preprocessed_size_bytes: c_src.len() as u64,
                inline_preprocessed: Some(encode_inline_blob(c_digest, c_src)),
                output_rel_path: "live.o".to_string(),
                no_cache: true,
                session_id: String::new(),
                local_idle_slots: 0,
                prefer_remote_queue: true,
                msvc_compat_version: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(c_resp.fallback_reason, "");
        assert_eq!(c_resp.result.unwrap().exit_code, 0);
    }

    // 3. Verify idle drop_caches fires in live KVM VMs.
    let dc_deadline = Instant::now() + Duration::from_secs(5);
    while pool_1.stats_snapshot().total_drop_caches < 2 {
        assert!(
            Instant::now() < dc_deadline,
            "timed out waiting for idle drop_caches on live KVM pool"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 4. Bitcode CGU sharding across w-live-1 and a production vm_pool.is_none() worker (w-live-2).
    let w2_data_dir = session_root.join("w2-data");
    let w2_vm_staging = w2_data_dir.join("worker").join("vm-staging");
    fs::create_dir_all(&w2_vm_staging).unwrap();
    let w2_stale_spill = w2_vm_staging.join("stale-crash-spill.bin");
    fs::write(&w2_stale_spill, b"stale").unwrap();

    let mut w2_cfg = Config {
        data_dir: Some(w2_data_dir.clone()),
        ..Config::default()
    };
    w2_cfg.worker.coordinator_url = coord.coord_url.clone();
    w2_cfg.worker.worker_id = Some("w-live-2".to_string());
    w2_cfg.worker.max_concurrent_jobs = 4;
    w2_cfg.worker.vm_max_vcpus = 2;
    w2_cfg.worker.vm_max_mem_mib = 512;
    w2_cfg.worker.vm_scratch_size_mib = 512;
    w2_cfg.worker.vm_scratch_cas_max_bytes = 256 * 1024 * 1024;
    w2_cfg.worker.max_warm_vms = 4;
    w2_cfg.worker.vm_idle_ttl_secs = 120;
    w2_cfg.worker.vm_drop_caches_grace_secs = 1;
    w2_cfg.worker.allow_root = unsafe { libc::geteuid() == 0 };
    w2_cfg.worker.enable_cgu_sharding = true;
    w2_cfg.worker.auto_install_toolchains = false;
    w2_cfg.worker.sandbox_mode = SANDBOX_MODE_KVM_MICROVM.to_string();
    w2_cfg.worker.tls_ca_cert = Some(ca_pem);
    w2_cfg.worker.auth_token_env = Some(worker_tok);
    w2_cfg.worker.tenant_pool = "default".to_string();
    w2_cfg.worker.kvm_data_dir = Some(k2_dir.clone());
    w2_cfg.worker.kvm_launcher_socket = Some(launcher_cfg_2.socket_path.clone());
    w2_cfg.worker.kvm_kernel_path = Some(probe.kernel_path.clone());
    w2_cfg.worker.kvm_rootfs_path = Some(probe.rootfs_path.clone());
    w2_cfg.worker.firecracker_path = Some(probe.firecracker_path.clone());
    w2_cfg.worker.jailer_path = Some(probe.jailer_path.clone());
    w2_cfg.worker.mkfs_erofs_path = Some(probe.mkfs_erofs_path.clone());

    // Pre-populate k2_dir/toolchains by hardlinking already-packed EROFS images from k1_dir so
    // w-live-2 also exercises ErofsToolchainStore's 0ms pre-packed reuse path on startup.
    if let Ok(entries) = fs::read_dir(k1_dir.join("toolchains")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("erofs")
                && let Some(name) = p.file_name()
            {
                let dst = k2_dir.join("toolchains").join(name);
                if !dst.exists() {
                    let _ = fs::hard_link(&p, &dst);
                }
            }
        }
    }
    let mut worker_2 = KvmWorkerGuard::spawn_production(w2_cfg);
    let w2_summary = wait_for_live_worker_ready(
        &mut admin_exec,
        "w-live-2",
        &mut worker_2,
        live_startup_timeout,
    )
    .await;
    assert_eq!(w2_summary.sandbox_mode, SANDBOX_MODE_KVM_MICROVM);
    assert!(
        w2_vm_staging.is_dir(),
        "production worker must keep {} outside SandboxManager::new's wiped work_dir",
        w2_vm_staging.display()
    );
    assert!(
        !w2_stale_spill.exists(),
        "production worker startup must clean stale vm-staging entries"
    );

    if w1_summary
        .toolchains
        .iter()
        .any(|t| t.bitcode_sharding_supported)
        && w2_summary
            .toolchains
            .iter()
            .any(|t| t.bitcode_sharding_supported)
    {
        let mut bc_src = String::new();
        for m in 0..8usize {
            bc_src.push_str(&format!(
                "pub mod m{m} {{\n    #[inline(never)]\n    pub fn f(x: i32) -> i32 {{ x.wrapping_mul({}) + {} }}\n}}\n",
                m + 5,
                m * 7 + 3
            ));
        }
        let bc_digest = upload_cas_bytes(&mut cas_a, bc_src.as_bytes()).await;
        let mut bc_req = build_rust_execute_request(
            &tc,
            "live_bc_math",
            "rlib",
            "src/lib.rs",
            bc_digest,
            &["-C", "opt-level=2", "-C", "codegen-units=4", "--emit=dep-info,link"],
            LinkMode::None,
        );
        bc_req.allow_cgu_sharding = true;
        bc_req.estimated_duration_ms = 5_000;
        let mut bc_stream = exec_a.execute(bc_req).await.unwrap().into_inner();
        let bc_out = recv_execute_completed(&mut bc_stream, JOB_TIMEOUT).await;
        assert_eq!(bc_out.result.exit_code, 0);
        assert!(bc_out.was_sharded);
    }

    // 5a. Graceful drain of w-live-1 first so the next linked-binary job is guaranteed to hit w-live-2.
    let resp_1 = admin_svc
        .drain_worker(DrainWorkerRequest {
            worker_id: "w-live-1".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(resp_1.found);
    worker_1.wait_exited_ok(Duration::from_secs(15)).await;
    assert_eq!(pool_1.stats_snapshot().total_vms, 0);
    assert!(warm_1.snapshot().is_empty());
    assert_eq!(fs::read_dir(&chroots_1).unwrap().count(), 0);

    // 5b. Linked binary (>16 KiB) on production vm_pool.is_none() worker w-live-2 spills cleanly
    // through <data_dir>/worker/vm-staging and verifies/uploads to CAS.
    let bin2_src = upload_cas_bytes(
        &mut cas_a,
        b"fn main() { println!(\"live-prod-vm-staging|{}\", std::env::consts::ARCH); }\n",
    )
    .await;
    let mut bin2_req = build_rust_execute_request(
        &tc,
        "live_prod_bin",
        "bin",
        "src/main.rs",
        bin2_src,
        &["--emit=dep-info,link"],
        LinkMode::WorkerNativeLibc,
    );
    bin2_req.client_glibc = w2_summary.glibc_version;
    bin2_req.max_worker_glibc = w2_summary.glibc_version;
    let mut bin2_stream = exec_a.execute(bin2_req).await.unwrap().into_inner();
    let bin2_out = recv_execute_completed(&mut bin2_stream, JOB_TIMEOUT).await;
    assert_eq!(bin2_out.result.exit_code, 0);
    let bin2_file = bin2_out
        .result
        .outputs
        .iter()
        .find(|f| f.rel_path == "live_prod_bin" && f.is_executable)
        .expect("linked binary output file must be present");
    let bin2_bytes = fetch_output_bytes(&mut cas_a, &bin2_out.inline_blobs, bin2_file).await;
    assert!(
        bin2_bytes.len() > MAX_INLINE_OUTPUT_FILE_BYTES,
        "expected linked binary > {} bytes to exercise vm-staging spill, got {}",
        MAX_INLINE_OUTPUT_FILE_BYTES,
        bin2_bytes.len()
    );
    assert!(
        bin2_bytes.starts_with(b"\x7fELF"),
        "expected ELF executable output from live KVM worker"
    );
    assert!(w2_vm_staging.is_dir());
    assert_eq!(
        fs::read_dir(&w2_vm_staging).unwrap().count(),
        0,
        "vm-staging must have no leftover spill directories after upload"
    );

    // 5c. Graceful drain of production worker w-live-2 -> chroots removed cleanly.
    let resp_2 = admin_svc
        .drain_worker(DrainWorkerRequest {
            worker_id: "w-live-2".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(resp_2.found);
    worker_2.wait_exited_ok(Duration::from_secs(15)).await;

    let chroots_2 = k2_dir.join("chroots").join(exec_name);
    assert_eq!(fs::read_dir(&chroots_2).unwrap().count(), 0);

    session_guard.cleanup().await;
}
