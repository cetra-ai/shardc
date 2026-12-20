#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shardc::cas::{CasKeyMode, CasStore, decode_inline_blob};
use shardc::client::sysroot::build_client_base_sysroot;
use shardc::config::SANDBOX_MODE_LINUX_NS;
use shardc::guest::INTERNAL_GUEST_WORKER_SUBCOMMAND;
use shardc::guest::init::{
    GuestInitConfig, GuestInitOps, RealGuestInitOps, SpawnedGuestWorker, run_guest_init_server,
};
use shardc::guest_proto::{
    BitcodeCguJobDone, BitcodeCguObjectChunk, DataRequest, DataResponse, GUEST_CANCEL_GRACE,
    GUEST_CONTROL_VSOCK_PORT, GUEST_DATA_VSOCK_PORT, GUEST_WORKER_GID, GUEST_WORKER_UID,
    GuestCapabilities, GuestListenAddr, GuestListener, GuestRustDriver, GuestStream,
    ResetCheckRequest, RunBitcodeCguJobRequest, RunRustcJobRequest, RustcBitcodeCguEmitChunk,
    RustcBitcodeCguEmitHeader, RustcJobDone, RustcOutcomeKind, RustcOutputChunk, RustcOutputHeader,
    RustcPipelinedMetadataHeader, RustcSlotBoostRequest, RustcSlotRelease,
    SimulatedFirecrackerVsockMux, data_request, data_response, read_frame, write_frame,
};
use shardc::proto::{
    BitcodeCguEmit, BitcodeCguResult, BitcodeShardSpec, CANONICAL_PREFIX, GlibcVersion, InputFile,
    InputKind, LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile,
};
use shardc::worker::bitcode::{
    BitcodeCodeGenSpec, LLVM_BITCODE_MAGIC, compress_bitcode_inline, decompress_bitcode_inline,
    is_llvm_bitcode_bytes,
};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::executor::{
    ExecutionOutcome, OutputUploadEntry, OutputUploadPayload, OutputUploader, PipelinedMetadataEmit,
};
use shardc::worker::guest_client::{
    GuestControlClient, GuestDataClient, HostGuestSlotBridge, RunRustcGuestHooks,
};
use shardc::worker::guest_verify::{
    GuestProtocolViolation, HostRustcVerifySpec, verify_rlib_has_no_bitcode_members,
};
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const JOB_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Default)]
struct TestInitState {
    reset_count: usize,
}

struct TestGuestInitOps {
    real_no_sys: RealGuestInitOps,
    state: Mutex<TestInitState>,
}

impl TestGuestInitOps {
    fn new() -> Self {
        Self {
            real_no_sys: RealGuestInitOps { no_sys_setup: true },
            state: Mutex::new(TestInitState::default()),
        }
    }
}

fn poll_worker_ready(r_fd: &OwnedFd, timeout: Duration) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 64];
    let mut len = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            anyhow::bail!("timed out after {timeout:?} waiting for guest worker READY");
        }
        let remaining = deadline.saturating_duration_since(now);
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: r_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if rc == 0 {
            anyhow::bail!("timed out after {timeout:?} waiting for guest worker READY");
        }
        if len >= buf.len() {
            anyhow::bail!("guest worker wrote oversized readiness line");
        }

        let mut file = unsafe { std::fs::File::from_raw_fd(r_fd.as_raw_fd()) };
        let read_res = file.read(&mut buf[len..]);
        std::mem::forget(file);

        match read_res {
            Ok(0) => {
                anyhow::bail!(
                    "guest worker closed readiness pipe before READY (got {:?})",
                    String::from_utf8_lossy(&buf[..len])
                );
            }
            Ok(n) => {
                len += n;
                if &buf[..len] == b"READY\n" {
                    return Ok(());
                }
                if !b"READY\n".starts_with(&buf[..len]) {
                    anyhow::bail!(
                        "unexpected readiness bytes: {:?}",
                        String::from_utf8_lossy(&buf[..len])
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

impl GuestInitOps for TestGuestInitOps {
    fn mount_early_filesystems(&self, cfg: &GuestInitConfig) -> anyhow::Result<()> {
        self.real_no_sys.mount_early_filesystems(cfg)
    }

    fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()> {
        self.real_no_sys.set_wall_clock(wall_clock_unix_ns)
    }

    fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()> {
        self.real_no_sys.reseed_crng(entropy)
    }

    fn mount_scratch(
        &self,
        device: &Path,
        mount_dir: &Path,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<()> {
        self.real_no_sys.mount_scratch(device, mount_dir, uid, gid)
    }

    fn setup_delegated_cgroups(
        &self,
        cgroup_root: &Path,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<()> {
        self.real_no_sys
            .setup_delegated_cgroups(cgroup_root, uid, gid)
    }

    fn mount_toolchain_slot(
        &self,
        slot: u8,
        device: &Path,
        mount_dir: &Path,
        expected_size_bytes: u64,
    ) -> anyhow::Result<()> {
        self.real_no_sys
            .mount_toolchain_slot(slot, device, mount_dir, expected_size_bytes)
    }

    fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()> {
        self.real_no_sys.unmount_toolchain_slot(slot, mount_dir)
    }

    fn drop_page_caches(&self) -> anyhow::Result<()> {
        self.real_no_sys.drop_page_caches()
    }

    fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities> {
        self.real_no_sys.probe_capabilities()
    }

    fn spawn_guest_worker(
        &self,
        cfg: &GuestInitConfig,
        scratch_cas_max_bytes: u64,
    ) -> anyhow::Result<SpawnedGuestWorker> {
        {
            let mut st = self.state.lock().unwrap();
            st.reset_count += 1;
        }

        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let r_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let w_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let w_raw = w_fd.as_raw_fd();

        let mut cmd = Command::new(&cfg.worker_exe);
        cmd.arg(INTERNAL_GUEST_WORKER_SUBCOMMAND);
        match &cfg.data_listen {
            GuestListenAddr::Vsock { port } => {
                cmd.args(["--listen-vsock", &port.to_string()]);
            }
            GuestListenAddr::Unix { path } => {
                cmd.arg("--listen-uds").arg(path);
            }
        }
        cmd.arg("--scratch-dir").arg(&cfg.scratch_mount_dir);
        cmd.args(["--scratch-cas-max-bytes", &scratch_cas_max_bytes.to_string()]);
        cmd.arg("--toolchain-mount-base")
            .arg(&cfg.toolchain_mount_base);
        cmd.args(["--sandbox-mode", &cfg.worker_sandbox_mode]);
        cmd.arg("--driver-bin").arg(&cfg.worker_exe);
        cmd.arg("--helper-exe").arg(&cfg.worker_exe);
        cmd.arg("--allow-toolchain-dir-override");
        cmd.args(["--ready-fd", &w_raw.to_string()]);
        cmd.stdin(Stdio::null());
        cmd.env_clear();
        cmd.env("HOME", "/tmp");
        cmd.env("TMPDIR", cfg.scratch_mount_dir.join("tmp"));
        cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");

        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(w_raw, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn()?;
        drop(w_fd);
        let worker = SpawnedGuestWorker::new(child);
        poll_worker_ready(&r_fd, cfg.worker_ready_timeout)?;
        Ok(worker)
    }
}

struct GuestHarness {
    tmp: TempDir,
    mux: SimulatedFirecrackerVsockMux,
    host_cas: Arc<CasStore>,
    host_staging_dir: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    init_task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Drop for GuestHarness {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.init_task.take() {
            task.abort();
        }
    }
}

impl GuestHarness {
    async fn start(sandbox_mode: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let control_uds = tmp.path().join("control.sock");
        let data_uds = tmp.path().join("data.sock");
        let mux_uds = tmp.path().join("vsock.sock");
        let host_staging_dir = tmp.path().join("host-staging");
        fs::create_dir_all(&host_staging_dir).unwrap();

        let mux = SimulatedFirecrackerVsockMux::start(mux_uds).await.unwrap();
        mux.register_port(GUEST_CONTROL_VSOCK_PORT, control_uds.clone());
        mux.register_port(GUEST_DATA_VSOCK_PORT, data_uds.clone());

        let cfg = GuestInitConfig {
            control_listen: GuestListenAddr::Unix {
                path: control_uds.clone(),
            },
            data_listen: GuestListenAddr::Unix { path: data_uds },
            worker_exe: PathBuf::from(SHARDC_BIN),
            scratch_device: PathBuf::from("/dev/vdb"),
            scratch_mount_dir: tmp.path().join("guest-scratch"),
            toolchain_mount_base: tmp.path().join("guest-tc"),
            cgroup_root: tmp.path().join("guest-cg"),
            worker_uid: GUEST_WORKER_UID,
            worker_gid: GUEST_WORKER_GID,
            drop_privileges: false,
            mount_early_fs: true,
            worker_sandbox_mode: sandbox_mode.to_string(),
            worker_ready_timeout: Duration::from_secs(10),
        };

        let ops = Arc::new(TestGuestInitOps::new());
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let init_task = tokio::spawn(run_guest_init_server(
            cfg,
            Arc::clone(&ops) as Arc<dyn GuestInitOps>,
            shutdown_rx,
        ));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !control_uds.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for guest init control UDS {}",
                control_uds.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let host_cas = CasStore::open(
            tmp.path().join("host-cas"),
            CasKeyMode::DigestAndExec,
            256 * 1024 * 1024,
        )
        .unwrap();

        Self {
            tmp,
            mux,
            host_cas,
            host_staging_dir,
            shutdown_tx: Some(shutdown_tx),
            init_task: Some(init_task),
        }
    }

    async fn connect_control(&self) -> GuestControlClient {
        GuestControlClient::connect_uds_with_handshake(
            self.mux.uds_path(),
            GUEST_CONTROL_VSOCK_PORT,
            RPC_TIMEOUT,
        )
        .await
        .expect("connect_control failed")
    }

    async fn connect_data(&self) -> GuestDataClient {
        GuestDataClient::connect_uds_with_handshake(
            self.mux.uds_path(),
            GUEST_DATA_VSOCK_PORT,
            RPC_TIMEOUT,
            Some(self.host_staging_dir.clone()),
        )
        .await
        .expect("connect_data failed")
    }

    async fn reset_and_connect_data(
        &self,
        ctrl: &mut GuestControlClient,
    ) -> (u32, GuestCapabilities, GuestDataClient) {
        let ack = ctrl
            .reset_check(
                ResetCheckRequest {
                    wall_clock_unix_ns: 1_700_000_000_000_000_000,
                    host_entropy_bytes: vec![0x5a; 64],
                    scratch_cas_max_bytes: 512 * 1024 * 1024,
                },
                RPC_TIMEOUT,
            )
            .await
            .expect("ResetCheck failed");
        assert!(ack.worker_pid > 0);
        let caps = ctrl
            .probe_capabilities(RPC_TIMEOUT)
            .await
            .expect("ProbeCapabilities failed");
        let data = self.connect_data().await;
        (ack.worker_pid, caps, data)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.init_task.take() {
            task.await
                .expect("guest init task panicked")
                .expect("guest init server exited with error");
        }
    }
}

#[derive(Default)]
struct RecordingUploader {
    blobs: Mutex<HashMap<String, (bool, Vec<u8>)>>,
    upload_counts: Mutex<HashMap<String, usize>>,
}

impl RecordingUploader {
    fn upload_count(&self, digest: &str) -> usize {
        *self.upload_counts.lock().unwrap().get(digest).unwrap_or(&0)
    }
}

#[async_trait::async_trait]
impl OutputUploader for RecordingUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
        *self
            .upload_counts
            .lock()
            .unwrap()
            .entry(digest.to_string())
            .or_insert(0) += 1;
        self.blobs
            .lock()
            .unwrap()
            .insert(digest.to_string(), (false, data));
        Ok(())
    }

    async fn upload_blob_entries(&self, entries: Vec<OutputUploadEntry>) -> anyhow::Result<()> {
        for entry in entries {
            let bytes = match entry.payload {
                OutputUploadPayload::Bytes(b) => b,
                OutputUploadPayload::File { path, .. } => tokio::fs::read(&path).await?,
            };
            *self
                .upload_counts
                .lock()
                .unwrap()
                .entry(entry.digest.clone())
                .or_insert(0) += 1;
            self.blobs
                .lock()
                .unwrap()
                .insert(entry.digest, (entry.is_executable, bytes));
        }
        Ok(())
    }

    async fn download_blob_bytes(
        &self,
        digest: &str,
        expected_size: u64,
    ) -> anyhow::Result<Vec<u8>> {
        let guard = self.blobs.lock().unwrap();
        let (_, bytes) = guard
            .get(digest)
            .ok_or_else(|| anyhow::anyhow!("missing blob {digest} in RecordingUploader"))?;
        anyhow::ensure!(
            bytes.len() as u64 == expected_size,
            "blob {digest} size {} != expected {expected_size}",
            bytes.len()
        );
        Ok(bytes.clone())
    }
}

fn first_host_toolchain() -> DiscoveredToolchain {
    let mut toolchains = discover_toolchains();
    assert!(
        !toolchains.is_empty(),
        "test host must have at least one discoverable rustc toolchain"
    );
    toolchains.remove(0)
}

fn toolchain_sysroot(tc: &DiscoveredToolchain) -> String {
    tc.rustc_bin
        .parent()
        .and_then(Path::parent)
        .expect("rustc_bin must have <sysroot>/bin/rustc layout")
        .to_string_lossy()
        .into_owned()
}

fn build_rustc_job_req(
    job_id: &str,
    tc: &DiscoveredToolchain,
    normalized_args: Vec<String>,
    input_manifest: Vec<InputFile>,
    link_mode: LinkMode,
) -> RunRustcJobRequest {
    RunRustcJobRequest {
        job_id: job_id.to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: toolchain_sysroot(tc),
        driver: GuestRustDriver::Rustc as i32,
        normalized_args,
        normalized_env: Vec::new(),
        input_manifest,
        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
        link_mode: link_mode as i32,
        target_triple: tc.info.host_triple.clone(),
        host_triple: tc.info.host_triple.clone(),
        rustc_release: tc.info.rustc_release.clone(),
        parallel_frontend_threads: 1,
        cpu_slots: 1,
        enable_pipelining: false,
        enable_slot_control: false,
        bitcode_shard_spec: None,
        min_memory_bytes: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        dtlto_enabled: false,
        dtlto_llvm_major: 0,
    }
}

fn extract_verified_output_bytes(
    output: &OutputFile,
    inline_outputs: &[shardc::proto::InlineBlob],
    uploader: &RecordingUploader,
) -> Vec<u8> {
    if let Some(inline) = inline_outputs.iter().find(|b| b.digest == output.digest) {
        let (digest, raw) =
            decode_inline_blob(inline.clone(), MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
        assert_eq!(digest, output.digest);
        return raw;
    }
    let guard = uploader.blobs.lock().unwrap();
    let (_, bytes) = guard.get(&output.digest).unwrap_or_else(|| {
        panic!(
            "output {} (digest {}) missing from both inline_outputs and RecordingUploader",
            output.rel_path, output.digest
        )
    });
    bytes.clone()
}

async fn start_adversarial_data_client<F, Fut>(
    handler: F,
) -> (
    TempDir,
    SimulatedFirecrackerVsockMux,
    GuestDataClient,
    JoinHandle<()>,
)
where
    F: FnOnce(GuestStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let tmp = TempDir::new().unwrap();
    let data_uds = tmp.path().join("adv-data.sock");
    let mux_uds = tmp.path().join("adv-vsock.sock");
    let listener = GuestListener::bind(&GuestListenAddr::Unix {
        path: data_uds.clone(),
    })
    .unwrap();
    let mux = SimulatedFirecrackerVsockMux::start(mux_uds).await.unwrap();
    mux.register_port(GUEST_DATA_VSOCK_PORT, data_uds);

    let server_task = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap();
        handler(stream).await;
    });

    let client = GuestDataClient::connect_uds_with_handshake(
        mux.uds_path(),
        GUEST_DATA_VSOCK_PORT,
        RPC_TIMEOUT,
        Some(tmp.path().to_path_buf()),
    )
    .await
    .unwrap();
    (tmp, mux, client, server_task)
}

fn dummy_rustc_job_req(job_id: &str) -> RunRustcJobRequest {
    RunRustcJobRequest {
        job_id: job_id.to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: String::new(),
        driver: GuestRustDriver::Rustc as i32,
        normalized_args: Vec::new(),
        normalized_env: Vec::new(),
        input_manifest: Vec::new(),
        timeout_ms: 5_000,
        link_mode: LinkMode::None as i32,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        rustc_release: "1.99.0".to_string(),
        parallel_frontend_threads: 1,
        cpu_slots: 1,
        enable_pipelining: false,
        enable_slot_control: false,
        bitcode_shard_spec: None,
        min_memory_bytes: 0,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        dtlto_enabled: false,
        dtlto_llvm_major: 0,
    }
}

fn dummy_rustc_verify_spec() -> HostRustcVerifySpec {
    HostRustcVerifySpec {
        link_mode: LinkMode::None,
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
        guest_glibc: Some(GlibcVersion {
            major: 2,
            minor: 39,
        }),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: false,
    }
}

/// Builds a minimal valid `!<arch>\n` `.rlib` containing a single `.rcgu.o` member.
fn build_ar_archive_with_member(member_name: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let name_field = format!("{member_name}/");
    assert!(name_field.len() <= 16);
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name_field,
        "0",
        "0",
        "0",
        "100644",
        payload.len()
    );
    assert_eq!(header.len(), 60);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// Generates a Rust module with `count` distinct non-inlined arithmetic functions so LLVM
/// `-C opt-level=2` spends measurable time optimizing it.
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3b_e2e_live_rmeta_pipelining_streams_before_job_completion_and_dedups_final_output() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
    let guest_glibc = GlibcVersion {
        major: caps.glibc_major,
        minor: caps.glibc_minor,
    };

    // Case A: Small crate (inline .rmeta <= 256 KiB) + Case B: Large crate (.rmeta > 256 KiB)
    // exercising host CAS upload + confirm_pipelined_upload + final-output deduplication.
    let small_src = b"pub fn small_pipe(x: i32) -> i32 { x + 42 }\n".to_vec();

    let mut large_src = String::new();
    for i in 0..2500usize {
        large_src.push_str(&format!(
            "pub struct LargeItem{i:04} {{ pub a: u64, pub b: [u32; 4] }}\n\
             pub fn large_fn_{i:04}(v: LargeItem{i:04}) -> u64 {{ v.a.wrapping_add(v.b[0] as u64).wrapping_add({i}u64) }}\n"
        ));
    }

    for (case_name, crate_name, src_bytes, expect_large) in [
        ("small", "pipe_small", small_src, false),
        ("large", "pipe_large", large_src.into_bytes(), true),
    ] {
        let src_digest = harness
            .host_cas
            .put_bytes(None, false, &src_bytes, Duration::from_secs(60))
            .unwrap();
        let manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: src_digest,
            symlink_target: String::new(),
        }];
        data_client
            .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
            .await
            .unwrap();

        let mut req = build_rustc_job_req(
            &format!("b3b-pipe-{case_name}"),
            &tc,
            vec![
                "--crate-name".to_string(),
                crate_name.to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "--emit=dep-info,metadata,link".to_string(),
                "--error-format=json".to_string(),
                "--json=artifacts".to_string(),
                "--out-dir".to_string(),
                format!("{CANONICAL_PREFIX}/emit"),
                format!("{CANONICAL_PREFIX}/src/lib.rs"),
            ],
            manifest,
            LinkMode::None,
        );
        req.enable_pipelining = true;

        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: tc.info.host_triple.clone(),
            guest_glibc: Some(guest_glibc),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let uploader = Arc::new(RecordingUploader::default());
        let (pipelined_tx, mut pipelined_rx) = mpsc::channel::<PipelinedMetadataEmit>(16);
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        let job_fut = data_client.run_rustc_job_with_hooks(
            req,
            &verify_spec,
            Arc::clone(&uploader) as Arc<dyn OutputUploader>,
            RunRustcGuestHooks {
                pipelined_tx: Some(pipelined_tx),
                ..Default::default()
            },
            cancel_rx,
            JOB_TIMEOUT,
        );

        let recv_task = tokio::spawn(async move {
            let mut events = Vec::new();
            while let Some(ev) = pipelined_rx.recv().await {
                events.push((Instant::now(), ev));
            }
            events
        });

        let outcome = job_fut.await.unwrap();
        let finished_at = Instant::now();
        let events = recv_task.await.unwrap();

        let (result, inline_outputs) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("{case_name}: expected Completed, got {other:?}"),
        };
        assert_eq!(
            result.exit_code,
            0,
            "{case_name} stderr: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            events.len(),
            1,
            "{case_name}: expected exactly 1 PipelinedMetadataEmit"
        );
        let (emitted_at, pipe_ev) = &events[0];
        assert!(
            *emitted_at <= finished_at,
            "{case_name}: PipelinedMetadataEmit must arrive before job completion"
        );
        assert!(
            pipe_ev.metadata.rel_path.ends_with(".rmeta"),
            "unexpected pipelined rel_path {:?}",
            pipe_ev.metadata.rel_path
        );
        let artifact_line = String::from_utf8_lossy(&pipe_ev.json_artifact_line);
        assert!(
            artifact_line.contains("\"artifact\"") && artifact_line.contains(".rmeta"),
            "unexpected json_artifact_line: {artifact_line}"
        );

        let final_rmeta = result
            .outputs
            .iter()
            .find(|o| o.rel_path == pipe_ev.metadata.rel_path)
            .expect("final outputs must include .rmeta");
        assert_eq!(final_rmeta.digest, pipe_ev.metadata.digest);
        assert_eq!(final_rmeta.size_bytes, pipe_ev.metadata.size_bytes);

        if expect_large {
            assert!(
                final_rmeta.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
                "large .rmeta ({}) must exceed MAX_INLINE_OUTPUT_FILE_BYTES ({MAX_INLINE_OUTPUT_FILE_BYTES})",
                final_rmeta.size_bytes
            );
            assert!(
                pipe_ev.inline_blob.is_none(),
                "large pipelined .rmeta must upload to CAS instead of inline_blob"
            );
            assert!(
                !inline_outputs.iter().any(|b| b.digest == final_rmeta.digest),
                "large pipelined .rmeta must not be duplicated in final inline_outputs"
            );
            assert_eq!(
                uploader.upload_count(&final_rmeta.digest),
                1,
                "large pipelined .rmeta must be uploaded exactly ONCE (deduplicated at RustcJobDone)"
            );
            let stored = uploader
                .download_blob_bytes(&final_rmeta.digest, final_rmeta.size_bytes)
                .await
                .unwrap();
            assert_eq!(
                blake3::hash(&stored).to_hex().as_str(),
                final_rmeta.digest
            );
        } else {
            assert!(final_rmeta.size_bytes <= MAX_INLINE_OUTPUT_FILE_BYTES as u64);
            let inline = pipe_ev
                .inline_blob
                .as_ref()
                .expect("small pipelined .rmeta must carry inline_blob");
            let (d, raw) = decode_inline_blob(inline.clone(), MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();
            assert_eq!(d, final_rmeta.digest);
            assert_eq!(raw.len() as u64, final_rmeta.size_bytes);
            assert_eq!(blake3::hash(&raw).to_hex().as_str(), final_rmeta.digest);
        }

        // Verify .rlib was also produced cleanly.
        assert!(
            result.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
            "{case_name}: missing .rlib output"
        );
        assert!(!data_client.is_tainted());
    }

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3b_e2e_bitcode_shard0_emits_cgus_runs_standalone_guest_bitcode_and_repacks_clean_rlib() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
    let guest_glibc = GlibcVersion {
        major: caps.glibc_major,
        minor: caps.glibc_minor,
    };

    // Multi-module library crate compiled with 4 CGUs so multiple .rcgu.bc CGUs are emitted.
    let mut lib_src = String::new();
    for m in 0..8usize {
        lib_src.push_str(&format!(
            "pub mod m{m} {{\n    #[inline(never)]\n    pub fn f(x: i32) -> i32 {{ x.wrapping_mul({}) + {} }}\n}}\n",
            m + 3,
            m * 11 + 1
        ));
    }
    let lib_src_digest = harness
        .host_cas
        .put_bytes(None, false, lib_src.as_bytes(), Duration::from_secs(60))
        .unwrap();
    let lib_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: lib_src_digest,
        symlink_target: String::new(),
    }];
    data_client
        .stage_missing_inputs(&lib_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let codegen_spec = BitcodeCodeGenSpec {
        opt_level: "2".to_string(),
        target_cpu: String::new(),
        target_features: String::new(),
        reloc_model: 2,
        code_model: 0,
        embed_bitcode: false,
    };
    let job_id = "b3b-bitcode-shard0-lib".to_string();
    let mut lib_req = build_rustc_job_req(
        &job_id,
        &tc,
        vec![
            "--crate-name".to_string(),
            "bc_math".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "-C".to_string(),
            "opt-level=2".to_string(),
            "-C".to_string(),
            "codegen-units=4".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        lib_manifest,
        LinkMode::None,
    );
    lib_req.bitcode_shard_spec = Some(BitcodeShardSpec {
        parent_job_id: job_id.clone(),
        codegen_spec: Some(codegen_spec.to_proto()),
        explicit_codegen_units: 4,
    });

    let lib_verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::None,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(guest_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: false,
    };
    let lib_uploader = Arc::new(RecordingUploader::default());
    let (emit_tx, mut emit_rx) = mpsc::unbounded_channel::<BitcodeCguEmit>();
    let (result_tx, result_rx) = mpsc::unbounded_channel::<BitcodeCguResult>();

    let dc_for_bc = data_client.clone();
    let uploader_for_bc = Arc::clone(&lib_uploader);
    let tc_sysroot = toolchain_sysroot(&tc);
    let target_triple = tc.info.host_triple.clone();
    let cg_proto = codegen_spec.to_proto();
    let parent_id = job_id.clone();

    let coordinator_task = tokio::spawn(async move {
        let mut emitted_count = 0usize;
        let mut remote_count = 0usize;
        let mut local_count = 0usize;
        let mut join_set = tokio::task::JoinSet::new();

        while let Some(emit) = emit_rx.recv().await {
            let idx = emitted_count;
            emitted_count += 1;

            let bc_bytes = if !emit.bc_zstd_inline.is_empty() {
                decompress_bitcode_inline(&emit.bc_zstd_inline, emit.bc_raw_size as usize).unwrap()
            } else {
                uploader_for_bc
                    .download_blob_bytes(&emit.bc_digest, emit.bc_raw_size)
                    .await
                    .unwrap()
            };
            assert!(
                is_llvm_bitcode_bytes(&bc_bytes),
                "emitted CGU {} is not valid LLVM bitcode",
                emit.cgu_id
            );

            if idx.is_multiple_of(2) {
                remote_count += 1;
                let dc = dc_for_bc.clone();
                let res_tx = result_tx.clone();
                let p_id = parent_id.clone();
                let tc_dir = tc_sysroot.clone();
                let triple = target_triple.clone();
                let cg = cg_proto.clone();
                let up = Arc::clone(&uploader_for_bc);
                join_set.spawn(async move {
                    let (_c_tx, c_rx) = oneshot::channel();
                    let req = RunBitcodeCguJobRequest {
                        task_id: format!("bc-task-{idx}"),
                        parent_job_id: p_id.clone(),
                        cgu_id: emit.cgu_id.clone(),
                        toolchain_slot: 0,
                        toolchain_dir_override: tc_dir,
                        target_triple: triple,
                        codegen_spec: Some(cg),
                        bc_digest: emit.bc_digest,
                        bc_raw_size: emit.bc_raw_size,
                        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
                    };
                    let verified = dc
                        .run_bitcode_cgu_job(req, &bc_bytes, c_rx, JOB_TIMEOUT)
                        .await
                        .expect("standalone run_bitcode_cgu_job protocol failed")
                        .expect("standalone run_bitcode_cgu_job execution failed");
                    let obj_zstd_inline = match compress_bitcode_inline(&verified.obj_bytes).unwrap() {
                        Some(z) => z,
                        None => {
                            up.upload_blob(&verified.obj_digest, verified.obj_bytes)
                                .await
                                .unwrap();
                            Vec::new()
                        }
                    };
                    let _ = res_tx.send(BitcodeCguResult {
                        parent_job_id: p_id,
                        cgu_id: emit.cgu_id,
                        compile_locally: false,
                        obj_digest: verified.obj_digest,
                        obj_raw_size: verified.obj_raw_size,
                        obj_zstd_inline,
                    });
                });
            } else {
                local_count += 1;
                let _ = result_tx.send(BitcodeCguResult {
                    parent_job_id: parent_id.clone(),
                    cgu_id: emit.cgu_id,
                    compile_locally: true,
                    obj_digest: String::new(),
                    obj_raw_size: 0,
                    obj_zstd_inline: Vec::new(),
                });
            }
        }

        while let Some(res) = join_set.join_next().await {
            res.unwrap();
        }
        (emitted_count, remote_count, local_count)
    });

    let (_cancel_tx, cancel_rx) = oneshot::channel();
    let lib_outcome = data_client
        .run_rustc_job_with_hooks(
            lib_req,
            &lib_verify_spec,
            Arc::clone(&lib_uploader) as Arc<dyn OutputUploader>,
            RunRustcGuestHooks {
                bitcode_emit_tx: Some(emit_tx),
                bitcode_result_rx: Some(result_rx),
                ..Default::default()
            },
            cancel_rx,
            JOB_TIMEOUT,
        )
        .await
        .unwrap();

    let (emitted_count, remote_count, local_count) = coordinator_task.await.unwrap();
    assert!(
        emitted_count >= 2 && remote_count >= 1 && local_count >= 1,
        "expected >=2 CGUs exercising both remote and local compile (total={emitted_count}, remote={remote_count}, local={local_count})"
    );

    let (lib_res, lib_inline) = match lib_outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed for bitcode Shard 0 rlib, got {other:?}"),
    };
    assert_eq!(
        lib_res.exit_code,
        0,
        "bitcode Shard 0 stderr: {}",
        String::from_utf8_lossy(&lib_res.stderr)
    );

    let rlib_out = lib_res
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".rlib"))
        .expect("expected .rlib output");
    let rlib_bytes = extract_verified_output_bytes(rlib_out, &lib_inline, &lib_uploader);
    verify_rlib_has_no_bitcode_members(
        &mut Cursor::new(&rlib_bytes),
        rlib_bytes.len() as u64,
        &rlib_out.rel_path,
    )
    .expect("repacked .rlib must pass verify_rlib_has_no_bitcode_members");
    let rlib_digest = harness
        .host_cas
        .put_bytes(None, false, &rlib_bytes, Duration::from_secs(60))
        .unwrap();
    assert_eq!(rlib_digest, rlib_out.digest);

    // Link a downstream binary against the repacked .rlib and execute it.
    let bin_src = br#"
extern crate bc_math;
fn main() {
    let sum = bc_math::m0::f(10)
        + bc_math::m1::f(10)
        + bc_math::m2::f(10)
        + bc_math::m3::f(10)
        + bc_math::m4::f(10)
        + bc_math::m5::f(10)
        + bc_math::m6::f(10)
        + bc_math::m7::f(10);
    println!("bc_sum={sum}");
}
"#;
    let bin_src_digest = harness
        .host_cas
        .put_bytes(None, false, bin_src, Duration::from_secs(60))
        .unwrap();
    let bin_manifest = vec![
        InputFile {
            canonical_path: "src/main.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: bin_src_digest,
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: format!("out/{}", rlib_out.rel_path),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: rlib_out.digest.clone(),
            symlink_target: String::new(),
        },
    ];
    data_client
        .stage_missing_inputs(&bin_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let bin_req = build_rustc_job_req(
        "b3b-bc-downstream-bin",
        &tc,
        vec![
            "--crate-name".to_string(),
            "bc_consumer".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--extern".to_string(),
            format!("bc_math={CANONICAL_PREFIX}/out/{}", rlib_out.rel_path),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/main.rs"),
        ],
        bin_manifest,
        LinkMode::WorkerNativeLibc,
    );
    let bin_verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::WorkerNativeLibc,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(guest_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: true,
    };
    let bin_uploader = RecordingUploader::default();
    let (_cancel_bin_tx, cancel_bin_rx) = oneshot::channel();
    let bin_outcome = data_client
        .run_rustc_job(
            bin_req,
            &bin_verify_spec,
            &bin_uploader,
            cancel_bin_rx,
            JOB_TIMEOUT,
        )
        .await
        .unwrap();
    let (bin_res, bin_inline) = match bin_outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed for downstream binary, got {other:?}"),
    };
    assert_eq!(
        bin_res.exit_code,
        0,
        "downstream binary stderr: {}",
        String::from_utf8_lossy(&bin_res.stderr)
    );

    let exe_out = bin_res
        .outputs
        .iter()
        .find(|o| o.rel_path == "bc_consumer" && o.is_executable)
        .expect("expected bc_consumer executable");
    let exe_bytes = extract_verified_output_bytes(exe_out, &bin_inline, &bin_uploader);
    let exe_path = harness.tmp.path().join("bc_consumer");
    fs::write(&exe_path, &exe_bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let run_out = Command::new(&exe_path).output().unwrap();
    assert!(run_out.status.success());
    let expected_sum: i32 = (0..8i32).map(|m| 10 * (m + 3) + (m * 11 + 1)).sum();
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        format!("bc_sum={expected_sum}")
    );
    assert!(!data_client.is_tainted());

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

struct MockVmSlotBridge {
    mock_vm_cpu_max_slots: Arc<AtomicU32>,
    max_slots: u32,
    events: Arc<Mutex<Vec<String>>>,
    released_calls: Arc<Mutex<Vec<(String, u32)>>>,
    boost_calls: Arc<Mutex<Vec<(String, u32, u32)>>>,
}

impl MockVmSlotBridge {
    fn new(initial_slots: u32, max_slots: u32) -> Self {
        Self {
            mock_vm_cpu_max_slots: Arc::new(AtomicU32::new(initial_slots)),
            max_slots,
            events: Arc::new(Mutex::new(Vec::new())),
            released_calls: Arc::new(Mutex::new(Vec::new())),
            boost_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait::async_trait]
impl HostGuestSlotBridge for MockVmSlotBridge {
    async fn on_slots_released(&self, job_id: &str, released_slots: u32) {
        let prev = self.mock_vm_cpu_max_slots.load(Ordering::SeqCst);
        let next = prev.saturating_sub(released_slots).max(1);
        self.mock_vm_cpu_max_slots.store(next, Ordering::SeqCst);
        self.events
            .lock()
            .unwrap()
            .push(format!("release:{job_id}:{released_slots}->cpu_max={next}"));
        self.released_calls
            .lock()
            .unwrap()
            .push((job_id.to_string(), released_slots));
    }

    async fn request_link_boost(&self, job_id: &str, desired_extra_slots: u32) -> u32 {
        let cur = self.mock_vm_cpu_max_slots.load(Ordering::SeqCst);
        let granted = desired_extra_slots.min(self.max_slots.saturating_sub(cur));
        let raised = cur + granted;
        // Raise mock VM cpu.max BEFORE returning grant.
        self.mock_vm_cpu_max_slots.store(raised, Ordering::SeqCst);
        self.events.lock().unwrap().push(format!(
            "raise_cpu_max_before_grant:{job_id}:{cur}->{raised}(granted={granted})"
        ));
        self.boost_calls
            .lock()
            .unwrap()
            .push((job_id.to_string(), desired_extra_slots, granted));
        granted
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3b_e2e_live_slot_reclamation_and_link_boost_bridge_updates_host_slot_bridge() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();

    // Part A: Real in-guest slot reclamation during unbalanced multi-CGU compilation.
    {
        let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
        let mut ctrl = harness.connect_control().await;
        let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
        let guest_glibc = GlibcVersion {
            major: caps.glibc_major,
            minor: caps.glibc_minor,
        };

        // 3 medium CGUs (each long enough to still be running at a 250ms tick so
        // SlotReclaimTracker arms at in_use >= 2) + 1 heavy CGU (> 1.5s tail so 3+
        // stable 250ms ticks elapse with idle tokens >= 1 and trigger SlotRelease).
        let mut lib_src = String::new();
        lib_src.push_str(&generate_cgu_module_src("med_a", 35, 30));
        lib_src.push_str(&generate_cgu_module_src("med_b", 35, 30));
        lib_src.push_str(&generate_cgu_module_src("med_c", 35, 30));
        lib_src.push_str(&generate_cgu_module_src("heavy_d", 140, 110));
        let lib_src_digest = harness
            .host_cas
            .put_bytes(None, false, lib_src.as_bytes(), Duration::from_secs(60))
            .unwrap();
        let manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: lib_src_digest,
            symlink_target: String::new(),
        }];
        data_client
            .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
            .await
            .unwrap();

        let mut req = build_rustc_job_req(
            "b3b-slot-reclaim-real",
            &tc,
            vec![
                "--crate-name".to_string(),
                "unbalanced_cgus".to_string(),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "-C".to_string(),
                "opt-level=2".to_string(),
                "-C".to_string(),
                "codegen-units=4".to_string(),
                "--emit=dep-info,link".to_string(),
                "--out-dir".to_string(),
                format!("{CANONICAL_PREFIX}/emit"),
                format!("{CANONICAL_PREFIX}/src/lib.rs"),
            ],
            manifest,
            LinkMode::None,
        );
        req.cpu_slots = 4;
        req.parallel_frontend_threads = 1;
        req.enable_slot_control = true;

        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::None,
            target_triple: tc.info.host_triple.clone(),
            guest_glibc: Some(guest_glibc),
            client_sysroot_glibc: None,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let bridge = Arc::new(MockVmSlotBridge::new(4, 8));
        let uploader = Arc::new(RecordingUploader::default());
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = data_client
            .run_rustc_job_with_hooks(
                req,
                &verify_spec,
                uploader,
                RunRustcGuestHooks {
                    slot_bridge: Some(Arc::clone(&bridge) as Arc<dyn HostGuestSlotBridge>),
                    ..Default::default()
                },
                cancel_rx,
                JOB_TIMEOUT,
            )
            .await
            .unwrap();
        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(
                    result.exit_code,
                    0,
                    "slot-reclaim build stderr: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            other => panic!("expected Completed for slot-reclaim build, got {other:?}"),
        }
        assert!(!data_client.is_tainted());
        // Wait briefly for spawned on_slots_released task if it raced at job end.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let released = bridge.released_calls.lock().unwrap().clone();
        assert!(
            !released.is_empty(),
            "expected HostGuestSlotBridge::on_slots_released to fire during tail of 4-CGU build"
        );
        let total_released: u32 = released.iter().map(|(_, n)| *n).sum();
        assert!(
            (1..=3).contains(&total_released),
            "expected total released slots in 1..=3 (from cpu_slots=4), got {released:?}"
        );

        drop(data_client);
        drop(ctrl);
        harness.shutdown().await;
    }

    // Part B.1: Mock boost-requesting guest over SimulatedFirecrackerVsockMux verifying
    // host raises mock VM cpu.max BEFORE returning RustcSlotBoostGrant.
    {
        let bridge = Arc::new(MockVmSlotBridge::new(4, 8));
        let cpu_max_for_srv = Arc::clone(&bridge.mock_vm_cpu_max_slots);
        let events_for_srv = Arc::clone(&bridge.events);
        let (done_tx, done_rx) = oneshot::channel::<()>();

        let (_tmp, _mux, client, srv) = start_adversarial_data_client(move |mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            assert!(matches!(
                req.payload,
                Some(data_request::Payload::RunRustcJob(ref r)) if r.enable_slot_control && r.cpu_slots == 4
            ));

            // 1. Guest releases 2 reclaimed slots -> host cpu.max drops 4 -> 2.
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotRelease(RustcSlotRelease {
                        released_slots: 2,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            // 2. Guest requests link boost of 6 extra slots -> host raises cpu.max 2 -> 8 BEFORE sending grant(6).
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotBoostRequest(
                        RustcSlotBoostRequest {
                            desired_extra_slots: 6,
                        },
                    )),
                },
            )
            .await
            .unwrap();

            let grant_req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(grant_req.stream_id, sid);
            let granted = match grant_req.payload {
                Some(data_request::Payload::RustcSlotBoostGrant(g)) => g.granted_extra_slots,
                other => panic!("expected RustcSlotBoostGrant, got {other:?}"),
            };
            assert_eq!(granted, 6);
            assert_eq!(
                cpu_max_for_srv.load(Ordering::SeqCst),
                8,
                "mock VM cpu.max MUST already be raised to 8 before guest receives RustcSlotBoostGrant"
            );
            events_for_srv
                .lock()
                .unwrap()
                .push(format!("guest_received_grant:{granted}"));

            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: Vec::new(),
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 5,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            let _ = done_rx.await;
        })
        .await;

        let mut req = dummy_rustc_job_req("b3b-slot-boost-ordering");
        req.cpu_slots = 4;
        req.enable_slot_control = true;

        let uploader = Arc::new(RecordingUploader::default());
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = client
            .run_rustc_job_with_hooks(
                req,
                &dummy_rustc_verify_spec(),
                uploader,
                RunRustcGuestHooks {
                    slot_bridge: Some(Arc::clone(&bridge) as Arc<dyn HostGuestSlotBridge>),
                    ..Default::default()
                },
                cancel_rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap();
        assert!(matches!(outcome, ExecutionOutcome::Completed { .. }));
        assert!(!client.is_tainted());
        let _ = done_tx.send(());
        srv.await.unwrap();

        let evs = bridge.events.lock().unwrap().clone();
        let raise_idx = evs
            .iter()
            .position(|e| e.starts_with("raise_cpu_max_before_grant:"))
            .expect("missing raise_cpu_max_before_grant event");
        let grant_idx = evs
            .iter()
            .position(|e| e == "guest_received_grant:6")
            .expect("missing guest_received_grant event");
        assert!(
            raise_idx < grant_idx,
            "expected cpu.max raise before grant delivery: {evs:?}"
        );
    }

    // Part B.2: Real ClientVirtualSysroot binary link inside guest bwrap with enable_slot_control = true.
    {
        let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
        let mut ctrl = harness.connect_control().await;
        let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;

        if !caps.supports_gnu_lld || tc.lld_bin.is_none() {
            eprintln!(
                "b3b_e2e_live_slot_reclamation_and_link_boost_bridge_updates_host_slot_bridge: \
                 skipping Part B.2 ClientVirtualSysroot check (supports_gnu_lld={}, lld_bin={:?})",
                caps.supports_gnu_lld, tc.lld_bin
            );
            drop(data_client);
            drop(ctrl);
            harness.shutdown().await;
            return;
        }

        let base_sysroot = build_client_base_sysroot(&tc.info.host_triple)
            .expect("build_client_base_sysroot must succeed on Linux");
        let sysroot_glibc = base_sysroot
            .metadata
            .linux_client_glibc()
            .map(|(major, minor)| GlibcVersion { major, minor });
        let _sysroot_pin = harness
            .host_cas
            .put_bytes(None, false, &base_sysroot.bytes, Duration::from_secs(60))
            .unwrap();
        let main_src = b"fn main() { println!(\"b3b-vsys-slot-control-ok\"); }\n";
        let main_digest = harness
            .host_cas
            .put_bytes(None, false, main_src, Duration::from_secs(60))
            .unwrap();

        let manifest = vec![
            InputFile {
                canonical_path: "src/main.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: main_digest,
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "sysroot".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: base_sysroot.digest,
                symlink_target: String::new(),
            },
        ];
        data_client
            .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
            .await
            .unwrap();

        let mut req = build_rustc_job_req(
            "b3b-vsys-slot-boost",
            &tc,
            vec![
                "--crate-name".to_string(),
                "vsys_boost_bin".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "--emit=dep-info,link".to_string(),
                "--out-dir".to_string(),
                format!("{CANONICAL_PREFIX}/emit"),
                format!("{CANONICAL_PREFIX}/src/main.rs"),
            ],
            manifest,
            LinkMode::ClientVirtualSysroot,
        );
        req.cpu_slots = 4;
        req.enable_slot_control = true;

        let verify_spec = HostRustcVerifySpec {
            link_mode: LinkMode::ClientVirtualSysroot,
            target_triple: tc.info.host_triple.clone(),
            guest_glibc: Some(GlibcVersion {
                major: caps.glibc_major,
                minor: caps.glibc_minor,
            }),
            client_sysroot_glibc: sysroot_glibc,
            expects_darwin_dsym: false,
            enforce_os_dt_needed: false,
        };
        let bridge = Arc::new(MockVmSlotBridge::new(4, 8));
        let uploader = Arc::new(RecordingUploader::default());
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let outcome = data_client
            .run_rustc_job_with_hooks(
                req,
                &verify_spec,
                Arc::clone(&uploader) as Arc<dyn OutputUploader>,
                RunRustcGuestHooks {
                    slot_bridge: Some(Arc::clone(&bridge) as Arc<dyn HostGuestSlotBridge>),
                    ..Default::default()
                },
                cancel_rx,
                JOB_TIMEOUT,
            )
            .await
            .unwrap();
        let (res, inline) = match outcome {
            ExecutionOutcome::Completed {
                result,
                inline_outputs,
                ..
            } => (result, inline_outputs),
            other => panic!("expected Completed for ClientVirtualSysroot link, got {other:?}"),
        };
        assert_eq!(
            res.exit_code,
            0,
            "ClientVirtualSysroot link stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(!data_client.is_tainted());
        assert!(
            !bridge.boost_calls.lock().unwrap().is_empty(),
            "expected real shardc-lld-driver in ClientVirtualSysroot to invoke request_link_boost"
        );

        let exe_out = res
            .outputs
            .iter()
            .find(|o| o.rel_path == "vsys_boost_bin" && o.is_executable)
            .expect("expected vsys_boost_bin output");
        let exe_bytes = extract_verified_output_bytes(exe_out, &inline, &uploader);
        let exe_path = harness.tmp.path().join("vsys_boost_bin");
        fs::write(&exe_path, &exe_bytes).unwrap();
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
        let run_out = Command::new(&exe_path).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "b3b-vsys-slot-control-ok"
        );

        drop(data_client);
        drop(ctrl);
        harness.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3b_e2e_standalone_bitcode_cancel_stream_cleans_up_without_tainting() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
    let guest_glibc = GlibcVersion {
        major: caps.glibc_major,
        minor: caps.glibc_minor,
    };

    // Emit a heavy .rcgu.bc module using rustc so compile_bc_to_obj_in_sandbox takes > 1s at -O3,
    // giving plenty of time for mid-flight CancelStream.
    let bc_dir = harness.tmp.path().join("heavy-bc");
    fs::create_dir_all(&bc_dir).unwrap();
    let heavy_rs = bc_dir.join("heavy.rs");
    let heavy_src = generate_cgu_module_src("heavy_cancel", 160, 140);
    fs::write(&heavy_rs, &heavy_src).unwrap();
    let bc_emit_dir = bc_dir.join("emit");
    fs::create_dir_all(&bc_emit_dir).unwrap();
    let status = Command::new(&tc.rustc_bin)
        .arg("--crate-name")
        .arg("heavy_cancel")
        .arg("--crate-type")
        .arg("rlib")
        .arg("--edition")
        .arg("2021")
        .arg("--emit=llvm-bc")
        .arg("-C")
        .arg("codegen-units=1")
        .arg("-C")
        .arg("no-prepopulate-passes")
        .arg("-C")
        .arg("lto=no")
        .arg("-C")
        .arg("embed-bitcode=yes")
        .arg("--out-dir")
        .arg(&bc_emit_dir)
        .arg(&heavy_rs)
        .status()
        .unwrap();
    assert!(status.success(), "rustc failed emitting heavy .bc");

    let bc_path = fs::read_dir(&bc_emit_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
        .expect("expected emitted .bc file");
    let bc_bytes = fs::read(&bc_path).unwrap();
    assert!(is_llvm_bitcode_bytes(&bc_bytes));
    let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();

    // Prepare a sibling rustc job to execute concurrently on the same GuestDataClient.
    let sib_src = b"pub fn sibling_ok() -> u32 { 77 }\n";
    let sib_digest = harness
        .host_cas
        .put_bytes(None, false, sib_src, Duration::from_secs(60))
        .unwrap();
    let sib_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: sib_digest,
        symlink_target: String::new(),
    }];
    data_client
        .stage_missing_inputs(&sib_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let sib_req = build_rustc_job_req(
        "b3b-sibling-rlib",
        &tc,
        vec![
            "--crate-name".to_string(),
            "sib_ok".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        sib_manifest,
        LinkMode::None,
    );
    let sib_spec = HostRustcVerifySpec {
        link_mode: LinkMode::None,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(guest_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: false,
    };

    let bc_req = RunBitcodeCguJobRequest {
        task_id: "b3b-cancel-bc-task".to_string(),
        parent_job_id: "b3b-cancel-parent".to_string(),
        cgu_id: "heavy_cancel.rcgu".to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: toolchain_sysroot(&tc),
        target_triple: tc.info.host_triple.clone(),
        codegen_spec: Some(
            BitcodeCodeGenSpec {
                opt_level: "3".to_string(),
                embed_bitcode: false,
                ..Default::default()
            }
            .to_proto(),
        ),
        bc_digest,
        bc_raw_size: bc_bytes.len() as u64,
        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
    };

    let (cancel_tx, cancel_rx) = oneshot::channel();
    let dc_bc = data_client.clone();
    let bc_task = tokio::spawn(async move {
        dc_bc
            .run_bitcode_cgu_job(bc_req, &bc_bytes, cancel_rx, JOB_TIMEOUT)
            .await
    });

    let dc_sib = data_client.clone();
    let sib_task = tokio::spawn(async move {
        let up = RecordingUploader::default();
        let (_tx, rx) = oneshot::channel();
        dc_sib
            .run_rustc_job(sib_req, &sib_spec, &up, rx, JOB_TIMEOUT)
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let cancel_started = Instant::now();
    let _ = cancel_tx.send(());

    let bc_res = bc_task
        .await
        .unwrap()
        .expect("cancelled standalone bitcode job must not fail with GuestProtocolViolation");
    let cancel_elapsed = cancel_started.elapsed();
    assert!(
        cancel_elapsed <= GUEST_CANCEL_GRACE,
        "cancelled bitcode job took {cancel_elapsed:?}, exceeding GUEST_CANCEL_GRACE ({GUEST_CANCEL_GRACE:?})"
    );
    match bc_res {
        Err(msg) => assert!(
            msg.contains("cancelled"),
            "expected cancellation message, got {msg:?}"
        ),
        Ok(_) => panic!("expected cancelled bitcode job to return Err(cancelled), got Ok"),
    }

    let sib_outcome = sib_task
        .await
        .unwrap()
        .expect("sibling rustc job must not fail with GuestProtocolViolation");
    match sib_outcome {
        ExecutionOutcome::Completed { result, .. } => {
            assert_eq!(result.exit_code, 0);
            assert!(result.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")));
        }
        other => panic!("expected Completed for sibling rustc job, got {other:?}"),
    }
    assert!(
        !data_client.is_tainted(),
        "cancelling standalone bitcode job must not taint GuestDataClient"
    );

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3b_e2e_adversarial_malicious_guest_b3b_violations_trigger_taint() {
    // (a) Forged non-bitcode bytes in RustcBitcodeCguEmit
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let forged_bc = b"NOT_LLVM_BITCODE_PAYLOAD".to_vec();
            let forged_digest = blake3::hash(&forged_bc).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcBitcodeCguEmitHeader(
                        RustcBitcodeCguEmitHeader {
                            cgu_id: "forged.0.rcgu".to_string(),
                            bc_digest: forged_digest,
                            bc_raw_size: forged_bc.len() as u64,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcBitcodeCguEmitChunk(
                        RustcBitcodeCguEmitChunk {
                            data: forged_bc,
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let mut req = dummy_rustc_job_req("adv-forged-bc-emit");
        req.bitcode_shard_spec = Some(BitcodeShardSpec {
            parent_job_id: "adv-forged-bc-emit".to_string(),
            codegen_spec: Some(BitcodeCodeGenSpec::default().to_proto()),
            explicit_codegen_units: 4,
        });
        let up = Arc::new(RecordingUploader::default());
        let (emit_tx, _emit_rx) = mpsc::unbounded_channel();
        let (_res_tx, res_rx) = mpsc::unbounded_channel();
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job_with_hooks(
                req,
                &dummy_rustc_verify_spec(),
                up,
                RunRustcGuestHooks {
                    bitcode_emit_tx: Some(emit_tx),
                    bitcode_result_rx: Some(res_rx),
                    ..Default::default()
                },
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for forged non-bitcode emit, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (b) RustcPipelinedMetadataHeader with non-.rmeta rel_path ("foo.rlib")
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let payload = b"not-rmeta".to_vec();
            let digest = blake3::hash(&payload).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcPipelinedMetadataHeader(
                        RustcPipelinedMetadataHeader {
                            rel_path: "foo.rlib".to_string(),
                            digest,
                            total_size_bytes: payload.len() as u64,
                            json_artifact_line: b"{}\n".to_vec(),
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let mut req = dummy_rustc_job_req("adv-non-rmeta");
        req.enable_pipelining = true;
        let up = Arc::new(RecordingUploader::default());
        let (pipe_tx, _pipe_rx) = mpsc::channel(4);
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job_with_hooks(
                req,
                &dummy_rustc_verify_spec(),
                up,
                RunRustcGuestHooks {
                    pipelined_tx: Some(pipe_tx),
                    ..Default::default()
                },
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for non-.rmeta rel_path, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (c) RustcSlotRelease attempting to release all held_slots down to 0
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcSlotRelease(RustcSlotRelease {
                        released_slots: 4,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let mut req = dummy_rustc_job_req("adv-slot-release-zero");
        req.cpu_slots = 4;
        req.enable_slot_control = true;
        let up = Arc::new(RecordingUploader::default());
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job_with_hooks(
                req,
                &dummy_rustc_verify_spec(),
                up,
                RunRustcGuestHooks::default(),
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for releasing all held_slots down to 0, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (d) Un-repacked .rlib containing a raw LLVM bitcode .rcgu.o member on a bitcode Shard 0 job
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let raw_bc_member = [LLVM_BITCODE_MAGIC.as_slice(), b"\x00\x00\x00\x00"].concat();
            let bad_rlib = build_ar_archive_with_member("bad.0.rcgu.o", &raw_bc_member);
            let digest = blake3::hash(&bad_rlib).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputHeader(
                        RustcOutputHeader {
                            digest: digest.clone(),
                            is_executable: false,
                            total_size_bytes: bad_rlib.len() as u64,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputChunk(
                        RustcOutputChunk {
                            data: bad_rlib.clone(),
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcJobDone(RustcJobDone {
                        outcome_kind: RustcOutcomeKind::Completed as i32,
                        exit_code: 0,
                        outputs: vec![OutputFile {
                            rel_path: "libbad.rlib".to_string(),
                            digest,
                            size_bytes: bad_rlib.len() as u64,
                            is_executable: false,
                        }],
                        error_or_fallback_reason: String::new(),
                        missing_native_libs: Vec::new(),
                        duration_ms: 2,
                        dtlto_fallback: false,
                        dtlto_telemetry: None,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let mut req = dummy_rustc_job_req("adv-unrepacked-rlib");
        req.bitcode_shard_spec = Some(BitcodeShardSpec {
            parent_job_id: "adv-unrepacked-rlib".to_string(),
            codegen_spec: Some(BitcodeCodeGenSpec::default().to_proto()),
            explicit_codegen_units: 4,
        });
        let up = Arc::new(RecordingUploader::default());
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job_with_hooks(
                req,
                &dummy_rustc_verify_spec(),
                up,
                RunRustcGuestHooks::default(),
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for un-repacked .rlib with raw bitcode .rcgu.o, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (e) BitcodeCguJobDone with invalid object header on ok == true
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let start_req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = start_req.stream_id;
            assert!(matches!(
                start_req.payload,
                Some(data_request::Payload::RunBitcodeCguJob(_))
            ));
            let chunk_req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            assert!(matches!(
                chunk_req.payload,
                Some(data_request::Payload::RunBitcodeCguInputChunk(c)) if c.is_last
            ));

            let forged_obj = b"NOT_AN_ELF_OR_MACHO_OBJECT".to_vec();
            let forged_digest = blake3::hash(&forged_obj).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::BitcodeCguObjectChunk(
                        BitcodeCguObjectChunk {
                            data: forged_obj.clone(),
                            is_last: true,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::BitcodeCguJobDone(
                        BitcodeCguJobDone {
                            ok: true,
                            error: String::new(),
                            obj_digest: forged_digest,
                            obj_raw_size: forged_obj.len() as u64,
                            duration_ms: 1,
                        },
                    )),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let bc_payload = [LLVM_BITCODE_MAGIC.as_slice(), b"\x00\x00\x00\x00"].concat();
        let bc_digest = blake3::hash(&bc_payload).to_hex().to_string();
        let bc_req = RunBitcodeCguJobRequest {
            task_id: "adv-forged-bc-obj".to_string(),
            parent_job_id: "adv-parent".to_string(),
            cgu_id: "cgu0".to_string(),
            toolchain_slot: 0,
            toolchain_dir_override: String::new(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            codegen_spec: Some(BitcodeCodeGenSpec::default().to_proto()),
            bc_digest,
            bc_raw_size: bc_payload.len() as u64,
            timeout_ms: 5_000,
        };
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_bitcode_cgu_job(bc_req, &bc_payload, rx, RPC_TIMEOUT)
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for forged bitcode object header, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }
}
