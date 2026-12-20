#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shardc::cas::{CasKeyMode, CasStore, decode_inline_blob};
use shardc::config::SANDBOX_MODE_LINUX_NS;
use shardc::guest::INTERNAL_GUEST_WORKER_SUBCOMMAND;
use shardc::guest::init::{
    GuestInitConfig, GuestInitOps, RealGuestInitOps, SpawnedGuestWorker, run_guest_init_server,
};
use shardc::guest_proto::{
    BlobKeySpec, ClangJobDone, ClangObjectChunk, DEFAULT_GUEST_BLOB_CHUNK_BYTES, DataRequest,
    DataResponse, FrameError, GUEST_CONTROL_VSOCK_PORT, GUEST_DATA_VSOCK_PORT, GUEST_WORKER_GID,
    GUEST_WORKER_UID, GuestCapabilities, GuestListenAddr, GuestListener, GuestRustDriver,
    GuestStream, MAX_VSOCK_FRAME_BYTES, MountToolchainRequest, ResetCheckRequest,
    RunClangJobRequest, RunRustcJobRequest, RustcJobDone, RustcOutcomeKind, RustcOutputChunk,
    RustcOutputHeader, RustcStdioChunk, SimulatedFirecrackerVsockMux, UnmountToolchainRequest,
    data_request, data_response, read_frame, write_frame,
};
use shardc::proto::{
    CANONICAL_PREFIX, EMPTY_BLAKE3_HEX, ExecuteCRequest, GlibcVersion, InputFile, InputKind,
    LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES, OutputFile, PROTOCOL_VERSION,
};
use shardc::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::clang::is_valid_object_for_target;
use shardc::worker::executor::{
    ExecutionOutcome, OutputUploadEntry, OutputUploadPayload, OutputUploader,
};
use shardc::worker::guest_client::{GuestControlClient, GuestDataClient};
use shardc::worker::guest_verify::{GuestProtocolViolation, HostRustcVerifySpec};
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const JOB_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RUSTC_STDIO_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Default)]
struct TestInitState {
    calls: Vec<String>,
    reset_count: usize,
    mounted_slots: Vec<(u8, u64)>,
    unmounted_slots: Vec<u8>,
    drop_caches_count: usize,
    probe_count: usize,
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
        self.state
            .lock()
            .unwrap()
            .calls
            .push("mount_early".to_string());
        self.real_no_sys.mount_early_filesystems(cfg)
    }

    fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()> {
        self.state
            .lock()
            .unwrap()
            .calls
            .push(format!("set_wall_clock:{wall_clock_unix_ns}"));
        self.real_no_sys.set_wall_clock(wall_clock_unix_ns)
    }

    fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()> {
        self.state
            .lock()
            .unwrap()
            .calls
            .push(format!("reseed_crng:{}", entropy.len()));
        self.real_no_sys.reseed_crng(entropy)
    }

    fn mount_scratch(
        &self,
        device: &Path,
        mount_dir: &Path,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<()> {
        self.state
            .lock()
            .unwrap()
            .calls
            .push("mount_scratch".to_string());
        self.real_no_sys.mount_scratch(device, mount_dir, uid, gid)
    }

    fn setup_delegated_cgroups(
        &self,
        cgroup_root: &Path,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<()> {
        self.state
            .lock()
            .unwrap()
            .calls
            .push("setup_cgroups".to_string());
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
        let mut st = self.state.lock().unwrap();
        st.calls.push(format!("mount_slot:{slot}"));
        st.mounted_slots.push((slot, expected_size_bytes));
        drop(st);
        self.real_no_sys
            .mount_toolchain_slot(slot, device, mount_dir, expected_size_bytes)
    }

    fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(format!("unmount_slot:{slot}"));
        st.unmounted_slots.push(slot);
        drop(st);
        self.real_no_sys.unmount_toolchain_slot(slot, mount_dir)
    }

    fn drop_page_caches(&self) -> anyhow::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.calls.push("drop_caches".to_string());
        st.drop_caches_count += 1;
        drop(st);
        self.real_no_sys.drop_page_caches()
    }

    fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities> {
        let mut st = self.state.lock().unwrap();
        st.calls.push("probe_capabilities".to_string());
        st.probe_count += 1;
        drop(st);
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
            st.calls
                .push(format!("spawn_worker:{scratch_cas_max_bytes}"));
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
    ops: Arc<TestGuestInitOps>,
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
            128 * 1024 * 1024,
        )
        .unwrap();

        Self {
            tmp,
            mux,
            ops,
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
}

#[async_trait::async_trait]
impl OutputUploader for RecordingUploader {
    async fn upload_blob(&self, digest: &str, data: Vec<u8>) -> anyhow::Result<()> {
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
            self.blobs
                .lock()
                .unwrap()
                .insert(entry.digest, (entry.is_executable, bytes));
        }
        Ok(())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_control_reset_check_spawns_worker_and_handles_mount_unmount_drop_caches_probe_and_reconnect()
 {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;

    // 1. ResetCheck spawns real __internal-guest-worker and binds Data port before ResetCheckAck.
    let ack1 = ctrl
        .reset_check(
            ResetCheckRequest {
                wall_clock_unix_ns: 1_700_000_000_000_000_000,
                host_entropy_bytes: vec![0x42; 64],
                scratch_cas_max_bytes: 0,
            },
            RPC_TIMEOUT,
        )
        .await
        .unwrap();
    assert!(ack1.worker_pid > 0);

    let data1 = harness.connect_data().await;
    let q = data1
        .query_present_blobs(
            vec![BlobKeySpec {
                digest: EMPTY_BLAKE3_HEX.to_string(),
                is_executable: false,
                is_tree_bundle: false,
            }],
            RPC_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(q, vec![false]);
    drop(data1);

    // 2. ProbeCapabilities, MountToolchain(0..=3), UnmountToolchain(0), DropCaches.
    let caps = ctrl.probe_capabilities(RPC_TIMEOUT).await.unwrap();
    assert!(!caps.host_triple.is_empty());
    assert!(caps.has_glibc);

    for slot in 0..4u32 {
        let tc_hash = blake3::hash(format!("tc-slot-{slot}").as_bytes())
            .to_hex()
            .to_string();
        let mount_ack = ctrl
            .mount_toolchain(
                MountToolchainRequest {
                    slot,
                    expected_hash: tc_hash,
                    expected_size_bytes: 4096 * (slot as u64 + 1),
                },
                RPC_TIMEOUT,
            )
            .await
            .unwrap();
        assert_eq!(mount_ack.slot, slot);
        assert!(
            mount_ack.mount_path.ends_with(&format!("tc{slot}")),
            "unexpected mount_path {:?}",
            mount_ack.mount_path
        );
    }

    let unmount_ack = ctrl
        .unmount_toolchain(UnmountToolchainRequest { slot: 0 }, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(unmount_ack.slot, 0);

    ctrl.drop_caches(RPC_TIMEOUT).await.unwrap();

    // 3. Disconnect and reconnect (snapshot restore transport reset) and verify control + respawn work cleanly.
    drop(ctrl);
    let mut ctrl2 = harness.connect_control().await;
    let caps2 = ctrl2.probe_capabilities(RPC_TIMEOUT).await.unwrap();
    assert_eq!(caps2.host_triple, caps.host_triple);
    ctrl2.drop_caches(RPC_TIMEOUT).await.unwrap();

    let ack2 = ctrl2
        .reset_check(
            ResetCheckRequest {
                wall_clock_unix_ns: 1_700_000_010_000_000_000,
                host_entropy_bytes: vec![0x99; 32],
                scratch_cas_max_bytes: 128 * 1024 * 1024,
            },
            RPC_TIMEOUT,
        )
        .await
        .unwrap();
    assert_ne!(ack2.worker_pid, ack1.worker_pid);

    let data2 = harness.connect_data().await;
    assert_eq!(
        data2
            .query_present_blobs(
                vec![BlobKeySpec {
                    digest: EMPTY_BLAKE3_HEX.to_string(),
                    is_executable: false,
                    is_tree_bundle: false,
                }],
                RPC_TIMEOUT,
            )
            .await
            .unwrap(),
        vec![false]
    );
    assert!(!data2.is_tainted());
    drop(data2);
    drop(ctrl2);

    {
        let st = harness.ops.state.lock().unwrap();
        assert_eq!(st.reset_count, 2);
        assert_eq!(st.mounted_slots.len(), 4);
        assert_eq!(st.unmounted_slots, vec![0]);
        assert_eq!(st.drop_caches_count, 2);
        assert_eq!(st.probe_count, 2);
        assert_eq!(st.calls.first().map(String::as_str), Some("mount_early"));
    }

    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_query_and_stage_blobs_dedups_regular_exec_zero_byte_and_tree_bundles() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, _caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;

    // Include a multi-chunk regular blob (> 512 KiB), an executable blob, a 0-byte blob, and a TreeBundle.
    let regular_bytes = vec![b'R'; DEFAULT_GUEST_BLOB_CHUNK_BYTES + 17_321];
    let regular_digest = harness
        .host_cas
        .put_bytes(None, false, &regular_bytes, Duration::from_secs(60))
        .unwrap();

    let exec_bytes = b"#!/bin/sh\necho guest-exec\n".to_vec();
    let exec_digest = harness
        .host_cas
        .put_bytes(None, true, &exec_bytes, Duration::from_secs(60))
        .unwrap();

    let empty_digest = harness
        .host_cas
        .put_bytes(None, false, b"", Duration::from_secs(60))
        .unwrap();
    assert_eq!(empty_digest, EMPTY_BLAKE3_HEX);

    let bundle_bytes = encode_tree_bundle(&mut [
        TreeEntry {
            rel_path: "mod_a.rs".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"pub fn a() -> i32 { 7 }\n".to_vec(),
            },
        },
        TreeEntry {
            rel_path: "tool.sh".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: true,
                data: b"#!/bin/sh\nexit 0\n".to_vec(),
            },
        },
    ])
    .unwrap();
    let bundle_digest = harness
        .host_cas
        .put_bytes(None, false, &bundle_bytes, Duration::from_secs(60))
        .unwrap();

    // Include a duplicate InputFile and a Symlink to verify manifest deduplication & symlink skipping.
    let manifest = vec![
        InputFile {
            canonical_path: "src/big.dat".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: regular_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src/big_dup.dat".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: regular_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src/run.sh".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: true,
            digest: exec_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src/empty.txt".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: empty_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: bundle_digest.clone(),
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: "src/link.txt".to_string(),
            kind: InputKind::Symlink as i32,
            is_executable: false,
            digest: String::new(),
            symlink_target: "empty.txt".to_string(),
        },
    ];

    let stats1 = data_client
        .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(stats1.queried, 4);
    assert_eq!(stats1.staged, 4);
    assert_eq!(stats1.reused, 0);
    assert_eq!(
        stats1.staged_bytes,
        (regular_bytes.len() + exec_bytes.len() + bundle_bytes.len()) as u64
    );

    let stats2 = data_client
        .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(stats2.queried, 4);
    assert_eq!(stats2.staged, 0);
    assert_eq!(stats2.reused, 4);
    assert_eq!(stats2.staged_bytes, 0);

    // Verify QueryPresentBlobs distinguishes executable vs non-executable keys cleanly.
    let present = data_client
        .query_present_blobs(
            vec![
                BlobKeySpec {
                    digest: regular_digest.clone(),
                    is_executable: false,
                    is_tree_bundle: false,
                },
                BlobKeySpec {
                    digest: regular_digest,
                    is_executable: true,
                    is_tree_bundle: false,
                },
                BlobKeySpec {
                    digest: exec_digest.clone(),
                    is_executable: true,
                    is_tree_bundle: false,
                },
                BlobKeySpec {
                    digest: exec_digest,
                    is_executable: false,
                    is_tree_bundle: false,
                },
                BlobKeySpec {
                    digest: empty_digest,
                    is_executable: false,
                    is_tree_bundle: false,
                },
                BlobKeySpec {
                    digest: bundle_digest,
                    is_executable: false,
                    is_tree_bundle: true,
                },
            ],
            RPC_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(present, vec![true, false, true, false, true, true]);
    assert!(!data_client.is_tainted());

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_rustc_compile_and_link_inside_guest_bwrap_seccomp_with_host_verification() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
    assert!(caps.has_glibc, "guest must report glibc version");
    let expected_glibc = GlibcVersion {
        major: caps.glibc_major,
        minor: caps.glibc_minor,
    };

    // 1. Compile library crate inside guest bwrap --seccomp.
    let lib_src = b"pub fn greeting() -> &'static str { \"hello from guest bwrap rustc\" }\n";
    let lib_src_digest = harness
        .host_cas
        .put_bytes(None, false, lib_src, Duration::from_secs(60))
        .unwrap();
    let lib_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: lib_src_digest,
        symlink_target: String::new(),
    }];
    let lib_stage = data_client
        .stage_missing_inputs(&lib_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(lib_stage.staged, 1);

    let lib_req = build_rustc_job_req(
        "b3a-rustc-lib",
        &tc,
        vec![
            "--crate-name".to_string(),
            "my_greeter".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        lib_manifest,
        LinkMode::None,
    );
    let lib_verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::None,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(expected_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: false,
    };
    let lib_uploader = RecordingUploader::default();
    let (_cancel_lib_tx, cancel_lib_rx) = oneshot::channel();
    let lib_outcome = data_client
        .run_rustc_job(
            lib_req,
            &lib_verify_spec,
            &lib_uploader,
            cancel_lib_rx,
            JOB_TIMEOUT,
        )
        .await
        .unwrap();

    let (lib_result, lib_inline) = match lib_outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed for guest rlib compile, got {other:?}"),
    };
    assert_eq!(
        lib_result.exit_code,
        0,
        "guest rlib stderr: {}",
        String::from_utf8_lossy(&lib_result.stderr)
    );
    assert_eq!(lib_result.linked_glibc, None);
    assert!(!lib_result.embeds_canonical_src_path);
    let rlib_output = lib_result
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".rlib"))
        .expect("expected .rlib output");
    let rlib_bytes = extract_verified_output_bytes(rlib_output, &lib_inline, &lib_uploader);
    assert_eq!(
        blake3::hash(&rlib_bytes).to_hex().as_str(),
        rlib_output.digest
    );
    let rlib_cas_digest = harness
        .host_cas
        .put_bytes(None, false, &rlib_bytes, Duration::from_secs(60))
        .unwrap();
    assert_eq!(rlib_cas_digest, rlib_output.digest);

    // 2. Compile & link native binary using the .rlib AND embedding file!() (/__shardc__/src/main.rs).
    let bin_src = br#"
extern crate my_greeter;
fn main() {
    println!("{}|{}", my_greeter::greeting(), file!());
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
            canonical_path: format!("out/{}", rlib_output.rel_path),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: rlib_output.digest.clone(),
            symlink_target: String::new(),
        },
    ];
    let bin_stage = data_client
        .stage_missing_inputs(&bin_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(bin_stage.staged, 2);

    let bin_req = build_rustc_job_req(
        "b3a-rustc-bin",
        &tc,
        vec![
            "--crate-name".to_string(),
            "hello_guest_bin".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--extern".to_string(),
            format!(
                "my_greeter={CANONICAL_PREFIX}/out/{}",
                rlib_output.rel_path
            ),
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
        guest_glibc: Some(expected_glibc),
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

    let (bin_result, bin_inline) = match bin_outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed for guest binary link, got {other:?}"),
    };
    assert_eq!(
        bin_result.exit_code,
        0,
        "guest bin stderr: {}",
        String::from_utf8_lossy(&bin_result.stderr)
    );
    assert!(
        bin_result.embeds_canonical_src_path,
        "host verifier must detect /__shardc__/src/main.rs embedded via file!()"
    );

    let exe_output = bin_result
        .outputs
        .iter()
        .find(|o| o.rel_path == "hello_guest_bin")
        .expect("expected hello_guest_bin output");
    assert!(exe_output.is_executable);
    assert!(
        exe_output.size_bytes > MAX_INLINE_OUTPUT_FILE_BYTES as u64,
        "linked Rust binary ({} bytes) should spill and upload via host OutputUploader",
        exe_output.size_bytes
    );
    {
        let uploaded = bin_uploader.blobs.lock().unwrap();
        let (is_exec, bytes) = uploaded
            .get(&exe_output.digest)
            .expect("linked binary must be uploaded via host OutputUploader");
        assert!(*is_exec);
        assert_eq!(bytes.len() as u64, exe_output.size_bytes);
        assert_eq!(blake3::hash(bytes).to_hex().as_str(), exe_output.digest);
        let expected_verneed = shardc::elf::parse_max_glibc_version(bytes)
            .ok()
            .flatten()
            .map(|(major, minor)| GlibcVersion { major, minor })
            .unwrap_or(expected_glibc);
        assert_eq!(
            bin_result.linked_glibc,
            Some(expected_verneed),
            "host verifier must authoritatively set linked_glibc"
        );
        assert!(
            (expected_verneed.major, expected_verneed.minor)
                <= (expected_glibc.major, expected_glibc.minor)
        );
    }

    let exe_bytes = extract_verified_output_bytes(exe_output, &bin_inline, &bin_uploader);
    let exe_path = harness.tmp.path().join("hello_guest_bin");
    fs::write(&exe_path, &exe_bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let run_out = Command::new(&exe_path).output().unwrap();
    assert!(
        run_out.status.success(),
        "compiled binary failed: stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert_eq!(
        stdout.trim(),
        "hello from guest bwrap rustc|/__shardc__/src/main.rs"
    );
    assert!(!data_client.is_tainted());

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_clang_compile_inside_guest_bwrap_seccomp_with_host_object_verification() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;

    let Some(clang_info) = caps.clang.as_ref() else {
        eprintln!(
            "b3a_e2e_clang_compile_inside_guest_bwrap_seccomp_with_host_object_verification: \
             skipping clang compile verification because no clang >= 19 was discovered on guest"
        );
        drop(data_client);
        drop(ctrl);
        harness.shutdown().await;
        return;
    };

    let target_triple = if clang_info.supported_targets.contains(&caps.host_triple) {
        caps.host_triple.clone()
    } else {
        clang_info
            .supported_targets
            .first()
            .expect("discovered clang must support at least one target")
            .clone()
    };

    let c_src = b"int shardc_b3a_clang_add(int x, int y) { return x + y + 1; }\n";
    let c_digest = blake3::hash(c_src).to_hex().to_string();
    let req = RunClangJobRequest {
        job_id: "b3a-clang-e2e-1".to_string(),
        request: Some(ExecuteCRequest {
            protocol_version: PROTOCOL_VERSION,
            target_triple: target_triple.clone(),
            deployment_target: String::new(),
            language: "c".to_string(),
            compile_flags: vec!["-O2".to_string()],
            preprocessed_digest: c_digest,
            preprocessed_size_bytes: c_src.len() as u64,
            inline_preprocessed: None,
            output_rel_path: "add.o".to_string(),
            no_cache: false,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: String::new(),
        }),
        preprocessed_total_bytes: c_src.len() as u64,
        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
        max_object_bytes: 0,
    };

    let (_cancel_tx, cancel_rx) = oneshot::channel();
    let outcome = data_client
        .run_clang_job(req, c_src, cancel_rx, JOB_TIMEOUT)
        .await
        .expect("RunClangJob protocol failed")
        .expect("RunClangJob guest execution error");

    assert_eq!(
        outcome.exit_code,
        0,
        "clang stderr: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    let obj_bytes = outcome
        .object_bytes
        .expect("expected non-empty compiled object");
    assert!(!obj_bytes.is_empty());
    assert!(
        is_valid_object_for_target(&obj_bytes, &target_triple),
        "compiled object must pass ELF ET_REL target validation for {target_triple}"
    );
    assert_eq!(&obj_bytes[0..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([obj_bytes[16], obj_bytes[17]]), 1); // ET_REL
    assert!(!data_client.is_tainted());

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_multiplexed_concurrent_jobs_and_cancel_stream() {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on big-server-vm");
    let tc = first_host_toolchain();
    let harness = GuestHarness::start(SANDBOX_MODE_LINUX_NS).await;
    let mut ctrl = harness.connect_control().await;
    let (_pid, caps, data_client) = harness.reset_and_connect_data(&mut ctrl).await;
    let guest_glibc = GlibcVersion {
        major: caps.glibc_major,
        minor: caps.glibc_minor,
    };

    // 1. Build a tiny proc-macro crate that sleeps for 20s when invoked so the cancelled job
    //    is guaranteed to still be in flight when cancel_tx fires.
    let macro_src = br#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn block_until_cancelled(_input: TokenStream) -> TokenStream {
    std::thread::sleep(std::time::Duration::from_secs(20));
    TokenStream::new()
}
"#;
    let macro_src_digest = harness
        .host_cas
        .put_bytes(None, false, macro_src, Duration::from_secs(60))
        .unwrap();
    let macro_manifest = vec![InputFile {
        canonical_path: "src/lib.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: macro_src_digest,
        symlink_target: String::new(),
    }];
    data_client
        .stage_missing_inputs(&macro_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let macro_req = build_rustc_job_req(
        "b3a-build-slow-macro",
        &tc,
        vec![
            "--crate-name".to_string(),
            "slow_macro".to_string(),
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        macro_manifest,
        LinkMode::WorkerNativeLibc,
    );
    let macro_spec = HostRustcVerifySpec {
        link_mode: LinkMode::WorkerNativeLibc,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(guest_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: true,
    };
    let macro_uploader = RecordingUploader::default();
    let (_cancel_macro_tx, cancel_macro_rx) = oneshot::channel();
    let macro_outcome = data_client
        .run_rustc_job(
            macro_req,
            &macro_spec,
            &macro_uploader,
            cancel_macro_rx,
            JOB_TIMEOUT,
        )
        .await
        .unwrap();
    let (macro_res, macro_inline) = match macro_outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed for slow_macro proc-macro build, got {other:?}"),
    };
    assert_eq!(
        macro_res.exit_code,
        0,
        "slow_macro stderr: {}",
        String::from_utf8_lossy(&macro_res.stderr)
    );
    let macro_out = macro_res
        .outputs
        .iter()
        .find(|o| o.rel_path.ends_with(".so"))
        .expect("expected .so proc-macro output");
    let macro_so_bytes = extract_verified_output_bytes(macro_out, &macro_inline, &macro_uploader);
    let macro_so_digest = harness
        .host_cas
        .put_bytes(
            None,
            macro_out.is_executable,
            &macro_so_bytes,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(macro_so_digest, macro_out.digest);

    // 2. Stage inputs for 1 long-running job (invoking slow_macro::block_until_cancelled!())
    //    and 3 concurrent sibling rlib jobs on the same multiplexed GuestDataClient.
    let slow_src = b"slow_macro::block_until_cancelled!();\npub fn never() {}\n";
    let slow_src_digest = harness
        .host_cas
        .put_bytes(None, false, slow_src, Duration::from_secs(60))
        .unwrap();
    let slow_manifest = vec![
        InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: slow_src_digest,
            symlink_target: String::new(),
        },
        InputFile {
            canonical_path: format!("out/{}", macro_out.rel_path),
            kind: InputKind::Regular as i32,
            is_executable: macro_out.is_executable,
            digest: macro_out.digest.clone(),
            symlink_target: String::new(),
        },
    ];
    data_client
        .stage_missing_inputs(&slow_manifest, &harness.host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let mut sibling_reqs = Vec::new();
    for idx in 0..3usize {
        let src = format!("pub fn sibling_{idx}(v: i32) -> i32 {{ v + {} }}\n", idx + 1);
        let digest = harness
            .host_cas
            .put_bytes(None, false, src.as_bytes(), Duration::from_secs(60))
            .unwrap();
        let manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest,
            symlink_target: String::new(),
        }];
        data_client
            .stage_missing_inputs(&manifest, &harness.host_cas, RPC_TIMEOUT)
            .await
            .unwrap();
        let req = build_rustc_job_req(
            &format!("b3a-sibling-{idx}"),
            &tc,
            vec![
                "--crate-name".to_string(),
                format!("sibling_{idx}"),
                "--crate-type".to_string(),
                "rlib".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "--emit=dep-info,link".to_string(),
                "--out-dir".to_string(),
                format!("{CANONICAL_PREFIX}/emit"),
                format!("{CANONICAL_PREFIX}/src/lib.rs"),
            ],
            manifest,
            LinkMode::None,
        );
        sibling_reqs.push(req);
    }

    let slow_req = build_rustc_job_req(
        "b3a-slow-cancelled",
        &tc,
        vec![
            "--crate-name".to_string(),
            "slow_consumer".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--extern".to_string(),
            format!("slow_macro={CANONICAL_PREFIX}/out/{}", macro_out.rel_path),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/lib.rs"),
        ],
        slow_manifest,
        LinkMode::None,
    );

    let rlib_verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::None,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(guest_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: false,
    };

    let (cancel_slow_tx, cancel_slow_rx) = oneshot::channel();
    let dc_slow = data_client.clone();
    let spec_slow = rlib_verify_spec.clone();
    let slow_task = tokio::spawn(async move {
        let up = RecordingUploader::default();
        dc_slow
            .run_rustc_job(slow_req, &spec_slow, &up, cancel_slow_rx, JOB_TIMEOUT)
            .await
    });

    let mut sibling_tasks = Vec::new();
    for req in sibling_reqs {
        let dc = data_client.clone();
        let spec = rlib_verify_spec.clone();
        sibling_tasks.push(tokio::spawn(async move {
            let up = RecordingUploader::default();
            let (_tx, rx) = oneshot::channel();
            dc.run_rustc_job(req, &spec, &up, rx, JOB_TIMEOUT).await
        }));
    }

    // Cancel the long-running job while siblings are executing concurrently on the same connection.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = cancel_slow_tx.send(());

    let slow_outcome = slow_task
        .await
        .unwrap()
        .expect("cancelled job must not fail with GuestProtocolViolation");
    assert!(
        matches!(slow_outcome, ExecutionOutcome::ExecutionError(ref msg) if msg == "job cancelled"),
        "expected ExecutionError(\"job cancelled\"), got {slow_outcome:?}"
    );

    for (idx, task) in sibling_tasks.into_iter().enumerate() {
        let outcome = task
            .await
            .unwrap()
            .unwrap_or_else(|e| panic!("sibling job {idx} failed with protocol violation: {e}"));
        match outcome {
            ExecutionOutcome::Completed { result, .. } => {
                assert_eq!(result.exit_code, 0, "sibling {idx} failed");
                assert!(
                    result.outputs.iter().any(|o| o.rel_path.ends_with(".rlib")),
                    "sibling {idx} missing .rlib output"
                );
            }
            other => panic!("expected Completed for sibling {idx}, got {other:?}"),
        }
    }

    assert!(
        !data_client.is_tainted(),
        "normal CancelStream must not taint GuestDataClient"
    );

    // Confirm the multiplexed connection remains healthy after cancellation.
    let post_present = data_client
        .query_present_blobs(
            vec![BlobKeySpec {
                digest: macro_so_digest,
                is_executable: macro_out.is_executable,
                is_tree_bundle: false,
            }],
            RPC_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(post_present, vec![true]);
    assert!(!data_client.is_tainted());

    drop(data_client);
    drop(ctrl);
    harness.shutdown().await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3a_e2e_adversarial_malicious_guest_triggers_host_protocol_violation_and_taint() {
    // (a) Forged BLAKE3 digest mismatch on output blob
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let wrong_digest = "a".repeat(64);
            let payload = b"malicious payload".to_vec();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputHeader(
                        RustcOutputHeader {
                            digest: wrong_digest,
                            is_executable: false,
                            total_size_bytes: payload.len() as u64,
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
                            data: payload,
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

        let up = RecordingUploader::default();
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job(
                dummy_rustc_job_req("adv-digest"),
                &dummy_rustc_verify_spec(),
                &up,
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::IntegrityMismatch { .. }),
            "expected IntegrityMismatch, got {err:?}"
        );
        assert!(client.is_tainted());
        assert!(matches!(
            client
                .query_present_blobs(
                    vec![BlobKeySpec {
                        digest: EMPTY_BLAKE3_HEX.to_string(),
                        is_executable: false,
                        is_tree_bundle: false,
                    }],
                    RPC_TIMEOUT,
                )
                .await,
            Err(GuestProtocolViolation::Policy(_))
        ));
        srv.await.unwrap();
    }

    // (b) Streamed > 16 MiB RustcStdioChunk stdout cap breach
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let chunk_count = MAX_RUSTC_STDIO_BYTES / DEFAULT_GUEST_BLOB_CHUNK_BYTES;
            let full_chunk = vec![b's'; DEFAULT_GUEST_BLOB_CHUNK_BYTES];
            for _ in 0..chunk_count {
                if write_frame(
                    &mut stream,
                    &DataResponse {
                        stream_id: sid,
                        payload: Some(data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                            is_stderr: false,
                            data: full_chunk.clone(),
                        })),
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
            }
            let _ = write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcStdioChunk(RustcStdioChunk {
                        is_stderr: false,
                        data: b"exceed-16mib".to_vec(),
                    })),
                },
            )
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let up = RecordingUploader::default();
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job(
                dummy_rustc_job_req("adv-stdio"),
                &dummy_rustc_verify_spec(),
                &up,
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for >16 MiB stdout, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (c) Oversized > MAX_VSOCK_FRAME_BYTES frame header
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let _req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let oversized_len = (MAX_VSOCK_FRAME_BYTES as u32) + 1;
            let _ = stream.write_all(&oversized_len.to_be_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let up = RecordingUploader::default();
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job(
                dummy_rustc_job_req("adv-oversized-frame"),
                &dummy_rustc_verify_spec(),
                &up,
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                GuestProtocolViolation::Framing(FrameError::FrameTooLarge { len, max })
                    if len == MAX_VSOCK_FRAME_BYTES + 1 && max == MAX_VSOCK_FRAME_BYTES
            ),
            "expected Framing(FrameTooLarge), got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }

    // (d) ../escape output rel_path
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = req.stream_id;
            let payload = b"escape".to_vec();
            let digest = blake3::hash(&payload).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::RustcOutputHeader(
                        RustcOutputHeader {
                            digest: digest.clone(),
                            is_executable: false,
                            total_size_bytes: payload.len() as u64,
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
                            data: payload.clone(),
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
                            rel_path: "../escape".to_string(),
                            digest,
                            size_bytes: payload.len() as u64,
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

        let up = RecordingUploader::default();
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_rustc_job(
                dummy_rustc_job_req("adv-path-escape"),
                &dummy_rustc_verify_spec(),
                &up,
                rx,
                RPC_TIMEOUT,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for ../escape rel_path, got {err:?}"
        );
        assert!(client.is_tainted());
        assert!(up.blobs.lock().unwrap().is_empty());
        srv.await.unwrap();
    }

    // (e) Forged ClangJobDone with invalid object header on exit_code == 0
    {
        let (_tmp, _mux, client, srv) = start_adversarial_data_client(|mut stream| async move {
            let start_req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            let sid = start_req.stream_id;
            assert!(matches!(
                start_req.payload,
                Some(data_request::Payload::RunClangJob(_))
            ));
            let chunk_req: DataRequest = read_frame(&mut stream).await.unwrap().unwrap();
            assert!(matches!(
                chunk_req.payload,
                Some(data_request::Payload::RunClangInputChunk(c)) if c.is_last
            ));

            let forged_obj = b"NOT_AN_ELF_OR_MACHO_OBJECT".to_vec();
            let forged_digest = blake3::hash(&forged_obj).to_hex().to_string();
            write_frame(
                &mut stream,
                &DataResponse {
                    stream_id: sid,
                    payload: Some(data_response::Payload::ClangObjectChunk(
                        ClangObjectChunk {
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
                    payload: Some(data_response::Payload::ClangJobDone(ClangJobDone {
                        ok: true,
                        exit_code: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        has_object: true,
                        object_total_bytes: forged_obj.len() as u64,
                        object_blake3: forged_digest,
                        error: String::new(),
                        duration_ms: 1,
                    })),
                },
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        })
        .await;

        let c_src = b"int x(void) { return 0; }\n";
        let c_digest = blake3::hash(c_src).to_hex().to_string();
        let clang_req = RunClangJobRequest {
            job_id: "adv-forged-clang".to_string(),
            request: Some(ExecuteCRequest {
                protocol_version: PROTOCOL_VERSION,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                deployment_target: String::new(),
                language: "c".to_string(),
                compile_flags: Vec::new(),
                preprocessed_digest: c_digest,
                preprocessed_size_bytes: c_src.len() as u64,
                inline_preprocessed: None,
                output_rel_path: "x.o".to_string(),
                no_cache: false,
                session_id: String::new(),
                local_idle_slots: 0,
                prefer_remote_queue: false,
                msvc_compat_version: String::new(),
            }),
            preprocessed_total_bytes: c_src.len() as u64,
            timeout_ms: 5_000,
            max_object_bytes: 0,
        };
        let (_tx, rx) = oneshot::channel();
        let err = client
            .run_clang_job(clang_req, c_src, rx, RPC_TIMEOUT)
            .await
            .unwrap_err();
        assert!(
            matches!(err, GuestProtocolViolation::Policy(_)),
            "expected Policy for forged clang object header, got {err:?}"
        );
        assert!(client.is_tainted());
        srv.await.unwrap();
    }
}
