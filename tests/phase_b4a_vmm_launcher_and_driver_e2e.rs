#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use shardc::cas::{CasStore, decode_inline_blob};
use shardc::config::{
    DEFAULT_VMM_MEMORY_MAX_FRACTION, DEFAULT_VMM_OVERHEAD_MIB, DEFAULT_VM_UID_BASE,
    SANDBOX_MODE_LINUX_NS, default_kvm_kernel_filename_for_arch,
    default_kvm_rootfs_filename_for_arch,
};
use shardc::guest::INTERNAL_GUEST_WORKER_SUBCOMMAND;
use shardc::guest::init::{
    GuestInitConfig, GuestInitOps, RealGuestInitOps, SpawnedGuestWorker, run_guest_init_server,
};
use shardc::guest_proto::{
    GUEST_CONTROL_VSOCK_PORT, GUEST_DATA_VSOCK_PORT, GUEST_TOOLCHAIN_SLOT_COUNT, GUEST_WORKER_GID,
    GUEST_WORKER_UID, GuestCapabilities, GuestListenAddr, GuestRustDriver,
    RunRustcJobRequest, SimulatedFirecrackerVsockMux,
};
use shardc::proto::{
    CANONICAL_PREFIX, GlibcVersion, InputFile, InputKind, LinkMode, MAX_INLINE_OUTPUT_FILE_BYTES,
    OutputFile,
};
use shardc::vmm_launcher::{
    DEFAULT_API_SOCK_READY_TIMEOUT, RealVmmLauncherOps, VmmLauncherConfig, VmmLauncherOps,
    run_vmm_launcher_server,
};
use shardc::worker::bwrap::probe_bwrap_sandbox;
use shardc::worker::erofs_store::{ErofsPacker, ErofsToolchainStore, STUB_EROFS_FILENAME};
use shardc::worker::executor::{ExecutionOutcome, OutputUploadEntry, OutputUploadPayload, OutputUploader};
use shardc::worker::guest_verify::HostRustcVerifySpec;
use shardc::worker::kvm_probe::{
    KvmHostProbeConfig, probe_kvm_host_prerequisites, verify_same_filesystem_dev_ids,
};
use shardc::worker::toolchain::{DiscoveredToolchain, discover_toolchains};
use shardc::worker::vm_driver::{MicroVmDriverConfig, SingleVmFirecrackerDriver};
use shardc::worker::vmm_launcher_proto::{
    LAUNCHER_PROTOCOL_VERSION, SpawnVmMode, SpawnVmParams, VmCgroupStatus, VmmLauncherClient,
};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const SHARDC_BIN: &str = env!("CARGO_BIN_EXE_shardc");
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const BOOT_TIMEOUT: Duration = Duration::from_secs(15);
const JOB_TIMEOUT: Duration = Duration::from_secs(60);

struct TestErofsPacker;

impl ErofsPacker for TestErofsPacker {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
        let payload = format!("mock-erofs:{}", source_dir.display());
        fs::write(output_file, payload.as_bytes())?;
        Ok(())
    }
}

#[derive(Default)]
struct RecordedGuestInitState {
    probe_count: usize,
    reset_count: usize,
    mounted_slots: Vec<(u8, u64)>,
    unmounted_slots: Vec<u8>,
    drop_caches_count: usize,
}

struct E2eGuestInitOps {
    real_no_sys: RealGuestInitOps,
    state: Arc<Mutex<RecordedGuestInitState>>,
}

impl E2eGuestInitOps {
    fn new(state: Arc<Mutex<RecordedGuestInitState>>) -> Self {
        Self {
            real_no_sys: RealGuestInitOps { no_sys_setup: true },
            state,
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

        let mut file = unsafe { fs::File::from_raw_fd(r_fd.as_raw_fd()) };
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

impl GuestInitOps for E2eGuestInitOps {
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
        self.state
            .lock()
            .unwrap()
            .mounted_slots
            .push((slot, expected_size_bytes));
        self.real_no_sys
            .mount_toolchain_slot(slot, device, mount_dir, expected_size_bytes)
    }

    fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()> {
        self.state.lock().unwrap().unmounted_slots.push(slot);
        self.real_no_sys.unmount_toolchain_slot(slot, mount_dir)
    }

    fn drop_page_caches(&self) -> anyhow::Result<()> {
        self.state.lock().unwrap().drop_caches_count += 1;
        self.real_no_sys.drop_page_caches()
    }

    fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities> {
        self.state.lock().unwrap().probe_count += 1;
        self.real_no_sys.probe_capabilities()
    }

    fn spawn_guest_worker(
        &self,
        cfg: &GuestInitConfig,
        scratch_cas_max_bytes: u64,
    ) -> anyhow::Result<SpawnedGuestWorker> {
        self.state.lock().unwrap().reset_count += 1;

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

struct ActiveMockVm {
    fc_task: JoinHandle<()>,
    guest_runtime: Arc<Mutex<Option<MockGuestRuntime>>>,
}

struct MockGuestRuntime {
    mux: SimulatedFirecrackerVsockMux,
    init_shutdown_tx: Option<oneshot::Sender<()>>,
    init_done_rx: mpsc::Receiver<()>,
    init_task: JoinHandle<()>,
}

impl MockGuestRuntime {
    async fn start(
        guest_dir: &Path,
        vsock_mux_path: PathBuf,
        guest_state: Arc<Mutex<RecordedGuestInitState>>,
    ) -> anyhow::Result<Self> {
        fs::create_dir_all(guest_dir)?;
        let control_uds = guest_dir.join("c.sock");
        let data_uds = guest_dir.join("d.sock");
        let _ = fs::remove_file(&control_uds);
        let _ = fs::remove_file(&data_uds);

        let cfg = GuestInitConfig {
            control_listen: GuestListenAddr::Unix {
                path: control_uds.clone(),
            },
            data_listen: GuestListenAddr::Unix {
                path: data_uds.clone(),
            },
            worker_exe: PathBuf::from(SHARDC_BIN),
            scratch_device: PathBuf::from("/dev/vdb"),
            scratch_mount_dir: guest_dir.join("scr"),
            toolchain_mount_base: guest_dir.join("tc"),
            cgroup_root: guest_dir.join("cg"),
            worker_uid: GUEST_WORKER_UID,
            worker_gid: GUEST_WORKER_GID,
            drop_privileges: false,
            mount_early_fs: true,
            worker_sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string(),
            worker_ready_timeout: Duration::from_secs(10),
        };

        let ops: Arc<dyn GuestInitOps> = Arc::new(E2eGuestInitOps::new(guest_state));
        let (init_shutdown_tx, init_shutdown_rx) = oneshot::channel();
        let (init_done_tx, init_done_rx) = mpsc::sync_channel(1);
        let init_task = tokio::spawn(async move {
            let _ = run_guest_init_server(cfg, ops, init_shutdown_rx).await;
            let _ = init_done_tx.send(());
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !control_uds.exists() {
            anyhow::ensure!(
                Instant::now() < deadline,
                "timed out waiting for guest init control UDS {}",
                control_uds.display()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let mux = SimulatedFirecrackerVsockMux::start(vsock_mux_path).await?;
        mux.register_port(GUEST_CONTROL_VSOCK_PORT, control_uds);
        mux.register_port(GUEST_DATA_VSOCK_PORT, data_uds);

        Ok(Self {
            mux,
            init_shutdown_tx: Some(init_shutdown_tx),
            init_done_rx,
            init_task,
        })
    }

    fn shutdown(mut self) {
        if let Some(tx) = self.init_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if self
            .init_done_rx
            .recv_timeout(Duration::from_secs(3))
            .is_err()
        {
            self.init_task.abort();
        }
        drop(self.mux);
    }
}

#[derive(Default)]
struct LauncherOpsTelemetry {
    fchown_calls: Mutex<Vec<(u32, u32)>>,
    fc_requests: Mutex<Vec<(String, String, String)>>,
    killed_vms: Mutex<Vec<String>>,
    guest_state: Arc<Mutex<RecordedGuestInitState>>,
}

struct E2eMockVmmLauncherOps {
    rt: tokio::runtime::Handle,
    guest_root_dir: PathBuf,
    with_real_guest_agent: bool,
    telemetry: Arc<LauncherOpsTelemetry>,
    active_vms: Mutex<HashMap<String, ActiveMockVm>>,
}

impl E2eMockVmmLauncherOps {
    fn new(rt: tokio::runtime::Handle, guest_root_dir: PathBuf, with_real_guest_agent: bool) -> Self {
        Self {
            rt,
            guest_root_dir,
            with_real_guest_agent,
            telemetry: Arc::new(LauncherOpsTelemetry::default()),
            active_vms: Mutex::new(HashMap::new()),
        }
    }
}

impl VmmLauncherOps for E2eMockVmmLauncherOps {
    fn setup_parent_cgroup(&self, _cfg: &VmmLauncherConfig) -> anyhow::Result<()> {
        Ok(())
    }

    fn create_scratch_template(
        &self,
        template_path: &Path,
        _size_mib: u64,
        _mkfs_ext4_path: &Path,
    ) -> anyhow::Result<()> {
        fs::write(template_path, b"mock-ext4-scratch-template")?;
        fs::set_permissions(template_path, fs::Permissions::from_mode(0o444))?;
        Ok(())
    }

    fn clone_scratch_disk(
        &self,
        template_path: &Path,
        dst_path: &Path,
        _size_mib: u64,
        _vm_uid: u32,
        _vm_gid: u32,
    ) -> anyhow::Result<()> {
        let data = fs::read(template_path)?;
        fs::write(dst_path, data)?;
        fs::set_permissions(dst_path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    fn chown_path_nofollow(&self, _path: &Path, _uid: u32, _gid: u32) -> anyhow::Result<()> {
        Ok(())
    }

    fn fchown_file(&self, _file: &File, uid: u32, gid: u32) -> anyhow::Result<()> {
        self.telemetry
            .fchown_calls
            .lock()
            .unwrap()
            .push((uid, gid));
        Ok(())
    }

    fn spawn_jailed_firecracker(
        &self,
        cfg: &VmmLauncherConfig,
        vm_id: &str,
        _vm_uid: u32,
        _vm_gid: u32,
        _mem_size_mib: u32,
        _initial_cpu_slots: u32,
    ) -> anyhow::Result<Child> {
        let exec_name = cfg
            .firecracker_path
            .file_name()
            .context("firecracker_path missing filename")?;
        let chroot_root = cfg
            .chroots_dir()
            .join(exec_name)
            .join(vm_id)
            .join("root");
        let fc_sock_path = chroot_root.join("run/firecracker.socket");
        let _ = fs::remove_file(&fc_sock_path);
        let std_listener = std::os::unix::net::UnixListener::bind(&fc_sock_path)
            .with_context(|| format!("failed binding mock fc socket {}", fc_sock_path.display()))?;
        std_listener.set_nonblocking(true)?;

        let guest_runtime = Arc::new(Mutex::new(None));
        let guest_runtime_c = Arc::clone(&guest_runtime);
        let telemetry = Arc::clone(&self.telemetry);
        let guest_dir = self.guest_root_dir.join(vm_id);
        let vm_id_owned = vm_id.to_string();
        let with_guest = self.with_real_guest_agent;

        let fc_task = self.rt.spawn(async move {
            let listener = UnixListener::from_std(std_listener).unwrap();
            while let Ok((stream, _)) = listener.accept().await {
                let chroot_root = chroot_root.clone();
                let guest_runtime = Arc::clone(&guest_runtime_c);
                let telemetry = Arc::clone(&telemetry);
                let guest_dir = guest_dir.clone();
                let vm_id = vm_id_owned.clone();

                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut req_line = String::new();
                        let Ok(n) = reader.read_line(&mut req_line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let mut parts = req_line.split_whitespace();
                        let Some(method) = parts.next() else {
                            break;
                        };
                        let Some(path) = parts.next() else {
                            break;
                        };

                        let mut content_len = 0usize;
                        loop {
                            let mut hline = String::new();
                            if reader.read_line(&mut hline).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if hline == "\r\n" || hline == "\n" {
                                break;
                            }
                            if let Some((k, v)) = hline.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }

                        let mut body = vec![0u8; content_len];
                        if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let json: serde_json::Value = if body.is_empty() {
                            serde_json::json!({})
                        } else {
                            serde_json::from_slice(&body).unwrap_or_default()
                        };

                        telemetry.fc_requests.lock().unwrap().push((
                            vm_id.clone(),
                            method.to_string(),
                            path.to_string(),
                        ));

                        let mut err_msg: Option<String> = None;

                        if method == "PUT" && path == "/actions" {
                            if json.get("action_type").and_then(|v| v.as_str())
                                == Some("InstanceStart")
                                && with_guest
                            {
                                match MockGuestRuntime::start(
                                    &guest_dir,
                                    chroot_root.join("v.sock"),
                                    Arc::clone(&telemetry.guest_state),
                                )
                                .await
                                {
                                    Ok(rt) => {
                                        *guest_runtime.lock().unwrap() = Some(rt);
                                    }
                                    Err(e) => {
                                        err_msg = Some(format!("failed starting mock guest: {e:#}"));
                                    }
                                }
                            }
                        } else if method == "PUT" && path == "/snapshot/create" {
                            let snap_rel = json["snapshot_path"]
                                .as_str()
                                .unwrap_or("/snapshot/vm.state")
                                .trim_start_matches('/');
                            let mem_rel = json["mem_file_path"]
                                .as_str()
                                .unwrap_or("/snapshot/vm.mem")
                                .trim_start_matches('/');
                            if let Err(e) = fs::write(chroot_root.join(snap_rel), b"fc-vmstate-v1")
                                .and_then(|_| fs::write(chroot_root.join(mem_rel), b"fc-vmmem-v1"))
                            {
                                err_msg = Some(format!("snapshot write failed: {e}"));
                            }
                        } else if method == "PUT" && path == "/snapshot/load" {
                            let snap_rel = json["snapshot_path"]
                                .as_str()
                                .unwrap_or("/snapshot/vm.state")
                                .trim_start_matches('/');
                            let mem_rel = json["mem_backend"]["backend_path"]
                                .as_str()
                                .unwrap_or("/snapshot/vm.mem")
                                .trim_start_matches('/');
                            if !chroot_root.join(snap_rel).is_file()
                                || !chroot_root.join(mem_rel).is_file()
                            {
                                err_msg = Some("snapshot files missing in chroot".to_string());
                            } else if with_guest {
                                match MockGuestRuntime::start(
                                    &guest_dir,
                                    chroot_root.join("v.sock"),
                                    Arc::clone(&telemetry.guest_state),
                                )
                                .await
                                {
                                    Ok(rt) => {
                                        *guest_runtime.lock().unwrap() = Some(rt);
                                    }
                                    Err(e) => {
                                        err_msg = Some(format!("failed starting restored guest: {e:#}"));
                                    }
                                }
                            }
                        } else if method == "PATCH" && path.starts_with("/drives/") {
                            let drive_rel = json["path_on_host"]
                                .as_str()
                                .unwrap_or("")
                                .trim_start_matches('/');
                            if !chroot_root.join(drive_rel).is_file() {
                                err_msg = Some(format!("drive backing {drive_rel} missing"));
                            }
                        }

                        let resp = if let Some(msg) = err_msg {
                            let body_json =
                                serde_json::json!({ "fault_message": msg }).to_string();
                            format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                body_json.len(),
                                body_json
                            )
                        } else {
                            "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
                                .to_string()
                        };
                        if reader.get_mut().write_all(resp.as_bytes()).await.is_err()
                            || reader.get_mut().flush().await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });

        self.active_vms.lock().unwrap().insert(
            vm_id.to_string(),
            ActiveMockVm {
                fc_task,
                guest_runtime,
            },
        );

        let child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(child)
    }

    fn update_vm_cpu_max(
        &self,
        _cfg: &VmmLauncherConfig,
        _vm_id: &str,
        _cpu_slots: u32,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn query_vm_cgroup_status(
        &self,
        _cfg: &VmmLauncherConfig,
        vm_id: &str,
    ) -> anyhow::Result<VmCgroupStatus> {
        let alive = self.active_vms.lock().unwrap().contains_key(vm_id);
        Ok(VmCgroupStatus {
            oom_killed: false,
            alive,
        })
    }

    fn kill_and_remove_vm_cgroup(
        &self,
        _cfg: &VmmLauncherConfig,
        vm_id: &str,
        child: Option<&mut Child>,
    ) -> anyhow::Result<()> {
        if let Some(c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        let vm = self.active_vms.lock().unwrap().remove(vm_id);
        if let Some(vm) = vm {
            vm.fc_task.abort();
            let guest_rt = vm.guest_runtime.lock().unwrap().take();
            if let Some(rt) = guest_rt {
                rt.shutdown();
            }
        }
        self.telemetry
            .killed_vms
            .lock()
            .unwrap()
            .push(vm_id.to_string());
        Ok(())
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

fn short_tmp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("failed creating short TempDir under /tmp")
}

async fn wait_for_socket(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for socket {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn build_mock_launcher_config(root: &Path) -> VmmLauncherConfig {
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let vm_uid_base = if (DEFAULT_VM_UID_BASE..DEFAULT_VM_UID_BASE + 16).contains(&uid) {
        DEFAULT_VM_UID_BASE + 10_000
    } else {
        DEFAULT_VM_UID_BASE
    };
    let kvm_data_dir = root.join("k");
    let base_dir = kvm_data_dir.join("base");
    let kernel_name = default_kvm_kernel_filename_for_arch(std::env::consts::ARCH).unwrap();
    let rootfs_name = default_kvm_rootfs_filename_for_arch(std::env::consts::ARCH).unwrap();

    fs::create_dir_all(kvm_data_dir.join("toolchains")).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(kvm_data_dir.join("chroots")).unwrap();
    fs::write(base_dir.join(kernel_name), b"mock-linux-kernel").unwrap();
    fs::write(base_dir.join(rootfs_name), b"mock-ubuntu-rootfs-erofs").unwrap();

    VmmLauncherConfig {
        socket_path: root.join("vmm.sock"),
        kvm_data_dir,
        kernel_path: base_dir.join(kernel_name),
        rootfs_path: base_dir.join(rootfs_name),
        firecracker_path: root.join("bin/firecracker"),
        jailer_path: root.join("bin/jailer"),
        mkfs_ext4_path: root.join("bin/mkfs.ext4"),
        allowed_worker_uid: uid,
        allowed_worker_gid: gid,
        allow_root_worker: uid == 0,
        vm_uid_base,
        vm_uid_count: 8,
        parent_cgroup_rel: "shardc-vmm-e2e".to_string(),
        vmm_memory_max_fraction: DEFAULT_VMM_MEMORY_MAX_FRACTION,
        vmm_overhead_mib: DEFAULT_VMM_OVERHEAD_MIB,
        api_sock_ready_timeout: DEFAULT_API_SOCK_READY_TIMEOUT,
    }
}

fn write_executable_script(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4a_e2e_launcher_driver_base_snapshot_restore_and_live_toolchain_mount_with_real_guest_agent()
 {
    let _bwrap = probe_bwrap_sandbox(None).expect("bwrap required on test host");
    let tmp = short_tmp_dir("b4a-e2e-");
    let launcher_cfg = build_mock_launcher_config(tmp.path());

    let store =
        ErofsToolchainStore::with_packer(launcher_cfg.toolchains_dir(), Arc::new(TestErofsPacker))
            .unwrap();
    let stub_path = store.ensure_stub_erofs().unwrap();
    assert!(stub_path.is_file());
    assert_eq!(
        stub_path.file_name().and_then(|s| s.to_str()),
        Some(STUB_EROFS_FILENAME)
    );

    let tc = first_host_toolchain();
    let packed = store.ensure_packed_toolchain(&tc).unwrap();
    let tc_hash = packed.image.hash.clone();
    let tc_size = packed.image.size_bytes;

    let ops = Arc::new(E2eMockVmmLauncherOps::new(
        tokio::runtime::Handle::current(),
        tmp.path().join("g"),
        true,
    ));
    let telemetry = Arc::clone(&ops.telemetry);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let srv_handle = tokio::spawn(run_vmm_launcher_server(
        launcher_cfg.clone(),
        Arc::clone(&ops) as Arc<dyn VmmLauncherOps>,
        shutdown_rx,
    ));
    wait_for_socket(&launcher_cfg.socket_path, Duration::from_secs(5)).await;

    let staging_dir = tmp.path().join("host-staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let host_cas = CasStore::open(
        tmp.path().join("host-cas"),
        shardc::cas::CasKeyMode::DigestAndExec,
        64 * 1024 * 1024,
    )
    .unwrap();

    let driver = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
        launcher_socket: launcher_cfg.socket_path.clone(),
        vcpu_count: 2,
        mem_size_mib: 512,
        scratch_size_mib: 512,
        scratch_cas_max_bytes: 256 * 1024 * 1024,
        staging_dir: Some(staging_dir),
        rpc_timeout: RPC_TIMEOUT,
        boot_timeout: BOOT_TIMEOUT,
    });

    // 1. One-time host-boot base snapshot creation & promotion.
    let base_info = driver
        .create_base_snapshot()
        .await
        .expect("create_base_snapshot failed");
    assert_eq!(base_info.vcpu_count, 2);
    assert_eq!(base_info.mem_size_mib, 512);
    assert!(base_info.capabilities.has_glibc);
    assert!(!base_info.capabilities.host_triple.is_empty());

    let promoted_state = launcher_cfg.base_dir().join("snapshot/vm.state");
    let promoted_mem = launcher_cfg.base_dir().join("snapshot/vm.mem");
    assert_eq!(fs::read(&promoted_state).unwrap(), b"fc-vmstate-v1");
    assert_eq!(fs::read(&promoted_mem).unwrap(), b"fc-vmmem-v1");
    assert_eq!(
        fs::symlink_metadata(&promoted_state)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    {
        let gst = telemetry.guest_state.lock().unwrap();
        assert_eq!(gst.probe_count, 1);
        assert_eq!(gst.reset_count, 0, "base snapshot must not run ResetCheck");
        assert_eq!(
            telemetry.fchown_calls.lock().unwrap().as_slice(),
            &[(0, 0), (0, 0), (0, 0), (0, 0)]
        );
    }

    // 2. Restore tenant clone -> ResetCheck spawns real __internal-guest-worker.
    let mut handle = driver
        .restore_tenant_vm("tenant-b4a-e2e", 2)
        .await
        .expect("restore_tenant_vm failed");
    let vm_id = handle.vm_id().to_string();
    let vm_chroot_base = launcher_cfg
        .chroots_dir()
        .join("firecracker")
        .join(&vm_id);
    let vm_chroot_root = vm_chroot_base.join("root");
    assert!(vm_chroot_root.is_dir());
    assert!(!handle.is_tainted());
    assert_eq!(telemetry.guest_state.lock().unwrap().reset_count, 1);

    // 3. Attach EROFS toolchain on slot 0 -> swap hardlink -> PATCH /drives/tc0 -> MountToolchain.
    let guard = store.acquire_mount(&tc_hash).unwrap();
    assert_eq!(store.active_mount_count(&tc_hash), 1);
    let mount_path = handle
        .mount_toolchain_slot(0, guard)
        .await
        .expect("mount_toolchain_slot failed");
    assert!(
        mount_path.ends_with("tc0"),
        "unexpected mount_path {mount_path:?}"
    );
    assert_eq!(handle.mounted_slot_hash(0), Some(tc_hash.as_str()));
    assert_eq!(
        fs::symlink_metadata(vm_chroot_root.join("drives/tc0.erofs"))
            .unwrap()
            .ino(),
        fs::symlink_metadata(&packed.image.path).unwrap().ino(),
        "chroot drives/tc0.erofs must hardlink the packed toolchain image"
    );

    // 4. Stage & compile a real Rust binary inside guest bwrap --seccomp via Data port.
    let bin_src = br#"
fn main() {
    println!("hello from b4a e2e|{}", file!());
}
"#;
    let bin_src_digest = host_cas
        .put_bytes(None, false, bin_src, Duration::from_secs(60))
        .unwrap();
    let manifest = vec![InputFile {
        canonical_path: "src/main.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: bin_src_digest,
        symlink_target: String::new(),
    }];
    let stage_stats = handle
        .data_client()
        .stage_missing_inputs(&manifest, &host_cas, RPC_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(stage_stats.staged, 1);

    let req = RunRustcJobRequest {
        job_id: "b4a-e2e-rustc-bin".to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: toolchain_sysroot(&tc),
        driver: GuestRustDriver::Rustc as i32,
        normalized_args: vec![
            "--crate-name".to_string(),
            "b4a_e2e_bin".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/main.rs"),
        ],
        normalized_env: Vec::new(),
        input_manifest: manifest,
        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
        link_mode: LinkMode::WorkerNativeLibc as i32,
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
    };
    let expected_glibc = GlibcVersion {
        major: base_info.capabilities.glibc_major,
        minor: base_info.capabilities.glibc_minor,
    };
    let verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::WorkerNativeLibc,
        target_triple: tc.info.host_triple.clone(),
        guest_glibc: Some(expected_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: true,
    };
    let uploader = RecordingUploader::default();
    let (_cancel_tx, cancel_rx) = oneshot::channel();
    let outcome = handle
        .data_client()
        .run_rustc_job(req, &verify_spec, &uploader, cancel_rx, JOB_TIMEOUT)
        .await
        .expect("run_rustc_job protocol error");

    let (result, inline_outputs) = match outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed rustc outcome, got {other:?}"),
    };
    assert_eq!(
        result.exit_code,
        0,
        "guest rustc stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.embeds_canonical_src_path);

    let exe_out = result
        .outputs
        .iter()
        .find(|o| o.rel_path == "b4a_e2e_bin")
        .expect("expected linked b4a_e2e_bin output");
    assert!(exe_out.is_executable);
    let exe_bytes = extract_verified_output_bytes(exe_out, &inline_outputs, &uploader);
    let expected_verneed = shardc::elf::parse_max_glibc_version(&exe_bytes)
        .ok()
        .flatten()
        .map(|(major, minor)| GlibcVersion { major, minor })
        .unwrap_or(expected_glibc);
    assert_eq!(result.linked_glibc, Some(expected_verneed));
    assert!(
        (expected_verneed.major, expected_verneed.minor)
            <= (expected_glibc.major, expected_glibc.minor)
    );
    let exe_path = tmp.path().join("b4a_e2e_bin");
    fs::write(&exe_path, &exe_bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let exec_out = Command::new(&exe_path).output().unwrap();
    assert!(
        exec_out.status.success(),
        "compiled binary failed: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&exec_out.stdout).trim(),
        "hello from b4a e2e|/__shardc__/src/main.rs"
    );

    // 5. Unmount toolchain slot -> verify stub restored & EROFS refcount returns to 0.
    handle
        .unmount_toolchain_slot(0)
        .await
        .expect("unmount_toolchain_slot failed");
    assert!(handle.mounted_slot_hash(0).is_none());
    assert_eq!(store.active_mount_count(&tc_hash), 0);
    assert_eq!(
        fs::symlink_metadata(vm_chroot_root.join("drives/tc0.erofs"))
            .unwrap()
            .ino(),
        fs::symlink_metadata(&stub_path).unwrap().ino(),
        "unmounted tc0.erofs must restore hardlink to stub.erofs"
    );

    // 6. Drop caches & destroy VM -> verify chroot cleanup & EROFS refcount remains 0.
    handle.drop_caches().await.expect("drop_caches failed");
    assert!(!handle.is_tainted());
    handle.destroy().await.expect("destroy failed");

    assert!(
        !vm_chroot_base.exists(),
        "VM chroot {} must be completely removed after destroy",
        vm_chroot_base.display()
    );
    assert_eq!(store.active_mount_count(&tc_hash), 0);

    {
        let gst = telemetry.guest_state.lock().unwrap();
        assert_eq!(gst.mounted_slots, vec![(0, tc_size)]);
        assert_eq!(gst.unmounted_slots, vec![0]);
        assert_eq!(gst.drop_caches_count, 1);
    }

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4a_e2e_launcher_rejects_malicious_paths_and_cleans_up_symlink_attack_safely() {
    let tmp = short_tmp_dir("b4a-sec-");
    let launcher_cfg = build_mock_launcher_config(tmp.path());

    let store =
        ErofsToolchainStore::with_packer(launcher_cfg.toolchains_dir(), Arc::new(TestErofsPacker))
            .unwrap();
    store.ensure_stub_erofs().unwrap();
    let valid_hash = "a".repeat(64);
    fs::write(
        launcher_cfg
            .toolchains_dir()
            .join(format!("{valid_hash}.erofs")),
        b"valid-erofs",
    )
    .unwrap();

    let ops = Arc::new(E2eMockVmmLauncherOps::new(
        tokio::runtime::Handle::current(),
        tmp.path().join("g"),
        false,
    ));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let srv_handle = tokio::spawn(run_vmm_launcher_server(
        launcher_cfg.clone(),
        Arc::clone(&ops) as Arc<dyn VmmLauncherOps>,
        shutdown_rx,
    ));
    wait_for_socket(&launcher_cfg.socket_path, Duration::from_secs(5)).await;

    let client = VmmLauncherClient::new(launcher_cfg.socket_path.clone());
    assert_eq!(
        client.ping(RPC_TIMEOUT).await.unwrap(),
        LAUNCHER_PROTOCOL_VERSION
    );

    // 1. SpawnVm rejects invalid vm_ids (traversal, leading dash, empty, slash, oversized).
    let long_id = "x".repeat(65);
    for bad_vm_id in ["../escape", "-bad", "", "a/b", long_id.as_str()] {
        let err = client
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: bad_vm_id.to_string(),
                    mode: SpawnVmMode::BootBase,
                    vcpu_count: 1,
                    mem_size_mib: 256,
                    scratch_size_mib: 256,
                    initial_cpu_slots: 1,
                },
                RPC_TIMEOUT,
            )
            .await
            .expect_err("invalid vm_id must be rejected");
        assert!(
            err.to_string().contains("invalid vm_id"),
            "unexpected error for {bad_vm_id:?}: {err:#}"
        );
    }

    // 2. Spawn a valid VM for SwapToolchainDrive / ConnectVsock / DestroyVm checks.
    let vm_id = "sec-vm-01";
    let spawned = client
        .spawn_vm(
            &SpawnVmParams {
                vm_id: vm_id.to_string(),
                mode: SpawnVmMode::BootBase,
                vcpu_count: 1,
                mem_size_mib: 256,
                scratch_size_mib: 256,
                initial_cpu_slots: 1,
            },
            RPC_TIMEOUT,
        )
        .await
        .expect("spawn_vm failed");
    assert_eq!(spawned.vm_id, vm_id);
    drop(spawned.api_stream);

    // 3. SwapToolchainDrive rejects bad slot, path traversal, non-hex hashes, uppercase hex, and missing images.
    assert!(
        client
            .swap_toolchain_drive(vm_id, GUEST_TOOLCHAIN_SLOT_COUNT, Some(&valid_hash), RPC_TIMEOUT)
            .await
            .is_err()
    );
    let upper_hash = "A".repeat(64);
    let missing_hash = "f".repeat(64);
    for bad_hash in [
        "../evil",
        "../../etc/passwd",
        "not-64-hex",
        "abcd",
        upper_hash.as_str(),
        missing_hash.as_str(),
    ] {
        assert!(
            client
                .swap_toolchain_drive(vm_id, 0, Some(bad_hash), RPC_TIMEOUT)
                .await
                .is_err(),
            "SwapToolchainDrive must reject hash {bad_hash:?}"
        );
    }

    // Valid swap still succeeds.
    client
        .swap_toolchain_drive(vm_id, 0, Some(&valid_hash), RPC_TIMEOUT)
        .await
        .expect("valid SwapToolchainDrive should succeed");

    // 4. ConnectVsock rejects a symlinked v.sock pointing outside chroot without connecting to it.
    let outside_dir = short_tmp_dir("b4a-out-");
    let outside_sock = outside_dir.path().join("outside.sock");
    let outside_listener = std::os::unix::net::UnixListener::bind(&outside_sock).unwrap();
    outside_listener.set_nonblocking(true).unwrap();

    let chroot_root = launcher_cfg
        .chroots_dir()
        .join("firecracker")
        .join(vm_id)
        .join("root");
    symlink(&outside_sock, chroot_root.join("v.sock")).unwrap();

    let vsock_err = client
        .connect_vsock(vm_id, RPC_TIMEOUT)
        .await
        .expect_err("symlinked v.sock must fail closed");
    assert!(
        vsock_err.to_string().contains("not a Unix socket")
            || vsock_err.to_string().contains("InvalidInput")
            || vsock_err.to_string().contains("v.sock"),
        "unexpected symlinked v.sock error: {vsock_err:#}"
    );
    assert!(
        matches!(outside_listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "outside UDS must never receive a connection from symlinked v.sock"
    );
    fs::remove_file(chroot_root.join("v.sock")).unwrap();

    // 5. DestroyVm removes chroot containing symlinks pointing outside <chroots> without touching canaries.
    let canary_file = outside_dir.path().join("canary.txt");
    fs::write(&canary_file, b"do-not-delete-canary").unwrap();
    let canary_nested_dir = outside_dir.path().join("canary-dir");
    fs::create_dir_all(&canary_nested_dir).unwrap();
    let canary_nested_file = canary_nested_dir.join("secret.txt");
    fs::write(&canary_nested_file, b"nested-canary-intact").unwrap();

    symlink(&canary_file, chroot_root.join("escape-file-link")).unwrap();
    symlink(&canary_file, chroot_root.join("drives/escape-drive-link")).unwrap();
    symlink(&canary_nested_dir, chroot_root.join("escape-dir-link")).unwrap();

    client
        .destroy_vm(vm_id, RPC_TIMEOUT)
        .await
        .expect("DestroyVm failed");

    assert!(
        !launcher_cfg.chroots_dir().join("firecracker").join(vm_id).exists(),
        "chroot directory must be completely removed"
    );
    assert_eq!(fs::read(&canary_file).unwrap(), b"do-not-delete-canary");
    assert_eq!(
        fs::read(&canary_nested_file).unwrap(),
        b"nested-canary-intact"
    );

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
}

#[test]
fn b4a_e2e_kvm_probe_fails_closed_on_missing_or_old_firecracker_and_cross_fs() {
    let tmp = short_tmp_dir("b4a-probe-");
    let root = tmp.path();

    let toolchains_dir = root.join("toolchains");
    let base_dir = root.join("base");
    let chroot_base_dir = root.join("chroots");
    fs::create_dir_all(&toolchains_dir).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&chroot_base_dir).unwrap();

    let kernel_path = base_dir.join("vmlinux-x86_64");
    let rootfs_path = base_dir.join("rootfs-x86_64.erofs");
    fs::write(&kernel_path, b"mock-kernel").unwrap();
    fs::write(&rootfs_path, b"mock-rootfs").unwrap();

    let bin_dir = root.join("bin");
    let mock_mkfs_erofs = bin_dir.join("mkfs.erofs");
    let mock_mkfs_ext4 = bin_dir.join("mkfs.ext4");
    let fc_old = bin_dir.join("fc-old");
    let fc_ok = bin_dir.join("fc-ok");
    let jailer_old = bin_dir.join("jailer-old");
    let jailer_ok = bin_dir.join("jailer-ok");
    let jailer_mismatch = bin_dir.join("jailer-1.17");
    let fc_missing = bin_dir.join("fc-missing");

    write_executable_script(&mock_mkfs_erofs, "#!/bin/sh\nexit 0\n");
    write_executable_script(&mock_mkfs_ext4, "#!/bin/sh\nexit 0\n");
    write_executable_script(&fc_old, "#!/bin/sh\necho \"Firecracker v1.16.1\"\n");
    write_executable_script(&fc_ok, "#!/bin/sh\necho \"Firecracker v1.16.2\"\n");
    write_executable_script(&jailer_old, "#!/bin/sh\necho \"Jailer v1.16.1\"\n");
    write_executable_script(&jailer_ok, "#!/bin/sh\necho \"Jailer v1.16.2\"\n");
    write_executable_script(&jailer_mismatch, "#!/bin/sh\necho \"Jailer v1.17.0\"\n");

    let base_cfg = KvmHostProbeConfig {
        toolchains_dir: &toolchains_dir,
        base_dir: &base_dir,
        chroot_base_dir: &chroot_base_dir,
        kernel_path: &kernel_path,
        rootfs_path: &rootfs_path,
        explicit_firecracker: Some(&fc_ok),
        explicit_jailer: Some(&jailer_ok),
        explicit_mkfs_erofs: Some(&mock_mkfs_erofs),
        explicit_mkfs_ext4: Some(&mock_mkfs_ext4),
        check_kvm_device: false,
    };

    // 1. Valid >= 1.16.2 versions & same-FS dirs pass.
    let ok_res = probe_kvm_host_prerequisites(&base_cfg).expect("valid mock KVM probe must pass");
    assert_eq!(ok_res.firecracker_version, (1, 16, 2));
    assert_eq!(ok_res.jailer_version, (1, 16, 2));

    // 2. Missing firecracker fails closed.
    let mut missing_fc_cfg = base_cfg.clone();
    missing_fc_cfg.explicit_firecracker = Some(&fc_missing);
    probe_kvm_host_prerequisites(&missing_fc_cfg).expect_err("missing firecracker must fail");

    // 3. Old Firecracker v1.16.1 fails closed (CVE gate).
    let mut old_fc_cfg = base_cfg.clone();
    old_fc_cfg.explicit_firecracker = Some(&fc_old);
    let old_fc_err = probe_kvm_host_prerequisites(&old_fc_cfg)
        .expect_err("Firecracker v1.16.1 must be rejected");
    assert!(
        old_fc_err.to_string().contains("1.16.1") && old_fc_err.to_string().contains("1.16.2"),
        "unexpected old firecracker error: {old_fc_err:#}"
    );

    // 4. Old Jailer v1.16.1 fails closed.
    let mut old_jailer_cfg = base_cfg.clone();
    old_jailer_cfg.explicit_jailer = Some(&jailer_old);
    let old_jailer_err = probe_kvm_host_prerequisites(&old_jailer_cfg)
        .expect_err("Jailer v1.16.1 must be rejected");
    assert!(
        old_jailer_err.to_string().contains("1.16.1"),
        "unexpected old jailer error: {old_jailer_err:#}"
    );

    // 5. Major.minor mismatch between Firecracker (1.16.2) and Jailer (1.17.0) fails closed.
    let mut mismatch_cfg = base_cfg.clone();
    mismatch_cfg.explicit_jailer = Some(&jailer_mismatch);
    let mismatch_err = probe_kvm_host_prerequisites(&mismatch_cfg)
        .expect_err("mismatched firecracker/jailer major.minor must fail");
    assert!(
        mismatch_err.to_string().contains("match"),
        "unexpected mismatch error: {mismatch_err:#}"
    );

    // 6. Missing kernel fails closed.
    let missing_kernel = base_dir.join("missing-vmlinux");
    let mut missing_kernel_cfg = base_cfg.clone();
    missing_kernel_cfg.kernel_path = &missing_kernel;
    probe_kvm_host_prerequisites(&missing_kernel_cfg).expect_err("missing kernel must fail");

    // 7. Cross-filesystem st_dev check fails closed.
    assert_eq!(
        verify_same_filesystem_dev_ids(&[
            ("toolchains_dir", 101),
            ("base_dir", 101),
            ("chroot_base_dir", 101),
        ])
        .unwrap(),
        101
    );
    let cross_fs_err = verify_same_filesystem_dev_ids(&[
        ("toolchains_dir", 101),
        ("base_dir", 101),
        ("chroot_base_dir", 202),
    ])
    .expect_err("different st_dev must fail closed");
    assert!(
        cross_fs_err.to_string().contains("chroot_base_dir"),
        "unexpected cross-FS error: {cross_fs_err:#}"
    );

    // If the host exposes a separate filesystem at /dev/shm or /var/tmp, also verify real st_dev rejection.
    let root_dev = fs::metadata(&toolchains_dir).unwrap().dev();
    for alt_mount in [Path::new("/dev/shm"), Path::new("/var/tmp")] {
        if let Ok(alt_meta) = fs::metadata(alt_mount)
            && alt_meta.is_dir()
            && alt_meta.dev() != root_dev
        {
            let mut cross_cfg = base_cfg.clone();
            cross_cfg.chroot_base_dir = alt_mount;
            let err = probe_kvm_host_prerequisites(&cross_cfg)
                .expect_err("real cross-FS chroot_base_dir must fail");
            assert!(
                err.to_string().contains("chroot_base_dir"),
                "unexpected real cross-FS error: {err:#}"
            );
            break;
        }
    }
}

#[ignore = "requires /dev/kvm, root/sudo jailer, Firecracker >= 1.16.2, and B2 kernel/rootfs artifacts (run with SHARDC_KVM_E2E=1)"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4a_live_kvm_firecracker_boot_snapshot_restore_mount_erofs_and_compile_rustc() {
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

    let tmp = short_tmp_dir("b4a-kvm-");
    let kvm_data_dir = std::env::var_os("SHARDC_KVM_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp.path().join("k"));
    let toolchains_dir = kvm_data_dir.join("toolchains");
    let base_dir = kvm_data_dir.join("base");
    let chroots_dir = kvm_data_dir.join("chroots");
    fs::create_dir_all(&toolchains_dir).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&chroots_dir).unwrap();

    let probe = probe_kvm_host_prerequisites(&KvmHostProbeConfig {
        toolchains_dir: &toolchains_dir,
        base_dir: &base_dir,
        chroot_base_dir: &chroots_dir,
        kernel_path: &kernel_path,
        rootfs_path: &rootfs_path,
        explicit_firecracker: explicit_fc.as_deref(),
        explicit_jailer: explicit_jailer.as_deref(),
        explicit_mkfs_erofs: explicit_mkfs_erofs.as_deref(),
        explicit_mkfs_ext4: explicit_mkfs_ext4.as_deref(),
        check_kvm_device: true,
    })
    .expect("live KVM host prerequisites failed");

    let store = ErofsToolchainStore::open(toolchains_dir.clone(), Some(&probe.mkfs_erofs_path))
        .expect("failed opening ErofsToolchainStore");
    store.ensure_stub_erofs().expect("ensure_stub_erofs failed");

    let tc = first_host_toolchain();
    let packed = store
        .ensure_packed_toolchain(&tc)
        .expect("failed packing Rust toolchain into EROFS");
    let tc_hash = packed.image.hash.clone();

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let parent_cgroup_rel = format!("shardc-vmm-live-e2e-{}", std::process::id());
    let launcher_cfg = VmmLauncherConfig {
        socket_path: tmp.path().join("vmm.sock"),
        kvm_data_dir: kvm_data_dir.clone(),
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
        parent_cgroup_rel: parent_cgroup_rel.clone(),
        vmm_memory_max_fraction: DEFAULT_VMM_MEMORY_MAX_FRACTION,
        vmm_overhead_mib: DEFAULT_VMM_OVERHEAD_MIB,
        api_sock_ready_timeout: DEFAULT_API_SOCK_READY_TIMEOUT,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let srv_handle = tokio::spawn(run_vmm_launcher_server(
        launcher_cfg.clone(),
        Arc::new(RealVmmLauncherOps),
        shutdown_rx,
    ));
    wait_for_socket(&launcher_cfg.socket_path, Duration::from_secs(5)).await;

    let staging_dir = tmp.path().join("host-staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let host_cas = CasStore::open(
        tmp.path().join("host-cas"),
        shardc::cas::CasKeyMode::DigestAndExec,
        128 * 1024 * 1024,
    )
    .unwrap();

    let driver = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
        launcher_socket: launcher_cfg.socket_path.clone(),
        vcpu_count: 2,
        mem_size_mib: 512,
        scratch_size_mib: 512,
        scratch_cas_max_bytes: 256 * 1024 * 1024,
        staging_dir: Some(staging_dir),
        rpc_timeout: RPC_TIMEOUT,
        boot_timeout: Duration::from_secs(30),
    });

    // 1. Cold-boot Firecracker base VM, probe capabilities, snapshot & promote.
    let base_info = driver
        .create_base_snapshot()
        .await
        .expect("live KVM create_base_snapshot failed");
    assert!(base_info.capabilities.has_glibc);
    assert!(base_info.capabilities.supports_native_linking);

    // 2. Restore tenant clone from base snapshot.
    let mut handle = driver
        .restore_tenant_vm("live-kvm-tenant", 2)
        .await
        .expect("live KVM restore_tenant_vm failed");
    let vm_id = handle.vm_id().to_string();
    let exec_name = probe.firecracker_path.file_name().unwrap();
    let vm_chroot_base = chroots_dir.join(exec_name).join(&vm_id);

    // 3. Attach real packed Rust toolchain EROFS on tc0.
    let guard = store.acquire_mount(&tc_hash).unwrap();
    let mount_path = handle
        .mount_toolchain_slot(0, guard)
        .await
        .expect("live KVM mount_toolchain_slot failed");
    assert_eq!(mount_path, "/run/shardc-tc/tc0");

    // 4. Compile & link a real Rust binary inside the Firecracker microVM using mounted /run/shardc-tc/tc0.
    let bin_src = br#"
fn main() {
    println!("hello from live kvm firecracker|{}", file!());
}
"#;
    let bin_src_digest = host_cas
        .put_bytes(None, false, bin_src, Duration::from_secs(60))
        .unwrap();
    let manifest = vec![InputFile {
        canonical_path: "src/main.rs".to_string(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        digest: bin_src_digest,
        symlink_target: String::new(),
    }];
    handle
        .data_client()
        .stage_missing_inputs(&manifest, &host_cas, RPC_TIMEOUT)
        .await
        .unwrap();

    let req = RunRustcJobRequest {
        job_id: "b4a-live-kvm-rustc".to_string(),
        toolchain_slot: 0,
        toolchain_dir_override: String::new(),
        driver: GuestRustDriver::Rustc as i32,
        normalized_args: vec![
            "--crate-name".to_string(),
            "live_kvm_bin".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            format!("{CANONICAL_PREFIX}/emit"),
            format!("{CANONICAL_PREFIX}/src/main.rs"),
        ],
        normalized_env: Vec::new(),
        input_manifest: manifest,
        timeout_ms: JOB_TIMEOUT.as_millis() as u64,
        link_mode: LinkMode::WorkerNativeLibc as i32,
        target_triple: base_info.capabilities.host_triple.clone(),
        host_triple: base_info.capabilities.host_triple.clone(),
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
    };
    let expected_glibc = GlibcVersion {
        major: base_info.capabilities.glibc_major,
        minor: base_info.capabilities.glibc_minor,
    };
    let verify_spec = HostRustcVerifySpec {
        link_mode: LinkMode::WorkerNativeLibc,
        target_triple: base_info.capabilities.host_triple.clone(),
        guest_glibc: Some(expected_glibc),
        client_sysroot_glibc: None,
        expects_darwin_dsym: false,
        enforce_os_dt_needed: true,
    };
    let uploader = RecordingUploader::default();
    let (_cancel_tx, cancel_rx) = oneshot::channel();
    let outcome = handle
        .data_client()
        .run_rustc_job(req, &verify_spec, &uploader, cancel_rx, JOB_TIMEOUT)
        .await
        .expect("live KVM run_rustc_job failed");
    let (result, inline_outputs) = match outcome {
        ExecutionOutcome::Completed {
            result,
            inline_outputs,
            ..
        } => (result, inline_outputs),
        other => panic!("expected Completed from live KVM rustc, got {other:?}"),
    };
    assert_eq!(
        result.exit_code,
        0,
        "live KVM rustc stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let exe_out = result
        .outputs
        .iter()
        .find(|o| o.rel_path == "live_kvm_bin")
        .expect("expected live_kvm_bin output");
    let exe_bytes = extract_verified_output_bytes(exe_out, &inline_outputs, &uploader);
    let exe_path = tmp.path().join("live_kvm_bin");
    fs::write(&exe_path, &exe_bytes).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let host_exec = Command::new(&exe_path).output().unwrap();
    assert!(
        host_exec.status.success(),
        "live KVM binary failed on host: {}",
        String::from_utf8_lossy(&host_exec.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&host_exec.stdout).trim(),
        "hello from live kvm firecracker|/__shardc__/src/main.rs"
    );

    // 5. Unmount tc0, drop caches, and destroy cleanly.
    handle.unmount_toolchain_slot(0).await.unwrap();
    assert_eq!(store.active_mount_count(&tc_hash), 0);
    handle.drop_caches().await.unwrap();
    handle.destroy().await.unwrap();
    assert!(!vm_chroot_base.exists());

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap().unwrap();
    let _ = fs::remove_dir(Path::new("/sys/fs/cgroup").join(parent_cgroup_rel));
}
