use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;

use crate::guest_proto::{
    GUEST_CONTROL_VSOCK_PORT, GUEST_DATA_VSOCK_PORT, GUEST_TOOLCHAIN_SLOT_COUNT, GuestCapabilities,
    GuestStream, MountToolchainRequest, ResetCheckRequest, UnmountToolchainRequest,
    firecracker_vsock_connect_handshake,
};
use crate::worker::erofs_store::ErofsMountGuard;
use crate::worker::firecracker::{FirecrackerApiClient, FirecrackerMachineConfig};
use crate::worker::guest_client::{GuestControlClient, GuestDataClient};
use crate::worker::guest_verify::GuestProtocolViolation;
use crate::worker::vmm_launcher_proto::{
    SpawnVmMode, SpawnVmParams, VmCgroupStatus, VmmLauncherClient,
};

const VSOCK_HANDSHAKE_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(250);
const BASE_BOOT_VSOCK_RETRY_BACKOFF: Duration = Duration::from_millis(15);
const RESTORE_VSOCK_RETRY_BACKOFF: Duration = Duration::from_millis(10);
const RESTORE_VSOCK_MAX_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct MicroVmDriverConfig {
    pub launcher_socket: PathBuf,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub scratch_size_mib: u64,
    pub scratch_cas_max_bytes: u64,
    pub staging_dir: Option<PathBuf>,
    pub rpc_timeout: Duration,
    pub boot_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct BaseSnapshotInfo {
    pub capabilities: GuestCapabilities,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub boot_duration_ms: u64,
}

pub struct MicroVmHandle {
    vm_id: String,
    tenant_id: String,
    vm_uid: u32,
    vm_gid: u32,
    launcher: VmmLauncherClient,
    fc: FirecrackerApiClient,
    control: GuestControlClient,
    data: GuestDataClient,
    rpc_timeout: Duration,
    control_tainted: bool,
    mounted_slots: [Option<ErofsMountGuard>; GUEST_TOOLCHAIN_SLOT_COUNT as usize],
}

impl fmt::Debug for MicroVmHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicroVmHandle")
            .field("vm_id", &self.vm_id)
            .field("tenant_id", &self.tenant_id)
            .field("vm_uid", &self.vm_uid)
            .field("vm_gid", &self.vm_gid)
            .field("is_tainted", &self.is_tainted())
            .finish()
    }
}

impl MicroVmHandle {
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn vm_uid(&self) -> u32 {
        self.vm_uid
    }

    pub fn vm_gid(&self) -> u32 {
        self.vm_gid
    }

    pub fn data_client(&self) -> &GuestDataClient {
        &self.data
    }

    /// True if EITHER `data_client.is_tainted()` OR `control_tainted` (set on Control `Framing`/`Timeout`
    /// errors, NOT on clean `Policy` errors like `EBUSY` from `unmount_toolchain_slot`).
    pub fn is_tainted(&self) -> bool {
        self.control_tainted || self.data.is_tainted()
    }

    pub fn mounted_slot_hash(&self, slot: u8) -> Option<&str> {
        self.mounted_slots
            .get(usize::from(slot))
            .and_then(|entry| entry.as_ref())
            .map(ErofsMountGuard::hash)
    }

    /// Attaches `guard` into `slot` (`0..4`).
    pub async fn mount_toolchain_slot(
        &mut self,
        slot: u8,
        guard: ErofsMountGuard,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(
            slot < GUEST_TOOLCHAIN_SLOT_COUNT,
            "invalid toolchain slot {slot} (expected 0..{GUEST_TOOLCHAIN_SLOT_COUNT})"
        );
        let slot_idx = usize::from(slot);
        anyhow::ensure!(
            self.mounted_slots[slot_idx].is_none(),
            "toolchain slot {slot} on VM {} already has mounted toolchain {} (must unmount first)",
            self.vm_id,
            self.mounted_slots[slot_idx]
                .as_ref()
                .map_or("", ErofsMountGuard::hash)
        );

        // 1. Swap host-side EROFS hardlink in chroot drives/tc{slot}.erofs.
        self.launcher
            .swap_toolchain_drive(&self.vm_id, slot, Some(guard.hash()), self.rpc_timeout)
            .await
            .with_context(|| format!("failed to swap host drive tc{slot} for VM {}", self.vm_id))?;

        let drive_id = format!("tc{slot}");
        let drive_path = format!("/drives/tc{slot}.erofs");

        // 2. Notify Firecracker to reopen the backing file; roll back to stub on error.
        if let Err(err) = self
            .fc
            .patch_drive(&drive_id, &drive_path, self.rpc_timeout)
            .await
        {
            let _ = self
                .launcher
                .swap_toolchain_drive(&self.vm_id, slot, None, self.rpc_timeout)
                .await;
            return Err(err).with_context(|| {
                format!("failed to PATCH Firecracker drive {drive_id} for VM {}", self.vm_id)
            });
        }

        // 3. Ask guest PID 1 to verify block device size and mount EROFS.
        let mount_req = MountToolchainRequest {
            slot: u32::from(slot),
            expected_hash: guard.hash().to_string(),
            expected_size_bytes: guard.size_bytes(),
        };
        let ack = match self
            .control
            .mount_toolchain(mount_req, self.rpc_timeout)
            .await
        {
            Ok(ack) => ack,
            Err(err) => {
                if is_control_transport_error(&err) {
                    self.control_tainted = true;
                }
                let _ = self
                    .launcher
                    .swap_toolchain_drive(&self.vm_id, slot, None, self.rpc_timeout)
                    .await;
                let _ = self
                    .fc
                    .patch_drive(&drive_id, &drive_path, self.rpc_timeout)
                    .await;
                return Err(err).with_context(|| {
                    format!("guest MountToolchain failed for slot {slot} on VM {}", self.vm_id)
                });
            }
        };

        // 4. Commit guard so refcount remains elevated until unmount or VM destruction.
        self.mounted_slots[slot_idx] = Some(guard);
        Ok(ack.mount_path)
    }

    /// Detaches `slot` (`0..4`).
    pub async fn unmount_toolchain_slot(&mut self, slot: u8) -> anyhow::Result<()> {
        anyhow::ensure!(
            slot < GUEST_TOOLCHAIN_SLOT_COUNT,
            "invalid toolchain slot {slot} (expected 0..{GUEST_TOOLCHAIN_SLOT_COUNT})"
        );
        let slot_idx = usize::from(slot);
        anyhow::ensure!(
            self.mounted_slots[slot_idx].is_some(),
            "toolchain slot {slot} on VM {} is not mounted",
            self.vm_id
        );

        // 1. Ask guest PID 1 to umount /run/shardc-tc/tc{slot}.
        if let Err(err) = self
            .control
            .unmount_toolchain(
                UnmountToolchainRequest {
                    slot: u32::from(slot),
                },
                self.rpc_timeout,
            )
            .await
        {
            if is_control_transport_error(&err) {
                self.control_tainted = true;
            }
            return Err(err).with_context(|| {
                format!(
                    "guest UnmountToolchain failed for slot {slot} on VM {}",
                    self.vm_id
                )
            });
        }

        // 2. Restore stub.erofs hardlink on host; post-unmount failures taint the VM.
        if let Err(err) = self
            .launcher
            .swap_toolchain_drive(&self.vm_id, slot, None, self.rpc_timeout)
            .await
        {
            self.control_tainted = true;
            return Err(err).with_context(|| {
                format!(
                    "failed to restore stub drive tc{slot} after unmount on VM {}",
                    self.vm_id
                )
            });
        }

        // 3. PATCH Firecracker drive to detach the old toolchain inode.
        let drive_id = format!("tc{slot}");
        let drive_path = format!("/drives/tc{slot}.erofs");
        if let Err(err) = self
            .fc
            .patch_drive(&drive_id, &drive_path, self.rpc_timeout)
            .await
        {
            self.control_tainted = true;
            return Err(err).with_context(|| {
                format!(
                    "failed to PATCH stub drive {drive_id} after unmount on VM {}",
                    self.vm_id
                )
            });
        }

        // 4. Drop ErofsMountGuard (triggers deferred GC unlink if pending).
        self.mounted_slots[slot_idx].take();
        Ok(())
    }

    pub async fn update_cpu_max(&self, cpu_slots: u32) -> anyhow::Result<()> {
        self.launcher
            .update_vm_cpu_max(&self.vm_id, cpu_slots.max(1), self.rpc_timeout)
            .await
    }

    /// Asks guest PID 1 to drop clean page caches; sets `control_tainted = true` on `Framing`/`Timeout` errors.
    pub async fn drop_caches(&mut self) -> anyhow::Result<()> {
        match self.control.drop_caches(self.rpc_timeout).await {
            Ok(_ack) => Ok(()),
            Err(err) => {
                if is_control_transport_error(&err) {
                    self.control_tainted = true;
                }
                Err(err).with_context(|| format!("guest DropCaches failed on VM {}", self.vm_id))
            }
        }
    }

    pub async fn query_cgroup_status(&self) -> anyhow::Result<VmCgroupStatus> {
        self.launcher
            .query_vm_cgroup_status(&self.vm_id, self.rpc_timeout)
            .await
    }

    pub async fn destroy(mut self) -> anyhow::Result<()> {
        let res = self
            .launcher
            .destroy_vm(&self.vm_id, self.rpc_timeout)
            .await;
        // Release all mounted toolchain guards after VM teardown completes.
        for slot in &mut self.mounted_slots {
            slot.take();
        }
        res
    }
}

#[derive(Debug, Clone)]
pub struct SingleVmFirecrackerDriver {
    cfg: MicroVmDriverConfig,
    launcher: VmmLauncherClient,
}

impl SingleVmFirecrackerDriver {
    pub fn new(cfg: MicroVmDriverConfig) -> Self {
        let launcher = VmmLauncherClient::new(cfg.launcher_socket.clone());
        Self { cfg, launcher }
    }

    /// - x86_64: `"console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init"` (NO `acpi=off`!)
    /// - aarch64: `"console=ttyAMA0 reboot=k panic=1 root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init"`
    pub fn default_boot_args_for_arch(arch: &str) -> anyhow::Result<&'static str> {
        match arch {
            "x86_64" => Ok(
                "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init",
            ),
            "aarch64" => Ok(
                "console=ttyAMA0 reboot=k panic=1 root=/dev/vda rootfstype=erofs ro init=/usr/local/bin/shardc-guest-init",
            ),
            other => anyhow::bail!(
                "unsupported Firecracker guest architecture {other:?} (expected x86_64 or aarch64)"
            ),
        }
    }

    /// Generates compact valid `vm_id` (`"{prefix}-{16_hex_chars}"`, 19–21 chars total) so
    /// `<chroots>/firecracker/<vm_id>/root/run/firecracker.socket` stays well under Linux's 108-byte `sun_path` cap.
    pub fn generate_vm_id(prefix: &str) -> String {
        let bytes = uuid::Uuid::new_v4();
        let suffix = u64::from_le_bytes(
            bytes.as_bytes()[..8]
                .try_into()
                .expect("UUID slice is 8 bytes"),
        );
        format!("{prefix}-{suffix:016x}")
    }

    /// One-time host-boot base snapshot creation (~400ms).
    pub async fn create_base_snapshot(&self) -> anyhow::Result<BaseSnapshotInfo> {
        let boot_started = Instant::now();
        let boot_args = Self::default_boot_args_for_arch(std::env::consts::ARCH)?;

        self.launcher
            .ensure_scratch_template(self.cfg.scratch_size_mib, self.cfg.boot_timeout)
            .await
            .context("failed to ensure base scratch template")?;

        let boot_id = Self::generate_vm_id("boot");
        let spawned = self
            .launcher
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: boot_id.clone(),
                    mode: SpawnVmMode::BootBase,
                    vcpu_count: self.cfg.vcpu_count,
                    mem_size_mib: self.cfg.mem_size_mib,
                    scratch_size_mib: self.cfg.scratch_size_mib,
                    initial_cpu_slots: 1,
                },
                self.cfg.boot_timeout,
            )
            .await
            .with_context(|| format!("failed to spawn boot base VM {boot_id}"))?;

        let result = self
            .run_boot_base_and_snapshot(&boot_id, boot_args, spawned.api_stream, boot_started)
            .await;

        let destroy_res = self
            .launcher
            .destroy_vm(&boot_id, self.cfg.rpc_timeout)
            .await;

        match result {
            Ok(info) => {
                destroy_res.with_context(|| {
                    format!("failed to destroy base-boot VM {boot_id} after snapshot promotion")
                })?;
                Ok(info)
            }
            Err(err) => {
                if let Err(destroy_err) = destroy_res {
                    tracing::warn!(
                        vm_id = %boot_id,
                        error = %destroy_err,
                        "failed to clean up base-boot VM after error"
                    );
                }
                Err(err)
            }
        }
    }

    async fn run_boot_base_and_snapshot(
        &self,
        boot_id: &str,
        boot_args: &str,
        api_stream: tokio::net::UnixStream,
        boot_started: Instant,
    ) -> anyhow::Result<BaseSnapshotInfo> {
        let mut fc = FirecrackerApiClient::from_stream(api_stream);
        let rpc_t = self.cfg.rpc_timeout;

        // Exact Firecracker registration order guarantees /dev/vda../dev/vdf.
        fc.put_machine_config(
            &FirecrackerMachineConfig {
                vcpu_count: self.cfg.vcpu_count,
                mem_size_mib: self.cfg.mem_size_mib,
                smt: false,
                track_dirty_pages: false,
            },
            rpc_t,
        )
        .await?;
        fc.put_boot_source("/kernel", boot_args, rpc_t).await?;
        fc.put_drive("rootfs", "/drives/rootfs.erofs", true, true, rpc_t)
            .await?;
        fc.put_drive("scratch", "/drives/scratch.ext4", false, false, rpc_t)
            .await?;
        for slot in 0..GUEST_TOOLCHAIN_SLOT_COUNT {
            fc.put_drive(
                &format!("tc{slot}"),
                &format!("/drives/tc{slot}.erofs"),
                false,
                true,
                rpc_t,
            )
            .await?;
        }
        fc.put_vsock(3, "./v.sock", rpc_t).await?;
        fc.put_balloon(0, false, 0, true, rpc_t).await?;
        fc.put_entropy(rpc_t).await?;
        fc.instance_start(rpc_t).await?;

        // Probe capabilities over Control port 5200 (NEVER ResetCheck during base boot).
        let ctrl_stream = connect_vsock_port_with_retry(
            &self.launcher,
            boot_id,
            GUEST_CONTROL_VSOCK_PORT,
            self.cfg.boot_timeout,
            rpc_t,
            BASE_BOOT_VSOCK_RETRY_BACKOFF,
        )
        .await
        .with_context(|| format!("failed connecting to control port on base VM {boot_id}"))?;

        let mut ctrl = GuestControlClient::from_stream(GuestStream::Unix(ctrl_stream));
        let capabilities = ctrl
            .probe_capabilities(rpc_t)
            .await
            .with_context(|| format!("ProbeCapabilities failed on base VM {boot_id}"))?;
        drop(ctrl);

        fc.pause_vm(rpc_t).await?;
        fc.create_snapshot("/snapshot/vm.state", "/snapshot/vm.mem", rpc_t)
            .await?;
        self.launcher
            .promote_base_snapshot(boot_id, rpc_t)
            .await
            .with_context(|| format!("PromoteBaseSnapshot failed for base VM {boot_id}"))?;

        let boot_duration_ms = u64::try_from(boot_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(BaseSnapshotInfo {
            capabilities,
            vcpu_count: self.cfg.vcpu_count,
            mem_size_mib: self.cfg.mem_size_mib,
            boot_duration_ms,
        })
    }

    /// Restores a fresh per-tenant clone (~5–30ms).
    pub async fn restore_tenant_vm(
        &self,
        tenant_id: &str,
        initial_cpu_slots: u32,
    ) -> anyhow::Result<MicroVmHandle> {
        anyhow::ensure!(!tenant_id.is_empty(), "tenant_id must not be empty");

        let vm_id = Self::generate_vm_id("vm");
        let spawned = self
            .launcher
            .spawn_vm(
                &SpawnVmParams {
                    vm_id: vm_id.clone(),
                    mode: SpawnVmMode::RestoreClone,
                    vcpu_count: self.cfg.vcpu_count,
                    mem_size_mib: self.cfg.mem_size_mib,
                    scratch_size_mib: self.cfg.scratch_size_mib,
                    initial_cpu_slots: initial_cpu_slots.max(1),
                },
                self.cfg.boot_timeout,
            )
            .await
            .with_context(|| format!("failed to spawn clone VM {vm_id} for tenant {tenant_id}"))?;

        match self
            .finish_restore_clone(&vm_id, tenant_id, spawned.vm_uid, spawned.vm_gid, spawned.api_stream)
            .await
        {
            Ok(handle) => Ok(handle),
            Err(err) => {
                if let Err(destroy_err) = self
                    .launcher
                    .destroy_vm(&vm_id, self.cfg.rpc_timeout)
                    .await
                {
                    tracing::warn!(
                        vm_id = %vm_id,
                        tenant_id = %tenant_id,
                        error = %destroy_err,
                        "failed to destroy VM after mid-restore error"
                    );
                }
                Err(err)
            }
        }
    }

    async fn finish_restore_clone(
        &self,
        vm_id: &str,
        tenant_id: &str,
        vm_uid: u32,
        vm_gid: u32,
        api_stream: tokio::net::UnixStream,
    ) -> anyhow::Result<MicroVmHandle> {
        let rpc_t = self.cfg.rpc_timeout;
        let vsock_timeout = self.cfg.boot_timeout.min(RESTORE_VSOCK_MAX_WAIT);

        let mut fc = FirecrackerApiClient::from_stream(api_stream);
        fc.load_snapshot("/snapshot/vm.state", "/snapshot/vm.mem", true, rpc_t)
            .await
            .with_context(|| format!("load_snapshot failed on VM {vm_id}"))?;

        let ctrl_stream = connect_vsock_port_with_retry(
            &self.launcher,
            vm_id,
            GUEST_CONTROL_VSOCK_PORT,
            vsock_timeout,
            rpc_t,
            RESTORE_VSOCK_RETRY_BACKOFF,
        )
        .await
        .with_context(|| format!("failed connecting to control port on restored VM {vm_id}"))?;

        let mut control = GuestControlClient::from_stream(GuestStream::Unix(ctrl_stream));
        let reset_req = ResetCheckRequest {
            wall_clock_unix_ns: current_wall_clock_unix_ns()?,
            host_entropy_bytes: host_csprng_64_bytes()?,
            scratch_cas_max_bytes: self.cfg.scratch_cas_max_bytes,
        };
        control
            .reset_check(reset_req, rpc_t)
            .await
            .with_context(|| format!("ResetCheck failed on restored VM {vm_id}"))?;

        let data_stream = connect_vsock_port_with_retry(
            &self.launcher,
            vm_id,
            GUEST_DATA_VSOCK_PORT,
            vsock_timeout,
            rpc_t,
            RESTORE_VSOCK_RETRY_BACKOFF,
        )
        .await
        .with_context(|| format!("failed connecting to data port on restored VM {vm_id}"))?;

        let data = GuestDataClient::from_stream(
            GuestStream::Unix(data_stream),
            self.cfg.staging_dir.clone(),
        );

        Ok(MicroVmHandle {
            vm_id: vm_id.to_string(),
            tenant_id: tenant_id.to_string(),
            vm_uid,
            vm_gid,
            launcher: self.launcher.clone(),
            fc,
            control,
            data,
            rpc_timeout: rpc_t,
            control_tainted: false,
            mounted_slots: Default::default(),
        })
    }
}

fn is_control_transport_error(err: &GuestProtocolViolation) -> bool {
    matches!(
        err,
        GuestProtocolViolation::Framing(_) | GuestProtocolViolation::Timeout(_)
    )
}

async fn connect_vsock_port_with_retry(
    launcher: &VmmLauncherClient,
    vm_id: &str,
    port: u32,
    total_timeout: Duration,
    rpc_timeout: Duration,
    backoff: Duration,
) -> anyhow::Result<tokio::net::UnixStream> {
    let deadline = tokio::time::Instant::now() + total_timeout.max(Duration::from_millis(1));
    let mut last_err: Option<anyhow::Error> = None;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| {
                anyhow::anyhow!("timed out waiting for vsock port {port} on VM {vm_id}")
            }));
        }

        let remaining = deadline.saturating_duration_since(now);
        let connect_timeout = remaining.min(rpc_timeout.max(Duration::from_millis(1)));

        match launcher.connect_vsock(vm_id, connect_timeout).await {
            Ok(mut stream) => {
                let rem_hs = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem_hs.is_zero() {
                    last_err = Some(anyhow::anyhow!(
                        "timed out before vsock handshake on port {port} for VM {vm_id}"
                    ));
                    break;
                }
                let hs_timeout = rem_hs.min(VSOCK_HANDSHAKE_ATTEMPT_TIMEOUT);
                match firecracker_vsock_connect_handshake(&mut stream, port, hs_timeout).await {
                    Ok(_) => return Ok(stream),
                    Err(err) => {
                        last_err = Some(anyhow::Error::from(err).context(format!(
                            "vsock CONNECT {port} handshake failed on VM {vm_id}"
                        )));
                    }
                }
            }
            Err(err) => {
                last_err = Some(err.context(format!(
                    "launcher ConnectVsock failed for VM {vm_id} (port {port})"
                )));
            }
        }

        let rem_sleep = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem_sleep.is_zero() {
            break;
        }
        tokio::time::sleep(rem_sleep.min(backoff)).await;
    }

    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("timed out waiting for vsock port {port} on VM {vm_id}")
    }))
}

fn current_wall_clock_unix_ns() -> anyhow::Result<u64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("host system clock is before UNIX_EPOCH")?;
    let ns = u64::try_from(dur.as_nanos()).context("system clock nanoseconds overflowed u64")?;
    anyhow::ensure!(ns > 0, "wall_clock_unix_ns must be > 0");
    Ok(ns)
}

fn host_csprng_64_bytes() -> anyhow::Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = vec![0u8; 64];
        let mut offset = 0usize;
        while offset < buf.len() {
            let rc = unsafe {
                libc::getrandom(
                    buf[offset..].as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() - offset,
                    0,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("libc::getrandom failed");
            }
            if rc == 0 {
                anyhow::bail!("libc::getrandom returned 0 bytes");
            }
            offset += rc as usize;
        }
        Ok(buf)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::io::Read as _;
        let mut file =
            std::fs::File::open("/dev/urandom").context("failed to open /dev/urandom")?;
        let mut buf = vec![0u8; 64];
        file.read_exact(&mut buf)
            .context("failed to read 64 bytes from /dev/urandom")?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        anyhow::bail!("host CSPRNG is only supported on Unix")
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::os::unix::io::AsRawFd as _;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    use crate::guest_proto::{
        ControlRequest, ControlResponse, DropCachesAck, MountToolchainAck, ResetCheckAck,
        UnmountToolchainAck, control_request, control_response, read_frame, write_frame,
    };
    use crate::proto::ToolchainInfo;
    use crate::worker::erofs_store::{ErofsPacker, ErofsToolchainStore};
    use crate::worker::toolchain::DiscoveredToolchain;
    use crate::worker::vmm_launcher_proto::{
        LAUNCHER_PROTOCOL_VERSION, LauncherRequest, LauncherResponse, MAX_LAUNCHER_FRAME_BYTES,
        is_valid_vm_id, recv_msg_with_optional_fd, send_msg_with_optional_fd,
    };

    struct TestPacker;

    impl ErofsPacker for TestPacker {
        fn pack_dir(&self, _source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
            std::fs::write(output_file, b"mock-erofs-image-payload")?;
            Ok(())
        }
    }

    fn make_test_toolchain(sysroot: &Path) -> DiscoveredToolchain {
        let bin_dir = sysroot.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join("rustc"), b"#!/bin/sh\n").unwrap();
        DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0-nightly".to_string(),
                commit_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
                commit_date: "2026-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1.0".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: true,
                llvm_targets: vec!["x86-64".to_string()],
                parallel_frontend_supported: true,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            },
            rustc_bin: bin_dir.join("rustc"),
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: Some("nightly-2026-10-01".to_string()),
        }
    }

    #[derive(Default)]
    struct MockVmBehavior {
        fail_fc_patch_drive: AtomicBool,
        fail_fc_pause: AtomicBool,
        fail_reset_check: AtomicBool,
        unmount_busy: AtomicBool,
        drop_caches_timeout: AtomicBool,
        fail_swap_on_unmount: AtomicBool,
    }

    #[derive(Default)]
    struct MockRecordedState {
        launcher_ops: Vec<String>,
        fc_calls: Vec<(String, String, serde_json::Value)>,
        control_ops: Vec<String>,
        reset_checks: Vec<ResetCheckRequest>,
        destroyed_vms: Vec<String>,
        promoted_boot_ids: Vec<String>,
        swap_calls: Vec<(String, u8, Option<String>)>,
        cpu_updates: Vec<(String, u32)>,
        vm_modes: HashMap<String, SpawnVmMode>,
    }

    struct MockHarness {
        socket_path: PathBuf,
        state: Arc<Mutex<MockRecordedState>>,
        behavior: Arc<MockVmBehavior>,
        accept_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockHarness {
        fn drop(&mut self) {
            self.accept_task.abort();
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    impl MockHarness {
        fn start(socket_path: PathBuf) -> Self {
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).unwrap();
            let state = Arc::new(Mutex::new(MockRecordedState::default()));
            let behavior = Arc::new(MockVmBehavior::default());

            let state_c = Arc::clone(&state);
            let behavior_c = Arc::clone(&behavior);
            let accept_task = tokio::spawn(async move {
                let mut next_uid = 300_000u32;
                let mut vsock_socks: HashMap<String, PathBuf> = HashMap::new();
                let mut fc_socks: HashMap<String, PathBuf> = HashMap::new();
                let temp_dir = tempfile::tempdir().unwrap();

                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let std_stream = stream.into_std().unwrap();
                    std_stream.set_nonblocking(false).unwrap();
                    let (req_bytes, _) =
                        recv_msg_with_optional_fd(std_stream.as_raw_fd(), MAX_LAUNCHER_FRAME_BYTES)
                            .unwrap();
                    let req: LauncherRequest = serde_json::from_slice(&req_bytes).unwrap();

                    match req {
                        LauncherRequest::Ping => {
                            let resp = serde_json::to_vec(&LauncherResponse::Pong {
                                protocol_version: LAUNCHER_PROTOCOL_VERSION,
                            })
                            .unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::EnsureScratchTemplate { size_mib } => {
                            state_c
                                .lock()
                                .unwrap()
                                .launcher_ops
                                .push(format!("EnsureScratchTemplate({size_mib})"));
                            let resp = serde_json::to_vec(&LauncherResponse::Ok).unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::SpawnVm {
                            vm_id,
                            mode,
                            initial_cpu_slots,
                            ..
                        } => {
                            let vm_uid = next_uid;
                            let vm_gid = next_uid;
                            next_uid += 1;

                            let fc_sock = temp_dir.path().join(format!("{vm_id}-fc.sock"));
                            let vsock_sock = temp_dir.path().join(format!("{vm_id}-v.sock"));
                            fc_socks.insert(vm_id.clone(), fc_sock.clone());
                            vsock_socks.insert(vm_id.clone(), vsock_sock.clone());

                            {
                                let mut s = state_c.lock().unwrap();
                                s.launcher_ops.push(format!(
                                    "SpawnVm({vm_id},{mode:?},cpu={initial_cpu_slots})"
                                ));
                                s.vm_modes.insert(vm_id.clone(), mode);
                            }

                            spawn_mock_firecracker_server(
                                fc_sock.clone(),
                                Arc::clone(&state_c),
                                Arc::clone(&behavior_c),
                            );
                            spawn_mock_vsock_mux(
                                vsock_sock,
                                Arc::clone(&state_c),
                                Arc::clone(&behavior_c),
                            );

                            let api_client =
                                std::os::unix::net::UnixStream::connect(&fc_sock).unwrap();
                            let resp = serde_json::to_vec(&LauncherResponse::Spawned {
                                vm_id,
                                vm_uid,
                                vm_gid,
                            })
                            .unwrap();
                            send_msg_with_optional_fd(
                                std_stream.as_raw_fd(),
                                &resp,
                                Some(api_client.as_raw_fd()),
                            )
                            .unwrap();
                        }
                        LauncherRequest::ConnectVsock { vm_id } => {
                            state_c
                                .lock()
                                .unwrap()
                                .launcher_ops
                                .push(format!("ConnectVsock({vm_id})"));
                            let vsock_path = vsock_socks.get(&vm_id).cloned().unwrap();
                            let vsock_client =
                                std::os::unix::net::UnixStream::connect(&vsock_path).unwrap();
                            let resp = serde_json::to_vec(&LauncherResponse::Ok).unwrap();
                            send_msg_with_optional_fd(
                                std_stream.as_raw_fd(),
                                &resp,
                                Some(vsock_client.as_raw_fd()),
                            )
                            .unwrap();
                        }
                        LauncherRequest::PromoteBaseSnapshot { boot_vm_id } => {
                            let mut s = state_c.lock().unwrap();
                            s.launcher_ops
                                .push(format!("PromoteBaseSnapshot({boot_vm_id})"));
                            s.promoted_boot_ids.push(boot_vm_id);
                            let resp = serde_json::to_vec(&LauncherResponse::Ok).unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::SwapToolchainDrive {
                            vm_id,
                            slot,
                            erofs_hash,
                        } => {
                            let should_fail = erofs_hash.is_none()
                                && behavior_c.fail_swap_on_unmount.load(Ordering::SeqCst);
                            {
                                let mut s = state_c.lock().unwrap();
                                s.launcher_ops.push(format!(
                                    "SwapToolchainDrive({vm_id},{slot},{erofs_hash:?})"
                                ));
                                s.swap_calls.push((vm_id, slot, erofs_hash));
                            }
                            let resp = if should_fail {
                                serde_json::to_vec(&LauncherResponse::Error {
                                    message: "injected swap error".to_string(),
                                })
                                .unwrap()
                            } else {
                                serde_json::to_vec(&LauncherResponse::Ok).unwrap()
                            };
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::UpdateVmCpuMax { vm_id, cpu_slots } => {
                            let mut s = state_c.lock().unwrap();
                            s.launcher_ops
                                .push(format!("UpdateVmCpuMax({vm_id},{cpu_slots})"));
                            s.cpu_updates.push((vm_id, cpu_slots));
                            let resp = serde_json::to_vec(&LauncherResponse::Ok).unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::QueryVmCgroupStatus { vm_id } => {
                            state_c
                                .lock()
                                .unwrap()
                                .launcher_ops
                                .push(format!("QueryVmCgroupStatus({vm_id})"));
                            let resp = serde_json::to_vec(&LauncherResponse::CgroupStatus {
                                oom_killed: false,
                                alive: true,
                            })
                            .unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                        LauncherRequest::DestroyVm { vm_id } => {
                            let mut s = state_c.lock().unwrap();
                            s.launcher_ops.push(format!("DestroyVm({vm_id})"));
                            s.destroyed_vms.push(vm_id);
                            let resp = serde_json::to_vec(&LauncherResponse::Ok).unwrap();
                            send_msg_with_optional_fd(std_stream.as_raw_fd(), &resp, None).unwrap();
                        }
                    }
                }
            });

            Self {
                socket_path,
                state,
                behavior,
                accept_task,
            }
        }
    }

    fn spawn_mock_firecracker_server(
        sock_path: PathBuf,
        state: Arc<Mutex<MockRecordedState>>,
        behavior: Arc<MockVmBehavior>,
    ) {
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                let behavior = Arc::clone(&behavior);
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

                        state
                            .lock()
                            .unwrap()
                            .fc_calls
                            .push((method.to_string(), path.to_string(), json));

                        let fail_patch = method == "PATCH"
                            && path.starts_with("/drives/")
                            && behavior.fail_fc_patch_drive.load(Ordering::SeqCst);
                        let fail_pause = method == "PATCH"
                            && path == "/vm"
                            && behavior.fail_fc_pause.load(Ordering::SeqCst);

                        let resp = if fail_patch || fail_pause {
                            let msg = br#"{"fault_message":"injected fc failure"}"#;
                            format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                msg.len(),
                                std::str::from_utf8(msg).unwrap()
                            )
                        } else {
                            "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n".to_string()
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
    }

    fn spawn_mock_vsock_mux(
        sock_path: PathBuf,
        state: Arc<Mutex<MockRecordedState>>,
        behavior: Arc<MockVmBehavior>,
    ) {
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                let behavior = Arc::clone(&behavior);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim();
                    let Some(port_str) = trimmed.strip_prefix("CONNECT ") else {
                        return;
                    };
                    let Ok(port) = port_str.parse::<u32>() else {
                        return;
                    };
                    let inner_stream = reader.into_inner();
                    if inner_stream.write_all(b"OK 10001\n").await.is_err()
                        || inner_stream.flush().await.is_err()
                    {
                        return;
                    }

                    if port == GUEST_CONTROL_VSOCK_PORT {
                        handle_mock_control_stream(inner_stream, state, behavior).await;
                    } else if port == GUEST_DATA_VSOCK_PORT {
                        // Hold data connection open until client drops.
                        let mut buf = [0u8; 64];
                        let _ = inner_stream.read(&mut buf).await;
                    }
                });
            }
        });
    }

    async fn handle_mock_control_stream(
        stream: &mut UnixStream,
        state: Arc<Mutex<MockRecordedState>>,
        behavior: Arc<MockVmBehavior>,
    ) {
        while let Ok(Some(req)) = read_frame::<_, ControlRequest>(stream).await {
            let req_id = req.req_id;
            let resp = match req.payload {
                Some(control_request::Payload::ProbeCapabilities(_)) => {
                    state
                        .lock()
                        .unwrap()
                        .control_ops
                        .push("ProbeCapabilities".to_string());
                    ControlResponse {
                        req_id,
                        ok: true,
                        error: String::new(),
                        payload: Some(control_response::Payload::ProbeCapabilitiesAck(
                            GuestCapabilities {
                                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                                glibc_major: 2,
                                glibc_minor: 39,
                                has_glibc: true,
                                supports_native_linking: true,
                                clang: None,
                                supports_darwin_dsymutil: false,
                                supports_darwin_llvm_ar: false,
                                supports_gnu_lld: true,
                                supports_darwin_lld: false,
                                supports_real_ws_manifest: false,
                                supports_self_contained_linking: false,
                                supports_msvc_lld: false,
                                supports_ws_extra_files: false,
                                dtlto_clang_backends: Vec::new(),
                                supports_dtlto_leader: false,
                                supports_dtlto_peer: false,
                                supports_dtlto_split_debuginfo: false,
                            },
                        )),
                    }
                }
                Some(control_request::Payload::ResetCheck(rc)) => {
                    {
                        let mut s = state.lock().unwrap();
                        s.control_ops.push("ResetCheck".to_string());
                        s.reset_checks.push(rc);
                    }
                    if behavior.fail_reset_check.load(Ordering::SeqCst) {
                        ControlResponse {
                            req_id,
                            ok: false,
                            error: "injected reset_check failure".to_string(),
                            payload: None,
                        }
                    } else {
                        ControlResponse {
                            req_id,
                            ok: true,
                            error: String::new(),
                            payload: Some(control_response::Payload::ResetCheckAck(
                                ResetCheckAck { worker_pid: 42 },
                            )),
                        }
                    }
                }
                Some(control_request::Payload::MountToolchain(m)) => {
                    state
                        .lock()
                        .unwrap()
                        .control_ops
                        .push(format!("MountToolchain({})", m.slot));
                    ControlResponse {
                        req_id,
                        ok: true,
                        error: String::new(),
                        payload: Some(control_response::Payload::MountToolchainAck(
                            MountToolchainAck {
                                slot: m.slot,
                                mount_path: format!("/run/shardc-tc/tc{}", m.slot),
                            },
                        )),
                    }
                }
                Some(control_request::Payload::UnmountToolchain(u)) => {
                    state
                        .lock()
                        .unwrap()
                        .control_ops
                        .push(format!("UnmountToolchain({})", u.slot));
                    if behavior.unmount_busy.load(Ordering::SeqCst) {
                        ControlResponse {
                            req_id,
                            ok: false,
                            error: "EBUSY: target is busy".to_string(),
                            payload: None,
                        }
                    } else {
                        ControlResponse {
                            req_id,
                            ok: true,
                            error: String::new(),
                            payload: Some(control_response::Payload::UnmountToolchainAck(
                                UnmountToolchainAck { slot: u.slot },
                            )),
                        }
                    }
                }
                Some(control_request::Payload::DropCaches(_)) => {
                    state
                        .lock()
                        .unwrap()
                        .control_ops
                        .push("DropCaches".to_string());
                    if behavior.drop_caches_timeout.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    }
                    ControlResponse {
                        req_id,
                        ok: true,
                        error: String::new(),
                        payload: Some(control_response::Payload::DropCachesAck(DropCachesAck {})),
                    }
                }
                None => ControlResponse {
                    req_id,
                    ok: false,
                    error: "missing payload".to_string(),
                    payload: None,
                },
            };
            if write_frame(stream, &resp).await.is_err() {
                break;
            }
        }
    }

    #[test]
    fn driver_boot_args_exclude_acpi_off_on_x86_64_and_support_aarch64() {
        let x86 = SingleVmFirecrackerDriver::default_boot_args_for_arch("x86_64").unwrap();
        assert!(!x86.contains("acpi=off"), "x86_64 boot args must not disable ACPI: {x86}");
        assert!(x86.contains("console=ttyS0"));
        assert!(x86.contains("pci=off"));
        assert!(x86.contains("root=/dev/vda"));
        assert!(x86.contains("rootfstype=erofs"));
        assert!(x86.contains("init=/usr/local/bin/shardc-guest-init"));

        let arm = SingleVmFirecrackerDriver::default_boot_args_for_arch("aarch64").unwrap();
        assert!(!arm.contains("acpi=off"));
        assert!(arm.contains("console=ttyAMA0"));
        assert!(arm.contains("root=/dev/vda"));
        assert!(arm.contains("rootfstype=erofs"));
        assert!(arm.contains("init=/usr/local/bin/shardc-guest-init"));

        assert!(SingleVmFirecrackerDriver::default_boot_args_for_arch("riscv64").is_err());

        let boot_id = SingleVmFirecrackerDriver::generate_vm_id("boot");
        assert!(is_valid_vm_id(&boot_id));
        assert_eq!(boot_id.len(), 21);
        assert!(boot_id.starts_with("boot-"));

        let vm_id = SingleVmFirecrackerDriver::generate_vm_id("vm");
        assert!(is_valid_vm_id(&vm_id));
        assert_eq!(vm_id.len(), 19);
        assert!(vm_id.starts_with("vm-"));
        assert_ne!(
            SingleVmFirecrackerDriver::generate_vm_id("vm"),
            SingleVmFirecrackerDriver::generate_vm_id("vm")
        );
    }

    #[tokio::test]
    async fn driver_base_snapshot_and_restore_clone_sequence_against_mock_launcher_and_firecracker() {
        let tmp = tempfile::Builder::new()
            .prefix("b4a-p3-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock_path = tmp.path().join("launcher.sock");
        let harness = MockHarness::start(sock_path.clone());

        let driver = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
            launcher_socket: sock_path,
            vcpu_count: 4,
            mem_size_mib: 2048,
            scratch_size_mib: 16384,
            scratch_cas_max_bytes: 2 * 1024 * 1024 * 1024,
            staging_dir: None,
            rpc_timeout: Duration::from_millis(400),
            boot_timeout: Duration::from_secs(2),
        });

        // 1. Base snapshot creation sequence.
        let base = driver.create_base_snapshot().await.unwrap();
        assert_eq!(base.vcpu_count, 4);
        assert_eq!(base.mem_size_mib, 2048);
        assert_eq!(base.capabilities.host_triple, "x86_64-unknown-linux-gnu");

        {
            let s = harness.state.lock().unwrap();
            assert_eq!(s.promoted_boot_ids.len(), 1);
            let boot_id = &s.promoted_boot_ids[0];
            assert!(boot_id.starts_with("boot-"));
            assert_eq!(s.vm_modes.get(boot_id), Some(&SpawnVmMode::BootBase));
            assert_eq!(s.destroyed_vms, vec![boot_id.clone()]);
            assert_eq!(s.control_ops, vec!["ProbeCapabilities".to_string()]);
            assert!(s.reset_checks.is_empty(), "base snapshot MUST NOT call ResetCheck");

            let fc_seq: Vec<(&str, &str)> = s
                .fc_calls
                .iter()
                .map(|(m, p, _)| (m.as_str(), p.as_str()))
                .collect();
            assert_eq!(
                fc_seq,
                vec![
                    ("PUT", "/machine-config"),
                    ("PUT", "/boot-source"),
                    ("PUT", "/drives/rootfs"),
                    ("PUT", "/drives/scratch"),
                    ("PUT", "/drives/tc0"),
                    ("PUT", "/drives/tc1"),
                    ("PUT", "/drives/tc2"),
                    ("PUT", "/drives/tc3"),
                    ("PUT", "/vsock"),
                    ("PUT", "/balloon"),
                    ("PUT", "/entropy"),
                    ("PUT", "/actions"),
                    ("PATCH", "/vm"),
                    ("PUT", "/snapshot/create"),
                ]
            );
            // Verify free_page_reporting: true on balloon and {} on entropy.
            assert_eq!(s.fc_calls[9].2["free_page_reporting"], true);
            assert_eq!(s.fc_calls[10].2, serde_json::json!({}));
            assert_eq!(s.fc_calls[11].2["action_type"], "InstanceStart");
            assert_eq!(s.fc_calls[12].2["state"], "Paused");
            assert_eq!(s.fc_calls[13].2["snapshot_path"], "/snapshot/vm.state");
            assert_eq!(s.fc_calls[13].2["mem_file_path"], "/snapshot/vm.mem");
        }

        // Verify base-boot VM is STILL destroyed when create_base_snapshot fails mid-way.
        harness.behavior.fail_fc_pause.store(true, Ordering::SeqCst);
        let destroyed_before = harness.state.lock().unwrap().destroyed_vms.len();
        driver
            .create_base_snapshot()
            .await
            .expect_err("pause failure should fail base snapshot");
        assert_eq!(
            harness.state.lock().unwrap().destroyed_vms.len(),
            destroyed_before + 1,
            "failed base boot must still call DestroyVm"
        );
        harness.behavior.fail_fc_pause.store(false, Ordering::SeqCst);

        // 2. Empty tenant_id fails closed before calling launcher.
        let ops_before_empty = harness.state.lock().unwrap().launcher_ops.len();
        driver
            .restore_tenant_vm("", 2)
            .await
            .expect_err("empty tenant_id must fail closed");
        assert_eq!(harness.state.lock().unwrap().launcher_ops.len(), ops_before_empty);

        // 3. Successful restore_tenant_vm + toolchain slots + EBUSY unmount + taint + destroy.
        {
            let mut s = harness.state.lock().unwrap();
            s.fc_calls.clear();
            s.control_ops.clear();
            s.reset_checks.clear();
        }
        let mut handle = driver.restore_tenant_vm("tenant-alpha", 4).await.unwrap();
        assert!(handle.vm_id().starts_with("vm-"));
        assert_eq!(handle.tenant_id(), "tenant-alpha");
        assert!(!handle.is_tainted());
        assert!(!handle.data_client().is_tainted());

        {
            let s = harness.state.lock().unwrap();
            assert_eq!(
                s.vm_modes.get(handle.vm_id()),
                Some(&SpawnVmMode::RestoreClone)
            );
            assert_eq!(s.fc_calls.len(), 1);
            assert_eq!(s.fc_calls[0].0, "PUT");
            assert_eq!(s.fc_calls[0].1, "/snapshot/load");
            assert_eq!(s.fc_calls[0].2["resume_vm"], true);
            assert_eq!(s.control_ops, vec!["ResetCheck".to_string()]);
            assert_eq!(s.reset_checks.len(), 1);
            assert_eq!(s.reset_checks[0].host_entropy_bytes.len(), 64);
            assert!(s.reset_checks[0].wall_clock_unix_ns > 0);
            assert_eq!(
                s.reset_checks[0].scratch_cas_max_bytes,
                2 * 1024 * 1024 * 1024
            );
        }

        // Pack a toolchain and mount into slot 0.
        let store_dir = tmp.path().join("toolchains");
        let store = ErofsToolchainStore::with_packer(store_dir, Arc::new(TestPacker)).unwrap();
        let tc = make_test_toolchain(&tmp.path().join("tc-sysroot"));
        let packed = store.ensure_packed_toolchain(&tc).unwrap();
        let tc_hash = packed.image.hash.clone();

        let guard0 = store.acquire_mount(&tc_hash).unwrap();
        let mount_path = handle.mount_toolchain_slot(0, guard0).await.unwrap();
        assert_eq!(mount_path, "/run/shardc-tc/tc0");
        assert_eq!(handle.mounted_slot_hash(0), Some(tc_hash.as_str()));
        assert_eq!(store.active_mount_count(&tc_hash), 1);

        // Reject double-mount on occupied slot 0.
        let guard_dup = store.acquire_mount(&tc_hash).unwrap();
        handle
            .mount_toolchain_slot(0, guard_dup)
            .await
            .expect_err("double-mount on occupied slot must fail");
        assert_eq!(store.active_mount_count(&tc_hash), 1);

        // EBUSY Policy error on unmount must keep slot mounted and NOT taint VM.
        harness.behavior.unmount_busy.store(true, Ordering::SeqCst);
        handle
            .unmount_toolchain_slot(0)
            .await
            .expect_err("EBUSY unmount must fail");
        assert_eq!(handle.mounted_slot_hash(0), Some(tc_hash.as_str()));
        assert!(!handle.is_tainted(), "Policy EBUSY must NOT taint handle");
        assert_eq!(store.active_mount_count(&tc_hash), 1);

        // Clean unmount drops ErofsMountGuard and swaps back to stub.erofs.
        harness.behavior.unmount_busy.store(false, Ordering::SeqCst);
        handle.unmount_toolchain_slot(0).await.unwrap();
        assert!(handle.mounted_slot_hash(0).is_none());
        assert_eq!(store.active_mount_count(&tc_hash), 0);
        assert!(!handle.is_tainted());

        // Mount failure on PATCH /drives/tc1 rolls back host drive to None.
        harness
            .behavior
            .fail_fc_patch_drive
            .store(true, Ordering::SeqCst);
        let swaps_before = harness.state.lock().unwrap().swap_calls.len();
        let guard1 = store.acquire_mount(&tc_hash).unwrap();
        handle
            .mount_toolchain_slot(1, guard1)
            .await
            .expect_err("PATCH failure must fail mount");
        assert!(handle.mounted_slot_hash(1).is_none());
        {
            let s = harness.state.lock().unwrap();
            let recent = &s.swap_calls[swaps_before..];
            assert_eq!(recent.len(), 2);
            assert_eq!(recent[0].1, 1);
            assert_eq!(recent[0].2.as_deref(), Some(tc_hash.as_str()));
            assert_eq!(recent[1].1, 1);
            assert_eq!(recent[1].2, None, "failed PATCH must roll back drive to None");
        }
        harness
            .behavior
            .fail_fc_patch_drive
            .store(false, Ordering::SeqCst);

        // CPU update, cgroup query, and drop_caches timeout tainting.
        handle.update_cpu_max(8).await.unwrap();
        assert_eq!(
            harness.state.lock().unwrap().cpu_updates,
            vec![(handle.vm_id().to_string(), 8)]
        );
        let cg = handle.query_cgroup_status().await.unwrap();
        assert_eq!(
            cg,
            VmCgroupStatus {
                oom_killed: false,
                alive: true,
            }
        );

        handle.drop_caches().await.unwrap();
        assert!(!handle.is_tainted());

        harness
            .behavior
            .drop_caches_timeout
            .store(true, Ordering::SeqCst);
        handle
            .drop_caches()
            .await
            .expect_err("timed-out drop_caches must fail");
        assert!(
            handle.is_tainted(),
            "Control timeout must set control_tainted"
        );
        harness
            .behavior
            .drop_caches_timeout
            .store(false, Ordering::SeqCst);

        let vm_id = handle.vm_id().to_string();
        handle.destroy().await.unwrap();
        assert!(
            harness
                .state
                .lock()
                .unwrap()
                .destroyed_vms
                .contains(&vm_id)
        );

        // 4. Mid-restore ResetCheck failure automatically calls DestroyVm.
        harness
            .behavior
            .fail_reset_check
            .store(true, Ordering::SeqCst);
        let destroyed_before_mid = harness.state.lock().unwrap().destroyed_vms.len();
        driver
            .restore_tenant_vm("tenant-beta", 2)
            .await
            .expect_err("ResetCheck error must fail restore");
        assert_eq!(
            harness.state.lock().unwrap().destroyed_vms.len(),
            destroyed_before_mid + 1,
            "mid-restore failure must destroy VM"
        );
        harness
            .behavior
            .fail_reset_check
            .store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn unmount_post_guest_failure_taints_and_preserves_guard_until_destroy() {
        let tmp = tempfile::Builder::new()
            .prefix("b4a-p3-taint-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock_path = tmp.path().join("launcher.sock");
        let harness = MockHarness::start(sock_path.clone());

        let driver = SingleVmFirecrackerDriver::new(MicroVmDriverConfig {
            launcher_socket: sock_path,
            vcpu_count: 2,
            mem_size_mib: 1024,
            scratch_size_mib: 1024,
            scratch_cas_max_bytes: 0,
            staging_dir: None,
            rpc_timeout: Duration::from_millis(400),
            boot_timeout: Duration::from_secs(2),
        });

        let mut handle = driver.restore_tenant_vm("tenant-gamma", 1).await.unwrap();
        let store =
            ErofsToolchainStore::with_packer(tmp.path().join("toolchains"), Arc::new(TestPacker))
                .unwrap();
        let tc = make_test_toolchain(&tmp.path().join("tc"));
        let tc_hash = store.ensure_packed_toolchain(&tc).unwrap().image.hash;
        let guard = store.acquire_mount(&tc_hash).unwrap();
        handle.mount_toolchain_slot(2, guard).await.unwrap();
        assert_eq!(store.active_mount_count(&tc_hash), 1);

        harness
            .behavior
            .fail_swap_on_unmount
            .store(true, Ordering::SeqCst);
        handle
            .unmount_toolchain_slot(2)
            .await
            .expect_err("post-guest swap error must fail unmount");
        assert!(handle.is_tainted(), "post-guest swap failure must taint VM");
        assert_eq!(
            handle.mounted_slot_hash(2),
            Some(tc_hash.as_str()),
            "guard must stay held until destroy()"
        );
        assert_eq!(store.active_mount_count(&tc_hash), 1);

        handle.destroy().await.unwrap();
        assert_eq!(store.active_mount_count(&tc_hash), 0);
    }
}
