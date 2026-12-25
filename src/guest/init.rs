use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::cas::CasStore;
use crate::guest_proto::{
    ControlRequest, ControlResponse, DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES, DropCachesAck,
    GUEST_CGROUP_ROOT, GUEST_CONTROL_VSOCK_PORT, GUEST_DATA_VSOCK_PORT, GUEST_SCRATCH_BLOCK_DEVICE,
    GUEST_SCRATCH_MOUNT_DIR, GUEST_TOOLCHAIN_MOUNT_BASE, GUEST_TOOLCHAIN_SLOT_COUNT,
    GUEST_WORKER_GID, GUEST_WORKER_UID, GuestCapabilities, GuestListenAddr, GuestListener,
    MAX_ENTROPY_BYTES, MAX_GUEST_ERROR_REASON_BYTES, MIN_ENTROPY_BYTES, MountToolchainAck,
    ResetCheckAck, UnmountToolchainAck, control_request, control_response,
    guest_toolchain_block_device, read_frame, write_frame,
};

#[derive(Debug, Clone)]
pub struct GuestInitConfig {
    pub control_listen: GuestListenAddr,
    pub data_listen: GuestListenAddr,
    pub worker_exe: PathBuf,
    pub scratch_device: PathBuf,
    pub scratch_mount_dir: PathBuf,
    pub toolchain_mount_base: PathBuf,
    pub cgroup_root: PathBuf,
    pub worker_uid: u32,
    pub worker_gid: u32,
    pub drop_privileges: bool,
    pub mount_early_fs: bool,
    pub worker_sandbox_mode: String,
    pub worker_ready_timeout: Duration,
}

/// Owned handle to the spawned unprivileged guest worker child; kills & reaps on `Drop`.
#[derive(Debug)]
pub struct SpawnedGuestWorker {
    child: std::process::Child,
    pid: u32,
    reaped: bool,
}

impl SpawnedGuestWorker {
    pub fn new(child: std::process::Child) -> Self {
        let pid = child.id();
        Self {
            child,
            pid,
            reaped: false,
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        if self.reaped {
            return Ok(None);
        }
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    pub fn kill_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }

    fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

impl Drop for SpawnedGuestWorker {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

pub trait GuestInitOps: Send + Sync {
    fn mount_early_filesystems(&self, cfg: &GuestInitConfig) -> anyhow::Result<()>;
    fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()>;
    fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()>;
    fn mount_scratch(
        &self,
        device: &Path,
        mount_dir: &Path,
        uid: u32,
        gid: u32,
    ) -> anyhow::Result<()>;
    fn setup_delegated_cgroups(&self, cgroup_root: &Path, uid: u32, gid: u32)
    -> anyhow::Result<()>;
    fn mount_toolchain_slot(
        &self,
        slot: u8,
        device: &Path,
        mount_dir: &Path,
        expected_size_bytes: u64,
    ) -> anyhow::Result<()>;
    fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()>;
    fn drop_page_caches(&self) -> anyhow::Result<()>;
    fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities>;
    fn spawn_guest_worker(
        &self,
        cfg: &GuestInitConfig,
        scratch_cas_max_bytes: u64,
    ) -> anyhow::Result<SpawnedGuestWorker>;
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default)]
pub struct RealGuestInitOps {
    pub no_sys_setup: bool,
}

#[cfg(target_os = "linux")]
mod linux_ops {
    use super::*;
    use std::ffi::CString;
    use std::fs::{self, OpenOptions, Permissions};
    use std::io::Read as _;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::Instant;

    use anyhow::Context;

    const RNDADDENTROPY: libc::Ioctl = 0x4008_5203u32 as libc::Ioctl;
    const RNDRESEEDCRNG: libc::Ioctl = 0x5207u32 as libc::Ioctl;
    const BLKFLSBUF: libc::Ioctl = 0x1261u32 as libc::Ioctl;
    const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;

    #[repr(C)]
    struct RandPoolInfo {
        entropy_count: libc::c_int,
        buf_size: libc::c_int,
        buf: [u8; MAX_ENTROPY_BYTES],
    }

    fn path_to_cstring(path: &Path) -> anyhow::Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .with_context(|| format!("path contains interior NUL byte: {}", path.display()))
    }

    fn mount_ignore_ebusy(
        source: &str,
        target: &Path,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> anyhow::Result<()> {
        if !target.is_dir() {
            fs::create_dir_all(target)
                .with_context(|| format!("failed creating mountpoint {}", target.display()))?;
        }
        let src_c = CString::new(source).context("mount source contains NUL")?;
        let tgt_c = path_to_cstring(target)?;
        let fstype_c = CString::new(fstype).context("mount fstype contains NUL")?;
        let data_c = data
            .map(|d| CString::new(d).context("mount data contains NUL"))
            .transpose()?;
        let data_ptr = data_c
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr().cast::<libc::c_void>());

        let rc = unsafe {
            libc::mount(
                src_c.as_ptr(),
                tgt_c.as_ptr(),
                fstype_c.as_ptr(),
                flags,
                data_ptr,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBUSY) {
                return Ok(());
            }
            return Err(err).with_context(|| {
                format!(
                    "mount({source}, {}, {fstype}) failed",
                    target.display()
                )
            });
        }
        Ok(())
    }

    fn chown_path(path: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
        chown(path, Some(uid), Some(gid))
            .with_context(|| format!("chown({}, {uid}:{gid}) failed", path.display()))
    }

    fn poll_worker_ready(r_fd: &OwnedFd, timeout: Duration) -> anyhow::Result<()> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 64];
        let mut len = 0usize;

        loop {
            let now = Instant::now();
            if now >= deadline {
                anyhow::bail!(
                    "timed out after {timeout:?} waiting for guest worker readiness pipe"
                );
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
                return Err(err).context("poll() on guest worker readiness pipe failed");
            }
            if rc == 0 {
                anyhow::bail!(
                    "timed out after {timeout:?} waiting for guest worker readiness pipe"
                );
            }

            if len >= buf.len() {
                anyhow::bail!("guest worker wrote oversized readiness line without READY\\n");
            }

            let mut file = unsafe { std::fs::File::from_raw_fd(r_fd.as_raw_fd()) };
            let read_res = file.read(&mut buf[len..]);
            std::mem::forget(file);

            match read_res {
                Ok(0) => {
                    anyhow::bail!(
                        "guest worker closed readiness pipe before signaling READY (received {:?})",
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
                            "guest worker wrote unexpected readiness bytes: {:?}",
                            String::from_utf8_lossy(&buf[..len])
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(e).context("failed reading guest worker readiness pipe");
                }
            }
        }
    }

    impl GuestInitOps for RealGuestInitOps {
        fn mount_early_filesystems(&self, cfg: &GuestInitConfig) -> anyhow::Result<()> {
            if self.no_sys_setup {
                for slot in 0..GUEST_TOOLCHAIN_SLOT_COUNT {
                    let tc_dir = cfg.toolchain_mount_base.join(format!("tc{slot}"));
                    if !tc_dir.is_dir() {
                        fs::create_dir_all(&tc_dir).with_context(|| {
                            format!("failed creating {}", tc_dir.display())
                        })?;
                    }
                }
                if !cfg.scratch_mount_dir.is_dir() {
                    fs::create_dir_all(&cfg.scratch_mount_dir).with_context(|| {
                        format!("failed creating {}", cfg.scratch_mount_dir.display())
                    })?;
                }
                return Ok(());
            }

            mount_ignore_ebusy("proc", Path::new("/proc"), "proc", 0, None)?;
            mount_ignore_ebusy("sysfs", Path::new("/sys"), "sysfs", 0, None)?;
            mount_ignore_ebusy("cgroup2", Path::new("/sys/fs/cgroup"), "cgroup2", 0, None)?;
            mount_ignore_ebusy(
                "tmpfs",
                Path::new("/tmp"),
                "tmpfs",
                libc::MS_NODEV | libc::MS_NOSUID,
                Some("mode=1777"),
            )?;
            fs::set_permissions("/tmp", Permissions::from_mode(0o1777))
                .context("failed chmod 1777 /tmp")?;
            mount_ignore_ebusy(
                "tmpfs",
                Path::new("/run"),
                "tmpfs",
                libc::MS_NODEV | libc::MS_NOSUID,
                Some("mode=0755"),
            )?;
            fs::set_permissions("/run", Permissions::from_mode(0o755))
                .context("failed chmod 0755 /run")?;

            if !cfg.toolchain_mount_base.is_dir() {
                fs::create_dir_all(&cfg.toolchain_mount_base).with_context(|| {
                    format!("failed creating {}", cfg.toolchain_mount_base.display())
                })?;
                fs::set_permissions(&cfg.toolchain_mount_base, Permissions::from_mode(0o755))?;
            }
            for slot in 0..GUEST_TOOLCHAIN_SLOT_COUNT {
                let tc_dir = cfg.toolchain_mount_base.join(format!("tc{slot}"));
                if !tc_dir.is_dir() {
                    fs::create_dir_all(&tc_dir).with_context(|| {
                        format!("failed creating toolchain slot dir {}", tc_dir.display())
                    })?;
                    fs::set_permissions(&tc_dir, Permissions::from_mode(0o755))?;
                }
            }

            // Do NOT chmod <scratch_mount_dir> if it already exists (pre-created on RO EROFS rootfs).
            if !cfg.scratch_mount_dir.is_dir() {
                fs::create_dir_all(&cfg.scratch_mount_dir).with_context(|| {
                    format!("failed creating {}", cfg.scratch_mount_dir.display())
                })?;
                fs::set_permissions(&cfg.scratch_mount_dir, Permissions::from_mode(0o755))?;
            }

            Ok(())
        }

        fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()> {
            anyhow::ensure!(wall_clock_unix_ns > 0, "wall_clock_unix_ns must be > 0");
            if self.no_sys_setup {
                return Ok(());
            }
            let ts = libc::timespec {
                tv_sec: (wall_clock_unix_ns / 1_000_000_000) as libc::time_t,
                tv_nsec: (wall_clock_unix_ns % 1_000_000_000) as libc::c_long,
            };
            let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const ts) };
            if rc < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("clock_settime(CLOCK_REALTIME) failed");
            }
            Ok(())
        }

        fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()> {
            anyhow::ensure!(
                (MIN_ENTROPY_BYTES..=MAX_ENTROPY_BYTES).contains(&entropy.len()),
                "entropy length {} outside {MIN_ENTROPY_BYTES}..={MAX_ENTROPY_BYTES}",
                entropy.len()
            );
            if self.no_sys_setup {
                return Ok(());
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/urandom")
                .context("failed opening /dev/urandom for CRNG reseed")?;

            let mut info = RandPoolInfo {
                entropy_count: (entropy.len() * 8) as libc::c_int,
                buf_size: entropy.len() as libc::c_int,
                buf: [0u8; MAX_ENTROPY_BYTES],
            };
            info.buf[..entropy.len()].copy_from_slice(entropy);

            if unsafe { libc::ioctl(file.as_raw_fd(), RNDADDENTROPY, &raw const info) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("ioctl(RNDADDENTROPY) on /dev/urandom failed");
            }
            if unsafe { libc::ioctl(file.as_raw_fd(), RNDRESEEDCRNG) } < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("ioctl(RNDRESEEDCRNG) on /dev/urandom failed");
            }
            Ok(())
        }

        fn mount_scratch(
            &self,
            device: &Path,
            mount_dir: &Path,
            uid: u32,
            gid: u32,
        ) -> anyhow::Result<()> {
            if !self.no_sys_setup {
                let dev_str = device.to_str().ok_or_else(|| {
                    anyhow::anyhow!("scratch device path not UTF-8: {}", device.display())
                })?;
                // Mount scratch ext4 with nodev,nosuid (never noexec: binaries/proc-macros may run).
                mount_ignore_ebusy(
                    dev_str,
                    mount_dir,
                    "ext4",
                    libc::MS_NODEV | libc::MS_NOSUID,
                    None,
                )?;
            }

            let cas_dir = mount_dir.join("cas");
            let work_dir = mount_dir.join("work");
            let tmp_dir = mount_dir.join("tmp");
            fs::create_dir_all(&cas_dir)
                .with_context(|| format!("failed creating {}", cas_dir.display()))?;
            fs::create_dir_all(&work_dir)
                .with_context(|| format!("failed creating {}", work_dir.display()))?;
            fs::create_dir_all(&tmp_dir)
                .with_context(|| format!("failed creating {}", tmp_dir.display()))?;

            if !self.no_sys_setup {
                chown_path(mount_dir, uid, gid)?;
                chown_path(&cas_dir, uid, gid)?;
                chown_path(&work_dir, uid, gid)?;
                chown_path(&tmp_dir, uid, gid)?;
            }
            Ok(())
        }

        fn setup_delegated_cgroups(
            &self,
            cgroup_root: &Path,
            uid: u32,
            gid: u32,
        ) -> anyhow::Result<()> {
            if self.no_sys_setup {
                return Ok(());
            }

            // Move PID 1 out of root cgroup into /sys/fs/cgroup/init FIRST so subtree_control
            // can enable +cpu +memory +pids (no internal process constraint).
            let init_cg = Path::new("/sys/fs/cgroup/init");
            fs::create_dir_all(init_cg).context("failed creating /sys/fs/cgroup/init")?;
            fs::write(
                init_cg.join("cgroup.procs"),
                format!("{}\n", std::process::id()),
            )
            .context("failed moving PID 1 into /sys/fs/cgroup/init/cgroup.procs")?;

            fs::write("/sys/fs/cgroup/cgroup.subtree_control", b"+cpu +memory +pids")
                .context("failed enabling controllers on /sys/fs/cgroup/cgroup.subtree_control")?;

            fs::create_dir_all(cgroup_root)
                .with_context(|| format!("failed creating {}", cgroup_root.display()))?;
            let root_subtree = cgroup_root.join("cgroup.subtree_control");
            fs::write(&root_subtree, b"+cpu +memory +pids")
                .with_context(|| format!("failed writing {}", root_subtree.display()))?;

            let worker_dir = cgroup_root.join("worker");
            let jobs_dir = cgroup_root.join("jobs");
            fs::create_dir_all(&worker_dir)
                .with_context(|| format!("failed creating {}", worker_dir.display()))?;
            fs::create_dir_all(&jobs_dir)
                .with_context(|| format!("failed creating {}", jobs_dir.display()))?;

            let jobs_subtree = jobs_dir.join("cgroup.subtree_control");
            fs::write(&jobs_subtree, b"+cpu +memory +pids")
                .with_context(|| format!("failed writing {}", jobs_subtree.display()))?;

            chown_path(cgroup_root, uid, gid)?;
            chown_path(&cgroup_root.join("cgroup.procs"), uid, gid)?;
            chown_path(&root_subtree, uid, gid)?;
            chown_path(&worker_dir, uid, gid)?;
            chown_path(&worker_dir.join("cgroup.procs"), uid, gid)?;
            chown_path(&jobs_dir, uid, gid)?;
            chown_path(&jobs_dir.join("cgroup.procs"), uid, gid)?;
            chown_path(&jobs_subtree, uid, gid)?;
            chown_path(&jobs_dir.join("memory.max"), uid, gid)?;
            let swap_max = jobs_dir.join("memory.swap.max");
            if swap_max.exists() {
                chown_path(&swap_max, uid, gid)?;
            }

            Ok(())
        }

        fn mount_toolchain_slot(
            &self,
            slot: u8,
            device: &Path,
            mount_dir: &Path,
            expected_size_bytes: u64,
        ) -> anyhow::Result<()> {
            anyhow::ensure!(
                slot < GUEST_TOOLCHAIN_SLOT_COUNT,
                "invalid toolchain slot {slot}"
            );
            anyhow::ensure!(expected_size_bytes > 0, "expected_size_bytes must be > 0");
            if self.no_sys_setup {
                if !mount_dir.is_dir() {
                    fs::create_dir_all(mount_dir)?;
                }
                return Ok(());
            }

            let file = OpenOptions::new()
                .read(true)
                .open(device)
                .with_context(|| format!("failed opening toolchain block device {}", device.display()))?;

            if unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF) } < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("initial BLKFLSBUF on {} failed", device.display())
                });
            }

            let mut last_size = 0u64;
            let mut matched = false;
            for _attempt in 0..100 {
                let mut sz = 0u64;
                if unsafe { libc::ioctl(file.as_raw_fd(), BLKGETSIZE64, &raw mut sz) } < 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!("BLKGETSIZE64 on {} failed", device.display())
                    });
                }
                last_size = sz;
                if sz == expected_size_bytes {
                    matched = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !matched {
                anyhow::bail!(
                    "toolchain slot {slot} ({}) size mismatch after 1s: expected {expected_size_bytes} bytes, got {last_size}",
                    device.display()
                );
            }

            // Flush any pages cached during the resize poll window before mounting RO EROFS.
            if unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF) } < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("post-resize BLKFLSBUF on {} failed", device.display())
                });
            }
            drop(file);

            if !mount_dir.is_dir() {
                fs::create_dir_all(mount_dir).with_context(|| {
                    format!("failed creating toolchain mount dir {}", mount_dir.display())
                })?;
            }
            let dev_c = path_to_cstring(device)?;
            let mnt_c = path_to_cstring(mount_dir)?;
            let fstype_c = CString::new("erofs").expect("static erofs");
            let rc = unsafe {
                libc::mount(
                    dev_c.as_ptr(),
                    mnt_c.as_ptr(),
                    fstype_c.as_ptr(),
                    libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "mount({}, {}, erofs) failed",
                        device.display(),
                        mount_dir.display()
                    )
                });
            }
            Ok(())
        }

        fn unmount_toolchain_slot(&self, slot: u8, mount_dir: &Path) -> anyhow::Result<()> {
            anyhow::ensure!(
                slot < GUEST_TOOLCHAIN_SLOT_COUNT,
                "invalid toolchain slot {slot}"
            );
            if self.no_sys_setup {
                return Ok(());
            }
            let mnt_c = path_to_cstring(mount_dir)?;
            let rc = unsafe { libc::umount2(mnt_c.as_ptr(), 0) };
            if rc < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("umount2({}, 0) failed", mount_dir.display())
                });
            }
            Ok(())
        }

        fn drop_page_caches(&self) -> anyhow::Result<()> {
            if self.no_sys_setup {
                return Ok(());
            }
            unsafe {
                libc::sync();
            }
            fs::write("/proc/sys/vm/drop_caches", b"3\n")
                .context("failed writing /proc/sys/vm/drop_caches")?;
            // Coalesce fragmented buddy pages into 2 MiB (pageblock_order) blocks so
            // Linux page_reporting / virtio_balloon can immediately reclaim host RSS
            // via MADV_DONTNEED. Best-effort in case a kernel disables CONFIG_COMPACTION.
            if let Err(err) = fs::write("/proc/sys/vm/compact_memory", b"1\n")
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::debug!(error = %err, "best-effort /proc/sys/vm/compact_memory failed");
            }
            Ok(())
        }

        fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities> {
            let host_triple = match std::env::consts::ARCH {
                "x86_64" => "x86_64-unknown-linux-gnu",
                "aarch64" => "aarch64-unknown-linux-gnu",
                other => anyhow::bail!("unsupported guest architecture: {other}"),
            }
            .to_string();

            let glibc = crate::worker::toolchain::detect_glibc_version();
            let (has_glibc, glibc_major, glibc_minor) = match glibc {
                Some(v) => (true, v.major, v.minor),
                None => (false, 0, 0),
            };
            let supports_native_linking = crate::worker::toolchain::probe_native_linker_available();
            let clang = crate::worker::clang::discover_clang(None).map(|d| d.info);
            let supports_darwin_dsymutil =
                crate::worker::toolchain::discover_darwin_dsymutil(None).is_some();
            let supports_darwin_llvm_ar =
                crate::worker::toolchain::discover_darwin_llvm_ar(None).is_some();
            let supports_gnu_lld =
                Path::new("/usr/bin/ld.lld").is_file() || Path::new("/bin/ld.lld").is_file();
            let supports_darwin_lld =
                Path::new("/usr/bin/ld64.lld").is_file() || Path::new("/bin/ld64.lld").is_file();
            let supports_msvc_lld = [Path::new("/usr/bin/lld-link"), Path::new("/bin/lld-link")]
                .iter()
                .any(|p| {
                    p.is_file()
                        && crate::worker::toolchain::verify_lld_link_supports_vfsoverlay_within_5s(
                            p,
                        )
                });
            let dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend> =
                crate::worker::clang::discover_dtlto_clang_backends()
                    .into_iter()
                    .map(|d| d.info)
                    .collect();
            let supports_dtlto_peer = !dtlto_clang_backends.is_empty();

            Ok(GuestCapabilities {
                host_triple,
                glibc_major,
                glibc_minor,
                has_glibc,
                supports_native_linking,
                clang,
                supports_darwin_dsymutil,
                supports_darwin_llvm_ar,
                supports_gnu_lld,
                supports_darwin_lld,
                supports_real_ws_manifest: true,
                supports_self_contained_linking: true,
                supports_msvc_lld,
                supports_ws_extra_files: true,
                dtlto_clang_backends,
                supports_dtlto_leader: true,
                supports_dtlto_peer,
                supports_dtlto_split_debuginfo: false,
            })
        }

        fn spawn_guest_worker(
            &self,
            cfg: &GuestInitConfig,
            scratch_cas_max_bytes: u64,
        ) -> anyhow::Result<SpawnedGuestWorker> {
            let mut fds = [-1i32; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
                return Err(std::io::Error::last_os_error()).context("pipe2 failed");
            }
            let r_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let w_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let w_raw = w_fd.as_raw_fd();

            let mut cmd = std::process::Command::new(&cfg.worker_exe);
            cmd.arg(crate::guest::INTERNAL_GUEST_WORKER_SUBCOMMAND);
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
            if cfg.drop_privileges {
                cmd.arg("--cgroup-root").arg(&cfg.cgroup_root);
            }
            cmd.args(["--sandbox-mode", &cfg.worker_sandbox_mode]);
            cmd.args(["--ready-fd", &w_raw.to_string()]);
            cmd.stdin(Stdio::null());
            cmd.stdout(Stdio::null());
            cmd.stderr(Stdio::piped());
            cmd.env_clear();
            cmd.env("HOME", "/home/shardc-guest");
            cmd.env("TMPDIR", cfg.scratch_mount_dir.join("tmp"));
            cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");

            let cgroup_procs_cstr = if cfg.drop_privileges && !self.no_sys_setup {
                Some(path_to_cstring(&cfg.cgroup_root.join("worker/cgroup.procs"))?)
            } else {
                None
            };
            let drop_privileges = cfg.drop_privileges && !self.no_sys_setup;
            let worker_uid = cfg.worker_uid;
            let worker_gid = cfg.worker_gid;

            // SAFETY: pre_exec executes strictly async-signal-safe syscalls with no heap allocations.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::fcntl(w_raw, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if drop_privileges {
                        if let Some(ref cg_path) = cgroup_procs_cstr {
                            let cfd = libc::open(
                                cg_path.as_ptr(),
                                libc::O_WRONLY | libc::O_CLOEXEC,
                            );
                            if cfd < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            let payload = b"0\n";
                            let written = libc::write(
                                cfd,
                                payload.as_ptr().cast::<libc::c_void>(),
                                payload.len(),
                            );
                            let write_err = if written < 0 {
                                Some(std::io::Error::last_os_error())
                            } else if written as usize != payload.len() {
                                Some(std::io::Error::from(std::io::ErrorKind::WriteZero))
                            } else {
                                None
                            };
                            let _ = libc::close(cfd);
                            if let Some(err) = write_err {
                                return Err(err);
                            }
                        }
                        if libc::setgroups(0, std::ptr::null()) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::setgid(worker_gid) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::setuid(worker_uid) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }

            let mut child = cmd.spawn().with_context(|| {
                format!(
                    "failed to spawn guest worker executable {}",
                    cfg.worker_exe.display()
                )
            })?;
            drop(w_fd);

            // Continuously drain child stderr into a bounded diagnostic buffer so (a) startup
            // failures include the exact error line and (b) post-READY writes never EPIPE/block.
            let stderr_buf: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
                std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stderr_done: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)> =
                std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
            if let Some(mut child_stderr) = child.stderr.take() {
                let buf_clone = std::sync::Arc::clone(&stderr_buf);
                let done_clone = std::sync::Arc::clone(&stderr_done);
                let _ = std::thread::Builder::new()
                    .name("guest-worker-stderr".to_string())
                    .spawn(move || {
                        const MAX_CAPTURE: usize = 2048;
                        let mut chunk = [0u8; 512];
                        while let Ok(n) = child_stderr.read(&mut chunk) {
                            if n == 0 {
                                break;
                            }
                            if let Ok(mut guard) = buf_clone.lock()
                                && guard.len() < MAX_CAPTURE
                            {
                                let take = (MAX_CAPTURE - guard.len()).min(n);
                                guard.extend_from_slice(&chunk[..take]);
                            }
                        }
                        if let Ok(mut done) = done_clone.0.lock() {
                            *done = true;
                            done_clone.1.notify_all();
                        }
                    });
            }

            let worker = SpawnedGuestWorker::new(child);
            if let Err(err) = poll_worker_ready(&r_fd, cfg.worker_ready_timeout) {
                // Give the stderr drainer a brief moment to collect final error lines on EOF.
                if let Ok(done) = stderr_done.0.lock() {
                    let _ = stderr_done
                        .1
                        .wait_timeout_while(done, Duration::from_millis(200), |d| !*d);
                }
                let captured = stderr_buf
                    .lock()
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                    .unwrap_or_default();
                if captured.is_empty() {
                    return Err(err);
                }
                return Err(err.context(format!("guest worker stderr: {captured}")));
            }
            Ok(worker)
        }
    }
}

fn truncate_error(msg: &str) -> String {
    if msg.len() <= MAX_GUEST_ERROR_REASON_BYTES {
        return msg.to_string();
    }
    let mut end = MAX_GUEST_ERROR_REASON_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_string()
}

fn error_response(req_id: u64, err: impl std::fmt::Display) -> ControlResponse {
    ControlResponse {
        req_id,
        ok: false,
        error: truncate_error(&err.to_string()),
        payload: None,
    }
}

fn reap_zombies(active_worker: &mut Option<SpawnedGuestWorker>) {
    if let Some(worker) = active_worker.as_mut()
        && let Ok(Some(status)) = worker.try_wait()
    {
        tracing::warn!(pid = worker.pid(), ?status, "guest worker exited unexpectedly");
        *active_worker = None;
    }

    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        loop {
            let mut status: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }
            if let Some(w) = active_worker.as_mut()
                && w.pid() == pid as u32
            {
                w.mark_reaped();
                tracing::warn!(
                    pid,
                    status,
                    "guest worker exited unexpectedly (reaped via PID 1 waitpid)"
                );
                *active_worker = None;
            }
        }
    }
}

async fn dispatch_control_request(
    req: ControlRequest,
    cfg: &GuestInitConfig,
    ops: &Arc<dyn GuestInitOps>,
    active_worker: &mut Option<SpawnedGuestWorker>,
) -> ControlResponse {
    let req_id = req.req_id;
    let Some(payload) = req.payload else {
        return error_response(req_id, "missing control request payload");
    };

    match payload {
        control_request::Payload::ResetCheck(reset) => {
            if reset.wall_clock_unix_ns == 0 {
                return error_response(req_id, "ResetCheck wall_clock_unix_ns must be > 0");
            }
            if !(MIN_ENTROPY_BYTES..=MAX_ENTROPY_BYTES).contains(&reset.host_entropy_bytes.len()) {
                return error_response(
                    req_id,
                    format!(
                        "ResetCheck host_entropy_bytes length {} must be in {MIN_ENTROPY_BYTES}..={MAX_ENTROPY_BYTES}",
                        reset.host_entropy_bytes.len()
                    ),
                );
            }
            let effective_cas_max = if reset.scratch_cas_max_bytes == 0 {
                DEFAULT_GUEST_SCRATCH_CAS_MAX_BYTES
            } else {
                reset.scratch_cas_max_bytes
            };

            // Drop any previously spawned worker BEFORE spawning a replacement so the old worker
            // releases `data_listen` and never causes EADDRINUSE.
            let old_worker = active_worker.take();
            let cfg_c = cfg.clone();
            let ops_c = Arc::clone(ops);
            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<SpawnedGuestWorker> {
                drop(old_worker);
                ops_c.set_wall_clock(reset.wall_clock_unix_ns)?;
                ops_c.reseed_crng(&reset.host_entropy_bytes)?;
                ops_c.mount_scratch(
                    &cfg_c.scratch_device,
                    &cfg_c.scratch_mount_dir,
                    cfg_c.worker_uid,
                    cfg_c.worker_gid,
                )?;
                ops_c.setup_delegated_cgroups(
                    &cfg_c.cgroup_root,
                    cfg_c.worker_uid,
                    cfg_c.worker_gid,
                )?;
                ops_c.spawn_guest_worker(&cfg_c, effective_cas_max)
            })
            .await;

            match res {
                Ok(Ok(worker)) => {
                    let worker_pid = worker.pid();
                    *active_worker = Some(worker);
                    ControlResponse {
                        req_id,
                        ok: true,
                        error: String::new(),
                        payload: Some(control_response::Payload::ResetCheckAck(ResetCheckAck {
                            worker_pid,
                        })),
                    }
                }
                Ok(Err(e)) => error_response(req_id, format!("{e:#}")),
                Err(e) => error_response(req_id, format!("ResetCheck task panicked: {e}")),
            }
        }
        control_request::Payload::MountToolchain(mount_req) => {
            let Ok(slot) = u8::try_from(mount_req.slot) else {
                return error_response(req_id, format!("invalid toolchain slot {}", mount_req.slot));
            };
            if slot >= GUEST_TOOLCHAIN_SLOT_COUNT {
                return error_response(req_id, format!("invalid toolchain slot {slot}"));
            }
            if mount_req.expected_size_bytes == 0 {
                return error_response(req_id, "MountToolchain expected_size_bytes must be > 0");
            }
            if let Err(e) = CasStore::validate_digest(&mount_req.expected_hash) {
                return error_response(
                    req_id,
                    format!("MountToolchain invalid expected_hash: {e}"),
                );
            }
            let device = match guest_toolchain_block_device(slot) {
                Ok(d) => d,
                Err(e) => return error_response(req_id, format!("{e:#}")),
            };
            let mount_dir = cfg.toolchain_mount_base.join(format!("tc{slot}"));
            let mount_path_str = mount_dir.to_string_lossy().to_string();
            let ops_c = Arc::clone(ops);
            let expected_size = mount_req.expected_size_bytes;
            let res = tokio::task::spawn_blocking(move || {
                ops_c.mount_toolchain_slot(slot, &device, &mount_dir, expected_size)
            })
            .await;
            match res {
                Ok(Ok(())) => ControlResponse {
                    req_id,
                    ok: true,
                    error: String::new(),
                    payload: Some(control_response::Payload::MountToolchainAck(
                        MountToolchainAck {
                            slot: mount_req.slot,
                            mount_path: mount_path_str,
                        },
                    )),
                },
                Ok(Err(e)) => error_response(req_id, format!("{e:#}")),
                Err(e) => error_response(req_id, format!("MountToolchain task panicked: {e}")),
            }
        }
        control_request::Payload::UnmountToolchain(unmount_req) => {
            let Ok(slot) = u8::try_from(unmount_req.slot) else {
                return error_response(
                    req_id,
                    format!("invalid toolchain slot {}", unmount_req.slot),
                );
            };
            if slot >= GUEST_TOOLCHAIN_SLOT_COUNT {
                return error_response(req_id, format!("invalid toolchain slot {slot}"));
            }
            let mount_dir = cfg.toolchain_mount_base.join(format!("tc{slot}"));
            let ops_c = Arc::clone(ops);
            let res = tokio::task::spawn_blocking(move || {
                ops_c.unmount_toolchain_slot(slot, &mount_dir)
            })
            .await;
            match res {
                Ok(Ok(())) => ControlResponse {
                    req_id,
                    ok: true,
                    error: String::new(),
                    payload: Some(control_response::Payload::UnmountToolchainAck(
                        UnmountToolchainAck {
                            slot: unmount_req.slot,
                        },
                    )),
                },
                Ok(Err(e)) => error_response(req_id, format!("{e:#}")),
                Err(e) => error_response(req_id, format!("UnmountToolchain task panicked: {e}")),
            }
        }
        control_request::Payload::DropCaches(_) => {
            let ops_c = Arc::clone(ops);
            let res = tokio::task::spawn_blocking(move || ops_c.drop_page_caches()).await;
            match res {
                Ok(Ok(())) => ControlResponse {
                    req_id,
                    ok: true,
                    error: String::new(),
                    payload: Some(control_response::Payload::DropCachesAck(DropCachesAck {})),
                },
                Ok(Err(e)) => error_response(req_id, format!("{e:#}")),
                Err(e) => error_response(req_id, format!("DropCaches task panicked: {e}")),
            }
        }
        control_request::Payload::ProbeCapabilities(_) => {
            let ops_c = Arc::clone(ops);
            let res = tokio::task::spawn_blocking(move || ops_c.probe_capabilities()).await;
            match res {
                Ok(Ok(caps)) => ControlResponse {
                    req_id,
                    ok: true,
                    error: String::new(),
                    payload: Some(control_response::Payload::ProbeCapabilitiesAck(caps)),
                },
                Ok(Err(e)) => error_response(req_id, format!("{e:#}")),
                Err(e) => error_response(req_id, format!("ProbeCapabilities task panicked: {e}")),
            }
        }
    }
}

async fn handle_control_connection(
    mut stream: crate::guest_proto::GuestStream,
    cfg: &GuestInitConfig,
    ops: &Arc<dyn GuestInitOps>,
    active_worker: &mut Option<SpawnedGuestWorker>,
    shutdown_rx: &mut tokio::sync::oneshot::Receiver<()>,
) -> bool {
    loop {
        reap_zombies(active_worker);
        let frame = tokio::select! {
            _ = &mut *shutdown_rx => return true,
            res = read_frame::<_, ControlRequest>(&mut stream) => res,
        };
        let req = match frame {
            Ok(Some(req)) => req,
            Ok(None) => return false,
            Err(e) => {
                tracing::warn!(error = %e, "control frame read error; closing connection");
                return false;
            }
        };
        let resp = dispatch_control_request(req, cfg, ops, active_worker).await;
        if let Err(e) = write_frame(&mut stream, &resp).await {
            tracing::warn!(error = %e, "control frame write error; closing connection");
            return false;
        }
    }
}

pub async fn run_guest_init_server(
    cfg: GuestInitConfig,
    ops: Arc<dyn GuestInitOps>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    if cfg.mount_early_fs {
        let cfg_c = cfg.clone();
        let ops_c = Arc::clone(&ops);
        tokio::task::spawn_blocking(move || ops_c.mount_early_filesystems(&cfg_c))
            .await
            .map_err(|e| anyhow::anyhow!("mount_early_filesystems task panicked: {e}"))??;
    }

    let listener = GuestListener::bind(&cfg.control_listen)?;
    let mut active_worker: Option<SpawnedGuestWorker> = None;

    loop {
        reap_zombies(&mut active_worker);
        let stream = tokio::select! {
            _ = &mut shutdown_rx => {
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "control listener accept failed");
                        continue;
                    }
                }
            }
        };

        if handle_control_connection(stream, &cfg, &ops, &mut active_worker, &mut shutdown_rx)
            .await
        {
            break;
        }
    }

    drop(active_worker);
    Ok(())
}

/// CLI entry for `shardc-guest-init` / `shardc __internal-guest-init`.
pub fn run_guest_init_cli(args: &[String]) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        anyhow::bail!("shardc-guest-init is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        let mut control_uds: Option<PathBuf> = None;
        let mut data_uds: Option<PathBuf> = None;
        let mut scratch_dir = PathBuf::from(GUEST_SCRATCH_MOUNT_DIR);
        let mut toolchain_mount_base = PathBuf::from(GUEST_TOOLCHAIN_MOUNT_BASE);
        let mut worker_sandbox_mode = crate::config::SANDBOX_MODE_LINUX_NS.to_string();
        let mut no_sys_setup = false;

        let mut idx = 0usize;
        while idx < args.len() {
            match args[idx].as_str() {
                "--no-sys-setup" => {
                    no_sys_setup = true;
                    idx += 1;
                }
                flag @ ("--control-uds"
                | "--data-uds"
                | "--scratch-dir"
                | "--toolchain-mount-base"
                | "--sandbox-mode") => {
                    idx += 1;
                    let val = args
                        .get(idx)
                        .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))?;
                    anyhow::ensure!(!val.is_empty(), "empty value for {flag}");
                    match flag {
                        "--control-uds" => control_uds = Some(PathBuf::from(val)),
                        "--data-uds" => data_uds = Some(PathBuf::from(val)),
                        "--scratch-dir" => scratch_dir = PathBuf::from(val),
                        "--toolchain-mount-base" => toolchain_mount_base = PathBuf::from(val),
                        "--sandbox-mode" => {
                            worker_sandbox_mode =
                                crate::guest::worker::parse_guest_sandbox_mode(val)?;
                        }
                        _ => unreachable!(),
                    }
                    idx += 1;
                }
                other => anyhow::bail!("unknown argument for guest-init: {other:?}"),
            }
        }

        let control_listen = match control_uds {
            Some(path) => GuestListenAddr::Unix { path },
            None => GuestListenAddr::Vsock {
                port: GUEST_CONTROL_VSOCK_PORT,
            },
        };
        let data_listen = match data_uds {
            Some(path) => GuestListenAddr::Unix { path },
            None => GuestListenAddr::Vsock {
                port: GUEST_DATA_VSOCK_PORT,
            },
        };
        let prod_bin = Path::new("/usr/local/bin/shardc");
        let worker_exe = if prod_bin.is_file() {
            prod_bin.to_path_buf()
        } else {
            std::env::current_exe().map_err(|e| {
                anyhow::anyhow!("failed resolving current_exe for guest worker: {e}")
            })?
        };

        let cfg = GuestInitConfig {
            control_listen,
            data_listen,
            worker_exe,
            scratch_device: PathBuf::from(GUEST_SCRATCH_BLOCK_DEVICE),
            scratch_mount_dir: scratch_dir,
            toolchain_mount_base,
            cgroup_root: PathBuf::from(GUEST_CGROUP_ROOT),
            worker_uid: GUEST_WORKER_UID,
            worker_gid: GUEST_WORKER_GID,
            drop_privileges: !no_sys_setup,
            mount_early_fs: !no_sys_setup,
            worker_sandbox_mode,
            worker_ready_timeout: Duration::from_secs(5),
        };

        // Ensure PATH includes /usr/local/bin:/usr/bin:/bin BEFORE constructing Tokio runtime
        // so `detect_glibc_version()`'s `getconf`/`ldd` work when booted as Linux PID 1.
        let required_dirs = ["/usr/local/bin", "/usr/bin", "/bin"];
        let mut path_entries: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        for dir in required_dirs {
            let p = Path::new(dir);
            if !path_entries.iter().any(|existing| existing == p) {
                path_entries.push(p.to_path_buf());
            }
        }
        let joined_path = std::env::join_paths(path_entries)?;
        // SAFETY: Called strictly single-threaded before constructing the Tokio runtime.
        unsafe {
            std::env::set_var("PATH", joined_path);
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let ops: Arc<dyn GuestInitOps> = Arc::new(RealGuestInitOps { no_sys_setup });
        rt.block_on(run_guest_init_server(cfg, ops, shutdown_rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::UnixStream;

    #[derive(Debug, Default)]
    struct MockState {
        calls: Vec<String>,
        resets: usize,
        mounted_slots: Vec<(u8, u64)>,
        unmounted_slots: Vec<u8>,
        drop_caches_count: usize,
        probe_count: usize,
    }

    struct MockGuestInitOps {
        state: Mutex<MockState>,
    }

    impl MockGuestInitOps {
        fn new() -> Self {
            Self {
                state: Mutex::new(MockState::default()),
            }
        }
    }

    impl GuestInitOps for MockGuestInitOps {
        fn mount_early_filesystems(&self, _cfg: &GuestInitConfig) -> anyhow::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push("mount_early".to_string());
            Ok(())
        }

        fn set_wall_clock(&self, wall_clock_unix_ns: u64) -> anyhow::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(format!("set_wall_clock:{wall_clock_unix_ns}"));
            Ok(())
        }

        fn reseed_crng(&self, entropy: &[u8]) -> anyhow::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(format!("reseed_crng:{}", entropy.len()));
            Ok(())
        }

        fn mount_scratch(
            &self,
            _device: &Path,
            _mount_dir: &Path,
            _uid: u32,
            _gid: u32,
        ) -> anyhow::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push("mount_scratch".to_string());
            Ok(())
        }

        fn setup_delegated_cgroups(
            &self,
            _cgroup_root: &Path,
            _uid: u32,
            _gid: u32,
        ) -> anyhow::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push("setup_cgroups".to_string());
            Ok(())
        }

        fn mount_toolchain_slot(
            &self,
            slot: u8,
            _device: &Path,
            _mount_dir: &Path,
            expected_size_bytes: u64,
        ) -> anyhow::Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls.push(format!("mount_slot:{slot}"));
            st.mounted_slots.push((slot, expected_size_bytes));
            Ok(())
        }

        fn unmount_toolchain_slot(&self, slot: u8, _mount_dir: &Path) -> anyhow::Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls.push(format!("unmount_slot:{slot}"));
            st.unmounted_slots.push(slot);
            Ok(())
        }

        fn drop_page_caches(&self) -> anyhow::Result<()> {
            let mut st = self.state.lock().unwrap();
            st.calls.push("drop_caches".to_string());
            st.drop_caches_count += 1;
            Ok(())
        }

        fn probe_capabilities(&self) -> anyhow::Result<GuestCapabilities> {
            let mut st = self.state.lock().unwrap();
            st.calls.push("probe_capabilities".to_string());
            st.probe_count += 1;
            Ok(GuestCapabilities {
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                glibc_major: 2,
                glibc_minor: 35,
                has_glibc: true,
                supports_native_linking: true,
                clang: None,
                supports_darwin_dsymutil: true,
                supports_darwin_llvm_ar: true,
                supports_gnu_lld: true,
                supports_darwin_lld: false,
                supports_real_ws_manifest: false,
                supports_self_contained_linking: false,
                supports_msvc_lld: false,
                supports_ws_extra_files: false,
                dtlto_clang_backends: Vec::new(),
                supports_dtlto_leader: true,
                supports_dtlto_peer: false,
                supports_dtlto_split_debuginfo: false,
            })
        }

        fn spawn_guest_worker(
            &self,
            _cfg: &GuestInitConfig,
            scratch_cas_max_bytes: u64,
        ) -> anyhow::Result<SpawnedGuestWorker> {
            let mut st = self.state.lock().unwrap();
            st.resets += 1;
            st.calls
                .push(format!("spawn_worker:{scratch_cas_max_bytes}"));
            drop(st);
            let child = std::process::Command::new("sleep").arg("30").spawn()?;
            Ok(SpawnedGuestWorker::new(child))
        }
    }

    async fn send_ctrl(stream: &mut UnixStream, req: ControlRequest) -> ControlResponse {
        write_frame(stream, &req).await.unwrap();
        read_frame::<_, ControlResponse>(stream)
            .await
            .unwrap()
            .expect("expected ControlResponse")
    }

    #[tokio::test]
    async fn guest_init_control_server_handles_reset_mount_unmount_drop_caches_probe_and_reconnect()
    {
        let dir = tempfile::tempdir().unwrap();
        let control_uds = dir.path().join("control.sock");
        let data_uds = dir.path().join("data.sock");
        let cfg = GuestInitConfig {
            control_listen: GuestListenAddr::Unix {
                path: control_uds.clone(),
            },
            data_listen: GuestListenAddr::Unix { path: data_uds },
            worker_exe: PathBuf::from("/bin/true"),
            scratch_device: PathBuf::from("/dev/vdb"),
            scratch_mount_dir: dir.path().join("scratch"),
            toolchain_mount_base: dir.path().join("tc"),
            cgroup_root: dir.path().join("cg"),
            worker_uid: GUEST_WORKER_UID,
            worker_gid: GUEST_WORKER_GID,
            drop_privileges: false,
            mount_early_fs: true,
            worker_sandbox_mode: "none".to_string(),
            worker_ready_timeout: Duration::from_secs(2),
        };
        let ops = Arc::new(MockGuestInitOps::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(run_guest_init_server(
            cfg,
            Arc::clone(&ops) as Arc<dyn GuestInitOps>,
            shutdown_rx,
        ));

        for _ in 0..50 {
            if control_uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut client = UnixStream::connect(&control_uds).await.unwrap();

        // 1. ResetCheck validation rejections: wall_clock == 0, entropy < 32, entropy > 256.
        let r_zero_clock = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 1,
                payload: Some(control_request::Payload::ResetCheck(
                    crate::guest_proto::ResetCheckRequest {
                        wall_clock_unix_ns: 0,
                        host_entropy_bytes: vec![7u8; 32],
                        scratch_cas_max_bytes: 0,
                    },
                )),
            },
        )
        .await;
        assert_eq!(r_zero_clock.req_id, 1);
        assert!(!r_zero_clock.ok);

        let r_short_entropy = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 2,
                payload: Some(control_request::Payload::ResetCheck(
                    crate::guest_proto::ResetCheckRequest {
                        wall_clock_unix_ns: 1_700_000_000_000_000_000,
                        host_entropy_bytes: vec![7u8; MIN_ENTROPY_BYTES - 1],
                        scratch_cas_max_bytes: 0,
                    },
                )),
            },
        )
        .await;
        assert!(!r_short_entropy.ok);

        let r_long_entropy = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 3,
                payload: Some(control_request::Payload::ResetCheck(
                    crate::guest_proto::ResetCheckRequest {
                        wall_clock_unix_ns: 1_700_000_000_000_000_000,
                        host_entropy_bytes: vec![7u8; MAX_ENTROPY_BYTES + 1],
                        scratch_cas_max_bytes: 0,
                    },
                )),
            },
        )
        .await;
        assert!(!r_long_entropy.ok);

        // 2. Valid ResetCheck spawns worker and defaults scratch_cas_max_bytes == 0.
        let r_reset = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 4,
                payload: Some(control_request::Payload::ResetCheck(
                    crate::guest_proto::ResetCheckRequest {
                        wall_clock_unix_ns: 1_700_000_000_000_000_000,
                        host_entropy_bytes: vec![0xab; 64],
                        scratch_cas_max_bytes: 0,
                    },
                )),
            },
        )
        .await;
        assert!(r_reset.ok, "unexpected error: {}", r_reset.error);
        let first_pid = match r_reset.payload {
            Some(control_response::Payload::ResetCheckAck(ack)) => {
                assert!(ack.worker_pid > 0);
                ack.worker_pid
            }
            other => panic!("expected ResetCheckAck, got {other:?}"),
        };

        // 3. Invalid MountToolchain cases: slot >= 4, expected_size == 0, invalid hash.
        let valid_hash = blake3::hash(b"tc").to_hex().to_string();
        for (req_id, slot, hash, size) in [
            (5u64, 4u32, valid_hash.clone(), 4096u64),
            (6u64, 0u32, valid_hash.clone(), 0u64),
            (7u64, 0u32, "not-a-blake3-hash".to_string(), 4096u64),
        ] {
            let resp = send_ctrl(
                &mut client,
                ControlRequest {
                    req_id,
                    payload: Some(control_request::Payload::MountToolchain(
                        crate::guest_proto::MountToolchainRequest {
                            slot,
                            expected_hash: hash,
                            expected_size_bytes: size,
                        },
                    )),
                },
            )
            .await;
            assert!(!resp.ok, "expected failure for req_id={req_id}");
        }

        // 4. Valid MountToolchain, UnmountToolchain (plus invalid slot), DropCaches, ProbeCapabilities.
        let r_mount = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 8,
                payload: Some(control_request::Payload::MountToolchain(
                    crate::guest_proto::MountToolchainRequest {
                        slot: 2,
                        expected_hash: valid_hash,
                        expected_size_bytes: 8192,
                    },
                )),
            },
        )
        .await;
        assert!(r_mount.ok, "mount failed: {}", r_mount.error);
        match r_mount.payload {
            Some(control_response::Payload::MountToolchainAck(ack)) => {
                assert_eq!(ack.slot, 2);
                assert!(ack.mount_path.ends_with("tc2"));
            }
            other => panic!("expected MountToolchainAck, got {other:?}"),
        }

        let r_unmount_bad = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 9,
                payload: Some(control_request::Payload::UnmountToolchain(
                    crate::guest_proto::UnmountToolchainRequest { slot: 9 },
                )),
            },
        )
        .await;
        assert!(!r_unmount_bad.ok);

        let r_unmount = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 10,
                payload: Some(control_request::Payload::UnmountToolchain(
                    crate::guest_proto::UnmountToolchainRequest { slot: 2 },
                )),
            },
        )
        .await;
        assert!(r_unmount.ok);

        let r_drop = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 11,
                payload: Some(control_request::Payload::DropCaches(
                    crate::guest_proto::DropCachesRequest {},
                )),
            },
        )
        .await;
        assert!(r_drop.ok);

        let r_probe = send_ctrl(
            &mut client,
            ControlRequest {
                req_id: 12,
                payload: Some(control_request::Payload::ProbeCapabilities(
                    crate::guest_proto::ProbeCapabilitiesRequest {},
                )),
            },
        )
        .await;
        assert!(r_probe.ok);
        match r_probe.payload {
            Some(control_response::Payload::ProbeCapabilitiesAck(caps)) => {
                assert_eq!(caps.host_triple, "x86_64-unknown-linux-gnu");
                assert!(caps.supports_gnu_lld);
                assert!(!caps.supports_darwin_lld);
                assert!(caps.supports_dtlto_leader);
                assert!(!caps.supports_dtlto_peer);
            }
            other => panic!("expected ProbeCapabilitiesAck, got {other:?}"),
        }

        // 5. Disconnect and reconnect (simulating snapshot transport reset); second ResetCheck spawns fresh worker.
        drop(client);
        let mut client2 = UnixStream::connect(&control_uds).await.unwrap();
        let r_reset2 = send_ctrl(
            &mut client2,
            ControlRequest {
                req_id: 1,
                payload: Some(control_request::Payload::ResetCheck(
                    crate::guest_proto::ResetCheckRequest {
                        wall_clock_unix_ns: 1_700_000_123_000_000_000,
                        host_entropy_bytes: vec![0xcd; 32],
                        scratch_cas_max_bytes: 64 * 1024 * 1024,
                    },
                )),
            },
        )
        .await;
        assert!(r_reset2.ok);
        match r_reset2.payload {
            Some(control_response::Payload::ResetCheckAck(ack)) => {
                assert_ne!(ack.worker_pid, first_pid);
            }
            other => panic!("expected ResetCheckAck, got {other:?}"),
        }

        {
            let st = ops.state.lock().unwrap();
            assert_eq!(st.resets, 2);
            assert_eq!(st.mounted_slots, vec![(2, 8192)]);
            assert_eq!(st.unmounted_slots, vec![2]);
            assert_eq!(st.drop_caches_count, 1);
            assert_eq!(st.probe_count, 1);
            assert_eq!(st.calls.first().map(String::as_str), Some("mount_early"));
        }

        let _ = shutdown_tx.send(());
        server_task.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_init_cli_rejects_kvm_microvm_sandbox_mode() {
        let err = run_guest_init_cli(&[
            "--sandbox-mode".to_string(),
            "kvm-microvm".to_string(),
        ])
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("kvm-microvm"),
            "expected explicit kvm-microvm rejection error, got: {msg}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_capabilities_reports_dtlto_leader_and_peer_flags() {
        let ops = RealGuestInitOps { no_sys_setup: true };
        let caps = ops.probe_capabilities().unwrap();
        assert!(caps.supports_dtlto_leader);
        assert_eq!(caps.supports_dtlto_peer, !caps.dtlto_clang_backends.is_empty());
    }
}
