use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};

pub const MAX_LAUNCHER_FRAME_BYTES: usize = 256 * 1024; // 256 KiB
pub const LAUNCHER_PROTOCOL_VERSION: u32 = 1;

/// Validates `vm_id`: 1..=64 ASCII alphanumeric or `-`, never starting with `-`.
pub fn is_valid_vm_id(vm_id: &str) -> bool {
    !vm_id.is_empty()
        && vm_id.len() <= 64
        && !vm_id.starts_with('-')
        && vm_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpawnVmMode {
    BootBase,
    RestoreClone,
}

#[derive(Debug, Clone)]
pub struct SpawnVmParams {
    pub vm_id: String,
    pub mode: SpawnVmMode,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub scratch_size_mib: u64,
    pub initial_cpu_slots: u32,
}

#[derive(Debug)]
pub struct SpawnedVm {
    pub vm_id: String,
    pub vm_uid: u32,
    pub vm_gid: u32,
    pub api_stream: tokio::net::UnixStream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmCgroupStatus {
    pub oom_killed: bool,
    pub alive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LauncherRequest {
    Ping,
    EnsureScratchTemplate {
        size_mib: u64,
    },
    /// Prepares `<chroot_root>` and spawns jailed Firecracker.
    /// Returns `LauncherResponse::Spawned { vm_id, vm_uid, vm_gid }` WITH 1 attached `SCM_RIGHTS` FD
    /// (connected to `<chroot_root>/run/firecracker.socket`).
    SpawnVm {
        vm_id: String,
        mode: SpawnVmMode,
        vcpu_count: u32,
        mem_size_mib: u32,
        scratch_size_mib: u64,
        initial_cpu_slots: u32,
    },
    /// Invoked AFTER `PUT /snapshot/load` (or `InstanceStart`) binds `./v.sock`.
    /// Opens `<chroot_root>/v.sock` and returns `LauncherResponse::Ok` WITH 1 attached `SCM_RIGHTS` FD.
    ConnectVsock {
        vm_id: String,
    },
    /// Promotes `<boot_chroot_root>/snapshot/{vm.state,vm.mem}` -> `<base_dir>/snapshot/{vm.state,vm.mem}`
    /// (`fchown(0, 0)` + `fchmod(0o444)`).
    PromoteBaseSnapshot {
        boot_vm_id: String,
    },
    /// Atomically swaps `<chroot_root>/drives/tc{slot}.erofs` to `<toolchains_dir>/<erofs_hash>.erofs`
    /// (or `<toolchains_dir>/stub.erofs` when `erofs_hash` is `None`).
    SwapToolchainDrive {
        vm_id: String,
        slot: u8,
        erofs_hash: Option<String>,
    },
    UpdateVmCpuMax {
        vm_id: String,
        cpu_slots: u32,
    },
    QueryVmCgroupStatus {
        vm_id: String,
    },
    DestroyVm {
        vm_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LauncherResponse {
    Pong { protocol_version: u32 },
    Ok,
    Spawned { vm_id: String, vm_uid: u32, vm_gid: u32 },
    CgroupStatus { oom_killed: bool, alive: bool },
    Error { message: String },
}

#[cfg(unix)]
mod unix_proto {
    use std::io;
    use std::os::unix::io::{FromRawFd as _, OwnedFd, RawFd};
    use std::time::Duration;

    #[repr(C)]
    union CmsgSpace {
        _align: libc::cmsghdr,
        buf: [u8; 64],
    }

    pub fn set_socket_io_timeout(sock_fd: RawFd, remaining: Duration) -> io::Result<()> {
        let clamped = remaining.max(Duration::from_millis(1));
        let tv = libc::timeval {
            tv_sec: clamped.as_secs().min(i64::MAX as u64) as libc::time_t,
            tv_usec: clamped.subsec_micros() as libc::suseconds_t,
        };
        let tv_len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        if unsafe {
            libc::setsockopt(
                sock_fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                tv_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            libc::setsockopt(
                sock_fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const tv).cast(),
                tv_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn peer_credentials(sock_fd: RawFd) -> io::Result<(u32, u32)> {
        #[cfg(target_os = "linux")]
        {
            let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    sock_fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut ucred).cast(),
                    &raw mut len,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok((ucred.uid, ucred.gid))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut euid: libc::uid_t = 0;
            let mut egid: libc::gid_t = 0;
            if unsafe { libc::getpeereid(sock_fd, &mut euid, &mut egid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((euid, egid))
        }
    }

    pub fn send_msg_with_optional_fd(
        sock_fd: RawFd,
        payload: &[u8],
        attached_fd: Option<RawFd>,
    ) -> io::Result<()> {
        if payload.is_empty() || payload.len() > super::MAX_LAUNCHER_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("launcher payload length {} out of bounds", payload.len()),
            ));
        }

        #[cfg(not(target_os = "linux"))]
        {
            let one: libc::c_int = 1;
            let _ = unsafe {
                libc::setsockopt(
                    sock_fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const one).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }

        #[cfg(target_os = "linux")]
        let send_flags: libc::c_int = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let send_flags: libc::c_int = 0;

        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);

        let mut sent = 0usize;
        let mut first_call = true;
        while sent < frame.len() {
            let remaining = &frame[sent..];
            let mut iov = libc::iovec {
                iov_base: remaining.as_ptr().cast_mut().cast(),
                iov_len: remaining.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;

            let mut cmsg_space = CmsgSpace { buf: [0u8; 64] };
            if first_call && let Some(fd) = attached_fd {
                let fd_len = std::mem::size_of::<RawFd>() as libc::c_uint;
                let needed = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
                assert!(
                    std::mem::size_of::<CmsgSpace>() >= needed,
                    "CmsgSpace too small for SCM_RIGHTS"
                );
                msg.msg_control = unsafe { cmsg_space.buf.as_mut_ptr().cast() };
                msg.msg_controllen = needed as _;
                let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
                if cmsg.is_null() {
                    return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
                }
                unsafe {
                    (*cmsg).cmsg_level = libc::SOL_SOCKET;
                    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(fd_len) as _;
                    std::ptr::copy_nonoverlapping(
                        (&raw const fd).cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        std::mem::size_of::<RawFd>(),
                    );
                }
            }

            let rc = unsafe { libc::sendmsg(sock_fd, &raw const msg, send_flags) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendmsg wrote 0 bytes",
                ));
            }
            sent += rc as usize;
            first_call = false;
        }
        Ok(())
    }

    fn extract_cmsg_fds(
        msg: &libc::msghdr,
        received_fds: &mut Vec<OwnedFd>,
    ) -> io::Result<()> {
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
        while !cmsg.is_null() {
            let (cmsg_level, cmsg_type, cmsg_len) = unsafe {
                (
                    (*cmsg).cmsg_level,
                    (*cmsg).cmsg_type,
                    (*cmsg).cmsg_len as usize,
                )
            };
            if cmsg_level == libc::SOL_SOCKET && cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
                if cmsg_len >= hdr_len {
                    let fd_size = std::mem::size_of::<RawFd>();
                    let count = (cmsg_len - hdr_len) / fd_size;
                    let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    for i in 0..count {
                        let mut fd: RawFd = -1;
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * fd_size),
                                (&raw mut fd).cast::<u8>(),
                                fd_size,
                            );
                        }
                        if fd >= 0 {
                            #[cfg(not(target_os = "linux"))]
                            {
                                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                                if flags >= 0 {
                                    let _ = unsafe {
                                        libc::fcntl(
                                            fd,
                                            libc::F_SETFD,
                                            flags | libc::FD_CLOEXEC,
                                        )
                                    };
                                }
                            }
                            received_fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                        }
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
        }
        Ok(())
    }

    fn recv_exact_with_fds(
        sock_fd: RawFd,
        buf: &mut [u8],
        received_fds: &mut Vec<OwnedFd>,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let recv_flags: libc::c_int = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let recv_flags: libc::c_int = 0;

        let mut offset = 0usize;
        while offset < buf.len() {
            let slice = &mut buf[offset..];
            let mut iov = libc::iovec {
                iov_base: slice.as_mut_ptr().cast(),
                iov_len: slice.len(),
            };
            let mut cmsg_space = CmsgSpace { buf: [0u8; 64] };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = unsafe { cmsg_space.buf.as_mut_ptr().cast() };
            msg.msg_controllen = std::mem::size_of::<CmsgSpace>() as _;

            let rc = unsafe { libc::recvmsg(sock_fd, &raw mut msg, recv_flags) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            extract_cmsg_fds(&msg, received_fds)?;
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control message truncated (MSG_CTRUNC)",
                ));
            }
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF on launcher socket",
                ));
            }
            offset += rc as usize;
        }
        Ok(())
    }

    pub fn recv_msg_with_optional_fd(
        sock_fd: RawFd,
        max_bytes: usize,
    ) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
        let mut received_fds: Vec<OwnedFd> = Vec::new();
        let mut hdr = [0u8; 4];
        recv_exact_with_fds(sock_fd, &mut hdr, &mut received_fds)?;

        if received_fds.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "expected at most 1 SCM_RIGHTS fd, received {}",
                    received_fds.len()
                ),
            ));
        }

        let body_len = u32::from_be_bytes(hdr) as usize;
        if body_len == 0 || body_len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "launcher frame length {body_len} out of allowed bounds 1..={max_bytes}"
                ),
            ));
        }

        let mut body = vec![0u8; body_len];
        let mut body_fds: Vec<OwnedFd> = Vec::new();
        recv_exact_with_fds(sock_fd, &mut body, &mut body_fds)?;
        if !body_fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected {} SCM_RIGHTS fd(s) arrived during frame body",
                    body_fds.len()
                ),
            ));
        }

        Ok((body, received_fds.into_iter().next()))
    }
}

#[cfg(unix)]
pub use unix_proto::{
    peer_credentials, recv_msg_with_optional_fd, send_msg_with_optional_fd,
    set_socket_io_timeout,
};

#[derive(Debug, Clone)]
pub struct VmmLauncherClient {
    socket_path: PathBuf,
}

impl VmmLauncherClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[cfg(unix)]
    async fn call_rpc(
        &self,
        req: LauncherRequest,
        expect_fd: bool,
        timeout: Duration,
    ) -> anyhow::Result<(LauncherResponse, Option<tokio::net::UnixStream>)> {
        use std::os::unix::io::{AsRawFd as _, OwnedFd};

        let socket_path = self.socket_path.clone();
        let deadline = Instant::now() + timeout.max(Duration::from_millis(1));
        let payload = serde_json::to_vec(&req).context("failed to serialize launcher request")?;

        let (resp, maybe_fd): (LauncherResponse, Option<OwnedFd>) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<(LauncherResponse, Option<OwnedFd>)> {
                let stream = std::os::unix::net::UnixStream::connect(&socket_path).with_context(|| {
                    format!(
                        "failed to connect to VMM launcher socket {}",
                        socket_path.display()
                    )
                })?;

                let rem_send = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| anyhow::anyhow!("VMM launcher RPC timed out before send"))?;
                set_socket_io_timeout(stream.as_raw_fd(), rem_send)
                    .context("failed to set launcher socket send timeout")?;

                send_msg_with_optional_fd(stream.as_raw_fd(), &payload, None)
                    .context("failed to send request to VMM launcher")?;

                let rem_recv = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| anyhow::anyhow!("VMM launcher RPC timed out before recv"))?;
                set_socket_io_timeout(stream.as_raw_fd(), rem_recv)
                    .context("failed to set launcher socket recv timeout")?;

                let (resp_bytes, maybe_fd) =
                    recv_msg_with_optional_fd(stream.as_raw_fd(), MAX_LAUNCHER_FRAME_BYTES)
                        .context("failed to read response from VMM launcher")?;

                let resp: LauncherResponse = serde_json::from_slice(&resp_bytes)
                    .context("failed to decode VMM launcher JSON response")?;

                if let LauncherResponse::Error { message } = resp {
                    anyhow::bail!("VMM launcher returned error: {message}");
                }

                if expect_fd && maybe_fd.is_none() {
                    anyhow::bail!("VMM launcher did not attach expected SCM_RIGHTS fd");
                }
                if !expect_fd && maybe_fd.is_some() {
                    anyhow::bail!("VMM launcher attached unexpected SCM_RIGHTS fd");
                }

                Ok((resp, maybe_fd))
            })
            .await
            .context("VMM launcher RPC task panicked")??;

        let tokio_stream = match maybe_fd {
            Some(fd) => {
                let std_stream = std::os::unix::net::UnixStream::from(fd);
                std_stream
                    .set_nonblocking(true)
                    .context("failed to set received SCM_RIGHTS stream nonblocking")?;
                let stream = tokio::net::UnixStream::from_std(std_stream)
                    .context("failed to register received SCM_RIGHTS stream with Tokio")?;
                Some(stream)
            }
            None => None,
        };

        Ok((resp, tokio_stream))
    }

    #[cfg(not(unix))]
    async fn call_rpc(
        &self,
        _req: LauncherRequest,
        _expect_fd: bool,
        _timeout: Duration,
    ) -> anyhow::Result<(LauncherResponse, Option<tokio::net::UnixStream>)> {
        anyhow::bail!("VmmLauncherClient is only supported on Unix")
    }

    pub async fn ping(&self, timeout: Duration) -> anyhow::Result<u32> {
        let (resp, _) = self.call_rpc(LauncherRequest::Ping, false, timeout).await?;
        match resp {
            LauncherResponse::Pong { protocol_version } => Ok(protocol_version),
            other => anyhow::bail!("unexpected launcher response to Ping: {other:?}"),
        }
    }

    pub async fn ensure_scratch_template(
        &self,
        size_mib: u64,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::EnsureScratchTemplate { size_mib },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::Ok => Ok(()),
            other => anyhow::bail!("unexpected launcher response to EnsureScratchTemplate: {other:?}"),
        }
    }

    pub async fn spawn_vm(
        &self,
        params: &SpawnVmParams,
        timeout: Duration,
    ) -> anyhow::Result<SpawnedVm> {
        let (resp, stream) = self
            .call_rpc(
                LauncherRequest::SpawnVm {
                    vm_id: params.vm_id.clone(),
                    mode: params.mode,
                    vcpu_count: params.vcpu_count,
                    mem_size_mib: params.mem_size_mib,
                    scratch_size_mib: params.scratch_size_mib,
                    initial_cpu_slots: params.initial_cpu_slots,
                },
                true,
                timeout,
            )
            .await?;
        let api_stream = stream.context("missing SpawnVm API stream")?;
        match resp {
            LauncherResponse::Spawned {
                vm_id,
                vm_uid,
                vm_gid,
            } => Ok(SpawnedVm {
                vm_id,
                vm_uid,
                vm_gid,
                api_stream,
            }),
            other => anyhow::bail!("unexpected launcher response to SpawnVm: {other:?}"),
        }
    }

    pub async fn connect_vsock(
        &self,
        vm_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<tokio::net::UnixStream> {
        let (resp, stream) = self
            .call_rpc(
                LauncherRequest::ConnectVsock {
                    vm_id: vm_id.to_string(),
                },
                true,
                timeout,
            )
            .await?;
        let vsock_stream = stream.context("missing ConnectVsock stream")?;
        match resp {
            LauncherResponse::Ok => Ok(vsock_stream),
            other => anyhow::bail!("unexpected launcher response to ConnectVsock: {other:?}"),
        }
    }

    pub async fn promote_base_snapshot(
        &self,
        boot_vm_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::PromoteBaseSnapshot {
                    boot_vm_id: boot_vm_id.to_string(),
                },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::Ok => Ok(()),
            other => anyhow::bail!("unexpected launcher response to PromoteBaseSnapshot: {other:?}"),
        }
    }

    pub async fn swap_toolchain_drive(
        &self,
        vm_id: &str,
        slot: u8,
        erofs_hash: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::SwapToolchainDrive {
                    vm_id: vm_id.to_string(),
                    slot,
                    erofs_hash: erofs_hash.map(ToOwned::to_owned),
                },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::Ok => Ok(()),
            other => anyhow::bail!("unexpected launcher response to SwapToolchainDrive: {other:?}"),
        }
    }

    pub async fn update_vm_cpu_max(
        &self,
        vm_id: &str,
        cpu_slots: u32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::UpdateVmCpuMax {
                    vm_id: vm_id.to_string(),
                    cpu_slots,
                },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::Ok => Ok(()),
            other => anyhow::bail!("unexpected launcher response to UpdateVmCpuMax: {other:?}"),
        }
    }

    pub async fn query_vm_cgroup_status(
        &self,
        vm_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<VmCgroupStatus> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::QueryVmCgroupStatus {
                    vm_id: vm_id.to_string(),
                },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::CgroupStatus { oom_killed, alive } => {
                Ok(VmCgroupStatus { oom_killed, alive })
            }
            other => anyhow::bail!("unexpected launcher response to QueryVmCgroupStatus: {other:?}"),
        }
    }

    pub async fn destroy_vm(&self, vm_id: &str, timeout: Duration) -> anyhow::Result<()> {
        let (resp, _) = self
            .call_rpc(
                LauncherRequest::DestroyVm {
                    vm_id: vm_id.to_string(),
                },
                false,
                timeout,
            )
            .await?;
        match resp {
            LauncherResponse::Ok => Ok(()),
            other => anyhow::bail!("unexpected launcher response to DestroyVm: {other:?}"),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn scm_rights_roundtrip_and_vm_id_validation() {
        assert!(is_valid_vm_id("vm-0123456789abcdef"));
        assert!(is_valid_vm_id("a"));
        assert!(is_valid_vm_id(&"x".repeat(64)));
        assert!(!is_valid_vm_id(""));
        assert!(!is_valid_vm_id(&"x".repeat(65)));
        assert!(!is_valid_vm_id("-leading-dash"));
        assert!(!is_valid_vm_id("bad_underscore"));
        assert!(!is_valid_vm_id("bad/slash"));
        assert!(!is_valid_vm_id("../escape"));

        #[cfg(unix)]
        {
            use std::io::{self, Read as _, Write as _};
            use std::os::unix::io::{AsRawFd as _, RawFd};
            use std::os::unix::net::UnixStream;

            let (tx, rx) = UnixStream::pair().expect("ctrl pair");
            let (fd_a, mut fd_b) = UnixStream::pair().expect("payload pair");

            // Check peer_credentials on connected UDS pair.
            let (uid, gid) = peer_credentials(tx.as_raw_fd()).expect("peer_credentials");
            let expected_uid = unsafe { libc::geteuid() };
            let expected_gid = unsafe { libc::getegid() };
            assert_eq!(uid, expected_uid);
            assert_eq!(gid, expected_gid);

            set_socket_io_timeout(tx.as_raw_fd(), Duration::from_secs(2)).unwrap();
            set_socket_io_timeout(rx.as_raw_fd(), Duration::from_secs(2)).unwrap();

            let msg_bytes = serde_json::to_vec(&LauncherResponse::Spawned {
                vm_id: "vm-abc".to_string(),
                vm_uid: 300_000,
                vm_gid: 300_000,
            })
            .unwrap();
            send_msg_with_optional_fd(tx.as_raw_fd(), &msg_bytes, Some(fd_a.as_raw_fd()))
                .expect("send with fd");
            drop(fd_a);

            let (recv_bytes, received_fd) =
                recv_msg_with_optional_fd(rx.as_raw_fd(), MAX_LAUNCHER_FRAME_BYTES)
                    .expect("recv with fd");
            assert_eq!(recv_bytes, msg_bytes);
            let owned = received_fd.expect("expected attached fd");
            let mut passed_stream = UnixStream::from(owned);
            passed_stream.write_all(b"ping").unwrap();
            let mut reply = [0u8; 4];
            fd_b.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ping");
            fd_b.write_all(b"pong").unwrap();
            passed_stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"pong");

            // Reject > 1 attached FD in a single frame.
            let (extra_1, _) = UnixStream::pair().unwrap();
            let (extra_2, _) = UnixStream::pair().unwrap();
            let fds: [RawFd; 2] = [extra_1.as_raw_fd(), extra_2.as_raw_fd()];
            let payload = b"{\"op\":\"ok\"}";
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            frame.extend_from_slice(payload);

            let mut iov = libc::iovec {
                iov_base: frame.as_mut_ptr().cast(),
                iov_len: frame.len(),
            };
            let fd_bytes = std::mem::size_of_val(&fds) as libc::c_uint;
            let needed = unsafe { libc::CMSG_SPACE(fd_bytes) } as usize;
            #[repr(C)]
            union TestCmsgSpace {
                _align: libc::cmsghdr,
                buf: [u8; 64],
            }
            let mut cmsg_space = TestCmsgSpace { buf: [0u8; 64] };
            assert!(std::mem::size_of::<TestCmsgSpace>() >= needed);
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = unsafe { cmsg_space.buf.as_mut_ptr().cast() };
            msg.msg_controllen = needed as _;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fd_bytes as usize,
                );
            }
            let rc = unsafe { libc::sendmsg(tx.as_raw_fd(), &raw const msg, 0) };
            assert!(rc > 0, "sendmsg 2 fds failed: {}", io::Error::last_os_error());

            let err = recv_msg_with_optional_fd(rx.as_raw_fd(), MAX_LAUNCHER_FRAME_BYTES)
                .expect_err("2 attached fds must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }
}
