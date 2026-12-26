#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::os::fd::RawFd;

use anyhow::Context;

#[cfg(target_arch = "x86_64")]
pub(crate) const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
pub(crate) const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7;

#[cfg(target_arch = "x86_64")]
pub(crate) const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Linux universal syscall number for `fchmodat2` (Linux >= 6.6); missing from
/// `libc 0.2.191` on `aarch64`.
#[cfg(target_arch = "x86_64")]
pub(crate) const SYS_FCHMODAT2_NR: libc::c_long = libc::SYS_fchmodat2;
#[cfg(target_arch = "aarch64")]
pub(crate) const SYS_FCHMODAT2_NR: libc::c_long = 452;

/// Linux `renameat` syscall number on both `x86_64` and `aarch64` (`libc 0.2.191`
/// defines `SYS_renameat = 38` on `aarch64-musl` but omits it on `aarch64-gnu`;
/// trapping it unconditionally prevents musl/raw-syscall children from bypassing
/// rename tracking on `aarch64-gnu`).
#[cfg(target_arch = "x86_64")]
pub(crate) const SYS_RENAMEAT_NR: libc::c_long = libc::SYS_renameat;
#[cfg(target_arch = "aarch64")]
pub(crate) const SYS_RENAMEAT_NR: libc::c_long = 38;

/// Forbidden namespace/ptrace flags for `clone(2)` `arg0` (low 32 bits).
pub(crate) const FORBIDDEN_CLONE_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWTIME
    | libc::CLONE_PTRACE
    | libc::CLONE_UNTRACED) as u32;

// struct seccomp_data field byte offsets (little-endian 64-bit).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;

const RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const RET_USER_NOTIF: u32 = libc::SECCOMP_RET_USER_NOTIF;
const RET_ENOSYS: u32 =
    libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);

/// Hottest untrapped syscalls on Linux (`x86_64` and `aarch64`), hoisted to
/// immediate `RET_ALLOW` before the trapped-syscall table. Must remain strictly
/// disjoint from `clone`, `clone3`, `socket`, `TRAPPED_COMMON_SYSCALLS`,
/// `IMMEDIATE_BYPASS_SYSCALLS`, `X86_64_HOT_LEGACY_TRAPPED_SYSCALLS`, and
/// `X86_64_LEGACY_TRAPPED_SYSCALLS`.
const HOT_ALLOW_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_lseek,
    libc::SYS_read,
    libc::SYS_mmap,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_close,
    libc::SYS_brk,
    libc::SYS_fstat,
    libc::SYS_write,
    libc::SYS_fcntl,
    libc::SYS_mprotect,
    libc::SYS_pread64,
    libc::SYS_munmap,
    libc::SYS_ioctl,
    libc::SYS_futex,
];

#[cfg(target_arch = "x86_64")]
const X86_64_HOT_LEGACY_TRAPPED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_readlink,
    libc::SYS_access,
];

const IMMEDIATE_BYPASS_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_io_uring_setup,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_mount_setattr,
    libc::SYS_open_by_handle_at,
    libc::SYS_pidfd_getfd,
];

const TRAPPED_COMMON_SYSCALLS: &[libc::c_long] = &[
    // Hottest trapped syscalls first (ordered by observed frequency)
    libc::SYS_openat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_execve,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlinkat,
    libc::SYS_unlinkat,
    libc::SYS_getdents64,
    libc::SYS_chdir,
    libc::SYS_fchdir,
    // Remaining reads/stats/mutations/exec/sockets
    libc::SYS_openat2,
    SYS_RENAMEAT_NR,
    libc::SYS_renameat2,
    libc::SYS_mkdirat,
    libc::SYS_symlinkat,
    libc::SYS_linkat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    SYS_FCHMODAT2_NR,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_utimensat,
    libc::SYS_mknodat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_execveat,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_exit_group,
];

#[cfg(target_arch = "x86_64")]
const X86_64_LEGACY_TRAPPED_SYSCALLS: &[libc::c_long] = &[
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_open,
    libc::SYS_unlink,
    libc::SYS_creat,
    libc::SYS_getdents,
    libc::SYS_rename,
    libc::SYS_mkdir,
    libc::SYS_rmdir,
    libc::SYS_symlink,
    libc::SYS_link,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_mknod,
];

/// Local `#[repr(C)]` mirror of Linux `struct open_how` (24 bytes) to avoid
/// `libc::open_how`'s `#[non_exhaustive]` construction friction.
/// Unused layout fields are prefixed with `_` so removing `#![allow(dead_code)]`
/// in Phase 3 passes Rust 2024 `-D warnings` cleanly.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OpenHow {
    pub flags: u64,
    pub _mode: u64,
    pub resolve: u64,
}

/// Local `#[repr(C)]` 64-bit Linux `struct msghdr` (56 bytes on x86_64 & aarch64),
/// avoiding musl's private padding fields in `libc::msghdr`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawUserMsghdr {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub _pad0: u32,
    pub _msg_iov: u64,
    pub _msg_iovlen: u64,
    pub _msg_control: u64,
    pub _msg_controllen: u64,
    pub _msg_flags: i32,
    pub _pad1: u32,
}

/// Local `#[repr(C)]` 64-bit Linux `struct mmsghdr` (64 bytes on x86_64 & aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawUserMmsghdr {
    pub msg_hdr: RawUserMsghdr,
    pub _msg_len: u32,
    pub _pad: u32,
}

#[derive(Clone, Copy)]
enum JumpTarget {
    Rel(u8),
    Allow,
    UserNotif,
    Enosys,
}

struct PendingInsn {
    code: u16,
    jt: JumpTarget,
    jf: JumpTarget,
    k: u32,
}

struct BpfBuilder {
    insns: Vec<PendingInsn>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self { insns: Vec::new() }
    }

    fn ld_abs_w(&mut self, offset: u32) {
        self.insns.push(PendingInsn {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            jt: JumpTarget::Rel(0),
            jf: JumpTarget::Rel(0),
            k: offset,
        });
    }

    fn jmp(&mut self, op: u32, k: u32, jt: JumpTarget, jf: JumpTarget) {
        self.insns.push(PendingInsn {
            code: (libc::BPF_JMP | op | libc::BPF_K) as u16,
            jt,
            jf,
            k,
        });
    }

    fn resolve_rel(from_pc: usize, target_pc: usize) -> anyhow::Result<u8> {
        let diff = target_pc.checked_sub(from_pc + 1).ok_or_else(|| {
            anyhow::anyhow!("invalid backward cBPF jump from {from_pc} to {target_pc}")
        })?;
        u8::try_from(diff).map_err(|_| {
            anyhow::anyhow!(
                "cBPF jump offset {diff} from {from_pc} to {target_pc} exceeds u8::MAX"
            )
        })
    }

    fn resolve_target(
        from_pc: usize,
        target: JumpTarget,
        idx_allow: usize,
        idx_user_notif: usize,
        idx_enosys: usize,
    ) -> anyhow::Result<u8> {
        match target {
            JumpTarget::Rel(off) => Ok(off),
            JumpTarget::Allow => Self::resolve_rel(from_pc, idx_allow),
            JumpTarget::UserNotif => Self::resolve_rel(from_pc, idx_user_notif),
            JumpTarget::Enosys => Self::resolve_rel(from_pc, idx_enosys),
        }
    }

    fn finish(self) -> anyhow::Result<Vec<libc::sock_filter>> {
        let idx_allow = self.insns.len();
        let idx_user_notif = idx_allow + 1;
        let idx_enosys = idx_allow + 2;

        let mut out = Vec::with_capacity(self.insns.len() + 3);
        for (pc, insn) in self.insns.into_iter().enumerate() {
            let jt =
                Self::resolve_target(pc, insn.jt, idx_allow, idx_user_notif, idx_enosys)?;
            let jf =
                Self::resolve_target(pc, insn.jf, idx_allow, idx_user_notif, idx_enosys)?;
            out.push(libc::sock_filter {
                code: insn.code,
                jt,
                jf,
                k: insn.k,
            });
        }

        let ret_code = (libc::BPF_RET | libc::BPF_K) as u16;
        out.push(libc::sock_filter {
            code: ret_code,
            jt: 0,
            jf: 0,
            k: RET_ALLOW,
        });
        out.push(libc::sock_filter {
            code: ret_code,
            jt: 0,
            jf: 0,
            k: RET_USER_NOTIF,
        });
        out.push(libc::sock_filter {
            code: ret_code,
            jt: 0,
            jf: 0,
            k: RET_ENOSYS,
        });

        Ok(out)
    }
}

/// Builds the full `SECCOMP_RET_USER_NOTIF` cBPF program for the native arch.
pub(crate) fn build_observer_bpf_insns() -> anyhow::Result<Vec<libc::sock_filter>> {
    let mut b = BpfBuilder::new();

    // 1. Validate seccomp_data.arch; non-native arch notifies supervisor to disqualify cleanly.
    b.ld_abs_w(OFF_ARCH);
    b.jmp(
        libc::BPF_JEQ,
        AUDIT_ARCH_NATIVE,
        JumpTarget::Rel(0),
        JumpTarget::UserNotif,
    );

    // 2. Load seccomp_data.nr.
    b.ld_abs_w(OFF_NR);

    // 3. On x86_64, notify supervisor on x32 ABI syscalls (nr >= X32_SYSCALL_BIT).
    #[cfg(target_arch = "x86_64")]
    b.jmp(
        libc::BPF_JGE,
        X32_SYSCALL_BIT,
        JumpTarget::UserNotif,
        JumpTarget::Rel(0),
    );

    // 3b. Hoist hottest untrapped syscalls to immediate RET_ALLOW.
    for &nr in HOT_ALLOW_SYSCALLS {
        b.jmp(
            libc::BPF_JEQ,
            nr as u32,
            JumpTarget::Allow,
            JumpTarget::Rel(0),
        );
    }

    // 4. Return ENOSYS for clone3 so glibc/musl falls back cleanly to clone(2).
    b.jmp(
        libc::BPF_JEQ,
        libc::SYS_clone3 as u32,
        JumpTarget::Enosys,
        JumpTarget::Rel(0),
    );

    // 5. Inspect clone(2) arg0 low 32 bits; allow normal fork/threads without trapping.
    b.jmp(
        libc::BPF_JEQ,
        libc::SYS_clone as u32,
        JumpTarget::Rel(0),
        JumpTarget::Rel(2),
    );
    b.ld_abs_w(OFF_ARG0_LO);
    b.jmp(
        libc::BPF_JSET,
        FORBIDDEN_CLONE_FLAGS,
        JumpTarget::UserNotif,
        JumpTarget::Allow,
    );

    // 6. Allow socket(AF_UNIX, ...); notify supervisor on any other domain.
    b.jmp(
        libc::BPF_JEQ,
        libc::SYS_socket as u32,
        JumpTarget::Rel(0),
        JumpTarget::Rel(2),
    );
    b.ld_abs_w(OFF_ARG0_LO);
    b.jmp(
        libc::BPF_JEQ,
        libc::AF_UNIX as u32,
        JumpTarget::Allow,
        JumpTarget::UserNotif,
    );

    // 6b. x86_64-only hot legacy trapped syscalls (readlink, access).
    #[cfg(target_arch = "x86_64")]
    for &nr in X86_64_HOT_LEGACY_TRAPPED_SYSCALLS {
        b.jmp(
            libc::BPF_JEQ,
            nr as u32,
            JumpTarget::UserNotif,
            JumpTarget::Rel(0),
        );
    }

    // 7. Trapped common syscalls (reads/stats/dirs, mutations, exec, sockets).
    for &nr in TRAPPED_COMMON_SYSCALLS {
        b.jmp(
            libc::BPF_JEQ,
            nr as u32,
            JumpTarget::UserNotif,
            JumpTarget::Rel(0),
        );
    }

    // 8. Bypass/mount/handle guards.
    for &nr in IMMEDIATE_BYPASS_SYSCALLS {
        b.jmp(
            libc::BPF_JEQ,
            nr as u32,
            JumpTarget::UserNotif,
            JumpTarget::Rel(0),
        );
    }

    // 9. x86_64-only legacy syscalls.
    #[cfg(target_arch = "x86_64")]
    for &nr in X86_64_LEGACY_TRAPPED_SYSCALLS {
        b.jmp(
            libc::BPF_JEQ,
            nr as u32,
            JumpTarget::UserNotif,
            JumpTarget::Rel(0),
        );
    }

    // 10. Fallthrough to RET_ALLOW, followed by RET_USER_NOTIF and RET_ENOSYS trailers.
    b.finish()
}

/// Installs `PR_SET_NO_NEW_PRIVS` + `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog)`
/// on the **calling thread only** (no `TSYNC`), sets `FD_CLOEXEC` on the returned fd
/// immediately via `fcntl(fd, F_SETFD, FD_CLOEXEC)`, and returns the raw listener fd.
/// SAFETY: Caller must invoke this on the dedicated spawner thread (not the supervisor thread).
pub(crate) unsafe fn install_user_notif_filter_on_current_thread(
    insns: &[libc::sock_filter],
) -> std::io::Result<RawFd> {
    let len = u16::try_from(insns.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "seccomp BPF program exceeds u16::MAX instructions",
        )
    })?;
    if len == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "seccomp BPF program must not be empty",
        ));
    }

    // SAFETY: Setting PR_SET_NO_NEW_PRIVS on the current thread requires no pointer args.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let fprog = libc::sock_fprog {
        len,
        filter: insns.as_ptr() as *mut libc::sock_filter,
    };

    // SAFETY: `fprog` points to valid `insns` slice for the duration of the syscall.
    let fd_long = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const libc::sock_fprog,
        )
    };
    if fd_long < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let fd = RawFd::try_from(fd_long).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "seccomp returned out-of-range file descriptor",
        )
    })?;

    // SAFETY: `fd` is a newly created seccomp listener fd owned by this function.
    let fcntl_rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    if fcntl_rc < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: Close `fd` before returning error to avoid leaking the listener descriptor.
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }

    Ok(fd)
}

/// Receives one notification via `SECCOMP_IOCTL_NOTIF_RECV` (`libc::seccomp_notif`).
pub(crate) fn notif_recv(listener_fd: RawFd) -> std::io::Result<libc::seccomp_notif> {
    // SAFETY: `libc::seccomp_notif` is a plain C struct whose all-zeros pattern is valid;
    // the kernel requires it to be zeroed prior to SECCOMP_IOCTL_NOTIF_RECV.
    let mut notif: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: `listener_fd` is a seccomp user-notif fd and `notif` is a valid mutable buffer.
    let rc = unsafe { libc::ioctl(listener_fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut notif) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(notif)
}

/// Sends `SECCOMP_USER_NOTIF_FLAG_CONTINUE` for `notif_id` via `SECCOMP_IOCTL_NOTIF_SEND`.
pub(crate) fn notif_continue(listener_fd: RawFd, notif_id: u64) -> std::io::Result<()> {
    let mut resp = libc::seccomp_notif_resp {
        id: notif_id,
        val: 0,
        error: 0,
        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
    };
    // SAFETY: `listener_fd` is a seccomp user-notif fd and `resp` is a valid `seccomp_notif_resp`.
    let rc = unsafe { libc::ioctl(listener_fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Replies to `notif_id` with synthetic kernel errno `-errno` (`flags = 0`, `val = 0`)
/// so the tracee receives `-1` with `errno` without executing the intercepted syscall.
pub(crate) fn notif_reply_errno(
    listener_fd: RawFd,
    notif_id: u64,
    errno: libc::c_int,
) -> std::io::Result<()> {
    debug_assert!(errno > 0);
    let mut resp = libc::seccomp_notif_resp {
        id: notif_id,
        val: 0,
        error: -errno,
        flags: 0,
    };
    // SAFETY: `listener_fd` is a seccomp user-notif fd and `resp` is a valid `seccomp_notif_resp`.
    let rc = unsafe { libc::ioctl(listener_fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Checks `SECCOMP_IOCTL_NOTIF_ID_VALID` for `notif_id` (returns `Ok(true)` if valid,
/// `Ok(false)` on `ENOENT`).
pub(crate) fn notif_id_valid(listener_fd: RawFd, notif_id: u64) -> std::io::Result<bool> {
    let id = notif_id;
    // SAFETY: `listener_fd` is a seccomp user-notif fd and `&id` points to a valid `u64`.
    let rc = unsafe { libc::ioctl(listener_fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &id) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err)
}

/// Queries `SECCOMP_GET_NOTIF_SIZES` and verifies exact equality (`==`) with
/// `size_of::<libc::seccomp_notif>()`, `size_of::<libc::seccomp_notif_resp>()`,
/// and `size_of::<libc::seccomp_data>()` (preventing stack buffer overflow on future kernels).
pub(crate) fn verify_kernel_notif_sizes() -> anyhow::Result<()> {
    // SAFETY: `libc::seccomp_notif_sizes` is a plain C struct of `__u16` fields.
    let mut sizes: libc::seccomp_notif_sizes = unsafe { std::mem::zeroed() };
    // SAFETY: `SECCOMP_GET_NOTIF_SIZES` writes `seccomp_notif_sizes` into `&mut sizes`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES,
            0usize,
            &mut sizes as *mut libc::seccomp_notif_sizes,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("seccomp(SECCOMP_GET_NOTIF_SIZES) failed");
    }

    let expected_notif = std::mem::size_of::<libc::seccomp_notif>();
    let expected_resp = std::mem::size_of::<libc::seccomp_notif_resp>();
    let expected_data = std::mem::size_of::<libc::seccomp_data>();

    anyhow::ensure!(
        usize::from(sizes.seccomp_notif) == expected_notif,
        "kernel seccomp_notif size ({}) != libc size ({expected_notif})",
        sizes.seccomp_notif
    );
    anyhow::ensure!(
        usize::from(sizes.seccomp_notif_resp) == expected_resp,
        "kernel seccomp_notif_resp size ({}) != libc size ({expected_resp})",
        sizes.seccomp_notif_resp
    );
    anyhow::ensure!(
        usize::from(sizes.seccomp_data) == expected_data,
        "kernel seccomp_data size ({}) != libc size ({expected_data})",
        sizes.seccomp_data
    );

    Ok(())
}

/// Returns `true` if `nr` is an immediate bypass/namespace/async-IO syscall.
pub(crate) fn is_immediate_bypass_syscall(nr: i32) -> bool {
    IMMEDIATE_BYPASS_SYSCALLS.contains(&libc::c_long::from(nr))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_ENOSYS: u32 =
        libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);

    fn make_seccomp_data(arch: u32, nr: u32, arg0: u64) -> [u8; 64] {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        data[16..24].copy_from_slice(&arg0.to_le_bytes());
        data
    }

    fn eval_cbpf(insns: &[libc::sock_filter], data: &[u8; 64]) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        let mut steps = 0usize;

        let ld_abs_w = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let jmp_jeq_k = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        let jmp_jge_k = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
        let jmp_jset_k = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
        let ret_k = (libc::BPF_RET | libc::BPF_K) as u16;

        loop {
            steps += 1;
            assert!(steps <= insns.len() + 1, "cBPF infinite loop");
            let insn = insns[pc];
            if insn.code == ld_abs_w {
                let off = insn.k as usize;
                assert!(off + 4 <= data.len(), "cBPF out-of-bounds read at {off}");
                acc = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                pc += 1;
            } else if insn.code == jmp_jeq_k {
                let jump = if acc == insn.k { insn.jt } else { insn.jf };
                pc = pc + 1 + jump as usize;
            } else if insn.code == jmp_jge_k {
                let jump = if acc >= insn.k { insn.jt } else { insn.jf };
                pc = pc + 1 + jump as usize;
            } else if insn.code == jmp_jset_k {
                let jump = if (acc & insn.k) != 0 {
                    insn.jt
                } else {
                    insn.jf
                };
                pc = pc + 1 + jump as usize;
            } else if insn.code == ret_k {
                return insn.k;
            } else {
                panic!("unexpected cBPF opcode 0x{:04x} at pc={pc}", insn.code);
            }
            assert!(pc < insns.len(), "cBPF jumped out of bounds to {pc}");
        }
    }

    #[test]
    fn bpf_program_builds_within_jump_limits_and_has_valid_size() {
        assert_eq!(std::mem::size_of::<OpenHow>(), 24);
        assert_eq!(std::mem::size_of::<RawUserMsghdr>(), 56);
        assert_eq!(std::mem::size_of::<RawUserMmsghdr>(), 64);

        let insns = build_observer_bpf_insns().expect("build_observer_bpf_insns");
        assert!(!insns.is_empty());

        let ret_k = (libc::BPF_RET | libc::BPF_K) as u16;
        let jmp_class = libc::BPF_JMP as u16;
        assert_eq!(insns.last().unwrap().code, ret_k);

        for (pc, insn) in insns.iter().enumerate() {
            if (insn.code & 0x07) == jmp_class {
                assert!(
                    pc + 1 + (insn.jt as usize) < insns.len(),
                    "pc={pc} jt={} out of bounds (len={})",
                    insn.jt,
                    insns.len()
                );
                assert!(
                    pc + 1 + (insn.jf as usize) < insns.len(),
                    "pc={pc} jf={} out of bounds (len={})",
                    insn.jf,
                    insns.len()
                );
            }
        }
    }

    #[test]
    fn bpf_simulator_allows_hot_syscalls_and_normal_clone_and_af_unix_socket() {
        let insns = build_observer_bpf_insns().expect("build_observer_bpf_insns");
        let arch = AUDIT_ARCH_NATIVE;

        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_mmap,
            libc::SYS_futex,
        ] {
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_ALLOW,
                "expected hot syscall {nr} to be allowed"
            );
        }

        let pthread_flags = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS) as u64;
        assert_eq!(
            eval_cbpf(
                &insns,
                &make_seccomp_data(arch, libc::SYS_clone as u32, pthread_flags)
            ),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_cbpf(
                &insns,
                &make_seccomp_data(arch, libc::SYS_clone as u32, libc::SIGCHLD as u64)
            ),
            libc::SECCOMP_RET_ALLOW
        );

        assert_eq!(
            eval_cbpf(
                &insns,
                &make_seccomp_data(arch, libc::SYS_socket as u32, libc::AF_UNIX as u64)
            ),
            libc::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn bpf_simulator_traps_compat_arch_x32_forbidden_clone_non_unix_socket_and_fs_syscalls() {
        let insns = build_observer_bpf_insns().expect("build_observer_bpf_insns");
        let arch = AUDIT_ARCH_NATIVE;

        // Wrong arch triggers USER_NOTIF (never kills child).
        assert_eq!(
            eval_cbpf(&insns, &make_seccomp_data(0xdead_beef, libc::SYS_read as u32, 0)),
            libc::SECCOMP_RET_USER_NOTIF
        );

        // On x86_64: x32 syscall triggers USER_NOTIF.
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            eval_cbpf(
                &insns,
                &make_seccomp_data(arch, X32_SYSCALL_BIT | (libc::SYS_read as u32), 0)
            ),
            libc::SECCOMP_RET_USER_NOTIF
        );

        // clone3 returns ENOSYS.
        assert_eq!(
            eval_cbpf(&insns, &make_seccomp_data(arch, libc::SYS_clone3 as u32, 0)),
            EXPECTED_ENOSYS
        );

        // Forbidden clone flags trigger USER_NOTIF.
        for flag in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWTIME,
            libc::CLONE_PTRACE,
            libc::CLONE_UNTRACED,
        ] {
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(arch, libc::SYS_clone as u32, flag as u64)
                ),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected clone flag 0x{flag:x} to trigger USER_NOTIF"
            );
        }

        // Non-AF_UNIX sockets trigger USER_NOTIF.
        for domain in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(arch, libc::SYS_socket as u32, domain as u64)
                ),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected socket domain {domain} to trigger USER_NOTIF"
            );
        }

        // Key trapped FS/exec/socket/bypass syscalls and all list entries trigger USER_NOTIF.
        for nr in [
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_statx,
            libc::SYS_fchdir,
            libc::SYS_execve,
            libc::SYS_sendmmsg,
            libc::SYS_io_uring_setup,
            libc::SYS_unshare,
            SYS_FCHMODAT2_NR,
            SYS_RENAMEAT_NR,
        ] {
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected syscall {nr} to trigger USER_NOTIF"
            );
        }

        for &nr in TRAPPED_COMMON_SYSCALLS {
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected trapped common syscall {nr} to trigger USER_NOTIF"
            );
        }

        for &nr in IMMEDIATE_BYPASS_SYSCALLS {
            assert!(is_immediate_bypass_syscall(nr as i32));
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected immediate bypass syscall {nr} to trigger USER_NOTIF"
            );
        }
        assert!(!is_immediate_bypass_syscall(libc::SYS_openat as i32));
        assert!(!is_immediate_bypass_syscall(libc::SYS_read as i32));

        #[cfg(target_arch = "x86_64")]
        for &nr in X86_64_HOT_LEGACY_TRAPPED_SYSCALLS
            .iter()
            .chain(X86_64_LEGACY_TRAPPED_SYSCALLS.iter())
        {
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_USER_NOTIF,
                "expected x86_64 legacy syscall {nr} to trigger USER_NOTIF"
            );
        }
    }

    #[test]
    fn hot_allow_syscalls_are_disjoint_from_all_trapped_and_return_allow() {
        let insns = build_observer_bpf_insns().expect("build_observer_bpf_insns");
        let arch = AUDIT_ARCH_NATIVE;

        for &nr in HOT_ALLOW_SYSCALLS {
            assert!(
                !TRAPPED_COMMON_SYSCALLS.contains(&nr),
                "hot allow syscall {nr} must not be in TRAPPED_COMMON_SYSCALLS"
            );
            assert!(
                !IMMEDIATE_BYPASS_SYSCALLS.contains(&nr),
                "hot allow syscall {nr} must not be in IMMEDIATE_BYPASS_SYSCALLS"
            );
            #[cfg(target_arch = "x86_64")]
            {
                assert!(
                    !X86_64_HOT_LEGACY_TRAPPED_SYSCALLS.contains(&nr),
                    "hot allow syscall {nr} must not be in X86_64_HOT_LEGACY_TRAPPED_SYSCALLS"
                );
                assert!(
                    !X86_64_LEGACY_TRAPPED_SYSCALLS.contains(&nr),
                    "hot allow syscall {nr} must not be in X86_64_LEGACY_TRAPPED_SYSCALLS"
                );
            }
            assert!(
                nr != libc::SYS_clone && nr != libc::SYS_clone3 && nr != libc::SYS_socket,
                "hot allow syscall {nr} must not be clone/clone3/socket"
            );
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                libc::SECCOMP_RET_ALLOW,
                "expected hot allow syscall {nr} to return SECCOMP_RET_ALLOW"
            );
        }
    }

    #[test]
    fn verify_kernel_notif_sizes_matches_libc() {
        verify_kernel_notif_sizes().expect("verify_kernel_notif_sizes");
    }
}
