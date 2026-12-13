use crate::config::{
    SECCOMP_MODE_ENFORCE, SECCOMP_MODE_OFF, normalize_and_validate_seccomp_mode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeccompMode {
    #[default]
    Enforce,
    Off,
}

impl SeccompMode {
    pub fn parse(mode: &str) -> anyhow::Result<Self> {
        match normalize_and_validate_seccomp_mode(mode)?.as_str() {
            SECCOMP_MODE_ENFORCE => Ok(Self::Enforce),
            SECCOMP_MODE_OFF => Ok(Self::Off),
            other => anyhow::bail!("unexpected normalized seccomp mode: {other:?}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => SECCOMP_MODE_ENFORCE,
            Self::Off => SECCOMP_MODE_OFF,
        }
    }

    pub fn is_enforced(self) -> bool {
        matches!(self, Self::Enforce)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use anyhow::Context;

    // <linux/audit.h>
    #[cfg(target_arch = "x86_64")]
    pub(crate) const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    pub(crate) const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

    // <asm/unistd.h> x86_64 x32 ABI bit
    #[cfg(target_arch = "x86_64")]
    pub(crate) const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    // struct seccomp_data field byte offsets (LE 64-bit)
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const OFF_NR: u32 = 0;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const OFF_ARCH: u32 = 4;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const OFF_ARG0_LO: u32 = 16;

    // Forbidden clone(2) flags (all fit in low 32 bits)
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const RET_EPERM: u32 =
        libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const RET_ENOSYS: u32 =
        libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) const COMMON_DENIED_SYSCALLS: &[libc::c_long] = &[
        // Namespace / process inspection
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_kcmp,
        libc::SYS_pidfd_getfd,
        libc::SYS_process_mrelease,
        // High-CVE kernel subsystems
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_memfd_secret,
        libc::SYS_fanotify_init,
        libc::SYS_seccomp,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_restrict_self,
        // Filesystem / mount escape surface
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_mount,
        libc::SYS_mount_setattr,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        // Kernel / module / boot / host state
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        #[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_syslog,
        libc::SYS_vhangup,
        libc::SYS_lookup_dcookie,
        libc::SYS_nfsservctl,
        // Keyring
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        // NUMA memory policy
        libc::SYS_mbind,
        libc::SYS_set_mempolicy,
        libc::SYS_get_mempolicy,
        libc::SYS_migrate_pages,
        libc::SYS_move_pages,
    ];

    #[cfg(target_arch = "x86_64")]
    pub(super) const X86_64_EXTRA_DENIED_SYSCALLS: &[libc::c_long] = &[
        libc::SYS_ioperm,
        libc::SYS_iopl,
        libc::SYS_modify_ldt,
        libc::SYS_uselib,
        libc::SYS_sysfs,
        libc::SYS__sysctl,
        libc::SYS_ustat,
    ];

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[derive(Clone, Copy)]
    enum JumpTarget {
        Rel(u8),
        Allow,
        Eperm,
        Enosys,
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    struct PendingInsn {
        code: u16,
        jt: JumpTarget,
        jf: JumpTarget,
        k: u32,
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    struct BpfBuilder {
        insns: Vec<PendingInsn>,
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
            idx_eperm: usize,
            idx_enosys: usize,
        ) -> anyhow::Result<u8> {
            match target {
                JumpTarget::Rel(off) => Ok(off),
                JumpTarget::Allow => Self::resolve_rel(from_pc, idx_allow),
                JumpTarget::Eperm => Self::resolve_rel(from_pc, idx_eperm),
                JumpTarget::Enosys => Self::resolve_rel(from_pc, idx_enosys),
            }
        }

        fn finish(self) -> anyhow::Result<Vec<libc::sock_filter>> {
            let idx_allow = self.insns.len();
            let idx_eperm = idx_allow + 1;
            let idx_enosys = idx_allow + 2;

            let mut out = Vec::with_capacity(self.insns.len() + 3);
            for (pc, insn) in self.insns.into_iter().enumerate() {
                let jt =
                    Self::resolve_target(pc, insn.jt, idx_allow, idx_eperm, idx_enosys)?;
                let jf =
                    Self::resolve_target(pc, insn.jf, idx_allow, idx_eperm, idx_enosys)?;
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
                k: RET_EPERM,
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

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn expected_audit_arch() -> u32 {
        #[cfg(target_arch = "x86_64")]
        {
            AUDIT_ARCH_X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            AUDIT_ARCH_AARCH64
        }
    }

    /// Builds the Linux seccomp-BPF denylist program for the current target architecture.
    pub fn build_seccomp_bpf_insns() -> anyhow::Result<Vec<libc::sock_filter>> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            anyhow::bail!("seccomp BPF policy is only supported on x86_64 and aarch64 Linux");
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let mut b = BpfBuilder::new();

            // 1. Validate seccomp_data.arch.
            b.ld_abs_w(OFF_ARCH);
            b.jmp(
                libc::BPF_JEQ,
                expected_audit_arch(),
                JumpTarget::Rel(0),
                JumpTarget::Eperm,
            );

            // 2. Load seccomp_data.nr.
            b.ld_abs_w(OFF_NR);

            // 3. On x86_64, reject x32 ABI syscalls (nr >= X32_SYSCALL_BIT).
            #[cfg(target_arch = "x86_64")]
            b.jmp(
                libc::BPF_JGE,
                X32_SYSCALL_BIT,
                JumpTarget::Eperm,
                JumpTarget::Rel(0),
            );

            // 4. Return ENOSYS for clone3 so glibc falls back to clone(2).
            b.jmp(
                libc::BPF_JEQ,
                libc::SYS_clone3 as u32,
                JumpTarget::Enosys,
                JumpTarget::Rel(0),
            );

            // 5. Inspect clone(2) flags (args[0] low 32 bits).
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
                JumpTarget::Eperm,
                JumpTarget::Allow,
            );

            // 6. Restrict socket(2) domain (args[0] low 32 bits) to AF_UNIX / AF_INET / AF_INET6.
            b.jmp(
                libc::BPF_JEQ,
                libc::SYS_socket as u32,
                JumpTarget::Rel(0),
                JumpTarget::Rel(4),
            );
            b.ld_abs_w(OFF_ARG0_LO);
            b.jmp(
                libc::BPF_JEQ,
                libc::AF_UNIX as u32,
                JumpTarget::Allow,
                JumpTarget::Rel(0),
            );
            b.jmp(
                libc::BPF_JEQ,
                libc::AF_INET as u32,
                JumpTarget::Allow,
                JumpTarget::Rel(0),
            );
            b.jmp(
                libc::BPF_JEQ,
                libc::AF_INET6 as u32,
                JumpTarget::Allow,
                JumpTarget::Eperm,
            );

            // 7. Restrict personality(2) (args[0] low 32 bits) to 0 (PER_LINUX) or 0xffff_ffff.
            b.jmp(
                libc::BPF_JEQ,
                libc::SYS_personality as u32,
                JumpTarget::Rel(0),
                JumpTarget::Rel(3),
            );
            b.ld_abs_w(OFF_ARG0_LO);
            b.jmp(libc::BPF_JEQ, 0, JumpTarget::Allow, JumpTarget::Rel(0));
            b.jmp(
                libc::BPF_JEQ,
                0xffff_ffff,
                JumpTarget::Allow,
                JumpTarget::Eperm,
            );

            // 8. Unconditional syscall denylist.
            for &nr in COMMON_DENIED_SYSCALLS {
                b.jmp(
                    libc::BPF_JEQ,
                    nr as u32,
                    JumpTarget::Eperm,
                    JumpTarget::Rel(0),
                );
            }
            #[cfg(target_arch = "x86_64")]
            for &nr in X86_64_EXTRA_DENIED_SYSCALLS {
                b.jmp(
                    libc::BPF_JEQ,
                    nr as u32,
                    JumpTarget::Eperm,
                    JumpTarget::Rel(0),
                );
            }

            // 9. Trailer returns (Allow, Eperm, Enosys).
            b.finish()
        }
    }

    /// Serializes `build_seccomp_bpf_insns()` into native-endian raw `struct sock_filter` bytes.
    pub fn build_seccomp_bpf_bytes() -> anyhow::Result<Vec<u8>> {
        let insns = build_seccomp_bpf_insns()?;
        let mut bytes =
            Vec::with_capacity(insns.len() * std::mem::size_of::<libc::sock_filter>());
        for insn in insns {
            bytes.extend_from_slice(&insn.code.to_ne_bytes());
            bytes.push(insn.jt);
            bytes.push(insn.jf);
            bytes.extend_from_slice(&insn.k.to_ne_bytes());
        }
        Ok(bytes)
    }

    /// Owns an `MFD_CLOEXEC` memfd containing the serialized cBPF program positioned at offset 0.
    #[derive(Debug)]
    pub struct SeccompFdGuard {
        fd: OwnedFd,
    }

    impl SeccompFdGuard {
        pub fn new_default() -> anyhow::Result<Self> {
            let bytes = build_seccomp_bpf_bytes()?;
            Self::from_bpf_bytes(&bytes)
        }

        pub fn from_bpf_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
            let insn_size = std::mem::size_of::<libc::sock_filter>();
            anyhow::ensure!(
                !bytes.is_empty() && bytes.len().is_multiple_of(insn_size),
                "seccomp BPF byte length ({}) must be a non-empty multiple of {insn_size}",
                bytes.len()
            );

            // SAFETY: null-terminated C string literal passed to Linux memfd_create.
            let raw = unsafe { libc::memfd_create(c"shardc-seccomp".as_ptr(), libc::MFD_CLOEXEC) };
            if raw < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("memfd_create(shardc-seccomp) failed");
            }
            // SAFETY: `raw` is a valid, newly created file descriptor owned by this guard.
            let mut fd = unsafe { OwnedFd::from_raw_fd(raw) };

            if fd.as_raw_fd() <= 2 {
                // SAFETY: `fd` is open; duplicate to an FD >= 3 with FD_CLOEXEC set.
                let dup_raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if dup_raw < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("fcntl(F_DUPFD_CLOEXEC, 3) on seccomp memfd failed");
                }
                // SAFETY: `dup_raw` is a newly allocated FD owned by this guard; old `fd` closes on reassignment.
                fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
            }

            let mut written = 0usize;
            while written < bytes.len() {
                let remaining = &bytes[written..];
                // SAFETY: `fd` is open and `remaining` points to initialized bytes for `remaining.len()`.
                let n = unsafe {
                    libc::write(
                        fd.as_raw_fd(),
                        remaining.as_ptr().cast::<libc::c_void>(),
                        remaining.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err).context("failed writing seccomp BPF bytes to memfd");
                }
                if n == 0 {
                    anyhow::bail!("unexpected zero-byte write to seccomp memfd");
                }
                written += n as usize;
            }

            // SAFETY: `fd` is an open memfd; reset read offset to 0 for `bwrap --seccomp <fd>`.
            let off = unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) };
            if off != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed seeking seccomp memfd to offset 0");
            }

            Ok(Self { fd })
        }

        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        pub fn clear_cloexec_in_pre_exec(raw_fd: RawFd) -> std::io::Result<()> {
            // SAFETY: async-signal-safe fcntl(F_SETFD, 0) called only inside pre_exec (post-fork, pre-exec).
            let rc = unsafe { libc::fcntl(raw_fd, libc::F_SETFD, 0) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{SeccompFdGuard, build_seccomp_bpf_bytes, build_seccomp_bpf_insns};

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct SeccompFdGuard {
    #[allow(dead_code)]
    _private: (),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_mode_parse_normalizes_and_rejects_invalid() {
        assert_eq!(SeccompMode::parse("").unwrap(), SeccompMode::Enforce);
        assert_eq!(SeccompMode::parse("enforce").unwrap(), SeccompMode::Enforce);
        assert_eq!(SeccompMode::parse(" ENFORCE ").unwrap(), SeccompMode::Enforce);
        assert_eq!(SeccompMode::parse("off").unwrap(), SeccompMode::Off);
        assert_eq!(SeccompMode::parse("OFF").unwrap(), SeccompMode::Off);
        assert!(SeccompMode::Enforce.is_enforced());
        assert!(!SeccompMode::Off.is_enforced());
        assert_eq!(SeccompMode::Enforce.as_str(), "enforce");
        assert_eq!(SeccompMode::Off.as_str(), "off");
        assert!(SeccompMode::parse("permissive").is_err());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod linux_bpf_tests {
        use super::super::linux::{
            COMMON_DENIED_SYSCALLS, FORBIDDEN_CLONE_FLAGS, expected_audit_arch,
        };
        #[cfg(target_arch = "x86_64")]
        use super::super::linux::{X32_SYSCALL_BIT, X86_64_EXTRA_DENIED_SYSCALLS};
        use super::*;

        const EXPECTED_EPERM: u32 =
            libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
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
        fn seccomp_bpf_program_validates_bounds_and_evaluates_policy() {
            let insns = build_seccomp_bpf_insns().expect("build_seccomp_bpf_insns");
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

            let arch = expected_audit_arch();

            // Wrong arch rejected with EPERM.
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(0xdead_beef, libc::SYS_read as u32, 0)),
                EXPECTED_EPERM
            );

            // On x86_64: x32 syscall rejected with EPERM.
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(arch, X32_SYSCALL_BIT | (libc::SYS_read as u32), 0)
                ),
                EXPECTED_EPERM
            );

            // clone3 returns ENOSYS.
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, libc::SYS_clone3 as u32, 0)),
                EXPECTED_ENOSYS
            );

            // clone allows standard pthread_create flags and SIGCHLD fork.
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

            // clone denies every individual flag in FORBIDDEN_CLONE_FLAGS.
            let forbidden_flags = [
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
            ];
            for flag in forbidden_flags {
                assert_ne!((flag as u32) & FORBIDDEN_CLONE_FLAGS, 0);
                assert_eq!(
                    eval_cbpf(
                        &insns,
                        &make_seccomp_data(arch, libc::SYS_clone as u32, flag as u64)
                    ),
                    EXPECTED_EPERM,
                    "expected clone flag 0x{flag:x} to be denied"
                );
            }

            // socket allows AF_UNIX, AF_INET, AF_INET6; denies AF_NETLINK, AF_PACKET, AF_VSOCK, AF_ALG.
            for domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
                assert_eq!(
                    eval_cbpf(
                        &insns,
                        &make_seccomp_data(arch, libc::SYS_socket as u32, domain as u64)
                    ),
                    libc::SECCOMP_RET_ALLOW
                );
            }
            for denied_domain in [16u32, 17u32, 40u32, 38u32] {
                assert_eq!(
                    eval_cbpf(
                        &insns,
                        &make_seccomp_data(arch, libc::SYS_socket as u32, denied_domain as u64)
                    ),
                    EXPECTED_EPERM,
                    "expected socket domain {denied_domain} to be denied"
                );
            }

            // personality allows 0 and 0xffff_ffff; denies ADDR_NO_RANDOMIZE and PER_LINUX32 (0x0008).
            assert_eq!(
                eval_cbpf(&insns, &make_seccomp_data(arch, libc::SYS_personality as u32, 0)),
                libc::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(arch, libc::SYS_personality as u32, 0xffff_ffff)
                ),
                libc::SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(
                        arch,
                        libc::SYS_personality as u32,
                        libc::ADDR_NO_RANDOMIZE as u64
                    )
                ),
                EXPECTED_EPERM
            );
            assert_eq!(
                eval_cbpf(
                    &insns,
                    &make_seccomp_data(arch, libc::SYS_personality as u32, 0x0008)
                ),
                EXPECTED_EPERM
            );

            // Every syscall in the unconditional denylist returns EPERM.
            for &nr in COMMON_DENIED_SYSCALLS {
                assert_eq!(
                    eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                    EXPECTED_EPERM,
                    "expected syscall {nr} to be denied"
                );
            }
            #[cfg(target_arch = "x86_64")]
            for &nr in X86_64_EXTRA_DENIED_SYSCALLS {
                assert_eq!(
                    eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                    EXPECTED_EPERM,
                    "expected x86_64 syscall {nr} to be denied"
                );
            }

            // Normal compiler syscalls are allowed.
            for nr in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_openat,
                libc::SYS_mmap,
                libc::SYS_mprotect,
                libc::SYS_futex,
                libc::SYS_execve,
                libc::SYS_prctl,
                libc::SYS_memfd_create,
            ] {
                assert_eq!(
                    eval_cbpf(&insns, &make_seccomp_data(arch, nr as u32, 0)),
                    libc::SECCOMP_RET_ALLOW,
                    "expected normal syscall {nr} to be allowed"
                );
            }
        }

        #[test]
        fn seccomp_fd_guard_creates_readable_cloexec_memfd_at_offset_zero() {
            let expected = build_seccomp_bpf_bytes().expect("build_seccomp_bpf_bytes");
            let guard = SeccompFdGuard::new_default().expect("SeccompFdGuard::new_default");
            let fd = guard.raw_fd();
            assert!(fd >= 3, "expected memfd >= 3, got {fd}");

            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0, "fcntl(F_GETFD) failed");
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set in parent");

            let cur_off = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
            assert_eq!(cur_off, 0, "memfd offset must start at 0");

            let mut actual = vec![0u8; expected.len() + 16];
            let mut total = 0usize;
            loop {
                let n = unsafe {
                    libc::read(
                        fd,
                        actual[total..].as_mut_ptr().cast::<libc::c_void>(),
                        actual.len() - total,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    panic!("read from seccomp memfd failed: {err}");
                }
                if n == 0 {
                    break;
                }
                total += n as usize;
            }
            actual.truncate(total);
            assert_eq!(actual, expected);

            assert!(SeccompFdGuard::from_bpf_bytes(&[]).is_err());
            assert!(SeccompFdGuard::from_bpf_bytes(&[1, 2, 3]).is_err());
        }
    }
}
