use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::{
    DisqualificationReason, ObservedCommand, ObservedOutcome, ObservedPathSpec, ObservedTier,
    ObserverConfig, ObserverSupportStatus, RawExternalObs, probe_observer_support, run_observed,
};

struct ProbeToolchain {
    _dir: tempfile::TempDir,
    probe_bin: PathBuf,
    sysroot: PathBuf,
    sysroot_rustc: PathBuf,
}

static PROBE_TOOLCHAIN: OnceLock<ProbeToolchain> = OnceLock::new();

fn probe_source() -> String {
    let constants = format!(
        r#"
const O_PATH: i32 = {o_path};
const O_CLOEXEC: i32 = {o_cloexec};
const O_RDONLY: i32 = {o_rdonly};
const O_WRONLY: i32 = {o_wronly};
const O_RDWR: i32 = {o_rdwr};
const O_APPEND: i32 = {o_append};
const O_DIRECTORY: i32 = {o_directory};
const O_TMPFILE: i32 = {o_tmpfile};
const O_NONBLOCK: i32 = {o_nonblock};
const ENXIO: i32 = {enxio};
const AT_FDCWD: i32 = {at_fdcwd};
const AT_SYMLINK_NOFOLLOW: i32 = {at_symlink_nofollow};
const RESOLVE_BENEATH: u64 = {resolve_beneath};
const AF_UNIX: i32 = {af_unix};
const AF_INET: i32 = {af_inet};
const AF_NETLINK: i32 = {af_netlink};
const SOCK_STREAM: i32 = {sock_stream};
const SOCK_DGRAM: i32 = {sock_dgram};
const SOCK_RAW: i32 = {sock_raw};
const NETLINK_ROUTE: i32 = {netlink_route};
const SYS_IO_URING_SETUP: i64 = {sys_io_uring_setup};
const SYS_CLONE: i64 = {sys_clone};
const SYS_UTIMENSAT: i64 = {sys_utimensat};
const SYS_OPENAT2: i64 = {sys_openat2};
const SYS_SENDMSG: i64 = {sys_sendmsg};
const SYS_SENDMMSG: i64 = {sys_sendmmsg};
const CLONE_NEWUSER: usize = {clone_newuser};
const SIGCHLD: usize = {sigchld};
"#,
        o_path = libc::O_PATH,
        o_cloexec = libc::O_CLOEXEC,
        o_rdonly = libc::O_RDONLY,
        o_wronly = libc::O_WRONLY,
        o_rdwr = libc::O_RDWR,
        o_append = libc::O_APPEND,
        o_directory = libc::O_DIRECTORY,
        o_tmpfile = libc::O_TMPFILE,
        o_nonblock = libc::O_NONBLOCK,
        enxio = libc::ENXIO,
        at_fdcwd = libc::AT_FDCWD,
        at_symlink_nofollow = libc::AT_SYMLINK_NOFOLLOW,
        resolve_beneath = libc::RESOLVE_BENEATH,
        af_unix = libc::AF_UNIX,
        af_inet = libc::AF_INET,
        af_netlink = libc::AF_NETLINK,
        sock_stream = libc::SOCK_STREAM,
        sock_dgram = libc::SOCK_DGRAM,
        sock_raw = libc::SOCK_RAW,
        netlink_route = libc::NETLINK_ROUTE,
        sys_io_uring_setup = libc::SYS_io_uring_setup,
        sys_clone = libc::SYS_clone,
        sys_utimensat = libc::SYS_utimensat,
        sys_openat2 = libc::SYS_openat2,
        sys_sendmsg = libc::SYS_sendmsg,
        sys_sendmmsg = libc::SYS_sendmmsg,
        clone_newuser = libc::CLONE_NEWUSER as usize,
        sigchld = libc::SIGCHLD as usize,
    );

    let body = r#"
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    iov_base: u64,
    iov_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Msghdr {
    msg_name: u64,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: u64,
    msg_iovlen: u64,
    msg_control: u64,
    msg_controllen: u64,
    msg_flags: i32,
    _pad1: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Mmsghdr {
    msg_hdr: Msghdr,
    msg_len: u32,
    _pad: u32,
}

unsafe extern "C" {
    fn open(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn futimens(fd: i32, times: *const [Timespec; 2]) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
    fn pipe(fds: *mut i32) -> i32;
    fn fork() -> i32;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(status: i32) -> !;
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("valid cstr")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("noop");
    match mode {
        "noop" => {}
        "tier1_codegen" => {
            let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
            let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
            let tmp_dir = PathBuf::from(env::var_os("TMPDIR").expect("TMPDIR"));

            let mut entries = 0usize;
            for entry in fs::read_dir(&manifest_dir).expect("read_dir manifest") {
                let _ = entry.expect("dir entry");
                entries += 1;
            }
            assert!(entries > 0);
            let input = fs::read_to_string(manifest_dir.join("input.txt")).expect("read input.txt");

            let out_file = out_dir.join("generated.rs");
            fs::write(&out_file, format!("// {input}\n")).expect("write out_file");
            let tmp_file = tmp_dir.join("scratch.txt");
            fs::write(&tmp_file, b"scratch").expect("write tmp_file");
            let _ = fs::read(&tmp_file).expect("read tmp_file");

            let c_out = cstr(out_file.to_str().expect("utf8 out_file"));
            let fd = unsafe { open(c_out.as_ptr(), O_WRONLY | O_CLOEXEC) };
            assert!(fd >= 0, "open out_file for futimens");
            let times = [
                Timespec { tv_sec: 1_700_000_000, tv_nsec: 0 },
                Timespec { tv_sec: 1_700_000_000, tv_nsec: 0 },
            ];
            let rc = unsafe { futimens(fd, &times) };
            unsafe { close(fd); }
            assert_eq!(rc, 0, "futimens failed");
        }
        "tier1_rustc_probes" => {
            let rustc = env::var_os("TEST_RUSTC").expect("TEST_RUSTC");
            let ver = Command::new(&rustc)
                .arg("--version")
                .output()
                .expect("spawn rustc --version");
            assert!(ver.status.success(), "rustc --version failed: {ver:?}");

            let mut child = Command::new(&rustc)
                .args(["--crate-type=lib", "--emit=metadata", "-o", "/dev/null", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn failing rustc probe");
            {
                let mut stdin = child.stdin.take().expect("stdin");
                stdin.write_all(b"fn bad( {").expect("write invalid rust source");
            }
            let out = child.wait_with_output().expect("wait rustc");
            assert!(!out.status.success(), "expected invalid rustc probe to fail");
        }
        "read_file" => {
            let _ = fs::read(&args[2]).expect("read_file");
        }
        "stat_dir" => {
            let meta = fs::metadata(&args[2]).expect("stat_dir");
            assert!(meta.is_dir());
        }
        "read_dir" => {
            for entry in fs::read_dir(&args[2]).expect("read_dir") {
                let _ = entry.expect("entry");
            }
        }
        "stat_path" => {
            let _ = fs::metadata(&args[2]);
        }
        "lstat_path" => {
            let _ = fs::symlink_metadata(&args[2]);
        }
        "proc_self_fd_read" => {
            let c_path = cstr(&args[2]);
            let fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
            assert!(fd >= 0, "open O_PATH failed");
            let content = fs::read_to_string(format!("/proc/self/fd/{fd}"))
                .expect("read via /proc/self/fd");
            print!("{content}");
            unsafe { close(fd); }
        }
        "proc_self_fd_mutate" => {
            let c_path = cstr(&args[2]);
            let fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
            assert!(fd >= 0, "open O_PATH failed");
            let proc_fd = cstr(&format!("/proc/self/fd/{fd}"));
            let wfd = unsafe { open(proc_fd.as_ptr(), O_WRONLY | O_APPEND | O_CLOEXEC) };
            if wfd >= 0 {
                unsafe { close(wfd); }
            }
            unsafe { close(fd); }
        }
        "exec_path" => {
            let st = Command::new(&args[2]).arg("noop").status().expect("exec_path");
            assert!(st.success());
        }
        "outer_path_probes" => {
            let pos_tool = &args[2];
            let missing_tool = &args[3];
            let child_path_env = &args[4];
            let mod_tool = &args[5];

            let st = Command::new(pos_tool)
                .arg("noop")
                .status()
                .expect("positive outer path tool");
            assert!(st.success());

            let _ = Command::new(missing_tool).status();

            let self_exe = env::current_exe().expect("current_exe");
            let child_st = Command::new(self_exe)
                .env("PATH", child_path_env)
                .args(["exec_path_name", mod_tool])
                .status()
                .expect("spawn child with modified PATH");
            assert!(child_st.success());
        }
        "exec_path_name" => {
            let st = Command::new(&args[2])
                .arg("noop")
                .status()
                .expect("exec_path_name");
            assert!(st.success());
        }
        "write_file" => {
            fs::write(&args[2], b"outside-write").expect("write_file");
        }
        "hardlink" => {
            fs::hard_link(&args[2], &args[3]).expect("hardlink");
        }
        "socket_af_inet" => {
            let fd = unsafe { socket(AF_INET, SOCK_STREAM, 0) };
            if fd >= 0 {
                unsafe { close(fd); }
            }
        }
        "socket_af_netlink" => {
            let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
            if fd >= 0 {
                unsafe { close(fd); }
            }
        }
        "unix_connect" => {
            let _ = UnixStream::connect(&args[2]);
        }
        "stat_and_unix_connect" => {
            let meta = fs::metadata(&args[2]).expect("stat daemon socket");
            assert!(!meta.is_dir());
            let _stream = UnixStream::connect(&args[2]).expect("connect daemon socket");
        }
        "io_uring_setup" => {
            let mut params = [0u8; 120];
            let fd = unsafe { syscall(SYS_IO_URING_SETUP, 1usize, params.as_mut_ptr()) };
            if fd >= 0 {
                unsafe { close(fd as i32); }
            }
        }
        "clone_newuser" => {
            let pid = unsafe { syscall(SYS_CLONE, CLONE_NEWUSER | SIGCHLD, 0usize, 0usize, 0usize, 0usize) };
            if pid == 0 {
                unsafe { _exit(0); }
            }
            if pid > 0 {
                let mut st = 0i32;
                unsafe { waitpid(pid as i32, &mut st, 0); }
            }
        }
        "exec_git" => {
            let _ = Command::new(&args[2]).arg("--version").status();
        }
        "exec_git_rev_parse" => {
            let _ = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .expect("spawn git rev-parse");
        }
        "double_fork_tracked" => {
            let target = &args[2];
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
            let p2 = unsafe { fork() };
            assert!(p2 >= 0, "first fork failed");
            if p2 == 0 {
                unsafe { close(fds[0]); }
                let p3 = unsafe { fork() };
                if p3 == 0 {
                    let _ = fs::read(target);
                    let byte = [b'1'];
                    let _ = unsafe { write(fds[1], byte.as_ptr(), 1) };
                    unsafe { _exit(0); }
                }
                unsafe {
                    close(fds[1]);
                    _exit(0);
                }
            }
            unsafe { close(fds[1]); }
            let mut st = 0i32;
            unsafe { waitpid(p2, &mut st, 0); }
            let mut buf = [0u8; 16];
            loop {
                let n = unsafe { read(fds[0], buf.as_mut_ptr(), buf.len()) };
                if n <= 0 {
                    break;
                }
            }
            unsafe { close(fds[0]); }
        }
        "lingering_grandchild" => {
            let pid = unsafe { fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                std::thread::sleep(Duration::from_millis(1500));
                unsafe { _exit(0); }
            }
            unsafe { _exit(0); }
        }
        "utimensat_nofollow_path" => {
            let c_path = cstr(&args[2]);
            let times = [
                Timespec { tv_sec: 1_700_000_000, tv_nsec: 0 },
                Timespec { tv_sec: 1_700_000_000, tv_nsec: 0 },
            ];
            let _ = unsafe {
                syscall(
                    SYS_UTIMENSAT,
                    AT_FDCWD,
                    c_path.as_ptr(),
                    times.as_ptr(),
                    AT_SYMLINK_NOFOLLOW,
                )
            };
        }
        "openat2_resolve_beneath" => {
            let c_dir = cstr(&args[2]);
            let c_rel = cstr(&args[3]);
            let dirfd = unsafe { open(c_dir.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
            assert!(dirfd >= 0, "open dirfd failed");
            let how = OpenHow {
                flags: O_RDONLY as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH,
            };
            let fd = unsafe {
                syscall(
                    SYS_OPENAT2,
                    dirfd,
                    c_rel.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if fd >= 0 {
                unsafe { close(fd as i32); }
            }
            unsafe { close(dirfd); }
        }
        "unix_sendmsg" | "unix_sendmmsg" => {
            let sock_bytes = args[2].as_bytes();
            assert!(sock_bytes.len() < 108, "socket path too long");
            let mut addr = SockaddrUn {
                sun_family: AF_UNIX as u16,
                sun_path: [0u8; 108],
            };
            addr.sun_path[..sock_bytes.len()].copy_from_slice(sock_bytes);
            let namelen = (2 + sock_bytes.len() + 1) as u32;

            let fd = unsafe { socket(AF_UNIX, SOCK_DGRAM, 0) };
            assert!(fd >= 0, "socket(AF_UNIX, SOCK_DGRAM) failed");
            let mut payload = [b'x'; 1];
            let iov = Iovec {
                iov_base: payload.as_mut_ptr() as u64,
                iov_len: 1,
            };
            let msg = Msghdr {
                msg_name: (&addr as *const SockaddrUn) as u64,
                msg_namelen: namelen,
                _pad0: 0,
                msg_iov: (&iov as *const Iovec) as u64,
                msg_iovlen: 1,
                msg_control: 0,
                msg_controllen: 0,
                msg_flags: 0,
                _pad1: 0,
            };
            if mode == "unix_sendmsg" {
                let _ = unsafe { syscall(SYS_SENDMSG, fd, &msg as *const Msghdr, 0i32) };
            } else {
                let mut mmsg = Mmsghdr {
                    msg_hdr: msg,
                    msg_len: 0,
                    _pad: 0,
                };
                let _ = unsafe { syscall(SYS_SENDMMSG, fd, &mut mmsg as *mut Mmsghdr, 1u32, 0i32) };
            }
            unsafe { close(fd); }
        }
        "open_rdonly_tmpfile" => {
            let c_dir = cstr(&args[2]);
            let fd = unsafe { open(c_dir.as_ptr(), O_RDONLY | O_TMPFILE | O_CLOEXEC, 0o600) };
            if fd >= 0 {
                unsafe { close(fd); }
            }
        }
        "open_dev_tty_rw" => {
            for flags in [O_RDWR, O_WRONLY, O_RDONLY] {
                let fd = unsafe { open(c"/dev/tty".as_ptr(), flags) };
                assert_eq!(fd, -1, "expected open(/dev/tty, {flags}) to fail with ENXIO");
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(ENXIO),
                    "expected ENXIO for open(/dev/tty, {flags})"
                );
            }
            assert!(fs::metadata("/dev/tty").is_ok(), "expected /dev/tty metadata probe to succeed");
        }
        "proc_fd_dir_listing" => {
            for p in ["/proc/self/fd", "/proc/thread-self/fd"] {
                let mut count = 0usize;
                for entry in fs::read_dir(p).expect("read_dir proc fd") {
                    let _ = entry.expect("proc fd entry");
                    count += 1;
                }
                assert!(count > 0, "expected non-empty {p}");
            }
        }
        "jobserver_fifo" => {
            let expected: usize = args[2].parse().expect("expected token count");
            let makeflags = env::var("CARGO_MAKEFLAGS").expect("CARGO_MAKEFLAGS");
            let tmpdir = env::var("TMPDIR").expect("TMPDIR");
            let fifo_path = makeflags
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("--jobserver-auth=fifo:"))
                .expect("expected --jobserver-auth=fifo: in CARGO_MAKEFLAGS");
            assert!(
                fifo_path.starts_with(&format!("{tmpdir}/")),
                "expected fifo_path {fifo_path} under TMPDIR {tmpdir}"
            );
            let c_fifo = cstr(fifo_path);
            let fd = unsafe { open(c_fifo.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
            assert!(fd >= 0, "open jobserver fifo failed");
            let mut count = 0usize;
            let mut byte = [0u8; 1];
            loop {
                let n = unsafe { read(fd, byte.as_mut_ptr(), 1) };
                if n == 1 {
                    assert_eq!(byte[0], b'+', "unexpected jobserver token byte");
                    count += 1;
                } else if n == 0 {
                    break;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    panic!("read jobserver fifo failed: {err}");
                }
            }
            assert_eq!(count, expected, "unexpected fifo token count");
            let tokens = vec![b'+'; count];
            let mut written = 0usize;
            while written < tokens.len() {
                let n = unsafe { write(fd, tokens[written..].as_ptr(), tokens.len() - written) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    panic!("write back jobserver fifo tokens failed: {err}");
                }
                written += n as usize;
            }
            unsafe { close(fd); }
        }
        "jobserver_pipe" => {
            let expected: usize = args[2].parse().expect("expected token count");
            let makeflags = env::var("CARGO_MAKEFLAGS").expect("CARGO_MAKEFLAGS");
            let auth_pair = makeflags
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("--jobserver-auth="))
                .expect("expected --jobserver-auth= in CARGO_MAKEFLAGS");
            let (r_str, w_str) = auth_pair.split_once(',').expect("expected <r>,<w>");
            let rfd: i32 = r_str.parse().expect("parse rfd");
            let wfd: i32 = w_str.parse().expect("parse wfd");
            let fds_pair = makeflags
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("--jobserver-fds="))
                .expect("expected --jobserver-fds= in CARGO_MAKEFLAGS");
            assert_eq!(fds_pair, auth_pair, "--jobserver-fds and --jobserver-auth must match");

            let mut read_buf = vec![0u8; expected];
            let mut got = 0usize;
            while got < expected {
                let n = unsafe { read(rfd, read_buf[got..].as_mut_ptr(), expected - got) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    panic!("read jobserver pipe failed: {err}");
                }
                assert!(n > 0, "unexpected EOF on jobserver pipe after {got} bytes");
                got += n as usize;
            }
            assert!(
                read_buf.iter().all(|&b| b == b'+'),
                "unexpected pipe token bytes: {read_buf:?}"
            );
            let mut written = 0usize;
            while written < expected {
                let n = unsafe { write(wfd, read_buf[written..].as_ptr(), expected - written) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    panic!("write back jobserver pipe tokens failed: {err}");
                }
                written += n as usize;
            }
        }
        other => panic!("unknown probe mode: {other}"),
    }
}
"#;

    format!("{constants}\n{body}")
}

fn toolchain() -> &'static ProbeToolchain {
    PROBE_TOOLCHAIN.get_or_init(|| {
        let rustc_driver = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
        let sysroot_out = Command::new(&rustc_driver)
            .arg("--print")
            .arg("sysroot")
            .output()
            .expect("run rustc --print sysroot");
        assert!(
            sysroot_out.status.success(),
            "rustc --print sysroot failed: {}",
            String::from_utf8_lossy(&sysroot_out.stderr)
        );
        let sysroot = PathBuf::from(
            String::from_utf8(sysroot_out.stdout)
                .expect("utf8 sysroot")
                .trim(),
        );
        let sysroot_rustc = sysroot.join("bin/rustc");
        assert!(
            sysroot_rustc.is_file(),
            "expected real rustc at {}",
            sysroot_rustc.display()
        );

        let dir = tempfile::Builder::new()
            .prefix("shardc_observer_probe_")
            .tempdir()
            .expect("probe tempdir");
        let src_path = dir.path().join("observer_probe.rs");
        let probe_bin = dir.path().join("observer_probe_bin");
        fs::write(&src_path, probe_source()).expect("write observer_probe.rs");

        let compile_out = Command::new(&sysroot_rustc)
            .args(["--edition", "2024", "-O"])
            .arg(&src_path)
            .arg("-o")
            .arg(&probe_bin)
            .output()
            .expect("compile observer_probe_bin");
        assert!(
            compile_out.status.success(),
            "failed to compile observer_probe_bin: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );

        ProbeToolchain {
            _dir: dir,
            probe_bin,
            sysroot,
            sysroot_rustc,
        }
    })
}

fn base_config(base: &Path, probe_bin: &Path) -> ObserverConfig {
    let manifest_dir = base.join("manifest");
    let out_dir = base.join("out");
    let private_tmp_parent = base.join("private_tmp");
    fs::create_dir_all(&manifest_dir).expect("create manifest_dir");
    fs::create_dir_all(&out_dir).expect("create out_dir");
    fs::create_dir_all(&private_tmp_parent).expect("create private_tmp_parent");

    ObserverConfig {
        manifest_dir,
        out_dir,
        private_tmp_parent,
        real_binary_path: probe_bin.to_path_buf(),
        rustc_sysroot: None,
        cargo_host_target_lib_dirs: Vec::new(),
        relocatable_dep_roots: Vec::new(),
        shardc_readonly_paths: Vec::new(),
        shardc_rw_dirs: Vec::new(),
        shardc_staging_dir: None,
        daemon_socket_path: None,
        daemon_socket_parent_dir: None,
        outer_path_entries: Vec::new(),
        allow_tier2: true,
        allow_failed_git_probe: false,
        private_jobserver_tokens: None,
    }
}

fn run_probe(cfg: &ObserverConfig, mode: &str, args: &[&OsStr], env: Vec<(OsString, OsString)>) -> super::ObservedRun {
    let mut cmd_args = Vec::with_capacity(1 + args.len());
    cmd_args.push(OsString::from(mode));
    for a in args {
        cmd_args.push((*a).to_os_string());
    }
    let cmd = ObservedCommand {
        program: cfg.real_binary_path.clone(),
        args: cmd_args,
        current_dir: cfg.manifest_dir.clone(),
        env,
    };
    run_observed(cfg, &cmd).expect("run_observed")
}

fn assert_supported() {
    assert_eq!(
        probe_observer_support(),
        ObserverSupportStatus::Supported,
        "live seccomp observer must be supported on this Linux test host"
    );
}

#[test]
fn tier1_pure_codegen_and_private_tmp_qualifies() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = base_config(tmp.path(), &tc.probe_bin);

    fs::write(cfg.manifest_dir.join("input.txt"), b"hello-codegen").expect("write input.txt");

    let target_debug = tmp.path().join("target/debug");
    let target_debug_deps = target_debug.join("deps");
    fs::create_dir_all(&target_debug_deps).expect("create target/debug/deps");
    cfg.cargo_host_target_lib_dirs = vec![target_debug_deps.clone(), target_debug.clone()];

    let ld_library_path = format!("{}:{}", target_debug_deps.display(), target_debug.display());
    let run = run_probe(
        &cfg,
        "tier1_codegen",
        &[],
        vec![
            (OsString::from("CARGO_MANIFEST_DIR"), cfg.manifest_dir.as_os_str().to_os_string()),
            (OsString::from("OUT_DIR"), cfg.out_dir.as_os_str().to_os_string()),
            (OsString::from("LD_LIBRARY_PATH"), OsString::from(ld_library_path)),
        ],
    );

    assert_eq!(run.exit_code, 0);
    assert!(!run.private_tmp_dir.exists());
    assert!(cfg.out_dir.join("generated.rs").is_file());
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps, got: {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable, got {other:?}"),
    }
}

#[test]
fn tier1_live_rustc_version_and_failing_tty_probe_qualify() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.rustc_sysroot = Some(tc.sysroot.clone());

    let run = run_probe(
        &cfg,
        "tier1_rustc_probes",
        &[],
        vec![(
            OsString::from("TEST_RUSTC"),
            tc.sysroot_rustc.as_os_str().to_os_string(),
        )],
    );

    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps for rustc probes, got: {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for rustc probes, got {other:?}"),
    }
}

#[test]
fn external_file_read_promotes_to_tier2_and_disqualifies_in_tier1_only() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("external");
    fs::create_dir_all(&ext_dir).expect("create external");
    let xml_path = ext_dir.join("spec.xml");
    fs::write(&xml_path, b"<spec/>").expect("write xml");

    let mut cfg_tier2 = base_config(tmp.path(), &tc.probe_bin);
    cfg_tier2.allow_tier2 = true;
    let run_tier2 = run_probe(&cfg_tier2, "read_file", &[xml_path.as_os_str()], Vec::new());
    assert_eq!(run_tier2.exit_code, 0);
    match run_tier2.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            let canonical_xml = fs::canonicalize(&xml_path).unwrap_or_else(|_| xml_path.clone());
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_xml || p == &xml_path
                )),
                "expected FileExists for {}, got {external_deps:?}",
                xml_path.display()
            );
        }
        other => panic!("expected Tier2Observed, got {other:?}"),
    }

    let mut cfg_tier1 = base_config(tmp.path(), &tc.probe_bin);
    cfg_tier1.allow_tier2 = false;
    let run_tier1 = run_probe(&cfg_tier1, "read_file", &[xml_path.as_os_str()], Vec::new());
    assert_eq!(run_tier1.exit_code, 0);
    assert!(
        matches!(
            run_tier1.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ),
        "expected ExternalDependencyInTier1Only, got {:?}",
        run_tier1.outcome
    );
}

#[test]
fn external_dir_exists_and_dir_listing_distinguished() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_dir");
    fs::create_dir_all(&ext_dir).expect("create ext_dir");
    fs::write(ext_dir.join("a.h"), b"// a").expect("write a.h");
    let canonical_ext_dir = fs::canonicalize(&ext_dir).unwrap_or_else(|_| ext_dir.clone());

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_stat = run_probe(&cfg, "stat_dir", &[ext_dir.as_os_str()], Vec::new());
    assert_eq!(run_stat.exit_code, 0);
    match run_stat.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::DirExists {
                        spec: ObservedPathSpec::Absolute(p),
                    } if p == &canonical_ext_dir
                )),
                "expected DirExists, got {external_deps:?}"
            );
            assert!(
                !external_deps
                    .iter()
                    .any(|obs| matches!(obs, RawExternalObs::DirListing { .. })),
                "stat_dir must not record DirListing: {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed, got {other:?}"),
    }

    let run_list = run_probe(&cfg, "read_dir", &[ext_dir.as_os_str()], Vec::new());
    assert_eq!(run_list.exit_code, 0);
    match run_list.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::DirListing {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_ext_dir
                )),
                "expected DirListing, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed, got {other:?}"),
    }
}

#[test]
fn dangling_symlink_stat_vs_lstat_semantics() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("sym_ext");
    fs::create_dir_all(&ext_dir).expect("create sym_ext");
    let canonical_ext_dir = fs::canonicalize(&ext_dir).unwrap_or_else(|_| ext_dir.clone());
    let missing_target = canonical_ext_dir.join("does_not_exist");
    let dangling_link = ext_dir.join("dangling");
    symlink(&missing_target, &dangling_link).expect("create dangling symlink");
    let canonical_dangling = canonical_ext_dir.join("dangling");

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_stat = run_probe(&cfg, "stat_path", &[dangling_link.as_os_str()], Vec::new());
    assert_eq!(run_stat.exit_code, 0);
    match run_stat.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.contains(&RawExternalObs::SymlinkTarget {
                    spec: ObservedPathSpec::Absolute(canonical_dangling.clone()),
                    target: missing_target.clone(),
                }),
                "expected SymlinkTarget on stat, got {external_deps:?}"
            );
            assert!(
                external_deps.contains(&RawExternalObs::PathMissing {
                    spec: ObservedPathSpec::Absolute(missing_target.clone()),
                    follow_symlinks: true,
                }),
                "expected PathMissing(follow_symlinks=true) on stat, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed on stat, got {other:?}"),
    }

    let run_lstat = run_probe(&cfg, "lstat_path", &[dangling_link.as_os_str()], Vec::new());
    assert_eq!(run_lstat.exit_code, 0);
    match run_lstat.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.contains(&RawExternalObs::SymlinkTarget {
                    spec: ObservedPathSpec::Absolute(canonical_dangling),
                    target: missing_target,
                }),
                "expected SymlinkTarget on lstat, got {external_deps:?}"
            );
            assert!(
                !external_deps
                    .iter()
                    .any(|obs| matches!(obs, RawExternalObs::PathMissing { .. })),
                "lstat on existing dangling symlink must not record PathMissing: {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed on lstat, got {other:?}"),
    }
}

#[test]
fn proc_self_fd_magic_symlink_escape_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_fd");
    fs::create_dir_all(&ext_dir).expect("create ext_fd");
    let ext_file = ext_dir.join("secret.txt");
    fs::write(&ext_file, b"magic-fd-data").expect("write ext_file");
    let canonical_ext_file = fs::canonicalize(&ext_file).unwrap_or_else(|_| ext_file.clone());

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_read = run_probe(&cfg, "proc_self_fd_read", &[ext_file.as_os_str()], Vec::new());
    assert_eq!(run_read.exit_code, 0);
    assert_eq!(run_read.stdout, b"magic-fd-data");
    match run_read.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_ext_file
                )),
                "expected FileExists via /proc/self/fd, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed for /proc/self/fd read, got {other:?}"),
    }

    let run_mut = run_probe(&cfg, "proc_self_fd_mutate", &[ext_file.as_os_str()], Vec::new());
    assert_eq!(run_mut.exit_code, 0);
    assert!(
        matches!(
            run_mut.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ),
        "expected SideEffectOutsideOutDir for /proc/self/fd mutation, got {:?}",
        run_mut.outcome
    );
}

#[test]
fn shebang_binfmt_script_inside_manifest_tracks_interpreter() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = base_config(tmp.path(), &tc.probe_bin);

    // Pure compiled interpreter outside manifest_dir/out_dir avoids Fedora /bin/sh /dev/tty O_RDWR.
    let ext_bin_dir = tmp.path().join("ext_interp");
    fs::create_dir_all(&ext_bin_dir).expect("create ext_interp");
    let interp_path = ext_bin_dir.join("mini_interp");
    fs::copy(&tc.probe_bin, &interp_path).expect("copy probe_bin as interpreter");
    fs::set_permissions(&interp_path, fs::Permissions::from_mode(0o755)).expect("chmod interp");
    let canonical_interp = fs::canonicalize(&interp_path).unwrap_or_else(|_| interp_path.clone());

    let script_path = cfg.manifest_dir.join("hook.sh");
    fs::write(&script_path, format!("#!{} noop\n", interp_path.display())).expect("write script");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod script");

    let run = run_probe(&cfg, "exec_path", &[script_path.as_os_str()], Vec::new());
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_interp
                )),
                "expected FileExists for shebang interpreter {}, got {external_deps:?}",
                canonical_interp.display()
            );
        }
        other => panic!("expected Tier2Observed for shebang script, got {other:?}"),
    }

    // Also verify real #!/bin/sh interpreter tracking disqualifies in Tier 1-only mode before /bin/sh runs.
    let mut cfg_tier1 = base_config(tmp.path(), &tc.probe_bin);
    cfg_tier1.allow_tier2 = false;
    let sh_script = cfg_tier1.manifest_dir.join("real_sh.sh");
    fs::write(&sh_script, "#!/bin/sh\nexit 0\n").expect("write sh_script");
    fs::set_permissions(&sh_script, fs::Permissions::from_mode(0o755)).expect("chmod sh_script");

    let run_sh = run_probe(&cfg_tier1, "exec_path", &[sh_script.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_sh.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ),
        "expected ExternalDependencyInTier1Only for #!/bin/sh, got {:?}",
        run_sh.outcome
    );
}

#[test]
fn outer_path_positive_negative_and_child_path_override() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");

    let dir_a = tmp.path().join("path_a");
    let dir_b = tmp.path().join("path_b");
    let dir_c = tmp.path().join("path_c");
    fs::create_dir_all(&dir_a).expect("create dir_a");
    fs::create_dir_all(&dir_b).expect("create dir_b");
    fs::create_dir_all(&dir_c).expect("create dir_c");

    let pos_tool_path = dir_b.join("my_pos_tool");
    fs::copy(&tc.probe_bin, &pos_tool_path).expect("copy pos tool");
    fs::set_permissions(&pos_tool_path, fs::Permissions::from_mode(0o755)).expect("chmod pos tool");

    let mod_tool_path = dir_b.join("my_mod_tool");
    fs::copy(&tc.probe_bin, &mod_tool_path).expect("copy mod tool");
    fs::set_permissions(&mod_tool_path, fs::Permissions::from_mode(0o755)).expect("chmod mod tool");
    let canonical_mod_tool =
        fs::canonicalize(&mod_tool_path).unwrap_or_else(|_| mod_tool_path.clone());

    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.outer_path_entries = vec![dir_a.clone(), dir_b.clone()];
    let outer_path = format!("{}:{}", dir_a.display(), dir_b.display());
    let child_path = format!("{}:{}:{}", dir_a.display(), dir_b.display(), dir_c.display());

    let run = run_probe(
        &cfg,
        "outer_path_probes",
        &[
            OsStr::new("my_pos_tool"),
            OsStr::new("my_missing_tool"),
            OsStr::new(&child_path),
            OsStr::new("my_mod_tool"),
        ],
        vec![(OsString::from("PATH"), OsString::from(outer_path))],
    );

    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.contains(&RawExternalObs::PathExecutable {
                    name: "my_pos_tool".to_string(),
                    resolved_path: Some(pos_tool_path),
                }),
                "expected collapsed positive PathExecutable, got {external_deps:?}"
            );
            assert!(
                external_deps.contains(&RawExternalObs::PathExecutable {
                    name: "my_missing_tool".to_string(),
                    resolved_path: None,
                }),
                "expected collapsed negative PathExecutable, got {external_deps:?}"
            );
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_mod_tool
                )),
                "expected concrete FileExists for child-modified PATH tool, got {external_deps:?}"
            );
            assert!(
                !external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::PathExecutable { name, .. } if name == "my_mod_tool"
                )),
                "child-modified PATH tool must not collapse to PathExecutable: {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed, got {other:?}"),
    }
}

#[test]
fn write_outside_out_dir_and_hardlink_escape_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_mut");
    fs::create_dir_all(&ext_dir).expect("create ext_mut");
    let outside_write = ext_dir.join("escape.txt");
    let ext_src = ext_dir.join("source.txt");
    fs::write(&ext_src, b"hardlink-src").expect("write ext_src");

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_write = run_probe(&cfg, "write_file", &[outside_write.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_write.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ),
        "expected SideEffectOutsideOutDir for outside write, got {:?}",
        run_write.outcome
    );

    let out_link = cfg.out_dir.join("hardlinked.txt");
    let run_link = run_probe(
        &cfg,
        "hardlink",
        &[ext_src.as_os_str(), out_link.as_os_str()],
        Vec::new(),
    );
    assert!(
        matches!(
            run_link.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ),
        "expected SideEffectOutsideOutDir for external hardlink, got {:?}",
        run_link.outcome
    );
}

#[test]
fn sockets_inet_netlink_and_external_unix_disqualified_while_daemon_socket_allowed() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let runtime_dir = tmp.path().join("runtime");
    fs::create_dir_all(&runtime_dir).expect("create runtime_dir");
    let daemon_sock = runtime_dir.join("daemon.sock");
    let ext_sock = runtime_dir.join("other.sock");
    let _daemon_listener = UnixListener::bind(&daemon_sock).expect("bind daemon.sock");
    let _ext_listener = UnixListener::bind(&ext_sock).expect("bind other.sock");

    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.daemon_socket_path = Some(daemon_sock.clone());
    cfg.daemon_socket_parent_dir = Some(runtime_dir);

    let run_inet = run_probe(&cfg, "socket_af_inet", &[], Vec::new());
    assert!(
        matches!(
            run_inet.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::NetworkAccess(_))
        ),
        "expected NetworkAccess for AF_INET, got {:?}",
        run_inet.outcome
    );

    let run_netlink = run_probe(&cfg, "socket_af_netlink", &[], Vec::new());
    assert!(
        matches!(
            run_netlink.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::NetworkAccess(_))
        ),
        "expected NetworkAccess for AF_NETLINK, got {:?}",
        run_netlink.outcome
    );

    let run_ext_unix = run_probe(&cfg, "unix_connect", &[ext_sock.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_ext_unix.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSocketAccess(_))
        ),
        "expected ExternalSocketAccess for external AF_UNIX, got {:?}",
        run_ext_unix.outcome
    );

    let run_daemon = run_probe(
        &cfg,
        "stat_and_unix_connect",
        &[daemon_sock.as_os_str()],
        Vec::new(),
    );
    assert_eq!(run_daemon.exit_code, 0);
    match run_daemon.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "daemon socket access must stay Tier1Portable, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for daemon socket, got {other:?}"),
    }
}

#[test]
fn io_uring_and_clone_newuser_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_uring = run_probe(&cfg, "io_uring_setup", &[], Vec::new());
    assert!(
        matches!(
            run_uring.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::UnsupportedSandboxOrAsyncIo(_))
        ),
        "expected UnsupportedSandboxOrAsyncIo for io_uring_setup, got {:?}",
        run_uring.outcome
    );

    let run_clone = run_probe(&cfg, "clone_newuser", &[], Vec::new());
    assert!(
        matches!(
            run_clone.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::UnsupportedSandboxOrAsyncIo(_))
        ),
        "expected UnsupportedSandboxOrAsyncIo for clone(CLONE_NEWUSER), got {:?}",
        run_clone.outcome
    );
}

#[test]
fn vcs_git_exec_and_dot_git_stat_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_git = run_probe(&cfg, "exec_git", &[OsStr::new("/usr/bin/git")], Vec::new());
    assert!(
        matches!(
            run_git.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ),
        "expected VcsOrNestedCargo for git exec, got {:?}",
        run_git.outcome
    );

    // Missing `<CARGO_MANIFEST_DIR>/.git` (relative & absolute) qualifies cleanly at Tier 1.
    let dot_git = cfg.manifest_dir.join(".git");
    for probe_arg in [OsStr::new(".git"), dot_git.as_os_str()] {
        let run_missing = run_probe(&cfg, "stat_path", &[probe_arg], Vec::new());
        assert_eq!(run_missing.exit_code, 0);
        match run_missing.outcome {
            ObservedOutcome::Qualified { tier, external_deps } => {
                assert_eq!(tier, ObservedTier::Tier1Portable);
                assert!(
                    external_deps.is_empty(),
                    "expected empty external_deps for missing .git stat ({}), got {external_deps:?}",
                    probe_arg.to_string_lossy()
                );
            }
            other => panic!(
                "expected Tier1Portable for missing .git stat ({}), got {other:?}",
                probe_arg.to_string_lossy()
            ),
        }
    }

    // Missing `<CARGO_MANIFEST_DIR>/.git/HEAD` still disqualifies.
    let dot_git_head = cfg.manifest_dir.join(".git/HEAD");
    let run_head = run_probe(&cfg, "stat_path", &[dot_git_head.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_head.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ),
        "expected VcsOrNestedCargo for .git/HEAD stat, got {:?}",
        run_head.outcome
    );

    // Existing `<CARGO_MANIFEST_DIR>/.git` (file or directory) still disqualifies.
    fs::write(&dot_git, b"gitdir: /tmp/worktree\n").expect("write .git file");
    let run_existing_file = run_probe(&cfg, "stat_path", &[dot_git.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_existing_file.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ),
        "expected VcsOrNestedCargo for existing .git file stat, got {:?}",
        run_existing_file.outcome
    );
    fs::remove_file(&dot_git).expect("remove .git file");

    fs::create_dir_all(&dot_git).expect("create .git dir");
    let run_existing_dir = run_probe(&cfg, "stat_path", &[dot_git.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_existing_dir.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ),
        "expected VcsOrNestedCargo for existing .git dir stat, got {:?}",
        run_existing_dir.outcome
    );
}

#[test]
fn double_fork_grandchild_tracked_and_lingering_grandchild_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_fork");
    fs::create_dir_all(&ext_dir).expect("create ext_fork");
    let ext_file = ext_dir.join("grandchild_dep.txt");
    fs::write(&ext_file, b"from-grandchild").expect("write ext_file");
    let canonical_ext_file = fs::canonicalize(&ext_file).unwrap_or_else(|_| ext_file.clone());

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_tracked = run_probe(
        &cfg,
        "double_fork_tracked",
        &[ext_file.as_os_str()],
        Vec::new(),
    );
    assert_eq!(run_tracked.exit_code, 0);
    match run_tracked.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == &canonical_ext_file
                )),
                "expected double-forked grandchild FileExists, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier2Observed for synchronized double-fork, got {other:?}"),
    }

    let start = Instant::now();
    let run_linger = run_probe(&cfg, "lingering_grandchild", &[], Vec::new());
    let elapsed = start.elapsed();
    assert!(
        matches!(
            run_linger.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::BackgroundProcessLeaked)
        ),
        "expected BackgroundProcessLeaked, got {:?}",
        run_linger.outcome
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "lingering grandchild took too long to time out: {elapsed:?}"
    );
}

#[test]
fn trailing_slash_symlink_utimensat_and_lstat_do_not_bypass_out_dir() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_trailing_dir");
    fs::create_dir_all(&ext_dir).expect("create ext_trailing_dir");
    let canonical_ext_dir = fs::canonicalize(&ext_dir).unwrap_or_else(|_| ext_dir.clone());

    let cfg = base_config(tmp.path(), &tc.probe_bin);
    let out_link = cfg.out_dir.join("link");
    symlink(&ext_dir, &out_link).expect("create out_dir/link -> ext_dir");

    let link_slash = OsString::from(format!("{}/", out_link.display()));
    let link_dot = OsString::from(format!("{}/.", out_link.display()));

    let run_mut = run_probe(&cfg, "utimensat_nofollow_path", &[&link_slash], Vec::new());
    assert!(
        matches!(
            run_mut.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ),
        "expected SideEffectOutsideOutDir for utimensat(<out_dir>/link/, AT_SYMLINK_NOFOLLOW), got {:?}",
        run_mut.outcome
    );

    for probe_path in [&link_slash, &link_dot] {
        let run_lstat = run_probe(&cfg, "lstat_path", &[probe_path], Vec::new());
        assert_eq!(run_lstat.exit_code, 0);
        match run_lstat.outcome {
            ObservedOutcome::Qualified { tier, external_deps } => {
                assert_eq!(tier, ObservedTier::Tier2Observed);
                assert!(
                    external_deps.contains(&RawExternalObs::DirExists {
                        spec: ObservedPathSpec::Absolute(canonical_ext_dir.clone()),
                    }),
                    "expected external DirExists for {}, got {external_deps:?}",
                    probe_path.to_string_lossy()
                );
            }
            other => panic!(
                "expected Tier2Observed for lstat({}), got {other:?}",
                probe_path.to_string_lossy()
            ),
        }
    }
}

#[test]
fn openat2_sendmsg_sendmmsg_and_rdonly_tmpfile_disqualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ext_dir = tmp.path().join("ext_adv");
    fs::create_dir_all(&ext_dir).expect("create ext_adv");
    let ext_file = ext_dir.join("secret.txt");
    fs::write(&ext_file, b"secret").expect("write ext_file");

    let ext_sock = ext_dir.join("dgram.sock");
    let _dgram = UnixDatagram::bind(&ext_sock).expect("bind dgram.sock");

    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run_openat2 = run_probe(
        &cfg,
        "openat2_resolve_beneath",
        &[ext_dir.as_os_str(), OsStr::new("secret.txt")],
        Vec::new(),
    );
    assert!(
        matches!(
            run_openat2.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::UnsupportedSandboxOrAsyncIo(_))
        ),
        "expected UnsupportedSandboxOrAsyncIo for openat2 RESOLVE_BENEATH outside scratch, got {:?}",
        run_openat2.outcome
    );

    let run_sendmsg = run_probe(&cfg, "unix_sendmsg", &[ext_sock.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_sendmsg.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSocketAccess(_))
        ),
        "expected ExternalSocketAccess for sendmsg to external Unix socket, got {:?}",
        run_sendmsg.outcome
    );

    let run_sendmmsg = run_probe(&cfg, "unix_sendmmsg", &[ext_sock.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_sendmmsg.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSocketAccess(_))
        ),
        "expected ExternalSocketAccess for sendmmsg to external Unix socket, got {:?}",
        run_sendmmsg.outcome
    );

    let run_tmpfile = run_probe(&cfg, "open_rdonly_tmpfile", &[ext_dir.as_os_str()], Vec::new());
    assert!(
        matches!(
            run_tmpfile.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ),
        "expected SideEffectOutsideOutDir for open(O_RDONLY | O_TMPFILE) outside OUT_DIR, got {:?}",
        run_tmpfile.outcome
    );
}

#[test]
fn observer_returns_enxio_on_dev_tty_open_and_stays_qualified() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run = run_probe(&cfg, "open_dev_tty_rw", &[], Vec::new());
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps for /dev/tty opens + metadata probe, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for /dev/tty open_dev_tty_rw, got {other:?}"),
    }
}

#[test]
fn observer_exempts_proc_self_fd_dir_listing_without_recording_pid() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = base_config(tmp.path(), &tc.probe_bin);

    let run = run_probe(&cfg, "proc_fd_dir_listing", &[], Vec::new());
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected zero /proc/*/fd DirListing observations, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for proc_fd_dir_listing, got {other:?}"),
    }
}

#[test]
fn observer_private_jobserver_fifo_avoids_disqualification_and_provides_tokens() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");

    let ext_dir = tmp.path().join("ext_jobserver");
    fs::create_dir_all(&ext_dir).expect("create ext_jobserver");
    let ext_fifo = ext_dir.join("ext.fifo");
    let c_ext_fifo =
        std::ffi::CString::new(ext_fifo.as_os_str().as_encoded_bytes()).expect("cstr ext_fifo");
    let mk_rc = unsafe { libc::mkfifo(c_ext_fifo.as_ptr(), 0o600) };
    assert_eq!(mk_rc, 0, "mkfifo ext_fifo failed");

    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.allow_tier2 = false;
    cfg.private_jobserver_tokens = Some(8);

    let makeflags = format!("-j --jobserver-auth=fifo:{}", ext_fifo.display());
    let run = run_probe(
        &cfg,
        "jobserver_fifo",
        &[OsStr::new("7")],
        vec![(OsString::from("CARGO_MAKEFLAGS"), OsString::from(makeflags))],
    );
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps for private FIFO jobserver, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for private FIFO jobserver, got {other:?}"),
    }
}

#[test]
fn observer_private_jobserver_pipe_provides_tokens_to_child() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");

    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.allow_tier2 = false;
    cfg.private_jobserver_tokens = Some(6);

    let run = run_probe(
        &cfg,
        "jobserver_pipe",
        &[OsStr::new("5")],
        vec![(
            OsString::from("CARGO_MAKEFLAGS"),
            OsString::from("-j --jobserver-fds=99,100 --jobserver-auth=99,100"),
        )],
    );
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps for private pipe jobserver, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for private pipe jobserver, got {other:?}"),
    }
}

#[test]
fn e2e_failed_git_rev_parse_in_non_git_dir_stays_tier1_when_enabled() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.allow_failed_git_probe = true;

    for ancestor in cfg.manifest_dir.ancestors() {
        assert!(
            matches!(
                fs::symlink_metadata(ancestor.join(".git")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ),
            "expected no .git ancestor at {}",
            ancestor.display()
        );
    }

    let path_env = std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    let run = run_probe(
        &cfg,
        "exec_git_rev_parse",
        &[],
        vec![(OsString::from("PATH"), path_env)],
    );
    assert_eq!(run.exit_code, 0);
    match run.outcome {
        ObservedOutcome::Qualified { tier, external_deps } => {
            assert_eq!(tier, ObservedTier::Tier1Portable);
            assert!(
                external_deps.is_empty(),
                "expected empty external_deps for failed git rev-parse probe, got {external_deps:?}"
            );
        }
        other => panic!("expected Tier1Portable for failed git rev-parse probe, got {other:?}"),
    }
}

#[test]
fn e2e_git_rev_parse_in_real_git_repo_disqualifies_even_when_enabled() {
    assert_supported();
    let tc = toolchain();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = base_config(tmp.path(), &tc.probe_bin);
    cfg.allow_failed_git_probe = true;

    fs::create_dir_all(cfg.manifest_dir.join(".git")).expect("create .git dir");

    let path_env = std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    let run = run_probe(
        &cfg,
        "exec_git_rev_parse",
        &[],
        vec![(OsString::from("PATH"), path_env)],
    );
    assert_eq!(run.exit_code, 0);
    assert!(
        matches!(
            run.outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ),
        "expected VcsOrNestedCargo when .git exists in manifest_dir, got {:?}",
        run.outcome
    );
}
