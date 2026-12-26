#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;

#[cfg(target_arch = "x86_64")]
use super::bpf::X32_SYSCALL_BIT;
use super::bpf::{
    AUDIT_ARCH_NATIVE, OpenHow, RawUserMmsghdr, RawUserMsghdr, SYS_FCHMODAT2_NR, SYS_RENAMEAT_NR,
    build_observer_bpf_insns, install_user_notif_filter_on_current_thread,
    is_immediate_bypass_syscall, notif_continue, notif_id_valid, notif_recv, notif_reply_errno,
    verify_kernel_notif_sizes,
};
use super::classify::{
    AccessKind, FdTargetKind, ObserverState, SocketEndpoint, SyscallReply, TtyPathContext,
    classify_proc_fd_target,
};
use super::types::{
    DisqualificationReason, ENV_IN_BUILD_SCRIPT_OBSERVER, MAX_TRACEE_PATH_BYTES, ObservedCommand,
    ObservedRun, ObserverConfig, ObserverSupportStatus,
};

const LINUX_O_ACCMODE: libc::c_int = 0o3;
const MAX_SENDMMSG_VLEN: u32 = 1024;
const MAX_ENVP_SCAN_ENTRIES: usize = 1024;
const GRACE_WINDOW_MS: u64 = 50;
const MAX_NOTIFS_PER_POLL: usize = 64;
const MAX_TID_TGID_CACHE_ENTRIES: usize = 4_096;
const MAX_TID_CWD_CACHE_ENTRIES: usize = 4_096;
const STACK_PATH_BUF_LEN: usize = 256;
const ENVP_PTR_CHUNK_ENTRIES: usize = 64;
const MIN_OBSERVER_WORKERS: usize = 2;
const MAX_OBSERVER_WORKERS: usize = 6;

fn observer_worker_count() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(MIN_OBSERVER_WORKERS)
        .clamp(MIN_OBSERVER_WORKERS, MAX_OBSERVER_WORKERS)
}

#[derive(Default)]
struct SupervisorCache {
    tid_to_tgid: HashMap<u32, u32>,
    tid_to_cwd: HashMap<u32, Arc<PathBuf>>,
    cwd_epoch: u64,
    cwd_cache_disabled: bool,
}

impl SupervisorCache {
    fn commit_tgid(&mut self, pending: Option<(u32, u32)>) {
        if let Some((tid, tgid)) = pending {
            if self.tid_to_tgid.len() >= MAX_TID_TGID_CACHE_ENTRIES
                && !self.tid_to_tgid.contains_key(&tid)
            {
                self.tid_to_tgid.clear();
            }
            self.tid_to_tgid.insert(tid, tgid);
        }
    }
}

struct SharedSupervisorCache {
    inner: Mutex<SupervisorCache>,
}

impl SharedSupervisorCache {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SupervisorCache::default()),
        }
    }

    /// Looks up `tid`'s `tgid` from cache or `/proc/{tid}/status` outside the mutex.
    /// Returns `(tgid, pending_commit)` where `pending_commit` is `Some((tid, tgid))`
    /// iff `/proc/{tid}/status` was just read and should be committed ONLY after
    /// `validate_notif_or_discard` succeeds.
    fn lookup_tgid(&self, tid: u32, force_refresh: bool) -> (u32, Option<(u32, u32)>) {
        if !force_refresh {
            let guard = self.inner.lock().expect("supervisor cache mutex");
            if let Some(&tgid) = guard.tid_to_tgid.get(&tid) {
                return (tgid, None);
            }
        }
        match read_tracee_tgid(tid) {
            Some(tgid) => (tgid, Some((tid, tgid))),
            None => (tid, None),
        }
    }

    fn commit_tgid(&self, pending: Option<(u32, u32)>) {
        if pending.is_some() {
            let mut guard = self.inner.lock().expect("supervisor cache mutex");
            guard.commit_tgid(pending);
        }
    }

    /// Returns `(Some(cached_cwd), None)` on hit; when disabled or on miss, reads `/proc/{tid}/cwd`
    /// outside the mutex and returns `(Some(cwd), Some((tid, cwd_arc, observed_epoch)))` when
    /// caching is enabled (`pending` is `None` when `cwd_cache_disabled == true`), or `(None, None)`
    /// if `/proc/{tid}/cwd` could not be read. `pending` MUST be committed via `commit_cwd` ONLY
    /// after `validate_notif_or_discard` succeeds.
    fn lookup_cwd(&self, tid: u32) -> (Option<Arc<PathBuf>>, Option<(u32, Arc<PathBuf>, u64)>) {
        let (disabled, observed_epoch) = {
            let guard = self.inner.lock().expect("supervisor cache mutex");
            if !guard.cwd_cache_disabled
                && let Some(cached) = guard.tid_to_cwd.get(&tid)
            {
                return (Some(Arc::clone(cached)), None);
            }
            (guard.cwd_cache_disabled, guard.cwd_epoch)
        };
        let Some(p) = read_tracee_cwd(tid) else {
            return (None, None);
        };
        let arc = Arc::new(p);
        if disabled {
            (Some(arc), None)
        } else {
            (Some(Arc::clone(&arc)), Some((tid, arc, observed_epoch)))
        }
    }

    fn commit_cwd(&self, pending: Option<(u32, Arc<PathBuf>, u64)>) {
        if let Some((tid, cwd, observed_epoch)) = pending {
            let mut guard = self.inner.lock().expect("supervisor cache mutex");
            if guard.cwd_cache_disabled || guard.cwd_epoch != observed_epoch {
                return;
            }
            if guard.tid_to_cwd.len() >= MAX_TID_CWD_CACHE_ENTRIES
                && !guard.tid_to_cwd.contains_key(&tid)
            {
                guard.tid_to_cwd.clear();
            }
            guard.tid_to_cwd.insert(tid, cwd);
        }
    }

    /// Increments `cwd_epoch`, clears `tid_to_cwd`, and if `disable_permanently` is `true`,
    /// sets `cwd_cache_disabled = true` for the remainder of the run.
    fn invalidate_all_cwds(&self, disable_permanently: bool) {
        let mut guard = self.inner.lock().expect("supervisor cache mutex");
        guard.cwd_epoch = guard.cwd_epoch.wrapping_add(1);
        guard.tid_to_cwd.clear();
        if disable_permanently {
            guard.cwd_cache_disabled = true;
        }
    }

    /// Removes `tid` from `tid_to_cwd` (called on `SYS_execve` / `SYS_execveat`).
    fn invalidate_tid_cwd(&self, tid: u32) {
        let mut guard = self.inner.lock().expect("supervisor cache mutex");
        guard.tid_to_cwd.remove(&tid);
    }
}

struct SharedObserverState {
    state: RwLock<ObserverState>,
    disqualified: AtomicBool,
    has_rustc_processes: AtomicBool,
}

impl SharedObserverState {
    fn new(state: ObserverState) -> Self {
        let disqualified = AtomicBool::new(state.is_disqualified());
        let has_rustc_processes = AtomicBool::new(state.has_rustc_processes());
        Self {
            state: RwLock::new(state),
            disqualified,
            has_rustc_processes,
        }
    }

    fn is_disqualified(&self) -> bool {
        self.disqualified.load(Ordering::Acquire)
    }

    fn has_rustc_processes(&self) -> bool {
        self.has_rustc_processes.load(Ordering::Acquire)
    }

    fn with_read_lock<R>(&self, f: impl FnOnce(&ObserverState) -> R) -> R {
        let guard = self.state.read().expect("observer state rwlock");
        f(&guard)
    }

    fn with_lock<R>(&self, f: impl FnOnce(&mut ObserverState) -> R) -> R {
        let mut guard = self.state.write().expect("observer state rwlock");
        let res = f(&mut guard);
        if guard.is_disqualified() {
            self.disqualified.store(true, Ordering::Release);
        }
        self.has_rustc_processes
            .store(guard.has_rustc_processes(), Ordering::Release);
        res
    }

    fn disqualify(&self, reason: DisqualificationReason) {
        self.with_lock(|s| s.disqualify(reason));
    }

    fn into_inner(self) -> ObserverState {
        self.state.into_inner().expect("observer state rwlock")
    }
}

struct NotifQueue {
    items: VecDeque<libc::seccomp_notif>,
    closed: bool,
}

struct NotifDispatchQueue {
    lock: Mutex<NotifQueue>,
    cvar: Condvar,
}

impl NotifDispatchQueue {
    fn new() -> Self {
        Self {
            lock: Mutex::new(NotifQueue {
                items: VecDeque::with_capacity(MAX_NOTIFS_PER_POLL * 2),
                closed: false,
            }),
            cvar: Condvar::new(),
        }
    }

    fn push_batch(&self, batch: &mut Vec<libc::seccomp_notif>) {
        if batch.is_empty() {
            return;
        }
        let count = batch.len();
        {
            let mut q = self.lock.lock().expect("notif queue mutex");
            q.items.extend(batch.drain(..));
        }
        if count == 1 {
            self.cvar.notify_one();
        } else {
            self.cvar.notify_all();
        }
    }

    fn pop(&self) -> Option<libc::seccomp_notif> {
        let mut q = self.lock.lock().expect("notif queue mutex");
        loop {
            if let Some(notif) = q.items.pop_front() {
                return Some(notif);
            }
            if q.closed {
                return None;
            }
            q = self.cvar.wait(q).expect("notif queue mutex");
        }
    }

    fn close(&self) {
        {
            let mut q = self.lock.lock().expect("notif queue mutex");
            q.closed = true;
        }
        self.cvar.notify_all();
    }
}

static PROBE_RESULT: OnceLock<ObserverSupportStatus> = OnceLock::new();

/// Runs the cached startup self-probe (once per process via `OnceLock`),
/// exercising the real spawner-thread bootstrap + real BPF filter + `/proc/<tid>/mem`
/// read + `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
pub(crate) fn probe_observer_support() -> ObserverSupportStatus {
    PROBE_RESULT.get_or_init(run_startup_self_probe).clone()
}

fn process_single_notif(
    listener_raw: RawFd,
    notif: &libc::seccomp_notif,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
) {
    let reply = if !state.is_disqualified() {
        handle_notification(listener_raw, notif, state, sup_cache)
    } else {
        SyscallReply::Continue
    };
    match reply {
        SyscallReply::Continue => {
            let _ = notif_continue(listener_raw, notif.id);
        }
        SyscallReply::ReplyErrno(errno) => {
            let _ = notif_reply_errno(listener_raw, notif.id, errno);
        }
    }
}

/// Executes `cmd` under the `SECCOMP_RET_USER_NOTIF` observer.
/// Returns `Err(...)` if `probe_observer_support()` is not `Supported` or if spawning
/// the child fails. Always cleans up the per-run private `TMPDIR` before returning.
pub(crate) fn run_observed(
    config: &ObserverConfig,
    cmd: &ObservedCommand,
) -> anyhow::Result<ObservedRun> {
    match probe_observer_support() {
        ObserverSupportStatus::Supported => {}
        ObserverSupportStatus::UnsupportedPlatform => {
            anyhow::bail!("build-script observer is not supported on this platform");
        }
        ObserverSupportStatus::Unavailable(reason) => {
            anyhow::bail!("build-script observer unavailable: {reason}");
        }
    }

    let tmp_guard = TempDirGuard::create(&config.private_tmp_parent)?;
    let private_tmp_dir = tmp_guard.path.clone();
    let jobserver =
        setup_private_jobserver(&private_tmp_dir, &cmd.env, config.private_jobserver_tokens)?;

    let bpf_insns = build_observer_bpf_insns().context("build observer cBPF program")?;
    let exec_data = PreparedExecData::from_command(
        cmd,
        &private_tmp_dir,
        jobserver.as_ref().map(|(_, repl)| repl),
    )?;
    let inherit_jobserver_fds = jobserver.as_ref().and_then(|(_, repl)| repl.pipe_fds);

    // SAFETY: PR_SET_CHILD_SUBREAPER takes integer arguments only.
    let subreaper_rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if subreaper_rc != 0 {
        return Err(io::Error::last_os_error()).context("prctl(PR_SET_CHILD_SUBREAPER) failed");
    }

    let (mut stdout_r, mut stdout_w) = create_cloexec_pipe(true, true)?;
    let (mut stderr_r, mut stderr_w) = create_cloexec_pipe(true, true)?;
    let (mut wake_pipe_r, wake_pipe_w_opt) = create_cloexec_pipe(false, true)?;
    let wake_pipe_w = wake_pipe_w_opt.expect("wake_pipe_w open");
    // Set O_NONBLOCK on wake_pipe_w as well (matching pipe2(O_CLOEXEC | O_NONBLOCK)).
    set_nonblocking(wake_pipe_w.as_raw_fd())?;

    let state = ObserverState::new(config, private_tmp_dir.clone());
    let private_tmp_dir_canonical = state.private_tmp_dir_canonical().map(Path::to_path_buf);

    let bootstrap = std::sync::Arc::new(BootstrapSync::new());
    let bootstrap_child = std::sync::Arc::clone(&bootstrap);

    let stdout_r_raw = stdout_r.as_ref().expect("stdout_r").as_raw_fd();
    let stdout_w_raw = stdout_w.as_ref().expect("stdout_w").as_raw_fd();
    let stderr_r_raw = stderr_r.as_ref().expect("stderr_r").as_raw_fd();
    let stderr_w_raw = stderr_w.as_ref().expect("stderr_w").as_raw_fd();
    let wake_pipe_r_raw = wake_pipe_r.as_ref().expect("wake_pipe_r").as_raw_fd();

    let mut t_spawn = Some(
        thread::Builder::new()
            .name("shardc-seccomp-spawn".to_string())
            .spawn(move || {
                spawner_thread_exec(
                    bootstrap_child,
                    bpf_insns,
                    exec_data,
                    stdout_r_raw,
                    stdout_w_raw,
                    stderr_r_raw,
                    stderr_w_raw,
                    wake_pipe_r_raw,
                    wake_pipe_w,
                    inherit_jobserver_fds,
                );
            })
            .context("spawn seccomp spawner thread")?,
    );

    let (listener_raw, spawner_tid) = match bootstrap.wait_listener_ready() {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(h) = t_spawn.take() {
                let _ = h.join();
            }
            return Err(err).context("install SECCOMP_RET_USER_NOTIF filter on spawner thread");
        }
    };

    // SAFETY: `listener_raw` is a newly created seccomp user-notif fd owned by `T_main`.
    let listener_fd = unsafe { OwnedFd::from_raw_fd(listener_raw) };
    let mut listener_active = true;
    bootstrap.mark_poll_active();

    let mut child_pid: Option<libc::pid_t> = None;
    let mut pidfd: Option<OwnedFd> = None;
    let mut direct_child_exited = false;
    let mut exit_code: i32 = 1;
    let mut grace_deadline: Option<Instant> = None;
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut notifications_handled: u64 = 0;

    #[derive(Clone, Copy)]
    enum PollTag {
        Listener,
        WakePipe,
        Pidfd,
        Stdout,
        Stderr,
    }

    let shared_state = Arc::new(SharedObserverState::new(state));
    let shared_sup_cache = Arc::new(SharedSupervisorCache::new());
    let notif_queue = Arc::new(NotifDispatchQueue::new());
    let worker_count = observer_worker_count();
    let mut worker_handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(worker_count);

    let loop_res: anyhow::Result<()> = (|| {
        for idx in 0..worker_count {
            let queue = Arc::clone(&notif_queue);
            let state = Arc::clone(&shared_state);
            let sup_cache = Arc::clone(&shared_sup_cache);
            let handle = thread::Builder::new()
                .name(format!("shardc-seccomp-w{idx}"))
                .spawn(move || {
                    while let Some(notif) = queue.pop() {
                        process_single_notif(listener_raw, &notif, &state, &sup_cache);
                    }
                })
                .with_context(|| format!("spawn seccomp worker thread {idx}"))?;
            worker_handles.push(handle);
        }
        let mut notif_batch: Vec<libc::seccomp_notif> = Vec::with_capacity(MAX_NOTIFS_PER_POLL);

        loop {
            if direct_child_exited
                && !listener_active
                && stdout_r.is_none()
                && stderr_r.is_none()
            {
                break;
            }

            if direct_child_exited
                && listener_active
                && grace_deadline.is_some_and(|dl| Instant::now() >= dl)
            {
                if let Some(fd) = stdout_r.as_ref() {
                    let _ = drain_nonblocking(fd.as_raw_fd(), &mut stdout_buf);
                }
                if let Some(fd) = stderr_r.as_ref() {
                    let _ = drain_nonblocking(fd.as_raw_fd(), &mut stderr_buf);
                }
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    shared_state.disqualify(DisqualificationReason::BackgroundProcessLeaked);
                }))
                .is_err()
                {
                    return Err(anyhow::anyhow!(
                        "seccomp observer state poisoned during grace-window disqualification"
                    ));
                }
                break;
            }

            let mut pollfds = [libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            }; 5];
            let mut tags = [PollTag::Listener; 5];
            let mut nfds: usize = 0;

            if listener_active {
                pollfds[nfds] = libc::pollfd {
                    fd: listener_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                tags[nfds] = PollTag::Listener;
                nfds += 1;
            }
            if let Some(ref fd) = wake_pipe_r {
                pollfds[nfds] = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                tags[nfds] = PollTag::WakePipe;
                nfds += 1;
            }
            if let Some(ref fd) = pidfd
                && !direct_child_exited
            {
                pollfds[nfds] = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                tags[nfds] = PollTag::Pidfd;
                nfds += 1;
            }
            if let Some(ref fd) = stdout_r {
                pollfds[nfds] = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                tags[nfds] = PollTag::Stdout;
                nfds += 1;
            }
            if let Some(ref fd) = stderr_r {
                pollfds[nfds] = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                tags[nfds] = PollTag::Stderr;
                nfds += 1;
            }

            let timeout_ms: libc::c_int = if direct_child_exited {
                if grace_deadline.is_none() {
                    if t_spawn.as_ref().is_none_or(|h| h.is_finished()) {
                        let dl = Instant::now() + Duration::from_millis(GRACE_WINDOW_MS);
                        grace_deadline = Some(dl);
                        GRACE_WINDOW_MS as libc::c_int
                    } else {
                        5
                    }
                } else {
                    let dl = grace_deadline.expect("checked Some");
                    dl.saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(u128::from(GRACE_WINDOW_MS)) as libc::c_int
                }
            } else if pidfd.is_none() && child_pid.is_some() {
                10
            } else {
                -1
            };

            // SAFETY: `pollfds` is valid for `nfds` elements.
            let poll_rc = unsafe {
                libc::poll(
                    pollfds.as_mut_ptr(),
                    nfds as libc::nfds_t,
                    timeout_ms,
                )
            };
            if poll_rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("poll() failed in observer supervisor");
            }

            let mut check_waitpid = pidfd.is_none() && child_pid.is_some() && !direct_child_exited;

            for (pfd, tag) in pollfds[..nfds].iter().zip(tags[..nfds].iter().copied()) {
                let revents = pfd.revents;
                match tag {
                    PollTag::Stdout => {
                        if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                            != 0
                            && drain_nonblocking(pfd.fd, &mut stdout_buf)?
                        {
                            stdout_r = None;
                        }
                    }
                    PollTag::Stderr => {
                        if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                            != 0
                            && drain_nonblocking(pfd.fd, &mut stderr_buf)?
                        {
                            stderr_r = None;
                        }
                    }
                    PollTag::WakePipe => {
                        if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                            drain_wake_pipe(pfd.fd);
                            wake_pipe_r = None;

                            let fork_res = bootstrap.take_fork_result().ok_or_else(|| {
                                anyhow::anyhow!("spawner thread exited without reporting fork result")
                            })?;
                            match fork_res {
                                Ok(pid) => {
                                    child_pid = Some(pid);
                                    stdout_w = None;
                                    stderr_w = None;
                                    // SAFETY: Linux pidfd_open(pid, 0) creates an O_CLOEXEC pidfd.
                                    let raw_pidfd =
                                        unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
                                    if raw_pidfd >= 0 {
                                        // SAFETY: `raw_pidfd` is a newly opened pidfd.
                                        pidfd = Some(unsafe {
                                            OwnedFd::from_raw_fd(raw_pidfd as RawFd)
                                        });
                                    } else {
                                        check_waitpid = true;
                                    }
                                }
                                Err(err) => {
                                    return Err(err).context("fork() in spawner thread failed");
                                }
                            }
                        }
                    }
                    PollTag::Listener => {
                        if (revents & libc::POLLIN) != 0 {
                            for iter in 0..MAX_NOTIFS_PER_POLL {
                                if iter > 0 {
                                    let mut one = libc::pollfd {
                                        fd: pfd.fd,
                                        events: libc::POLLIN,
                                        revents: 0,
                                    };
                                    // SAFETY: `one` is a single stack-allocated `pollfd`.
                                    let rc = unsafe { libc::poll(&mut one, 1, 0) };
                                    if rc <= 0 || (one.revents & libc::POLLIN) == 0 {
                                        break;
                                    }
                                }
                                match recv_retry(pfd.fd) {
                                    Ok(Some(notif)) => {
                                        notifications_handled += 1;
                                        if notif.pid == spawner_tid
                                            || shared_state.is_disqualified()
                                        {
                                            let _ = notif_continue(pfd.fd, notif.id);
                                        } else {
                                            notif_batch.push(notif);
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(err) => {
                                        return Err(err).context("SECCOMP_IOCTL_NOTIF_RECV failed");
                                    }
                                }
                            }
                            if notif_batch.len() == 1 {
                                let notif = notif_batch.pop().expect("len == 1");
                                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    process_single_notif(
                                        pfd.fd,
                                        &notif,
                                        &shared_state,
                                        &shared_sup_cache,
                                    );
                                }))
                                .is_err()
                                {
                                    return Err(anyhow::anyhow!(
                                        "seccomp observer inline notification handler panicked"
                                    ));
                                }
                            } else {
                                notif_queue.push_batch(&mut notif_batch);
                            }
                        }
                        if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                            && (revents & libc::POLLIN) == 0
                        {
                            listener_active = false;
                        }
                    }
                    PollTag::Pidfd => {
                        if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                            check_waitpid = true;
                        }
                    }
                }
            }

            if check_waitpid
                && let Some(pid) = child_pid
                && !direct_child_exited
            {
                let mut status: libc::c_int = 0;
                // SAFETY: Reaping ONLY our direct `child_pid` with WNOHANG.
                let wrc = loop {
                    let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                    if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break r;
                };
                if wrc == pid {
                    direct_child_exited = true;
                    pidfd = None;
                    exit_code = decode_wait_status(status);
                } else if wrc < 0 {
                    return Err(io::Error::last_os_error()).context("waitpid(child_pid) failed");
                }
            }

            if direct_child_exited
                && grace_deadline.is_none()
                && t_spawn.as_ref().is_none_or(|h| h.is_finished())
            {
                grace_deadline = Some(Instant::now() + Duration::from_millis(GRACE_WINDOW_MS));
            }
        }
        Ok(())
    })();

    // 1. Close notification queue and join all worker threads BEFORE dropping listener_fd
    //    so no worker ever references a closed listener fd.
    notif_queue.close();
    let mut worker_panicked = false;
    for handle in worker_handles {
        if handle.join().is_err() {
            worker_panicked = true;
        }
    }
    // 2. Drop listener_fd so any blocked syscall in T_spawn/child returns ENOSYS.
    drop(listener_fd);
    // 3. Join T_spawn BEFORE dropping shared pipe fds to prevent concurrent fd reuse races.
    if let Some(h) = t_spawn.take() {
        let _ = h.join();
    }
    // 4. Recover child_pid if T_spawn forked before WakePipe was drained.
    if child_pid.is_none()
        && let Some(Ok(pid)) = bootstrap.take_fork_result()
    {
        child_pid = Some(pid);
    }
    // 5. Drop remaining supervisor-held descriptors and reap direct child if still alive.
    drop(pidfd);
    drop(stdout_r);
    drop(stderr_r);
    drop(stdout_w);
    drop(stderr_w);
    drop(wake_pipe_r);
    drop(jobserver);

    if let Some(pid) = child_pid
        && !direct_child_exited
    {
        let _ = reap_pid_blocking(pid);
    }

    loop_res?;

    if worker_panicked {
        anyhow::bail!("seccomp observer worker thread panicked");
    }

    let state = Arc::try_unwrap(shared_state)
        .ok()
        .expect("all seccomp worker threads joined before unwrapping ObserverState")
        .into_inner();
    let (outcome, mut stats) = state.finish(exit_code);
    stats.notifications_handled = notifications_handled;

    drop(tmp_guard);

    Ok(ObservedRun {
        exit_code,
        stdout: stdout_buf,
        stderr: stderr_buf,
        private_tmp_dir,
        private_tmp_dir_canonical,
        outcome,
        stats,
    })
}

fn run_startup_self_probe() -> ObserverSupportStatus {
    match run_startup_self_probe_inner() {
        Ok(()) => ObserverSupportStatus::Supported,
        Err(reason) => {
            tracing::debug!("build-script observer self-probe unavailable: {reason}");
            ObserverSupportStatus::Unavailable(reason)
        }
    }
}

fn run_startup_self_probe_inner() -> Result<(), String> {
    verify_kernel_notif_sizes().map_err(|e| format!("{e:#}"))?;
    let bpf_insns = build_observer_bpf_insns().map_err(|e| format!("{e:#}"))?;

    let (mut wake_pipe_r, wake_pipe_w_opt) =
        create_cloexec_pipe(false, true).map_err(|e| format!("probe pipe2 failed: {e}"))?;
    let wake_pipe_w = wake_pipe_w_opt.expect("wake_w");
    set_nonblocking(wake_pipe_w.as_raw_fd())
        .map_err(|e| format!("probe set_nonblocking failed: {e}"))?;

    let bootstrap = std::sync::Arc::new(BootstrapSync::new());
    let bootstrap_child = std::sync::Arc::clone(&bootstrap);
    let wake_r_raw = wake_pipe_r.as_ref().expect("wake_r").as_raw_fd();

    let mut t_spawn = Some(
        thread::Builder::new()
            .name("shardc-seccomp-probe".to_string())
            .spawn(move || {
                spawner_thread_probe(bootstrap_child, bpf_insns, wake_r_raw, wake_pipe_w);
            })
            .map_err(|e| format!("spawn probe thread failed: {e}"))?,
    );

    let (listener_raw, spawner_tid) = match bootstrap.wait_listener_ready() {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(h) = t_spawn.take() {
                let _ = h.join();
            }
            return Err(format!("probe seccomp filter install failed: {e}"));
        }
    };

    // SAFETY: `listener_raw` is owned by the probe supervisor.
    let mut listener_fd: Option<OwnedFd> = Some(unsafe { OwnedFd::from_raw_fd(listener_raw) });
    bootstrap.mark_poll_active();

    let mut child_pid: Option<libc::pid_t> = None;
    let mut pidfd: Option<OwnedFd> = None;
    let mut child_exited = false;
    let mut exit_code = 1;
    let mut saw_dev_null_stat = false;
    let mut probe_error: Option<String> = None;
    let deadline = Instant::now() + Duration::from_secs(5);

    while !(child_exited && listener_fd.is_none()) {
        if Instant::now() >= deadline {
            probe_error = Some("startup self-probe timed out".to_string());
            break;
        }

        let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(3);
        let mut tags: Vec<u8> = Vec::with_capacity(3);
        if let Some(ref fd) = listener_fd {
            pollfds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(0);
        }
        if let Some(ref fd) = wake_pipe_r {
            pollfds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(1);
        }
        if let Some(ref fd) = pidfd
            && !child_exited
        {
            pollfds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(2);
        }

        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(100) as libc::c_int;

        // SAFETY: `pollfds` is valid for `pollfds.len()`.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            probe_error = Some(format!("probe poll() failed: {err}"));
            break;
        }

        let mut check_waitpid = pidfd.is_none() && child_pid.is_some() && !child_exited;
        for (pfd, tag) in pollfds.iter().zip(tags.iter().copied()) {
            let revents = pfd.revents;
            match tag {
                0 => {
                    if (revents & libc::POLLIN) != 0 {
                        match recv_retry(pfd.fd) {
                            Ok(Some(notif)) => {
                                if notif.pid != spawner_tid
                                    && notif.data.arch == AUDIT_ARCH_NATIVE
                                    && notif.data.nr == libc::SYS_newfstatat as i32
                                {
                                    let cstr_res = read_tracee_cstr(
                                        notif.pid,
                                        notif.data.args[1],
                                        MAX_TRACEE_PATH_BYTES,
                                    );
                                    match notif_id_valid(pfd.fd, notif.id) {
                                        Ok(true) => {
                                            if cstr_res.as_deref() == Some(b"/dev/null") {
                                                saw_dev_null_stat = true;
                                            } else if cstr_res.is_none() && probe_error.is_none() {
                                                probe_error = Some(
                                                    "probe /proc/<tid>/mem read failed"
                                                        .to_string(),
                                                );
                                            }
                                        }
                                        Ok(false) => {}
                                        Err(e) => {
                                            if probe_error.is_none() {
                                                probe_error = Some(format!(
                                                    "probe SECCOMP_IOCTL_NOTIF_ID_VALID failed: {e}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                if let Err(e) = notif_continue(pfd.fd, notif.id)
                                    && e.raw_os_error() != Some(libc::ENOENT)
                                    && probe_error.is_none()
                                {
                                    probe_error = Some(format!("probe notif_continue failed: {e}"));
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                probe_error = Some(format!("probe notif_recv failed: {e}"));
                            }
                        }
                    }
                    if (revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                        && (revents & libc::POLLIN) == 0
                    {
                        listener_fd = None;
                    }
                }
                1 => {
                    if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        drain_wake_pipe(pfd.fd);
                        wake_pipe_r = None;
                        match bootstrap.take_fork_result() {
                            Some(Ok(pid)) => {
                                child_pid = Some(pid);
                                // SAFETY: Linux pidfd_open syscall.
                                let raw_pidfd =
                                    unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
                                if raw_pidfd >= 0 {
                                    // SAFETY: `raw_pidfd` is a newly opened pidfd.
                                    pidfd = Some(unsafe {
                                        OwnedFd::from_raw_fd(raw_pidfd as RawFd)
                                    });
                                } else {
                                    check_waitpid = true;
                                }
                            }
                            Some(Err(e)) => {
                                probe_error = Some(format!("probe fork failed: {e}"));
                            }
                            None => {
                                probe_error = Some("probe spawner exited without fork result".to_string());
                            }
                        }
                    }
                }
                2 => {
                    if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        check_waitpid = true;
                    }
                }
                _ => {}
            }
            if probe_error.is_some() {
                break;
            }
        }

        if probe_error.is_some() {
            break;
        }

        if check_waitpid
            && let Some(pid) = child_pid
            && !child_exited
        {
            let mut status: libc::c_int = 0;
            // SAFETY: Reaping only our probe child.
            let wrc = loop {
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break r;
            };
            if wrc == pid {
                child_exited = true;
                pidfd = None;
                exit_code = decode_wait_status(status);
            } else if wrc < 0 {
                probe_error = Some(format!("probe waitpid failed: {}", io::Error::last_os_error()));
                break;
            }
        }
    }

    // 1. Dropping listener_fd aborts any stalled pending notif with ENOSYS so T_spawn/child can exit.
    drop(listener_fd);
    // 2. Join T_spawn BEFORE dropping shared pipe fds to prevent concurrent fd reuse races.
    if let Some(h) = t_spawn.take() {
        let _ = h.join();
    }
    // 3. Recover child_pid if T_spawn forked before WakePipe was drained.
    if child_pid.is_none()
        && let Some(Ok(pid)) = bootstrap.take_fork_result()
    {
        child_pid = Some(pid);
    }
    // 4. Drop remaining descriptors and reap probe child if still alive.
    drop(pidfd);
    drop(wake_pipe_r);

    if let Some(pid) = child_pid
        && !child_exited
    {
        let _ = reap_pid_blocking(pid);
    }

    if let Some(err) = probe_error {
        return Err(err);
    }
    if exit_code != 0 {
        return Err(format!("probe child exited with status {exit_code}"));
    }
    if !saw_dev_null_stat {
        return Err("probe did not observe SYS_newfstatat(\"/dev/null\")".to_string());
    }
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(parent: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "create private_tmp_parent directory {}",
                parent.display()
            )
        })?;
        let dir_path = parent.join(uuid::Uuid::new_v4().to_string());
        DirBuilder::new()
            .mode(0o700)
            .create(&dir_path)
            .with_context(|| format!("create private TMPDIR {}", dir_path.display()))?;
        fs::set_permissions(&dir_path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0o700 {}", dir_path.display()))?;
        Ok(Self { path: dir_path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.path.exists() {
            make_dirs_writable_recursive(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn make_dirs_writable_recursive(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(m) = fs::symlink_metadata(&path)
                && !m.file_type().is_symlink()
                && m.is_dir()
            {
                make_dirs_writable_recursive(&path);
            }
        }
    }
}

const PRIVATE_JOBSERVER_FIFO_NAME: &str = ".shardc-jobserver-fifo";
const MAX_PRIVATE_JOBSERVER_TOKENS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
struct JobserverReplacement {
    fifo_path: Option<PathBuf>,
    pipe_fds: Option<(RawFd, RawFd)>,
}

struct PrivateJobserverGuard {
    /// Anchor O_RDWR | O_NONBLOCK | O_CLOEXEC fd keeping the private FIFO open
    /// for the lifetime of the observed child (prevents ENXIO/EOF races).
    _fifo_anchor: Option<OwnedFd>,
    /// Parent-held O_CLOEXEC pipe ends (cleared of FD_CLOEXEC in forked child
    /// right before execve) for `--jobserver-auth=<r>,<w>` / `--jobserver-fds=<r>,<w>`.
    _pipe_ends: Option<(OwnedFd, OwnedFd)>,
}

fn is_valid_jobserver_fd_pair(s: &str) -> bool {
    let Some((r, w)) = s.split_once(',') else {
        return false;
    };
    !r.is_empty()
        && !w.is_empty()
        && r.bytes().all(|b| b.is_ascii_digit())
        && w.bytes().all(|b| b.is_ascii_digit())
        && r.parse::<u32>().is_ok()
        && w.parse::<u32>().is_ok()
}

fn detect_makeflags_jobserver_modes(env: &[(OsString, OsString)]) -> (bool, bool) {
    let mut needs_fifo = false;
    let mut needs_pipe = false;
    for (k, v) in env {
        let Some(k_str) = k.to_str() else {
            continue;
        };
        if k_str != "CARGO_MAKEFLAGS" && k_str != "MAKEFLAGS" {
            continue;
        }
        let Some(v_str) = v.to_str() else {
            continue;
        };
        for tok in v_str.split_ascii_whitespace() {
            if tok.starts_with("--jobserver-auth=fifo:") {
                needs_fifo = true;
            } else if let Some(pair) = tok
                .strip_prefix("--jobserver-auth=")
                .or_else(|| tok.strip_prefix("--jobserver-fds="))
                && is_valid_jobserver_fd_pair(pair)
            {
                needs_pipe = true;
            }
        }
    }
    (needs_fifo, needs_pipe)
}

fn rewrite_makeflags_value(val: &str, repl: &JobserverReplacement) -> Option<String> {
    let mut changed = false;
    let mut rewritten = Vec::new();
    for tok in val.split_ascii_whitespace() {
        if tok.starts_with("--jobserver-auth=fifo:")
            && let Some(ref p) = repl.fifo_path
        {
            rewritten.push(format!("--jobserver-auth=fifo:{}", p.display()));
            changed = true;
        } else if let Some(pair) = tok.strip_prefix("--jobserver-auth=")
            && is_valid_jobserver_fd_pair(pair)
            && let Some((pr, pw)) = repl.pipe_fds
        {
            rewritten.push(format!("--jobserver-auth={pr},{pw}"));
            changed = true;
        } else if let Some(pair) = tok.strip_prefix("--jobserver-fds=")
            && is_valid_jobserver_fd_pair(pair)
            && let Some((pr, pw)) = repl.pipe_fds
        {
            rewritten.push(format!("--jobserver-fds={pr},{pw}"));
            changed = true;
        } else {
            rewritten.push(tok.to_string());
        }
    }
    if changed {
        Some(rewritten.join(" "))
    } else {
        None
    }
}

fn write_all_fd_retry(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        // SAFETY: `fd` is a valid open descriptor and `data[written..]` is valid.
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr().cast::<libc::c_void>(),
                data.len() - written,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write() to private jobserver returned 0",
            ));
        }
        written += n as usize;
    }
    Ok(())
}

fn setup_private_jobserver(
    private_tmp_dir: &Path,
    env: &[(OsString, OsString)],
    tokens_opt: Option<usize>,
) -> anyhow::Result<Option<(PrivateJobserverGuard, JobserverReplacement)>> {
    let Some(raw_tokens) = tokens_opt.filter(|&n| n >= 1) else {
        return Ok(None);
    };
    let tokens = raw_tokens.clamp(1, MAX_PRIVATE_JOBSERVER_TOKENS);
    let token_count = tokens - 1;
    let (needs_fifo, needs_pipe) = detect_makeflags_jobserver_modes(env);
    if !needs_fifo && !needs_pipe {
        return Ok(None);
    }

    let mut guard = PrivateJobserverGuard {
        _fifo_anchor: None,
        _pipe_ends: None,
    };
    let mut repl = JobserverReplacement {
        fifo_path: None,
        pipe_fds: None,
    };

    if needs_fifo {
        let fifo_path = private_tmp_dir.join(PRIVATE_JOBSERVER_FIFO_NAME);
        if fifo_path
            .to_str()
            .is_some_and(|s| !s.bytes().any(|b| b.is_ascii_whitespace()))
        {
            let c_fifo = CString::new(fifo_path.as_os_str().as_bytes())
                .context("private jobserver fifo path contains NUL")?;
            // SAFETY: `c_fifo` is a valid NUL-terminated path inside `private_tmp_dir`.
            let mk_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            if mk_rc != 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("mkfifo {} failed", fifo_path.display()));
            }
            // SAFETY: Open anchor fd with O_RDWR | O_NONBLOCK | O_CLOEXEC to keep FIFO alive.
            let anchor_raw = unsafe {
                libc::open(
                    c_fifo.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if anchor_raw < 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!("open private jobserver fifo {} failed", fifo_path.display())
                });
            }
            // SAFETY: `anchor_raw` is a newly opened descriptor owned by `PrivateJobserverGuard`.
            let anchor_fd = unsafe { OwnedFd::from_raw_fd(anchor_raw) };
            if token_count > 0 {
                let buf = vec![b'+'; token_count];
                write_all_fd_retry(anchor_fd.as_raw_fd(), &buf)
                    .context("write tokens to private jobserver fifo")?;
            }
            guard._fifo_anchor = Some(anchor_fd);
            repl.fifo_path = Some(fifo_path);
        }
    }

    if needs_pipe {
        let (read_opt, write_opt) = create_cloexec_pipe(false, false)?;
        let read_fd = ensure_fd_ge_3(read_opt.expect("jobserver pipe read"))
            .context("F_DUPFD_CLOEXEC on jobserver pipe read end")?;
        let write_fd = ensure_fd_ge_3(write_opt.expect("jobserver pipe write"))
            .context("F_DUPFD_CLOEXEC on jobserver pipe write end")?;
        if token_count > 0 {
            let buf = vec![b'+'; token_count];
            write_all_fd_retry(write_fd.as_raw_fd(), &buf)
                .context("write tokens to private jobserver pipe")?;
        }
        repl.pipe_fds = Some((read_fd.as_raw_fd(), write_fd.as_raw_fd()));
        guard._pipe_ends = Some((read_fd, write_fd));
    }

    if repl.fifo_path.is_none() && repl.pipe_fds.is_none() {
        return Ok(None);
    }

    Ok(Some((guard, repl)))
}

struct PreparedExecData {
    program: CString,
    argv: Vec<CString>,
    envp: Vec<CString>,
    cwd: CString,
}

impl PreparedExecData {
    fn from_command(
        cmd: &ObservedCommand,
        private_tmp_dir: &Path,
        jobserver_repl: Option<&JobserverReplacement>,
    ) -> anyhow::Result<Self> {
        let program = CString::new(cmd.program.as_os_str().as_bytes())
            .context("command program contains interior NUL")?;

        let mut argv = Vec::with_capacity(cmd.args.len() + 1);
        argv.push(program.clone());
        for arg in &cmd.args {
            argv.push(
                CString::new(arg.as_bytes()).context("command arg contains interior NUL")?,
            );
        }

        let mut envp = Vec::with_capacity(cmd.env.len() + 2);
        for (k, v) in &cmd.env {
            if k == OsStr::new("TMPDIR") || k == OsStr::new(ENV_IN_BUILD_SCRIPT_OBSERVER) {
                continue;
            }
            let rewritten_val = if (k == OsStr::new("CARGO_MAKEFLAGS")
                || k == OsStr::new("MAKEFLAGS"))
                && let Some(repl) = jobserver_repl
                && let Some(v_str) = v.to_str()
            {
                rewrite_makeflags_value(v_str, repl)
            } else {
                None
            };
            let val_bytes = rewritten_val
                .as_deref()
                .map(str::as_bytes)
                .unwrap_or_else(|| v.as_bytes());
            let mut bytes = Vec::with_capacity(k.len() + 1 + val_bytes.len());
            bytes.extend_from_slice(k.as_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(val_bytes);
            envp.push(CString::new(bytes).context("env entry contains interior NUL")?);
        }

        let mut tmp_bytes = Vec::from(b"TMPDIR=".as_slice());
        tmp_bytes.extend_from_slice(private_tmp_dir.as_os_str().as_bytes());
        envp.push(CString::new(tmp_bytes).context("private TMPDIR contains interior NUL")?);

        let marker = format!("{ENV_IN_BUILD_SCRIPT_OBSERVER}=1");
        envp.push(CString::new(marker).expect("static env marker has no NUL"));

        let cwd = CString::new(cmd.current_dir.as_os_str().as_bytes())
            .context("current_dir contains interior NUL")?;

        Ok(Self {
            program,
            argv,
            envp,
            cwd,
        })
    }
}

struct BootstrapInner {
    listener_result: Option<io::Result<(RawFd, u32)>>,
    poll_active: bool,
    fork_result: Option<io::Result<libc::pid_t>>,
}

struct BootstrapSync {
    state: Mutex<BootstrapInner>,
    cv: Condvar,
}

impl BootstrapSync {
    fn new() -> Self {
        Self {
            state: Mutex::new(BootstrapInner {
                listener_result: None,
                poll_active: false,
                fork_result: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn publish_listener(&self, res: io::Result<(RawFd, u32)>) {
        let mut g = self.state.lock().expect("bootstrap mutex");
        g.listener_result = Some(res);
        self.cv.notify_all();
    }

    fn wait_listener_ready(&self) -> io::Result<(RawFd, u32)> {
        let mut g = self.state.lock().expect("bootstrap mutex");
        while g.listener_result.is_none() {
            g = self.cv.wait(g).expect("bootstrap mutex");
        }
        g.listener_result.take().expect("checked Some")
    }

    fn mark_poll_active(&self) {
        let mut g = self.state.lock().expect("bootstrap mutex");
        g.poll_active = true;
        self.cv.notify_all();
    }

    fn wait_poll_active(&self) {
        let mut g = self.state.lock().expect("bootstrap mutex");
        while !g.poll_active {
            g = self.cv.wait(g).expect("bootstrap mutex");
        }
    }

    fn publish_fork_result(&self, res: io::Result<libc::pid_t>) {
        let mut g = self.state.lock().expect("bootstrap mutex");
        g.fork_result = Some(res);
    }

    fn take_fork_result(&self) -> Option<io::Result<libc::pid_t>> {
        let mut g = self.state.lock().expect("bootstrap mutex");
        g.fork_result.take()
    }
}

struct SpawnerDropGuard {
    bootstrap: std::sync::Arc<BootstrapSync>,
    listener_published: bool,
    fork_published: bool,
    wake_pipe_w: OwnedFd,
}

impl Drop for SpawnerDropGuard {
    fn drop(&mut self) {
        if !self.listener_published {
            self.bootstrap.publish_listener(Err(io::Error::other(
                "spawner thread panicked before installing seccomp filter",
            )));
        }
        if !self.fork_published {
            self.bootstrap.publish_fork_result(Err(io::Error::other(
                "spawner thread panicked before reporting fork result",
            )));
            signal_wake_pipe(self.wake_pipe_w.as_raw_fd());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawner_thread_exec(
    bootstrap: std::sync::Arc<BootstrapSync>,
    bpf_insns: Vec<libc::sock_filter>,
    exec_data: PreparedExecData,
    stdout_r: RawFd,
    stdout_w: RawFd,
    stderr_r: RawFd,
    stderr_w: RawFd,
    wake_pipe_r: RawFd,
    wake_pipe_w: OwnedFd,
    inherit_jobserver_fds: Option<(RawFd, RawFd)>,
) {
    let mut guard = SpawnerDropGuard {
        bootstrap: std::sync::Arc::clone(&bootstrap),
        listener_published: false,
        fork_published: false,
        wake_pipe_w,
    };

    // Build pointer arrays BEFORE installing seccomp or calling fork() (no allocations in child).
    let mut argv_ptrs: Vec<*const libc::c_char> =
        exec_data.argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut envp_ptrs: Vec<*const libc::c_char> =
        exec_data.envp.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    // SAFETY: Dedicated spawner thread; installs filter on current thread only (no TSYNC).
    let listener_fd = match unsafe { install_user_notif_filter_on_current_thread(&bpf_insns) } {
        Ok(fd) => fd,
        Err(err) => {
            guard.listener_published = true;
            guard.fork_published = true;
            bootstrap.publish_listener(Err(err));
            return;
        }
    };

    // SAFETY: SYS_gettid returns the current kernel thread ID.
    let spawner_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    guard.listener_published = true;
    bootstrap.publish_listener(Ok((listener_fd, spawner_tid)));
    bootstrap.wait_poll_active();

    // SAFETY: Forking after pointer arrays are pre-built; child uses only async-signal-safe calls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        guard.fork_published = true;
        bootstrap.publish_fork_result(Err(err));
        signal_wake_pipe(guard.wake_pipe_w.as_raw_fd());
        return;
    }

    if pid == 0 {
        // SAFETY: Async-signal-safe operations in child before execve.
        unsafe {
            libc::close(listener_fd);
            libc::close(stdout_r);
            libc::close(stderr_r);
            libc::close(wake_pipe_r);
            libc::close(guard.wake_pipe_w.as_raw_fd());

            if dup2_retry(stdout_w, libc::STDOUT_FILENO) < 0 {
                libc::_exit(127);
            }
            if dup2_retry(stderr_w, libc::STDERR_FILENO) < 0 {
                libc::_exit(127);
            }

            // `stdout_w` and `stderr_w` were guarded >= 3 via F_DUPFD_CLOEXEC.
            libc::close(stdout_w);
            libc::close(stderr_w);

            if libc::chdir(exec_data.cwd.as_ptr()) != 0 {
                libc::_exit(127);
            }

            if let Some((jr, jw)) = inherit_jobserver_fds {
                if libc::fcntl(jr, libc::F_SETFD, 0) < 0 || libc::fcntl(jw, libc::F_SETFD, 0) < 0 {
                    libc::_exit(127);
                }
            }

            libc::execve(
                exec_data.program.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            );
            libc::_exit(127);
        }
    }

    guard.fork_published = true;
    bootstrap.publish_fork_result(Ok(pid));
    signal_wake_pipe(guard.wake_pipe_w.as_raw_fd());
}

fn spawner_thread_probe(
    bootstrap: std::sync::Arc<BootstrapSync>,
    bpf_insns: Vec<libc::sock_filter>,
    wake_pipe_r: RawFd,
    wake_pipe_w: OwnedFd,
) {
    let mut guard = SpawnerDropGuard {
        bootstrap: std::sync::Arc::clone(&bootstrap),
        listener_published: false,
        fork_published: false,
        wake_pipe_w,
    };

    // SAFETY: Dedicated probe spawner thread.
    let listener_fd = match unsafe { install_user_notif_filter_on_current_thread(&bpf_insns) } {
        Ok(fd) => fd,
        Err(err) => {
            guard.listener_published = true;
            guard.fork_published = true;
            bootstrap.publish_listener(Err(err));
            return;
        }
    };

    // SAFETY: SYS_gettid returns the current kernel thread ID.
    let spawner_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    guard.listener_published = true;
    bootstrap.publish_listener(Ok((listener_fd, spawner_tid)));
    bootstrap.wait_poll_active();

    // SAFETY: Forking probe child; child invokes raw SYS_newfstatat("/dev/null") and _exit(0).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        guard.fork_published = true;
        bootstrap.publish_fork_result(Err(err));
        signal_wake_pipe(guard.wake_pipe_w.as_raw_fd());
        return;
    }

    if pid == 0 {
        // SAFETY: Async-signal-safe syscalls only.
        unsafe {
            libc::close(listener_fd);
            libc::close(wake_pipe_r);
            libc::close(guard.wake_pipe_w.as_raw_fd());

            let mut stat_buf = [0u8; 256];
            libc::syscall(
                libc::SYS_newfstatat,
                libc::AT_FDCWD,
                c"/dev/null".as_ptr(),
                stat_buf.as_mut_ptr(),
                0,
            );
            libc::_exit(0);
        }
    }

    guard.fork_published = true;
    bootstrap.publish_fork_result(Ok(pid));
    signal_wake_pipe(guard.wake_pipe_w.as_raw_fd());
}

unsafe fn dup2_retry(oldfd: RawFd, newfd: RawFd) -> libc::c_int {
    loop {
        // SAFETY: Caller guarantees valid `oldfd` and target `newfd`.
        let rc = unsafe { libc::dup2(oldfd, newfd) };
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return rc;
    }
}

fn create_cloexec_pipe(
    guard_write_ge_3: bool,
    nonblock_read: bool,
) -> anyhow::Result<(Option<OwnedFd>, Option<OwnedFd>)> {
    let mut fds = [-1 as RawFd; 2];
    // SAFETY: `fds` points to a 2-element array of RawFd.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("pipe2(O_CLOEXEC) failed");
    }
    // SAFETY: Both descriptors are newly created by `pipe2`.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: Both descriptors are newly created by `pipe2`.
    let mut write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    if guard_write_ge_3 {
        write_fd = ensure_fd_ge_3(write_fd).context("F_DUPFD_CLOEXEC on pipe write end")?;
    }
    if nonblock_read {
        set_nonblocking(read_fd.as_raw_fd())?;
    }
    Ok((Some(read_fd), Some(write_fd)))
}

fn ensure_fd_ge_3(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() <= 2 {
        // SAFETY: `fd` is open; duplicate to >= 3 with FD_CLOEXEC set.
        let dup_raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if dup_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_raw` is a newly allocated FD; old `fd` closes on reassignment.
        Ok(unsafe { OwnedFd::from_raw_fd(dup_raw) })
    } else {
        Ok(fd)
    }
}

fn set_nonblocking(fd: RawFd) -> anyhow::Result<()> {
    // SAFETY: Valid open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_GETFL) failed");
    }
    // SAFETY: Valid open file descriptor.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_SETFL, O_NONBLOCK) failed");
    }
    Ok(())
}

fn signal_wake_pipe(fd: RawFd) {
    let byte = [1u8; 1];
    // SAFETY: Writing 1 byte to non-blocking wake pipe.
    let _ = unsafe { libc::write(fd, byte.as_ptr().cast::<libc::c_void>(), 1) };
}

fn drain_wake_pipe(fd: RawFd) {
    let mut buf = [0u8; 16];
    loop {
        // SAFETY: Reading from non-blocking wake pipe.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

fn drain_nonblocking(fd: RawFd, out: &mut Vec<u8>) -> anyhow::Result<bool> {
    let mut buf = [0u8; 8192];
    loop {
        // SAFETY: `fd` is a valid non-blocking pipe read fd.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
        } else if n == 0 {
            return Ok(true);
        } else {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(false),
                _ => return Err(err).context("read() on observed child pipe failed"),
            }
        }
    }
}

fn recv_retry(listener_fd: RawFd) -> io::Result<Option<libc::seccomp_notif>> {
    loop {
        match notif_recv(listener_fd) {
            Ok(notif) => return Ok(Some(notif)),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(err) => return Err(err),
        }
    }
}

fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn reap_pid_blocking(pid: libc::pid_t) -> io::Result<i32> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: Reaping only our direct `pid`.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(decode_wait_status(status));
    }
}

fn pread_retry(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match file.read_at(buf, offset) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn pread_exact_file(file: &File, buf: &mut [u8], offset: u64) -> Option<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let cur_off = offset.checked_add(done as u64)?;
        let _ = i64::try_from(cur_off).ok()?;
        let n = pread_retry(file, &mut buf[done..], cur_off).ok()?;
        if n == 0 {
            return None;
        }
        done += n;
    }
    Some(())
}

fn read_tracee_tgid(tid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

/// Reads `Threads:` from `/proc/{tid}/status`. Returns `Some(count)` on success.
fn read_tracee_thread_count(tid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

fn read_tracee_cwd(tid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{tid}/cwd")).ok()
}

fn read_tracee_real_fd(tid: u32, fd: i32) -> Option<FdTargetKind> {
    if fd < 0 {
        None
    } else {
        fs::read_link(format!("/proc/{tid}/fd/{fd}"))
            .ok()
            .map(|p| classify_proc_fd_target(&p))
    }
}

fn read_tracee_dirfd(tid: u32, dirfd: i32) -> Option<FdTargetKind> {
    if dirfd == libc::AT_FDCWD {
        read_tracee_cwd(tid).map(FdTargetKind::FilesystemPath)
    } else {
        read_tracee_real_fd(tid, dirfd)
    }
}

enum CachedFdTarget {
    NonFilesystemPseudo,
    CachedCwd(Arc<PathBuf>),
    OwnedPath(PathBuf),
}

fn read_tracee_dirfd_cached(
    tid: u32,
    dirfd: i32,
    sup_cache: &SharedSupervisorCache,
) -> (Option<CachedFdTarget>, Option<(u32, Arc<PathBuf>, u64)>) {
    if dirfd == libc::AT_FDCWD {
        let (cwd, pending) = sup_cache.lookup_cwd(tid);
        (cwd.map(CachedFdTarget::CachedCwd), pending)
    } else {
        let target = read_tracee_real_fd(tid, dirfd).map(|k| match k {
            FdTargetKind::NonFilesystemPseudo => CachedFdTarget::NonFilesystemPseudo,
            FdTargetKind::FilesystemPath(p) => CachedFdTarget::OwnedPath(p),
        });
        (target, None)
    }
}

static SYSTEM_PAGE_SIZE: OnceLock<usize> = OnceLock::new();

fn system_page_size() -> usize {
    *SYSTEM_PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and takes a constant enum.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 && (sz as usize).is_power_of_two() {
            sz as usize
        } else {
            4096
        }
    })
}

/// Result of a single page-clamped `process_vm_readv` attempt.
enum VmReadOutcome {
    Read(usize),
    /// Kernel/sandbox rejected `process_vm_readv` (`ENOSYS`, `EPERM`, `EACCES`);
    /// caller must fall back to `/proc/{tid}/mem`.
    FallbackToProcMem,
    /// Unrecoverable read error (`EFAULT`, `ESRCH`, overflow, etc.).
    Failed,
}

fn process_vm_read_page_clamped(tid: u32, remote_addr: u64, dst: &mut [u8]) -> VmReadOutcome {
    if dst.is_empty() {
        return VmReadOutcome::Read(0);
    }
    let Ok(pid) = libc::pid_t::try_from(tid) else {
        return VmReadOutcome::Failed;
    };
    if pid <= 0 {
        return VmReadOutcome::Failed;
    }
    let Ok(remote_usize) = usize::try_from(remote_addr) else {
        return VmReadOutcome::Failed;
    };
    let page_size = system_page_size();
    let page_rem = page_size - (remote_usize & (page_size - 1));
    let want = dst.len().min(page_rem);
    let local = libc::iovec {
        iov_base: dst.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: want,
    };
    let remote = libc::iovec {
        iov_base: remote_usize as *mut libc::c_void,
        iov_len: want,
    };
    loop {
        // SAFETY: `local` points to valid writable `dst[..want]`, `remote` points to tracee
        // virtual memory clamped to a single page, and `liovcnt == riovcnt == 1`.
        let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        if n >= 0 {
            let n = n as usize;
            if n <= want {
                return VmReadOutcome::Read(n);
            }
            return VmReadOutcome::Failed;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
        ) {
            return VmReadOutcome::FallbackToProcMem;
        }
        return VmReadOutcome::Failed;
    }
}

fn read_tracee_cstr_from_file(mem_file: &File, ptr: u64, max_len: usize) -> Option<Vec<u8>> {
    if ptr == 0 {
        return None;
    }
    let _ = i64::try_from(ptr).ok()?;

    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 256];

    while offset < max_len {
        let chunk_len = (max_len - offset).min(chunk.len());
        let cur_addr = ptr.checked_add(offset as u64)?;
        let _ = i64::try_from(cur_addr).ok()?;
        let n = pread_retry(mem_file, &mut chunk[..chunk_len], cur_addr).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(nul_pos) = chunk[..n].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_pos]);
            return Some(out);
        }
        out.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    None
}

enum StackOrHeapBytes {
    Stack {
        buf: [u8; STACK_PATH_BUF_LEN],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl StackOrHeapBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack { buf, len } => &buf[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }

    fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
}

enum BaseDirPath {
    Root,
    Cached(Arc<PathBuf>),
    Owned(PathBuf),
}

impl BaseDirPath {
    fn as_path(&self) -> &Path {
        match self {
            Self::Root => Path::new("/"),
            Self::Cached(p) => p.as_path(),
            Self::Owned(p) => p.as_path(),
        }
    }
}

enum RawPath {
    StackOrHeap(StackOrHeapBytes),
    Cached(Arc<PathBuf>),
    Owned(PathBuf),
}

impl RawPath {
    fn as_path(&self) -> &Path {
        match self {
            Self::StackOrHeap(b) => Path::new(OsStr::from_bytes(b.as_slice())),
            Self::Cached(p) => p.as_path(),
            Self::Owned(p) => p.as_path(),
        }
    }
}

fn read_tracee_cstr_buf(tid: u32, ptr: u64, max_len: usize) -> Option<StackOrHeapBytes> {
    if ptr == 0 {
        return None;
    }
    let _ = i64::try_from(ptr).ok()?;

    let mut stack_buf = [0u8; STACK_PATH_BUF_LEN];
    let mut offset = 0usize;
    let stack_limit = max_len.min(STACK_PATH_BUF_LEN);

    while offset < stack_limit {
        let cur_addr = ptr.checked_add(offset as u64)?;
        let _ = i64::try_from(cur_addr).ok()?;
        match process_vm_read_page_clamped(tid, cur_addr, &mut stack_buf[offset..stack_limit]) {
            VmReadOutcome::Read(0) => return None,
            VmReadOutcome::Read(n) => {
                if let Some(nul_pos) = stack_buf[offset..offset + n].iter().position(|&b| b == 0) {
                    return Some(StackOrHeapBytes::Stack {
                        buf: stack_buf,
                        len: offset + nul_pos,
                    });
                }
                offset += n;
            }
            VmReadOutcome::FallbackToProcMem => {
                let mem_file = File::open(format!("/proc/{tid}/mem")).ok()?;
                return read_tracee_cstr_from_file(&mem_file, ptr, max_len)
                    .map(StackOrHeapBytes::Heap);
            }
            VmReadOutcome::Failed => return None,
        }
    }

    if offset >= max_len {
        return None;
    }

    let mut out = Vec::with_capacity(offset + 256);
    out.extend_from_slice(&stack_buf[..offset]);
    let mut chunk = [0u8; 256];

    while offset < max_len {
        let chunk_len = (max_len - offset).min(chunk.len());
        let cur_addr = ptr.checked_add(offset as u64)?;
        let _ = i64::try_from(cur_addr).ok()?;
        match process_vm_read_page_clamped(tid, cur_addr, &mut chunk[..chunk_len]) {
            VmReadOutcome::Read(0) => return None,
            VmReadOutcome::Read(n) => {
                if let Some(nul_pos) = chunk[..n].iter().position(|&b| b == 0) {
                    out.extend_from_slice(&chunk[..nul_pos]);
                    return Some(StackOrHeapBytes::Heap(out));
                }
                out.extend_from_slice(&chunk[..n]);
                offset += n;
            }
            VmReadOutcome::FallbackToProcMem => {
                let mem_file = File::open(format!("/proc/{tid}/mem")).ok()?;
                return read_tracee_cstr_from_file(&mem_file, ptr, max_len)
                    .map(StackOrHeapBytes::Heap);
            }
            VmReadOutcome::Failed => return None,
        }
    }
    None
}

fn read_tracee_cstr(tid: u32, ptr: u64, max_len: usize) -> Option<Vec<u8>> {
    read_tracee_cstr_buf(tid, ptr, max_len).map(|b| b.as_slice().to_vec())
}

fn read_tracee_bytes(tid: u32, ptr: u64, len: usize) -> Option<Vec<u8>> {
    if ptr == 0 {
        return None;
    }
    let _ = i64::try_from(ptr).ok()?;
    if len == 0 {
        return Some(Vec::new());
    }
    let end = ptr.checked_add(len as u64)?;
    let _ = i64::try_from(end).ok()?;

    let mut buf = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let cur_addr = ptr.checked_add(done as u64)?;
        match process_vm_read_page_clamped(tid, cur_addr, &mut buf[done..]) {
            VmReadOutcome::Read(0) => return None,
            VmReadOutcome::Read(n) => done += n,
            VmReadOutcome::FallbackToProcMem => {
                let mem_file = File::open(format!("/proc/{tid}/mem")).ok()?;
                pread_exact_file(&mem_file, &mut buf, ptr)?;
                return Some(buf);
            }
            VmReadOutcome::Failed => return None,
        }
    }
    Some(buf)
}

fn read_sockaddr_endpoint(tid: u32, addr_ptr: u64, addrlen: u32) -> Option<SocketEndpoint> {
    if addr_ptr == 0 || addrlen < 2 {
        return Some(SocketEndpoint::UnnamedUnix);
    }
    let read_len = (addrlen as usize).min(110);
    let buf = read_tracee_bytes(tid, addr_ptr, read_len)?;
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if libc::c_int::from(family) == libc::AF_UNIX {
        let sun_path = &buf[2..];
        if sun_path.is_empty() {
            Some(SocketEndpoint::UnnamedUnix)
        } else if sun_path[0] == 0 {
            Some(SocketEndpoint::AbstractUnix(sun_path[1..].to_vec()))
        } else {
            let end = sun_path
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(sun_path.len());
            Some(SocketEndpoint::UnixPath(PathBuf::from(OsStr::from_bytes(
                &sun_path[..end],
            ))))
        }
    } else {
        Some(SocketEndpoint::OtherDomain(i32::from(family)))
    }
}

fn read_tracee_path_env_proc_mem(tid: u32, envp_ptr: u64) -> Option<String> {
    if envp_ptr == 0 {
        return None;
    }
    let _ = i64::try_from(envp_ptr).ok()?;
    let mem_file = File::open(format!("/proc/{tid}/mem")).ok()?;
    let mut chunk_buf = [0u8; ENVP_PTR_CHUNK_ENTRIES * 8];
    let mut prefix = [0u8; 5];

    let mut idx = 0usize;
    while idx < MAX_ENVP_SCAN_ENTRIES {
        let chunk_addr = envp_ptr.checked_add((idx * 8) as u64)?;
        let _ = i64::try_from(chunk_addr).ok()?;
        let max_by_entries = (MAX_ENVP_SCAN_ENTRIES - idx).min(ENVP_PTR_CHUNK_ENTRIES) * 8;
        let max_by_addr = usize::try_from((i64::MAX as u64).saturating_sub(chunk_addr))
            .unwrap_or(usize::MAX)
            & !7usize;
        let want_bytes = max_by_entries.min(max_by_addr);
        if want_bytes < 8 {
            return None;
        }
        let n = pread_retry(&mem_file, &mut chunk_buf[..want_bytes], chunk_addr).ok()?;
        let count = n / 8;
        if count == 0 {
            return None;
        }
        for slot in 0..count {
            let str_ptr =
                u64::from_ne_bytes(chunk_buf[slot * 8..(slot + 1) * 8].try_into().unwrap());
            if str_ptr == 0 {
                return None;
            }
            let _ = i64::try_from(str_ptr).ok()?;
            // Tolerant non-exact pread of up to 5 bytes so short entries like "A=1\0" near
            // page boundaries never fail.
            let pn = pread_retry(&mem_file, &mut prefix, str_ptr).ok()?;
            if pn < 5 || &prefix != b"PATH=" {
                continue;
            }
            let val_ptr = str_ptr.checked_add(5)?;
            let val_bytes = read_tracee_cstr_from_file(&mem_file, val_ptr, MAX_TRACEE_PATH_BYTES)?;
            return String::from_utf8(val_bytes).ok();
        }
        idx += count;
    }
    None
}

fn read_tracee_path_env(tid: u32, envp_ptr: u64) -> Option<String> {
    if envp_ptr == 0 {
        return None;
    }
    let _ = i64::try_from(envp_ptr).ok()?;
    let Ok(pid) = libc::pid_t::try_from(tid) else {
        return None;
    };
    if pid <= 0 {
        return None;
    }

    let page_size = system_page_size();
    let mut chunk_buf = [0u8; ENVP_PTR_CHUNK_ENTRIES * 8];
    let mut prefixes = [[0u8; 5]; ENVP_PTR_CHUNK_ENTRIES];
    let mut ptrs = Vec::with_capacity(ENVP_PTR_CHUNK_ENTRIES);
    let mut local_iovs = Vec::with_capacity(ENVP_PTR_CHUNK_ENTRIES);
    let mut remote_iovs = Vec::with_capacity(ENVP_PTR_CHUNK_ENTRIES);
    let mut want_lens = Vec::with_capacity(ENVP_PTR_CHUNK_ENTRIES);

    let mut idx = 0usize;
    while idx < MAX_ENVP_SCAN_ENTRIES {
        let chunk_addr = envp_ptr.checked_add((idx * 8) as u64)?;
        let _ = i64::try_from(chunk_addr).ok()?;
        let max_by_entries = (MAX_ENVP_SCAN_ENTRIES - idx).min(ENVP_PTR_CHUNK_ENTRIES) * 8;
        let max_by_addr = usize::try_from((i64::MAX as u64).saturating_sub(chunk_addr))
            .unwrap_or(usize::MAX)
            & !7usize;
        let want_bytes = max_by_entries.min(max_by_addr);
        if want_bytes < 8 {
            return None;
        }
        let n = match process_vm_read_page_clamped(tid, chunk_addr, &mut chunk_buf[..want_bytes]) {
            VmReadOutcome::Read(n) => n,
            VmReadOutcome::FallbackToProcMem => {
                return read_tracee_path_env_proc_mem(tid, envp_ptr);
            }
            VmReadOutcome::Failed => return None,
        };
        let count = n / 8;
        if count == 0 {
            return read_tracee_path_env_proc_mem(tid, envp_ptr);
        }

        ptrs.clear();
        let mut hit_null = false;
        for slot in 0..count {
            let str_ptr =
                u64::from_ne_bytes(chunk_buf[slot * 8..(slot + 1) * 8].try_into().unwrap());
            if str_ptr == 0 {
                hit_null = true;
                break;
            }
            if i64::try_from(str_ptr).is_err() || usize::try_from(str_ptr).is_err() {
                // Fall back to sequential scan so an earlier valid "PATH=" entry in this
                // chunk is still found identically to `read_tracee_path_env_proc_mem`.
                return read_tracee_path_env_proc_mem(tid, envp_ptr);
            }
            ptrs.push(str_ptr);
        }

        if !ptrs.is_empty() {
            local_iovs.clear();
            remote_iovs.clear();
            want_lens.clear();
            let mut total_expected = 0usize;

            for (prefix_buf, &str_ptr) in prefixes.iter_mut().zip(ptrs.iter()) {
                let p_usize = str_ptr as usize;
                let page_rem = page_size - (p_usize & (page_size - 1));
                let want_len = 5usize.min(page_rem);
                // CRITICAL: BOTH `local_iov.iov_len` and `remote_iov.iov_len` MUST be
                // `want_len`; Linux `process_vm_readv` packs remote bytes sequentially across
                // local iovecs, so mismatched lengths would shift subsequent prefixes.
                local_iovs.push(libc::iovec {
                    iov_base: prefix_buf.as_mut_ptr().cast(),
                    iov_len: want_len,
                });
                remote_iovs.push(libc::iovec {
                    iov_base: p_usize as *mut libc::c_void,
                    iov_len: want_len,
                });
                want_lens.push(want_len);
                total_expected += want_len;
            }

            let read_res = loop {
                // SAFETY: `local_iovs` points into disjoint `prefixes[..ptrs.len()]` slices of
                // length `want_len <= 5`, and `remote_iovs` are kernel-validated tracee addresses
                // clamped to a single page.
                let rc = unsafe {
                    libc::process_vm_readv(
                        pid,
                        local_iovs.as_ptr(),
                        local_iovs.len() as libc::c_ulong,
                        remote_iovs.as_ptr(),
                        remote_iovs.len() as libc::c_ulong,
                        0,
                    )
                };
                if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break rc;
            };
            if read_res < 0 || (read_res as usize) != total_expected {
                return read_tracee_path_env_proc_mem(tid, envp_ptr);
            }

            for (slot, &str_ptr) in ptrs.iter().enumerate() {
                let want_len = want_lens[slot];
                if want_len < 5 {
                    if &prefixes[slot][..want_len] == &b"PATH="[..want_len] {
                        return read_tracee_path_env_proc_mem(tid, envp_ptr);
                    }
                    continue;
                }
                if &prefixes[slot] != b"PATH=" {
                    continue;
                }
                let val_ptr = str_ptr.checked_add(5)?;
                let val_bytes = read_tracee_cstr(tid, val_ptr, MAX_TRACEE_PATH_BYTES)?;
                return String::from_utf8(val_bytes).ok();
            }
        }

        if hit_null {
            return None;
        }
        idx += count;
    }
    None
}

fn validate_notif_or_discard(
    listener_fd: RawFd,
    notif_id: u64,
    state: &SharedObserverState,
) -> bool {
    match notif_id_valid(listener_fd, notif_id) {
        Ok(true) => true,
        Ok(false) => false,
        Err(err) => {
            state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
                "SECCOMP_IOCTL_NOTIF_ID_VALID failed: {err}"
            )));
            false
        }
    }
}

#[derive(Clone, Copy)]
enum PathBaseKind {
    Cwd,
    At {
        dirfd: i32,
        allow_empty_path: bool,
        restricted_resolve: bool,
    },
}

enum ResolvedTraceePath {
    NullEfaultNoOp,
    NonFilesystemPseudo,
    Path { base_dir: PathBuf, raw_path: PathBuf },
}

fn read_tracee_path_with_base(
    tid: u32,
    base_kind: PathBaseKind,
    path_ptr: u64,
    null_means_empty: bool,
) -> Result<ResolvedTraceePath, String> {
    let raw_bytes = if null_means_empty && path_ptr == 0 {
        Vec::new()
    } else if path_ptr == 0 {
        // Linux unconditionally returns -EFAULT on getname(NULL) without touching the
        // filesystem (e.g., Rust std's `statx(0, NULL, 0, STATX_ALL, NULL)` weak probe).
        return Ok(ResolvedTraceePath::NullEfaultNoOp);
    } else {
        read_tracee_cstr(tid, path_ptr, MAX_TRACEE_PATH_BYTES)
            .ok_or_else(|| format!("failed reading tracee path string at 0x{path_ptr:x}"))?
    };

    if raw_bytes.is_empty() {
        return match base_kind {
            PathBaseKind::At {
                dirfd,
                allow_empty_path: true,
                ..
            } => match read_tracee_dirfd(tid, dirfd) {
                Some(FdTargetKind::NonFilesystemPseudo) => {
                    Ok(ResolvedTraceePath::NonFilesystemPseudo)
                }
                Some(FdTargetKind::FilesystemPath(p)) => Ok(ResolvedTraceePath::Path {
                    base_dir: PathBuf::from("/"),
                    raw_path: p,
                }),
                None => Err(format!("failed reading /proc/{tid}/fd/{dirfd} for AT_EMPTY_PATH")),
            },
            _ => Ok(ResolvedTraceePath::Path {
                base_dir: PathBuf::from("/"),
                raw_path: PathBuf::new(),
            }),
        };
    }

    let raw_path = PathBuf::from(OsStr::from_bytes(&raw_bytes));
    let is_abs = raw_bytes.starts_with(b"/");
    let base_dir = match base_kind {
        PathBaseKind::Cwd => {
            if is_abs {
                PathBuf::from("/")
            } else {
                read_tracee_cwd(tid)
                    .ok_or_else(|| format!("failed reading /proc/{tid}/cwd"))?
            }
        }
        PathBaseKind::At {
            dirfd,
            restricted_resolve,
            ..
        } => {
            if is_abs && !restricted_resolve {
                PathBuf::from("/")
            } else {
                match read_tracee_dirfd(tid, dirfd) {
                    Some(FdTargetKind::NonFilesystemPseudo) => {
                        return Ok(ResolvedTraceePath::NonFilesystemPseudo);
                    }
                    Some(FdTargetKind::FilesystemPath(p)) => p,
                    None => {
                        return Err(format!("failed reading /proc/{tid}/fd/{dirfd}"));
                    }
                }
            }
        }
    };

    Ok(ResolvedTraceePath::Path { base_dir, raw_path })
}

#[allow(clippy::too_many_arguments)]
fn dispatch_path_with_base(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    base_kind: PathBaseKind,
    path_ptr: u64,
    null_means_empty: bool,
    adjust_empty_kind: bool,
    kind_if_nonempty: AccessKind,
    tty_ctx: TtyPathContext,
) -> SyscallReply {
    enum Prep {
        Pseudo,
        EmptyNoOp,
        Ready {
            base_dir: BaseDirPath,
            raw_path: RawPath,
            kind: AccessKind,
        },
    }

    let restricted_resolve = match base_kind {
        PathBaseKind::Cwd => false,
        PathBaseKind::At {
            restricted_resolve, ..
        } => restricted_resolve,
    };

    let mut pending_cwd: Option<(u32, Arc<PathBuf>, u64)> = None;
    let prep_res: Result<Prep, String> = if path_ptr == 0 && !null_means_empty {
        // Linux unconditionally returns -EFAULT on getname(NULL) without touching the
        // filesystem (e.g., Rust std's `statx(0, NULL, 0, STATX_ALL, NULL)` weak probe).
        Ok(Prep::EmptyNoOp)
    } else {
        let raw_bytes_opt = if path_ptr == 0 {
            Some(StackOrHeapBytes::Stack {
                buf: [0u8; STACK_PATH_BUF_LEN],
                len: 0,
            })
        } else {
            read_tracee_cstr_buf(tid, path_ptr, MAX_TRACEE_PATH_BYTES)
        };
        match raw_bytes_opt {
            None => Err(format!("failed reading tracee path string at 0x{path_ptr:x}")),
            Some(bytes) if bytes.is_empty() => match base_kind {
                PathBaseKind::At {
                    dirfd,
                    allow_empty_path: true,
                    ..
                } => {
                    let (target, p_cwd) = read_tracee_dirfd_cached(tid, dirfd, sup_cache);
                    pending_cwd = p_cwd;
                    match target {
                        Some(CachedFdTarget::NonFilesystemPseudo) => Ok(Prep::Pseudo),
                        Some(CachedFdTarget::CachedCwd(p)) => {
                            let eff_kind = if adjust_empty_kind {
                                empty_path_access_kind(kind_if_nonempty)
                            } else {
                                kind_if_nonempty
                            };
                            Ok(Prep::Ready {
                                base_dir: BaseDirPath::Root,
                                raw_path: RawPath::Cached(p),
                                kind: eff_kind,
                            })
                        }
                        Some(CachedFdTarget::OwnedPath(p)) => {
                            let eff_kind = if adjust_empty_kind {
                                empty_path_access_kind(kind_if_nonempty)
                            } else {
                                kind_if_nonempty
                            };
                            Ok(Prep::Ready {
                                base_dir: BaseDirPath::Root,
                                raw_path: RawPath::Owned(p),
                                kind: eff_kind,
                            })
                        }
                        None => Err(format!(
                            "failed reading /proc/{tid}/fd/{dirfd} for AT_EMPTY_PATH"
                        )),
                    }
                }
                _ => Ok(Prep::EmptyNoOp),
            },
            Some(bytes) => {
                let is_abs = bytes.as_slice().starts_with(b"/");
                match base_kind {
                    PathBaseKind::Cwd => {
                        if is_abs {
                            Ok(Prep::Ready {
                                base_dir: BaseDirPath::Root,
                                raw_path: RawPath::StackOrHeap(bytes),
                                kind: kind_if_nonempty,
                            })
                        } else {
                            let (cwd, p_cwd) = sup_cache.lookup_cwd(tid);
                            pending_cwd = p_cwd;
                            match cwd {
                                Some(p) => Ok(Prep::Ready {
                                    base_dir: BaseDirPath::Cached(p),
                                    raw_path: RawPath::StackOrHeap(bytes),
                                    kind: kind_if_nonempty,
                                }),
                                None => Err(format!("failed reading /proc/{tid}/cwd")),
                            }
                        }
                    }
                    PathBaseKind::At {
                        dirfd,
                        restricted_resolve,
                        ..
                    } => {
                        if is_abs && !restricted_resolve {
                            Ok(Prep::Ready {
                                base_dir: BaseDirPath::Root,
                                raw_path: RawPath::StackOrHeap(bytes),
                                kind: kind_if_nonempty,
                            })
                        } else {
                            let (target, p_cwd) = read_tracee_dirfd_cached(tid, dirfd, sup_cache);
                            pending_cwd = p_cwd;
                            match target {
                                Some(CachedFdTarget::NonFilesystemPseudo) => Ok(Prep::Pseudo),
                                Some(CachedFdTarget::CachedCwd(p)) => Ok(Prep::Ready {
                                    base_dir: BaseDirPath::Cached(p),
                                    raw_path: RawPath::StackOrHeap(bytes),
                                    kind: kind_if_nonempty,
                                }),
                                Some(CachedFdTarget::OwnedPath(p)) => Ok(Prep::Ready {
                                    base_dir: BaseDirPath::Owned(p),
                                    raw_path: RawPath::StackOrHeap(bytes),
                                    kind: kind_if_nonempty,
                                }),
                                None => Err(format!("failed reading /proc/{tid}/fd/{dirfd}")),
                            }
                        }
                    }
                }
            }
        }
    };

    match prep_res {
        Ok(Prep::Pseudo | Prep::EmptyNoOp) => {
            if !validate_notif_or_discard(listener_fd, notif_id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_cwd(pending_cwd);
            SyscallReply::Continue
        }
        Ok(Prep::Ready {
            base_dir,
            raw_path,
            kind: eff_kind,
        }) => {
            let mut looked_up_tgid: Option<(u32, Option<(u32, u32)>)> = None;
            if !restricted_resolve
                && matches!(eff_kind, AccessKind::ReadOrStat { .. } | AccessKind::DirListing)
            {
                let (fast_tgid, pending_tgid) = if state.has_rustc_processes() {
                    let res = sup_cache.lookup_tgid(tid, false);
                    looked_up_tgid = Some(res);
                    res
                } else {
                    (0, None)
                };
                if let Some(reply) = state.with_read_lock(|s| {
                    s.try_fast_observe_path_op(
                        fast_tgid,
                        base_dir.as_path(),
                        raw_path.as_path(),
                        eff_kind,
                        restricted_resolve,
                    )
                }) {
                    if pending_cwd.is_none() && pending_tgid.is_none() {
                        return reply;
                    }
                    if validate_notif_or_discard(listener_fd, notif_id, state) {
                        sup_cache.commit_cwd(pending_cwd);
                        sup_cache.commit_tgid(pending_tgid);
                    }
                    return reply;
                }
            }

            let (tgid, pending_tgid) = match looked_up_tgid {
                Some(res) => res,
                None => sup_cache.lookup_tgid(tid, false),
            };
            if !validate_notif_or_discard(listener_fd, notif_id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_cwd(pending_cwd);
            sup_cache.commit_tgid(pending_tgid);
            state.with_lock(|s| {
                s.observe_path_op_with_tty_ctx(
                    tgid,
                    tid,
                    base_dir.as_path(),
                    raw_path.as_path(),
                    eff_kind,
                    tty_ctx,
                    restricted_resolve,
                )
            })
        }
        Err(msg) => {
            if !validate_notif_or_discard(listener_fd, notif_id, state) {
                return SyscallReply::Continue;
            }
            state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg));
            SyscallReply::Continue
        }
    }
}

fn empty_path_access_kind(kind_if_nonempty: AccessKind) -> AccessKind {
    match kind_if_nonempty {
        AccessKind::ReadOrStat { .. } => AccessKind::ReadOrStat {
            follow_symlinks: false,
        },
        AccessKind::Mutation { .. } => AccessKind::Mutation {
            follow_symlinks: false,
        },
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_single_path(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    base_kind: PathBaseKind,
    path_ptr: u64,
    null_means_empty: bool,
    kind: AccessKind,
    tty_ctx: TtyPathContext,
    restricted_openat2_resolve: bool,
) -> SyscallReply {
    let base_kind = match base_kind {
        PathBaseKind::Cwd => PathBaseKind::Cwd,
        PathBaseKind::At {
            dirfd,
            allow_empty_path,
            ..
        } => PathBaseKind::At {
            dirfd,
            allow_empty_path,
            restricted_resolve: restricted_openat2_resolve,
        },
    };
    dispatch_path_with_base(
        listener_fd,
        notif_id,
        tid,
        state,
        sup_cache,
        base_kind,
        path_ptr,
        null_means_empty,
        false,
        kind,
        tty_ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_at_path_maybe_empty(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    dirfd: i32,
    path_ptr: u64,
    null_means_empty: bool,
    allow_empty_path: bool,
    restricted_resolve: bool,
    kind_if_nonempty: AccessKind,
    tty_ctx: TtyPathContext,
) -> SyscallReply {
    dispatch_path_with_base(
        listener_fd,
        notif_id,
        tid,
        state,
        sup_cache,
        PathBaseKind::At {
            dirfd,
            allow_empty_path,
            restricted_resolve,
        },
        path_ptr,
        null_means_empty,
        true,
        kind_if_nonempty,
        tty_ctx,
    )
}

fn dispatch_fd_only(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    fd: i32,
    kind: AccessKind,
) {
    // Pure-fd syscalls (getdents*, fchmod, fchown, ftruncate, f*xattr, futimens/futimes)
    // operate strictly on open fds, never AT_FDCWD.
    let target = read_tracee_real_fd(tid, fd);

    match target {
        Some(FdTargetKind::NonFilesystemPseudo) => {
            let _ = validate_notif_or_discard(listener_fd, notif_id, state);
        }
        Some(FdTargetKind::FilesystemPath(p)) => {
            let mut looked_up_tgid: Option<(u32, Option<(u32, u32)>)> = None;
            if matches!(kind, AccessKind::DirListing) {
                let (fast_tgid, pending_tgid) = if state.has_rustc_processes() {
                    let res = sup_cache.lookup_tgid(tid, false);
                    looked_up_tgid = Some(res);
                    res
                } else {
                    (0, None)
                };
                if state
                    .with_read_lock(|s| {
                        s.try_fast_observe_path_op(fast_tgid, Path::new("/"), &p, kind, false)
                    })
                    .is_some()
                {
                    if pending_tgid.is_some()
                        && validate_notif_or_discard(listener_fd, notif_id, state)
                    {
                        sup_cache.commit_tgid(pending_tgid);
                    }
                    return;
                }
            }
            let (tgid, pending_tgid) = match looked_up_tgid {
                Some(res) => res,
                None => sup_cache.lookup_tgid(tid, false),
            };
            if !validate_notif_or_discard(listener_fd, notif_id, state) {
                return;
            }
            sup_cache.commit_tgid(pending_tgid);
            state.with_lock(|s| {
                s.observe_path_op(tgid, tid, Path::new("/"), &p, kind, false, false);
            });
        }
        None => {
            if validate_notif_or_discard(listener_fd, notif_id, state) {
                state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
                    "failed reading /proc/{tid}/fd/{fd}"
                )));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_dual_path(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    old_base_kind: PathBaseKind,
    old_ptr: u64,
    old_follow_symlinks: bool,
    new_base_kind: PathBaseKind,
    new_ptr: u64,
    is_rename: bool,
) {
    let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
    let old_res = read_tracee_path_with_base(tid, old_base_kind, old_ptr, false);
    let new_res = read_tracee_path_with_base(tid, new_base_kind, new_ptr, false);

    if !validate_notif_or_discard(listener_fd, notif_id, state) {
        return;
    }
    sup_cache.commit_tgid(pending_tgid);

    let (old_base, old_raw) = match old_res {
        Ok(ResolvedTraceePath::NullEfaultNoOp) => return,
        Ok(ResolvedTraceePath::Path { base_dir, raw_path }) => (base_dir, raw_path),
        Ok(ResolvedTraceePath::NonFilesystemPseudo) => {
            state.disqualify(DisqualificationReason::SideEffectOutsideOutDir(
                "dual-path mutation on non-filesystem fd".to_string(),
            ));
            return;
        }
        Err(msg) => {
            state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg));
            return;
        }
    };

    let (new_base, new_raw) = match new_res {
        Ok(ResolvedTraceePath::NullEfaultNoOp) => return,
        Ok(ResolvedTraceePath::Path { base_dir, raw_path }) => (base_dir, raw_path),
        Ok(ResolvedTraceePath::NonFilesystemPseudo) => {
            state.disqualify(DisqualificationReason::SideEffectOutsideOutDir(
                "dual-path mutation on non-filesystem fd".to_string(),
            ));
            return;
        }
        Err(msg) => {
            state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg));
            return;
        }
    };

    state.with_lock(|s| {
        s.observe_dual_path_mutation(
            tgid,
            tid,
            &old_base,
            &old_raw,
            old_follow_symlinks,
            &new_base,
            &new_raw,
            is_rename,
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn dispatch_socket_addr(
    listener_fd: RawFd,
    notif_id: u64,
    tid: u32,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
    op_name: &'static str,
    is_bind: bool,
    addr_ptr: u64,
    addrlen: u32,
) {
    let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
    let endpoint = read_sockaddr_endpoint(tid, addr_ptr, addrlen);
    let cwd = match endpoint {
        Some(SocketEndpoint::UnixPath(ref p)) if !p.is_absolute() => read_tracee_cwd(tid),
        _ => Some(PathBuf::from("/")),
    };

    if !validate_notif_or_discard(listener_fd, notif_id, state) {
        return;
    }
    sup_cache.commit_tgid(pending_tgid);

    let Some(endpoint) = endpoint else {
        state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
            "failed reading sockaddr for {op_name}"
        )));
        return;
    };
    let Some(base_dir) = cwd else {
        state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
            "failed reading /proc/{tid}/cwd for {op_name}"
        )));
        return;
    };
    state.with_lock(|s| {
        s.observe_socket_op(tgid, tid, op_name, is_bind, &base_dir, endpoint);
    });
}

fn open_flags_to_access(flags: libc::c_int, no_symlinks: bool) -> (AccessKind, TtyPathContext) {
    let is_mutation = (flags & LINUX_O_ACCMODE) != libc::O_RDONLY
        || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0
        || (flags & libc::O_TMPFILE) == libc::O_TMPFILE;
    let follow_symlinks = (flags & libc::O_NOFOLLOW) == 0 && !no_symlinks;
    if is_mutation {
        (
            AccessKind::Mutation { follow_symlinks },
            TtyPathContext::OpenWriteOrCreate,
        )
    } else {
        (
            AccessKind::ReadOrStat { follow_symlinks },
            TtyPathContext::OpenReadOnly,
        )
    }
}

fn handle_notification(
    listener_fd: RawFd,
    notif: &libc::seccomp_notif,
    state: &SharedObserverState,
    sup_cache: &SharedSupervisorCache,
) -> SyscallReply {
    if notif.data.arch != AUDIT_ARCH_NATIVE {
        state.disqualify(DisqualificationReason::UnsupportedCompatSyscall(format!(
            "non-native seccomp arch 0x{:08x}",
            notif.data.arch
        )));
        return SyscallReply::Continue;
    }

    #[cfg(target_arch = "x86_64")]
    if (notif.data.nr as u32) >= X32_SYSCALL_BIT {
        state.disqualify(DisqualificationReason::UnsupportedCompatSyscall(format!(
            "x32 syscall nr 0x{:x}",
            notif.data.nr as u32
        )));
        return SyscallReply::Continue;
    }

    let nr_i32 = notif.data.nr;
    let nr = libc::c_long::from(nr_i32);
    let tid = notif.pid;
    let args = &notif.data.args;

    if is_immediate_bypass_syscall(nr_i32) || nr == libc::SYS_clone {
        state.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(format!(
            "disallowed sandbox/async-io syscall nr {nr_i32}"
        )));
        return SyscallReply::Continue;
    }

    match nr {
        // Sockets
        libc::SYS_socket => {
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            state.with_lock(|s| {
                s.observe_socket_op(
                    tgid,
                    tid,
                    "socket",
                    false,
                    Path::new("/"),
                    SocketEndpoint::OtherDomain(args[0] as i32),
                );
            });
            SyscallReply::Continue
        }
        libc::SYS_connect => {
            dispatch_socket_addr(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                "connect",
                false,
                args[1],
                args[2] as u32,
            );
            SyscallReply::Continue
        }
        libc::SYS_bind => {
            dispatch_socket_addr(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                "bind",
                true,
                args[1],
                args[2] as u32,
            );
            SyscallReply::Continue
        }
        libc::SYS_sendto => {
            dispatch_socket_addr(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                "sendto",
                false,
                args[4],
                args[5] as u32,
            );
            SyscallReply::Continue
        }
        libc::SYS_sendmsg => {
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
            let hdr_bytes = read_tracee_bytes(tid, args[1], std::mem::size_of::<RawUserMsghdr>());
            let endpoint = hdr_bytes.as_ref().and_then(|b| {
                // SAFETY: `b` has exact size_of::<RawUserMsghdr>() bytes.
                let hdr: RawUserMsghdr =
                    unsafe { std::ptr::read_unaligned(b.as_ptr().cast::<RawUserMsghdr>()) };
                read_sockaddr_endpoint(tid, hdr.msg_name, hdr.msg_namelen)
            });
            let cwd = match endpoint {
                Some(SocketEndpoint::UnixPath(ref p)) if !p.is_absolute() => read_tracee_cwd(tid),
                _ => Some(PathBuf::from("/")),
            };

            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            let Some(endpoint) = endpoint else {
                state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(
                    "failed reading RawUserMsghdr/sockaddr in sendmsg".to_string(),
                ));
                return SyscallReply::Continue;
            };
            let Some(base_dir) = cwd else {
                state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
                    "failed reading /proc/{tid}/cwd for sendmsg"
                )));
                return SyscallReply::Continue;
            };
            state.with_lock(|s| {
                s.observe_socket_op(tgid, tid, "sendmsg", false, &base_dir, endpoint);
            });
            SyscallReply::Continue
        }
        libc::SYS_sendmmsg => {
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
            let vlen = args[2] as u32;
            if vlen > MAX_SENDMMSG_VLEN {
                if validate_notif_or_discard(listener_fd, notif.id, state) {
                    state.disqualify(DisqualificationReason::UnboundedExternalScan(format!(
                        "sendmmsg vlen {vlen} > {MAX_SENDMMSG_VLEN}"
                    )));
                }
                return SyscallReply::Continue;
            }
            if vlen == 0 {
                if validate_notif_or_discard(listener_fd, notif.id, state) {
                    sup_cache.commit_tgid(pending_tgid);
                    state.with_lock(|s| {
                        s.observe_socket_op(
                            tgid,
                            tid,
                            "sendmmsg",
                            false,
                            Path::new("/"),
                            SocketEndpoint::UnnamedUnix,
                        );
                    });
                }
                return SyscallReply::Continue;
            }

            let entry_size = std::mem::size_of::<RawUserMmsghdr>();
            let raw_vec = read_tracee_bytes(tid, args[1], (vlen as usize) * entry_size);
            let mut endpoints: Option<Vec<SocketEndpoint>> = raw_vec.as_ref().map(|_| Vec::new());
            let mut need_cwd = false;
            if let Some(bytes) = raw_vec.as_ref() {
                let mut parsed = Vec::with_capacity(vlen as usize);
                let mut ok = true;
                for chunk in bytes.chunks_exact(entry_size) {
                    // SAFETY: `chunk` has exact size_of::<RawUserMmsghdr>() bytes.
                    let mmsg: RawUserMmsghdr =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<RawUserMmsghdr>()) };
                    match read_sockaddr_endpoint(tid, mmsg.msg_hdr.msg_name, mmsg.msg_hdr.msg_namelen)
                    {
                        Some(ep) => {
                            if matches!(ep, SocketEndpoint::UnixPath(ref p) if !p.is_absolute()) {
                                need_cwd = true;
                            }
                            parsed.push(ep);
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                endpoints = if ok { Some(parsed) } else { None };
            }
            let cwd = if need_cwd {
                read_tracee_cwd(tid)
            } else {
                Some(PathBuf::from("/"))
            };

            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            let Some(endpoints) = endpoints else {
                state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(
                    "failed reading mmsghdr array in sendmmsg".to_string(),
                ));
                return SyscallReply::Continue;
            };
            let Some(base_dir) = cwd else {
                state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
                    "failed reading /proc/{tid}/cwd for sendmmsg"
                )));
                return SyscallReply::Continue;
            };
            state.with_lock(|s| {
                for ep in endpoints {
                    s.observe_socket_op(tgid, tid, "sendmmsg", false, &base_dir, ep);
                    if s.is_disqualified() {
                        break;
                    }
                }
            });
            SyscallReply::Continue
        }

        // Open / openat / openat2 / creat
        libc::SYS_openat => {
            let dirfd = args[0] as i32;
            let flags = args[2] as libc::c_int;
            let (kind, tty_ctx) = open_flags_to_access(flags, false);
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                dirfd,
                args[1],
                false,
                false,
                false,
                kind,
                tty_ctx,
            )
        }
        libc::SYS_openat2 => {
            let dirfd = args[0] as i32;
            let how_size = args[3] as usize;
            if how_size < std::mem::size_of::<OpenHow>() || how_size > 4096 {
                if validate_notif_or_discard(listener_fd, notif.id, state) {
                    state.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(format!(
                        "invalid openat2 size {how_size}"
                    )));
                }
                return SyscallReply::Continue;
            }
            let how_bytes = read_tracee_bytes(tid, args[2], std::mem::size_of::<OpenHow>());
            let Some(bytes) = how_bytes else {
                if validate_notif_or_discard(listener_fd, notif.id, state) {
                    state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(
                        "failed reading OpenHow in openat2".to_string(),
                    ));
                }
                return SyscallReply::Continue;
            };
            // SAFETY: `bytes` has exact size_of::<OpenHow>() bytes.
            let how: OpenHow =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<OpenHow>()) };
            let flags = how.flags as libc::c_int;
            let restricted_resolve =
                (how.resolve & (libc::RESOLVE_IN_ROOT | libc::RESOLVE_BENEATH)) != 0;
            let no_symlinks = (how.resolve & libc::RESOLVE_NO_SYMLINKS) != 0;
            let (kind, tty_ctx) = open_flags_to_access(flags, no_symlinks);
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                dirfd,
                args[1],
                false,
                false,
                restricted_resolve,
                kind,
                tty_ctx,
            )
        }

        // Stat / access / readlink / chdir / getdents
        libc::SYS_newfstatat => {
            let dirfd = args[0] as i32;
            let flags = args[3] as libc::c_int;
            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                dirfd,
                args[1],
                false,
                allow_empty,
                false,
                AccessKind::ReadOrStat {
                    follow_symlinks: follow,
                },
                TtyPathContext::MetadataProbe,
            )
        }
        libc::SYS_statx => {
            let dirfd = args[0] as i32;
            let flags = args[2] as libc::c_int;
            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                dirfd,
                args[1],
                allow_empty,
                allow_empty,
                false,
                AccessKind::ReadOrStat {
                    follow_symlinks: follow,
                },
                TtyPathContext::MetadataProbe,
            )
        }
        libc::SYS_faccessat => dispatch_at_path_maybe_empty(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            args[0] as i32,
            args[1],
            false,
            false,
            false,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
        ),
        libc::SYS_faccessat2 => {
            let flags = args[3] as libc::c_int;
            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                args[1],
                false,
                false,
                false,
                AccessKind::ReadOrStat {
                    follow_symlinks: follow,
                },
                TtyPathContext::MetadataProbe,
            )
        }
        libc::SYS_readlinkat => dispatch_at_path_maybe_empty(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            args[0] as i32,
            args[1],
            false,
            true,
            false,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
        ),
        libc::SYS_chdir => {
            let reply = dispatch_single_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[0],
                false,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::Other,
                false,
            );
            let disable = read_tracee_thread_count(tid) != Some(1);
            sup_cache.invalidate_all_cwds(disable);
            reply
        }
        libc::SYS_fchdir => {
            dispatch_fd_only(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
            );
            let disable = read_tracee_thread_count(tid) != Some(1);
            sup_cache.invalidate_all_cwds(disable);
            SyscallReply::Continue
        }
        libc::SYS_getdents64 => {
            dispatch_fd_only(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                AccessKind::DirListing,
            );
            SyscallReply::Continue
        }

        // Single-path & fd mutations
        libc::SYS_unlinkat | libc::SYS_mkdirat | libc::SYS_mknodat => dispatch_at_path_maybe_empty(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            args[0] as i32,
            args[1],
            false,
            false,
            false,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
        ),
        libc::SYS_symlinkat => {
            let reply = dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[1] as i32,
                args[2],
                false,
                false,
                false,
                AccessKind::Mutation {
                    follow_symlinks: false,
                },
                TtyPathContext::Other,
            );
            state.with_lock(|s| s.mark_scratch_may_contain_symlinks());
            reply
        }
        libc::SYS_fchmod
        | libc::SYS_fchown
        | libc::SYS_ftruncate
        | libc::SYS_fsetxattr
        | libc::SYS_fremovexattr => {
            dispatch_fd_only(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                AccessKind::Mutation {
                    follow_symlinks: false,
                },
            );
            SyscallReply::Continue
        }
        libc::SYS_fchmodat => dispatch_at_path_maybe_empty(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            args[0] as i32,
            args[1],
            false,
            false,
            false,
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            TtyPathContext::Other,
        ),
        nr if nr == SYS_FCHMODAT2_NR => {
            let flags = args[3] as libc::c_int;
            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                args[1],
                false,
                allow_empty,
                false,
                AccessKind::Mutation {
                    follow_symlinks: follow,
                },
                TtyPathContext::Other,
            )
        }
        libc::SYS_fchownat => {
            let flags = args[4] as libc::c_int;
            let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            dispatch_at_path_maybe_empty(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                args[1],
                false,
                allow_empty,
                false,
                AccessKind::Mutation {
                    follow_symlinks: follow,
                },
                TtyPathContext::Other,
            )
        }
        libc::SYS_utimensat => {
            let dirfd = args[0] as i32;
            let flags = args[3] as libc::c_int;
            if args[1] == 0 {
                dispatch_fd_only(
                    listener_fd,
                    notif.id,
                    tid,
                    state,
                    sup_cache,
                    dirfd,
                    AccessKind::Mutation {
                        follow_symlinks: false,
                    },
                );
                SyscallReply::Continue
            } else {
                let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
                dispatch_at_path_maybe_empty(
                    listener_fd,
                    notif.id,
                    tid,
                    state,
                    sup_cache,
                    dirfd,
                    args[1],
                    false,
                    false,
                    false,
                    AccessKind::Mutation {
                        follow_symlinks: follow,
                    },
                    TtyPathContext::Other,
                )
            }
        }
        libc::SYS_truncate | libc::SYS_setxattr | libc::SYS_removexattr => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            TtyPathContext::Other,
            false,
        ),
        libc::SYS_lsetxattr | libc::SYS_lremovexattr => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        ),

        // Dual-path mutations
        libc::SYS_linkat => {
            let olddirfd = args[0] as i32;
            let old_ptr = args[1];
            let newdirfd = args[2] as i32;
            let new_ptr = args[3];
            let flags = args[4] as libc::c_int;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            let old_follow = (flags & libc::AT_SYMLINK_FOLLOW) != 0;

            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
            let old_resolved = if old_ptr == 0 {
                Ok((ResolvedTraceePath::NullEfaultNoOp, false))
            } else {
                let old_bytes = read_tracee_cstr(tid, old_ptr, MAX_TRACEE_PATH_BYTES);
                old_bytes
                    .ok_or_else(|| format!("failed reading oldpath in linkat at 0x{old_ptr:x}"))
                    .and_then(|bytes| {
                        if bytes.is_empty() && allow_empty {
                            match read_tracee_dirfd(tid, olddirfd) {
                                Some(FdTargetKind::NonFilesystemPseudo) => {
                                    Ok((ResolvedTraceePath::NonFilesystemPseudo, false))
                                }
                                Some(FdTargetKind::FilesystemPath(p)) => Ok((
                                    ResolvedTraceePath::Path {
                                        base_dir: PathBuf::from("/"),
                                        raw_path: p,
                                    },
                                    false,
                                )),
                                None => Err(format!(
                                    "failed reading /proc/{tid}/fd/{olddirfd} in linkat AT_EMPTY_PATH"
                                )),
                            }
                        } else {
                            let base_dir = if bytes.starts_with(b"/") {
                                PathBuf::from("/")
                            } else {
                                match read_tracee_dirfd(tid, olddirfd) {
                                    Some(FdTargetKind::NonFilesystemPseudo) => {
                                        return Ok((
                                            ResolvedTraceePath::NonFilesystemPseudo,
                                            old_follow,
                                        ));
                                    }
                                    Some(FdTargetKind::FilesystemPath(p)) => p,
                                    None => {
                                        return Err(format!(
                                            "failed reading /proc/{tid}/fd/{olddirfd}"
                                        ));
                                    }
                                }
                            };
                            Ok((
                                ResolvedTraceePath::Path {
                                    base_dir,
                                    raw_path: PathBuf::from(OsStr::from_bytes(&bytes)),
                                },
                                old_follow,
                            ))
                        }
                    })
            };
            let new_res = read_tracee_path_with_base(
                tid,
                PathBaseKind::At {
                    dirfd: newdirfd,
                    allow_empty_path: false,
                    restricted_resolve: false,
                },
                new_ptr,
                false,
            );

            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);

            let (old_base, old_raw, effective_old_follow) = match old_resolved {
                Ok((ResolvedTraceePath::NullEfaultNoOp, _)) => return SyscallReply::Continue,
                Ok((ResolvedTraceePath::Path { base_dir, raw_path }, follow)) => {
                    (base_dir, raw_path, follow)
                }
                Ok((ResolvedTraceePath::NonFilesystemPseudo, _)) => {
                    state.disqualify(DisqualificationReason::SideEffectOutsideOutDir(
                        "linkat on non-filesystem fd".to_string(),
                    ));
                    return SyscallReply::Continue;
                }
                Err(msg) => {
                    state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg));
                    return SyscallReply::Continue;
                }
            };
            let (new_base, new_raw) = match new_res {
                Ok(ResolvedTraceePath::NullEfaultNoOp) => return SyscallReply::Continue,
                Ok(ResolvedTraceePath::Path { base_dir, raw_path }) => (base_dir, raw_path),
                Ok(ResolvedTraceePath::NonFilesystemPseudo) => {
                    state.disqualify(DisqualificationReason::SideEffectOutsideOutDir(
                        "linkat target on non-filesystem fd".to_string(),
                    ));
                    return SyscallReply::Continue;
                }
                Err(msg) => {
                    state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg));
                    return SyscallReply::Continue;
                }
            };
            state.with_lock(|s| {
                s.observe_dual_path_mutation(
                    tgid,
                    tid,
                    &old_base,
                    &old_raw,
                    effective_old_follow,
                    &new_base,
                    &new_raw,
                    false,
                );
            });
            SyscallReply::Continue
        }
        nr if nr == SYS_RENAMEAT_NR || nr == libc::SYS_renameat2 => {
            dispatch_dual_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::At {
                    dirfd: args[0] as i32,
                    allow_empty_path: false,
                    restricted_resolve: false,
                },
                args[1],
                false,
                PathBaseKind::At {
                    dirfd: args[2] as i32,
                    allow_empty_path: false,
                    restricted_resolve: false,
                },
                args[3],
                true,
            );
            SyscallReply::Continue
        }

        // Exec
        libc::SYS_execve => {
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, true);
            let path_res = read_tracee_path_with_base(tid, PathBaseKind::Cwd, args[0], false);
            let tracee_cwd = read_tracee_cwd(tid);
            let child_path_env = read_tracee_path_env(tid, args[2]);

            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            sup_cache.invalidate_tid_cwd(tid);
            match path_res {
                Ok(ResolvedTraceePath::NullEfaultNoOp) => {}
                Ok(ResolvedTraceePath::Path { base_dir, raw_path }) => {
                    state.with_lock(|s| {
                        s.observe_exec(
                            tgid,
                            tid,
                            &base_dir,
                            &raw_path,
                            tracee_cwd.as_deref(),
                            child_path_env.as_deref(),
                        );
                    });
                }
                Ok(ResolvedTraceePath::NonFilesystemPseudo) => {
                    state.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(
                        "execve on non-filesystem fd".to_string(),
                    ));
                }
                Err(msg) => state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg)),
            }
            SyscallReply::Continue
        }
        libc::SYS_execveat => {
            let dirfd = args[0] as i32;
            let flags = args[4] as libc::c_int;
            let allow_empty = (flags & libc::AT_EMPTY_PATH) != 0;
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, true);
            let path_res = read_tracee_path_with_base(
                tid,
                PathBaseKind::At {
                    dirfd,
                    allow_empty_path: allow_empty,
                    restricted_resolve: false,
                },
                args[1],
                false,
            );
            let tracee_cwd = read_tracee_cwd(tid);
            let child_path_env = read_tracee_path_env(tid, args[3]);

            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            sup_cache.invalidate_tid_cwd(tid);
            match path_res {
                Ok(ResolvedTraceePath::NullEfaultNoOp) => {}
                Ok(ResolvedTraceePath::Path { base_dir, raw_path }) => {
                    state.with_lock(|s| {
                        s.observe_exec(
                            tgid,
                            tid,
                            &base_dir,
                            &raw_path,
                            tracee_cwd.as_deref(),
                            child_path_env.as_deref(),
                        );
                    });
                }
                Ok(ResolvedTraceePath::NonFilesystemPseudo) => {
                    state.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(
                        "execveat on non-filesystem fd".to_string(),
                    ));
                }
                Err(msg) => state.disqualify(DisqualificationReason::TraceeMemoryReadFailed(msg)),
            }
            SyscallReply::Continue
        }
        libc::SYS_exit_group => {
            let (tgid, pending_tgid) = sup_cache.lookup_tgid(tid, false);
            let exit_code = args[0] as i32;
            if !validate_notif_or_discard(listener_fd, notif.id, state) {
                return SyscallReply::Continue;
            }
            sup_cache.commit_tgid(pending_tgid);
            state.with_lock(|s| s.observe_process_exit(tgid, exit_code));
            SyscallReply::Continue
        }

        // x86_64 legacy syscalls
        #[cfg(target_arch = "x86_64")]
        libc::SYS_open => {
            let flags = args[1] as libc::c_int;
            let (kind, tty_ctx) = open_flags_to_access(flags, false);
            dispatch_single_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[0],
                false,
                kind,
                tty_ctx,
                false,
            )
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_creat => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            TtyPathContext::OpenWriteOrCreate,
            false,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_stat | libc::SYS_access => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_lstat => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::MetadataProbe,
            false,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_readlink => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_getdents => {
            dispatch_fd_only(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                args[0] as i32,
                AccessKind::DirListing,
            );
            SyscallReply::Continue
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink
        | libc::SYS_mkdir
        | libc::SYS_rmdir
        | libc::SYS_mknod
        | libc::SYS_lchown => dispatch_single_path(
            listener_fd,
            notif.id,
            tid,
            state,
            sup_cache,
            PathBaseKind::Cwd,
            args[0],
            false,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        ),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_symlink => {
            let reply = dispatch_single_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[1],
                false,
                AccessKind::Mutation {
                    follow_symlinks: false,
                },
                TtyPathContext::Other,
                false,
            );
            state.with_lock(|s| s.mark_scratch_may_contain_symlinks());
            reply
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_chmod | libc::SYS_chown | libc::SYS_utime | libc::SYS_utimes => {
            dispatch_single_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[0],
                false,
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::Other,
                false,
            )
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_futimesat => {
            let dirfd = args[0] as i32;
            if args[1] == 0 {
                dispatch_fd_only(
                    listener_fd,
                    notif.id,
                    tid,
                    state,
                    sup_cache,
                    dirfd,
                    AccessKind::Mutation {
                        follow_symlinks: false,
                    },
                );
                SyscallReply::Continue
            } else {
                dispatch_at_path_maybe_empty(
                    listener_fd,
                    notif.id,
                    tid,
                    state,
                    sup_cache,
                    dirfd,
                    args[1],
                    false,
                    false,
                    false,
                    AccessKind::Mutation {
                        follow_symlinks: true,
                    },
                    TtyPathContext::Other,
                )
            }
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_link => {
            dispatch_dual_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[0],
                false,
                PathBaseKind::Cwd,
                args[1],
                false,
            );
            SyscallReply::Continue
        }
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename => {
            dispatch_dual_path(
                listener_fd,
                notif.id,
                tid,
                state,
                sup_cache,
                PathBaseKind::Cwd,
                args[0],
                false,
                PathBaseKind::Cwd,
                args[1],
                true,
            );
            SyscallReply::Continue
        }

        _ => {
            state.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(format!(
                "unexpected trapped syscall nr {nr_i32}"
            )));
            SyscallReply::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn test_config(base: &Path) -> ObserverConfig {
        let manifest_dir = base.join("manifest");
        let out_dir = base.join("out");
        let private_tmp_parent = base.join("tmp");
        fs::create_dir_all(&manifest_dir).expect("create manifest");
        fs::create_dir_all(&out_dir).expect("create out");
        ObserverConfig {
            manifest_dir,
            out_dir,
            private_tmp_parent,
            real_binary_path: PathBuf::from("/bin/sh"),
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

    #[test]
    fn startup_self_probe_succeeds_on_supported_linux() {
        assert_eq!(probe_observer_support(), ObserverSupportStatus::Supported);
    }

    #[test]
    fn run_observed_simple_child_captures_stdout_stderr_and_cleans_private_tmp() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = test_config(tmp.path());
        let cmd = ObservedCommand {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                OsString::from("-c"),
                OsString::from(
                    "printf 'out:%s:%s' \"$SHARDC_IN_BUILD_SCRIPT_OBSERVER\" \"$TMPDIR\"; \
                     printf 'err:ok' >&2; \
                     test -d \"$TMPDIR\" && touch \"$TMPDIR/probe_file\"",
                ),
            ],
            current_dir: cfg.manifest_dir.clone(),
            env: vec![(OsString::from("TMPDIR"), OsString::from("/should_not_use"))],
        };

        let run = run_observed(&cfg, &cmd).expect("run_observed");
        assert_eq!(run.exit_code, 0);
        assert!(!run.private_tmp_dir.exists(), "private_tmp_dir must be cleaned up");
        assert!(run.private_tmp_dir.starts_with(&cfg.private_tmp_parent));

        let expected_stdout = format!("out:1:{}", run.private_tmp_dir.display());
        assert_eq!(String::from_utf8_lossy(&run.stdout), expected_stdout);
        assert_eq!(run.stderr, b"err:ok");
        assert!(run.stats.notifications_handled > 0);
    }

    #[test]
    fn run_observed_large_stdout_does_not_deadlock_pipe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = test_config(tmp.path());
        let script = concat!(
            "s='0123456789abcdef'; ",
            "s=\"$s$s$s$s$s$s$s$s\"; ",
            "s=\"$s$s$s$s$s$s$s$s\"; ",
            "s=\"$s$s$s$s\"; ",
            "i=0; ",
            "while [ \"$i\" -lt 70 ]; do ",
            "printf '%s\\n' \"$s\"; ",
            "printf '%s\\n' \"$s\" >&2; ",
            "i=$((i + 1)); ",
            "done"
        );
        let cmd = ObservedCommand {
            program: PathBuf::from("/bin/sh"),
            args: vec![OsString::from("-c"), OsString::from(script)],
            current_dir: cfg.manifest_dir.clone(),
            env: Vec::new(),
        };

        let run = run_observed(&cfg, &cmd).expect("run_observed large pipe");
        assert_eq!(run.exit_code, 0);
        assert!(!run.private_tmp_dir.exists());
        assert_eq!(run.stdout.len(), 70 * 4097);
        assert_eq!(run.stderr.len(), 70 * 4097);
    }

    #[test]
    fn rewrite_makeflags_value_handles_fifo_pipe_and_passthrough() {
        let fifo_path = PathBuf::from("/tmp/private-run/.shardc-jobserver-fifo");
        let repl = JobserverReplacement {
            fifo_path: Some(fifo_path.clone()),
            pipe_fds: Some((11, 12)),
        };

        assert_eq!(
            rewrite_makeflags_value("-j --jobserver-auth=fifo:/tmp/ext -s", &repl),
            Some(format!("-j --jobserver-auth=fifo:{} -s", fifo_path.display()))
        );
        assert_eq!(
            rewrite_makeflags_value(
                "-j --jobserver-fds=7,8 --jobserver-auth=7,8 V=1",
                &repl
            ),
            Some("-j --jobserver-fds=11,12 --jobserver-auth=11,12 V=1".to_string())
        );
        assert_eq!(
            rewrite_makeflags_value("-j --jobserver-auth=-2,-2 -s", &repl),
            None
        );
        assert_eq!(rewrite_makeflags_value("-j4 -s", &repl), None);

        // Whitespace in private_tmp_dir skips FIFO creation while preserving non-whitespace pipe setup.
        let tmp = tempfile::tempdir().expect("tempdir");
        let space_dir = tmp.path().join("dir with space");
        fs::create_dir_all(&space_dir).expect("create space_dir");
        let env_fifo_only = vec![(
            OsString::from("CARGO_MAKEFLAGS"),
            OsString::from("-j --jobserver-auth=fifo:/tmp/outer-fifo"),
        )];
        assert!(
            setup_private_jobserver(&space_dir, &env_fifo_only, Some(4))
                .expect("setup_private_jobserver")
                .is_none()
        );
        assert!(!space_dir.join(PRIVATE_JOBSERVER_FIFO_NAME).exists());
    }

    #[test]
    fn supervisor_cache_validated_commit_refresh_and_cap() {
        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        let pid = std::process::id();

        let cache = SharedSupervisorCache::new();

        let (tgid, pending) = cache.lookup_tgid(cur_tid, false);
        assert_eq!(tgid, pid);
        assert_eq!(pending, Some((cur_tid, pid)));
        assert!(
            cache.inner.lock().unwrap().tid_to_tgid.is_empty(),
            "lookup_tgid must not insert before commit_tgid"
        );

        cache.commit_tgid(pending);
        assert_eq!(
            cache.inner.lock().unwrap().tid_to_tgid.get(&cur_tid),
            Some(&pid)
        );

        let (tgid_hit, pending_hit) = cache.lookup_tgid(cur_tid, false);
        assert_eq!(tgid_hit, pid);
        assert_eq!(pending_hit, None);

        let (tgid_refresh, pending_refresh) = cache.lookup_tgid(cur_tid, true);
        assert_eq!(tgid_refresh, pid);
        assert_eq!(pending_refresh, Some((cur_tid, pid)));

        let cap_cache = SharedSupervisorCache::new();
        for i in 0..MAX_TID_TGID_CACHE_ENTRIES as u32 {
            cap_cache.commit_tgid(Some((1_000_000 + i, 2_000_000 + i)));
        }
        assert_eq!(
            cap_cache.inner.lock().unwrap().tid_to_tgid.len(),
            MAX_TID_TGID_CACHE_ENTRIES
        );

        // Updating an already-cached key at capacity does not trigger a clear.
        cap_cache.commit_tgid(Some((1_000_000, 9_999_999)));
        assert_eq!(
            cap_cache.inner.lock().unwrap().tid_to_tgid.len(),
            MAX_TID_TGID_CACHE_ENTRIES
        );

        // Inserting a new key at capacity clears the map before inserting.
        cap_cache.commit_tgid(Some((3_000_000, 42)));
        let cap_guard = cap_cache.inner.lock().unwrap();
        assert_eq!(cap_guard.tid_to_tgid.len(), 1);
        assert_eq!(cap_guard.tid_to_tgid.get(&3_000_000), Some(&42));
    }

    #[test]
    fn notif_dispatch_queue_drains_all_batches_across_workers_before_close() {
        let queue = Arc::new(NotifDispatchQueue::new());
        let seen = Arc::new(Mutex::new(Vec::<u64>::new()));

        let make_notif = |id: u64| -> libc::seccomp_notif {
            // SAFETY: `libc::seccomp_notif` is a plain C struct whose all-zeros pattern is valid.
            let mut notif: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            notif.id = id;
            notif
        };

        let mut workers = Vec::with_capacity(4);
        for _ in 0..4 {
            let q = Arc::clone(&queue);
            let out = Arc::clone(&seen);
            workers.push(thread::spawn(move || {
                while let Some(notif) = q.pop() {
                    out.lock().unwrap().push(notif.id);
                }
            }));
        }

        let mut expected = Vec::new();
        let mut next_id = 1u64;
        let batch_sizes = [1usize, 5, 1, 17, 64, 3, 1, 32];
        for size in batch_sizes {
            let mut batch = Vec::with_capacity(size);
            for _ in 0..size {
                expected.push(next_id);
                batch.push(make_notif(next_id));
                next_id += 1;
            }
            queue.push_batch(&mut batch);
            assert!(batch.is_empty(), "push_batch must drain caller Vec");
        }

        queue.close();
        for handle in workers {
            handle.join().expect("worker thread panicked");
        }

        let mut actual = seen.lock().unwrap().clone();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn read_tracee_path_env_chunked_finds_path_across_chunk_boundary() {
        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;

        // (a) NULL envp_ptr returns None.
        assert_eq!(read_tracee_path_env(cur_tid, 0), None);

        // (b) Short NULL-terminated envp (< 64 entries).
        let short_strings = vec![
            CString::new("A=1").expect("CString"),
            CString::new("PATH=/short").expect("CString"),
        ];
        let mut short_ptrs: Vec<u64> = short_strings.iter().map(|s| s.as_ptr() as u64).collect();
        short_ptrs.push(0);
        assert_eq!(
            read_tracee_path_env(cur_tid, short_ptrs.as_ptr() as u64),
            Some("/short".to_string())
        );

        // (c) >70 entries with "PATH=/custom/bin" at index 68 (past the first 64-entry chunk).
        let long_with_path: Vec<CString> = (0..75)
            .map(|i| {
                if i == 68 {
                    CString::new("PATH=/custom/bin").expect("CString")
                } else {
                    CString::new(format!("VAR_{i}=val_{i}")).expect("CString")
                }
            })
            .collect();
        let mut long_with_path_ptrs: Vec<u64> =
            long_with_path.iter().map(|s| s.as_ptr() as u64).collect();
        long_with_path_ptrs.push(0);
        assert_eq!(
            read_tracee_path_env(cur_tid, long_with_path_ptrs.as_ptr() as u64),
            Some("/custom/bin".to_string())
        );

        // (d) >70 entries without "PATH=" returns None.
        let long_no_path: Vec<CString> = (0..75)
            .map(|i| CString::new(format!("OTHER_{i}=val_{i}")).expect("CString"))
            .collect();
        let mut long_no_path_ptrs: Vec<u64> =
            long_no_path.iter().map(|s| s.as_ptr() as u64).collect();
        long_no_path_ptrs.push(0);
        assert_eq!(
            read_tracee_path_env(cur_tid, long_no_path_ptrs.as_ptr() as u64),
            None
        );
    }

    #[test]
    fn process_vm_readv_reads_self_cstr_and_bytes_with_page_boundaries_and_errors() {
        struct MmapRegion {
            ptr: *mut libc::c_void,
            len: usize,
        }

        impl MmapRegion {
            fn new_rw(len: usize) -> Self {
                // SAFETY: anonymous private mapping with a positive page-multiple length.
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(
                    ptr,
                    libc::MAP_FAILED,
                    "mmap failed: {}",
                    io::Error::last_os_error()
                );
                Self { ptr, len }
            }

            fn as_ptr(&self) -> *mut u8 {
                self.ptr.cast::<u8>()
            }
        }

        impl Drop for MmapRegion {
            fn drop(&mut self) {
                // SAFETY: `self.ptr` and `self.len` come from a successful `mmap`.
                unsafe {
                    libc::munmap(self.ptr, self.len);
                }
            }
        }

        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        let page_size = system_page_size();

        // 1. Two contiguous readable pages: NUL-terminated string and raw bytes crossing boundary.
        let region1 = MmapRegion::new_rw(page_size * 2);
        let cstr_bytes = b"hello_across_page\0";
        // SAFETY: `page_size - 8 + cstr_bytes.len() <= 2 * page_size`.
        unsafe {
            let cstr_start = region1.as_ptr().add(page_size - 8);
            std::ptr::copy_nonoverlapping(cstr_bytes.as_ptr(), cstr_start, cstr_bytes.len());
            assert_eq!(
                read_tracee_cstr(cur_tid, cstr_start as u64, 64),
                Some(b"hello_across_page".to_vec())
            );

            let raw_start = region1.as_ptr().add(page_size - 32);
            let raw_pattern: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(3).wrapping_add(1)).collect();
            std::ptr::copy_nonoverlapping(raw_pattern.as_ptr(), raw_start, raw_pattern.len());
            assert_eq!(
                read_tracee_bytes(cur_tid, raw_start as u64, raw_pattern.len()),
                Some(raw_pattern)
            );
        }

        // 2. Two pages with page 2 protected as PROT_NONE (guard page).
        let region2 = MmapRegion::new_rw(page_size * 2);
        // SAFETY: `region2` is `2 * page_size` bytes long; protecting the second page is valid.
        let mprotect_rc = unsafe {
            libc::mprotect(
                region2.as_ptr().add(page_size).cast::<libc::c_void>(),
                page_size,
                libc::PROT_NONE,
            )
        };
        assert_eq!(
            mprotect_rc,
            0,
            "mprotect failed: {}",
            io::Error::last_os_error()
        );

        // Short NUL-terminated string within 16 bytes of the guard page: an un-clamped
        // 256-byte read would fault on page 2, whereas page clamping reads cleanly.
        // SAFETY: `edge_start`..`edge_start + 5` lies within page 1 (`RW`).
        unsafe {
            let edge_bytes = b"edge\0";
            let edge_start = region2.as_ptr().add(page_size - 10);
            std::ptr::copy_nonoverlapping(edge_bytes.as_ptr(), edge_start, edge_bytes.len());
            assert_eq!(
                read_tracee_cstr(cur_tid, edge_start as u64, 256),
                Some(b"edge".to_vec())
            );

            // Unterminated bytes running right up to the PROT_NONE guard page.
            let unterm_start = region2.as_ptr().add(page_size - 12);
            std::ptr::write_bytes(unterm_start, b'A', 12);
            assert_eq!(read_tracee_cstr(cur_tid, unterm_start as u64, 256), None);

            // String longer than `max_len`.
            let long_bytes = b"toolong\0";
            let long_start = region2.as_ptr();
            std::ptr::copy_nonoverlapping(long_bytes.as_ptr(), long_start, long_bytes.len());
            assert_eq!(read_tracee_cstr(cur_tid, long_start as u64, 4), None);

            // `read_tracee_bytes` spanning into the PROT_NONE guard page.
            let span_start = region2.as_ptr().add(page_size - 8);
            assert_eq!(read_tracee_bytes(cur_tid, span_start as u64, 16), None);

            // Zero-length read on valid non-null pointer vs null pointer.
            assert_eq!(read_tracee_bytes(cur_tid, long_start as u64, 0), Some(Vec::new()));
            assert_eq!(read_tracee_bytes(cur_tid, 0, 0), None);
        }

        // Error / boundary pointers.
        assert_eq!(read_tracee_cstr(cur_tid, 0, 16), None);
        assert_eq!(read_tracee_cstr(cur_tid, u64::MAX, 16), None);
        assert_eq!(read_tracee_bytes(cur_tid, 0, 16), None);
        assert_eq!(read_tracee_bytes(cur_tid, u64::MAX, 16), None);
    }

    #[test]
    fn read_tracee_path_env_batched_vm_readv_matches_proc_mem_and_page_boundaries() {
        struct MmapGuard {
            ptr: *mut libc::c_void,
            len: usize,
        }

        impl MmapGuard {
            fn new_rw(len: usize) -> Self {
                // SAFETY: anonymous private mapping with a positive page-multiple length.
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                assert_ne!(
                    ptr,
                    libc::MAP_FAILED,
                    "mmap failed: {}",
                    io::Error::last_os_error()
                );
                Self { ptr, len }
            }

            fn as_ptr(&self) -> *mut u8 {
                self.ptr.cast::<u8>()
            }
        }

        impl Drop for MmapGuard {
            fn drop(&mut self) {
                // SAFETY: `self.ptr` and `self.len` come from a successful `mmap`.
                unsafe {
                    libc::munmap(self.ptr, self.len);
                }
            }
        }

        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;

        // 1. 75 entries spanning 2 chunks, including short entries and PATH= in chunk 2.
        let mut multi_strings = Vec::with_capacity(ENVP_PTR_CHUNK_ENTRIES + 11);
        for i in 0..(ENVP_PTR_CHUNK_ENTRIES + 11) {
            let s = if i == 0 {
                "A=1".to_string()
            } else if i == 1 {
                "PAT=x".to_string()
            } else if i == ENVP_PTR_CHUNK_ENTRIES + 5 {
                "PATH=/custom/bin:/usr/bin".to_string()
            } else {
                format!("VAR_{i}=value_{i}")
            };
            multi_strings.push(CString::new(s).expect("CString"));
        }
        let mut multi_ptrs: Vec<u64> = multi_strings.iter().map(|s| s.as_ptr() as u64).collect();
        multi_ptrs.push(0);
        assert_eq!(
            read_tracee_path_env(cur_tid, multi_ptrs.as_ptr() as u64),
            Some("/custom/bin:/usr/bin".to_string())
        );
        assert_eq!(
            read_tracee_path_env_proc_mem(cur_tid, multi_ptrs.as_ptr() as u64),
            Some("/custom/bin:/usr/bin".to_string())
        );

        // 2. envp without PATH= returns None.
        let no_path_strings: Vec<CString> = (0..(ENVP_PTR_CHUNK_ENTRIES + 11))
            .map(|i| CString::new(format!("OTHER_{i}=value_{i}")).expect("CString"))
            .collect();
        let mut no_path_ptrs: Vec<u64> =
            no_path_strings.iter().map(|s| s.as_ptr() as u64).collect();
        no_path_ptrs.push(0);
        assert_eq!(
            read_tracee_path_env(cur_tid, no_path_ptrs.as_ptr() as u64),
            None
        );
        assert_eq!(
            read_tracee_path_env_proc_mem(cur_tid, no_path_ptrs.as_ptr() as u64),
            None
        );

        // 3. Page-boundary tests with a 2-page mmap region.
        let page_size = system_page_size();
        let region = MmapGuard::new_rw(page_size * 2);

        // (a) Guard-page short entry before PATH= in the same chunk.
        // SAFETY: `region` has length `2 * page_size`.
        let mprotect_none_rc = unsafe {
            libc::mprotect(
                region.as_ptr().add(page_size).cast::<libc::c_void>(),
                page_size,
                libc::PROT_NONE,
            )
        };
        assert_eq!(
            mprotect_none_rc,
            0,
            "mprotect PROT_NONE failed: {}",
            io::Error::last_os_error()
        );
        let short_entry = b"A=1\0";
        // SAFETY: `page_size - 4 .. page_size` is inside page 1 (RW).
        let short_ptr = unsafe {
            let p = region.as_ptr().add(page_size - 4);
            std::ptr::copy_nonoverlapping(short_entry.as_ptr(), p, short_entry.len());
            p as u64
        };
        let after_short = CString::new("PATH=/after-short").expect("CString");
        let guard_chunk_ptrs = [short_ptr, after_short.as_ptr() as u64, 0];
        assert_eq!(
            read_tracee_path_env(cur_tid, guard_chunk_ptrs.as_ptr() as u64),
            Some("/after-short".to_string())
        );

        // (b) Page-straddling PATH= across two mapped pages.
        // SAFETY: `region` has length `2 * page_size`.
        let mprotect_rw_rc = unsafe {
            libc::mprotect(
                region.as_ptr().add(page_size).cast::<libc::c_void>(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        assert_eq!(
            mprotect_rw_rc,
            0,
            "mprotect PROT_READ|PROT_WRITE failed: {}",
            io::Error::last_os_error()
        );
        let straddle_entry = b"PATH=/across\0";
        // SAFETY: `page_size - 2 .. page_size - 2 + 13` lies inside the 2-page RW mapping.
        let straddle_ptr = unsafe {
            let p = region.as_ptr().add(page_size - 2);
            std::ptr::copy_nonoverlapping(straddle_entry.as_ptr(), p, straddle_entry.len());
            p as u64
        };
        let other_entry = CString::new("FOO=bar").expect("CString");
        let straddle_ptrs = [other_entry.as_ptr() as u64, straddle_ptr, 0];
        assert_eq!(
            read_tracee_path_env(cur_tid, straddle_ptrs.as_ptr() as u64),
            Some("/across".to_string())
        );
    }

    #[test]
    fn supervisor_cwd_cache_hit_miss_epoch_invalidation_disable_and_cap() {
        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        let expected_cwd = read_tracee_cwd(cur_tid).expect("read_tracee_cwd");

        let cache = SharedSupervisorCache::new();

        // 1. Miss returns cwd + pending without inserting before commit_cwd.
        let (cwd1, pending1) = cache.lookup_cwd(cur_tid);
        assert_eq!(cwd1.as_deref(), Some(&expected_cwd));
        assert!(pending1.is_some());
        assert!(
            cache.inner.lock().unwrap().tid_to_cwd.is_empty(),
            "lookup_cwd must not insert before commit_cwd"
        );

        // 2. commit_cwd caches it; second lookup hits with pending == None.
        cache.commit_cwd(pending1);
        assert_eq!(
            cache
                .inner
                .lock()
                .unwrap()
                .tid_to_cwd
                .get(&cur_tid)
                .map(|a| a.as_ref()),
            Some(&expected_cwd)
        );
        let (cwd2, pending2) = cache.lookup_cwd(cur_tid);
        assert_eq!(cwd2.as_deref(), Some(&expected_cwd));
        assert!(pending2.is_none());

        // 3. Stale commit test: epoch bump invalidates pending commit.
        cache.invalidate_all_cwds(false);
        assert!(cache.inner.lock().unwrap().tid_to_cwd.is_empty());
        let (cwd3, stale_pending) = cache.lookup_cwd(cur_tid);
        assert_eq!(cwd3.as_deref(), Some(&expected_cwd));
        assert!(stale_pending.is_some());
        cache.invalidate_all_cwds(false);
        cache.commit_cwd(stale_pending);
        assert!(
            cache.inner.lock().unwrap().tid_to_cwd.is_empty(),
            "stale epoch commit must be ignored"
        );

        // 4. Permanent disable test.
        cache.invalidate_all_cwds(true);
        assert!(cache.inner.lock().unwrap().cwd_cache_disabled);
        let (cwd4, pending4) = cache.lookup_cwd(cur_tid);
        assert_eq!(cwd4.as_deref(), Some(&expected_cwd));
        assert!(pending4.is_none());
        let disabled_epoch = cache.inner.lock().unwrap().cwd_epoch;
        cache.commit_cwd(Some((
            cur_tid,
            Arc::new(PathBuf::from("/tmp")),
            disabled_epoch,
        )));
        assert!(cache.inner.lock().unwrap().tid_to_cwd.is_empty());

        // 5. invalidate_tid_cwd removes only that tid.
        let tid_cache = SharedSupervisorCache::new();
        let other_tid = cur_tid.wrapping_add(1);
        tid_cache.commit_cwd(Some((cur_tid, Arc::new(expected_cwd.clone()), 0)));
        tid_cache.commit_cwd(Some((other_tid, Arc::new(PathBuf::from("/tmp")), 0)));
        tid_cache.invalidate_tid_cwd(cur_tid);
        {
            let guard = tid_cache.inner.lock().unwrap();
            assert!(!guard.tid_to_cwd.contains_key(&cur_tid));
            assert_eq!(
                guard.tid_to_cwd.get(&other_tid).map(|a| a.as_path()),
                Some(Path::new("/tmp"))
            );
        }

        // 6. Capacity eviction at MAX_TID_CWD_CACHE_ENTRIES.
        let cap_cache = SharedSupervisorCache::new();
        for i in 0..MAX_TID_CWD_CACHE_ENTRIES as u32 {
            cap_cache.commit_cwd(Some((1_000_000 + i, Arc::new(PathBuf::from("/tmp")), 0)));
        }
        assert_eq!(
            cap_cache.inner.lock().unwrap().tid_to_cwd.len(),
            MAX_TID_CWD_CACHE_ENTRIES
        );

        // Updating an already-cached key at capacity does not trigger a clear.
        cap_cache.commit_cwd(Some((1_000_000, Arc::new(PathBuf::from("/var")), 0)));
        assert_eq!(
            cap_cache.inner.lock().unwrap().tid_to_cwd.len(),
            MAX_TID_CWD_CACHE_ENTRIES
        );

        // Inserting a new key at capacity clears the map before inserting.
        cap_cache.commit_cwd(Some((3_000_000, Arc::new(PathBuf::from("/etc")), 0)));
        let cap_guard = cap_cache.inner.lock().unwrap();
        assert_eq!(cap_guard.tid_to_cwd.len(), 1);
        assert_eq!(
            cap_guard.tid_to_cwd.get(&3_000_000).map(|a| a.as_path()),
            Some(Path::new("/etc"))
        );
    }

    #[test]
    fn shared_observer_state_tracks_has_rustc_processes_atomic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = test_config(tmp.path());
        let obs_state = ObserverState::new(&cfg, tmp.path().join("priv"));
        let shared = SharedObserverState::new(obs_state);

        assert!(!shared.has_rustc_processes());
        shared.with_lock(|s| s.note_process_is_rustc(123, true));
        assert!(shared.has_rustc_processes());
        shared.with_lock(|s| s.note_process_is_rustc(123, false));
        assert!(!shared.has_rustc_processes());
    }

    #[test]
    fn read_tracee_cstr_buf_stack_and_heap_paths() {
        // SAFETY: SYS_gettid takes no arguments.
        let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        let page_size = system_page_size();

        // 1. Short C-string (< 256 payload bytes) stays on stack.
        let short = CString::new("/usr/lib/libc.so.6").expect("CString");
        let short_res = read_tracee_cstr_buf(cur_tid, short.as_ptr() as u64, MAX_TRACEE_PATH_BYTES)
            .expect("short cstr");
        assert!(matches!(short_res, StackOrHeapBytes::Stack { .. }));
        assert_eq!(short_res.as_slice(), b"/usr/lib/libc.so.6");

        // Boundary: 255 payload bytes + NUL fits in STACK_PATH_BUF_LEN (256).
        let mut max_stack_vec = vec![b's'; STACK_PATH_BUF_LEN - 1];
        max_stack_vec.push(0);
        let max_stack_res = read_tracee_cstr_buf(
            cur_tid,
            max_stack_vec.as_ptr() as u64,
            MAX_TRACEE_PATH_BYTES,
        )
        .expect("255-byte cstr");
        assert!(matches!(max_stack_res, StackOrHeapBytes::Stack { .. }));
        assert_eq!(max_stack_res.as_slice(), &max_stack_vec[..STACK_PATH_BUF_LEN - 1]);

        // 2. Short C-string straddling a 4 KiB page boundary stays on stack.
        let len = page_size * 2;
        // SAFETY: anonymous private mapping with positive page-multiple length.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED, "mmap failed");
        let straddle = b"/tmp/straddle_page_boundary/file\0";
        // SAFETY: `page_size - 10 + straddle.len() <= 2 * page_size`.
        let straddle_res = unsafe {
            let start = ptr.cast::<u8>().add(page_size - 10);
            std::ptr::copy_nonoverlapping(straddle.as_ptr(), start, straddle.len());
            let res = read_tracee_cstr_buf(cur_tid, start as u64, MAX_TRACEE_PATH_BYTES);
            libc::munmap(ptr, len);
            res
        }
        .expect("straddle cstr");
        assert!(matches!(straddle_res, StackOrHeapBytes::Stack { .. }));
        assert_eq!(straddle_res.as_slice(), b"/tmp/straddle_page_boundary/file");

        // 3. Long C-string (>= 256 payload bytes, e.g. 400 bytes) promotes to Heap.
        let long_payload = vec![b'x'; 400];
        let long_cstr = CString::new(long_payload.clone()).expect("CString");
        let long_res =
            read_tracee_cstr_buf(cur_tid, long_cstr.as_ptr() as u64, MAX_TRACEE_PATH_BYTES)
                .expect("long cstr");
        assert!(matches!(long_res, StackOrHeapBytes::Heap(_)));
        assert_eq!(long_res.as_slice(), long_payload.as_slice());
    }
}
