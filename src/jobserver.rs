use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;

const MAX_BUDGET: usize = 4096;
const TOKEN_BUF: [u8; MAX_BUDGET] = [b'+'; MAX_BUDGET];

struct Epoch {
    id: u64,
    fifo_path: PathBuf,
    read_fd: Arc<AsyncFd<OwnedFd>>,
    write_fd: OwnedFd,
    active_children: usize,
}

struct JobserverState {
    current_epoch: Epoch,
    draining_epochs: HashMap<u64, Epoch>,
    total_draining_children: usize,
    next_epoch_id: u64,
}

struct EpochJobserverInner {
    runtime_dir: PathBuf,
    instance_prefix: String,
    budget: usize,
    runtime: tokio::runtime::Handle,
    watch_tx: watch::Sender<u64>,
    state: Mutex<JobserverState>,
}

impl Drop for EpochJobserverInner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            let _ = std::fs::remove_file(&state.current_epoch.fifo_path);
            for (_, epoch) in state.draining_epochs.drain() {
                let _ = std::fs::remove_file(&epoch.fifo_path);
            }
        }
    }
}

#[derive(Clone)]
pub struct EpochJobserver {
    inner: Arc<EpochJobserverInner>,
}

pub struct JobserverLease {
    inner: Arc<EpochJobserverInner>,
    epoch_id: u64,
    fifo_path: PathBuf,
    released: bool,
}

impl JobserverLease {
    pub fn fifo_path(&self) -> &Path {
        &self.fifo_path
    }

    pub fn epoch_id(&self) -> u64 {
        self.epoch_id
    }

    pub fn release_normal(mut self) {
        self.released = true;
        self.inner.release_internal(self.epoch_id, false);
    }

    pub fn release_abnormal(mut self) {
        self.released = true;
        self.inner.release_internal(self.epoch_id, true);
    }
}

impl Drop for JobserverLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.inner.release_internal(self.epoch_id, true);
        }
    }
}

impl EpochJobserver {
    pub fn new(runtime_dir: PathBuf, budget: usize) -> anyhow::Result<Self> {
        let budget = budget.clamp(1, MAX_BUDGET);
        let runtime = tokio::runtime::Handle::current();
        std::fs::create_dir_all(&runtime_dir).with_context(|| {
            format!(
                "failed to create jobserver runtime directory {}",
                runtime_dir.display()
            )
        })?;

        let instance_prefix = format!("jobserver-{}-{}", std::process::id(), uuid::Uuid::new_v4());
        let initial_epoch = create_epoch(&runtime_dir, &instance_prefix, &runtime, 0, budget)?;
        let (watch_tx, _watch_rx) = watch::channel(0u64);

        let inner = Arc::new(EpochJobserverInner {
            runtime_dir,
            instance_prefix,
            budget,
            runtime,
            watch_tx,
            state: Mutex::new(JobserverState {
                current_epoch: initial_epoch,
                draining_epochs: HashMap::new(),
                total_draining_children: 0,
                next_epoch_id: 1,
            }),
        });

        Ok(Self { inner })
    }

    pub async fn acquire(&self) -> anyhow::Result<JobserverLease> {
        let mut gen_rx = self.inner.watch_tx.subscribe();

        loop {
            let (epoch_id, fifo_path, read_fd, blocked_by_draining) = {
                let state = self
                    .inner
                    .state
                    .lock()
                    .expect("jobserver state mutex poisoned");
                gen_rx.borrow_and_update();
                let blocked = state.total_draining_children >= self.inner.budget;
                (
                    state.current_epoch.id,
                    state.current_epoch.fifo_path.clone(),
                    state.current_epoch.read_fd.clone(),
                    blocked,
                )
            };

            if blocked_by_draining {
                let _ = gen_rx.changed().await;
                continue;
            }

            tokio::select! {
                _ = gen_rx.changed() => {
                    continue;
                }
                guard_res = read_fd.readable() => {
                    let mut guard = guard_res?;
                    let mut state = self
                        .inner
                        .state
                        .lock()
                        .expect("jobserver state mutex poisoned");
                    if state.current_epoch.id != epoch_id
                        || state.total_draining_children >= self.inner.budget
                    {
                        drop(state);
                        drop(guard);
                        continue;
                    }
                    match guard.try_io(|inner_fd| read_one_token_nonblocking(inner_fd.as_raw_fd())) {
                        Ok(Ok(())) => {
                            state.current_epoch.active_children += 1;
                            return Ok(JobserverLease {
                                inner: self.inner.clone(),
                                epoch_id,
                                fifo_path,
                                released: false,
                            });
                        }
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_would_block) => {
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Non-blocking token acquisition for low-priority callers (e.g. speculative hedges).
    /// Atomically checks under the state lock that:
    ///   1. `state.total_draining_children < self.inner.budget`
    ///   2. free slots (`budget - active_children - total_draining_children`) > `reserve_slots`
    ///
    /// Returns `Ok(None)` immediately when unavailable without queuing on the FIFO fd.
    pub fn try_acquire(&self, reserve_slots: usize) -> anyhow::Result<Option<JobserverLease>> {
        let mut state = self
            .inner
            .state
            .lock()
            .expect("jobserver state mutex poisoned");
        let used = state
            .current_epoch
            .active_children
            .saturating_add(state.total_draining_children);
        let free = self.inner.budget.saturating_sub(used);
        if state.total_draining_children >= self.inner.budget || free <= reserve_slots {
            return Ok(None);
        }

        match read_one_token_nonblocking(state.current_epoch.read_fd.as_raw_fd()) {
            Ok(()) => {
                state.current_epoch.active_children += 1;
                Ok(Some(JobserverLease {
                    inner: self.inner.clone(),
                    epoch_id: state.current_epoch.id,
                    fifo_path: state.current_epoch.fifo_path.clone(),
                    released: false,
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn budget(&self) -> usize {
        self.inner.budget
    }

    pub fn free_slots_estimate(&self) -> u32 {
        let state = self
            .inner
            .state
            .lock()
            .expect("jobserver state mutex poisoned");
        let used = state
            .current_epoch
            .active_children
            .saturating_add(state.total_draining_children);
        self.inner.budget.saturating_sub(used) as u32
    }

    pub fn current_epoch_id(&self) -> u64 {
        let state = self
            .inner
            .state
            .lock()
            .expect("jobserver state mutex poisoned");
        state.current_epoch.id
    }
}

impl EpochJobserverInner {
    fn release_internal(&self, epoch_id: u64, abnormal: bool) {
        let mut state = self.state.lock().expect("jobserver state mutex poisoned");

        if epoch_id == state.current_epoch.id {
            state.current_epoch.active_children =
                state.current_epoch.active_children.saturating_sub(1);
            if !abnormal {
                if let Err(err) = write_tokens(state.current_epoch.write_fd.as_raw_fd(), 1) {
                    tracing::warn!(error = %err, epoch_id, "failed to return jobserver token");
                }
                self.watch_tx.send_modify(|g| *g = g.wrapping_add(1));
            } else {
                let remaining = state.current_epoch.active_children;
                let next_total_draining = state.total_draining_children + remaining;
                let seed = self.budget.saturating_sub(next_total_draining);
                let new_id = state.next_epoch_id;

                match create_epoch(
                    &self.runtime_dir,
                    &self.instance_prefix,
                    &self.runtime,
                    new_id,
                    seed,
                ) {
                    Ok(fresh) => {
                        state.next_epoch_id = new_id + 1;
                        state.total_draining_children = next_total_draining;
                        let old = std::mem::replace(&mut state.current_epoch, fresh);
                        if remaining > 0 {
                            state.draining_epochs.insert(old.id, old);
                        } else {
                            let old_path = old.fifo_path.clone();
                            drop(old);
                            let _ = std::fs::remove_file(old_path);
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            epoch_id,
                            "failed to rotate jobserver epoch; falling back to +1 token in current epoch"
                        );
                        if let Err(werr) = write_tokens(state.current_epoch.write_fd.as_raw_fd(), 1)
                        {
                            tracing::warn!(error = %werr, epoch_id, "fallback token write failed");
                        }
                    }
                }
                self.watch_tx.send_modify(|g| *g = g.wrapping_add(1));
            }
            return;
        }

        let done = if let Some(draining) = state.draining_epochs.get_mut(&epoch_id) {
            draining.active_children = draining.active_children.saturating_sub(1);
            draining.active_children == 0
        } else {
            return;
        };
        state.total_draining_children = state.total_draining_children.saturating_sub(1);
        if done && let Some(old) = state.draining_epochs.remove(&epoch_id) {
            let old_path = old.fifo_path.clone();
            drop(old);
            let _ = std::fs::remove_file(old_path);
        }
        if let Err(err) = write_tokens(state.current_epoch.write_fd.as_raw_fd(), 1) {
            tracing::warn!(
                error = %err,
                draining_epoch_id = epoch_id,
                "failed to inject draining child exit token into current jobserver epoch"
            );
        }
        self.watch_tx.send_modify(|g| *g = g.wrapping_add(1));
    }
}

fn create_epoch(
    runtime_dir: &Path,
    instance_prefix: &str,
    runtime: &tokio::runtime::Handle,
    id: u64,
    initial_tokens: usize,
) -> anyhow::Result<Epoch> {
    let _g = runtime.enter();
    let fifo_path = runtime_dir.join(format!("{instance_prefix}-epoch-{id}.fifo"));
    let c_path = CString::new(fifo_path.as_os_str().as_bytes())
        .with_context(|| format!("invalid jobserver FIFO path {}", fifo_path.display()))?;

    let mkfifo_rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if mkfifo_rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("mkfifo failed at {}", fifo_path.display()));
    }

    let read_raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if read_raw < 0 {
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_file(&fifo_path);
        return Err(err).with_context(|| {
            format!(
                "open read end of jobserver FIFO failed at {}",
                fifo_path.display()
            )
        });
    }
    let read_owned = unsafe { OwnedFd::from_raw_fd(read_raw) };

    let write_raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if write_raw < 0 {
        let err = std::io::Error::last_os_error();
        drop(read_owned);
        let _ = std::fs::remove_file(&fifo_path);
        return Err(err).with_context(|| {
            format!(
                "open write end of jobserver FIFO failed at {}",
                fifo_path.display()
            )
        });
    }
    let write_fd = unsafe { OwnedFd::from_raw_fd(write_raw) };

    // SAFETY: `read_owned` is a valid open file descriptor owned exclusively by `AsyncFd`
    // for its entire lifetime, and `OwnedFd::as_raw_fd` always returns that same fd.
    let read_fd = match unsafe { AsyncFd::register_with_interest(read_owned, Interest::READABLE) } {
        Ok(afd) => Arc::new(afd),
        Err(err) => {
            drop(write_fd);
            let _ = std::fs::remove_file(&fifo_path);
            return Err(anyhow::anyhow!(
                "AsyncFd registration failed for {}: {err}",
                fifo_path.display(),
            ));
        }
    };

    if let Err(err) = write_tokens(write_fd.as_raw_fd(), initial_tokens) {
        drop(read_fd);
        drop(write_fd);
        let _ = std::fs::remove_file(&fifo_path);
        return Err(err).with_context(|| {
            format!(
                "failed to seed {initial_tokens} tokens into {}",
                fifo_path.display()
            )
        });
    }

    Ok(Epoch {
        id,
        fifo_path,
        read_fd,
        write_fd,
        active_children: 0,
    })
}

fn write_tokens(fd: RawFd, count: usize) -> std::io::Result<()> {
    let mut remaining = count;
    while remaining > 0 {
        let chunk = remaining.min(TOKEN_BUF.len());
        let mut offset = 0;
        while offset < chunk {
            let rc = unsafe {
                libc::write(
                    fd,
                    TOKEN_BUF[offset..chunk].as_ptr().cast::<libc::c_void>(),
                    chunk - offset,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write to jobserver FIFO returned 0",
                ));
            }
            offset += rc as usize;
        }
        remaining -= chunk;
    }
    Ok(())
}

fn read_one_token_nonblocking(fd: RawFd) -> std::io::Result<()> {
    let mut byte = 0u8;
    loop {
        let rc = unsafe { libc::read(fd, (&mut byte as *mut u8).cast::<libc::c_void>(), 1) };
        if rc == 1 {
            return Ok(());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading jobserver FIFO",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Ephemeral per-job GNU Make jobserver FIFO seeded with `cpu_slots - 1` tokens.
/// Holding an `O_RDWR` descriptor open in the worker for the job lifetime prevents
/// child `open(O_RDONLY)` / `open(O_WRONLY)` from blocking or hitting EOF/EPIPE.
pub struct PrivateJobserverFifo {
    path: PathBuf,
    fd: Option<OwnedFd>,
    capacity: AtomicU32,
}

impl PrivateJobserverFifo {
    /// Creates a mode-0o600 FIFO at `path`, opens `O_RDWR | O_NONBLOCK | O_CLOEXEC`,
    /// and writes `cpu_slots.max(1).saturating_sub(1).min(MAX_BUDGET as u32)` `'+'` bytes
    /// (with `EINTR` retry).
    pub fn create(path: PathBuf, cpu_slots: u32) -> anyhow::Result<Self> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .with_context(|| format!("invalid private jobserver FIFO path {}", path.display()))?;

        let mkfifo_rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        if mkfifo_rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mkfifo failed at {}", path.display()));
        }

        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(&path);
            return Err(err).with_context(|| {
                format!(
                    "open O_RDWR of private jobserver FIFO failed at {}",
                    path.display()
                )
            });
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let tokens = cpu_slots.max(1).saturating_sub(1).min(MAX_BUDGET as u32) as usize;
        if let Err(err) = write_tokens(fd.as_raw_fd(), tokens) {
            drop(fd);
            let _ = std::fs::remove_file(&path);
            return Err(err).with_context(|| {
                format!(
                    "failed to seed {tokens} tokens into private jobserver FIFO {}",
                    path.display()
                )
            });
        }

        Ok(Self {
            path,
            fd: Some(fd),
            capacity: AtomicU32::new((tokens as u32) + 1),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current total CPU-slot capacity (`1` implicit + tokens in circulation).
    pub fn current_capacity(&self) -> u32 {
        self.capacity.load(Ordering::Acquire)
    }

    /// Unread token bytes currently sitting idle in the kernel FIFO buffer via
    /// `libc::ioctl(fd, libc::FIONREAD, &mut avail)` (`avail: libc::c_int`, clamping `< 0` to `0`).
    pub fn idle_tokens(&self) -> std::io::Result<u32> {
        let fd = self
            .fd
            .as_ref()
            .ok_or_else(|| std::io::Error::other("private jobserver FIFO closed"))?
            .as_raw_fd();
        let mut avail: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(avail.max(0) as u32)
    }

    /// Atomically drains up to `count` unread tokens without dropping `capacity` below
    /// `min_retained_slots.max(1)`.
    pub fn try_reclaim_tokens(&self, count: u32, min_retained_slots: u32) -> std::io::Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        let fd = self
            .fd
            .as_ref()
            .ok_or_else(|| std::io::Error::other("private jobserver FIFO closed"))?
            .as_raw_fd();
        let floor = min_retained_slots.max(1);
        let reserved = match self.capacity.try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
            let take = count.min(prev.saturating_sub(floor));
            if take == 0 {
                None
            } else {
                Some(prev - take)
            }
        }) {
            Ok(prev) => {
                let target = prev - count.min(prev.saturating_sub(floor));
                prev - target
            }
            Err(_) => return Ok(0),
        };

        let mut buf = [0u8; 256];
        let mut drained = 0u32;
        while drained < reserved {
            let want = ((reserved - drained) as usize).min(buf.len());
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), want) };
            if rc > 0 {
                drained += rc as u32;
                continue;
            }
            if rc == 0 {
                self.capacity
                    .fetch_add(reserved - drained, Ordering::AcqRel);
                if drained > 0 {
                    return Ok(drained);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF draining private jobserver FIFO",
                ));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            self.capacity
                .fetch_add(reserved - drained, Ordering::AcqRel);
            if err.kind() == std::io::ErrorKind::WouldBlock || drained > 0 {
                return Ok(drained);
            }
            return Err(err);
        }
        Ok(drained)
    }

    /// Rollback helper: writes `count` `'+'` bytes back (with `EINTR` retry) and adds `count`
    /// back to `capacity` if a subsequent cgroup shrink fails.
    pub fn restore_tokens(&self, count: u32) -> std::io::Result<()> {
        if count == 0 {
            return Ok(());
        }
        let fd = self
            .fd
            .as_ref()
            .ok_or_else(|| std::io::Error::other("private jobserver FIFO closed"))?
            .as_raw_fd();
        write_tokens(fd, count as usize)?;
        self.capacity.fetch_add(count, Ordering::AcqRel);
        Ok(())
    }
}

impl Drop for PrivateJobserverFifo {
    fn drop(&mut self) {
        drop(self.fd.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn jobserver_steady_state_enforces_budget_and_normal_release() {
        let dir = tempfile::tempdir().unwrap();
        let js = EpochJobserver::new(dir.path().to_path_buf(), 2).unwrap();
        assert_eq!(js.budget(), 2);
        assert_eq!(js.free_slots_estimate(), 2);

        let l1 = js.acquire().await.unwrap();
        assert_eq!(js.free_slots_estimate(), 1);
        assert!(l1.fifo_path().exists());

        let l2 = js.acquire().await.unwrap();
        assert_eq!(js.free_slots_estimate(), 0);
        assert_eq!(l1.epoch_id(), l2.epoch_id());

        // 3rd acquire must block while budget is full.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), js.acquire())
                .await
                .is_err()
        );

        let js_waiter = js.clone();
        let waiter = tokio::spawn(async move { js_waiter.acquire().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        l1.release_normal();
        let l3 = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l3.epoch_id(), l2.epoch_id());
        assert_eq!(js.free_slots_estimate(), 0);

        l2.release_normal();
        l3.release_normal();
        assert_eq!(js.free_slots_estimate(), 2);

        let fifo_path = js.acquire().await.unwrap().fifo_path().to_path_buf();
        drop(js);
        assert!(!fifo_path.exists());
    }

    #[tokio::test]
    async fn jobserver_abnormal_drop_rotates_epoch_without_stalling_or_leaking() {
        let dir = tempfile::tempdir().unwrap();
        let js = EpochJobserver::new(dir.path().to_path_buf(), 2).unwrap();
        let e0 = js.current_epoch_id();

        let l1 = js.acquire().await.unwrap();
        let l2 = js.acquire().await.unwrap();
        let old_fifo = l1.fifo_path().to_path_buf();
        assert_eq!(js.free_slots_estimate(), 0);

        // Drop lease 1 abnormally (simulating killed child, even from a spawn_blocking thread).
        tokio::task::spawn_blocking(move || {
            drop(l1);
        })
        .await
        .unwrap();

        let e1 = js.current_epoch_id();
        assert_ne!(e1, e0);
        assert_eq!(js.free_slots_estimate(), 1);
        assert!(old_fifo.exists(), "draining FIFO remains while l2 active");

        // New epoch immediately has 1 available slot while l2 is still draining.
        let l3 = tokio::time::timeout(Duration::from_secs(1), js.acquire())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l3.epoch_id(), e1);
        assert_eq!(js.free_slots_estimate(), 0);

        // Next acquire blocks until either l2 or l3 exits.
        let js_waiter = js.clone();
        let waiter = tokio::spawn(async move { js_waiter.acquire().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        // Once l2 finishes draining, old FIFO is unlinked and token is injected into e1.
        l2.release_normal();
        assert!(!old_fifo.exists());

        let l4 = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l4.epoch_id(), e1);
        assert_eq!(js.free_slots_estimate(), 0);

        l3.release_normal();
        l4.release_normal();
        assert_eq!(js.free_slots_estimate(), 2);

        // Full budget of 2 is restored in the new epoch.
        let a = js.acquire().await.unwrap();
        let b = js.acquire().await.unwrap();
        assert_eq!(a.epoch_id(), e1);
        assert_eq!(b.epoch_id(), e1);
        a.release_normal();
        b.release_normal();
        assert_eq!(js.free_slots_estimate(), 2);
    }

    #[tokio::test]
    async fn jobserver_chained_rotations_preserve_total_budget() {
        let dir = tempfile::tempdir().unwrap();
        let js = EpochJobserver::new(dir.path().to_path_buf(), 3).unwrap();

        let l1 = js.acquire().await.unwrap();
        let l2 = js.acquire().await.unwrap();
        let l3 = js.acquire().await.unwrap();
        assert_eq!(js.free_slots_estimate(), 0);

        // First abnormal release: e0 -> e1, 2 draining (l2, l3), 1 slot seeded in e1.
        l1.release_abnormal();
        let e1 = js.current_epoch_id();
        assert_eq!(js.free_slots_estimate(), 1);

        let l4 = js.acquire().await.unwrap();
        assert_eq!(l4.epoch_id(), e1);
        assert_eq!(js.free_slots_estimate(), 0);

        // Second abnormal release while e0 is still draining: e1 -> e2, e1 has 0 remaining so unlinked immediately.
        let e1_fifo = l4.fifo_path().to_path_buf();
        l4.release_abnormal();
        let e2 = js.current_epoch_id();
        assert_ne!(e2, e1);
        assert!(!e1_fifo.exists());
        assert_eq!(js.free_slots_estimate(), 1);

        // Acquire in e2, and also drop draining l2 abnormally (must NOT rotate again!).
        let l5 = js.acquire().await.unwrap();
        assert_eq!(l5.epoch_id(), e2);
        drop(l2);
        assert_eq!(js.current_epoch_id(), e2);
        assert_eq!(js.free_slots_estimate(), 1);

        // Release remaining draining l3 normally and l5 normally.
        l3.release_normal();
        l5.release_normal();
        assert_eq!(js.free_slots_estimate(), 3);

        // Verify all 3 slots are genuinely acquirable and 4th blocks.
        let x1 = js.acquire().await.unwrap();
        let x2 = js.acquire().await.unwrap();
        let x3 = js.acquire().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), js.acquire())
                .await
                .is_err()
        );
        x1.release_normal();
        x2.release_normal();
        x3.release_normal();
        assert_eq!(js.free_slots_estimate(), 3);

        // Only the active epoch FIFO should exist in runtime_dir.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);

        drop(js);
        let after_drop: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(after_drop.len(), 0);
    }

    #[tokio::test]
    async fn jobserver_try_acquire_nonblocking_and_respects_draining() {
        let dir = tempfile::tempdir().unwrap();
        let js = EpochJobserver::new(dir.path().to_path_buf(), 3).unwrap();

        // Reserve enforcement on a fresh budget of 3.
        assert!(js.try_acquire(3).unwrap().is_none());
        let l1 = js.try_acquire(2).unwrap().expect("free=3 > reserve=2");
        assert_eq!(js.free_slots_estimate(), 2);

        assert!(js.try_acquire(2).unwrap().is_none());
        let l2 = js.try_acquire(1).unwrap().expect("free=2 > reserve=1");
        assert_eq!(js.free_slots_estimate(), 1);

        assert!(js.try_acquire(1).unwrap().is_none());
        let l3 = js.try_acquire(0).unwrap().expect("free=1 > reserve=0");
        assert_eq!(js.free_slots_estimate(), 0);

        // When full, try_acquire returns Ok(None) immediately without blocking.
        assert!(js.try_acquire(0).unwrap().is_none());

        // Normal release restores a slot for try_acquire.
        l3.release_normal();
        assert_eq!(js.free_slots_estimate(), 1);
        let l3_again = js.try_acquire(0).unwrap().expect("free=1 > reserve=0");
        assert_eq!(js.free_slots_estimate(), 0);

        // Abnormal release rotates epoch while l1 and l2 remain draining (total_draining_children = 2).
        l3_again.release_abnormal();
        assert_eq!(js.free_slots_estimate(), 1);
        assert!(js.try_acquire(1).unwrap().is_none());

        let l4 = js.try_acquire(0).unwrap().expect("1 slot free despite 2 draining");
        assert_eq!(js.free_slots_estimate(), 0);
        assert!(js.try_acquire(0).unwrap().is_none());

        // Even if active_children < budget, draining + reserve prevents acquisition,
        // and WouldBlock on an empty FIFO returns Ok(None) rather than blocking.
        l4.release_normal();
        assert_eq!(js.free_slots_estimate(), 1);
        {
            let state = js.inner.state.lock().unwrap();
            read_one_token_nonblocking(state.current_epoch.read_fd.as_raw_fd()).unwrap();
        }
        assert!(js.try_acquire(0).unwrap().is_none());
        {
            let state = js.inner.state.lock().unwrap();
            write_tokens(state.current_epoch.write_fd.as_raw_fd(), 1).unwrap();
        }

        let l5 = js.try_acquire(0).unwrap().unwrap();
        l1.release_normal();
        l2.release_normal();
        l5.release_normal();
        assert_eq!(js.free_slots_estimate(), 3);
    }

    #[tokio::test]
    async fn jobserver_split_fifo_supports_external_writer_return_and_epoch_rotation() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let js = EpochJobserver::new(dir.path().to_path_buf(), 2).unwrap();
        let e0 = js.current_epoch_id();

        let l1 = js.acquire().await.unwrap();
        let l2 = js.acquire().await.unwrap();
        let e0_fifo = l1.fifo_path().to_path_buf();
        assert_eq!(js.free_slots_estimate(), 0);

        let js_waiter = js.clone();
        let waiter = tokio::spawn(async move { js_waiter.acquire().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());

        // External writer opens the FIFO and returns a token (simulating a child rustc),
        // then closes its fd; Epoch's write_fd keeps the FIFO open so read_fd does not hit EOF.
        {
            let mut ext_writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&e0_fifo)
                .unwrap();
            ext_writer.write_all(b"+").unwrap();
        }

        let l3 = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l3.epoch_id(), e0);

        // Abnormal release rotates to a new epoch while draining l2 and l3 cleanly.
        l1.release_abnormal();
        let e1 = js.current_epoch_id();
        assert_ne!(e1, e0);
        assert!(e0_fifo.exists());

        l2.release_normal();
        assert!(e0_fifo.exists());
        l3.release_normal();
        assert!(!e0_fifo.exists());
        assert_eq!(js.free_slots_estimate(), 2);

        let a = js.acquire().await.unwrap();
        let b = js.acquire().await.unwrap();
        assert_eq!(a.epoch_id(), e1);
        assert_eq!(b.epoch_id(), e1);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), js.acquire())
                .await
                .is_err()
        );
        a.release_normal();
        b.release_normal();
        assert_eq!(js.free_slots_estimate(), 2);

        drop(js);
        let remaining: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(remaining.is_empty());
    }

    #[test]
    fn private_jobserver_fifo_seeds_exact_tokens_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();

        // (a) cpu_slots = 4 seeds exactly 3 '+' tokens with mode 0o600 and holds O_RDWR open
        // so non-blocking child readers see WouldBlock (not EOF) once drained.
        let p4 = dir.path().join("job4.fifo");
        let fifo4 = PrivateJobserverFifo::create(p4.clone(), 4).unwrap();
        assert_eq!(fifo4.path(), p4.as_path());
        let mode = std::fs::metadata(&p4).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let c_p4 = CString::new(p4.as_os_str().as_bytes()).unwrap();
        let child_rd = unsafe {
            libc::open(
                c_p4.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(child_rd >= 0);
        let child_rd = unsafe { OwnedFd::from_raw_fd(child_rd) };
        for _ in 0..3 {
            read_one_token_nonblocking(child_rd.as_raw_fd()).unwrap();
        }
        let err = read_one_token_nonblocking(child_rd.as_raw_fd()).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::WouldBlock,
            "expected WouldBlock (not EOF) when tokens exhausted, got {err:?}"
        );
        drop(child_rd);
        drop(fifo4);
        assert!(!p4.exists(), "FIFO must be removed on Drop");

        // (b) cpu_slots = 1 (and 0) seeds 0 tokens and still holds O_RDWR open.
        for slots in [0, 1] {
            let p1 = dir.path().join(format!("job{slots}.fifo"));
            let fifo1 = PrivateJobserverFifo::create(p1.clone(), slots).unwrap();
            let c_p1 = CString::new(p1.as_os_str().as_bytes()).unwrap();
            let rd = unsafe {
                libc::open(
                    c_p1.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            assert!(rd >= 0);
            let rd = unsafe { OwnedFd::from_raw_fd(rd) };
            let err = read_one_token_nonblocking(rd.as_raw_fd()).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            drop(rd);
            drop(fifo1);
            assert!(!p1.exists());
        }
    }

    #[test]
    fn private_jobserver_fifo_fionread_reclaim_and_restore() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reclaim.fifo");
        let fifo = PrivateJobserverFifo::create(path.clone(), 4).unwrap();
        assert_eq!(fifo.current_capacity(), 4);
        assert_eq!(fifo.idle_tokens().unwrap(), 3);

        // Simulate child reading 1 token.
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let child_rd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(child_rd >= 0);
        let child_rd = unsafe { OwnedFd::from_raw_fd(child_rd) };
        read_one_token_nonblocking(child_rd.as_raw_fd()).unwrap();
        assert_eq!(fifo.idle_tokens().unwrap(), 2);
        assert_eq!(fifo.current_capacity(), 4);

        // Reclaim 1 token cleanly.
        assert_eq!(fifo.try_reclaim_tokens(1, 1).unwrap(), 1);
        assert_eq!(fifo.current_capacity(), 3);
        assert_eq!(fifo.idle_tokens().unwrap(), 1);

        // Request 5 when only 1 unread token remains (floor=1 reserves 2, hits WouldBlock after 1,
        // and restores reserved - drained = 1 back to capacity).
        assert_eq!(fifo.try_reclaim_tokens(5, 1).unwrap(), 1);
        assert_eq!(fifo.current_capacity(), 2);
        assert_eq!(fifo.idle_tokens().unwrap(), 0);

        // Empty FIFO hits WouldBlock and restores reserved back to capacity.
        assert_eq!(fifo.try_reclaim_tokens(2, 1).unwrap(), 0);
        assert_eq!(fifo.current_capacity(), 2);

        // Child returns 1 token; min_retained_slots=2 prevents reclaiming below 2.
        {
            let mut wr = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            wr.write_all(b"+").unwrap();
        }
        assert_eq!(fifo.idle_tokens().unwrap(), 1);
        assert_eq!(fifo.try_reclaim_tokens(1, 2).unwrap(), 0);
        assert_eq!(fifo.current_capacity(), 2);
        assert_eq!(fifo.idle_tokens().unwrap(), 1);

        // With floor=1, drains final token down to capacity=1.
        assert_eq!(fifo.try_reclaim_tokens(1, 1).unwrap(), 1);
        assert_eq!(fifo.current_capacity(), 1);
        assert_eq!(fifo.idle_tokens().unwrap(), 0);

        // Restore 2 tokens (simulating cgroup shrink rollback).
        fifo.restore_tokens(2).unwrap();
        assert_eq!(fifo.current_capacity(), 3);
        assert_eq!(fifo.idle_tokens().unwrap(), 2);

        // Child can read both restored tokens, then hits WouldBlock.
        read_one_token_nonblocking(child_rd.as_raw_fd()).unwrap();
        read_one_token_nonblocking(child_rd.as_raw_fd()).unwrap();
        assert_eq!(
            read_one_token_nonblocking(child_rd.as_raw_fd())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
