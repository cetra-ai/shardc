# Milestone 2b Plan: Local Client Daemon, Caches & `many-rusts cargo`

## Summary

Deliver the production-fast local client experience: a reusable shared epoch-based named-FIFO jobserver (`src/jobserver.rs`, also reused by Milestone 3's Worker), a racy-mtime `(dev, ino, ctime_nsec, mtime_nsec, size)` file hash cache and revalidated `rustc -vV`/glibc probe cache (`src/client/cache.rs`), a lockfile-guarded auto-spawned Unix domain socket local daemon (`src/client/daemon.rs`) with per-URL persistent Coordinator gRPC channel pooling and end-to-end `Ctrl-C` job cancellation, wrapper shim integration (`src/client/wrap.rs`, `src/client/dag.rs`, `src/client/collect.rs`), the `many-rusts cargo <args...>` parallelism-amplifying launcher (`src/client/cargo_cmd.rs`), and end-to-end tests (`tests/m2b_daemon_cargo_e2e.rs`).

## Prerequisites

- Milestone 2a complete and verified on `milestone/m2a` (`7279989`; 70/70 tests passing, 0 warnings).
- Branch `milestone/m2b` checked out in `/home/sebastien/travaux/many-rusts/.claude/worktrees/m1`.

## Read First

- [DESIGN.md](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m1/docs/DESIGN.md) — §3.1 (Topology), §3.2.A (`many-rusts cargo`), §3.2.B (Local Client Daemon, Epoch-Based Bounded Jobserver, Cancellation, Hash & Probe Caches), §3.3 (Configuration & Socket Defaults), §5 (Milestone 2b).
- Existing code: `src/lib.rs`, `src/cli.rs`, `src/config.rs`, `src/main.rs`, `src/client/wrap.rs`, `src/client/classify.rs`, `src/client/dag.rs`, `src/client/collect.rs`, `tests/m2a_cargo_e2e.rs`.

## What It Is, and What It Is Not

- **What works when done:**
  - `many-rusts cargo <args...>` automatically propagates `--config`/`--no-cache`, sets `RUSTC_WRAPPER`, amplifies `CARGO_BUILD_JOBS` from live Coordinator `GetClusterStatus` (respecting `colocated_worker`, `max_cargo_jobs`, user `-j`, and `MANY_RUSTS_DISABLE=1`), and exits with `cargo`'s exact exit code.
  - Wrapper shims auto-spawn a single lockfile-guarded local daemon (`many-rusts daemon`) on a verified Unix domain socket (idle timeout 10m), reusing persistent per-URL Coordinator gRPC channels, cached file hashes (`FileHashCache` wired into DAG & input collection), and revalidated `rustc -vV`/glibc probes.
  - Fast compiler probes bypass the daemon completely; all other local/fallback `rustc` runs execute directly under the wrapper shim using a UDS-leased permit and shared epoch-based named-FIFO jobserver (zero steady-state oversubscription, non-stalling rotation on UDS disconnect or signal-killed child).
  - Killing/interrupting a wrapper shim (`Ctrl-C` / `SIGKILL`) disconnects its UDS, immediately cancelling the daemon's gRPC `Execute` stream → Coordinator `CancelJob` → Worker process-group kill.
  - Periodic pruning cleans expired `<data_dir>/client/dag/` files (30-day TTL).
- **What is out of scope (deferred to Milestone 3):**
  - Multi-worker speed-weighted scheduling, heartbeat lease expiration, `TryLocal` backpressure routing on Coordinator, worker-side epoch jobserver wiring, disconnect retry/failover, `--auto-install-toolchains`, LAN benchmarks.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Shared epoch-based named-FIFO jobserver (`--jobserver-auth=fifo:<path>` via `CARGO_MAKEFLAGS`): single `Arc<AsyncFd<OwnedFd>>` per epoch + `watch::channel<u64>` generation wakeup (zero lost wakeups, zero `EPOLLET` races); blocking-read 1 token byte per spawned child via `guard.try_io(...)`; on active-epoch child abnormal disconnect or `ExitStatus::signal().is_some()`, mark epoch draining and immediately open a fresh epoch FIFO seeded with `N - total_draining_children` tokens; draining child exits never re-rotate and inject `+1` token into the *current* active epoch FIFO. |
| D2 | Daemon UDS path: `MANY_RUSTS_DAEMON_SOCKET` override, else `$XDG_RUNTIME_DIR/many-rusts/daemon.sock`, else `/tmp/many-rusts-<uid>/daemon.sock` (created with `DirBuilder::mode(0o700)`, verified real dir + `uid` + `0o700`); lockfile (`flock(LOCK_EX)` with `O_CLOEXEC`) race-free auto-spawn. |
| D3 | File hash cache keyed on `(dev, ino, full_ctime_nsec, full_mtime_nsec, size)` with 1-second racy-mtime guard; `rustc -vV` probe cache (bounded 512 entries) keyed on resolved `driver_path` stat + env + `cwd` and revalidated against `<sysroot>/bin/rustc`, `$RUSTUP_HOME/settings.toml`, nearest ancestor `rust-toolchain[.toml]`, and 3s TTL. |
| D4 | Binary UDS payload framing for `output_blobs` immediately after the JSON `ExecuteRemoteResult` frame (1x wire size, zero JSON integer-array bloat). |
| D5 | `many-rusts cargo`: `MANY_RUSTS_DISABLE=1` execs `cargo` untouched; propagates resolved `--config` → `MANY_RUSTS_CONFIG`, `--no-cache` → `MANY_RUSTS_NO_CACHE=1`; scans args up to `--` for `-j`/`--jobs`; sets `CARGO_BUILD_JOBS = min(cluster_cores + local_cores, max_cargo_jobs)` (when `!colocated_worker` and `cluster_cores > 0`) or `min(max(cluster_cores, local_cores), max_cargo_jobs)` (when `colocated_worker` and `cluster_cores > local_cores`). |
| D6 | No new crates needed — built entirely on existing workspace dependencies (`tokio`, `tonic`, `libc`, `serde`, `serde_json`, `blake3`, `clap`, `uuid`). |

## Dependency Graph

```
Phase 1 (EpochJobserver, Client Caches, Config/CLI Socket Support)
   │
   ▼
Phase 2 (Lockfile-Guarded UDS Daemon Server & DaemonClient)
   │
   ▼
Phase 3 (Wire Wrapper Shim/DAG/Collector to Daemon + `many-rusts cargo` + main.rs + M2a test isolation)
   │
   ▼
Phase 4 (Milestone 2b E2E Integration Tests)
```

- Sequential 4-phase chain.
- **Files per phase:**
  - Phase 1: `src/lib.rs`, `src/jobserver.rs`, `src/config.rs`, `src/cli.rs`, `src/main.rs`, `src/client/mod.rs`, `src/client/cache.rs`, `src/client/daemon.rs` (stub), `src/client/cargo_cmd.rs` (stub)
  - Phase 2: `src/client/daemon.rs`
  - Phase 3: `src/client/dag.rs`, `src/client/collect.rs`, `src/client/wrap.rs`, `src/client/cargo_cmd.rs`, `src/main.rs`, `tests/m2a_cargo_e2e.rs`
  - Phase 4: `tests/m2b_daemon_cargo_e2e.rs`

---

## Phase 1: Epoch-Based FIFO Jobserver, Client Caches & Socket Config

- **Goal:** Implement the reusable shared epoch-based named-FIFO jobserver (`src/jobserver.rs`), the racy-mtime file hash cache, revalidated `rustc -vV`/glibc probe cache, and DAG pruner (`src/client/cache.rs`), plus daemon socket config and CLI flags.
- **Edit:**
  - `src/lib.rs`
  - `src/jobserver.rs`
  - `src/config.rs`
  - `src/cli.rs`
  - `src/main.rs` (only update `Command::Daemon { .. }` pattern match so Phase 1 compiles!)
  - `src/client/mod.rs`
  - `src/client/cache.rs`
  - `src/client/daemon.rs` (empty stub)
  - `src/client/cargo_cmd.rs` (empty stub)

### Contracts

#### `src/lib.rs`
Add `pub mod jobserver;` alongside existing module declarations.

#### `src/client/mod.rs`
Add `pub mod cache; pub mod cargo_cmd; pub mod daemon;` alongside existing exports.

#### `src/jobserver.rs`
```rust
pub struct EpochJobserver { /* Arc<EpochJobserverInner> */ }

pub struct JobserverLease {
    // holds Arc<EpochJobserverInner>, epoch_id: u64, fifo_path: PathBuf, released: bool
}

impl JobserverLease {
    pub fn fifo_path(&self) -> &Path;
    pub fn epoch_id(&self) -> u64;
    pub fn release_normal(mut self);
    pub fn release_abnormal(mut self);
}
// Drop calls release_abnormal if not already released!

impl EpochJobserver {
    pub fn new(runtime_dir: PathBuf, budget: usize) -> anyhow::Result<Self>;
    pub async fn acquire(&self) -> anyhow::Result<JobserverLease>;
    pub fn budget(&self) -> usize;
    pub fn free_slots_estimate(&self) -> u32;
    pub fn current_epoch_id(&self) -> u64;
}
```
Exact `EpochJobserver` mechanics (zero lost wakeups, zero `EPOLLET` races):
1. Clamp `budget = budget.clamp(1, 4096)` (fits safely inside Linux's 64 KiB pipe buffer). Capture `runtime = tokio::runtime::Handle::current()` inside `EpochJobserver::new` and enter `let _g = self.runtime.enter()` inside `create_epoch` so abnormal `Drop for JobserverLease` can never panic even if dropped from a `spawn_blocking` thread. Creates `runtime_dir` (via `create_dir_all`). Uses a unique per-instance filename prefix `jobserver-<pid>-<uuid>-epoch-<id>.fifo` so parallel tests sharing a dir never collide.
2. Uses `tokio::sync::watch::channel<u64>(0)` with `watch_tx` stored on `EpochJobserverInner` (always calling `self.inner.watch_tx.send_modify(|g| *g = g.wrapping_add(1))` while holding the `state` lock, and subscribing via `self.inner.watch_tx.subscribe()` in `acquire()`) — NEVER `Notify::notify_waiters()`!
3. Helper `create_epoch(id, initial_tokens)`:
   - Enters `let _g = runtime.enter()`.
   - Creates named FIFO via `libc::mkfifo(c_path, 0o600)`.
   - Opens FIFO with `libc::open(c_path, libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC)` wrapped in **ONE** `OwnedFd` → `Arc<tokio::io::unix::AsyncFd<OwnedFd>>` created with `AsyncFd::with_interest(owned_fd, tokio::io::Interest::READABLE)` (no `dup_fd`!).
   - Writes `initial_tokens` bytes of `b'+'` into the FIFO (retrying `EINTR` only, never spinning on `EAGAIN`).
4. Helper `read_one_token_nonblocking(fd: RawFd) -> std::io::Result<()>` retries `EINTR`; returns `Ok(())` on `n == 1`, `Err(ErrorKind::WouldBlock)` on `EAGAIN`/`EWOULDBLOCK`, else `Err(last_os_error)`.
5. **`acquire(&self)` (100% cancel-safe, zero lost wakeups):**
   - Clone `mut gen_rx = self.inner.watch_tx.subscribe()`.
   - Loop:
     - Lock `state`:
       - Call `gen_rx.borrow_and_update()` **while holding the lock** (records generation before releasing lock so no concurrent state transition can ever be missed!).
       - If `state.total_draining_children >= state.budget`: drop lock, `let _ = gen_rx.changed().await;`, continue.
       - Clone `epoch_id = state.current_epoch.id`, `fifo_path = state.current_epoch.fifo_path.clone()`, `async_fd = state.current_epoch.async_fd.clone()`.
       - Drop lock.
     - `tokio::select!`:
       - `_ = gen_rx.changed() => { continue; }` (wakes immediately on epoch rotation or draining-child exit!)
       - `guard_res = async_fd.readable() =>`:
         - `let mut guard = guard_res?;`
         - Re-lock `state`:
           - If `state.current_epoch.id != epoch_id || state.total_draining_children >= state.budget`: drop lock & guard, continue!
           - Call `guard.try_io(|inner_fd| read_one_token_nonblocking(inner_fd.as_raw_fd()))`:
             - `Ok(Ok(()))` → `state.current_epoch.active_children += 1`; return `Ok(JobserverLease { inner, epoch_id, fifo_path, released: false })`!
             - `Ok(Err(e))` → return `Err(e.into())`!
             - `Err(_would_block)` → Tokio's `try_io` cleared readiness atomically only on `WouldBlock`; drop lock and continue!
6. **`release_internal(epoch_id, abnormal)`:**
   - Under `state` lock:
     - Case A (`epoch_id == state.current_epoch.id`):
       - `state.current_epoch.active_children = state.current_epoch.active_children.saturating_sub(1)`.
       - If `!abnormal`: write 1 `b'+'` byte back to `current_epoch.async_fd.as_raw_fd()` (retrying `EINTR`); `state.watch_tx.send_modify(|g| *g = g.wrapping_add(1))`.
       - If `abnormal`:
         - Compute locals **before** mutating state: `let remaining = state.current_epoch.active_children; let next_total_draining = state.total_draining_children + remaining; let seed = state.budget.saturating_sub(next_total_draining); let new_id = state.next_epoch_id;`.
         - Call `create_epoch(new_id, seed)`:
           - On `Ok(fresh)`: set `state.next_epoch_id = new_id + 1`, `state.total_draining_children = next_total_draining`, swap `old = std::mem::replace(&mut state.current_epoch, fresh)`. If `remaining > 0`, insert `old` into `state.draining_epochs`; else drop `old` and unlink `old.fifo_path` immediately.
           - On `Err(e)`: log error, do **not** touch `total_draining_children`, and write `+1` byte back to `current_epoch` as safe fallback.
         - `state.watch_tx.send_modify(|g| *g = g.wrapping_add(1))`.
     - Case B (`epoch_id` in `state.draining_epochs`):
       - Never rotate again!
       - Decrement `draining.active_children -= 1` and `state.total_draining_children -= 1`.
       - If `draining.active_children == 0`: remove from `state.draining_epochs`, drop it, and unlink its `fifo_path`.
       - Write 1 `b'+'` byte into `state.current_epoch.async_fd.as_raw_fd()` (retrying `EINTR`)!
       - `state.watch_tx.send_modify(|g| *g = g.wrapping_add(1))`.
7. `free_slots_estimate(&self) -> u32`: `budget.saturating_sub(current_epoch.active_children + total_draining_children) as u32`.
8. `Drop` on `EpochJobserverInner` unlinks the active and any draining FIFO files.

#### `src/client/cache.rs`
```rust
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedToolchainProbe {
    pub release: String,
    pub commit_hash: String,
    pub commit_date: String,
    pub host_triple: String,
    pub llvm_version: String,
    pub sysroot_rustc: PathBuf,
}

pub struct FileHashCache { /* Mutex<FileHashCacheInner>, max_entries */ }

impl FileHashCache {
    pub fn new(max_entries: usize) -> Self;
    pub fn hash_file(&self, path: &Path) -> anyhow::Result<String>;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    #[cfg(test)]
    pub fn hits(&self) -> u64;
}

pub struct ProbeCache { /* Mutex<ProbeCacheInner>, ttl: Duration, max_entries: usize, glibc: OnceLock<...> */ }

impl ProbeCache {
    pub fn new(ttl: Duration) -> Self;
    pub async fn probe_driver(
        &self,
        rustc_path: &Path,
        cwd: &Path,
        client_env: &HashMap<String, String>,
    ) -> Option<CachedToolchainProbe>;
    pub fn cached_glibc(&self) -> Option<crate::proto::GlibcVersion>;
}

pub fn prune_expired_dag_files(dag_dir: &Path, max_age: Duration) -> usize;
```
Exact rules in `src/client/cache.rs`:
- **`FileHashCache`:**
  - Key: `(dev: u64, ino: u64, full_ctime_nsec: i128, full_mtime_nsec: i128, size: u64)` where `full_ctime_nsec = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec())` and `full_mtime_nsec = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())` (combining seconds and sub-second nanoseconds!).
  - **Racy-mtime guard:** If `SystemTime::now()` minus file `mtime` is `< Duration::from_secs(1)` (or `mtime` is in the future), always re-hash from disk and do NOT serve from cache (still store/update entry).
  - Bounded to `max_entries` (default `50_000`) with LRU eviction (monotonic `last_used_seq`), incrementing `hits` on cache hit.
- **`ProbeCache`:**
  - Bounded to `max_entries = 512` (LRU eviction).
  - `FileStatStamp` includes `(dev, ino, full_ctime_nsec, full_mtime_nsec, size)`.
  - First resolves `driver_path` using `client_env.get("PATH")` and `cwd` (joining relative/empty `PATH` entries onto `cwd`, preserving symlink name; returning `None` if unresolvable), and checks `driver_path` basename == `"rustc"` and `canonical_path` basename in `{"rustc", "rustup"}` or starts with `"rustc-"`/`"rustup"`.
  - Key: `(resolved_driver_path, dev, ino, full_mtime_nsec, size, rustup_toolchain, rustup_home_or_home, cwd)`.
  - Cached entry stores: `result: Option<CachedToolchainProbe>`, `sysroot_rustc_stat: Option<FileStatStamp>`, `settings_toml_path: Option<PathBuf>`, `settings_toml_stat: Option<FileStatStamp>` (`$RUSTUP_HOME/settings.toml` or `$HOME/.rustup/settings.toml`), `toolchain_file: Option<(PathBuf, FileStatStamp)>` (nearest ancestor `rust-toolchain.toml` or `rust-toolchain` starting from `cwd`), and `probed_at: Instant`.
  - On lookup (holding mutex ONLY synchronously — NEVER across `.await`!): hit ONLY if `probed_at.elapsed() < self.ttl` (default `3s`) AND `sysroot_rustc_stat`, `settings_toml_stat`, and current nearest ancestor `rust-toolchain[.toml]` path + stat all still match disk!
  - On miss: drops mutex, spawns `driver_path -V`, `driver_path -vV`, and `driver_path --print sysroot` with `.env_clear().envs(client_env).current_dir(cwd).stdin(Stdio::null())`, parses output, computes stat stamps, then re-locks mutex to insert.
  - `cached_glibc`: computes `detect_glibc_version()` once via `OnceLock<Option<GlibcVersion>>`.
- **`prune_expired_dag_files(dag_dir, max_age)`:** Recursively walks `dag_dir` via `walkdir::WalkDir::new(dag_dir)` (since `DagStore` shards files 2 levels deep `<dag_dir>/<ab>/<cd>/<digest>.json`), deletes `.json` regular files whose `mtime` is older than `max_age`, returns count deleted (ignores `NotFound`/errors safely).

#### `src/config.rs`, `src/cli.rs`, `src/main.rs`
- In `ClientConfig` (`src/config.rs`): add `pub daemon_socket: Option<PathBuf>` (default `None`), overridable via `MANY_RUSTS_DAEMON_SOCKET` in `load_with_env`.
- Add methods on `Config`:
  ```rust
  pub fn resolved_daemon_socket(&self) -> anyhow::Result<PathBuf>;
  pub fn resolved_daemon_socket_with_env(
      &self,
      xdg_runtime_dir: Option<&Path>,
      tmp_base: &Path,
  ) -> anyhow::Result<PathBuf>;
  ```
  Exact directory creation & permission verification:
  - If `self.client.daemon_socket` is `Some(p)`: `if let Some(parent) = p.parent() && !parent.as_os_str().is_empty() { fs::create_dir_all(parent)?; }` (never `chmod` arbitrary parent dirs like `/tmp`!) and return `Ok(p.clone())`.
  - Else if `xdg_runtime_dir` is `Some(dir)` and `!dir.as_os_str().is_empty()` and `dir.is_dir()`: create `<dir>/many-rusts` via `DirBuilder::new().mode(0o700).create(&sub)` (ignoring `AlreadyExists`), return `<sub/daemon.sock>`.
  - Else: `uid = unsafe { libc::geteuid() }`; `dir = tmp_base.join(format!("many-rusts-{uid}"))`; create via `DirBuilder::new().mode(0o700).create(&dir)` (ignoring `AlreadyExists` — NEVER `set_permissions` on a pre-existing dir!); inspect `meta = fs::symlink_metadata(&dir)?` and verify `meta.file_type().is_dir()` (rejects symlinks!), `meta.uid() == uid`, and `(meta.mode() & 0o777) == 0o700` (returning error if tampered with!). Return `dir.join("daemon.sock")`.
- In `src/cli.rs`: update `Command::Daemon` to:
  ```rust
  Daemon {
      #[arg(long)]
      socket: Option<PathBuf>,
      #[arg(long)]
      idle_timeout: Option<u64>,
  },
  ```
- In `src/main.rs`: update line 104 to `Command::Cargo { .. } | Command::Daemon { .. } =>` so Phase 1 compiles cleanly.

### Steps
1. Implement `src/jobserver.rs` and declare `pub mod jobserver;` in `src/lib.rs`.
2. Implement `src/client/cache.rs` and update `src/client/mod.rs` with stubs for `daemon.rs` and `cargo_cmd.rs`.
3. Update `src/config.rs`, `src/cli.rs`, and `src/main.rs`.

### Tests
- `jobserver_steady_state_enforces_budget_and_normal_release`: budget `2`, acquires 2 leases, confirms 3rd `acquire` blocks until 1 releases normally, and confirms FIFO token accounting.
- `jobserver_abnormal_drop_rotates_epoch_without_stalling_or_leaking`: budget `2`, acquires 2 leases, drops lease 1 abnormally (simulating killed child that stole an extra token from the old FIFO), verifies epoch rotates immediately with 1 available slot while lease 2 drains, and once lease 2 exits, full budget of 2 is restored cleanly in the new epoch!
- `jobserver_chained_rotations_preserve_total_budget`: triggers two back-to-back abnormal releases across draining epochs and verifies budget returns cleanly to `N` with zero leaked tokens or FIFOs.
- `file_hash_cache_racy_mtime_guard_and_hit`: tests a fresh file (<1s mtime) re-hashing on overwrite, and an older file (`File::set_modified(SystemTime::now() - Duration::from_secs(5))`) incrementing `cache.hits()`.
- `probe_cache_invalidates_on_rust_toolchain_toml_edit`: uses a tiny executable `TempDir/bin/rustc` script (basename `"rustc"`, returning valid `-V`, `-vV`, and `--print sysroot` pointing to a dummy `TempDir/sysroot/bin/rustc` while appending a line to a probe-count file ONLY on `-vV`, 100% offline with zero `rustup` calls!), edits `rust-toolchain.toml` to a **different byte length**, and asserts probe execution count goes `1` (cold) → `1` (cache hit) → `2` (invalidated immediately after edit).
- `prune_expired_dag_files_removes_old_keeps_new`: creates nested sharded `<ab>/<cd>/<digest>.json` files via `DagStore::record` (backdating one via `File::set_modified`) and verifies pruning removes expired entries and keeps fresh ones.
- `config_resolved_daemon_socket_verifies_tmp_permissions`: uses `resolved_daemon_socket_with_env` on a `TempDir` (no `unsafe set_var` / no mutating `/tmp`) to verify `0o700` dir creation, rejection of `0o755` tampered dir, rejection of symlinked dir, and explicit `MANY_RUSTS_DAEMON_SOCKET` override.

### Done When
- `RUSTFLAGS="-D warnings" cargo test -- jobserver:: client::cache:: config:: cli::` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2b): add epoch FIFO jobserver, client hash/probe caches, and daemon socket config`

---

## Phase 2: Lockfile-Guarded UDS Daemon Server & `DaemonClient`

- **Goal:** Implement the auto-spawned local client daemon (`src/client/daemon.rs`) with lockfile-guarded race-free startup, per-URL Coordinator gRPC channel pooling (64 MiB limits), UDS-leased `EpochJobserver` permits, cached probing/hashing, cancellable `ExecuteRemote` proxying with raw binary output blob transfer, `GetClusterStatus` proxying, idle shutdown, and `DaemonClient`.
- **Edit:**
  - `src/client/daemon.rs`

### Contracts

#### UDS Framing Protocol (`src/client/daemon.rs`)
- Control frame: 4-byte big-endian `u32` length (max `64 * 1024 * 1024` bytes) followed by UTF-8 JSON bytes (`DaemonRequest` / `DaemonResponse`).
- **No half-close on client requests:** `DaemonClient` MUST call `write_all` + `flush` and NEVER `stream.shutdown().await` after sending a request, because `ExecuteRemote` and `AcquireLocalPermit` treat UDS EOF on `read_half` as client death/cancellation!
- Binary blob trailing frames (ONLY when `DaemonResponse::ExecuteRemoteResult { outcome: RemoteDaemonOutcomeWire::Completed { output_blob_count, .. } }` is sent): immediately following the JSON frame, write `output_blob_count` raw binary records, each formatted as `[u32 digest_len][digest_utf8_bytes][u64 data_len][raw_bytes]` (1× wire size, zero JSON integer-array bloat!).

```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum DaemonRequest {
    AcquireLocalPermit,
    ReleaseLocalPermit {
        signal_killed: bool,
    },
    ProbeDriver {
        rustc_path: PathBuf,
        cwd: PathBuf,
        client_env: HashMap<String, String>,
    },
    HashFiles {
        paths: Vec<PathBuf>,
    },
    ExecuteRemote {
        coordinator_url: String,
        request: SerializedExecuteRequest,
        input_blob_paths: HashMap<String, PathBuf>, // digest -> local file path
        colocated_worker: bool,
    },
    GetClusterStatus {
        coordinator_url: String,
        host_triple: Option<String>,
        timeout_ms: u64,
    },
    Shutdown,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedExecuteRequest {
    pub prost_bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedActionResult {
    pub prost_bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum RemoteDaemonOutcomeWire {
    Completed {
        result: SerializedActionResult,
        output_blob_count: u32, // followed immediately on UDS by `output_blob_count` raw binary blob frames
        from_action_cache: bool,
    },
    Fallback {
        reason: String,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum DaemonResponse {
    LocalPermitGranted { fifo_path: PathBuf },
    LocalPermitReleased,
    ProbeResult {
        toolchain: Option<CachedToolchainProbe>,
        glibc: Option<(u32, u32)>,
    },
    HashedFiles { digests: Vec<Option<String>> },
    ExecuteRemoteResult { outcome: RemoteDaemonOutcomeWire },
    ClusterStatusResult { prost_bytes: Option<Vec<u8>> },
    ShutdownAck,
    Error { message: String },
}

#[derive(Debug)]
pub enum RemoteDaemonOutcome {
    Completed {
        result: crate::proto::ActionResult,
        output_blobs: HashMap<String, Vec<u8>>, // read from raw binary trailing frames
        from_action_cache: bool,
    },
    Fallback {
        reason: String,
    },
}
```

Public API (`src/client/daemon.rs`):
```rust
pub async fn run_daemon(
    config: &Config,
    socket_override: Option<&Path>,
    idle_timeout_override: Option<u64>,
) -> anyhow::Result<()>;

pub async fn run_daemon_with_shutdown(
    config: &Config,
    socket_path: PathBuf,
    idle_timeout: Duration,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()>;

pub struct DaemonClient { /* socket_path: PathBuf */ }

pub struct LocalPermitHandle {
    pub fifo_path: PathBuf,
    // keeps UDS UnixStream open until release(signal_killed) or Drop!
}

impl LocalPermitHandle {
    pub async fn release(mut self, signal_killed: bool);
}

impl DaemonClient {
    pub async fn connect_or_spawn(config: &Config) -> anyhow::Result<Self>;
    pub async fn connect_or_spawn_with<F, Fut>(socket_path: PathBuf, spawn_fn: F) -> anyhow::Result<Self>
    where
        F: FnOnce(PathBuf) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>;
    pub fn for_socket(socket_path: impl Into<PathBuf>) -> Self;
    pub async fn acquire_local_permit(&self) -> anyhow::Result<LocalPermitHandle>;
    pub async fn probe_driver(&self, rustc_path: &Path, cwd: &Path, client_env: &HashMap<String, String>) -> anyhow::Result<(Option<CachedToolchainProbe>, Option<crate::proto::GlibcVersion>)>;
    pub async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>>;
    pub async fn execute_remote(&self, coordinator_url: &str, req: &crate::proto::ExecuteRequest, input_blob_paths: &HashMap<String, PathBuf>, colocated_worker: bool) -> anyhow::Result<RemoteDaemonOutcome>;
    pub async fn get_cluster_status(&self, coordinator_url: &str, host_triple: Option<String>, timeout: Duration) -> anyhow::Result<Option<crate::proto::ClusterStatus>>;
    pub async fn shutdown(&self) -> anyhow::Result<()>;
}
```

Exact daemon behaviors:
1. **Live-socket guard & RAII cleanup in `run_daemon_with_shutdown`:**
   - Normalize `socket_parent`: `socket_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf()`, and call `fs::create_dir_all(&socket_parent)?`.
   - Before removing an existing `socket_path`, test `UnixStream::connect(&socket_path).await`: if `Ok`, return an error ("daemon already running at ...") instead of unlinking a live daemon's socket!
   - Initialize `EpochJobserver::new(socket_parent, budget)` where `budget = config.client.max_local_jobs.map(|n| n as usize).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))`.
   - Bind `UnixListener::bind(&socket_path)` and guard `socket_path` with an RAII `SocketFileGuard` that unlinks it on exit/drop.
   - `run_daemon` wires `tokio::signal::ctrl_c()` and Linux `SIGTERM` (`tokio::signal::unix::signal(SignalKind::terminate())`) into the `shutdown` oneshot!
   - Idle-timeout RAII guard per connection: increments `active_conns` synchronously in the accept loop **before** `tokio::spawn` (avoiding an idle-exit race before the connection task starts); on `Drop` updates `last_activity = Instant::now()` **before** decrementing `active_conns`. Idle check ticker runs at `idle_timeout.min(Duration::from_secs(1)).max(Duration::from_millis(25))`.
   - Run `DaemonRequest::HashFiles` inside `tokio::task::spawn_blocking` (with `Arc<FileHashCache>`) so large cold-cache batch hashes do not block Tokio worker threads handling concurrent permits or `ExecuteRemote` cancellations.
   - On startup, spawns a background `spawn_blocking` task calling `prune_expired_dag_files(&config.client_dag_dir(), Duration::from_secs(30 * 24 * 3600))`.
2. **Lockfile-guarded race-free auto-spawn (`connect_or_spawn_with` & `connect_or_spawn`):**
   - Fast path: try `UnixStream::connect(&socket_path).await`; if `Ok`, return immediately.
   - Slow path: normalize `socket_parent = socket_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf()`, call `fs::create_dir_all(&socket_parent)?`, open `socket_parent.join("daemon.lock")` via `std::fs::OpenOptions` (sets `O_CLOEXEC` automatically on Linux so the spawned daemon never inherits `LOCK_EX`!), acquire `libc::flock(file.as_raw_fd(), libc::LOCK_EX)` (retrying `EINTR`!) inside `spawn_blocking`, and **return the locked `std::fs::File`** so `LOCK_EX` stays held across the double-check, spawn, and 3s readiness poll!
   - Under lock: re-check `UnixStream::connect(&socket_path).await`. If still not connectable, remove stale `socket_path` if present, invoke `spawn_fn(socket_path.clone()).await?`, and poll `UnixStream::connect(&socket_path)` every 25ms up to 3 seconds before releasing the lock.
   - `connect_or_spawn(config)` delegates to `connect_or_spawn_with` spawning `std::env::current_exe()?` with `["daemon", "--socket", socket_path, "--idle-timeout", idle_secs]`, `.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())`, `.env_remove("MANY_RUSTS_WRAPPER_MODE").env_remove("MANY_RUSTS_DISABLE").env_remove("MANY_RUSTS_CONFIG")` (so wrapper mode or broken `MANY_RUSTS_CONFIG` never breaks daemon startup!), setting `MANY_RUSTS_DATA_DIR` / `MANY_RUSTS_MAX_LOCAL_JOBS` when configured, and `unsafe { cmd.pre_exec(|| { if unsafe { libc::setsid() } == -1 { return Err(std::io::Error::last_os_error()); } Ok(()) }) }`.
3. **Per-URL gRPC channel pool (64 MiB limits):**
   - `channels: Mutex<HashMap<String, Channel>>`. Every `CasServiceClient` and `ExecutionServiceClient` MUST set `.max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)`.
   - Evict cached `Channel` for `coordinator_url` on gRPC transport errors (`Unavailable`/`Unknown`/connection reset).
   - `GetClusterStatus`: wraps **both** channel connect AND the RPC inside `tokio::time::timeout(Duration::from_millis(timeout_ms), ...)` so unreachable Coordinators respect the 300ms timeout!
4. **Full `ExecuteRemote` flow & end-to-end `Ctrl-C` cancellation:**
   - Decode `ExecuteRequest` via `prost::Message::decode`, set `req.local_idle_slots = if colocated_worker { 0 } else { jobserver.free_slots_estimate() }`, compute `action_key = compute_action_key(&req)`.
   - Split UDS into `(read_half, write_half)` and `tokio::select!` (`biased;`) on `wait_for_uds_eof(&mut read_half)` AND the remote RPC pipeline:
     - If UDS EOF fires first (shim killed by `Ctrl-C`/`SIGKILL`), drop the remote pipeline future immediately (closing the Tonic HTTP/2 `Execute` stream → Coordinator `tx.closed()` → Worker `CancelJob` → `SIGKILL`!).
     - Remote pipeline steps:
       1. Get pooled `Channel` (on error → `Fallback`).
       2. If `!req.no_cache`: call `GetActionResult(action_key)` (on RPC error → evict channel if transport error and return `Fallback`). When `resp.hit && let Some(result) = resp.result && result.exit_code == 0`: download & BLAKE3-verify all outputs (checking `existing.len() as u64 == output.size_bytes` when deduplicating repeated output digests); if all succeed return `Completed { from_action_cache: true }`; if any returns `Code::NotFound` fall through to Step 3; on non-`NotFound` download error evict channel if transport error and return `Fallback`!
       3. Call `FindMissingBlobs` for all unique regular input digests; for each missing digest, look up `input_blob_paths.get(&digest)`, read file, verify `blake3::hash(&bytes) == digest` (on missing file or TOCTOU mismatch → return `Fallback`), upload via `UploadBlob`.
       4. Up to 2 attempts of server-streaming `Execute(req)`: on `MissingBlobsEvent`, upload missing blobs (re-verifying BLAKE3) and retry once; on `Completed(res)` with `exit_code == 0`, download & verify all outputs (on `NotFound`/error → `Fallback`) and return `Completed { from_action_cache: false }`; on `Completed(res)` with `exit_code != 0`, return `Completed` with empty `output_blobs`; on `TryLocal`/`Unavailable`/EOF/gRPC error → evict channel if transport error and return `Fallback`.
5. **Local permit lifecycle on UDS:**
   - On `AcquireLocalPermit`: `tokio::select!` on `jobserver.acquire()` AND `wait_for_uds_eof` (so a killed waiter never leaks a lease!). Send `LocalPermitGranted { fifo_path }`. Then read next request on UDS:
     - `Ok(Some(DaemonRequest::ReleaseLocalPermit { signal_killed }))`: release normal (`!signal_killed`) or abnormal (`signal_killed`), reply `LocalPermitReleased`.
     - `Ok(None)` (EOF) or error: `lease.release_abnormal()` (handled cleanly via `Drop` too).
   - On `DaemonRequest::Shutdown`: send `ShutdownAck` ignoring write errors (`let _ = ...`) before firing the daemon's shutdown signal so fire-and-forget `Drop` cleanups still terminate the daemon cleanly.
   - In `LocalPermitHandle::release(signal_killed)`: write `ReleaseLocalPermit { signal_killed }`, flush, and await reading `DaemonResponse::LocalPermitReleased` before dropping the UDS stream so token return completes before `release().await` returns.

### Steps
1. Implement framed JSON + raw binary trailing blob helpers, `DaemonServer` (`run_daemon`, `run_daemon_with_shutdown`), and `DaemonClient` (`connect_or_spawn`, `connect_or_spawn_with`, `LocalPermitHandle`, all RPC methods) in `src/client/daemon.rs`.
2. Add comprehensive unit tests inside `src/client/daemon.rs`.

### Tests
- `daemon_permit_acquire_release_and_disconnect_rotates_epoch`: starts in-process daemon on temp UDS (budget 2), acquires 2 permits, drops one `LocalPermitHandle` without releasing, verifies epoch rotated and full budget recovers once the second permit releases cleanly.
- `daemon_probe_and_hash_caches_work_over_uds`: calls `probe_driver` and `hash_files` via `DaemonClient`, verifies valid toolchain/glibc and BLAKE3 digests.
- `daemon_idle_timeout_exits_and_removes_socket`: starts daemon with `idle_timeout = 200ms`, verifies prompt exit and socket file removal.
- `daemon_concurrent_connect_or_spawn_with_spawns_single_instance`: runs 8 concurrent `connect_or_spawn_with` tasks using an in-process `run_daemon_with_shutdown` spawner and asserts `spawn_count == 1`.

### Done When
- `RUSTFLAGS="-D warnings" cargo test -- client::daemon::` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2b): implement lockfile-guarded UDS client daemon, channel pool, and DaemonClient`

---

## Phase 3: Wire Wrapper Shim / DAG / Collector to Daemon & Implement `many-rusts cargo`

- **Goal:** Wire `FileHashCache` (`DaemonClient::hash_files`), `ProbeCache`, UDS jobserver permits, and cancellable `ExecuteRemote` into the client pipeline (`dag.rs`, `collect.rs`, `wrap.rs`), implement `many-rusts cargo` (`src/client/cargo_cmd.rs`), wire `Command::Daemon` + `Command::Cargo` in `src/main.rs`, and isolate `tests/m2a_cargo_e2e.rs` per-test daemon sockets.
- **Edit:**
  - `src/client/dag.rs`
  - `src/client/collect.rs`
  - `src/client/wrap.rs`
  - `src/client/cargo_cmd.rs`
  - `src/main.rs`
  - `tests/m2a_cargo_e2e.rs`

### Contracts

#### `src/client/dag.rs` & `src/client/collect.rs` updates (async daemon batching, backward-compatible!)
- In `src/client/dag.rs`:
  - Keep synchronous `resolve_transitive_closure(...)` untouched for `daemon == None` tests.
  - Add `pub async fn resolve_transitive_closure_with_daemon(&self, direct_externs: &[DirectExtern], dep_search_dirs: &[SearchDir], daemon: &DaemonClient) -> Option<ResolvedDeps>`:
    - Uses level-by-level BFS batching (zero blocking inside Tokio, never scanning `target/deps`!):
      1. Batch-hash all `direct_externs` paths in **one** `daemon.hash_files(&batch).await` call (populating `hash_memo`; falling back to `Self::hash_file` if UDS call errors).
      2. For each BFS frontier level: load DAG JSONs for the frontier digests (returning `None` on missing DAG record), collect every candidate `dir.path.join(&entry.filename)` that exists as a file (`path.is_file()`) and is not yet in `hash_memo`, batch-hash those candidate paths in **one** `daemon.hash_files(&candidate_batch).await` call, verify exact `entry.digest` matches (returning `None` on mismatch/missing), deduplicate `seen_canonical` and `visited_digests`, and advance to the next frontier!
- In `src/client/collect.rs`:
  - Add `pub blob_paths: HashMap<String, PathBuf>` to `CollectedCargoInputs` (mapping every regular `InputFile.digest` to its client disk path!).
  - Keep synchronous `collect_cargo_inputs(...)` (populating both `blob_bytes` and `blob_paths`) untouched for `daemon == None` tests.
  - Add `pub async fn collect_cargo_inputs_with_daemon(..., daemon: &DaemonClient) -> Option<CollectedCargoInputs>`:
    - Two-step async collector (handling **both** `manifest_dir == Some` and standalone `manifest_dir == None` as used by `many-rusts wrap rustc ...`!):
      1. Walk `CARGO_MANIFEST_DIR`, `OUT_DIR`, and `native_search_dirs` first (enforcing `max_source_bytes` on `meta.len()`, validating symlinks and `saw_input_rs`), recording pending regular file paths + metadata without reading file bytes into RAM!
      2. Batch-hash all pending regular file paths in **one** `daemon.hash_files(&pending_paths).await` call (falling back to `DagStore::hash_file` if UDS errors), build `input_manifest` and `blob_paths` (including `resolved_deps.files` via `dep.digest -> dep.local_path` without loading `.rlib`/`.so` bytes into shim RAM!), leaving `blob_bytes` empty!

#### `src/client/wrap.rs` updates
- Add `pub fn is_fast_probe(args: &[String]) -> bool`: scans `args` up to `"--"`, returning `true` for `-vV`, `-Vv`, `-V`, `--version`, `--print`, `--print=*`, `--explain`, `--explain=*`, `-h`, `--help`, `-C help`, `-Chelp`, `--codegen help`, `--codegen=help`, `-W help`, `-Whelp`, `-Z help`, `-Zhelp`, or standalone stdin `-`. (Bare `-v` / `--verbose` returns `false`!)
- Refactor `finalize_remote_success` into a shared `materialize_remote_outputs(&action_result, &output_blobs, &mapping, client_env, &dag_store, &direct_dep_entries)`:
  - Used by **both** direct M2a path AND daemon `RemoteDaemonOutcome::Completed` path!
  - Uses `output_blobs.get(&output.digest)` (not `.remove()`, safe if two outputs share a digest), validates `rel_path`, rewrites `.d` & verifies `# env-dep:` **before** persisting any file, atomically writes+renames all files, records DAG entries best-effort, and rewrites `stderr`.
- In `run_wrap`:
  1. If `config.client.disable || is_fast_probe(args)`: exec local `rustc` directly (bypassing daemon & semaphore completely!).
  2. Otherwise try `let daemon = DaemonClient::connect_or_spawn(config).await.ok();` (gracefully falls back to direct M2a execution if daemon unavailable).
  3. Pass `daemon.as_ref()` into BOTH the `has_non_utf8_critical_env` branch AND `run_wrap_inner`!
- In `run_local_with_dag`:
  - Gate permit acquisition strictly on `!config.client.disable && !is_fast_probe(args)`: when `daemon` is `Some(dc)` and gate passes, acquire `let permit = dc.acquire_local_permit().await.ok()`.
  - Apply `.env_remove("MAKEFLAGS").env_remove("CARGO_MAKEFLAGS").env_remove("MFLAGS")` and `.env("CARGO_MAKEFLAGS", format!("--jobserver-auth=fifo:{}", p.fifo_path().display()))` **after** the `if !inherit_os_env` block!
  - Release `permit` cleanly across **all** exit paths (`release(status.signal().is_some())` on child exit; `release(false)` if `cmd.spawn()`, `cmd.status().await`, or `cmd.output().await` itself failed before starting a child; `Drop` handles abnormal cancellation!).
- In `run_wrap_inner` (annotate with `#[allow(clippy::too_many_arguments)]`) remote path when `daemon` is `Some(dc)`:
  - Call `dc.probe_driver(...)`: distinguish `Ok((Some(tc), glibc))` (proceed using the daemon's cached `glibc` directly rather than calling `detect_glibc_version()` locally!), `Ok((None, _))` (unsupported driver → immediate local fallback without re-probing!), and `Err(_)` (UDS error → fall back to direct `verify_driver_and_probe`).
  - Resolve transitive DAG via `dag_store.resolve_transitive_closure_with_daemon(&classified.direct_externs, &classified.dep_search_dirs, dc).await`.
  - Collect inputs via `collect_cargo_inputs_with_daemon(&classified, &resolved_deps, manifest_dir, out_dir_env, config.client.max_source_bytes, dc).await`.
  - Call `dc.execute_remote(&config.client.coordinator_url, &req, &collected.blob_paths, config.client.colocated_worker).await`:
    - On `RemoteDaemonOutcome::Completed { result, output_blobs, .. }`:
      - If `result.exit_code == 0`: call `materialize_remote_outputs(...)` (on `EnvDepMismatch` or error → local fallback).
      - If `result.exit_code != 0`: rewrite `stderr` via `rewrite_stderr` and check `should_fallback_on_compile_error`!
    - On `RemoteDaemonOutcome::Fallback { .. }` or UDS error → local fallback!
- Keep `run_wrap_captured` and `run_wrap_with_env` passing `daemon = None` (so unit/M1 tests never spawn daemons), and expose `pub async fn run_wrap_with_daemon(config, rustc_path, args, cwd, client_env, daemon: Option<&DaemonClient>) -> anyhow::Result<WrapOutput>`.

#### `src/client/cargo_cmd.rs`
```rust
pub async fn run_cargo(
    config: &Config,
    cli_config_path: Option<&Path>,
    cli_no_cache: bool,
    cargo_args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32>;

pub fn cargo_args_specify_jobs(args: &[String]) -> bool;
pub fn compute_cargo_build_jobs(
    cluster_cores: u32,
    local_cores: u32,
    max_cargo_jobs: u32,
    colocated_worker: bool,
) -> Option<u32>;
```
Exact `run_cargo` behavior:
1. If `config.client.disable`: spawn `cargo <cargo_args...>` directly with inherited stdio and untouched env, returning exact exit code (`status.code()` or `128 + sig`).
2. Build `cmd = tokio::process::Command::new("cargo")`, `.args(cargo_args)`, `.current_dir(cwd)`, inherited stdio.
3. Propagate into spawned `cargo` env:
   - `RUSTC_WRAPPER = std::env::current_exe()?`.
   - If `cli_config_path` is `Some(p)`: resolve relative `p` against `cwd` (`lexical_normalize(&cwd.join(p))`) and set `MANY_RUSTS_CONFIG`.
   - If `cli_no_cache` is `true`: set `MANY_RUSTS_NO_CACHE = "1"`.
4. Parallelism amplification (non-fatal on any daemon/Coordinator failure — leave `CARGO_BUILD_JOBS` unset and still spawn `cargo`!):
   - Scan `cargo_args` up to `"--"` via `cargo_args_specify_jobs` (matching `"-j"`, `"--jobs"`, `"-j..."`, `"--jobs=..."`).
   - If `!cargo_args_specify_jobs(cargo_args)` AND `std::env::var_os("CARGO_BUILD_JOBS").is_none()`:
     - Determine active `rustc_bin` from `std::env::var("RUSTC").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "rustc".into())`.
     - Try `DaemonClient::connect_or_spawn(config).await`: probe `host_triple` via `dc.probe_driver(...)`, query `dc.get_cluster_status(&config.client.coordinator_url, host_triple, Duration::from_millis(300)).await`.
     - Compute `compute_cargo_build_jobs(cluster_cores, local_cores, config.client.max_cargo_jobs, config.client.colocated_worker)`:
       - `!colocated_worker`: `if cluster_cores > 0 { Some((cluster_cores.saturating_add(local_cores)).min(max_cargo_jobs).max(1)) } else { None }`.
       - `colocated_worker`: `if cluster_cores > local_cores { Some(cluster_cores.max(local_cores).min(max_cargo_jobs).max(1)) } else { None }`.
     - If `Some(jobs)`: set `CARGO_BUILD_JOBS = jobs.to_string()`.
5. Wait for `cargo` and return exact exit code (`status.code()` or `128 + sig`).

#### `src/main.rs` & `tests/m2a_cargo_e2e.rs`
- In `src/main.rs`:
  - Set `is_wrapper = true` (default `warn` tracing) for `Invocation::Wrapper`, `Command::Wrap`, and `Command::Cargo`.
  - Wire `Command::Daemon { socket, idle_timeout }` → `many_rusts::client::daemon::run_daemon(&config, socket.as_deref(), idle_timeout)`.
  - Wire `Command::Cargo { args }` → `many_rusts::client::cargo_cmd::run_cargo(&config, cli.config.as_deref(), cli.no_cache, &args, &cwd)`.
- In `tests/m2a_cargo_e2e.rs`:
  - Add `daemon_socket: PathBuf` (`client_dir.path().join("daemon.sock")`) to `TestCluster`, pass `MANY_RUSTS_DAEMON_SOCKET` in `cargo_command`, sanitize `MANY_RUSTS_COLOCATED_WORKER`, `MANY_RUSTS_MAX_LOCAL_JOBS`, `MANY_RUSTS_MAX_CARGO_JOBS`, add `async fn shutdown(&self)` calling `let _ = DaemonClient::for_socket(&self.daemon_socket).shutdown().await;`, call `cluster.shutdown().await` at the end of all 6 tests, AND send a best-effort synchronous UDS `Shutdown` frame in `Drop for TestCluster` so panicking tests never leak orphan daemons!

### Steps
1. Update `src/client/dag.rs` (`resolve_transitive_closure_with_daemon`) and `src/client/collect.rs` (`blob_paths`, `collect_cargo_inputs_with_daemon`).
2. Update `src/client/wrap.rs` with `is_fast_probe`, shared `materialize_remote_outputs`, `DaemonClient` integration, and `run_wrap_with_daemon`.
3. Implement `src/client/cargo_cmd.rs` and wire `src/main.rs`.
4. Update `tests/m2a_cargo_e2e.rs` with per-test `MANY_RUSTS_DAEMON_SOCKET` isolation and shutdown cleanup.

### Tests
- `cargo_args_specify_jobs_stops_at_double_dash`: verifies `-j 4`, `-j4`, `--jobs=8`, `--jobs 8` detected before `--`, while `test -- -j 1` returns `false`.
- `compute_cargo_build_jobs_pooling_and_colocated_formulas`: verifies `cluster=0` → `None`, `cluster=16, local=16, colocated=false` → `Some(32)`, `cluster=16, local=16, colocated=true` → `None`, `cluster=32, local=16, colocated=true` → `Some(32)`, capped by `max_cargo_jobs`.
- `wrap_is_fast_probe_excludes_bare_verbose`: verifies `-vV`, `--print=cfg`, `-Chelp`, `-` are probes while `-v` and `--verbose` are NOT probes.
- All existing unit + `m1_e2e` + `m2a_cargo_e2e` tests pass cleanly!

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes completely.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2b): integrate wrapper shim with local daemon and implement many-rusts cargo`

---

## Phase 4: Milestone 2b E2E Integration Tests

- **Goal:** Verify the complete M2b local daemon + `many-rusts cargo` + `CARGO_BUILD_JOBS` amplification + epoch jobserver recovery + end-to-end `Ctrl-C` cancellation stack with real integration tests.
- **Edit:**
  - `tests/m2b_daemon_cargo_e2e.rs`

### Contracts
- All tests use `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`, `tokio::process::Command`, isolated `TempDir` for `MANY_RUSTS_DATA_DIR`, `MANY_RUSTS_DAEMON_SOCKET`, `XDG_CONFIG_HOME`, `CARGO_HOME`, sanitized env vars (`RUSTFLAGS`, `CARGO_BUILD_JOBS`, etc.), and `RUSTUP_TOOLCHAIN=stable` when available.
- Every test explicitly shuts down its per-test daemon (`DaemonClient::for_socket(sock).shutdown().await`) before exiting.

### Tests (`tests/m2b_daemon_cargo_e2e.rs`)
1. `e2e_many_rusts_cargo_builds_workspace_and_propagates_config`:
   - Writes an explicit temp `config.toml` (relative path tested too!) pointing `client.coordinator_url` at the in-process Coordinator.
   - Explicitly `.env_remove("MANY_RUSTS_COORDINATOR")` and `.env_remove("RUSTC_WRAPPER")` on the spawned `many-rusts` command so host env cannot mask `--config` propagation!
   - Runs `many-rusts --config <tmp.toml> cargo build --release` on a 3-crate workspace (`core_lib` → `mid_lib` → `app`).
   - Verifies daemon auto-spawned at `MANY_RUSTS_DAEMON_SOCKET`, `core_lib` + `mid_lib` compiled remotely (`action_cache_entries >= 2`), and `app` runs and prints expected output.
   - Runs `many-rusts --config <tmp.toml> --no-cache cargo build --release` after `cargo clean` and verifies `--no-cache` propagated (0 cache hits!).
2. `e2e_many_rusts_cargo_amplifies_build_jobs_from_cluster`:
   - Registers a mock worker advertising `max_concurrent_jobs = 12` (with host toolchains, replying `JobExecutionError` to any unexpected `AssignJob`).
   - In the temp `config.toml`, sets `max_cargo_jobs = (local_cores + 12).max(64)` and sanitizes `CARGO_BUILD_JOBS`, `MANY_RUSTS_COLOCATED_WORKER`, `MANY_RUSTS_MAX_CARGO_JOBS`, `MANY_RUSTS_MAX_LOCAL_JOBS`, and `RUSTC`.
   - Runs `many-rusts --config <tmp.toml> cargo build --release` on a **binary-only crate** (`src/main.rs` + `build.rs`, NO `src/lib.rs`, so nothing dispatches to the mock worker!) whose `build.rs` writes `std::env::var("NUM_JOBS")` to a file, and asserts **exact equality**: `num_jobs == compute_cargo_build_jobs(12, local_cores, max_cargo_jobs, false).unwrap()` (strictly `local_cores + 12 > local_cores` on every host, never false-passing on high-core machines!).
3. `e2e_many_rusts_cargo_disable_passthrough`:
   - Runs `MANY_RUSTS_DISABLE=1 many-rusts cargo build --release`; verifies build succeeds locally, Coordinator sees `action_cache_entries == 0` and `cas_blob_count == 0`, and no daemon socket was created.
4. `e2e_ctrl_c_shim_kill_cancels_remote_worker_job`:
   - Registers a mock Worker on the in-process Coordinator advertising `discover_toolchains()` + `detect_glibc_version()` that holds an assigned job open until it receives `CancelJob`.
   - Spawns a real `many-rusts wrap rustc ...` shim connected to the test daemon, waits until the mock Worker receives `AssignJob`, then kills the shim process (`SIGKILL`).
   - Asserts the mock Worker receives `CancelJob` within 2 seconds!
5. `e2e_local_jobserver_recovers_after_signal_kill`:
   - Starts daemon with `max_local_jobs = 2` and a tiny executable script driver (`#!/bin/sh`) that writes `$CARGO_MAKEFLAGS` and `$$` to a `.tmp` file then atomically `mv`s it to the marker file (no torn reads!) and finishes with `exec sleep 5` (so killing `$$` terminates `sleep` directly with zero orphan processes).
   - Spawns a `many-rusts wrap <script>` shim, waits for the marker file (confirming permit acquired and extracting Epoch 1's FIFO path), sends `SIGKILL` to the shim (and kills the script PID), **polls until `!Path::new(&epoch1_fifo).exists()`** (up to 2s, confirming epoch rotation completed cleanly without racing!), then spawns two concurrent `many-rusts wrap <fast_script>` shims and asserts both complete cleanly using a **new** rotated FIFO path!

### Steps
1. Implement `tests/m2b_daemon_cargo_e2e.rs` with all 5 E2E tests and guaranteed daemon shutdown cleanup.
2. Run the full test suite, clippy, and release build.

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes completely (all unit tests + `m1_e2e` + `m2a_cargo_e2e` + `m2b_daemon_cargo_e2e`).
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo build --release` succeeds cleanly.

### Commit
`test(m2b): add local daemon, many-rusts cargo, and cancellation E2E tests`
