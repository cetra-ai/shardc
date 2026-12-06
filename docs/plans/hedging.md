# Plan: Speculative Local Hedging

## Summary

Add **Speculative Local Hedging** to the `many-rusts` client (`EpochJobserver`, `DaemonState`/`DaemonClient`, and wrapper shim `wrap.rs`), with zero Coordinator, Worker, or protobuf wire changes. When a remote compilation is still in flight after `client.speculative_hedge_delay_ms` (default `1000` ms, `0` disables hedging, disabled when `colocated_worker = true`) and local CPU cores are genuinely idle (0 normal local permit waiters, unclaimed free jobserver tokens available), the wrapper shim speculatively races a local `rustc` writing into an isolated staging directory inside `--out-dir` against the remote RPC. Whichever finishes first wins and cleanly cancels/reaps the loser, guaranteeing distributed builds are never slower than local execution even with slow WAN/DERP workers.

## Prerequisites

- Stage 1 (`milestone/m3`, `c3cc34b`) merged into `main`.
- Fresh worktree `/home/sebastien/travaux/many-rusts/.claude/worktrees/hedging` on branch `feat/speculative-hedging`.
- Baseline green: `RUSTFLAGS="-D warnings" cargo test` (122/122 passed), `cargo clippy --all-targets -- -D warnings` (0 warnings).

## Read First

- [src/jobserver.rs](../../src/jobserver.rs) — `EpochJobserver`, `acquire()`, `JobserverLease`.
- [src/config.rs](../../src/config.rs) — `ClientConfig`, `Config::load_with_env`.
- [src/client/daemon.rs](../../src/client/daemon.rs) — `DaemonRequest`, `DaemonState`, `AcquireLocalPermit`, `LocalSlotClaim`, `DaemonClient`, `LocalPermitHandle`.
- [src/client/rewrite.rs](../../src/client/rewrite.rs) — `rewrite_prefixes_boundary_safe`, `rewrite_stderr`, `rewrite_dep_info_and_verify_env`, `escape_makefile_spaces`.
- [src/client/wrap.rs](../../src/client/wrap.rs) — `is_known_two_arg_flag`, `run_wrap_inner` (lines 629–713), `run_local_with_dag` (lines 997–1195), `materialize_remote_outputs` (lines 1643–1740).
- [src/worker/executor.rs](../../src/worker/executor.rs) — `ProcessGroupGuard` and explicit `cancel` + `child.wait().await` shutdown sequence (lines 134–327).

## What It Is, and What It Is Not

- **What works when done:**
  - `EpochJobserver::try_acquire(reserve_slots)` atomically checks `free_slots > reserve_slots` and non-blockingly acquires a jobserver token under the jobserver state lock without queuing ahead of normal waiters.
  - Local daemon exposes `DaemonRequest::AcquireSpeculativePermit` with strict priority for normal `AcquireLocalPermit` requests (`normal_permit_waiters == 0` AND atomic `try_acquire(pending_local_claims)`), waking waiting speculative requests immediately via `Notify` whenever local permits are released, normal waiters drain, or `LocalSlotClaim` drops.
  - Wrapper shim races `ExecuteRemote` against a speculative local `rustc` (after `speculative_hedge_delay_ms`) writing to an isolated temp dir `.many-rusts-hedge-XXXXXX` inside `mapping.emit_root` (same filesystem for O(1) atomic rename).
  - Speculative local `rustc` sets `.process_group(0)` AND `PR_SET_PDEATHSIG(SIGKILL)` (with `getppid() != parent_pid` fork-race check on a persistent Tokio thread) so terminal `Ctrl-C` / shim `SIGKILL` never orphans a speculative compiler.
  - If remote wins with a usable result, the wrapper cancels `run_speculative_local` via an explicit `oneshot` cancel channel and awaits its clean teardown (`SIGKILL` process group, `child.wait().await` reaping before dropping `staging_dir` so no `ENOTEMPTY` dir leaks or zombies remain, and `permit.release(true).await`), then materializes remote outputs as normal.
  - If speculative local wins, `run_speculative_local` returns `SpeculativeCompileResult` and ONLY **after** `tokio::select!` picks the local winner and drops the `Box::pin`-ed `remote_fut` (closing UDS → Coordinator sends `CancelJob` → Worker kills straggler `rustc`) does the wrapper promote outputs from `staging_dir` into `mapping.emit_root` (guaranteeing single-writer `mapping.emit_root`), rewriting both Makefile-escaped and unescaped `<staging_dir>` prefixes in `.d` files and plain/JSON `stderr`, atomically renaming/persisting artifacts, and best-effort recording DAG entries for `.rmeta`/`.rlib` outputs before returning.
  - If remote returns `Fallback`/`Err` while a speculative local `rustc` is already running (`hedge_started == true`), the wrapper lets the in-progress speculative `rustc` finish rather than killing it and starting over.
  - Disabled automatically when `colocated_worker = true` or `speculative_hedge_delay_ms == 0`.
- **Out of scope:**
  - Coordinator/Worker-side hedging across multiple remote workers (future Stage 2).
  - Uploading local speculative outputs to the Coordinator Action Cache (local executions never upload to the Action Cache per `docs/DESIGN.md` §3.2.B).
- **Known single-core note:** On `max_local_jobs == 1`, a stalled `UploadBlob` holds its own `LocalSlotClaim` until `AcceptedJobId` arrives, so speculative hedging fires once upload/assign completes (acceptable trade-off).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| `DESIGN §3.2.B` | Local executions run directly in the wrapper shim under a UDS jobserver permit, never upload to Action Cache, persist DAG entries before emitting `stderr`/exiting to Cargo, and drop UDS to cancel remote jobs end-to-end. |
| `DESIGN §3.2.A` | When `colocated_worker = true`, a local Worker owns local CPUs so the client must not run competing local speculative compiles. |
| `DESIGN §3.2.D` | When using Linux `PR_SET_PDEATHSIG`, child processes are spawned from a persistent runtime thread (never an ephemeral `spawn_blocking` thread). |
| `User request` | Add speculative local hedging on `feat/speculative-hedging` after merging `milestone/m3` into `main`, then re-benchmark live across `Ragnarok`, `big-server-vm`, and `ovh-us`. |

## Versions

No new Cargo dependencies are added.

## Phase Dependency Graph

```text
Phase 1 (Config + EpochJobserver::try_acquire + Daemon AcquireSpeculativePermit)
   │
   ▼
Phase 2 (Wrapper Speculative Race, Staging Rewrite/Materialization & E2E Tests)
```

---

## Phase 1: Config, `EpochJobserver::try_acquire`, and Priority-Gated `AcquireSpeculativePermit`

**Goal:** Add `client.speculative_hedge_delay_ms` config/env, atomic non-blocking `EpochJobserver::try_acquire(reserve_slots)`, and low-priority `DaemonRequest::AcquireSpeculativePermit` in the client daemon that never starves normal local permits or overcommits `pending_local_claims`.

**Edit:**
- `src/config.rs`
- `src/jobserver.rs`
- `src/client/daemon.rs`

### Contracts

#### 1. `src/config.rs`
- Add `pub speculative_hedge_delay_ms: u64` to `ClientConfig` (default: `1000`; `0` disables speculative hedging).
- Support `MANY_RUSTS_HEDGE_DELAY_MS` in `Config::load_with_env` via `parse_env_int`.

#### 2. `src/jobserver.rs`
```rust
impl EpochJobserver {
    /// Non-blocking token acquisition for low-priority callers (e.g. speculative hedges).
    /// Atomically checks under the state lock that:
    ///   1. `state.total_draining_children < self.inner.budget`
    ///   2. free slots (`budget - active_children - total_draining_children`) > `reserve_slots`
    /// Returns `Ok(None)` immediately when unavailable without queuing on the FIFO fd.
    pub fn try_acquire(&self, reserve_slots: usize) -> anyhow::Result<Option<JobserverLease>>
}
```
Behavior:
- Lock `self.inner.state`.
- Compute `used = state.current_epoch.active_children.saturating_add(state.total_draining_children)` and `free = self.inner.budget.saturating_sub(used)`.
- If `state.total_draining_children >= self.inner.budget || free <= reserve_slots`: return `Ok(None)`.
- Call `read_one_token_nonblocking(state.current_epoch.async_fd.as_raw_fd())`:
  - `Ok(())` => `state.current_epoch.active_children += 1`; return `Ok(Some(JobserverLease { inner: self.inner.clone(), epoch_id: state.current_epoch.id, fifo_path: state.current_epoch.fifo_path.clone(), released: false }))`.
  - `Err(e) if e.kind() == std::io::ErrorKind::WouldBlock` => return `Ok(None)`.
  - `Err(e)` => return `Err(e.into())`.

#### 3. `src/client/daemon.rs`
- Extend `DaemonRequest`:
  ```rust
  pub enum DaemonRequest {
      AcquireLocalPermit,
      AcquireSpeculativePermit,
      ReleaseLocalPermit { signal_killed: bool },
      ...
  }
  ```
- Extend `DaemonState`:
  - `normal_permit_waiters: Arc<AtomicUsize>`
  - `speculative_notify: Arc<tokio::sync::Notify>`
  - Update the `DaemonState { ... }` struct literal in `run_daemon_with_shutdown` AND in existing unit test `daemon_try_claim_local_slot_prevents_overcommit_and_releases_on_drop` (`src/client/daemon.rs:2272`).
- Update `LocalSlotClaim`:
  - Store `notify: Arc<tokio::sync::Notify>` alongside `counter: Arc<AtomicUsize>`.
  - In `Drop`: `self.counter.fetch_sub(1, Ordering::AcqRel); self.notify.notify_waiters();` (using `Ordering::AcqRel` to pair with `Ordering::Acquire` in `AcquireSpeculativePermit`).
- Add RAII helper guards:
  - `NormalWaiterGuard { counter: Arc<AtomicUsize>, notify: Arc<tokio::sync::Notify> }`: increments `normal_permit_waiters` (`Ordering::AcqRel`) on creation; on `Drop`, decrements `normal_permit_waiters` (`Ordering::AcqRel`) and if previous value was `1` (now `0`), calls `notify.notify_waiters()`.
  - `SpeculativeNotifyOnDrop { notify: Arc<tokio::sync::Notify>, armed: bool }`: starts with `armed: false`, provides `fn arm(&mut self) { self.armed = true; }`; on `Drop`, calls `self.notify.notify_waiters()` ONLY if `self.armed` is `true`. Declare `let mut notify_on_release = SpeculativeNotifyOnDrop::new(...);` BEFORE `lease` and call `notify_on_release.arm();` ONLY AFTER `lease` is acquired (so cancelled pre-acquire waiters never cause a thundering herd, while acquired leases always drop BEFORE `notify_on_release` fires!).
- Handle `DaemonRequest::AcquireLocalPermit`:
  - Declare `let mut notify_on_release = SpeculativeNotifyOnDrop::new(Arc::clone(&state.speculative_notify));`.
  - Wrap `state.jobserver.acquire()` with `let waiter_guard = NormalWaiterGuard::new(...)` (dropped immediately after `acquire()` returns or on UDS EOF).
  - Once `lease` is acquired, call `notify_on_release.arm();`.
- Handle `DaemonRequest::AcquireSpeculativePermit`:
  - Declare `let mut notify_on_release = SpeculativeNotifyOnDrop::new(Arc::clone(&state.speculative_notify));`.
  - Wait loop:
    1. Register `let notified = state.speculative_notify.notified(); tokio::pin!(notified); notified.as_mut().enable();` BEFORE checking conditions (zero missed wakeups).
    2. Call `state.expire_stale_handoff_claims()`.
    3. If `state.normal_permit_waiters.load(Ordering::Acquire) == 0`:
       - Read `reserve = state.pending_local_claims.load(Ordering::Acquire)`.
       - Call `state.jobserver.try_acquire(reserve)`:
         - `Ok(Some(lease))` => break loop with `lease`!
         - `Ok(None)` => fall through to wait.
         - `Err(err)` => send `DaemonResponse::Error { ... }` and return `Ok(())`.
    4. `tokio::select! { biased; () = wait_for_uds_eof(&mut read_half) => return Ok(()), () = &mut notified => continue, () = tokio::time::sleep(Duration::from_millis(50)) => continue }`.
  - Call `notify_on_release.arm();` right after `lease` is acquired.
  - Reuse the exact same grant/release UDS protocol (`LocalPermitGranted { fifo_path }`, wait for `ReleaseLocalPermit { signal_killed }` or EOF, call `release_normal()`/`release_abnormal()`, do NOT call `consume_handoff_claim()`!).
- Add `DaemonClient::acquire_speculative_permit(&self) -> anyhow::Result<LocalPermitHandle>` (identical to `acquire_local_permit` except sending `DaemonRequest::AcquireSpeculativePermit`).

### Steps

1. Update `src/config.rs` with `ClientConfig.speculative_hedge_delay_ms` (default `1000`) and `MANY_RUSTS_HEDGE_DELAY_MS` env override, plus assertions in `config_defaults_and_role_partitioning` and `config_precedence_env_over_toml`.
2. Add `EpochJobserver::try_acquire(&self, reserve_slots: usize)` to `src/jobserver.rs` and unit test `jobserver_try_acquire_nonblocking_and_respects_draining`.
3. Update `src/client/daemon.rs` with `DaemonRequest::AcquireSpeculativePermit`, `normal_permit_waiters`, `speculative_notify`, `NormalWaiterGuard`, `SpeculativeNotifyOnDrop`, `LocalSlotClaim` (`AcqRel` + notify), `DaemonClient::acquire_speculative_permit`, updated test literal, and unit test `daemon_speculative_permit_yields_to_normal_waiters_and_wakes_on_release`.

### Tests
- `config_defaults_and_role_partitioning` & `config_precedence_env_over_toml` updated (`src/config.rs`)
- `jobserver_try_acquire_nonblocking_and_respects_draining` (`src/jobserver.rs` — verifies `reserve_slots` enforcement, `Ok(None)` when full/draining, and normal/abnormal release)
- `daemon_speculative_permit_yields_to_normal_waiters_and_wakes_on_release` (`src/client/daemon.rs` — build `Arc<DaemonState>` with `budget = 1` + `tokio::net::UnixStream::pair()` + `handle_connection`, verifying speculative permit blocks while normal permit is held, does not cut ahead of a queued normal waiter, respects `pending_local_claims`, wakes immediately once normal permits release, and cancels cleanly on UDS drop without leaking)

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(hedging): add jobserver try_acquire and priority-gated AcquireSpeculativePermit`

---

## Phase 2: Wrapper Speculative Race, Staging Rewrite/Materialization & E2E Tests

**Goal:** Race `ExecuteRemote` against a cancel-safe speculative local `rustc` running in an isolated staging `--out-dir` inside `mapping.emit_root`, with `PR_SET_PDEATHSIG` orphan protection, explicit child reaping on remote win, post-`select!` single-writer output promotion & path rewriting, and deterministic E2E tests.

**Edit:**
- `src/client/rewrite.rs`
- `src/client/wrap.rs`
- `tests/m2a_cargo_e2e.rs` (sanitize `MANY_RUSTS_HEDGE_DELAY_MS` in test harness)
- `tests/m2b_daemon_cargo_e2e.rs` (sanitize `MANY_RUSTS_HEDGE_DELAY_MS` + set `MANY_RUSTS_HEDGE_DELAY_MS=0` in `e2e_ctrl_c_shim_kill_cancels_remote_worker_job`)
- `tests/m3_cluster_e2e.rs` (sanitize `MANY_RUSTS_HEDGE_DELAY_MS` + rename `_cancel_rx` -> `cancel_rx` + add 2 deterministic hedging E2E tests)

### Contracts

#### 1. `src/client/rewrite.rs`
Add two reusable helpers (sharing existing `split_line_and_ending`, `rewrite_json_value`, `rewrite_prefixes_boundary_safe`, `escape_makefile_spaces`):
```rust
/// Rewrites `stderr` (plain text and JSON diagnostic/artifact lines) using arbitrary
/// `(from, to)` byte-prefix replacement pairs on path-segment boundaries.
pub fn rewrite_stderr_with_rules(stderr: &[u8], rules: &[(&[u8], &[u8])]) -> Vec<u8>

/// Rewrites a `.d` dep-info file using arbitrary `(from, to)` byte-prefix replacement pairs:
/// - On non-comment lines, BOTH `from` and `to` are Makefile-space-escaped (`escape_makefile_spaces`)
///   so staging paths inside directories containing spaces match `rustc`'s escaped `.d` output.
/// - On `#` comment lines (including `# env-dep:`), unescaped `(from, to)` rules are applied.
pub fn rewrite_dep_info_paths(dep_info: &[u8], rules: &[(&[u8], &[u8])]) -> Vec<u8>
```
Refactor existing `rewrite_stderr` to delegate directly to `rewrite_stderr_with_rules`.

#### 2. `src/client/wrap.rs`
- Add helper `rewrite_args_for_staging_out_dir(args: &[String], cwd: &Path, staging_out_dir: &Path) -> Option<Vec<String>>`:
  - Expands `@<file>` via `crate::client::classify::expand_response_files(args, cwd).ok()?`.
  - Iterates `expanded` up to `--` (building `rewritten_args: Vec<String>` and tracking `double_dash_idx: Option<usize>`):
    - If `arg == "--"`: record `double_dash_idx = Some(rewritten_args.len())`, extend `rewritten_args` with `expanded[i..]` verbatim, and break.
    - Else if `arg == "--out-dir"`: requires `i + 1 < expanded.len()` (else returns `None`), pushes `"--out-dir"` and `staging_str`, marks `found = true`, advances `i += 2`.
    - Else if `arg.starts_with("--out-dir=")`: pushes `format!("--out-dir={staging_str}")`, marks `found = true`, advances `i += 1`.
    - Else if `is_known_two_arg_flag(arg)` (reusing existing `is_known_two_arg_flag`): pushes `expanded[i]` and `expanded[i + 1]` (if present) verbatim so values of two-arg flags are never misread as `--` or `--out-dir`, advances `i += 2`.
    - Else: pushes `expanded[i]`, advances `i += 1`.
  - If `!found`, inserts `["--out-dir", staging_str]` at `double_dash_idx.unwrap_or(0)` in `rewritten_args`.
  - Returns `Some(rewritten_args)`.
- Add `SpeculativeProcessGuard`:
  - Holds `pid: Option<u32>` and abort handles for piped `stdout`/`stderr` reader tasks (synchronous `Drop` safety net if `run_wrap_inner` itself is dropped).
  - On `Drop`, if `let Some(pid) = self.pid.take()` and `pid > 0`, calls `unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };`, and aborts reader handles.
- Add return struct and promotion helper:
  ```rust
  struct SpeculativeCompileResult {
      staging_dir: tempfile::TempDir,
      exit_code: i32,
      stdout: Vec<u8>,
      stderr_raw: Vec<u8>,
  }
  ```
  - `promote_speculative_result(res: SpeculativeCompileResult, emit_root: &Path, dag_store: &DagStore, direct_dep_entries: &[DepEntry]) -> anyhow::Result<WrapOutput>`:
    1. Builds owned staging replacement pairs: `(res.staging_dir.path(), emit_root)` plus `(fs::canonicalize(res.staging_dir.path()), emit_root)` if distinct.
    2. Rewrites `stderr` via `rewrite_stderr_with_rules(&res.stderr_raw, &rules)`.
    3. If `res.exit_code == 0`: walks `res.staging_dir.path()` recursively via `WalkDir::new(res.staging_dir.path()).follow_links(false)`:
       - For every regular file, computes `rel_path` relative to `res.staging_dir.path()`, computes `dest = emit_root.join(rel_path)`, and calls `fs::create_dir_all(dest_parent)?` (for BOTH `.d` and non-`.d` files!).
       - For `.d` files: reads bytes, rewrites via `rewrite_dep_info_paths(&raw, &rules)`, preserves permissions, writes atomically via `NamedTempFile::new_in(dest_parent)` + `persist(&dest)`.
       - For all other files: computes `kind = ArtifactKind::from_path(rel_path)`; if `matches!(kind, ArtifactKind::Rmeta | ArtifactKind::Rlib)`, computes `digest = DagStore::hash_file(entry.path()).ok()`; atomically moves file into `dest` via `fs::rename(entry.path(), &dest)?`; then best-effort persists DAG entry (`if let Some(d) = digest { if let Err(e) = dag_store.record(&d, direct_dep_entries) { tracing::warn!(...); } }`, matching `materialize_remote_outputs` — never records `direct_dep_entries` on `.so`, never fails after `fs::rename`).
    4. Explicitly drops `res.staging_dir` and returns `Ok(WrapOutput { exit_code: res.exit_code, stdout: res.stdout, stderr })`.
- Add `run_speculative_local(..., cancel_rx: tokio::sync::oneshot::Receiver<()>, hedge_started: Arc<AtomicBool>) -> anyhow::Result<SpeculativeCompileResult>`:
  - Pin a single reusable `cancel_fut` at the top: `async fn recv_cancel(rx: oneshot::Receiver<()>) { if rx.await.is_err() { std::future::pending::<()>().await; } }` and `let cancel_fut = recv_cancel(cancel_rx); tokio::pin!(cancel_fut);` (matching `src/worker/executor.rs:137,294-295`), and use `&mut cancel_fut` in all 4 `select!` sites below.
  1. Wait `hedge_delay` selecting on `&mut cancel_fut` (if cancelled during delay, return `Err(anyhow!("hedge cancelled before delay"))` immediately).
  2. Call `dc.acquire_speculative_permit()` selecting on `&mut cancel_fut` (if cancelled while waiting, drop permit future cleanly and return `Err`).
  3. Set `hedge_started.store(true, Ordering::Release)`.
  4. Ensure `mapping.emit_root` exists (`fs::create_dir_all`) and create `staging_dir = tempfile::Builder::new().prefix(".many-rusts-hedge-").tempdir_in(&mapping.emit_root)`. On error, call `permit.release(false).await` and return `Err`.
  5. Build `staged_args = rewrite_args_for_staging_out_dir(args, cwd, staging_dir.path())`. On `None`, call `permit.release(false).await` and return `Err`.
  6. Resolve `program` identically to `run_local_with_dag`. Build `tokio::process::Command::new(&program)` directly on the persistent Tokio runtime thread:
     - `.args(&staged_args).current_dir(cwd).process_group(0)`
     - If `!inherit_os_env`: `.env_clear().envs(client_env)`
     - Strip `MAKEFLAGS`/`CARGO_MAKEFLAGS`/`MFLAGS`, set `CARGO_MAKEFLAGS=--jobserver-auth=fifo:<permit.fifo_path()>`
     - `.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())`
     - Capture `let parent_pid = unsafe { libc::getpid() };` and set `unsafe { cmd.pre_exec(move || { if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 { return Err(std::io::Error::last_os_error()); } if libc::getppid() != parent_pid { libc::_exit(1); } Ok(()) }); }`.
     - Spawn child; on error, call `permit.release(false).await` and return `Err`.
  7. Spawn concurrent `stdout`/`stderr` reader tasks and wrap `(pid, stdout_abort, stderr_abort)` in `SpeculativeProcessGuard`.
  8. Race `child.wait()` against `&mut cancel_fut` via `tokio::select! { biased; _ = &mut cancel_fut => ..., res = child.wait() => ... }`:
     - **If cancelled:** if `let Some(p) = pid` and `p > 0`, `unsafe { libc::kill(-(p as libc::pid_t), libc::SIGKILL); }`; `let _ = child.wait().await;` (reaps child & waits for LLVM threads to stop writing before `staging_dir` drops!); `pg_guard.disarm_process();`; abort readers; `drop(staging_dir);`; `permit.release(true).await;`; return `Err(anyhow!("hedge cancelled"))`.
     - **If `Err(e)`:** `permit.release(true).await;` and return `Err(e.into())` (`pg_guard` kills process group and aborts readers on drop).
     - **If exited (`Ok(status)`):** `pg_guard.disarm_process();`; `let signal_killed = status.signal().is_some();`; `permit.release(signal_killed).await;` (immediately releasing token right after `child.wait()`, matching `run_local_with_dag`). If `signal_killed`, return `Err`.
  9. Await both `stdout_task` and `stderr_task` (selecting on `&mut cancel_fut` — on cancel, abort readers, drop `staging_dir`, return `Err`), disarm readers, and return `Ok(SpeculativeCompileResult { staging_dir, exit_code: exit_code_from_status(status), stdout, stderr_raw })` (NOTE: does NOT touch `mapping.emit_root` yet!).
- Wire the race inside `run_wrap_inner` when `let Some(dc) = daemon`:
  - Hedging is enabled when `!config.client.colocated_worker && config.client.speculative_hedge_delay_ms > 0`.
  - When disabled: keep the exact existing `dc.execute_remote(...)` code path unchanged.
  - When enabled: scope the race inside an inner block returning `Option<WrapOutput>` using **`Box::pin(...)`** (NOT `tokio::pin!`, so `drop(remote_fut)` actually drops the owned future and closes UDS immediately without `clippy::drop_non_drop`!):
    - `let hedge_started = Arc::new(AtomicBool::new(false));`
    - `let (hedge_cancel_tx, hedge_cancel_rx) = tokio::sync::oneshot::channel();`
    - `let mut remote_fut = Box::pin(dc.execute_remote(&config.client.coordinator_url, &req, &collected.blob_paths, config.client.colocated_worker));`
    - `let mut hedge_fut = Box::pin(run_speculative_local(..., hedge_cancel_rx, Arc::clone(&hedge_started)));`
    - Helper `try_finalize_remote(...) -> Option<WrapOutput>` encapsulates the existing `Completed` materialization / `should_fallback_on_compile_error` check (returning `Some(out)` on usable remote result, `None` when fallback is needed).
    - `tokio::select!`:
      - Branch 1 (`remote_res = &mut remote_fut`):
        - Call `try_finalize_remote(remote_res, ...)` first (safe because `run_speculative_local` only writes to `staging_dir` and never touches `mapping.emit_root`).
        - If `Some(out)`: send `let _ = hedge_cancel_tx.send(()); let _ = hedge_fut.await;` so any running speculative `rustc` is killed, reaped, its `staging_dir` removed, and its permit released cleanly before returning `Some(out)`.
        - If `None` (`Fallback`, `Err`, `EnvDepMismatch`, or fallback compile error):
          - `drop(remote_fut);`
          - If `hedge_started.load(Ordering::Acquire)`: await `hedge_fut.await`; if `Ok(spec_res)` => match `promote_speculative_result(...)` returning `Some(out)` on `Ok`, or logging `tracing::warn!(error = %err, "failed to promote speculative local outputs; falling back locally")` and returning `None` on `Err`.
          - Else: `let _ = hedge_cancel_tx.send(()); let _ = hedge_fut.await;` (returns immediately since `hedge_fut` is only sleeping or waiting on UDS), return `None` (so caller runs `run_local_with_dag` immediately!).
      - Branch 2 (`hedge_res = &mut hedge_fut`):
        - Match `hedge_res`:
          - `Ok(spec_res)` =>
            - `drop(remote_fut);` (immediately closes remote UDS stream → daemon cancels gRPC `Execute` → Coordinator sends `CancelJob` → Worker kills straggler `rustc`!)
            - Call `promote_speculative_result(spec_res, &mapping.emit_root, &dag_store, &resolved_deps.direct_dep_entries)`: on `Ok(out)` return `Some(out)`; on `Err(err)` log `tracing::warn!(error = %err, "failed to promote speculative local outputs; falling back locally")` and return `None`.
          - `Err(err)` =>
            - Log debug, await `remote_fut.await`, and return `try_finalize_remote(...)`!
    - After the scoped block: if `Some(out)`, return `Ok(out)`; else run `run_local_with_dag(...)` (with `hedge_fut` and `remote_fut` already completely dropped!).

### Steps

1. Update `src/client/rewrite.rs`: add `rewrite_stderr_with_rules` and `rewrite_dep_info_paths` (escaping BOTH `from` and `to` on non-comment `.d` lines), refactor `rewrite_stderr`, and add unit test `rewrite_dep_info_paths_and_stderr_rules_handle_spaces_and_json`.
2. Update `src/client/wrap.rs`: implement `rewrite_args_for_staging_out_dir`, `SpeculativeProcessGuard`, `SpeculativeCompileResult`, `promote_speculative_result`, `run_speculative_local`, and the `Box::pin` `tokio::select!` race in `run_wrap_inner`, plus unit test `wrap_rewrite_args_for_staging_out_dir_handles_variants_and_rsp`.
3. Update `tests/m2a_cargo_e2e.rs` and `tests/m2b_daemon_cargo_e2e.rs` (`SANITIZED_ENV_VARS` includes `MANY_RUSTS_HEDGE_DELAY_MS`; set `MANY_RUSTS_HEDGE_DELAY_MS=0` in `e2e_ctrl_c_shim_kill_cancels_remote_worker_job`).
4. Update `tests/m3_cluster_e2e.rs`: add `MANY_RUSTS_HEDGE_DELAY_MS` to `SANITIZED_ENV_VARS`, expose `cancel_rx` on `MockWorkerHandle`, and add 2 deterministic E2E tests:
   - `e2e_speculative_hedge_beats_stalled_worker_and_cancels_remote`: Connects a mock worker advertising `discover_toolchains()` with `speed_score = 0.0` (uncalibrated, so `PreferLocal` does not fire and the job actually dispatches remotely!) that accepts `AssignJob` and stalls forever. Runs `many-rusts wrap rustc --emit=dep-info,link ...` with `MANY_RUSTS_HEDGE_DELAY_MS=200` (and isolated `TempDir` + daemon). Asserts build completes in < 5s with `exit_code == 0`, valid `.rlib` + `.d` on disk (zero `.many-rusts-hedge-` path leaks in `.d`, zero lingering `.many-rusts-hedge-*` dirs), and mock worker receives `CancelJob` for the stalled `job_id`.
   - `e2e_speculative_hedge_killed_cleanly_when_remote_wins`: Uses a fake `rustc` script named `rustc` (handling `-V`, `-vV`, `--print sysroot` by delegating to real `rustc`, and blocking on compile until killed) + mock worker advertising `discover_toolchains()` with `speed_score = 0.0`. Runs `many-rusts wrap <fake_rustc> ...` with `MANY_RUSTS_HEDGE_DELAY_MS=50` and `MANY_RUSTS_MAX_LOCAL_JOBS=2`. Waits until a `.many-rusts-hedge-*` directory appears in `out_dir` (proving the speculative local hedge actually started!), then completes the remote job on the mock worker with a real pre-compiled `.rlib` blob in CAS. Asserts build succeeds (`exit_code == 0`), `action_cache_entries >= 1` (proving remote won!), zero `.many-rusts-hedge-*` directories remain in `out_dir`, and acquiring `2` local permits afterward succeeds cleanly (proving full jobserver recovery).

### Tests
- `rewrite_dep_info_paths_and_stderr_rules_handle_spaces_and_json` (`src/client/rewrite.rs`)
- `wrap_rewrite_args_for_staging_out_dir_handles_variants_and_rsp` (`src/client/wrap.rs`)
- `e2e_speculative_hedge_beats_stalled_worker_and_cancels_remote` (`tests/m3_cluster_e2e.rs`)
- `e2e_speculative_hedge_killed_cleanly_when_remote_wins` (`tests/m3_cluster_e2e.rs`)

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes (all unit + M1 + M2a + M2b + M3 + hedging tests).
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `RUSTUP_TOOLCHAIN=stable cargo check --all-targets` passes with 0 warnings.

### Commit
`feat(hedging): race speculative local rustc against remote stragglers with atomic staging promotion`
