# Plan M8f — Async Fire-and-Forget C-Cache Uploads, 3-Tier Upload Priority & `CARGO_BIN_EXE_*` Support

## Summary

Milestone M8f eliminates two post-M8 WAN and integration-test regressions without changing the gRPC protobuf wire protocol: (1) allowlisting `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` verbatim in `src/client/env.rs` so `cargo test --no-run` integration tests using `env!("CARGO_BIN_EXE_...")` compile remotely in parallel instead of falling back locally and hydrating BwoB stubs; (2) adding a 3-tier `UploadScheduler` (`Foreground > Prewarm > BackgroundCacheWrite`) plus smallest-first blob ordering inside `upload_missing_blobs_from_paths`, and converting `many-rusts-cc` / `PutCObject` uploads to `std::fs::copy`-snapshotted async fire-and-forget writes (default enabled via `client.async_c_cache_puts`) with bounded concurrency, idle-timeout & lease-renewal safety, and `Shutdown` draining so cold C-heavy builds no longer stall on WAN C-cache uploads.

## Prerequisites

- Base commit: `fcfaf57` (`main`, post-M8b/M8d/M8a/M8c-1).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`, `macbook-m4-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M8_WAN_AND_CACHING.md` §3.6, §4 (D9), §5, §6
- `src/client/env.rs` lines 1–95 (`is_allowlisted_cargo_env`, `is_path_cargo_env`, `collect_normalized_env`)
- `src/config.rs` lines 24–91 (`ClientConfig`), lines 430–460 (env overrides)
- `src/client/trace.rs` lines 55–90 (`TraceRecord` schema: `outcome`, `crate_type`, `fallback_reason`)
- `src/client/daemon.rs`:
  - Imports & `STAGING_FILE_PREFIX` (lines 1–75)
  - `DaemonRequest::PutCObject` (lines 248–257)
  - `DaemonState` (lines 1401–1444) and `run_daemon_with_shutdown` initialization + event loop (`idle_tick`, `lease_tick`, exit cleanup, lines 2481–2720)
  - `Notify::notified()` + `tokio::pin!(notified); notified.as_mut().enable();` pattern (lines 2809–2813)
  - `spawn_sysroot_prewarm` (lines 2340–2415)
  - `handle_connection` `PutCObject` & `Shutdown` arms (lines 3656–3685)
  - `handle_put_c_object` (lines 3869–4081)
  - `upload_missing_blobs_from_paths` (lines 5882–6250), its 4 production callers (lines 2382, 4872, 5297, 5755), and its 11 unit-test callers (lines 9056, 9080, 11157, 11634, 11683, 11702, 11730, 11747, 15498, 15920, 17533)
  - `DaemonClient::for_socket` (line 7793) and `DaemonClient::put_c_object` (lines 8563–8601)
  - Existing `DaemonState` test initializers (`upload_sem` at lines 9203, 9301, 9473, 10319)
- `src/client/cc_wrap.rs` lines 1140–1170 (`put_c_object` call site)
- `tests/m8c1_cc_action_cache_e2e.rs` lines 85–110 (`SANITIZED_ENV_VARS`), 1000–1095, 1096–1205, 1206–1372, 1373–1455, 1518–1592

## What it is, and what it is not

**What works when done:**
- `cargo test --no-run` integration tests containing `env!("CARGO_BIN_EXE_<bin>")` and `env!("CARGO_TARGET_TMPDIR")` compile remotely across workers with zero local fallback and execute the built local binary cleanly.
- Foreground Rust crate uploads (`Tier 0`) preempt both `PrewarmSysroot` (`Tier 1`) and background `PutCObject` (`Tier 2`) uploads, `Prewarm` preempts `BackgroundCacheWrite`, and within any upload wave small blobs/batches upload ahead of large (`> 8 MiB`) streaming blobs.
- `many-rusts-cc` / `many-rusts-cxx` cache writes snapshot the `.o` file via `std::fs::copy` (kernel `copy_file_range` / CoW reflink where supported — completely isolated from both in-place `O_TRUNC` overwrites and unlinks) into `staging_dir` and return immediately while the daemon uploads in the background under Tier 2 priority (`client.async_c_cache_puts = true` by default).
- `DaemonRequest::Shutdown` and daemon exit drain queued background C-cache puts (up to 5 seconds) before releasing session leases; daemon idle shutdown waits and session leases continue renewing while background puts are in flight.

**Out of scope:**
- Cross-crate Cargo DAG critical-path prioritization (Cargo controls crate scheduling across independent `rustc` processes).
- Remote C/C++ execution on cold misses (M8c-2).
- Native gRPC TLS / bearer-token authentication (M8e).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D3 / D4** | Isolated `c_action_cache` table + `GetCObjectResult` / `PutCObjectResult` RPCs, fail-open on cache write errors. |
| **D6** | Async session-pinned `PrewarmSysroot` runs in the background without blocking foreground crate uploads. |
| **D9** | `std::fs::copy` snapshot + async fire-and-forget `PutCObject` with 3-tier upload priority and verbatim `CARGO_BIN_EXE_*` / `CARGO_TARGET_TMPDIR` forwarding. |

## Versions

No new dependencies are added in M8f.

## Phase dependency graph

```
Phase 8f.1 (src/client/env.rs)   ──┐
                                   ├──▶ Phase 8f.3 (tests/m8f_upload_priority_and_bin_exe_e2e.rs)
Phase 8f.2 (src/config.rs,       ──┘
  src/client/daemon.rs,
  src/client/cc_wrap.rs,
  tests/m8c1_cc_action_cache_e2e.rs)
```

Phases **8f.1** and **8f.2** have completely disjoint **Edit** lists and MAY run in parallel on separate worktrees/branches, then merge before **Phase 8f.3**.

---

## Phase 8f.1 — Verbatim `CARGO_BIN_EXE_*` & `CARGO_TARGET_TMPDIR` Allowlisting

**Goal:** Allowlist `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` verbatim in the client's remote environment collector so integration tests compiled by `cargo test --no-run` execute remotely without failing on `env!("CARGO_BIN_EXE_...")`.

**Edit:**
- `src/client/env.rs`

**Steps:**
1. In `src/client/env.rs`, update `is_allowlisted_cargo_env(key: &str) -> bool`:
   ```rust
   fn is_allowlisted_cargo_env(key: &str) -> bool {
       matches!(
           key,
           "CARGO_CRATE_NAME"
               | "CARGO_BIN_NAME"
               | "CARGO_MANIFEST_DIR"
               | "CARGO_MANIFEST_PATH"
               | "CARGO_MANIFEST_LINKS"
               | "CARGO_PRIMARY_PACKAGE"
               | "OUT_DIR"
               | "RUSTC_BOOTSTRAP"
               | "CARGO_TARGET_TMPDIR"
       ) || key.starts_with("CARGO_PKG_")
           || key.starts_with("CARGO_FEATURE_")
           || key.starts_with("CARGO_CFG_")
           || key.starts_with("CARGO_BIN_EXE_")
   }
   ```
2. Verify `is_path_cargo_env(key: &str)` does **not** match `CARGO_BIN_EXE_*` or `CARGO_TARGET_TMPDIR` — both must pass through verbatim (preserving the exact client target path embedded into the test binary, and keeping `action_key` distinct across different client target directories).
3. Add unit tests in `src/client/env.rs` under `#[cfg(test)] mod tests`.

**Tests:**
- `allowlists_cargo_bin_exe_and_target_tmpdir_verbatim`: pass `CARGO_BIN_EXE_many-rusts`, `CARGO_BIN_EXE_app_bin`, and `CARGO_TARGET_TMPDIR` with paths nested *under* `manifest_dir` (e.g., `manifest_dir.join("target/debug/app_bin")`, `manifest_dir.join("target/tmp/app-123")`) alongside `CARGO_MANIFEST_DIR` and `OUT_DIR` into `collect_normalized_env`; assert `CARGO_BIN_EXE_*` and `CARGO_TARGET_TMPDIR` are preserved verbatim (not rewritten to `/__many_rusts__/src/...` or `/__many_rusts__/out/...`), while `CARGO_MANIFEST_DIR` and `OUT_DIR` remain normalized to `/__many_rusts__/src` and `/__many_rusts__/out`.
- `distinct_cargo_bin_exe_paths_produce_distinct_normalized_env`: assert two invocations differing only in `CARGO_BIN_EXE_app_bin` produce different normalized `EnvVar` lists (ensuring sound Action Cache key separation).

**Done when:**
- `cargo test --lib client::env::tests` passes.
- `cargo clippy --lib --tests -- -D warnings` passes with zero warnings.

**Commit:** `m8f: allowlist CARGO_BIN_EXE_* and CARGO_TARGET_TMPDIR verbatim for remote integration tests`

---

## Phase 8f.2 — 3-Tier Upload Priority Scheduler, Smallest-First Wave Ordering & Async Fire-and-Forget `PutCObject`

**Goal:** Add a 3-tier upload priority scheduler (`Foreground > Prewarm > BackgroundCacheWrite`), smallest-first ordering inside `upload_missing_blobs_from_paths`, and `std::fs::copy`-snapshotted async fire-and-forget `PutCObject` with bounded concurrency, idle-timeout & lease-renewal safety, and `Shutdown` draining.

**Edit:**
- `src/config.rs`
- `src/client/daemon.rs`
- `src/client/cc_wrap.rs`
- `tests/m8c1_cc_action_cache_e2e.rs`

**Contracts:**

1. **`src/config.rs`:**
   - Add to `ClientConfig`:
     ```rust
     pub async_c_cache_puts: bool,
     ```
     Default: `true`.
   - In `Config::load_with_env`:
     ```rust
     if let Some(val) = env("MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS") {
         config.client.async_c_cache_puts =
             parse_env_bool("MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS", &val)?;
     }
     ```

2. **`src/client/daemon.rs` — UDS request field & imports:**
   - Import `OwnedSemaphorePermit` from `tokio::sync` (line 16).
   - Add `#[serde(default)] async_mode: bool` to `DaemonRequest::PutCObject`:
     ```rust
     PutCObject {
         coordinator_url: String,
         cache_key: String,
         exit_code: i32,
         stdout: Vec<u8>,
         stderr: Vec<u8>,
         object_path: PathBuf,
         rel_path: String,
         #[serde(default)]
         async_mode: bool,
     },
     ```
   - Keep `DaemonClient::put_c_object(...)` signature unchanged (delegating with `async_mode: false` so existing synchronous unit tests remain exact), and add:
     ```rust
     #[allow(clippy::too_many_arguments)]
     pub async fn put_c_object_with_mode(
         &self,
         coordinator_url: &str,
         cache_key: &str,
         exit_code: i32,
         stdout: Vec<u8>,
         stderr: Vec<u8>,
         object_path: &Path,
         rel_path: &str,
         async_mode: bool,
     ) -> anyhow::Result<bool>
     ```

3. **`src/client/daemon.rs` — 3-Tier `UploadScheduler` (race-free `tokio::pin!` + `.enable()`):**
   ```rust
   const MAX_CONCURRENT_BG_C_PUTS: usize = 2;
   const MAX_QUEUED_BG_C_PUTS: usize = 128;
   const BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

   #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   enum UploadPriority {
       Foreground,
       Prewarm,
       BackgroundCacheWrite,
   }

   struct UploadScheduler {
       upload_sem: Arc<Semaphore>,
       bg_c_put_sem: Arc<Semaphore>,
       foreground_active: AtomicUsize,
       prewarm_active: AtomicUsize,
       notify: Notify,
   }

   struct ActiveTierGuard {
       scheduler: Arc<UploadScheduler>,
       tier: UploadPriority,
   }

   impl Drop for ActiveTierGuard {
       fn drop(&mut self) {
           let prev = match self.tier {
               UploadPriority::Foreground => {
                   self.scheduler.foreground_active.fetch_sub(1, Ordering::AcqRel)
               }
               UploadPriority::Prewarm => {
                   self.scheduler.prewarm_active.fetch_sub(1, Ordering::AcqRel)
               }
               UploadPriority::BackgroundCacheWrite => return,
           };
           if prev == 1 {
               self.scheduler.notify.notify_waiters();
           }
       }
   }

   struct UploadPermit {
       _upload: OwnedSemaphorePermit,
       _bg: Option<OwnedSemaphorePermit>,
       _tier_guard: Option<ActiveTierGuard>,
   }

   impl UploadScheduler {
       fn new(max_concurrent_uploads: usize, max_concurrent_bg_c_puts: usize) -> Arc<Self> {
           Arc::new(Self {
               upload_sem: Arc::new(Semaphore::new(max_concurrent_uploads)),
               bg_c_put_sem: Arc::new(Semaphore::new(max_concurrent_bg_c_puts)),
               foreground_active: AtomicUsize::new(0),
               prewarm_active: AtomicUsize::new(0),
               notify: Notify::new(),
           })
       }

       async fn acquire(self: &Arc<Self>, priority: UploadPriority) -> Option<UploadPermit> {
           match priority {
               UploadPriority::Foreground => {
                   self.foreground_active.fetch_add(1, Ordering::AcqRel);
                   let tier_guard = ActiveTierGuard {
                       scheduler: Arc::clone(self),
                       tier: UploadPriority::Foreground,
                   };
                   let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                   Some(UploadPermit {
                       _upload: upload,
                       _bg: None,
                       _tier_guard: Some(tier_guard),
                   })
               }
               UploadPriority::Prewarm => {
                   // Register `prewarm_active` BEFORE waiting on `foreground_active` so Tier 2
                   // (`BackgroundCacheWrite`) cannot jump ahead of a waiting Tier 1 (`Prewarm`)
                   // when `foreground_active` drops to 0.
                   self.prewarm_active.fetch_add(1, Ordering::AcqRel);
                   let tier_guard = ActiveTierGuard {
                       scheduler: Arc::clone(self),
                       tier: UploadPriority::Prewarm,
                   };
                   loop {
                       let notified = self.notify.notified();
                       tokio::pin!(notified);
                       notified.as_mut().enable();
                       if self.foreground_active.load(Ordering::Acquire) == 0 {
                           let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                           if self.foreground_active.load(Ordering::Acquire) == 0 {
                               return Some(UploadPermit {
                                   _upload: upload,
                                   _bg: None,
                                   _tier_guard: Some(tier_guard),
                               });
                           }
                           drop(upload);
                           continue;
                       }
                       notified.await;
                   }
               }
               UploadPriority::BackgroundCacheWrite => {
                   let bg = self.bg_c_put_sem.clone().acquire_owned().await.ok()?;
                   loop {
                       let notified = self.notify.notified();
                       tokio::pin!(notified);
                       notified.as_mut().enable();
                       if self.foreground_active.load(Ordering::Acquire) == 0
                           && self.prewarm_active.load(Ordering::Acquire) == 0
                       {
                           let upload = self.upload_sem.clone().acquire_owned().await.ok()?;
                           if self.foreground_active.load(Ordering::Acquire) == 0
                               && self.prewarm_active.load(Ordering::Acquire) == 0
                           {
                               return Some(UploadPermit {
                                   _upload: upload,
                                   _bg: Some(bg),
                                   _tier_guard: None,
                               });
                           }
                           drop(upload);
                           continue;
                       }
                       notified.await;
                   }
               }
           }
       }
   }
   ```

4. **`src/client/daemon.rs` — `DaemonState` fields & `std::fs::copy` snapshot / drain helpers:**
   - Replace `upload_sem: Arc<Semaphore>` on `DaemonState` with:
     ```rust
     upload_scheduler: Arc<UploadScheduler>,
     bg_c_put_queue_sem: Arc<Semaphore>,
     bg_c_puts_in_flight: AtomicUsize,
     bg_c_puts_notify: Notify,
     ```
     Initialize with `UploadScheduler::new(MAX_CONCURRENT_CAS_TRANSFERS, MAX_CONCURRENT_BG_C_PUTS)`, `Semaphore::new(MAX_QUEUED_BG_C_PUTS)`, `AtomicUsize::new(0)`, `Notify::new()` in `run_daemon_with_shutdown` AND in the 4 unit-test `DaemonState` initializers (lines ~9203, 9301, 9473, 10319).
   - Snapshot helper (using `std::fs::copy` so in-place `O_TRUNC` overwrites by subsequent `cc -c -o` calls can never mutate the snapshot inode):
     ```rust
     struct UnlinkOnDrop(PathBuf);
     impl Drop for UnlinkOnDrop {
         fn drop(&mut self) {
             let _ = std::fs::remove_file(&self.0);
         }
     }

     fn snapshot_c_object_for_background(
         object_path: &Path,
         staging_dir: &Path,
     ) -> anyhow::Result<UnlinkOnDrop> {
         let meta = std::fs::symlink_metadata(object_path)?;
         anyhow::ensure!(meta.is_file(), "C object path is not a regular file");
         anyhow::ensure!(
             meta.len() <= MAX_CLIENT_C_OBJECT_UPLOAD_BYTES,
             "C object size {} exceeds upload cap {}",
             meta.len(),
             MAX_CLIENT_C_OBJECT_UPLOAD_BYTES
         );
         std::fs::create_dir_all(staging_dir)?;
         let snapshot_path = staging_dir.join(format!(
             "{STAGING_FILE_PREFIX}{}-bg-c-{}",
             std::process::id(),
             uuid::Uuid::new_v4()
         ));
         if let Err(err) = std::fs::copy(object_path, &snapshot_path) {
             let _ = std::fs::remove_file(&snapshot_path);
             return Err(err.into());
         }
         Ok(UnlinkOnDrop(snapshot_path))
     }
     ```
   - In-flight guard & drain method (with `tokio::pin!` + `.enable()`):
     ```rust
     struct BgCPutInFlightGuard {
         state: Arc<DaemonState>,
         _queue_permit: OwnedSemaphorePermit,
     }

     impl Drop for BgCPutInFlightGuard {
         fn drop(&mut self) {
             // Update `last_activity` BEFORE decrementing `bg_c_puts_in_flight` so `idle_tick`
             // never observes `bg_c_puts_in_flight == 0` with a stale `last_activity`.
             *self
                 .state
                 .last_activity
                 .lock()
                 .unwrap_or_else(|p| p.into_inner()) = Instant::now();
             let prev = self.state.bg_c_puts_in_flight.fetch_sub(1, Ordering::AcqRel);
             if prev == 1 {
                 self.state.bg_c_puts_notify.notify_waiters();
             }
         }
     }
     ```
     ```rust
     async fn drain_background_c_puts(&self, timeout: Duration) {
         let _ = tokio::time::timeout(timeout, async {
             loop {
                 let notified = self.bg_c_puts_notify.notified();
                 tokio::pin!(notified);
                 notified.as_mut().enable();
                 if self.bg_c_puts_in_flight.load(Ordering::Acquire) == 0 {
                     return;
                 }
                 notified.await;
             }
         })
         .await;
     }
     ```

**Steps:**
1. Update `src/config.rs` with `ClientConfig.async_c_cache_puts` (default `true`) and `MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS` env parsing, plus unit test in `src/config.rs`.
2. In `src/client/daemon.rs`:
   - Add `OwnedSemaphorePermit` import and implement `UploadPriority`, `UploadScheduler`, `ActiveTierGuard`, `UploadPermit`, `UnlinkOnDrop`, `snapshot_c_object_for_background`, `BgCPutInFlightGuard`, and `DaemonState::drain_background_c_puts`.
   - Replace `state.upload_sem` with `state.upload_scheduler` (and add `bg_c_put_queue_sem`, `bg_c_puts_in_flight`, `bg_c_puts_notify`) in `DaemonState`, `run_daemon_with_shutdown`, and the 4 test initializers (lines ~9203, 9301, 9473, 10319).
   - Add `priority: UploadPriority` parameter to `upload_missing_blobs_from_paths`:
     - Pass `UploadPriority::Prewarm` from `spawn_sysroot_prewarm` (line 2382).
     - Pass `UploadPriority::Foreground` from the 3 production callers in `handle_execute_remote` / `handle_execute_shards` (lines 4872, 5297, 5755).
     - Pass `UploadPriority::Foreground` from all 11 unit-test callers in `src/client/daemon.rs` (lines 9056, 9080, 11157, 11634, 11683, 11702, 11730, 11747, 15498, 15920, 17533).
     - Right after building `owned: Vec<OwnedUploadItem>` (before splitting into `streaming_files` and `batches`), sort `owned.sort_by_key(|item| item.est_bytes);`.
     - Run the `for batch in batches` loop **before** the `for (digest, path, est_bytes, guard) in streaming_files` loop, and acquire `let Some(permit) = state.upload_scheduler.acquire(priority).await else { ... continue; };` **before** `tokio::spawn` in both loops, moving `let _permit = permit;` into the spawned task (avoiding Tokio multi-thread LIFO-slot inversion so small batches deterministically acquire permits ahead of `> 8 MiB` streaming files while preserving full `MAX_CONCURRENT_CAS_TRANSFERS` concurrency; if `upload_missing_blobs_from_paths` is cancelled while awaiting a permit, `InFlightUploadGuard::drop` cleans up `in_flight_uploads` and wakes waiters).
   - Update `handle_put_c_object`:
     - Acquire the Tier 2 permit **once** right after `if state.is_c_object_cache_unsupported(coordinator_url, channel_gen)` (line 3895, **before** `hash_file_streaming`), holding `_permit` through `exec_client.put_c_object_result(put_req).await`:
       ```rust
       let Some(_permit) = state
           .upload_scheduler
           .acquire(UploadPriority::BackgroundCacheWrite)
           .await
       else {
           return DaemonResponse::CObjectStored { stored: false };
       };
       ```
     - Remove the inner `state.upload_sem.acquire().await` at line 3979 (now both `<= 256 KiB` inline puts AND `> 256 KiB` CAS streaming puts respect `UploadPriority::BackgroundCacheWrite` and the `MAX_CONCURRENT_BG_C_PUTS = 2` cap!).
   - Update `handle_connection`'s `DaemonRequest::PutCObject` arm:
     - If `!async_mode`: call `handle_put_c_object(&state, ...).await` synchronously as before and write the response.
     - If `async_mode`:
       1. Fast-reject if `exit_code != 0 || stdout.len() > MAX_C_OBJECT_STDIO_BYTES || stderr.len() > MAX_C_OBJECT_STDIO_BYTES` → reply `CObjectStored { stored: false }`.
       2. Fast-reject if `state.channels.lock().await.get(&coordinator_url)` already has a `channel_gen` where `state.is_c_object_cache_unsupported(&coordinator_url, channel_gen)` is true → reply `CObjectStored { stored: false }`.
       3. Try `let Ok(queue_permit) = state.bg_c_put_queue_sem.clone().try_acquire_owned() else { ... }` → if queue is saturated, log `tracing::debug!` and reply `CObjectStored { stored: false }`.
       4. Snapshot `object_path` via `tokio::task::spawn_blocking(move || snapshot_c_object_for_background(&object_path, &staging_dir)).await`. On error, log `tracing::debug!` and reply `CObjectStored { stored: false }`.
       5. Increment `state.bg_c_puts_in_flight.fetch_add(1, Ordering::AcqRel)` and construct `in_flight_guard = BgCPutInFlightGuard { state: Arc::clone(&state), _queue_permit: queue_permit }`.
       6. Spawn the background task with **panic-safe LIFO drop ordering** (bind `_in_flight_guard` first, then `_snapshot` second at the top of `async move`, so reverse-declaration drop order guarantees `_snapshot` unlinks the staging file **before** `_in_flight_guard` decrements `bg_c_puts_in_flight` to `0` and wakes `Shutdown`, even on unwind):
          ```rust
          let bg_state = Arc::clone(&state);
          tokio::spawn(async move {
              let _in_flight_guard = in_flight_guard;
              let _snapshot = snapshot;
              let snapshot_path = _snapshot.0.clone();
              let _ = handle_put_c_object(
                  &bg_state,
                  &coordinator_url,
                  cache_key,
                  exit_code,
                  stdout,
                  stderr,
                  snapshot_path,
                  rel_path,
              )
              .await;
          });
          ```
       7. Immediately reply `DaemonResponse::CObjectStored { stored: true }`.
   - Update daemon idle timeout, lease renewal, and shutdown paths in `run_daemon_with_shutdown`:
     - In `idle_tick` (line 2669): require `state.active_conns.load(Ordering::SeqCst) == 0 && state.bg_c_puts_in_flight.load(Ordering::Acquire) == 0` before checking `last_activity.elapsed() >= idle_timeout`.
     - In `lease_tick` (line 2691): renew leases when `state.active_conns.load(Ordering::SeqCst) > 0 || state.bg_c_puts_in_flight.load(Ordering::Acquire) > 0 || last_elapsed < Duration::from_secs(60)`.
     - In `DaemonRequest::Shutdown` (line 3679): call `state.drain_background_c_puts(BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT).await` BEFORE flushing `crate_times`, sending `ShutdownAck`, and signaling `rpc_shutdown_tx`.
     - After the accept loop exits (before `state.release_all_session_leases().await` at line 2714): call `state.drain_background_c_puts(BG_C_PUT_SHUTDOWN_DRAIN_TIMEOUT).await`.
   - Add `DaemonClient::put_c_object_with_mode` and have `DaemonClient::put_c_object` delegate with `async_mode = false`.
3. In `src/client/cc_wrap.rs`:
   - Change `dc.put_c_object(...)` (line 1151) to `dc.put_c_object_with_mode(..., config.client.async_c_cache_puts)`.
4. In `tests/m8c1_cc_action_cache_e2e.rs`:
   - Add `"MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS"` to `SANITIZED_ENV_VARS` (lines 95–108).
   - Move `env1.shutdown_daemon().await;` / `env.shutdown_daemon().await;` to drain background C-cache puts deterministically **immediately before** inspecting `proxy.recorded_get_c_objects().await` / `proxy.recorded_put_c_objects().await` in all 5 tests (removing the duplicate shutdown at the end of each test where `env1`/`env` was already shut down):
     1. `m8c1_e2e_cc_warm_ac_hit_across_clean_target_dirs_and_isolated_from_rust_ac` (before line 1025)
     2. `m8c1_e2e_large_c_object_over_256kib_streams_via_cas` (before line 1156, before `puts1 = proxy.recorded_put_c_objects().await`)
     3. `m8c1_e2e_date_time_asm_and_depfile_edge_cases` (before line 1298)
     4. `m8c1_e2e_policy_caps_client_opt_out_and_user_cc_preserved` subtests `4a` (before line 1403) and `4b` (before line 1439)
     5. `m8c1_e2e_legacy_coordinator_unimplemented_falls_back_locally` (before line 1577)

**Tests:**
- `config::tests::async_c_cache_puts_defaults_true_and_env_overrides`: verify default `true`, TOML `async_c_cache_puts = false`, env `MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS=0` → `false`, env `"1"`/`"true"` overriding TOML `false`, and invalid env value errors.
- `client::daemon::tests::upload_scheduler_enforces_three_tier_priority`:
  1. Hold a `Foreground` permit on `UploadScheduler::new(4, 2)`; spawn a `Prewarm` waiter and a `BackgroundCacheWrite` waiter, and poll `tokio::task::yield_now().await` (bounded by a short timeout) until `scheduler.prewarm_active.load(Ordering::Acquire) == 1 && scheduler.bg_c_put_sem.available_permits() == 1` (deterministically proving both entered their wait loops); assert neither acquires while `Foreground` is held.
  2. Drop the `Foreground` permit; assert `Prewarm` acquires while `BackgroundCacheWrite` **still** waits while `Prewarm` is held (proving `prewarm_active` prevented Tier 2 from jumping ahead).
  3. Drop `Prewarm`; assert `BackgroundCacheWrite` acquires.
  4. Hold 2 `BackgroundCacheWrite` permits; assert a 3rd `BackgroundCacheWrite` waits even though `upload_sem` has 4 slots, while a `Foreground` request still acquires immediately.
- `client::daemon::tests::upload_missing_blobs_orders_small_batches_before_large_streaming_files`: using a mock CAS server recording arrival order and `let mut state = make_daemon_state_for_test(dir.path()); Arc::get_mut(&mut state).unwrap().upload_scheduler = UploadScheduler::new(1, 1);`, call `upload_missing_blobs_from_paths` with one `> 8 MiB` file (`ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES + 4096`) and two small files (`1 KiB`, `4 KiB`) listed with the large file **first** in `missing_digests`; assert the small batch uploads before the `> 8 MiB` streaming file.
- `client::daemon::tests::snapshot_c_object_protects_against_source_overwrite_and_unlinks_on_drop`: create a file, call `snapshot_c_object_for_background`, overwrite the original file in-place (`std::fs::write(&orig, b"corrupted")`) AND delete it (`std::fs::remove_file(&orig)`), assert snapshot still contains the original bytes, drop `UnlinkOnDrop`, assert snapshot file is removed from disk.
- Existing `tests/m8c1_cc_action_cache_e2e.rs` (5/5) all pass under default `async_c_cache_puts = true`.

**Done when:**
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --test m8c1_cc_action_cache_e2e` passes (5/5).
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8f: add 3-tier upload priority scheduler and async fire-and-forget PutCObject`

---

## Phase 8f.3 — End-to-End Tests for Async `PutCObject`, Upload Ordering & `CARGO_BIN_EXE_*`

**Goal:** Add dedicated end-to-end tests proving (1) `cargo test --no-run` integration tests using `env!("CARGO_BIN_EXE_...")` and `env!("CARGO_TARGET_TMPDIR")` compile remotely with zero local fallback under BwoB and execute cleanly, and (2) async `PutCObject` returns immediately without blocking on a slow Coordinator, survives immediate in-place `.o` overwrite/deletion via snapshot, and drains cleanly on `Shutdown` with zero leaked staging files.

**Edit:**
- `tests/m8f_upload_priority_and_bin_exe_e2e.rs` (new)

**Steps:**
1. Create `tests/m8f_upload_priority_and_bin_exe_e2e.rs` gated with `#![cfg(unix)]`. Place all Test 1-only helpers, constants, `TestCoordinator` methods/fields (`coord_url`, `status()`, `wait_for_worker_sysroot_lld_ready`), and imports (`RealWorkerHandle`, `ClientTestEnv`, `MANY_RUSTS_BIN`, `SANITIZED_ENV_VARS`, `run_worker_with_shutdown_with_driver_exe`, `TraceRecord`, etc.) inside a `#[cfg(all(target_os = "linux", target_env = "gnu"))] mod bin_exe_e2e { ... }` submodule (or gate Test 1-only fields/methods with `#[cfg(all(target_os = "linux", target_env = "gnu"))]`) so `cargo clippy --all-targets -- -D warnings` passes cleanly on macOS as well as Linux `x86_64` / `aarch64`.
2. Inside `mod bin_exe_e2e`, implement **Test 1 — `m8f_e2e_cargo_test_no_run_bin_exe_compiles_remotely`**:
   - Create a temporary Cargo package `bin_exe_demo` with:
     - `src/main.rs`: prints `"bin-exe-hello:42"`
     - `tests/cli_integration.rs`: reads `env!("CARGO_BIN_EXE_bin_exe_demo")` and `env!("CARGO_TARGET_TMPDIR")`, asserts `CARGO_TARGET_TMPDIR` is non-empty, spawns `Command::new(env!("CARGO_BIN_EXE_bin_exe_demo"))`, asserts stdout is `"bin-exe-hello:42\n"`.
   - Start Coordinator + Worker (with `run_worker_with_shutdown_with_driver_exe` so BwoB `ClientVirtualSysroot` linking is supported), await `coord.wait_for_worker_sysroot_lld_ready(&worker_id).await` before running Cargo, and use a `ClientTestEnv` with `MANY_RUSTS_COLOCATED_WORKER=1` (matching `m8b` so Coordinator does not advise `TryLocal`) whose `SANITIZED_ENV_VARS` also clears `MANY_RUSTS_TRACE_FILE`, `MANY_RUSTS_CLIENT_CACHE_C_COMPILES`, and `MANY_RUSTS_CLIENT_ASYNC_C_CACHE_PUTS`.
   - Run `many-rusts --config <cfg> --bwob cargo test --no-run` with `MANY_RUSTS_TRACE_FILE=<trace_path>` and `MANY_RUSTS_CLIENT_CACHE_C_COMPILES=0`.
   - Deserialize `<trace_path>` JSONL lines into `many_rusts::client::trace::TraceRecord`:
     - Assert there is a record with `crate_name.as_deref() == Some("cli_integration")` and `crate_type.as_deref() == Some("test")` whose `outcome` matches `"remote_miss" | "remote_hit" | "sharded"`, `exit_code == 0`, and `fallback_reason.is_none()`.
     - Assert all records for `bin_exe_demo` (including at least one with `crate_type.as_deref() == Some("bin")`) also have remote outcomes, `exit_code == 0`, and `fallback_reason.is_none()`.
   - Run `many-rusts --config <cfg> --bwob cargo test --test cli_integration` and assert exit 0 (proving the remotely compiled test harness executes the local `bin_exe_demo` binary cleanly).
3. Implement **Test 2 — `m8f_e2e_async_put_c_object_non_blocking_snapshot_and_drain`**:
   - Start `TestCoordinator` behind a lightweight proxy (wrapping `ExecutionService` and `CasService`) that sleeps `400ms` before forwarding `PutCObjectResult`.
   - Start the daemon in-process by cloning `cfg` and keeping `_shutdown_tx` alive (`let (_shutdown_tx, shutdown_rx) = oneshot::channel(); let daemon_cfg = cfg.clone(); let daemon_sock = sock_path.clone(); let daemon_task = tokio::spawn(async move { many_rusts::client::daemon::run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await });`), polling `UnixStream::connect(&sock_path)` until ready, and connecting via `DaemonClient::for_socket(&sock_path)`. (Never drop `_shutdown_tx` early — dropping it closes `shutdown_rx` and causes the daemon to exit immediately! Never call `DaemonClient::connect_or_spawn` inside an integration test harness!)
   - Write **two** object files with valid 64-char lowercase hex cache keys (`blake3::hash(b"m8f-large-key").to_hex().to_string()` and `blake3::hash(b"m8f-small-key").to_hex().to_string()`) and safe filenames (`"large.o"`, `"small.o"`):
     1. `large_obj` (`300 KiB`, exceeding `MAX_INLINE_OUTPUT_FILE_BYTES = 256 KiB` so it exercises `FindMissingBlobs` + `UploadBlob` + `PutCObjectResult`), recording its original blake3 digest and byte length.
     2. `small_obj` (`1 KiB`, exercising the inline `PutCObjectResult` path), recording its original blake3 digest and byte length.
   - For each file, call `dc.put_c_object_with_mode(&proxy_url, &cache_key, 0, b"out".to_vec(), Vec::new(), &obj_path, rel_path, true).await`:
     - Assert it returns `Ok(true)` in `< 200ms` (proving it did NOT wait for the `400ms` server delay).
     - Immediately overwrite `obj_path` in-place with garbage bytes (`std::fs::write(&obj_path, b"mutated-after-ack")`) and then `std::fs::remove_file(&obj_path)` right after `put_c_object_with_mode` returns.
   - Call `dc.shutdown().await` and `let _ = daemon_task.await;`, then assert:
     - `coord.state.action_cache.c_entry_count().unwrap() == 2` (proving `Shutdown` drained both in-flight background puts before returning `ShutdownAck`).
     - Querying `GetCObjectResult` for both keys returns `hit == true` with the exact **original** blake3 digests and byte lengths: decode `small_obj`'s `inline_object` by value via `let (decoded_digest, decoded_bytes) = many_rusts::cas::decode_inline_blob(inline_obj, MAX_INLINE_OUTPUT_FILE_BYTES).unwrap();` (handling zstd compression on `>= 1024 B` inline blobs) and assert `decoded_digest == small_digest` and `decoded_bytes == small_bytes`, and verify `large_obj` in `coord.state.cas` (`coord.state.cas.read_bytes(&CasBlobKey::new(&large_digest, false))`) matches the exact original `300 KiB` bytes.
     - No leftover files starting with `".mr-stage-"` remain in `cfg.client_staging_dir()`.

**Tests:**
- `m8f_e2e_cargo_test_no_run_bin_exe_compiles_remotely`
- `m8f_e2e_async_put_c_object_non_blocking_snapshot_and_drain`

**Done when:**
- `cargo test --test m8f_upload_priority_and_bin_exe_e2e` passes (2/2 on Linux `x86_64` and Linux `aarch64`; 1/1 on macOS where Test 1 is cfg-gated).
- `cargo test --lib` and `cargo test --test m8c1_cc_action_cache_e2e` pass.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m8f: add E2E tests for async PutCObject snapshot/drain and CARGO_BIN_EXE_* remote compilation`
