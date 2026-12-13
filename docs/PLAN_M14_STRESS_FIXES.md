# Plan: M14 Apple Silicon Stress-Test Fixes (`1A`, `2A`, `3A`, `4A`)

## Summary

This plan fixes four concrete bugs uncovered during live Apple Silicon (`macbook-m4` → Linux `big-server-vm`) multi-crate stress testing:
1. **Fix 2A (Phase 1 — WAN Transport Resilience):** Raise `http://` connect timeout (`2s` → `5s`) and HTTP/2 keepalive interval/timeout (`30s`/`10s` → `45s`/`30s`), apply smaller WAN HTTP/2 flow-control windows when EWMA RTT ≥ `wan_rtt_threshold_ms`, preserve WAN RTT across channel evictions, add a WAN concurrent-upload cap (`MAX_CONCURRENT_WAN_UPLOADS = 4`) in `UploadScheduler`, and retry transient transport errors on CAS downloads, CAS uploads, `PrepareAction`, `GetActionResult`, and `FindMissingBlobs` before triggering expensive BwoB local fallbacks.
2. **Fix 1A (Phase 2 — Safe Pipelined `.rmeta` Local Fallback):** When `wrap.rs` falls back to local `rustc` *after* having already emitted a pipelined `.rmeta` artifact notification to Cargo, redirect local `rustc`'s `--out-dir` to a sibling temp staging directory, buffer and rewrite stderr/depfiles, atomically promote every output *except* the already-published `.rmeta` (leaving concurrent downstream readers undisturbed), and pair the promoted `.rlib` with the on-disk remote `.rmeta` digest in `DagStore`.
3. **Fix 3A (Phase 3 — `cargo clippy` Workspace Proc-Macro `BuildRecipe`):** When `cargo clippy` runs `clippy-driver` to link a host workspace proc-macro (or workspace helper `lib`/`rlib`), compute and record its M13a `BuildRecipe` (stripping linker-only flags, `clippy::*` lint flags, and `CLIPPY_*` env vars) so downstream workspace crates offload remotely under `cargo clippy` from a clean `target/` without `shadow_proc_macro:missing_build_recipe`.
4. **Fix 4A (Phase 4 — Isolated Overlay Shadow-Taint Local Rebuild):** When an automatic local fallback (`rustc`, `clippy-driver`, `rustdoc`) encounters M13a shadow-tainted dependencies, rebuild the tainted closure into an isolated per-invocation overlay directory (`TempDir`) with symlinks for untainted files and rewritten `--extern` / `-L` / `--library-path` args, leaving `target/bwob/*/deps` stubs and `DagStore` untouched so sibling/downstream crates never hit `dag_closure_incomplete`. Keep `shardc hydrate` CLI in-place.

## Prerequisites

- Base commit: `04ae1e9` (`main` after M14c).
- Worktree: `/home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes` on branch `m14-stress-fixes`.
- Linux build & verification host: `sebastien@big-server-vm` (`/home/sebastien/many-rusts-build/` under `flock`, clean `PATH` without `~/.local/lib/kache/shims`).

## Read first

- [src/transport.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/transport.rs) lines 21–45, 382–460, 938–950
- [src/client/daemon.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/daemon.rs) lines 65–75, 115–240, 2810–3025, 3676–3705, 6496–6525, 6754–6915, 7025–7295, 7595–7825, 8145–8310, 8405–8790, 27505–27525
- [src/client/remote_exec.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/remote_exec.rs) lines 55–80, 289–335, 360–460, 1575–1620
- [src/client/wrap.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/wrap.rs) lines 340–365, 480–745, 860–885, 1000–1300, 3120–3165, 3640–3960, 4515–4920, 5020–5095
- [src/client/wrap_common.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/wrap_common.rs) lines 90–115, 260–295
- [src/client/classify.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/classify.rs) lines 45–80, 925–970, 1625–1690, 1765–1895, 2050–2135, 4835–4870
- [src/client/hydrate.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/hydrate.rs) lines 415–510, 600–660, 710–910, 1100–1365, 1830–2360, 2595–2700, 2790–2920
- [src/client/dag.rs](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m14-fixes/src/client/dag.rs) lines 260–305, 1305–1585

## What it is, and what it is not

- **In scope:** Fixes `1A`, `2A`, `3A`, `4A` with targeted unit and E2E regression tests covering every new path.
- **Out of scope:**
  - Changing `remote_rustdoc_merge_bootstrap` default (stays `false` per M14 design decision; Edition 2021 unmerged `should_panic` doctests still fall back locally, and Fix `4A` guarantees that fallback never poisons `target/bwob/*/deps`).
  - Adding new user-facing `Config` TOML keys for timeouts/retry counts (keep defaults automatic).
  - Changing `shardc hydrate` CLI in-place semantics (`run_hydrate` remains in-place).
  - Touching guest-agent / Phase B / M11 files.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| User `1A` | Retry transient output download failures + stage local fallback into a temp `--out-dir` when pipelined `.rmeta` was already emitted to Cargo, skipping overwriting `.rmeta`. |
| User `2A` | Raise HTTP connect timeout (`2s` → `5s`) and HTTP/2 keepalive (`30s`/`10s` → `45s`/`30s`), use WAN-sized HTTP/2 windows, cap concurrent WAN uploads in `UploadScheduler`, and retry transient CAS/RPC transport errors before local fallback. |
| User `3A` | Compute and record M13a `BuildRecipe` for `clippy-driver` linking invocations of host proc-macros and helper `lib`/`rlib` crates (with `CLIPPY_*` env stripped, `clippy::*` lint flags stripped, and `rustc`-normalized args). |
| User `4A` | Run automatic local fallback shadow-taint rebuilds in an isolated per-invocation overlay `TempDir` with rewritten `--extern`/`-L`/`--library-path` args, leaving `target/bwob/*/deps` stubs and `DagStore` untouched; keep `shardc hydrate` CLI in-place. |

## Versions

No new dependencies.

## Dependency Graph

```text
Phase 1 (Fix 2A: transport.rs, daemon.rs, remote_exec.rs) ──┐
                                                            ├──▶ Phase 3 (Fix 3A: wrap.rs, tests/m14a_remote_clippy_e2e.rs) ──▶ Phase 4 (Fix 4A: hydrate.rs, wrap.rs, tests/m13_shadow_taint_rebuild_e2e.rs)
Phase 2 (Fix 1A: wrap.rs) ──────────────────────────────────┘
```

- **Parallelizable wave:** Phase 1 (`src/transport.rs`, `src/client/daemon.rs`, `src/client/remote_exec.rs`) and Phase 2 (`src/client/wrap.rs`) have disjoint **Edit** lists and can run in parallel.
- **Sequential tail:** Phase 3 (`src/client/wrap.rs`, `tests/m14a_remote_clippy_e2e.rs`) depends on Phase 2; Phase 4 (`src/client/hydrate.rs`, `src/client/wrap.rs`, `tests/m13_shadow_taint_rebuild_e2e.rs`) depends on Phase 3.

---

## Phase 1 — Fix 2A: WAN Transport Timeouts, Adaptive Windows/Concurrency, and Transient Retries

**Goal:** Make coordinator gRPC connections and CAS transfers resilient to high-RTT / lossy WAN links without hurting LAN throughput.

**Edit:**
- `src/transport.rs`
- `src/client/daemon.rs`
- `src/client/remote_exec.rs`

**Contracts:**

```rust
// src/transport.rs
pub const GRPC_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
pub const GRPC_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
pub const GRPC_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Smaller HTTP/2 flow-control windows for WAN links (EWMA RTT >= wan_rtt_threshold_ms)
/// so large uploads do not queue multi-second bursts of DATA frames ahead of HTTP/2 PING ACKs.
pub const WAN_HTTP2_STREAM_WINDOW_BYTES: u32 = 512 * 1024;    // 512 KiB
pub const WAN_HTTP2_CONN_WINDOW_BYTES: u32 = 2 * 1024 * 1024; // 2 MiB
```

```rust
// src/client/daemon.rs
const CHANNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTPS_CHANNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_WAN_UPLOADS: usize = 4;
const CAS_TRANSPORT_RETRY_ATTEMPTS: usize = 2;      // 1 initial attempt + 1 retry after channel eviction
const DOWNLOAD_TRANSPORT_RETRY_ATTEMPTS: usize = 3; // 1 initial attempt + 2 retries (worker already compiled!)
const TRANSPORT_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(250);
```

```rust
// src/client/daemon.rs — UploadScheduler extension
struct UploadScheduler {
    upload_sem: Arc<Semaphore>,
    wan_upload_sem: Arc<Semaphore>,
    bg_c_put_sem: Arc<Semaphore>,
    foreground_active: AtomicUsize,
    prewarm_active: AtomicUsize,
    notify: Notify,
}

struct UploadPermit {
    _upload: OwnedSemaphorePermit,
    _wan_upload: Option<OwnedSemaphorePermit>,
    _bg: Option<OwnedSemaphorePermit>,
    _tier_guard: Option<ActiveTierGuard>,
}
```

```rust
// src/client/daemon.rs — Retry helpers (exact signatures)
#[allow(clippy::too_many_arguments)]
async fn download_outputs_with_transport_retry(
    state: &DaemonState,
    coordinator_url: &str,
    cas_pool: &mut Arc<CasChannelPool>,
    result: &ActionResult,
    preloaded: &HashMap<String, Vec<u8>>,
    omit_output_blobs: bool,
    staging_target: Option<(&Path, &SharedStagedTracker)>,
    direct_fetch: Option<(&DirectCasPool, &DirectBlobHintMap)>,
    max_attempts: usize,
) -> Result<DownloadedActionOutputs, OutputDownloadError>

#[allow(clippy::too_many_arguments)]
async fn upload_missing_blobs_with_retry(
    state: &DaemonState,
    coordinator_url: &str,
    cas_pool: &mut Arc<CasChannelPool>,
    input_blob_paths: &HashMap<String, PathBuf>,
    tree_bundle_specs: &HashMap<String, TreeBundleSpec>,
    missing_digests: &[String],
    session_id: &str,
    priority: UploadPriority,
    max_attempts: usize,
) -> Result<u64, UploadError>
```

**Steps:**
1. **`src/transport.rs`:**
   - Update `GRPC_HTTP2_KEEPALIVE_INTERVAL` to `45s` and `GRPC_HTTP2_KEEPALIVE_TIMEOUT` to `30s` (satisfies existing test invariant `0 < TIMEOUT < INTERVAL` and `INTERVAL >= 10s`).
   - Add `WAN_HTTP2_STREAM_WINDOW_BYTES` (`512 KiB`) and `WAN_HTTP2_CONN_WINDOW_BYTES` (`2 MiB`).
2. **`src/client/remote_exec.rs`:**
   - Update doc comment at line 60 (`2s` → `5s`).
   - At line 1581 (`try_remote_execute` non-daemon path), raise `connect_coordinator_channel(config, Duration::from_secs(5))` (was `2s`).
   - At line 1609 (`get_cluster_status` timeout), raise `Duration::from_secs(5)` (was `2s`).
3. **`src/client/daemon.rs` — Connect timeout & WAN detection:**
   - Raise `CHANNEL_CONNECT_TIMEOUT` from `2s` → `5s`.
   - Add `fn is_wan_coordinator(&self, coordinator_url: &str) -> bool` on `DaemonState` returning `true` when `self.wan_rtt_threshold_ms == 0` OR the recorded EWMA RTT for `coordinator_url` is `>= self.wan_rtt_threshold_ms as f64`. Reuse it inside `preferred_download_zstd_level`.
   - Add `fn preferred_http2_windows(&self, coordinator_url: &str) -> (u32, u32)` returning `(WAN_HTTP2_STREAM_WINDOW_BYTES, WAN_HTTP2_CONN_WINDOW_BYTES)` when `self.is_wan_coordinator(coordinator_url)` else `(HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)`. Use it in `get_or_connect_channel` and `get_or_connect_cas_pool`.
   - **Preserve WAN RTT across reconnects:** In `evict_channel` (line 3003) and `evict_control_channel` (line 2956), do **not** remove `coordinator_url` from `coordinator_rtt_ms` so reconnects on a WAN link immediately use WAN HTTP/2 windows and the WAN upload concurrency cap.
4. **`src/client/daemon.rs` — `UploadScheduler` WAN cap:**
   - Update `UploadScheduler::new(max_concurrent_uploads, max_concurrent_wan_uploads, max_concurrent_bg_c_puts)` and initialize in `run_daemon_with_shutdown` with `(MAX_CONCURRENT_CAS_TRANSFERS, MAX_CONCURRENT_WAN_UPLOADS, MAX_CONCURRENT_BG_C_PUTS)`. Update the 6 existing unit-test call sites (`daemon.rs:12868, 12981, 13168, 14222, 27083, 27347`).
   - Add `acquire_with_wan(self: &Arc<Self>, priority: UploadPriority, is_wan: bool) -> Option<UploadPermit>` and keep `acquire(self: &Arc<Self>, priority: UploadPriority) -> Option<UploadPermit>` delegating to `self.acquire_with_wan(priority, false)`.
   - Lock ordering invariant: strictly `bg_c_put_sem` → `wan_upload_sem` (only when `is_wan`) → `upload_sem`.
     - In `Prewarm`: acquire `wan_upload` (if `is_wan`) then `upload`, re-check `foreground_active == 0`; if non-zero, drop **both** `upload` and `wan_upload` before continuing the loop.
     - In `BackgroundCacheWrite`: hold `bg`, acquire `wan_upload` (if `is_wan`) then `upload`, re-check `foreground_active == 0 && prewarm_active == 0`; if false, drop **both** `upload` and `wan_upload` before continuing the loop.
   - Pass `state.is_wan_coordinator(coordinator_url)` at all foreground/prewarm/C-upload call sites of `upload_scheduler` (in `upload_missing_blobs_from_paths` and C-object upload callers).
5. **`src/client/daemon.rs` — Bounded transport retries:**
   - **Output downloads (`download_outputs_with_transport_retry`):**
     - Clamp `let attempts = max_attempts.max(1);`.
     - Loop `for attempt in 0..attempts`:
       - Call `download_outputs_for_pipeline(cas_pool, result, preloaded.clone(), omit_output_blobs, staging_target, direct_fetch.map(|(p, h)| (p, h.clone())), state.preferred_download_zstd_level(coordinator_url)).await`.
       - On `Ok(dl)` → return `Ok(dl)`.
       - On `Err(OutputDownloadError::NotFound(d))` or `Err(OutputDownloadError::Other(e))` → return immediately (non-transient).
       - On `Err(OutputDownloadError::Transport(status))`:
         - Call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await`.
         - If `attempt + 1 >= attempts`, return `Err(OutputDownloadError::Transport(status))`.
         - Sleep `TRANSPORT_RETRY_BASE_BACKOFF * (attempt as u32 + 1)`.
         - Reconnect: `match state.get_or_connect_cas_pool(coordinator_url).await { Ok(p) => *cas_pool = p, Err(_) => return Err(OutputDownloadError::Transport(status)) }` (never invoke `download_outputs_for_pipeline` on an evicted `cas_pool`).
     - Update `try_complete_from_ac_hit` (`daemon.rs:6754`) to take `cas_pool: &mut Arc<CasChannelPool>`, pass `&mut cas_pool` at BOTH call sites (`daemon.rs:7065` and `7134`), call `download_outputs_with_transport_retry(..., CAS_TRANSPORT_RETRY_ATTEMPTS)`, and remove its now-duplicate `evict_cas_pool` call on `Transport` error.
     - In `execute_remote_pipeline` (`Event::Completed`, line `7601`), call `download_outputs_with_transport_retry(..., DOWNLOAD_TRANSPORT_RETRY_ATTEMPTS)` with `&mut cas_pool` and remove its duplicate `evict_cas_pool` call on `Transport` error.
   - **CAS uploads (`upload_missing_blobs_with_retry`):**
     - Clamp `let attempts = max_attempts.max(1);`.
     - Loop `for attempt in 0..attempts`:
       - Call `upload_missing_blobs_from_paths(state, coordinator_url, cas_pool, input_blob_paths, tree_bundle_specs, missing_digests, session_id, priority).await` (re-passing `missing_digests` on retry, relying on coordinator CAS `UploadBlob`/`BatchUploadBlobs` idempotency; also key `InFlightUploadMap` by `(String, u64, String)` = `(coordinator_url, cas_pool.channel_gen, digest)` so retries on a fresh `CasChannelPool` never subscribe to an evicted pool's in-flight upload!).
       - On `Ok(bytes)` → return `Ok(bytes)`.
       - On `Err(UploadError::Transport(status))`:
         - Call `state.evict_cas_pool(coordinator_url, cas_pool.channel_gen).await`.
         - If `attempt + 1 >= attempts`, return `Err(UploadError::Transport(status))`.
         - Sleep `TRANSPORT_RETRY_BASE_BACKOFF * (attempt as u32 + 1)`.
         - Reconnect: `match state.get_or_connect_cas_pool(coordinator_url).await { Ok(p) => *cas_pool = p, Err(_) => return Err(UploadError::Transport(status)) }` (never invoke `upload_missing_blobs_from_paths` on an evicted `cas_pool`).
       - On any non-transport `UploadError` → return immediately.
     - Make `cas_pool` `mut` in both `execute_remote_pipeline` (lines `7265`, `7761`) and `run_execute_shards_uds` (line `8264`), call `upload_missing_blobs_with_retry(..., CAS_TRANSPORT_RETRY_ATTEMPTS)`, and remove the duplicate caller `evict_cas_pool` calls on `UploadError::Transport`.
   - **`PrepareAction`, `GetActionResult`, and `FindMissingBlobs` in `execute_remote_pipeline` (lines `6870–7237`):**
     - Make `channel_gen`, `lease_cas_client`, `exec_client`, `session_id`, and `cas_pool` `mut` in `execute_remote_pipeline`.
     - Add a local reconnect helper `reconnect_pipeline_channels` that:
       1. Calls `state.evict_channel(coordinator_url, *channel_gen).await` (main channel — also clears `session_leases` and `cas_channels`).
       2. Sleeps `TRANSPORT_RETRY_BASE_BACKOFF`.
       3. Reconnects `let (new_gen, new_ch) = state.get_or_connect_channel(coordinator_url).await?;`, updates `*channel_gen = new_gen`, and rebuilds BOTH clients with `MAX_GRPC_MESSAGE_BYTES` (matching `daemon.rs:6884–6889`):
          - `*lease_cas_client = CasServiceClient::new(new_ch.clone()).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);`
          - `*exec_client = ExecutionServiceClient::new(new_ch).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES).max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);`
       4. Refreshes `*session_id = state.ensure_session_lease(coordinator_url, new_gen, lease_cas_client).await` (matching `daemon.rs:6891–6893`) and updates `req.session_id = session_id.clone()`.
       5. Refreshes `*cas_pool = state.get_or_connect_cas_pool(coordinator_url).await?;`.
     - Wrap each of `PrepareAction` (`7032`), `GetActionResult` (`7109`, cloning `secondary_action_key` and `bitcode_action_key`), and `FindMissingBlobs` (`7202`, cloning `find_hints`) in a `for rpc_attempt in 0..2` loop:
       - On `Ok(...)` (including an AC hit whose `try_complete_from_ac_hit` returns `None` on `NotFound`) or `PrepareAction`'s `Code::Unimplemented`, explicitly `break` out of the retry loop so `rpc_attempt == 1` never runs after success or `Unimplemented`.
       - On `Err(status)` where `is_transport_status(&status)`, if `rpc_attempt == 0`, call `reconnect_pipeline_channels(...)` (returning `Fallback` if reconnect fails) and continue to `rpc_attempt == 1`; on `rpc_attempt == 1`, evict and return `Fallback`.
       - Never retry non-transport statuses (`InvalidArgument`, `Unimplemented`, `PermissionDenied`, `ResourceExhausted`, etc.).
6. **Update existing unit test:**
   - Update `coordinator_connect_timeout_uses_10s_for_https_and_2s_for_http` (`src/client/daemon.rs:27510`) to assert `5s` for `http://` and `10s` for `https://` (rename to `coordinator_connect_timeout_uses_10s_for_https_and_5s_for_http`).

**Tests:**
- `src/transport.rs`: verify `GRPC_HTTP2_KEEPALIVE_INTERVAL == 45s`, `GRPC_HTTP2_KEEPALIVE_TIMEOUT == 30s`, `WAN_HTTP2_STREAM_WINDOW_BYTES < crate::proto::HTTP2_STREAM_WINDOW_BYTES`, `WAN_HTTP2_CONN_WINDOW_BYTES < crate::proto::HTTP2_CONN_WINDOW_BYTES`.
- `src/client/daemon.rs`:
  - `coordinator_connect_timeout_uses_10s_for_https_and_5s_for_http`
  - `wan_rtt_preserved_across_channel_eviction_and_selects_wan_windows`
  - `upload_scheduler_wan_cap_limits_concurrent_uploads_to_four_while_lan_allows_more`
  - `upload_scheduler_prewarm_and_bg_yield_to_foreground_without_wan_permit_leak`
  - `download_outputs_with_transport_retry_recovers_after_transient_error` (attempt 0 `Unavailable` evicts & reconnects `cas_pool`, attempt 1 succeeds; `NotFound` and `Other` do not retry).
  - `upload_missing_blobs_with_retry_recovers_after_transient_error` (attempt 0 `Unavailable` evicts & reconnects `cas_pool`, attempt 1 succeeds; non-transport error does not retry).
  - `execute_remote_pipeline_retries_transient_prepare_action_transport_error` (attempt 0 `Unavailable` evicts & reconnects main channel + clients + session + `cas_pool`, attempt 1 succeeds; `InvalidArgument` does not retry).

**Done when:**
- `cargo clippy --all-targets -- -D warnings` passes on `big-server-vm`.
- `cargo test --lib transport::tests` and `cargo test --lib client::daemon::tests` pass on `big-server-vm`.

**Commit:** `fix(client): harden WAN transport timeouts, upload concurrency, and CAS retries`

---

## Phase 2 — Fix 1A: Safe Pipelined `.rmeta` Local Fallback via Staging `--out-dir`

**Goal:** Prevent a local fallback after pipelined `.rmeta` emission from overwriting or truncating the already-published `.rmeta` in-place while downstream Cargo jobs are reading it.

**Edit:**
- `src/client/wrap.rs`

**Contracts:**
- Replace `suppress_emitted_metadata_path: Option<&str>` with TWO explicit parameters on `run_shardable_or_local_fallback` (`wrap.rs:539`), `run_local_fallback_traced` (`wrap.rs:483`), and `run_local_with_dag` (`wrap.rs:4518`):
  ```rust
  emitted_pipelined_metadata: Option<&EmittedPipelinedMetadata>,
  suppress_metadata_artifact_line: bool,
  ```
- At `run_wrap_traced` (`wrap.rs:3128`):
  - Pass `emitted_pipelined_metadata = final_pipelined_emitted.as_ref()` (always active for safe staged promotion on disk whenever pipelined `.rmeta` was written, regardless of `stream_stdio`!).
  - Pass `suppress_metadata_artifact_line = stream_stdio && final_pipelined_emitted.is_some()` (matching `handle_pipelined_metadata` at `remote_exec.rs:446` and `materialize_remote_outputs` at `remote_exec.rs:824`, so buffered `!stream_stdio` callers still receive the `emit: "metadata"` JSON line while streaming callers never receive a duplicate!).
- In `run_shardable_or_local_fallback` (`wrap.rs:568`), gate `try_client_assembler_sharding` with `&& emitted_pipelined_metadata.is_none()` so a crate that already emitted pipelined `.rmeta` can never bypass staged promotion.
- Pure helper for filtering stderr lines:
  ```rust
  fn filter_emitted_metadata_artifact_lines(
      stderr: &[u8],
      cwd: &Path,
      suppressed_norm: &Path,
  ) -> Vec<u8>
  ```

**Steps:**
1. **Determine staged-fallback setup in `run_local_with_dag` (BEFORE `acquire_local_permit()`):**
   - Place `emit_root` creation, `tempdir_in`, and `rewrite_args_for_staging_out_dir` **before** `acquire_local_permit()` (`wrap.rs:4590`) so any `?` early return cannot drop a `LocalPermitHandle` ungracefully.
   - Gate `dep_entries` on `intercept_json || (!config.client.disable && emitted_pipelined_metadata.is_some())` so staged promotion always records DAG entries/pairs.
   - When `let Some(emitted_pm) = emitted_pipelined_metadata`:
     - Derive `emit_root_opt: Option<PathBuf>` from `dag_ctx.map(|c| lexical_normalize(&cwd.join(&c.out_dir)))` or fallback to `lexical_normalize(&cwd.join(&emitted_pm.rewritten_artifact_path)).parent().map(Path::to_path_buf)`.
     - Call `fs::create_dir_all(&emit_root)?`, create `staging_dir = tempfile::Builder::new().prefix(".shardc-pipelined-fallback-").tempdir_in(&emit_root)?`, and rewrite `args` via `rewrite_args_for_staging_out_dir(args, cwd, staging_dir.path())` (`wrap.rs:3734`).
     - If `emit_root_opt` or `rewrite_args_for_staging_out_dir` returns `None`, log `tracing::warn!` and fall back to existing non-staged local execution (hoisting the `suppressed_norm` `continue` check above `if stream_stdio` at `wrap.rs:4845` so `suppress_metadata_artifact_line` works for both streaming and buffered modes).
     - Build path-rewrite rules mapping both `staging_dir.path()` and `fs::canonicalize(staging_dir.path())` (if distinct) → `emit_root` (matching `promote_speculative_result` at `wrap.rs:3852–3868`).
2. **Spawn & execute child safely in staged mode (no pipe deadlock):**
   - Configure `cmd.stdin(if stream_stdio { Stdio::inherit() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped())` with the rewritten staging args.
   - Spawn and await `child.wait_with_output().await` (concurrently drains both stdout and stderr pipes so >64 KiB stdout can never deadlock), measuring `compile_ms`.
   - Preserve exact jobserver `permit.release(was_signal_killed).await` handling on spawn error, wait error, and normal exit (matching existing `run_local_with_dag` lines `4660–4890`).
3. **Promote staged outputs on `exit_code == 0` without touching the published `.rmeta`:**
   - Compute `published_rmeta_norm = lexical_normalize(&cwd.join(&emitted_pm.rewritten_artifact_path))`.
   - Pre-compute `let native_libs_all = dag_ctx.map(|c| c.cli_native_libs.as_slice()).unwrap_or(&[]);` and `let is_pm = dag_ctx.is_some_and(|c| c.is_proc_macro_crate);` and `let host_glibc = detect_glibc_version().map(|g| (g.major, g.minor));`.
   - Collect `emitted: Vec<(PathBuf, ArtifactKind, String)>` and `recipe_targets: Vec<(ArtifactKind, String)>`.
   - Walk `staging_dir.path()` with `walkdir::WalkDir`:
     - Skip directories (create subdirs under `emit_root` with `fs::create_dir_all` as needed).
     - Compute `rel = entry.path().strip_prefix(staging_dir.path())?` and `dest = lexical_normalize(&emit_root.join(rel))`.
     - **If `rel == emitted_pm.rel_path` OR `dest == published_rmeta_norm`:** **SKIP!** Leave the already-published `.rmeta` on disk completely untouched (zero truncate, zero rename, zero unlink).
     - **Else if `dest.extension().and_then(|e| e.to_str()) == Some("d")`:**
       - Read `raw = fs::read(entry.path())?`, rewrite via `rewrite_dep_info_paths(&raw, &rules)`, preserve permissions (`fs::metadata(entry.path())?.permissions()`), and atomically persist to `dest` via `NamedTempFile::new_in(dest_parent)` + `tmp.as_file().set_permissions(...)` + `persist(&dest)`.
     - **Else:**
       - Let `kind = ArtifactKind::from_path(&dest)`.
       - Let `is_dag_artifact = matches!(kind, ArtifactKind::Rmeta | ArtifactKind::Rlib | ArtifactKind::So | ArtifactKind::Dylib);`
       - Only hash via `inspect_dep_file_uncached(entry.path())` when `is_dag_artifact && (dep_entries.is_some() || host_build_recipe.is_some())`.
       - Atomically move `fs::rename(entry.path(), &dest)?`.
       - If hashed into `info`:
         - If `let Some(entries) = dep_entries.as_deref()`:
           - `if let Err(err) = dag_store.record(&info.digest, entries) { tracing::warn!(error = %err, digest = %info.digest, "failed to record staged fallback DAG entry"); }`
           - `let filtered_native = filter_native_libs_for_dag_record(native_libs_all, is_pm || matches!(kind, ArtifactKind::So | ArtifactKind::Dylib));`
           - `if let Err(err) = dag_store.record_native_libs(&info.digest, &filtered_native) { tracing::warn!(error = %err, digest = %info.digest, "failed to record staged fallback native_libs"); }`
           - If `kind == ArtifactKind::So`, `if let Some((maj, min)) = host_glibc { if let Err(err) = dag_store.record_linked_glibc(&info.digest, (maj, min)) { tracing::warn!(error = %err, digest = %info.digest, "failed to record staged fallback linked_glibc"); } }`
         - Push `(dest, kind, info.digest.clone())` to `emitted`.
         - If `matches!(kind, ArtifactKind::Rlib | ArtifactKind::Dylib | ArtifactKind::So)` push `(kind, info.digest)` to `recipe_targets`.
   - **Pair promoted `.rlib` with the on-disk remote `.rmeta` digest:**
     - Push `(published_rmeta_norm.clone(), ArtifactKind::Rmeta, emitted_pm.digest.clone())` to `emitted` before calling `record_emitted_rmeta_pairs(dag_store, &emitted)`.
     - If `let Some(recipe) = host_build_recipe`, for each `(_, digest)` in `recipe_targets` (NOT on the pushed `published_rmeta_norm` entry, which was already recorded by `handle_pipelined_metadata`), call `if let Err(err) = dag_store.record_build_recipe(&digest, recipe) { tracing::warn!(...); }` (non-fatal, matching `wrap.rs:4898–4905`).
   - Record crate time: `if let (Some(dc), Some(key)) = (daemon, crate_time_key) { let _ = dc.record_crate_time(key, compile_ms).await; }`.
4. **Rewrite, filter, and flush `stdout`/`stderr` AFTER promotion (no double-printing!):**
   - Rewrite captured `stderr` with `rewrite_stderr_with_rules(&output.stderr, &rules)`.
   - If `suppress_metadata_artifact_line`, filter with `filter_emitted_metadata_artifact_lines(&rewritten_stderr, cwd, &published_rmeta_norm)`.
   - On `exit_code != 0`, populate `telemetry_stderr_out` (if `Some`) from rewritten stderr lines skipping `is_artifact_json_line(line)`, capped at `MAX_LOCAL_TELEMETRY_STDERR_BYTES` (matching `wrap.rs:4856–4862, 4911–4913`), and drop `staging_dir` without modifying `emit_root`.
   - **Critical stdio contract (matches `run_wrap` at `wrap.rs:348–357`):**
     - If `stream_stdio == true`: write `output.stdout` to `std::io::stdout()` and `final_stderr` to `std::io::stderr()` (flushing both), and return `WrapOutput { exit_code, stdout: Vec::new(), stderr: Vec::new() }`.
     - If `stream_stdio == false`: do **NOT** write to stdio; return `WrapOutput { exit_code, stdout: output.stdout, stderr: final_stderr }`.

**Tests (`src/client/wrap.rs`):**
- `pipelined_fallback_stages_out_dir_preserves_published_rmeta_and_promotes_rlib_and_depfile`:
  - Write sentinel bytes to `emit_root/libfoo-abc.rmeta` (recording inode, mtime, and exact bytes) and construct `EmittedPipelinedMetadata` with a valid 64-hex BLAKE3 digest (`blake3::hash(sentinel).to_hex().to_string()`).
  - Run `run_local_with_dag` with `cfg.client.disable = false`, `Some(&dag_ctx)`, and real `rustc` (`--crate-name foo --crate-type lib --emit=dep-info,metadata,link -C extra-filename=-abc --error-format=json --json=artifacts`) with `stream_stdio = false`, `suppress_metadata_artifact_line = true`.
  - Assert:
    1. Exit code 0.
    2. `emit_root/libfoo-abc.rmeta` has the **exact same bytes, inode, and mtime** (never truncated/replaced).
    3. `emit_root/libfoo-abc.rlib` and `emit_root/foo-abc.d` exist, `.d` mode satisfies `(mode & 0o777) != 0o600 && (mode & 0o444) == 0o444` (umask-safe preservation) and contains `emit_root` paths (zero `.shardc-pipelined-fallback-` temp paths).
    4. `out.stderr` contains rewritten `emit: "link"` and `emit: "dep-info"` JSON lines pointing to `emit_root` (zero temp paths) and does **NOT** contain an `emit: "metadata"` line.
    5. `DagStore` bidirectional pairing maps `libfoo-abc.rlib`'s digest ↔ `emitted_pm.digest`.
  - Also verify with `suppress_metadata_artifact_line = false` that `out.stderr` DOES retain the `emit: "metadata"` line (buffered parity), and verify with `stream_stdio = true` that `WrapOutput.{stdout, stderr}` are empty (no double-printing).
- `pipelined_fallback_nonzero_exit_does_not_modify_emit_root_and_rewrites_diagnostics`:
  - Syntax error in `lib.rs`; verify exit code != 0, `emit_root/libfoo-abc.rmeta` untouched, no `.rlib` promoted, rewritten diagnostic contains no staging dir path, and staging temp dir is cleaned up.

**Done when:**
- `cargo clippy --all-targets -- -D warnings` passes on `big-server-vm`.
- `cargo test --lib client::wrap::tests` and `cargo test --test m4a_perf_pipelining_e2e` pass on `big-server-vm`.

**Commit:** `fix(client): stage local fallback out-dir after pipelined rmeta emission`

---

## Phase 3 — Fix 3A: `cargo clippy` Workspace Proc-Macro & Helper Lib M13a `BuildRecipe`

**Goal:** Record M13a `BuildRecipe` entries when `cargo clippy` invokes `clippy-driver` to link a host workspace proc-macro or workspace helper `lib`/`rlib`, so downstream workspace crates offload remotely under `cargo clippy` from a clean `target/`.

**Edit:**
- `src/client/wrap.rs`
- `tests/m14a_remote_clippy_e2e.rs`

**Contracts:**
- Preserve `classify_driver_args_for_host` returning `Classification::LocalOnly { reason: "clippy linking invocation", dag_ctx }` (keeps existing unit tests in `src/client/classify.rs:4839–4865` untouched and passing).
- Shared helper in `src/client/wrap.rs`:
  ```rust
  #[allow(clippy::too_many_arguments)]
  fn build_host_recipe_from_classified(
      classified: &ClassifiedRemote,
      toolchain: &ProbedToolchain,
      target_triple: &str,
      has_untracked_externs: bool,
      cwd: &Path,
      manifest_dir: Option<&Path>,
      out_dir_env: Option<&Path>,
      client_env: &HashMap<String, String>,
      config: &Config,
  ) -> Option<BuildRecipe>
  ```
- Clippy lint-flag stripper helper in `src/client/wrap.rs`:
  ```rust
  fn strip_clippy_lint_flags_from_recipe(recipe: &mut BuildRecipe)
  ```

**Steps:**
1. **Extract `build_host_recipe_from_classified` in `src/client/wrap.rs`:**
   - Move lines `1219–1292` into `build_host_recipe_from_classified(...)`.
   - Guard inside the helper:
     ```rust
     let shadow_recipes_enabled = !toolchain.host_triple.contains("linux")
         || client_env.contains_key("SHARDC_ENABLE_SHADOW_RECIPES")
         || std::env::var_os("SHARDC_ENABLE_SHADOW_RECIPES").is_some();
     if target_triple != toolchain.host_triple
         || classified.crate_time_kind == CrateTimeKind::Test
         || !shadow_recipes_enabled
     {
         return None;
     }
     ```
   - **CRITICAL:** At the existing call site (`wrap.rs:1213`), explicitly preserve `if !is_clippy { build_host_recipe_from_classified(...) } else { None }` so metadata-only `clippy-driver --emit=dep-info,metadata` invocations NEVER record a metadata-only `BuildRecipe`.
   - Note that `collect_normalized_env_with_options` (`src/client/env.rs:1169–1184`) delegates to `collect_normalized_env_with_clippy_options(..., None)`, which already strips all `CLIPPY_*` env vars (satisfying `src/coordinator/validate.rs:1391–1395`).
2. **Fix `ArtifactKind::So` recording in `run_local_with_dag` (`wrap.rs:4895–4898`):**
   - Update `matches!(kind, ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib)` to `matches!(kind, ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib | ArtifactKind::So)` so proc-macros on Linux with `SHARDC_ENABLE_SHADOW_RECIPES=1` (as well as macOS `.dylib`) have their `BuildRecipe` recorded cleanly.
3. **Implement `strip_clippy_lint_flags_from_recipe(recipe: &mut BuildRecipe)`:**
   - Walk `recipe.normalized_args` with index `i`, stopping at `--` and skipping values of `is_known_two_arg_flag(arg)` (other than the lint flags being inspected).
   - Mark indices to remove for ALL 5 lint flag families when targeting `clippy::*`:
     - Short attached: `-Wclippy::...`, `-W=clippy::...`, `-Aclippy::...`, `-A=clippy::...`, `-Dclippy::...`, `-D=clippy::...`, `-Fclippy::...`, `-F=clippy::...` (1 arg removed).
     - Short two-arg: `-W` / `-A` / `-D` / `-F` followed by `next.starts_with("clippy::")` (2 args removed).
     - Long attached: `--warn=clippy::...`, `--allow=clippy::...`, `--deny=clippy::...`, `--forbid=clippy::...`, `--force-warn=clippy::...` (1 arg removed).
     - Long two-arg: `--warn` / `--allow` / `--deny` / `--forbid` / `--force-warn` followed by `next.starts_with("clippy::")` (2 args removed).
   - If any indices were removed, rebuild `recipe.normalized_args`, build `old_to_new: Vec<Option<usize>>`, and remap `recipe.input_rs_arg_idx` and `ext.arg_idx` for every `ext` in `&mut recipe.direct_externs`.
4. **Compute `host_build_recipe` on `Classification::LocalOnly { reason: "clippy linking invocation", dag_ctx }` (`wrap.rs:1000–1026`):**
   - When `is_clippy && reason == "clippy linking invocation" && !config.client.disable`:
     - Expand response files via `expand_response_files(args, cwd)` (if `Ok(mut expanded)`), then strip shifted leading `rustc` arg `expanded.remove(0)` when `expanded.first().is_some_and(|a| !a.is_empty() && !a.starts_with('-') && !a.starts_with('@') && !a.ends_with(".rs"))` (matching `classify.rs:953–962`).
     - Re-classify with `is_clippy = false` using the exact 8-arg signature:
       ```rust
       let default_target =
           cfg!(all(target_os = "macos", target_arch = "aarch64")).then_some("aarch64-apple-darwin");
       let reclass = classify_driver_args_for_host(
           &expanded,
           cwd,
           manifest_dir,
           out_dir_env,
           cargo_target_dir_env,
           &config.client.exclude_crates,
           default_target,
           false,
       );
       ```
     - Extract `classified_candidate: Option<ClassifiedRemote>` ONLY for:
       - `Classification::RemoteEligible(c) if !c.is_metadata_only` (host workspace helper `lib`/`rlib`)
       - `Classification::RemoteLinkable { remote: c, .. } if c.remote_link_kind == RemoteLinkKind::ProcMacro` (host workspace `proc-macro`)
     - When `Some(c)`:
       - Probe toolchain via the exact 5-arg `probe_driver_with_daemon_or_local(daemon, rustc_path, cwd, client_env, inherit_os_env).await`.
       - On `Ok((toolchain, _))`:
         - `let target_triple = c.target_triple.as_deref().unwrap_or(&toolchain.host_triple);`
         - Build `let mut recipe = build_host_recipe_from_classified(&c, &toolchain, target_triple, dag_ctx.has_untracked_externs, cwd, manifest_dir, out_dir_env, client_env, config);`
         - If `let Some(ref mut r) = recipe { strip_clippy_lint_flags_from_recipe(r); }`
     - Pass `clippy_host_recipe.as_ref()` (instead of `None`) to `run_shardable_or_local_fallback`.

**Tests:**
- `src/client/wrap.rs`:
  - `strip_clippy_lint_flags_from_recipe_removes_all_clippy_lint_forms_and_remaps_indices`: covers `-W/-A/-D/-F` (attached, `=`, two-arg), `--warn/--allow/--deny/--forbid/--force-warn` (attached `=` and two-arg), `--` terminator, standard rustc lints (`-D warnings`, `-A dead_code`) preserved, and exact `input_rs_arg_idx` + `direct_externs[i].arg_idx` remapping.
  - `clippy_linking_proc_macro_and_helper_lib_records_host_build_recipe`: calls `run_wrap_with_env` with `"SHARDC_ENABLE_SHADOW_RECIPES" => "1"` in `client_env`, `clippy-driver` (when present, skipping gracefully only if absent — note `clippy-driver` IS installed on `big-server-vm`!), shifted leading `rustc` arg, `--crate-type proc-macro --emit=dep-info,link --error-format=json --json=artifacts -W clippy::all`, and verifies `DagStore::load_build_recipe` returns `Some(recipe)` with `is_proc_macro == true`, no `CLIPPY_*` env vars, no `clippy::all` arg, and `--out-dir /__shardc__/emit`.
- `tests/m14a_remote_clippy_e2e.rs`:
  - Add `m14a_e2e_clippy_workspace_proc_macro_records_shadow_recipe_and_offloads_consumer`: workspace with `pm_helper` (lib) + `my_macros` (proc-macro depending on `pm_helper`) + `app` (lib using `my_macros`); run `shardc cargo clippy --workspace --all-targets` from a clean `target/` with `SHARDC_ENABLE_SHADOW_RECIPES=1`; verify:
    1. `my_macros` (`.so`/`.dylib`) and `pm_helper` (`.rlib`) both have `BuildRecipe` recorded in `DagStore`,
    2. `shardc::client::shadow::check_recipe_shadow_eligibility(&recipe).is_ok()` holds for both recipes, `my_macros`'s `direct_externs` references `pm_helper`'s `.rlib` digest, and neither recipe has any `CLIPPY_*` env vars or `clippy::*` lint args,
    3. `app` executes remotely with zero `shadow_proc_macro:missing_build_recipe` fallbacks!

**Done when:**
- `cargo clippy --all-targets -- -D warnings` passes on `big-server-vm`.
- `cargo test --lib client::wrap::tests` and `cargo test --test m14a_remote_clippy_e2e` pass on `big-server-vm`.

**Commit:** `fix(client): record M13a shadow BuildRecipe for clippy-linked workspace proc-macros`

---

## Phase 4 — Fix 4A: Isolated Overlay Scratch-Dir Shadow-Taint Local Rebuild

**Goal:** Rebuild M13a shadow-tainted dependencies into an isolated per-invocation overlay `TempDir` for automatic local fallbacks (`rustc`, `clippy-driver`, `rustdoc`) so shared `target/bwob/*/deps` stubs and `DagStore` entries remain completely untouched and never cause downstream `dag_closure_incomplete`.

**Edit:**
- `src/client/hydrate.rs`
- `src/client/wrap.rs`
- `tests/m13_shadow_taint_rebuild_e2e.rs`

**Contracts:**

```rust
// src/client/hydrate.rs
#[derive(Debug)]
pub struct LocalInvocationOverlay {
    /// Complete rewritten argv (expanded `@rsp`, or compacted into `@outer_args.rsp` inside
    /// `_scratch_dir` when exceeding 64 KiB) pointing `--extern` and `-L` / `--library-path` at overlay dirs.
    pub rewritten_args: Vec<String>,
    /// Map from normalized (and canonical, when distinct) original dep directory
    /// (e.g. `target/bwob/debug/deps`) to its isolated overlay directory inside `_scratch_dir`.
    pub overlay_dir_map: HashMap<PathBuf, PathBuf>,
    /// Keeps the overlay `TempDir` alive for the lifetime of the local child process.
    _scratch_dir: tempfile::TempDir,
}

impl LocalInvocationOverlay {
    /// Resolves `dir` via `lexical_normalize` first, falling back to `fs::canonicalize`
    /// so macOS symlinked paths (`/var` <-> `/private/var`) always hit the overlay map.
    pub fn resolve_overlay_dir(&self, dir: &Path) -> Option<&PathBuf> { ... }
}

pub enum LocalInvocationHydration {
    Hydrated {
        hydrated_count: usize,
        hydrated_bytes: u64,
        overlay: Option<LocalInvocationOverlay>,
    },
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
}

pub async fn hydrate_for_local_invocation_isolated(
    config: &Config,
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalInvocationHydration>
```

Keep `pub enum LocalHydrationResult`, `pub async fn hydrate_for_local_invocation` (explicit in-place), and `pub async fn run_hydrate` (`shardc hydrate` CLI, explicit in-place) intact.

**Steps:**
1. **`src/client/hydrate.rs` — Support `--library-path` for `LocalInvocationKind::Rustdoc`:**
   - Add `"--library-path"` to `is_two_arg_local_flag` (`hydrate.rs:603–652`).
   - Add `kind: LocalInvocationKind` parameter to `collect_search_dirs_only` (`hydrate.rs:713–745`), and in both `parse_local_invocation_inputs` and `collect_search_dirs_only`, when `kind == LocalInvocationKind::Rustdoc`, parse `--library-path <val>` / `--library-path=<val>` identically to `-L` (and handle bare trailing `arg == "--library-path"` with `break;`).
2. **`src/client/hydrate.rs` — Extract shared closure discovery & Step C helpers:**
   - Extract `discover_tainted_closure_nodes(parsed, dag_store, daemon) -> anyhow::Result<(BTreeMap<String, TaintedCrateNode>, HashSet<PathBuf>)>` containing the existing iterative `walked_raw_args` loop (`hydrate.rs:1971–2030`) — deriving each node's `LocalInvocationKind` from `node.record.rustc_path.file_name()` (`ClippyDriver` when `"clippy-driver"`, else `Rustc`).
   - Extract `hydrate_step_c_non_tainted_deps(config, &nodes, &tainted_path_set, dag_store, daemon) -> anyhow::Result<LocalHydrationResult>` (`hydrate.rs:2034–2064`), deriving `node_kind` from `node.record.rustc_path.file_name()` there (and in in-place Step D at `hydrate.rs:2231`) as well.
   - Reuse both helpers in `rebuild_shadow_tainted_closure_for_parsed` (in-place, unchanged behavior) AND in the new `rebuild_shadow_tainted_closure_isolated`.
3. **`src/client/hydrate.rs` — Implement `rebuild_shadow_tainted_closure_isolated`, `rewrite_invocation_args_for_overlay`, & `compact_args_if_oversized`:**
   - Bind `let (nodes, tainted_path_set) = discover_tainted_closure_nodes(...)?;`. If `nodes.is_empty()`, return `OverlayRebuildOutcome::NoTaintedDeps` immediately (zero `TempDir`, zero overhead).
   - Call `topological_sort_tainted_nodes(&nodes)?`.
   - Call `hydrate_step_c_non_tainted_deps`; propagate `MissingStubs` immediately if any non-tainted stub is missing.
   - Build canonical-aware sets:
     - `excluded_tainted_paths: HashSet<PathBuf>`: for every `tainted_path` and `alias_path` across all nodes, insert BOTH `lexical_normalize(p)` AND (when `p.parent()` canonicalizes to a distinct dir) `canon_parent.join(filename)`.
     - `replaced_dirs`: collect `node.emit_root.clone()` for **every** node in `nodes.values()`, PLUS every `parent` of `tainted_paths` and `alias_paths`. Deduplicate by `fs::canonicalize(&d).unwrap_or_else(|_| lexical_normalize(&d))` so each physical directory gets exactly one `overlay_{idx}`.
   - Create `scratch_dir = tempfile::Builder::new().prefix(".shardc-shadow-overlay-").tempdir()?`.
   - For each unique physical dir `(idx, (canon_dir, original_spellings))`:
     - Create `overlay_dir = scratch_dir.path().join(format!("overlay_{idx}"))`.
     - Insert every lexical spelling AND `canon_dir` into `overlay_dir_map` pointing to `overlay_dir`.
     - If `canon_dir.is_dir()`, read `fs::read_dir(&canon_dir)?`: skip entries whose filename starts with `.shardc-` or `.tmp`, skip `NotFound` errors on transient concurrent temp files, skip any entry whose normalized or canonical path is in `excluded_tainted_paths`, and create symlink `overlay_dir.join(fname) -> canon_dir.join(fname)`.
   - **Bottom-up isolated rebuild (NO writes to `target/bwob/*/deps`, NO `DagStore` mutations):**
     - Acquire local jobserver permit (same as in-place Step D, releasing `permit` on any `?` error via async block + `permit.release(any_signal_killed).await`, matching `hydrate.rs:2070–2303`).
     - For each `(k, key)` in topo order:
       - `let node = &nodes[&key];`
       - `let node_kind = if node.record.rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver") { LocalInvocationKind::ClippyDriver } else { LocalInvocationKind::Rustc };`
       - Create `stage_dir = scratch_dir.path().join(format!("stage_{k}"))`.
       - Rewrite `&node.record.raw_args` in the order that preserves `@rsp` compaction AND `ClippyDriver` shifted `args[0]`:
         1. Expand `@rsp` if needed and separate shifted `args[0]` when `node_kind == LocalInvocationKind::ClippyDriver` and `invocation_parse_start_idx(node_kind, &expanded) == 1`.
         2. Apply `rewrite_args_for_staging_out_dir` + `strip_json_and_error_format_flags` on the non-shifted tail (then re-prepend shifted `args[0]` if present).
         3. Apply `rewrite_invocation_args_for_overlay(node_kind, &staged_args, &node.record.cwd, &overlay_dir_map, scratch_dir.path(), &format!("node_{k}_args.rsp"))?` LAST so >64 KiB `@node_{k}_args.rsp` compaction is never undone by `rewrite_args_for_staging_out_dir`!
       - Spawn using the exact in-place Step D process/env setup (`hydrate.rs:2130–2180`: `resolve_local_program`, `env_clear().envs(&node.record.client_env)`, stripping `SHARDC_AUTH_TOKEN`/`RUSTC_WRAPPER`/`RUSTC_WORKSPACE_WRAPPER`/`MAKEFLAGS`/`CARGO_MAKEFLAGS`/`MFLAGS`, injecting the jobserver `CARGO_MAKEFLAGS`), verify exit 0.
       - For every emitted `.rlib` and `.rmeta` (`artifact_kind`) in `stage_dir`:
         - Resolve `target_overlay_dir = resolve_overlay_dir(&overlay_dir_map, &node.emit_root)`, move `stage_dir/<fname>` → `target_overlay_dir/<fname>` (chmod `0o644`).
         - For every `(alias_path, alias_kind)` in `&node.alias_paths`: **ONLY when `*alias_kind == artifact_kind`**, copy into `overlay_dir` for `alias_path.parent()` via temp-file + `fs::rename` (never following a symlink into `orig_dir`!), chmod `0o644`.
   - **`compact_args_if_oversized(kind, rewritten_args, scratch_dir, rsp_filename) -> anyhow::Result<Vec<String>>`:**
     - Compute `start_idx = invocation_parse_start_idx(kind, &rewritten_args)`. If total bytes across `rewritten_args[start_idx..]` exceed `64 * 1024` and no arg in `rewritten_args[start_idx..]` contains `\n` or `\r`, write those args (1 per line) to `scratch_dir.join(rsp_filename)` and return `[..rewritten_args[..start_idx], format!("@{}", rsp_path.display())]`. Also expose `pub(crate) fn compact_args_for_overlay(&self, kind: LocalInvocationKind, args: Vec<String>, rsp_filename: &str) -> anyhow::Result<Vec<String>>` on `LocalInvocationOverlay` so `wrap.rs` can re-compact after Phase 2 staging `--out-dir` rewriting.
   - **`rewrite_invocation_args_for_overlay` (`-> anyhow::Result<Vec<String>>`):**
     - Fail closed if `expand_response_files(args, cwd)` returns `Err`.
     - Compute `start_idx = invocation_parse_start_idx(kind, &expanded)` (preserving `expanded[0]` verbatim for `ClippyDriver`).
     - Stop flag rewriting at `--`.
     - **Dispatch order (CRITICAL):**
       1. First match `--extern <val>` / `--extern=<val>`: if `<val>` contains `=` with non-empty path, normalize via `let norm = lexical_normalize(&cwd.join(path_part))`, and if `norm.parent()` resolves via `resolve_overlay_dir`, rewrite path to `overlay_dir.join(filename)`.
       2. Next match `-L <val>` / `-L<val>` AND (when `kind == LocalInvocationKind::Rustdoc`) `--library-path <val>` / `--library-path=<val>`: parse optional kind prefix (`dependency=`, `crate=`, `native=`, `all=`; leave `framework=` untouched!); normalize dir via `lexical_normalize(&cwd.join(dir_part))` and if it resolves via `resolve_overlay_dir`, replace with `overlay_dir` (completely removing `<orig_dir>` from `-L` so `rustc`/`rustdoc` never sees untouched stubs or duplicate `E0464` candidates).
       3. **Only after** checks 1 & 2, skip fallback known two-arg flags (`is_two_arg_local_flag(arg)` plus `--crate-type`, `--emit`, `-C`, `--codegen`) verbatim so flag values are never misparsed as `-L`/`--extern`.
     - Finish by calling `compact_args_if_oversized(kind, rewritten, scratch_dir, rsp_filename)`.
   - Build outer `rewritten_args` via `rewrite_invocation_args_for_overlay(kind, args, cwd, &overlay_dir_map, scratch_dir.path(), "outer_args.rsp")?` and return `LocalInvocationOverlay`.
4. **`src/client/hydrate.rs` — Wire `hydrate_for_local_invocation_isolated` & `run_local_rustdoc_with_hydration`:**
   - In `hydrate_for_local_invocation_isolated`:
     1. `let parsed = parse_local_invocation_inputs(kind, args, cwd);`
     2. Run `rebuild_shadow_tainted_closure_isolated(...)` → `(pre_count, pre_bytes, overlay_opt, excluded_tainted_paths)` (or early `MissingStubs`).
     3. Run `let mut plan = plan_local_hydration(&parsed, dag_store, daemon).await;`
     4. Filter out tainted stubs so none are downloaded unnecessarily:
        ```rust
        if overlay_opt.is_some() {
            plan.targets.retain(|t| {
                let norm = lexical_normalize(&t.path);
                !excluded_tainted_paths.contains(&norm)
                    && !is_stub_shadow_tainted(dag_store, &t.stub.digest, &t.path)
            });
        }
        ```
     5. Hydrate remaining `plan.targets` via `hydrate_targets_with_daemon_or_direct` and return `LocalInvocationHydration`.
   - In `run_local_rustdoc_with_hydration` (`hydrate.rs:2599`):
     - Declare `let mut overlay_guard: Option<LocalInvocationOverlay> = None;` **before** `if !config.client.disable && !is_rustdoc_fast_probe(args)`.
     - Call `hydrate_for_local_invocation_isolated(config, LocalInvocationKind::Rustdoc, args, cwd, &dag_store, daemon.as_ref()).await`, store `overlay_guard = overlay`.
     - Pass `let effective_args: &[String] = overlay_guard.as_ref().map(|o| o.rewritten_args.as_slice()).unwrap_or(args);` to `Command::new(&real_rustdoc).args(effective_args)`.
5. **`src/client/wrap.rs` — Wire `run_local_with_dag` & `try_client_assembler_sharding`:**
   - In `run_local_with_dag` (`wrap.rs:4536`):
     - Hoist `let kind = if rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver") { LocalInvocationKind::ClippyDriver } else { LocalInvocationKind::Rustc };` and declare `let mut overlay_guard: Option<LocalInvocationOverlay> = None;` **before** `if !config.client.disable && !is_fast_probe(args)`.
     - Call `hydrate_for_local_invocation_isolated(config, kind, args, cwd, dag_store, daemon).await`, store `overlay_guard = overlay`.
     - Bind `let base_args: &[String] = overlay_guard.as_ref().map(|o| o.rewritten_args.as_slice()).unwrap_or(args);`.
     - On the non-staged execution path (`wrap.rs:4602`), pass `cmd.args(base_args)` (instead of `cmd.args(args)`).
     - If Phase 2 staged pipelined fallback is also active, call `rewrite_args_for_staging_out_dir(base_args, cwd, staging_dir.path())` (handling `None` by falling back to non-staged execution with `base_args`), and if `let Some(ref ov) = overlay_guard`, re-compact via `ov.compact_args_for_overlay(kind, staged_args, "outer_staged_args.rsp")?`.
     - **Shared `.rlib` producer safety:**
       - Add helper `pre_hash_direct_externs_with_overlay(dag_ctx: &DagLocalContext, overlay: Option<&LocalInvocationOverlay>) -> Option<Vec<DepEntry>>` (keeping `pre_hash_direct_externs(dag_ctx)` delegating with `None` so existing test caller at `wrap.rs:7366` stays intact). When `overlay` is `Some(ov)`, map each `path` in `dag_ctx.direct_extern_paths` through `ov.resolve_overlay_dir(parent)` (replacing `parent` with the overlay dir when matched) before hashing, so any locally-produced `.rlib` records the overlay-rebuilt digest (never falsely pairing local macOS SVH with the untouched remote shadow-tainted stub digest).
       - Bind `let effective_host_build_recipe = if overlay_guard.is_some() { None } else { host_build_recipe };` and use `effective_host_build_recipe` in **both** the Phase 2 staged promotion path and the non-staged `wrap.rs:4893` path.
     - Keep `overlay_guard` alive until after child exit (`drop(overlay_guard)` only after `status` is collected).
   - In `try_client_assembler_sharding` (`wrap.rs:5032–5090`):
     - Move `resolve_transitive_deps(...)` (`wrap.rs:5079`) **before** `hydrate_for_local_invocation_isolated`, and immediately `return Ok(None)` if `resolved_deps.has_shadow_tainted_inputs` (avoiding double-rebuilding the shadow-tainted closure!).
     - Then call `hydrate_for_local_invocation_isolated(config, LocalInvocationKind::Rustc, args, cwd, dag_store, Some(dc)).await`, and keep `if overlay.is_some() { return Ok(None); }` as a belt-and-suspenders guard in case search-dir fallback discovers taint.
     - If `hydrated_count > 0`, re-run `resolve_transitive_deps(...)` (binding `let mut resolved_deps`) before `collect_cargo_inputs_with_daemon_options` so newly hydrated files are no longer marked `dep.is_stub = true` in `resolved_deps.files`.

**Tests:**
- `src/client/hydrate.rs`:
  - `parse_local_invocation_inputs_parses_rustdoc_library_path`
  - `rewrite_invocation_args_for_overlay_rewrites_extern_replaces_search_dirs_and_compacts_rsp`: covers `--extern`, `--extern=`, `-L`, `-Ldependency=`, `-L native=`, `-L framework=` (untouched), `--library-path` (Rustdoc), `--` terminator, `@response` file expansion, `ClippyDriver` shifted `args[0]` preserved before `@outer_args.rsp` on >64 KiB compaction, and symlinked parent dir equivalence.
  - `hydrate_for_local_invocation_isolated_untainted_fast_path_returns_no_overlay`
- `tests/m13_shadow_taint_rebuild_e2e.rs`:
  - Keep existing `run_hydrate` and in-place tests passing!
  - Add `m13_e2e_isolated_local_fallback_preserves_deps_stubs_alias_and_sibling_remote_dag`:
    1. Set up `pure_dep` (untainted stub) → `dep_a` (shadow-tainted stub) → `dep_b` (shadow-tainted stub + top-level alias `target/debug/libdep_b.rlib`) + `sibling_consumer` depending on `dep_b`.
    2. Run `hydrate_for_local_invocation_isolated` for a local fallback crate depending on `dep_b` (including top-level alias), and actually compile & run local `rustc` with `overlay.rewritten_args` — assert compilation & execution succeed!
    3. Assert `dep_a`, `dep_b` (`.rlib` & `.rmeta`), and the top-level alias `libdep_b.rlib` in `target/bwob/debug/deps` / `target/bwob/debug` are **STILL untouched `MRSTUB01` stubs with original digests and mtimes**, `DagStore` entries for `dep_a` and `dep_b` are unchanged, `pure_dep` was hydrated in-place, and `DagStore::resolve_transitive_closure` for `sibling_consumer` STILL succeeds with **zero `dag_closure_incomplete`**!
  - Add `m13_e2e_isolated_local_rlib_producer_records_overlay_digest_and_no_host_recipe`:
    - Drive through public `shardc::client::wrap::run_wrap_with_env` (`src/client/wrap.rs:436`) with `"SHARDC_ENABLE_SHADOW_RECIPES" => "1"` and a local-fallback trigger *after* `host_build_recipe` is computed (e.g., `-C split-debuginfo=unpacked` on Linux or a 0-worker `TestCoordinator`) on a local `lib` crate depending on shadow-tainted `dep_b`; verify the emitted `.rlib`'s `DagStore` entry records the overlay-rebuilt digest (not the untouched remote shadow-tainted stub digest) and `DagStore::load_build_recipe` is `None`.

**Done when:**
- `cargo clippy --all-targets -- -D warnings` passes on `big-server-vm`.
- `cargo test --lib client::hydrate::tests`, `cargo test --lib client::wrap::tests`, `cargo test --test m13_shadow_taint_rebuild_e2e`, `cargo test --test m14a_remote_clippy_e2e`, `cargo test --test m14b3_remote_rustdoc_e2e`, and `cargo test --test m14c_macos_rustdoc_doctor_telemetry_e2e` all pass on `big-server-vm`.

**Commit:** `fix(client): isolate shadow-taint local rebuilds in per-invocation overlay dirs`
