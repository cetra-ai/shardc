# Milestone 8b Plan: Sound, Size-Bounded Action Cache for `ClientVirtualSysroot` Binaries

## Summary

Milestone 8b enables sound, size-bounded Action Cache lookup and persistence for remote-linked `LinkMode::ClientVirtualSysroot` executables (`--crate-type bin` and `--test`, including M7e-2 bitcode-sharded binaries), while keeping `LinkMode::WorkerNativeLibc` non-proc-macro binaries uncached, preserving M7c-2 overlapped cut-through live upload for binaries exceeding the coordinator size cap, and preserving full mixed-version compatibility with pre-M8b workers.

**Prerequisites:**
- `main` at `e0d1446` (after M7a–M7e-2, `dedcdd9`, and approved [DESIGN_M8_WAN_AND_CACHING.md](DESIGN_M8_WAN_AND_CACHING.md)).
- Remote build/test host (`precision-5770-vm` or `big-server-vm` — **never** run `cargo`/`rustc` locally on `ragnarok`).

**Read first:**
- `docs/DESIGN_M8_WAN_AND_CACHING.md` (§3.2, §4 D1, §5 Q1, §6 Milestone 1)
- `proto/many_rusts.proto` (`GetActionResultRequest`, `WorkerRegister`, `AssignJob`)
- `src/config.rs` (`ClientConfig`, `CoordinatorConfig`, `Config::load_with_env`)
- `src/action_key.rs` (`should_skip_action_cache`, `should_allow_overlapped_upload`, `compute_bitcode_sharded_action_key`)
- `src/coordinator/state.rs` (`WorkerSessionEntry`, `AssignedJob`, `register_worker`, `try_assign_job_for_waiter`, `try_assign_bitcode_shard0`)
- `src/coordinator/service.rs` (`verify_and_pin_outputs_or_live`, `try_lookup_single_key`, `lookup_action_cache_entry`, `get_action_result`, `run_bitcode_sharded_attempt`, `run_execute_task`)
- `src/worker/runner.rs` (`GrpcOutputUploader`, `WorkerRegister` construction, `AssignJob` dispatch, `run_assigned_job`)
- `src/worker/executor.rs` (`OutputUploader`, post-link upload dispatch around L2883)
- `src/client/wrap.rs` (`no_cache` calculation at L1669, non-daemon direct path `try_remote_execute` at L5315–5395)
- `src/client/daemon.rs` (`execute_remote_pipeline` `GetActionResult` at L3730–3760)

---

## What It Is, and What It Is Not

**What works when done:**
- `client.cache_linked_binaries` (default `true`, env `MANY_RUSTS_CLIENT_CACHE_LINKED_BINARIES`) enables Action Cache lookups and writes for `LinkMode::ClientVirtualSysroot` non-proc-macro `bin` and `--test` builds across both daemon and non-daemon direct client paths.
- `coordinator.max_cached_binary_bytes` (default `128 MiB`, env `MANY_RUSTS_COORDINATOR_MAX_CACHED_BINARY_BYTES`; `0` disables binary caching) enforces a coordinator-side size cap on both AC writes and AC lookups (`GetActionResult` and `Execute`).
- M8b workers advertise `supports_conditional_overlapped_upload = true` and receive `AssignJob.max_cached_binary_bytes`: outputs `<= cap` commit to CAS before `JobCompleted` and populate AC; outputs `> cap` (e.g., `452 MiB` debug `cetra`) automatically use M7c-2 `UploadBlobLive` overlapped upload and skip AC writes.
- Pre-M8b workers (`supports_conditional_overlapped_upload == false`) continue working without `CasError::NotFound`: Coordinator accepts live completion and skips AC writes for those assignments.
- M7e-2 bitcode-sharded `ClientVirtualSysroot` binaries compute and hit/write `bitcode_action_key`.
- `LinkMode::WorkerNativeLibc` non-proc-macro binaries remain strictly `no_cache = true` and uncached.

**Out of scope (deferred to other milestones):**
- WAN 1-RTT `PrepareAction`, background sysroot pre-upload, WAN zstd hint, `job_timeout_secs` bump → **M8a**.
- `many-rusts-cc` C/C++ caching for `build.rs` → **M8c-1**.
- Cold-start M7e sharding heuristic & nightly `-Z threads` → **M8d**.
- Caching `WorkerNativeLibc` non-proc-macro binaries or delta binary downloads → **Non-Goal**.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D1** (`DESIGN_M8_WAN_AND_CACHING.md`) | Cache `ClientVirtualSysroot` binaries only (size-capped, default `128 MiB`), passing `max_cached_binary_bytes` in `AssignJob` (gated on worker capability `supports_conditional_overlapped_upload`) so oversized binaries keep M7c-2 overlapped upload and pre-M8b workers remain compatible. |
| **Q1** (`DESIGN_M8_WAN_AND_CACHING.md` §5) | `client.cache_linked_binaries` defaults to `true`; `coordinator.max_cached_binary_bytes` defaults to `128 MiB` (`134_217_728` bytes). |
| **R2-M1** (`DESIGN_M8_WAN_AND_CACHING.md` §3.2) | Lookup-side size-cap enforcement runs in the shared AC lookup helper across both `GetActionResult` (via additive `GetActionResultRequest.is_linked_binary`) and `Execute` (derived from `request_is_linked_binary(&req)`), distinguishing linked executables from large `.rlib`s and executable `proc-macro` `.so`s. |

---

## Versions

No new dependencies are added in Milestone 8b.

---

## Phase Dependency Graph

```
Phase 8b.1 (proto + config + mechanical struct-literal defaults; behavior-preserving)
    │
    ▼
Phase 8b.2 (action_key + coordinator size-bounded AC + worker conditional overlapped upload)
    │
    ▼
Phase 8b.3 (client wrap.rs + daemon.rs wiring + update pre-M8b E2E expectations)
    │
    ▼
Phase 8b.4 (dedicated tests/m8b_binary_action_cache_e2e.rs suite)
```

Phases run sequentially on one branch/worktree (`.claude/worktrees/m8b`), as each builds on the previous phase's contracts.

---

## Phase 8b.1 — Proto Fields, Config, and Mechanical Struct-Literal Wiring

**Goal:** Add the three additive M8b proto fields and two config options (`client.cache_linked_binaries`, `coordinator.max_cached_binary_bytes`) with full TOML/env tests and mechanical default-value updates across all existing struct literals, preserving all existing behavior.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`

### Contracts

**`proto/many_rusts.proto`:**
```protobuf
message GetActionResultRequest {
  string action_key = 1;
  optional string secondary_action_key = 2;
  bool omit_output_blobs = 3;
  string session_id = 4;
  optional GlibcVersion max_worker_glibc = 5;
  optional string bitcode_action_key = 6;
  bool is_linked_binary = 7;
}
```
```protobuf
message WorkerRegister {
  string worker_id = 1;
  uint32 cpu_cores = 2;
  uint32 max_concurrent_jobs = 3;
  repeated ToolchainInfo toolchains = 4;
  optional GlibcVersion glibc_version = 5;
  bool auto_install_toolchains = 6;
  double speed_score = 7;
  double rtt_ms = 8;
  bool supports_tree_bundles = 9;
  bool supports_native_linking = 10;
  string cas_advertise_url = 11;
  bool supports_conditional_overlapped_upload = 12;
}
```
```protobuf
message AssignJob {
  string job_id = 1;
  ExecuteRequest request = 2;
  bool disable_pipelining = 3;
  optional ShardSpec shard_spec = 4;
  optional BitcodeShardSpec bitcode_shard_spec = 5;
  optional uint64 max_cached_binary_bytes = 6;
}
```

**`src/config.rs`:**
- Constants:
  ```rust
  pub const DEFAULT_MAX_CACHED_BINARY_BYTES: u64 = 128 * 1024 * 1024;
  ```
- `ClientConfig`:
  - Add `pub cache_linked_binaries: bool,` with default `true`.
  - Env override in `Config::load_with_env`: `MANY_RUSTS_CLIENT_CACHE_LINKED_BINARIES` via `parse_env_bool`.
- `CoordinatorConfig`:
  - Add `pub max_cached_binary_bytes: u64,` with default `DEFAULT_MAX_CACHED_BINARY_BYTES` (`134_217_728`).
  - Env override in `Config::load_with_env`: `MANY_RUSTS_COORDINATOR_MAX_CACHED_BINARY_BYTES` via `parse_env_int` (`0` is explicitly valid and means binary caching disabled; no upper-bound rejection needed beyond `u64`).

### Steps

1. Update `proto/many_rusts.proto` with `GetActionResultRequest.is_linked_binary = 7`, `WorkerRegister.supports_conditional_overlapped_upload = 12`, and `AssignJob.max_cached_binary_bytes = 6`.
2. Update `src/config.rs` with `DEFAULT_MAX_CACHED_BINARY_BYTES`, `ClientConfig.cache_linked_binaries`, `CoordinatorConfig.max_cached_binary_bytes`, their `Default` impls, and `Config::load_with_env` parsing.
3. Update all existing `GetActionResultRequest { ... }` literals (33 sites across `src/client/daemon.rs`, `src/client/wrap.rs`, `src/coordinator/service.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`) to set `is_linked_binary: false`.
4. Update all existing `WorkerRegister { ... }` literals (28 sites across `src/worker/runner.rs`, `src/client/daemon.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, and the 13 `tests/*.rs` files listed in **Edit**) to set `supports_conditional_overlapped_upload: false`.
5. Update all 4 `AssignJob { ... }` literals in `src/coordinator/service.rs` (L1881, L2440, L2858, L3516) to set `max_cached_binary_bytes: None`.
6. Add unit tests in `src/config.rs` verifying defaults, TOML loading, and env overrides (including `0` for `max_cached_binary_bytes` and `false`/`0` for `cache_linked_binaries`).

### Tests
- `config::tests::config_m8b_binary_action_cache_defaults_toml_and_env` — verifies defaults (`cache_linked_binaries == true`, `max_cached_binary_bytes == 128 * 1024 * 1024`), TOML overrides, and env overrides (`MANY_RUSTS_CLIENT_CACHE_LINKED_BINARIES=0`, `MANY_RUSTS_COORDINATOR_MAX_CACHED_BINARY_BYTES=0` and `536870912`).

### Done when
- `cargo test --lib config::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.
- `cargo test --test m7c2_live_upload_relay_e2e --test m7e2_bwob_bin_bitcode_sharding_e2e` passes (zero behavioral regression).

**Commit:** `feat(m8b): add proto fields and config for size-bounded ClientVirtualSysroot binary AC`

---

## Phase 8b.2 — `action_key`, Coordinator Size-Bounded Binary AC, and Worker Conditional Overlapped Upload

**Goal:** Enable size-bounded Action Cache lookup and persistence for `ClientVirtualSysroot` binaries (including M7e-2 bitcode-sharded binaries) in `action_key`, Coordinator, and Worker, with conditional M7c-2 overlapped upload for oversized binaries and full pre-M8b worker compatibility.

**Edit:**
- `src/action_key.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`

### Contracts

**`src/action_key.rs`:**
```rust
/// Returns `true` when `req` is a remote-linked non-`proc-macro` executable
/// (`--crate-type bin` or `--test` with `LinkMode::WorkerNativeLibc` or
/// `LinkMode::ClientVirtualSysroot`).
pub fn request_is_linked_binary(req: &ExecuteRequest) -> bool {
    let Ok(mode) = crate::proto::LinkMode::try_from(req.link_mode) else {
        return false;
    };
    mode != crate::proto::LinkMode::None && !request_is_proc_macro(req)
}

pub fn should_skip_action_cache(req: &ExecuteRequest) -> bool {
    if req.no_cache {
        return true;
    }
    let Ok(mode) = crate::proto::LinkMode::try_from(req.link_mode) else {
        return true;
    };
    if mode == crate::proto::LinkMode::WorkerNativeLibc {
        if !request_is_proc_macro(req) || req.max_worker_glibc.is_none() {
            return true;
        }
    }
    false
}
```
- In `compute_bitcode_sharded_action_key(req: &ExecuteRequest) -> Option<String>`:
  - Replace `if req.link_mode != crate::proto::LinkMode::None as i32 { return None; }` with:
    ```rust
    let link_mode_ok = req.link_mode == crate::proto::LinkMode::None as i32
        || req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32;
    if !link_mode_ok {
        return None;
    }
    ```
  - *(Note: `analyze_bitcode_sharding(req)` already rejects `ClientVirtualSysroot` `proc-macro`s and accepts non-LTO `ClientVirtualSysroot` `bin`/`--test`.)*

**`src/coordinator/state.rs`:**
- Add `supports_conditional_overlapped_upload: bool` to `WorkerSessionEntry` (populated from `reg.supports_conditional_overlapped_upload` in `register_worker`).
- Add `pub supports_conditional_overlapped_upload: bool` to `AssignedJob` (populated in both `try_assign_job_for_waiter` and `try_assign_bitcode_shard0` from `worker.supports_conditional_overlapped_upload`).

**`src/coordinator/service.rs`:**
```rust
fn total_output_bytes(outputs: &[OutputFile]) -> u64 {
    outputs
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes))
}

/// Evaluates whether a completed job may satisfy CAS verification via in-flight
/// `UploadBlobLive` (`allow_live`) and whether its result should be written to
/// Action Cache (`should_write_ac`).
fn evaluate_completion_cache_policy(
    req: &ExecuteRequest,
    worker_supports_conditional_overlapped_upload: bool,
    max_cached_binary_bytes: u64,
    outputs: &[OutputFile],
) -> (bool, bool) {
    if !request_is_linked_binary(req) {
        return (
            should_allow_overlapped_upload(req),
            !should_skip_action_cache(req),
        );
    }
    if should_skip_action_cache(req) {
        return (!req.omit_output_blobs, false);
    }
    if !worker_supports_conditional_overlapped_upload {
        // Pre-M8b worker always uses UploadBlobLive for linked binaries when
        // !omit_output_blobs; accept live completion and skip AC write.
        return (!req.omit_output_blobs, false);
    }
    if max_cached_binary_bytes == 0 || total_output_bytes(outputs) > max_cached_binary_bytes {
        // Oversized binary (or coordinator cap == 0): worker used UploadBlobLive;
        // accept live completion and skip AC write.
        return (!req.omit_output_blobs, false);
    }
    // M8b worker with output <= cap: outputs committed to CAS before JobCompleted;
    // require committed CAS verification and persist AC entry.
    (false, true)
}

fn assign_max_cached_binary_bytes(
    req: &ExecuteRequest,
    worker_supports_conditional_overlapped_upload: bool,
    max_cached_binary_bytes: u64,
) -> Option<u64> {
    if request_is_linked_binary(req)
        && !should_skip_action_cache(req)
        && worker_supports_conditional_overlapped_upload
    {
        Some(max_cached_binary_bytes)
    } else {
        None
    }
}
```
- In `try_lookup_single_key` and `lookup_action_cache_entry`:
  - Add parameter `is_linked_binary: bool`.
  - At the top of `lookup_action_cache_entry`: if `is_linked_binary && state.config.max_cached_binary_bytes == 0`, call `state.record_cache_miss();` and return `Ok(None)` immediately (skipping SQLite lookup while keeping `ClusterStatus.action_cache_misses` consistent with `cap > 0`).
  - Inside `try_lookup_single_key`: after fetching `result` from `state.action_cache.get(key)`, if `is_linked_binary && total_output_bytes(&result.outputs) > state.config.max_cached_binary_bytes`, return `Ok(None)` (treat as miss without deleting the AC entry; `lookup_action_cache_entry` then calls `state.record_cache_miss()`).
  - In `get_action_result`: pass `req.is_linked_binary`.
  - In `run_execute_task`: pass `request_is_linked_binary(&req)`.

**`src/worker/executor.rs`:**
- Extend `OutputUploader` trait:
  ```rust
  /// Whether outputs of combined size `total_output_bytes` should use overlapped
  /// live upload (`upload_blob_entries_live`). Default delegates to
  /// `supports_overlapped_upload()`.
  fn should_use_overlapped_upload(&self, _total_output_bytes: u64) -> bool {
      self.supports_overlapped_upload()
  }
  ```
- At post-link upload dispatch (L2883, shared by normal jobs and bitcode Shard 0):
  ```rust
  let total_output_bytes: u64 = outputs
      .iter()
      .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
  if !to_upload.is_empty() {
      let upload_fut = async {
          if cas_uploader.should_use_overlapped_upload(total_output_bytes) {
              cas_uploader.upload_blob_entries_live(to_upload).await
          } else {
              cas_uploader.upload_blob_entries(to_upload).await
          }
      };
  ```

**`src/worker/runner.rs`:**
- In `WorkerRegister`: set `supports_conditional_overlapped_upload: true`.
- In `GrpcOutputUploader`: add `conditional_overlapped_upload_cap: Option<u64>`.
- Implement `should_use_overlapped_upload(&self, total_output_bytes: u64) -> bool` on `GrpcOutputUploader`, and update `upload_blob_entries_live` (`src/worker/runner.rs:760`) so conditional overlapped uploads do NOT fall back to sync `upload_blob_entries`:
  ```rust
  fn should_use_overlapped_upload(&self, total_output_bytes: u64) -> bool {
      if self.bg_uploads.is_none()
          || !self.cas_pool.live_upload_supported.load(Ordering::Relaxed)
      {
          return false;
      }
      if self.allow_overlapped_upload {
          return true;
      }
      if let Some(cap) = self.conditional_overlapped_upload_cap {
          return cap == 0 || total_output_bytes > cap;
      }
      false
  }
  ```
  And in `upload_blob_entries_live` (L759–765):
  ```rust
  if !(self.allow_overlapped_upload || self.conditional_overlapped_upload_cap.is_some())
      || !self.cas_pool.live_upload_supported.load(Ordering::Relaxed)
  {
      return self.upload_blob_entries(entries).await;
  }
  ```
- In `run_assigned_job`: accept `max_cached_binary_bytes: Option<u64>` (forwarded from `assign.max_cached_binary_bytes` at L2298; pass `None` in the existing unit test call at L7289). Compute `conditional_overlapped_upload_cap` right next to `allow_overlapped_upload` at L3677–3679 (**before** `let manifest = req.input_manifest;` at L3680 partially moves `req`):
  ```rust
  let conditional_overlapped_upload_cap = if crate::action_key::request_is_linked_binary(&req)
      && !crate::action_key::should_skip_action_cache(&req)
      && !req.omit_output_blobs
      && validated_shard.is_none()
  {
      max_cached_binary_bytes
  } else {
      None
  };
  ```
  Pass `conditional_overlapped_upload_cap` into `GrpcOutputUploader` (all other `GrpcOutputUploader` literals in `runner.rs` set `conditional_overlapped_upload_cap: None`).

### Steps

1. Update `src/action_key.rs` with `request_is_linked_binary`, updated `should_skip_action_cache`, and relaxed `compute_bitcode_sharded_action_key`. Update the two pre-M8b unit tests (`bitcode_sharding_analysis_client_virtual_sysroot_bin_and_test` and `should_allow_overlapped_upload_gates_on_uncached_and_non_bwob`) and add unit tests for `request_is_linked_binary` and M8b cacheability rules (`ClientVirtualSysroot` bin/test vs `WorkerNativeLibc` bin/test vs `no_cache = true`).
2. Update `src/coordinator/state.rs` to store and expose `supports_conditional_overlapped_upload` on `WorkerSessionEntry` and `AssignedJob`.
3. Update `src/coordinator/service.rs`:
   - Add `total_output_bytes`, `evaluate_completion_cache_policy`, and `assign_max_cached_binary_bytes`.
   - Thread `is_linked_binary` into `lookup_action_cache_entry` and `try_lookup_single_key` (enforcing `max_cached_binary_bytes` on both `get_action_result` and `run_execute_task`).
   - In `run_execute_task` and `run_bitcode_sharded_attempt`: populate `AssignJob.max_cached_binary_bytes` via `assign_max_cached_binary_bytes`, and on `JobEvent::Completed` compute `(allow_live, should_write_ac)` via `evaluate_completion_cache_policy`, passing `allow_live` to `verify_and_pin_outputs_or_live` and gating `state.action_cache.put(...)` on `should_write_ac`.
   - Update the comment on `src/coordinator/service.rs:9354` to note that `w-lld` is a pre-M8b mock worker (`supports_conditional_overlapped_upload: false`) whose binary completion intentionally skips AC write for mixed-version compatibility.
4. Update `src/worker/executor.rs` (`OutputUploader::should_use_overlapped_upload` + `total_output_bytes` calculation at L2883) and `src/worker/runner.rs` (`WorkerRegister.supports_conditional_overlapped_upload: true`, `AssignJob.max_cached_binary_bytes` forwarding, `GrpcOutputUploader.conditional_overlapped_upload_cap`).
5. Add unit tests in `src/coordinator/service.rs` and `src/worker/runner.rs` covering every branch of `evaluate_completion_cache_policy`, lookup cap enforcement, pre-M8b worker compatibility, and `GrpcOutputUploader::should_use_overlapped_upload`.

### Tests
- `action_key::tests::request_is_linked_binary_and_m8b_cache_rules`: verifies `ClientVirtualSysroot` bin/test is cacheable (`!should_skip_action_cache`) when `!no_cache` and skipped when `no_cache = true`, that `compute_bitcode_sharded_action_key` (pure key function independent of `no_cache`) returns `Some(...)` for non-LTO `ClientVirtualSysroot` bin/test, and that `WorkerNativeLibc` bin/test stays unconditionally skipped (`should_skip_action_cache == true`).
- `coordinator::service::tests::m8b_binary_ac_size_cap_live_fallback_and_pre_m8b_worker_compat`:
  1. M8b worker (`supports_conditional_overlapped_upload: true`) + `ClientVirtualSysroot` bin `<= cap`: receives `AssignJob.max_cached_binary_bytes == Some(cap)`, rejects live-only completion, persists AC on committed CAS, and returns AC hit on both `GetActionResult` (`is_linked_binary: true`) and `Execute`.
  2. M8b worker + `ClientVirtualSysroot` bin `> cap`: accepts live-only completion via `UploadBlobLive`, skips AC write, and returns `Completed`.
  3. Lookup-side cap enforcement: previously cached `ClientVirtualSysroot` binary (`size == 100`) misses on both `GetActionResult` (`is_linked_binary: true`) and `Execute` (incrementing `action_cache_misses`) when `max_cached_binary_bytes` is lowered below `100` or set to `0`, while a large `.rlib` (`is_linked_binary: false`) and a `ClientVirtualSysroot` `proc-macro` `.so` (`is_linked_binary: false`) still hit AC even when `max_cached_binary_bytes == 0`.
  4. Pre-M8b worker (`supports_conditional_overlapped_upload: false`) + `ClientVirtualSysroot` bin with `no_cache: false`: receives `AssignJob.max_cached_binary_bytes == None`, accepts live-only completion without `CasError::NotFound`, and skips AC write.
- `worker::runner::tests::grpc_output_uploader_conditional_overlapped_upload_thresholds`: tests `should_use_overlapped_upload` for `< cap` (`false`), `== cap` (`false`), `> cap` (`true`), `cap == 0` (`true`), `bg_uploads == None` (`false`), `live_upload_supported == false` (`false`), and unconditional `allow_overlapped_upload == true` (`true`), AND verifies that calling `upload_blob_entries_live` with `allow_overlapped_upload: false, conditional_overlapped_upload_cap: Some(cap)` on a file `> MAX_INLINE_OUTPUT_FILE_BYTES` actually invokes `UploadBlobLive` on the mock CAS rather than falling back to sync `UploadBlob`.

### Done when
- `cargo test --lib action_key::tests coordinator::state::tests coordinator::service::tests worker::runner::tests worker::executor::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `feat(m8b): implement coordinator size-bounded binary AC and worker conditional overlapped upload`

---

## Phase 8b.3 — Client Wiring (`wrap.rs` + `daemon.rs`) and Updating Existing E2E Expectations

**Goal:** Wire `client.cache_linked_binaries` and `GetActionResultRequest.is_linked_binary` across both daemon and non-daemon direct client paths, and update the two pre-M8b E2E tests whose assertions assumed `ClientVirtualSysroot` binaries were always uncached.

**Edit:**
- `src/client/wrap.rs`
- `src/client/daemon.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`

### Contracts

**`src/client/wrap.rs`:**
- Extract a small shared helper used by BOTH the daemon path (L1669) and the non-daemon direct path (`try_remote_execute`, L5331):
  ```rust
  fn should_set_no_cache_for_remote_link(
      is_remote_link: bool,
      is_proc_macro_crate: bool,
      selected_link_mode: Option<LinkMode>,
      client_no_cache: bool,
      cache_linked_binaries: bool,
  ) -> bool {
      if is_remote_link && !is_proc_macro_crate {
          if selected_link_mode == Some(LinkMode::ClientVirtualSysroot) && cache_linked_binaries {
              client_no_cache
          } else {
              true
          }
      } else {
          client_no_cache
      }
  }
  ```
- Daemon path (L1669): call `should_set_no_cache_for_remote_link(is_remote_link, is_proc_macro_crate, selected_link_mode, config.client.no_cache, config.client.cache_linked_binaries)`.
- Non-daemon direct path (`try_remote_execute`, L5331): right after `selected_mode = Some(selected)` and `req.link_mode = selected as i32`, recompute `req.no_cache = should_set_no_cache_for_remote_link(true, is_proc_macro_crate, Some(selected), config.client.no_cache, config.client.cache_linked_binaries);` (only when `is_remote_link` / `selected != LinkMode::None`).
- Non-daemon direct `GetActionResultRequest` (L5373): set `is_linked_binary: crate::action_key::request_is_linked_binary(&req)`.

**`src/client/daemon.rs`:**
- `execute_remote_pipeline` `GetActionResultRequest` (L3735): set `is_linked_binary: crate::action_key::request_is_linked_binary(&req)`.

### Steps

1. Add `should_set_no_cache_for_remote_link` in `src/client/wrap.rs` and wire it at both L1669 (daemon path) and L5331 (non-daemon direct path), plus set `is_linked_binary: crate::action_key::request_is_linked_binary(&req)` at L5373.
2. Update `src/client/daemon.rs` at L3735 to set `is_linked_binary: crate::action_key::request_is_linked_binary(&req)`.
3. Update `tests/m6d1_sysroot_lld_e2e.rs` (L1500–1527) in `e2e_m6d1_virtual_sysroot_proc_macro_action_cache_sharing_and_linked_glibc`:
   - Because `client.cache_linked_binaries` now defaults to `true`, on the warm second build in a fresh target dir, assert that BOTH `my_macro` AND `app_bin` hit Action Cache (`assigned2` has 0 worker executions for `my_macro` and `app_bin`, `action_cache_hits >= st_before_warm.action_cache_hits + 3`, `action_cache_misses == st_before_warm.action_cache_misses`), while keeping all `my_macro` stub checks and `app_bin` execution checks intact!
4. Update `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs` (L1765–1824):
   - Assert `app_bin_req.no_cache == false`, `it_test_req.no_cache == false`, and `app_bin_req.bitcode_action_key.is_some()`.
   - Update the AC verification query at L1809 to pass `bitcode_action_key: app_bin_req.bitcode_action_key.clone()` and `is_linked_binary: true`, and assert `ac_resp.hit` (confirming M7e-2 sharded `ClientVirtualSysroot` binaries now populate the Action Cache!).
5. Add unit tests in `src/client/wrap.rs` (testing `should_set_no_cache_for_remote_link` across all combinations of `ClientVirtualSysroot`, `WorkerNativeLibc`, `proc-macro`, `cache_linked_binaries`, and `client.no_cache`) and in `src/client/daemon.rs` (verifying `GetActionResultRequest.is_linked_binary` is `true` for `ClientVirtualSysroot` bin and `false` for `rlib` and `proc-macro`).

### Tests
- `client::wrap::tests::should_set_no_cache_for_remote_link_matrix`
- `client::daemon::tests::execute_remote_pipeline_sets_is_linked_binary_on_get_action_result`
- Updated `tests/m6d1_sysroot_lld_e2e.rs` and `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- Existing `tests/m6c_remote_linking_e2e.rs` (confirms `WorkerNativeLibc` binaries remain uncached)

### Done when
- `cargo test --lib client::wrap::tests client::daemon::tests` passes.
- `cargo test --test m6c_remote_linking_e2e --test m6d1_sysroot_lld_e2e --test m7e2_bwob_bin_bitcode_sharding_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `feat(m8b): enable ClientVirtualSysroot binary AC on client and update E2E expectations`

---

## Phase 8b.4 — Dedicated M8b Binary Action Cache End-to-End Test Suite

**Goal:** Add a comprehensive end-to-end test suite in `tests/m8b_binary_action_cache_e2e.rs` verifying warm binary AC hits (`bin` + `--test`), M7e-2 bitcode-sharded binary AC hits, `max_cached_binary_bytes` size-cap enforcement + M7c-2 live upload fallback, `cache_linked_binaries = false` opt-out, and pre-M8b mixed-version worker compatibility.

**Edit:**
- `tests/m8b_binary_action_cache_e2e.rs`

### Steps

1. Create `tests/m8b_binary_action_cache_e2e.rs` using real `many-rusts` binary + in-process Coordinator/Worker + transparent gRPC proxy (following the structure of `tests/m6d1_sysroot_lld_e2e.rs` and `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, with no live network assumptions).
2. Implement the 5 E2E tests listed below, ensuring every test cleans up temp dirs and stops daemons cleanly.
3. Run the new suite plus the full `cargo test` and `cargo clippy --all-targets -- -D warnings` suite on the remote build host (`precision-5770-vm`).

### Tests
1. `m8b_e2e_client_virtual_sysroot_bin_and_test_warm_ac_hit_with_zero_worker_execs`:
   - Cold BwoB `cargo build --release` + `cargo test --release --no-run` on a multi-crate workspace (`lib_dep` + `app_bin` + `tests/it_test.rs`) populates AC.
   - Fresh `target2/` warm build hits AC for `lib_dep`, `app_bin`, AND `it_test` with **0 new worker `AssignJob`s**, materializes real `0o755` ELF64 executables (`app_bin` and `it_test`), runs both and asserts expected stdout/exit 0, and keeps `lib_dep.rlib` as an unhydrated BwoB stub.
2. `m8b_e2e_bitcode_sharded_client_virtual_sysroot_bin_warm_ac_hit`:
   - 2-worker cluster (`bc-shard` capable, `cgu_shard_min_duration_ms = 0`) compiles `app_bin` via M7e-2 bitcode sharding (`was_sharded == true`), populating `bitcode_action_key`.
   - Fresh `target2/` warm build hits AC via `bitcode_action_key` with **0 new worker executions** and runs the materialized `app_bin` cleanly.
3. `m8b_e2e_max_cached_binary_bytes_enforces_cap_and_retains_live_upload`:
   - `app_bin` embeds a runtime-used static payload exceeding `MAX_INLINE_OUTPUT_FILE_BYTES` (`256 KiB`, asserted via `metadata.len() > MAX_INLINE_OUTPUT_FILE_BYTES as u64`) so `UploadBlobLive` deterministically triggers (never inlined).
   - Coordinator configured with a tiny `max_cached_binary_bytes` (e.g., `1024` bytes, smaller than the linked `app_bin` ELF): cold build succeeds, proxy observes `UploadBlobLive` for `app_bin` (M7c-2 overlapped upload retained!), AC is NOT written (`GetActionResult` misses), and a second build in a fresh target dir re-executes `app_bin` on the worker.
   - Also verifies lookup-side cap enforcement: populate AC for `lib_dep` and `app_bin` on a coordinator with a large cap, then start a second `TestCoordinator` pointing at the **same `data_dir`** (persisted SQLite AC + CAS) with `max_cached_binary_bytes = 0` and verify a fresh-target warm build misses AC for `app_bin` while still hitting AC for `lib_dep`.
4. `m8b_e2e_cache_linked_binaries_false_opts_out_and_keeps_live_upload`:
   - `app_bin` embeds a runtime-used static payload exceeding `MAX_INLINE_OUTPUT_FILE_BYTES` (`256 KiB`, asserted).
   - Cold build with `MANY_RUSTS_CLIENT_CACHE_LINKED_BINARIES=0` sends `no_cache = true` for `app_bin`, uses `UploadBlobLive`, does not populate AC for `app_bin`, and re-executes `app_bin` on a second fresh-target build while still hitting AC for `lib_dep`.
5. `m8b_e2e_pre_m8b_worker_mixed_version_compat`:
   - `app_bin` embeds a runtime-used static payload exceeding `MAX_INLINE_OUTPUT_FILE_BYTES` (`256 KiB`, asserted).
   - Proxy over a real worker strips `WorkerRegister.supports_conditional_overlapped_upload = false`, asserts Coordinator sends `AssignJob.max_cached_binary_bytes == None` for `app_bin` (even though Coordinator received `req.no_cache == false`), and sets `assign.request.no_cache = true` on `AssignJob` forwarded to the worker **specifically when `request_is_linked_binary(&req)`** (leaving library crates unaffected while faithfully replicating a pre-M8b worker's unconditional `UploadBlobLive` behavior for linked binaries): cold build of `app_bin` with `cache_linked_binaries = true` succeeds cleanly without `CasError::NotFound`, proxy observes `UploadBlobLive`, and Coordinator skips AC write for `app_bin`.

### Done when
- `cargo test --test m8b_binary_action_cache_e2e` passes (5/5).
- Full test suite (`cargo test --lib` + all `tests/*.rs` E2E suites) passes on `precision-5770-vm`.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `test(m8b): add end-to-end tests for size-bounded ClientVirtualSysroot binary AC`
