# Plan: Milestone 8d — Cold-Start M7e Bitcode Sharding Heuristic & Nightly `-Z threads` Parallel Frontend

## Summary

Milestone 8d shrinks cold critical-path compilation tails on multi-worker clusters (`docs/DESIGN_M8_WAN_AND_CACHING.md` §3.4) in two orthogonal ways: (1) adding explicit, non-keyed `source_bytes` and `is_workspace_crate` hints on `ExecuteRequest` so M7e bitcode sharding activates on first-ever cold builds (before `crate_times.json` has any samples) for workspace crates `>= 64 KiB` and large registry crates `>= 512 KiB`, and (2) adding opt-in, non-keyed nightly `-Z threads=N` parallel frontend injection via `AssignJob` — advertised per-toolchain by workers (`parallel_frontend_supported`), slot-budgeted in `CoordinatorState` (`reserved_extra_slots` released early on `JobPipelinedMetadata` / first `BitcodeCguEmit`), clamped to the worker's `EpochJobserver` budget, and protected by a safe pre-pipelining `exit_code == 101` ICE retry (or `FallbackUnsharded` on bitcode Shard 0).

## Prerequisites

- `main` includes M7e-2 (`dedcdd9`) and M8b (`9382fa3`).
- Milestone 8d has zero proto field collisions with M8c-1 or M8a (uses `ToolchainInfo` field `11`, `ExecuteRequest` fields `26–28`, `AssignJob` field `7`, and touches no `ExecutionService` RPC definitions).
- Never run `cargo` or `rustc` locally on `ragnarok` — run all builds, tests, and `clippy` remotely on `big-server-vm` (with `flock /tmp/mr-big-build.lock`) or `precision-5770-vm` (with `flock /tmp/mr-remote-build.lock`).

## Read First

- `docs/DESIGN_M8_WAN_AND_CACHING.md` (§1, §2, §3.4, §4 D7, §6 item 4)
- `proto/many_rusts.proto` (lines 11–22, 212–240, 518–525)
- `src/config.rs` (lines 21–130, 177–428)
- `src/action_key.rs` (lines 138–205, 407–685)
- `src/client/collect.rs` (lines 40–60, 774–905, 1040–1220, 1365–1385, 1545–1655)
- `src/client/wrap.rs` (lines 1020–1045, 1815–1850, 2405–2440, 4035–4055, 4305–4345)
- `src/client/classify.rs` (lines 817–849)
- `src/coordinator/state.rs` (lines 315–425, 875–1010, 1285–1415, 1555–1645, 2120–2210, 2885–2910, 3235–3250)
- `src/coordinator/service.rs` (lines 1955–1980, 2245–2265, 2494–2580, 2750–2795, 2945–2970, 3400–3510, 3600–3655, 3780–4005)
- `src/worker/toolchain.rs` (lines 106–210)
- `src/worker/runner.rs` (lines 1485–1545, 1820–1835, 2240–2345, 3525–3650, 3745–3765, 3990–4015, 4195–4305)
- `src/worker/executor.rs` (lines 155–180, 760–780, 1260–1420)

## What It Is, and What It Is Not

**What works when done:**
- `CollectedCargoInputs.source_bytes` accurately sums raw source-tree file bytes (excluding `OUT_DIR`) across tree-bundle, non-bundle, and single-file collection modes, and `detect_is_workspace_crate` distinguishes local workspace crates from Cargo registry/git dependencies (including symlinked/unnormalized `CARGO_HOME`).
- Both `source_bytes` and `is_workspace_crate` (and `parallel_frontend_threads`) are strictly **non-keyed** in `compute_action_key` and `compute_bitcode_sharded_action_key`, preserving 100% Action Cache sharing.
- On cold clients (`estimated_duration_ms == 0`), Coordinator triggers M7e bitcode sharding for any M7e-eligible crate (`opt-level` in `1/2/3/s/z`, non-LTO, `cgu > 1`, `>= 2` bitcode workers online, empty `wait_queue`) when `(is_workspace_crate && source_bytes >= 64 KiB)` OR `source_bytes >= 512 KiB`. Once `crate_times.json` records a sample (`estimated_duration_ms > 0`), measured duration always takes precedence.
- Workers probe nightly toolchains (`rustc_release.contains("-nightly")` + `rustc -Z help` advertising `-Z threads`) and propagate `parallel_frontend_supported` through `merge_into_existing`, `aggregate_toolchain_infos`, and `MatchedToolchain`.
- When opt-in `parallel_frontend_threads` (`2..=8`, default `0`) is configured on client or coordinator and a heavy crate is assigned to a worker whose matching toolchain advertises `parallel_frontend_supported == true` and has `free_slots >= 2` (respecting higher-priority queued waiters), Coordinator clamps `k = min(requested, free_slots, cpu_cores_if_nonzero, 8)`, reserves `k - 1` extra slots in `WorkerSessionEntry.reserved_extra_slots` (counted in `worker_active_load`), sends `AssignJob.parallel_frontend_threads = k`, and releases those `k - 1` extra slots early (waking `wait_queue`) on `emit_pipelined_metadata`, `deliver_bitcode_cgu_emit`, `finish_job`, or `cancel_job`.
- Workers clamp `effective_threads` to `min(8, jobserver.budget())` (never pre-acquiring extra `EpochJobserver` tokens, since `rustc -Z threads=N` acquires them natively via `CARGO_MAKEFLAGS`) and inject `-Z threads=N` without mutating `ExecuteRequest.normalized_args`.
- If a `-Z threads`-injected job exits with `exit_code == 101` (ICE) **before** any `PipelinedMetadata` is forwarded to the client, Coordinator transparently retries once without `-Z threads` (leaving `exclude_worker_id` untouched so 1-worker clusters retry on the same worker while preserving any prior worker-failure exclusion, or via `FallbackUnsharded` without `-Z threads` for bitcode Shard 0). If `PipelinedMetadata` was already forwarded, Coordinator returns the failure without retrying.

**What is out of scope (and where it goes):**
- Stable `rustc` parallel frontend (only nightly supports `-Z threads`).
- Fat-LTO / `codegen-units=1` distributed sharding (LLVM requires a single serial CGU).
- User-supplied `-Z threads` in `RUSTFLAGS` (remains `local_only` in `src/client/classify.rs`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D7** | Explicit non-keyed `source_bytes` / `is_workspace_crate` hints for cold M7e sharding + slot-budgeted opt-in nightly `-Z threads` with safe pre-pipelining ICE retry. |

## Versions

No new crates or external dependencies are added in Milestone 8d.

## Dependency Graph

```
Phase 8d.1 (Proto + Config + Mechanical ToolchainInfo / ExecuteRequest / AssignJob literals)
    ├──▶ Phase 8d.2 (Worker: nightly parallel_frontend_supported probe, aggregation, AssignJob -Z threads injection)
    └──▶ Phase 8d.3 (Client: source_bytes/is_workspace_crate + Coordinator: cold M7e heuristic, reserved_extra_slots, ICE retry)
              │   (8d.2 and 8d.3 have 100% disjoint Edit lists and can run in parallel!)
              ▼
         Phase 8d.4 (Dedicated E2E test suite: tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs)
```

**Disjoint Edit Lists Check (8d.2 vs. 8d.3):**
- **Phase 8d.2 Edit list:** `src/worker/toolchain.rs`, `src/worker/runner.rs`, `src/worker/executor.rs`, `tests/m6a1_tree_bundles_e2e.rs`
- **Phase 8d.3 Edit list:** `src/client/collect.rs`, `src/client/wrap.rs`, `src/action_key.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`
- Zero overlapping files!

---

## Phase 8d.1 — Proto Extensions, Config Fields & Mechanical Struct Literals

**Goal:** Add `ToolchainInfo.parallel_frontend_supported`, `ExecuteRequest.{source_bytes, is_workspace_crate, parallel_frontend_threads}`, and `AssignJob.parallel_frontend_threads` to proto, add validated config fields, and update all exhaustive struct literals so the entire workspace compiles green.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/action_key.rs` (`L690` test literal)
- `src/client/cargo_cmd.rs` (3 `ToolchainInfo` literals: `L586, 697, 725`)
- `src/client/daemon.rs` (6 `ToolchainInfo` + 2 `ExecuteRequest` test literals)
- `src/client/wrap.rs` (7 `ToolchainInfo` test literals + 3 prod `ExecuteRequest` literals set to `0`/`false` initially, populated in 8d.3)
- `src/coordinator/service.rs` (8 `ToolchainInfo` + 1 `ExecuteRequest` test literal at `L4337` + 4 prod `AssignJob` literals set to `0`, wired in 8d.3)
- `src/coordinator/state.rs` (3 `ToolchainInfo` + 1 `ExecuteRequest` test literal)
- `src/worker/runner.rs` (11 `ToolchainInfo` test literals)
- `src/worker/toolchain.rs` (1 prod + 5 test `ToolchainInfo` literals)
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`
- `tests/m7c1_streaming_cas_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- `tests/m8b_binary_action_cache_e2e.rs`

**Contracts (in full):**

1. `proto/many_rusts.proto`:
   - In `message ToolchainInfo` (after `repeated string llvm_targets = 10;`):
     ```protobuf
     bool parallel_frontend_supported = 11;
     ```
   - In `message ExecuteRequest` (after `optional GlibcVersion max_worker_glibc = 25;`):
     ```protobuf
     // Non-keyed cold-start sharding & parallel-frontend hints (ignored by Action Cache key).
     uint64 source_bytes = 26;
     bool is_workspace_crate = 27;
     uint32 parallel_frontend_threads = 28;
     ```
   - In `message AssignJob` (after `optional uint64 max_cached_binary_bytes = 6;`):
     ```protobuf
     // 0 = disabled; 2..=8 = inject `-Z threads=N` on nightly worker without mutating normalized_args.
     uint32 parallel_frontend_threads = 7;
     ```

2. `src/config.rs`:
   - Constants:
     ```rust
     pub const DEFAULT_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES: u64 = 64 * 1024;
     pub const DEFAULT_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES: u64 = 512 * 1024;
     pub const MAX_PARALLEL_FRONTEND_THREADS: u32 = 8;
     ```
   - `ClientConfig` (`#[serde(default)]`):
     ```rust
     pub parallel_frontend_threads: u32, // default: 0 (0 = disabled, or 2..=8)
     ```
   - `CoordinatorConfig` (`#[serde(default)]`):
     ```rust
     pub cold_shard_min_workspace_source_bytes: u64, // default: 64 * 1024 (0 disables workspace cold heuristic)
     pub cold_shard_min_registry_source_bytes: u64,  // default: 512 * 1024 (0 disables registry cold heuristic)
     pub parallel_frontend_threads: u32,             // default: 0 (0 = disabled, or 2..=8)
     ```
   - Inline inside `Config::load_with_env` (where all env overrides at `L213–378` and `anyhow::ensure!` validations at `L388–425` live):
     - Add 4 `parse_env_int` blocks:
       - `MANY_RUSTS_COORDINATOR_COLD_SHARD_MIN_WORKSPACE_SOURCE_BYTES` (`u64`, after `L292`)
       - `MANY_RUSTS_COORDINATOR_COLD_SHARD_MIN_REGISTRY_SOURCE_BYTES` (`u64`, after `L292`)
       - `MANY_RUSTS_COORDINATOR_PARALLEL_FRONTEND_THREADS` (`u32`, after `L292`)
       - `MANY_RUSTS_CLIENT_PARALLEL_FRONTEND_THREADS` (`u32`, after `L372`)
     - Helper: `fn is_valid_parallel_frontend_threads(v: u32) -> bool { v == 0 || (2..=MAX_PARALLEL_FRONTEND_THREADS).contains(&v) }`.
     - Add 2 inline `anyhow::ensure!` checks around `L418` validating `config.client.parallel_frontend_threads` and `config.coordinator.parallel_frontend_threads` (rejecting e.g. `1` or `9` with descriptive errors).

**Steps:**
1. Update `proto/many_rusts.proto` with the exact field numbers above (`11`, `26`, `27`, `28`, `7`).
2. Update `src/config.rs` with the constants, fields, defaults, inline env overrides, and inline `anyhow::ensure!` validation inside `Config::load_with_env`.
3. Add `parallel_frontend_supported: false` to all 56 explicit `ToolchainInfo` literals across `src/` and `tests/`.
4. Add `source_bytes: 0, is_workspace_crate: false, parallel_frontend_threads: 0` to all 20 explicit `ExecuteRequest` literals without `..Default::default()`, and `parallel_frontend_threads: 0` to all 4 `AssignJob` literals in `src/coordinator/service.rs`.

**Tests:**
- `src/config.rs`:
  - `config_defaults_and_role_partitioning`: assert `cold_shard_min_workspace_source_bytes == 65_536`, `cold_shard_min_registry_source_bytes == 524_288`, `coordinator.parallel_frontend_threads == 0`, `client.parallel_frontend_threads == 0`.
  - `m8d_config_env_overrides_and_validation`: verify valid values (`0`, `2`, `8`) pass, invalid values (`1`, `9`) fail validation for both client and coordinator, and cold-shard byte thresholds parse from env.

**Done when:**
- Remote build (`big-server-vm` or `precision-5770-vm`): `cargo test --lib config::tests` and `cargo check --all-targets` pass with 0 warnings.

**Commit:** `feat(m8d): add cold-sharding and parallel-frontend proto and config fields`

---

## Phase 8d.2 — Worker Nightly `-Z threads` Probe, Aggregation & Safe Flag Injection

**Goal:** Probe nightly `-Z threads` support during worker toolchain discovery, propagate `parallel_frontend_supported` through toolchain merging/aggregation/`MatchedToolchain`, and safely clamp and inject `-Z threads=N` in `worker/executor.rs` using the existing `EpochJobserver` FIFO without mutating `ExecuteRequest.normalized_args`.

**Edit:**
- `src/worker/toolchain.rs`
- `src/worker/runner.rs`
- `src/worker/executor.rs`
- `tests/m6a1_tree_bundles_e2e.rs` (`ExecutionContext` test literal at `L594`)

**Contracts (in full):**

1. `src/worker/toolchain.rs`:
   ```rust
   pub(crate) fn parse_z_help_supports_threads(stdout: &str) -> bool {
       stdout.lines().any(|line| {
           let trimmed = line.trim_start();
           trimmed.starts_with("-Z threads=")
               || trimmed.starts_with("-Z threads ")
               || trimmed.starts_with("threads=")
               || trimmed.starts_with("threads ")
       })
   }

   fn probe_parallel_frontend_support(rustc_bin: &Path, rustc_release: &str) -> bool {
       if !rustc_release.contains("-nightly") {
           return false;
       }
       let Ok(out) = Command::new(rustc_bin).args(["-Z", "help"]).output() else {
           return false;
       };
       out.status.success() && parse_z_help_supports_threads(&String::from_utf8_lossy(&out.stdout))
   }
   ```
   - Call `probe_parallel_frontend_support(&direct_bin, &rustc_release)` inside `probe_rustc_binary` and set `ToolchainInfo.parallel_frontend_supported`.
   - In `merge_into_existing` (`L181–207`): `existing.info.parallel_frontend_supported |= tc.info.parallel_frontend_supported;`.

2. `src/worker/runner.rs`:
   - In `aggregate_toolchain_infos` (`L1485–1538`): `aggregated[idx].parallel_frontend_supported |= tc.info.parallel_frontend_supported;`.
   - In `MatchedToolchain` (`L4198–4204`, populated at `L4289–4295`): add `parallel_frontend_supported: bool`. Update all **9** unit-test `MatchedToolchain` literals in `src/worker/runner.rs` (`L5731, 5746, 5821, 5865, 6278, 6290, 7166, 7213, 8961`) to `parallel_frontend_supported: false`.
   - In `AssignJob` handler (`L2240–2345`) → `run_assigned_job` (`L3529–3555`, plus test caller `L7323`): pass `requested_parallel_frontend_threads: u32` (`assign.parallel_frontend_threads`).
   - In `run_assigned_job`, bind `parallel_frontend_supported: matched_parallel_frontend_supported` inside the existing by-value destructure `let MatchedToolchain { ... } = matched;` at `L3638–3644`!
   - After acquiring single `semaphore` permit + single `jobserver.acquire()` lease at `L3748` (**do NOT pre-acquire extra jobserver tokens!**), compute:
     ```rust
     let effective_parallel_frontend_threads = if matched_parallel_frontend_supported
         && validated_shard.is_none()
         && requested_parallel_frontend_threads >= 2
     {
         let clamped = requested_parallel_frontend_threads
             .min(crate::config::MAX_PARALLEL_FRONTEND_THREADS)
             .min(u32::try_from(jobserver.budget()).unwrap_or(u32::MAX));
         if clamped >= 2 { clamped } else { 0 }
     } else {
         0
     };
     ```
     Pass `parallel_frontend_threads: effective_parallel_frontend_threads` into `ExecutionContext` at `L3996`.

3. `src/worker/executor.rs`:
   - Add `pub parallel_frontend_threads: u32` to `ExecutionContext` (`L158–172`; update all **31** test literals in `executor.rs` (`L3008..6025`) and `tests/m6a1_tree_bundles_e2e.rs:594` to `0`).
   - In `LocalProcessExecutor::execute` (`L1349–1378`), inject `-Z threads=N` before `final_args.extend(expanded_args)` (strictly when `ctx.parallel_frontend_threads >= 2 && ctx.shard_execution.is_none()`):
     ```rust
     if ctx.parallel_frontend_threads >= 2 && ctx.shard_execution.is_none() {
         final_args.push("-Z".to_string());
         final_args.push(format!("threads={}", ctx.parallel_frontend_threads));
     }
     ```
     **Invariant:** `ctx.normalized_args` is never mutated; `CARGO_MAKEFLAGS=--jobserver-auth=fifo:<fifo>` is already set at `L1411–1415` so `rustc -Z threads=N` draws its extra tokens natively from the worker's `EpochJobserver`.

**Steps:**
1. Implement `parse_z_help_supports_threads` + `probe_parallel_frontend_support` and update `probe_rustc_binary` and `merge_into_existing` in `src/worker/toolchain.rs`.
2. Propagate `parallel_frontend_supported` through `aggregate_toolchain_infos` and `MatchedToolchain` (including all 9 test literals and the `L3638` destructure), and thread + clamp `parallel_frontend_threads` in `src/worker/runner.rs`.
3. Add `parallel_frontend_threads` to `ExecutionContext`, inject `-Z threads=N` in `LocalProcessExecutor::execute`, and update all 31 test literals in `src/worker/executor.rs` plus `tests/m6a1_tree_bundles_e2e.rs:594`.

**Tests:**
- `src/worker/toolchain.rs`:
  - `parse_z_help_supports_threads_matches_nightly_format_and_rejects_unrelated`: test real `-Z threads=val -- use a thread pool with N threads`, reject `-Z thinlto`, and confirm `probe_parallel_frontend_support` returns `false` for non-nightly `rustc_release` (e.g. `"1.86.0"`) without spawning.
  - `merge_into_existing_ors_parallel_frontend_supported`: verify `false | true == true`.
- `src/worker/runner.rs`:
  - `aggregate_toolchain_infos_ors_parallel_frontend_supported`: verify aggregation preserves `true`.
- `src/worker/executor.rs`:
  - `execute_injects_z_threads_when_enabled_and_skips_when_zero_or_cgu_sharded`: use a fake `rustc` script printing argv to stderr; verify `-Z threads=4` is injected when `parallel_frontend_threads == 4` (both normal and bitcode Shard 0), omitted when `0`, and omitted when `shard_execution.is_some()`.

**Done when:**
- Remote build: `cargo test --lib worker::toolchain::tests`, `cargo test --lib worker::runner::tests`, `cargo test --lib worker::executor::tests`, and `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `feat(m8d): probe nightly parallel frontend and inject bounded -Z threads on workers`

---

## Phase 8d.3 — Client Hints, Coordinator Cold M7e Sharding, Slot Budget & ICE Retry

**Goal:** Populate `source_bytes`, `is_workspace_crate`, and `parallel_frontend_threads` on `ExecuteRequest` (strictly non-keyed), enable cold-start M7e bitcode sharding in Coordinator, add slot-budgeted `reserved_extra_slots` reservation & early release in `CoordinatorState`, and implement safe pre-pipelining `exit_code == 101` ICE retry / `FallbackUnsharded` in `CoordinatorService`.

**Edit:**
- `src/client/collect.rs`
- `src/client/wrap.rs`
- `src/action_key.rs` (unit tests confirming non-keyed invariance)
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts (in full):**

1. `src/client/collect.rs`:
   - Add `pub source_bytes: u64` to `CollectedCargoInputs` (`L43–52`).
   - Fix `src_file_bytes` accounting in BOTH `collect_cargo_inputs_with_options` and `collect_cargo_inputs_with_daemon_options`:
     - Avoid `rustc`'s `unused_assignments` lint (which fails `clippy --all-targets -- -D warnings`): either declare `let src_file_bytes: u64;` uninitialized or return `src_file_bytes` as the 3rd element of the `(client_src_root, rel_rs_canonical, src_file_bytes)` tuple across all three branches:
       - In `bundle_dirs == true`: `packed.total_file_bytes`
       - In `bundle_dirs == false` (strictly BEFORE the `out_dir` walk!): `source_bytes`
       - In `manifest_dir == None` (strictly BEFORE the `out_dir` walk!): `source_bytes`
     - Populate `CollectedCargoInputs.source_bytes = src_file_bytes`.
   - Add helper (clean minimal signature — no unused `client_src_root` param!):
     ```rust
     pub fn detect_is_workspace_crate(
         manifest_dir: Option<&Path>,
         client_env: &HashMap<String, String>,
     ) -> bool
     ```
     Rules (deterministic, no network, symlink-safe):
     - `let Some(mdir) = manifest_dir else { return false; };`
     - Compute `mdir_norm = lexical_normalize(mdir)` and `mdir_canon = std::fs::canonicalize(mdir).ok()`.
     - Determine `cargo_home` from `client_env.get("CARGO_HOME")` (if non-empty) else `client_env.get("HOME").filter(|h| !h.is_empty()).map(|h| PathBuf::from(h).join(".cargo"))`.
     - If `cargo_home` is `Some(ch)`: for each cache subdir in `[ch.join("registry").join("src"), ch.join("git").join("checkouts")]`, compare both `lexical_normalize(&sub)` against `mdir_norm` AND (when both canonicalize) `std::fs::canonicalize(&sub)` against `mdir_canon`. If `starts_with` matches any, return `false`.
     - Also check path components of `mdir_norm` (and `mdir_canon` if `Some`):
       - If it matches `.../registry/src/<reg>/<crate>` (for *any* single normal `<reg>` component, including alternate/private registries — do not restrict to `crates.io` names) and `std::fs::symlink_metadata(mdir.join(".cargo-ok")).is_ok_and(|m| m.file_type().is_file())`, return `false`.
       - If consecutive normal path components contain `[".cargo", "git", "checkouts"]`, return `false`.
     - Otherwise return `true`.

2. `src/client/wrap.rs`:
   - At all 3 `ExecuteRequest` construction sites (`L1819` daemon, `L2409` non-daemon direct, `L4310` `ExecuteShards`), where `manifest_dir` is already `Option<&Path>` and `client_env` is already `&HashMap<String, String>`:
     - `source_bytes: collected.source_bytes`
     - `is_workspace_crate: crate::client::collect::detect_is_workspace_crate(manifest_dir, client_env)`
     - `parallel_frontend_threads: config.client.parallel_frontend_threads`

3. `src/coordinator/state.rs`:
   - Helper `pub(crate) fn should_try_bitcode_sharding(config: &CoordinatorConfig, req: &ExecuteRequest) -> bool`:
     ```rust
     pub(crate) fn should_try_bitcode_sharding(
         config: &CoordinatorConfig,
         req: &ExecuteRequest,
     ) -> bool {
         if config.cgu_shard_min_duration_ms == 0 {
             return true;
         }
         if req.estimated_duration_ms > 0 {
             return req.estimated_duration_ms >= config.cgu_shard_min_duration_ms;
         }
         let ws_hit = req.is_workspace_crate
             && config.cold_shard_min_workspace_source_bytes > 0
             && req.source_bytes >= config.cold_shard_min_workspace_source_bytes;
         let reg_hit = config.cold_shard_min_registry_source_bytes > 0
             && req.source_bytes >= config.cold_shard_min_registry_source_bytes;
         ws_hit || reg_hit
     }
     ```
   - Helper `pub(crate) fn effective_requested_parallel_frontend_threads(config: &CoordinatorConfig, req: &ExecuteRequest) -> u32`:
     ```rust
     let coord = if (2..=crate::config::MAX_PARALLEL_FRONTEND_THREADS)
         .contains(&config.parallel_frontend_threads)
     {
         config.parallel_frontend_threads
     } else {
         0
     };
     let client = if (2..=crate::config::MAX_PARALLEL_FRONTEND_THREADS)
         .contains(&req.parallel_frontend_threads)
     {
         req.parallel_frontend_threads
     } else {
         0
     };
     match (coord, client) {
         (0, 0) => 0,
         (c, 0) => c,
         (0, cl) => cl,
         (c, cl) => c.min(cl),
     }
     ```
   - Extract shared helper `#[allow(clippy::too_many_arguments)] fn toolchain_matches_spec(tc: &ToolchainInfo, rustc_release: &str, rustc_commit_hash: &str, host_triple: &str, llvm_version: &str, target_triple: &str, parsed_link_mode: crate::proto::LinkMode, requires_host_abi: bool, require_cgu_sharding: bool, require_bitcode_target_arch: Option<&str>) -> bool` from `worker_matches_spec` (`L2142–2157`), and reuse it in both `worker_matches_spec` and `worker_supports_parallel_frontend(worker, req, require_bitcode_target_arch)` (adding `&& tc.parallel_frontend_supported`) so Coordinator and Worker toolchain matching can never diverge on multi-toolchain workers!
   - `WorkerSessionEntry` adds `reserved_extra_slots: HashMap<String, usize>` (initialized `HashMap::new()`).
   - `worker_active_load(w)`:
     ```rust
     fn worker_active_load(w: &WorkerSessionEntry) -> usize {
         w.active_jobs.len()
             + w.active_bitcode_tasks.len()
             + w.reserved_extra_slots.values().sum::<usize>()
     }
     ```
   - `AssignedJob` (`L320–328`) adds `pub parallel_frontend_threads: u32`.
   - Signature updates:
     - `try_assign_job(&self, req: &ExecuteRequest, exclude_worker_id: Option<&str>) -> AssignDecision` (`L878`): keep signature unchanged, delegating to `try_assign_job_for_waiter(req, exclude_worker_id, None, true)`.
     - `try_assign_job_for_waiter(&self, req: &ExecuteRequest, exclude_worker_id: Option<&str>, waiter_guard: Option<&QueueWaiterGuard>, allow_parallel_frontend: bool) -> AssignDecision` (update all 3 unit-test callers at `state.rs:2891, 2901, 3242` to pass `true`).
     - `try_assign_bitcode_shard0(&self, req: &ExecuteRequest) -> Option<AssignedJob>`: uses `allow_parallel_frontend = true` with `require_bitcode_target_arch = Some(target_arch)`.
   - Reservation logic at assignment time (both `try_assign_job_for_waiter` and `try_assign_bitcode_shard0`):
     - Compute `available_free` BEFORE inserting `job_id` into `worker.active_jobs` (in `try_assign_job_for_waiter`, use `remaining_free.as_ref().and_then(|fc| fc.get(&chosen_id).copied()).unwrap_or_else(|| (worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker)))` so higher-priority queued waiters are never starved; in `try_assign_bitcode_shard0`, `wait_queue` is guaranteed empty so use `(worker.max_concurrent_jobs as usize).saturating_sub(worker_active_load(worker))`).
     - `let desired = effective_requested_parallel_frontend_threads(&self.config, req);`
     - `let cpu_cap = if worker.cpu_cores > 0 { worker.cpu_cores } else { u32::MAX };` (keeps Coordinator slot reservation aligned with worker's `EpochJobserver` budget `max_concurrent_jobs.min(cpu_cores)` without breaking synthetic `cpu_cores: 0` tests!).
     - Eligibility: `allow_parallel_frontend && desired >= 2 && available_free >= 2 && should_try_bitcode_sharding(&self.config, req) && worker_supports_parallel_frontend(worker, req, bitcode_arch_opt)`.
     - If eligible:
       ```rust
       let k = desired
           .min(u32::try_from(available_free).unwrap_or(u32::MAX))
           .min(cpu_cap)
           .min(crate::config::MAX_PARALLEL_FRONTEND_THREADS);
       if k >= 2 {
           worker.reserved_extra_slots.insert(job_id.clone(), (k - 1) as usize);
           k
       } else {
           0
       }
       ```
       Store `k` in `AssignedJob.parallel_frontend_threads`.
   - Early & terminal slot release (all 4 points in `src/coordinator/state.rs`):
     1. `emit_pipelined_metadata` (`L1559`): remove `&pm.job_id` from `worker.reserved_extra_slots` (guarded by `worker.session_id == session_id` as already checked at `L1574`); if `Some(n)` with `n > 0`, drop mutable worker borrow and call `wake_eligible_waiters_locked(&mut inner)`.
     2. `deliver_bitcode_cgu_emit` (`L1397`): lock `mut inner`, look up `(worker_id, valid_session)` from `in_flight_jobs.get(&emit.parent_job_id)`; if `valid_session`, look up `workers.get_mut(&worker_id)` checking `worker.session_id == session_id` and remove `&emit.parent_job_id` from `worker.reserved_extra_slots`; drop mutable worker borrow and if `Some(n)` with `n > 0`, call `wake_eligible_waiters_locked(&mut inner)`.
     3. `finish_job` (`L1587`): `worker.reserved_extra_slots.remove(job_id);` next to `worker.active_jobs.remove(job_id);`.
     4. `cancel_job` (`L1610`): `worker.reserved_extra_slots.remove(job_id);` next to `worker.active_jobs.remove(job_id);`.

4. `src/coordinator/service.rs`:
   - Replace the bitcode sharding duration predicate at `L3410–3411` with `crate::coordinator::state::should_try_bitcode_sharding(&state.config, &req)`.
   - In `run_bitcode_sharded_attempt` (`L2502–2510`): bind `parallel_frontend_threads: shard0_parallel_frontend_threads` in the `let AssignedJob { ... } = shard0;` destructure and pass `parallel_frontend_threads: shard0_parallel_frontend_threads` on `AssignJob` at `L2525`.
   - In `run_execute_task` (`L3603–3611`): bind `parallel_frontend_threads: assigned_parallel_frontend_threads` in the `let AssignedJob { ... } = assigned;` destructure and pass `parallel_frontend_threads: assigned_parallel_frontend_threads` on `AssignJob` at `L3614`.
   - Add `disable_parallel_frontend: bool` to `ShardedAttemptOutcome::FallbackUnsharded { reason, failed_worker_id, disable_parallel_frontend }` (`L2253`):
     - Set `disable_parallel_frontend: false` on all **25** existing construction sites (`L2354, 2363, 2377, 2438, 2446, 2455, 2560, 2572, 2792, 2802, 2826, 2918, 2988, 3018, 3045, 3055, 3069, 3080, 3105, 3116, 3134, 3201, 3244, 3255, 3267`).
     - In `run_bitcode_sharded_attempt` (`L2765`): after `broker_tasks.abort_all(); drop(cleanup_guard);`, if `result.exit_code == 101 && shard0_parallel_frontend_threads >= 2`:
       return `ShardedAttemptOutcome::FallbackUnsharded { reason: "bitcode shard0 exited with code 101 under -Z threads; retrying unsharded without -Z threads".to_string(), failed_worker_id: None, disable_parallel_frontend: true }`.
     - In `run_execute_task`: initialize `let mut disable_parallel_frontend_from_sharded = false;` at `L3406`, and bind `disable_parallel_frontend` in **both** match sites (`L3425` and `L3456`: `disable_parallel_frontend_from_sharded |= disable_parallel_frontend;`).
   - In `run_execute_task` single-worker retry loop:
     - Initialize `let mut allow_parallel_frontend = !disable_parallel_frontend_from_sharded;`, `let mut retried_parallel_frontend_ice = false;`, and `let mut attempt = start_attempt;`.
     - Pass `allow_parallel_frontend` to `state.try_assign_job_for_waiter(&req, exclude_worker_id.as_deref(), waiter.as_ref(), allow_parallel_frontend)`.
     - Replace `for attempt in start_attempt..2` with `'attempt: loop { ... }`, inserting **`attempt += 1;`** immediately before ALL **7** existing `continue 'attempt;` sites (`L3634, L3810, L3827, L3906, L3946, L3977, L3994`) so every existing error path keeps its exact bounded retry cap and can never infinite-loop!
     - At `L3918` (`JobEvent::Completed` when `result.exit_code != 0`):
       ```rust
       if result.exit_code == 101
           && assigned_parallel_frontend_threads >= 2
           && !pipelined_emitted
           && !retried_parallel_frontend_ice
       {
           tracing::warn!(
               %action_key,
               %worker_id,
               threads = assigned_parallel_frontend_threads,
               "nightly -Z threads job exited with code 101 (ICE) before pipelining; retrying once without -Z threads"
           );
           retried_parallel_frontend_ice = true;
           allow_parallel_frontend = false;
           // Do NOT clear exclude_worker_id: if attempt 0 failed on another worker,
           // keep that worker excluded; if attempt 0 itself ICE'd, exclude_worker_id is
           // already None so 1-worker clusters still retry on the same worker.
           continue 'attempt;
       }
       ```
       If `pipelined_emitted == true`, do NOT retry — forward the `Completed` failure immediately!

**Steps:**
1. Fix `src_file_bytes` accounting, expose `CollectedCargoInputs.source_bytes`, and add symlink-safe `detect_is_workspace_crate` in `src/client/collect.rs`.
2. Wire `source_bytes`, `is_workspace_crate`, and `parallel_frontend_threads` into all 3 `ExecuteRequest` sites in `src/client/wrap.rs`.
3. Add non-keyed AC invariance tests in `src/action_key.rs`.
4. Extract `toolchain_matches_spec`, implement `should_try_bitcode_sharding`, `effective_requested_parallel_frontend_threads`, `reserved_extra_slots` reservation (with `cpu_cap`) & all 4 release points in `src/coordinator/state.rs`.
5. Wire cold-start sharding gate, `AssignJob.parallel_frontend_threads`, `FallbackUnsharded.disable_parallel_frontend` (all 25 sites + 2 match arms), 7 `attempt += 1` sites, and pre-pipelining `exit_code == 101` ICE retry in `src/coordinator/service.rs`.

**Tests:**
- `src/client/collect.rs`:
  - `source_bytes_consistent_across_bundle_nonbundle_and_excludes_out_dir`: collect a fixture with `src/` and `OUT_DIR` under both `bundle_dirs=true` and `bundle_dirs=false` and verify `source_bytes` equals raw `src/` bytes only (excluding `OUT_DIR`).
  - `detect_is_workspace_crate_classifies_workspace_registry_git_and_standalone`: verify local workspace returns `true`, `<CARGO_HOME>/registry/src/...`, `<CARGO_HOME>/git/checkouts/...`, symlinked `CARGO_HOME`, and `manifest_dir == None` return `false`.
- `src/action_key.rs`:
  - `m8d_non_keyed_fields_do_not_change_action_key_or_bitcode_key`: vary `source_bytes`, `is_workspace_crate`, and `parallel_frontend_threads` and assert both `compute_action_key` and `compute_bitcode_sharded_action_key` remain bit-for-bit identical.
- `src/coordinator/state.rs`:
  - `should_try_bitcode_sharding_cold_heuristics_and_measured_precedence`: test `estimated_duration_ms == 0` workspace (`< 64 KiB` false, `>= 64 KiB` true), registry (`< 512 KiB` false, `>= 512 KiB` true), threshold `0` disables arm, and `estimated_duration_ms == 500` (< 2000) overrides a `1 MiB` workspace crate to `false`.
  - `parallel_frontend_reserves_extra_slots_and_releases_on_pipelined_metadata_and_bitcode_emit`: verify `worker_active_load` includes `k - 1` reserved slots, clamps to `free_slots` and `cpu_cores`, respects higher-priority `wait_queue` waiters, and releases + wakes waiters upon `emit_pipelined_metadata` and `deliver_bitcode_cgu_emit` (and `finish_job` / `cancel_job`).
- `src/coordinator/service.rs` *(note: test requests must satisfy `should_try_bitcode_sharding`, e.g., `is_workspace_crate = true, source_bytes = 128 * 1024` or `cgu_shard_min_duration_ms = 0`, and workers must advertise `parallel_frontend_supported: true` with `max_concurrent_jobs >= 4`)*:
  - `parallel_frontend_ice_101_retries_once_without_z_threads_before_pipelining`: fake worker returns `exit_code: 101` when `AssignJob.parallel_frontend_threads > 0` and `0` when `== 0`; verify transparent retry succeeds on the same worker and `AssignJob` #2 has `parallel_frontend_threads == 0`.
  - `parallel_frontend_ice_101_does_not_retry_after_pipelined_metadata`: fake worker emits `JobPipelinedMetadata` then exits `101`; verify coordinator returns `exit_code: 101` without retrying.
  - `bitcode_shard0_ice_101_cancels_cgus_and_falls_back_unsharded_without_z_threads`: fake Shard 0 worker exits `101` under `parallel_frontend_threads > 0`; verify fallback executes unsharded with `parallel_frontend_threads == 0` and succeeds.

**Done when:**
- Remote build: `cargo test --lib client::collect::tests`, `cargo test --lib action_key::tests`, `cargo test --lib coordinator::state::tests`, `cargo test --lib coordinator::service::tests`, and `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `feat(m8d): add cold-start bitcode sharding heuristic, slot-budgeted -Z threads, and ICE retry`

---

## Phase 8d.4 — End-to-End Verification (`tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`)

**Goal:** Add an end-to-end test suite verifying cold-start M7e bitcode sharding on a brand-new `MANY_RUSTS_DATA_DIR`, non-keyed Action Cache sharing, and nightly `-Z threads` slot-budgeting + pre-pipelining ICE retry.

**Edit:**
- `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs` (new)

**Tests (all in `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`):**
1. `m8d_cold_start_workspace_crate_triggers_bitcode_sharding_on_run1_and_small_crate_stays_unsharded`:
   - Guarded by the same Linux bitcode-capable LLVM toolchain check as `tests/m7e1_bitcode_sharding_e2e.rs` (skipping cleanly on hosts without bitcode LLVM support).
   - Start coordinator + 2 bitcode-capable workers (`max_concurrent_jobs >= 2` so concurrent Cargo jobs never populate `wait_queue` and suppress `try_assign_bitcode_shard0`!) with default `cgu_shard_min_duration_ms = 2000` and a brand-new empty `MANY_RUSTS_DATA_DIR` (empty `crate_times.json`).
   - Build a fixture workspace containing:
     - Crate A (`lib`, `>= 64 KiB` of `.rs` source split across multiple submodules/functions so LLVM emits `>= 2` CGUs, release `-C opt-level=2`)
     - Crate B (`lib`, `< 4 KiB` of `.rs` source, release `-C opt-level=2`)
     - A small `bin` depending on Crate A and Crate B
   - Using `MANY_RUSTS_TRACE_FILE`, parse each JSON line as `TraceRecord` and assert Crate A has `record.cgu_sharded == true` (and `record.outcome == "sharded"`) on cold run #1 while Crate B has `record.cgu_sharded == false` (`record.outcome == "remote_miss"`), and the resulting binary executes cleanly.
2. `m8d_parallel_frontend_non_keyed_ac_sharing_and_ice_retry`:
   - Using an in-process coordinator + fake nightly worker(s) advertising `parallel_frontend_supported: true` with `max_concurrent_jobs = 4` and heavy requests satisfying `should_try_bitcode_sharding` (`is_workspace_crate = true`, `source_bytes = 128 * 1024`):
     - Verify a job with `parallel_frontend_threads = 4` receives `AssignJob.parallel_frontend_threads == 4` (clamped to free slots) and populates the Action Cache under the exact same `action_key` as a `parallel_frontend_threads == 0` lookup (cache hit!).
     - Verify when the nightly worker simulates a `-Z threads` ICE (`exit_code: 101` before pipelining), Coordinator automatically retries once with `AssignJob.parallel_frontend_threads == 0` and succeeds.
     - Verify when the nightly worker emits `JobPipelinedMetadata` before exiting `101`, Coordinator does NOT retry and returns `exit_code == 101`.

**Done when:**
- Remote build: `cargo test --test m8d_cold_sharding_and_parallel_frontend_e2e -- --nocapture`, full `cargo test` suite, and `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `test(m8d): add E2E suite for cold-start bitcode sharding and parallel frontend`
