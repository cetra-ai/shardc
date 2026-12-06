# Milestone 5b Plan — Client-Assembler CGU Sharding for Local-Linked Targets (`bin`, `dylib`, `cdylib`, `--test`)

## Summary

Milestone 5b extends Stage 2b-2's nightly `-Z codegen-backend` CGU sharding to local-linked Rust targets (`bin`, `dylib`, `cdylib`, `--test`). The client daemon builds/caches the local nightly plugin under `<data_dir>/client/codegen-plugins/` before requesting remote shards, submits an `ExecutionService::ExecuteShards` streaming RPC (carrying `local_speed_score`, optional `exclude_worker_id` when `colocated_worker = true`, linker-stripped remote args with guaranteed `--emit=dep-info`, and uncached `RemapOverride`s for `file!()`/debuginfo path parity), and only upon `ShardsAccepted { shard_total: K }` acquires a local `EpochJobserver` permit and spawns Local Shard `0/K` (`MODE=assemble`, buffered stdout/stderr) connected to a local `AssembleIpcBarrier`. Remote workers compile Shards `1..K-1` link-free (`MODE=shard`) and return `.o`/`.asm.o`/`.dwo` artifacts plus normalized `# env-dep:` lines from their emitted `.d` files. Before signalling `READY` to Local Shard 0, the client verifies every remote `# env-dep:` against `client_env`, stages the remote objects and `imported_manifest.tsv`, and lets Local Shard 0 run the native linker (`ld`/`lld`/`mold`/Apple `ld64`). Any shard failure, disconnect, `# env-dep:` mismatch, or plugin sentinel cleanly aborts Local Shard 0, discards buffered stdio, releases its permit, and falls back to stock unsharded local `rustc`; real compiler errors (either Local Shard 0 or remote `ShardCompileError`) fast-fail directly without redundant recompilation.

## Prerequisites

- Base commit on `milestone/stage2b`: `3a8bc3f` (Milestones 5a-1 and 5a-2 complete, code-reviewed, and `1.101`/`1.102+` nightly plugin API support added).
- No new crate dependencies required (`Cargo.toml` / `Cargo.lock` unchanged).
- All builds, `clippy`, and `cargo test` commands during implementation run on `precision-5770-vm` (`RUSTUP_TOOLCHAIN=1.99.1` with `nightly-x86_64-unknown-linux-gnu` `1.102.0-nightly` + `rustc-dev` installed) — do not run builds/tests locally on Ragnarok or on `big-server-vm`.

## Read First

- [docs/DESIGN_STAGE2B.md](../DESIGN_STAGE2B.md) — §3.4 (Client-Assembler Sharding for Local-Linked Targets), §3.5 (Protocol Surface), §4 (Decisions), §6 (Milestone 5b).
- [proto/many_rusts.proto](../../proto/many_rusts.proto) — `ExecutionService`, `ShardSpec`, `ShardCompleted`, `ShardCompileError`.
- [src/client/classify.rs](../../src/client/classify.rs) — `Classification`, `ClassifiedRemote`, `DagLocalContext`, `crate_time_key`, `-l`/`-L`/`-C`/`--emit`/`--crate-type`/`--test`/`--remap-path-prefix`.
- [src/client/rewrite.rs](../../src/client/rewrite.rs) — `rewrite_dep_info_and_verify_env`, `rewrite_stderr`, `should_fallback_on_compile_error`.
- [src/worker/executor.rs](../../src/worker/executor.rs) & [src/worker/runner.rs](../../src/worker/runner.rs) — `ShardExecutionConfig`, `LocalProcessExecutor::execute`, `run_worker_with_shutdown`, `run_assigned_job`.
- [src/coordinator/state.rs](../../src/coordinator/state.rs) & [src/coordinator/service.rs](../../src/coordinator/service.rs) — `try_assign_sharded_job`, `run_sharded_attempt`, `ExecutionServiceImpl`.
- [src/client/daemon.rs](../../src/client/daemon.rs) & [src/client/wrap.rs](../../src/client/wrap.rs) — `DaemonRequest`/`DaemonResponse`, `DaemonClient`, `ProbedToolchain`, `run_wrap_inner`, `run_local_with_dag`, `run_speculative_local`, `SpeculativeProcessGuard`, `maybe_record_local_json_artifact`.

## What It Is, and What It Is Not

**What works when Milestone 5b is done:**
- Heavy nightly `--crate-type bin`, `dylib`, `cdylib`, and `--test` invocations shard CGU codegen across `M = K - 1` remote workers while Local Shard `0/K` links natively on the client machine (both Linux↔Linux and cross-host pure-Rust macOS→Linux).
- `crate_time_key` includes a crate-kind bucket (`lib` | `bin` | `test`) so `lib` and `bin` targets of the same package never collide, and unsharded local builds of eligible `ShardableLocalLink` targets record durations into `CrateTimeStore` (skipped on sharded M5b completions to prevent threshold oscillation).
- Remote shards strip linker-only flags (`-l`, `-L native=`, `-L framework=`, `-C linker=`, `-C link-arg=`, `-C link-args=`) while preserving `-C link-dead-code` and guaranteeing `--emit=dep-info` + `# env-dep:` extraction & client-side verification before `READY`.
- Uncached remote `RemapOverride`s + relative root `.rs` handling maintain `file!()` and DWARF `DW_AT_comp_dir` / `OUT_DIR` path parity with Local Shard 0.
- `colocated_worker = true` automatically excludes the co-located worker's `worker_id` (from config or `<data_dir>/worker/worker_id`) so a machine never runs Local Shard 0 alongside Remote Shard 1.
- Clean abort + discard buffered stdio + stock local `rustc` fallback on any shard infra error, disconnect, `# env-dep:` mismatch, or plugin sentinel; fast-fail on real Local Shard 0 or remote `ShardCompileError`.

**What it is NOT (out of scope):**
- Action Cache for final linked binaries (`bin`/`dylib`/`cdylib`/`--test` remain uncached per Stage 1 & Design §3.4).
- Cross-CGU ThinLTO/FatLTO or incremental (`-C incremental=...`) sharding.
- Non-daemon (`daemon == None`) client-assembler sharding (falls back cleanly to unsharded local `rustc`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D-5b-1 | **Crate-kind bucket in `crate_time_key` (Design §3.4):** Extend `crate_time_key` with `CrateTimeKind::{Lib, Bin, Test}` (`"lib"` \| `"bin"` \| `"test"`, bucketing `dylib`/`cdylib` into `Bin` and `--test` into `Test`) so `lib` and `bin` targets of the same package never collide. |
| D-5b-2 | **Pre-flight local plugin readiness (Design §3.4):** Verify/build the client plugin under `<data_dir>/client/codegen-plugins/` BEFORE calling `ExecuteShards` so missing client `rustc-dev` never reserves and cancels remote workers. |
| D-5b-3 | **Uncached path parity via `RemapOverride` + relative root `.rs` (Design §3.4):** When `client_cwd == client_src_root` and root `.rs` is relative, keep root `.rs` relative on remote shards (`cwd = sandbox.src_dir`) and apply `remap_overrides` (`/__many_rusts__/src -> client_src_root`, `/__many_rusts__/out -> client_out_dir`) after the default remap and before user `--remap-path-prefix`. When `client_src_root` is a subdir of `client_cwd` (workspace member, e.g. `crates/foo`) and root `.rs` is relative, pass `/__many_rusts__/src/<rel_rs>` and remap `/__many_rusts__/src -> <rel_from_cwd>` so `file!()` matches Local Shard 0 identically. |
| D-5b-4 | **Mandatory `.d` `# env-dep:` verification (Design §3.4):** Remote M5b shards always emit `dep-info` and extract normalized `# env-dep:` lines from `sandbox.emit_dir/*.d` (missing `.d` → `ExecutionError`). Client runs `verify_env_dep_lines` against `client_env` before sending `READY` to Local Shard 0; any mismatch aborts Local Shard 0 and falls back cleanly to stock local `rustc`. |
| D-5b-5 | **Buffered Local Shard 0 stdio & DAG recording (Design §3.4):** Local Shard 0 runs with `Stdio::piped()` under a `LocalPermitHandle` from the daemon's `EpochJobserver` and flushes stdout/stderr (after recording any `--json=artifacts` DAG entries such as `dylib`) ONLY on non-aborted exit. |
| D-5b-6 | **Co-located worker self-exclusion (Design §3.4):** Worker persists its active `worker_id` atomically to `<data_dir>/worker/worker_id`; when `client.colocated_worker = true`, client passes `config.worker.worker_id` or the persisted file contents as `exclude_worker_id` in `ExecuteShardsRequest`. |

## Versions

No new crate dependencies are added in Milestone 5b.

## Phase Dependency Graph

```text
Phase 5b.1 (Proto ExecuteShards/RemapOverride/env_dep_lines, crate_time_key kind bucket,
            verify_env_dep_lines, worker_id file)
   │
   ├─────────────────────────────────────────────┐
   ▼                                             ▼
Phase 5b.2 (Worker RemapOverride & .d env-dep   Phase 5b.3 (Coordinator try_assign_client_shards
            extraction on Role::Shard)                      & ExecutionService::ExecuteShards RPC)
   │                                             │
   └──────────────────────┬──────────────────────┘
                          ▼
Phase 5b.4 (Client ShardableLocalLink classifier, Daemon ExecuteShards UDS proxy,
            Local Shard 0 Client-Assembler)
                          │
                          ▼
Phase 5b.5 (Client-Assembler nightly E2E integration tests)
```

*(Phases 5b.1 → 5b.2 → 5b.3 → 5b.4 → 5b.5 run sequentially on `milestone/stage2b` with remote `precision-5770-vm` verification.)*

| Phase | Files Touched |
|---|---|
| 5b.1 | `proto/many_rusts.proto`, `src/config.rs`, `src/client/classify.rs`, `src/client/rewrite.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `src/client/daemon.rs`, `src/client/wrap.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs` |
| 5b.2 | `src/worker/executor.rs`, `src/worker/runner.rs` |
| 5b.3 | `src/coordinator/state.rs`, `src/coordinator/service.rs` |
| 5b.4 | `src/client/classify.rs`, `src/client/daemon.rs`, `src/client/wrap.rs` |
| 5b.5 | `tests/m5b_client_assembler_e2e.rs` (new) |

---

## Phase 5b.1 — Proto Extensions (`ExecuteShards`, `RemapOverride`, `env_dep_lines`), `crate_time_key` Bucket & `verify_env_dep_lines`

- **Goal:** Add all additive M5b proto3 messages and the `ExecutionService::ExecuteShards` RPC, extend `crate_time_key` with `CrateTimeKind`, factor `verify_env_dep_lines` in `src/client/rewrite.rs`, persist worker `worker_id` to `<data_dir>/worker/worker_id`, and apply mechanical updates so the workspace compiles cleanly.
- **Edit:**
  - `proto/many_rusts.proto`
  - `src/config.rs`
  - `src/client/classify.rs`
  - `src/client/rewrite.rs`
  - `src/worker/executor.rs`
  - `src/worker/runner.rs`
  - `src/coordinator/state.rs`
  - `src/coordinator/service.rs`
  - `src/client/daemon.rs`
  - `src/client/wrap.rs`
  - `tests/m4a2_sched_opt_e2e.rs`
  - `tests/m5a2_remote_rlib_sharding_e2e.rs`

### Contracts & Exact Bodies

1. **`proto/many_rusts.proto` (strictly additive proto3 extensions):**
   - Add `RemapOverride`:
     ```protobuf
     message RemapOverride {
       string from_canonical = 1;
       string to = 2;
     }
     ```
   - Extend `ShardSpec` (existing tags 1..=5):
     ```protobuf
     repeated RemapOverride remap_overrides = 6;
     bool collect_env_deps = 7;
     ```
   - Extend `ShardCompleted` (existing tags 1..=6):
     ```protobuf
     repeated string env_dep_lines = 7;
     ```
   - Add Client-Assembler `ExecuteShards` messages & RPC on `ExecutionService`:
     ```protobuf
     message ExecuteShardsRequest {
       ExecuteRequest base_request = 1;
       optional string exclude_worker_id = 2;
       uint32 max_remote_shards = 3;
       optional uint32 explicit_codegen_units = 4;
       bool inject_lto_off = 5;
       repeated RemapOverride remap_overrides = 6;
     }

     message ShardsAccepted {
       uint32 shard_total = 1;
     }

     message ShardObjectsEvent {
       uint32 shard_index = 1;
       repeated string all_cgu_names = 2;
       repeated ShardCguArtifact artifacts = 3;
       repeated InlineBlob inline_outputs = 4;
       repeated string env_dep_lines = 5;
     }

     message ExecuteShardsEvent {
       oneof event {
         MissingBlobsEvent missing_blobs = 1;
         ShardsAccepted shards_accepted = 2;
         ShardObjectsEvent shard_objects = 3;
         ShardCompileError shard_compile_error = 4;
         string unavailable_reason = 5;
       }
     }
     ```
     And inside `service ExecutionService`:
     ```protobuf
     rpc ExecuteShards(ExecuteShardsRequest) returns (stream ExecuteShardsEvent);
     ```

2. **`src/config.rs`:**
   - Add `pub fn worker_id_file_path(&self) -> PathBuf { self.resolved_data_dir().join("worker").join("worker_id") }`.

3. **`src/worker/runner.rs`:**
   - In `run_worker_with_shutdown`, right after resolving `worker_id`, atomically write `worker_id` to `config.worker_id_file_path()` (create parent dir, write via `tempfile::NamedTempFile` + `persist`, best-effort warning on IO error so read-only dirs never crash worker startup).
   - Mechanical updates: in `run_assigned_job`, forward `env_dep_lines` from `ExecutionOutcome::ShardCompleted { all_cgu_names, artifacts, inline_outputs, env_dep_lines }` directly into `WorkerToCoordinator::Msg::ShardCompleted` (avoiding unused-variable warnings under `-D warnings`), and initialize `remap_overrides: Vec::new(), collect_env_deps: false` on `ShardExecutionConfig`.

4. **`src/client/classify.rs` (`CrateTimeKind` & `crate_time_key`):**
   ```rust
   #[derive(Debug, Clone, Copy, PartialEq, Eq)]
   pub enum CrateTimeKind {
       Lib,
       Bin,
       Test,
   }

   impl CrateTimeKind {
       pub fn as_str(self) -> &'static str {
           match self {
               Self::Lib => "lib",
               Self::Bin => "bin",
               Self::Test => "test",
           }
       }
   }

   pub fn crate_time_key(
       crate_name: &str,
       kind: CrateTimeKind,
       opt_level: &str,
       target_triple: &str,
       is_metadata_only: bool,
   ) -> String {
       let mode = if is_metadata_only { "check" } else { "build" };
       format!("{crate_name}|{}|{opt_level}|{target_triple}|{mode}", kind.as_str())
   }
   ```
   Update all existing callers & hardcoded key strings:
   - `src/client/wrap.rs:688` (pass `CrateTimeKind::Lib`),
   - `src/client/classify.rs:1562-1567` (pass `CrateTimeKind::Lib`, update expected strings to `"serde|lib|3|x86_64-unknown-linux-gnu|build"` and `"serde|lib|0|x86_64-unknown-linux-gnu|check"`),
   - `tests/m4a2_sched_opt_e2e.rs:739,775,783,996` (replace hardcoded 4-field `"{name}|0|{host_triple}|build"` strings with `crate_time_key(..., CrateTimeKind::Lib, "0", &host_triple, false)`),
   - `tests/m5a2_remote_rlib_sharding_e2e.rs:13,1493` (pass `CrateTimeKind::Lib`).

5. **`src/client/rewrite.rs` (`verify_env_dep_lines`):**
   - Factor the `# env-dep:` verification logic from `rewrite_dep_info_and_verify_env` into a shared helper and expose:
     ```rust
     pub fn verify_env_dep_lines(
         lines: &[String],
         mapping: &PathMapping,
         client_env: &HashMap<String, String>,
     ) -> Result<(), EnvDepMismatch>
     ```
     Each element in `lines` is a raw `# env-dep:...` line (already stripped of trailing `\r`/`\n`); non-`# env-dep:` lines are rejected or skipped (specifically, require `line.as_bytes().strip_prefix(b"# env-dep:")`, returning `Err(EnvDepMismatch { key: "<malformed>".into(), expected_local: None, observed_remote: Some(line.clone()) })` if a malformed line is passed), unescaping and rewriting canonical prefixes identically to `rewrite_dep_info_and_verify_env`, and checking equality against `client_env`.

6. **Mechanical updates for compilation continuity:**
   - `src/worker/executor.rs`: add `pub remap_overrides: Vec<(String, String)>` and `pub collect_env_deps: bool` to `ShardExecutionConfig`, add `env_dep_lines: Vec<String>` to `ExecutionOutcome::ShardCompleted`, update literals and the pattern match at `executor.rs:2012` in `executor.rs` tests and `runner.rs`.
   - `src/coordinator/state.rs`: add `env_dep_lines: Vec::new()` to test `ShardCompleted` literal (L1329).
   - `src/coordinator/service.rs`: add `remap_overrides: Vec::new(), collect_env_deps: false` to `ShardSpec` literal (L802), and add stub `type ExecuteShardsStream = ReceiverStream<Result<ExecuteShardsEvent, Status>>;` + `async fn execute_shards(...) { Err(Status::unimplemented("execute_shards not yet wired")) }` to `impl ExecutionService for ExecutionServiceImpl`.
   - `src/client/daemon.rs`: add stub `type ExecuteShardsStream` + `async fn execute_shards(...) { Err(Status::unimplemented("mock")) }` to `impl ExecutionService for MockCoordExec` (L3699).

### Steps

1. Update `proto/many_rusts.proto`.
2. Update `src/config.rs` (`worker_id_file_path`) and `src/worker/runner.rs` (persist `worker_id` atomically on startup).
3. Update `CrateTimeKind` and `crate_time_key` in `src/client/classify.rs` and all call sites (`wrap.rs`, `classify.rs` tests, `tests/m4a2_sched_opt_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`).
4. Factor and export `verify_env_dep_lines` in `src/client/rewrite.rs`.
5. Apply mechanical struct-literal and `ExecutionService` stub updates across `executor.rs`, `runner.rs`, `state.rs`, `service.rs`, `daemon.rs`.
6. Add unit tests for `CrateTimeKind` / `crate_time_key`, `verify_env_dep_lines`, and `worker_id_file_path`.

### Tests

- `classify_crate_time_key_separates_lib_bin_and_test` (`src/client/classify.rs`): verifies `Lib`, `Bin`, and `Test` produce distinct keys for the same `crate_name`/`opt_level`/`target_triple`.
- `rewrite_verify_env_dep_lines_matches_and_detects_mismatch_and_canonical_paths` (`src/client/rewrite.rs`): verifies matching present/absent env vars, canonical `/__many_rusts__/out/...` path rewriting in env values, mismatch detection (`option_env!` present locally vs absent remotely and vice versa), and malformed non-`# env-dep:` line rejection.
- `config_worker_id_file_path_under_worker_role_dir` (`src/config.rs`): verifies `<data_dir>/worker/worker_id`.

### Done When (on `precision-5770-vm`)

```bash
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test --lib -- classify rewrite config
RUSTUP_TOOLCHAIN=1.99.1 cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 cargo check --all-targets
```

- **Commit:** `feat(proto): add ExecuteShards proto, CrateTimeKind bucket, verify_env_dep_lines, and worker_id persistence`

---

## Phase 5b.2 — Worker Uncached `RemapOverride`s & `.d` `# env-dep:` Extraction on `Role::Shard`

- **Goal:** Apply `ShardExecutionConfig.remap_overrides` on remote shards (after default remap, before user `--remap-path-prefix`) and extract normalized `# env-dep:` lines from `sandbox.emit_dir/*.d` when `collect_env_deps == true`.
- **Edit:**
  - `src/worker/executor.rs`
  - `src/worker/runner.rs`

### Contracts & Exact Bodies

1. **`src/worker/executor.rs` (`LocalProcessExecutor::execute`):**
   - Right after pushing the default `--remap-path-prefix <sandbox_root_str>=/__many_rusts__` (and before `-Z codegen-backend=...` / `final_args.extend(expanded_args)`):
     ```rust
     if let Some(ref shard_cfg) = ctx.shard_execution {
         for (from_canonical, to) in &shard_cfg.remap_overrides {
             let expanded_from = from_canonical.replace(CANONICAL_PREFIX, sandbox_root_str);
             final_args.push("--remap-path-prefix".to_string());
             final_args.push(format!("{expanded_from}={to}"));
         }
     }
     ```
     *(Because `final_args` runs `[default remap, remap_overrides..., -Z/-C..., expanded_args...]`, `remap_overrides` override the default `/__many_rusts__` remap for `<sandbox>/src` and `<sandbox>/out`, while any user `--remap-path-prefix` inside `expanded_args` still wins last-match-wins!)*
   - Helper `fn collect_shard_env_dep_lines(emit_dir: &Path, sandbox_root_str: &str) -> Result<Vec<String>, String>`:
     1. Walks `emit_dir` (`WalkDir::new(emit_dir).follow_links(false)`), collecting all regular files whose path ends with `".d"`, sorted lexicographically for determinism.
     2. If no `.d` files are found, returns `Err("shard missing expected .d dep-info file for env-dep verification".to_string())`.
     3. Computes `escaped_sandbox = sandbox_root_str.replace(' ', "\\ ")`.
     4. For each `.d` file, reads bytes, splits on `b'\n'`, strips trailing `b'\r'`, and for every line starting with `b"# env-dep:"`:
        - Normalizes `escaped_sandbox` → `CANONICAL_PREFIX` and `sandbox_root_str` → `CANONICAL_PREFIX` via existing `replace_bytes`.
        - Converts to UTF-8 via `String::from_utf8` (returning `Err(...)` on non-UTF-8 `# env-dep:` line so malformed bytes never silently bypass verification).
        - Deduplicates while preserving order (via a `HashSet<String>`).
     5. Returns `Ok(lines)`.
   - Inside `LocalProcessExecutor::execute`, on `exit_code == 0` in `ShardExecutionRole::Shard { shard_dir }`:
     - If `shard_cfg.collect_env_deps`: call `collect_shard_env_dep_lines(&ctx.sandbox.emit_dir, sandbox_root_str)` (returning `ExecutionOutcome::ExecutionError(err)` on `Err`).
     - Else: `Vec::new()`.
     - Return `ExecutionOutcome::ShardCompleted { all_cgu_names, artifacts, inline_outputs, env_dep_lines }`.

2. **`src/worker/runner.rs`:**
   - Extend `ValidatedShardSpec` (`src/worker/runner.rs:1086-1145`) with `remap_overrides: Vec<(String, String)>` and `collect_env_deps: bool`.
   - In `validate_shard_spec`: validate each `RemapOverride` in `spec.remap_overrides` has `from_canonical.starts_with(CANONICAL_PREFIX)` and `!from_canonical.contains('=')` (rejecting invalid overrides with an error), and copy `(r.from_canonical, r.to)` + `spec.collect_env_deps` into `ValidatedShardSpec`.
   - In `run_assigned_job` (L1805-1893): forward `spec.remap_overrides` and `spec.collect_env_deps` into `ShardExecutionConfig` for `ValidatedShardRole::Shard` (and empty `Vec::new()` / `false` for `ValidatedShardRole::Assemble`). (`env_dep_lines` is already forwarded from `ExecutionOutcome::ShardCompleted` into `WorkerToCoordinator::Msg::ShardCompleted`.)

### Steps

1. Update `LocalProcessExecutor::execute` and add `collect_shard_env_dep_lines` in `src/worker/executor.rs`.
2. Wire `remap_overrides`, `collect_env_deps`, and `env_dep_lines` in `src/worker/runner.rs`.
3. Add unit tests in `src/worker/executor.rs`.

### Tests

- `executor_shard_collect_env_dep_lines_normalizes_paths_and_requires_d_file` (`src/worker/executor.rs`): verifies `# env-dep:` extraction, `sandbox_root` (including spaces) normalization to `/__many_rusts__`, deduplication, and `Err` when `emit_dir` contains no `.d` file.
- `executor_shard_applies_remap_overrides_before_user_args_and_collects_env_deps` (`src/worker/executor.rs`): runs a fake `rustc` script (or real `rustc`) verifying `--remap-path-prefix` ordering (`default` → `remap_overrides` → user `--remap-path-prefix`) and `ShardCompleted.env_dep_lines` output.

### Done When (on `precision-5770-vm`)

```bash
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test --lib -- worker
RUSTUP_TOOLCHAIN=1.99.1 cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 cargo check --all-targets
```

- **Commit:** `feat(worker): support uncached RemapOverride and .d env-dep extraction on SHARD jobs`

---

## Phase 5b.3 — Coordinator `try_assign_client_shards` & `ExecutionService::ExecuteShards` RPC

- **Goal:** Implement Coordinator atomic reservation of `M = K - 1` idle workers anchored on client `local_speed_score` (excluding optional `exclude_worker_id`) and the full `ExecutionService::ExecuteShards` server-streaming RPC.
- **Edit:**
  - `src/coordinator/state.rs`
  - `src/coordinator/service.rs`

### Contracts & Exact Bodies

1. **`src/coordinator/state.rs`:**
   - Add `pub struct ClientShardsAssignment`:
     ```rust
     pub struct ClientShardsAssignment {
         pub parent_job_id: String,
         pub shard_total: u32, // K = shards.len() + 1
         pub shards: Vec<AssignedShard>, // shard_index = 1..=M
     }
     ```
   - Add `pub fn try_assign_client_shards(&self, req: &ExecuteRequest, exclude_worker_id: Option<&str>, max_remote_shards: u32, explicit_codegen_units: Option<u32>) -> Option<ClientShardsAssignment>`:
     1. Return `None` if `req.rustc_commit_hash == "unknown" || req.rustc_commit_hash.is_empty()` or `max_remote_shards == 0`.
     2. Compute `needs_glibc = request_needs_glibc(req)` and `requires_host_abi = request_requires_host_abi(req)`.
     3. Acquire `self.inner.lock()` **once** (atomic reservation):
        - If `!inner.wait_queue.is_empty()` → return `None`.
        - Filter eligible workers:
          - `exclude_worker_id.is_none_or(|ex| w.worker_id != ex)`
          - `matches_requirements(w, req, needs_glibc, requires_host_abi, true)`
          - `w.cpu_cores > 0 && w.max_concurrent_jobs > 0 && w.active_jobs.len() < w.max_concurrent_jobs.min(w.cpu_cores) as usize`
        - Anchor speed (computed **before** sorting so the sort key and bottleneck evaluation key are identical and monotonically non-increasing!):
          `let local_speed = if req.local_speed_score.is_finite() && req.local_speed_score > 0.0 { req.local_speed_score } else { 1.0 };`
          `let candidate_speed = |w: &WorkerSessionEntry| -> f64 { if w.has_calibrated_speed { worker_effective_speed(w) } else { local_speed } };`
        - Sort `candidates` descending by `candidate_speed(w)`, then free budget slots desc, then `worker_id` asc.
        - `let cgu_cap = self.config.cgu_max_shards.clamp(2, 8).saturating_sub(1) as usize;`
        - `let mut max_m = candidates.len().min(max_remote_shards as usize).min(cgu_cap);`
        - If `let Some(cgu) = explicit_codegen_units`, `max_m = max_m.min(cgu.saturating_sub(1) as usize)`.
        - If `max_m == 0` → return `None`.
        - Evaluate `m in 1..=max_m` (`k = m + 1`):
          - Let `cmp_speed = candidate_speed(candidates[m - 1])` (guaranteed to be the minimum `candidate_speed` across `candidates[..m]`).
          - Because Shard 0 runs on the client (`local_speed`) and Shard `m` runs on `candidates[m - 1]` (`cmp_speed`), the bottleneck speed of the `(client, W_1..W_m)` cohort is `bottleneck = cmp_speed.min(local_speed)` (identical to `cmp_speed` whenever `cmp_speed < local_speed`, while preventing a fast `W_1 > local_speed` from falsely blocking an equally capable `W_2 > local_speed`!).
          - Compute `agg = effective_shard_speedup(k) * bottleneck`; accept iff `cmp_speed.is_finite() && cmp_speed > 0.0 && effective_shard_speedup(k) * cmp_speed > local_speed`. Pick the `m` maximizing `agg` (`agg > best_agg`, tie-breaking toward larger `m` only when `agg` strictly increases). If none qualifies → return `None`.
        - Atomically reserve `candidates[..best_m]`: generate `parent_job_id = Uuid::new_v4().to_string()`, and for `idx in 0..best_m` (`shard_index = (idx + 1) as u32`), generate `job_id = Uuid::new_v4().to_string()`, insert into `worker.active_jobs` and `inner.in_flight_jobs` (`is_sharded: true`), and return `Some(ClientShardsAssignment { parent_job_id, shard_total: (best_m + 1) as u32, shards })`.

2. **`src/coordinator/service.rs` (`ExecutionServiceImpl::execute_shards`):**
   - Validate `req.base_request` is `Some(base_req)`:
     - Check `base_req.protocol_version == PROTOCOL_VERSION` and validate every `Regular` entry's `digest` via `CasStore::validate_digest` (identical to `execute`).
   - Spawn `run_execute_shards_task(state, req, base_req, tx)` returning `ReceiverStream::new(rx)`:
     1. **Pre-upload eligibility guards (before `MissingBlobs` so cold local-linked targets never waste CAS uploads!):**
        - If `req.max_remote_shards == 0 || base_req.rustc_commit_hash == "unknown" || base_req.rustc_commit_hash.is_empty()` → emit `UnavailableReason` and return.
        - If `state.config.cgu_shard_min_duration_ms > 0 && base_req.estimated_duration_ms < state.config.cgu_shard_min_duration_ms` → emit `UnavailableReason("estimated duration below cgu_shard_min_duration_ms")` and return.
     2. Ingest `base_req.inline_inputs` via `spawn_blocking(|| ingest_inline_blobs_blocking(...))` holding `_inline_input_pins` until `input_pins` are acquired (on error → emit `UnavailableReason` and return).
     3. Pin all unique `Regular` `base_req.input_manifest` digests; if any missing → emit `MissingBlobsEvent { digests }` and return. Drop `_inline_input_pins` after `input_pins` are acquired, and hold `_input_pins` for the full RPC lifetime.
     4. Call `state.try_assign_client_shards(&base_req, req.exclude_worker_id.as_deref(), req.max_remote_shards, req.explicit_codegen_units)`. If `None` → emit `UnavailableReason("no eligible remote shard workers")` and return.
     5. Dispatch `AssignJob` to all `M` remote workers (`disable_pipelining: true`, `shard_spec: Some(ShardSpec { shard_index, shard_total, role: ShardRole::Shard as i32, inject_lto_off: req.inject_lto_off, parent_job_id, remap_overrides: req.remap_overrides, collect_env_deps: true })`) via `worker_tx.send(Ok(msg)).await` raced with `tx.closed()`. On `tx.closed()` → cancel all `M` shards and return. On send error → cancel all `M` shards, emit `UnavailableReason`, and return.
     6. Send `ExecuteShardsEvent::ShardsAccepted(ShardsAccepted { shard_total })`; if client dropped → cancel all `M` shards and return.
     7. Spawn `JoinSet<(u32, Option<JobEvent>)>` awaiting each remote shard's `event_rx.recv()`, tracking `pending_remote_shards: HashMap<u32, (String, String)>` and `shard_blob_pins: Vec<PinGuard>` (held until the task returns!).
     8. Loop while `!pending_remote_shards.is_empty()` with `tokio::select!`:
        - `() = tx.closed()`: cancel all remaining shards (`cancel_remaining_shards`) and return.
        - `Some(joined) = remote_events.join_next()`:
          - On `Err(join_err)`: cancel remaining shards, send `UnavailableReason`, return.
          - On `Ok((shard_idx, remote_ev))`: remove `(remote_job_id, remote_worker_id)` from `pending_remote_shards`:
            - `Some(JobEvent::ShardCompleted(sc))`:
              - Validate `sc.shard_index == shard_idx`, `is_safe_filename(&art.cgu_name)`, and `art.object.is_some()`.
              - Ingest `sc.inline_outputs` via `spawn_blocking(|| ingest_inline_blobs_blocking(...))` and verify/pin all artifact `OutputFile`s via `verify_and_pin_outputs(&state.cas, &shard_files)`, pushing all `PinGuard`s into `shard_blob_pins`.
              - Collect `verified_inlines` via `spawn_blocking(|| collect_inline_outputs_blocking(...))`.
              - Send `ExecuteShardsEvent::ShardObjects(ShardObjectsEvent { shard_index: sc.shard_index, all_cgu_names: sc.all_cgu_names, artifacts: sc.artifacts, inline_outputs: verified_inlines, env_dep_lines: sc.env_dep_lines })`; if send fails (client closed) → cancel remaining shards and return.
              - On any validation/ingest/pin failure → cancel remaining shards, send `UnavailableReason`, return.
            - `Some(JobEvent::ShardCompileError(ce))`:
              - Coerce `exit_code == 0 -> 1`, cancel remaining shards, send `ExecuteShardsEvent::ShardCompileError(ce)`, return.
            - `Some(JobEvent::Failed(reason)) | None`:
              - Cancel remaining shards, send `UnavailableReason(reason)`, return.
            - `Some(other)`:
              - Cancel `remote_job_id` AND all remaining shards, send `UnavailableReason`, return.
     9. Once all `M` shards have streamed `ShardObjects` cleanly, return (`tx` closes cleanly; `PinGuard`s already refreshed CAS grace TTL `CAS_PIN_GRACE = 60s` for any large non-inline downloads still in flight!).

### Steps

1. Add `ClientShardsAssignment` and `try_assign_client_shards` in `src/coordinator/state.rs`.
2. Implement `ExecutionServiceImpl::execute_shards` and `run_execute_shards_task` in `src/coordinator/service.rs`.
3. Add unit tests in `src/coordinator/state.rs` and `src/coordinator/service.rs`.

### Tests

- `coordinator_client_shards_respects_exclude_worker_local_speed_anchor_and_caps` (`src/coordinator/state.rs`):
  - Verifies `exclude_worker_id` skips the co-located worker cleanly.
  - Verifies straggler floor anchored on `local_speed_score`: `local_speed = 10.0`, `W_1 = 5.0` (`1.67 * 5.0 = 8.33 < 10.0`) → `None`; `W_1 = 7.0` (`1.67 * 7.0 = 11.67 > 10.0`) → `Some(shard_total = 2, shards.len() = 1, shard_index = 1)`.
  - Verifies `max_remote_shards`, `cgu_max_shards - 1`, `explicit_codegen_units - 1`, `wait_queue` non-empty, and `active_jobs < min(max_concurrent_jobs, cpu_cores)` budget cap.
- `coordinator_execute_shards_streams_missing_blobs_accepted_objects_compile_error_and_cancel` (`src/coordinator/service.rs`):
  - Verifies `MissingBlobsEvent` when an input blob is absent.
  - Verifies `ShardsAccepted` + `ShardObjectsEvent` (forwarding `env_dep_lines` + verified inline outputs).
  - Verifies `ShardCompileError` cancels sibling shards and terminates stream.
  - Verifies client stream drop cancels all in-flight remote shards cleanly.

### Done When (on `precision-5770-vm`)

```bash
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test --lib -- coordinator
RUSTUP_TOOLCHAIN=1.99.1 cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 cargo check --all-targets
```

- **Commit:** `feat(coordinator): add try_assign_client_shards and ExecutionService::ExecuteShards streaming RPC`

---

## Phase 5b.4 — Client `ShardableLocalLink` Classifier, Daemon `ExecuteShards` Proxy & Local Shard 0 Assembler

- **Goal:** Classify eligible local-linked invocations (`bin`, `dylib`, `cdylib`, `--test`) as `ShardableLocalLink`, stream `ExecuteShards` through the local client daemon over UDS (downloading non-inline shard blobs), and run Local Shard `0/K` (`MODE=assemble`) with pre-flight client plugin build, `EpochJobserver` permit, `AssembleIpcBarrier`, `# env-dep:` verification, buffered stdio, DAG recording, and clean unsharded fallback.
- **Edit:**
  - `src/client/classify.rs`
  - `src/client/daemon.rs`
  - `src/client/wrap.rs`

### Contracts & Exact Bodies

1. **`src/client/classify.rs` (`Classification::ShardableLocalLink`):**
   - Add:
     ```rust
     #[derive(Debug, Clone)]
     pub struct ClassifiedLocalLink {
         pub remote_shard: ClassifiedRemote,
         pub dag_ctx: DagLocalContext,
         pub crate_time_kind: CrateTimeKind,
         pub is_test_crate: bool,
         pub input_rs_is_relative: bool,
         pub input_rs_raw: String,
         pub inject_lto_off: bool,
         pub explicit_codegen_units: Option<u32>,
     }

     #[derive(Debug, Clone)]
     #[allow(clippy::large_enum_variant)]
     pub enum Classification {
         RemoteEligible(ClassifiedRemote),
         ShardableLocalLink(ClassifiedLocalLink),
         LocalOnly {
             reason: &'static str,
             dag_ctx: DagLocalContext,
         },
     }
     ```
   - Classification rules in `classify_rustc_args`:
     - Do NOT reject `--test` at the early probe check; instead record `is_test_crate = true` and push `"--test"` into `normalized_args` (so remote shards compile the identical test harness CGUs!).
     - Keep ALL Stage 1 hard local-only checks intact (`build_script_*`, `exclude_crates`, probes, `-C incremental=`, `-C target-cpu=native`, `-C save-temps`, `-C profile-use`, `-C profile-sample-use`, `--sysroot`, `--target <path.json>`, `-o`, `--emit=<kind>=<path>`, `--remap-path-scope != all`, external `-L`/`-L all=`/`-L crate=`, non-sysroot bare `--extern`, non-`embed-metadata` `-Z`, `proc-macro`, `staticlib`, root `.rs` outside `CARGO_MANIFEST_DIR`, invalid `split-debuginfo`).
     - Determine target category after Pass 2:
       - Existing `RemoteEligible`: metadata-only (`--emit` subset of `metadata | dep-info`, NOT `--test` — wait: keep existing `cargo check` on `bin` metadata-only as `RemoteEligible`, and `--test` metadata-only stays `LocalOnly` as before!) OR compiled `{lib, rlib}` (non-`--test`).
       - Candidate `ShardableLocalLink`: compiled (`emit_kinds.is_empty()` or all in `{"dep-info", "metadata", "link"}` with `"link"` present if non-empty), NOT `proc-macro`, NOT `staticlib`, and `if is_test_crate { crate_types.iter().all(|ct| ct == "bin") } else { crate_types.is_empty() || (crate_types.iter().all(|ct| matches!(ct.as_str(), "bin" | "dylib" | "cdylib" | "lib" | "rlib")) && crate_types.iter().any(|ct| matches!(ct.as_str(), "bin" | "dylib" | "cdylib"))) }`.
       - For `ShardableLocalLink`:
         - Check sharding-specific exclusions on `normalized_args` (same rules as `analyze_cgu_sharding`, last-flag-wins, stopping at `--`): reject to `LocalOnly` if `-C codegen-units=0|1` (or bare/unparseable), `-C linker-plugin-lto` (not off), or explicit non-`off` `-C lto`. Compute `inject_lto_off` (`opt_level` in `1|2|3|s|z` && `explicit_lto.is_none()`) and `explicit_codegen_units`.
         - Note: do **NOT** reject `ShardableLocalLink` on `pending_static_libs` (remote shards never link!).
         - Build `remote_shard.normalized_args` with an **explicit index-remapping rebuild pass** (so `input_rs_arg_idx`, every `DirectExtern.arg_idx`, and `last_emit_val_idx` stay 100% accurate!):
           - During Pass 2, record the indices in `normalized_args` of linker-only arguments (all `-l` / `-l<val>`, all `-L native=...` / `-Lnative=...` **including the `"-L", "native=..."` pair emitted by `LibSearchKind::All`**, and `-C linker=...`, `-C link-arg=...`, `-C link-args=...` in all 4 `-C`/`--codegen` forms with `_` → `-` normalization — **`-C link-dead-code` is strictly preserved**!), AND record `last_emit_val_idx: Option<usize>` (the index of the last `--emit=<val>` token or value token following `--emit`).
           - When stripping linker-only indices for `ShardableLocalLink`, rebuild `filtered_args` while constructing `old_to_new: Vec<Option<usize>>`, then remap `input_rs_arg_idx`, every `ext.arg_idx` in `direct_externs`, and `last_emit_val_idx`, and clear `remote_shard.native_search_dirs` and `remote_shard.verbatim_static_files` so `.a` files aren't uploaded for link-free shards.
           - Ensure `--emit` includes `dep-info` (`--`-safe!):
             - If `emit_kinds.is_empty()`: splice `"--emit=dep-info,link"` at index `0` (before `--`, alongside `--out-dir` if spliced) and increment `input_rs_arg_idx` and all `direct_externs[..].arg_idx` by `1`!
             - Else if `!emit_kinds.iter().any(|k| k == "dep-info")`: append `",dep-info"` directly onto `filtered_args[last_emit_val_idx]`!
         - Determine `crate_time_kind`: `if is_test_crate { CrateTimeKind::Test } else { CrateTimeKind::Bin }`.
         - Record `input_rs_is_relative = !Path::new(&input_rs_raw).is_absolute()` and `input_rs_raw`.
         - Return `Classification::ShardableLocalLink(ClassifiedLocalLink { ... })`.

2. **`src/client/daemon.rs` (`DaemonRequest::ExecuteShards` & `DaemonClient::open_execute_shards`):**
   - Add wire types (using `serde::Serialize, serde::Deserialize` as in `daemon.rs`):
     ```rust
     #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
     pub struct WireRemapOverride {
         pub from_canonical: String,
         pub to: String,
     }

     #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
     pub struct SerializedShardObjectsEvent {
         pub prost_bytes: Vec<u8>, // prost-encoded ShardObjectsEvent with inline_outputs stripped (transferred as binary blobs)
     }

     #[derive(Debug)]
     pub enum ClientShardsEvent {
         Accepted {
             shard_total: u32,
         },
         ShardObjects {
             event: ShardObjectsEvent,
             blobs: HashMap<String, Vec<u8>>,
         },
         CompileError {
             exit_code: i32,
             stdout: Vec<u8>,
             stderr: Vec<u8>,
         },
         Unavailable(String),
         Done,
     }
     ```
   - Add `DaemonRequest::ExecuteShards`:
     ```rust
     ExecuteShards {
         coordinator_url: String,
         request: SerializedExecuteRequest,
         input_blob_paths: HashMap<String, PathBuf>,
         crate_time_key: Option<String>,
         exclude_worker_id: Option<String>,
         max_remote_shards: u32,
         explicit_codegen_units: Option<u32>,
         inject_lto_off: bool,
         remap_overrides: Vec<WireRemapOverride>,
     }
     ```
   - Add `DaemonResponse` streaming variants:
     ```rust
     ExecuteShardsAccepted { shard_total: u32 },
     ExecuteShardsObjects {
         event: SerializedShardObjectsEvent,
         blob_count: u32,
     },
     ExecuteShardsCompileError {
         exit_code: i32,
         stdout: Vec<u8>,
         stderr: Vec<u8>,
     },
     ExecuteShardsUnavailable { reason: String },
     ExecuteShardsDone,
     ```
   - Daemon handler (`handle_connection`):
     - Looks up `estimated_duration_ms` from `state.crate_times` using `crate_time_key`, sets `exec_req.estimated_duration_ms` and `exec_req.local_speed_score = state.local_speed_score`.
     - Reuses `classify_inline_inputs_blocking` / `read_inline_inputs_blocking` (respecting `known_remote_digests` + `MAX_INLINE_INPUT_*`) to populate `exec_req.inline_inputs`, gets `(channel_gen, channel)` from `state.get_or_connect_channel(&coordinator_url)`, calls `exec_client.execute_shards(ExecuteShardsRequest { ... })` (evicting channel via `state.evict_channel(&coordinator_url, channel_gen).await` on `is_transport_status`), handles `MissingBlobs` once via existing `upload_missing_blobs_from_paths`, marks `inline_inputs` digests known and clears `exec_req.inline_inputs` before retrying `execute_shards`, and also marks `inline_inputs` digests known on `ShardsAccepted` — all raced continuously against `wait_for_uds_eof(&mut read_half)` so UDS disconnect drops the gRPC stream and cancels all remote shards!
     - On `ShardsAccepted { shard_total }`: writes `DaemonResponse::ExecuteShardsAccepted { shard_total }`.
     - On `ShardObjects(mut ev)`: decodes `ev.inline_outputs` into `blobs: HashMap<String, Vec<u8>>` via existing `verify_inline_blobs`, downloads any non-inline artifact digests (`object`, `global_asm_object`, `dwarf_object`) from Coordinator CAS via existing `download_verified_blob` (bounded by `MAX_CONCURRENT_CAS_TRANSFERS`), clears `ev.inline_outputs`, sends `DaemonResponse::ExecuteShardsObjects { event, blob_count }` followed by `write_binary_blobs(&mut write_half, &blobs)` **only when `blob_count > 0`**.
     - On `ShardCompileError(ce)`: sends `DaemonResponse::ExecuteShardsCompileError { exit_code, stdout, stderr }` and returns.
     - On `UnavailableReason(reason)`: sends `DaemonResponse::ExecuteShardsUnavailable { reason }` and returns.
     - On clean stream EOF: sends `DaemonResponse::ExecuteShardsDone`.
   - `DaemonClient::open_execute_shards(...) -> anyhow::Result<ClientShardsStream>`:
     ```rust
     #[allow(clippy::too_many_arguments)]
     pub async fn open_execute_shards(
         &self,
         coordinator_url: &str,
         req: &ExecuteRequest,
         input_blob_paths: &HashMap<String, PathBuf>,
         crate_time_key: Option<&str>,
         exclude_worker_id: Option<&str>,
         max_remote_shards: u32,
         explicit_codegen_units: Option<u32>,
         inject_lto_off: bool,
         remap_overrides: Vec<WireRemapOverride>,
     ) -> anyhow::Result<ClientShardsStream>
     ```
     Opens a dedicated UDS connection, sends `DaemonRequest::ExecuteShards`, and returns `ClientShardsStream` with `pub async fn next_event(&mut self) -> anyhow::Result<ClientShardsEvent>` (reading JSON frame, calling `read_binary_blobs` when `blob_count > 0`, decoding `ShardObjectsEvent`). Dropping `ClientShardsStream` closes the UDS socket, immediately triggering cancellation on daemon + coordinator + remote workers!

3. **`src/client/wrap.rs` (`ProbedToolchain.sysroot_rustc`, `ShardableLocalLink` handling & `try_client_assembler_sharding`):**
   - Add `sysroot_rustc: Option<PathBuf>` to `ProbedToolchain` (`Some(tc.sysroot_rustc)` in daemon `probe_driver` path; `None` in non-daemon `verify_driver_and_probe`).
   - In `run_wrap_inner`, match `Classification::ShardableLocalLink(local_link)`:
     - Build `dag_ctx_opt = if local_link.dag_ctx.has_untracked_externs && !local_link.dag_ctx.is_proc_macro_crate { None } else { Some(&local_link.dag_ctx) };`.
     - Short-circuit when `daemon.is_none()`: call `run_local_with_dag(..., dag_ctx_opt, None, None, None)` immediately without extra probes!
     - Otherwise probe toolchain via `dc.probe_driver(...)` retaining `(tc, daemon_glibc)` (on `Ok((None, _))` or error, fall back to `run_local_with_dag(..., dag_ctx_opt, daemon, None, None)`).
     - Compute `target_triple` and `crate_time_key = local_link.remote_shard.crate_name.as_deref().map(|n| crate_time_key(n, local_link.crate_time_kind, &local_link.remote_shard.opt_level, &target_triple, false))`.
     - Attempt `try_client_assembler_sharding(...)` when `config.client.cgu_sharding` && `is_nightly_release(&toolchain.release)` && `let Some(ref sysroot_rustc) = toolchain.sysroot_rustc`:
       1. Check non-Apple `-C split-debuginfo=packed|unpacked` (skip sharding if disallowed).
       2. Resolve transitive DAG deps via `dag_store.resolve_transitive_closure_with_daemon(...)`; if `None`, fall back to `run_local_with_dag(..., dag_ctx_opt, daemon, None, crate_time_key.as_deref())`.
       3. Host-ABI & glibc checks (matching `RemoteEligible` at `src/client/wrap.rs:549-570`):
          - Compute `let client_glibc = daemon_glibc.or_else(detect_glibc_version);`.
          - If `resolved_deps.has_so_inputs && client_glibc.is_none()`, skip sharding (Linux `.so` proc-macro requires glibc matching).
          - Same `cluster_host_snapshots` short-circuit as `RemoteEligible`: if `(resolved_deps.has_so_inputs || resolved_deps.has_dylib_inputs)` and 0 matching-host workers online, skip sharding.
       4. Collect inputs via `collect_cargo_inputs_with_daemon(...)` (respecting `max_source_bytes`); on error/overflow, fall back.
       5. **Pre-flight local client plugin build BEFORE calling `ExecuteShards`:** call `ensure_plugin_built_async(config.client_codegen_plugins_dir(), sysroot_rustc.clone(), toolchain.release.clone(), toolchain.commit_hash.clone(), toolchain.host_triple.clone()).await`; if `Ok(None)` or `Err(_)`, fall back without contacting Coordinator!
       6. Build uncached remote `normalized_args`, `remap_overrides` (D-5b-3), `ExecuteRequest`, and `PathMapping` using `let cwd_norm = lexical_normalize(cwd);`:
          - Start from `local_link.remote_shard.normalized_args`.
          - Compute `remap_overrides`:
            - If `local_link.input_rs_is_relative`:
              - If `collected.client_src_root == cwd_norm`: keep `normalized_args[input_rs_arg_idx]` as `local_link.input_rs_raw` (relative, e.g. `src/main.rs`), push `WireRemapOverride { from_canonical: format!("{CANONICAL_PREFIX}/src"), to: collected.client_src_root.to_string_lossy().into_owned() }`.
              - Else if `let Ok(rel_dir) = collected.client_src_root.strip_prefix(&cwd_norm)` (workspace member, e.g. `crates/foo`): set `normalized_args[input_rs_arg_idx] = format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`, push `WireRemapOverride { from_canonical: format!("{CANONICAL_PREFIX}/src"), to: rel_dir.to_string_lossy().into_owned() }`.
              - Else: set `normalized_args[input_rs_arg_idx] = format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`, push `WireRemapOverride { from_canonical: format!("{CANONICAL_PREFIX}/src"), to: collected.client_src_root.to_string_lossy().into_owned() }`.
            - Else (absolute `.rs`): set `normalized_args[input_rs_arg_idx] = format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`, push `WireRemapOverride { from_canonical: format!("{CANONICAL_PREFIX}/src"), to: collected.client_src_root.to_string_lossy().into_owned() }`.
            - If `let Some(ref od) = out_dir_env_norm`: push `WireRemapOverride { from_canonical: format!("{CANONICAL_PREFIX}/out"), to: od.to_string_lossy().into_owned() }`.
          - Rewrite `direct_externs` and `dep_search_dirs` identically to `RemoteEligible` (note: `native_search_dirs` is empty!).
          - Build `normalized_env` via `collect_normalized_env(client_env, Some(&collected.client_src_root), out_dir_env, &config.client.forward_env)`.
          - Build `ExecuteRequest` with `protocol_version: PROTOCOL_VERSION`, toolchain fields, `target_triple`, `normalized_args`, `normalized_env`, `input_manifest: collected.input_manifest`, `no_cache: true`, `client_glibc`, `local_idle_slots: 0`, `rustup_toolchain_hint`, `local_speed_score: 0.0` (filled by daemon), `inline_inputs: Vec::new()`, `estimated_duration_ms: 0` (filled by daemon), `allow_cgu_sharding: true`.
          - Build `PathMapping { src_root: collected.client_src_root, out_dir_root: out_dir_env_norm, emit_root: local_link.remote_shard.client_out_dir, dep_dirs, native_dirs: Vec::new() }`.
       7. Compute `exclude_worker_id`: when `config.client.colocated_worker`, use `config.worker.worker_id.clone().filter(|s| !s.is_empty()).or_else(|| fs::read_to_string(config.worker_id_file_path()).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))`.
       8. Call `dc.open_execute_shards(...)` (`max_remote_shards = 7`, letting Coordinator clamp to `cgu_max_shards - 1`) and await first event:
          - Only on `ClientShardsEvent::Accepted { shard_total }` (`shard_total >= 2`):
            - Acquire `permit = dc.acquire_local_permit().await` (on error → drop stream, fall back).
            - Create `shard_dir = TempDir::new()`, `sentinel_path = shard_dir.path().join("client_plugin.sentinel")` (uncreated), short `ipc_socket_path = std::env::temp_dir().join(format!("mr-cli-{}.sock", &Uuid::new_v4().simple().to_string()[..16]))`, bind `AssembleIpcBarrier::bind(ipc_socket_path)`, spawn `barrier_task` with `(decision_tx, decision_rx)` — if any of `TempDir::new()`, `AssembleIpcBarrier::bind()`, or `cmd.spawn()` fails after acquiring `permit`, explicitly drop `shards_stream`, abort+await `barrier_task` (if spawned), call `permit.release(false).await`, and return `FallbackLocal`!
            - Build Local Shard 0 args: prepend `["-Z", format!("codegen-backend={}", plugin_path.display())]` and (if `local_link.inject_lto_off`) `["-C", "lto=off"]` BEFORE original `args` (safe with `--` and preserving all `-l`/`-L`/`-C linker`/`-C link-arg`/`-o` verbatim!).
            - Spawn Local Shard 0 via `resolve_local_program(rustc_path, cwd, client_env, inherit_os_env)`:
              - `cmd.args(&local_args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0)`
              - `if !inherit_os_env { cmd.env_clear().envs(client_env); }`
              - `.env_remove("MAKEFLAGS").env_remove("CARGO_MAKEFLAGS").env_remove("MFLAGS")` before setting `CARGO_MAKEFLAGS=--jobserver-auth=fifo:<permit.fifo_path>`
              - Set `ENV_CGU_MODE=assemble`, `ENV_CGU_SHARD=0/{shard_total}`, `ENV_CGU_SHARD_DIR`, `ENV_CGU_IPC_SOCKET`, `ENV_CGU_SENTINEL`
              - Same Linux `pre_exec` (`PR_SET_PDEATHSIG` + `getppid() != parent_pid` check) and `SpeculativeProcessGuard` as `run_speculative_local`!
            - Helper closure/block on abort: send `BarrierDecision::Abort(reason)`, drop `shards_stream`, send `libc::kill(-(pid as libc::pid_t), libc::SIGKILL)`, await `child.wait().await` to reap Local Shard 0 *before* fallback `rustc` touches `--out-dir`, disarm `SpeculativeProcessGuard`, abort+await `stdout_task`/`stderr_task`/`barrier_task`, call `permit.release(true).await` (so `EpochJobserver` rotates its FIFO!), and return `FallbackLocal`!
            - Track `received_shards: HashSet<u32>`, `seen_cgu_names: HashSet<String>`, `imported_modules: Vec<ShardManifestModule>`, and `stream_done: bool = false`.
            - Loop with `tokio::select!`:
              - `ev = shards_stream.next_event(), if !stream_done`:
                - `Ok(ClientShardsEvent::ShardObjects { event, blobs })`:
                  - Check `verify_env_dep_lines(&event.env_dep_lines, &mapping, client_env)` → on `Err(_)`: abort Local Shard 0 & return `FallbackLocal`!
                  - Validate `event.shard_index in 1..shard_total`, `received_shards.insert(event.shard_index)`, `is_safe_filename(&art.cgu_name)`, `seen_cgu_names.insert(art.cgu_name.clone())`, verify each blob exists in `blobs` with `blob.len() as u64 == out_file.size_bytes`, write `.o` / `.asm.o` / `.dwo` into `shard_dir` (`0o644`).
                  - When `received_shards.len() == (shard_total - 1) as usize`: sort `imported_modules` by `cgu_name`, write `shard_dir.path().join(IMPORTED_MANIFEST_FILENAME)` atomically via `.imported_manifest.tsv.tmp` + `rename` using `format_imported_manifest(&imported_modules)`, send `BarrierDecision::Ready`, and set `stream_done = true` (so Coordinator closing the stream while Local Shard 0 runs `ld`/`ld64` does NOT abort Local Shard 0!).
                - `Ok(ClientShardsEvent::Done)`:
                  - If `received_shards.len() == (shard_total - 1) as usize`: set `stream_done = true`.
                  - Else: abort Local Shard 0 & return `FallbackLocal`!
                - `Ok(ClientShardsEvent::CompileError { exit_code, stdout, stderr })`:
                  - Abort+reap Local Shard 0 (`permit.release(true).await`), drop `shards_stream`, abort+await `barrier_task`.
                  - Rewrite `stderr = rewrite_stderr(&stderr, &mapping)`; if `should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env)` → return `FallbackLocal`!
                  - Else return `Done(WrapOutput { exit_code, stdout, stderr })` (do **NOT** write to `std::io::stdout()`/`stderr()` here — `run_wrap` writes the returned `WrapOutput` once!).
                - `Ok(ClientShardsEvent::Unavailable(reason)) | Ok(ClientShardsEvent::Accepted { .. }) | Err(_)`:
                  - Abort+reap Local Shard 0 & return `FallbackLocal`!
              - `status_res = child.wait()`:
                - Disarm `SpeculativeProcessGuard`, drop `shards_stream` (cancels any remaining remote shards immediately!), await `stdout_task`/`stderr_task`, abort+await `barrier_task`, call `permit.release(status.signal().is_some()).await`.
                - If `exit_code == 0`:
                  - If `dag_ctx_opt.is_some()` and `local_link.dag_ctx.json_artifacts_requested`: iterate lines of buffered `stderr` and call `maybe_record_local_json_artifact(..., &resolved_deps.direct_dep_entries)` for each line (recording `dylib`/`rlib`/`rmeta` DAG entries BEFORE returning!).
                  - Skip `CrateTimeStore` overwrite (sharded M5b completion!).
                  - Return `Done(WrapOutput { exit_code: 0, stdout, stderr })` (do **NOT** write to `std::io::stdout()`/`stderr()` here — `run_wrap` writes it once!).
                - If `exit_code != 0`:
                  - If `read_plugin_sentinel(&sentinel_path).is_some() || is_plugin_loader_error(&stderr)` → discard buffered stdio, return `FallbackLocal`!
                  - Else (genuine Local Shard 0 Rust compile error) → return `Done(WrapOutput { exit_code, stdout, stderr })`!
     - On `FallbackLocal` (or when sharding gate didn't trigger): call `run_local_with_dag(..., crate_time_key.as_deref())` so the unsharded build completes cleanly and records its baseline duration into `CrateTimeStore`!

### Steps

1. Update `src/client/classify.rs` (`ClassifiedLocalLink`, `Classification::ShardableLocalLink` preserving `#[derive(Debug, Clone)]` and `#[allow(clippy::large_enum_variant)]`, `--test` / `bin` / `dylib` / `cdylib` handling, index-remapping linker-flag stripping including `LibSearchKind::All`'s `-L native=` pair, `--`-safe `.d` injection, sharding exclusions), update all ~14 existing exhaustive `match classify_rustc_args(...)` blocks in `src/client/classify.rs` tests, and update the two behavioral assertions (`src/client/classify.rs:1210-1222` and `src/client/wrap.rs:3000`) to assert `Classification::ShardableLocalLink`.
2. Update `src/client/daemon.rs` (`DaemonRequest::ExecuteShards`, `DaemonResponse::ExecuteShards*`, `ClientShardsEvent`, `ClientShardsStream`, `DaemonClient::open_execute_shards`, UDS handler + CAS download).
3. Update `src/client/wrap.rs` (`ProbedToolchain.sysroot_rustc: Option<PathBuf>`, `ShardableLocalLink` branch, `try_client_assembler_sharding`, Local Shard 0 buffered execution + `# env-dep:` check + DAG recording + fallback).
4. Add unit tests in `src/client/classify.rs`, `src/client/daemon.rs`, and `src/client/wrap.rs`.

### Tests

- `classify_shardable_local_link_strips_linker_flags_preserves_link_dead_code_and_injects_dep_info` (`src/client/classify.rs`):
  - Verifies `--crate-type bin`, `dylib`, `cdylib`, omitted `--crate-type`, and `--test` classify as `ShardableLocalLink` with correct `CrateTimeKind` (`Bin` vs `Test`).
  - Verifies `-l`, `-L native=`, `-L framework=`, `-C linker=`, `-C link-arg=`, `-C link-args=` are stripped from `remote_shard.normalized_args` while `-C link-dead-code` is preserved.
  - Verifies `--emit=dep-info` is injected when omitted or missing from `--emit=link`.
  - Verifies `proc-macro`, `staticlib`, `-C codegen-units=1`, `-C lto=thin`, `-C linker-plugin-lto`, `-C incremental=...`, `-C save-temps`, and `--emit=asm` remain `LocalOnly`.
  - Verifies duplicate `--extern foo=...rlib --extern foo=...rmeta` is preserved cleanly.
- `daemon_execute_shards_streams_accepted_objects_and_cancels_on_uds_drop` (`src/client/daemon.rs`): exercises `DaemonClient::open_execute_shards` against `MockCoordExec` verifying `ShardsAccepted`, `ShardObjects` + binary blob transfer, and `ShardCompileError`.

### Done When (on `precision-5770-vm`)

```bash
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test --lib -- client
RUSTUP_TOOLCHAIN=1.99.1 cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 cargo check --all-targets
```

- **Commit:** `feat(client): add ShardableLocalLink classifier, ExecuteShards daemon proxy, and Client-Assembler Local Shard 0`

---

## Phase 5b.5 — Client-Assembler Nightly E2E Integration Tests

- **Goal:** Prove end-to-end on real nightly `rustc` that Client-Assembler sharding compiles and natively links `bin`, `cdylib`/`dylib`, and `--test` targets across remote workers, preserves `file!()` parity, catches `# env-dep:` (`option_env!`) mismatches cleanly, handles remote shard failure & `ShardCompileError`, excludes `colocated_worker`, and manages `CrateTimeStore` baselines without `lib`/`bin` key collisions.
- **Edit:**
  - `tests/m5b_client_assembler_e2e.rs` (new)

### Steps

1. Create `tests/m5b_client_assembler_e2e.rs` with `find_nightly_with_rustc_dev()` (must execute completely on `precision-5770-vm` with zero skips).
2. Implement the 3 comprehensive integration tests below using real Coordinator, real nightly Workers (started sequentially), real `many-rusts` daemon, and real `many-rusts cargo` invocations.

### Tests

1. `e2e_m5b_cargo_nightly_release_bin_cdylib_and_test_sharded_with_file_parity`:
   - Starts 1 Coordinator (`cgu_shard_min_duration_ms = 0`, `cgu_max_shards = 4`) + 2 real nightly Workers sequentially + real `many-rusts` daemon (`cgu_sharding = true`).
   - Builds a workspace with a heavy 6-submodule `bin` crate (`#[inline(never)]`, cross-CGU `pub(crate)` calls, printing computed total `656` AND `file!()` from both root `src/main.rs` and a submodule `src/sub.rs`, plus unit tests run via `cargo test --release`) and a `cdylib` crate.
   - Runs `many-rusts cargo build --release` AND `many-rusts cargo test --release` (pinned to the discovered nightly toolchain, `MANY_RUSTS_CGU_SHARDING=1`).
   - Asserts:
     - Client plugin exists under `<client_data_dir>/client/codegen-plugins/`, at least one worker's `worker_cas_dir().join("blobs")` is non-empty, AND `coord.status().await.cas_blob_count` increased beyond input blobs (proving remote shards actually executed rather than silently falling back locally!).
     - `bin` executes and prints exact `656` AND exact `file!()` strings matching a stock `rustc` build, `cdylib` `.so`/`.dylib` is produced, and `cargo test --release` passes!
   - Also verifies `CrateTimeStore` behavior with `cgu_shard_min_duration_ms = 2000`: cold build with `MANY_RUSTS_CGU_SHARDING=1` runs unsharded locally and writes `crate_time_key(..., CrateTimeKind::Bin, ...)` on daemon shutdown; re-running with a pre-seeded `4500ms` (`samples = 1`) `Bin` entry runs sharded and keeps `ewma_ms == 4500.0 && samples == 1` after daemon shutdown!
2. `e2e_m5b_option_env_mismatch_aborts_local_shard0_and_falls_back_cleanly`:
   - Starts 1 Coordinator (`cgu_shard_min_duration_ms = 0`) + 1 real nightly Worker.
   - Builds a 6-submodule `bin` crate calling `option_env!("MANY_RUSTS_TEST_LOCAL_SECRET")` with `MANY_RUSTS_TEST_LOCAL_SECRET=top-secret-42` in the client environment (not forwarded).
   - Asserts client plugin exists under `<client_data_dir>/client/codegen-plugins/` and the worker's `worker_cas_dir().join("blobs")` is non-empty (proving the remote shard actually compiled and returned `# env-dep:` before the client aborted Local Shard 0), Client-Assembler detected the mismatch before `READY` and fell back to stock local `rustc`, and executing the built binary prints `"top-secret-42"`!
3. `e2e_m5b_remote_shard_failure_compile_error_and_colocated_worker_exclusion`:
   - **Subtest A (remote shard infra failure):** 1 Coordinator (`cgu_shard_min_duration_ms = 0`) + 1 scripted mock Worker (advertising matching nightly toolchain with `cgu_sharding_supported = true` and high `speed_score` so it passes `1.67 * mock_speed > local_speed`) returning `JobError("simulated remote shard crash")` → verifies Client-Assembler aborts Local Shard 0 cleanly, discards buffered stdio, falls back to stock local `rustc`, and produces a working binary!
   - **Subtest B (remote `ShardCompileError`):** scripted mock Worker returning `ShardCompileError { exit_code: 1, stderr: b"error: simulated remote cgu compile error\n" }` → verifies Client-Assembler aborts Local Shard 0, returns `exit_code == 1` containing `"simulated remote cgu compile error"`, and does NOT run a fallback local build!
   - **Subtest C (`colocated_worker = true` self-exclusion):** starts 1 real Worker whose `worker_id` is persisted to `<data_dir>/worker/worker_id`; configures client with `colocated_worker = true` (same `data_dir`, `worker.worker_id = None` so it reads `<data_dir>/worker/worker_id`) → asserts `<data_dir>/worker/worker_id` matches `coord.status().await.workers[0].worker_id`, asserts the co-located worker's `worker_cas_dir().join("blobs")` has 0 blobs (proving zero `AssignJob`s were dispatched to it!), and asserts the client builds cleanly locally!

### Done When (on `precision-5770-vm`)

```bash
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test --test m5b_client_assembler_e2e -- --nocapture
RUSTFLAGS="-D warnings" RUSTUP_TOOLCHAIN=1.99.1 cargo test
RUSTUP_TOOLCHAIN=1.99.1 cargo clippy --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 cargo check --all-targets
```

- **Commit:** `test(codegen): add Milestone 5b client-assembler nightly E2E tests`
