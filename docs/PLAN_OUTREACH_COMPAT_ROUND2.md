# Plan: Outreach Real-World Compatibility Fixes (Round 2)

This plan fixes three real-world production compatibility bugs uncovered while benchmarking Qdrant (`cargo build --tests --locked`), SurrealDB (`cargo build --locked --profile devopt`), and Fuel Core (`cargo build --bin fuel-core --release --locked`) at 484 cores:
1. **Large-crate env-macro scanning & pipelined `.rmeta` SVH safety (Qdrant `segment`):** `src/client/env.rs` capped proactive source scanning at 128 files / 4 MiB, missing `include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), ...))` in `segment` (863 `.rs` files, 8.15 MiB); when `.rmeta` pipelining emitted remote `libsegment.rmeta` before `.d` triggered a local fallback for `libsegment.rlib`, the resulting SVH mismatch caused `colliding StableCrateId values`.
2. **Worker `CARGO` `locate-project` shim for `ws_manifest` (SurrealDB `surrealdb-expr` / `proc-macro-crate` 3.x):** `proc-macro-crate` discovers `[workspace]` manifests by reading `env::var("CARGO")` and spawning `cargo locate-project --workspace --message-format=plain --manifest-path=...`; with `CARGO` unset in the worker sandbox, it ignored the staged `/__shardc__/ws/Cargo.toml`.
3. **Worker per-job memory advertisement, coordinator OOM retry with memory floor, and client OOM local fallback (Fuel Core `fuel_core`):** a single-slot `-C opt-level=3 -C linker-plugin-lto -C codegen-units=1` crate landed on the 8 GiB base worker, hit the 1-slot `3584 MiB` cgroup limit (`exit 137`), and failed the build instead of retrying remotely with a higher per-job memory floor on a larger-memory worker (or falling back locally when no larger worker exists).

## Prerequisites

- Base branch: `main` at `1903f38` or later (includes Phases 1–5 of `docs/PLAN_REALWORLD_COMPAT_AND_SCALE.md` and the Cargo 1.101 E2E fixes).
- Toolchain: stable `rustc` / `cargo` (e.g. `1.99.1`) on Linux x86_64 with `bwrap` available for `linux-ns` E2E tests.
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `src/client/env.rs` lines 1–20, 680–880, 1145–1381 (`MAX_ENV_SCAN_*`, `RsEnvScanState`, `scan_crate_rs_for_env`, `collect_normalized_env_with_clippy_options`).
- `src/client/wrap.rs` lines 2330–2370, 2560–2610, 2695–2935, 3150–3545, 6260–6370, 15200–15230 (`defer_pipelined_metadata`, `'reactive: loop`, `run_local_with_dag` staged pipelined fallback).
- `src/client/remote_exec.rs` lines 469–620, 948–1260, 2320–2365 (`materialize_remote_outputs`, `try_finalize_remote`, `uds_claim_guard`, `try_remote_execute`).
- `src/cli.rs` lines 8–45, 702–794 and `src/main.rs` lines 35–87, 195–230 (`argv[0]` shim dispatch).
- `src/worker/bwrap.rs` lines 19–55, 1170–1392 (`BwrapMountSpec`, `build_bwrap_rustc_command`, `ws_manifest` bind-mount, `wrap_bwrap_command`).
- `src/worker/executor.rs` lines 196–220, 358–378, 2050–2115, 2245–2300, 2515–2545, 2694–2981 (`ExecutionContext`, `LocalProcessExecutor`, `setup_non_ns_workspace_layout`).
- `src/worker/runner.rs` lines 3136–3185, 3300–3370, 3455–3470, 3705–3750, 4170–4220, 6490–6535, 7390–7450.
- `proto/shardc.proto` lines 539–563 (`WorkerRegister`) and 798–811 (`AssignJob`).
- `src/guest_proto.rs` lines 300–336 (`RunRustcJobRequest`) and `src/guest/worker.rs` lines 1330–1360.
- `src/worker/cgroup.rs` lines 95–175, 395–545, 1300–1445 (`CgroupResourcePolicy`, `JobCgroupGuard`, `CgroupCpuController`).
- `src/coordinator/admin_events.rs` lines 1–60, 185–210 (`RUST_OOM_STDERR_MARKER`, `is_rust_oom_completion`, `extract_rust_oom_message`).
- `src/coordinator/state.rs` lines 645–670, 895–945, 1845–2005, 2025–2160, 2860–2890, 3041–3370, 7220–7340, 7420–7645, 7770–7905.
- `src/coordinator/service.rs` lines 5895–5955, 6310–6370, 7330–7840, 8290–8350 (`run_bitcode_sharded_attempt`, `execute`).

## What it is, and what it is not

- **What works when done:**
  - Crates with up to 4,096 `.rs` files / 32 MiB of source are scanned completely for `env!("CARGO_MANIFEST_DIR")` / `env!("CARGO_MANIFEST_PATH")` / `env!("OUT_DIR")`; crates whose scan truncates automatically defer pipelined `.rmeta` emission; and if a macro-hidden path dep triggers after `.rmeta` was already emitted to Cargo, `shardc` never corrupts downstream SVHs via a mismatched retry or local fallback (instead it records the learned env key for subsequent builds and keeps the SVH-consistent remote `.rlib`).
  - Inside `linux-ns` (`bwrap`), `kvm-microvm` guest, and `non-ns` worker sandboxes, whenever `ws_manifest/Cargo.toml` is staged, `CARGO` is set to `shardc-cargo-locate`, which handles `locate-project [--workspace] [--message-format=plain|json] [--manifest-path=...]` cleanly via lexical ancestor traversal (never `canonicalize`, preserving non-ns symlinks) so `proc-macro-crate` 2.x/3.x resolves `[workspace.dependencies]` renames (e.g., SurrealDB's `rquickjs-macro`).
  - Workers advertise `WorkerRegister.max_job_memory_bytes` and honor `AssignJob.min_memory_bytes` (clamped by policy `max_job_memory_bytes` and host `jobs/memory.max`); on a Rust cgroup OOM kill (`exit 137` + `RUST_OOM_STDERR_MARKER`), the coordinator retries once (preserving SVH even if pipelined `.rmeta` was already emitted by suppressing duplicate `PipelinedMetadataEvent` forwarding) on a worker whose `max_job_memory_bytes` exceeds the failed limit, ranking higher-memory workers first and passing `AssignJob.min_memory_bytes = worker.max_job_memory_bytes`. If no higher-memory worker exists or the retry also OOMs, the client falls back cleanly to local `rustc` with a clear notice instead of failing the build.
- **What is out of scope:**
  - Do not modify `WorkerSummary` or `ActionResult` protobuf messages (keeps client/admin status backward compatible and avoids touching ~200 test literals).
  - Do not change default Attempt 0 per-slot cgroup memory constants (`2 GiB + 1.5 GiB * slots`, `16 GiB` cap) or non-OOM scheduling ranking.
  - Do not implement full Cargo CLI subcommands in `shardc-cargo-locate` — only `locate-project`.
  - Do not change `shardc-cloud` deployment scripts (AMI rebuild and coordinator rollout happen after merge).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Raise `MAX_ENV_SCAN_FILES` from `128` to `4096` and `MAX_ENV_SCAN_BYTES` from `4 MiB` to `32 MiB`, and expose `env_scan_truncated: bool` on `CollectedEnvResult` so truncated scans set `defer_pipelined_metadata = true`. |
| D2 | Once `pipelined_emitted.is_some()`, never retry with altered manifest/out paths and never fall back locally for `ManifestEnvDep` / `CanonicalSrcPathLeak` / `CanonicalOutPathLeak` (both corrupt Cargo's already-published `.rmeta` SVH). Instead, keep the SVH-consistent remote `.rlib` and record the detected key (`CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` / `OUT_DIR`) in `learned_env` for subsequent builds. |
| D3 | Use a distinct `argv[0]` name `shardc-cargo-locate` (not `cargo`, which is already bound to `Invocation::CargoShim`). Mount `helper_exe` at `/__shardc__/bin/shardc-cargo-locate` in `bwrap` (which automatically covers both `linux-ns` and `kvm-microvm` guest workers), store `helper_exe` on `LocalProcessExecutor` (via `with_helper_exe`) for `non-ns` per-job symlink `<job_dir>/bin/shardc-cargo-locate`, and forbid `canonicalize` in `shardc-cargo-locate` so non-ns member symlinks (`ws/<rel> -> ../../src`) still walk up to `ws/Cargo.toml`. |
| D4 | Use `WorkerRegister.max_job_memory_bytes = 22` (`0` = unknown/legacy worker, ineligible for OOM memory-floor retry) and `AssignJob.min_memory_bytes = 10` (plus `RunRustcJobRequest.min_memory_bytes = 18` for KVM guest). Do NOT add fields to `WorkerSummary` or `ActionResult`. |
| D5 | Coordinator OOM retry is allowed **even when `pipelined_emitted == true`**, because retrying the identical canonical `ExecuteRequest` on another worker with higher `min_memory_bytes` produces the deterministic identical SVH; `pipelined_emitted` is hoisted outside `'attempt: loop` so a retry sets `disable_pipelining = true` and short-circuits any duplicate `PipelinedMetadataEvent`. |
| D6 | Coordinator OOM retry runs at most once per `execute` RPC (`retried_oom: bool`). On OOM with failed limit `L`, it sets `oom_min_memory_bytes = L.saturating_add(1)` (using `parse_rust_oom_limit_bytes(&result.stderr)` or falling back to `DEFAULT_JOB_MEMORY_BASE_BYTES + DEFAULT_JOB_MEMORY_PER_SLOT_BYTES` = `3584 MiB`), excludes `worker_id` only if that worker's `max_job_memory_bytes <= L`, ranks eligible workers by `max_job_memory_bytes` descending first, and sends `AssignJob.min_memory_bytes = assigned_worker.max_job_memory_bytes`. If no eligible worker exists (`NoEligibleWorker`, checked before auto-install wait) or `Busy` cannot proceed (all 3 failure exits: `queue_deadline` before/after wait and tenant queue full), the coordinator records usage and returns the saved original OOM `ActionResult` (not `UnavailableReason` / `TryLocalReason`) so the client receives the OOM diagnostic and falls back locally. |

## Versions

No new crate dependencies are added. Existing dependencies reused: `toml`, `serde_json`, `prost`, `tokio`, `anyhow`.

## Phase dependency graph

```
Phase 1 (Client env-scan + pipelined SVH) ─────────────────────────┐
                                                                    ├──▶ Phase 4 (Coord OOM retry + Client OOM fallback + E2E)
Phase 2 (Worker CARGO locate-project shim) ──▶ Phase 3 (Proto + Worker memory cap/floor) ─┘
```

- **Wave 1 (parallel):** Phase 1 and Phase 2 have completely disjoint **Edit** lists and can run concurrently in separate worktrees.
- **Wave 2:** Phase 3 runs after Phase 2 merges (shares `src/worker/bwrap.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`).
- **Wave 3:** Phase 4 runs after Phases 1 and 3 merge (shares `src/client/remote_exec.rs`, `src/client/wrap.rs`, `src/coordinator/state.rs`, `src/coordinator/service.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`).

---

## Phase 1: Raise env-scan cap and harden pipelined `.rmeta` SVH safety

**Goal:** Prevent large crates like Qdrant's `segment` from missing `CARGO_MANIFEST_DIR`/`OUT_DIR` env scans or corrupting pipelined `.rmeta` SVHs on reactive retry/local fallback.

**Edit:**
- `src/client/env.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `tests/remote_manifest_dir_mount_e2e.rs`

**Contracts:**

In `src/client/env.rs`:
```rust
const MAX_ENV_SCAN_FILES: usize = 4096;
const MAX_ENV_SCAN_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct CollectedEnvResult {
    pub env_vars: Vec<EnvVar>,
    pub blocked_secret_keys: Vec<String>,
    pub uses_canonical_path_env_macro: bool,
    pub env_scan_truncated: bool,
}
```

In `src/client/remote_exec.rs`:
```rust
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PipelinedLearnedHints {
    pub manifest_env_key: Option<&'static str>,
    pub canonical_src_path_leak: bool,
    pub canonical_out_path_leak: bool,
}

pub(crate) enum FinalizeRemoteOutcome {
    Completed {
        output: WrapOutput,
        pipelined_learned_hints: PipelinedLearnedHints,
    },
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        manifest_env_key: Option<&'static str>,
        disable_shardable_fallback: bool,
        canonical_src_path_leak: bool,
        canonical_out_path_leak: bool,
        reason: Option<String>,
        user_notice: Option<String>,
    },
}
```

**Steps:**

1. In `src/client/env.rs`:
   - Raise `MAX_ENV_SCAN_FILES` to `4096` and `MAX_ENV_SCAN_BYTES` to `32 * 1024 * 1024`.
   - Add `max_files: usize`, `max_bytes: usize`, and `truncated: bool` (initialized `false`) to `RsEnvScanState`, and add `truncated: bool` to `RsScanOutcome`.
   - Define helpers on `RsEnvScanState`:
     ```rust
     fn on_demand_satisfied(&self) -> bool {
         !self.collect_general_keys
             && (!self.need_bin_exe || self.found_bin_exe)
             && (!self.need_tmpdir || self.found_tmpdir)
     }

     fn cap_reached(&self) -> bool {
         self.files_scanned >= self.max_files || self.bytes_scanned >= self.max_bytes
     }

     fn should_stop_traversal(&self) -> bool {
         self.on_demand_satisfied() || self.truncated
     }
     ```
   - In `RsEnvScanState::scan_file(&mut self, path: &Path)` — enforce this **exact order**:
     1. If `self.should_stop_traversal()`, return immediately.
     2. Normalize and deduplicate: `let norm = lexical_normalize(path); if !self.seen.insert(norm) { return; }` (MUST run BEFORE `cap_reached()` so revisiting `src/lib.rs` during `src/` traversal on an exact-fit crate never sets `truncated = true`!).
     3. If `self.cap_reached()`, set `self.truncated = true;` and return.
     4. Open file (`let Ok(file) = fs::File::open(path) else { return; };`).
     5. Compute `let remaining = self.max_bytes.saturating_sub(self.bytes_scanned);` (if `remaining == 0`, set `self.truncated = true;` and return).
     6. Read `file.take((remaining as u64).saturating_add(1)).read_to_end(&mut buf)`; on error return.
     7. Compute `let partial = buf.len() > remaining; if partial { buf.truncate(remaining); }`.
     8. Increment `self.files_scanned += 1; self.bytes_scanned += buf.len();` and call `scan_rs_bytes_for_env_macros(...)`.
     9. If `partial && !self.on_demand_satisfied()`, set `self.truncated = true;`.
   - In `RsEnvScanState::scan_rs_dir(&mut self, dir: &Path)`:
     - Guard entry and loop with `if self.should_stop_traversal() { return/break; }` (do NOT break on `cap_reached()` before checking whether another unvisited `.rs` file exists, so `scan_file` sees any unvisited file after the cap and sets `truncated = true`!).
   - In `scan_crate_rs_for_env`:
     - Remove the now-obsolete `RsEnvScanState::done` method (to avoid a `dead_code` warning).
     - Extract an unconditional (NOT `#[cfg(test)]`) private helper `#[allow(clippy::too_many_arguments)] fn scan_crate_rs_for_env_with_limits(..., max_files: usize, max_bytes: usize) -> RsScanOutcome`, and have `scan_crate_rs_for_env` delegate to it with `(MAX_ENV_SCAN_FILES, MAX_ENV_SCAN_BYTES)`. Set `truncated: false` on both early `RsScanOutcome` returns (when `input_rs` is `None` or `!collect_general_keys && !has_bin_exe_env && !has_tmpdir_env`).
     - Replace the three `if !state.done()` guards around `tests/` and `src/` traversal (`src/client/env.rs:809, 817, 826`) with `if !state.should_stop_traversal()` so an exact-fit `rs_path` still enters `src/` and detects if additional unscanned `.rs` files exist.
     - Return `truncated: state.truncated && !state.on_demand_satisfied()` in `RsScanOutcome`.
   - Propagate `env_scan_truncated: rs_scan.truncated` into `CollectedEnvResult` in `collect_normalized_env_with_clippy_options`.

2. In `src/client/remote_exec.rs`:
   - In `try_finalize_remote`:
     - Compute `let pipelined_already_emitted = pipelined_emitted.is_some();` (note exact parameter name `pipelined_emitted` at line 957).
     - Compute `effective_reject_manifest = reject_manifest_path_env_dep && !pipelined_already_emitted`, `effective_reject_src_leak = reject_canonical_src_path_leak && !pipelined_already_emitted`, and `effective_reject_out_leak = reject_canonical_out_path_leak && !pipelined_already_emitted`, and pass those three into `materialize_remote_outputs`.
     - **Before** `drop(uds_claim_guard)` (lines 1010 — CRITICAL to avoid racing with daemon temp-file cleanup of `staged_output_files`!): when `mat_res.is_ok() && pipelined_already_emitted`:
       - Build `PipelinedLearnedHints`:
         - `canonical_src_path_leak: reject_canonical_src_path_leak && result.embeds_canonical_src_path`
         - `canonical_out_path_leak: reject_canonical_out_path_leak && result.embeds_canonical_out_path`
         - `manifest_env_key`: if `reject_manifest_path_env_dep`, scan `result.outputs` for `output.rel_path.ends_with(".d")` and read bytes from `output_blobs.get(&output.digest)` or `staged_output_files.get(&output.digest)` (via `fs::read`), returning the first `find_manifest_path_env_dep(&bytes)`.
       - If any hint field is set, emit a `tracing::warn!` noting that `.rmeta` was already pipelined so `shardc` kept the SVH-consistent remote `.rlib` and recorded learned env keys for subsequent builds.
     - Then `drop(uds_claim_guard);`.
     - Return `FinalizeRemoteOutcome::Completed { output: out, pipelined_learned_hints }` at line 1023, and `FinalizeRemoteOutcome::Completed { output: ..., pipelined_learned_hints: PipelinedLearnedHints::default() }` at lines 1177 and 1250.
   - Keep `materialize_remote_outputs` itself unchanged when called directly with `reject_* = true`.

3. In `src/client/wrap.rs`:
   - Track `let mut env_scan_truncated = env_result.env_scan_truncated;` at line ~2361 and refresh it at all 5 subsequent `collect_normalized_env_with_clippy_options` sites (`2582`, `3309`, `3397`, `3475`, `3586`).
   - Update `defer_pipelined_metadata` at line ~2705:
     ```rust
     let defer_pipelined_metadata = (!preserve_manifest_env_paths
         || (out_dir_env.is_some() && !preserve_out_dir_env_path))
         && (uses_canonical_path_env_macro || env_scan_truncated);
     ```
   - Update all `FinalizeRemoteOutcome::Completed` matches in `src/client/wrap.rs` (`2848`, `2924`, `3201`, and test at `15210`):
     - At `2848` (hedge branch): cancel and await `hedge_fut` **before** awaiting `dc.record_learned_env(...)` (or carry `pipelined_learned_hints` on `AttemptOutcome::Completed` and record once right at `wrap.rs:3258`, which cleanly deduplicates both branches!).
     - Record learned keys via `dc.record_learned_env(&learned_env_key, &keys).await`:
       - If `let Some(key) = hints.manifest_env_key` and `daemon_can_mount_real_manifest`, push `key.to_string()`.
       - If `hints.canonical_src_path_leak` and `daemon_can_mount_real_manifest_any_crate`, push `"CARGO_MANIFEST_DIR".to_string()`.
       - If `hints.canonical_out_path_leak` and `daemon_can_mount_real_out_dir`, push `"OUT_DIR".to_string()`.
       - Sort & deduplicate `keys`; call `dc.record_learned_env` only if `!keys.is_empty()`.
   - Add `&& pipelined_emitted.is_none()` to the reactive remote retry guards for BOTH `CanonicalOutPathLeak` (around line 3367) and `CanonicalSrcPathLeak` (around line 3444).

4. In `tests/remote_manifest_dir_mount_e2e.rs`:
   - Add E2E test `linux_ns_large_crate_over_128_files_with_manifest_dir_include_bytes_builds_remotely_without_svh_collision`:
     - Create a workspace with `big_lib` (140 `.rs` files `src/mods/m000.rs..m139.rs`, where `m139.rs` uses `include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.bin"))`, plus `data.bin` containing `b"ok"`) and `app` (test crate depending on `big_lib` with `#[test] fn checks_data() { assert_eq!(big_lib::data(), b"ok"); }`).
     - Run `shardc cargo test` against a `linux-ns` worker with `SHARDC_TRACE_FILE`.
     - Assert exit 0 (runtime assertion executes and passes!), `big_lib` compiles remotely with 0 local fallbacks, and zero `StableCrateId` collisions occur.

**Tests:**
- Unit (`src/client/env.rs`):
  - `scan_crate_rs_for_env_detects_key_beyond_old_128_file_limit` (140 `.rs` files, `env!("CARGO_MANIFEST_DIR")` in file 140 -> found, `truncated == false`).
  - `scan_crate_rs_for_env_sets_truncated_on_file_and_byte_caps` (using `scan_crate_rs_for_env_with_limits`: exact-fit including revisited `src/lib.rs` is `truncated == false`; +1 unvisited file sets `truncated == true`; single `src/lib.rs` hitting `max_files = 1` with a second file in `src/` sets `truncated == true`; partial file exceeding `max_bytes` sets `truncated == true`; `on_demand_satisfied` early exit keeps `truncated == false`).
- Unit (`src/client/wrap.rs`):
  - `try_finalize_remote_keeps_consistent_rlib_and_records_hints_when_pipelined_emitted` (with `pipelined_emitted = Some(...)`, `reject_manifest_path_env_dep = true`, `embeds_canonical_src_path = true`, and `.d` in `staged_output_files` + `output_blobs`, returns `Completed` with matching `PipelinedLearnedHints` instead of `Fallback`).
- E2E (`tests/remote_manifest_dir_mount_e2e.rs`):
  - `linux_ns_large_crate_over_128_files_with_manifest_dir_include_bytes_builds_remotely_without_svh_collision`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib env::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib wrap::tests::try_finalize_remote -- --test-threads=8` passes.
- `cargo test --test remote_manifest_dir_mount_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `fix(client): raise env-macro scan cap and preserve pipelined rmeta SVH consistency`

---

## Phase 2: Worker `CARGO` `locate-project` shim for `ws_manifest`

**Goal:** Expose a lightweight `CARGO` shim (`shardc-cargo-locate`) inside worker sandboxes whenever `ws_manifest/Cargo.toml` is staged so `proc-macro-crate` 2.x/3.x resolves `[workspace.dependencies]` renames via `cargo locate-project --workspace`.

**Edit:**
- `src/worker/cargo_locate.rs` (new)
- `src/worker/mod.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/path_leak_and_ws_layout_e2e.rs`

**Contracts:**

In `src/worker/cargo_locate.rs`:
```rust
use std::path::{Path, PathBuf};

pub const CARGO_LOCATE_BIN_NAME: &str = "shardc-cargo-locate";

/// Atomically creates or updates `<canonical_bin_dir>/shardc-cargo-locate` -> absolutized `self_exe`.
pub fn ensure_cargo_locate_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf>;

/// Entry point invoked synchronously from `main.rs` when `argv[0]` is `shardc-cargo-locate`.
pub fn run_cargo_locate_from_args(args: &[String]) -> i32;
```

In `src/cli.rs`:
```rust
pub enum Invocation {
    ...
    CargoLocate { args: Vec<String> },
    ...
}
```

In `src/worker/bwrap.rs`, add field to `BwrapMountSpec<'a>`:
```rust
    pub cargo_locate_host_exe: Option<&'a Path>,
```

In `src/worker/executor.rs`, store `helper_exe: Option<PathBuf>` on `LocalProcessExecutor` (initialized to `None` in `new()` and `with_sandbox_mode(...)` so all existing callers/tests compile unchanged) and add:
```rust
impl LocalProcessExecutor {
    pub fn with_helper_exe(mut self, helper_exe: Option<PathBuf>) -> Self {
        self.helper_exe = helper_exe;
        self
    }
}
```

**Delicate logic (`resolve_locate_project` / `run_cargo_locate_from_args`):**
1. Skip any leading Cargo global flags before subcommand (`--quiet`, `-q`, `--offline`, `--frozen`, `--locked`, `--color=...`, or `--color <val>` — missing `<val>` at end of `args` returns error / exit `101`).
2. Require the subcommand token to be `"locate-project"`; otherwise return error `shardc-cargo-locate: unsupported cargo subcommand: <arg>` (exit `101`).
3. Parse remaining arguments:
   - `--workspace` -> `workspace = true`
   - `--message-format=plain` or (`--message-format`, `"plain"`) -> `plain = true`
   - `--message-format=json` or (`--message-format`, `"json"`) -> `plain = false` (default)
   - `--manifest-path=<p>` or (`--manifest-path`, `<p>`) -> `manifest_path = Some(PathBuf::from(p))`
   - Ignore `--offline`, `--frozen`, `--locked`, `--quiet`, `-q`, `--color=...`, `--color <val>`.
   - Missing value for `--manifest-path`, `--message-format`, or `--color` at end of `args`, unknown `--message-format` value, or unknown flags -> return error (exit `101`).
4. Resolve `start_dir` (**NEVER call `std::fs::canonicalize`** — non-ns workspace layout symlinks `<job_dir>/ws/<rel> -> ../../src`, so `canonicalize` would resolve into `<job_dir>/src` and skip `<job_dir>/ws/Cargo.toml`!):
   - Reuse `crate::client::classify::lexical_normalize` (`pub` at `src/client/classify.rs:105`).
   - If `manifest_path` is `Some(p)`:
     - If `p.as_os_str().is_empty()`, return error `error: manifest path is empty` (exit `101`).
     - Resolve relative `p` against `cwd`, then `let norm = lexical_normalize(&resolved);`.
     - Check `!norm.exists()` **first** -> return error `error: manifest path ... does not exist` (exit `101`).
     - If `norm.is_file()` -> `start_dir = norm.parent().unwrap_or(&norm).to_path_buf()`; else (directory) -> `start_dir = norm`.
   - Else `start_dir = lexical_normalize(cwd)`.
5. Walk `start_dir.ancestors()`:
   - Track `nearest_manifest: Option<PathBuf>` (first ancestor `d` where `d.join("Cargo.toml").is_file()`).
   - If `workspace == true`: for each ancestor `d` where `d.join("Cargo.toml").is_file()`, read UTF-8 and parse with `toml::from_str::<toml::Value>(&contents)`; if `val.get("workspace").is_some_and(toml::Value::is_table)`, select `d.join("Cargo.toml")` immediately and stop walking.
   - If `workspace == false`: select `nearest_manifest`.
   - If `workspace == true` and no `[workspace]` ancestor was found: fall back to `nearest_manifest` (matching real `cargo locate-project --workspace`).
   - If still `None`: return error `error: could not find Cargo.toml in ... or any parent directory` (exit `101`).
6. Output:
   - If `plain`: `println!("{}", found.display());`
   - Else: `println!("{}", serde_json::json!({ "root": found.to_string_lossy() }));`
   - Return `0`.

**Steps:**

1. Create `src/worker/cargo_locate.rs` and export `pub mod cargo_locate;` in `src/worker/mod.rs`:
   - Implement `ensure_cargo_locate_symlink` mirroring `src/worker/doctest_capture.rs::ensure_doctest_capture_symlink` (atomic temp symlink + rename, absolutizing `self_exe` and canonicalizing `bin_dir`).
   - Implement `resolve_locate_project(args: &[String], cwd: &Path) -> Result<String, String>` and `run_cargo_locate_from_args(args: &[String]) -> i32` with the exact behavior above.

2. Wire `Invocation::CargoLocate` into `src/cli.rs` and `src/main.rs`:
   - In `src/cli.rs`: add `CargoLocate { args: Vec<String> }` variant, match `argv0_name == Some(crate::worker::cargo_locate::CARGO_LOCATE_BIN_NAME)` right after `DoctestCapture` in `parse_invocation`, and update exhaustive matches in `src/cli.rs` tests.
   - In `src/main.rs`: handle `Invocation::CargoLocate { args }` synchronously before Tokio/tracing initialization (`return Ok(shardc::worker::cargo_locate::run_cargo_locate_from_args(&args));`) and add `unreachable!("handled synchronously before Tokio runtime")` in the main `match invocation`.

3. Wire `bwrap` (`linux-ns` and `kvm-microvm` guest) in `src/worker/bwrap.rs`:
   - Add `pub cargo_locate_host_exe: Option<&'a Path>` to `BwrapMountSpec<'a>` and update the 9 explicit `BwrapMountSpec` test literals in `src/worker/bwrap.rs` (`cargo_locate_host_exe: None`; line 3087 uses `..spec_off`).
   - Compute `let ws_manifest_staged = spec.canonical_ws_rel_dir.is_some_and(|rel| crate::action_key::can_stage_ws_manifest_for_rel(rel) && spec.job_dir.join("ws_manifest").join("Cargo.toml").is_file());`.
   - Compute `let mount_cargo_locate = ws_manifest_staged && spec.cargo_locate_host_exe.is_some();`.
   - Include `|| mount_cargo_locate` in the `--dir /__shardc__/bin` guard at line ~1173.
   - When `mount_cargo_locate` is true:
     - Canonicalize `cargo_locate_host_exe` and emit `--ro-bind <canon_exe> /__shardc__/bin/shardc-cargo-locate`.
     - Emit `--setenv CARGO /__shardc__/bin/shardc-cargo-locate`.
   - Add `"CARGO"` to the skipped `spec.env_vars` list at line ~1345 so `spec.env_vars` can never collide with or override `CARGO`.

4. Wire `LocalProcessExecutor` in `src/worker/executor.rs` and `src/worker/runner.rs`:
   - In `src/worker/executor.rs`:
     - Add `helper_exe: Option<PathBuf>` field to `LocalProcessExecutor` (default `None` in `new()` / `with_sandbox_mode()`), plus `pub fn with_helper_exe(mut self, helper_exe: Option<PathBuf>) -> Self`.
     - Preserve `helper_exe.as_deref()` in the `bwrap_cfg` tuple extracted from `WorkerSandboxMode::LinuxNs` at lines ~2260–2278, and pass `cargo_locate_host_exe: helper_exe.or(self.helper_exe.as_deref())` in `BwrapMountSpec` at line ~2804.
     - In the non-ns path (lines ~2526 and ~2892):
       - Track `let mut non_ns_ws_manifest_staged = false;` (set `true` when `ws_rel` is `Some(rel)` with `can_stage_ws_manifest_for_rel(rel)` and `ws_dir.join("Cargo.toml").is_file()` after `setup_non_ns_workspace_layout`).
       - Unconditionally add `.env_remove("CARGO")` in the env cleanup chain at lines ~2892–2899 (alongside `.env_remove("CARGO_MAKEFLAGS")`).
       - Then, when `non_ns_ws_manifest_staged` is `true` and `let Some(exe) = self.helper_exe.as_deref()`:
         - Call `crate::worker::cargo_locate::ensure_cargo_locate_symlink(&ctx.sandbox.job_dir.join("bin"), exe)` — on `Err(e)`, return `ExecutionOutcome::ExecutionError(format!("failed creating shardc-cargo-locate symlink: {e:#}"))` (matching `dsymutil` at line 2882) — and set `cmd.env("CARGO", &shim_path)`.
   - In `src/worker/runner.rs`:
     - At line ~3458 where `LocalProcessExecutor::with_sandbox_mode(resolved_sandbox_mode.clone())` is created, chain `.with_helper_exe(helper_exe.clone())` (ensuring both `linux-ns` and `non-ns` workers — including E2E test workers launched via `run_worker_with_shutdown_with_driver_exe(..., Some(SHARDC_BIN))` — always resolve `SHARDC_BIN` instead of the libtest harness!).

5. Upgrade E2E coverage in `tests/path_leak_and_ws_layout_e2e.rs`:
   - Add `e2e_ws_manifest_sets_cargo_locate_project_shim_for_proc_macro_crate`:
     - Workspace with `[workspace.dependencies] renamed_dep = { package = "actual_dep", path = "crates/actual_dep" }` and member `crates/consumer` with `renamed_dep = { workspace = true }` invoking a proc-macro `pm_locate`.
     - Inside `pm_locate`: read `std::env::var("CARGO").expect("CARGO must be set")`, run `Command::new(cargo).args(["locate-project", "--workspace", "--message-format=plain", &format!("--manifest-path={manifest_dir}/Cargo.toml")])`, assert exit 0, parse the returned workspace `Cargo.toml` to resolve `package = "actual_dep"` -> `renamed_dep`, and emit `pub fn resolved_via_cargo_locate() -> u32 { renamed_dep::answer() }`.
     - Run through `shardc cargo test --lib -p consumer` matching `e2e_ws_manifest_enables_proc_macro_workspace_dependency_lookup` and verify remote execution with 0 fallbacks.

**Tests:**
- Unit (`src/worker/cargo_locate.rs`):
  - `locate_project_workspace_plain_and_json_formats` (member `Cargo.toml` under ancestor `[workspace]` returns ancestor path in plain and `{"root":"..."}` in json).
  - `locate_project_preserves_symlinked_non_ns_workspace_layout` (symlink `<tmp>/ws/crates/consumer -> ../../src` with `<tmp>/ws/Cargo.toml` containing `[workspace]` returns `<tmp>/ws/Cargo.toml`, proving `canonicalize` is never called).
  - `locate_project_without_workspace_flag_returns_member_manifest`.
  - `locate_project_workspace_falls_back_to_member_when_no_workspace_header`.
  - `locate_project_ignores_workspace_in_comments_and_rejects_unknown_subcommand_or_missing_values`.
- Unit (`src/cli.rs`):
  - `parse_invocation_dispatches_shardc_cargo_locate`.
- Unit (`src/worker/bwrap.rs`):
  - Extend `build_bwrap_command_mounts_ws_manifest_ro_iff_present_and_non_root_rel` (or add sibling test) verifying `--ro-bind <exe> /__shardc__/bin/shardc-cargo-locate` and `--setenv CARGO /__shardc__/bin/shardc-cargo-locate` are emitted iff `ws_manifest/Cargo.toml` is staged and `cargo_locate_host_exe.is_some()`.
- E2E (`tests/path_leak_and_ws_layout_e2e.rs`):
  - `e2e_ws_manifest_sets_cargo_locate_project_shim_for_proc_macro_crate`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::cargo_locate -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib cli::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::bwrap::tests -- --test-threads=8` passes.
- `cargo test --test path_leak_and_ws_layout_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(ws-manifest): inject worker CARGO locate-project shim for proc-macro-crate`

---

## Phase 3: Worker memory cap advertisement & per-job `min_memory_bytes` floor

**Goal:** Let workers advertise their effective maximum per-job memory limit (`WorkerRegister.max_job_memory_bytes`) and honor an explicit per-job memory floor (`AssignJob.min_memory_bytes`) in cgroup v2 and microVM guest execution.

**Edit:**
- `proto/shardc.proto`
- `src/guest_proto.rs`
- `src/worker/cgroup.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/worker/vm_exec.rs`
- `src/worker/guest_client.rs`
- `src/guest/worker.rs`
- `src/coordinator/state.rs` *(mechanical `WorkerRegister` test literals only)*
- `src/coordinator/service.rs` *(mechanical `WorkerRegister` / `AssignJob` literals only)*
- `tests/cpu_budget_and_cgroup_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m6a1_tree_bundles_e2e.rs` *(mechanical `ExecutionContext` literal at line 596)*
- `tests/m11_prewarm_and_cross_glibc_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m13b1_sysroot_abstraction_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m13d_macos_polish_and_dsym_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m14a_remote_clippy_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m14b2_rustdoc_backend_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/path_leak_and_ws_layout_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs` *(mechanical `WorkerRegister` literal)*
- `tests/phase_b3a_guest_agent_e2e.rs` *(mechanical `RunRustcJobRequest` literals at lines 494, 1470)*
- `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs` *(mechanical `RunRustcJobRequest` literals at lines 488, 569)*
- `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs` *(mechanical `RunRustcJobRequest` literals at lines 967, 1553)*

**Contracts:**

In `proto/shardc.proto`:
```protobuf
message WorkerRegister {
  ...
  bool supports_ws_manifest = 21;
  // Effective maximum per-job memory limit (bytes) this worker can allocate
  // to a single Rust compilation job. 0 means unknown/legacy or uncapped.
  uint64 max_job_memory_bytes = 22;
}

message AssignJob {
  ...
  string tenant_id = 9;
  // Optional per-job memory floor (bytes) requested by the coordinator (e.g.
  // on OOM retry). Clamped by the worker's max_job_memory_bytes and parent
  // jobs/memory.max ceiling. 0 uses the normal slot-based formula.
  uint64 min_memory_bytes = 10;
}
```

In `src/guest_proto.rs`:
```rust
pub struct RunRustcJobRequest {
    ...
    #[prost(uint64, tag = "18")]
    pub min_memory_bytes: u64,
}
```

In `src/worker/cgroup.rs`:
```rust
impl CgroupResourcePolicy {
    pub fn compute_rustc_limits_with_floor(
        &self,
        cpu_slots: u32,
        jobs_memory_max_bytes: Option<u64>,
        min_memory_bytes: u64,
    ) -> CgroupJobLimits;

    /// Effective upper bound on a single Rust job's memory.max on this worker
    /// given an optional parent `jobs/memory.max` cap. Returns `0` if
    /// per-job memory limits are disabled (`max_job_memory_bytes == 0`).
    pub fn effective_max_job_memory_bytes(&self, jobs_memory_max_bytes: Option<u64>) -> u64;
}

impl CgroupCpuController {
    pub fn effective_max_job_memory_bytes(&self) -> u64;

    pub fn wrap_bwrap_command_with_memory_floor(
        &self,
        cpu_slots: u32,
        min_memory_bytes: u64,
        bwrap_bin: &Path,
        bwrap_args: &[std::ffi::OsString],
    ) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>;
}
```

In `src/worker/bwrap.rs`, add field to `BwrapMountSpec<'a>`:
```rust
    pub min_memory_bytes: u64,
```

In `src/worker/executor.rs`, add field to `ExecutionContext`:
```rust
    pub min_memory_bytes: u64,
```

In `src/worker/vm_exec.rs`, add field to `KvmRustcJobParams`:
```rust
    pub min_memory_bytes: u64,
```

**Delicate logic (`compute_rustc_limits_with_floor` & `effective_max_job_memory_bytes`):**
```rust
pub fn compute_rustc_limits_with_floor(
    &self,
    cpu_slots: u32,
    jobs_memory_max_bytes: Option<u64>,
    min_memory_bytes: u64,
) -> CgroupJobLimits {
    let slots = cpu_slots.max(1);
    let memory_max_bytes = if self.max_job_memory_bytes == 0 {
        0
    } else {
        let raw = self
            .job_memory_base_bytes
            .saturating_add(u64::from(slots).saturating_mul(self.job_memory_per_slot_bytes));
        let requested = if raw == 0 {
            self.max_job_memory_bytes
        } else {
            raw.max(min_memory_bytes).min(self.max_job_memory_bytes)
        };
        let ceiling = match jobs_memory_max_bytes {
            Some(p) if p > 0 => p,
            _ => u64::MAX,
        };
        align_memory_limit_down(requested, ceiling)
    };
    ... // pids_max unchanged
}

pub fn effective_max_job_memory_bytes(&self, jobs_memory_max_bytes: Option<u64>) -> u64 {
    if self.max_job_memory_bytes == 0 {
        return 0;
    }
    let ceiling = match jobs_memory_max_bytes {
        Some(p) if p > 0 => p,
        _ => u64::MAX,
    };
    align_memory_limit_down(self.max_job_memory_bytes, ceiling)
}
```
And in `CgroupCpuController::effective_max_job_memory_bytes(&self) -> u64`:
- `Self::Disabled` -> `0`
- `#[cfg(target_os = "linux")] Self::Direct { policy, jobs_memory_max_bytes, .. }` -> `policy.effective_max_job_memory_bytes(*jobs_memory_max_bytes)`
- `#[cfg(target_os = "linux")] Self::SystemdUserScope { policy, .. }` -> `policy.effective_max_job_memory_bytes(None)`

**Steps:**

1. Update `proto/shardc.proto` (`WorkerRegister.max_job_memory_bytes = 22`, `AssignJob.min_memory_bytes = 10`) and `src/guest_proto.rs` (`RunRustcJobRequest.min_memory_bytes = 18`; also update test literal at `src/guest_proto.rs:1625`).

2. Update `src/worker/cgroup.rs`:
   - Implement `compute_rustc_limits_with_floor` and have `compute_rustc_limits` delegate to `self.compute_rustc_limits_with_floor(cpu_slots, jobs_memory_max_bytes, 0)`.
   - Implement `effective_max_job_memory_bytes` on both `CgroupResourcePolicy` and `CgroupCpuController` (keep `compute_jobs_memory_max_bytes` as `pub fn`, do NOT downgrade its visibility!).
   - Implement `wrap_bwrap_command_with_memory_floor` (passing `min_memory_bytes` to `compute_rustc_limits_with_floor`; include `#[cfg(not(target_os = "linux"))] let _ = (cpu_slots, min_memory_bytes);` in `Self::Disabled` to prevent non-Linux unused-variable warnings) and have `wrap_bwrap_command` delegate with `min_memory_bytes = 0`.
   - `JobCgroupGuard::update_cpu_slots` already enforces `target.memory_max_bytes > applied_mem` (monotonically non-shrinking), so an initial `min_memory_bytes` floor is never shrunk by later slot updates.

3. Update `src/worker/bwrap.rs` and `src/worker/executor.rs`:
   - Add `pub min_memory_bytes: u64` to `BwrapMountSpec<'a>` and call `spec.cgroup_cpu.wrap_bwrap_command_with_memory_floor(spec.cpu_slots, spec.min_memory_bytes, spec.bwrap_bin, &args)` in `build_bwrap_rustc_command`. Update the 9 explicit `BwrapMountSpec` test literals and 7 `ExecutionContext` test literals in `src/worker/bwrap.rs` (`min_memory_bytes: 0`).
   - Add `pub min_memory_bytes: u64` to `ExecutionContext` in `src/worker/executor.rs`, pass `min_memory_bytes: ctx.min_memory_bytes` into `BwrapMountSpec` at line ~2837, and update all `ExecutionContext` test literals in `src/worker/executor.rs` (`min_memory_bytes: 0`).

4. Update `src/worker/runner.rs`, `src/worker/vm_exec.rs`, `src/worker/guest_client.rs`, and `src/guest/worker.rs`:
   - In `src/worker/runner.rs`:
     - Before `let pool = match vm_pool` (around line 3302), compute `host_total_bytes` and `mem_size_mib = crate::config::resolve_vm_mem_mib(config.worker.vm_max_mem_mib, host_total_bytes)` (a `u32`), reuse `mem_size_mib` inside the `None =>` arm, and store `vm_mem_size_mib: u64::from(mem_size_mib)` on `KvmRuntimeContext`.
     - Compute `advertised_max_job_memory_bytes`:
       - If `kvm_ctx` is `Some(k)`:
         ```rust
         let policy = crate::worker::cgroup::CgroupResourcePolicy::default();
         let guest_jobs_max = crate::worker::cgroup::compute_jobs_memory_max_bytes(
             k.vm_mem_size_mib.saturating_mul(1024 * 1024),
             policy.jobs_memory_max_bps,
         );
         policy.effective_max_job_memory_bytes(guest_jobs_max)
         ```
       - Else if `resolved_sandbox_mode` is `WorkerSandboxMode::LinuxNs { cgroup_cpu, .. }`: `cgroup_cpu.effective_max_job_memory_bytes()`.
       - Else (`WorkerSandboxMode::None`): `0`.
     - Populate `max_job_memory_bytes: advertised_max_job_memory_bytes` in `WorkerRegister` at line ~3715.
     - Add `requested_min_memory_bytes: u64` parameter to `run_assigned_job` (`src/worker/runner.rs:6491-6530`), extract `let requested_min_memory_bytes = assign.min_memory_bytes;` next to `let requested_cpu_slots = assign.cpu_slots.max(1);` at `src/worker/runner.rs:4108`, pass `requested_min_memory_bytes` at `src/worker/runner.rs:4187`, pass `0` at the 3 test call sites (`11854, 12046, 12127`), and plumb `requested_min_memory_bytes` into both `ExecutionContext.min_memory_bytes` (local/bwrap path) and `KvmRustcJobParams.min_memory_bytes` (KVM path at `src/worker/runner.rs:7395`). (Note: the 4 `AssignJob` test literals in `src/worker/runner.rs` already use `..Default::default()` and need no edits.)
   - In `src/worker/vm_exec.rs`: add `pub min_memory_bytes: u64` to `KvmRustcJobParams` (line 261), pass `min_memory_bytes: params.min_memory_bytes` into `RunRustcJobRequest` (line 451), and update test literals at lines 1248 and 1285 (`min_memory_bytes: 0`).
   - In `src/worker/guest_client.rs`: update test literals at lines 2450, 2595, 2711 (`min_memory_bytes: 0`).
   - In `src/guest/worker.rs`: plumb `min_memory_bytes: req.min_memory_bytes` into `ExecutionContext` at line ~1346.

5. Mechanically add `max_job_memory_bytes: 0` / `min_memory_bytes: 0` to all remaining exhaustive `WorkerRegister`, `AssignJob`, `ExecutionContext`, and `RunRustcJobRequest` struct literals in `src/coordinator/state.rs`, `src/coordinator/service.rs`, and the 14 listed `tests/*_e2e.rs` files.

**Tests:**
- Unit (`src/worker/cgroup.rs`):
  - `compute_rustc_limits_with_floor_raises_single_slot_and_clamps_to_policy_and_parent` (1 slot with `min_memory_bytes = 0` -> 3.5 GiB; with `8 GiB` -> 8 GiB; with `32 GiB` -> clamped to `16 GiB` policy max; with parent cap `6 GiB + 1234` -> clamped and page-aligned to `6 GiB`; with `max_job_memory_bytes = 0` -> `0`).
  - `effective_max_job_memory_bytes_clamps_to_parent_and_handles_disabled`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::cgroup::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::bwrap::tests -- --test-threads=8` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(worker): advertise max_job_memory_bytes and honor AssignJob min_memory_bytes floor`

---

## Phase 4: Coordinator OOM retry with higher memory & client OOM local fallback

**Goal:** Automatically retry OOM-killed Rust compilations on a worker with higher `max_job_memory_bytes` (preserving pipelined `.rmeta` SVH consistency), and fall back to local `rustc` on the client if the cluster cannot satisfy the memory requirement.

**Edit:**
- `src/coordinator/admin_events.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/client/remote_exec.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/wrap.rs`
- `tests/cpu_budget_and_cgroup_e2e.rs`

**Contracts:**

In `src/coordinator/admin_events.rs`:
```rust
/// Extracts the MiB limit from a worker OOM diagnostic line such as
/// `shardc: compilation exceeded worker memory limit (3584 MiB)` and returns
/// it in bytes (`limit_mib * 1024 * 1024`). Scans lines in reverse (mirroring
/// `extract_rust_oom_message`) so earlier compiler output cannot shadow the
/// appended worker diagnostic. Returns `None` if no parenthesized MiB value is present.
pub fn parse_rust_oom_limit_bytes(stderr: &[u8]) -> Option<u64>;
```
Exact parsing rule: scan `String::from_utf8_lossy(stderr).lines().rev()`; for the first line containing `RUST_OOM_STDERR_MARKER`, slice after the marker, find `"("` and `" MiB)"` after it, parse the trimmed decimal `u64` between them (`> 0`), and return `mib.checked_mul(1024 * 1024)`.

In `src/coordinator/state.rs`:
- Add `max_job_memory_bytes: u64` (non-`pub`, matching sibling fields) to private struct `WorkerSessionEntry` (populated from `reg.max_job_memory_bytes` in `register_worker_for_principal`, `0` in test literal at line ~10069).
- Add `pub max_job_memory_bytes: u64` to `AssignedJob` (populated from `worker.max_job_memory_bytes` at lines ~3356 and ~4021).
- Add `min_job_memory_bytes: u64` to `RustWaiterSpec`.
- Add synchronous `try_assign_job_for_waiter_with_memory_floor` (matching existing synchronous `try_assign_job_for_waiter_with_access` at line 3041):
```rust
    pub fn try_assign_job_for_waiter_with_memory_floor(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
        access: &DispatchAccess,
    ) -> AssignDecision
```
  Keep `try_assign_job_for_waiter_with_access` delegating to it with `min_job_memory_bytes = 0`.
- Add `try_register_queue_waiter_with_memory_floor` (mirroring `try_register_queue_waiter_with_access` at line 1981):
```rust
    pub fn try_register_queue_waiter_with_memory_floor(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        access: DispatchAccess,
    ) -> Option<QueueWaiterGuard>
```
  Keep `try_register_queue_waiter_with_access` delegating to it with `min_job_memory_bytes = 0`.

In `src/coordinator/service.rs`:
- Extend `ShardedAttemptOutcome::FallbackUnsharded`:
```rust
enum ShardedAttemptOutcome {
    Done,
    ClientDisconnected,
    FallbackUnsharded {
        reason: String,
        failed_worker_id: Option<String>,
        disable_parallel_frontend: bool,
        oom_min_memory_bytes: u64,
        /// Saved `(result, duration_ms, cpu_ms)` when falling back from an OOM kill,
        /// so `execute` can record usage and return the real OOM diagnostic if no
        /// higher-memory worker is available.
        saved_oom_result: Option<(ActionResult, u64, u64)>,
    },
}
```
*(Update all `FallbackUnsharded` constructions/matches in `src/coordinator/service.rs` with `oom_min_memory_bytes: 0, saved_oom_result: None` except the new OOM branch.)*

**Steps:**

1. In `src/coordinator/admin_events.rs`:
   - Implement `parse_rust_oom_limit_bytes(stderr: &[u8]) -> Option<u64>` scanning `.lines().rev()` per the contract above.

2. In `src/coordinator/state.rs`:
   - Store `max_job_memory_bytes: reg.max_job_memory_bytes` on `WorkerSessionEntry` and `AssignedJob`.
   - Add `min_job_memory_bytes: u64` to `RustWaiterSpec` and thread `min_job_memory_bytes: u64` into `insert_queue_waiter_locked` (keeping existing `register_queue_waiter` / `register_queue_waiter_with_access` / `try_register_queue_waiter_with_access` passing `0`, and adding `try_register_queue_waiter_with_memory_floor`).
   - Apply `min_job_memory_bytes` consistently in ALL 4 eligibility/simulation places:
     1. `try_assign_job_for_waiter_with_memory_floor`: filter candidates AND `auto_install_targets` by `min_job_memory_bytes == 0 || w.max_job_memory_bytes >= min_job_memory_bytes` (legacy/unknown `0` workers are automatically excluded when `min_job_memory_bytes > 0`).
     2. `waiter_matches_worker` (`state.rs:7861`): for `WaiterKind::Rust(spec)`, require `spec.min_job_memory_bytes == 0 || worker.max_job_memory_bytes >= spec.min_job_memory_bytes`.
     3. `worker_eligible_for_auto_install_spec` (`state.rs:7776`): require `spec.min_job_memory_bytes == 0 || w.max_job_memory_bytes >= spec.min_job_memory_bytes`.
     4. Candidate ranking: in BOTH `try_assign_job_for_waiter_with_memory_floor` (when `min_job_memory_bytes > 0`) AND `reserve_waiter_slot` (`state.rs:7301`, when a `WaiterKind::Rust(spec)` waiter has `spec.min_job_memory_bytes > 0`), sort by `b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)` **before** `cmp_single_job_worker` so higher-memory workers always win over faster small-memory workers during OOM retry! When `min_job_memory_bytes == 0`, keep ranking 100% unchanged.

3. In `src/coordinator/service.rs`:
   - Update exhaustive `AssignedJob` destructuring at lines `5900` (`max_job_memory_bytes: shard0_max_job_memory_bytes`) and `7744` (`max_job_memory_bytes: assigned_max_job_memory_bytes`).
   - In `run_bitcode_sharded_attempt` (lines ~6314–6365):
     - If `crate::coordinator::admin_events::is_rust_oom_completion(result.exit_code, &result.stderr)`:
       - Compute `failed_limit = parse_rust_oom_limit_bytes(&result.stderr).unwrap_or(crate::config::DEFAULT_JOB_MEMORY_BASE_BYTES + crate::config::DEFAULT_JOB_MEMORY_PER_SLOT_BYTES)`.
       - Compute `failed_worker_id = (shard0_max_job_memory_bytes <= failed_limit).then_some(shard0_worker_id.clone())`.
       - Compute `total_cpu_ms = peer_cpu_ms.load(Ordering::Relaxed).saturating_add(duration_ms.saturating_mul(u64::from(shard0_cpu_slots.max(1))))`.
       - Return `ShardedAttemptOutcome::FallbackUnsharded { reason: "bitcode shard0 OOM-killed; retrying unsharded with higher memory limit".to_string(), failed_worker_id, disable_parallel_frontend: false, oom_min_memory_bytes: failed_limit.saturating_add(1), saved_oom_result: Some((result, duration_ms, total_cpu_ms)) }`.
   - In `execute` (lines ~7335–8345):
     - Before line 7340, declare `let mut oom_min_memory_bytes_from_sharded: u64 = 0;` and `let mut saved_oom_result_from_sharded: Option<(ActionResult, u64, u64)> = None;`, and capture them from both `FallbackUnsharded` arms (`7360` and `7396`).
     - Before `'attempt: loop` (line 7424), declare:
       - `let mut pipelined_emitted = false;` (hoisted outside `'attempt: loop`!)
       - `let mut pipelined_inlined_digests: HashSet<String> = HashSet::new();` (hoisted outside `'attempt: loop`!)
       - `let mut oom_min_memory_bytes: u64 = oom_min_memory_bytes_from_sharded;`
       - `let mut retried_oom: bool = oom_min_memory_bytes > 0;`
       - `let mut saved_oom_result: Option<(ActionResult, u64, u64)> = saved_oom_result_from_sharded;`
     - Call synchronous `state.try_assign_job_for_waiter_with_memory_floor(&req, exclude_worker_id.as_deref(), oom_min_memory_bytes, waiter.as_ref(), allow_parallel_frontend, &access)`.
     - Helper closure/block when giving up on an OOM retry with `let Some((oom_res, oom_dur, oom_cpu_ms)) = saved_oom_result.take()`:
       ```rust
       state.usage.record_job(&caller_namespace, true, oom_cpu_ms, oom_dur);
       let _ = send_completed_event(&tx, oom_res, Vec::new(), oom_dur, false, 0.0, Vec::new(), None).await;
       return;
       ```
     - In `AssignDecision::Busy`:
       - At line 7523 (`if req.local_idle_slots > 0`): add `&& oom_min_memory_bytes == 0` so an OOM retry waits for a momentarily busy high-memory worker instead of emitting `TryLocalReason`.
       - At line 7560: call `state.try_register_queue_waiter_with_memory_floor(&req, exclude_worker_id.as_deref(), oom_min_memory_bytes, access.clone())`.
       - At ALL 3 `Busy` failure exits (line 7534 `queue_deadline` before wait, line 7569 `None =>` wait queue full, line 7587 `sleep_until(queue_deadline)` after wait): if `saved_oom_result.is_some()`, return via the saved-OOM helper above instead of sending `UnavailableReason`.
     - In `AssignDecision::NoEligibleWorker` (line ~7624):
       - Only clear `exclude_worker_id` if `attempted_sharded && exclude_worker_id.is_some() && oom_min_memory_bytes == 0`.
       - **Immediately after that check (BEFORE line 7632's auto-install trigger/wait block!)**: if `saved_oom_result.is_some()`, return via the saved-OOM helper above (never stall for `auto_install_wait_secs` on unrelated small workers' in-flight installs!).
     - In `AssignJob` construction (line ~7763):
       - `disable_pipelining: req.driver_kind != DriverKind::Rustc as i32 || pipelined_emitted`
       - `min_memory_bytes: if oom_min_memory_bytes > 0 { assigned_max_job_memory_bytes } else { 0 }`
     - In `Some(JobEvent::PipelinedMetadata(pm))` (line ~7810):
       - Put `if pipelined_emitted { continue; }` at the **very top** of the arm before any CAS ingest/pinning/forwarding!
     - In `JobEvent::Completed` non-zero `exit_code` branch (right after the `-Z threads` ICE retry at line ~8318):
       - If `crate::coordinator::admin_events::is_rust_oom_completion(result.exit_code, &result.stderr) && !retried_oom`:
         - Compute `failed_limit = parse_rust_oom_limit_bytes(&result.stderr).unwrap_or(crate::config::DEFAULT_JOB_MEMORY_BASE_BYTES + crate::config::DEFAULT_JOB_MEMORY_PER_SLOT_BYTES)`.
         - Compute `oom_cpu_ms = duration_ms.saturating_mul(u64::from(assigned_cpu_slots.max(1)))`.
         - Log `tracing::warn!` with `%action_key`, `%worker_id`, `failed_limit_mib = failed_limit / (1024 * 1024)`, `pipelined_emitted`.
         - Set `retried_oom = true`, `oom_min_memory_bytes = failed_limit.saturating_add(1)`.
         - If `assigned_max_job_memory_bytes <= failed_limit`, set `exclude_worker_id = Some(worker_id)`.
         - Save `saved_oom_result = Some((result, duration_ms, oom_cpu_ms))`.
         - `continue 'attempt;`.

4. In `src/client/remote_exec.rs`, `src/client/rustdoc_wrap.rs`, and `src/client/wrap.rs`:
   - In `try_finalize_remote` (`src/client/remote_exec.rs`, `result.exit_code != 0` branch around line 1127):
     - If `crate::coordinator::admin_events::is_rust_oom_completion(result.exit_code, &result.stderr)`:
       - `if let Some(t) = trace { t.set_fallback("worker_oom".to_string()); }`
       - Return `FinalizeRemoteOutcome::Fallback { missing_native_libs: Vec::new(), missing_env_keys: Vec::new(), manifest_env_key: None, disable_shardable_fallback: true, canonical_src_path_leak: false, canonical_out_path_leak: false, reason: Some("worker_oom".to_string()), user_notice: Some("remote worker ran out of memory; falling back to local rustc".to_string()) }`.
   - In `try_remote_execute` (`src/client/remote_exec.rs`, direct non-daemon `result.exit_code != 0` branch around line 2329):
     - If `crate::coordinator::admin_events::is_rust_oom_completion(result.exit_code, &result.stderr)`: log warning and return `Ok(RemoteExecuteOutcome::Fallback { disable_shardable_fallback: true, reason: Some("worker_oom".to_string()) })`.
   - In `src/client/rustdoc_wrap.rs` (around line 2379):
     - If `crate::coordinator::admin_events::is_rust_oom_completion(result.exit_code, &result.stderr)`: fall back locally with reason `"worker_oom"`.
   - In `src/client/wrap.rs` client-assembler sharding (`ClientShardsEvent::CompileError` handlers at lines `7285` and `7745`):
     - Place `if crate::coordinator::admin_events::is_rust_oom_completion(exit_code, &stderr)` right **before** `should_fallback_on_compile_error` (at line `7291` and at line `7765`, **after** `abort_local_shard0(...).await;` has completed!): log warning and return `Ok(None)` so the caller falls back locally.

5. Add E2E tests in `tests/cpu_budget_and_cgroup_e2e.rs`:
   - `coordinator_oom_retries_on_higher_memory_worker_with_min_memory_bytes_and_preserves_pipelined_rmeta`:
     - Register two mock workers: `small-fast` (`speed_score = 10.0`, `max_job_memory_bytes = 4 GiB`) and `big-slower` (`speed_score = 5.0`, `max_job_memory_bytes = 16 GiB`).
     - Send an `ExecuteRequest` with `omit_output_blobs: false` (so `inline_blob` validation passes cleanly!).
     - `small-fast` receives Attempt 0 (higher speed!), sends `JobPipelinedMetadata` with a real **BLAKE3** `inline_blob: Some(InlineBlob { digest: blake3::hash(&data).to_hex().to_string(), data, is_zstd: false, raw_len })`, then completes with `exit_code = 137` and `stderr = b"shardc: compilation exceeded worker memory limit (3584 MiB)\n"`.
     - Assert coordinator retries on `big-slower` with `AssignJob.min_memory_bytes == 16 GiB` and `disable_pipelining == true`, returns `exit_code = 0` to client, and client receives **exactly one** `PipelinedMetadata` event.
   - `#[cfg(target_os = "linux")] client_falls_back_locally_when_all_workers_oom`:
     - Using `ClientTestEnv` (Linux-only!), register one mock worker advertising local `discover_toolchains()` mapped via `.into_iter().map(|tc| tc.info)` filtered to `ClientTestEnv::active_rustc_commit()`, `detect_glibc_version()`, `sandbox_mode: SANDBOX_MODE_LINUX_NS.to_string()`, `supports_tree_bundles: true`, `supports_workspace_layout: true`, `supports_ws_manifest: true`, `max_job_memory_bytes = 3584 * 1024 * 1024`, that always replies `exit_code = 137` with `RUST_OOM_STDERR_MARKER`.
     - Run `shardc cargo build --lib` on a tiny library crate (`src/lib.rs`, `LinkMode::None`) with `SHARDC_TRACE_FILE`; assert exit 0, trace outcome `local_fallback`, `fallback_reason == "worker_oom"`.

**Tests:**
- Unit (`src/coordinator/admin_events.rs`):
  - `parse_rust_oom_limit_bytes_extracts_mib_and_handles_missing_or_malformed` (including multi-line output where an earlier line mentions the marker and the appended line has the real MiB).
- Unit (`src/coordinator/state.rs`):
  - `try_assign_job_with_memory_floor_filters_and_prefers_largest_memory_worker` (verifies `min_job_memory_bytes > 0` excludes legacy `0` and too-small workers, ranks `16 GiB` over faster `6.8 GiB`, and uses `try_register_queue_waiter_with_memory_floor` to verify only a large worker freeing up wakes the OOM retry waiter).
- Unit (`src/client/wrap.rs`):
  - `try_finalize_remote_falls_back_on_worker_oom_with_disable_shardable_fallback`.
- E2E (`tests/cpu_budget_and_cgroup_e2e.rs`):
  - `coordinator_oom_retries_on_higher_memory_worker_with_min_memory_bytes_and_preserves_pipelined_rmeta`.
  - `client_falls_back_locally_when_all_workers_oom` (`#[cfg(target_os = "linux")]`).

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::admin_events::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::state::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib wrap::tests::try_finalize_remote -- --test-threads=8` passes.
- `cargo test --test cpu_budget_and_cgroup_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(oom): retry OOM compilations on higher-memory workers with local fallback`
