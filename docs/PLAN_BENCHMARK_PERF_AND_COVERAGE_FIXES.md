# Plan: Benchmark Performance & Coverage Fixes (ThinLTO Slot Reclaim, `/proc/self/fd` Build-Script Cache Miss, and Workspace-Ancestor `ws_extra/` Staging)

This plan fixes three concrete performance and cache-coverage bugs uncovered during the Option B 14-repo benchmark run on `reth` and `greptimedb`: (1) `SlotReclaimTracker` prematurely draining jobserver tokens and clamping cgroup `cpu.max` to 1 core during ThinLTO's serial summary-load phase (`reth` bin took `498.5s` on a 48-core worker vs `213.7s` on an 8-core local Xeon); (2) `build_script_observer` recording ephemeral `/proc/<pid>/fd` directory listings into Tier 2 manifests because `"fd"` was omitted from `is_exempt_proc_metadata`, causing a 100% cache miss on `librocksdb-sys` (`148.6s` on every build); and (3) remote compilation failing on workspace crates whose `.rs` files use `include_str!`/`include_bytes!`/`include!` with `..` paths reaching ancestor workspace files outside `CARGO_MANIFEST_DIR` (such as `greptime`'s `#![doc = include_str!("../../../../README.md")]`, causing a `32.6–40.1s` `compile_error_local_fallback` on every `greptimedb` build).

**Prerequisites:**
- Clean checkout of `many-rusts` at `main` (`78fe6e6` or later).
- Linux host with `bwrap` and `seccomp` user-notify support for E2E verification (`tests/build_script_tier2_e2e.rs`, `tests/path_leak_and_ws_layout_e2e.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`).
- Local Cargo invocations MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

**Read first:**
- `src/action_key.rs` (`WS_MANIFEST_CANONICAL_PATH`..`request_requires_real_ws_manifest`, `args_indicate_high_memory_compile`)
- `src/worker/executor.rs` (`SlotReclaimTracker`, `setup_non_ns_workspace_layout`, and lines 3930–4025)
- `src/client/build_script_observer/classify.rs` (`is_exempt_by_rule_f`, `is_exempt_proc_metadata`, and `/proc/self` walker translation)
- `proto/shardc.proto` (`WorkerSummary`, `WorkerRegister`)
- `src/coordinator/validate.rs` (`validate_execute_request_args_and_env_with_inline_limits`, `validate_ws_manifest_manifest`)
- `src/coordinator/state.rs` (`WorkerSessionEntry`, `RustWaiterSpec`, `cluster_status`, `cluster_status_for_principal`, `worker_matches_spec`, `matches_requirements`, `worker_eligible_for_auto_install`, `worker_eligible_for_auto_install_spec`)
- `src/worker/sandbox.rs` (`SandboxManager::materialize`, `validate_canonical_rel_path`)
- `src/worker/bwrap.rs` (`canonical_ws_rel_dir` mount block)
- `src/client/env.rs` (`match_env_macro_delimiter`, `try_skip_rust_non_code`, `try_parse_rust_string_literal`, `scan_crate_rs_for_env`)
- `src/client/collect.rs` (`discover_workspace_root_manifest`, `attach_ws_manifest_entry`, `remove_ws_manifest_entry`)
- `src/client/daemon.rs` (`ClusterCapabilities`, `DaemonResponse::TreeBundleWorker`, `cached_best_eligible_worker_speed`)
- `src/client/wrap.rs`, `src/client/remote_exec.rs`, `src/client/rustdoc_wrap.rs` (`sync_preserved_real_ws_manifest`, `apply_direct_layout_and_env`, and `ws_manifest` attachment/retry sites)

---

## What it is, and what it is not

**What works when this plan is done:**
1. **LTO builds keep their full CPU/jobserver allocation:** Any rustc invocation with LTO enabled (`-C lto`, `-C lto=thin`, `-C lto=yes`, `-C lto=fat`, `-C lto=true`, `-C lto=y`, or `-C linker-plugin-lto`, honoring last-flag-wins semantics) disables `SlotReclaimTracker` idle-slot reclamation on the worker so ThinLTO's serial summary-load phase never drains `jobserver.fifo` or clamps `cpu.max` to 1 core.
2. **Build scripts enumerating `/proc/self/fd` cache cleanly:** `is_exempt_proc_metadata` exempts exact `/proc/<tgid>/fd`, `/proc/<tid>/fd`, and `/proc/<tgid>/task/<tid>/fd` directory accesses (matching `opendir("/proc/self/fd")` / `opendir("/proc/thread-self/fd")`), eliminating ephemeral PID directory listings from Tier 2 manifests (fixing `librocksdb-sys`'s `148.6s` cache miss on `reth:pr_edit`) while preserving full resolution and tracking of `/proc/<pid>/fd/<N>` magic symlinks.
3. **Workspace-ancestor `include_str!` / `include_bytes!` / `include!` files compile & cache remotely:** Nested workspace members running under canonical workspace layout (`CARGO_MANIFEST_DIR = /__shardc__/ws/<ws_rel>`, non-empty `<ws_rel>`) scan `.rs` files in the crate for `include_str!("...")`, `include_bytes!("...")`, and `include!("...")` string literals that escape `CARGO_MANIFEST_DIR` via `..` into the workspace root (`cwd`). Discovered regular files inside the workspace root (excluding `.git/`, `target/`, `Cargo.toml`, and the member's own `<ws_rel>` subtree) are staged as `ws_extra/<rel>`, validated by coordinator & worker, mounted read-only at `/__shardc__/ws/<rel>` (in `linux-ns` bwrap, non-ns layout, and KVM microVM guest), hashed into `action_key`, rewritten back cleanly in `.d` depfiles, and gated behind a rolling-upgrade-safe `supports_ws_extra_files` worker capability.

**What is out of scope (and where it goes):**
- **Pressure-driven reclamation (Option B/C) & demand-driven jobserver re-boost (Option D):** Explicitly deferred per user decision (Option A chosen).
- **`ws_extra/` under `real_ws_manifest_root` (`preserve_manifest_env_paths == true`):** Out of scope for this plan to avoid arbitrary host-path bind collisions; whenever `preserve_manifest_env_paths` is active (or retried on leak), `ws_extra/` entries are cleanly stripped so coordinator validation always passes.
- **Dynamic `include_str!(concat!(...))` or transitive `include!()` inside an already-external `ws_extra/` file:** Out of scope; only direct string literals (`"..."` / `r#"..."#`) in `.rs` files inside `CARGO_MANIFEST_DIR` are scanned.
- **`.rmeta` substitution for `lib`-to-`lib` builds:** Already implemented and verified live (`prefer_rmeta = !is_remote_link` in `src/client/wrap.rs:2174` + `src/client/dag.rs`).
- **Ephemeral `PATH` dir scans across SSH sessions (e.g. `fnm_multishells`) & `common_test_util` `CARGO` env-dep fallback:** Separate follow-ups if needed.
- **`shardc-cloud` `deps/shardc` submodule bump & production deployment:** Handled separately after user approves merge into `many-rusts` `main`.

---

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | **User decision (Option A):** Disable `SlotReclaimTracker` reclamation when LTO (`-C lto` / `-C linker-plugin-lto`) is enabled on the invocation. Do not add contention signaling or FIFO re-boost complexity in this plan. |
| D2 | **User decision (Item 2):** Exempt `/proc/<tgid|tid>/fd` and `/proc/<tgid>/task/<tid>/fd` in `is_exempt_proc_metadata` (while keeping `/proc/<pid>/fd/<N>` magic symlinks strictly resolved and enforced) to fix `librocksdb-sys`'s per-run cache miss. |
| D3 | **User decision (Item 3):** Fix `greptime` bin's `compile_error_local_fallback` (`#![doc = include_str!("../../../../README.md")]`) by introducing bounded, capability-gated `ws_extra/<rel>` staging for canonical workspace layout (`/__shardc__/ws/<rel>`). |
| D4 | **Rolling-upgrade safety:** Clients MUST only attach `ws_extra/` entries when `ClusterCapabilities::has_ws_extra_files_worker` is `true` (and `!preserve_manifest_env_paths`), and coordinator/worker MUST reject `ws_extra/` if combined with `real_ws_manifest_root`, empty `ws_rel`, symlinks, executables, `Cargo.toml`, or any path overlapping `ws_rel` or another `ws_extra/` entry. |

---

## Versions

No new crates or external dependencies are added by this plan.

---

## Phase Dependency Graph

```text
  Phase 1 (Worker LTO slot reclaim)   Phase 2 (Observer /proc/<pid>/fd)
       [independent]                       [independent]
              \                                 /
               \                               /
                v                             v
         Phase 3a (Proto, ActionKey, Coordinator & GuestCapabilities for ws_extra/)
                          |
                          v
         Phase 3b (Worker sandbox, bwrap, executor & runner staging for ws_extra/)
                          |
                          v
         Phase 4 (Client include scanner, collect, daemon, wrap, remote_exec, rustdoc_wrap)
                          |
                          v
         Phase 5 (End-to-End integration tests: ws_extra + E2E regression checks)
```

- **Parallelizable:** Phase 1 and Phase 2 have completely disjoint **Edit** lists and can run in parallel in separate worktrees from the same base commit.
- **Sequential after Phase 1+2 merge:** Phase 3a → Phase 3b → Phase 4 → Phase 5 (Phase 3a touches `src/action_key.rs`, which Phase 1 also edits; Phase 3b touches `src/worker/executor.rs`, which Phase 1 also edits).

---

## Phase 1: Disable `SlotReclaimTracker` Reclamation for LTO Invocations

**Goal:** Prevent `SlotReclaimTracker` from draining jobserver tokens and clamping cgroup `cpu.max` to 1 core during ThinLTO / LTO serial summary loading.

**Edit:**
- `src/action_key.rs`
- `src/worker/executor.rs`

**Contracts:**

In `src/action_key.rs` (immediately above `args_indicate_high_memory_compile`):
```rust
/// Returns `true` when `args` enables Rust/LLVM LTO (`-C lto`, `-C lto=thin`,
/// `-C lto=yes`, `-C lto=fat`, `-C lto=true`, `-C lto=y`) or `-C linker-plugin-lto`
/// (honoring last-flag-wins semantics, stopping at `--`).
pub fn args_have_lto_enabled(args: &[String]) -> bool
```

In `src/worker/executor.rs` (helper used directly by the `linux-ns` execution loop):
```rust
pub(crate) fn should_enable_slot_reclaim(
    is_linux_ns: bool,
    current_held_slots: u32,
    is_bitcode_shard: bool,
    has_shard_execution: bool,
    has_slot_control_tx: bool,
    normalized_args: &[String],
) -> bool {
    is_linux_ns
        && current_held_slots >= 2
        && !is_bitcode_shard
        && !has_shard_execution
        && has_slot_control_tx
        && crate::coordinator::state::effective_codegen_slot_cap(normalized_args) > 1
        && !crate::action_key::args_have_lto_enabled(normalized_args)
}
```

**Steps:**
1. In `src/action_key.rs`, implement `pub fn args_have_lto_enabled(args: &[String]) -> bool` using `scan_codegen_flags_until_dashdash` and `is_off_value` with exact last-flag-wins tracking for `ScannedArg::Codegen("lto", v)` (`v.is_none_or(|s| !is_off_value(s))`) and `ScannedArg::Codegen("linker-plugin-lto", v)` (`v.is_none_or(|s| !is_off_value(s))`).
2. At the top of `args_indicate_high_memory_compile` (`src/action_key.rs:926`), return `true` immediately when `args_have_lto_enabled(args)` is `true`, and remove the duplicate `lto` / `linker-plugin-lto` tracking from its `scan_codegen_flags_until_dashdash` closure.
3. In `src/worker/executor.rs`, add `pub(crate) fn should_enable_slot_reclaim(...) -> bool` with the exact contract above, and replace the inline `let reclaim_enabled = ...;` expression (around line 3931) with a call to `should_enable_slot_reclaim(is_linux_ns, current_held_slots, is_bitcode_shard, ctx.shard_execution.is_some(), ctx.slot_control_tx.is_some(), &ctx.normalized_args)`.
4. Add unit tests in `src/action_key.rs` and `src/worker/executor.rs`.

**Tests:**
- `action_key::tests::args_have_lto_enabled_handles_all_lto_values_and_last_flag_wins`:
  - `[]` → `false`
  - `["-C", "lto"]`, `["-Clto"]`, `["-C", "lto=thin"]`, `["-Clto=fat"]`, `["-C", "lto=yes"]`, `["-C", "lto=true"]`, `["-C", "lto=y"]` → `true`
  - `["-C", "lto=off"]`, `["-C", "lto=no"]`, `["-C", "lto=false"]`, `["-C", "lto=n"]` → `false`
  - Last-flag-wins: `["-C", "lto=thin", "-C", "lto=off"]` → `false`; `["-C", "lto=off", "-C", "lto=thin"]` → `true`
  - Linker-plugin-lto: `["-C", "linker-plugin-lto"]` → `true`; `["-C", "linker-plugin-lto", "-C", "linker-plugin-lto=no"]` → `false`
  - Stops at `--`: `["--", "-C", "lto=thin"]` → `false`
- `worker::executor::tests::should_enable_slot_reclaim_disables_for_lto_and_allows_non_lto`:
  - Normal multi-CGU release (`["-C", "opt-level=3", "-C", "codegen-units=16"]`, `is_linux_ns=true`, `current_held_slots=16`, `!is_bitcode_shard`, `!has_shard_execution`, `has_slot_control_tx=true`) → `true`
  - ThinLTO (`["-C", "opt-level=3", "-C", "lto=thin", "-C", "codegen-units=16"]`) → `false`
  - Explicit `-C lto=off` (`["-C", "lto=thin", "-C", "lto=off", "-C", "codegen-units=16"]`) → `true`
  - `-C linker-plugin-lto` → `false`
  - `codegen-units=1` → `false`
  - `current_held_slots=1` or `!is_linux_ns` or `is_bitcode_shard=true` → `false`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib action_key::tests::args_have_lto_enabled`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib action_key::tests::args_indicate_high_memory_compile`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::executor::tests::should_enable_slot_reclaim`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::executor::tests::slot_reclaim_tracker`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --lib`

**Commit:** `fix(worker): disable idle CPU slot reclamation for LTO compilations`

---

## Phase 2: Exempt `/proc/<tgid|tid>/fd` in Build-Script Observer (`librocksdb-sys` Cache Miss Fix)

**Goal:** Exempt exact `/proc/<tgid>/fd`, `/proc/<tid>/fd`, and `/proc/<tgid>/task/<tid>/fd` directory reads and listings (`AccessKind::ReadOrStat` and `AccessKind::DirListing`) in `is_exempt_by_rule_f` so build scripts whose child tools call `opendir("/proc/self/fd")` + `getdents64` do not record ephemeral PID directories into Tier 2 manifests, while keeping `/proc/<pid>/fd/<N>` magic symlinks strictly enforced.

**Edit:**
- `src/client/build_script_observer/classify.rs`
- `src/client/build_script_observer/tests.rs`
- `tests/build_script_tier2_e2e.rs`

**Contracts:**

In `src/client/build_script_observer/classify.rs`:
```rust
/// Returns `true` iff `path` is the exact `/proc/<tgid>/fd`, `/proc/<tid>/fd`,
/// or `/proc/<tgid>/task/<task_tid>/fd` directory (no trailing `/<N>` component).
/// Safe to exempt for both `ReadOrStat` and `DirListing` because `comps.next().is_none()`
/// guarantees `/proc/<pid>/fd/<N>` magic symlinks never match and continue to resolve
/// via `is_proc_magic_symlink_path` to their real target path.
fn is_exempt_proc_fd_dir(path: &Path, tgid: u32, tid: u32) -> bool
```

Inside `is_exempt_by_rule_f` in `src/client/build_script_observer/classify.rs`, immediately **before** the `if !matches!(kind, AccessKind::ReadOrStat { .. }) { return false; }` early-return at line 1473:
```rust
        if matches!(kind, AccessKind::ReadOrStat { .. } | AccessKind::DirListing)
            && is_exempt_proc_fd_dir(resolved_path, tgid, tid)
        {
            return true;
        }
```
And inside `is_exempt_proc_metadata`, include `"fd"` in `is_allowed_leaf` (or delegate to `is_exempt_proc_fd_dir`) so direct `is_exempt_proc_metadata` callers stay consistent while `DirListing` is ONLY exempted for the exact `fd` directory (never other `/proc` paths, never `Exec`/`Mutation`, and never `/proc/<pid>/fd/<N>`).

**Steps:**
1. In `src/client/build_script_observer/classify.rs`, add `fn is_exempt_proc_fd_dir(path: &Path, tgid: u32, tid: u32) -> bool` matching strictly `/proc/<tgid>/fd`, `/proc/<tid>/fd`, or `/proc/<tgid>/task/<task_tid>/fd` (with `is_all_ascii_digits(task_tid)` and `comps.next().is_none()`).
2. In `is_exempt_by_rule_f`, immediately before line 1473 (`if !matches!(kind, AccessKind::ReadOrStat { .. })`), return `true` when `matches!(kind, AccessKind::ReadOrStat { .. } | AccessKind::DirListing) && is_exempt_proc_fd_dir(resolved_path, tgid, tid)`. Also include `"fd"` in `is_exempt_proc_metadata`'s `is_allowed_leaf`.
3. In `src/client/build_script_observer/classify.rs` (inline unit tests), add unit tests verifying:
   - `is_exempt_proc_fd_dir` and `is_exempt_proc_metadata`:
     - `/proc/1234/fd` (`tgid=1234, tid=1234`) → `true`
     - `/proc/1235/fd` (`tgid=1234, tid=1235`) → `true`
     - `/proc/1234/task/1235/fd` (`tgid=1234, tid=1235`) → `true`
     - `/proc/1234/fd/3`, `/proc/9999/fd`, `/proc/1234/task/1235/fd/3` → `false`
   - Full `ObserverState::observe_path_op(..., AccessKind::DirListing, ...)` on `/proc/self/fd` and `/proc/thread-self/fd` (and explicit `/proc/<tgid>/fd` / `/proc/<tgid>/task/<tid>/fd`): returns `SyscallReply::Continue`, stays non-disqualified, and records zero `DirListing` entries in `external_obs`.
4. In `src/client/build_script_observer/tests.rs`, add a real `seccomp` observer test (using the existing helper harness in `tests.rs`) where the observed child calls `fs::read_dir("/proc/self/fd")` and `fs::read_dir("/proc/thread-self/fd")`:
   - Assert the run is NOT disqualified and returns `ObservedTier::Tier1Portable` (zero `/proc/*/fd` `DirListing` observations).
   - Also verify existing `/proc/self/fd/<N>` read/write soundness tests still pass unchanged (opening `/proc/self/fd/<N>` pointing to an external file STILL records `FileExists` on the target, and writing via `/proc/self/fd/<N>` STILL disqualifies with `SideEffectOutsideOutDir`).
5. In `tests/build_script_tier2_e2e.rs`, add a real end-to-end test (`tier2_proc_self_fd_dir_listing_hits_across_runs_e2e`) with a synthetic build script that calls `std::fs::read_dir("/proc/self/fd")` AND reads an external file (so it publishes a Tier 2 manifest):
   - Run 1: misses and publishes.
   - Run 2 (fresh `OUT_DIR`, new process with a different PID!): MUST hit the build-script cache (`local_hits >= 1`, `misses == 1` total, script NOT re-executed!).
   - Run 3 (after modifying the external file): MUST miss and re-execute (proving Tier 2 invalidation still works).

**Tests:**
- `client::build_script_observer::classify::tests::is_exempt_proc_fd_dir_and_dir_listing_exempt_own_fd_dir_only`
- `client::build_script_observer::tests::observer_exempts_proc_self_fd_dir_listing_without_recording_pid`
- `tests/build_script_tier2_e2e.rs::tier2_proc_self_fd_dir_listing_hits_across_runs_e2e`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib build_script_observer`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test build_script_tier2_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --lib --test build_script_tier2_e2e`

**Commit:** `fix(build-script-cache): exempt /proc/<pid>/fd dir listings from Tier 2 manifests`

---

## Phase 3a: Protocol, ActionKey, Validation, Coordinator Routing & GuestCapabilities for `ws_extra/`

**Goal:** Define the `ws_extra/<rel>` canonical input prefix, strict coordinator validation rules, and `supports_ws_extra_files` capability plumbing across protobuf, `GuestCapabilities`, coordinator worker scheduling/grouping, and test fixtures (with workers still advertising `false` until Phase 3b implements worker staging).

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/guest_proto.rs`
- `src/guest/init.rs`
- `src/worker/runner.rs`
- `src/worker/vm_driver.rs`
- `src/worker/vm_exec.rs`
- `src/worker/vm_pool.rs`
- `src/client/cargo_cmd.rs`
- `src/client/daemon.rs`
- `src/client/doctor/mod.rs`
- `src/client/doctor/workspace.rs`
- `src/client/shadow.rs`
- `src/client/wrap.rs`
- `tests/cpu_budget_and_cgroup_e2e.rs`
- `tests/m11_prewarm_and_cross_glibc_e2e.rs`
- `tests/m13b1_sysroot_abstraction_e2e.rs`
- `tests/m13d_macos_polish_and_dsym_e2e.rs`
- `tests/m14a_remote_clippy_e2e.rs`
- `tests/m14b2_rustdoc_backend_e2e.rs`
- `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs`
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
- `tests/path_leak_and_ws_layout_e2e.rs`
- `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs`
- `tests/singleflight_coalescing_e2e.rs`
- `tests/wasm32_self_contained_remote_link_e2e.rs`

**Contracts:**

In `proto/shardc.proto`:
- `WorkerSummary`: add `bool supports_ws_extra_files = 23;` (immediately after `bool supports_self_contained_linking = 22;`).
- `WorkerRegister`: add `bool supports_ws_extra_files = 25;` (immediately after `bool supports_self_contained_linking = 24;`).

In `src/guest_proto.rs`:
- `GuestCapabilities`: add `#[prost(bool, tag = "14")] pub supports_ws_extra_files: bool,` (immediately after `supports_msvc_lld = 13`).

In `src/action_key.rs`:
```rust
pub const WS_EXTRA_PREFIX: &str = "ws_extra/";
pub const MAX_WS_EXTRA_FILES: usize = 64;
pub const MAX_WS_EXTRA_PATH_DEPTH: usize = 16;
pub const MAX_WS_EXTRA_PATH_LEN: usize = 4096;

/// Returns `Some(rel)` (the workspace-root-relative path after `"ws_extra/"`) iff
/// `canonical_path` is a valid `ws_extra/<rel>` staging path:
/// - starts with `"ws_extra/"` with non-empty `rel` (`rel.len() <= MAX_WS_EXTRA_PATH_LEN`)
/// - contains no NUL, backslash, ASCII control chars, or substring `"__shardc__"` (`!rel.contains("__shardc__")`, matching `workspace_relative_subdir`)
/// - every `/`-separated segment is non-empty and not `.` or `..`
/// - depth (segment count) `<= MAX_WS_EXTRA_PATH_DEPTH`
/// - does not equal `"Cargo.toml"` or start with `"Cargo.toml/"`
pub fn parse_valid_ws_extra_rel(canonical_path: &str) -> Option<&str>

/// Returns `true` iff `canonical_path` is a valid `ws_extra/<rel>` path.
pub fn is_valid_ws_extra_canonical_path(canonical_path: &str) -> bool {
    parse_valid_ws_extra_rel(canonical_path).is_some()
}

/// Returns `true` iff `extra_rel` (a validated path relative to workspace root)
/// collides with `Cargo.toml` or with the member directory `ws_rel` (either equal to
/// `ws_rel`, nested under `ws_rel/`, or an ancestor prefix of `ws_rel`).
pub fn ws_extra_rel_conflicts_with_ws_rel(extra_rel: &str, ws_rel: &str) -> bool {
    if extra_rel.is_empty()
        || ws_rel.is_empty()
        || extra_rel == "Cargo.toml"
        || extra_rel.starts_with("Cargo.toml/")
        || extra_rel == ws_rel
    {
        return true;
    }
    extra_rel
        .strip_prefix(ws_rel)
        .is_some_and(|rest| rest.starts_with('/'))
        || ws_rel
            .strip_prefix(extra_rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` iff `req.input_manifest` contains any `"ws_extra"` or `"ws_extra/..."` entry.
pub fn request_has_ws_extra_files(req: &ExecuteRequest) -> bool {
    req.input_manifest
        .iter()
        .any(|f| f.canonical_path == "ws_extra" || f.canonical_path.starts_with(WS_EXTRA_PREFIX))
}
```

In `src/coordinator/validate.rs`:
```rust
/// Validates `ws_extra/` entries in `manifest`:
/// - `kind == InputKind::Regular`, `!is_executable`, `symlink_target.is_empty()`
/// - valid `ws_extra/<rel>` via `parse_valid_ws_extra_rel`
/// - cardinality `<= MAX_WS_EXTRA_FILES`, no duplicates, and no pairwise file/dir prefix collision
///   (e.g. `ws_extra/foo` and `ws_extra/foo/bar`)
/// - `real_ws_manifest_root.is_empty()` (cannot combine `ws_extra/` with `real_ws_manifest_root`)
/// - `canonical_ws_rel_dir_from_env(normalized_env)` is `Some(ws_rel)` with `!ws_rel.is_empty()`
/// - `!ws_extra_rel_conflicts_with_ws_rel(rel, ws_rel)`
pub fn validate_ws_extra_manifest(
    manifest: &[InputFile],
    normalized_env: &[EnvVar],
    real_ws_manifest_root: &str,
) -> Result<(), String>
```

**Steps:**
1. Update `proto/shardc.proto` (`WorkerSummary` tag 23, `WorkerRegister` tag 25) and `src/guest_proto.rs` (`GuestCapabilities` tag 14).
2. Add the constants and functions above to `src/action_key.rs`. Note: `compute_action_key` already hashes every `InputFile` in `req.input_manifest` (verify this when editing; add a test asserting `ws_extra/README.md` changes `action_key`).
3. In `src/coordinator/validate.rs`, implement `validate_ws_extra_manifest`: match entries where `entry.canonical_path == "ws_extra" || entry.canonical_path.starts_with(crate::action_key::WS_EXTRA_PREFIX)` (returning `Ok(())` immediately if none are present), enforce `kind == Regular`, `!is_executable`, `symlink_target.is_empty()`, `parse_valid_ws_extra_rel`, `<= MAX_WS_EXTRA_FILES`, no duplicates, and pairwise file/dir prefix non-collision using a `HashSet` of all strict ancestor directory prefixes of every `rel` checked against the set of all `rel`s in $O(\sum \text{depth})$ time (do NOT rely on adjacent byte-sorted pairs, since `'-'` < `'/'` separates `"a"` and `"a/c"` around `"a-b"`). Call `validate_ws_extra_manifest(&req.input_manifest, &req.normalized_env, &req.real_ws_manifest_root)?;` immediately after `validate_ws_manifest_manifest(...)` inside `validate_execute_request_args_and_env_with_inline_limits`.
4. In `src/coordinator/state.rs`:
   - Add `supports_ws_extra_files: bool` to `WorkerSessionEntry` and `GroupKey` (in `cluster_status_for_principal`).
   - Clamp on registration: `let supports_ws_extra_files = reg.supports_ws_extra_files && reg.supports_workspace_layout;`.
   - Expose `supports_ws_extra_files` in `cluster_status_filtered` and `cluster_status_for_principal`.
   - Add `requires_ws_extra_files: bool` to `RustWaiterSpec`, `worker_matches_spec`, `matches_requirements`, `enqueue_rust_waiter`, `try_assign_bitcode_shard0_with_memory_policy` (line 4060), waiter wake-up `worker_matches_spec` call (line 8156, passing `spec.requires_ws_extra_files`), `worker_eligible_for_auto_install`, and `worker_eligible_for_auto_install_spec` (computed via `crate::action_key::request_has_ws_extra_files(req)`). Also update the exhaustive test struct literals for `WorkerSessionEntry` (`state.rs:10383`) and `RustWaiterSpec` (`state.rs:19711`).
5. In `src/guest/init.rs` and `src/worker/runner.rs`, initialize `supports_ws_extra_files: false` for now (Phase 3b flips both to `true` once worker staging is implemented).
6. Update all struct literals of `WorkerSummary`, `WorkerRegister`, `GuestCapabilities` across the remaining listed files in `src/` and `tests/` to set `supports_ws_extra_files: false` (and `true` in `guest_proto.rs` roundtrip test!).
7. Add unit tests in `src/action_key.rs`, `src/coordinator/validate.rs`, and `src/coordinator/state.rs`.

**Tests:**
- `action_key::tests::ws_extra_path_validation_conflict_and_action_key_sensitivity`:
  - Valid: `"ws_extra/README.md"`, `"ws_extra/docs/shared/info.md"`
  - Invalid: `"ws_extra"`, `"ws_extra/"`, `"ws_extra/Cargo.toml"`, `"ws_extra/Cargo.toml/x"`, `"ws_extra/../README.md"`, `"ws_extra/./README.md"`, `"ws_extra/a//b"`, `"ws_extra/a\\b"`, `"ws_extra/__shardc__/a"`, depth > 16
  - Conflict checks against `ws_rel = "src/cmd"`: `"src/cmd"` (equal), `"src/cmd/foo"` (inside member), `"src"` (ancestor dir of member), `"Cargo.toml"` → conflict (`true`); `"README.md"`, `"src/other/file.txt"`, `"src2/file.txt"` → no conflict (`false`)
  - Action key changes when `ws_extra/README.md` digest changes or is added/removed.
- `coordinator::validate::tests::validate_ws_extra_manifest_accepts_valid_and_rejects_invalid_and_collisions`:
  - Accepts `ws_extra/README.md` + `ws_extra/docs/a.md` with `CARGO_MANIFEST_DIR=/__shardc__/ws/src/cmd` and empty `real_ws_manifest_root`.
  - Rejects `real_ws_manifest_root` non-empty, missing canonical workspace `CARGO_MANIFEST_DIR`, root workspace `CARGO_MANIFEST_DIR=/__shardc__/ws` (empty `ws_rel`), non-regular kind (Symlink/TreeBundle), `is_executable = true`, non-empty `symlink_target`, duplicate path, `> MAX_WS_EXTRA_FILES`, collision with `ws_rel` (`ws_extra/src`, `ws_extra/src/cmd`, `ws_extra/src/cmd/x`), collision with `Cargo.toml`, and **non-adjacent** file/dir prefix collision (`["ws_extra/a", "ws_extra/a-b", "ws_extra/a/c"]`!).
- `coordinator::state::tests::register_and_schedule_respect_supports_ws_extra_files_clamping_grouping_and_waiters`:
  - Mirrors `register_and_schedule_respect_supports_ws_manifest_clamping_grouping_and_waiters`: clamping when `supports_workspace_layout=false`, auto-install skipping workers without `supports_ws_extra_files`, routing only to `supports_ws_extra_files=true`, waiter wake-up, and `GroupKey` separation in `cluster_status_for_principal`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib action_key::tests::ws_extra`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::validate::tests::validate_ws_extra`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::state::tests::register_and_schedule_respect_supports_ws_extra_files`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(protocol): add ws_extra/ validation and supports_ws_extra_files capability plumbing`

---

## Phase 3b: Worker Materialization & Mounting for `ws_extra/` (Sandbox, Bwrap, Non-NS, KVM)

**Goal:** Materialize `ws_extra/<rel>` in worker sandboxes, mount/stage them at `/__shardc__/ws/<rel>` in both `linux-ns` (`bwrap`) and non-ns (`executor`) layouts (and inside KVM microVM guests via the shared executor), add the KVM guest capability guard in `runner.rs`, and advertise `supports_ws_extra_files = true`.

**Edit:**
- `src/worker/sandbox.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/guest/init.rs`

**Contracts:**

In `src/worker/sandbox.rs`:
- `validate_canonical_rel_path`: accept `Some("ws_extra")` iff `crate::action_key::is_valid_ws_extra_canonical_path(canonical_path)`.
- `SandboxManager::materialize`: validate every `ws_extra` / `ws_extra/...` entry:
  - `kind == InputKind::Regular`, `!is_executable`, `symlink_target.is_empty()`
  - `parse_valid_ws_extra_rel(&entry.canonical_path)` succeeds
  - count `<= MAX_WS_EXTRA_FILES`, no duplicate `canonical_path`, no file/dir prefix collision (same ancestor-set check as `coordinator/validate.rs`).

Helper (shared between `bwrap.rs` and `executor.rs` — define as `pub(crate) fn collect_staged_ws_extra_files(job_dir: &Path, ws_rel: &str) -> anyhow::Result<Vec<(String, PathBuf)>>` in `src/worker/sandbox.rs`):
```rust
/// Walks `<job_dir>/ws_extra` (if it exists) without following symlinks and returns
/// sorted `(ws_relative_posix_path, host_abs_path)` pairs for every regular file.
/// Fails closed if any symlink/non-regular file is encountered, if count exceeds
/// `MAX_WS_EXTRA_FILES`, if any path fails `parse_valid_ws_extra_rel`, or if any
/// entry conflicts with `ws_rel` via `ws_extra_rel_conflicts_with_ws_rel`.
pub(crate) fn collect_staged_ws_extra_files(
    job_dir: &Path,
    ws_rel: &str,
) -> anyhow::Result<Vec<(String, PathBuf)>>
```

**Steps:**
1. In `src/worker/sandbox.rs`:
   - Update `validate_canonical_rel_path` to allow valid `ws_extra/<rel>` paths (and update the error message to include `ws_extra/`).
   - Update `SandboxManager::materialize`'s pre-scan loop to enforce all `ws_extra/` invariants (regular kind, non-exec, empty symlink_target, valid path, `<= MAX_WS_EXTRA_FILES`, no duplicates, no file/dir prefix collision).
   - Implement `pub(crate) fn collect_staged_ws_extra_files(job_dir: &Path, ws_rel: &str) -> anyhow::Result<Vec<(String, PathBuf)>>`: if `job_dir.join("ws_extra")` does not exist (`ErrorKind::NotFound`), return `Ok(Vec::new())`; verify `symlink_metadata` of `ws_extra` itself is a real directory (not a symlink); recursively walk directories in sorted entry-name order (enforcing depth `<= MAX_WS_EXTRA_PATH_DEPTH`), rejecting any symlink or special file, validating `ws_extra/{rel}` with `parse_valid_ws_extra_rel` and `!ws_extra_rel_conflicts_with_ws_rel(&rel, ws_rel)`, enforcing `<= MAX_WS_EXTRA_FILES`, and returning sorted `(rel, host_path)` pairs.
2. In `src/worker/bwrap.rs`:
   - Defense-in-depth fail-closed check (before or alongside the `canonical_ws_rel_dir` block): if `(spec.canonical_ws_rel_dir.is_none_or(str::is_empty) || spec.real_ws_manifest_root.is_some()) && std::fs::symlink_metadata(spec.job_dir.join("ws_extra")).is_ok()`, return `Err(...)`. (Using `symlink_metadata` ensures even a dangling `ws_extra` symlink is rejected.)
   - Inside `if let Some(ws_rel) = spec.canonical_ws_rel_dir`, right after the `ws_manifest/Cargo.toml` `--ro-bind` block, when `!ws_rel.is_empty()`, call `crate::worker::sandbox::collect_staged_ws_extra_files(spec.job_dir, ws_rel)?`, and for each `(extra_rel, host_path)`, emit:
     ```rust
     args.push(OsString::from("--ro-bind"));
     args.push(host_path.into_os_string());
     args.push(OsString::from(format!("{CANONICAL_PREFIX}/ws/{extra_rel}")));
     ```
3. In `src/worker/executor.rs`:
   - In `setup_non_ns_workspace_layout(job_dir: &Path, rel: &str)`:
     - When `rel.is_empty()`, fail closed if `std::fs::symlink_metadata(job_dir.join("ws_extra")).is_ok()`.
     - When `!rel.is_empty()`, replace the old symlink-based `<job_dir>/ws/<rel> -> ../../src` with a real directory move (mirroring the `rel.is_empty()` branch so `..` paths inside `include_str!("../../../../README.md")` resolve through `<job_dir>/ws/<rel>` into `<job_dir>/ws/README.md` instead of escaping `<job_dir>` through the symlink!):
       1. Create parent directories of `member_dir = ws_dir.join(rel)`.
       2. `std::fs::rename(job_dir.join("src"), &member_dir)` so `<job_dir>/ws/<rel>` is a real directory.
       3. `std::os::unix::fs::symlink(format!("ws/{rel}"), job_dir.join("src"))` so any `/__shardc__/src/...` references continue resolving transparently.
       4. Update the doc comment above `setup_non_ns_workspace_layout` accordingly.
     - After staging `ws_manifest/Cargo.toml`, call `crate::worker::sandbox::collect_staged_ws_extra_files(job_dir, rel)?`. For each `(extra_rel, src_path)`, create parent directories under `ws_dir.join(&extra_rel)` and `hard_link` (with `copy` fallback, matching `ws_manifest/Cargo.toml`).
   - In `LocalProcessExecutor::execute` (the `!is_linux_ns` `else` branch around line 2772 when `canonical_ws_rel_dir.is_none()`): fail closed with `ExecutionOutcome::ExecutionError(...)` if `std::fs::symlink_metadata(ctx.sandbox.job_dir.join("ws_extra")).is_ok()`.
   - Update existing unit test `worker::executor::tests::setup_non_ns_workspace_layout_root_and_nested_member` (`src/worker/executor.rs:9962-10023`) to assert that for `rel = "a/b"`, `<job_dir>/ws/a/b` is a real directory, `<job_dir>/src` is a symlink to `ws/a/b`, and `ws/a/b/../../README.md` resolves to `<job_dir>/ws/README.md`.
4. In `src/guest/init.rs`, flip `supports_ws_extra_files: true` in `GuestCapabilities` (around line 662).
5. In `src/worker/runner.rs`:
   - In `WorkerRegister`, set:
     ```rust
     supports_ws_extra_files: kvm_ctx
         .as_ref()
         .map_or(true, |k| k.guest_caps.supports_ws_extra_files),
     ```
   - In `run_assigned_job` (right alongside the `supports_self_contained_linking` KVM guest check around line 6430), add a guard: if `crate::action_key::request_has_ws_extra_files(&req) && kvm_ctx.as_ref().is_some_and(|k| !k.guest_caps.supports_ws_extra_files)`, call `remove_cancel(&active_cancels, &job_id); send_job_error(&out_tx, job_id, "kvm guest does not support ws_extra files".to_string()).await; return;`.
6. Add unit tests in `src/worker/sandbox.rs`, `src/worker/bwrap.rs`, and `src/worker/executor.rs`.

**Tests:**
- `worker::sandbox::tests::materialize_accepts_ws_extra_and_rejects_invalid_and_collisions`:
  - Materializes `ws_extra/README.md` and `ws_extra/docs/guide.md`; rejects symlink, executable, `ws_extra/Cargo.toml`, duplicate, `> MAX_WS_EXTRA_FILES`, and file/dir prefix collision (`ws_extra/a` + `ws_extra/a/b`).
- `worker::sandbox::tests::collect_staged_ws_extra_files_rejects_symlink_and_ws_rel_conflict`:
  - Returns sorted `(rel, path)` for valid nested files; rejects symlink placed inside `ws_extra/`; rejects file colliding with `ws_rel` (`src/cmd`) or its parent (`src`).
- `worker::bwrap::tests::build_bwrap_command_mounts_ws_extra_files_ro_and_rejects_conflicts`:
  - For `canonical_ws_rel_dir = Some("src/cmd")` with `ws_extra/README.md` and `ws_extra/docs/spec.txt`, emits `--ro-bind <host> /__shardc__/ws/README.md` and `--ro-bind <host> /__shardc__/ws/docs/spec.txt`.
  - Rejects `ws_extra/src` (ancestor of `src/cmd`), rejects `ws_extra/README.md` when `canonical_ws_rel_dir = Some("")` or `None`, rejects `ws_extra/` when `real_ws_manifest_root.is_some()`, and rejects a dangling `ws_extra` symlink.
- `worker::executor::tests::setup_non_ns_workspace_layout_root_and_nested_member` (updated) & `worker::executor::tests::setup_non_ns_workspace_layout_stages_ws_extra_files_and_rejects_root_ws_extra`:
  - Stages `<job_dir>/ws/README.md` and `<job_dir>/ws/docs/spec.txt` as real files; verifies `<job_dir>/ws/src/cmd/../../README.md` reads `<job_dir>/ws/README.md` (not escaping `job_dir`); rejects `ws_extra/` (including a dangling `ws_extra` symlink) when `rel == ""`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::sandbox::tests::materialize_accepts_ws_extra`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::sandbox::tests::collect_staged_ws_extra_files`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::bwrap::tests::build_bwrap_command_mounts_ws_extra`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib worker::executor::tests::setup_non_ns_workspace_layout`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(worker): materialize and mount ws_extra/ workspace-ancestor files`

---

## Phase 4: Client Scanner, Collector, Daemon Capabilities & Wrap/Remote-Exec/Rustdoc Plumbing for `ws_extra/`

**Goal:** Automatically discover workspace-ancestor files referenced by `include_str!` / `include_bytes!` / `include!` inside a workspace member crate, attach them as `ws_extra/<rel>` when the cluster advertises `has_ws_extra_files_worker` under canonical workspace layout, and cleanly strip them on `preserve_manifest_env_paths` retries.

**Edit:**
- `src/client/env.rs`
- `src/client/collect.rs`
- `src/client/daemon.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `src/client/rustdoc_wrap.rs`

**Contracts:**

In `src/client/env.rs`:
```rust
/// A raw relative path literal extracted from `include_str!("...")`,
/// `include_bytes!("...")`, or `include!("...")` in a `.rs` file inside a crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrateIncludeLiteral {
    pub rs_file: PathBuf,
    pub literal: String,
}

/// Scans `.rs` files in `manifest_dir` (and `input_rs` if provided) using the same
/// comment/string/char-literal-aware Rust lexer and bounded file/byte limits as
/// `scan_crate_rs_for_env`, returning deduplicated `(rs_file, literal)` pairs for
/// `include_str!`, `include_bytes!`, and `include!` macros whose string literal
/// argument contains `".."`.
pub(crate) fn scan_crate_rs_for_parent_includes(
    manifest_dir: &Path,
    input_rs: Option<&Path>,
) -> Vec<CrateIncludeLiteral>
```

In `src/client/collect.rs`:
```rust
/// A validated workspace-ancestor file ready to attach as `ws_extra/<ws_rel_path>`.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceExtraFile {
    /// Relative path from workspace root (e.g. `"README.md"` or `"docs/spec.txt"`).
    pub ws_rel_path: String,
    pub host_path: PathBuf,
    pub digest: String,
    pub bytes: Vec<u8>,
}

/// Discovers regular files outside `manifest_dir` but strictly inside `ws_root`
/// referenced via `..` in `include_str!`/`include_bytes!`/`include!` macros inside
/// `manifest_dir`.
///
/// Security & correctness invariants:
/// - Returns empty if `ws_rel.is_empty()`.
/// - Resolves each literal against `cand.rs_file.parent()` using `lexical_normalize`.
/// - Skips paths that stay inside `manifest_dir` (already collected under `src/`) or
///   escape outside `ws_root` (both lexically AND via `fs::canonicalize` containment
///   check against `fs::canonicalize(ws_root)`, preventing symlink escape).
/// - Skips paths inside `.git/` or `target/` components, symlinks pointing outside
///   `ws_root`, non-regular files, and any path where
///   `!is_valid_ws_extra_canonical_path(&format!("ws_extra/{rel}"))` or
///   `ws_extra_rel_conflicts_with_ws_rel(&rel, ws_rel)`.
/// - Deduplicates by `ws_rel_path` (sorted), rejects any file/dir prefix collision,
///   caps count at `MAX_WS_EXTRA_FILES`, and stops adding files that would exceed
///   `max_total_bytes` (remaining source budget).
pub(crate) fn discover_workspace_extra_files(
    manifest_dir: &Path,
    ws_root: &Path,
    ws_rel: &str,
    input_rs: Option<&Path>,
    max_total_bytes: u64,
) -> Vec<WorkspaceExtraFile>

pub(crate) fn attach_ws_extra_entries(
    input_manifest: &mut Vec<InputFile>,
    ws_extras: &[WorkspaceExtraFile],
)

pub(crate) fn remove_ws_extra_entries(input_manifest: &mut Vec<InputFile>) -> bool
```

In `src/client/daemon.rs`:
- `ClusterCapabilities`: add `pub has_ws_extra_files_worker: bool,` computed as:
  `status.workers.iter().any(|w| w.supports_ws_extra_files && w.supports_workspace_layout)`
- `DaemonResponse::TreeBundleWorker`: add `#[serde(default)] has_ws_extra_files_worker: bool,`
- `cached_best_eligible_worker_speed` (around line 1975): add:
  ```rust
  let requires_ws_extra_files = crate::action_key::request_has_ws_extra_files(req);
  ```
  and inside the worker filter:
  ```rust
  if requires_ws_extra_files && !w.supports_ws_extra_files {
      return false;
  }
  ```

**Steps:**
1. In `src/client/env.rs`:
   - Add `match_include_macro_delimiter(bytes: &[u8], idx: usize) -> Option<usize>` mirroring `match_env_macro_delimiter`: matches `include_bytes`, `include_str`, or `include` (check longer prefixes first: `include_bytes` (13), `include_str` (11), `include` (7)), followed by optional ASCII whitespace, `!`, optional ASCII whitespace, and `(` / `[` / `{`.
   - Add `scan_rs_bytes_for_parent_includes(bytes: &[u8], out: &mut Vec<String>)`: loops over `bytes`, calls `try_skip_rust_non_code`, checks `bytes[i] == b'i' && is_ident_boundary(bytes, i)` and `match_include_macro_delimiter(bytes, i)`, skips whitespace after delimiter, calls `try_parse_rust_string_literal(&bytes[arg_start..])`:
     - If `None` (e.g., `include_str!(concat!(...))`), advance `i = delim_idx + 1` and `continue` so the loop always makes forward progress.
     - If `Some((lit, consumed))`, skip trailing ASCII whitespace, allow an optional trailing `,` + ASCII whitespace, and check whether the next byte is the matching closing delimiter (`)` / `]` / `}`): if it matches, advance `i = close_idx + 1` and if `lit.contains("..")`, push `lit` into `out`; if it does not match (e.g. `include_str!("../../a.md", extra)` or malformed tokens), set `i = arg_start + consumed` and `continue` (matching `scan_rs_bytes_for_env_macros`).
   - Add `pub(crate) fn scan_crate_rs_for_parent_includes(manifest_dir: &Path, input_rs: Option<&Path>) -> Vec<CrateIncludeLiteral>` using the same bounded `MAX_ENV_SCAN_FILES` / `MAX_ENV_SCAN_BYTES` traversal over `input_rs` (scanned first so the root `.rs` file like `src/bin/greptime.rs` is ALWAYS scanned even in huge crates!) + sorted recursive `.rs` walk of `manifest_dir` (skipping `target/` and `.git/` dirs inside `manifest_dir`). Deduplicate scanned files by normalized/canonical path so `input_rs` is not scanned twice, and deduplicate `(rs_file, literal)`.
2. In `src/client/collect.rs`:
   - Implement `WorkspaceExtraFile`, `discover_workspace_extra_files`, `attach_ws_extra_entries`, and `remove_ws_extra_entries` matching the exact contracts above.
   - Inside `discover_workspace_extra_files`:
     - Normalize paths upfront before scanning (matching `discover_workspace_root_manifest` so relative `manifest_dir` works even when process CWD != `ws_root`):
       ```rust
       let ws_root_norm = lexical_normalize(ws_root);
       let mdir_norm = lexical_normalize(&ws_root_norm.join(manifest_dir));
       let input_rs_norm = input_rs.map(|p| lexical_normalize(&ws_root_norm.join(p)));
       ```
       and call `scan_crate_rs_for_parent_includes(&mdir_norm, input_rs_norm.as_deref())`.
     - Skip any candidate where `Path::new(&cand.literal).is_absolute()` or `cand.literal.starts_with('/')`.
     - Normalize `cand.rs_file` against `ws_root_norm`: `let rs_abs = lexical_normalize(&ws_root_norm.join(&cand.rs_file));`, take `rs_abs.parent()`, and resolve `lexical_normalize(&rs_parent.join(&cand.literal))`.
     - Check the resolved path does NOT start with `mdir_norm`, check `strip_prefix(&ws_root_norm)` produces a clean relative POSIX path `ws_rel_path` with no `.git` or `target` path segments, canonicalize both `ws_root` and `resolved` (`resolved_canon`), verify `resolved_canon` starts with `ws_root_canon`, verify `resolved_canon.strip_prefix(&ws_root_canon)` ALSO contains no `.git` or `target` path components (preventing in-workspace symlinks like `docs/rev.txt -> ../.git/HEAD` from leaking VCS/build state!), verify `meta.is_file()`, validate `is_valid_ws_extra_canonical_path` & `!ws_extra_rel_conflicts_with_ws_rel`, enforce file/dir prefix non-collision, pre-check `meta.len() <= remaining_budget`, read `resolved_canon`, re-check `bytes.len() as u64 <= remaining_budget` (TOCTOU guard), hash with `blake3::hash(&bytes)`, store `host_path: resolved_canon`, and return sorted `Vec<WorkspaceExtraFile>`.
   - `attach_ws_extra_entries` calls `remove_ws_extra_entries(input_manifest)` first, pushes one `InputFile { canonical_path: format!("ws_extra/{}", f.ws_rel_path), digest: f.digest.clone(), kind: InputKind::Regular as i32, is_executable: false, symlink_target: String::new() }` per file, and sorts `input_manifest` by `canonical_path`.
3. In `src/client/daemon.rs` and `src/client/wrap.rs`:
   - Wire `has_ws_extra_files_worker` into `ClusterCapabilities` (`src/client/daemon.rs:1750, 1808, 1839`), `DaemonResponse::TreeBundleWorker` (`src/client/daemon.rs:1088`), the daemon server response handler (`src/client/daemon.rs:7440`), `DaemonClient::cluster_capabilities` (`src/client/daemon.rs:18091, 18123`), `cached_best_eligible_worker_speed` (`src/client/daemon.rs:1975, 2006`), all existing `ClusterCapabilities`/`TreeBundleWorker` test literals in `src/client/daemon.rs`, and the exhaustive `ClusterCapabilities` literal at `src/client/wrap.rs:12444`.
4. In `src/client/remote_exec.rs`:
   - Add `pub(crate) ws_extra_files: &'a [WorkspaceExtraFile]` to `DirectManifestEnvCtx<'a>` (`src/client/remote_exec.rs:1757-1775`).
   - Add `has_ws_extra_files_worker: bool` parameter to `apply_direct_layout_and_env` and update all 7 call sites (`src/client/remote_exec.rs:2128, 2369, 2412, 2448, 2620, 2663, 2699`).
   - Inside `apply_direct_layout_and_env`:
     1. **Before** the `ws_manifest` budget check: compute the exact byte total of any `f` in `manifest_env_ctx.ws_extra_files` whose `ws_extra/{f.ws_rel_path}` is currently in `req.input_manifest`, call `remove_ws_extra_entries(&mut req.input_manifest)`, and subtract that exact byte sum from `req.source_bytes`.
     2. **After** `ws_manifest` handling: if `!preserve_manifest_env_paths && has_ws_extra_files_worker` and `ws_rel.as_deref().is_some_and(|r| !r.is_empty())` and `!manifest_env_ctx.ws_extra_files.is_empty()`, select the budget-fitting prefix of `manifest_env_ctx.ws_extra_files` within `config.client.max_source_bytes.saturating_sub(req.source_bytes)`, call `attach_ws_extra_entries(&mut req.input_manifest, &fitting)`, and add their exact byte total to `req.source_bytes`.
   - Inside `try_remote_execute` (immediately after the `request_has_ws_manifest` `blobs.insert` block at `src/client/remote_exec.rs:2477-2481`): if `crate::action_key::request_has_ws_extra_files(&req)`, insert `(f.digest.clone(), f.bytes.clone())` into `blobs` for each `f` in `manifest_env_ctx.ws_extra_files` whose `ws_extra/{f.ws_rel_path}` is present in `req.input_manifest`.
5. In `src/client/wrap.rs` and `src/client/rustdoc_wrap.rs`:
   - **Daemon path (`wrap.rs` and `rustdoc_wrap.rs`):**
     - Declare `let mut cached_ws_extra_files: Option<Vec<WorkspaceExtraFile>> = None;` (before `for bundle_attempt in 0..2`) and `let mut ws_extra_bytes_len: u64 = 0;` per attempt.
     - In `rustdoc_wrap.rs`, bind `let daemon_has_ws_extra_files_worker = caps.is_some_and(|c| c.has_ws_extra_files_worker);` next to line 1991.
     - In its **own independent `if` block** immediately after the `ws_manifest` block (`wrap.rs` after line 3065 using `daemon_caps.is_some_and(|c| c.has_ws_extra_files_worker)` and `&classified.input_rs_abs`; `rustdoc_wrap.rs` after line 2142 using `daemon_has_ws_extra_files_worker` and `&remote.input_rs_abs`):
       when `!preserve_manifest_env_paths && has_ws_extra_worker && let Some(rel) = ws_rel.as_deref().filter(|r| !r.is_empty()) && let Some(mdir) = manifest_dir`:
       1. Populate `cached_ws_extra_files` using full `config.client.max_source_bytes` (so caching is invariant across `bundle_attempt` 0 and 1).
       2. Select the prefix of cached files that fits within `config.client.max_source_bytes.saturating_sub(collected.source_bytes)`.
       3. When `!selected.is_empty()`: for each selected file, insert `(f.digest.clone(), f.host_path.clone())` into `collected.blob_paths`, add `f.bytes.len() as u64` to `collected.source_bytes` and `ws_extra_bytes_len`, call `attach_ws_extra_entries(&mut collected.input_manifest, &selected)`, and update `if let Some(t) = trace.as_mut() { t.set_input_files(collected.input_manifest.len() as u32); }`.
     - In every retry branch where `preserve_manifest_env_paths` switches to `true` (`wrap.rs:3869`, `wrap.rs:4072`, `rustdoc_wrap.rs:2629`), **before** calling `sync_preserved_real_ws_manifest(...)`:
       ```rust
       if remove_ws_extra_entries(&mut req.input_manifest) {
           req.source_bytes = req.source_bytes.saturating_sub(ws_extra_bytes_len);
           ws_extra_bytes_len = 0;
           if let Some(t) = trace.as_mut() {
               t.set_input_files(req.input_manifest.len() as u32);
           }
       }
       ```
   - **Non-daemon direct path (`src/client/wrap.rs:4432-4476`):**
     - Compute `direct_ws_rel` via `workspace_relative_subdir(manifest_dir, classified.input_rs_is_relative, &collected.client_src_root, cwd)` **before** `collected.client_src_root` is moved into `mapping` at line 4445.
     - Discover `ws_extra_files` via `discover_workspace_extra_files(mdir, cwd, rel, Some(&classified.input_rs_abs), config.client.max_source_bytes)` when `is_workspace_crate && !classified.has_user_src_remap` and `direct_ws_rel` is non-empty, and pass `ws_extra_files: &ws_extra_files` in `DirectManifestEnvCtx` (blobs are inserted inside `try_remote_execute` at line 2481, not in `wrap.rs`).
6. Add unit tests in `src/client/env.rs`, `src/client/collect.rs`, and `src/client/daemon.rs`.

**Tests:**
- `client::env::tests::scan_crate_rs_for_parent_includes_handles_doc_attr_raw_strings_comments_and_skips_local`:
  - Detects `#![doc = include_str!("../../../../README.md")]`, `include_str!("../../a.md",)`, `std::include_bytes!(r"../../assets/x.bin")`, `core::include!("../shared.rs")`.
  - Ignores `include_str!("local.txt")` (no `..`), `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../x"))` (no hang / advances past non-literal), commented-out `// include_str!("../../ignored.md")`, block-commented `/* include_str!("../../ignored.md") */`, string literals `"include_str!(\"../../ignored.md\")"`, and unrelated macros `my_include_str!("../../ignored.md")`.
  - Always scans `input_rs` first without scanning it twice.
- `client::collect::tests::discover_workspace_extra_files_resolves_and_enforces_containment_and_caps`:
  - Discovers `<ws_root>/README.md` and `<ws_root>/docs/spec.txt` from `<ws_root>/src/cmd/src/bin/greptime.rs` (including when `manifest_dir` is relative to `ws_root`).
  - Ignores absolute literals (`include_str!("/abs/ws/a/../README.md")`), files inside `manifest_dir`, files escaping outside `ws_root` (`../../../../../etc/passwd`), symlink inside `ws_root` pointing outside `ws_root`, symlink inside `ws_root` pointing to `.git/HEAD` or `target/...`, `.git/HEAD`, `target/foo`, `Cargo.toml`, and files colliding with `ws_rel`.
  - Enforces `max_total_bytes` budget and `MAX_WS_EXTRA_FILES`.
- `client::daemon::tests::cluster_capabilities_and_best_speed_respect_supports_ws_extra_files`:
  - Worker with `supports_ws_extra_files=true` and `supports_workspace_layout=false` does NOT set `has_ws_extra_files_worker`.
  - Mixed cluster sets `has_ws_extra_files_worker=true` and `cached_best_eligible_worker_speed` filters to `supports_ws_extra_files` workers when `req` has `ws_extra/`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib client::env::tests::scan_crate_rs_for_parent_includes`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib client::collect::tests::discover_workspace_extra_files`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib client::daemon::tests::cluster_capabilities_and_best_speed_respect_supports_ws_extra_files`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `feat(client): scan and attach workspace-ancestor include files as ws_extra/`

---

## Phase 5: End-to-End Integration Tests (`ws_extra/` Remote Compile + Cache Invalidation + Legacy Fallback)

**Goal:** Verify end-to-end with real coordinator, real `linux-ns` and non-ns workers, and real `rustc` that a nested workspace member using `#![doc = include_str!("../../../../README.md")]` and `include_bytes!("../../../../shared/data.bin")` compiles remotely, caches cleanly, invalidates when `README.md` changes, emits valid `.d` depfiles resolving to `<ws_root>/README.md` and `<ws_root>/shared/data.bin` with zero `/__shardc__` leaks, and degrades cleanly on legacy workers without `supports_ws_extra_files`.

**Edit:**
- `tests/path_leak_and_ws_layout_e2e.rs`

**Steps:**
1. Inspect the existing `e2e_ws_manifest_*` tests in `tests/path_leak_and_ws_layout_e2e.rs` (around lines 1200–1850) to reuse the exact coordinator/worker/daemon test harness.
2. Add `e2e_ws_extra_include_str_and_include_bytes_remote_compile_cache_and_invalidation`:
   - Create a synthetic workspace at `<tmp>/ws` with root `Cargo.toml`, `<tmp>/ws/README.md`, `<tmp>/ws/shared/data.bin`, and nested member `<tmp>/ws/src/cmd/src/bin/greptime.rs` containing `#![doc = include_str!("../../../../README.md")]` and `pub const DATA: &[u8] = include_bytes!("../../../../shared/data.bin");` (mirroring `greptimedb`!).
   - Start coordinator + `linux-ns` worker (verify `WorkerSummary.supports_ws_extra_files == true`) + client daemon.
   - Run 1 via `shardc` wrapper: assert remote compile succeeds (exit 0, `outcome == remote_miss`, NO `compile_error_local_fallback`!), assert the emitted `.d` depfile contains zero `/__shardc__` occurrences, and assert that parsing the `.d` dependency tokens and normalizing each via `lexical_normalize(&ws_root.join(dep))` produces entries equal to `lexical_normalize(&ws_root.join("README.md"))` and `lexical_normalize(&ws_root.join("shared/data.bin"))`.
   - Run 2 (clean output dir, identical inputs): assert `remote_hit` from AC!
   - Run 3 (modify `<tmp>/ws/README.md` contents): assert cache miss (`remote_miss`) and successful remote recompile (proving `ws_extra/README.md` participates in `action_key`!).
   - Also verify on a non-ns worker (`sandbox_mode = "none"`, `supports_ws_extra_files == true`): compiles remotely and passes!
   - Also verify with a simulated legacy worker advertising `supports_workspace_layout: true, supports_ws_extra_files: false`: client does NOT attach `ws_extra/` (no protocol rejection from coordinator), falls back locally cleanly, and still succeeds!

**Tests:**
- `tests/path_leak_and_ws_layout_e2e.rs::e2e_ws_extra_include_str_and_include_bytes_remote_compile_cache_and_invalidation`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test path_leak_and_ws_layout_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test cpu_budget_and_cgroup_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test build_script_tier2_e2e`
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets`

**Commit:** `test(e2e): verify ws_extra workspace-ancestor includes across linux-ns, non-ns, and legacy workers`
