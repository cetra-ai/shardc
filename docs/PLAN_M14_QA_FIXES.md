# Plan: M14 Apple Silicon QA Fixes & `.rcgu.o` BwoB Stubbing

## Summary

This plan implements the six follow-up fixes uncovered by the multi-tenant HTTPS Apple Silicon QA run (`m14_macos_tricky_report.md`) and the `target/bwob` disk audit on `macbook-m4`: (1) classifying `clippy-driver` linking invocations (`build.rs`, bins, proc-macros) as `is_linking = true` in local hydration (**MAJOR-1**); (2) isolating `cargo fix` / `cargo clippy --fix` from `target/bwob` with `SHARDC_BWOB=0` and silent pre-hydration when an explicit target dir is passed (**MAJOR-2A**); (3) deriving Darwin default `min_macos_version` from `rustc --print deployment-target` instead of `sw_vers -productVersion` (**MAJOR-3**); (4) treating build-script capability probes (`--out-dir` inside `$OUT_DIR`) as fast local probes to eliminate bogus `E0554` `jobs_failed` inflation and empty-category telemetry spans (**M2-A**); (5) BwoB-stubbing macOS `*.rcgu.o` split-debuginfo files while keeping local fallbacks from downloading unused `.rcgu.o` blobs (**T-A**); and (6) eliminating self-matching canonical path-leak needles in `src/path_leak.rs`, adding `--remap-path-prefix` to `rustdoc_wrap.rs`, and adding real `OUT_DIR` bind-mount retry + `learned_env("OUT_DIR")` support (**M1-A + M1-B**).

## Prerequisites

- Base commit: `origin/main` (`f3c99b3`, M14c + M14 stress fixes merged).
- Worktree: `/home/sebastien/travaux/many-rusts/.claude/worktrees/m14-qa-fixes` on branch `m14-qa-fixes`.
- Linux build & verification host: `sebastien@big-server-vm` (via `flock -x /tmp/big-server-vm-rsync.lock` + remote `flock -x /tmp/many-rusts-build.lock`, clean `PATH` excluding `~/.local/lib/kache/shims`, touching modified files after rsync because `big-server-vm`'s clock is ~1m43s ahead).
- macOS live verification host: `macbook-m4` (Apple Silicon, `RUSTUP_TOOLCHAIN=1.99.1`, `bash -s` over SSH).

## Read First

- `src/client/hydrate.rs` (lines 990–1025, 1100–1145, 3100–3180, 3470–3645, 3775–3805)
- `src/client/cargo_cmd.rs` (lines 1005–1140)
- `src/client/sysroot.rs` (lines 369–400, 2089–2160, 3735–3800)
- `src/client/wrap.rs` (lines 138–190, 240–260, 305–320, 935–1005, 1355–1400, 1530–1545, 1940–2195, 2390–2520, 2615–3325, 4780–4940, 7440–7460, 11160–11360, 12135–12150)
- `src/stub.rs` (lines 1–90, 515–535)
- `src/path_leak.rs` (lines 58–95)
- `proto/shardc.proto` (lines 243–263, 498–521)
- `src/action_key.rs` (lines 20–30, 340–365)
- `src/coordinator/validate.rs` (lines 34–90, 1359–1440)
- `src/coordinator/state.rs` (lines 614–650, 880–905, 1785–1930, 2020–2035, 2580–2655, 3470–3525, 4125–4140, 4288–4395, 6125–6155, 6290–6395)
- `src/worker/bwrap.rs` (lines 19–50, 1205–1290)
- `src/worker/executor.rs` (lines 2475–2510, 2770–2820)
- `src/worker/runner.rs` (lines 3460–3475, 6005–6020)
- `src/client/env.rs` (lines 1018–1120, 1290–1315)
- `src/client/daemon.rs` (lines 790–815, 1185–1260, 1340–1380, 5120–5135, 7938–7955, 11840–11878)
- `src/client/remote_exec.rs` (lines 463–615, 835–900, 1040–1075, 1323–1375, 1480–1695, 1780–2304)
- `src/client/rustdoc_wrap.rs` (lines 20–40, 1012–1030, 1930–1965, 2030–2095, 2270–2295, 2355–2405)
- `tests/path_leak_and_ws_layout_e2e.rs` (lines 180–210, 1008–1179)
- `tests/remote_manifest_dir_mount_e2e.rs` (lines 1–160)

## What It Is, and What It Is Not

**What works when done:**
- `shardc cargo clippy --bin shardc` (and any workspace with `build.rs` + build-deps) hydrates full `.rlib` build-deps when `clippy-driver` links `build_script_build` (**MAJOR-1**).
- `shardc cargo fix` and `shardc cargo clippy --fix` disable BwoB (`SHARDC_BWOB=0`), leave `target/bwob` stubs completely untouched when no explicit target dir is passed, and silently pre-hydrate existing stubs (without writing to stdout) if the user explicitly passes a target dir containing stubs (**MAJOR-2A**).
- Remote Darwin Mach-O links default to `rustc --print deployment-target --target <triple>` (`11.0` on `aarch64-apple-darwin`) while preserving explicit per-invocation `MACOSX_DEPLOYMENT_TARGET` overrides (**MAJOR-3**).
- Build-script capability probes (`anyhow`, `thiserror`, `proc-macro2`, `autocfg` with `--out-dir` inside `$OUT_DIR`) run locally as fast probes (~10ms), eliminating WAN roundtrips, `jobs_failed` inflation, and empty-category `COMPILE_ERROR` probe spans (**M2-A**).
- macOS `*.rcgu.o` split-debuginfo outputs from remote `lib`/`rlib` builds are omitted from CAS download and materialized as 108-byte `MRSTUB01` stubs (wire tag `StubArtifactKind::Other`), skipped by `closure_complete == false` local fallback scans, cleaned up with their parent `.rlib`/`.rmeta`/`.dylib` on stale CAS eviction, and cleanly hydrated by `shardc hydrate` (**T-A**).
- `libshardc` no longer embeds contiguous `b"/__shardc__/out"` in `.rodata` (`src/path_leak.rs` builds canonical needles dynamically), `rustdoc_wrap.rs` passes portable `--remap-path-prefix` flags on `rustc >= 1.98` (**M1-A**), and any crate that genuinely embeds `env!("OUT_DIR")` in `.rodata` retries remotely with a real read-only `OUT_DIR` bind-mount (`supports_out_dir_mount`) and caches `"OUT_DIR"` in `learned_env`, falling back cleanly only when `real_manifest_dir_mount` and `real_out_dir_mount` are both required and overlap (**M1-B**).

**What is out of scope:**
- Changing `-C split-debuginfo=off` behavior on macOS (kept local by user decision).
- Skipping worker-side upload of `*.rcgu.o` blobs to Coordinator CAS (kept uploaded so explicit `shardc hydrate` can materialize them verbatim; can be reconsidered in a future storage-optimization task).
- Changing `offload_category = ""` for genuine user `CompileError` spans (explicitly tested contract in `wrap.rs` and `wrap_common.rs`).
- Recording empty-span `cargo doc --no-deps` invocations in `builds.db` (by design, builds with zero crate spans are not persisted).
- Updating `docs/RUNBOOK_MACOS_TRICKY_TESTS.md` (untracked QA runbook in main checkout).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| MAJOR-1 | Merge `LocalInvocationKind::ClippyDriver` into `LocalInvocationKind::Rustc`'s `is_linking` arm in `parse_local_invocation_inputs`. |
| MAJOR-2A | Isolate `cargo fix` / `cargo clippy --fix` from `target/bwob` with `SHARDC_BWOB=0` when no explicit target dir is passed; silently pre-hydrate an explicit target dir if it already exists. |
| MAJOR-3 | Derive default `min_macos_version` from `rustc --print deployment-target --target <triple>` (stripping `MACOSX_DEPLOYMENT_TARGET` from probe env, validating via `validate_darwin_dotted_version`, falling back to `"11.0"` for `aarch64-apple-darwin`) instead of `sw_vers -productVersion`. |
| M1-A + M1-B | Add `--remap-path-prefix` to `rustdoc_wrap.rs` (`rustc >= 1.98`), eliminate contiguous `b"/__shardc__/out"` needle literal in `src/path_leak.rs`, and add real `OUT_DIR` bind-mount retry + `supports_out_dir_mount` capability + `learned_env("OUT_DIR")` with ancestor/descendant overlap rejection against `real_manifest_dir_mount`. |
| T-A | Extend `is_stub_eligible_output` to `*.rcgu.o` (reusing `StubArtifactKind::Other` wire tag `0` for `MRSTUB01` compatibility), skip `.rcgu.o` in `scan_dirs_for_stubs_non_recursive`, and remove sibling `.rcgu.o` stubs in `cleanup_stale_stubs`. |
| M2-A | Detect build-script capability probes (`--out-dir` equal to or inside `$OUT_DIR`) in `is_fast_probe_with_env` so they bypass remote execution, telemetry, and `jobs_failed` accounting. |

## Versions

No new crates or external dependencies are added by this plan.

## Phase Dependency Graph & File Ownership

```text
Wave 1 (parallel):
  Phase 1 (MAJOR-1, MAJOR-2A, MAJOR-3)       Phase 2 (M2-A)
  ├── src/client/hydrate.rs                  └── src/client/wrap.rs
  ├── src/client/cargo_cmd.rs
  └── src/client/sysroot.rs

Wave 2 (parallel, after Wave 1 merges):
  Phase 3 (T-A + QA E2E)                     Phase 4a (M1-B proto/coord/worker + path_leak needles)
  ├── src/stub.rs                            ├── proto/shardc.proto
  ├── src/client/hydrate.rs                  ├── src/path_leak.rs
  └── tests/m14_qa_fixes_e2e.rs              ├── src/action_key.rs
                                             ├── src/coordinator/validate.rs
                                             ├── src/coordinator/state.rs
                                             ├── src/coordinator/service.rs (test literals)
                                             ├── src/worker/bwrap.rs
                                             ├── src/worker/executor.rs
                                             ├── src/worker/runner.rs
                                             ├── src/client/daemon.rs (ClusterCapabilities + literals)
                                             ├── src/client/{cargo_cmd,onboard,shadow,wrap}.rs (test literals only)
                                             └── tests/{cpu_budget_and_cgroup,m11_prewarm_and_cross_glibc,
                                                 m13b1_sysroot_abstraction,m13d_macos_polish_and_dsym,
                                                 m14a_remote_clippy,m14b2_rustdoc_backend,
                                                 m14c_macos_rustdoc_doctor_telemetry,
                                                 m9b1_worker_sandbox_and_validation,
                                                 phase_b1_tenant_protocol_and_affinity}_e2e.rs (literals only)

Wave 3 (after Wave 2 merges):
  Phase 4b (M1-A + M1-B client & E2E)
  ├── src/client/env.rs
  ├── src/client/remote_exec.rs
  ├── src/client/wrap.rs
  ├── src/client/rustdoc_wrap.rs
  ├── tests/path_leak_and_ws_layout_e2e.rs
  └── tests/remote_manifest_dir_mount_e2e.rs
```

**Disjointness verification:**
- Wave 1: Phase 1 (`hydrate.rs`, `cargo_cmd.rs`, `sysroot.rs`) and Phase 2 (`wrap.rs`) share zero files.
- Wave 2: Phase 3 (`stub.rs`, `hydrate.rs`, `tests/m14_qa_fixes_e2e.rs`) and Phase 4a (all other files above) share zero files. Phase 3 must NOT construct exhaustive `WorkerRegister` / `WorkerSummary` literals without `..Default::default()` so Wave 2 merges cleanly without compilation conflicts.
- Wave 3: Phase 4b builds on Phase 4a's compiled `supports_out_dir_mount` / `has_out_dir_mount_worker` / `mount_paths_overlap` / `is_canonical_out_dir` contracts and Phase 2's `wrap.rs`.

---

## Phase 1: Fix Clippy Linking Hydration, `cargo fix` BwoB Isolation, and Default macOS Deployment Target (MAJOR-1, MAJOR-2A, MAJOR-3)

**Goal:** Fix local `clippy-driver` linking hydration (`MAJOR-1`), isolate `cargo fix` / `cargo clippy --fix` from `target/bwob` with silent explicit-dir pre-hydration (`MAJOR-2A`), and derive Darwin default `min_macos_version` from `rustc --print deployment-target` (`MAJOR-3`).

**Edit:**
- `src/client/hydrate.rs`
- `src/client/cargo_cmd.rs`
- `src/client/sysroot.rs`

### Contracts

In `src/client/hydrate.rs`:
```rust
/// Hydrates all `MRSTUB01` stubs under `target_dir` without writing status lines to stdout
/// (eviction errors still go to stderr). Returns `Ok(0)` if `target_dir` does not exist or
/// hydration succeeds, `Ok(1)` if any stub was evicted from CAS.
pub async fn run_hydrate_quiet(config: &Config, target_dir: &Path) -> anyhow::Result<i32>
```

In `src/client/cargo_cmd.rs`:
```rust
fn is_cargo_fix_or_clippy_fix_invocation(cargo_args: &[String]) -> bool
```
Returns `true` when `parsed.subcommand == Some("fix")`, OR when `parsed.subcommand == Some("clippy")` and `--fix` appears in `cargo_args[parsed.inject_idx + 1..]` before `"--"`.

In `src/client/sysroot.rs` (inside `pub mod darwin`, matching `parse_sdk_settings_version` at line 2141 so it compiles without `dead_code` warnings on Linux):
```rust
pub fn parse_rustc_deployment_target_output(stdout: &str) -> Option<String>
pub fn default_min_macos_version_for_target(_target_triple: &str) -> &'static str {
    "11.0"
}
```
- `parse_rustc_deployment_target_output` scans lines of `rustc --print deployment-target` output for a line matching `MACOSX_DEPLOYMENT_TARGET=<ver>` (trimming whitespace around line and `<ver>`), validates `<ver>` via `super::validate_darwin_dotted_version("min_macos_version", ver, super::MIN_DARWIN_DEPLOYMENT_MAJOR).is_ok()`, and returns `Some(ver.to_string())`.
- `default_min_macos_version_for_target` returns `"11.0"` (matching `MIN_DARWIN_DEPLOYMENT_MAJOR = 11` for Darwin virtual sysroot support; keep the leading underscore `_target_triple` and single `"11.0"` body so `clippy --all-targets -- -D warnings` triggers neither `unused_variables` nor `clippy::if_same_then_else`).

### Steps

1. **`src/client/hydrate.rs` — MAJOR-1 (`ClippyDriver` `is_linking`):**
   - In `parse_local_invocation_inputs` (lines 994–1012), merge `LocalInvocationKind::ClippyDriver` into the `LocalInvocationKind::Rustc` arm:
     ```rust
     let is_linking = match kind {
         LocalInvocationKind::Rustdoc => has_test_flag,
         LocalInvocationKind::Rustc | LocalInvocationKind::ClippyDriver => {
             if !emit_kinds.is_empty() && !emit_kinds.iter().any(|e| e == "link") {
                 false
             } else {
                 has_test_flag
                     || crate_types.is_empty()
                     || crate_types.iter().any(|ct| {
                         matches!(
                             ct.as_str(),
                             "bin" | "dylib" | "cdylib" | "proc-macro" | "staticlib"
                         )
                     })
                     || (prefer_dynamic && crate_types.iter().any(|ct| ct == "lib"))
             }
         }
     };
     ```
   - Update existing unit test `parse_local_invocation_inputs_handles_rustc_clippy_rustdoc_and_rsp` (around line 3777): the existing `ClippyDriver` sub-case passes `["rustc", "--crate-type", "bin", ...]` with no `--emit` (which IS linking, e.g. `build_script_build` under `cargo clippy`). Split/update it to assert:
     - `ClippyDriver` with `--emit=dep-info,metadata --crate-type bin` → `is_linking == false`
     - `ClippyDriver` with `--crate-type bin` (no `--emit`) or `--emit=dep-info,link --crate-type bin` → `is_linking == true`
     - `ClippyDriver` with `--crate-type lib` (no `--emit`) → `is_linking == false`

2. **`src/client/hydrate.rs` — Quiet hydration helper for MAJOR-2A:**
   - Keep the existing signature and prefix of `pub async fn run_hydrate(config: &Config, path: Option<&Path>, why: bool, json: bool, cwd: &Path) -> anyhow::Result<i32>` (lines 3513–3551): `resolve_hydrate_target_root`, `if why { ... }`, and `if !target_root.exists() { ... }` (preserving `explicit` behavior) stay in `run_hydrate`.
   - Extract lines 3553–3640 into a private helper `async fn run_hydrate_inner(config: &Config, target_root: PathBuf, quiet: bool) -> anyhow::Result<i32>`:
     - Suppress the three `println!` calls (lines 3607, 3622, 3627) when `quiet == true` (never write to stdout, so `cargo clippy --fix --message-format=json` is never corrupted).
     - Keep `eprintln!` eviction diagnostics and `Ok(1)` return on `MissingStubs` in both quiet and non-quiet modes.
   - `run_hydrate` calls `run_hydrate_inner(config, target_root, false).await`.
   - Add `pub async fn run_hydrate_quiet(config: &Config, target_dir: &Path) -> anyhow::Result<i32>`: if `!target_dir.exists()`, return `Ok(0)` immediately without printing anything; otherwise call `run_hydrate_inner(config, target_dir.to_path_buf(), true).await`.

3. **`src/client/cargo_cmd.rs` — MAJOR-2A (`cargo fix` / `cargo clippy --fix`):**
   - Replace `is_cargo_clippy_fix_invocation` with `is_cargo_fix_or_clippy_fix_invocation` (also matching `parsed.subcommand == Some("fix")`).
   - Extract a pure helper `resolve_explicit_cargo_target_dir_with_env(cargo_args: &[String], cwd: &Path, env_target_dir: Option<&std::ffi::OsStr>, env_build_target_dir: Option<&std::ffi::OsStr>) -> Option<PathBuf>` and wrapper `resolve_explicit_cargo_target_dir(cargo_args: &[String], cwd: &Path) -> Option<PathBuf>` that checks the four explicit target-dir sources in the exact existing precedence order (lines 1098–1114), wrapping every returned path in `lexical_normalize(&cwd.join(...))`:
     1. `extract_cargo_target_dir(cargo_args)`
     2. `extract_cargo_config_string(cargo_args, cargo_args.len(), "build", "target-dir")`
     3. `env_target_dir.filter(|s| !s.is_empty())` (`CARGO_TARGET_DIR`)
     4. `env_build_target_dir.filter(|s| !s.is_empty())` (`CARGO_BUILD_TARGET_DIR`)
   - In `run_cargo`:
     - Compute `let is_fix_mode = is_cargo_fix_or_clippy_fix_invocation(cargo_args);`
     - If `is_fix_mode`:
       - Set `cmd.env("SHARDC_REMOTE_CLIPPY", "0");`
       - Disable BwoB for this invocation: `let bwob_enabled = config.resolved_bwob(true) && !is_fix_mode;` (so `SHARDC_BWOB=0` and Cargo does NOT redirect `CARGO_TARGET_DIR` to `target/bwob`, keeping existing `target/bwob` stubs untouched and preventing Cargo's internal fix proxy from reading newly-emitted stubs in plain `target/`).
       - If `config.resolved_bwob(true)` (BwoB is configured) AND `!is_non_project_cargo_invocation(cargo_args)` AND `let Some(explicit_td) = resolve_explicit_cargo_target_dir(cargo_args, cwd)` AND `explicit_td.exists()`:
         - Call `let code = crate::client::hydrate::run_hydrate_quiet(config, &explicit_td).await?;`
         - If `code != 0`, return `Ok(code)` immediately (clean eviction error on stderr, no `E0786`).
     - When `!is_fix_mode`, keep the exact existing `bwob_enabled` target-dir resolution (reusing `resolve_explicit_cargo_target_dir` so logic is not duplicated).
   - Update any existing `cargo_cmd.rs` unit tests referencing `is_cargo_clippy_fix_invocation`.

4. **`src/client/sysroot.rs` — MAJOR-3 (default `min_macos_version`):**
   - Implement `pub fn parse_rustc_deployment_target_output(stdout: &str) -> Option<String>` and `pub fn default_min_macos_version_for_target(_target_triple: &str) -> &'static str` inside `pub mod darwin` (unconditional `cfg`, matching `parse_sdk_settings_version` at line 2141 so unit tests run on Linux and there is zero `dead_code` warning on Linux).
   - Inside `pub mod darwin`, add a `#[cfg(target_os = "macos")]` helper `fn probe_rustc_default_deployment_target(target_triple: &str) -> Option<String>`:
     - Resolve `rustc` binary from `std::env::var_os("RUSTC").filter(|v| !v.is_empty())` else `std::ffi::OsString::from("rustc")` (qualify `std::ffi::OsString` inline — do NOT add an unconditional `use std::ffi::OsString;` at the top of `pub mod darwin`, which would fail Linux `clippy -D warnings` with `unused_imports`).
     - Run `Command::new(&rustc_bin).args(["--print", "deployment-target", "--target", target_triple]).stdin(Stdio::null()).env("LC_ALL", "C").env("LANG", "C").env_remove("SHARDC_AUTH_TOKEN").env_remove("MACOSX_DEPLOYMENT_TARGET").output()` (matching `run_probe_stdout` env hygiene at lines 3738–3745).
     - Require `output.status.success()`, convert stdout via `std::str::from_utf8(&output.stdout).ok()?`, and return `parse_rustc_deployment_target_output(stdout)`.
   - In `pub mod darwin`'s `build_macos_host_base_sysroot_with_data` (lines 3781–3789), replace the `sw_vers -productVersion` block with:
     ```rust
     let min_macos_version = probe_rustc_default_deployment_target(target_triple)
         .unwrap_or_else(|| default_min_macos_version_for_target(target_triple).to_string());
     ```
   - Verify per-invocation `MACOSX_DEPLOYMENT_TARGET` override flow in `build_darwin_metadata_override` is untouched (it already overrides `min_macos_version` when the user explicitly sets `MACOSX_DEPLOYMENT_TARGET`).

### Tests

1. `src/client/hydrate.rs`:
   - `parse_local_invocation_inputs_handles_rustc_clippy_rustdoc_and_rsp` (updated: `ClippyDriver` `--emit=dep-info,metadata` → `false`, `ClippyDriver` `--crate-type bin` → `true`, `ClippyDriver` `--crate-type bin --emit=dep-info,link` → `true`, `ClippyDriver` `--crate-type lib` → `false`).
   - `run_hydrate_quiet_returns_zero_for_missing_dir_and_empty_dir` (construct `Config` with top-level `data_dir: Some(tmp.path().join("data"))` and `client.daemon_socket = Some(tmp.path().join("missing.sock"))` so `connect_running_daemon` never touches a host daemon socket).
2. `src/client/cargo_cmd.rs`:
   - `is_cargo_fix_or_clippy_fix_invocation_matches_fix_and_clippy_fix_and_ignores_after_double_dash` (covers `["fix"]`, `["fix", "--allow-dirty"]`, `["+nightly", "fix"]`, `["clippy", "--fix"]`, `["clippy", "--", "--fix"]` → `false`, `["clippy", "--all-targets"]` → `false`, `["build"]` → `false`).
   - `resolve_explicit_cargo_target_dir_precedence` (covers `--target-dir` > `--config build.target-dir=...` > `CARGO_TARGET_DIR` > `CARGO_BUILD_TARGET_DIR` > `None`, verifying `lexical_normalize(&cwd.join(...))`).
3. `src/client/sysroot.rs`:
   - `parse_rustc_deployment_target_output_parses_valid_and_rejects_malformed` (covers `"MACOSX_DEPLOYMENT_TARGET=11.0\n"`, `"MACOSX_DEPLOYMENT_TARGET=13.5\n"`, `"MACOSX_DEPLOYMENT_TARGET=14.2.1\n"`, leading/trailing whitespace, unrelated lines, empty, malformed `"MACOSX_DEPLOYMENT_TARGET=abc"`, `"MACOSX_DEPLOYMENT_TARGET=11..0"`, `"MACOSX_DEPLOYMENT_TARGET=.11"`, `"MACOSX_DEPLOYMENT_TARGET=011.0"`, `"MACOSX_DEPLOYMENT_TARGET=10.12"` rejected by `MIN_DARWIN_DEPLOYMENT_MAJOR = 11`, `"MACOSX_DEPLOYMENT_TARGET=11.0.0.1"`).
   - `default_min_macos_version_for_target_returns_11_0_for_arm64_darwin`.

### Done When

- On `big-server-vm` (via rsync + flock):
  - `cargo test --lib client::hydrate::tests::parse_local_invocation_inputs`
  - `cargo test --lib client::hydrate::tests::run_hydrate_quiet`
  - `cargo test --lib client::cargo_cmd::tests`
  - `cargo test --lib client::sysroot::tests`
  - `cargo clippy --all-targets -- -D warnings`

**Commit:** `fix(client): hydrate clippy links, isolate cargo fix from bwob, and use rustc default macOS minos`

---

## Phase 2: Fast-Path Build-Script Capability Probes (M2-A)

**Goal:** Detect `build.rs` compiler capability probes (`--out-dir` equal to or inside `$OUT_DIR`, e.g., `anyhow`, `thiserror`, `proc-macro2`, `autocfg`) in `is_fast_probe_with_env` so they execute locally without remote dispatch, telemetry spans, or `jobs_failed` inflation.

**Edit:**
- `src/client/wrap.rs`

### Contracts

In `src/client/wrap.rs`:
```rust
/// Returns `true` when `args` specifies `--out-dir` equal to or nested under
/// `client_env["OUT_DIR"]` (a `build.rs` compiler capability probe such as
/// `anyhow`/`thiserror`/`proc-macro2` probing `#![feature(...)]` into `$OUT_DIR/probe`,
/// or `autocfg` probing into `$OUT_DIR`). Normal Cargo crate builds pass
/// `--out-dir <target>/<profile>/deps`, which is disjoint from `$OUT_DIR`.
pub fn is_build_script_probe(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool

/// Returns `true` when `args` + `client_env` represent a fast compiler probe
/// (version/help/print/stdin OR build-script capability probe) that should bypass
/// the local daemon, jobserver permit, remote coordinator, and build telemetry.
pub fn is_fast_probe_with_env(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    is_fast_probe(args) || is_build_script_probe(args, cwd, client_env)
}
```

### Steps

1. **Implement `is_build_script_probe` in `src/client/wrap.rs`:**
   - Look up `env_out_dir = client_env.get("OUT_DIR").filter(|s| !s.is_empty())`; if `None`, return `false`.
   - Normalize `env_out_norm = lexical_normalize(&cwd.join(env_out_dir))`.
   - Scan `args` up to `"--"`, tracking the **last** `--out-dir <val>` or `--out-dir=<val>` value (matching rustc's last-flag-wins semantics):
     - Check `arg == "--out-dir"` and `arg.strip_prefix("--out-dir=")` **before** checking `is_known_two_arg_flag(arg)` (because `is_known_two_arg_flag` at line 104 contains `"--out-dir"`).
     - For any other flag matching `is_known_two_arg_flag(arg)`, skip `i += 2` so `--cfg --out-dir` cannot false-match.
   - If no `--out-dir` value is found or it is empty, return `false`.
   - Normalize `arg_out_norm = lexical_normalize(&cwd.join(arg_out_dir))`.
   - Return `arg_out_norm.starts_with(&env_out_norm)`.
   - Keep `pub fn is_fast_probe(args: &[String]) -> bool` unchanged (backwards-compatible public signature and existing unit test).

2. **Wire all `is_fast_probe` and `start_trace_session` call sites in `src/client/wrap.rs`:**
   - Update `start_trace_session` (line 181) to accept `cwd: &Path, client_env: &HashMap<String, String>` and pass `is_fast_probe_with_env(args, cwd, client_env)` to `start_trace_session_for_invocation`.
   - Update all 3 call sites of `start_trace_session`: lines `247` and `941` (passing `cwd` and `client_env`), and unit test line `12141` (passing `tmp.path()` and `&HashMap::new()`).
   - Update all 5 remaining `is_fast_probe(args)` call sites: lines `310` (passing `&client_env` since `client_env` is owned at `L306`), `963`, `996`, `4784`, and `4932` (passing `client_env`, which is already `&HashMap<String, String>`) to call `is_fast_probe_with_env(...)`.

### Tests

1. `src/client/wrap.rs`:
   - `is_build_script_probe_detects_out_dir_and_subpath_probes`:
     - `OUT_DIR=/ws/target/debug/build/anyhow-abc/out`, `--out-dir /ws/target/debug/build/anyhow-abc/out/probe` → `true`
     - `OUT_DIR=/ws/target/debug/build/autocfg-abc/out`, `--out-dir=/ws/target/debug/build/autocfg-abc/out` → `true`
     - relative `--out-dir` / unnormalized `..` path resolving inside `OUT_DIR` → `true`
     - normal Cargo compile: `OUT_DIR=/ws/target/debug/build/foo-abc/out`, `--out-dir /ws/target/debug/deps` → `false`
     - sibling prefix trap: `OUT_DIR=/ws/target/debug/build/foo/out`, `--out-dir /ws/target/debug/build/foo/out2` → `false` (`Path::starts_with` is component-aware)
     - missing or empty `OUT_DIR` → `false`
     - `--out-dir` appearing only after `"--"` → `false`
     - `--cfg --out-dir` value skipped without false-matching → `false`
     - last `--out-dir` wins: `--out-dir $OUT_DIR/probe --out-dir /ws/target/debug/deps` → `false`
   - `is_fast_probe_with_env_combines_cli_and_build_script_probes`

### Done When

- On `big-server-vm` (via rsync + flock):
  - `cargo test --lib client::wrap::tests::wrap_is_fast_probe`
  - `cargo test --lib client::wrap::tests::is_build_script_probe`
  - `cargo test --lib client::wrap::tests::is_fast_probe_with_env`
  - `cargo clippy --all-targets -- -D warnings`

**Commit:** `fix(client): fast-path build.rs capability probes locally to stop probe telemetry noise`

---

## Phase 3: BwoB Stubbing for macOS `*.rcgu.o` Split-Debuginfo Files (T-A) & QA Regression E2E

**Goal:** Omit macOS `*.rcgu.o` split-debuginfo files from remote BwoB downloads, materialize them as 108-byte `MRSTUB01` stubs, skip them during `closure_complete == false` local fallback scans, clean up sibling `.rcgu.o` stubs on stale `.rlib`/`.rmeta`/`.dylib` eviction, and add an E2E regression suite.

**Depends on:** Phase 1 and Phase 2 (edits `src/client/hydrate.rs` from Phase 1; E2E Test 2 verifies MAJOR-1, MAJOR-2A from Phase 1 and M2-A from Phase 2). Can run in parallel with Phase 4a.

**Edit:**
- `src/stub.rs`
- `src/client/hydrate.rs`
- `tests/m14_qa_fixes_e2e.rs` (new)

### Contracts

In `src/stub.rs`:
```rust
/// Returns `true` when `rel_path`'s file name ends with `.rcgu.o` (split-debuginfo
/// CGU object emitted alongside `.rlib` on Darwin `-C split-debuginfo=unpacked`).
/// Generic `.o` files (e.g. `foo.o`) and bare `.rcgu.o` return `false`.
pub fn is_rcgu_object_output(rel_path: &str) -> bool {
    Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.len() > ".rcgu.o".len() && name.ends_with(".rcgu.o"))
}

/// Returns `true` when `rel_path` has a stub-eligible intermediate extension
/// (`.rlib`, `.rmeta`, `.so`, `.dylib`) or is a `*.rcgu.o` split-debuginfo CGU object.
/// Never returns `true` for `.d` dep-info files, `.a` staticlibs, generic `.o` files,
/// or extensionless binaries.
pub fn is_stub_eligible_output(rel_path: &str) -> bool {
    matches!(
        Path::new(rel_path).extension().and_then(|e| e.to_str()),
        Some("rlib" | "rmeta" | "so" | "dylib")
    ) || is_rcgu_object_output(rel_path)
}
```
- **Wire compatibility:** `StubArtifactKind::from_path` continues returning `StubArtifactKind::Other` (tag `0`) for `*.rcgu.o`. Existing `MRSTUB01` decoders accept tag `0` unchanged.
- **No call-site edits needed for omission/materialization:** All 8 existing call sites of `is_stub_eligible_output` (`remote_exec.rs:509,862`, `daemon.rs:7647,9145,10105`, `coordinator/service.rs:594,7036`, `coordinator/state.rs:2274`) automatically omit `*.rcgu.o` from inline payloads, direct-fetch hints, and CAS downloads and write 108-byte `MRSTUB01` stubs when `emit_stubs == true` (and continue downloading real `.rcgu.o` when `omit_output_blobs == false`, including M5b sharding and `bwob_hydrate_crates`).

### Steps

1. **`src/stub.rs`:**
   - Add `pub fn is_rcgu_object_output(rel_path: &str) -> bool` and extend `is_stub_eligible_output` per the contract above.
   - Update unit test `is_stub_eligible_output_classifies_extensions` to keep asserting `!is_stub_eligible_output("deps/foo.o")` AND assert `is_stub_eligible_output("deps/foo-0123456789abcdef.cgu0.rcgu.o")`, `!is_stub_eligible_output(".rcgu.o")`, `!is_stub_eligible_output("deps/.rcgu.o")`.

2. **`src/client/hydrate.rs` — Skip `.rcgu.o` in non-recursive local-fallback scan:**
   - In `scan_dirs_for_stubs_non_recursive` (lines 1100–1126): before calling `read_stub_file(&path)`, skip any path where `path.file_name().and_then(|n| n.to_str()).is_some_and(crate::stub::is_rcgu_object_output)`.
   - Leave `discover_stubs_recursively` (lines 3471–3501, used by explicit `shardc hydrate`) discovering `*.rcgu.o` stubs so `shardc hydrate` materializes every stub and leaves zero `MRSTUB01` files in `target/`.

3. **`src/client/hydrate.rs` — Remove orphaned sibling `*.rcgu.o` stubs in `cleanup_stale_stubs`:**
   - In `cleanup_stale_stubs` (lines 3102–3174): after collecting each missing stub and its paired `.rlib`/`.rmeta` sibling into `to_delete`, collect unique `(parent_dir, prefix)` pairs from every entry in `to_delete` whose extension is `Some("rlib" | "rmeta" | "dylib")` and whose file stem starts with `"lib"` with a non-empty remainder `stem_no_lib` (e.g. `libfoo-0123456789abcdef.rlib` → prefix `format!("{stem_no_lib}.")`).
   - For each unique `(parent_dir, prefix)` pair:
     - Normalize empty `parent_dir` (`parent_dir.as_os_str().is_empty()`) to `Path::new(".")` before calling `std::fs::read_dir` (matching `normalized_parent` in `src/stub.rs:78–82`, since `Path::new("libfoo-abc.rlib").parent()` returns `Some("")` which fails `read_dir` with `ENOENT`).
     - Read the normalized directory non-recursively.
     - For each entry whose filename starts with `&prefix` AND satisfies `crate::stub::is_rcgu_object_output(name)` AND `read_stub_file(&entry_path)` returns `Ok(Some(_))`, push `entry_path` to `to_delete`.
   - Deduplicate/sort and delete as before (`to_delete.sort(); to_delete.dedup();`).

4. **`tests/m14_qa_fixes_e2e.rs` (new E2E test file, using ONLY `pub` APIs and `..Default::default()` on any prost struct literals — NEVER exhaustive `WorkerRegister`/`WorkerSummary` literals so Wave 2 merges cleanly with Phase 4a):**
   - Use `tests/m6b1_bwob_e2e.rs`'s real in-process `Coordinator` + `run_worker_with_shutdown` (`SANDBOX_MODE_NONE`) harness (portable on Linux without requiring Linux-only `bwrap` gating).
   - **Test 1 (`rcgu_o_bwob_stubbing_skip_fallback_eviction_and_hydrate_e2e`):**
     1. Start in-process Coordinator + Daemon (`DaemonClient`) using a test `Config` with top-level `data_dir: Some(tmp.path().join("data"))`, `client.daemon_socket = Some(socket_path.clone())`, and `client.coordinator_url = coord.coord_url.clone()` (so `run_hydrate` never connects to an unrelated host daemon).
     2. Build a valid `ExecuteRequest` (`protocol_version: PROTOCOL_VERSION`, `rustc_release: "1.99.1".into()`, `rustc_commit_hash: "0".repeat(40)`, `rustc_commit_date: "2026-01-01".into()`, `host_triple: "x86_64-unknown-linux-gnu".into()`, `target_triple: "aarch64-apple-darwin".into()`, `normalized_args: vec!["--crate-type".into(), "rlib".into(), "/__shardc__/src/lib.rs".into()]`, `omit_output_blobs: true`, `..Default::default()`) and compute `action_key = shardc::action_key::compute_action_key(&req)`.
     3. Seed `coord_state.cas.put_bytes` with four **distinct** payloads (each `<= 32 KiB` so Coordinator inline omission is also exercised, and distinct so `DaemonClient`'s digest-deduped `bwob_bytes_avoided` sums all 3 stub-eligible sizes): `libfoo-abc.rlib`, `libfoo-abc.rmeta`, `foo-abc.cgu0.rcgu.o`, and `foo-abc.d`. Insert a matching `ActionResult` (`exit_code: 0`, `outputs` containing all four `OutputFile` entries with their digests & byte lengths, `..Default::default()`) into `coord_state.action_cache.put(&action_key, &result)`.
     4. Call `DaemonClient::execute_remote` with `req` and verify:
        - `output_blobs` contains ONLY the `.d` blob digest (`.rlib`, `.rmeta`, and `foo-abc.cgu0.rcgu.o` are ALL omitted!).
        - `stats.bwob_bytes_avoided == rlib_bytes.len() as u64 + rmeta_bytes.len() as u64 + rcgu_bytes.len() as u64`.
     5. Write `libfoo-abc.rlib`, `libfoo-abc.rmeta`, and `foo-abc.cgu0.rcgu.o` stubs into a temp `target/bwob/debug/deps/` using `shardc::stub::write_stub_atomic` (`StubArtifactKind::from_path`).
     6. Run `shardc::client::hydrate::plan_local_hydration` with `has_untracked_externs: true` (forcing `closure_complete == false`) and `search_dirs = [deps_dir]`: assert the returned `HydrationPlan.targets` contains `.rlib` and `.rmeta` and does **NOT** contain `foo-abc.cgu0.rcgu.o`.
     7. Run `shardc::client::hydrate::run_hydrate(&daemon_cfg, Some(&bwob_dir), false, false, tmp.path())` and assert exit code `0` and that all 3 files (including `foo-abc.cgu0.rcgu.o`) are now materialized to their exact real bytes (0 `MRSTUB01` stubs remain).
     8. Re-write the 3 stubs + an unrelated `bar-def.cgu0.rcgu.o` stub, run `shardc::client::hydrate::cleanup_stale_stubs(&[(rlib_digest, rlib_path)], &dag_store)`, and assert `.rlib`, `.rmeta`, and `foo-abc.cgu0.rcgu.o` are all deleted while `bar-def.cgu0.rcgu.o` is preserved.
   - **Test 2 (`clippy_build_script_and_clippy_fix_and_build_probe_e2e`):**
     1. Start in-process Coordinator + `run_worker_with_shutdown` (`SANDBOX_MODE_NONE`).
     2. Create a workspace with:
        - Two **non-workspace** path crates (outside `[workspace].members`, e.g. under `external/leaf_bdep` and `external/mid_bdep` where `mid_bdep` depends on `leaf_bdep`, so Cargo compiles both via plain `rustc` into remote BwoB `.rlib` stubs even under `cargo clippy`!).
        - Workspace member `unused_lib` (a library not linked by `app`, so its `.rlib` remains a `MRSTUB01` stub in `target/bwob/debug/deps/` after building the workspace).
        - Workspace member `app` (binary) with `[build-dependencies] mid_bdep = { path = "../external/mid_bdep" }`, whose `build.rs` calls a function in `mid_bdep` (which calls `leaf_bdep`) AND runs a failing `#![feature(nonexistent_probe_feature)]` probe via `RUSTC_WRAPPER` + `RUSTC` when `RUSTC_WRAPPER` is set and non-empty, targeting `--out-dir $OUT_DIR/probe`, ignoring exit status (matching `anyhow`/`thiserror`).
     3. **MAJOR-1 (fresh `target/bwob`):** Check `clippy-driver` availability using `cargo clippy --version` with the same `RUSTUP_TOOLCHAIN` env used by the test harness; if available, run `shardc cargo clippy --bin app` on the fresh `target/bwob` BEFORE any `cargo build` → assert exit 0 (`leaf_bdep` and `mid_bdep` compile remotely as `.rlib` stubs, and `clippy-driver` linking `build_script_build` hydrates transitive `libleaf_bdep-*.rlib` cleanly!).
     4. **M2-A:** Have `app/build.rs` emit `println!("cargo:rerun-if-env-changed=PROBE_TEST_NONCE");` and set `PROBE_TEST_NONCE=1` when running `shardc cargo build --workspace` with `SHARDC_TRACE_FILE` set (so `build.rs` always runs in Step 4 even after Step 3) → assert exit 0, assert `unused_lib`'s `.rlib` in `target/bwob/debug/deps/` is a `MRSTUB01` stub, assert `coord_state.usage.snapshot_all_totals().values().map(|c| c.jobs_failed).sum::<u64>() == 0`, and assert the trace contains no remote/compile-error failure event for the probe.
     5. **MAJOR-2A:** Run `shardc cargo clippy --fix --allow-no-vcs --allow-dirty --allow-staged --bin app` (when `clippy-driver` is available, or `shardc cargo fix --allow-no-vcs --allow-dirty --allow-staged --bin app` unconditionally!) → assert exit 0 (no `E0786` corrupt metadata error!) AND assert `unused_lib`'s `.rlib` in `target/bwob/debug/deps/` is STILL a valid `MRSTUB01` stub (untouched!). Also run with `--target-dir <bwob_dir> --workspace` and assert exit 0 AND that `unused_lib`'s `.rlib` is now hydrated (confirming `run_hydrate_quiet` ran without `E0786`!).

### Tests

1. `src/stub.rs`:
   - `is_stub_eligible_output_classifies_extensions` (updated with `.rcgu.o` cases).
   - `is_rcgu_object_output_rejects_generic_o_and_bare_suffix`.
2. `src/client/hydrate.rs`:
   - `scan_dirs_for_stubs_non_recursive_skips_rcgu_o_stubs` (writes a `.rlib` stub, `.rmeta` stub, and `foo-abc.cgu0.rcgu.o` stub into `deps/`; verifies `scan_dirs_for_stubs_non_recursive` returns only `.rlib` and `.rmeta`, never `.rcgu.o`).
   - `cleanup_stale_stubs_removes_sibling_rcgu_o_stubs_but_preserves_other_crates` (writes stale `libfoo-abc.rlib` stub, `libfoo-abc.rmeta` stub, `foo-abc.cgu0.rcgu.o` stub, `foo-abc.cgu1.rcgu.o` stub, a real non-stub `foo-abc.cgu2.rcgu.o`, and an unrelated `bar-def.cgu0.rcgu.o` stub; verifies `cleanup_stale_stubs` deletes `.rlib`, `.rmeta`, and the two `foo-abc.*.rcgu.o` stubs, while preserving the real file and `bar-def.*.rcgu.o`).
3. `tests/m14_qa_fixes_e2e.rs`:
   - `rcgu_o_bwob_stubbing_skip_fallback_eviction_and_hydrate_e2e`
   - `clippy_build_script_and_clippy_fix_and_build_probe_e2e`

### Done When

- On `big-server-vm` (via rsync + flock):
  - `cargo test --lib stub::tests`
  - `cargo test --lib client::hydrate::tests`
  - `cargo test --test m14_qa_fixes_e2e`
  - `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(bwob): stub macOS *.rcgu.o split-debuginfo outputs and add M14 QA E2E tests`

---

## Phase 4a: Path-Leak Needle Hygiene & Backend Real `OUT_DIR` Bind-Mount Support (M1-B Backend)

**Goal:** Prevent `libshardc` from embedding contiguous `b"/__shardc__/out"` in `.rodata`, and add end-to-end protocol, validation, scheduler, worker `bwrap`, and `ClusterCapabilities` support for read-only real `OUT_DIR` bind-mounts (`supports_out_dir_mount`).

**Depends on:** Wave 1 (updates `WorkerSummary` / `ClusterCapabilities` test literals in `cargo_cmd.rs` and `wrap.rs`). Can run in parallel with Phase 3.

**Edit:**
- `proto/shardc.proto`
- `src/path_leak.rs`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs` (test `WorkerSummary`/`WorkerRegister` literals only)
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/client/daemon.rs` (`ClusterCapabilities`, `DaemonResponse::TreeBundleWorker`, `best_eligible_worker_speed`, `UnavailableReason` retry check, test literals)
- `src/client/cargo_cmd.rs` (test `WorkerSummary` literals only)
- `src/client/onboard.rs` (test `WorkerSummary` literals only)
- `src/client/shadow.rs` (test `WorkerSummary` literals only)
- `src/client/wrap.rs` (test `ClusterCapabilities` / `WorkerSummary` literals only)
- `tests/cpu_budget_and_cgroup_e2e.rs` (literal only)
- `tests/m11_prewarm_and_cross_glibc_e2e.rs` (literal only)
- `tests/m13b1_sysroot_abstraction_e2e.rs` (literal only)
- `tests/m13d_macos_polish_and_dsym_e2e.rs` (literal only)
- `tests/m14a_remote_clippy_e2e.rs` (literal only)
- `tests/m14b2_rustdoc_backend_e2e.rs` (literal only)
- `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs` (literal only)
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs` (literal only)
- `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs` (literal only)

### Contracts

1. **`proto/shardc.proto`:**
   - In `message WorkerSummary` (after `string sandbox_mode = 18;`):
     ```protobuf
     bool supports_out_dir_mount = 19;
     ```
   - In `message WorkerRegister` (after `bool supports_darwin_llvm_ar = 19;`):
     ```protobuf
     bool supports_out_dir_mount = 20;
     ```

2. **`src/path_leak.rs`:**
   ```rust
   fn canonical_needle(suffix: &[u8]) -> Vec<u8> {
       let prefix = crate::proto::CANONICAL_PREFIX.as_bytes();
       let mut out = Vec::with_capacity(prefix.len() + suffix.len());
       out.extend_from_slice(prefix);
       out.extend_from_slice(suffix);
       out
   }

   impl PathLeakNeedles {
       pub fn canonical_bwrap() -> Self {
           Self {
               src_needles: vec![canonical_needle(b"/src"), canonical_needle(b"/ws")],
               out_needles: vec![canonical_needle(b"/out")],
           }
       }
   }
   ```
   (Eliminates the ONLY non-test contiguous `b"/__shardc__/out"` literal in `libshardc`'s `.rodata` while returning the exact same needle byte vectors at runtime!)

3. **`src/action_key.rs`:**
   ```rust
   /// Returns `true` when `value` equals `<CANONICAL_PREFIX>/out` without embedding
   /// the contiguous literal in `libshardc`'s `.rodata`.
   pub fn is_canonical_out_dir(value: &str) -> bool {
       value.strip_prefix(crate::proto::CANONICAL_PREFIX) == Some("/out")
   }

   /// Returns the requested real `OUT_DIR` bind-mount path when `normalized_env`
   /// specifies a non-empty `OUT_DIR` other than `<CANONICAL_PREFIX>/out`.
   pub fn requested_out_dir_mount_from_env(env: &[crate::proto::EnvVar]) -> Option<&str> {
       env.iter()
           .find(|e| e.key == "OUT_DIR")
           .map(|e| e.value.as_str())
           .filter(|v| !v.is_empty() && !is_canonical_out_dir(v))
   }

   /// Convenience wrapper over `ExecuteRequest.normalized_env`.
   pub fn requested_out_dir_mount(req: &ExecuteRequest) -> Option<&str> {
       requested_out_dir_mount_from_env(&req.normalized_env)
   }
   ```

4. **`src/coordinator/validate.rs`:**
   ```rust
   /// Returns `true` when `a` and `b` are equal or one is an ancestor directory of the other.
   pub fn mount_paths_overlap(a: &Path, b: &Path) -> bool {
       a.starts_with(b) || b.starts_with(a)
   }
   ```

5. **`src/worker/bwrap.rs`:**
   Add field to `BwrapMountSpec<'a>`:
   ```rust
   pub real_out_dir_mount: Option<&'a str>,
   ```

6. **`src/client/daemon.rs`:**
   - Add `#[serde(default)] has_out_dir_mount_worker: bool` to `DaemonResponse::TreeBundleWorker`.
   - Add `pub has_out_dir_mount_worker: bool` to `ClusterCapabilities` (`from_status` sets `status.workers.iter().any(|w| w.supports_out_dir_mount)`).

### Steps

1. **`proto/shardc.proto`:** Add `supports_out_dir_mount` fields on `WorkerSummary` (`= 19`) and `WorkerRegister` (`= 20`).
2. **`src/path_leak.rs`:** Replace contiguous byte literals in `PathLeakNeedles::canonical_bwrap()` with `canonical_needle(b"/src")`, `canonical_needle(b"/ws")`, and `canonical_needle(b"/out")`.
3. **`src/action_key.rs`:** Add `is_canonical_out_dir`, `requested_out_dir_mount_from_env`, and `requested_out_dir_mount` (do NOT write a contiguous `"/__shardc__/out"` string literal outside `#[cfg(test)]`).
4. **`src/coordinator/validate.rs`:**
   - Add `pub fn mount_paths_overlap(a: &Path, b: &Path) -> bool`.
   - In `validate_normalized_env` (lines 1359–1439):
     - Track `seen_out_dir: bool`, `real_manifest_mount: Option<&str>`, `real_out_mount: Option<&str>`.
     - When `key == "CARGO_MANIFEST_DIR"` calls `validate_real_manifest_dir_mount_path(value)?`, set `real_manifest_mount = Some(value.as_str())`.
     - Add `if key == "OUT_DIR"` check: reject duplicates (`"duplicate OUT_DIR env var"`); when `!value.is_empty() && !crate::action_key::is_canonical_out_dir(value)`, call `validate_real_manifest_dir_mount_path(value)?` and set `real_out_mount = Some(value.as_str())`.
     - After the loop, if `let (Some(m), Some(o)) = (real_manifest_mount, real_out_mount)` and `mount_paths_overlap(Path::new(m), Path::new(o))`, return `Err(format!("real OUT_DIR mount {o:?} overlaps real CARGO_MANIFEST_DIR mount {m:?}"))`.
5. **`src/coordinator/state.rs`:**
   - Import `requested_out_dir_mount` alongside `requested_manifest_dir_mount` (line 16).
   - Mirror every single `supports_manifest_dir_mount` / `requires_manifest_dir_mount` site for `supports_out_dir_mount` / `requires_out_dir_mount`:
     - Field `supports_out_dir_mount: bool` on `WorkerSessionEntry` (lines 614/638).
     - Field `requires_out_dir_mount: bool` on `RustWaiterSpec` (line 893, initialized at line 1809, passed through at line 6386).
     - Registration clamping: `let supports_out_dir_mount = reg.supports_out_dir_mount && is_sandboxed_mode(&sandbox_mode);` (lines 1916, 2024).
     - Scheduling & auto-install eligibility (`requires_out_dir_mount = requested_out_dir_mount(req).is_some()`): update `worker_matches_spec` (line 6126, check `if requires_out_dir_mount && !worker.supports_out_dir_mount { return false; }`) and all its callers (`3517`, `6310`, `6386`) plus lines `1788`, `2585`, `2644`, `3475`, `6292`.
     - `WorkerSummary` construction & tenant grouping key (`type GroupKey` at line 4290 — add one `bool`; lines `4129`, `4324`, `4354`, `4385` — workers differing only by `supports_out_dir_mount` must stay distinct in grouped status!).
6. **`src/worker/bwrap.rs`:**
   - Add `pub real_out_dir_mount: Option<&'a str>` to `BwrapMountSpec<'a>` (and set `real_out_dir_mount: None` in all existing `bwrap.rs` unit-test `BwrapMountSpec` literals).
   - Inside `build_bwrap_rustc_command` (lines 1270–1285):
     - After validating and pushing `--ro-bind <job_dir>/src <manifest_mount>`, push `PathBuf::from(mount_path_str)` into `mounted_ro` (so `real_out_dir_mount` overlap check checks BOTH worker read-only mounts AND `real_manifest_dir_mount`).
     - Then for `if let Some(out_mount_str) = spec.real_out_dir_mount`:
       - Call `validate_real_manifest_dir_mount_path(out_mount_str)` (bail with `"invalid real_out_dir_mount: {e}"`).
       - Check `path_overlaps_any(Path::new(out_mount_str), &mounted_ro)` (bail with `"real out dir mount {} overlaps mount {}"`).
       - Push `--ro-bind`, `spec.job_dir.join("out")`, `out_mount_str`.
       - Push `PathBuf::from(out_mount_str)` into `mounted_ro`.
7. **`src/worker/executor.rs`:**
   - Around line 2478: compute `let real_out_dir_mount = crate::action_key::requested_out_dir_mount_from_env(&ctx.normalized_env);`.
   - In the `!is_linux_ns` guard (line 2488): if `real_out_dir_mount.is_some()`, return `ExecutionOutcome::ExecutionError("real out dir mount requires linux-ns sandbox mode".to_string())`.
   - Pass `real_out_dir_mount` in `BwrapMountSpec` at line 2772.
8. **`src/worker/runner.rs`:**
   - At line 3466 (`WorkerRegister`): set `supports_out_dir_mount: is_sandboxed`.
   - At line 6008: reject `!is_sandboxed && crate::action_key::requested_out_dir_mount(&req).is_some()` with a clear error mirroring `requested_manifest_dir_mount`.
9. **`src/client/daemon.rs`:**
   - Add `has_out_dir_mount_worker: bool` to `DaemonResponse::TreeBundleWorker` (`#[serde(default)]`) and `ClusterCapabilities` (`from_status`, IPC server response at line 5125, IPC client decode at lines 11851/11868).
   - In `best_eligible_worker_speed` (lines 1343–1369): add `let requires_out_dir_mount = crate::action_key::requested_out_dir_mount(req).is_some();` and filter `if requires_out_dir_mount && !w.supports_out_dir_mount { return false; }`.
   - In `UnavailableReason` retry check (line 7942): add `&& crate::action_key::requested_out_dir_mount(&req).is_none()`.
10. **Update struct literals across `src/` & `tests/`:**
    - Add `supports_out_dir_mount: false` (or `true` where `supports_manifest_dir_mount: true`) and `has_out_dir_mount_worker: false` to all existing explicit `WorkerSummary`, `WorkerRegister`, and `ClusterCapabilities` literals in the files listed in **Edit**.

### Tests

1. `src/path_leak.rs`:
   - `canonical_bwrap_needles_match_expected_bytes` (asserts exact needle values without breaking existing tests).
2. `src/action_key.rs`:
   - `requested_out_dir_mount_matrix` (empty, canonical `/__shardc__/out` → `None`; `/Users/dev/proj/target/debug/build/foo/out` → `Some(...)`).
3. `src/coordinator/validate.rs`:
   - `validate_normalized_env_out_dir_accepts_canonical_and_valid_real_mount_and_rejects_overlap_and_reserved` (valid real `OUT_DIR`, duplicate `OUT_DIR`, reserved `/usr/out`, non-overlapping `CARGO_MANIFEST_DIR` + `OUT_DIR` accepted, overlapping ancestor/descendant `CARGO_MANIFEST_DIR=/ws` + `OUT_DIR=/ws/target/out` rejected).
4. `src/coordinator/state.rs`:
   - `register_worker_clamps_supports_out_dir_mount_to_sandboxed_and_preserves_grouping_and_scheduling` (non-sandboxed worker clamped to `false`; `linux-ns` and `kvm-microvm` preserved as `true`; workers differing only in `supports_out_dir_mount` stay distinct in grouped status; scheduler skips workers without `supports_out_dir_mount` when request needs real `OUT_DIR` mount).
5. `src/worker/bwrap.rs`:
   - `bwrap_real_out_dir_mount_compiles_env_and_include_str_and_rejects_manifest_overlap` (runs real `bwrap` compiling a crate reading `env!("OUT_DIR")` + `include_str!(concat!(env!("OUT_DIR"), "/gen.txt"))` at a real path; also asserts `build_bwrap_rustc_command` rejects overlapping `real_manifest_dir_mount` and `real_out_dir_mount`, and accepts disjoint ones!).
6. `src/worker/executor.rs`:
   - `non_ns_executor_rejects_real_out_dir_mount`.
7. `src/client/daemon.rs`:
   - `cluster_capabilities_and_best_speed_respect_supports_out_dir_mount`.

### Done When

- On `big-server-vm` (via rsync + flock):
  - `cargo test --lib path_leak::tests`
  - `cargo test --lib action_key::tests::requested_out_dir_mount`
  - `cargo test --lib coordinator::validate::tests`
  - `cargo test --lib coordinator::state::tests`
  - `cargo test --lib worker::bwrap::tests`
  - `cargo test --lib worker::executor::tests::non_ns_executor_rejects_real_out_dir_mount`
  - `cargo test --lib client::daemon::tests::cluster_capabilities_and_best_speed_respect_supports_out_dir_mount`
  - `cargo test --no-run` (verifies all E2E test binaries compile cleanly with the new proto fields!)
  - `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(worker): add real OUT_DIR bind-mount support and dynamic path-leak needles`

---

## Phase 4b: Client Real `OUT_DIR` Retry, `learned_env("OUT_DIR")`, and `rustdoc` Path Remap (M1-A + M1-B Client)

**Goal:** Wire portable `--remap-path-prefix` into `rustdoc_wrap.rs` (**M1-A**), wire proactive/reactive real `OUT_DIR` bind-mount retry + `learned_env("OUT_DIR")` persistence with overlap guards across `env.rs`, `remote_exec.rs`, `wrap.rs`, and `rustdoc_wrap.rs` (**M1-B**), keep the `non-ns` `out_dir_path_baked_in_output` fallback E2E test passing, and verify end-to-end with a real `bwrap` worker test.

**Depends on:** Phase 2, Phase 3, and Phase 4a.

**Edit:**
- `src/client/env.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`
- `src/client/rustdoc_wrap.rs`
- `tests/path_leak_and_ws_layout_e2e.rs`
- `tests/remote_manifest_dir_mount_e2e.rs`

### Contracts

In `src/client/env.rs`:
```rust
#[derive(Debug, Default)]
pub struct EnvDiscoveryOptions<'a> {
    pub input_rs: Option<&'a Path>,
    pub direct_extern_crates: &'a [&'a str],
    pub learned_keys: &'a [String],
    pub auto_discovery: bool,
    pub preserve_manifest_env_paths: bool,
    /// When `true`, `OUT_DIR` and any normalized env value under `out_dir_env` keep
    /// their real client path (never rewritten to `/__shardc__/out` and never
    /// falling through to `manifest_dir` rewriting even when `OUT_DIR` is nested
    /// under `CARGO_MANIFEST_DIR`).
    pub preserve_out_dir_env_path: bool,
    pub canonical_manifest_dir: Option<&'a str>,
    pub scan_doc_comments: bool,
    pub strip_rustc_bootstrap: bool,
}

/// Path-safe real `OUT_DIR` bind-mount check for any crate (workspace or registry).
/// Returns `true` iff `out_dir_env` is UTF-8, matches `client_env["OUT_DIR"]`, and
/// passes `validate_real_manifest_dir_mount_path`.
pub fn can_use_real_out_dir_mount(
    out_dir_env: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool

/// Returns `true` when both `manifest_dir` and `out_dir_env` are present and overlap
/// after `lexical_normalize` (equal or ancestor/descendant), meaning `bwrap` cannot
/// bind-mount both real paths simultaneously.
pub fn real_manifest_and_out_dir_mounts_overlap(
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
) -> bool
```

In `src/client/remote_exec.rs`:
- Add `reject_canonical_out_path_leak: bool` parameter (right beside `reject_canonical_src_path_leak: bool`) to:
  1. `pub(crate) fn materialize_remote_outputs(...)` (line 463), checking:
     ```rust
     if result.embeds_canonical_out_path && reject_canonical_out_path_leak {
         return Err(MaterializeError::CanonicalOutPathLeak);
     }
     ```
  2. `pub(crate) async fn finalize_remote_success(...)` (line 837), forwarding `reject_canonical_out_path_leak` to `materialize_remote_outputs` (line 893).
  3. `pub(crate) fn try_finalize_remote(...)` (line 928), forwarding `reject_canonical_out_path_leak` to `materialize_remote_outputs`.
- Add `canonical_out_path_leak: bool` field to `FinalizeRemoteOutcome::Fallback` (mirroring `canonical_src_path_leak: bool`) and `AttemptOutcome::Fallback` in `wrap.rs`.
- Add `pub(crate) real_out_dir_mount_eligible: bool` to `DirectManifestEnvCtx<'a>`.

### Steps

1. **`src/client/env.rs`:**
   - Add `pub preserve_out_dir_env_path: bool` (defaults to `false`) to `EnvDiscoveryOptions<'a>`.
   - Update `normalize_env_path_value` to accept `preserve_out_dir_env_path: bool`:
     - When `out_dir_norm` matches `val` (exact or `root/` prefix): if `preserve_out_dir_env_path` is `true`, return `val.to_string()` immediately (so nested `OUT_DIR` under `manifest_dir` NEVER falls through into `manifest_dir_norm` rewriting!); otherwise rewrite to `/__shardc__/out[/suffix]`.
   - Implement `can_use_real_out_dir_mount` and `real_manifest_and_out_dir_mounts_overlap` (normalizing both paths via `crate::client::classify::lexical_normalize` before calling `crate::coordinator::validate::mount_paths_overlap`).

2. **`src/client/remote_exec.rs`:**
   - Update `materialize_remote_outputs` (line 600), `finalize_remote_success` (lines 837, 893), and `try_finalize_remote` (line 1043) to accept `reject_canonical_out_path_leak: bool` and set `canonical_out_path_leak: true` on `Err(MaterializeError::CanonicalOutPathLeak)` (`false` on all other `Fallback` variants).
   - In `try_remote_execute` (line 1600–1607): add `|| manifest_env_ctx.real_out_dir_mount_eligible` to the `get_cluster_status` condition so crates with eligible `out_dir_env` always fetch `ClusterCapabilities` even when `manifest_dir` is ineligible or absent.
   - Update `apply_direct_layout_and_env` (lines 1495–1550) to take `preserve_out_dir_env_path: bool`, pass `preserve_out_dir_env_path` into `EnvDiscoveryOptions`, and pass `manifest_env_ctx.out_dir_env.is_some() && !preserve_out_dir_env_path` into `portable_canonical_remap_args`.
   - In `try_remote_execute` (lines 1660–2304):
     - Add `let can_mount_real_out_dir = manifest_env_ctx.real_out_dir_mount_eligible && caps.has_out_dir_mount_worker;`, `let mut preserve_out_dir_env_path = false;`, and `let mut out_dir_retry_done = false;`.
     - Pass `preserve_out_dir_env_path` to ALL 5 existing `apply_direct_layout_and_env` call sites (`lines 1680, 1909, 1953, 2085, 2129`) and the 2 new `CanonicalOutPathLeak` retry call sites below.
     - Pass `!preserve_out_dir_env_path` as `reject_canonical_out_path_leak` to both `finalize_remote_success` call sites (`lines 1867, 2039`).
     - On `Err(MaterializeError::ManifestEnvDep(_))` (BOTH AC-hit `line 1903` and Execute `line 2079`): guard retry with `&& !(preserve_out_dir_env_path && real_manifest_and_out_dir_mounts_overlap(manifest_dir, manifest_env_ctx.out_dir_env))`.
     - On `Err(MaterializeError::CanonicalOutPathLeak)` (BOTH AC-hit `line 1937` and Execute `line 2113`): if `can_mount_real_out_dir && !preserve_out_dir_env_path && !out_dir_retry_done && !(preserve_manifest_env_paths && real_manifest_and_out_dir_mounts_overlap(manifest_dir, manifest_env_ctx.out_dir_env))`, set `preserve_out_dir_env_path = true; out_dir_retry_done = true;`, call `apply_direct_layout_and_env`, and `continue 'reactive;`; otherwise return `Fallback { disable_shardable_fallback: true, reason: Some("out_dir_path_baked_in_output".to_string()) }`.
     - On `Err(MaterializeError::CanonicalSrcPathLeak)` (BOTH AC-hit `line 1946` and Execute `line 2122`): guard retry with `&& !(preserve_out_dir_env_path && real_manifest_and_out_dir_mounts_overlap(manifest_dir, manifest_env_ctx.out_dir_env))`.
     - Update ALL 12 `disable_shardable_fallback: preserve_manifest_env_paths` returns (`lines 1785, 1831, 1898, 2035, 2064, 2074, 2165, 2190, 2197, 2278, 2294, 2300`) to `disable_shardable_fallback: preserve_manifest_env_paths || preserve_out_dir_env_path`.

3. **`src/client/wrap.rs`:**
   - Import `can_use_real_out_dir_mount` and `real_manifest_and_out_dir_mounts_overlap` from `crate::client::env`.
   - Compute `real_out_dir_mount_eligible = can_use_real_out_dir_mount(out_dir_env, client_env)` and `daemon_can_mount_real_out_dir = daemon_caps.is_some_and(|c| real_out_dir_mount_eligible && c.has_out_dir_mount_worker)` (using the existing `daemon_caps: Option<ClusterCapabilities>` variable at lines 1534/1943).
   - Compute `learned_out_dir_env = learned_keys.iter().any(|k| k == "OUT_DIR")`.
   - Compute initial `let mut preserve_out_dir_env_path = daemon.is_some() && daemon_can_mount_real_out_dir && learned_out_dir_env && !(preserve_manifest_env_paths && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env));`.
   - Track `let mut out_dir_retry_done = false;`.
   - Pass `preserve_out_dir_env_path` into ALL 5 daemon-path `EnvDiscoveryOptions` literals (`lines 2183, 2403, 3065, 3138, 3233`) so `..Default::default()` never silently resets it to `false`!
   - Pass `out_dir_env.is_some() && !preserve_out_dir_env_path` as `has_canonical_out_dir` into ALL 3 daemon-path `portable_canonical_remap_args` calls (`lines 2419, 3079, 3152`) plus the new `canonical_out_path_leak` retry arm!
   - Update `defer_pipelined_metadata` (line 2504) to:
     `(!preserve_manifest_env_paths || (out_dir_env.is_some() && !preserve_out_dir_env_path)) && uses_canonical_path_env_macro`.
   - Pass `!preserve_out_dir_env_path` as `reject_canonical_out_path_leak` to BOTH production `try_finalize_remote` call sites (`line 2621` hedged and `line 2955` non-hedged).
   - In the hedged branch (`lines 2671–2785`): unpack `canonical_out_path_leak` into `outcome_canonical_out_path_leak`, record `"OUT_DIR"` via `dc.record_learned_env` when `daemon_can_mount_real_out_dir && outcome_canonical_out_path_leak` during speculative hedge promotion (`line 2784`), and propagate `canonical_out_path_leak: outcome_canonical_out_path_leak` into `AttemptOutcome::Fallback`.
   - Add `canonical_out_path_leak: bool` to `AttemptOutcome::Fallback` and update all 12 literals/match arms (`lines 2804, 2821, 2839, 2890, 2994, 3015, 3101, 3174, 3184, 3193, 3203, 3287`), ensuring catch-all arms (`3184, 3203`) match `canonical_out_path_leak: false` and adding the reactive `canonical_out_path_leak: true` arm right beside `canonical_src_path_leak: true` (`line 3111`):
     - If `daemon_can_mount_real_out_dir`: record `"OUT_DIR"` via `dc.record_learned_env(&learned_env_key, &["OUT_DIR".to_string()]).await`.
     - If `daemon_can_mount_real_out_dir && !preserve_out_dir_env_path && !out_dir_retry_done && !(preserve_manifest_env_paths && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env))`:
       - Set `preserve_out_dir_env_path = true; out_dir_retry_done = true;`.
       - Rebuild `normalized_env` (explicitly preserving current `preserve_manifest_env_paths`, `ws_rel`, `current_env_ws_rel`, and `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()).as_deref()` — do NOT reset `ws_rel`/`mapping.canonical_*` to `None`!), rebuild `remap_args` (passing `ws_rel.is_some()` and `out_dir_env.is_some() && !preserve_out_dir_env_path`) and `req.normalized_args` (passing `ws_rel.as_deref()`), and `continue 'reactive;`.
     - Otherwise break `'reactive` with fallback reason `"out_dir_path_baked_in_output"` and `disable_shardable_fallback: true`.
   - Add the overlap guard `&& !(preserve_out_dir_env_path && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env))` to the `manifest_env_key` (`line 3051`) and `canonical_src_path_leak` (`line 3125`) retry arms.
   - Update `disable_shardable_fallback = no_shard || preserve_manifest_env_paths || preserve_out_dir_env_path` (`line 3317`) and the `invalidate_cluster_status` condition at `line 3318`: `if (preserve_manifest_env_paths || preserve_out_dir_env_path || ws_rel.is_some() || is_clippy) && ...`.
   - Pass `real_out_dir_mount_eligible` into `DirectManifestEnvCtx` (`line 3500`).
   - Update all unit test call sites of `finalize_remote_success`, `materialize_remote_outputs`, and `try_finalize_remote` across `src/client/wrap.rs:7444..13376` to pass `reject_canonical_out_path_leak`, plus the four exhaustive `FinalizeRemoteOutcome::Fallback` destructuring matches at `lines 10692, 10754, 10872, 10926`.

4. **`src/client/rustdoc_wrap.rs` (M1-A + M1-B):**
   - Import `can_use_real_out_dir_mount` and `real_manifest_and_out_dir_mounts_overlap` from `crate::client::env` (`line 25`) and `portable_canonical_remap_args` from `crate::client::remote_exec` (`line 31`).
   - **M1-A:** Extend `build_rustdoc_normalized_args` (`lines 1012–1029`) to accept `remap_args: &[String]`. Keep `out[input_rs_arg_idx] = ...` **before** splicing `remap_args` at index `0` (`if !remap_args.is_empty() { out.splice(0..0, remap_args.iter().cloned()); }`) so `input_rs_arg_idx` is not shifted!
   - Reuse the existing `is_workspace_crate` (`line 1884`) and compute `remap_args`: when `crate::action_key::rustdoc_supports_remap_path_prefix(&toolchain.release)`, call `portable_canonical_remap_args(manifest_dir, remote.input_rs_is_relative, is_workspace_crate, src_root, cwd, ws_rel.is_some(), out_dir_env.is_some() && !preserve_out_dir_env_path)` (passing `&collected.client_src_root` at initial construction `line 2075`, and `&mapping.src_root` inside the `'reactive` retries at `lines 2356` and `2390`); else `Vec::new()`.
   - **M1-B:** Mirror `wrap.rs` in `rustdoc_wrap.rs` (`lines 1932–1960`, `2056`, `2276`, `2356–2405`):
     - Compute `daemon_can_mount_real_out_dir = can_use_real_out_dir_mount(out_dir_env, &client_env) && c.has_out_dir_mount_worker` (within the `caps` check at `line 1932`).
     - Compute initial `preserve_out_dir_env_path` from `learned_keys.iter().any(|k| k == "OUT_DIR")` with the overlap guard.
     - Pass `preserve_out_dir_env_path` explicitly in ALL 3 `EnvDiscoveryOptions` literals (`lines 2056, 2276, 2379`) — do NOT hardcode `false` on `missing_keys` (`line 2276`) or `manifest_retry` (`line 2379`).
     - Track `let mut out_dir_retry_done = false;`.
     - At `line 2356`: change `if result.embeds_canonical_out_path` to `if result.embeds_canonical_out_path && !preserve_out_dir_env_path`:
       - Drop `uds_claim_guard`.
       - If `daemon_can_mount_real_out_dir`: record `"OUT_DIR"` via `dc.record_learned_env(&learned_env_key, &["OUT_DIR".to_string()]).await`.
       - If `daemon_can_mount_real_out_dir && !out_dir_retry_done && !(preserve_manifest_env_paths && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env))`: set `out_dir_retry_done = true; preserve_out_dir_env_path = true;`, rebuild `normalized_env` (explicitly preserving current `preserve_manifest_env_paths`, `ws_rel`, and `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()).as_deref()` — leaving `mapping.canonical_*` unchanged!), recompute `remap_args` (passing `ws_rel.is_some()` and `out_dir_env.is_some() && !preserve_out_dir_env_path`) and `req.normalized_args` (passing `ws_rel.as_deref()`), and `continue 'reactive;`.
       - Otherwise set `fallback_reason = "out_dir_path_baked_in_output".to_string(); break 'bundle;`.
     - At `line 2370`: guard `embeds_canonical_src_path` retry with `&& !(preserve_out_dir_env_path && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env))`, and recompute `remap_args` with `out_dir_env.is_some() && !preserve_out_dir_env_path` when calling `build_rustdoc_normalized_args` at `line 2390`.

5. **`tests/path_leak_and_ws_layout_e2e.rs`:**
   - Add a `RealWorkerHandle::spawn_non_ns(coord_url: &str, worker_id: &str) -> Self` helper (using `SANDBOX_MODE_NONE`, where `supports_out_dir_mount == false`) and a matching `wait_for_worker_ready` if needed.
   - Update `e2e_rodata_out_dir_path_leak_falls_back_locally_with_reason` (`lines 1012–1179`) to spawn the `non-ns` worker so it continues testing the `out_dir_path_baked_in_output` local fallback + BwoB hydration + `shardc hydrate --why` path when no worker supports real `OUT_DIR` mounts.

6. **`tests/remote_manifest_dir_mount_e2e.rs`:**
   - Add an E2E test `remote_out_dir_mount_retries_on_leak_caches_learned_env_and_falls_back_on_overlap`:
     - Uses the existing real `bwrap` `linux-ns` worker harness in `tests/remote_manifest_dir_mount_e2e.rs`.
     - Verifies worker advertises `supports_out_dir_mount == true`.
     - Sub-test A (disjoint `OUT_DIR`): compiles a workspace member crate (`crates/out_leaker`) with `CARGO_TARGET_DIR = scratch.path().join("target")` that bakes `pub const GEN_DIR: &str = env!("OUT_DIR");` into `.rodata` + `include_str!(concat!(env!("OUT_DIR"), "/msg.txt"))`:
       - Build 1: Attempt 1 detects `embeds_canonical_out_path`, records `"OUT_DIR"` in `learned_env`, retries remotely with real `OUT_DIR` mount, succeeds remotely (`outcome == "remote_miss"`, 0 local fallbacks!), and running a test binary verifies `GEN_DIR` equals the real client `OUT_DIR` path!
       - Build 2 (modify `src/lib.rs` to force recompile): proactively uses `real_out_dir_mount` on Attempt 1 (single remote execution, no wasted leak attempt!).
     - Sub-test B (overlapping `CARGO_MANIFEST_DIR` + `OUT_DIR`): compiles a root package with `CARGO_TARGET_DIR = ws_overlap.path().join("target")` (explicitly inside `CARGO_MANIFEST_DIR`!) whose `src/lib.rs` bakes BOTH `env!("CARGO_MANIFEST_DIR")` AND `env!("OUT_DIR")` into `.rodata`: verifies clean local fallback (`out_dir_path_baked_in_output` or `src_dir_path_baked_in_output`) with exit 0 and correct runtime output (no Coordinator `InvalidArgument` failure!).

### Tests

1. `src/client/env.rs`:
   - `collect_normalized_env_preserves_out_dir_without_falling_through_to_manifest_dir` (specifically tests `OUT_DIR = /ws/target/debug/build/foo/out` nested inside `CARGO_MANIFEST_DIR = /ws` with `preserve_out_dir_env_path: true, preserve_manifest_env_paths: false`: verifies `OUT_DIR` stays `/ws/target/debug/build/foo/out`, build-script env under `OUT_DIR` stays verbatim, and `CARGO_MANIFEST_DIR` normalizes to `/__shardc__/src`).
   - `can_use_real_out_dir_mount_and_overlap_checks` (including unnormalized paths with `..` / trailing `/`).
2. `src/client/wrap.rs`:
   - Update existing `materialize_remote_outputs` / `try_finalize_remote` / `finalize_remote_success` unit tests (`7444..13376`) for `reject_canonical_out_path_leak: true` vs `false` and `canonical_out_path_leak: true`.
   - Add a unit test verifying `materialize_remote_outputs` with `emit_stubs: true` writes a 108-byte `MRSTUB01` stub for `foo-hash.cgu0.rcgu.o`.
3. `src/client/rustdoc_wrap.rs`:
   - `build_rustdoc_normalized_args_prepends_remap_args_before_user_args` (verifying `input_rs_arg_idx` substitution happens before splicing `remap_args` at index `0`).
4. `tests/path_leak_and_ws_layout_e2e.rs`:
   - `e2e_rodata_out_dir_path_leak_falls_back_locally_with_reason` (passes via `non-ns` worker).
5. `tests/remote_manifest_dir_mount_e2e.rs`:
   - `remote_out_dir_mount_retries_on_leak_caches_learned_env_and_falls_back_on_overlap`.

### Done When

- On `big-server-vm` (via rsync + flock):
  - `cargo test --lib client::env::tests`
  - `cargo test --lib client::wrap::tests`
  - `cargo test --lib client::rustdoc_wrap::tests`
  - `cargo test --test remote_manifest_dir_mount_e2e`
  - `cargo test --test path_leak_and_ws_layout_e2e`
  - `cargo test --test m14b2_rustdoc_backend_e2e`
  - `cargo test --test m14b3_remote_rustdoc_e2e`
  - `cargo test --test m14_qa_fixes_e2e`
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present`
  - `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(client): add real OUT_DIR mount retry, learned_env persistence, and rustdoc remap`
