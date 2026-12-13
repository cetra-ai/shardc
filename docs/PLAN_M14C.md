# Plan M14c — Cross-OS macOS Remote `rustdoc --test`, `shardc doctor` Clippy Check & Telemetry Polish

## Summary

Complete Milestone M14 by enabling Apple Silicon macOS (`aarch64-apple-darwin`) remote `rustdoc --test` compilation + Mach-O linking on Linux `bwrap` worker fleets (reusing M13a Dual-Host Proc-Macro Shadowing, M13b Darwin virtual `.tbd` sysroot + `rust-lld -flavor darwin`, `-C debuginfo=0` default, and local ad-hoc `codesign`), fixing the two worker Darwin output-validation exemptions for `doctest-manifest.json` and 0-executable crates, adding a `cluster_clippy` readiness check to `shardc doctor`, adding `CRATE_KIND_RUSTDOC_TEST` + `"remote_rustdoc_test"` telemetry spans and `"--doc"` command sanitization across `proto`, client, daemon, and Coordinator, and verifying all three pillars end-to-end on Linux.

## Prerequisites

- Baseline commit: `main` at `0c00028` (M14a + M14b-1 + M14b-2 + M14b-3 + Phase B2 merged and pushed).
- Worktree: `.claude/worktrees/m14` on branch `m14-clippy-and-rustdoc` (at `0c00028`).
- All builds/tests run on `sebastien@big-server-vm` (never local `ragnarok`) via `rsync -rlpDc --delete --exclude "/.git" --exclude "/target*" --exclude "/.claude" --exclude "/m11*" --exclude "/release-main"` under local + remote `flock`.

## Read First

- `docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md` (§3.3 Darwin Mach-O & debuginfo rules, §3.4 Observability, Telemetry & `shardc doctor`, §6 M14c)
- `src/worker/executor.rs` (`validate_macho_arm64_executable_header` lines 513–552, doctest consolidation + Darwin Mach-O validation lines 4380–4758)
- `src/worker/doctest_capture.rs` (`consolidate_captured_doctests` lines 237–378)
- `proto/shardc.proto` (`CrateKindProto` lines 1121–1129)
- `src/telemetry.rs` (`SAFE_BOOL_CARGO_FLAGS` lines 33–48)
- `src/client/trace.rs` (`TraceSession` lines 240–272, 380–430)
- `src/client/wrap_common.rs` (`maybe_codesign_staged_macho` lines 372–412, `build_crate_span_wire` lines 463–573, `finish_trace_and_upload_span` lines 576–615)
- `src/client/daemon.rs` (`retain_bounded_spans` lines 2046–2052, `resolve_shadow_host_for_link` lines 11435–11446)
- `src/coordinator/builds.rs` (`normalize_crate_kind` lines 216–222, `select_priority_span_indices` lines 521–527)
- `src/client/onboard.rs` (`evaluate_macos_cluster_readiness` lines 1686–1741, `run_doctor` lines 2164–2365)
- `tests/m9e1_onboarding_cli_e2e.rs` (`expected_names` lines 900–918) and `tests/trial_budget_e2e.rs` (`checks.len()` line 2160)
- `src/client/rustdoc_wrap.rs` (`classify_rustdoc_test_args` lines 310–961, `materialize_single_doctest_exe` lines 1056–1163, `run_rustdoc_test_wrapper` lines 1480–2047)
- `src/client/hydrate.rs` (`format_hydration_reason` lines 83–133)
- `src/client/shadow.rs` (`ShadowResolveContext`, `resolve_shadow_proc_macros`, `apply_shadow_substitutions_to_resolved_deps`)
- `src/client/wrap.rs` (M13a shadow wiring lines 1539–1613, `min_macos_version_override` lines 1425–1433)
- `tests/m13b2_darwin_macho_linking_e2e.rs` (`LIBSYSTEM_TBD_V4` & Darwin sysroot harness)
- `tests/m13d_macos_polish_and_dsym_e2e.rs` (telemetry `ReportBuild` / `GetBuild` E2E pattern)

## What It Is, and What It Is Not

**In scope (what works when done):**
- Worker Darwin `ClientVirtualSysroot` output validation exempts `doctest-manifest.json` from Mach-O header checks, validates every `doctests/<n>/rust_out` executable against `validate_macho_arm64_executable_header`, and permits 0-executable Darwin doctest crates when `manifest.executables.is_empty()` (failing closed if `valid_macho_exe_count != manifest.executables.len()`).
- Client `rustdoc_wrap.rs` enables Apple Silicon macOS (`aarch64-apple-darwin`) remote `rustdoc --test` via M13b Darwin `ClientVirtualSysroot` (`rust-lld -flavor darwin`, `-L framework=`, `MACOSX_DEPLOYMENT_TARGET`, `DarwinLinkArgValidator`), forces `-C debuginfo=0` by default (falling back locally with `"darwin_rustdoc_debuginfo_local"` on explicit non-zero debuginfo or `-g`), reuses M13a Dual-Host Proc-Macro Shadowing (`resolve_shadow_host_for_link(..., require_darwin_lld = true, require_rustdoc = true)` + stale shadow CAS eviction recovery), and runs local ad-hoc `codesign --force --sign -` (`maybe_codesign_staged_macho`) on downloaded Mach-O executables before execution.
- `shardc doctor` (both human and `--json`) reports `cluster_clippy` readiness (`clippy_supported`, `rustdoc_supported`, and bounded `auto_install` fallback) across Linux and macOS.
- Telemetry records `CrateKindProto::CrateKindRustdocTest = 7` and `offload_category = "remote_rustdoc_test"` (for both Linux and macOS remote doctests, taking precedence over `"remote_macho_link"`), preserves `"--doc"` in sanitized cargo commands, uploads spans for both remote successes/errors and local fallbacks in `rustdoc_wrap.rs`, and prioritizes `CrateKindRustdocTest` spans alongside `Bin`/`Test`.
- Real E2E test suite verifying Darwin ARM64 Mach-O doctest linking (1-exe + 0-exe crates), `shardc doctor --json` `cluster_clippy` checks, and `remote_rustdoc_test` / `remote_clippy` telemetry persistence.

**Out of scope:**
- Remote `cargo doc` HTML generation (permanent non-goal, D14-8).
- Remote `cargo clippy --fix` or `miri` (permanent non-goals).
- `.dSYM` extraction for Darwin doctest binaries (explicit non-goal per Design §3.3: doctests force `-C debuginfo=0` or fall back locally).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **§3.3 (Darwin Mach-O & debuginfo)** | Exempt `doctest-manifest.json` and 0-executable crates from Darwin Mach-O checks; validate every `doctests/*/rust_out`; force `-C debuginfo=0` by default on Darwin `rustdoc --test` (fall back locally on explicit non-zero `-C debuginfo=...` / `-g`); local ad-hoc `codesign` before execution; reuse M13a shadow proc-macros. |
| **§3.4 (Observability & `doctor`)** | `shardc doctor` reports cluster `clippy` readiness; telemetry records `CrateKindRustdocTest` + `offload_category = "remote_rustdoc_test"` (and `"remote_clippy"` already wired in M14a) with explicit fallback reasons. |
| **Resolved #3** | Cluster `clippy` readiness accounts for both pre-installed `clippy_supported` workers and bounded `auto_install` (`supports_auto_install` / `auto_install_toolchains`). |

## Versions

No new external crates or dependencies are introduced.

## Phase Dependency Graph

```
   ┌────────────┐  ┌────────────┐  ┌────────────┐
   │   14c.1    │  │   14c.2    │  │   14c.3    │   (Wave 1: 3-way parallel,
   │ Worker     │  │ Telemetry  │  │ shardc     │    disjoint Edit lists)
   │ Darwin     │  │ proto +    │  │ doctor     │
   │ Mach-O     │  │ span wire  │  │ clippy     │
   └─────┬──────┘  └─────┬──────┘  └─────┬──────┘
         └───────────────┼───────────────┘
                         ▼
                 ┌──────────────┐
                 │    14c.4     │   (Client Darwin rustdoc_wrap + shadow
                 │ Darwin Client│    + codesign + telemetry + M14c E2E)
                 │ & M14c E2E   │
                 └──────────────┘
```

| Phase | Edit List | Depends On |
|---|---|---|
| `14c.1` | `src/worker/executor.rs` | — |
| `14c.2` | `proto/shardc.proto`, `src/telemetry.rs`, `src/client/trace.rs`, `src/client/wrap_common.rs`, `src/client/daemon.rs`, `src/coordinator/builds.rs` | — |
| `14c.3` | `src/client/onboard.rs`, `tests/m9e1_onboarding_cli_e2e.rs`, `tests/trial_budget_e2e.rs` | — |
| `14c.4` | `src/client/rustdoc_wrap.rs`, `src/client/hydrate.rs`, `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs` (new) | `14c.1`, `14c.2`, `14c.3` |

---

## Phase `14c.1` — Worker Darwin Mach-O Doctest Validation & 0-Executable Exemption

**Goal:** Exempt `doctest-manifest.json` from Darwin Mach-O executable header validation in `src/worker/executor.rs`, validate every captured `doctests/<n>/rust_out` binary against `validate_macho_arm64_executable_header`, and accept 0-executable Darwin doctest crates while failing closed if fewer than `manifest.executables.len()` valid ARM64 Mach-O executables are present.

**Edit:**
- `src/worker/executor.rs`

**Steps:**
1. At `src/worker/executor.rs:4380-4417` (doctest consolidation):
   - Declare `let mut doctest_expected_exe_count: Option<usize> = None;` right before `if let Some(ref rustdoc_cfg) = ctx.rustdoc_test`.
   - Change `Ok(Ok(_manifest)) => {}` (line 4405) to:
     ```rust
     Ok(Ok(manifest)) => {
         doctest_expected_exe_count = Some(manifest.executables.len());
     }
     ```
2. At `src/worker/executor.rs:4450-4470`:
   - Add `let mut valid_macho_exe_count: usize = 0;` right alongside `let mut saw_valid_macho_exe = false;`.
   - Update `is_macho_exe_candidate` (lines 4465–4469) to exempt `doctest-manifest.json` ONLY when `ctx.rustdoc_test.is_some()`:
     ```rust
     let is_macho_exe_candidate = is_darwin_sysroot
         && !is_depfile
         && !rel_path.ends_with(".rmeta")
         && !rel_path.ends_with(".rlib")
         && !rel_path.contains(".dSYM/")
         && !(ctx.rustdoc_test.is_some()
             && rel_path == crate::doctest::DOCTEST_MANIFEST_FILENAME);
     ```
   - Increment `valid_macho_exe_count += 1;` at **BOTH** places where `saw_valid_macho_exe = true;` is set:
     1. `src/worker/executor.rs:4648` inside `CollectedEmitFile::Small { .. }` (for outputs `<= MAX_INLINE_OUTPUT_FILE_BYTES`), AND
     2. `src/worker/executor.rs:4720-4722` inside `CollectedEmitFile::Large { is_valid_macho_exe, .. }` (when `if is_valid_macho_exe`, for outputs `> MAX_INLINE_OUTPUT_FILE_BYTES`).
3. At `src/worker/executor.rs:4744-4750`:
   - Replace `if is_darwin_sysroot && !saw_valid_macho_exe` with:
     ```rust
     if is_darwin_sysroot {
         let missing_macho_exe = match doctest_expected_exe_count {
             Some(expected) => valid_macho_exe_count != expected,
             None => !saw_valid_macho_exe,
         };
         if missing_macho_exe {
             return ExecutionOutcome::LinkFallback {
                 reason: "Darwin ClientVirtualSysroot link produced no valid ARM64 Mach-O executable"
                     .to_string(),
                 missing_native_libs: Vec::new(),
             };
         }
     }
     ```
   - Verify that for `0-exe` Darwin doctests (`doctest_expected_exe_count == Some(0)`), `valid_macho_exe_count == 0` satisfies `0 == 0` -> returns `Completed` with `doctest-manifest.json`; for `N-exe` Darwin doctests (`Some(N)`), every `doctests/<idx>/rust_out` is validated by `validate_macho_arm64_executable_header` and `valid_macho_exe_count == N` is enforced; for non-rustdoc Darwin links (`None`), behavior is unchanged.

**Tests (in `src/worker/executor.rs::tests`):**
- `execute_rustdoc_test_darwin_macho_manifest_exemption_zero_exe_and_corrupt_rejection`:
  - Activates Darwin `ClientVirtualSysroot` mode in non-ns `executor.rs::tests` by writing `sysroot/metadata.json` with `SysrootMetadata` having `flavor: SysrootFlavor::Darwin` and `target_triple: "aarch64-apple-darwin"` (listing all fields explicitly as in `src/worker/executor.rs:10444-10458`) together with `SysrootLldConfig { target_triple: "aarch64-apple-darwin".to_string(), .. }`, reusing `make_test_macho_arm64_header(cputype, filetype, sizeofcmds)` (`src/worker/executor.rs:9930`):
    1. Small 1-exe case (`<= MAX_INLINE_OUTPUT_FILE_BYTES`): fake `rustdoc` writes a valid 32-byte ARM64 `MH_EXECUTE` Mach-O binary (`make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 0)`) and invokes `--test-runtool` -> returns `ExecutionOutcome::Completed` containing `doctest-manifest.json` + `doctests/0/rust_out`.
    2. Large 1-exe case (`> MAX_INLINE_OUTPUT_FILE_BYTES`, e.g. `MAX_INLINE_OUTPUT_FILE_BYTES + 4096` bytes starting with `make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, MACHO_FILETYPE_EXECUTE, 0)`): exercises the `CollectedEmitFile::Large` branch -> returns `ExecutionOutcome::Completed` containing `doctest-manifest.json` + `doctests/0/rust_out`.
    3. 0-exe case: fake `rustdoc` exits `0` without calling `--test-runtool` -> returns `ExecutionOutcome::Completed` containing only `doctest-manifest.json` (proving 0-exe Darwin doctests do not trigger `LinkFallback`).
    4. Corrupt-exe case: fake `rustdoc` writes a Mach-O with `make_test_macho_arm64_header(MACHO_CPU_TYPE_ARM64, 6, 0)` (`MH_MAGIC_64` + invalid `filetype = 6` `MH_DYLIB`) and invokes `--test-runtool` -> returns `ExecutionOutcome::LinkFallback` (proving `doctests/0/rust_out` still runs full `validate_macho_arm64_executable_header`).

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib worker::executor::tests::execute_rustdoc_test_darwin_macho_manifest_exemption_zero_exe_and_corrupt_rejection` passes.

**Commit:** `feat(worker): exempt doctest-manifest.json and 0-exe crates from Darwin Mach-O check`

---

## Phase `14c.2` — Telemetry Schema (`CRATE_KIND_RUSTDOC_TEST`), `TraceSession` & `build_crate_span_wire`

**Goal:** Add `CRATE_KIND_RUSTDOC_TEST = 7` to `CrateKindProto`, preserve `"--doc"` in `sanitize_cargo_command`, add `is_rustdoc_test` to `TraceSession`, map `rustdoc_test` spans to `CrateKindRustdocTest` and `offload_category = "remote_rustdoc_test"` in `build_crate_span_wire`, and include `CrateKindRustdocTest` in span retention priority.

**Edit:**
- `proto/shardc.proto`
- `src/telemetry.rs`
- `src/client/trace.rs`
- `src/client/wrap_common.rs`
- `src/client/daemon.rs`
- `src/coordinator/builds.rs`

**Steps:**
1. In `proto/shardc.proto` (`enum CrateKindProto`, lines 1121–1129):
   - Add `CRATE_KIND_RUSTDOC_TEST = 7;` immediately after `CRATE_KIND_CLIPPY = 6;`.
2. In `src/telemetry.rs` (`SAFE_BOOL_CARGO_FLAGS`, lines 33–48):
   - Add `"--doc"` to `SAFE_BOOL_CARGO_FLAGS`.
3. In `src/client/trace.rs`:
   - Add `is_rustdoc_test: bool,` to `TraceSession` (initialized to `false` in `TraceSession::start`).
   - Add accessors immediately after `is_clippy` / `set_is_clippy` (lines 400–406):
     ```rust
     pub fn is_rustdoc_test(&self) -> bool {
         self.is_rustdoc_test
     }

     pub fn set_is_rustdoc_test(&mut self, is_rustdoc_test: bool) {
         self.is_rustdoc_test = is_rustdoc_test;
     }
     ```
4. In `src/client/wrap_common.rs` (`build_crate_span_wire`, lines 463–573):
   - Update `kind` (lines 470–480): check `trace.is_rustdoc_test()` FIRST (before `is_clippy`, `meta.is_proc_macro`, `meta.is_test`, so doctests on a `proc-macro` crate are classified as `CrateKindRustdocTest`):
     ```rust
     let kind = if trace.is_rustdoc_test() {
         CrateKindProto::CrateKindRustdocTest
     } else if trace.is_clippy() {
         CrateKindProto::CrateKindClippy
     } else if meta.is_proc_macro {
         CrateKindProto::CrateKindProcMacro
     } else if meta.is_test {
         CrateKindProto::CrateKindTest
     } else if meta.crate_type.as_deref() == Some("bin") {
         CrateKindProto::CrateKindBin
     } else {
         CrateKindProto::CrateKindLib
     } as i32;
     ```
   - Update `offload_category` (lines 536–554): check `trace.is_rustdoc_test()` BEFORE `link_mode == "client_virtual_sysroot" && is_darwin_target(target_triple)` so macOS remote `rustdoc --test` reports `"remote_rustdoc_test"` (never `"remote_macho_link"`):
     ```rust
     let offload_category = if outcome_enum == CrateOutcomeProto::CrateOutcomeCompileError {
         ""
     } else if !is_remote_success {
         "local_fallback"
     } else if trace.is_rustdoc_test() {
         "remote_rustdoc_test"
     } else if link_mode == "client_virtual_sysroot"
         && crate::worker::toolchain::is_darwin_target(target_triple)
     {
         if trace.debuginfo_enabled() {
             "remote_macho_link_dsym"
         } else {
             "remote_macho_link"
         }
     } else if trace.is_clippy() {
         "remote_clippy"
     } else if shadow_proc_macro_count > 0 {
         "shadow_proc_macro"
     } else {
         "pure_rust"
     };
     ```
5. In `src/coordinator/builds.rs:521-527` (`select_priority_span_indices`) and `src/client/daemon.rs:2046-2052` (`retain_bounded_spans`):
   - Include `|| k == CrateKindProto::CrateKindRustdocTest as i32` in the primary-target retention predicate alongside `CrateKindBin` and `CrateKindTest`.

**Tests:**
- `client::wrap_common::tests::build_crate_span_wire_classifies_rustdoc_test_linux_darwin_fallback_and_error`:
  - Remote success on Linux (`--crate-type proc-macro --test`) -> `kind == CrateKindRustdocTest`, `offload_category == "remote_rustdoc_test"`.
  - Remote success on Darwin `client_virtual_sysroot` (`target_triple = "aarch64-apple-darwin"`, `shadow_proc_macro_count = 1`) -> `kind == CrateKindRustdocTest`, `offload_category == "remote_rustdoc_test"` (NOT `"remote_macho_link"`), `shadow_proc_macro_count == 1`.
  - Local fallback -> `kind == CrateKindRustdocTest`, `outcome == CrateOutcomeLocalFallback`, `offload_category == "local_fallback"`, `fallback_reason` preserved.
  - Compile error (`exit_code = 101`) -> `kind == CrateKindRustdocTest`, `outcome == CrateOutcomeCompileError`, `offload_category == ""`.
- `telemetry::tests::sanitize_cargo_command_preserves_doc_flag`: `["test", "--doc", "--release"]` -> `"cargo test --doc --release"`.
- `coordinator::builds::tests::report_and_get_build_roundtrips_rustdoc_test_and_clippy_categories`: verifies `CrateKindRustdocTest` and `CrateKindClippy` spans + `"remote_rustdoc_test"` / `"remote_clippy"` `offload_category_counts` persist and reload cleanly from SQLite, AND verifies a `CrateKindRustdocTest` span is retained ahead of > `MAX_BUILD_SPANS` (512) `CrateKindLib` spans.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib client::wrap_common::tests` passes.
  - `cargo test --lib telemetry::tests` passes.
  - `cargo test --lib coordinator::builds::tests` passes.

**Commit:** `feat(telemetry): add CrateKindRustdocTest, remote_rustdoc_test category, and --doc command flag`

---

## Phase `14c.3` — `shardc doctor` Cluster `clippy` (& `rustdoc`) Readiness Check

**Goal:** Add a `cluster_clippy` cluster readiness check to `shardc doctor` reporting online `clippy_supported`, `rustdoc_supported`, and bounded `auto_install` coverage, and update `tests/m9e1_onboarding_cli_e2e.rs` and `tests/trial_budget_e2e.rs` for the new check.

**Edit:**
- `src/client/onboard.rs`
- `tests/m9e1_onboarding_cli_e2e.rs`
- `tests/trial_budget_e2e.rs`

**Steps:**
1. In `src/client/onboard.rs`:
   - Add a pure helper right above `evaluate_macos_cluster_readiness` (around line 1685):
     ```rust
     /// Evaluates online worker readiness for remote `clippy-driver` (and `rustdoc --test`)
     /// matching `local_target` and `local_commit_hash` (when known).
     pub fn evaluate_cluster_clippy_readiness(
         status: &ClusterStatus,
         local_target: Option<&str>,
         local_commit_hash: Option<&str>,
     ) -> DoctorCheck
     ```
   - Exact counting logic:
     - Filter `let target_filter = local_target.filter(|t| !t.is_empty());` and `let commit_filter = local_commit_hash.filter(|h| !h.is_empty() && *h != "unknown");` (matching `tc_matches_darwin` at `src/client/onboard.rs:1574-1581`).
     - A toolchain `wt: &ToolchainInfo` matches the client if:
       - `target_filter.is_none_or(|t| wt.target_triples.iter().any(|x| x == t))` AND
       - `commit_filter.is_none_or(|c| wt.commit_hash == c)`
     - For each worker `w` in `&status.workers`:
       - If `w.toolchains.iter().any(|wt| matches(wt) && wt.clippy_supported)` => `clippy_workers += 1`.
       - If `w.toolchains.iter().any(|wt| matches(wt) && wt.rustdoc_supported)` => `rustdoc_workers += 1`.
       - If `w.auto_install_toolchains` => `auto_install_workers += 1`.
     - `let auto_install_available = status.supports_auto_install || auto_install_workers > 0;`
     - `let breakdown = format!("clippy={clippy_workers}, rustdoc={rustdoc_workers}, auto_install={auto_install_available}");`
     - Status & detail:
       - `clippy_workers > 0` => `CheckStatus::Pass`, `detail: format!("cluster clippy readiness satisfied ({breakdown})")`.
       - `clippy_workers == 0 && auto_install_available` => `CheckStatus::Pass`, `detail: format!("0 pre-installed clippy workers, but bounded auto-install is available ({breakdown})")`.
       - Otherwise => `CheckStatus::Warn`, `detail: format!("no online workers advertise clippy for local toolchain; cargo clippy will fall back locally ({breakdown})")`.
     - Check name: `"cluster_clippy"`.
   - In `run_doctor` (bump `Vec::with_capacity(8)` at line 1830, and immediately after `7. local_daemon` at line 2321, before `9-11. macOS readiness checks`):
     ```rust
     // 8. cluster_clippy
     match fetched_cluster_status {
         Some(ref status) => {
             let local_target = local_tc.as_ref().map(|t| t.info.host_triple.as_str());
             let local_commit = local_tc.as_ref().map(|t| t.info.commit_hash.as_str());
             checks.push(evaluate_cluster_clippy_readiness(
                 status,
                 local_target,
                 local_commit,
             ));
         }
         None => checks.push(DoctorCheck {
             name: "cluster_clippy".to_string(),
             status: CheckStatus::Skip,
             detail: "skipped because cluster_workers status was not available".to_string(),
         }),
     }
     ```
2. In `tests/m9e1_onboarding_cli_e2e.rs` (lines 900–918):
   - Append `"cluster_clippy"` to `expected_names` (length 8).
   - For the first 7 checks, keep `assert_eq!(checks[idx]["status"], "pass", ...)`; for `"cluster_clippy"`, assert `matches!(checks[idx]["status"].as_str(), Some("pass" | "warn"))` (since a test host might or might not have the optional `clippy` component installed, while never failing or skipping).
3. In `tests/trial_budget_e2e.rs` (line 2160 in `e2e_daemon_uds_trial_notice_and_cli_status_doctor`):
   - Update `assert_eq!(checks.len(), 7);` to `assert_eq!(checks.len(), if cfg!(target_os = "macos") { 11 } else { 8 });` and assert `checks.iter().find(|c| c["name"] == "cluster_clippy").unwrap()["status"] == "skip"`.

**Tests:**
- `client::onboard::tests::evaluate_cluster_clippy_readiness_cases`:
  1. Matching worker with `clippy_supported = true, rustdoc_supported = true` -> `Pass`, detail contains `"clippy=1, rustdoc=1"`.
  2. 0 clippy workers + `supports_auto_install = true` (or `w.auto_install_toolchains = true`) -> `Pass`, detail contains `"auto_install=true"`.
  3. 0 clippy workers + no auto-install -> `Warn`, detail contains `"clippy=0"` and `"auto_install=false"`.
  4. Worker with `clippy_supported = true` for a different commit hash or target triple -> `Warn` (`clippy=0`).
  5. `local_commit_hash = Some("unknown")` matches by target triple alone -> `Pass`.
- Existing `tests/m9e1_onboarding_cli_e2e.rs` and `tests/trial_budget_e2e.rs` pass.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib client::onboard::tests` passes.
  - `cargo test --test m9e1_onboarding_cli_e2e` passes.
  - `cargo test --test trial_budget_e2e e2e_daemon_uds_trial_notice_and_cli_status_doctor` passes.

**Commit:** `feat(doctor): add cluster_clippy readiness check for clippy and rustdoc coverage`

---

## Phase `14c.4` — Client Darwin `rustdoc --test`, M13a Shadow Proc-Macros, `codesign`, `rustdoc_wrap` Telemetry & M14c E2E Suite

**Goal:** Enable Apple Silicon macOS remote `rustdoc --test` Mach-O linking (Darwin `ClientVirtualSysroot`, `-C debuginfo=0` default, `-L framework=`, `MACOSX_DEPLOYMENT_TARGET`, M13a shadow proc-macros, local ad-hoc `codesign`), wire full `TraceSession` / `finish_trace_and_upload_span` telemetry into `rustdoc_wrap.rs`, and add the M14c E2E test suite covering Darwin Mach-O doctests (1-exe + 0-exe), `shardc doctor` `cluster_clippy`, and `remote_rustdoc_test` / `remote_clippy` telemetry persistence.

**Edit:**
- `src/client/rustdoc_wrap.rs`
- `src/client/hydrate.rs`
- `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs` (new)

**Steps:**
1. In `src/client/hydrate.rs` (`format_hydration_reason`, lines 83–133):
   - Replace `"darwin_rustdoc_deferred_m14c"` with `"darwin_rustdoc_debuginfo_local"` => `"macOS rustdoc --test with debuginfo (runs locally)"`, and add `"shadow_proc_macro_cas_evicted"` => `"shadow proc-macro evicted from cache"` and `"shadow_svh_mismatch_local_fallback"` => `"shadow proc-macro SVH mismatch (runs locally)"`.
2. In `src/client/rustdoc_wrap.rs`:
   - **Darwin classification (`classify_rustdoc_test_args`):**
     - Remove the early `if is_darwin_target(effective_target) { return LocalOnly("darwin_rustdoc_deferred_m14c"); }` block (lines 317–319). Keep `is_remote_link_target_eligible(host_triple, effective_target, client_glibc, false, false, None, false)` right after (accepting `aarch64-apple-darwin` host+target, rejecting `x86_64-apple-darwin` or Linux->Darwin cross-OS).
     - Set `let is_darwin = crate::worker::toolchain::is_darwin_target(effective_target);` and `let mut darwin_link_arg_validator = crate::coordinator::validate::DarwinLinkArgValidator::default();` and `let mut external_framework_search_dirs: Vec<PathBuf> = Vec::new();`.
     - In Pass 2:
       - Reject `-g`: `if arg == "-g" { local_only!(if is_darwin { "darwin_rustdoc_debuginfo_local" } else { "unsupported_rustdoc_flag" }); }`.
       - In `-C` / `--codegen`: pass `is_darwin.then_some(&mut darwin_link_arg_validator)` as the 8th arg to `apply_remote_link_codegen_action`.
       - In `-L` / `--library-path` `framework=<d>`: if `!is_darwin` return `local_only!("unsupported_rustdoc_flag")`; if `d.is_empty()` return `local_only!("empty -L framework dir")`; push `lexical_normalize(&cwd.join(d))` (deduped) into `external_framework_search_dirs`, set `requires_external_native_linking = true;` (matching `classify.rs:1920`), and strip the flag from `normalized_args`.
     - Post-loop (after `strip_indices_and_remap`):
       - If `is_darwin`:
         - If `darwin_link_arg_validator.finish().is_err()` -> `local_only!("unsupported codegen flag")`.
         - If `debuginfo_enabled` -> `local_only!("darwin_rustdoc_debuginfo_local")`.
         - Force `-C debuginfo=0`:
           ```rust
           let insert_at = normalized_args
               .iter()
               .position(|a| a == "--")
               .unwrap_or(normalized_args.len());
           normalized_args.splice(
               insert_at..insert_at,
               ["-C".to_string(), "debuginfo=0".to_string()],
           );
           if insert_at <= input_rs_arg_idx {
               input_rs_arg_idx += 2;
           }
           ```
     - Wire `external_framework_search_dirs` into `ClassifiedRemote` (replacing `Vec::new()` at line 948).
   - **Local ad-hoc `codesign` (`materialize_single_doctest_exe`, lines 1056–1163):**
     - Import `maybe_codesign_staged_macho` from `crate::client::wrap_common`.
     - In BOTH the `output_blobs` branch (line 1084) AND the `staged_output_files` branch (line 1155), replace `tmp.into_temp_path().persist(dest)...` with:
       ```rust
       let tmp_path = tmp.into_temp_path();
       maybe_codesign_staged_macho(&tmp_path, true)?;
       tmp_path.persist(dest).map_err(|e| e.error)?;
       ```
   - **M13a Dual-Host Proc-Macro Shadowing & `min_macos_version_override` (`run_rustdoc_test_wrapper`):**
     - Mirror `src/client/wrap.rs:1425-1433`: resolve `min_macos_version_override` from `client_env.get("MACOSX_DEPLOYMENT_TARGET")` when `is_darwin_target(effective_target)` and pass `min_macos_version_override.as_deref()` into `DaemonSysrootRequest`.
     - Make `resolved_deps` mutable (`let mut resolved_deps = ...`).
     - Mirror `src/client/wrap.rs:1539-1613`: track `effective_host_triple`, `shadow_so_to_macos: HashMap<String, String>`, `shadow_worker_host: Option<String>`, `shadow_fallback_reason: Option<String>`.
     - When `resolved_deps.has_dylib_inputs && crate::worker::toolchain::is_darwin_target(effective_target)` and `matches!(dc.has_matching_host_worker(&config.client.coordinator_url, &toolchain.host_triple).await, Ok(Some(false)))`:
       - Call `dc.resolve_shadow_host_for_link(&config.client.coordinator_url, &toolchain.release, &toolchain.commit_hash, &toolchain.llvm_version, effective_target, true /* require_darwin_lld */, false /* require_darwin_dsymutil */, false /* require_clippy */, true /* require_rustdoc */).await`.
       - Run `resolve_shadow_proc_macros` + `apply_shadow_substitutions_to_resolved_deps`, populate `shadow_so_to_macos`, set `effective_host_triple = selection.worker_host_triple.clone()`, `shadow_worker_host = Some(...)`, and `if let Some(t) = trace.as_mut() { t.set_shadow_proc_macro_count(entries.len() as u32); }`.
     - Compute `min_worker_glibc` AFTER shadow substitution (so substituted `.so` entries carry `linked_glibc` from `apply_shadow_substitutions_to_resolved_deps` even on macOS where `client_glibc == None`).
     - Keep the **`resolved_deps.has_host_dylib_inputs() &&`** guard on `dc.has_matching_host_worker(&config.client.coordinator_url, &effective_host_triple)` (so pure-Rust macOS doctests with no proc-macro `.dylib` inputs proceed cleanly on Linux worker fleets; when `has_host_dylib_inputs()` is true and `Ok(Some(false))`, fall back with `shadow_fallback_reason.as_deref().unwrap_or("no_matching_host_worker")`).
     - Set `ExecuteRequest.host_triple = effective_host_triple.clone()`.
     - On `RemoteDaemonOutcome::MissingStubs { missing_stubs, stats }`:
       - Call `if let Some(t) = trace.as_mut() { t.merge_remote_stats(&stats); }`.
       - Mirror `src/client/remote_exec.rs:1195-1227`: if any digest in `missing_stubs` is in `shadow_so_to_macos`, call `dag_store.remove_shadow_mapping(macos_digest, worker_host)` and break to local fallback `"shadow_proc_macro_cas_evicted"`.
       - Otherwise (non-shadow missing stubs): capture `let out = missing_stub_wrap_output(&missing_stubs, &dag_store, true);`, call `if let Some(t) = trace.as_mut() { t.set_outcome("error", Some("missing_stubs".to_string())); }`, call `finish_trace_and_upload_span(trace, &out, config, cwd, &client_env, Some(&dc), false).await`, and return `Ok(1)`.
     - On `result.exit_code != 0` inside `Completed`: also check `(!shadow_so_to_macos.is_empty() || resolved_deps.has_shadow_tainted_inputs) && (stderr_indicates_crate_svh_mismatch(&rewritten_stderr) || stderr_indicates_crate_svh_mismatch(&rewritten_stdout))` -> break to local fallback `"shadow_svh_mismatch_local_fallback"` (matching `remote_exec.rs:1117-1129`).
   - **Telemetry (`TraceSession` + `finish_trace_and_upload_span`) in `run_rustdoc_test_wrapper`:**
     - Import `std::time::Instant`, `crate::client::shadow::{ShadowResolveContext, apply_shadow_substitutions_to_resolved_deps, resolve_shadow_proc_macros}`, `crate::client::trace::TraceSession`, and `WrapOutput`, `finish_trace_and_upload_span`, `start_trace_session_for_invocation`, `stderr_indicates_crate_svh_mismatch` from `crate::client::wrap_common`.
     - Add a concise helper `finish_rustdoc_local_fallback(trace, config, args, cwd, client_env, daemon, reason) -> anyhow::Result<i32>` so EVERY local fallback path records `trace.set_fallback(reason)`, times `run_local_rustdoc_with_hydration`, calls `trace.add_local_exec_ms(...)`, and calls `finish_trace_and_upload_span(trace, &WrapOutput { exit_code: rc, stdout: Vec::new(), stderr: Vec::new() }, config, cwd, client_env, daemon, false).await`.
     - Initialize `let mut trace = start_trace_session_for_invocation(config, args, None, false); if let Some(t) = trace.as_mut() { t.set_is_rustdoc_test(true); }` before line 1394 (capturing `trace_file` on the 4 pre-daemon fallbacks `non_utf8_critical_env`, `rustdoc_bootstrap_env`, `no_coordinator_url`, `daemon_unavailable`, passing `&HashMap::new()` before `client_env` is built), **and immediately after `let dc = ...;` succeeds at line 1433**, upgrade `trace` so `upload_build_telemetry` activates even when `trace_file` is unset:
       ```rust
       if trace.is_none() {
           trace = start_trace_session_for_invocation(config, args, Some(&dc), false);
           if let Some(t) = trace.as_mut() {
               t.set_is_rustdoc_test(true);
           }
       }
       ```
     - Populate `trace.set_target_triple_if_missing(&toolchain.host_triple)` right after `probe_driver_with_daemon_or_local` succeeds (before `classify_rustdoc_test_args`, matching `wrap.rs:1204-1206` so `LocalOnly` fallback spans also record the host target), then `trace.set_target_triple_if_missing(effective_target)`, `trace.set_link_mode(match link_mode { LinkMode::ClientVirtualSysroot => Some("client_virtual_sysroot"), LinkMode::WorkerNativeLibc => Some("worker_native_libc"), LinkMode::None => None })`, and `trace.set_input_files(collected.input_manifest.len() as u32)`.
     - Bind `stats` in ALL three `RemoteDaemonOutcome` arms (`MissingStubs`, `Fallback`, `Completed`) and `from_action_cache` in `Completed`, calling `if let Some(t) = trace.as_mut() { t.merge_remote_stats(&stats); }` at the top of each arm before any retries.
     - Route the post-run `unmerged_special_test_args` fallback (line 2017) through `finish_rustdoc_local_fallback(..., "unmerged_special_test_args").await`.
     - On remote compile error (`result.exit_code != 0` without fallback): call `trace.set_outcome(if from_action_cache { "remote_hit" } else { "remote_miss" }, None)`, combine `rewritten_stdout` + `rewritten_stderr` (inserting `b'\n'` when both are non-empty and `rewritten_stdout` does not end with `b'\n'`) into `trace.set_telemetry_stderr(...)`, and call `finish_trace_and_upload_span` with `WrapOutput { exit_code: result.exit_code, stdout: Vec::new(), stderr: Vec::new() }`.
     - On remote compile success (`result.exit_code == 0`): set `trace.set_outcome(if from_action_cache { "remote_hit" } else { "remote_miss" }, None)`, execute local doctests, record `trace.add_local_exec_ms(...)`, call `finish_trace_and_upload_span` with `WrapOutput { exit_code: 0, stdout: Vec::new(), stderr: Vec::new() }` (so a failing user test assertion after successful remote compile records `CrateOutcomeRemoteHit`/`RemoteMiss` + `offload_category = "remote_rustdoc_test"`, NOT `CrateOutcomeCompileError`!), and return `Ok(test_exit_code)` to Cargo!
   - Update unit tests in `src/client/rustdoc_wrap.rs`:
     - Update `classify_rustdoc_test_args_rejects_forbidden_flags_and_darwin` -> split/update to verify `aarch64-apple-darwin` host+target (with `client_glibc = None`, mirroring real macOS hosts) succeeds with injected `-C debuginfo=0`, accepts `-L framework=/opt/fw` (populates `external_framework_search_dirs`, sets `requires_external_native_linking = true`, stripped from `normalized_args`), accepts valid Darwin `-C link-arg=-Wl,-dead_strip`, rejects `-C debuginfo=2` and `-g` with `LocalOnly("darwin_rustdoc_debuginfo_local")`, accepts `-C debuginfo=2 -C debuginfo=0` (last flag wins!), and rejects `x86_64-apple-darwin` or Linux->Darwin cross-OS with `LocalOnly("ineligible_remote_link_target")`.
3. Create `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs` (`#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]`):
   - **Test 1 (`m14c_e2e_darwin_macho_rustdoc_linking_and_zero_exe`):**
     - Checks if the host toolchain has `aarch64-apple-darwin` target stdlib installed (`discover_toolchains()` entry with `target_triples.contains("aarch64-apple-darwin") && supports_darwin_lld_linking && rustdoc_supported`); if absent, logs a clear message and returns early (matching `tests/m13b2_darwin_macho_linking_e2e.rs` — on `big-server-vm`, `aarch64-apple-darwin` IS installed and runs live!).
     - Builds a Darwin base `.tbd` sysroot using `shardc::client::sysroot::darwin::build_darwin_base_sysroot_from_sdk_dir` + `LIBSYSTEM_TBD_V4` (using Darwin's two-mount `input_manifest` layout: `sysroot/sdk` as `InputKind::TreeBundle` + `sysroot/metadata.json` as `InputKind::Regular`, matching `tests/m13b2_darwin_macho_linking_e2e.rs:897-900`), spawns the worker via `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(SHARDC_BIN)))`, and reads outputs using the inline-or-CAS `fetch_output_bytes(&mut cas, &inline_blobs, output)` pattern from `tests/m14b2_rustdoc_backend_e2e.rs:475-487`.
     - Compiles an `aarch64-apple-darwin` `.rlib` with `tc.rustc_bin --target aarch64-apple-darwin` and submits two `DriverKind::RustdocTest` `LinkMode::ClientVirtualSysroot` `ExecuteRequest`s with `target_triple = "aarch64-apple-darwin"`, `-C debuginfo=0`, and NO `--target` in `normalized_args` (worker injects `--target`):
       1. Runnable Edition 2021 standalone doctest crate (links `libstd` against `LIBSYSTEM_TBD_V4`): asserts `exit_code == 0`, `doctest-manifest.json` present and valid (`executables.len() == 1`), and downloaded `doctests/0/rust_out` passes `validate_macho_arm64_executable_header`!
       2. 0-executable Darwin doctest crate (`compile_fail` + `ignore` only): asserts `exit_code == 0`, `result.outputs.len() == 1` (`doctest-manifest.json` only), `manifest.executables.is_empty()`!
   - **Test 2 (`m14c_e2e_doctor_cluster_clippy_readiness`):**
     - Uses a multi-tenant HTTPS Coordinator + Tenant/Worker tokens (mirroring `tests/m9e1_onboarding_cli_e2e.rs:808-918`, exercising real anonymized `GetClusterStatus` where `ClusterStatus.supports_auto_install` carries the auto-install signal) and mock workers whose `WorkerRegister.toolchains` match the host's probed `local_tc.info` (`host_triple`, `target_triples`, `commit_hash`). Disconnects the previous mock worker (and waits for `GetClusterStatus` to observe 0 workers, or uses a fresh Coordinator per subcase) between subcases:
       1. Worker with matching `clippy_supported = true, rustdoc_supported = true` -> runs `shardc doctor --json`, asserts `cluster_clippy` status is `"pass"` and detail contains `"clippy=1, rustdoc=1"`.
       2. Worker with `clippy_supported = false, auto_install_toolchains = false` -> runs `shardc doctor --json`, asserts `cluster_clippy` status is `"warn"` and `ok == true`.
       3. Worker with `clippy_supported = false, auto_install_toolchains = true` -> runs `shardc doctor --json`, asserts `cluster_clippy` status is `"pass"` and detail contains `"auto_install=true"`.
   - **Test 3 (`m14c_e2e_telemetry_remote_rustdoc_test_and_clippy_persistence`):**
     - Uses a multi-tenant HTTPS Coordinator with TLS PKI, SQLite `auth_db_path`, and `AuthRole::Tenant` + `AuthRole::Worker` tokens (required so `daemon::upload_build_report` uploads via authenticated transport, mirroring `tests/m10b_build_telemetry_e2e.rs:812-890`) + real Linux Worker spawned via `run_worker_with_shutdown_with_driver_exe(..., Some(PathBuf::from(SHARDC_BIN)))` (and `SANITIZED_ENV_VARS` stripping `SHARDC_TELEMETRY`, `SHARDC_BUILD_ID`, `CARGO_TARGET_*_RUNNER`, `SHARDC_REMOTE_RUSTDOC_*`, `SHARDC_REMOTE_CLIPPY`, `RUSTDOCFLAGS`, `RUSTC_BOOTSTRAP`).
     - Runs a real `shardc cargo test --doc` with `upload_build_telemetry = true` (do NOT pass `SHARDC_BUILD_ID` — `cargo_cmd.rs` generates a fresh session UUID and `FinishBuild` synchronously uploads `ReportBuild` before `shardc cargo` exits, where Coordinator assigns a `"bld_..."` ID). Calls `ListBuilds`, finds the build whose `command` contains `"--doc"`, calls `GetBuild(summary.build_id)`, and asserts:
       - `command` contains `"--doc"`,
       - `offload_category_counts["remote_rustdoc_test"] >= 1`,
       - at least one stored span has `kind == CrateKindProto::CrateKindRustdocTest as i32` and `offload_category == "remote_rustdoc_test"`.
     - When host has `clippy-driver`, also runs a real `shardc cargo clippy` with `upload_build_telemetry = true`, locates its build via `ListBuilds` (`command` contains `"clippy"`), calls `GetBuild(summary.build_id)`, and asserts `offload_category_counts["remote_clippy"] >= 1` and at least one span has `kind == CrateKindProto::CrateKindClippy as i32`.

**Tests:**
- Updated unit tests in `src/client/rustdoc_wrap.rs` (Darwin classification, `-C debuginfo=0` injection, `-C debuginfo=2`/`-g` fallback, `-L framework=`, `DarwinLinkArgValidator`)
- `m14c_macos_rustdoc_doctor_telemetry_e2e::m14c_e2e_darwin_macho_rustdoc_linking_and_zero_exe`
- `m14c_macos_rustdoc_doctor_telemetry_e2e::m14c_e2e_doctor_cluster_clippy_readiness`
- `m14c_macos_rustdoc_doctor_telemetry_e2e::m14c_e2e_telemetry_remote_rustdoc_test_and_clippy_persistence`
- Full regression suite: `m14a_remote_clippy_e2e`, `m14b2_rustdoc_backend_e2e`, `m14b3_remote_rustdoc_e2e`, `m13b2_darwin_macho_linking_e2e`, `m13d_macos_polish_and_dsym_e2e`, `m9e1_onboarding_cli_e2e`, `m15a_admin_telemetry_e2e`, `scripts/test_packaging.sh`.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` passes.
  - `cargo test --test m14c_macos_rustdoc_doctor_telemetry_e2e` passes (3/3).
  - `cargo test --test m14b3_remote_rustdoc_e2e` passes (2/2).
  - `cargo test --test m14b2_rustdoc_backend_e2e` passes (3/3).
  - `cargo test --test m14a_remote_clippy_e2e` passes (3/3).
  - `cargo test --test m9e1_onboarding_cli_e2e` passes.
  - `cargo test --test m13b2_darwin_macho_linking_e2e` passes.
  - `cargo test --test m13d_macos_polish_and_dsym_e2e` passes.

**Commit:** `feat(m14c): enable macOS Darwin rustdoc --test, shadow proc-macros, telemetry, and M14c E2E`
