# Plan M14b-2: Coordinator & Worker `rustdoc --test` Backend (Linux)

**Summary:** Implements Milestone **M14b-2** of [`docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md`](DESIGN_M14_CLIPPY_AND_RUSTDOC.md): adds full server-side and sandboxed worker support for advertising, validating, compiling, linking, and capturing `DRIVER_KIND_RUSTDOC_TEST` actions without executing user doctests inside the worker sandbox. Uses stable `--test-runtool` (`shardc-doctest-capture`) with `emit/` unmounted inside `bwrap` and host-side confined consolidation into a validated, arg-free `emit/doctest-manifest.json` (detecting merged vs standalone runners directly from validated binary bytes across Rust 1.88–1.100), optional `RUSTDOC_MERGE_FORCE_MERGED` with clean unmergeable retry, non-retryable `JobLinkFallback` on unmerged `should_panic`, multi-invocation `lld` boost IPC, `stdout`+`stderr` missing-lib detection, and `rustdoc_supported` plumbing across Coordinator, Worker, discovery cache, and client capabilities.

## Prerequisites
- Base commit: `dd1c7cb` (`main` after M14a merge + M11e discovery cache schema v2 + M11f).
- Build/test host: `sebastien@big-server-vm` under local + remote `flock` (`rsync -rlpDc --delete --exclude "/.git" --exclude "/target*" --exclude "/.claude" --exclude "/m11*" --exclude "/release-main"`). **Never** run `cargo`/`rustc` locally on `ragnarok`.

## Read First
- `docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md` — §2, §3.1, §3.3, §4 (`D14-1`, `D14-4`–`D14-7`), §5 (Resolved #1–#4), §6 (`M14b-2`).
- `proto/shardc.proto` — `ToolchainInfo` (L11–26), `DriverKind` / `RustdocMergeMode` (L60–69), `ExecuteRequest` (L317–351), `JobLinkFallback` (L613–617).
- `src/action_key.rs` — `request_requires_clippy` (L33), `request_is_linked_binary` / `should_skip_action_cache` (L257–278), `compute_action_key` (L307–383).
- `src/coordinator/validate.rs` — `FORBIDDEN_ENV_KEYS_UPPER` / `FORBIDDEN_ENV_PREFIXES_UPPER` (L120–175), `validate_execute_request_args_and_env` (L182–210), `DarwinLinkArgValidator` (L520), `validate_codegen_value` (L692–778), `validate_l_search_path` (L797–815), `validate_positional_arg` (L922–938), `validate_normalized_args` (L940–1158), `validate_normalized_env` (L1160–1234).
- `src/coordinator/state.rs` — `RustWaiterSpec` (L860–877), `insert_queue_waiter_locked` (L1700), `try_assign_job` auto-install eligibility (L2440–2473), `CanonicalToolchainKey` (L3856–3915), `toolchain_matches_spec` (L5438–5472), `worker_matches_spec` (L5517–5603), `matches_requirements` (L5684–5720), `waiter_matches_worker` (L5772–5793).
- `src/worker/toolchain.rs` (`DiscoveredToolchain` L176, `probe_clippy_for_toolchain` L276, `probe_rustc_binary_in_dir` L428, `merge_into_existing` L477) & `src/worker/discovery_cache.rs` (L15, L59–135, L190–197, L394–404, L627–657, L725–758, L1062).
- `src/worker/lld_driver.rs` (`LLD_DRIVER_BIN_NAME` L20, `ensure_lld_driver_symlink` L79–125).
- `src/worker/bwrap.rs` (`BwrapMountSpec` L19–46, `build_bwrap_rustc_command` L1081–1311).
- `src/worker/executor.rs` (`ExecutionContext` L178–195, `collect_emit_dir_entries` L2067–2112, non-ns `--remap-path-prefix` L2367, `-C linker` splice L2389, `bwrap` env L2566, non-ns env L2682, `lld_boost_listener` L3589–3615, OOM/stderr norm & link-fallback L3677 & L3763–3827, output collection & `enforce_os_dt_needed` / ELF checks L4195–4465).
- `src/worker/runner.rs` (`aggregate_toolchain_infos` L2209–2277, `snapshot_toolchain_infos` L2271, `spawn_plugin_warmup_task` L2293/2382/2904, startup symlinks L2760–2835, `InstallToolchain` L3855–3870, `run_assigned_job` L5514, `MatchedToolchain` L6539–6548, `find_matching_toolchain_inner` L6574–6659).
- `src/client/daemon.rs` (`ResolveShadowHost` L448, `ClusterCapabilities` L1135–1206, `best_eligible_worker_speed` L1295–1359) & `src/client/shadow.rs` (`select_shadow_worker_host_for_link` L49–120).

## What It Is, and What It Is Not
- **What works when done:**
  1. Workers discover `<sysroot>/bin/rustdoc`, create the multi-call `shardc-doctest-capture` symlink at startup, advertise `ToolchainInfo.rustdoc_supported = true` (cached in `discovery_cache.rs` schema v3 with `rustdoc_bin_fp`), and verify `rustdoc -V` in `deploy/Dockerfile.worker` + `scripts/test_packaging.sh`.
  2. Coordinator validates `DriverKind::RustdocTest` with a strict `rustdoc` flag + `--test-args` allowlist, enforces `--test` present before `"--"`, `link_mode != NONE`, `--target` absent from `normalized_args`, `RUSTDOC*`/`RUSTDOCFLAGS` and `RUSTC_BOOTSTRAP` forbidden in `normalized_env`, matches `rustdoc_supported` workers (and skips pre-M14b-2 workers on auto-install), and preserves `rustdoc_supported` in anonymized multi-tenant `ClusterStatus`.
  3. Worker executes `<sysroot>/bin/rustdoc` inside `bwrap` (with `emit/` **unmounted** and a separate `/__shardc__/capture` staging dir) and non-sandboxed test mode (skipping `--remap-path-prefix` injection), injecting `--test-runtool <capture_bin>` and handling multi-invocation `lld` boost IPC + `stdout`/`stderr` normalization & missing-lib detection.
  4. Host worker consolidates captured binaries via `safe_fs::open_confined_regular_file` (rejecting symlinks/subdirs/unexpected files, enforcing count/size caps and ELF/Mach-O header validation), detects `is_merged` host-side from validated binary bytes (`RUSTDOC_DOCTEST_BIN_PATH` + `No rustdoc doctest environment variable provided`), sorts deterministically into `emit/doctests/<n>/rust_out`, and writes arg-free `emit/doctest-manifest.json` (always written, including 0-executable crates).
  5. Optional `RUSTDOC_MERGE_FORCE_MERGED` injects `-Z unstable-options --merge-doctests=yes` (+ `RUSTC_BOOTSTRAP=1` on non-nightly) with clean capture-staging reset and 1x default-mode retry on merge failure / Rust < 1.95; unmerged `should_panic` returns non-retryable `JobLinkFallback { reason: "unmerged_should_panic_doctest" }`.
  6. Client `ClusterCapabilities.has_rustdoc_worker`, `best_eligible_worker_speed`, and `select_shadow_worker_host_for_link(..., require_rustdoc)` plumb `rustdoc_supported`.
  7. Real Coordinator + Worker integration test suite (`tests/m14b2_rustdoc_backend_e2e.rs`) exercises Edition 2024 merged, Edition 2021 standalone, `compile_fail` + `no_run` + `ignore` + 0-executable crate, `RUSTDOC_MERGE_FORCE_MERGED`, unmerged `should_panic` `LinkFallbackEvent`, Action Cache (`ClientVirtualSysroot` hit vs `WorkerNativeLibc` bypass), and security rejections.
- **Out of scope:**
  - Client `shardc-rustdoc` wrapper submission, doc-comment `env!()` scanning, and local doctest execution runner (`M14b-3`).
  - macOS Apple Silicon Darwin Mach-O doctest linking, `CrateKindProto::CRATE_KIND_RUSTDOC_TEST`, and `shardc doctor` / telemetry polish (`M14c`).
  - `InstallToolchain.require_rustdoc` (not needed — `rustup --profile minimal` installs `rustc`, which always bundles `<sysroot>/bin/rustdoc`).

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| **D14-1** | `DriverKind::RustdocTest` & `RustdocMergeMode` already in proto & Action Key (`b5a72cb`). |
| **D14-4** | Stable `--test-runtool` (`shardc-doctest-capture`) with lock-free atomic capture + `emit/` unmounted inside `bwrap` + host-side confined consolidation + host-side binary marker detection for `is_merged` + optional `RUSTDOC_MERGE_FORCE_MERGED` with clean retry. |
| **D14-5** | Unmerged `should_panic` returns non-retryable `JobLinkFallback` (`"unmerged_should_panic_doctest"`). |
| **D14-6** | `ClientVirtualSysroot` caches doctest executables + manifest; `WorkerNativeLibc` bypasses Action Cache (already enforced by `action_key::should_skip_action_cache`). |
| **Resolved #1** | Strict stable default (`RUSTDOC_MERGE_DEFAULT`, zero `RUSTC_BOOTSTRAP=1`); `RUSTDOC_MERGE_FORCE_MERGED` injects `RUSTC_BOOTSTRAP=1` on non-nightly only. |

## Versions
No new Cargo crates or external dependencies.

## Phase Dependency Graph
```
  [14b2.1: Proto (rustdoc_supported) + doctest manifest schema + action_key rustdoc validators + Dockerfile + struct literals]
             │
     ┌───────┼────────────────┐
     ▼       ▼                ▼
  [14b2.2] [14b2.3]        [14b2.4]         (3-way parallel; zero Edit-list overlap!)
  Coord    Worker capture   Client caps &
  val/sch  bwrap/exec/run   shadow plumbing
     └───────┼────────────────┘
             ▼
  [14b2.5: Real Coordinator + Worker E2E suite — tests/m14b2_rustdoc_backend_e2e.rs]
```

---

## Phase `14b2.1`: Protocol (`rustdoc_supported`), Shared Doctest Manifest Schema, `rustdoc` Validators, Packaging & Struct Literals

- **Goal:** Add `ToolchainInfo.rustdoc_supported = 15`, shared `src/doctest.rs` manifest schema + host-side merged-binary detector, `action_key.rs` `rustdoc` helpers & `--test-args` validator, `Dockerfile.worker` `rustdoc -V` verification, and mechanically initialize `rustdoc_supported: false` on all existing `ToolchainInfo` literals.
- **Edit:**
  - `proto/shardc.proto`
  - `src/lib.rs`
  - `src/doctest.rs` (new file)
  - `src/action_key.rs`
  - `deploy/Dockerfile.worker`
  - `scripts/test_packaging.sh`
  - Mechanical `ToolchainInfo` literal updates ONLY (`rustdoc_supported: false`; in `src/worker/discovery_cache.rs`, also add `#[serde(default)] rustdoc_supported: bool` to `CachedToolchainInfo` + both `From` impls until `14b2.3` completes schema v3 + `rustdoc_bin_fp`):
    - `src/client/cargo_cmd.rs`, `src/client/daemon.rs`, `src/client/onboard.rs`, `src/client/shadow.rs`, `src/client/wrap.rs`
    - `src/coordinator/service.rs`, `src/coordinator/state.rs`
    - `src/worker/discovery_cache.rs`, `src/worker/runner.rs`, `src/worker/toolchain.rs`
    - `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m13b1_sysroot_abstraction_e2e.rs`, `tests/m13d_macos_polish_and_dsym_e2e.rs`, `tests/m14a_remote_clippy_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/trial_budget_e2e.rs`

### Contracts

#### `proto/shardc.proto`
- `ToolchainInfo` (L25): add `bool rustdoc_supported = 15;`.

#### `src/doctest.rs` (exported via `pub mod doctest;` in `src/lib.rs`)
```rust
pub const DOCTEST_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const DOCTEST_MANIFEST_FILENAME: &str = "doctest-manifest.json";
pub const DOCTEST_OUTPUT_SUBDIR: &str = "doctests";
pub const DOCTEST_CAPTURE_BIN_NAME: &str = "shardc-doctest-capture";
pub const ENV_DOCTEST_CAPTURE_DIR: &str = "SHARDC_DOCTEST_CAPTURE_DIR";
pub const MAX_CAPTURED_DOCTEST_BINS: usize = 512;
pub const MAX_CAPTURED_DOCTEST_BIN_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CAPTURED_DOCTEST_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const UNMERGED_SHOULD_PANIC_FALLBACK_REASON: &str = "unmerged_should_panic_doctest";

/// Arg-free manifest written by the host worker into `emit/doctest-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctestManifest {
    pub schema_version: u32,
    pub executables: Vec<DoctestExecutableEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctestExecutableEntry {
    /// Strict canonical relative path: `doctests/<index>/rust_out`.
    pub rel_path: String,
    /// `true` for rustdoc merged `libtest` runner binaries; `false` for standalone binaries.
    pub is_merged: bool,
    /// Lowercase 64-hex-char BLAKE3 digest of the executable bytes.
    pub digest: String,
}

/// Validates a `DoctestManifest`:
/// - `schema_version == DOCTEST_MANIFEST_SCHEMA_VERSION`
/// - `executables.len() <= MAX_CAPTURED_DOCTEST_BINS`
/// - Every `rel_path` strictly matches `doctests/<decimal_index>/rust_out` (with no leading zeros
///   except `"0"`, unique across entries)
/// - Every `digest` passes `crate::cas::CasStore::validate_digest(&entry.digest)` (strict 64-char
///   lowercase hex).
pub fn validate_doctest_manifest(manifest: &DoctestManifest) -> Result<(), String>;

/// Host-side detection of whether a validated ELF/Mach-O doctest executable is a rustdoc
/// merged `libtest` runner by checking for both hardcoded runner string markers in `.rodata`
/// (`RUSTDOC_DOCTEST_BIN_PATH` and `No rustdoc doctest environment variable provided`).
/// Empirically verified across Rust 1.88–1.100 even under `-C strip=symbols`.
pub fn binary_bytes_indicate_merged_doctest(bytes: &[u8]) -> bool;

/// Returns `true` if `stdout` or `stderr` contains rustdoc's unmerged `should_panic` failure marker
/// (`Test executable succeeded, but it's marked` + `should_panic`).
pub fn output_indicates_unmerged_should_panic(stdout: &[u8], stderr: &[u8]) -> bool;

/// Returns `true` if `stdout` or `stderr` indicates `--merge-doctests=yes` failed due to
/// an unmergeable doctest or an older rustdoc (< 1.95) not recognizing `--merge-doctests`.
pub fn output_indicates_merge_doctests_error(stdout: &[u8], stderr: &[u8]) -> bool;
```

#### `src/action_key.rs`
```rust
pub fn request_requires_rustdoc(req: &ExecuteRequest) -> bool {
    req.driver_kind == crate::proto::DriverKind::RustdocTest as i32
}

pub fn request_rustdoc_merge_mode(req: &ExecuteRequest) -> crate::proto::RustdocMergeMode {
    crate::proto::RustdocMergeMode::try_from(req.rustdoc_merge_mode)
        .unwrap_or(crate::proto::RustdocMergeMode::RustdocMergeDefault)
}

/// Returns `true` when `rustc_release` supports stable `rustdoc --remap-path-prefix`
/// (parsed `(major, minor) >= (1, 98)` — accepts `1.98.0`, `1.99.1`, `1.100.0-nightly`,
/// while rejecting pre-1.98 stable AND pre-1.98 nightly where `-Z unstable-options` is required).
pub fn rustdoc_supports_remap_path_prefix(rustc_release: &str) -> bool;

/// Validates a single `--test-args` value string using a strict stateful `libtest` allowlist.
/// - Empty or ASCII-space-only string: returns `Ok(())` (matches empty `--test-args ""` / no extra args).
/// - Rejects any char `c` where `c.is_control()` OR `(c.is_whitespace() && c != ' ')` (blocks
///   Unicode whitespace smuggling like `\u{3000}` / `\u{00A0}` that `rustdoc`'s `str::split_whitespace()`
///   would split into extra flags!) OR `matches!(c, '\'' | '"' | '\\')`.
/// - Splits on `' '`, ignoring empty segments, then parses sequentially:
///   - 0-arg flags: `--nocapture`, `--show-output`, `--ignored`, `--include-ignored`, `--exact`, `--list`, `--quiet`
///   - `--skip` (next token or `=<tok>`): non-empty safe filter token
///   - `--format` (next token or `=<val>`): strictly `pretty | terse | json`
///   - `--color` (next token or `=<val>`): strictly `auto | always | never`
///   - `--test-threads` (next token or `=<n>`): non-empty ASCII digits ONLY (`n.bytes().all(|b| b.is_ascii_digit())`,
///     rejecting `"+4"`), parsed `u32` in `1..=1024`
///   - Safe filter token (positional): non-empty, does NOT start with `'-'` or `'@'`,
///     contains NO `'/'`, `'\\'`, or `".."`
/// - Any other flag/token is rejected.
pub fn validate_rustdoc_test_args(val: &str) -> Result<(), String>;
```

### Steps
1. Add `bool rustdoc_supported = 15;` to `ToolchainInfo` in `proto/shardc.proto`.
2. Create `src/doctest.rs` and declare `pub mod doctest;` in `src/lib.rs`:
   - Implement `binary_bytes_indicate_merged_doctest` checking for BOTH `b"RUSTDOC_DOCTEST_BIN_PATH"` and `b"No rustdoc doctest environment variable provided"`.
   - Implement `output_indicates_unmerged_should_panic`: search lossy UTF-8 of `stdout` and `stderr` for `"Test executable succeeded, but it's marked"` AND `"should_panic"`.
   - Implement `output_indicates_merge_doctests_error`: search lossy UTF-8 of `stdout` and `stderr` for `"Unrecognized option: 'merge-doctests'"` OR `"could not merge"` OR `"cannot be merged"` OR `"failed to merge doctests"`.
   - Implement `validate_doctest_manifest` using `crate::cas::CasStore::validate_digest(&entry.digest)`.
3. Add `request_requires_rustdoc`, `request_rustdoc_merge_mode`, `rustdoc_supports_remap_path_prefix`, and `validate_rustdoc_test_args` to `src/action_key.rs`.
4. Update `deploy/Dockerfile.worker` (right after `clippy-driver" -V` at L69): add `&& "$(rustc --print sysroot)/bin/rustdoc" -V \` and update `scripts/test_packaging.sh` Check 5 (right after the `clippy-driver` check at L603) to assert `'rustdoc" -V'`.
5. Mechanically add `rustdoc_supported: false` to all existing `ToolchainInfo` struct literals across the 33 files listed in **Edit** (and add `#[serde(default)] rustdoc_supported: bool` to `CachedToolchainInfo` in `src/worker/discovery_cache.rs` temporarily so it compiles cleanly until `14b2.3` completes schema v3).

### Tests
- `doctest::tests::manifest_validation_binary_marker_and_error_detectors` (verifies valid 0-exe and N-exe manifests, rejects traversal/bad paths/duplicate paths/bad schema/uppercase hex digest/over-cap, verifies `binary_bytes_indicate_merged_doctest` requires BOTH markers, verifies `output_indicates_unmerged_should_panic` and `output_indicates_merge_doctests_error`).
- `action_key::tests::validate_rustdoc_test_args_and_remap_version_checks` (accepts empty `""`, `"   "`, `--nocapture`, `--show-output`, `--exact my_mod::test_fn`, `--skip slow`, `--skip=slow`, `--format=json`, `--format terse`, `--color always`, `--test-threads 1`, `--test-threads=4`, `--ignored`, `--include-ignored`, `--list`, `--quiet`; rejects `"foo\u{3000}--logfile=evil.txt"` Unicode whitespace smuggling, `"foo\u{00A0}--nocapture"`, `"foo\t--nocapture"`, `"--test-threads=+4"`, `--logfile=/tmp/x`, `-Z unstable-options`, `--report-time`, `--test-threads=0`, `--test-threads=9999`, `--format=junit`, `--skip -x`, `../escape`, `/etc/passwd`, `@rsp`, quotes/backslashes, control chars; verifies `rustdoc_supports_remap_path_prefix` rejects `1.88.0`, `1.95.0`, `1.95.0-nightly`, `1.97.9` and accepts `1.98.0`, `1.99.1`, `1.100.0-nightly`).

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- doctest::tests action_key::tests` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
  - `bash scripts/test_packaging.sh` passes.
- **Commit:** `feat(m14b2): add rustdoc_supported proto, DoctestManifest schema, rustdoc validators, and Dockerfile check`

---

## Phase `14b2.2`: Coordinator `DriverKind::RustdocTest` Validation, Worker Matching & Anonymized Status

- **Goal:** Enable and strictly validate `DriverKind::RustdocTest` in the Coordinator (`rustdoc` arg + `--test-args` allowlist, `RUSTDOC*`/`RUSTDOCFLAGS`/`RUSTC_BOOTSTRAP` env ban, `link_mode != NONE`), match `rustdoc_supported` workers (with auto-install gating), and preserve `rustdoc_supported` in multi-tenant `CanonicalToolchainKey`.
- **Edit:**
  - `src/coordinator/validate.rs`
  - `src/coordinator/state.rs`

### Steps
1. **`src/coordinator/validate.rs`:**
   - In `FORBIDDEN_ENV_KEYS_UPPER` (`L120–159`): add `"RUSTDOC"` and `"RUSTDOCFLAGS"`.
   - In `FORBIDDEN_ENV_PREFIXES_UPPER` (`L161`): add `"RUSTDOC_"` (blocks `RUSTDOC_DOCTEST_BIN_PATH` and any other `RUSTDOC_*` across ALL `DriverKind`s!).
   - In `validate_execute_request_args_and_env` (`L182–210`):
     - Remove the M14a `DriverKind::RustdocTest` rejection.
     - Allow `merge_mode != RustdocMergeDefault` ONLY when `driver_kind == DriverKind::RustdocTest`.
     - Enforce `if driver_kind == DriverKind::RustdocTest && link_mode == LinkMode::None { return Err("DRIVER_KIND_RUSTDOC_TEST requires link_mode != LINK_MODE_NONE".into()); }`.
     - Dispatch arg validation: when `driver_kind == DriverKind::RustdocTest`, call `validate_rustdoc_normalized_args(&req.normalized_args, &req.rustc_release, link_mode, &req.target_triple)?`; else keep existing `validate_normalized_args(&req.normalized_args, link_mode, &req.target_triple)?`.
   - Implement `pub fn validate_rustdoc_normalized_args(args: &[String], rustc_release: &str, link_mode: LinkMode, target_triple: &str) -> Result<(), String>`:
     - Mirror `validate_normalized_args` (`L945–971`): reject `has_forbidden_control_chars(arg)` and `arg.starts_with('@')` on every arg; compute `let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);`, `let mut darwin_link_arg_state = DarwinLinkArgValidator::default();`, `let mut after_double_dash = false;`, `let mut saw_test = false;`.
     - Handle `"--"` (`if !after_double_dash && arg == "--" { after_double_dash = true; i += 1; continue; }`), and `if after_double_dash || !arg.starts_with('-') { validate_positional_arg(arg)?; i += 1; continue; }` (so `--test` is ONLY recognized **before** `"--"`, and `-- src/lib.rs` works cleanly!).
     - Allowed 0-arg flags (before `"--"`): `"--test"` (sets `saw_test = true`), `"--display-doctest-warnings"`, `"--document-private-items"`, `"--document-hidden-items"`.
     - Allowed value-taking flags (using existing `take_short_flag_val` / `take_long_flag_val`):
       - `-C` / `--codegen`: call `validate_codegen_value(val, link_mode, is_darwin, &mut darwin_link_arg_state)?`.
       - `-L` / `--library-path`: call `validate_l_search_path(val, link_mode, is_darwin)?`.
       - `--extern`: exact same canonical-root check as `validate_normalized_args` (`L1065–1088`).
       - `--remap-path-prefix`: require `crate::action_key::rustdoc_supports_remap_path_prefix(rustc_release)`, split `rsplit_once('=')`, and require `is_under_canonical_root(from)` (matching `L1091–1103`).
       - `--test-args`: call `crate::action_key::validate_rustdoc_test_args(val)?`.
       - `-W` / `--warn`: reject `val.is_empty() || val == "help" || val == "=help"` (matching `L1017–1024`, `L1106–1113`).
       - `-A`, `-D`, `-F`, `--allow`, `--deny`, `--forbid`, `--force-warn`: reject `val.is_empty() || val == "help" || val == "=help"`.
       - `--cap-lints`: require `matches!(val, "allow" | "warn" | "deny" | "forbid")`.
       - `--diagnostic-width`: require `!val.is_empty() && val.bytes().all(|b| b.is_ascii_digit())` and `val.parse::<u32>().is_ok_and(|n| n > 0)`.
       - `--crate-type`: require `!val.is_empty() && !val.split(',').any(str::is_empty)` (matching `L1135–1140`).
       - Remaining long flags (`--crate-name`, `--edition`, `--crate-version`, `--cfg`, `--check-cfg`, `--error-format`, `--json`, `--color`): require `!val.is_empty()` (matching `validate_normalized_args` `L1116–1145`).
     - Anything else (including `-Z`, `--target`, `--remap-path-scope`, `--persist-doctests`, `--no-run`, `--merge-doctests`, `--test-runtool`, `--test-runtool-arg`, `--test-builder`, `--test-builder-wrapper`, `--test-run-directory`, `--out-dir`, `--emit`, `-o`, `-l`, `--sysroot`, `--html-*`, `--markdown-*`, `--extend-css`, `--index-page`, `-O`, `-g`, `-v`, `--verbose`, unknown `-...` flags) -> `Err(...)`!
     - After loop: require `saw_test` (`"DRIVER_KIND_RUSTDOC_TEST requires --test"`) and `if is_darwin && link_mode == LinkMode::ClientVirtualSysroot { darwin_link_arg_state.finish()?; }`.
   - In `validate_normalized_env` (`L1160–1234`):
     - When `driver_kind == DriverKind::RustdocTest`, also reject `key.eq_ignore_ascii_case("RUSTC_BOOTSTRAP")` (`"RUSTC_BOOTSTRAP is not allowed in DRIVER_KIND_RUSTDOC_TEST normalized_env"`).
2. **`src/coordinator/state.rs`:**
   - Add `require_rustdoc: bool` to `RustWaiterSpec` (`L860`), populated in `insert_queue_waiter_locked` (`L1700`) via `crate::action_key::request_requires_rustdoc(req)`.
   - Add `rustdoc_supported: bool` to `CanonicalToolchainKey` (`L3856–3915`: struct, `from_proto`, `to_proto`).
   - Add `require_rustdoc: bool` to `toolchain_matches_spec` (`L5438`, enforcing `(!require_rustdoc || tc.rustdoc_supported)`) and `worker_matches_spec` (`L5517`); update callers: `worker_supports_parallel_frontend` (`L5485` -> `false`), `try_assign_bitcode_shard0_with_access` (`L3208` -> `false`), `matches_requirements` (`L5698` -> `request_requires_rustdoc(req)`), `waiter_matches_worker` (`L5772` -> `spec.require_rustdoc`), and the 4 unit-test calls to `toolchain_matches_spec` (`L10919..`).
   - In `try_assign_job` auto-install candidate selection (`L2457–2463`, **OUTSIDE** the `match req.link_mode` block — mirroring `if requires_host_abi`, so it applies to BOTH `WorkerNativeLibc` and `ClientVirtualSysroot`!): compute `let require_rustdoc = crate::action_key::request_requires_rustdoc(req);` and add `if require_rustdoc && !w.toolchains.is_empty() && !w.toolchains.iter().any(|tc| tc.rustdoc_supported) { continue; }`.

### Tests
- `coordinator::validate::tests::validate_execute_request_rustdoc_test_rules_and_security_guards` (accepts valid `DriverKind::RustdocTest` with `--test`, `-- src/lib.rs`, `--edition 2024`, `--extern`, `-L` / `--library-path`, `-C`, `--test-args "--nocapture my_test"`, `--remap-path-prefix` on `1.98.0` / `1.100.0-nightly`, `RustdocMergeForceMerged`; rejects missing `--test`, `["--", "--test"]`, `LinkMode::None`, `--target`, `-Z unstable-options`, `--merge-doctests=yes`, `--persist-doctests`, `--no-run`, `--test-runtool`, `--test-builder`, `--test-run-directory`, `--remap-path-scope`, `--remap-path-prefix` on `1.95.0` / `1.95.0-nightly`, `--html-in-header`, `--out-dir`, `--emit`, `-l`, `--cap-lints=bogus`, `--diagnostic-width=0`, unsafe `--test-args`, `RUSTDOC_DOCTEST_BIN_PATH`, `RUSTDOC`, `RUSTDOCFLAGS`, `RUSTC_BOOTSTRAP`, `CLIPPY_ARGS`, and `ExecuteShards` with `RustdocTest`).
- `coordinator::state::tests::worker_matching_waiters_auto_install_and_anonymized_status_preserve_rustdoc_supported` (verifies `DriverKind::RustdocTest` matches only `rustdoc_supported` workers, wakes `RustWaiterSpec`, skips pre-M14b-2 non-rustdoc workers during auto-install selection under BOTH `WorkerNativeLibc` and `ClientVirtualSysroot`, and preserves `rustdoc_supported` in `CanonicalToolchainKey` / anonymized `ClusterStatus`).

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- coordinator::validate::tests coordinator::state::tests` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
- **Commit:** `feat(m14b2): add Coordinator rustdoc --test validation, worker matching, and anonymized status support`

---

## Phase `14b2.3`: Worker `rustdoc` Discovery, `shardc-doctest-capture`, Sandbox Isolation & Execution

- **Goal:** Discover `<sysroot>/bin/rustdoc` (cached in `discovery_cache.rs` schema v3), implement the `shardc-doctest-capture` multi-call capture entrypoint + host-side confined consolidator, isolate `emit/` inside `bwrap`, and wire full `DriverKind::RustdocTest` execution (including multi-invocation `lld` boost, `stdout` normalization, `stdout`+`stderr` missing-lib detection, `RUSTDOC_MERGE_FORCE_MERGED` 1x retry, and unmerged `should_panic` `LinkFallback`) in `executor.rs` and `runner.rs`.
- **Edit:**
  - `src/cli.rs`
  - `src/main.rs`
  - `src/worker/mod.rs`
  - `src/worker/doctest_capture.rs` (new file)
  - `src/worker/toolchain.rs`
  - `src/worker/discovery_cache.rs`
  - `src/worker/bwrap.rs`
  - `src/worker/executor.rs`
  - `src/worker/runner.rs`
  - `tests/m6a1_tree_bundles_e2e.rs` (1 `ExecutionContext` test literal at L595)

### Contracts & Exact Behavior

#### `src/cli.rs` & `src/main.rs`
- Add `Invocation::DoctestCapture { args: Vec<String> }` to `Invocation` (`cli.rs:17`); dispatch when `argv0_name == Some(crate::doctest::DOCTEST_CAPTURE_BIN_NAME)` right next to `shardc-lld-driver` (`cli.rs:507`); update the 10 exhaustive `match` arms on `Invocation` in `src/cli.rs` unit tests (`L587, 607, 639, 682, 702, 717, 734, 770, 853, 879`).
- In `src/main.rs`: handle `Invocation::DoctestCapture { args }` synchronously before Tokio runtime (`L37`, calling `shardc::worker::doctest_capture::run_doctest_capture_from_env(&args)`), AND add `Invocation::DoctestCapture { .. } => unreachable!("handled synchronously before Tokio runtime"),` at `L109–112` next to `LldDriver`.

#### `src/worker/doctest_capture.rs` (declared `pub mod doctest_capture;` in `src/worker/mod.rs`)
```rust
pub fn ensure_doctest_capture_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf>;

/// Race-free inner capture entrypoint (called by `run_doctest_capture_from_env` and directly by
/// parallel unit tests without mutating process env under Edition 2024!).
/// Lock-free and concurrency-safe across parallel unmerged rustdoc threads & processes:
/// 1. Requires `args.first()` (`<rust_out>`).
/// 2. Generates unique suffix using `pid`, `AtomicU64` sequence counter, and `uuid::Uuid::new_v4()`.
/// 3. Creates `<capture_dir>/.tmp-<suffix>` with `OpenOptions::new().write(true).create_new(true).mode(0o755)`,
///    copies `<rust_out>` bytes into it, flushes & closes, then atomically publishes to
///    `dst = capture_dir.join(format!("bin-{suffix}"))` via `std::fs::hard_link(&tmp, &dst)`
///    (retrying with a new suffix on `ErrorKind::AlreadyExists`, never clobbering an existing file!)
///    followed by `std::fs::remove_file(&tmp)` (falling back to `std::fs::rename` only on
///    `EPERM`/`EXDEV`/`ENOTSUP`/`EOPNOTSUPP` where hard-links are unsupported; unlinking `&tmp` on any error).
/// 4. Writes NO untrusted metadata or argv; returns exit code `0` on success, non-zero on error.
pub fn run_doctest_capture_to_dir(capture_dir: &Path, args: &[String]) -> i32;

/// Reads `ENV_DOCTEST_CAPTURE_DIR` and delegates to `run_doctest_capture_to_dir`.
pub fn run_doctest_capture_from_env(args: &[String]) -> i32;

/// Host-side post-exit consolidation (runs ONLY on the host worker after `rustdoc` exits 0):
/// 1. Wipes & recreates `emit_dir` cleanly (defense-in-depth against non-ns writes to `emit/`).
/// 2. Scans `capture_dir`:
///    - Rejects ANY symlink, subdirectory, or non-regular entry via `fs::symlink_metadata`.
///    - Ignores `.tmp-*` incomplete temp files; rejects any unexpected regular filename NOT
///      starting with `"bin-"` or `".tmp-"`.
///    - Enforces `bin_entries.len() <= MAX_CAPTURED_DOCTEST_BINS` BEFORE reading files.
/// 3. Opens each `"bin-*"` file via `safe_fs::open_confined_regular_file(capture_dir, Path::new(&name))`,
///    enforces `MAX_CAPTURED_DOCTEST_BIN_BYTES` and running `MAX_CAPTURED_DOCTEST_TOTAL_BYTES`.
/// 4. Hashes each binary with BLAKE3, verifies binary header magic dispatched on
///    `crate::worker::toolchain::is_darwin_target(target_triple)` (Mach-O 64-bit magic
///    `[0xcf, 0xfa, 0xed, 0xfe]` vs `crate::elf::is_elf_bytes(&bytes)`), and computes
///    `is_merged = binary_bytes_indicate_merged_doctest(&bytes)` host-side.
/// 5. Sorts entries deterministically by `(!is_merged, digest)` (merged runners first, then digest).
/// 6. Writes each binary to `<emit_dir>/doctests/<idx>/rust_out` (`0o755`) and writes canonical
///    `<emit_dir>/doctest-manifest.json` (`DoctestManifest { schema_version: 1, executables }`),
///    ALWAYS emitting `doctest-manifest.json` even when `executables` is empty!
pub fn consolidate_captured_doctests(
    capture_dir: &Path,
    emit_dir: &Path,
    target_triple: &str,
) -> anyhow::Result<DoctestManifest>;
```

#### `src/worker/toolchain.rs` & `src/worker/discovery_cache.rs`
- `toolchain.rs`: add `pub rustdoc_bin: Option<PathBuf>` to `DiscoveredToolchain` (`L176`), add `pub fn probe_rustdoc_for_toolchain(sysroot: &Path) -> Option<PathBuf>` (`is_executable_tool_file(&sysroot.join("bin").join("rustdoc"))`), populate `rustdoc_bin` & `ToolchainInfo.rustdoc_supported` in `probe_rustc_binary_in_dir` (`L428`), merge both in `merge_into_existing` (`L477`), and update all 23 `DiscoveredToolchain` test literals in `toolchain.rs`.
- `discovery_cache.rs`:
  - Bump `DISCOVERY_CACHE_SCHEMA_VERSION` from `2` to **`3`**.
  - Remove temporary `#[serde(default)]` on `CachedToolchainInfo.rustdoc_supported`, add `rustdoc_bin: Option<PathBuf>` and `rustdoc_bin_fp: PathFingerprint` to `CachedToolchainEntry`, and add `rustdoc_bin_fp: PathFingerprint` (`path_fingerprint(&sysroot.join("bin").join("rustdoc"))`) to `SysrootFingerprints`.
  - Populate `rustdoc_bin: tc.rustdoc_bin.clone()` and `rustdoc_bin_fp: sysroot_fp.rustdoc_bin_fp` in `build_cache_file` (`L749–758`).
  - Validate `entry.rustdoc_bin_fp == sysroot_fp.rustdoc_bin_fp` and `is_executable_tool_file(bin)` on cached `rustdoc_bin` in `try_load_valid_cache`; populate `rustdoc_bin` in `DiscoveredToolchain` (`L648`) and `sample_toolchain` (`L1062`).

#### `src/worker/bwrap.rs`
- Add to `BwrapMountSpec<'a>` (`L19–46`):
  - `pub mount_emit_dir: bool` (`true` for `Rustc`/`Clippy`; `false` for `RustdocTest`)
  - `pub doctest_capture_host_exe: Option<&'a Path>`
  - `pub doctest_capture_host_dir: Option<&'a Path>`
- Update `build_bwrap_rustc_command` (`L1081–1311`):
  - Extend `--dir /__shardc__/bin` (`L1142`) with `|| spec.doctest_capture_host_exe.is_some()`.
  - When `Some(cap_exe) = spec.doctest_capture_host_exe`: canonicalize and `--ro-bind <canon> /__shardc__/bin/shardc-doctest-capture`.
  - Only emit `--bind <emit_dir> /__shardc__/emit` (`L1215`) when `spec.mount_emit_dir` is `true`.
  - When `Some(cap_dir) = spec.doctest_capture_host_dir`: emit `--bind <cap_dir> /__shardc__/capture`.
- Update the 7 `BwrapMountSpec` test literals and 6 `ExecutionContext` test literals in `bwrap.rs`.

#### `src/worker/executor.rs`
- Add `pub rustdoc_test: Option<RustdocTestExecConfig>` to `ExecutionContext` (`L178–195`):
  ```rust
  #[derive(Debug, Clone)]
  pub struct RustdocTestExecConfig {
      pub merge_mode: crate::proto::RustdocMergeMode,
      pub rustc_release: String,
      pub target_triple: String,
      pub capture_bin: PathBuf,
  }
  ```
- When `let Some(ref rustdoc_cfg) = ctx.rustdoc_test`:
  1. **Retry loop structure (`loop` with `let mut attempt = 0u8;`):**
     - **Outside loop:** declare `let capture_dir = ctx.sandbox.job_dir.join("capture");`; compute `non_ns_child_cwd` (and run `setup_non_ns_workspace_layout` + the `!is_linux_ns && real_manifest_dir_mount.is_some()` check from `L2660–2676` **ONCE**, since `setup_non_ns_workspace_layout` renames/symlinks `src` and is NOT idempotent across retries!); keep `sleep` (`tokio::pin!`), `cancel_fut` (`tokio::pin!`), `lld_boost_listener`, `current_held_slots`, `lld_boost_handled`, `lld_boost_accepts: usize`, `mut pipelined_tx_opt`, `mut bc_cfg_opt`, and borrowed `expanded_args`.
     - **Inside `let (stdout, stderr, mut bc_driver, pipelined_uploaded_digests) = loop { ... };`:** when `ctx.rustdoc_test.is_some()`, wipe & recreate `&capture_dir` (`0o700`) and remove `ctl_dir/lld_fallback.txt`; build `final_args` from `expanded_args.iter().cloned()`, construct `cmd`, pass `current_held_slots` (which equals `effective_cpu_slots` on `attempt == 0`) to `PrivateJobserverFifo::create`, `ENV_LLD_THREADS`, and `BwrapMountSpec.cpu_slots`, consume `bc_cfg_opt.take()` and `pipelined_tx_opt.take()`, and initialize `cgroup_guard` with `last_cgroup_slots = current_held_slots` (`private_fifo` drops at end of attempt so `mkfifo` succeeds on `attempt == 1`). On `attempt == 0` merge-error retry (step 6a), set `attempt = 1; continue;`; otherwise `break (stdout, stderr, bc_driver, pipelined_uploaded_digests);` (non-rustdoc jobs always `break` on `attempt == 0`).
  2. **Non-ns `--remap-path-prefix` skip (`L2367–2370`) & `-Z threads` guard (`L2384`):** Skip both whenever `ctx.rustdoc_test.is_some()`.
  3. **Capture & merge-mode arg/env injection (spliced before `"--"` alongside `-C linker=...` at `L2389–2401`):**
     - Always splice `["--test-runtool", capture_bin_arg]` (`"/__shardc__/bin/shardc-doctest-capture"` in `linux-ns`, `rustdoc_cfg.capture_bin` in non-ns).
     - On `attempt == 0 && rustdoc_cfg.merge_mode == RustdocMergeMode::RustdocMergeForceMerged`: splice `["-Z", "unstable-options", "--merge-doctests=yes"]` before `"--"`, and inject env `RUSTC_BOOTSTRAP=1` ONLY when `!rustdoc_cfg.rustc_release.contains("-nightly")`.
     - In **both** `bwrap` (`L2566`) and non-ns (`L2682`):
       - Filter out `ENV_DOCTEST_CAPTURE_DIR`, `"RUSTDOC"`, `"RUSTDOCFLAGS"`, and any `"RUSTDOC_*"` prefix case-insensitively on all jobs (matching `validate.rs`).
       - Filter out `"RUSTC_BOOTSTRAP"` (case-insensitive) **ONLY when `ctx.rustdoc_test.is_some()`** (preserving `RUSTC_BOOTSTRAP` for `DriverKind::Rustc` builds!).
       - When `ctx.rustdoc_test.is_some()`, inject `ENV_DOCTEST_CAPTURE_DIR` (`"/__shardc__/capture"` in `linux-ns`, `capture_dir` in non-ns) and (when `attempt == 0 && ForceMerged && !nightly`) `RUSTC_BOOTSTRAP=1`.
  4. **Multi-invocation `lld_boost_listener` (`L3589–3615`):** Change the `select!` guard from `if lld_boost_listener.is_some() && !lld_boost_handled` to `if lld_boost_listener.is_some()`. On accept, increment `lld_boost_accepts`, set `lld_boost_handled = true` (pausing idle-slot reclamation), and `.take()` the listener when `ctx.rustdoc_test.is_none() || lld_boost_accepts >= 1024 || accept_res.is_err()`.
  5. **Non-ns `stdout` normalization:** Normalize `stdout` using `normalize_worker_stderr(&stdout, sandbox_root_str)` on BOTH the OOM path (`L3677`) and normal/error paths (`L3763`) when `ctx.rustdoc_test.is_some()`.
  6. **Exit-code != 0 check order:**
     - (a) If `attempt == 0 && rustdoc_cfg.merge_mode == RustdocMergeMode::RustdocMergeForceMerged && output_indicates_merge_doctests_error(&stdout, &stderr)`: `attempt = 1; continue;` (wiping `capture_dir` + `lld_fallback.txt` and dropping `--merge-doctests=yes` + `RUSTC_BOOTSTRAP=1`).
     - (b) Existing `ClientVirtualSysroot` `lld_fallback.txt` + link-failure detection (`L3811–3827`): when `ctx.rustdoc_test.is_some()`, scan **both `stdout` and `stderr`** for `linking with ` + `failed` and run `parse_lld_missing_native_libs` on both (deduplicated).
     - (c) For **all** `LinkMode`s: if `output_indicates_unmerged_should_panic(&stdout, &stderr)`, return `ExecutionOutcome::LinkFallback { reason: UNMERGED_SHOULD_PANIC_FALLBACK_REASON.to_string(), missing_native_libs: Vec::new() }`.
  7. **Host-side consolidation & `enforce_os_dt_needed` (`L4195–4215`):**
     - When `ctx.rustdoc_test.is_some()` and `exit_code == 0`: run `consolidate_captured_doctests(&capture_dir, &ctx.sandbox.emit_dir, &rustdoc_cfg.target_triple)` inside `tokio::task::spawn_blocking` (selected with `cancel_fut`/`sleep`, returning `ExecutionOutcome::ExecutionError` on failure/timeout/cancel) before `collect_emit_dir_entries`.
     - At `L4212–4214`, guard the `ClientVirtualSysroot && args_are_proc_macro` branch of `enforce_os_dt_needed` with `&& ctx.rustdoc_test.is_none()` (proc-macro crate doctests under `ClientVirtualSysroot` produce standalone executables, not host-loaded `.so`s).
- Update all 43 `ExecutionContext` test literals in `src/worker/executor.rs` and 1 in `tests/m6a1_tree_bundles_e2e.rs` (`rustdoc_test: None`).

#### `src/worker/runner.rs`
- At `L2760`, borrow `driver_target_exe.as_deref()` so both `driver_bin` and `doctest_capture_bin = driver_target_exe.as_deref().and_then(|exe| ensure_doctest_capture_symlink(&config.worker_bin_dir(), exe).ok())` are created cleanly; set `allow_rustdoc = doctest_capture_bin.is_some()`.
- At startup (`L2828–2835`, right next to `if !allow_sysroot_lld`), clear `tc.info.rustdoc_supported = false; tc.rustdoc_bin = None;` on `discovered` when `!allow_rustdoc` (so `find_matching_toolchain_inner` also sees `rustdoc_supported == false`!).
- Thread `allow_rustdoc: bool` alongside `allow_sysroot_lld` through `aggregate_toolchain_infos` (`L2209–2277`, masking `info.rustdoc_supported = allow_rustdoc && info.rustdoc_supported;` in **both** the merge branch `L2231` and the `else` new-entry branch `L2245`!), `snapshot_toolchain_infos` (`L2271`), `spawn_plugin_warmup_task` (`L2293, L2382, L2904` — **add `#[allow(clippy::too_many_arguments)]` at `L2293`** since it grows from 7 to 8 parameters!), `InstallToolchain` (`L3862`, clearing `rustdoc_supported = false; rustdoc_bin = None;` when `!allow_rustdoc`), and all 7 prod + 9 unit-test callers.
- Add `rustdoc_bin: Option<PathBuf>` to `MatchedToolchain` (`L6539`) and update all 21 `DiscoveredToolchain` + 13 `MatchedToolchain` sites in `runner.rs`.
- In `find_matching_toolchain_inner` (`L6574–6659`): enforce `(!require_rustdoc || (tc.info.rustdoc_supported && tc.rustdoc_bin.as_ref().is_some_and(|p| p.is_file())))`.
- In `run_assigned_job` (`L5514`, updating 1 prod call at `L3547` + 3 test calls at `L10511, L10698, L10776` with `doctest_capture_bin: Option<PathBuf>`): select `rustdoc_bin` when `request_requires_rustdoc(&req)` (failing cleanly if `None` or `doctest_capture_bin` is `None`), and populate `ExecutionContext.rustdoc_test = Some(RustdocTestExecConfig { merge_mode, rustc_release: req.rustc_release.clone(), target_triple: req.target_triple.clone(), capture_bin })`.

### Tests
- `worker::doctest_capture::tests::capture_concurrent_and_consolidate_validates_bounds_symlinks_and_zero_exe` (spawns parallel threads calling `run_doctest_capture_to_dir`, verifies lock-free atomic capture with zero clobbering, symlink/unexpected-file rejection, empty/0-exe manifest creation, deterministic ordering, and host-side binary marker classification).
- `worker::toolchain::tests::probe_rustdoc_and_merge` + `worker::discovery_cache::tests::rustdoc_bin_fingerprint_invalidates_cache`.
- `worker::bwrap::tests::build_bwrap_command_rustdoc_unmounts_emit_and_mounts_capture`.
- `worker::executor::tests::execute_rustdoc_test_arg_splicing_force_merge_retry_should_panic_and_stdout_missing_libs` (uses fake `rustdoc` shell scripts in non-ns mode capturing a valid synthetic ELF built with existing `build_synthetic_elf64_with_dt_needed(&["libc.so.6"], 0)` at `executor.rs:6018` so `check_native_elf_dt_needed` passes, verifying: no `--remap-path-prefix` / no `-Z threads`, env stripping of `RUSTDOC*`/`RUSTC_BOOTSTRAP`/`SHARDC_DOCTEST_CAPTURE_DIR` while `DriverKind::Rustc` keeps `RUSTC_BOOTSTRAP`, non-ns `stdout` normalization, `ForceMerged` injecting `RUSTC_BOOTSTRAP=1` on stable vs omitting on nightly + 1x default-mode retry wiping `capture/` & `lld_fallback.txt`, `unmerged_should_panic_doctest` `LinkFallback`, and `stdout` missing-native-lib extraction).
- `worker::runner::tests::find_matching_toolchain_requires_rustdoc_bin_when_driver_is_rustdoc_test`.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- worker::doctest_capture::tests worker::toolchain::tests worker::discovery_cache::tests worker::bwrap::tests worker::executor::tests::execute_rustdoc_test worker::runner::tests::find_matching_toolchain` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `feat(m14b2): add worker rustdoc discovery, shardc-doctest-capture, emit isolation, and execution`

---

## Phase `14b2.4`: Client `rustdoc_supported` Capabilities & Shadow-Host Plumbing

- **Goal:** Plumb `rustdoc_supported` through `ClusterCapabilities`, `best_eligible_worker_speed`, `DaemonRequest::ResolveShadowHost`, and `select_shadow_worker_host_for_link` so M14b-3 and M14c clients can gate/route `DriverKind::RustdocTest` cleanly.
- **Edit:**
  - `src/client/daemon.rs`
  - `src/client/shadow.rs`
  - `src/client/wrap.rs` (1 `ClusterCapabilities` test literal at L12197 + 1 `resolve_shadow_host_for_link` call site at L2263 ONLY)

### Steps
1. **`src/client/daemon.rs`:**
   - Add `pub has_rustdoc_worker: bool` to `ClusterCapabilities` (`L1135–1206`, derived from `status.workers.iter().any(|w| w.toolchains.iter().any(|tc| tc.rustdoc_supported))`), `DaemonResponse::TreeBundleWorker` (with `#[serde(default)]`), handler (`L5051`), `DaemonClient::cluster_capabilities` (`L11552`), and all 8 explicit `ClusterCapabilities` literals in `daemon.rs` (+ 1 in `wrap.rs:12197`).
   - In `ClusterHostSnapshot::best_eligible_worker_speed` (`L1295–1359`): compute `let require_rustdoc = crate::action_key::request_requires_rustdoc(req);` and add `&& (!require_rustdoc || tc.rustdoc_supported)`.
   - Add `#[serde(default)] require_rustdoc: bool` to `DaemonRequest::ResolveShadowHost` (`L448`), forward in handler (`L4962`) and `DaemonClient::resolve_shadow_host_for_link` (`L11419`, already has `#[allow(clippy::too_many_arguments)]`), pass `false` in `resolve_shadow_host` (`L11404`) and `wrap.rs:2263`, and update the 2 unit-test calls (`daemon.rs:28637, 28657`).
2. **`src/client/shadow.rs`:**
   - Add `require_rustdoc: bool` to `select_shadow_worker_host_for_link` (`L49–120`, already has `#[allow(clippy::too_many_arguments)]`), enforcing `if require_rustdoc && !tc.rustdoc_supported { continue; }`; pass `false` in `select_shadow_worker_host` (`L133`) and update all 9 unit-test calls (`L1444, 1460, 1478, 1532, 1550, 1568, 1620, 1638, 1656`).

### Tests
- `client::shadow::tests::select_shadow_worker_host_filters_by_require_rustdoc`
- `client::daemon::tests::cluster_capabilities_and_best_speed_respect_rustdoc_supported`

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --lib -- client::shadow::tests client::daemon::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `feat(m14b2): plumb rustdoc_supported through client capabilities and shadow host selection`

---

## Phase `14b2.5`: Real Coordinator + Worker `rustdoc --test` Integration Suite (`tests/m14b2_rustdoc_backend_e2e.rs`)

- **Goal:** Verify the full Coordinator + Worker `DriverKind::RustdocTest` backend end-to-end against real `rustdoc` + `bwrap` (`linux-ns` where available) on `big-server-vm`.
- **Edit:**
  - `tests/m14b2_rustdoc_backend_e2e.rs` (new file)

### Tests (3 Real E2E Tests)
Harness requirements for Tests 1 & 2:
- Gate file with `#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]` (matching `tests/m14a_remote_clippy_e2e.rs:1`).
- Spawn real workers via **`run_worker_with_shutdown_with_driver_exe(&worker_cfg, shutdown_rx, Some(PathBuf::from(env!("CARGO_BIN_EXE_shardc"))))`** (so both `allow_sysroot_lld` and `allow_rustdoc` are enabled!).
- Sandbox `cwd` is `/__shardc__/src` when `CARGO_MANIFEST_DIR` is not `/__shardc__/ws/...`, so `input_manifest` entry `"src/src/lib.rs"` pairs with positional `"src/lib.rs"` (and outputs are fetched via `ExecuteEvent.inline_blobs` / `CasServiceClient::download_blob`).
- For `LinkMode::ClientVirtualSysroot`, build the base sysroot via `build_client_base_sysroot(&host_triple)` (or `build_client_base_sysroot_with_data(&host_triple)?.bundle`), upload `bundle.bytes` to CAS, and include `InputFile { canonical_path: "sysroot", kind: InputKind::TreeBundle as i32, digest: bundle.digest, .. }` in `input_manifest`.
- For `LinkMode::WorkerNativeLibc`, set `max_worker_glibc: detect_glibc_version()` (never `None`, since `worker_matches_spec` rejects `None`).
- Raw gRPC Action Cache hit check: assert `Execute` stream emits `Completed` **without** a preceding `AcceptedJobId` (`remote_duration_ms == 0`, Coordinator `cache_hits` increments, `jobs_executed` unchanged); remote execution emits `AcceptedJobId` first.

1. **`m14b2_e2e_rustdoc_ed2024_merged_no_run_compile_fail_zero_exe_and_action_cache`:**
   - **Edition 2024 mixed crate** (1 runnable doctest, 1 bare `` `should_panic` `` doctest panicking `"kaboom"`, 1 `no_run` with `panic!("MUST NEVER RUN")`, 1 `ignore`, 1 `compile_fail`):
     - Submits with `LinkMode::ClientVirtualSysroot`.
     - Asserts `exit_code == 0`, `AcceptedJobId` received (miss), `ActionResult.stdout` reports `compile fail ... ok`, and `outputs` contains `doctest-manifest.json` + 1 executable `doctests/0/rust_out` (`is_merged == true`, `is_executable == true`).
     - Downloads the executable locally, executes it with `RUSTDOC_DOCTEST_BIN_PATH=<local_exe>`, and asserts `exit_code == 0`, `0 failed`, `- should panic ... ok`, and `"MUST NEVER RUN"` is NOT in stdout/stderr!
     - Re-submits the exact same request -> asserts **Action Cache hit** (no `AcceptedJobId`, `cache_hits` incremented, `jobs_executed` unchanged)!
   - **0-executable crate** (only `ignore` + `compile_fail` doctests): asserts `exit_code == 0`, `doctest-manifest.json` is STILL emitted with `executables.is_empty()`.
   - **WorkerNativeLibc AC bypass:** submits Edition 2024 crate with `LinkMode::WorkerNativeLibc` twice -> asserts BOTH runs emit `AcceptedJobId` (`jobs_executed` increments twice, zero AC hit) and return a valid runnable merged binary!
2. **`m14b2_e2e_rustdoc_ed2021_standalone_force_merged_and_unmerged_should_panic_fallback`:**
   - **Edition 2021 default (`RustdocMergeDefault`):** crate with 2 standalone runnable doctests -> asserts `exit_code == 0`, manifest contains 2 executables (`doctests/0/rust_out`, `doctests/1/rust_out`) with `is_merged == false`, and running both locally exits `0`!
   - **Edition 2021 `RustdocMergeForceMerged`:** same crate -> asserts `exit_code == 0` and manifest contains **1** merged executable (`is_merged == true`) on Rust ≥ 1.95 (or clean default-mode fallback on `< 1.95`)!
   - **Edition 2021 unmerged `should_panic` (`RustdocMergeDefault`):** crate with `/// ```should_panic` -> asserts Coordinator emits **`LinkFallbackEvent`** with reason `"unmerged_should_panic_doctest"` and empty `missing_native_libs`, with 0 retries and 0 AC entries written!
3. **`m14b2_e2e_rustdoc_coordinator_security_validation_and_multitenant_routing`:**
   - Multi-tenant Coordinator (`multi_tenant = true`) rejecting raw gRPC `ExecuteRequest` / `ExecuteShardsRequest`:
     - Missing `--test`, `["--", "--test"]`, `LinkMode::None`, `--target`, `-Z unstable-options`, `--merge-doctests=yes`, `--test-runtool`, `--persist-doctests`, `--no-run`, `--html-in-header`, `--remap-path-scope`, `--remap-path-prefix` on `1.95.0`, unsafe `--test-args` (`--logfile=/tmp/x` and Unicode whitespace `"foo\u{3000}--logfile=x"`), `RUSTDOC_DOCTEST_BIN_PATH` / `RUSTDOC` / `RUSTDOCFLAGS` / `RUSTC_BOOTSTRAP=1` in `normalized_env`, and `ExecuteShardsRequest` with `DriverKind::RustdocTest`.
   - Registers 2 workers (`rustdoc_supported = false` vs `rustdoc_supported = true`) and verifies anonymized `ClusterStatus` preserves `rustdoc_supported` distinctly and routes `DriverKind::RustdocTest` exclusively to the `rustdoc_supported = true` worker.

### Done When
- On `big-server-vm` under local + remote `flock`:
  - `cargo test --test m14b2_rustdoc_backend_e2e -- --nocapture` — 3/3 passed.
  - `cargo test --lib -- --test-threads=8 --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` — all passed.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
  - `bash scripts/test_packaging.sh` — all checks passed.
- **Commit:** `test(m14b2): add real Coordinator and Worker E2E suite for rustdoc --test backend`
