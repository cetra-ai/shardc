# Plan M14a: Remote `clippy-driver` Offloading (Linux + macOS)

**Summary:** Implements Milestone **M14a** of [`docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md`](DESIGN_M14_CLIPPY_AND_RUSTDOC.md): offloads workspace `clippy-driver` invocations (`shardc cargo clippy`) to Linux `bwrap` workers for both Linux and Apple Silicon macOS clients (reusing M13a Dual-Host Proc-Macro Shadowing). Introduces additive `DriverKind` / `RustdocMergeMode` proto enums and Action Key domain isolation (zero change to `rustc` keys), strict `DRIVER_KIND_RUSTC`-only gating for sharding/pipelining/`-Z threads`/`ExecuteShards`/prewarm, worker `clippy-driver` discovery + baked Docker component + bounded `InstallToolchain { require_clippy: true }`, strict stateful validation of `__CLIPPY_HACKERY__`-delimited `CLIPPY_ARGS` and `CLIPPY_CONF_DIR` / `clippy_conf/`, client `clippy-driver` `-vV`/`-V` lockstep probing + shifted `rustc` arg stripping + ancestor/symlink `clippy.toml` discovery + `PathMapping` error rewriting, `__CARGO_FIX_PLZ` / `--fix` local fallback, `remote_clippy` telemetry, and a real end-to-end test suite.

## Prerequisites
- Base commit: `0b69365` on branch `m14-clippy-and-rustdoc` in `.claude/worktrees/m14` (rebased on `main` `682a967`, above `origin/main` `f36acdf`).
- Build/test host: `sebastien@big-server-vm` under `flock /tmp/mr-big-build.lock`. Never run `cargo`/`rustc` locally on `ragnarok`.

## Read First
- `docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md` — §1, §2, §3.1, §3.2, §3.4, §4 (`D14-1`–`D14-3`, `D14-8`), §5 (Resolved #2, #3, #4), §6 (`M14a`).
- `proto/shardc.proto` — `ToolchainInfo` (L11–25), `LinkMode` (L53–57), `ExecuteRequest` (L304–336), `InstallToolchain` (L528–537), `CrateKindProto` (L994–1001).
- `src/action_key.rs` — `compute_action_key` (L182–249), `analyze_cgu_sharding` (L487–498), `analyze_bitcode_sharding` (L681–694).
- `src/coordinator/validate.rs` — `validate_execute_request_args_and_env` (L180–193), `validate_execute_shards_request` (L196–204), `validate_normalized_env` (L1097–1137).
- `src/coordinator/state.rs` — `allocate_job_cpu_slots` (L754–821), `RustWaiterSpec` (L853–869), `TenantAutoInstallTuple` / `auto_install_history` (L921–936, L2451–2490), `CanonicalToolchainKey` (L3829–3885), `toolchain_matches_spec` (L5404–5436), `worker_matches_spec` (L5480–5564), `matches_requirements` (L5645–5679).
- `src/coordinator/service.rs` — `validate_input_manifest` (L2954–3099), `maybe_record_prewarm_miss` (L6372–6394), `run_execute_task` (`InstallToolchain` L6785, `AssignJob` L6845).
- `src/worker/toolchain.rs` — `DiscoveredToolchain` (L176–184), `probe_rustc_binary_in_dir` (L356–445), `merge_into_existing` (L449–481), `ensure_target_and_cranelift` (L843–880), `try_install_cranelift_component` (L987–1002).
- `src/worker/sandbox.rs` (L177–215, L574–601) & `src/worker/bwrap.rs` (L1188–1195).
- `src/worker/runner.rs` — `InFlightInstallGuard` (L1943), `aggregate_toolchain_infos` (L2207–2265), `InstallToolchain` handler (L3558–3624), `run_assigned_job` (L5473–6272), `MatchedToolchain` / `find_matching_toolchain_inner` (L6464–6578).
- `src/client/cache.rs` (L19–26, L399–529, L609–686), `src/client/classify.rs` (L906, L1731, L3143), `src/client/env.rs` (L978–1212), `src/client/collect.rs`, `src/client/rewrite.rs` (L8–78), `src/client/daemon.rs` (L448–458, L738–758, L1129–1352, L4944–5042, L11396–11568), `src/client/shadow.rs` (L47–115), `src/client/wrap.rs` (L297–403, L1387–2900, L3817, L6037, L7539–7597), `src/client/trace.rs` (L241–314), `src/client/cargo_cmd.rs` (L1032).

## What It Is, and What It Is Not
- **What works when done:**
  1. `shardc cargo clippy` (and `shardc cargo clippy --all-targets` / `--tests`, and `shardc cargo clippy -- -D warnings`) executes workspace `clippy-driver` invocations remotely on Linux `bwrap --seccomp` workers for both Linux and macOS Apple Silicon clients (reusing M13a shadow proc-macros), sharing Action Cache entries isolated from `rustc`, with zero `.rlib` BwoB hydration and zero macOS shadow-taint local rebuilds.
  2. Workspace-root, ancestor, explicit `CLIPPY_CONF_DIR`, and symlinked `clippy.toml` / `.clippy.toml` files are discovered, packed into read-only `clippy_conf/` mounts (when outside `CARGO_MANIFEST_DIR`), and path-rewritten on config errors.
  3. `__CLIPPY_HACKERY__`-delimited `CLIPPY_ARGS` and `CLIPPY_CONF_DIR` / `CLIPPY_DISABLE_DOCS_LINKS` are strictly validated on both client and Coordinator (and all `CLIPPY_*` env vars are rejected for non-Clippy requests).
  4. `cargo clippy --fix` (`__CARGO_FIX_PLZ` or `--fix`), linking clippy invocations, unsupported `CLIPPY_ARGS`, `remote_clippy = false` (`SHARDC_REMOTE_CLIPPY=0`), or static clusters lacking `clippy_supported` fail open to local execution; dynamic auto-installing clusters trigger `InstallToolchain { require_clippy: true }`.
  5. `deploy/Dockerfile.worker` pre-installs the `clippy` component; `scripts/test_packaging.sh` verifies it.
- **Out of scope:**
  - Remote `rustdoc --test` execution and `rustdoc_supported` worker advertisement (deferred to `M14b-2` / `M14b-3` / `M14c`; `DriverKind::RustdocTest` is explicitly rejected by Coordinator validation in M14a).
  - `shardc doctor` `clippy` cluster readiness check (`M14c`).
  - `cargo clippy --fix`, `cargo doc` HTML generation, `miri`.

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| **D14-1** | Additive `DriverKind` (`Rustc = 0`, `Clippy = 1`, `RustdocTest = 2`) & `RustdocMergeMode` enums; Action Key mixes `driver_kind` (and `rustdoc_merge_mode` for `RustdocTest`) only when `!= Rustc`. |
| **D14-2** | `clippy.toml` / `.clippy.toml` ancestor, `CLIPPY_CONF_DIR`, and out-of-crate symlink discovery staged into read-only `clippy_conf/` mount with `PathMapping` rewriting. |
| **D14-3** | Split `CLIPPY_ARGS` on `__CLIPPY_HACKERY__` with a stateful lint-flag pair parser; restrict `CLIPPY_CONF_DIR` strictly to `/__shardc__/src` or `/__shardc__/clippy_conf`; reject all `CLIPPY_*` on non-Clippy requests. |
| **D14-8** | Keep `cargo clippy --fix` (`__CARGO_FIX_PLZ`) local. |
| **Resolved #2** | `client.remote_clippy` defaults to `true` (opt-out via TOML / `SHARDC_REMOTE_CLIPPY`). |
| **Resolved #3** | Pre-install `clippy` in `deploy/Dockerfile.worker` AND support bounded `InstallToolchain { require_clippy: true }` auto-install. |

## Versions
No new Cargo crates or external dependencies.

## Phase Dependency Graph
```
  [14a.1: Proto + action_key + Clippy validators + config + Dockerfile + struct literals]
             │
     ┌───────┼────────────────┐
     ▼       ▼                ▼
  [14a.2]  [14a.3]          [14a.4]         (3-way parallel; zero Edit-list overlap!)
  Coord    Worker           Client core
  val/sch  clippy/sandbox   probe/classify/env/collect/cargo_cmd
     └───────┼────────────────┘
             ▼
  [14a.5: Client wiring — rewrite.rs, daemon.rs, shadow.rs, wrap.rs, trace.rs]
             │
             ▼
  [14a.6: Real E2E suite — tests/m14a_remote_clippy_e2e.rs]
```

---

## Phase `14a.1`: Protocol, Action Key Isolation, Shared Clippy Validators, Config & Packaging

- **Goal:** Add `DriverKind`, `RustdocMergeMode`, `ToolchainInfo.clippy_supported`, `InstallToolchain.require_clippy`, and `CrateKindProto::CRATE_KIND_CLIPPY` to `proto/shardc.proto`; isolate Action Keys and gate sharding in `src/action_key.rs`; add shared pure Clippy env/manifest validators; add `ClientConfig.remote_clippy`; update `deploy/Dockerfile.worker` + `scripts/test_packaging.sh`; and mechanically update all affected struct literals across `src/` and `tests/`.
- **Edit:**
  - `proto/shardc.proto`
  - `src/action_key.rs`
  - `src/config.rs`
  - `deploy/Dockerfile.worker`
  - `scripts/test_packaging.sh`
  - Mechanical struct-literal updates ONLY (new fields initialized to `false` / `DriverKind::Rustc as i32` / `RustdocMergeMode::RustdocMergeDefault as i32`, including `ClusterStatus.supports_auto_install: false`):
    - `src/client/cargo_cmd.rs`, `src/client/daemon.rs`, `src/client/onboard.rs`, `src/client/shadow.rs`, `src/client/wrap.rs`
    - `src/coordinator/service.rs`, `src/coordinator/state.rs`
    - `src/worker/runner.rs`, `src/worker/toolchain.rs`
    - `tests/cgroup_memory_and_pids_e2e.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m11a_graceful_drain_and_burst_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m13a_dual_host_proc_macro_e2e.rs`, `tests/m13b1_sysroot_abstraction_e2e.rs`, `tests/m13b2_darwin_macho_linking_e2e.rs`, `tests/m13d_macos_polish_and_dsym_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c1_streaming_cas_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9b2_bitcode_sandbox_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/trial_budget_e2e.rs`

### Contracts

#### `proto/shardc.proto`
- Next to `enum LinkMode` (L53–57):
```protobuf
enum DriverKind {
  DRIVER_KIND_RUSTC = 0;
  DRIVER_KIND_CLIPPY = 1;
  DRIVER_KIND_RUSTDOC_TEST = 2;
}

enum RustdocMergeMode {
  RUSTDOC_MERGE_DEFAULT = 0;
  RUSTDOC_MERGE_FORCE_MERGED = 1;
}
```
  *(Prost naming note: `DriverKind` strips `DRIVER_KIND_` -> `DriverKind::Rustc`, `DriverKind::Clippy`, `DriverKind::RustdocTest`; `RustdocMergeMode` does NOT strip `RUSTDOC_MERGE_` -> `RustdocMergeMode::RustdocMergeDefault`, `RustdocMergeMode::RustdocMergeForceMerged`.)*
- `ToolchainInfo` (L24): add `bool clippy_supported = 14;` (do NOT add `rustdoc_supported` in M14a).
- `ClusterStatus` (L260): add `bool supports_auto_install = 11;` (cluster-level boolean so multi-tenant anonymized `ClusterStatus` can advertise bounded auto-install availability without exposing per-worker `WorkerSummary.auto_install_toolchains`).
- `ExecuteRequest` (L335): add `DriverKind driver_kind = 29;` and `RustdocMergeMode rustdoc_merge_mode = 30;`.
- `InstallToolchain` (L536): add `bool require_clippy = 9;`.
- `CrateKindProto` (L1000): add `CRATE_KIND_CLIPPY = 6;`.

#### `src/action_key.rs`
```rust
pub const CLIPPY_ARGS_DELIMITER: &str = "__CLIPPY_HACKERY__";

pub fn request_driver_kind(req: &ExecuteRequest) -> crate::proto::DriverKind {
    crate::proto::DriverKind::try_from(req.driver_kind)
        .unwrap_or(crate::proto::DriverKind::Rustc)
}

pub fn request_requires_clippy(req: &ExecuteRequest) -> bool {
    req.driver_kind == crate::proto::DriverKind::Clippy as i32
}

/// Validates `__CLIPPY_HACKERY__`-delimited `CLIPPY_ARGS` using a strict stateful lint pair parser.
/// Allowed tokens (ignoring empty segments around `__CLIPPY_HACKERY__`):
/// - Standalone boolean: `--no-deps`
/// - Lint-level flags (`-A`, `-W`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--force-warn`)
///   paired with a lint ident (either next token or attached `-D<lint>` / `--deny=<lint>`)
///   where `<lint>` is non-empty, does NOT start with `-`, is NOT `"help"`, and contains only
///   ASCII alphanumeric, `_`, `:`, or `-` (after index 0).
/// - `--cap-lints` (next token or `=<val>`) with `<val>` strictly in `allow | warn | deny | forbid`.
pub fn validate_clippy_args(val: &str) -> Result<(), String>;

pub fn validate_clippy_disable_docs_links(val: &str) -> Result<(), String>;

pub fn validate_clippy_conf_dir_canonical(val: &str) -> Result<(), String>;

pub fn is_valid_clippy_conf_canonical_path(canonical_path: &str) -> bool;
```
- **`compute_action_key` (L182–249):** At the end of `compute_action_key`, ONLY when `req.driver_kind != crate::proto::DriverKind::Rustc as i32`:
  - Hash `"driver-kind"` (length-prefixed) and `req.driver_kind.to_le_bytes()`.
  - If `req.driver_kind == crate::proto::DriverKind::RustdocTest as i32`, also hash `"rustdoc-merge-mode"` and `req.rustdoc_merge_mode.to_le_bytes()`.
  - When `req.driver_kind == DriverKind::Rustc as i32`, output is **byte-for-byte unchanged**.
- **Strict `DRIVER_KIND_RUSTC`-only sharding gates:**
  - `analyze_cgu_sharding` (L494): return `ineligible` if `req.driver_kind != crate::proto::DriverKind::Rustc as i32`.
  - `analyze_bitcode_sharding` (L690): return `ineligible` if `req.driver_kind != crate::proto::DriverKind::Rustc as i32`.

#### `src/config.rs`
- Add `pub remote_clippy: bool` to `ClientConfig` (`src/config.rs:54–94`, which already has struct-level `#[serde(default)]` — do NOT add a nonexistent field-level `#[serde(default = ...)]`), and initialize `remote_clippy: true` in `Default for ClientConfig` (`src/config.rs:96–140`).
- In `Config::load_with_env`: parse `SHARDC_REMOTE_CLIPPY` via `parse_env_bool("SHARDC_REMOTE_CLIPPY", &val)?`.

### Steps
1. Update `proto/shardc.proto` with the exact field numbers above.
2. Implement the driver helpers, Action Key domain separation, sharding gates, and exact `validate_clippy_args` / `validate_clippy_disable_docs_links` / `validate_clippy_conf_dir_canonical` / `is_valid_clippy_conf_canonical_path` functions in `src/action_key.rs`:
   - `validate_clippy_disable_docs_links`: accepts `"0" | "1" | "true" | "false"` only.
   - `validate_clippy_conf_dir_canonical`: accepts `"/__shardc__/src"` or `"/__shardc__/clippy_conf"` only.
   - `is_valid_clippy_conf_canonical_path`: returns `matches!(canonical_path, "clippy_conf/clippy.toml" | "clippy_conf/.clippy.toml")`.
   - `validate_clippy_args`: iterate `val.split(CLIPPY_ARGS_DELIMITER).filter(|s| !s.is_empty())` with a `usize` index `i`:
     - Reject any token containing control bytes (`b < 0x20 || b == 0x7f`) or whitespace.
     - `"--no-deps"` -> `i += 1`.
     - Exact two-arg lint flag (`"-A" | "-W" | "-D" | "-F" | "--allow" | "--warn" | "--deny" | "--forbid" | "--force-warn"`) -> require `tokens.get(i + 1)` passing `is_valid_lint_ident(next)`, `i += 2`.
     - Attached long lint flag (`--allow=`, `--warn=`, `--deny=`, `--forbid=`, `--force-warn=`) -> require suffix passing `is_valid_lint_ident`, `i += 1`.
     - Attached short lint flag (`-A`, `-W`, `-D`, `-F` with non-empty suffix) -> require suffix passing `is_valid_lint_ident`, `i += 1`.
     - `"--cap-lints"` -> require `tokens.get(i + 1)` in `"allow" | "warn" | "deny" | "forbid"`, `i += 2`.
     - `"--cap-lints="` prefix -> require suffix in `"allow" | "warn" | "deny" | "forbid"`, `i += 1`.
     - Anything else -> `Err(...)`.
     - `is_valid_lint_ident(s)`: `!s.is_empty() && !s.starts_with('-') && s != "help" && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))`.
3. Add `remote_clippy: bool` (default `true`) + `SHARDC_REMOTE_CLIPPY` env parsing to `src/config.rs`.
4. Update `deploy/Dockerfile.worker` (L63–72): add `&& rustup component add --toolchain "${RUST_TOOLCHAIN}" clippy` after `rustup target add` and verify `&& "$(rustc --print sysroot)/bin/clippy-driver" -V` in the verification RUN block. Update `scripts/test_packaging.sh` Check 5 (L537–592) to assert `rustup component add` with `clippy` and `'clippy-driver" -V'` (matching the quoted command).
5. Mechanically update all struct literals lacking `..` for `ToolchainInfo` (`clippy_supported: false`), `ClusterStatus` (`supports_auto_install: false`), `ExecuteRequest` (`driver_kind: DriverKind::Rustc as i32, rustdoc_merge_mode: RustdocMergeMode::RustdocMergeDefault as i32`), and `InstallToolchain` (`require_clippy: false`) across the files listed in **Edit** so `cargo check --all-targets` compiles cleanly with 0 warnings.

### Tests
- `action_key::tests::compute_action_key_separates_driver_kind_and_rustdoc_merge_mode_while_preserving_rustc` (verifies `DriverKind::Rustc` matches pre-M14a key, `Clippy` differs from `Rustc`, `RustdocTest` differs from both, and `RustdocMergeMode::RustdocMergeForceMerged` differs from `RustdocMergeMode::RustdocMergeDefault`).
- `action_key::tests::sharding_analysis_rejects_non_rustc_driver_kind` (verifies `analyze_cgu_sharding` and `analyze_bitcode_sharding` return `eligible == false` for `DriverKind::Clippy` and `DriverKind::RustdocTest`).
- `action_key::tests::validate_clippy_args_enforces_stateful_lint_allowlist` (accepts empty, `--no-deps`, `-D warnings`, `-Dwarnings`, `--deny=clippy::eq-op`, `-W clippy::all`, `--cap-lints warn`, `--cap-lints=allow`, leading/trailing `__CLIPPY_HACKERY__`; rejects `-C linker=sh`, `-Z unstable-options`, `-L /etc`, `-o foo`, `@rsp`, `--rustc`, `--fix`, `-D -C`, `-D`, `-W help`, `--cap-lints=bogus`, `\x1f`-delimited strings).
- `config::tests::config_loads_remote_clippy_default_toml_and_env` (default `true`, TOML `false`, `SHARDC_REMOTE_CLIPPY=0` / `1`, invalid value error).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- action_key::tests config::tests` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
  - `bash scripts/test_packaging.sh` passes.
- **Commit:** `feat(m14a): add DriverKind proto, ActionKey isolation, Clippy validators, config, and worker clippy packaging`

---

## Phase `14a.2`: Coordinator Validation, Scheduling, Auto-Install & Anonymized Status

- **Goal:** Enforce `DriverKind::Clippy` validation rules (`CLIPPY_ARGS`, `CLIPPY_CONF_DIR`, `clippy_conf/`, `link_mode == NONE`, `ExecuteShards` & `RustdocTest` rejection), schedule & auto-install `clippy_supported` workers, preserve `clippy_supported` in anonymized status, and gate `-Z threads`, pipelining, sharding, and prewarm strictly to `DRIVER_KIND_RUSTC`.
- **Edit:**
  - `src/coordinator/validate.rs`
  - `src/coordinator/state.rs`
  - `src/coordinator/service.rs`
  - `src/coordinator/prewarm.rs`

### Steps
1. **`src/coordinator/validate.rs`:**
   - In `validate_execute_request_args_and_env(req: &ExecuteRequest)` (L180–193):
     - Parse `driver_kind = DriverKind::try_from(req.driver_kind).map_err(|_| format!("unsupported driver_kind: {}", req.driver_kind))?`.
     - Parse `merge_mode = RustdocMergeMode::try_from(req.rustdoc_merge_mode).map_err(|_| format!("unsupported rustdoc_merge_mode: {}", req.rustdoc_merge_mode))?`.
     - Reject `driver_kind == DriverKind::RustdocTest` with `"driver_kind DRIVER_KIND_RUSTDOC_TEST is not yet supported"`.
     - Reject `merge_mode != RustdocMergeMode::RustdocMergeDefault` (explicit guard for `driver_kind != DriverKind::RustdocTest`).
     - If `driver_kind == DriverKind::Clippy` and `req.link_mode != LinkMode::None as i32`, reject with `"DRIVER_KIND_CLIPPY requires LINK_MODE_NONE"`.
     - Call `validate_clippy_conf_manifest(&req.input_manifest, driver_kind)?` (see below — also covers worker defense-in-depth since `runner.rs` calls `validate_execute_request_args_and_env`!).
     - Pass `driver_kind` to `validate_normalized_env(&req.normalized_env, driver_kind)?`.
   - Export `pub fn validate_clippy_conf_manifest(manifest: &[InputFile], driver_kind: DriverKind) -> Result<(), String>`:
     - Track `seen_clippy_conf: bool`.
     - For every `entry` where `entry.canonical_path == "clippy_conf"` or `entry.canonical_path.starts_with("clippy_conf/")`:
       - Require `driver_kind == DriverKind::Clippy`.
       - Require `entry.kind == InputKind::Regular as i32` (no `Symlink`, no `TreeBundle`).
       - Require `crate::action_key::is_valid_clippy_conf_canonical_path(&entry.canonical_path)`.
       - Require `!entry.is_executable && entry.symlink_target.is_empty()`.
       - Reject if `seen_clippy_conf` is already `true` (at most one `clippy_conf/` file per request).
       - Set `seen_clippy_conf = true`.
   - In `validate_execute_shards_request` (L196–204): reject `base.driver_kind != DriverKind::Rustc as i32` with `"ExecuteShards only supports DRIVER_KIND_RUSTC"`.
   - In `validate_normalized_env(env: &[EnvVar], driver_kind: DriverKind)` (L1097–1137):
     - Track `seen_clippy_conf_dir: bool`.
     - For any key where `key.to_ascii_uppercase().starts_with("CLIPPY_")`:
       - If `driver_kind != DriverKind::Clippy` -> `Err(format!("CLIPPY_* env var {key:?} is only allowed for DRIVER_KIND_CLIPPY"))`.
       - Match `key.as_str()`:
         - `"CLIPPY_ARGS"` -> `crate::action_key::validate_clippy_args(&ev.value)?`.
         - `"CLIPPY_CONF_DIR"` -> reject duplicate (`seen_clippy_conf_dir`), call `crate::action_key::validate_clippy_conf_dir_canonical(&ev.value)?`, set `seen_clippy_conf_dir = true`.
         - `"CLIPPY_DISABLE_DOCS_LINKS"` -> `crate::action_key::validate_clippy_disable_docs_links(&ev.value)?`.
         - `_` -> `Err(format!("unsupported CLIPPY_* env var: {key:?}"))`.
2. **`src/coordinator/service.rs` & `src/coordinator/prewarm.rs`:**
   - Leave `validate_input_manifest` (`service.rs:2954–3099`) signature **unchanged**: `service.rs:2993–2996` already rejects `TreeBundle` on `"clippy_conf"`, and both RPC entry points (`service.rs:4168` and `service.rs:4226`) immediately run `validate_execute_request_args_and_env` / `validate_execute_shards_request` (which enforces `validate_clippy_conf_manifest`).
   - In `maybe_record_prewarm_miss` (`service.rs:6372`): early return when `req.driver_kind != DriverKind::Rustc as i32`.
   - In `extract_prewarm_spec_from_request` (`prewarm.rs:199`): early return `None` when `req.driver_kind != DriverKind::Rustc as i32`.
   - In `run_execute_task` (`service.rs:6785`): set `require_clippy: crate::action_key::request_requires_clippy(&req)` on `InstallToolchain`.
   - In `run_execute_task` (`service.rs:6848`): set `disable_pipelining: req.driver_kind != DriverKind::Rustc as i32` on `AssignJob`.
3. **`src/coordinator/state.rs`:**
   - In `should_try_bitcode_sharding` (L651): return `false` whenever `req.driver_kind != DriverKind::Rustc as i32` (ensures `codegen_slots == 1` at L791 even for raw gRPC `Clippy` requests omitting `--emit`).
   - In `effective_requested_parallel_frontend_threads` (L669): return `0` whenever `req.driver_kind != DriverKind::Rustc as i32` (and double-check `allocate_job_cpu_slots` L775/791 so `-Z threads` is never allocated for non-Rustc).
   - Add `require_clippy: bool` to `RustWaiterSpec` (L853, populated at L1690 via `request_requires_clippy(req)`).
   - Expand `TenantAutoInstallTuple` (L921) to `(String, String, bool, bool)` and define `type AutoInstallHistoryKey = (String, String, String, bool, bool);` for `auto_install_history: HashMap<AutoInstallHistoryKey, Instant>` (L933), updating all `.retain`, lookup, insert, and `allow_tenant_auto_install_locked` sites (L1896, L2181, L2271, L2451, L2467, L2490, plus the 5 unit-test calls to `allow_tenant_auto_install_locked` at L12713, L12722, L12729, L12737, L12745) so a recent `rustc` install cooldown never blocks `require_clippy: true`!
   - Populate `ClusterStatus.supports_auto_install`:
     - In `cluster_status_filtered` (`state.rs:3789`, called by `cluster_status` and `cluster_status_for_principal` for `Legacy`/`Admin`): `supports_auto_install: inner_has_auto_install` (`workers.iter().any(|w| w.auto_install_toolchains)`).
     - In `cluster_status_for_principal` (`state.rs:4124`, multi-tenant): compute `supports_auto_install = access.allow_auto_install && any non-draining accessible worker has w.auto_install_toolchains` (keeping per-worker `WorkerSummary.auto_install_toolchains: false` at L4013 so all existing redaction tests remain green!).
   - Add `clippy_supported: bool` to `CanonicalToolchainKey` (L3829–3885: struct, `from_proto`, `to_proto`).
   - Add `require_clippy: bool` to `toolchain_matches_spec` (L5404) and `worker_matches_spec` (L5480), enforcing `(!require_clippy || tc.clippy_supported)`; update callers `worker_supports_parallel_frontend` (L5449 -> `false`), `try_assign_bitcode_shard0_with_access` (L3184 -> `false`), `waiter_matches_worker` (L5731 -> `spec.require_clippy`), and the 4 test calls (`L10892, L10905, L10920, L10935`). Keep `matches_requirements` (L5645) at 7 parameters by computing `let require_clippy = crate::action_key::request_requires_clippy(req);` inside it. Early-return `None` at the entry of `try_assign_sharded_job_with_access` (L2873), `try_assign_client_shards_with_access` (L3008), and `try_assign_bitcode_shard0_with_access` (L3136) when `req.driver_kind != DriverKind::Rustc as i32`.

### Tests
- `coordinator::validate::tests::validate_execute_request_clippy_rules_and_security_guards` (covers valid `Clippy` with `CLIPPY_ARGS` + `CLIPPY_CONF_DIR` + `clippy_conf/clippy.toml`; rejects `CLIPPY_*` on `Rustc`, arbitrary `CLIPPY_CONF_DIR=/etc`, unsafe `CLIPPY_ARGS`, `clippy_conf/` symlink/traversal/duplicate/non-Clippy, `Clippy` with `link_mode != NONE`, `DriverKind::RustdocTest`, `ExecuteShards` with `Clippy`).
- `coordinator::state::tests::worker_matching_waiters_auto_install_and_anonymized_status_preserve_clippy_supported` (verifies `Clippy` request matches only `clippy_supported` workers, `RustWaiterSpec` wakes on `clippy_supported`, `auto_install_history` separates `require_clippy: false` vs `true`, `CanonicalToolchainKey` preserves `clippy_supported`, and `-Z threads` is suppressed for `Clippy`).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- coordinator::validate::tests coordinator::state::tests coordinator::prewarm::tests` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
- **Commit:** `feat(m14a): add Coordinator clippy validation, worker matching, auto-install, and rustc-only gates`

---

## Phase `14a.3`: Worker `clippy-driver` Discovery, Auto-Install, `clippy_conf/` Sandbox & Execution

- **Goal:** Discover `<sysroot>/bin/clippy-driver`, advertise `clippy_supported`, support `InstallToolchain { require_clippy: true }`, mount `clippy_conf/` read-only inside `bwrap` (and materialize safely in `sandbox.rs`), and execute `clippy-driver` cleanly with `DRIVER_KIND_RUSTC`-only gates for pipelining, sharding, and `-Z threads`.
- **Edit:**
  - `src/worker/toolchain.rs`
  - `src/worker/sandbox.rs`
  - `src/worker/bwrap.rs`
  - `src/worker/runner.rs`

### Steps
1. **`src/worker/toolchain.rs`:**
   - Add `pub clippy_bin: Option<PathBuf>` to `DiscoveredToolchain` (L176) and update all 21 struct literals in `src/worker/toolchain.rs` + 20 in `src/worker/runner.rs`.
   - Add `pub fn probe_clippy_for_toolchain(sysroot: &Path) -> Option<PathBuf>` checking `is_executable_tool_file(&sysroot.join("bin").join("clippy-driver"))`.
   - In `probe_rustc_binary_in_dir` (L356–445): call `probe_clippy_for_toolchain(&sysroot_path)`, populate `ToolchainInfo.clippy_supported = clippy_bin.is_some()` and `DiscoveredToolchain.clippy_bin`.
   - In `merge_into_existing` (L449–481): OR `clippy_supported` and fill `clippy_bin` if `None`.
   - Add `pub fn try_install_clippy_component(tc_name: &str) -> bool` (mirroring `try_install_cranelift_component` L987–1002: validate `validate_toolchain_spec(tc_name)`, run `rustup component add clippy --toolchain <tc_name>`).
   - Extend `ensure_target_and_cranelift` (L843–880) so when `req.require_clippy && !tc.info.clippy_supported`, it runs `try_install_clippy_component(spec)` and re-probes `clippy_bin` / `clippy_supported`, returning `Ok((!req.require_cranelift || tc.info.cranelift_supported) && (!req.require_clippy || tc.info.clippy_supported))`.
2. **`src/worker/sandbox.rs` & `src/worker/bwrap.rs`:**
   - In `sandbox.rs` `validate_canonical_rel_path` (L574–601): allow `Some("clippy_conf")` ONLY when `crate::action_key::is_valid_clippy_conf_canonical_path(canonical_path)` (`"clippy_conf/clippy.toml"` or `"clippy_conf/.clippy.toml"`).
   - In `sandbox.rs` `SandboxManager::materialize` pre-scan (L186–212): for any entry where `entry.canonical_path == "clippy_conf" || entry.canonical_path.starts_with("clippy_conf/")`, reject `InputKind::Symlink`, `InputKind::TreeBundle`, `entry.is_executable`, `!entry.symlink_target.is_empty()`, or duplicate `clippy_conf/` entries (mirroring `validate_clippy_conf_manifest` for standalone defense-in-depth).
   - In `bwrap.rs` `build_bwrap_rustc_command` (L1188–1192): extend RO bind-try list from `["deps", "native", "sysroot"]` to `["deps", "native", "sysroot", "clippy_conf"]`.
3. **`src/worker/runner.rs`:**
   - In `aggregate_toolchain_infos` (L2228): `aggregated[idx].clippy_supported |= tc.info.clippy_supported;`.
   - Expand `InFlightInstallGuard` / `in_flight_installs` key (L1943, L2875, L3612) to 4-tuple `(commit_hash, target_triple, require_cranelift, require_clippy)`.
   - In `InstallToolchain` handler (L3587): include `&& (!req.require_clippy || tc.info.clippy_supported)` in `already_installed`.
   - Add `clippy_bin: Option<PathBuf>` to `MatchedToolchain` (L6464, updating its 11 sites in `runner.rs`); in `find_matching_toolchain_inner` (L6498–6578), require `tc.info.clippy_supported && tc.clippy_bin.as_ref().is_some_and(|p| p.is_file())` when `request_requires_clippy(req)`.
   - In `run_assigned_job` (L5473–6272):
     - Reject `shard_spec.is_some()` or `bitcode_shard_spec.is_some()` when `req.driver_kind != DriverKind::Rustc as i32`.
     - Select `driver_exec_bin = clippy_bin` (failing job cleanly if `None`) when `request_requires_clippy(&req)`, else `rustc_bin`, and pass it into `ExecutionContext { rustc_bin: driver_exec_bin, .. }`.
     - Gate `can_pipeline_rmeta` (L5751), `effective_parallel_frontend_threads` (L5831), and `pipelined_tx` (L5860) strictly to `req.driver_kind == DriverKind::Rustc as i32`.

### Tests
- `worker::toolchain::tests::probe_clippy_and_merge_and_install_validation` (verifies `probe_clippy_for_toolchain`, `merge_into_existing` ORing `clippy_supported` + preserving `clippy_bin`, and `try_install_clippy_component` rejecting untrusted toolchain specs).
- `worker::sandbox::tests::sandbox_materializes_clippy_conf_regular_file_and_rejects_traversal_and_symlink` (verifies `clippy_conf/clippy.toml` & `clippy_conf/.clippy.toml` materialize `0o444`, while `clippy_conf/other.toml`, symlinks, and executable entries are rejected).
- `worker::bwrap::tests::build_bwrap_command_mounts_clippy_conf_ro` (verifies `--ro-bind-try <job_dir>/clippy_conf /__shardc__/clippy_conf` is present).
- `worker::runner::tests::find_matching_toolchain_requires_clippy_bin_when_driver_is_clippy` (verifies `DriverKind::Clippy` skips toolchains with `clippy_supported = false` and selects `clippy_bin` when `true`).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- worker::toolchain::tests worker::sandbox::tests worker::bwrap::tests worker::runner::tests::find_matching_toolchain` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
- **Commit:** `feat(m14a): add worker clippy-driver discovery, auto-install, clippy_conf mount, and execution`

---

## Phase `14a.4`: Client Core Helpers (Probing, Classification, `clippy.toml` Discovery, Env & `cargo clippy --fix`)

- **Goal:** Teach `ProbeCache`, `classify`, `collect`, `env`, and `cargo_cmd` to probe `clippy-driver` in `-vV`/`-V` lockstep, strip Cargo's shifted `rustc` arg, allow `--test --emit=dep-info,metadata` for Clippy, discover & stage external/symlinked `clippy.toml`, normalize Clippy env vars safely, and disable remote Clippy on `shardc cargo clippy --fix`.
- **Edit:**
  - `src/client/cache.rs`
  - `src/client/classify.rs`
  - `src/client/env.rs`
  - `src/client/collect.rs`
  - `src/client/cargo_cmd.rs`

### Contracts & Exact Rules

#### `src/client/cache.rs`
- Add `pub fn parse_clippy_short_commit_from_v(v_stdout: &str) -> Option<&str>`:
  - Requires `v_stdout.trim().starts_with("clippy ")`.
  - Extracts first whitespace-delimited token inside the trailing `(<hash> <date>)` parenthesized group; requires length `>= 7` and all ASCII hex digits.
- Add `is_clippy: bool` to `ProbeCacheKey` (L399) and `#[serde(default)] pub is_clippy: bool` to `CachedToolchainProbe` (L19).
- In `ProbeCache::probe_driver` (L437–529): accept basename `"rustc"` OR `"clippy-driver"`; for `"clippy-driver"`, accept canonical basename `"clippy-driver"`, `"rustup"`, `starts_with("clippy-driver-")`, or `starts_with("rustup")`.
- In `execute_driver_probe` (L609–686):
  - Add `.env_remove("CLIPPY_ARGS")` on the spawned probe commands (hygiene so malformed user `CLIPPY_ARGS` never interferes with `-V`/`-vV`/`--print sysroot`).
  - When `is_clippy`: verify `parse_clippy_short_commit_from_v(&v_str)` returns `Some(short_hash)` AND `commit_hash.starts_with(short_hash)` (commit-hash lockstep!); resolve `<sysroot>/bin/clippy-driver` (stat it into `sysroot_rustc` field for mtime invalidation).

#### `src/client/classify.rs`
- Export `#[allow(clippy::too_many_arguments)] pub fn classify_driver_args_for_host(..., is_clippy: bool) -> Classification` (8 args, and have existing 7-arg `classify_rustc_args_for_host` delegate with `is_clippy = false` so all existing callers stay unchanged!).
- When `is_clippy`:
  1. Strip shifted leading `rustc` positional arg: if `expanded.first()` is `Some(first)` where `!first.is_empty() && !first.starts_with('-') && !first.starts_with('@') && !first.ends_with(".rs")`, remove `expanded[0]` before `extract_dag_context` and Pass 2.
  2. Enforce metadata-only output: if `emit_kinds.is_empty()` or `!emit_kinds.iter().all(|k| k == "metadata" || k == "dep-info")` -> `local_only!("clippy linking invocation")`.
  3. At L1731 (metadata-only eligibility): change `!is_test_crate && !emit_kinds.is_empty() && ...` to `(is_clippy || !is_test_crate) && !emit_kinds.is_empty() && ...` so `cargo clippy --tests` / `--all-targets` is `RemoteEligible` while `rustc --test --emit=dep-info,metadata` remains `LocalOnly` (keeping L3143 green!).

#### `src/client/collect.rs`
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClippyConfigSource {
    /// No `clippy.toml` or `.clippy.toml` found anywhere in search order (and `CLIPPY_CONF_DIR` unset).
    None,
    /// Explicit non-empty `CLIPPY_CONF_DIR` is set, but contains neither `clippy.toml` nor `.clippy.toml`.
    /// Must still inject `CLIPPY_CONF_DIR=/__shardc__/clippy_conf` (unmounted) so Clippy does not
    /// walk `CARGO_MANIFEST_DIR` and load `/__shardc__/src/clippy.toml`.
    EmptyOverride,
    /// Config file is a regular (non-symlink) file directly inside `CARGO_MANIFEST_DIR`.
    InSrcDir,
    /// Config file is outside `CARGO_MANIFEST_DIR` (ancestor dir, explicit `CLIPPY_CONF_DIR`,
    /// or any symlink — staged as a regular file into `clippy_conf/<filename>`).
    External {
        host_dir: PathBuf,
        canonical_path: String, // "clippy_conf/clippy.toml" or "clippy_conf/.clippy.toml"
        digest: String,
        bytes: Vec<u8>,
        source_path: PathBuf, // canonicalized regular file path
    },
}

pub fn discover_clippy_config(
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    max_file_bytes: u64,
) -> anyhow::Result<ClippyConfigSource>;
```
- Exact lookup order (matching Clippy):
  1. If `client_env.get("CLIPPY_CONF_DIR").filter(|s| !s.is_empty())` is `Some(raw_dir)`: resolve `dir = lexical_normalize(&cwd.join(raw_dir))`, check both `dir.join("clippy.toml")` and `dir.join(".clippy.toml")` using **`fs::symlink_metadata(&candidate).is_ok()`** (NOT `Path::exists()`, so dangling symlinks are detected and return `Err(...)` instead of silently falling through!). If BOTH exist in the same directory, return `Err(...)` (matching Clippy's duplicate-config error so local fallback surfaces Clippy's exact message). Do NOT walk ancestors; if neither exists, return `Ok(ClippyConfigSource::EmptyOverride)`.
  2. Else if `manifest_dir` is `Some(mdir)`: normalize `let mdir_norm = lexical_normalize(&cwd.join(mdir));` and walk `mdir_norm.ancestors()`, checking both `anc.join("clippy.toml")` and `anc.join(".clippy.toml")` via **`fs::symlink_metadata(&candidate).is_ok()`** (returning `Err(...)` if both exist in the same directory; first matching ancestor wins).
  3. If found at `candidate`: check `let lmeta = fs::symlink_metadata(&candidate)?;`, canonicalize (`let canonical_candidate = fs::canonicalize(&candidate)?;` — errors on dangling symlink / unreadable), inspect `let meta = fs::metadata(&canonical_candidate)?;`, verify `meta.is_file()` and `meta.len() <= max_file_bytes` **BEFORE** calling `fs::read`.
  4. Check if `manifest_dir` is `Some(mdir)` where `let mdir_norm = lexical_normalize(&cwd.join(mdir));`:
     - `InSrcDir` requires **`!lmeta.file_type().is_symlink()`** (stage ALL symlinks — including internal ones — as `External` so `collect_symlink_entry` never drops them!) AND **`candidate.parent() == Some(mdir_norm.as_path())`** (NOT `candidate.starts_with`, so `CLIPPY_CONF_DIR=<mdir>/subdir` becomes `External` rather than breaking under `CLIPPY_CONF_DIR=/__shardc__/src`!) AND `canonical_candidate.starts_with(&canonical_mdir)` AND `!excluded_canonical_dirs.iter().any(|ex| canonical_candidate.starts_with(ex))` (canonicalizing each entry from `workspace_excluded_member_dirs(&mdir_norm)` so symlinked temp roots like `/var` -> `/private/var` match reliably!).
     - If all hold -> return `Ok(ClippyConfigSource::InSrcDir)`.
     - Otherwise -> read bytes from `canonical_candidate`, hash with `blake3`, and return `Ok(ClippyConfigSource::External { host_dir: candidate.parent().unwrap().to_path_buf(), canonical_path: format!("clippy_conf/{basename}"), digest, bytes, source_path: canonical_candidate })`.
  5. If nothing found (and `CLIPPY_CONF_DIR` was unset), return `Ok(ClippyConfigSource::None)`.

#### `src/client/env.rs`
```rust
#[derive(Debug, Clone, Copy, Default)]
pub struct ClippyEnvOptions<'a> {
    pub canonical_clippy_conf_dir: Option<&'a str>,
}

pub fn collect_normalized_env_with_clippy_options(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
    options: &EnvDiscoveryOptions<'_>,
    clippy_options: Option<ClippyEnvOptions<'_>>,
) -> CollectedEnvResult;
```
- Have existing `collect_normalized_env_with_options` (`src/client/env.rs:1083`) delegate directly with `clippy_options = None` (zero breakage to all 27 existing `EnvDiscoveryOptions` literals and exact 6-arg signature under clippy's 7-arg limit!).
- When `clippy_options` is `None` (`rustc`): ensure NO `CLIPPY_*` env var (case-insensitive prefix) is ever emitted into `result.env_vars` (even if present in `forward_env` or `env!()` discovery).
- When `let Some(clippy) = clippy_options` (`clippy-driver`):
  - Strip any raw host `CLIPPY_*` from `result.env_vars` first, then explicitly insert:
    - `CLIPPY_ARGS` from `client_env` **whenever present (including `""`)** (only if `validate_clippy_args` succeeds — `cargo-clippy` unconditionally sets `CLIPPY_ARGS=""` when no `--` args are passed, and `clippy-driver` emits `# env-dep:CLIPPY_ARGS=`);
    - `CLIPPY_DISABLE_DOCS_LINKS` from `client_env` if present (only if `validate_clippy_disable_docs_links` succeeds);
    - `CLIPPY_CONF_DIR` set to `clippy.canonical_clippy_conf_dir` if `Some(dir)`.
  - Keep deterministic sorted order (deduplicated by key).

#### `src/client/cargo_cmd.rs`
- In `run_cargo` (L1032–1060): add helper `fn is_cargo_clippy_fix_invocation(cargo_args: &[String]) -> bool`: call `let parsed = parse_cargo_command(cargo_args);`, return `true` when `parsed.subcommand == Some("clippy")` and any arg in `cargo_args[parsed.inject_idx + 1..]` before `"--"` is `"--fix"`. When `true`, set `cmd.env("SHARDC_REMOTE_CLIPPY", "0")` so non-workspace deps still compile remotely while all `clippy-driver` invocations stay local.

### Tests
- `client::cache::tests::parse_clippy_short_commit_and_probe_clippy_driver_real` (tests `parse_clippy_short_commit_from_v` valid/invalid strings, and if local `clippy-driver` exists probes it via `ProbeCache` verifying `is_clippy == true` and distinct cache key from `rustc`).
- `client::classify::tests::classify_clippy_strips_shifted_rustc_allows_test_metadata_and_rejects_link` (verifies `clippy-driver` strips leading `/usr/bin/rustc`, allows `--test --emit=dep-info,metadata`, rejects `--emit=link`, and preserves `rustc --test --emit=dep-info,metadata` as `LocalOnly`).
- `client::collect::tests::discover_clippy_config_handles_in_crate_ancestor_env_and_escaping_symlink` (verifies `InSrcDir`, workspace-root ancestor -> `External("clippy_conf/clippy.toml")`, `CLIPPY_CONF_DIR` overriding ancestor without walking up, empty `CLIPPY_CONF_DIR` dir -> `EmptyOverride`, relative `manifest_dir` resolved against `cwd`, and symlink inside crate -> `External`).
- `client::env::tests::collect_normalized_env_clippy_isolation_and_forwarding` (verifies `rustc` strips `CLIPPY_*` even if in `extra_forward_keys`, while `clippy` forwards validated `CLIPPY_ARGS` including `CLIPPY_ARGS=""`, `CLIPPY_DISABLE_DOCS_LINKS`, and sets canonical `CLIPPY_CONF_DIR`).
- `client::cargo_cmd::tests::is_cargo_clippy_fix_invocation_checks_before_dashdash` (verifies `clippy --fix`, `clippy --all-targets --fix`, ignores `clippy -- --fix` after `--`, ignores `build --fix`).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- client::cache::tests client::classify::tests client::collect::tests client::env::tests client::cargo_cmd::tests` passes.
  - `cargo check --all-targets` passes with 0 errors and 0 warnings.
- **Commit:** `feat(m14a): add client clippy-driver probing, classification, clippy.toml discovery, and env isolation`

---

## Phase `14a.5`: Client Wiring (`rewrite.rs`, `daemon.rs`, `shadow.rs`, `wrap.rs`, `trace.rs`)

- **Goal:** Wire end-to-end remote `clippy-driver` execution through the client daemon, macOS shadow proc-macro host selector, `PathMapping`, `run_wrap_traced` (daemon + direct paths), and telemetry spans.
- **Edit:**
  - `src/client/rewrite.rs`
  - `src/client/daemon.rs`
  - `src/client/shadow.rs`
  - `src/client/wrap.rs`
  - `src/client/trace.rs`

### Steps
1. **`src/client/rewrite.rs`:**
   - Add `pub clippy_conf_root: Option<PathBuf>` and `pub synthetic_clippy_conf_dir: Option<String>` to `PathMapping` (L8–20).
   - In `PathMapping::replacement_pairs` (L26–78): when `Some(conf_root) = &self.clippy_conf_root`, map `"/__shardc__/clippy_conf"` -> `conf_root`.
   - Thread `mapping.synthetic_clippy_conf_dir.as_deref()` into `verify_and_rewrite_env_dep_rest` (from both `rewrite_dep_info_and_verify_env` L417 and `verify_env_dep_lines` L341). Before prefix rewriting, if `key == "CLIPPY_CONF_DIR"` and `let Some(expected_synthetic) = synthetic_clippy_conf_dir`:
     - If `remote_val.as_deref() == Some(expected_synthetic)`: accept and return `Ok((key.to_string(), client_env.get("CLIPPY_CONF_DIR").cloned()))` so `.d` matches local `client_env` verbatim (unset or relative, preserving Cargo's incremental `.d` fingerprint while file deps like `/__shardc__/clippy_conf/clippy.toml` still rewrite via `clippy_conf_root`).
     - Else: return `Err(EnvDepMismatch { key: key.to_string(), expected_local: Some(expected_synthetic.to_string()), observed_remote: remote_val })`.
   - Update all 17 `PathMapping { ... }` literals in `src/client/rewrite.rs` (2) and `src/client/wrap.rs` (15) (populating `synthetic_clippy_conf_dir` at `wrap.rs:2848` and `wrap.rs:3848`, and `None` in the remaining 15 literals).
2. **`src/client/daemon.rs` & `src/client/shadow.rs`:**
   - Add `pub has_clippy_worker: bool` and `pub has_auto_install_worker: bool` to `ClusterCapabilities` (`daemon.rs:1129–1190`, derived from `ClusterStatus`: `has_clippy_worker = status.workers.iter().any(|w| w.toolchains.iter().any(|tc| tc.clippy_supported))` and `has_auto_install_worker = status.supports_auto_install || status.workers.iter().any(|w| w.auto_install_toolchains)`). Update `DaemonResponse::TreeBundleWorker` (with `#[serde(default)]`), handler (L5031), `DaemonClient::cluster_capabilities` (L11544), and all 9 struct literals (`daemon.rs` 8 + `wrap.rs` 1).
   - In `ClusterHostSnapshot::best_eligible_worker_speed` (`daemon.rs:1256–1352`): check `let require_clippy = crate::action_key::request_requires_clippy(req);` and `&& (!require_clippy || tc.clippy_supported)`.
   - In `select_shadow_worker_host_for_link` (`shadow.rs:47–115`): add `#[allow(clippy::too_many_arguments)]` and `require_clippy: bool`, enforcing `if require_clippy && !tc.clippy_supported { continue; }`; update `select_shadow_worker_host` wrapper (`shadow.rs:127` -> `false`) and all 6 unit-test calls (`shadow.rs:1434, 1449, 1466, 1519, 1536, 1553`).
   - Add `#[serde(default)] require_clippy: bool` to `DaemonRequest::ResolveShadowHost` (`daemon.rs:448`), forward in handler (`L4944`) and `DaemonClient::resolve_shadow_host_for_link` (`L11396`), and update `resolve_shadow_host` wrapper (`daemon.rs:11383` -> `false`) and 2 unit-test calls (`daemon.rs:28450, 28469`).
3. **`src/client/trace.rs`:**
   - Add private `is_clippy: bool` (initialized `false` in `TraceSession::start`, L241) plus `pub fn set_is_clippy(&mut self, is_clippy: bool)` and `pub fn is_clippy(&self) -> bool`.
4. **`src/client/wrap.rs`:**
   - In `build_crate_span_wire` (L297–403): when `trace.is_clippy()` is `true`, set `kind = CrateKindProto::CrateKindClippy as i32`. In the `offload_category` match (`L368–384`), preserve `CompileError => ""` first, then `!is_remote_success => "local_fallback"`, then `if trace.is_clippy() { "remote_clippy" }` before `shadow_proc_macro` / `pure_rust` (so Clippy `-D warnings` non-zero exits keep `""` consistently with `rustc` compile errors).
   - In `verify_driver_and_probe` (L7539–7597): accept basename `"clippy-driver"` AND update `canonical_name` (`L7545–7557`) to accept `"clippy-driver"`, `starts_with("clippy-driver-")`, or `starts_with("rustup")` when `is_clippy`; add `.env_remove("CLIPPY_ARGS")` on probe commands; verify `parse_clippy_short_commit_from_v(&v_str)` matches `commit_hash` prefix.
   - In `run_wrap_traced` (L1447–2900 & direct path L3817):
     - Compute `let is_clippy = rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver");` and call `if let Some(t) = trace.as_mut() { t.set_is_clippy(is_clippy); }`.
     - Call `classify_driver_args_for_host(..., is_clippy)`.
     - **Right after `Classification::RemoteEligible(classified)`** (so `fallback_dag_ctx` and `daemon` are available and local fallback ALWAYS runs BwoB hydration + jobserver permit + DAG recording via `run_shardable_or_local_fallback`!), apply the 4 Clippy fallback gates when `is_clippy` (using `client_env`, plus `std::env::var_os(...)` check when `inherit_os_env` to catch non-UTF-8 values!):
       1. `!config.client.remote_clippy` -> `"remote_clippy_disabled"`.
       2. `client_env.contains_key("__CARGO_FIX_PLZ") || (inherit_os_env && std::env::var_os("__CARGO_FIX_PLZ").is_some())` -> `"clippy_fix_local"`.
       3. Non-UTF-8 `CLIPPY_ARGS` (when `inherit_os_env`) OR `client_env.get("CLIPPY_ARGS")` failing `validate_clippy_args` -> `"unsupported_clippy_args"`.
       4. Non-UTF-8 `CLIPPY_DISABLE_DOCS_LINKS` / `CLIPPY_CONF_DIR` (when `inherit_os_env`), `client_env.get("CLIPPY_CONF_DIR").is_some_and(String::is_empty)` (empty `CLIPPY_CONF_DIR=""` searches `cwd`), OR `client_env.get("CLIPPY_DISABLE_DOCS_LINKS")` failing `validate_clippy_disable_docs_links` -> `"unsupported_clippy_env"`.
     - Gate `host_build_recipe` construction (`L1839`) with `&& !is_clippy` (never record shadow proc-macro `BuildRecipe`s for `clippy-driver`).
     - After `daemon_caps` fetch (L1958): if `is_clippy` and `let Some(caps) = daemon_caps.as_ref()` and `!caps.has_clippy_worker && !caps.has_auto_install_worker`, fall back locally via `run_shardable_or_local_fallback` with `"no_clippy_worker"` (when `has_auto_install_worker == true`, proceed to Coordinator so `InstallToolchain { require_clippy: true }` can trigger!).
     - Forward `is_clippy` as `require_clippy` to `resolve_shadow_host_for_link` (L2156) so macOS `clippy-driver` + proc-macros only shadows onto Linux architectures with `clippy_supported`.
     - **BEFORE `L2571` (`collect_normalized_env_with_options`)**, when `is_clippy`, call `discover_clippy_config(manifest_dir, cwd, client_env, config.client.max_source_bytes)` (falling back locally via `run_shardable_or_local_fallback` with `"clippy_conf_error"` on `Err`), producing:
       - `canonical_clippy_conf_dir: Option<&'static str>` (`Some("/__shardc__/src")` for `InSrcDir`, `Some("/__shardc__/clippy_conf")` for `External` and `EmptyOverride`, `None` for `None`),
       - `clippy_conf_root: Option<PathBuf>` (`Some(host_dir)` for `External`, else `None`),
       - `clippy_conf_external: Option<(String, String, Vec<u8>, PathBuf)>` (`(canonical_path, digest, bytes, source_path)` for `External`).
     - Build `clippy_env_options = if is_clippy { Some(ClippyEnvOptions { canonical_clippy_conf_dir }) } else { None }` and pass it to `collect_normalized_env_with_clippy_options` at **ALL 6 env-collection sites in `wrap.rs`**: `L2571` (initial), `L2779` (daemon `ws_rel`), `L3427` (`ManifestEnvDep` retry), `L3498` (`CanonicalSrcPathLeak` retry), `L3591` (`missing_env_keys` retry), and `L7716` (`apply_direct_layout_and_env`, adding `clippy_env_options: Option<ClippyEnvOptions<'a>>` to `DirectManifestEnvCtx<'a>` at `L7672`).
     - Inject `clippy_conf_external` into `collected` in **BOTH** paths:
       - **Daemon path (inside `for bundle_attempt in 0..2`, right after `L2727`):** push `InputFile { canonical_path, digest, kind: InputKind::Regular as i32, is_executable: false, symlink_target: String::new() }`, sort `collected.input_manifest` by `canonical_path`, insert `(digest.clone(), source_path.clone())` into `collected.blob_paths`, add `bytes.len() as u64` to `collected.source_bytes`, update `trace.set_input_files(...)`, and set `mapping.clippy_conf_root = clippy_conf_root.clone()` and `mapping.synthetic_clippy_conf_dir = canonical_clippy_conf_dir.map(str::to_string)` at `L2848`.
       - **Direct path (right after `L3793`):** push `InputFile`, sort `collected.input_manifest` by `canonical_path`, insert `(digest, bytes)` into `collected.blob_bytes`, add `bytes.len() as u64` to `collected.source_bytes`, update `trace.set_input_files(...)`, and set `mapping.clippy_conf_root = clippy_conf_root` and `mapping.synthetic_clippy_conf_dir = canonical_clippy_conf_dir.map(str::to_string)` at `L3848`.
     - Set `driver_kind: if is_clippy { DriverKind::Clippy as i32 } else { DriverKind::Rustc as i32 }`, `allow_cgu_sharding: if is_clippy { false } else { ... }`, `parallel_frontend_threads: if is_clippy { 0 } else { ... }` on `ExecuteRequest` in both daemon (L2817) and direct (L3817) paths.
     - At `L3697`, include `|| is_clippy` in the `"no eligible"` cluster-status cache invalidation guard so stale `ClusterCapabilities` refreshes immediately if a Clippy worker disconnects mid-build.

### Tests
- `client::rewrite::tests::path_mapping_rewrites_clippy_conf_root_and_handles_synthetic_clippy_conf_dir` (covers `clippy_conf_root` path rewriting, synthetic `CLIPPY_CONF_DIR` accepted when local `CLIPPY_CONF_DIR` is unset or relative and emitted verbatim in `.d`, and unexpected remote `CLIPPY_CONF_DIR` rejected with `EnvDepMismatch`)
- `client::shadow::tests::select_shadow_worker_host_filters_by_require_clippy`
- `client::daemon::tests::cluster_capabilities_and_best_speed_respect_clippy_supported`
- `client::wrap::tests::build_crate_span_wire_marks_clippy_offload_category_and_kind`

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- client::rewrite::tests client::shadow::tests client::daemon::tests client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `feat(m14a): wire client clippy-driver offloading, shadow filtering, PathMapping, and telemetry`

---

## Phase `14a.6`: Real End-to-End Verification Suite (`tests/m14a_remote_clippy_e2e.rs`)

- **Goal:** Verify M14a end-to-end against live Coordinator + Worker (`bwrap` / `linux-ns` where available, matching existing E2E harnesses) with real `clippy-driver` executions, Action Cache hits, workspace-root & symlinked `clippy.toml`, `CLIPPY_ARGS`, security rejections, and zero `.rlib` BwoB hydration.
- **Edit:**
  - `tests/m14a_remote_clippy_e2e.rs` (new file)

### Tests (3 E2E tests)
All tests isolate `config.data_dir` and `config.client.daemon_socket` and assert real `clippy-driver` availability on `big-server-vm`. In Tests 1 & 2, set `client_cfg.client.colocated_worker = true` so speculative local hedging cannot race tiny crates and flake remote/AC-hit assertions.
1. **`m14a_e2e_remote_clippy_lints_cache_hit_rustc_isolation_and_zero_rlib_hydration`:**
   - Spins up a live Coordinator + Worker + Client daemon with BwoB enabled.
   - Compiles a dependency crate (`dep_lib`) remotely via `rustc` (leaving an `MRSTUB01` `.rlib` stub + real `.rmeta` on disk).
   - Runs `shardc` wrapping real `clippy-driver` (with Cargo's shifted `<rustc>` leading arg, `CLIPPY_ARGS=""` matching real `cargo-clippy`, and `--crate-type lib --emit=dep-info,metadata`) on a workspace crate containing a deliberate Clippy lint (`clippy::eq_op`, e.g., `if x == x`) depending on `dep_lib`:
     - Asserts remote miss execution succeeds, emits the rewritten local-path `clippy::eq_op` warning, writes `.rmeta` + `.d`, and **does NOT hydrate `dep_lib`'s `.rlib` stub** (`MRSTUB01` remains intact!).
     - Runs the exact same `clippy-driver` invocation a second time -> asserts **Action Cache hit** (`action_cache_hits` increments!) with identical rewritten lint warning!
     - Runs plain `rustc` with the **identical** `--crate-type lib --emit=dep-info,metadata` args on the same crate -> asserts **no Action Cache collision** (plain `rustc` does NOT replay Clippy's `clippy::eq_op` warning!).
     - Runs `clippy-driver` with `--test --emit=dep-info,metadata` on the same crate -> asserts remote execution succeeds (`--test` metadata eligibility for Clippy).
2. **`m14a_e2e_clippy_toml_ancestor_symlink_clippy_args_and_fix_fallback`:**
   - Tests workspace-root ancestor `clippy.toml` (setting e.g. `too-many-arguments-threshold = 1`) for a nested member crate `crates/sub` -> asserts remote `clippy-driver` enforces the workspace-root rule!
   - Removes `<ws>/clippy.toml` first, then creates symlink `crates/sub/clippy.toml -> ../../shared_clippy.toml` -> asserts remote `clippy-driver` enforces the symlinked config (proving symlink resolution rather than ancestor fallback)!
   - Tests `CLIPPY_ARGS="__CLIPPY_HACKERY__-D__CLIPPY_HACKERY__clippy::eq_op__CLIPPY_HACKERY__"` -> asserts remote `clippy-driver` denies `clippy::eq_op` with non-zero exit code!
   - Tests unsafe `CLIPPY_ARGS` (e.g. `-C__CLIPPY_HACKERY__linker=sh`) and `__CARGO_FIX_PLZ=1` -> asserts clean local fallback without incrementing remote execution counters!
3. **`m14a_e2e_coordinator_security_validation_and_clippy_worker_matching`:**
   - Starts a Coordinator with `multi_tenant = true` (provisioning worker + tenant tokens so anonymized `ClusterStatus` / `CanonicalToolchainKey` and `ClusterStatus.supports_auto_install` are exercised!).
   - Submits raw gRPC `ExecuteRequest` / `ExecuteShardsRequest` directly to the live Coordinator:
     - Rejects `CLIPPY_ARGS` / `CLIPPY_CONF_DIR` on `DriverKind::Rustc`.
     - Rejects `CLIPPY_CONF_DIR=/etc` and `clippy_conf/evil.toml` / `clippy_conf/` symlink on `DriverKind::Clippy`.
     - Rejects `DriverKind::Clippy` with `LinkMode::WorkerNativeLibc`.
     - Rejects `DriverKind::RustdocTest` (M14a guard).
     - Rejects `ExecuteShardsRequest` with `DriverKind::Clippy`.
   - Registers 2 workers (one `clippy_supported = false, auto_install_toolchains = true`, one `clippy_supported = true, auto_install_toolchains = false`) and verifies tenant-scoped anonymized `ClusterStatus` preserves both distinct worker summaries (`clippy_supported` preserved), sets `ClusterStatus.supports_auto_install == true` while redacting per-worker `WorkerSummary.auto_install_toolchains == false`, and routes `DriverKind::Clippy` exclusively to the `clippy_supported = true` worker.

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --test m14a_remote_clippy_e2e -- --nocapture` — 3/3 passed.
  - `cargo test --lib -- --test-threads=8 --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` — all passed.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
  - `bash scripts/test_packaging.sh` — all checks passed.
- **Commit:** `test(m14a): add real E2E suite for remote clippy-driver, config discovery, and security validation`
