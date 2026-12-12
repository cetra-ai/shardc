# Milestone 1 Plan: Client Reliability, Cargo Hygiene & BwoB Defaults

Fixes Bugs #3 (`insta`/`figment` clean Cargo `--config` injection), #6 (`hexyl`/`ron`/`dprint`/`ripgrep` cluster capability probe resilience & `Unknown` vs `Known(false)`), #7 (`goblin::parse_self` opt-in `.rlib` materialization via `bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES`), and flips the default `ClientConfig.bwob_local_overflow` from `true` to `false` so local `./target` stays spotless by default.

## Prerequisites

- Base commit: `main` at `47ca907` (clean working tree).
- Build & test environment: NEVER compile or test `many-rusts` locally on `ragnarok`. All Cargo checks/tests run via `rsync` to `big-server-vm` under `flock /tmp/mr-big-build.lock` with `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, `touch`ing edited files after `rsync`, unsetting `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTUP_TOOLCHAIN`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`, and prepending `/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin:$HOME/.local/bin` to `PATH`.

## Read first

- `docs/DESIGN_OVERNIGHT_BUGFIXES.md` — Part 1 (Milestone 1) and Decisions D1–D3.
- `src/client/cargo_cmd.rs` — `is_non_project_cargo_invocation`, `extract_cargo_target_dir`, `cargo_args_specify_target_dir`, `is_rustdoc_wrapper_path`, `run_cargo` (lines 385–940).
- `tests/cargo_shim_e2e.rs` — `FAKE_CARGO_SCRIPT`, `assert_intercepted` (lines 15–230, 266–359).
- `src/client/daemon.rs` — `DaemonResponse` (lines 640–660), `get_or_connect_control_channel` / `evict_control_channel` / `evict_channel` (lines 2526–2625), `resolve_cluster_host_snapshot_with_timeout` (lines 2888–2960), `DaemonRequest::GetClusterStatus` / `HasMatchingHostWorker` / `HasTreeBundleWorker` (lines 4365–4465), `fetch_cluster_status_for_probe` (lines 5256–5302), `DaemonClient::has_matching_host_worker` / `cluster_capabilities` / `has_tree_bundle_worker` (lines 9600–9667, 9894–9898), and tests at lines 13870–13909, 16288–16305, 16763–16793, 18308–18350.
- `src/client/wrap.rs` — `should_prepare_base_sysroot`, `select_remote_link_mode` (lines 674–720), `wrap_rustc` probe/link-mode/bundle/omit paths (lines 1770–1945, 2073–2145, 3045–3058), `try_client_assembler_sharding` (lines 5294–5405).
- `src/config.rs` — `ClientConfig`, `Default for ClientConfig` (lines 55–130), `Config::load_with_env` (lines 485–536), `config_m6b2_defaults_env_overrides_and_validation` (lines 1929–1975).
- `tests/m6b1_bwob_e2e.rs` (lines 1633–1675) and `tests/m2b_daemon_cargo_e2e.rs` (lines 615–682).

## What it is, and what it is not

- **In scope (Milestone 1):**
  - Clean Cargo `--config build.target-dir=...` and `--config build.rustdoc=...` injection for built-in Cargo subcommands (no `CARGO_TARGET_DIR` / `RUSTDOC` env leaks into test binaries); env-var fallback preserved for external subcommands and legacy `RUSTDOC` env.
  - 1-shot retry on stale control-channel eviction, stale-grace preservation across transient transport errors in both `evict_control_channel` and `evict_channel`, backward/forward-compatible `probe_unavailable: bool` IPC field on `MatchingHostWorker` and `TreeBundleWorker`, and optimistic remote execution/linking on `Unknown` (`Ok(None)`).
  - Default `ClientConfig.bwob_local_overflow = false`, plus normalized `bwob_hydrate_crates: Vec<String>` (`SHARDC_HYDRATE_CRATES` comma-separated, overriding TOML) forcing `omit_output_blobs = false` on both daemon and direct paths.
- **Out of scope (deferred to Milestone 2):**
  - Proto changes (`ActionResult`, `WorkerSummary`, `WorkerRegister`), `.rodata` path-leak scanning, universal `--remap-path-prefix`, and `/__shardc__/ws[/<rel>]` workspace-relative layout.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Inject `--config build.target-dir=...` and `--config build.rustdoc=...` for built-in Cargo subcommands; preserve env wrapping when user sets `RUSTDOC` or invokes external/non-built-in subcommands (`clippy`, `nextest`, `--explain`). |
| D2 | 1-shot stale control-channel retry + preserve stale snapshot across transient transport errors + additive `#[serde(default)] probe_unavailable: bool` IPC field with optimistic remote linking (`ClientVirtualSysroot` -> `WorkerNativeLibc` gated by `!needs_external_sysroot`) and conservative `daemon_can_mount_real_manifest = false` on `Unknown`. |
| D3 | Flip `bwob_local_overflow` default to `false`; add `bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES` (overrides TOML; empty clears; normalized `trim` + `-` -> `_`). |

## Versions

No new dependencies. Reuses existing `toml = "1.2.3"` already in `Cargo.toml`.

## Dependency Graph

```text
Phase 1 (Bug #3: cargo_cmd.rs, cargo_shim_e2e.rs, cargo_config_env_e2e.rs)  ──┐
                                                                               ├──► Merge to plan branch
Phase 2 (Bug #6: daemon.rs, wrap.rs) ──► Phase 3 (Bug #7 + default:           │
                                           config.rs, wrap.rs,                 │
                                           m6b1_bwob_e2e.rs,                   │
                                           m2b_daemon_cargo_e2e.rs)           ─┘
```

- **Parallel execution:** Phase 1 and Phase 2 have **zero overlapping files** and run simultaneously in separate worktrees branched from `47ca907`.
- **Sequential dependency:** Phase 3 edits `src/client/wrap.rs` and runs immediately after Phase 2 merges into the plan branch.

---

## Phase 1: Clean Cargo `--config` Injection for `build.target-dir` & `build.rustdoc` (Bug #3)

**Goal:** Stop `shardc cargo` from leaking `CARGO_TARGET_DIR` and `RUSTDOC` env vars into test subprocesses by injecting Cargo `--config` flags for built-in subcommands while preserving env-var fallback for external subcommands and legacy `RUSTDOC` env.

**Edit:**
- `src/client/cargo_cmd.rs`
- `tests/cargo_shim_e2e.rs`
- `tests/cargo_config_env_e2e.rs` (new)

**Contracts:**

```rust
// src/client/cargo_cmd.rs

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCargoCommand<'a> {
    /// Index in `args` immediately before the subcommand token (after optional leading
    /// `+<toolchain>` and all leading Cargo global options). If no subcommand is present,
    /// equals the stopping index `i` (e.g. an unrecognized flag or `--`), or `args.len()`
    /// if the end of `args` was reached.
    pub inject_idx: usize,
    /// First non-option subcommand token before `--`, if any.
    pub subcommand: Option<&'a str>,
    /// True iff `subcommand` is a built-in Cargo subcommand that accepts outer `--config`.
    pub is_builtin_subcommand: bool,
}

pub fn parse_cargo_command(args: &[String]) -> ParsedCargoCommand<'_>;

/// Extracts the last `build.<key>` string value from `--config ...` / `--config=...` flags
/// in `args` before `--` (or before `limit_idx` when restricting to leading global flags).
pub fn extract_cargo_config_string(
    args: &[String],
    limit_idx: usize,
    section: &str,
    key: &str,
) -> Option<String>;

/// Formats a TOML `--config` assignment `<section>.<key>="<escaped>"` using `toml::Value::String`.
pub fn format_cargo_config_string_override(section: &str, key: &str, value: &str) -> String;
```

Built-in subcommand set (exact list):
```rust
matches!(
    subcmd,
    "build" | "b"
        | "test" | "t"
        | "check" | "c"
        | "run" | "r"
        | "bench"
        | "doc"
        | "rustc"
        | "rustdoc"
        | "metadata"
        | "clean"
        | "fix"
        | "fetch"
        | "tree"
        | "update"
        | "verify-project"
        | "package"
        | "publish"
        | "install"
)
```

Leading global options skipped by `parse_cargo_command` (after optional leading `+<toolchain>` at index 0):
- Flag-only: `"-v" | "-vv" | "-vvv" | "-q" | "--verbose" | "--quiet" | "--frozen" | "--locked" | "--offline"` (also handle arbitrary `-vv...` where `a.len() >= 2 && a.starts_with('-') && a[1..].bytes().all(|b| b == b'v')`).
- Attached value (advance by 1): `a.starts_with("--color=") || a.starts_with("--config=") || (a.starts_with("-Z") && a.len() > 2) || (a.starts_with("-C") && a.len() > 2)`.
- Separate value (advance by 2 if `args.get(i + 1).is_some_and(|v| v != "--")`, else stop and return `ParsedCargoCommand { inject_idx: i, subcommand: None, is_builtin_subcommand: false }`): `"--color" | "--config" | "-Z" | "-C"`.
- Any other `-...` flag (e.g. `--explain`, `--help`, `-V`) or `"--"`: stop scanning and return `ParsedCargoCommand { inject_idx: i, subcommand: None, is_builtin_subcommand: false }`.
- End of `args` reached without a subcommand: return `ParsedCargoCommand { inject_idx: args.len(), subcommand: None, is_builtin_subcommand: false }`.
- First non-`-` token: `subcommand: Some(a)`, `inject_idx: i`, `is_builtin_subcommand: <match above>`.

**Steps:**

1. Add `ParsedCargoCommand`, `parse_cargo_command`, `extract_cargo_config_string`, and `format_cargo_config_string_override` in `src/client/cargo_cmd.rs`:
   - `extract_cargo_config_string(args, limit_idx, section, key)` scans `args[..limit_idx.min(args.len())]` stopping at `"--"`:
     - Matches `"--config"` followed by `val` (where `val != "--"`), or `arg.strip_prefix("--config=")`.
     - Parses `val` via `toml::from_str::<toml::Table>(val).ok()`.
     - Reads `table.get(section).and_then(|v| v.as_table()).and_then(|t| t.get(key)).and_then(|v| v.as_str())`.
     - Tracks the **last** non-empty match (Cargo last-wins semantics).
   - `format_cargo_config_string_override(section, key, value)` returns `format!("{section}.{key}={}", toml::Value::String(value.to_string()))`.
2. Build `final_cargo_args: Vec<String>` in `run_cargo` instead of passing `cargo_args` directly to `cmd.args(cargo_args)` at line 853 (call `cmd.args(&final_cargo_args)` after the BwoB config block finishes):
   - Parse `let parsed = parse_cargo_command(cargo_args);` and `let mut injected_configs: Vec<String> = Vec::new();`.
   - Keep the existing `if bwob_enabled { ... }` block, and **gate BOTH target-dir and rustdoc wrapper injection** inside `if !is_non_project_cargo_invocation(cargo_args) { ... }`.
3. Update target-dir detection & injection inside `if bwob_enabled && !is_non_project_cargo_invocation(cargo_args)`:
   - Check user-explicit target dir in priority order (first match sets `effective_bwob_target_dir` and skips injecting our BwoB target dir):
     1. `extract_cargo_target_dir(cargo_args)` (`--target-dir`) -> `Some(lexical_normalize(&cwd.join(cli_target_dir)))`.
     2. `extract_cargo_config_string(cargo_args, cargo_args.len(), "build", "target-dir")` (`--config build.target-dir=...` anywhere before `--`) -> `Some(lexical_normalize(&cwd.join(Path::new(&cfg_td))))`.
     3. `std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty())` -> `Some(lexical_normalize(&cwd.join(Path::new(&env_td))))`.
     4. `std::env::var_os("CARGO_BUILD_TARGET_DIR").filter(|s| !s.is_empty())` -> `Some(lexical_normalize(&cwd.join(Path::new(&env_btd))))`.
   - If none of 1–4 matched and `!cargo_args_specify_target_dir(cargo_args)`:
     - Resolve `bwob_target_dir` via `resolve_cargo_bwob_target_dir(...)`.
     - If `parsed.is_builtin_subcommand` and `let Some(td_str) = bwob_target_dir.to_str()`:
       - Push `"--config".to_string()` and `format_cargo_config_string_override("build", "target-dir", td_str)` into `injected_configs` (do **not** set `CARGO_TARGET_DIR` in env).
     - Else (external / non-built-in subcommand or non-UTF-8 path):
       - Keep `cmd.env("CARGO_TARGET_DIR", &bwob_target_dir);`.
     - Set `effective_bwob_target_dir = Some(bwob_target_dir);`.
4. Update rustdoc wrapper injection inside `if bwob_enabled && !is_non_project_cargo_invocation(cargo_args)`:
   - Call `ensure_rustdoc_wrapper_symlink(&config.client_bin_dir(), &exe)`.
   - On `Ok(wrapper_symlink)`:
     - Check legacy `RUSTDOC` env: `let env_rustdoc = std::env::var_os("RUSTDOC").filter(|s| !s.is_empty());`.
     - Always scrub recursive `SHARDC_REAL_RUSTDOC` if it already points to our wrapper (`is_rustdoc_wrapper_path(Path::new(&existing_real), &wrapper_symlink, &exe)` -> `cmd.env_remove("SHARDC_REAL_RUSTDOC")`).
     - **Case A — User already set `RUSTDOC` in env** (`env_rustdoc.is_some()`):
       - If `!is_rustdoc_wrapper_path(Path::new(&existing), &wrapper_symlink, &exe)`, set `cmd.env("SHARDC_REAL_RUSTDOC", existing)`.
       - Set `cmd.env("RUSTDOC", &wrapper_symlink)` (Cargo checks legacy `RUSTDOC` before `--config build.rustdoc`, so env wrapping is required here).
     - **Case B — `RUSTDOC` env is unset, `parsed.is_builtin_subcommand`, and `let Some(ws_str) = wrapper_symlink.to_str()`**:
       - Determine any user-configured rustdoc binary to preserve in `SHARDC_REAL_RUSTDOC` (CLI leading `--config build.rustdoc=...` takes precedence over `CARGO_BUILD_RUSTDOC`):
         - `let user_rustdoc = extract_cargo_config_string(cargo_args, parsed.inject_idx, "build", "rustdoc").or_else(|| std::env::var("CARGO_BUILD_RUSTDOC").ok().filter(|s| !s.is_empty()));`
         - If `let Some(ur) = user_rustdoc` and `!is_rustdoc_wrapper_path(Path::new(&ur), &wrapper_symlink, &exe)`:
           - `cmd.env("SHARDC_REAL_RUSTDOC", ur);`
       - Push `"--config".to_string()` and `format_cargo_config_string_override("build", "rustdoc", ws_str)` into `injected_configs` (do **not** set `RUSTDOC` in env).
     - **Case C — `RUSTDOC` env is unset, external / non-built-in subcommand (or non-UTF-8 wrapper path)**:
       - Set `cmd.env("RUSTDOC", &wrapper_symlink);`.
5. Assemble `final_cargo_args`:
   - If `injected_configs.is_empty()`, `cargo_args.to_vec()`.
   - Otherwise splice `injected_configs` into `cargo_args` at `parsed.inject_idx` (after leading `+<toolchain>` and leading global flags, immediately before the subcommand), and pass `cmd.args(&final_cargo_args)`.
6. Update `tests/cargo_shim_e2e.rs`:
   - Extend `FAKE_CARGO_SCRIPT` to also print `CARGO_TARGET_DIR` and `RUSTDOC` env vars (`printf 'CARGO_TARGET_DIR=%s\n' "${CARGO_TARGET_DIR:-}"`, `printf 'RUSTDOC=%s\n' "${RUSTDOC:-}"`).
   - Update `assert_intercepted` signature to accept `xdg_cache_home: &Path` (or `&ShimTestEnv`) and verify:
     - `REAL_CARGO_ARGS` equals `format!("--config build.rustdoc=\"{}\" {expected_args}", xdg_cache_home.join("shardc/client/bin/shardc-rustdoc").display())`.
     - `CARGO_TARGET_DIR` and `RUSTDOC` are empty (`Some("")`) in the fake cargo environment.
7. Add `tests/cargo_config_env_e2e.rs` (starting with `#![cfg(unix)]`, since it uses `PermissionsExt::from_mode` and `#!/bin/sh`) with isolated XDG/env test helpers (scrubbing all `CARGO_*`, `SHARDC_*`, `RUSTDOC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `RUSTC`, `RUSTUP_TOOLCHAIN`, `ZERO_AR_DATE`, isolating `CARGO_HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR` (`0700`) with `daemon_idle_timeout_secs = 2`, and shutting down any test daemon in cleanup):
   - **`cargo_test_does_not_leak_cargo_target_dir_or_rustdoc_env_and_uses_bwob_dir`:**
     - **Preserve inherited `PATH` and `HOME`** (like `ClientTestEnv::shardc_command` in `tests/m6b1_bwob_e2e.rs:147–162`) so real `cargo`, `rustc`, `rustdoc`, `cc`, and `$HOME/.rustup` resolve normally while `CARGO_TARGET_DIR` and `RUSTDOC` are scrubbed.
     - Create a temporary Cargo package with `Cargo.toml` and `src/lib.rs` containing a `#[test]` that asserts `std::env::var_os("CARGO_TARGET_DIR").is_none()` and `std::env::var_os("RUSTDOC").is_none()`.
     - Write a client config with `coordinator_url = "http://127.0.0.1:9"`, `bwob = true`, `daemon_idle_timeout_secs = 2` (compiles locally via fallback without needing a coordinator).
     - Run `shardc --config <cfg> cargo test -- --nocapture` with clean env (`CARGO_TARGET_DIR` removed).
     - Assert exit 0 AND that `<ws>/target/bwob` exists and contains build artifacts (proving `--config build.target-dir` redirected Cargo into `target/bwob` without setting `CARGO_TARGET_DIR`).
   - **`cargo_external_subcommand_uses_env_fallback_and_legacy_rustdoc_env_is_preserved`:**
     - Create a fake `cargo` shell script in a temp bin dir and prepend that dir to `PATH` so `resolve_real_cargo` selects the fake script:
       - If `[ "$1" = "metadata" ]`, print `{"target_directory":"<ws>/target"}` and exit 0 (so `resolve_cargo_bwob_target_dir` returns `Some("<ws>/target/bwob")`).
       - Otherwise print `REAL_CARGO_ARGS=$*`, `CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-}`, `RUSTDOC=${RUSTDOC:-}`, `SHARDC_REAL_RUSTDOC=${SHARDC_REAL_RUSTDOC:-}`.
     - Sub-case 1 (external subcommand): run `shardc --config <cfg> cargo fakeext --flag` -> assert `REAL_CARGO_ARGS == "fakeext --flag"` (no `--config` injected), `CARGO_TARGET_DIR == "<ws>/target/bwob"`, and `RUSTDOC` ends with `shardc-rustdoc`.
     - Sub-case 2 (legacy `RUSTDOC` env on built-in subcommand): run `shardc --config <cfg> cargo build` with `RUSTDOC=/usr/bin/env` -> assert `REAL_CARGO_ARGS` contains `--config build.target-dir=` and does **not** contain `build.rustdoc=`, `CARGO_TARGET_DIR == ""`, `SHARDC_REAL_RUSTDOC == "/usr/bin/env"`, and `RUSTDOC` ends with `shardc-rustdoc`.
     - Sub-case 3 (Case B `CARGO_BUILD_RUSTDOC` & leading `--config build.rustdoc=` with `RUSTDOC` unset): run `shardc --config <cfg> cargo --config build.rustdoc="/usr/bin/env" build` (with `RUSTDOC` unset) -> assert `RUSTDOC == ""`, `SHARDC_REAL_RUSTDOC == "/usr/bin/env"`, and `REAL_CARGO_ARGS` contains `--config build.rustdoc="<wrapper>"` after the user `--config` and before `build`; also verify `CARGO_BUILD_RUSTDOC=/usr/bin/env` with `RUSTDOC` unset sets `SHARDC_REAL_RUSTDOC == "/usr/bin/env"`, `RUSTDOC == ""`, and injects `--config build.rustdoc="<wrapper>"`.
   - **`cargo_non_project_help_skips_rustdoc_config_and_env_injection`:**
     - Using the same fake `cargo` script on `PATH`, run `shardc --config <cfg> cargo --help` -> assert `REAL_CARGO_ARGS == "--help"`, `CARGO_TARGET_DIR == ""`, `RUSTDOC == ""`.

**Tests:**
- Unit tests in `src/client/cargo_cmd.rs`:
  - `parse_cargo_command_handles_toolchain_global_flags_builtins_externals_and_no_subcmd`: verifies `build`, `+nightly -vv --config foo=1 -C /tmp test -- --nocapture`, `clippy`, `nextest`, `--explain E0382`, `--color=always --config=build.rustdoc="x" doc`.
  - `extract_cargo_config_string_parses_double_and_single_quotes_and_stops_at_double_dash`: tests `--config build.target-dir="/tmp/t"`, `--config=build.target-dir='/tmp/t2'`, last-wins, non-kv file path `--config /tmp/c.toml`, and `-- --config build.target-dir="/ignored"`.
  - `format_cargo_config_string_override_escapes_spaces_quotes_and_backslashes`.
- Updated `tests/cargo_shim_e2e.rs`: all 3 existing tests pass with `--config build.rustdoc=...` and empty `CARGO_TARGET_DIR`/`RUSTDOC`.
- New `tests/cargo_config_env_e2e.rs`:
  - `cargo_test_does_not_leak_cargo_target_dir_or_rustdoc_env_and_uses_bwob_dir`
  - `cargo_external_subcommand_uses_env_fallback_and_legacy_rustdoc_env_is_preserved`
  - `cargo_non_project_help_skips_rustdoc_config_and_env_injection`

**Done when (run on `big-server-vm`):**
- `cargo test --lib client::cargo_cmd`
- `cargo test --test cargo_shim_e2e --test cargo_config_env_e2e`
- `cargo test --test m6b1_bwob_e2e e2e_bwob_cargo_check_clippy_doc_and_doctests`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `fix(client): inject Cargo --config for build.target-dir and build.rustdoc`

---

## Phase 2: Cluster Capability Probe Resilience & `Unknown` vs `Known(false)` (Bug #6)

**Goal:** Prevent transient control-channel resets or 2-second probe hiccups from triggering false `no_matching_host_worker` / `no_compatible_link_worker` local fallbacks.

**Edit:**
- `src/client/daemon.rs`
- `src/client/wrap.rs`

**Contracts:**

```rust
// src/client/daemon.rs — additive backward/forward-compatible IPC wire fields
DaemonResponse::MatchingHostWorker {
    has_worker: bool,
    #[serde(default)]
    probe_unavailable: bool,
},
DaemonResponse::TreeBundleWorker {
    supported: bool,
    #[serde(default)]
    supports_crates_io_fetch: bool,
    #[serde(default)]
    has_native_linking_worker: bool,
    #[serde(default)]
    has_sysroot_lld_worker: bool,
    #[serde(default)]
    min_native_linking_glibc: Option<(u32, u32)>,
    #[serde(default)]
    has_manifest_dir_mount_worker: bool,
    #[serde(default)]
    probe_unavailable: bool,
},

// DaemonClient return types
impl DaemonClient {
    pub async fn has_matching_host_worker(
        &self,
        coordinator_url: &str,
        host_triple: &str,
    ) -> anyhow::Result<Option<bool>>;

    pub async fn cluster_capabilities(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<Option<ClusterCapabilities>>;

    // Existing convenience wrapper kept returning Result<bool> (None => false)
    pub async fn has_tree_bundle_worker(&self, coordinator_url: &str) -> anyhow::Result<bool>;
}

// Internal probe outcome distinguishing retryable transport failure from auth/policy failure
enum ClusterStatusProbeOutcome {
    Ok(ClusterStatus),
    TimedOut,
    TransportError(anyhow::Error),
    NonTransportError(anyhow::Error),
}
```

```rust
// src/client/daemon.rs — shared control-channel probe with 1-shot retry on cached-channel eviction
impl DaemonState {
    async fn get_or_connect_control_channel_with_cached_flag(
        &self,
        coordinator_url: &str,
    ) -> anyhow::Result<(u64, CoordinatorChannel, bool)>;
}

async fn fetch_cluster_status_once_or_retry(
    state: &DaemonState,
    coordinator_url: &str,
    host_triple: Option<String>,
    probe_timeout: Duration,
) -> ClusterStatusProbeOutcome;
```

**Steps:**

1. **Cached-channel indicator & 1-shot retry in `src/client/daemon.rs`:**
   - Refactor `get_or_connect_control_channel` to delegate to `get_or_connect_control_channel_with_cached_flag` which returns `(channel_gen, channel, was_cached: bool)` (`true` when returned from the first `guard.get(&key)` fast path, `false` when freshly connected). Keep `get_or_connect_control_channel` returning `(u64, CoordinatorChannel)` for other callers.
   - Implement `fetch_cluster_status_once_or_retry(state, coordinator_url, host_triple, probe_timeout)`:
     - Runs inside `tokio::time::timeout(probe_timeout, async { ... })`.
     - Loop up to 2 attempts (`attempt in 0..2`):
       - Call `state.get_or_connect_control_channel_with_cached_flag(coordinator_url).await`: on `Err(e)` return `ClusterStatusProbeOutcome::TransportError(e)`.
       - Call `client.get_cluster_status(GetClusterStatusRequest { host_triple: host_triple.clone() }).await`.
       - On `Ok(resp)`: record RTT and return `ClusterStatusProbeOutcome::Ok(resp.into_inner())`.
       - On `Err(status)`:
         - If `is_transport_status(&status)`: call `state.evict_control_channel(coordinator_url, channel_gen).await;`. If `attempt == 0 && was_cached`, `continue` to immediately reconnect and retry once within the same `probe_timeout` budget; otherwise return `ClusterStatusProbeOutcome::TransportError(status.into())`.
         - Else (e.g. `Unauthenticated`, `PermissionDenied`, `InvalidArgument`): return `ClusterStatusProbeOutcome::NonTransportError(status.into())`.
     - On timeout elapsed: return `ClusterStatusProbeOutcome::TimedOut`.
   - Update `fetch_cluster_status_for_probe` to call `fetch_cluster_status_once_or_retry(state, coordinator_url, None, probe_timeout)`.
   - Update `DaemonRequest::GetClusterStatus` handler (lines 4365–4429) to call `fetch_cluster_status_once_or_retry(&state, &coordinator_url, host_triple, Duration::from_millis(timeout_ms))` so `shardc cargo` / `shardc status` also get 1-shot retry on stale control channels.
2. **Preserve stale snapshot across transient errors in `src/client/daemon.rs`:**
   - Remove the `self.cluster_host_snapshots.lock() { guard.remove(coordinator_url); }` block from BOTH `evict_control_channel` (lines 2572–2574) and `evict_channel` (lines 2601–2603). Keep `invalidate_cluster_status` unchanged (explicit invalidation still removes the snapshot).
   - In `resolve_cluster_host_snapshot_with_timeout`:
     - Extract helper `serve_stale_within_grace(&self, coordinator_url: &str) -> Option<ClusterHostSnapshot>` that locks `cluster_host_snapshots`, checks `snap.fetched_at.elapsed() < CLUSTER_HOSTS_STALE_GRACE`, sets `snap.retry_after = Some(Instant::now() + CLUSTER_HOSTS_PROBE_RETRY_COOLDOWN)`, and returns `Some(snap.clone())`.
     - Call `serve_stale_within_grace` on BOTH `ClusterStatusProbeOutcome::TimedOut` AND `ClusterStatusProbeOutcome::TransportError(err)` (log `serving_stale = stale.is_some()`).
     - On `ClusterStatusProbeOutcome::NonTransportError(err)` (auth/permission errors): do NOT serve stale; return `None`.
3. **Wire `probe_unavailable` in `src/client/daemon.rs`:**
   - Add `#[serde(default)] probe_unavailable: bool` to `DaemonResponse::MatchingHostWorker` and `DaemonResponse::TreeBundleWorker`.
   - In `DaemonRequest::HasMatchingHostWorker`:
     - Match `state.resolve_cluster_host_snapshot(&coordinator_url).await`:
       - `Some(snap)` -> `MatchingHostWorker { has_worker: snap.matches(&host_triple), probe_unavailable: false }`
       - `None` -> `MatchingHostWorker { has_worker: false, probe_unavailable: true }`
   - In `DaemonRequest::HasTreeBundleWorker`:
     - Match `state.resolve_cluster_host_snapshot(&coordinator_url).await`:
       - `Some(snap)` -> `TreeBundleWorker { ..., probe_unavailable: false }`
       - `None` -> `TreeBundleWorker { supported: false, supports_crates_io_fetch: false, has_native_linking_worker: false, has_sysroot_lld_worker: false, min_native_linking_glibc: None, has_manifest_dir_mount_worker: false, probe_unavailable: true }`
   - In `DaemonClient::has_matching_host_worker`: return `Ok(if probe_unavailable { None } else { Some(has_worker) })`.
   - In `DaemonClient::cluster_capabilities`: return `Ok(if probe_unavailable { None } else { Some(ClusterCapabilities { ... }) })`.
   - In `DaemonClient::has_tree_bundle_worker`: map `Option<ClusterCapabilities>` -> `caps.is_some_and(|c| c.has_tree_bundle_worker)`.
   - Update existing unit tests in `src/client/daemon.rs`:
     - Lines 13875, 13893, 16293, 16298, 16766, 16781: unwrap `Option<ClusterCapabilities>` (`.unwrap().expect("known capabilities")`).
     - Lines 18318–18348: update assertion 4 to verify that on `Code::Unavailable` (transient transport error) within stale grace, the stale snapshot IS served (with `retry_after` cooldown), AND add a check that `Code::Unauthenticated` (`NonTransportError`) does NOT serve stale data (returns `None`).
4. **Update `src/client/wrap.rs` to distinguish `Unknown` (`None`) from `Known(false)` (`Some(false)`):**
   - **Host-dylib pre-check in `wrap_rustc` (line 1773) and `try_client_assembler_sharding` (line 5296):**
     - Change `matches!(dc.has_matching_host_worker(...).await, Ok(false))` to `matches!(dc.has_matching_host_worker(...).await, Ok(Some(false)))`.
   - **Capabilities fetch in `wrap_rustc` (lines 1813–1823):**
     - `let daemon_caps: Option<ClusterCapabilities> = if let Some(dc) = daemon { dc.cluster_capabilities(&config.client.coordinator_url).await.ok().flatten() } else { None };`
     - `daemon_can_mount_real_manifest` already uses `daemon_caps.is_some_and(...)`, so when `daemon_caps` is `None` it safely stays `false` (conservative).
   - **Remote link mode selection in `wrap_rustc` (lines 1857–1944):**
     - Add small pure helper functions in `src/client/wrap.rs` (unit-testable!):
       ```rust
       fn should_prepare_base_sysroot_opt(
           is_proc_macro: bool,
           client_glibc: GlibcVersion,
           caps: Option<ClusterCapabilities>,
           requires_virtual_sysroot: bool,
       ) -> bool {
           match caps {
               Some(c) => should_prepare_base_sysroot(is_proc_macro, client_glibc, c, requires_virtual_sysroot),
               None => true, // Optimistically prepare sysroot on probe_unavailable
           }
       }

       fn select_remote_link_mode_opt(
           is_proc_macro: bool,
           client_glibc: GlibcVersion,
           caps: Option<ClusterCapabilities>,
           has_base_sysroot: bool,
           requires_virtual_sysroot: bool,
       ) -> Option<LinkMode> {
           match caps {
               Some(c) => select_remote_link_mode(is_proc_macro, client_glibc, c, has_base_sysroot, requires_virtual_sysroot),
               None => {
                   if has_base_sysroot {
                       Some(LinkMode::ClientVirtualSysroot)
                   } else if !requires_virtual_sysroot {
                       Some(LinkMode::WorkerNativeLibc)
                   } else {
                       None
                   }
               }
           }
       }
       ```
     - Replace `let caps = daemon_caps.expect("daemon is Some");` at line 1860 with passing `daemon_caps` (`Option<ClusterCapabilities>`) into `should_prepare_base_sysroot_opt` and `select_remote_link_mode_opt`, and update `tracing::debug!(..., ?caps, ...)` at line 1913 to `caps = ?daemon_caps`.
   - **Tree-bundle & crates.io-fetch attempt in `wrap_rustc` (lines 2127–2133, 2199):**
     - Remove `let caps = daemon_caps.expect("daemon is Some");` at line 2127.
     - Replace `caps.has_tree_bundle_worker && bundle_attempt == 0` (line 2133) with `daemon_caps.map_or(true, |c| c.has_tree_bundle_worker) && bundle_attempt == 0`.
     - Replace `use_bundles_this_attempt && caps.supports_crates_io_fetch` (line 2199) with `use_bundles_this_attempt && daemon_caps.is_some_and(|c| c.supports_crates_io_fetch)` (conservative `false` on `Unknown`).
   - **Tree-bundle & crates.io-fetch attempt in `try_client_assembler_sharding` (lines 5310–5391, 5516):**
     - Change `let caps = dc.cluster_capabilities(...).await.ok().flatten();`.
     - Change line 5391 to `let use_bundles_this_attempt = caps.map_or(true, |c| c.has_tree_bundle_worker) && bundle_attempt == 0;`.
     - Change line 5516 to `use_bundles_this_attempt && caps.is_some_and(|c| c.supports_crates_io_fetch)`.

**Tests:**
- Unit tests in `src/client/daemon.rs`:
  - Updated `cluster_status_probe_singleflight_stale_grace_invalidation_and_transport_eviction` (lines 18109–18350): transient `Code::Unavailable` serves stale snapshot within grace with `retry_after` cooldown; then turn off `fail_unavailable`, clear `snap.retry_after = None` (leaving `fetched_at` expired), enable `Code::Unauthenticated`, and assert `resolve_cluster_host_snapshot_with_timeout` returns `None` (never serves stale on auth failure).
  - `control_channel_probe_retries_once_after_stale_channel_transport_error`: mock gRPC server succeeds on call 1 (populates cached control channel), then test calls `state.invalidate_cluster_status(&coord_url)` (clearing `cluster_host_snapshots` while keeping `control_channels` cached), server fails with `Code::Unavailable` on call 2 (triggers eviction + immediate 1-shot retry), and succeeds on call 3 -> `resolve_cluster_host_snapshot_with_timeout` returns `Some(snap)` (proving the fresh snapshot came strictly from the 1-shot retry on call 3, not stale grace).
  - `matching_host_worker_and_cluster_capabilities_wire_unknown_and_legacy_compat`: verifies `probe_unavailable: true` returns `Ok(None)` from both `has_matching_host_worker` and `cluster_capabilities`, and legacy JSON without `probe_unavailable` deserializes with `probe_unavailable = false` (`Ok(Some(...))`).
- Unit tests in `src/client/wrap.rs`:
  - `select_remote_link_mode_opt_optimistic_on_unknown_and_respects_external_sysroot`: verifies `should_prepare_base_sysroot_opt(..., None, false) == true`, `should_prepare_base_sysroot_opt(..., None, true) == true`, and `select_remote_link_mode_opt` with `caps = None` chooses `ClientVirtualSysroot` when `has_base_sysroot = true`, `WorkerNativeLibc` when `has_base_sysroot = false && !requires_virtual_sysroot`, and `None` when `has_base_sysroot = false && requires_virtual_sysroot`.

**Done when (run on `big-server-vm`):**
- `cargo test --lib client::daemon::tests::cluster_capabilities`
- `cargo test --lib client::daemon::tests::cluster_status_probe`
- `cargo test --lib client::daemon::tests::control_channel_probe`
- `cargo test --lib client::daemon::tests::matching_host_worker`
- `cargo test --lib client::wrap::tests::select_remote_link_mode`
- `cargo test --test m6a1_tree_bundles_e2e --test m6c_remote_linking_e2e`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `fix(client): retry stale probe channel and distinguish unknown from missing workers`

---

## Phase 3: Thin-Client Default (`bwob_local_overflow = false`) & `bwob_hydrate_crates` Opt-In (Bug #7)

**Goal:** Keep local `./target` clean by default (`bwob_local_overflow = false`) while providing a normalized per-crate opt-in (`bwob_hydrate_crates` / `SHARDC_HYDRATE_CRATES`) to materialize `.rlib`/`.rmeta` on disk for crates whose tests inspect their own artifacts (like `goblin::parse_self`).

**Edit:**
- `src/config.rs`
- `src/client/wrap.rs`
- `tests/m6b1_bwob_e2e.rs`
- `tests/m2b_daemon_cargo_e2e.rs`

**Contracts:**

```rust
// src/config.rs — ClientConfig field & normalization helper
pub struct ClientConfig {
    // ... existing fields ...
    pub bwob_local_overflow: bool,        // default: false (flipped from true)
    pub bwob_hydrate_crates: Vec<String>, // default: Vec::new()
    // ...
}

pub fn normalize_crate_name_list<I, S>(items: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    items
        .into_iter()
        .map(|s| s.as_ref().trim().replace('-', "_"))
        .filter(|s| !s.is_empty())
        .collect()
}
```

```rust
// src/client/wrap.rs — helper used by both daemon and direct paths
fn should_omit_output_blobs(
    bwob_enabled: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    crate_name: Option<&str>,
    bwob_hydrate_crates: &[String],
) -> bool {
    if !bwob_enabled || (is_remote_link && !is_proc_macro_crate) {
        return false;
    }
    if let Some(name) = crate_name {
        let norm = name.trim().replace('-', "_");
        if bwob_hydrate_crates
            .iter()
            .any(|entry| entry.trim().replace('-', "_") == norm)
        {
            return false;
        }
    }
    true
}
```

**Steps:**

1. **Update `src/config.rs`:**
   - Flip `ClientConfig::default().bwob_local_overflow` from `true` to `false`.
   - Add `pub bwob_hydrate_crates: Vec<String>` to `ClientConfig` (default `Vec::new()`).
   - Add `pub fn normalize_crate_name_list`.
   - In `Config::load_with_env`:
     - Normalize TOML-loaded `config.client.bwob_hydrate_crates` via `normalize_crate_name_list`.
     - If `let Some(val) = env("SHARDC_HYDRATE_CRATES")`, **override** `config.client.bwob_hydrate_crates = normalize_crate_name_list(val.split(','))` (an empty/whitespace-only env value clears the list).
   - Update `config_m6b2_defaults_env_overrides_and_validation` (line 1932):
     - Assert `!cfg.client.bwob_local_overflow` and `cfg.client.bwob_hydrate_crates.is_empty()`.
     - Test TOML `bwob_local_overflow = true`, `bwob_hydrate_crates = ["my-crate", " goblin "]` -> normalized to `["my_crate", "goblin"]`.
     - Test env `SHARDC_BWOB_LOCAL_OVERFLOW = "0"`, `SHARDC_HYDRATE_CRATES = "foo-bar, baz , "` -> overrides TOML to `["foo_bar", "baz"]`.
     - Test env `SHARDC_HYDRATE_CRATES = ""` -> clears TOML list to `[]`.
2. **Update `src/client/wrap.rs`:**
   - Add `should_omit_output_blobs` and replace `let omit_output_blobs = if is_remote_link && !is_proc_macro_crate { false } else { bwob_enabled };` at line 2074 (which feeds BOTH the daemon path at line 2235 and the non-daemon direct path at line 3049!) with:
     ```rust
     let omit_output_blobs = should_omit_output_blobs(
         bwob_enabled,
         is_remote_link,
         is_proc_macro_crate,
         classified.crate_name.as_deref(),
         &config.client.bwob_hydrate_crates,
     );
     ```
   - Verify no other place in `src/client/wrap.rs` computes `omit_output_blobs` independently (confirm lines 2074, 2235, 3049 all share this single `omit_output_blobs` local).
3. **Update existing E2E tests affected by the `bwob_local_overflow = false` default:**
   - Add `"SHARDC_BWOB_LOCAL_OVERFLOW"` and `"SHARDC_HYDRATE_CRATES"` to `SANITIZED_ENV_VARS` in both `tests/m6b1_bwob_e2e.rs:42–78` and `tests/m2b_daemon_cargo_e2e.rs:33–65` so ambient env vars cannot interfere.
   - `tests/m6b1_bwob_e2e.rs:1642` (`e2e_bwob_speculative_hedge_suppressed_on_stub_inputs`): add `bwob_local_overflow = true\n` to `cfg_step2` so that test continues exercising stub-input speculative-hedge suppression rather than being suppressed by thin-client mode.
   - `tests/m2b_daemon_cargo_e2e.rs:630` (`e2e_shardc_cargo_amplifies_build_jobs_from_cluster`): add `bwob_local_overflow = true\n` to `jobs-config.toml` (testing pooling `12 + local_cores` jobs explicitly), AND add a focused test `e2e_shardc_cargo_defaults_to_thin_client_jobs` that chains `.env_remove("SHARDC_BWOB")` on `env.shardc_command(...)` (overriding `ClientTestEnv::shardc_command`'s `SHARDC_BWOB=0` at `tests/m2b_daemon_cargo_e2e.rs:138` so default-on BwoB for `shardc cargo` is active) and verifies that omitting `bwob_local_overflow` defaults to `thin_client = true` (`NUM_JOBS == 12`, capped to cluster cores).
   - Add an E2E test `e2e_bwob_hydrate_crates_materializes_rlib_for_matching_crate` in `tests/m6b1_bwob_e2e.rs` verifying that with `SHARDC_HYDRATE_CRATES=lib-a` (hyphen normalized to `lib_a`), `coord.status().await.action_cache_entries >= 2` (confirming remote compilation), `lib_a`'s `.rlib` and `.rmeta` pass `assert_is_real_artifact` (`tests/m6b1_bwob_e2e.rs:784`), and `lib_b`'s `.rlib` and `.rmeta` pass `assert_is_stub` (`tests/m6b1_bwob_e2e.rs:769`, 108-byte `MRSTUB01` BwoB stub).

**Tests:**
- Unit tests in `src/config.rs`: updated `config_m6b2_defaults_env_overrides_and_validation` (new default `false`, TOML + env normalization & empty-clears override for `bwob_hydrate_crates`).
- Unit tests in `src/client/wrap.rs`: `should_omit_output_blobs_respects_bwob_hydrate_crates_normalization`.
- E2E tests:
  - `tests/m6b1_bwob_e2e.rs`: `e2e_bwob_speculative_hedge_suppressed_on_stub_inputs` + new `e2e_bwob_hydrate_crates_materializes_rlib_for_matching_crate`.
  - `tests/m2b_daemon_cargo_e2e.rs`: `e2e_shardc_cargo_amplifies_build_jobs_from_cluster` + new `e2e_shardc_cargo_defaults_to_thin_client_jobs`.

**Done when (run on `big-server-vm`):**
- `cargo test --lib config::tests::config_m6b2`
- `cargo test --lib client::wrap::tests::should_omit_output_blobs`
- `cargo test --test m6b1_bwob_e2e --test m6b2_bwob_durability_e2e --test m2b_daemon_cargo_e2e`
- `cargo clippy --all-targets -- -D warnings`

**Commit:** `feat(client): default bwob_local_overflow=false and add bwob_hydrate_crates opt-in`
