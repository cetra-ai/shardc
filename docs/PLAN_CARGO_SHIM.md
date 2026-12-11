# Plan: Passive `cargo` PATH Shim (`~/.shardc/shims/cargo`)

Implement a zero-overhead passive `cargo` shim (`~/.shardc/shims/cargo -> shardc`) so plain `cargo build`, `cargo test`, `cargo check`, `cargo clippy`, `cargo run`, `cargo bench`, `cargo doc`, and `cargo nextest` automatically run through the full `shardc cargo` pipeline (BwoB `target/bwob/`, remote linking, cluster job amplification, C/C++ caching, `CARGO_INCREMENTAL=0`, `RUSTDOC`, telemetry, token scrubbing) once a user runs `shardc login` or `shardc enable` — while staying an inactive <1 ms `exec` passthrough on fresh installs, for non-build Cargo subcommands, or when disabled (`shardc disable` / `SHARDC_DISABLE=1` / `SHARDC_CARGO_SHIM=0`).

## Prerequisites

- Base branch: `main` @ `5af26fe` in worktree `.claude/worktrees/cargo-shim` (branch `feat/cargo-shim`).
- Rust builds and tests run exclusively on `big-server-vm` (`flock /tmp/mr-big-build.lock`, `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, unset wrapper envs, prepend `/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin` to `PATH`).

## Read First

- `src/cli.rs` (lines 1–205, 405–500) — `Invocation`, `Command`, `KNOWN_SUBCOMMANDS`, `parse_invocation`.
- `src/config.rs` (lines 30–115, 285–370, 915–960, 1097–1105) — `ClientConfig`, `Config::load_with_env`, `default_config_path`, `parse_env_bool`.
- `src/main.rs` (lines 1–190, 495–526) — synchronous pre-Tokio dispatch, `is_wrapper`, command match, `unreachable!` arm.
- `src/client/cargo_cmd.rs` (lines 1–30, 145–335, 514–665) — imports, `run_cargo`, `resolve_cargo_bwob_target_dir`, `install_wrapper_symlink`, `ensure_cc_wrapper_symlinks`.
- `src/client/onboard.rs` (lines 331–569, 636–985) — `patch_toml_section_keys`, `atomic_write_file`, `run_login`, `run_init`.
- `src/client/cc_wrap.rs` (lines 125–207) — reference `resolve_real_compiler` PATH-scan & canonical self-skip pattern.
- `scripts/install.sh` (lines 1–269) and `scripts/test_packaging.sh` (lines 160–335).
- `tests/m9e1_onboarding_cli_e2e.rs` (lines 25–60, 200–220) — reference env sanitization and temp XDG isolation.

## What It Is, and What It Is Not

- **In scope:**
  - `argv[0] == "cargo"` dispatch in `src/cli.rs` (`Invocation::CargoShim { args }`) handled before Tokio startup in `src/main.rs`.
  - Fast synchronous decision (`decide_cargo_shim_with_env`) + Unix `exec` passthrough to real `cargo` (scrubbing `SHARDC_AUTH_TOKEN` and setting `SHARDC_CARGO_SHIM_ACTIVE=1`) when inactive, disabled, recursive, or non-build subcommand.
  - Real `cargo` binary resolution (`resolve_real_cargo` / `resolve_real_cargo_with_env`) skipping `self_exe` and any symlink resolving to `canonicalize(self_exe)` while returning the **un-canonicalized** `<dir>/cargo` path (so `rustup` proxies keep `argv[0] == "cargo"`), used in all 4 `Command::new("cargo")` sites (`cargo_cmd.rs` ×3, `onboard.rs` ×1) plus the shim passthrough.
  - Canonicalizing `std::env::current_exe()` inside `run_cargo` before setting `RUSTC_WRAPPER` and creating wrapper symlinks (critical for macOS `_NSGetExecutablePath`, which returns the `~/.shardc/shims/cargo` symlink path instead of the resolved `shardc` binary).
  - `ClientConfig.cargo_shim: Option<bool>` (`SHARDC_CARGO_SHIM` env override using `pub(crate) fn parse_env_bool`) and `shardc enable` / `shardc disable` subcommands (`src/cli.rs`, `src/client/onboard.rs`, `src/main.rs`).
  - `scripts/install.sh` passive shim installation (`~/.shardc/shims/cargo -> <abs_install_dir>/shardc`), idempotent shell rc/profile `PATH` update (skipped in CI, `--no-shim`, `SHARDC_NO_SHIM=1/true/yes`, or `SHARDC_MODIFY_PATH=0/false/no`), plus updated `scripts/test_packaging.sh` and Rust E2E tests (`tests/cargo_shim_e2e.rs`).
- **Out of scope (deferred / separate):**
  - Syncing `website/public/install.sh` and updating `Hero.astro` in `cetra-ai/shardc-cloud` (done only after merging/releasing `cetra-ai/shardc`).
  - Stripping `-C link-arg=-fuse-ld=mold` in `classify.rs` (tracked on separate branch `fix/strip-fuse-ld`).
  - Windows `cargo.exe` support (Linux/macOS Unix only, matching `install.sh`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Passive by default: `~/.shardc/shims/cargo` is a symlink to `shardc` that passes straight through via Unix `exec` until `shardc login` / `shardc enable` (or `SHARDC_CONFIG` / `SHARDC_COORDINATOR`) configures a client. |
| D2 | Build-subcommand allowlist only: shim intercepts only `build`, `b`, `test`, `t`, `check`, `c`, `clippy`, `run`, `r`, `bench`, `doc`, `nextest` (and never intercepts `--help`/`-h`/`--version`/`-V`/`--list`/`--explain` before `--`, nor `-C <dir>` which would desync `resolve_cargo_bwob_target_dir` from the target directory). All other Cargo invocations `exec` real `cargo` directly before Tokio starts. |
| D3 | Loop prevention & macOS symlink safety: `resolve_real_cargo_with_env` skips any candidate whose canonical path equals `canonicalize(self_exe)` while returning the un-canonicalized `<dir>/cargo` path; every spawned/exec'd real `cargo` sets `SHARDC_CARGO_SHIM_ACTIVE=1` and removes `SHARDC_AUTH_TOKEN`; `run_cargo` canonicalizes `current_exe()` so `RUSTC_WRAPPER` never points to `~/.shardc/shims/cargo`. |
| D4 | `shardc disable` sets `[client] cargo_shim = false` (leaving `coordinator_url` and `auth_token_file` intact so explicit `shardc cargo ...` still works); `shardc enable` sets `[client] cargo_shim = true` and ensures `<shim_dir>/cargo -> canonical(current_exe)` exists. |
| D5 | `scripts/install.sh` supports `--no-shim`, `SHARDC_NO_SHIM`, `SHARDC_SHIM_DIR`, and `SHARDC_MODIFY_PATH`; never edits shell rc files when `CI` is non-empty, `--no-shim` / `SHARDC_NO_SHIM` is truthy, or `SHARDC_MODIFY_PATH` is falsy; rejects shell metacharacters (including `:`) before writing to rc files; warns instead of aborting if an rc file is read-only. |

## Versions

No new crates or external dependencies.

## Phase Dependency Graph

```
Phase 1 (Rust shim core + enable/disable + real cargo resolution)
   │
   ▼
Phase 2 (install.sh + test_packaging.sh + tests/cargo_shim_e2e.rs)
```

Sequential (Phase 2 E2E tests exercise the compiled `shardc` binary from Phase 1).

---

## Phase 1: Core `cargo` Shim Dispatch, Real-`cargo` Resolution, Config, and `enable`/`disable` CLI

- **Goal:** Add `argv[0] == "cargo"` shim dispatch with zero-Tokio Unix `exec` passthrough, loop-safe real-`cargo` resolution across all callers, `ClientConfig.cargo_shim`, and `shardc enable`/`disable` commands.
- **Edit:**
  - `src/cli.rs`
  - `src/config.rs`
  - `src/client/cargo_cmd.rs`
  - `src/client/onboard.rs`
  - `src/main.rs`

### Contracts

In `src/cli.rs`:
```rust
// Add variant to Invocation:
pub enum Invocation {
    Command(Cli),
    Wrapper { rustc_path: PathBuf, args: Vec<String> },
    Rustdoc { args: Vec<String> },
    LldDriver { args: Vec<String> },
    InternalBitcodeCompile { args: Vec<String> },
    CcWrapper { is_cxx: bool, args: Vec<String> },
    CargoShim { args: Vec<String> },
}

// Add variants to Command:
    /// Enable the passive `cargo` PATH shim (`~/.shardc/shims/cargo`).
    Enable {
        #[arg(long)]
        shim_dir: Option<PathBuf>,
        #[arg(long)]
        no_symlink: bool,
        #[arg(long)]
        json: bool,
    },
    /// Disable the passive `cargo` PATH shim (explicit `shardc cargo` still works).
    Disable {
        #[arg(long)]
        json: bool,
    },
```
Add `"enable"` and `"disable"` to `KNOWN_SUBCOMMANDS`.

In `src/config.rs`:
```rust
// Add field to ClientConfig (default: None):
pub cargo_shim: Option<bool>,

// Change visibility of existing helper (lines 1097-1103):
pub(crate) fn parse_env_bool(name: &str, val: &str) -> anyhow::Result<bool>
// (keeps exact accepted values: "1" | "true" | "yes" => Ok(true), "0" | "false" | "no" | "" => Ok(false))
```
Env override in `Config::load_with_env`:
```rust
if let Some(val) = env("SHARDC_CARGO_SHIM") {
    let trimmed = val.trim();
    if !trimmed.is_empty() {
        config.client.cargo_shim = Some(parse_env_bool("SHARDC_CARGO_SHIM", trimmed)?);
    }
}
```
Add helpers on `Config`:
```rust
/// Returns `$SHARDC_SHIM_DIR` (when non-empty), else `$HOME/.shardc/shims` (when `$HOME` is non-empty).
pub fn resolved_shim_dir_with_env(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf>
/// Calls `resolved_shim_dir_with_env(&|k| std::env::var(k).ok())`, falling back to `dirs::home_dir()` if `HOME` is unset.
pub fn default_shim_dir() -> Option<PathBuf>
```

In `src/client/cargo_cmd.rs`:
```rust
pub const CARGO_SHIM_ACTIVE_ENV: &str = "SHARDC_CARGO_SHIM_ACTIVE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoShimDecision {
    Intercept,
    Passthrough,
}

/// Returns `true` if `args` represent an interceptable Cargo build/test/check/clippy/run/bench/doc/nextest
/// invocation (and not a help/version/list/explain query or `-C <dir>` invocation).
pub fn is_shim_interceptable_cargo_args(args: &[String]) -> bool

/// Pure synchronous decision for whether an `argv[0] == "cargo"` shim invocation should
/// intercept into `run_cargo` or immediately `exec` the real `cargo`.
pub fn decide_cargo_shim_with_env(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> CargoShimDecision

/// Resolves the real `cargo` binary skipping `self_exe` and any symlink whose canonical path
/// matches `canonicalize(self_exe)`. Returns the **un-canonicalized** lexically normalized
/// `<dir>/cargo` path (never the canonicalized target, so `rustup` proxies preserve `argv[0] == "cargo"`).
/// Searches `path_env`, then `$CARGO_HOME/bin/cargo`, then `$HOME/.cargo/bin/cargo`.
pub fn resolve_real_cargo_with_env(
    cwd: &Path,
    self_exe: &Path,
    path_env: Option<&OsStr>,
    cargo_home_env: Option<&OsStr>,
    home_env: Option<&OsStr>,
) -> anyhow::Result<PathBuf>

pub fn resolve_real_cargo(cwd: &Path) -> anyhow::Result<PathBuf>

/// Creates `shim_dir` if needed and atomically installs `<shim_dir>/cargo -> canonical(target_exe)`
/// (reusing `install_wrapper_symlink`).
pub fn ensure_cargo_shim_symlink(shim_dir: &Path, target_exe: &Path) -> anyhow::Result<PathBuf>

/// Synchronously replaces the current process (Unix `CommandExt::exec`) with the real `cargo`,
/// setting `SHARDC_CARGO_SHIM_ACTIVE=1` and removing `SHARDC_AUTH_TOKEN`.
/// Falls back to spawning and returning exit code on non-Unix.
pub fn exec_real_cargo_passthrough(args: &[String], cwd: &Path) -> anyhow::Result<i32>
```

In `src/client/onboard.rs`:
```rust
#[derive(Debug, Clone)]
pub struct EnableOptions {
    pub shim_dir: Option<PathBuf>,
    pub no_symlink: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ShimToggleResultJson {
    pub enabled: bool,
    pub config_path: PathBuf,
    pub shim_path: Option<PathBuf>,
    pub shim_on_path: Option<bool>,
}

pub fn run_enable(cli_config_path: Option<&Path>, opts: EnableOptions) -> anyhow::Result<()>
pub fn run_disable(cli_config_path: Option<&Path>, json: bool) -> anyhow::Result<()>
```

### Steps

1. **`src/cli.rs`:**
   - Add `Invocation::CargoShim { args: Vec<String> }`, `Command::Enable`, `Command::Disable`, and add `"enable"`, `"disable"` to `KNOWN_SUBCOMMANDS`.
   - In `parse_invocation`, check `if argv0_name == Some("cargo") { return Ok(Invocation::CargoShim { args: raw_args[1..].to_vec() }); }` alongside the existing `argv0_name` checks (before `SHARDC_WRAPPER_MODE` and `clap`).
   - Update all exhaustive `Invocation` matches in `src/cli.rs` unit tests.

2. **`src/config.rs`:**
   - Add `pub cargo_shim: Option<bool>` (`None` in `ClientConfig::default()`).
   - Make `parse_env_bool` `pub(crate)`.
   - Parse `SHARDC_CARGO_SHIM` in `Config::load_with_env` using `parse_env_bool`.
   - Implement `Config::resolved_shim_dir_with_env` (pure on `env`: `SHARDC_SHIM_DIR` if non-empty, else `HOME` if non-empty joined with `.shardc/shims`) and `Config::default_shim_dir` (calls `resolved_shim_dir_with_env` with `std::env::var`, falling back to `dirs::home_dir().map(|h| h.join(".shardc").join("shims"))`).

3. **`src/client/cargo_cmd.rs`:**
   - Import `std::os::unix::fs::PermissionsExt` (under `#[cfg(unix)]`).
   - Implement `is_shim_interceptable_cargo_args(args: &[String]) -> bool`:
     - If `args.is_empty()` → `false`.
     - Strip optional leading `+<toolchain>` via `extract_cargo_plus_toolchain(args)`.
     - Walk `rest` with index `i = 0`, tracking `found_subcommand = false`:
       - Stop loop at `rest[i] == "--"`.
       - If `matches!(rest[i].as_str(), "-h" | "--help" | "-V" | "--version" | "--list")` → return `false`.
       - If `!found_subcommand`:
         - Zero-arg global flags: `"-v" | "-vv" | "-vvv" | "-q" | "--verbose" | "--quiet" | "--frozen" | "--locked" | "--offline"` → `i += 1; continue`.
         - Attached global flags: `a.starts_with("--color=") || a.starts_with("--config=") || (a.starts_with("-Z") && a.len() > 2)` → `i += 1; continue`.
         - Two-arg global flags: `"--color" | "--config" | "-Z"`:
           - Require `rest.get(i + 1).is_some_and(|v| v != "--")`; otherwise return `false`.
           - Advance `i += 2; continue`.
         - Note: `-C` / `--explain` and any other unknown `'-'`-prefixed global flag before the subcommand hit `if a.starts_with('-') { return false; }`, safely passing through to real `cargo`.
         - Otherwise this token is the subcommand: if `matches!(a.as_str(), "build" | "b" | "test" | "t" | "check" | "c" | "clippy" | "run" | "r" | "bench" | "doc" | "nextest")` set `found_subcommand = true; i += 1;` else return `false`.
       - Else (`found_subcommand == true`): `i += 1` (loop continues only to check for `"-h" | "--help" | "-V" | "--version" | "--list"` before `"--"`).
     - Return `found_subcommand`.
   - Implement `decide_cargo_shim_with_env(args, env) -> CargoShimDecision` with this exact ordered algorithm:
     1. If `env(CARGO_SHIM_ACTIVE_ENV).as_deref() == Some("1")` → return `Passthrough`.
     2. If `!is_shim_interceptable_cargo_args(args)` → return `Passthrough`.
     3. If `let Some(val) = env("SHARDC_DISABLE")`: if `crate::config::parse_env_bool("SHARDC_DISABLE", val.trim()).unwrap_or(false)` → return `Passthrough`.
     4. If `let Some(val) = env("SHARDC_CARGO_SHIM")`: let `t = val.trim()`; if `!t.is_empty()` and `crate::config::parse_env_bool("SHARDC_CARGO_SHIM", t) == Ok(false)` → return `Passthrough`.
     5. Check configured state:
        - `let has_env_config = env("SHARDC_CONFIG").is_some_and(|s| !s.is_empty()) || env("SHARDC_COORDINATOR").is_some_and(|s| !s.is_empty());`
        - `let default_cfg_exists = Config::resolved_config_dir_with_env(env).map(|d| d.join("config.toml")).is_some_and(|p| p.is_file());`
        - If `!has_env_config && !default_cfg_exists` → return `Passthrough` (fresh unconfigured install stays passive even if `SHARDC_CARGO_SHIM=1` is set without a coordinator).
     6. Load `Config::load_with_env(None, env)`:
        - `Err(err)` → `eprintln!("shardc cargo shim: config error ({err:#}); falling back to real cargo"); return Passthrough`.
        - `Ok(cfg)` → if `cfg.client.disable || cfg.client.cargo_shim == Some(false)` → `Passthrough`, else `Intercept`.
   - Implement `resolve_real_cargo_with_env(cwd, self_exe, path_env, cargo_home_env, home_env)`:
     - Compute `self_exe_canon = std::fs::canonicalize(self_exe).unwrap_or_else(|_| lexical_normalize(self_exe))`.
     - Helper `is_executable_file(p: &Path) -> bool`: uses `std::fs::metadata(p)` (following symlinks so symlinks to `rustup` pass) checking `m.is_file() && (m.permissions().mode() & 0o111 != 0)` on Unix.
     - Helper `is_self_or_shim(candidate: &Path, self_exe: &Path, self_exe_canon: &Path) -> bool`: `candidate == self_exe || std::fs::canonicalize(candidate).ok().as_deref() == Some(self_exe_canon)`.
     - Helper `try_cargo_in_dir(dir: &Path, ...) -> Option<PathBuf>`: resolves empty `dir` to `cwd`, relative `dir` to `cwd.join(dir)`, constructs `cand = lexical_normalize(&base.join("cargo"))`, returns `Some(cand)` (un-canonicalized!) iff `is_executable_file(&cand) && !is_self_or_shim(&cand, self_exe, &self_exe_canon)`.
     - Step A: if `let Some(pv) = path_env.filter(|s| !s.is_empty())`, iterate `std::env::split_paths(pv)` and return first `try_cargo_in_dir(&dir)`.
     - Step B: if `let Some(ch) = cargo_home_env.filter(|s| !s.is_empty())`, check `try_cargo_in_dir(&PathBuf::from(ch).join("bin"))`.
     - Step C: if `let Some(home) = home_env.filter(|s| !s.is_empty())`, check `try_cargo_in_dir(&PathBuf::from(home).join(".cargo").join("bin"))`.
     - Otherwise `anyhow::bail!("failed to locate real cargo binary on PATH, CARGO_HOME, or HOME/.cargo/bin")`.
   - Implement `resolve_real_cargo(cwd: &Path)` calling `resolve_real_cargo_with_env` with `std::env::current_exe()?` and `PATH`, `CARGO_HOME`, `HOME`.
   - Implement `ensure_cargo_shim_symlink(shim_dir: &Path, target_exe: &Path)`:
     - `std::fs::create_dir_all(shim_dir).with_context(|| format!("failed to create cargo shim directory {}", shim_dir.display()))?;`
     - `let canon_target = std::fs::canonicalize(target_exe).unwrap_or_else(|_| lexical_normalize(target_exe));`
     - `install_wrapper_symlink(shim_dir, &canon_target, "cargo")`
   - Implement `exec_real_cargo_passthrough(args: &[String], cwd: &Path)`:
     - `let real_cargo = resolve_real_cargo(cwd)?;`
     - Build `let mut cmd = std::process::Command::new(&real_cargo);`
     - `cmd.args(args).current_dir(cwd).env(CARGO_SHIM_ACTIVE_ENV, "1").env_remove("SHARDC_AUTH_TOKEN").env_remove("SHARDC_BUILD_ID");`
     - On `#[cfg(unix)]`: `use std::os::unix::process::CommandExt; let err = cmd.exec(); Err(anyhow::Error::new(err).context(format!("failed to exec real cargo {}", real_cargo.display())))`.
     - On `#[cfg(not(unix))]`: `let status = cmd.status().with_context(...)?; Ok(exit_code_from_status(status))`.
   - Update `run_cargo` and `resolve_cargo_bwob_target_dir` in `src/client/cargo_cmd.rs`:
     - At `cargo_cmd.rs:547`, canonicalize `exe`:
       ```rust
       let raw_exe = std::env::current_exe().context("failed to locate current executable")?;
       let exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
       ```
       (Fixes macOS `_NSGetExecutablePath` returning `~/.shardc/shims/cargo` when invoked via symlink!)
     - Update all 3 `tokio::process::Command::new("cargo")` sites (`cargo_cmd.rs:226`, `524`, `538`) to resolve `let cargo_bin = resolve_real_cargo(cwd).unwrap_or_else(|_| PathBuf::from("cargo"));` and call `.env(CARGO_SHIM_ACTIVE_ENV, "1")`.

4. **`src/client/onboard.rs`:**
   - Update `run_init` (`Command::new("cargo")` at line 963) to use `crate::client::cargo_cmd::resolve_real_cargo(&dir).unwrap_or_else(|_| PathBuf::from("cargo"))` and `.env(crate::client::cargo_cmd::CARGO_SHIM_ACTIVE_ENV, "1")`.
   - Implement `run_enable(cli_config_path, opts)` and `run_disable(cli_config_path, json)`:
     - Resolve `config_path` identically to `run_login` (`cli_config_path` → `SHARDC_CONFIG` → `Config::default_config_path()`).
     - Read existing `config_path` (empty string if `NotFound`), validate parse if present.
     - Patch `[client]` key `"cargo_shim"` to `TomlPatchValue::Bool(true)` (`run_enable`) or `TomlPatchValue::Bool(false)` (`run_disable`) via `patch_toml_section_keys`, validate `toml::from_str::<Config>(&patched)`, and `atomic_write_file(&config_path, patched.as_bytes(), None)?`.
     - In `run_enable`:
       - If `opts.no_symlink`: `shim_path = None`, `shim_on_path = None`.
       - Else:
         - Resolve `shim_dir` (`opts.shim_dir.or_else(Config::default_shim_dir)`) and normalize the final resolved path against `cwd` (`crate::client::classify::lexical_normalize(&cwd.join(&dir))` when relative, handling both relative `--shim-dir` and relative `SHARDC_SHIM_DIR`).
         - Call `crate::client::cargo_cmd::ensure_cargo_shim_symlink(&shim_dir, &std::env::current_exe()?)` → `shim_path = Some(link_path)`.
         - Compute `shim_on_path`: find the first **executable** `cargo` on `PATH` (resolving relative dirs against `cwd`) and evaluate:
           ```rust
           let is_on_path = first_cargo
               .and_then(|p| std::fs::canonicalize(&p).ok())
               .zip(std::fs::canonicalize(&current_exe).ok())
               .is_some_and(|(a, b)| a == b);
           shim_on_path = Some(is_on_path);
           ```
     - In `run_disable`: `shim_path = None`, `shim_on_path = None`.
     - Output `serde_json::to_string_pretty(&ShimToggleResultJson { ... })` when `json == true`, else concise human-readable status (including PATH hint when `shim_on_path == Some(false)`).
   - In `run_login` (human-readable output only, keeping `LoginResultJson` unchanged):
     - If `Config::default_shim_dir().map(|d| d.join("cargo")).is_some_and(|p| p.exists())` and `new_cfg.client.cargo_shim != Some(false)`:
       - Print `Cargo shim active: plain 'cargo build' will use shardc (disable with 'shardc disable' or SHARDC_DISABLE=1)`.

5. **`src/main.rs`:**
   - Import `EnableOptions, run_disable, run_enable` from `shardc::client::onboard`.
   - Handle `Invocation::CargoShim { ref args }` **synchronously BEFORE `init_tracing` and Tokio runtime** for the passthrough case:
     ```rust
     if let Invocation::CargoShim { ref args } = invocation {
         let decision = shardc::client::cargo_cmd::decide_cargo_shim_with_env(
             args,
             &|k| std::env::var(k).ok(),
         );
         if decision == shardc::client::cargo_cmd::CargoShimDecision::Passthrough {
             let cwd = std::env::current_dir()?;
             return shardc::client::cargo_cmd::exec_real_cargo_passthrough(args, &cwd);
         }
     }
     ```
   - Add `Invocation::CargoShim { .. }`, `Command::Enable { .. }`, and `Command::Disable { .. }` to `is_wrapper` (quiet `"warn"` default tracing).
   - In the Tokio `match invocation`:
     - `Invocation::CargoShim { args } => { let config = Config::load(None)?; rt.block_on(run_cargo(&config, None, false, &args, &cwd)) }`
   - In `Invocation::Command(cli)` pre-`Config::load` block (lines 99–160) AND the post-`Config::load` unreachable arm (line 506):
     - Add `Command::Enable { .. } | Command::Disable { .. }` to both match arms; execute `run_enable` / `run_disable` before `Config::load` and return `Ok(0)`.

### Tests (Phase 1)

- `src/cli.rs`:
  - `argv0_cargo_dispatches_to_cargo_shim` (`"cargo"` and `"/home/u/.shardc/shims/cargo"` with `build --release`, both `wrapper_mode_env = false` and `true`).
  - `enable_and_disable_subcommands_parse` (`shardc enable`, `shardc enable --shim-dir /tmp/s --no-symlink --json`, `shardc disable`, `shardc disable --json`, and neither misclassified as `Invocation::Wrapper`).
- `src/config.rs`:
  - `cargo_shim_defaults_to_none_and_parses_toml_and_env` (`SHARDC_CARGO_SHIM=0/1/false/true`, `[client] cargo_shim = false/true`).
  - `resolved_shim_dir_prefers_env_then_home`.
- `src/client/cargo_cmd.rs`:
  - `shim_interceptable_cargo_args_matrix`:
    - Intercepted: `build`, `b`, `test`, `t`, `check`, `c`, `clippy`, `run`, `r`, `bench`, `doc`, `nextest`, `+nightly build --release`, `--offline check`, `-Z unstable-options build`, `--color always build`, `run -- --help`, `test -- --version`.
    - Passthrough: `[]`, `--version`, `-V`, `--help`, `-h`, `--list`, `--explain E0382`, `--explain E0382 build`, `-C sub build`, `-Csub build`, `-Z -- build`, `metadata`, `fmt`, `tree`, `add serde`, `publish`, `clean`, `install ripgrep`, `build --help`, `clippy -h`, `+nightly metadata`, `--unknown-global build`.
  - `decide_cargo_shim_passive_when_unconfigured` (uses isolated empty `TempDir` for `XDG_CONFIG_HOME` — never `None` so host `dirs::config_dir()` cannot leak — asserts `Passthrough` both with and without `SHARDC_CARGO_SHIM=1`).
  - `decide_cargo_shim_active_when_config_exists_or_env_set` (isolated `TempDir` `XDG_CONFIG_HOME`).
  - `decide_cargo_shim_respects_recursion_guard_disable_and_cargo_shim_false` (isolated `TempDir` `XDG_CONFIG_HOME`).
  - `decide_cargo_shim_falls_back_on_malformed_config` (isolated `TempDir` `XDG_CONFIG_HOME`).
  - `resolve_real_cargo_skips_self_symlink_and_preserves_un_canonicalized_proxy_path`:
    - Temp dir with `shim/cargo -> fake_self` before `real/cargo -> fake_rustup` (symlink to a real executable named `rustup`): asserts returned path is `real/cargo` (un-canonicalized, NOT `fake_rustup`)!
    - Also tests `$CARGO_HOME/bin/cargo` fallback (and verifies a self-symlink inside `$CARGO_HOME/bin/cargo` is skipped).
- `src/client/onboard.rs`:
  - `enable_and_disable_patch_config_and_manage_symlink` (temp `config.toml` + non-existent nested `shim_dir` verifying `create_dir_all`, canonicalized symlink target, `cargo_shim = true`, then `cargo_shim = false` preserving `coordinator_url` and `auth_token_file`).

### Done When (Phase 1)

On `big-server-vm` against the synced worktree:
- `cargo test --lib cli::tests config::tests client::cargo_cmd::tests client::onboard::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit (Phase 1)

`feat(client): add passive cargo PATH shim and enable/disable CLI`

---

## Phase 2: `scripts/install.sh` Passive Shim Setup, Packaging Tests, and Shim E2E Tests

- **Goal:** Update `scripts/install.sh` to install the passive `~/.shardc/shims/cargo` symlink and idempotently configure `PATH` (respecting `--no-shim`, `SHARDC_NO_SHIM`, `SHARDC_MODIFY_PATH`, and `CI`), extend `scripts/test_packaging.sh`, and add end-to-end binary tests in `tests/cargo_shim_e2e.rs`.
- **Edit:**
  - `scripts/install.sh`
  - `scripts/test_packaging.sh`
  - `tests/cargo_shim_e2e.rs` (new)

### Steps

1. **`scripts/install.sh`:**
   - Helper `parse_bool_flag` (POSIX `sh`): accepts `1|true|TRUE|yes|YES` → `1`, `0|false|FALSE|no|NO|""` → `0`, rejects anything else with error to stderr and exit 1.
   - Parse optional CLI flags into `CLI_NO_SHIM="0"` first (`--no-shim` → `CLI_NO_SHIM="1"`, reject unknown flags with error + exit 1).
   - Read and validate env overrides (calling `reject_multiline` on each):
     - `NO_SHIM="$(parse_bool_flag SHARDC_NO_SHIM "${SHARDC_NO_SHIM:-0}")"`; if `[ "$CLI_NO_SHIM" = "1" ]`; then `NO_SHIM="1"`; fi.
     - `RAW_SHIM_DIR="${SHARDC_SHIM_DIR:-}"` (`reject_multiline "SHARDC_SHIM_DIR" "$RAW_SHIM_DIR"`).
     - Default `MODIFY_PATH`: if `[ -n "${SHARDC_MODIFY_PATH:-}" ]`, parse via `parse_bool_flag`; else if `[ -n "${CI:-}" ]`, `MODIFY_PATH="0"`; else `MODIFY_PATH="1"`.
   - Resolve `INSTALL_DIR` (existing logic), run `reject_multiline "INSTALL_DIR" "$INSTALL_DIR"`, and after `mkdir -p -- "$INSTALL_DIR"`, absolutize it: `INSTALL_DIR="$(cd -- "$INSTALL_DIR" && pwd)"` (so relative `SHARDC_INSTALL_DIR=./bin` produces a valid absolute symlink target!).
   - Resolve `SHIM_DIR`: if `[ -n "$RAW_SHIM_DIR" ]`, `SHIM_DIR="$RAW_SHIM_DIR"`; elif `[ -n "${HOME:-}" ]`, `SHIM_DIR="${HOME}/.shardc/shims"`; else `SHIM_DIR=""`. Run `reject_multiline "SHIM_DIR" "$SHIM_DIR"` and strip trailing slashes (same loop as `INSTALL_DIR`).
   - Add `TMP_SHIM_LINK=""` to `cleanup()` (`if [ -n "${TMP_SHIM_LINK:-}" ]; then rm -f -- "$TMP_SHIM_LINK"; fi`).
   - After `mv -f -- "$TMP_INSTALL_FILE" "$INSTALL_DIR/shardc"`:
     - If `[ "$NO_SHIM" != "1" ] && [ -n "$SHIM_DIR" ]`:
       - `mkdir -p -- "$SHIM_DIR"`
       - Absolutize `SHIM_DIR="$(cd -- "$SHIM_DIR" && pwd)"`.
       - Atomic symlink:
         ```sh
         TMP_SHIM_LINK="$SHIM_DIR/.cargo.tmp.$$"
         rm -f -- "$TMP_SHIM_LINK"
         ln -s -- "$INSTALL_DIR/shardc" "$TMP_SHIM_LINK"
         mv -f -- "$TMP_SHIM_LINK" "$SHIM_DIR/cargo"
         TMP_SHIM_LINK=""
         ```
       - Print `Installed passive cargo shim to %s/cargo (inactive until 'shardc login')\n`.
       - If `[ "$MODIFY_PATH" = "1" ] && [ -n "${HOME:-}" ]`:
         - Safety check on `$SHIM_DIR` and `$INSTALL_DIR`: reject if either contains `"`, `` ` ``, `$`, `\`, or `:` (print warning to stderr and skip rc edits rather than risking shell injection or broken `PATH`).
         - Build the exact rendered export line (note single-quoted `'$PATH'` so literal `$PATH` is written into the rc file):
           ```sh
           if [ "$SHIM_DIR" != "$INSTALL_DIR" ]; then
             PATH_LINE='export PATH="'"${SHIM_DIR}:${INSTALL_DIR}"':$PATH" # shardc'
           else
             PATH_LINE='export PATH="'"${INSTALL_DIR}"':$PATH" # shardc'
           fi
           ```
         - Helper `append_path_if_missing`: takes `_rc_file`; if `[ -f "$_rc_file" ]` and `grep -Fq '# shardc' "$_rc_file" 2>/dev/null`, return 0; else if `[ -e "$_rc_file" ] && [ ! -w "$_rc_file" ]` (e.g., Nix/Home-Manager read-only symlink), warn to stderr and return 0 without failing; else attempt `(printf '\n%s\n' "$PATH_LINE" >> "$_rc_file") 2>/dev/null` and warn on failure instead of aborting under `set -e`. Track updated files.
         - Target rc files using pure POSIX `SHELL_NAME="${SHELL:-}"; SHELL_NAME="${SHELL_NAME##*/}"`:
           - `$HOME/.zshrc` if `[ -f "$HOME/.zshrc" ] || [ "$SHELL_NAME" = "zsh" ]`.
           - `$HOME/.bashrc` if `[ -f "$HOME/.bashrc" ] || [ "$SHELL_NAME" = "bash" ]`.
           - `$HOME/.profile` if `[ -f "$HOME/.profile" ] || [ "$OS" = "Linux" ]`.
         - Print updated rc files (if any) and remind user to restart shell (or `exec $SHELL`) and run `shardc login`.
     - Else (`NO_SHIM = 1` or empty `SHIM_DIR`): preserve existing `PATH` hint for `$INSTALL_DIR` only.

2. **`scripts/test_packaging.sh`:**
   - At the start of Check 4, `unset SHARDC_NO_SHIM SHARDC_SHIM_DIR SHARDC_MODIFY_PATH`.
   - In Check 4a (happy path): run with isolated `HOME="$TMP_DIR/home"` (`mkdir -p "$TMP_DIR/home"`), `CI=""`, `SHELL="/bin/bash"`.
     - Verify `$TMP_DIR/home/.shardc/shims/cargo` is a symlink (`[ -L ... ]`) whose `readlink` target equals `$HAPPY_DIR/shardc` (note: normalize `$HAPPY_DIR` with `(cd "$HAPPY_DIR" && pwd)` so symlink comparison matches on macOS `/var` → `/private/var`).
     - Verify `$TMP_DIR/home/.bashrc` contains `# shardc` AND the exact literal `$PATH` (not expanded) once (`grep -Fc '# shardc'` = `1`).
     - If `[ "$OS" = "Linux" ]`, also verify `$TMP_DIR/home/.profile` contains `# shardc` once.
     - Re-run `install.sh` a second time with the same `HOME` and verify `# shardc` count stays `1` (idempotent).
   - In Checks 4b and 4c: pass `HOME="$TMP_DIR/home-neg"` as defense-in-depth so negative cases never touch host `$HOME`.
   - Add Check 4d (`--no-shim`, `SHARDC_NO_SHIM=true`, `CI=true`, and read-only rc file):
     - `--no-shim` with fresh `HOME="$TMP_DIR/home-noshim"`, `CI=""`, `SHELL="/bin/bash"`: assert `$HOME/.shardc/shims/cargo` does NOT exist and `.bashrc`/`.profile` do NOT exist.
     - `SHARDC_NO_SHIM=true` with fresh `HOME="$TMP_DIR/home-noshim-env"`, `CI=""`, `SHELL="/bin/bash"`: assert no shim and no rc files.
     - `CI=true` with fresh `HOME="$TMP_DIR/home-ci"`, `SHELL="/bin/bash"`: assert `$HOME/.shardc/shims/cargo` DOES exist and `.bashrc`/`.profile` do NOT exist.
     - Read-only `$HOME/.bashrc` (`chmod 0444`) with fresh `HOME="$TMP_DIR/home-ro"`, `CI=""`, `SHELL="/bin/bash"`: assert `install.sh` still exits 0 and installs binary + shim without failing.

3. **`tests/cargo_shim_e2e.rs`:**
   - Uses `env!("CARGO_BIN_EXE_shardc")` and `tempfile::TempDir` (zero network, deterministic fake `cargo` POSIX shell script!).
   - Helper `clean_command(bin)` removes inherited `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTDOC`, `HOST_CC`, `HOST_CXX`, all `CARGO_*` env vars, and all `SHARDC_*` env vars (same pattern as `tests/m9e1_onboarding_cli_e2e.rs`), and sets isolated `TempDir` paths for `HOME`, `CARGO_HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `0700`-mode `XDG_RUNTIME_DIR`.
   - Fake `real_bin/cargo` script prints one key=value line per inspected variable:
     ```sh
     #!/bin/sh
     printf 'REAL_CARGO_ARGS=%s\n' "$*"
     printf 'SHIM_ACTIVE=%s\n' "${SHARDC_CARGO_SHIM_ACTIVE:-}"
     printf 'RUSTC_WRAPPER=%s\n' "${RUSTC_WRAPPER:-}"
     printf 'SHARDC_BWOB=%s\n' "${SHARDC_BWOB:-}"
     printf 'CARGO_INCREMENTAL=%s\n' "${CARGO_INCREMENTAL:-}"
     printf 'SHARDC_AUTH_TOKEN=%s\n' "${SHARDC_AUTH_TOKEN:-}"
     ```
   - Make Tests 2 and 3 `#[tokio::test]` and await `DaemonClient::for_socket(sock).shutdown()` on any `*.sock` under `xdg_runtime_dir.join("shardc")` at the end of each test (in addition to `daemon_idle_timeout_secs = 2`), so no stray daemon outlives the test.
   - **Test 1 (`cargo_shim_passive_passthrough_when_unconfigured`):**
     - Symlink `temp_shim/cargo -> shardc`, put `temp_shim:real_bin` in `PATH`, pass `SHARDC_AUTH_TOKEN=secret-tok` in env.
     - Run `temp_shim/cargo build --release` with isolated empty `XDG_CONFIG_HOME` / `HOME`.
     - Assert exit 0, `REAL_CARGO_ARGS=build --release`, `SHIM_ACTIVE=1`, `RUSTC_WRAPPER=` (empty), `SHARDC_AUTH_TOKEN=` (empty — scrubbed!).
   - **Test 2 (`cargo_shim_intercepts_build_when_configured_and_skips_non_build`):**
     - Write `[client]\ncoordinator_url = "http://127.0.0.1:9"\ndaemon_idle_timeout_secs = 2\n` into `$XDG_CONFIG_HOME/shardc/config.toml`.
     - Run `temp_shim/cargo metadata --no-deps` → assert passthrough (`RUSTC_WRAPPER=`, `SHIM_ACTIVE=1`).
     - Run `temp_shim/cargo build --help` → assert passthrough (`RUSTC_WRAPPER=`).
     - Run `temp_shim/cargo --explain E0382` → assert passthrough (`RUSTC_WRAPPER=`).
     - Run `temp_shim/cargo build --release` (with `SHARDC_AUTH_TOKEN=secret-tok`) → assert intercepted: `REAL_CARGO_ARGS=build --release`, `SHIM_ACTIVE=1`, `RUSTC_WRAPPER` ends with `shardc` (canonicalized, NOT ending in `/cargo`), `SHARDC_BWOB=1`, `CARGO_INCREMENTAL=0`, `SHARDC_AUTH_TOKEN=` (empty), and no recursion!
   - **Test 3 (`cargo_shim_enable_disable_cli_and_env_override`):**
     - Write `[client]\ncoordinator_url = "http://127.0.0.1:9"\ndaemon_idle_timeout_secs = 2\n` into `$XDG_CONFIG_HOME/shardc/config.toml`.
     - Run `shardc disable --json` → verify JSON `enabled == false`, `config.toml` still has `coordinator_url = "http://127.0.0.1:9"`, and `temp_shim/cargo build` passes through (`RUSTC_WRAPPER=`).
     - Run `shardc enable --shim-dir <fresh_shim_dir> --json` → verify JSON `enabled == true`, `<fresh_shim_dir>/cargo` symlink exists pointing to canonical `shardc`, and `<fresh_shim_dir>/cargo build` intercepts (`RUSTC_WRAPPER` set).
     - Run `SHARDC_DISABLE=1 <fresh_shim_dir>/cargo build` → assert passthrough.
     - Run `SHARDC_CARGO_SHIM=0 <fresh_shim_dir>/cargo build` → assert passthrough.
     - Run `SHARDC_CARGO_SHIM_ACTIVE=1 <fresh_shim_dir>/cargo build` → assert passthrough.

### Done When (Phase 2)

- `bash scripts/test_packaging.sh` passes locally.
- On `big-server-vm` against the synced worktree:
  - `cargo test --test cargo_shim_e2e` passes.
  - `cargo test --test m9e1_onboarding_cli_e2e` passes.
  - `cargo test --lib` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit (Phase 2)

`feat(install): install passive cargo PATH shim and add shim E2E tests`
