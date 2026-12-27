use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;

use crate::client::classify::lexical_normalize;
use crate::client::daemon::DaemonClient;
use crate::client::hydrate::{
    HYDRATION_RUN_ID_ENV, format_cargo_hydration_summary_line, load_hydration_why_report,
};
use crate::config::{ClientConfig, Config, SplitDebuginfoMode, ThinLtoCodegenUnits, ThinLtoScope};
use crate::proto::ClusterStatus;

const CLUSTER_STATUS_TIMEOUT: Duration = Duration::from_millis(1500);
const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const PREFLIGHT_STUB_SWEEP_TIMEOUT: Duration = Duration::from_secs(5);
const BUILD_MISSING_STUBS_QUERY_TIMEOUT: Duration = Duration::from_millis(200);
const FINISH_BUILD_RPC_TIMEOUT: Duration = Duration::from_secs(20);
pub const CARGO_SHIM_ACTIVE_ENV: &str = "SHARDC_CARGO_SHIM_ACTIVE";
pub(crate) const CLIENT_DESIRED_NOFILE_LIMIT: u64 = 65_536;
pub(crate) const DISABLE_STUB_SWEEP_ENV: &str = "SHARDC_DISABLE_STUB_SWEEP";
pub(crate) const DISABLE_STUB_RETRY_ENV: &str = "SHARDC_DISABLE_STUB_RETRY";
pub(crate) const DISABLE_OFFLINE_FALLBACK_ENV: &str = "SHARDC_DISABLE_OFFLINE_FALLBACK";
pub(crate) const TEST_SKIP_STARTUP_OFFLINE_CHECK_ENV: &str =
    "SHARDC_TEST_SKIP_STARTUP_OFFLINE_CHECK";
pub(crate) const THINLTO_SCOPE_MARKER_FILE: &str = ".shardc-thinlto-scope";
pub(crate) const SPLIT_DEBUGINFO_MARKER_FILE: &str = ".shardc-split-debuginfo";

async fn run_local_cargo_passthrough(
    cargo_bin: &Path,
    cargo_args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let status = tokio::process::Command::new(cargo_bin)
        .args(cargo_args)
        .current_dir(cwd)
        .env(CARGO_SHIM_ACTIVE_ENV, "1")
        .env_remove("SHARDC_AUTH_TOKEN")
        .env_remove("SHARDC_BUILD_ID")
        .env_remove(HYDRATION_RUN_ID_ENV)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .status()
        .await
        .context("failed to execute local cargo fallback")?;
    Ok(exit_code_from_status(status))
}

fn parse_env_flag(name: &str, val: Option<&str>) -> bool {
    val.and_then(|v| crate::config::parse_env_bool(name, v.trim()).ok())
        .unwrap_or(false)
}

fn env_flag_enabled(name: &str) -> bool {
    let val = std::env::var(name).ok();
    parse_env_flag(name, val.as_deref())
}

/// Best-effort raises the current process's soft `RLIMIT_NOFILE` up to `desired`
/// (clamped to the hard limit `rlim_max`), preserving `rlim_max`.
/// On macOS, falls back to `10_240` if `desired` fails with `EINVAL` (exceeds
/// `kern.maxfilesperproc`). Never fails the caller.
pub(crate) fn raise_nofile_rlimit(desired: u64) {
    #[cfg(unix)]
    {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `cur` is a valid writable `libc::rlimit` struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) } != 0 {
            return;
        }
        let clamp = |target: u64| -> libc::rlim_t {
            let t = libc::rlim_t::try_from(target).unwrap_or(libc::rlim_t::MAX);
            if cur.rlim_max == libc::RLIM_INFINITY {
                t
            } else {
                t.min(cur.rlim_max)
            }
        };
        let target = clamp(desired);
        if cur.rlim_cur >= target {
            return;
        }
        let next = libc::rlimit {
            rlim_cur: target,
            rlim_max: cur.rlim_max,
        };
        // SAFETY: `next` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } != 0 {
            #[cfg(target_os = "macos")]
            {
                let fallback = clamp(10_240);
                if cur.rlim_cur < fallback && fallback < target {
                    let fallback_next = libc::rlimit {
                        rlim_cur: fallback,
                        rlim_max: cur.rlim_max,
                    };
                    // SAFETY: `fallback_next` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
                    let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &fallback_next) };
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = desired;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoShimDecision {
    Intercept,
    Passthrough,
}

/// Returns `true` if `args` represent an interceptable Cargo build/test/check/clippy/run/bench/doc/nextest
/// invocation (and not a help/version/list/explain query or `-C <dir>` invocation).
pub fn is_shim_interceptable_cargo_args(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    let rest = if extract_cargo_plus_toolchain(args).is_some() {
        &args[1..]
    } else {
        args
    };
    let mut i = 0usize;
    let mut found_subcommand = false;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "--" {
            break;
        }
        if matches!(a, "-h" | "--help" | "-V" | "--version" | "--list") {
            return false;
        }
        if !found_subcommand {
            if matches!(
                a,
                "-v" | "-vv"
                    | "-vvv"
                    | "-q"
                    | "--verbose"
                    | "--quiet"
                    | "--frozen"
                    | "--locked"
                    | "--offline"
            ) {
                i += 1;
                continue;
            }
            if a.starts_with("--color=")
                || a.starts_with("--config=")
                || (a.starts_with("-Z") && a.len() > 2)
            {
                i += 1;
                continue;
            }
            if matches!(a, "--color" | "--config" | "-Z") {
                if rest.get(i + 1).is_some_and(|v| v != "--") {
                    i += 2;
                    continue;
                }
                return false;
            }
            if a.starts_with('-') {
                return false;
            }
            if matches!(
                a,
                "build"
                    | "b"
                    | "test"
                    | "t"
                    | "check"
                    | "c"
                    | "clippy"
                    | "run"
                    | "r"
                    | "bench"
                    | "doc"
                    | "nextest"
            ) {
                found_subcommand = true;
                i += 1;
            } else {
                return false;
            }
        } else {
            i += 1;
        }
    }
    found_subcommand
}

/// Pure synchronous decision for whether an `argv[0] == "cargo"` shim invocation should
/// intercept into `run_cargo` or immediately `exec` the real `cargo`.
pub fn decide_cargo_shim_with_env(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> CargoShimDecision {
    if env(CARGO_SHIM_ACTIVE_ENV).as_deref() == Some("1") {
        return CargoShimDecision::Passthrough;
    }
    if !is_shim_interceptable_cargo_args(args) {
        return CargoShimDecision::Passthrough;
    }
    if let Some(val) = env("SHARDC_DISABLE")
        && crate::config::parse_env_bool("SHARDC_DISABLE", val.trim()).unwrap_or(false)
    {
        return CargoShimDecision::Passthrough;
    }
    if let Some(val) = env("SHARDC_CARGO_SHIM") {
        let t = val.trim();
        if !t.is_empty()
            && matches!(
                crate::config::parse_env_bool("SHARDC_CARGO_SHIM", t),
                Ok(false)
            )
        {
            return CargoShimDecision::Passthrough;
        }
    }
    let has_env_config = env("SHARDC_CONFIG").is_some_and(|s| !s.is_empty())
        || env("SHARDC_COORDINATOR").is_some_and(|s| !s.is_empty());
    let default_cfg_exists = Config::resolved_config_dir_with_env(env)
        .map(|d| d.join("config.toml"))
        .is_some_and(|p| p.is_file());
    if !has_env_config && !default_cfg_exists {
        return CargoShimDecision::Passthrough;
    }
    match Config::load_with_env(None, env) {
        Err(err) => {
            eprintln!("shardc cargo shim: config error ({err:#}); falling back to real cargo");
            CargoShimDecision::Passthrough
        }
        Ok(cfg) => {
            if cfg.client.disable || cfg.client.cargo_shim == Some(false) {
                CargoShimDecision::Passthrough
            } else {
                CargoShimDecision::Intercept
            }
        }
    }
}

fn is_executable_file(p: &Path) -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
    }
}

fn is_competing_wrapper_name(name: &str) -> bool {
    let stem = crate::platform::strip_exe_suffix(name);
    stem.eq_ignore_ascii_case("kache") || stem.eq_ignore_ascii_case("sccache")
}

fn path_in_kache_shim_dir(path: &Path) -> bool {
    let norm = lexical_normalize(path);
    if norm.starts_with("/usr/lib/kache") {
        return true;
    }
    let comps: Vec<_> = norm.components().collect();
    comps.windows(2).any(|w| {
        matches!(
            (w[0], w[1]),
            (Component::Normal(a), Component::Normal(b))
                if a.to_str() == Some("kache")
                    && b.to_str()
                        .is_some_and(|s| s == "shims" || s.starts_with("shims-"))
        )
    })
}

fn path_matches_competing_wrapper(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_competing_wrapper_name)
    {
        return true;
    }
    path_in_kache_shim_dir(path)
}

/// Returns true if `path` is a known competing compiler/cargo wrapper shim (e.g. `kache` or
/// `sccache`, including symlinks resolving to `kache`/`sccache` or paths inside
/// `.../kache/shims*` or `/usr/lib/kache/`).
pub fn is_competing_wrapper_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    if path_matches_competing_wrapper(path) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .is_some_and(|canon| path_matches_competing_wrapper(&canon))
}

/// Returns true if an env var value invokes a competing wrapper command (e.g. `"kache"`,
/// `"kache cc"`, `"kache test-runner"`, `"/path/to/kache"`, `"sccache"`, `"sccache gcc"`).
/// Returns `false` for empty or whitespace-only values.
pub(crate) fn is_competing_wrapper_command(value: &str) -> bool {
    let Some(first) = value.split_whitespace().next() else {
        return false;
    };
    let trimmed = first.trim();
    let cmd_tok = if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
    {
        inner
    } else if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner
    } else {
        trimmed
    };
    if cmd_tok.is_empty() {
        return false;
    }
    is_competing_wrapper_path(Path::new(cmd_tok))
}

fn is_self_or_shim(candidate: &Path, self_exe: &Path, self_exe_canon: &Path) -> bool {
    candidate == self_exe
        || crate::platform::canonicalize_clean(candidate).ok().as_deref() == Some(self_exe_canon)
        || (cfg!(not(unix))
            && (crate::platform::files_match_by_identity_or_hash(candidate, self_exe)
                || crate::platform::is_likely_shardc_binary(candidate)))
}

fn try_cargo_in_dir(
    dir: &Path,
    cwd: &Path,
    self_exe: &Path,
    self_exe_canon: &Path,
) -> Option<PathBuf> {
    let base = if dir.as_os_str().is_empty() {
        cwd.to_path_buf()
    } else if dir.is_relative() {
        cwd.join(dir)
    } else {
        dir.to_path_buf()
    };
    let cand = lexical_normalize(&base.join(crate::platform::exe_name("cargo")));
    if is_executable_file(&cand)
        && !is_self_or_shim(&cand, self_exe, self_exe_canon)
        && !is_competing_wrapper_path(&cand)
    {
        Some(cand)
    } else {
        None
    }
}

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
) -> anyhow::Result<PathBuf> {
    let self_exe_canon =
        crate::platform::canonicalize_clean(self_exe).unwrap_or_else(|_| lexical_normalize(self_exe));
    if let Some(pv) = path_env.filter(|s| !s.is_empty()) {
        for dir in std::env::split_paths(pv) {
            if let Some(cand) = try_cargo_in_dir(&dir, cwd, self_exe, &self_exe_canon) {
                return Ok(cand);
            }
        }
    }
    if let Some(ch) = cargo_home_env.filter(|s| !s.is_empty())
        && let Some(cand) =
            try_cargo_in_dir(&PathBuf::from(ch).join("bin"), cwd, self_exe, &self_exe_canon)
    {
        return Ok(cand);
    }
    if let Some(home) = home_env.filter(|s| !s.is_empty())
        && let Some(cand) = try_cargo_in_dir(
            &PathBuf::from(home).join(".cargo").join("bin"),
            cwd,
            self_exe,
            &self_exe_canon,
        )
    {
        return Ok(cand);
    }
    anyhow::bail!("failed to locate real cargo binary on PATH, CARGO_HOME, or HOME/.cargo/bin")
}

pub fn resolve_real_cargo(cwd: &Path) -> anyhow::Result<PathBuf> {
    let self_exe = std::env::current_exe().context("failed to locate current executable")?;
    let path_env = std::env::var_os("PATH");
    let cargo_home_env = std::env::var_os("CARGO_HOME");
    let home_env = std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()));
    resolve_real_cargo_with_env(
        cwd,
        &self_exe,
        path_env.as_deref(),
        cargo_home_env.as_deref(),
        home_env.as_deref(),
    )
}

/// Creates `shim_dir` if needed and atomically installs `<shim_dir>/cargo -> canonical(target_exe)`
/// (reusing `install_wrapper_symlink`).
pub fn ensure_cargo_shim_symlink(shim_dir: &Path, target_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(shim_dir).with_context(|| {
        format!(
            "failed to create cargo shim directory {}",
            shim_dir.display()
        )
    })?;
    let canon_target = crate::platform::canonicalize_clean(target_exe)
        .unwrap_or_else(|_| lexical_normalize(target_exe));
    let cargo_name = crate::platform::exe_name("cargo");
    install_wrapper_symlink(shim_dir, &canon_target, &cargo_name)
}

/// Synchronously replaces the current process (Unix `CommandExt::exec`) with the real `cargo`,
/// setting `SHARDC_CARGO_SHIM_ACTIVE=1` and removing `SHARDC_AUTH_TOKEN`.
/// Falls back to spawning and returning exit code on non-Unix.
pub fn exec_real_cargo_passthrough(args: &[String], cwd: &Path) -> anyhow::Result<i32> {
    let real_cargo = resolve_real_cargo(cwd)?;
    let mut cmd = std::process::Command::new(&real_cargo);
    cmd.args(args)
        .current_dir(cwd)
        .env(CARGO_SHIM_ACTIVE_ENV, "1")
        .env_remove("SHARDC_AUTH_TOKEN")
        .env_remove("SHARDC_BUILD_ID")
        .env_remove(HYDRATION_RUN_ID_ENV);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(anyhow::Error::new(err)
            .context(format!("failed to exec real cargo {}", real_cargo.display())))
    }
    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .with_context(|| format!("failed to execute real cargo {}", real_cargo.display()))?;
        Ok(exit_code_from_status(status))
    }
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    crate::platform::exit_code_from_status(&status)
}

/// Returns `true` when `args` (before `--`) explicitly specify `-j` / `--jobs`.
pub fn cargo_args_specify_jobs(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "-j"
            || arg == "--jobs"
            || arg.starts_with("--jobs=")
            || (arg.starts_with("-j") && arg.len() > 2)
        {
            return true;
        }
    }
    false
}

/// Computes the amplified `CARGO_BUILD_JOBS` value from live cluster cores and
/// local machine cores, respecting `colocated_worker`, `max_cargo_jobs`, and `thin_client`.
pub fn compute_cargo_build_jobs(
    cluster_cores: u32,
    local_cores: u32,
    max_cargo_jobs: u32,
    colocated_worker: bool,
    thin_client: bool,
) -> Option<u32> {
    if thin_client {
        return if cluster_cores > 0 {
            Some(cluster_cores.min(max_cargo_jobs).max(1))
        } else {
            None
        };
    }
    if colocated_worker {
        if cluster_cores > local_cores {
            Some(cluster_cores.max(local_cores).min(max_cargo_jobs).max(1))
        } else {
            None
        }
    } else if cluster_cores > 0 {
        Some(
            cluster_cores
                .saturating_add(local_cores)
                .min(max_cargo_jobs)
                .max(1),
        )
    } else {
        None
    }
}

/// Resolves the effective `max_cargo_jobs` ceiling: honors an explicit user
/// override (`Some(n)`, clamped to `>= 1`), or defaults to `local_cores * 8`
/// clamped to `16..=128` so high-core remote bursts do not fork-bomb local
/// `build.rs` scripts (`NUM_JOBS`) on thin clients.
pub fn effective_max_cargo_jobs(configured: Option<u32>, local_cores: u32) -> u32 {
    match configured {
        Some(n) => n.max(1),
        None => local_cores.saturating_mul(8).clamp(16, 128),
    }
}

/// Returns `CMAKE_BUILD_PARALLEL_LEVEL` when `shardc` amplified `CARGO_BUILD_JOBS`
/// above `local_cores` and the user did not already set `CMAKE_BUILD_PARALLEL_LEVEL`:
/// - When `remote_cc_active` is `true` (both C and C++ remote wrappers injected for a
///   non-cross build with remote clang workers supporting the target), returns
///   `Some(amplified_jobs)` so CMake builds fan out across the cluster.
/// - When `remote_cc_active` is `false`, returns `Some(local_cores.max(1))` so local CMake builds
///   do not fork-bomb thin clients.
pub fn default_cmake_build_parallel_level(
    amplified_jobs: u32,
    local_cores: u32,
    client_env: &HashMap<String, String>,
    remote_cc_active: bool,
) -> Option<u32> {
    if amplified_jobs > local_cores
        && crate::client::env::get_env_for_platform(client_env, "CMAKE_BUILD_PARALLEL_LEVEL")
            .is_none()
    {
        if remote_cc_active {
            Some(amplified_jobs)
        } else {
            Some(local_cores.max(1))
        }
    } else {
        None
    }
}

/// Extracts the effective `--target` triple from `cargo` CLI arguments before `--`,
/// returning the last non-empty `--target <triple>` or `--target=<triple>` value.
pub fn extract_cargo_target(args: &[String]) -> Option<String> {
    let mut target = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--target" {
            match args.get(i + 1).map(String::as_str) {
                Some("--") | None => break,
                Some(val) => {
                    if !val.is_empty() {
                        target = Some(val.to_string());
                    }
                    i += 2;
                    continue;
                }
            }
        }
        if let Some(val) = arg.strip_prefix("--target=")
            && !val.is_empty()
        {
            target = Some(val.to_string());
        }
        i += 1;
    }
    target
}

/// Returns `true` when `args` (before `--`) explicitly specify `--target-dir`.
pub fn cargo_args_specify_target_dir(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--target-dir" || arg.starts_with("--target-dir=") {
            return true;
        }
    }
    false
}

/// Extracts `--target-dir <path>` or `--target-dir=<path>` from `args` (before `--`).
pub fn extract_cargo_target_dir(args: &[String]) -> Option<PathBuf> {
    let mut target_dir = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--target-dir" {
            match args.get(i + 1).map(String::as_str) {
                Some("--") | None => break,
                Some(val) => {
                    if !val.is_empty() {
                        target_dir = Some(PathBuf::from(val));
                    }
                    i += 2;
                    continue;
                }
            }
        }
        if let Some(val) = arg.strip_prefix("--target-dir=")
            && !val.is_empty()
        {
            target_dir = Some(PathBuf::from(val));
        }
        i += 1;
    }
    target_dir
}

/// Extracts `--manifest-path <path>` or `--manifest-path=<path>` from `args` (before `--`).
pub fn extract_cargo_manifest_path(args: &[String]) -> Option<PathBuf> {
    let mut manifest_path = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--manifest-path" {
            match args.get(i + 1).map(String::as_str) {
                Some("--") | None => break,
                Some(val) => {
                    if !val.is_empty() {
                        manifest_path = Some(PathBuf::from(val));
                    }
                    i += 2;
                    continue;
                }
            }
        }
        if let Some(val) = arg.strip_prefix("--manifest-path=")
            && !val.is_empty()
        {
            manifest_path = Some(PathBuf::from(val));
        }
        i += 1;
    }
    manifest_path
}

/// Extracts a leading `+<toolchain>` selector if `args.first()` starts with `'+'` (len > 1).
pub fn extract_cargo_plus_toolchain(args: &[String]) -> Option<String> {
    let first = args.first()?;
    if first.starts_with('+') && first.len() > 1 {
        Some(first.clone())
    } else {
        None
    }
}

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

fn is_builtin_cargo_subcommand(subcmd: &str) -> bool {
    matches!(
        subcmd,
        "build"
            | "b"
            | "test"
            | "t"
            | "check"
            | "c"
            | "run"
            | "r"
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
}

fn is_speculative_eligible_cargo_subcommand(subcommand: Option<&str>) -> bool {
    matches!(
        subcommand,
        Some("build" | "b" | "test" | "t" | "run" | "r" | "bench" | "nextest" | "install")
    )
}

/// Parses optional leading `+<toolchain>` and leading Cargo global options to find the
/// subcommand token and the index where outer `--config` flags may be injected.
pub fn parse_cargo_command(args: &[String]) -> ParsedCargoCommand<'_> {
    let mut i = usize::from(extract_cargo_plus_toolchain(args).is_some());
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "-v" | "-vv"
                | "-vvv"
                | "-q"
                | "--verbose"
                | "--quiet"
                | "--frozen"
                | "--locked"
                | "--offline"
        ) || (a.len() >= 2 && a.starts_with('-') && a[1..].bytes().all(|b| b == b'v'))
        {
            i += 1;
            continue;
        }
        if a.starts_with("--color=")
            || a.starts_with("--config=")
            || (a.starts_with("-Z") && a.len() > 2)
            || (a.starts_with("-C") && a.len() > 2)
        {
            i += 1;
            continue;
        }
        if matches!(a, "--color" | "--config" | "-Z" | "-C") {
            if args.get(i + 1).is_some_and(|v| v != "--") {
                i += 2;
                continue;
            }
            return ParsedCargoCommand {
                inject_idx: i,
                subcommand: None,
                is_builtin_subcommand: false,
            };
        }
        if a.starts_with('-') {
            return ParsedCargoCommand {
                inject_idx: i,
                subcommand: None,
                is_builtin_subcommand: false,
            };
        }
        return ParsedCargoCommand {
            inject_idx: i,
            subcommand: Some(a),
            is_builtin_subcommand: is_builtin_cargo_subcommand(a),
        };
    }
    ParsedCargoCommand {
        inject_idx: args.len(),
        subcommand: None,
        is_builtin_subcommand: false,
    }
}

/// Extracts the last `<section>.<key>` string value from `--config ...` / `--config=...` flags
/// in `args` before `--` (or before `limit_idx` when restricting to leading global flags).
pub fn extract_cargo_config_string(
    args: &[String],
    limit_idx: usize,
    section: &str,
    key: &str,
) -> Option<String> {
    let slice = &args[..limit_idx.min(args.len())];
    let mut found = None;
    let mut i = 0;
    while i < slice.len() {
        let arg = slice[i].as_str();
        if arg == "--" {
            break;
        }
        let val = if arg == "--config" {
            match slice.get(i + 1).map(String::as_str) {
                Some("--") | None => break,
                Some(v) => {
                    i += 2;
                    v
                }
            }
        } else if let Some(v) = arg.strip_prefix("--config=") {
            i += 1;
            v
        } else {
            i += 1;
            continue;
        };

        if let Ok(table) = toml::from_str::<toml::Table>(val)
            && let Some(s) = table
                .get(section)
                .and_then(|v| v.as_table())
                .and_then(|t| t.get(key))
                .and_then(|v| v.as_str())
            && !s.is_empty()
        {
            found = Some(s.to_string());
        }
    }
    found
}

/// Formats a TOML `--config` assignment `<section>.<key>="<escaped>"` using `toml::Value::String`.
pub fn format_cargo_config_string_override(section: &str, key: &str, value: &str) -> String {
    format!("{section}.{key}={}", toml::Value::String(value.to_string()))
}

/// Splices `default_configs` (placed before user `--config` flags so user values win)
/// and `override_configs` (placed after user `--config` flags so `shardc` wrappers win)
/// into `cargo_args` at `parsed.inject_idx`, hoisting any post-subcommand user `--config`
/// flags (before `--`) to `parsed.inject_idx` so Cargo never drops pre-subcommand
/// `--config` flags due to clap's global-option shadowing.
pub fn splice_cargo_injected_configs(
    cargo_args: &[String],
    parsed: &ParsedCargoCommand<'_>,
    default_configs: &[String],
    override_configs: &[String],
) -> Vec<String> {
    if default_configs.is_empty() && override_configs.is_empty() {
        return cargo_args.to_vec();
    }

    let inject_idx = parsed.inject_idx.min(cargo_args.len());
    let tc_offset = usize::from(extract_cargo_plus_toolchain(cargo_args).is_some()).min(inject_idx);
    let leading_prefix = &cargo_args[..tc_offset];

    let mut pre_non_config: Vec<String> = Vec::new();
    let mut pre_user_configs: Vec<String> = Vec::new();
    let mut i = tc_offset;
    while i < inject_idx {
        let a = cargo_args[i].as_str();
        if a == "--config" && i + 1 < inject_idx && cargo_args[i + 1] != "--" {
            pre_user_configs.push(cargo_args[i].clone());
            pre_user_configs.push(cargo_args[i + 1].clone());
            i += 2;
        } else if a.starts_with("--config=") {
            pre_user_configs.push(cargo_args[i].clone());
            i += 1;
        } else if matches!(a, "--color" | "-Z" | "-C")
            && i + 1 < inject_idx
            && cargo_args[i + 1] != "--"
        {
            pre_non_config.push(cargo_args[i].clone());
            pre_non_config.push(cargo_args[i + 1].clone());
            i += 2;
        } else {
            pre_non_config.push(cargo_args[i].clone());
            i += 1;
        }
    }

    let mut hoisted_post_configs: Vec<String> = Vec::new();
    let mut post_remaining: Vec<String> = Vec::new();
    let mut j = if parsed.subcommand.is_some() && inject_idx < cargo_args.len() {
        post_remaining.push(cargo_args[inject_idx].clone());
        inject_idx + 1
    } else {
        inject_idx
    };
    while j < cargo_args.len() {
        let a = cargo_args[j].as_str();
        if a == "--" {
            post_remaining.extend_from_slice(&cargo_args[j..]);
            break;
        }
        if a == "--config" {
            if cargo_args.get(j + 1).is_some_and(|v| v != "--") {
                hoisted_post_configs.push(cargo_args[j].clone());
                hoisted_post_configs.push(cargo_args[j + 1].clone());
                j += 2;
                continue;
            }
            post_remaining.extend_from_slice(&cargo_args[j..]);
            break;
        }
        if a.starts_with("--config=") {
            hoisted_post_configs.push(cargo_args[j].clone());
            j += 1;
            continue;
        }
        if matches!(
            a,
            "-p" | "--package"
                | "--exclude"
                | "--bin"
                | "--example"
                | "--test"
                | "--bench"
                | "-F"
                | "--features"
                | "--target"
                | "--target-dir"
                | "-m"
                | "--manifest-path"
                | "--profile"
                | "--message-format"
                | "--artifact-dir"
                | "--out-dir"
                | "-j"
                | "--jobs"
                | "--color"
                | "-Z"
                | "-C"
                | "--lockfile-path"
        ) && cargo_args.get(j + 1).is_some_and(|v| v != "--")
        {
            post_remaining.push(cargo_args[j].clone());
            post_remaining.push(cargo_args[j + 1].clone());
            j += 2;
            continue;
        }
        post_remaining.push(cargo_args[j].clone());
        j += 1;
    }

    let mut out = Vec::with_capacity(
        cargo_args.len() + default_configs.len() + override_configs.len(),
    );
    out.extend_from_slice(leading_prefix);
    out.extend(pre_non_config);
    out.extend_from_slice(default_configs);
    out.extend(pre_user_configs);
    out.extend(hoisted_post_configs);
    out.extend_from_slice(override_configs);
    out.extend(post_remaining);
    out
}

/// Returns `true` for invocations that do not target a Cargo project where
/// `CARGO_TARGET_DIR` should be left untouched:
/// - empty `args`, OR
/// - after skipping an optional leading `+<toolchain>` arg, the first remaining arg is
///   empty or in `"-V" | "--version" | "-h" | "--help" | "--list" | "help" | "version" |
///   "new" | "init" | "login" | "logout" | "search"`, OR
/// - any arg before `"--"` is `"-h" | "--help" | "-V" | "--version"`.
pub fn is_non_project_cargo_invocation(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    let rest = if extract_cargo_plus_toolchain(args).is_some() {
        &args[1..]
    } else {
        args
    };
    let Some(first) = rest.first() else {
        return true;
    };
    if first.is_empty()
        || matches!(
            first.as_str(),
            "-V" | "--version"
                | "-h"
                | "--help"
                | "--list"
                | "help"
                | "version"
                | "new"
                | "init"
                | "login"
                | "logout"
                | "search"
        )
    {
        return true;
    }
    for arg in rest {
        if arg == "--" {
            break;
        }
        if matches!(arg.as_str(), "-h" | "--help" | "-V" | "--version") {
            return true;
        }
    }
    false
}

#[derive(serde::Deserialize)]
struct CargoMetadataTargetDir {
    target_directory: Option<PathBuf>,
}

/// Resolves Cargo's `target_directory` by running `cargo [+toolchain] metadata --no-deps
/// --format-version 1 [--manifest-path <p>]` with a 5-second timeout.
/// MUST explicitly neutralize `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
/// `CARGO_BUILD_RUSTC_WRAPPER`, and `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER` (setting to `""`)
/// and set `.stdin(Stdio::null()).kill_on_drop(true)` so inherited parent wrapper env vars or
/// global Cargo config cannot interfere with metadata probing.
/// Returns `None` outside a Cargo project or on error.
pub(crate) async fn resolve_cargo_metadata_target_dir(
    cwd: &Path,
    manifest_path: Option<&Path>,
    plus_toolchain: Option<&str>,
) -> Option<PathBuf> {
    let cargo_bin = resolve_real_cargo(cwd).unwrap_or_else(|_| PathBuf::from("cargo"));
    let mut cmd = tokio::process::Command::new(&cargo_bin);
    if let Some(tc) = plus_toolchain.filter(|s| !s.is_empty()) {
        if tc.starts_with('+') {
            cmd.arg(tc);
        } else {
            cmd.arg(format!("+{tc}"));
        }
    }
    cmd.args(["metadata", "--no-deps", "--format-version", "1"]);
    if let Some(mp) = manifest_path {
        cmd.arg("--manifest-path").arg(mp);
    }
    cmd.current_dir(cwd)
        .env(CARGO_SHIM_ACTIVE_ENV, "1")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "")
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(CARGO_METADATA_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let meta: CargoMetadataTargetDir = serde_json::from_slice(&output.stdout).ok()?;
    meta.target_directory
        .filter(|p| !p.as_os_str().is_empty())
}

fn is_managed_target_subdir(name: &str) -> bool {
    let name = name.strip_suffix("-nosd").unwrap_or(name);
    matches!(
        name,
        "shardc" | "shardc-full" | "shardc-full-libs" | "shardc-ws" | "shardc-wsl" | "shardc-al"
    ) || name.starts_with("shardc-full-")
        || name.starts_with("shardc-ws-")
        || name.starts_with("shardc-wsl-")
        || name.starts_with("shardc-al-")
        || name.starts_with("shardc-cgu")
}

fn apply_target_dir_subdir(target_dir: PathBuf, subdir: &str) -> PathBuf {
    if target_dir.components().next_back() == Some(Component::Normal(OsStr::new(subdir))) {
        target_dir
    } else if matches!(
        target_dir.components().next_back(),
        Some(Component::Normal(n)) if n.to_str().is_some_and(is_managed_target_subdir)
    ) {
        target_dir.with_file_name(subdir)
    } else {
        target_dir.join(subdir)
    }
}

/// Resolves `<target_directory>/<subdir>` (or sibling `<target_directory>/../<subdir>` when
/// `target_directory` already ends in a managed `shardc*` subdir), returning `target_directory`
/// as-is if it already ends with `subdir`.
pub(crate) async fn resolve_cargo_target_dir_with_subdir(
    cwd: &Path,
    manifest_path: Option<&Path>,
    plus_toolchain: Option<&str>,
    subdir: &str,
) -> Option<PathBuf> {
    let target_dir =
        resolve_cargo_metadata_target_dir(cwd, manifest_path, plus_toolchain).await?;
    Some(apply_target_dir_subdir(target_dir, subdir))
}

/// Resolves `<target_directory>/shardc` by running `cargo [+toolchain] metadata --no-deps
/// --format-version 1 [--manifest-path <p>]` with a 5-second timeout.
/// Returns `None` outside a Cargo project or on error.
/// If `target_directory` already ends with component `"shardc"`, returns it as-is.
pub async fn resolve_cargo_thin_target_dir(
    cwd: &Path,
    manifest_path: Option<&Path>,
    plus_toolchain: Option<&str>,
) -> Option<PathBuf> {
    resolve_cargo_target_dir_with_subdir(cwd, manifest_path, plus_toolchain, "shardc").await
}

/// Returns the managed default target subdirectory name for `client`:
/// - `ThinLtoScope::WorkspaceLibs` -> `"shardc"` (or `"shardc-wsl-<8hex>"` with allowlist)
/// - `ThinLtoScope::FullLibs` -> `"shardc-full-libs"`
/// - `ThinLtoScope::Full` -> `"shardc-full"`
/// - `ThinLtoScope::Workspace` -> `"shardc-ws"` (or `"shardc-ws-<8hex>"` with allowlist)
/// - `ThinLtoScope::Allowlist` -> `"shardc-al"` (or `"shardc-al-<8hex>"` with allowlist)
/// Appends `"-cguoff"` when `client.thinlto_codegen_units` is `Off`, `"-cgu<N>"` when
/// `Fixed(N)`, and appends `"-nosd"` on Linux when `client.split_debuginfo == SplitDebuginfoMode::Off`.
pub(crate) fn thinlto_scope_target_subdir(client: &ClientConfig) -> String {
    let fp = client.thinlto_scope_fingerprint();
    let scope_fp = match client.thinlto_codegen_units {
        ThinLtoCodegenUnits::Auto => fp.as_str(),
        ThinLtoCodegenUnits::Off => fp.strip_suffix(":cgu-off").unwrap_or(fp.as_str()),
        ThinLtoCodegenUnits::Fixed(cgu) => fp
            .strip_suffix(&format!(":cgu{cgu}"))
            .unwrap_or(fp.as_str()),
    };
    let base = match client.thinlto_scope {
        ThinLtoScope::WorkspaceLibs => {
            if let Some(hex) = scope_fp.strip_prefix("workspace-libs:") {
                format!("shardc-wsl-{hex}")
            } else {
                "shardc".to_string()
            }
        }
        ThinLtoScope::FullLibs => "shardc-full-libs".to_string(),
        ThinLtoScope::Full => "shardc-full".to_string(),
        ThinLtoScope::Workspace => {
            if let Some(hex) = scope_fp.strip_prefix("workspace:") {
                format!("shardc-ws-{hex}")
            } else {
                "shardc-ws".to_string()
            }
        }
        ThinLtoScope::Allowlist => {
            if let Some(hex) = scope_fp.strip_prefix("allowlist:") {
                format!("shardc-al-{hex}")
            } else {
                "shardc-al".to_string()
            }
        }
    };
    let with_cgu = match client.thinlto_codegen_units {
        ThinLtoCodegenUnits::Auto => base,
        ThinLtoCodegenUnits::Off => format!("{base}-cguoff"),
        ThinLtoCodegenUnits::Fixed(cgu) => format!("{base}-cgu{cgu}"),
    };
    if cfg!(target_os = "linux") && client.split_debuginfo == SplitDebuginfoMode::Off {
        format!("{with_cgu}-nosd")
    } else {
        with_cgu
    }
}

fn deps_dir_has_rust_lib_artifacts(deps_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(deps_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && matches!(
                path.extension().and_then(OsStr::to_str),
                Some("rlib" | "rmeta")
            )
        {
            return true;
        }
    }
    false
}

/// Returns `true` iff `target_dir` already contains compiled Rust library artifacts (`.rlib` or
/// `.rmeta` files) inside any `<target_dir>/<profile>/deps/` or
/// `<target_dir>/<triple>/<profile>/deps/` directory (handles arbitrary custom Cargo profiles
/// and does NOT false-positive on empty `<profile>/deps/` dirs created by Cargo before spawning
/// the first `RUSTC_WRAPPER` process).
pub(crate) fn has_existing_cargo_build_artifacts(target_dir: &Path) -> bool {
    let Ok(top_entries) = std::fs::read_dir(target_dir) else {
        return false;
    };
    for entry1 in top_entries.flatten() {
        let p1 = entry1.path();
        if !p1.is_dir() {
            continue;
        }
        if deps_dir_has_rust_lib_artifacts(&p1.join("deps")) {
            return true;
        }
        if p1.join("CACHEDIR.TAG").is_file()
            || p1.join(".rustc_info.json").is_file()
            || p1.join(THINLTO_SCOPE_MARKER_FILE).is_file()
            || p1.join(SPLIT_DEBUGINFO_MARKER_FILE).is_file()
            || p1
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_managed_target_subdir)
        {
            continue;
        }
        let Ok(sub_entries) = std::fs::read_dir(&p1) else {
            continue;
        };
        for entry2 in sub_entries.flatten() {
            let p2 = entry2.path();
            if p2.is_dir() && deps_dir_has_rust_lib_artifacts(&p2.join("deps")) {
                return true;
            }
        }
    }
    false
}

fn thinlto_scope_mismatch_error(
    target_dir: &Path,
    existing_fp: &str,
    expected_fp: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "target directory `{}` was previously built with thinlto scope {:?}, \
         cannot build with scope {:?} without risking stale LTO/non-LTO `.rlib` artifacts; \
         use a distinct `--target-dir` (or `CARGO_TARGET_DIR`) or run `cargo clean`",
        target_dir.display(),
        existing_fp,
        expected_fp,
    )
}

fn is_hard_link_unsupported_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::ENOTSUP | libc::ENOSYS)
    ) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(1) {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
fn split_debuginfo_mismatch_error(
    target_dir: &Path,
    existing: &str,
    expected_value: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "target directory {} has {SPLIT_DEBUGINFO_MARKER_FILE}={existing:?}, which conflicts with current split-debuginfo={expected_value:?}; pass --target-dir <new-dir> or run cargo clean",
        target_dir.display(),
    )
}

fn check_or_write_marker_atomically(
    target_dir: &Path,
    marker_file: &str,
    marker_label: &str,
    expected_value: &str,
    reject_unmarked_default: Option<&str>,
    mismatch_err: fn(&Path, &str, &str) -> anyhow::Error,
) -> anyhow::Result<()> {
    let marker = target_dir.join(marker_file);
    match std::fs::read_to_string(&marker) {
        Ok(existing) => {
            let existing_val = existing.trim();
            if existing_val == expected_value {
                return Ok(());
            }
            return Err(mismatch_err(target_dir, existing_val, expected_value));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to read {marker_label} `{}`", marker.display())
            });
        }
    }

    if let Some(default_val) = reject_unmarked_default
        && expected_value != default_val
        && has_existing_cargo_build_artifacts(target_dir)
    {
        return Err(mismatch_err(target_dir, default_val, expected_value));
    }

    std::fs::create_dir_all(target_dir).with_context(|| {
        format!(
            "failed to create target directory `{}` for {marker_label}",
            target_dir.display()
        )
    })?;
    let tmp = target_dir.join(format!(
        "{marker_file}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let payload = format!("{expected_value}\n");
    {
        let mut file = std::fs::File::create(&tmp).with_context(|| {
            format!("failed to create temp {marker_label} `{}`", tmp.display())
        })?;
        if let Err(err) = file
            .write_all(payload.as_bytes())
            .and_then(|()| file.flush())
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(err).with_context(|| {
                format!("failed to write temp {marker_label} `{}`", tmp.display())
            });
        }
    }

    match std::fs::hard_link(&tmp, &marker) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            let existing = std::fs::read_to_string(&marker).with_context(|| {
                format!(
                    "failed to re-read existing {marker_label} `{}`",
                    marker.display()
                )
            })?;
            let existing_val = existing.trim();
            if existing_val == expected_value {
                Ok(())
            } else {
                Err(mismatch_err(target_dir, existing_val, expected_value))
            }
        }
        Err(err) if is_hard_link_unsupported_error(&err) => {
            let rename_res = std::fs::rename(&tmp, &marker);
            let _ = std::fs::remove_file(&tmp);
            rename_res.with_context(|| {
                format!(
                    "failed to publish {marker_label} `{}` via rename fallback",
                    marker.display()
                )
            })
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            Err(err).with_context(|| {
                format!("failed to publish {marker_label} `{}`", marker.display())
            })
        }
    }
}

/// Race-safely validates or initializes `<target_dir>/.shardc-thinlto-scope` for `expected_fp`.
pub(crate) fn check_or_write_thinlto_scope_marker(
    target_dir: &Path,
    expected_fp: &str,
) -> anyhow::Result<()> {
    check_or_write_marker_atomically(
        target_dir,
        THINLTO_SCOPE_MARKER_FILE,
        "thinlto-scope marker",
        expected_fp,
        Some("full"),
        thinlto_scope_mismatch_error,
    )
}

/// Initializes `<target_dir>/.shardc-thinlto-scope` for the default `WorkspaceLibs` scope
/// without rejecting unmarked pre-existing Cargo directories.
pub(crate) fn check_or_write_default_thinlto_scope_marker(
    target_dir: &Path,
    expected_fp: &str,
) -> anyhow::Result<()> {
    check_or_write_marker_atomically(
        target_dir,
        THINLTO_SCOPE_MARKER_FILE,
        "thinlto-scope marker",
        expected_fp,
        None,
        thinlto_scope_mismatch_error,
    )
}

/// Checks or atomically writes `.shardc-split-debuginfo` inside `target_dir` so toggling
/// `--split-debuginfo` between `auto`/`unpacked` and `off` in the same target directory fails
/// fast with an actionable remediation message instead of producing mixed stale artifacts.
/// Only enforces on existing marker mismatch (does NOT reject unmarked pre-existing Cargo
/// directories so first-time users adopting `shardc --no-thin-target` work seamlessly).
pub(crate) fn check_or_write_split_debuginfo_marker(
    target_dir: &Path,
    expected_value: &str,
) -> anyhow::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target_dir, expected_value);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        check_or_write_marker_atomically(
            target_dir,
            SPLIT_DEBUGINFO_MARKER_FILE,
            "split-debuginfo marker",
            expected_value,
            None,
            split_debuginfo_mismatch_error,
        )
    }
}

pub(crate) fn should_skip_thinlto_scope_marker(subcommand: Option<&str>) -> bool {
    matches!(
        subcommand,
        Some(
            "clean"
                | "metadata"
                | "tree"
                | "fetch"
                | "update"
                | "verify-project"
                | "locate-project"
                | "pkgid"
        )
    )
}

pub(crate) fn install_wrapper_symlink(
    bin_dir: &Path,
    target_exe: &Path,
    name: &str,
) -> anyhow::Result<PathBuf> {
    let link_path = bin_dir.join(name);
    #[cfg(unix)]
    if std::fs::read_link(&link_path).ok().as_deref() == Some(target_exe) {
        return Ok(link_path);
    }
    #[cfg(not(unix))]
    {
        crate::platform::cleanup_stale_old_files(bin_dir, name);
        if crate::platform::files_match_by_identity_or_hash(&link_path, target_exe) {
            return Ok(link_path);
        }
    }

    let stem = crate::platform::strip_exe_suffix(name);
    let tmp_name = if stem.len() < name.len() {
        format!(".{stem}.tmp.{}.{}.exe", std::process::id(), uuid::Uuid::new_v4())
    } else {
        format!(".{name}.tmp.{}.{}", std::process::id(), uuid::Uuid::new_v4())
    };
    let tmp_path = bin_dir.join(tmp_name);
    #[cfg(unix)]
    std::os::unix::fs::symlink(target_exe, &tmp_path).with_context(|| {
        format!(
            "failed to create temporary {name} wrapper symlink {} -> {}",
            tmp_path.display(),
            target_exe.display()
        )
    })?;
    #[cfg(not(unix))]
    if let Err(err) = std::fs::hard_link(target_exe, &tmp_path) {
        if crate::platform::is_hardlink_fallback_error(&err) {
            std::fs::copy(target_exe, &tmp_path).with_context(|| {
                format!(
                    "failed to copy temporary {name} wrapper {} -> {}",
                    tmp_path.display(),
                    target_exe.display()
                )
            })?;
        } else {
            return Err(err).with_context(|| {
                format!(
                    "failed to hardlink temporary {name} wrapper {} -> {}",
                    tmp_path.display(),
                    target_exe.display()
                )
            });
        }
    }
    if let Err(err) = crate::platform::replace_file_with_old_fallback(&tmp_path, &link_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to install {name} wrapper symlink {} -> {}",
                link_path.display(),
                target_exe.display()
            )
        });
    }
    Ok(link_path)
}

/// Returns true iff `path`'s basename (after stripping `.exe` case-insensitively) is `"shardc"`.
pub fn is_shardc_binary_basename(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| crate::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc"))
}

/// Ensures `<bin_dir>/<shardc[.exe]>` points to (or is hardlinked/copied from) `target_exe`,
/// creating `bin_dir` if needed. Short-circuits if `<bin_dir>/<name>` already canonicalizes to
/// `canon_target` (preventing self-looping symlinks on Unix). Reused by
/// `resolve_canonical_shardc_exe_from` and Phase 4 `update.rs`.
pub fn ensure_canonical_shardc_bin(bin_dir: &Path, target_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir).with_context(|| {
        format!("failed to create client bin directory {}", bin_dir.display())
    })?;
    let canon_target = crate::platform::canonicalize_clean(target_exe)
        .unwrap_or_else(|_| lexical_normalize(target_exe));
    let name = crate::platform::exe_name("shardc");
    let dest = bin_dir.join(&name);
    if crate::platform::canonicalize_clean(&dest).ok().as_deref() == Some(canon_target.as_path()) {
        return Ok(dest);
    }
    install_wrapper_symlink(bin_dir, &canon_target, &name)
}

/// Windows-resolution algorithm (always compiled so Linux unit tests exercise every branch):
/// Computes `canon_current = canonicalize_clean(current_exe).unwrap_or_else(|_| lexical_normalize(current_exe))` upfront.
/// 1. If `is_shardc_binary_basename(&canon_current)`, returns `Ok(canon_current)`.
/// 2. Checks sibling `../bin/shardc.exe` relative to `canon_current` (`parent().and_then(Path::parent)`)
///    and returns `canonicalize_clean(&cand).unwrap_or_else(|_| lexical_normalize(&cand))` if `files_match_by_identity_or_hash(&cand, &canon_current)`.
/// 3. Otherwise creates `bin_dir` if needed and installs `<bin_dir>/shardc[.exe]` via `ensure_canonical_shardc_bin(bin_dir, &canon_current)`.
pub fn resolve_canonical_shardc_exe_windows_from(
    current_exe: &Path,
    bin_dir: &Path,
) -> anyhow::Result<PathBuf> {
    let canon_current = crate::platform::canonicalize_clean(current_exe)
        .unwrap_or_else(|_| lexical_normalize(current_exe));
    if is_shardc_binary_basename(&canon_current) {
        return Ok(canon_current);
    }
    if let Some(root) = canon_current.parent().and_then(Path::parent) {
        let cand = root.join("bin").join("shardc.exe");
        if crate::platform::files_match_by_identity_or_hash(&cand, &canon_current) {
            return Ok(
                crate::platform::canonicalize_clean(&cand)
                    .unwrap_or_else(|_| lexical_normalize(&cand)),
            );
        }
    }
    ensure_canonical_shardc_bin(bin_dir, &canon_current)
}

/// Platform-dispatched canonical non-shim resolution from an explicit `current_exe` (used by
/// `doctor/fix.rs`, `update.rs`, `daemon.rs`, `cargo_cmd.rs`, `mcp.rs`, `onboard.rs`):
/// - Unix: `canonicalize_clean(current_exe).unwrap_or_else(|_| lexical_normalize(current_exe))`
/// - Windows: `resolve_canonical_shardc_exe_windows_from(current_exe, bin_dir)`
pub fn resolve_canonical_shardc_exe_from(
    current_exe: &Path,
    bin_dir: &Path,
) -> anyhow::Result<PathBuf> {
    #[cfg(windows)]
    {
        resolve_canonical_shardc_exe_windows_from(current_exe, bin_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = bin_dir;
        Ok(crate::platform::canonicalize_clean(current_exe)
            .unwrap_or_else(|_| lexical_normalize(current_exe)))
    }
}

/// Convenience wrapper calling `resolve_canonical_shardc_exe_from(&std::env::current_exe()?, bin_dir)`.
pub fn resolve_canonical_shardc_exe(bin_dir: &Path) -> anyhow::Result<PathBuf> {
    let current_exe = std::env::current_exe().context("failed to locate current executable")?;
    resolve_canonical_shardc_exe_from(&current_exe, bin_dir)
}

/// Atomically creates or updates `<bin_dir>/shardc-rustdoc` pointing to `self_exe`
/// (creating `bin_dir` if needed; using a unique temporary symlink in `bin_dir` +
/// `fs::rename` so concurrent `shardc cargo` processes never race with `EEXIST`).
pub fn ensure_rustdoc_wrapper_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir).with_context(|| {
        format!(
            "failed to create client bin directory {}",
            bin_dir.display()
        )
    })?;
    let name = crate::platform::exe_name("shardc-rustdoc");
    install_wrapper_symlink(bin_dir, self_exe, &name)
}

pub const EXEC_STUB_BIN_NAME: &str = "shardc-exec-stub";

/// Atomically creates or updates `<bin_dir>/shardc-exec-stub` pointing to `self_exe`
/// (calling `std::fs::create_dir_all(bin_dir)` first, mirroring `ensure_rustdoc_wrapper_symlink`).
pub fn ensure_exec_stub_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir).with_context(|| {
        format!(
            "failed to create client bin directory {}",
            bin_dir.display()
        )
    })?;
    let name = crate::platform::exe_name(EXEC_STUB_BIN_NAME);
    install_wrapper_symlink(bin_dir, self_exe, &name)
}

pub(crate) const CC_WRAP_SUBDIR: &str = "cc-wrap";

/// Atomically creates or updates `<bin_dir>/cc-wrap/cc` and `<bin_dir>/cc-wrap/c++`
/// on Unix (or `<bin_dir>/cc-wrap/cl.exe` on Windows per DW-3) pointing to canonical
/// `self_exe`. Using standard `cc`/`c++` basenames inside a dedicated subdirectory
/// prevents `autotools` from stripping a `-cc` suffix as a GNU cross-compiler `--host`
/// triple prefix; using `cl.exe` on Windows preserves `cc-rs` MSVC flag semantics.
pub fn ensure_cc_wrapper_symlinks(
    bin_dir: &Path,
    self_exe: &Path,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    let cc_wrap_dir = bin_dir.join(CC_WRAP_SUBDIR);
    std::fs::create_dir_all(&cc_wrap_dir).with_context(|| {
        format!(
            "failed to create client cc-wrap directory {}",
            cc_wrap_dir.display()
        )
    })?;
    let canon_cc_wrap_dir = crate::platform::canonicalize_clean(&cc_wrap_dir)
        .unwrap_or_else(|_| lexical_normalize(&cc_wrap_dir));
    let canon_self_exe = crate::platform::canonicalize_clean(self_exe)
        .unwrap_or_else(|_| lexical_normalize(self_exe));
    #[cfg(windows)]
    {
        let cl_link = install_wrapper_symlink(&canon_cc_wrap_dir, &canon_self_exe, "cl.exe")?;
        Ok((cl_link.clone(), cl_link))
    }
    #[cfg(not(windows))]
    {
        let cc_link = install_wrapper_symlink(&canon_cc_wrap_dir, &canon_self_exe, "cc")?;
        let cxx_link = install_wrapper_symlink(&canon_cc_wrap_dir, &canon_self_exe, "c++")?;
        Ok((cc_link, cxx_link))
    }
}

/// Returns a user-facing notice when the cluster has online workers with auto-install enabled
/// but none currently has the requested toolchain/target (or clippy) installed yet.
pub fn format_auto_install_notice(
    status: &ClusterStatus,
    rustc_release: &str,
    commit_hash: &str,
    host_triple: &str,
    effective_target: &str,
    require_clippy: bool,
) -> Option<String> {
    if commit_hash.is_empty() || commit_hash == "unknown" || status.workers.is_empty() {
        return None;
    }
    let has_auto_install = status.supports_auto_install
        || status.workers.iter().any(|w| w.auto_install_toolchains);
    if !has_auto_install {
        return None;
    }
    let has_commit_and_target = status.workers.iter().any(|w| {
        w.toolchains.iter().any(|tc| {
            tc.commit_hash == commit_hash
                && tc.target_triples.iter().any(|t| t == effective_target)
        })
    });
    if has_commit_and_target {
        if require_clippy {
            let has_clippy = status.workers.iter().any(|w| {
                w.toolchains.iter().any(|tc| {
                    tc.commit_hash == commit_hash
                        && tc.target_triples.iter().any(|t| t == effective_target)
                        && tc.clippy_supported
                })
            });
            if !has_clippy {
                return Some(format!(
                    "shardc: installing clippy for rustc {rustc_release} on cluster..."
                ));
            }
        }
        return None;
    }
    if effective_target != host_triple {
        Some(format!(
            "shardc: installing rustc {rustc_release} ({effective_target}) on cluster..."
        ))
    } else {
        Some(format!(
            "shardc: installing rustc {rustc_release} on cluster..."
        ))
    }
}

/// Returns `true` when none of the five Cargo/`cc-rs` compiler env var spellings for
/// the given family (`CC` or `CXX`) and `host_triple` is already set to a non-empty,
/// non-competing compiler value.
pub fn should_inject_cc_wrapper_for_family(
    is_cxx: bool,
    host_triple: &str,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let prefix = if is_cxx { "CXX" } else { "CC" };
    let host_key = format!("HOST_{prefix}");
    let target_key = format!("TARGET_{prefix}");
    let hyphen_key = format!("{prefix}_{host_triple}");
    let underscore_key = format!("{prefix}_{}", host_triple.replace('-', "_"));
    let is_unset = |key: &str| {
        env_lookup(key).is_none_or(|v| v.is_empty() || is_competing_wrapper_command(&v))
    };
    is_unset(prefix)
        && is_unset(&host_key)
        && is_unset(&target_key)
        && is_unset(&hyphen_key)
        && is_unset(&underscore_key)
}

async fn probe_host_triple_via_rustc(rustc_bin: &str, cwd: &Path) -> Option<String> {
    let mut probe_cmd = tokio::process::Command::new(rustc_bin);
    probe_cmd
        .arg("-vV")
        .current_dir(cwd)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(CLUSTER_STATUS_TIMEOUT, probe_cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some(triple) = line.strip_prefix("host:") {
            let trimmed = triple.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Returns `true` if `candidate` refers to our `shardc-rustdoc` wrapper symlink or
/// `self_exe` (by basename `"shardc-rustdoc"` or matching `fs::canonicalize`).
pub fn is_rustdoc_wrapper_path(candidate: &Path, wrapper_symlink: &Path, self_exe: &Path) -> bool {
    if candidate.as_os_str().is_empty() {
        return false;
    }
    if candidate
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            crate::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc-rustdoc")
        })
    {
        return true;
    }
    if candidate == wrapper_symlink || candidate == self_exe {
        return true;
    }
    if cfg!(not(unix))
        && (crate::platform::files_match_by_identity_or_hash(candidate, self_exe)
            || crate::platform::files_match_by_identity_or_hash(candidate, wrapper_symlink))
    {
        return true;
    }
    if let Ok(canon_candidate) = crate::platform::canonicalize_clean(candidate) {
        if let Ok(canon_self) = crate::platform::canonicalize_clean(self_exe)
            && canon_candidate == canon_self
        {
            return true;
        }
        if let Ok(canon_wrapper) = crate::platform::canonicalize_clean(wrapper_symlink)
            && canon_candidate == canon_wrapper
        {
            return true;
        }
    }
    false
}

/// Sums `max_concurrent_jobs` across workers whose reported toolchains support `target_triple`.
pub fn matching_cluster_cores(status: &ClusterStatus, target_triple: &str) -> u32 {
    status
        .workers
        .iter()
        .filter(|w| {
            w.toolchains
                .iter()
                .any(|tc| tc.target_triples.iter().any(|t| t == target_triple))
        })
        .fold(0u32, |acc, w| acc.saturating_add(w.max_concurrent_jobs))
}

/// Returns the effective cluster core count for `CARGO_BUILD_JOBS` amplification.
///
/// Only expands to `status.advertised_burst_cores` when at least one real online worker
/// already matches `target_triple` (`live_cores > 0`) and `advertised_burst_cores > live_cores`.
pub fn effective_cluster_cores_for_build(status: &ClusterStatus, target_triple: &str) -> u32 {
    let live_cores = matching_cluster_cores(status, target_triple);
    if live_cores > 0 && status.advertised_burst_cores > live_cores {
        status.advertised_burst_cores
    } else {
        live_cores
    }
}

fn should_inject_zero_ar_date(
    deterministic_build_scripts: bool,
    existing_zero_ar_date: Option<&std::ffi::OsStr>,
) -> bool {
    deterministic_build_scripts && existing_zero_ar_date.is_none()
}

fn should_inject_source_date_epoch(
    deterministic_build_scripts: bool,
    existing_source_date_epoch: Option<&std::ffi::OsStr>,
) -> bool {
    deterministic_build_scripts && existing_source_date_epoch.is_none()
}

fn resolve_effective_target(
    cargo_args: &[String],
    client_env: &HashMap<String, String>,
    host_triple: Option<&str>,
) -> Option<String> {
    extract_cargo_target(cargo_args)
        .or_else(|| {
            client_env
                .get("CARGO_BUILD_TARGET")
                .filter(|s| !s.is_empty())
                .cloned()
        })
        .or_else(|| host_triple.map(str::to_string))
}

fn prewarm_target_for_cargo_on_host(
    host_os: &str,
    thin_target_enabled: bool,
    cargo_args: &[String],
    client_env: &HashMap<String, String>,
    host_triple: Option<&str>,
) -> Option<String> {
    if !thin_target_enabled || is_non_project_cargo_invocation(cargo_args) {
        return None;
    }
    let host = host_triple?;
    let effective = resolve_effective_target(cargo_args, client_env, Some(host))?;
    match host_os {
        "linux" if effective == host && effective.contains("-linux-gnu") => Some(effective),
        "macos" if effective == "aarch64-apple-darwin" && host == "aarch64-apple-darwin" => {
            Some(effective)
        }
        "windows" if effective == "x86_64-pc-windows-msvc" && host == "x86_64-pc-windows-msvc" => {
            Some(effective)
        }
        _ => None,
    }
}

fn prewarm_target_for_cargo(
    thin_target_enabled: bool,
    cargo_args: &[String],
    client_env: &HashMap<String, String>,
    host_triple: Option<&str>,
) -> Option<String> {
    prewarm_target_for_cargo_on_host(
        std::env::consts::OS,
        thin_target_enabled,
        cargo_args,
        client_env,
        host_triple,
    )
}

fn resolve_trace_file_for_cargo(trace_file: Option<&Path>, cwd: &Path) -> Option<PathBuf> {
    let p = trace_file?;
    if p.as_os_str().is_empty() {
        return None;
    }
    if p.is_relative() {
        Some(lexical_normalize(&cwd.join(p)))
    } else {
        Some(p.to_path_buf())
    }
}

async fn probe_git_rev_parse(cwd: &Path, args: &[&str]) -> String {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match cmd.output().await {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => String::new(),
    }
}

async fn collect_git_metadata(cwd: &Path, fallback_repo: &str) -> (String, String, String) {
    let (toplevel, branch, commit_sha) = tokio::time::timeout(Duration::from_millis(500), async {
        tokio::join!(
            probe_git_rev_parse(cwd, &["rev-parse", "--show-toplevel"]),
            probe_git_rev_parse(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]),
            probe_git_rev_parse(cwd, &["rev-parse", "HEAD"]),
        )
    })
    .await
    .unwrap_or_default();
    let repo = Path::new(toplevel.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| fallback_repo.to_string());
    (repo, branch, commit_sha)
}

async fn resolve_workspace_key(cwd: &Path, cargo_args: &[String]) -> String {
    let anchor_dir = if let Some(mp) = extract_cargo_manifest_path(cargo_args) {
        let resolved = if mp.is_relative() {
            lexical_normalize(&cwd.join(&mp))
        } else {
            lexical_normalize(&mp)
        };
        if resolved
            .file_name()
            .is_some_and(|n| n == OsStr::new("Cargo.toml"))
            || resolved.is_file()
        {
            resolved
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(resolved)
        } else {
            resolved
        }
    } else {
        lexical_normalize(cwd)
    };

    let git_common = tokio::time::timeout(
        Duration::from_millis(500),
        probe_git_rev_parse(&anchor_dir, &["rev-parse", "--git-common-dir"]),
    )
    .await
    .unwrap_or_default();
    if !git_common.is_empty() {
        let raw = Path::new(git_common.trim());
        let abs = if raw.is_relative() {
            anchor_dir.join(raw)
        } else {
            raw.to_path_buf()
        };
        let canonical =
            crate::platform::canonicalize_clean(&abs).unwrap_or_else(|_| lexical_normalize(&abs));
        return format!("git:{}", canonical.display());
    }

    let mut cur = Some(anchor_dir.as_path());
    while let Some(dir) = cur {
        let lock_path = dir.join("Cargo.lock");
        if lock_path.is_file() {
            let canonical = crate::platform::canonicalize_clean(&lock_path)
                .unwrap_or_else(|_| lexical_normalize(&lock_path));
            return format!("lock:{}", canonical.display());
        }
        cur = dir.parent();
    }

    let canonical = crate::platform::canonicalize_clean(&anchor_dir)
        .unwrap_or_else(|_| lexical_normalize(&anchor_dir));
    format!("dir:{}", canonical.display())
}

fn is_cargo_fix_or_clippy_fix_invocation(cargo_args: &[String]) -> bool {
    let parsed = parse_cargo_command(cargo_args);
    if parsed.subcommand == Some("fix") {
        return true;
    }
    if parsed.subcommand != Some("clippy") {
        return false;
    }
    cargo_args
        .get(parsed.inject_idx + 1..)
        .into_iter()
        .flatten()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--fix")
}

fn resolve_explicit_cargo_target_dir_with_env(
    cargo_args: &[String],
    cwd: &Path,
    env_target_dir: Option<&OsStr>,
    env_build_target_dir: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(cli_target_dir) = extract_cargo_target_dir(cargo_args) {
        Some(lexical_normalize(&cwd.join(cli_target_dir)))
    } else if let Some(cfg_td) =
        extract_cargo_config_string(cargo_args, cargo_args.len(), "build", "target-dir")
    {
        Some(lexical_normalize(&cwd.join(Path::new(&cfg_td))))
    } else if let Some(td) = env_target_dir.filter(|s| !s.is_empty()) {
        Some(lexical_normalize(&cwd.join(Path::new(td))))
    } else {
        env_build_target_dir
            .filter(|s| !s.is_empty())
            .map(|td| lexical_normalize(&cwd.join(Path::new(td))))
    }
}

fn resolve_explicit_cargo_target_dir(cargo_args: &[String], cwd: &Path) -> Option<PathBuf> {
    let env_target_dir = std::env::var_os("CARGO_TARGET_DIR");
    let env_build_target_dir = std::env::var_os("CARGO_BUILD_TARGET_DIR");
    resolve_explicit_cargo_target_dir_with_env(
        cargo_args,
        cwd,
        env_target_dir.as_deref(),
        env_build_target_dir.as_deref(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WrapperEnvSanitization {
    remove_keys: Vec<String>,
    clear_cc_known_wrapper_custom: bool,
}

fn plan_wrapper_env_sanitization<I>(vars: I) -> WrapperEnvSanitization
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    let mut remove_keys = Vec::new();
    let mut clear_cc_known_wrapper_custom = true;
    for (k_os, v_os) in vars {
        if k_os == "RUSTDOC" || k_os == "CARGO_BUILD_RUSTDOC" {
            if is_competing_wrapper_path(Path::new(&v_os))
                && let Some(key) = k_os.to_str()
            {
                remove_keys.push(key.to_string());
            }
            continue;
        }
        if k_os == "CC_KNOWN_WRAPPER_CUSTOM" {
            clear_cc_known_wrapper_custom = v_os.is_empty()
                || v_os
                    .to_str()
                    .is_some_and(|s| s.trim().is_empty() || is_competing_wrapper_command(s));
            continue;
        }
        let (Ok(key), Ok(val)) = (k_os.into_string(), v_os.into_string()) else {
            continue;
        };
        let is_runner = key.starts_with("CARGO_TARGET_") && key.ends_with("_RUNNER");
        let is_cc_var = matches!(
            key.as_str(),
            "CC" | "CXX" | "HOST_CC" | "HOST_CXX" | "TARGET_CC" | "TARGET_CXX"
        ) || key.starts_with("CC_")
            || key.starts_with("CXX_");
        if (is_runner || is_cc_var) && is_competing_wrapper_command(&val) {
            remove_keys.push(key);
        }
    }
    WrapperEnvSanitization {
        remove_keys,
        clear_cc_known_wrapper_custom,
    }
}

fn should_install_rustdoc_wrapper(
    thin_target_enabled: bool,
    remote_rustdoc_tests: bool,
    disable: bool,
    cargo_args: &[String],
) -> bool {
    (thin_target_enabled || remote_rustdoc_tests)
        && !disable
        && !is_non_project_cargo_invocation(cargo_args)
}

/// Launches `cargo <cargo_args...>` with `RUSTC_WRAPPER`, propagated CLI flags,
/// and cluster-amplified `CARGO_BUILD_JOBS`.
pub async fn run_cargo(
    config: &Config,
    cli_config_path: Option<&Path>,
    cli_no_cache: bool,
    cargo_args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let cargo_bin = resolve_real_cargo(cwd).unwrap_or_else(|_| PathBuf::from("cargo"));
    if config.client.disable {
        let status = tokio::process::Command::new(&cargo_bin)
            .args(cargo_args)
            .current_dir(cwd)
            .env(CARGO_SHIM_ACTIVE_ENV, "1")
            .env_remove("SHARDC_AUTH_TOKEN")
            .env_remove("SHARDC_BUILD_ID")
            .env_remove(HYDRATION_RUN_ID_ENV)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .await
            .context("failed to execute cargo")?;
        return Ok(exit_code_from_status(status));
    }

    raise_nofile_rlimit(CLIENT_DESIRED_NOFILE_LIMIT);

    let parsed = parse_cargo_command(cargo_args);
    let mut default_injected_configs: Vec<String> = Vec::new();
    let mut override_injected_configs: Vec<String> = Vec::new();

    let mut cmd = tokio::process::Command::new(&cargo_bin);
    cmd.current_dir(cwd)
        .env(CARGO_SHIM_ACTIVE_ENV, "1")
        .env_remove("SHARDC_AUTH_TOKEN")
        .env_remove("SHARDC_BUILD_ID")
        .env_remove("SHARDC_DISABLE_SHADOW_PROC_MACROS")
        .env_remove(HYDRATION_RUN_ID_ENV)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let exe = resolve_canonical_shardc_exe(&config.client_bin_dir())?;
    cmd.env("RUSTC_WRAPPER", &exe);
    cmd.env("RUSTC_WORKSPACE_WRAPPER", "");
    cmd.env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "");
    cmd.env_remove("CARGO_BUILD_RUSTC_WRAPPER");
    let sanitization = plan_wrapper_env_sanitization(std::env::vars_os());
    if sanitization.clear_cc_known_wrapper_custom {
        cmd.env("CC_KNOWN_WRAPPER_CUSTOM", "");
    }
    for key in &sanitization.remove_keys {
        cmd.env_remove(key);
    }
    let is_fix_mode = is_cargo_fix_or_clippy_fix_invocation(cargo_args);
    if is_fix_mode {
        cmd.env("SHARDC_REMOTE_CLIPPY", "0");
        // Cargo's internal fix proxy compiles workspace members directly without
        // RUSTC_WRAPPER, so it cannot run isolated shadow-taint rebuilds on deps
        // compiled against Linux shadow proc-macros (would fail with E0463).
        cmd.env("SHARDC_DISABLE_SHADOW_PROC_MACROS", "1");
    }
    if std::env::var_os("CARGO_INCREMENTAL").is_none()
        && std::env::var_os("CARGO_BUILD_INCREMENTAL").is_none()
    {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    if should_inject_zero_ar_date(
        config.client.deterministic_build_scripts,
        std::env::var_os("ZERO_AR_DATE").as_deref(),
    ) {
        cmd.env("ZERO_AR_DATE", "1");
    }
    if should_inject_source_date_epoch(
        config.client.deterministic_build_scripts,
        std::env::var_os("SOURCE_DATE_EPOCH").as_deref(),
    ) {
        cmd.env("SOURCE_DATE_EPOCH", "0");
    }

    let thin_target_configured = config.resolved_thin_target(true);
    let thin_target_enabled = thin_target_configured && !is_fix_mode;
    cmd.env("SHARDC_THIN_TARGET", if thin_target_enabled { "1" } else { "0" });
    cmd.env("SHARDC_THINLTO_SCOPE", config.client.thinlto_scope.as_str());
    cmd.env("SHARDC_THINLTO_LEADER", config.client.thinlto_leader.as_str());
    cmd.env("SHARDC_THINLTO_CRATES", config.client.thinlto_crates.join(","));
    cmd.env(
        "SHARDC_THINLTO_CODEGEN_UNITS",
        config.client.thinlto_codegen_units.to_env_string(),
    );
    cmd.env("SHARDC_SPLIT_DEBUGINFO", config.client.split_debuginfo.as_str());

    let mut effective_target_dir: Option<PathBuf> = None;
    let mut used_auto_thin_target_dir = false;
    let mut hydration_run_id: Option<String> = None;

    if is_fix_mode
        && thin_target_configured
        && !is_non_project_cargo_invocation(cargo_args)
        && let Some(explicit_td) = resolve_explicit_cargo_target_dir(cargo_args, cwd)
        && explicit_td.exists()
    {
        let code = crate::client::hydrate::run_hydrate_quiet(config, &explicit_td).await?;
        if code != 0 {
            return Ok(code);
        }
    }

    if !is_non_project_cargo_invocation(cargo_args) {
        if thin_target_enabled {
            let run_id = uuid::Uuid::new_v4().to_string();
            cmd.env(HYDRATION_RUN_ID_ENV, &run_id);
            hydration_run_id = Some(run_id);
        }

        let explicit_td = resolve_explicit_cargo_target_dir(cargo_args, cwd);
        let needs_managed_td =
            thin_target_enabled || config.client.has_thinlto_rewrites();
        if let Some(explicit_td) = explicit_td {
            effective_target_dir = Some(explicit_td);
        } else if needs_managed_td && !cargo_args_specify_target_dir(cargo_args) {
            let managed_subdir = thinlto_scope_target_subdir(&config.client);
            if let Some(managed_target_dir) = resolve_cargo_target_dir_with_subdir(
                cwd,
                extract_cargo_manifest_path(cargo_args).as_deref(),
                extract_cargo_plus_toolchain(cargo_args).as_deref(),
                &managed_subdir,
            )
            .await
            {
                if parsed.is_builtin_subcommand
                    && let Some(td_str) = managed_target_dir.to_str()
                {
                    default_injected_configs.push("--config".to_string());
                    default_injected_configs.push(format_cargo_config_string_override(
                        "build",
                        "target-dir",
                        td_str,
                    ));
                } else {
                    cmd.env("CARGO_TARGET_DIR", &managed_target_dir);
                }
                effective_target_dir = Some(managed_target_dir);
                used_auto_thin_target_dir = true;
            }
        }

        if !should_skip_thinlto_scope_marker(parsed.subcommand)
            && let Some(ref td) = effective_target_dir
        {
            if config.client.has_thinlto_rewrites()
                || td.join(THINLTO_SCOPE_MARKER_FILE).exists()
            {
                check_or_write_thinlto_scope_marker(
                    td,
                    &config.client.thinlto_scope_fingerprint(),
                )?;
            } else if config.client.thinlto_scope == ThinLtoScope::WorkspaceLibs {
                check_or_write_default_thinlto_scope_marker(
                    td,
                    &config.client.thinlto_scope_fingerprint(),
                )?;
            }
        }
        if !should_skip_thinlto_scope_marker(parsed.subcommand)
            && let Some(ref td) = effective_target_dir
        {
            check_or_write_split_debuginfo_marker(td, config.client.split_debuginfo_marker_value())?;
        }
    }

    let effective_thin_target_dir = if thin_target_enabled {
        effective_target_dir
    } else {
        None
    };

    if should_install_rustdoc_wrapper(
        thin_target_enabled,
        config.client.remote_rustdoc_tests,
        config.client.disable,
        cargo_args,
    ) {
        match ensure_rustdoc_wrapper_symlink(&config.client_bin_dir(), &exe) {
            Ok(wrapper_symlink) => {
                let env_rustdoc = std::env::var_os("RUSTDOC").filter(|s| !s.is_empty());
                if let Some(existing_real) =
                    std::env::var_os("SHARDC_REAL_RUSTDOC").filter(|s| !s.is_empty())
                    && (is_rustdoc_wrapper_path(Path::new(&existing_real), &wrapper_symlink, &exe)
                        || is_competing_wrapper_path(Path::new(&existing_real)))
                {
                    cmd.env_remove("SHARDC_REAL_RUSTDOC");
                }

                if let Some(existing_rustdoc) = env_rustdoc {
                    if !is_rustdoc_wrapper_path(
                        Path::new(&existing_rustdoc),
                        &wrapper_symlink,
                        &exe,
                    ) && !is_competing_wrapper_path(Path::new(&existing_rustdoc))
                    {
                        cmd.env("SHARDC_REAL_RUSTDOC", existing_rustdoc);
                    }
                    cmd.env("RUSTDOC", &wrapper_symlink);
                } else if parsed.is_builtin_subcommand
                    && let Some(ws_str) = wrapper_symlink.to_str()
                {
                    let user_rustdoc = extract_cargo_config_string(
                        cargo_args,
                        cargo_args.len(),
                        "build",
                        "rustdoc",
                    )
                    .or_else(|| {
                        std::env::var("CARGO_BUILD_RUSTDOC")
                            .ok()
                            .filter(|s| !s.is_empty())
                    });
                    if let Some(ur) = user_rustdoc
                        && !is_rustdoc_wrapper_path(Path::new(&ur), &wrapper_symlink, &exe)
                        && !is_competing_wrapper_path(Path::new(&ur))
                    {
                        cmd.env("SHARDC_REAL_RUSTDOC", ur);
                    }
                    override_injected_configs.push("--config".to_string());
                    override_injected_configs.push(format_cargo_config_string_override(
                        "build",
                        "rustdoc",
                        ws_str,
                    ));
                } else {
                    cmd.env("RUSTDOC", &wrapper_symlink);
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to install shardc-rustdoc wrapper symlink; leaving RUSTDOC unchanged"
                );
            }
        }
    }

    let final_cargo_args = splice_cargo_injected_configs(
        cargo_args,
        &parsed,
        &default_injected_configs,
        &override_injected_configs,
    );
    cmd.args(&final_cargo_args);

    if let Some(p) = cli_config_path {
        let resolved = lexical_normalize(&cwd.join(p));
        cmd.env("SHARDC_CONFIG", resolved);
    } else if let Some(env_p) = std::env::var_os("SHARDC_CONFIG").filter(|s| !s.is_empty()) {
        let p = Path::new(&env_p);
        if p.is_relative() {
            let resolved = lexical_normalize(&cwd.join(p));
            cmd.env("SHARDC_CONFIG", resolved);
        }
    }
    if let Some(resolved_trace) =
        resolve_trace_file_for_cargo(config.client.trace_file.as_deref(), cwd)
    {
        cmd.env("SHARDC_TRACE_FILE", resolved_trace);
    }
    if cli_no_cache {
        cmd.env("SHARDC_NO_CACHE", "1");
    }
    if let Some(ca) = config
        .client
        .tls_ca_cert
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        let resolved = lexical_normalize(&cwd.join(ca));
        cmd.env("SHARDC_CLIENT_TLS_CA_CERT", resolved);
    }
    if let Ok(sock_path) = config.resolved_daemon_socket() {
        cmd.env("SHARDC_DAEMON_SOCKET", &sock_path);
    }

    let rustc_bin = std::env::var("RUSTC")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rustc".to_string());
    let client_env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| k != "SHARDC_AUTH_TOKEN")
        .collect();
    let should_amplify_jobs =
        !cargo_args_specify_jobs(cargo_args) && std::env::var_os("CARGO_BUILD_JOBS").is_none();

    let is_non_project = is_non_project_cargo_invocation(cargo_args);
    let effective_no_cache = cli_no_cache || config.client.no_cache;
    let cc_wrapper_eligible = ((config.client.cache_c_compiles && !effective_no_cache)
        || config.client.remote_c_compiles)
        && !config.client.disable
        && !config.client.coordinator_url.trim().is_empty()
        && !is_non_project;

    let daemon = if !is_non_project && !config.client.coordinator_url.trim().is_empty() {
        DaemonClient::connect_or_spawn(config).await.ok()
    } else {
        None
    };

    let mut coordinator_offline = false;
    let mut latest_client_version: Option<String> = None;
    let mut cluster_cas_marker: Option<(String, u64)> = None;
    let mut amplified_cargo_jobs: Option<(u32, u32)> = None;
    let mut cluster_has_remote_clang_for_host = false;
    let mut host_triple = if let Some(ref dc) = daemon {
        let mut probe_env = client_env.clone();
        if let Some(plus_tc) = extract_cargo_plus_toolchain(cargo_args) {
            let tc_name = plus_tc.trim_start_matches('+');
            if !tc_name.is_empty() {
                probe_env.insert("RUSTUP_TOOLCHAIN".to_string(), tc_name.to_string());
            }
        }
        let (probe_res, status_res) = tokio::join!(
            dc.probe_driver(Path::new(&rustc_bin), cwd, &probe_env),
            dc.get_cluster_status_with_offline(
                &config.client.coordinator_url,
                None,
                CLUSTER_STATUS_TIMEOUT,
            ),
        );
        coordinator_offline = status_res.as_ref().ok().is_some_and(|r| r.offline);
        let status_res: anyhow::Result<Option<ClusterStatus>> = status_res.map(|r| r.status);
        if coordinator_offline
            && !is_non_project
            && !config.client.disable
            && !env_flag_enabled(DISABLE_OFFLINE_FALLBACK_ENV)
            && !env_flag_enabled(TEST_SKIP_STARTUP_OFFLINE_CHECK_ENV)
        {
            if used_auto_thin_target_dir {
                eprintln!("shardc: coordinator unreachable — building locally in ./target");
            } else if thin_target_enabled
                && let Some(ref target_root) = effective_thin_target_dir
            {
                let removed = crate::client::hydrate::remove_all_stubs_in_target_dir(
                    target_root,
                    &config.client_dag_dir(),
                )
                .await;
                if removed > 0 {
                    eprintln!(
                        "shardc: coordinator unreachable — removed {removed} unhydratable stub(s) and building locally"
                    );
                } else {
                    eprintln!("shardc: coordinator unreachable — building locally");
                }
            } else {
                eprintln!("shardc: coordinator unreachable — building locally");
            }
            return run_local_cargo_passthrough(&cargo_bin, cargo_args, cwd).await;
        }
        latest_client_version = status_res
            .as_ref()
            .ok()
            .and_then(|opt| opt.as_ref())
            .and_then(|status| status.latest_client_version.clone());
        cluster_cas_marker = status_res
            .as_ref()
            .ok()
            .and_then(|opt| opt.as_ref())
            .filter(|status| !status.cas_epoch.is_empty())
            .map(|status| (status.cas_epoch.clone(), status.cas_eviction_seq));
        let probed_tc = match probe_res {
            Ok((Some(tc), _)) => Some(tc),
            _ => None,
        };
        let host_triple = probed_tc.as_ref().map(|tc| tc.host_triple.clone());
        if let Some(ref tc) = probed_tc
            && let Ok(Some(status)) = status_res
            && let Some(effective_target) =
                resolve_effective_target(cargo_args, &client_env, Some(tc.host_triple.as_str()))
        {
            if std::io::IsTerminal::is_terminal(&std::io::stderr())
                && let Some(notice) = format_auto_install_notice(
                    &status,
                    &tc.release,
                    &tc.commit_hash,
                    &tc.host_triple,
                    &effective_target,
                    parsed.subcommand == Some("clippy")
                        && config.client.remote_clippy
                        && !is_fix_mode,
                )
            {
                eprintln!("{notice}");
            }
            cluster_has_remote_clang_for_host = effective_target == tc.host_triple
                && status.workers.iter().any(|w| {
                    w.clang.as_ref().is_some_and(|c| {
                        crate::coordinator::validate::clang_supports_target_lang(
                            c,
                            &tc.host_triple,
                            "c",
                        )
                    })
                })
                && status.workers.iter().any(|w| {
                    w.clang.as_ref().is_some_and(|c| {
                        crate::coordinator::validate::clang_supports_target_lang(
                            c,
                            &tc.host_triple,
                            "c++",
                        )
                    })
                });
            if should_amplify_jobs {
                let cluster_cores = effective_cluster_cores_for_build(&status, &effective_target);
                let local_cores = u32::try_from(
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1),
                )
                .unwrap_or(u32::MAX);

                let thin_client = thin_target_enabled && !config.client.thin_target_local_overflow;
                let max_jobs = effective_max_cargo_jobs(config.client.max_cargo_jobs, local_cores);
                if let Some(jobs) = compute_cargo_build_jobs(
                    cluster_cores,
                    local_cores,
                    max_jobs,
                    config.client.colocated_worker,
                    thin_client,
                ) {
                    cmd.env("CARGO_BUILD_JOBS", jobs.to_string());
                    amplified_cargo_jobs = Some((jobs, local_cores));
                }
            }
        }

        if !coordinator_offline
            && let Some(target_triple) = prewarm_target_for_cargo(
                thin_target_enabled,
                cargo_args,
                &client_env,
                host_triple.as_deref(),
            )
        {
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                dc.prewarm_sysroot(&config.client.coordinator_url, &target_triple),
            )
            .await;
        }
        host_triple
    } else {
        None
    }
    .filter(|s| !s.is_empty());

    struct BuildStartTemplate {
        coordinator_url: String,
        workspace_dir: PathBuf,
        repo: String,
        branch: String,
        commit_sha: String,
        command: String,
        source: i32,
        local_cores: u32,
        workspace_key: String,
        local_ac_enabled: bool,
        upload_telemetry: bool,
    }

    impl BuildStartTemplate {
        async fn start_build(&self, dc: &DaemonClient) -> (String, Instant) {
            let started_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let build_id = uuid::Uuid::new_v4().to_string();
            let _ = tokio::time::timeout(
                Duration::from_millis(200),
                dc.start_build(
                    build_id.clone(),
                    self.coordinator_url.clone(),
                    self.workspace_dir.clone(),
                    self.repo.clone(),
                    self.branch.clone(),
                    self.commit_sha.clone(),
                    self.command.clone(),
                    self.source,
                    started_at_unix_ms,
                    self.local_cores,
                    self.workspace_key.clone(),
                    self.local_ac_enabled,
                    self.upload_telemetry,
                ),
            )
            .await;
            (build_id, Instant::now())
        }
    }

    let build_start_template = if !is_non_project && !config.client.disable && daemon.is_some() {
        let workspace_dir = lexical_normalize(cwd);
        let workspace_key = resolve_workspace_key(cwd, cargo_args).await;
        let local_ac_enabled = config.client.local_ac_enabled && !effective_no_cache;
        let upload_telemetry = config.client.upload_build_telemetry;
        let (repo, branch, commit_sha) = if upload_telemetry {
            let fallback_repo = workspace_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            collect_git_metadata(cwd, &fallback_repo).await
        } else {
            (String::new(), String::new(), String::new())
        };
        let command = crate::telemetry::sanitize_cargo_command(cargo_args);
        let source = crate::telemetry::detect_build_source_from_env(|k| std::env::var(k).ok());
        let local_cores = u32::try_from(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        )
        .unwrap_or(u32::MAX);
        Some(BuildStartTemplate {
            coordinator_url: config.client.coordinator_url.clone(),
            workspace_dir,
            repo,
            branch,
            commit_sha,
            command,
            source,
            local_cores,
            workspace_key,
            local_ac_enabled,
            upload_telemetry,
        })
    } else {
        None
    };

    let spec_subcmd_eligible = config.client.speculative_build_scripts
        && config.client.cache_build_scripts
        && !effective_no_cache
        && !config.client.disable
        && is_speculative_eligible_cargo_subcommand(parsed.subcommand);

    let mut active_build_id: Option<String> = None;
    let mut build_started: Option<Instant> = None;
    let mut build_lease: Option<crate::client::daemon::BuildLeaseGuard> = None;
    if let (Some(dc), Some(tpl)) = (daemon.as_ref(), build_start_template.as_ref()) {
        let (build_id, started) = tpl.start_build(dc).await;
        build_lease = tokio::time::timeout(
            Duration::from_millis(200),
            dc.hold_build_lease(build_id.clone()),
        )
        .await
        .ok()
        .and_then(Result::ok);
        cmd.env("SHARDC_BUILD_ID", &build_id);
        active_build_id = Some(build_id);
        build_started = Some(started);
    }
    cmd.env(
        "SHARDC_SPECULATIVE_BUILD_SCRIPTS",
        if spec_subcmd_eligible && active_build_id.is_some() && build_lease.is_some() {
            "1"
        } else {
            "0"
        },
    );

    if cc_wrapper_eligible && host_triple.is_none() {
        host_triple = probe_host_triple_via_rustc(&rustc_bin, cwd).await;
    }

    let mut cc_injected = false;
    let mut cxx_injected = false;
    if cc_wrapper_eligible
        && let Some(ref triple) = host_triple
        && (!cfg!(windows)
            || (triple == "x86_64-pc-windows-msvc"
                && crate::client::cc_wrap::has_discoverable_msvc_cl(
                    &config.client_bin_dir(),
                    &exe,
                    std::env::var_os("PATH").as_deref(),
                )))
    {
        match ensure_cc_wrapper_symlinks(&config.client_bin_dir(), &exe) {
            Ok((cc_link, cxx_link)) => {
                let triple_underscores = triple.replace('-', "_");
                let env_lookup = |k: &str| {
                    if cfg!(windows) {
                        client_env
                            .iter()
                            .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
                            .map(|(_, v)| v.clone())
                    } else {
                        client_env.get(k).cloned()
                    }
                };
                if should_inject_cc_wrapper_for_family(false, triple, &env_lookup) {
                    cmd.env("HOST_CC", &cc_link);
                    cmd.env(format!("CC_{triple_underscores}"), &cc_link);
                    cc_injected = true;
                }
                if should_inject_cc_wrapper_for_family(true, triple, &env_lookup) {
                    cmd.env("HOST_CXX", &cxx_link);
                    cmd.env(format!("CXX_{triple_underscores}"), &cxx_link);
                    cxx_injected = true;
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to install cc-wrap compiler wrapper shims; leaving CC/CXX unchanged"
                );
            }
        }
    }
    let remote_cc_active = cc_injected
        && cxx_injected
        && config.client.remote_c_compiles
        && cluster_has_remote_clang_for_host;
    if let Some((jobs, local_cores)) = amplified_cargo_jobs
        && let Some(cmake_jobs) =
            default_cmake_build_parallel_level(jobs, local_cores, &client_env, remote_cc_active)
    {
        cmd.env("CMAKE_BUILD_PARALLEL_LEVEL", cmake_jobs.to_string());
    }

    if thin_target_enabled
        && !is_non_project
        && !config.client.disable
        && !coordinator_offline
        && !env_flag_enabled(DISABLE_STUB_SWEEP_ENV)
        && let (Some(dc), Some(target_root)) =
            (daemon.as_ref(), effective_thin_target_dir.as_ref())
    {
        let sweep_needed = if let Some((ref cas_epoch, cas_eviction_seq)) = cluster_cas_marker {
            tokio::time::timeout(
                BUILD_MISSING_STUBS_QUERY_TIMEOUT,
                dc.is_target_stub_sweep_needed(
                    &config.client.coordinator_url,
                    target_root,
                    cas_epoch,
                    cas_eviction_seq,
                ),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(true)
        } else {
            true
        };

        if sweep_needed {
            match tokio::time::timeout(
                PREFLIGHT_STUB_SWEEP_TIMEOUT,
                crate::client::hydrate::sweep_stale_target_stubs(dc, config, target_root),
            )
            .await
            {
                Ok(report) => {
                    if report.rpc_succeeded
                        && let Some((ref cas_epoch, cas_eviction_seq)) = cluster_cas_marker
                    {
                        let _ = tokio::time::timeout(
                            BUILD_MISSING_STUBS_QUERY_TIMEOUT,
                            dc.mark_target_stubs_swept(
                                &config.client.coordinator_url,
                                target_root,
                                cas_epoch,
                                cas_eviction_seq,
                            ),
                        )
                        .await;
                    }
                    if !report.deleted_paths.is_empty() {
                        tracing::info!(
                            scanned = report.scanned_stubs,
                            missing_digests = report.missing_digests,
                            deleted = report.deleted_paths.len(),
                            "removed evicted CAS stubs before cargo build"
                        );
                        if std::io::stderr().is_terminal() {
                            eprintln!(
                                "shardc: removed {} evicted CAS stub(s) before build",
                                report.deleted_paths.len()
                            );
                        }
                    }
                }
                Err(_elapsed) => {
                    tracing::debug!(
                        "pre-flight stale stub sweep timed out; proceeding without deleting stubs"
                    );
                }
            }
        }
    }

    let mut last_status = cmd
        .status()
        .await
        .context("failed to execute cargo")?;
    let mut exit_code = exit_code_from_status(last_status);
    let mut retried_missing_stubs = false;
    if exit_code != 0
        && thin_target_enabled
        && !is_non_project
        && !config.client.disable
        && !env_flag_enabled(DISABLE_STUB_RETRY_ENV)
        && let (Some(dc), Some(build_id), Some(started)) =
            (daemon.as_ref(), active_build_id.take(), build_started.take())
    {
        let missing_count = tokio::time::timeout(
            BUILD_MISSING_STUBS_QUERY_TIMEOUT,
            dc.take_build_missing_stubs(&build_id),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
        if missing_count > 0 {
            retried_missing_stubs = true;
            let wall_ms = u64::try_from(started.elapsed().as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            let _ = tokio::time::timeout(
                FINISH_BUILD_RPC_TIMEOUT,
                dc.finish_build(build_id, exit_code, wall_ms),
            )
            .await;
            drop(build_lease.take());

            if let Some(target_root) = effective_thin_target_dir.as_ref() {
                let _ = tokio::time::timeout(
                    PREFLIGHT_STUB_SWEEP_TIMEOUT,
                    crate::client::hydrate::sweep_stale_target_stubs(dc, config, target_root),
                )
                .await;
                let _ = tokio::time::timeout(
                    BUILD_MISSING_STUBS_QUERY_TIMEOUT,
                    dc.mark_target_stubs_swept(&config.client.coordinator_url, target_root, "", 0),
                )
                .await;
            }

            eprintln!(
                "shardc: evicted CAS stub(s) detected; cleaned stale stubs and retrying build once..."
            );

            if let Some(tpl) = build_start_template.as_ref() {
                let (retry_build_id, retry_started) = tpl.start_build(dc).await;
                build_lease = tokio::time::timeout(
                    Duration::from_millis(200),
                    dc.hold_build_lease(retry_build_id.clone()),
                )
                .await
                .ok()
                .and_then(Result::ok);
                cmd.env("SHARDC_BUILD_ID", &retry_build_id);
                cmd.env(
                    "SHARDC_SPECULATIVE_BUILD_SCRIPTS",
                    if spec_subcmd_eligible && build_lease.is_some() {
                        "1"
                    } else {
                        "0"
                    },
                );
                active_build_id = Some(retry_build_id);
                build_started = Some(retry_started);
            }
            if hydration_run_id.is_some() {
                let retry_run_id = uuid::Uuid::new_v4().to_string();
                cmd.env(HYDRATION_RUN_ID_ENV, &retry_run_id);
                hydration_run_id = Some(retry_run_id);
            }

            let retry_status = cmd
                .status()
                .await
                .context("failed to execute cargo on stale-stub retry")?;
            last_status = retry_status;
            exit_code = exit_code_from_status(retry_status);
        } else {
            active_build_id = Some(build_id);
            build_started = Some(started);
        }
    }
    if exit_code != 0
        && !retried_missing_stubs
        && thin_target_enabled
        && !is_non_project
        && !config.client.disable
        && !env_flag_enabled(DISABLE_OFFLINE_FALLBACK_ENV)
        && let (Some(dc), Some(build_id)) = (daemon.as_ref(), active_build_id.as_deref())
    {
        if let Ok(Ok(offline_count)) = tokio::time::timeout(
            BUILD_MISSING_STUBS_QUERY_TIMEOUT,
            dc.take_build_offline_stubs(build_id),
        )
        .await
            && offline_count > 0
        {
            if let (Some(build_id), Some(started)) =
                (active_build_id.take(), build_started.take())
            {
                let wall_ms = u64::try_from(started.elapsed().as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1);
                let _ = tokio::time::timeout(
                    Duration::from_millis(2500),
                    dc.finish_build(build_id, exit_code, wall_ms),
                )
                .await;
            }
            if used_auto_thin_target_dir {
                eprintln!(
                    "shardc: coordinator unreachable during build; retrying locally in ./target..."
                );
            } else {
                if let Some(ref target_root) = effective_thin_target_dir {
                    let _ = crate::client::hydrate::remove_all_stubs_in_target_dir(
                        target_root,
                        &config.client_dag_dir(),
                    )
                    .await;
                }
                eprintln!(
                    "shardc: coordinator unreachable during build; cleaned unhydratable stubs and retrying locally..."
                );
            }
            exit_code = run_local_cargo_passthrough(&cargo_bin, cargo_args, cwd).await?;
        }
    }
    let mut dtlto_summary: Option<crate::client::trace::DtltoTelemetry> = None;
    let mut speculative_mismatch_retry_needed = false;
    let mut fast_rmeta_mismatch_retry_needed = false;
    let mut fast_rmeta_hits = 0u32;
    let mut fast_rmeta_mismatches = 0u32;
    if let (Some(dc), Some(build_id), Some(started)) =
        (daemon.as_ref(), active_build_id, build_started)
    {
        let wall_ms = u64::try_from(started.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let finish_outcome = tokio::time::timeout(
            FINISH_BUILD_RPC_TIMEOUT,
            dc.finish_build(build_id, exit_code, wall_ms),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
        dtlto_summary = finish_outcome.dtlto_summary;
        speculative_mismatch_retry_needed = finish_outcome.speculative_mismatch_retry_needed;
        fast_rmeta_mismatch_retry_needed = finish_outcome.fast_rmeta_mismatch_retry_needed;
        fast_rmeta_hits = finish_outcome.fast_rmeta_hits;
        fast_rmeta_mismatches = finish_outcome.fast_rmeta_mismatches;
    }
    drop(build_lease);

    if exit_code != 0
        && (speculative_mismatch_retry_needed || fast_rmeta_mismatch_retry_needed)
        && !crate::platform::exit_status_signal_killed(&last_status)
        && let (Some(dc), Some(tpl)) = (daemon.as_ref(), build_start_template.as_ref())
    {
        let retry_msg = match (
            speculative_mismatch_retry_needed,
            fast_rmeta_mismatch_retry_needed,
        ) {
            (true, true) => {
                "shardc: build.rs speculation and fast-rmeta mismatches detected; retrying cargo cleanly once..."
            }
            (true, false) => {
                "shardc: build.rs speculation mismatch detected; retrying cargo cleanly once..."
            }
            (false, true) => {
                "shardc: fast-rmeta mismatch detected; retrying cargo cleanly once..."
            }
            (false, false) => unreachable!(),
        };
        eprintln!("{retry_msg}");
        let (retry_build_id, retry_started) = tpl.start_build(dc).await;
        let retry_lease = tokio::time::timeout(
            Duration::from_millis(200),
            dc.hold_build_lease(retry_build_id.clone()),
        )
        .await
        .ok()
        .and_then(Result::ok);
        cmd.env("SHARDC_BUILD_ID", &retry_build_id);
        if speculative_mismatch_retry_needed {
            cmd.env("SHARDC_SPECULATIVE_BUILD_SCRIPTS", "0");
        }
        if fast_rmeta_mismatch_retry_needed {
            cmd.env("SHARDC_FAST_RMETA", "0");
        }
        if hydration_run_id.is_some() {
            let retry_run_id = uuid::Uuid::new_v4().to_string();
            cmd.env(HYDRATION_RUN_ID_ENV, &retry_run_id);
            hydration_run_id = Some(retry_run_id);
        }

        let retry_status = cmd
            .status()
            .await
            .context("failed to execute cargo on mismatch retry")?;
        exit_code = exit_code_from_status(retry_status);
        let retry_wall_ms = u64::try_from(retry_started.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let retry_finish_outcome = tokio::time::timeout(
            FINISH_BUILD_RPC_TIMEOUT,
            dc.finish_build(retry_build_id, exit_code, retry_wall_ms),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
        dtlto_summary = retry_finish_outcome.dtlto_summary;
        fast_rmeta_hits = fast_rmeta_hits.saturating_add(retry_finish_outcome.fast_rmeta_hits);
        fast_rmeta_mismatches =
            fast_rmeta_mismatches.saturating_add(retry_finish_outcome.fast_rmeta_mismatches);
        drop(retry_lease);
    }

    let force_summary = std::env::var("SHARDC_SUMMARY")
        .ok()
        .and_then(|v| crate::config::parse_env_bool("SHARDC_SUMMARY", v.trim()).ok())
        .unwrap_or(false);
    if (std::io::stderr().is_terminal() || force_summary)
        && let Some(ref summary) = dtlto_summary
        && let Some(line) = format_dtlto_summary_line(summary)
    {
        eprintln!("{line}");
    }
    if (std::io::stderr().is_terminal() || force_summary)
        && (fast_rmeta_hits > 0 || fast_rmeta_mismatches > 0)
    {
        eprintln!(
            "shardc: fast-rmeta: {fast_rmeta_hits} crates accelerated ({fast_rmeta_mismatches} mismatches)"
        );
    }
    if thin_target_enabled
        && (std::io::stderr().is_terminal() || force_summary)
        && let (Some(target_root), Some(run_id)) = (
            effective_thin_target_dir.as_ref(),
            hydration_run_id.as_deref(),
        )
    {
        let report = load_hydration_why_report(target_root, Some(run_id));
        if let Some(line) = format_cargo_hydration_summary_line(&report, force_summary) {
            eprintln!("{line}");
        }
    }

    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(line) = crate::client::update_nudge::maybe_format_update_nudge(
        &config.resolved_data_dir(),
        env!("CARGO_PKG_VERSION"),
        latest_client_version.as_deref(),
        now_unix_secs,
        std::io::stderr().is_terminal(),
        std::env::var("CI").ok().as_deref(),
        std::env::var("SHARDC_NO_UPDATE_CHECK").ok().as_deref(),
    ) {
        eprintln!("{line}");
    }

    Ok(exit_code)
}

/// Formats the optional `shardc cargo` Distributed ThinLTO summary line for stderr.
pub(crate) fn format_dtlto_summary_line(
    summary: &crate::client::trace::DtltoTelemetry,
) -> Option<String> {
    if summary.jobs > 0 {
        let pct = ((summary.hits as u128 * 100) / summary.jobs as u128).min(100) as u64;
        let remote = summary.misses.saturating_sub(summary.local_fallback_jobs);
        let local_suffix = if summary.local_fallback_jobs > 0 {
            format!(", {} local fallback", summary.local_fallback_jobs)
        } else {
            String::new()
        };
        let wall_suffix = if summary.wall_ms > 0 {
            format!(", {}ms", summary.wall_ms)
        } else {
            String::new()
        };
        let reason_suffix = if !summary.fallback_reason.is_empty() {
            format!(" [fallback: {}]", summary.fallback_reason)
        } else {
            String::new()
        };
        Some(format!(
            "shardc: ThinLTO distributed {} modules ({} cache hits [{}%], {} remote{}{}){}",
            summary.jobs, summary.hits, pct, remote, local_suffix, wall_suffix, reason_suffix
        ))
    } else if !summary.fallback_reason.is_empty() {
        Some(format!("shardc: ThinLTO fallback ({})", summary.fallback_reason))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cargo_args_specify_jobs_stops_at_double_dash() {
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "-j", "4"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "-j4"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "--jobs=8"])));
        assert!(cargo_args_specify_jobs(&vec_args(&["build", "--jobs", "8"])));
        assert!(!cargo_args_specify_jobs(&vec_args(&[
            "test", "--", "-j", "1"
        ])));
        assert!(!cargo_args_specify_jobs(&vec_args(&[
            "build", "--release"
        ])));
    }

    #[test]
    fn compute_cargo_build_jobs_pooling_and_colocated_formulas() {
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, false, false), None);
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, true, false), None);
        assert_eq!(compute_cargo_build_jobs(16, 16, 64, false, false), Some(32));
        assert_eq!(compute_cargo_build_jobs(16, 16, 64, true, false), None);
        assert_eq!(compute_cargo_build_jobs(32, 16, 64, true, false), Some(32));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, false, false), Some(40));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, true, false), Some(40));
    }

    #[test]
    fn compute_cargo_build_jobs_thin_client_caps_at_cluster_cores() {
        assert_eq!(compute_cargo_build_jobs(8, 16, 64, false, true), Some(8));
        assert_eq!(compute_cargo_build_jobs(8, 16, 64, true, true), Some(8));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, false, true), Some(40));
        assert_eq!(compute_cargo_build_jobs(64, 16, 40, true, true), Some(40));
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, false, true), None);
        assert_eq!(compute_cargo_build_jobs(0, 16, 64, true, true), None);
    }

    #[test]
    fn effective_max_cargo_jobs_scales_with_local_cores_and_honors_explicit_override() {
        assert_eq!(effective_max_cargo_jobs(None, 1), 16);
        assert_eq!(effective_max_cargo_jobs(None, 2), 16);
        assert_eq!(effective_max_cargo_jobs(None, 4), 32);
        assert_eq!(effective_max_cargo_jobs(None, 8), 64);
        assert_eq!(effective_max_cargo_jobs(None, 16), 128);
        assert_eq!(effective_max_cargo_jobs(None, 64), 128);
        assert_eq!(effective_max_cargo_jobs(Some(512), 4), 512);
        assert_eq!(effective_max_cargo_jobs(Some(0), 8), 1);
    }

    #[test]
    fn default_cmake_build_parallel_level_bounds_amplified_jobs_and_respects_user_env() {
        let empty = HashMap::new();
        assert_eq!(
            default_cmake_build_parallel_level(64, 8, &empty, false),
            Some(8)
        );
        assert_eq!(
            default_cmake_build_parallel_level(8, 8, &empty, false),
            None
        );
        assert_eq!(
            default_cmake_build_parallel_level(4, 8, &empty, false),
            None
        );
        assert_eq!(
            default_cmake_build_parallel_level(64, 8, &empty, true),
            Some(64)
        );
        assert_eq!(
            default_cmake_build_parallel_level(8, 8, &empty, true),
            None
        );
        assert_eq!(
            default_cmake_build_parallel_level(4, 8, &empty, true),
            None
        );

        let mut with_cmake = HashMap::new();
        with_cmake.insert("CMAKE_BUILD_PARALLEL_LEVEL".to_string(), "2".to_string());
        assert_eq!(
            default_cmake_build_parallel_level(64, 8, &with_cmake, false),
            None
        );
        assert_eq!(
            default_cmake_build_parallel_level(64, 8, &with_cmake, true),
            None
        );
    }

    #[test]
    fn matching_cluster_cores_filters_by_host_triple() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let tc = |host: &str| ToolchainInfo {
            rustc_release: "1.85.0".to_string(),
            commit_hash: "abc".to_string(),
            commit_date: "2025-02-17".to_string(),
            host_triple: host.to_string(),
            llvm_version: "19.1".to_string(),
            target_triples: vec![host.to_string()],
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };
        let worker = |id: &str, max_jobs: u32, hosts: &[&str]| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: max_jobs,
            max_concurrent_jobs: max_jobs,
            active_jobs: 0,
            toolchains: hosts.iter().map(|h| tc(h)).collect(),
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            sandbox_mode: String::new(),
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
        };

        let status = ClusterStatus {
            workers: vec![
                worker("w1", 8, &["x86_64-unknown-linux-gnu"]),
                worker("w2", 16, &["aarch64-unknown-linux-gnu"]),
                worker(
                    "w3",
                    12,
                    &["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"],
                ),
            ],
            cluster_cores: 36,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
            advertised_burst_cores: 0,
            supports_auto_install: false,
            isolation_mode: String::new(),
            cas_max_bytes: None,
            latest_client_version: None,
            max_inline_input_file_bytes: 0,
            max_inline_input_total_bytes: 0,
            cas_eviction_seq: 0,
            cas_epoch: String::new(),
            supports_client_dtlto: false,
        };

        assert_eq!(
            matching_cluster_cores(&status, "x86_64-unknown-linux-gnu"),
            20
        );
        assert_eq!(
            matching_cluster_cores(&status, "aarch64-unknown-linux-gnu"),
            28
        );
        assert_eq!(
            matching_cluster_cores(&status, "x86_64-apple-darwin"),
            0
        );
    }

    fn cluster_status_with_worker(
        worker_cores_and_target: Option<(u32, &str)>,
        advertised_burst_cores: u32,
    ) -> ClusterStatus {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let (workers, cluster_cores) = match worker_cores_and_target {
            Some((cores, target)) => (
                vec![WorkerSummary {
                    worker_id: "w-base".to_string(),
                    cpu_cores: cores,
                    max_concurrent_jobs: cores,
                    toolchains: vec![ToolchainInfo {
                        host_triple: target.to_string(),
                        target_triples: vec![target.to_string()],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                cores,
            ),
            None => (Vec::new(), 0),
        };
        ClusterStatus {
            workers,
            cluster_cores,
            advertised_burst_cores,
            ..Default::default()
        }
    }

    #[test]
    fn effective_cluster_cores_amplifies_when_matching_base_worker_online() {
        let target = "x86_64-unknown-linux-gnu";
        let status_32 = cluster_status_with_worker(Some((4, target)), 32);
        assert_eq!(effective_cluster_cores_for_build(&status_32, target), 32);

        let status_128 = cluster_status_with_worker(Some((4, target)), 128);
        let amplified = effective_cluster_cores_for_build(&status_128, target);
        assert_eq!(amplified, 128);
        assert_eq!(
            compute_cargo_build_jobs(amplified, 8, 64, false, true),
            Some(64)
        );
        assert_eq!(
            compute_cargo_build_jobs(amplified, 8, 128, false, true),
            Some(128)
        );
    }

    #[test]
    fn effective_cluster_cores_does_not_amplify_when_no_matching_worker() {
        let status_empty = cluster_status_with_worker(None, 128);
        assert_eq!(
            effective_cluster_cores_for_build(&status_empty, "x86_64-unknown-linux-gnu"),
            0
        );

        let status_mismatch = cluster_status_with_worker(Some((4, "aarch64-unknown-linux-gnu")), 128);
        assert_eq!(
            effective_cluster_cores_for_build(&status_mismatch, "x86_64-unknown-linux-gnu"),
            0
        );
    }

    #[test]
    fn effective_cluster_cores_preserves_live_cores_when_higher_or_burst_disabled() {
        let target = "x86_64-unknown-linux-gnu";
        let status_higher_live = cluster_status_with_worker(Some((96, target)), 48);
        assert_eq!(
            effective_cluster_cores_for_build(&status_higher_live, target),
            96
        );

        let status_disabled = cluster_status_with_worker(Some((4, target)), 0);
        assert_eq!(
            effective_cluster_cores_for_build(&status_disabled, target),
            4
        );
    }

    #[test]
    fn cargo_cmd_extracts_target_and_counts_cross_target_workers() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        assert_eq!(
            extract_cargo_target(&vec_args(&["build", "--target", "aarch64-apple-darwin"])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&["check", "--target=aarch64-apple-darwin"])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "build",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--target=aarch64-apple-darwin",
            ])),
            Some("aarch64-apple-darwin".to_string())
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "run",
                "--",
                "--target",
                "aarch64-apple-darwin",
            ])),
            None
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&[
                "run",
                "--target",
                "--",
                "--target",
                "aarch64-apple-darwin",
            ])),
            None
        );
        assert_eq!(
            extract_cargo_target(&vec_args(&["build", "--target"])),
            None
        );

        let linux_cross_worker = WorkerSummary {
            worker_id: "w-linux-cross".to_string(),
            cpu_cores: 16,
            max_concurrent_jobs: 16,
            active_jobs: 0,
            toolchains: vec![ToolchainInfo {
                rustc_release: "1.90.0".to_string(),
                commit_hash: "abc".to_string(),
                commit_date: "2025-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-apple-darwin".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: false,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            }],
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            sandbox_mode: String::new(),
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
        };
        let linux_only_worker = WorkerSummary {
            worker_id: "w-linux-only".to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains: vec![ToolchainInfo {
                rustc_release: "1.90.0".to_string(),
                commit_hash: "abc".to_string(),
                commit_date: "2025-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1".to_string(),
                target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: false,
                bitcode_sharding_supported: false,
                llvm_targets: Vec::new(),
                parallel_frontend_supported: false,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            }],
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles: false,
            supports_native_linking: false,
            supports_manifest_dir_mount: false,
            supports_out_dir_mount: false,
            supports_workspace_layout: false,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            sandbox_mode: String::new(),
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
        };
        let status = ClusterStatus {
            workers: vec![linux_cross_worker, linux_only_worker],
            cluster_cores: 24,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: false,
            advertised_burst_cores: 0,
            supports_auto_install: false,
            isolation_mode: String::new(),
            cas_max_bytes: None,
            latest_client_version: None,
            max_inline_input_file_bytes: 0,
            max_inline_input_total_bytes: 0,
            cas_eviction_seq: 0,
            cas_epoch: String::new(),
            supports_client_dtlto: false,
        };

        assert_eq!(
            matching_cluster_cores(&status, "aarch64-apple-darwin"),
            16
        );
        assert_eq!(
            matching_cluster_cores(&status, "x86_64-unknown-linux-gnu"),
            24
        );
    }

    #[test]
    fn cargo_thin_target_arg_parsers_and_non_project_detection() {
        assert!(cargo_args_specify_target_dir(&vec_args(&[
            "build",
            "--target-dir",
            "foo"
        ])));
        assert!(cargo_args_specify_target_dir(&vec_args(&[
            "build",
            "--target-dir=foo"
        ])));
        assert!(!cargo_args_specify_target_dir(&vec_args(&[
            "run",
            "--",
            "--target-dir",
            "foo"
        ])));
        assert!(!cargo_args_specify_target_dir(&vec_args(&[
            "build",
            "--release"
        ])));

        assert_eq!(
            extract_cargo_target_dir(&vec_args(&["build", "--target-dir", "out/t"])),
            Some(PathBuf::from("out/t"))
        );
        assert_eq!(
            extract_cargo_target_dir(&vec_args(&[
                "build",
                "--target-dir=out/a",
                "--target-dir",
                "out/b"
            ])),
            Some(PathBuf::from("out/b"))
        );
        assert_eq!(
            extract_cargo_target_dir(&vec_args(&["test", "--", "--target-dir", "out/t"])),
            None
        );

        assert_eq!(
            extract_cargo_manifest_path(&vec_args(&["build", "--manifest-path", "a/Cargo.toml"])),
            Some(PathBuf::from("a/Cargo.toml"))
        );
        assert_eq!(
            extract_cargo_manifest_path(&vec_args(&[
                "build",
                "--manifest-path=a/Cargo.toml",
                "--manifest-path",
                "b/Cargo.toml"
            ])),
            Some(PathBuf::from("b/Cargo.toml"))
        );
        assert_eq!(
            extract_cargo_manifest_path(&vec_args(&[
                "run",
                "--",
                "--manifest-path",
                "a/Cargo.toml"
            ])),
            None
        );

        assert_eq!(
            extract_cargo_plus_toolchain(&vec_args(&["+nightly", "test"])),
            Some("+nightly".to_string())
        );
        assert_eq!(extract_cargo_plus_toolchain(&vec_args(&["+"])), None);
        assert_eq!(
            extract_cargo_plus_toolchain(&vec_args(&["build", "+nightly"])),
            None
        );

        assert!(is_non_project_cargo_invocation(&vec_args(&[])));
        assert!(is_non_project_cargo_invocation(&vec_args(&["--version"])));
        assert!(is_non_project_cargo_invocation(&vec_args(&[
            "+nightly",
            "--version"
        ])));
        assert!(is_non_project_cargo_invocation(&vec_args(&["+nightly"])));
        assert!(is_non_project_cargo_invocation(&vec_args(&["new", "foo"])));
        assert!(is_non_project_cargo_invocation(&vec_args(&["help"])));
        assert!(is_non_project_cargo_invocation(&vec_args(&[
            "build", "--help"
        ])));
        assert!(!is_non_project_cargo_invocation(&vec_args(&["build"])));
        assert!(!is_non_project_cargo_invocation(&vec_args(&[
            "+nightly", "test"
        ])));
        assert!(!is_non_project_cargo_invocation(&vec_args(&[
            "test", "--", "--help"
        ])));
    }

    #[tokio::test]
    async fn resolve_cargo_thin_target_dir_respects_workspace_root_and_non_project() {
        let ws = tempfile::tempdir().unwrap();
        let sub_dir = ws.path().join("crates/sub");
        std::fs::create_dir_all(sub_dir.join("src")).unwrap();
        std::fs::write(
            ws.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/sub\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::write(
            sub_dir.join("Cargo.toml"),
            "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(sub_dir.join("src/lib.rs"), "pub fn f() -> u32 { 1 }\n").unwrap();

        let expected = if let Some(existing) =
            std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty())
        {
            let p = PathBuf::from(existing);
            if p.components().next_back() == Some(Component::Normal(OsStr::new("shardc"))) {
                p
            } else {
                p.join("shardc")
            }
        } else {
            ws.path().canonicalize().unwrap().join("target/shardc")
        };

        let resolved_from_sub = resolve_cargo_thin_target_dir(&sub_dir, None, None).await;
        assert_eq!(resolved_from_sub.as_deref(), Some(expected.as_path()));

        let unrelated = tempfile::tempdir().unwrap();
        let manifest = sub_dir.join("Cargo.toml");
        let resolved_via_manifest =
            resolve_cargo_thin_target_dir(unrelated.path(), Some(&manifest), None).await;
        assert_eq!(resolved_via_manifest.as_deref(), Some(expected.as_path()));

        let resolved_non_project = resolve_cargo_thin_target_dir(unrelated.path(), None, None).await;
        assert_eq!(resolved_non_project, None);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_rustdoc_wrapper_symlink_is_atomic_and_detects_recursion() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("client/bin");
        let exe_v1 = tmp.path().join("shardc-v1");
        let exe_v2 = tmp.path().join("shardc-v2");
        std::fs::write(&exe_v1, b"v1").unwrap();
        std::fs::write(&exe_v2, b"v2").unwrap();

        let symlink_path = ensure_rustdoc_wrapper_symlink(&bin_dir, &exe_v1).unwrap();
        assert_eq!(symlink_path, bin_dir.join("shardc-rustdoc"));
        assert_eq!(std::fs::read_link(&symlink_path).unwrap(), exe_v1);

        // Updates cleanly when self_exe changes.
        let symlink_path_v2 = ensure_rustdoc_wrapper_symlink(&bin_dir, &exe_v2).unwrap();
        assert_eq!(symlink_path_v2, symlink_path);
        assert_eq!(std::fs::read_link(&symlink_path).unwrap(), exe_v2);

        // No leftover temporary files.
        let entries: Vec<_> = std::fs::read_dir(&bin_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["shardc-rustdoc".to_string()]);

        let other_rustdoc = Path::new("/usr/bin/rustdoc");
        assert!(is_rustdoc_wrapper_path(&symlink_path, &symlink_path, &exe_v2));
        assert!(is_rustdoc_wrapper_path(&exe_v2, &symlink_path, &exe_v2));
        assert!(!is_rustdoc_wrapper_path(other_rustdoc, &symlink_path, &exe_v2));
    }

    #[test]
    fn should_inject_zero_ar_date_respects_toggle_and_existing_env() {
        assert!(should_inject_zero_ar_date(true, None));
        assert!(!should_inject_zero_ar_date(true, Some(OsStr::new("0"))));
        assert!(!should_inject_zero_ar_date(true, Some(OsStr::new(""))));
        assert!(!should_inject_zero_ar_date(false, None));
    }

    #[test]
    fn should_inject_source_date_epoch_respects_toggle_and_existing_env() {
        assert!(should_inject_source_date_epoch(true, None));
        assert!(!should_inject_source_date_epoch(
            true,
            Some(OsStr::new("1700000000"))
        ));
        assert!(!should_inject_source_date_epoch(true, Some(OsStr::new(""))));
        assert!(!should_inject_source_date_epoch(false, None));
    }

    #[test]
    fn resolve_trace_file_for_cargo_normalizes_relative_and_preserves_absolute() {
        let cwd = Path::new("/workspace/crates/app");
        assert_eq!(resolve_trace_file_for_cargo(None, cwd), None);
        assert_eq!(resolve_trace_file_for_cargo(Some(Path::new("")), cwd), None);
        assert_eq!(
            resolve_trace_file_for_cargo(Some(Path::new("traces/run.jsonl")), cwd),
            Some(PathBuf::from("/workspace/crates/app/traces/run.jsonl"))
        );
        assert_eq!(
            resolve_trace_file_for_cargo(Some(Path::new("../../out/../traces/run.jsonl")), cwd),
            Some(PathBuf::from("/workspace/traces/run.jsonl"))
        );
        assert_eq!(
            resolve_trace_file_for_cargo(Some(Path::new("/tmp/abs-trace.jsonl")), cwd),
            Some(PathBuf::from("/tmp/abs-trace.jsonl"))
        );
    }

    #[test]
    fn prewarm_target_for_cargo_gates_native_linux_gnu_thin_target() {
        let empty_env = HashMap::new();
        let host = "x86_64-unknown-linux-gnu";
        let expected_native = if cfg!(target_os = "linux") {
            Some(host.to_string())
        } else {
            None
        };
        assert_eq!(
            prewarm_target_for_cargo(true, &vec_args(&["check"]), &empty_env, Some(host)),
            expected_native
        );
        assert_eq!(
            prewarm_target_for_cargo(
                true,
                &vec_args(&["build", "--target", host]),
                &empty_env,
                Some(host)
            ),
            expected_native
        );
        assert_eq!(
            prewarm_target_for_cargo(false, &vec_args(&["build"]), &empty_env, Some(host)),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo(true, &vec_args(&["--version"]), &empty_env, Some(host)),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo(
                true,
                &vec_args(&["build", "--target", "aarch64-unknown-linux-gnu"]),
                &empty_env,
                Some(host)
            ),
            None
        );
        let mut cross_env = HashMap::new();
        cross_env.insert(
            "CARGO_BUILD_TARGET".to_string(),
            "x86_64-unknown-linux-musl".to_string(),
        );
        assert_eq!(
            prewarm_target_for_cargo(true, &vec_args(&["build"]), &cross_env, Some(host)),
            None
        );
        let expected_darwin = if cfg!(target_os = "macos") {
            Some("aarch64-apple-darwin".to_string())
        } else {
            None
        };
        assert_eq!(
            prewarm_target_for_cargo(
                true,
                &vec_args(&["build"]),
                &empty_env,
                Some("aarch64-apple-darwin")
            ),
            expected_darwin
        );
    }

    #[test]
    fn prewarm_target_for_cargo_on_host_supports_apple_silicon_macos() {
        let empty_env = HashMap::new();
        let arm_mac = "aarch64-apple-darwin";
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                true,
                &vec_args(&["build", "--release"]),
                &empty_env,
                Some(arm_mac),
            ),
            Some(arm_mac.to_string())
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                true,
                &vec_args(&["check"]),
                &empty_env,
                Some(arm_mac),
            ),
            Some(arm_mac.to_string())
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                true,
                &vec_args(&["--version"]),
                &empty_env,
                Some(arm_mac),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                false,
                &vec_args(&["build", "--release"]),
                &empty_env,
                Some(arm_mac),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                true,
                &vec_args(&["build", "--target", "x86_64-unknown-linux-gnu"]),
                &empty_env,
                Some(arm_mac),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "macos",
                true,
                &vec_args(&["build"]),
                &empty_env,
                Some("x86_64-apple-darwin"),
            ),
            None
        );
    }

    #[test]
    fn prewarm_target_for_cargo_on_host_supports_windows_msvc() {
        let empty_env = HashMap::new();
        let win_msvc = "x86_64-pc-windows-msvc";
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                true,
                &vec_args(&["build", "--release"]),
                &empty_env,
                Some(win_msvc),
            ),
            Some(win_msvc.to_string())
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                true,
                &vec_args(&["check"]),
                &empty_env,
                Some(win_msvc),
            ),
            Some(win_msvc.to_string())
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                true,
                &vec_args(&["--version"]),
                &empty_env,
                Some(win_msvc),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                false,
                &vec_args(&["build", "--release"]),
                &empty_env,
                Some(win_msvc),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                true,
                &vec_args(&["build", "--target", "x86_64-unknown-linux-gnu"]),
                &empty_env,
                Some(win_msvc),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "windows",
                true,
                &vec_args(&["build"]),
                &empty_env,
                Some("aarch64-pc-windows-msvc"),
            ),
            None
        );
        assert_eq!(
            prewarm_target_for_cargo_on_host(
                "linux",
                true,
                &vec_args(&["build"]),
                &empty_env,
                Some(win_msvc),
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_cc_wrapper_symlinks_and_env_gating_respects_all_user_cc_spellings() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("client/bin");
        let exe_v1 = tmp.path().join("shardc-v1");
        let exe_v2 = tmp.path().join("shardc-v2");
        std::fs::write(&exe_v1, b"v1").unwrap();
        std::fs::write(&exe_v2, b"v2").unwrap();

        let canon_v1 = std::fs::canonicalize(&exe_v1).unwrap();
        let canon_v2 = std::fs::canonicalize(&exe_v2).unwrap();

        let (cc_link, cxx_link) = ensure_cc_wrapper_symlinks(&bin_dir, &exe_v1).unwrap();
        let cc_wrap_dir = bin_dir.join(CC_WRAP_SUBDIR);
        let canon_cc_wrap = std::fs::canonicalize(&cc_wrap_dir).unwrap();
        assert_eq!(cc_link, canon_cc_wrap.join("cc"));
        assert_eq!(cxx_link, canon_cc_wrap.join("c++"));
        assert_eq!(
            cc_link.file_name().and_then(|n| n.to_str()),
            Some("cc")
        );
        assert_eq!(
            cxx_link.file_name().and_then(|n| n.to_str()),
            Some("c++")
        );
        assert_eq!(std::fs::read_link(&cc_link).unwrap(), canon_v1);
        assert_eq!(std::fs::read_link(&cxx_link).unwrap(), canon_v1);

        // Updates cleanly when self_exe changes, with no leftover temp files.
        let (cc_link_v2, cxx_link_v2) = ensure_cc_wrapper_symlinks(&bin_dir, &exe_v2).unwrap();
        assert_eq!(cc_link_v2, cc_link);
        assert_eq!(cxx_link_v2, cxx_link);
        assert_eq!(std::fs::read_link(&cc_link).unwrap(), canon_v2);
        assert_eq!(std::fs::read_link(&cxx_link).unwrap(), canon_v2);

        let mut bin_entries: Vec<_> = std::fs::read_dir(&bin_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        bin_entries.sort();
        assert_eq!(bin_entries, vec![CC_WRAP_SUBDIR.to_string()]);

        let mut wrap_entries: Vec<_> = std::fs::read_dir(&cc_wrap_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        wrap_entries.sort();
        assert_eq!(wrap_entries, vec!["c++".to_string(), "cc".to_string()]);

        // Env gating checks all 5 spellings per family.
        let host = "x86_64-unknown-linux-gnu";
        let empty = HashMap::<String, String>::new();
        assert!(should_inject_cc_wrapper_for_family(false, host, &|k| empty.get(k).cloned()));
        assert!(should_inject_cc_wrapper_for_family(true, host, &|k| empty.get(k).cloned()));

        // Empty-string value is treated as unset.
        let mut blank_cc = HashMap::new();
        blank_cc.insert("CC".to_string(), String::new());
        assert!(should_inject_cc_wrapper_for_family(false, host, &|k| blank_cc.get(k).cloned()));

        for key in [
            "CC",
            "HOST_CC",
            "TARGET_CC",
            "CC_x86_64-unknown-linux-gnu",
            "CC_x86_64_unknown_linux_gnu",
        ] {
            let mut env = HashMap::new();
            env.insert(key.to_string(), "/custom/cc".to_string());
            assert!(
                !should_inject_cc_wrapper_for_family(false, host, &|k| env.get(k).cloned()),
                "expected {key} to block CC injection"
            );
            assert!(
                should_inject_cc_wrapper_for_family(true, host, &|k| env.get(k).cloned()),
                "CC spelling {key} should not block CXX injection"
            );
        }

        for key in [
            "CXX",
            "HOST_CXX",
            "TARGET_CXX",
            "CXX_x86_64-unknown-linux-gnu",
            "CXX_x86_64_unknown_linux_gnu",
        ] {
            let mut env = HashMap::new();
            env.insert(key.to_string(), "/custom/cxx".to_string());
            assert!(
                !should_inject_cc_wrapper_for_family(true, host, &|k| env.get(k).cloned()),
                "expected {key} to block CXX injection"
            );
            assert!(
                should_inject_cc_wrapper_for_family(false, host, &|k| env.get(k).cloned()),
                "CXX spelling {key} should not block CC injection"
            );
        }
    }

    #[tokio::test]
    async fn collect_git_metadata_prefers_toplevel_and_falls_back_to_dir_name() {
        let tmp = tempfile::tempdir().unwrap();
        let non_git = tmp.path().join("plain-ws");
        std::fs::create_dir_all(&non_git).unwrap();
        let (repo, branch, sha) = collect_git_metadata(&non_git, "plain-ws").await;
        assert_eq!(repo, "plain-ws");
        assert!(branch.is_empty());
        assert!(sha.is_empty());

        let git_root = tmp.path().join("my-git-repo");
        let sub_dir = git_root.join("crates").join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let init_ok = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&git_root)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if init_ok {
            let (repo, _, _) = collect_git_metadata(&sub_dir, "sub").await;
            assert_eq!(repo, "my-git-repo");
        }
    }

    #[test]
    fn shim_interceptable_cargo_args_matrix() {
        let intercept_cases: &[&[&str]] = &[
            &["build"],
            &["b"],
            &["test"],
            &["t"],
            &["check"],
            &["c"],
            &["clippy"],
            &["run"],
            &["r"],
            &["bench"],
            &["doc"],
            &["nextest"],
            &["+nightly", "build", "--release"],
            &["--offline", "check"],
            &["-Z", "unstable-options", "build"],
            &["--color", "always", "build"],
            &["run", "--", "--help"],
            &["test", "--", "--version"],
        ];
        for case in intercept_cases {
            assert!(
                is_shim_interceptable_cargo_args(&vec_args(case)),
                "expected intercept for {case:?}"
            );
        }

        let passthrough_cases: &[&[&str]] = &[
            &[],
            &["--version"],
            &["-V"],
            &["--help"],
            &["-h"],
            &["--list"],
            &["--explain", "E0382"],
            &["--explain", "E0382", "build"],
            &["-C", "sub", "build"],
            &["-Csub", "build"],
            &["-Z", "--", "build"],
            &["metadata"],
            &["fmt"],
            &["tree"],
            &["add", "serde"],
            &["publish"],
            &["clean"],
            &["install", "ripgrep"],
            &["build", "--help"],
            &["clippy", "-h"],
            &["+nightly", "metadata"],
            &["--unknown-global", "build"],
        ];
        for case in passthrough_cases {
            assert!(
                !is_shim_interceptable_cargo_args(&vec_args(case)),
                "expected passthrough for {case:?}"
            );
        }
    }

    #[test]
    fn decide_cargo_shim_passive_when_unconfigured() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let xdg_str = xdg.to_string_lossy().to_string();
        let args = vec_args(&["build", "--release"]);

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| {
                (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
            }),
            CargoShimDecision::Passthrough
        );
        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
                "SHARDC_CARGO_SHIM" => Some("1".to_string()),
                _ => None,
            }),
            CargoShimDecision::Passthrough
        );
    }

    #[test]
    fn decide_cargo_shim_active_when_config_exists_or_env_set() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        let cfg_dir = xdg.join("shardc");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            "[client]\ncoordinator_url = \"http://127.0.0.1:9876\"\n",
        )
        .unwrap();
        let xdg_str = xdg.to_string_lossy().to_string();
        let args = vec_args(&["build", "--release"]);

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| {
                (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
            }),
            CargoShimDecision::Intercept
        );

        let empty_xdg = tmp.path().join("empty_xdg");
        std::fs::create_dir_all(&empty_xdg).unwrap();
        let empty_xdg_str = empty_xdg.to_string_lossy().to_string();

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(empty_xdg_str.clone()),
                "SHARDC_COORDINATOR" => Some("http://127.0.0.1:9876".to_string()),
                _ => None,
            }),
            CargoShimDecision::Intercept
        );

        let custom_cfg = tmp.path().join("custom.toml");
        std::fs::write(
            &custom_cfg,
            "[client]\ncoordinator_url = \"http://127.0.0.1:9876\"\n",
        )
        .unwrap();
        let custom_cfg_str = custom_cfg.to_string_lossy().to_string();
        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(empty_xdg_str.clone()),
                "SHARDC_CONFIG" => Some(custom_cfg_str.clone()),
                _ => None,
            }),
            CargoShimDecision::Intercept
        );
    }

    #[test]
    fn decide_cargo_shim_respects_recursion_guard_disable_and_cargo_shim_false() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        let cfg_dir = xdg.join("shardc");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            "[client]\ncoordinator_url = \"http://127.0.0.1:9876\"\n",
        )
        .unwrap();
        let xdg_str = xdg.to_string_lossy().to_string();
        let args = vec_args(&["build"]);

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
                "SHARDC_CARGO_SHIM_ACTIVE" => Some("1".to_string()),
                _ => None,
            }),
            CargoShimDecision::Passthrough
        );

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
                "SHARDC_DISABLE" => Some("1".to_string()),
                _ => None,
            }),
            CargoShimDecision::Passthrough
        );

        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
                "SHARDC_CARGO_SHIM" => Some("0".to_string()),
                _ => None,
            }),
            CargoShimDecision::Passthrough
        );

        std::fs::write(&cfg_path, "[client]\ncargo_shim = false\n").unwrap();
        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| {
                (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
            }),
            CargoShimDecision::Passthrough
        );

        // Even with TOML cargo_shim = false, SHARDC_CARGO_SHIM=1 re-enables.
        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| match k {
                "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
                "SHARDC_CARGO_SHIM" => Some("1".to_string()),
                _ => None,
            }),
            CargoShimDecision::Intercept
        );

        // TOML client.disable = true disables interception.
        std::fs::write(&cfg_path, "[client]\ndisable = true\n").unwrap();
        assert_eq!(
            decide_cargo_shim_with_env(&args, &|k| {
                (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
            }),
            CargoShimDecision::Passthrough
        );
    }

    #[test]
    fn decide_cargo_shim_falls_back_on_malformed_config() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        let cfg_dir = xdg.join("shardc");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "not valid toml = [[[").unwrap();
        let xdg_str = xdg.to_string_lossy().to_string();

        assert_eq!(
            decide_cargo_shim_with_env(&vec_args(&["build"]), &|k| {
                (k == "XDG_CONFIG_HOME").then(|| xdg_str.clone())
            }),
            CargoShimDecision::Passthrough
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_real_cargo_skips_self_symlink_and_preserves_un_canonicalized_proxy_path() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let shim_dir = tmp.path().join("shim");
        let real_dir = tmp.path().join("real");
        let proxy_targets = tmp.path().join("toolchains");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&proxy_targets).unwrap();

        let fake_self = bin_dir.join("shardc");
        std::fs::write(&fake_self, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_self, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_rustup = proxy_targets.join("rustup");
        std::fs::write(&fake_rustup, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_rustup, std::fs::Permissions::from_mode(0o755)).unwrap();

        let shim_cargo = shim_dir.join("cargo");
        std::os::unix::fs::symlink(&fake_self, &shim_cargo).unwrap();

        let real_cargo = real_dir.join("cargo");
        std::os::unix::fs::symlink(&fake_rustup, &real_cargo).unwrap();

        let joined_path = std::env::join_paths([&shim_dir, &real_dir]).unwrap();
        let resolved = resolve_real_cargo_with_env(
            tmp.path(),
            &fake_self,
            Some(joined_path.as_os_str()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(resolved, real_cargo);
        assert_ne!(resolved, fake_rustup);

        // CARGO_HOME/bin fallback when PATH only has shim_dir, and self-symlink in CARGO_HOME/bin is skipped.
        let cargo_home_self = tmp.path().join("cargo_home_self");
        std::fs::create_dir_all(cargo_home_self.join("bin")).unwrap();
        std::os::unix::fs::symlink(&fake_self, cargo_home_self.join("bin/cargo")).unwrap();

        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(home_dir.join(".cargo/bin")).unwrap();
        let home_cargo = home_dir.join(".cargo/bin/cargo");
        std::os::unix::fs::symlink(&fake_rustup, &home_cargo).unwrap();

        let resolved_fallback = resolve_real_cargo_with_env(
            tmp.path(),
            &fake_self,
            Some(shim_dir.as_os_str()),
            Some(cargo_home_self.as_os_str()),
            Some(home_dir.as_os_str()),
        )
        .unwrap();
        assert_eq!(resolved_fallback, home_cargo);

        // CARGO_HOME/bin succeeds when it holds real cargo.
        let cargo_home_real = tmp.path().join("cargo_home_real");
        std::fs::create_dir_all(cargo_home_real.join("bin")).unwrap();
        let ch_cargo = cargo_home_real.join("bin/cargo");
        std::os::unix::fs::symlink(&fake_rustup, &ch_cargo).unwrap();

        let resolved_ch = resolve_real_cargo_with_env(
            tmp.path(),
            &fake_self,
            Some(shim_dir.as_os_str()),
            Some(cargo_home_real.as_os_str()),
            Some(home_dir.as_os_str()),
        )
        .unwrap();
        assert_eq!(resolved_ch, ch_cargo);
    }

    #[test]
    fn parse_cargo_command_handles_toolchain_global_flags_builtins_externals_and_no_subcmd() {
        assert_eq!(
            parse_cargo_command(&vec_args(&["build"])),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: Some("build"),
                is_builtin_subcommand: true,
            }
        );

        assert_eq!(
            parse_cargo_command(&vec_args(&[
                "+nightly",
                "-vv",
                "--config",
                "foo=1",
                "-C",
                "/tmp",
                "test",
                "--",
                "--nocapture",
            ])),
            ParsedCargoCommand {
                inject_idx: 6,
                subcommand: Some("test"),
                is_builtin_subcommand: true,
            }
        );

        assert_eq!(
            parse_cargo_command(&vec_args(&["clippy"])),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: Some("clippy"),
                is_builtin_subcommand: false,
            }
        );

        assert_eq!(
            parse_cargo_command(&vec_args(&["nextest"])),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: Some("nextest"),
                is_builtin_subcommand: false,
            }
        );

        assert_eq!(
            parse_cargo_command(&vec_args(&["--explain", "E0382"])),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: None,
                is_builtin_subcommand: false,
            }
        );

        assert_eq!(
            parse_cargo_command(&vec_args(&[
                "--color=always",
                "--config=build.rustdoc=\"x\"",
                "doc",
            ])),
            ParsedCargoCommand {
                inject_idx: 2,
                subcommand: Some("doc"),
                is_builtin_subcommand: true,
            }
        );

        // Edge cases: empty args, only global flags, flag with missing/-- value
        assert_eq!(
            parse_cargo_command(&[]),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: None,
                is_builtin_subcommand: false,
            }
        );
        assert_eq!(
            parse_cargo_command(&vec_args(&["+stable", "-vvvv", "-Zunstable-options"])),
            ParsedCargoCommand {
                inject_idx: 3,
                subcommand: None,
                is_builtin_subcommand: false,
            }
        );
        assert_eq!(
            parse_cargo_command(&vec_args(&["--config", "--", "build"])),
            ParsedCargoCommand {
                inject_idx: 0,
                subcommand: None,
                is_builtin_subcommand: false,
            }
        );
    }

    #[test]
    fn extract_cargo_config_string_parses_double_and_single_quotes_and_stops_at_double_dash() {
        let args = vec_args(&[
            "--config",
            "build.target-dir=\"/tmp/t\"",
            "--config=build.target-dir='/tmp/t2'",
            "--config",
            "/tmp/c.toml",
            "test",
            "--",
            "--config",
            "build.target-dir=\"/ignored\"",
        ]);
        assert_eq!(
            extract_cargo_config_string(&args, args.len(), "build", "target-dir").as_deref(),
            Some("/tmp/t2")
        );
        // Restricting limit_idx to before `test` still finds `/tmp/t2`, while limit_idx=2 finds `/tmp/t`.
        assert_eq!(
            extract_cargo_config_string(&args, 2, "build", "target-dir").as_deref(),
            Some("/tmp/t")
        );
        // Missing key or file-only --config returns None.
        let file_only = vec_args(&["--config", "/tmp/c.toml", "build"]);
        assert_eq!(
            extract_cargo_config_string(&file_only, file_only.len(), "build", "target-dir"),
            None
        );
    }

    #[test]
    fn format_cargo_config_string_override_escapes_spaces_quotes_and_backslashes() {
        assert_eq!(
            format_cargo_config_string_override("build", "target-dir", "/tmp/my dir/target"),
            r#"build.target-dir="/tmp/my dir/target""#,
        );

        for input in [
            r#"/tmp/my "dir"\sub"#,
            r#"/tmp/my "dir" 'q'\sub"#,
            r#"/tmp/my "dir" '''q'''\sub"#,
        ] {
            let formatted = format_cargo_config_string_override("build", "target-dir", input);
            assert!(
                formatted.starts_with("build.target-dir="),
                "unexpected prefix in {formatted:?}"
            );
            let args = vec!["--config".to_string(), formatted, "build".to_string()];
            assert_eq!(
                extract_cargo_config_string(&args, args.len(), "build", "target-dir").as_deref(),
                Some(input),
                "round-trip failed for {input:?}"
            );
        }
    }

    #[test]
    fn raise_nofile_rlimit_raises_or_preserves_soft_limit_without_exceeding_hard() {
        #[cfg(unix)]
        {
            let mut before = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
                0
            );
            raise_nofile_rlimit(CLIENT_DESIRED_NOFILE_LIMIT);
            let mut after = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) },
                0
            );
            assert!(after.rlim_cur <= after.rlim_max);
            assert!(after.rlim_cur >= before.rlim_cur);
            #[cfg(target_os = "linux")]
            {
                let desired_rlim =
                    libc::rlim_t::try_from(CLIENT_DESIRED_NOFILE_LIMIT).unwrap_or(libc::rlim_t::MAX);
                let expected = if after.rlim_max == libc::RLIM_INFINITY {
                    desired_rlim
                } else {
                    desired_rlim.min(after.rlim_max)
                };
                assert!(
                    after.rlim_cur >= expected,
                    "expected rlim_cur ({}) >= expected ({expected})",
                    after.rlim_cur
                );
            }
        }
    }

    #[test]
    fn splice_cargo_injected_configs_hoists_post_subcommand_config_preserving_precedence() {
        let default_cfg = vec_args(&["--config", "build.target-dir=\"/ws/target/shardc\""]);
        let override_cfg = vec_args(&["--config", "build.rustdoc=\"/bin/shardc-rustdoc\""]);

        // Empty defaults and overrides returns args untouched.
        let untouched_args = vec_args(&["build", "--config", "a=1"]);
        let untouched_parsed = parse_cargo_command(&untouched_args);
        assert_eq!(
            splice_cargo_injected_configs(&untouched_args, &untouched_parsed, &[], &[]),
            untouched_args
        );

        // +nightly prefix, pre- and post-subcommand --config and --config=, --timings --config,
        // value-taking --profile --config (NOT falsely hoisted), and -- passthrough untouched.
        let args = vec_args(&[
            "+nightly",
            "-vv",
            "--config",
            "pre.a=1",
            "--color",
            "always",
            "--config=pre.b=2",
            "build",
            "--timings",
            "--config",
            "post.c=3",
            "--config=post.d=4",
            "--profile",
            "--config",
            "--",
            "--config",
            "passthrough.e=5",
        ]);
        let parsed = parse_cargo_command(&args);
        let spliced = splice_cargo_injected_configs(&args, &parsed, &default_cfg, &override_cfg);
        assert_eq!(
            spliced,
            vec_args(&[
                "+nightly",
                "-vv",
                "--color",
                "always",
                "--config",
                "build.target-dir=\"/ws/target/shardc\"",
                "--config",
                "pre.a=1",
                "--config=pre.b=2",
                "--config",
                "post.c=3",
                "--config=post.d=4",
                "--config",
                "build.rustdoc=\"/bin/shardc-rustdoc\"",
                "build",
                "--timings",
                "--profile",
                "--config",
                "--",
                "--config",
                "passthrough.e=5",
            ])
        );

        // Missing --config value at end or right before `--` stays in post_remaining without panic.
        let dangling = vec_args(&["build", "--config", "--", "arg"]);
        let dangling_parsed = parse_cargo_command(&dangling);
        assert_eq!(
            splice_cargo_injected_configs(&dangling, &dangling_parsed, &default_cfg, &[]),
            vec_args(&[
                "--config",
                "build.target-dir=\"/ws/target/shardc\"",
                "build",
                "--config",
                "--",
                "arg",
            ])
        );
    }

    #[test]
    fn is_cargo_fix_or_clippy_fix_invocation_matches_fix_and_clippy_fix_and_ignores_after_double_dash() {
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&["fix"])));
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "fix",
            "--allow-dirty"
        ])));
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "+nightly",
            "fix"
        ])));
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "clippy", "--fix"
        ])));
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "clippy",
            "--all-targets",
            "--fix",
            "--",
            "-D",
            "warnings",
        ])));
        assert!(is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "+nightly",
            "--locked",
            "clippy",
            "--fix",
        ])));
        assert!(!is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "clippy", "--", "--fix"
        ])));
        assert!(!is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "clippy",
            "--all-targets"
        ])));
        assert!(!is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "build", "--fix"
        ])));
        assert!(!is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "build"
        ])));
        assert!(!is_cargo_fix_or_clippy_fix_invocation(&vec_args(&[
            "clippy"
        ])));
    }

    #[test]
    fn resolve_explicit_cargo_target_dir_precedence() {
        let cwd = Path::new("/ws/project");
        let empty = OsStr::new("");

        // 1. CLI --target-dir wins over config and env
        assert_eq!(
            resolve_explicit_cargo_target_dir_with_env(
                &vec_args(&[
                    "fix",
                    "--config",
                    "build.target-dir=\"cfg_td\"",
                    "--target-dir",
                    "../cli_td",
                ]),
                cwd,
                Some(OsStr::new("env_td")),
                Some(OsStr::new("build_env_td")),
            ),
            Some(PathBuf::from("/ws/cli_td"))
        );

        // 2. --config build.target-dir wins over env
        assert_eq!(
            resolve_explicit_cargo_target_dir_with_env(
                &vec_args(&["fix", "--config", "build.target-dir=\"./cfg_td\""]),
                cwd,
                Some(OsStr::new("env_td")),
                Some(OsStr::new("build_env_td")),
            ),
            Some(PathBuf::from("/ws/project/cfg_td"))
        );

        // 3. CARGO_TARGET_DIR wins over CARGO_BUILD_TARGET_DIR
        assert_eq!(
            resolve_explicit_cargo_target_dir_with_env(
                &vec_args(&["fix"]),
                cwd,
                Some(OsStr::new("env_td")),
                Some(OsStr::new("build_env_td")),
            ),
            Some(PathBuf::from("/ws/project/env_td"))
        );

        // 4. CARGO_BUILD_TARGET_DIR used when CARGO_TARGET_DIR is absent or empty
        assert_eq!(
            resolve_explicit_cargo_target_dir_with_env(
                &vec_args(&["fix"]),
                cwd,
                Some(empty),
                Some(OsStr::new("../build_env_td")),
            ),
            Some(PathBuf::from("/ws/build_env_td"))
        );

        // 5. None when all sources are absent or empty
        assert_eq!(
            resolve_explicit_cargo_target_dir_with_env(
                &vec_args(&["fix"]),
                cwd,
                None,
                Some(empty),
            ),
            None
        );
    }

    #[test]
    fn should_install_rustdoc_wrapper_gating() {
        assert!(should_install_rustdoc_wrapper(
            false,
            true,
            false,
            &vec_args(&["test", "--doc"])
        ));
        assert!(should_install_rustdoc_wrapper(
            true,
            false,
            false,
            &vec_args(&["doc"])
        ));
        assert!(!should_install_rustdoc_wrapper(
            false,
            false,
            false,
            &vec_args(&["test", "--doc"])
        ));
        assert!(!should_install_rustdoc_wrapper(
            false,
            true,
            true,
            &vec_args(&["test", "--doc"])
        ));
        assert!(!should_install_rustdoc_wrapper(
            false,
            true,
            false,
            &vec_args(&["--version"])
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_real_cargo_skips_kache_shim_and_falls_through_to_real_cargo() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let kache_shims = tmp.path().join("home/.local/lib/kache/shims");
        let kache_host_shims = tmp.path().join("home/.local/lib/kache/shims-host");
        let symlink_dir = tmp.path().join("sym");
        let kache_bin_dir = tmp.path().join("kache_bin");
        let real_dir = tmp.path().join("real");
        for d in [
            &bin_dir,
            &kache_shims,
            &kache_host_shims,
            &symlink_dir,
            &kache_bin_dir,
            &real_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }

        let fake_self = bin_dir.join("shardc");
        std::fs::write(&fake_self, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_self, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_kache = kache_bin_dir.join("kache");
        std::fs::write(&fake_kache, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_kache, std::fs::Permissions::from_mode(0o755)).unwrap();

        for shim in [
            kache_shims.join("cargo"),
            kache_host_shims.join("cargo"),
        ] {
            std::fs::write(&shim, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::os::unix::fs::symlink(&fake_kache, symlink_dir.join("cargo")).unwrap();

        let real_cargo = real_dir.join("cargo");
        std::fs::write(&real_cargo, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&real_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();

        let path_env =
            std::env::join_paths([&kache_shims, &kache_host_shims, &symlink_dir, &real_dir])
                .unwrap();
        let resolved = resolve_real_cargo_with_env(
            tmp.path(),
            &fake_self,
            Some(path_env.as_os_str()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(resolved, real_cargo);

        // Source checkout under .../github/kache/target/debug/cargo must NOT be treated as a shim.
        let kache_dev_dir = tmp.path().join("github/kache/target/debug");
        std::fs::create_dir_all(&kache_dev_dir).unwrap();
        let dev_cargo = kache_dev_dir.join("cargo");
        std::fs::write(&dev_cargo, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&dev_cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_dev = std::env::join_paths([&kache_shims, &kache_dev_dir, &real_dir]).unwrap();
        let resolved_dev = resolve_real_cargo_with_env(
            tmp.path(),
            &fake_self,
            Some(path_dev.as_os_str()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(resolved_dev, dev_cargo);
    }

    #[test]
    fn should_inject_cc_wrapper_overrides_kache_and_sccache_but_preserves_custom_compiler() {
        let host = "x86_64-unknown-linux-gnu";

        for (key, val) in [
            ("CC", "kache cc"),
            ("HOST_CC", "kache cc"),
            ("TARGET_CC", "sccache gcc"),
            ("CC_x86_64-unknown-linux-gnu", "/home/user/.local/lib/kache/shims/cc"),
            ("CC_x86_64_unknown_linux_gnu", "/home/user/.local/lib/kache/shims-host/cc"),
        ] {
            let mut env = HashMap::new();
            env.insert(key.to_string(), val.to_string());
            assert!(
                should_inject_cc_wrapper_for_family(false, host, &|k| env.get(k).cloned()),
                "expected {key}={val:?} to be overridden"
            );
        }

        for (key, val) in [
            ("CXX", "sccache g++"),
            ("HOST_CXX", "kache c++"),
            ("TARGET_CXX", "\"/usr/bin/kache\" c++"),
            ("CXX_x86_64-unknown-linux-gnu", "sccache"),
            ("CXX_x86_64_unknown_linux_gnu", "'/usr/local/bin/kache' c++"),
        ] {
            let mut env = HashMap::new();
            env.insert(key.to_string(), val.to_string());
            assert!(
                should_inject_cc_wrapper_for_family(true, host, &|k| env.get(k).cloned()),
                "expected {key}={val:?} to be overridden"
            );
        }

        for (is_cxx, key, val) in [
            (false, "CC", "musl-gcc"),
            (false, "HOST_CC", "clang-19"),
            (true, "CXX", "clang++-19"),
            (false, "CC", "/home/user/kache-project/bin/cc"),
        ] {
            let mut env = HashMap::new();
            env.insert(key.to_string(), val.to_string());
            assert!(
                !should_inject_cc_wrapper_for_family(is_cxx, host, &|k| env.get(k).cloned()),
                "expected custom compiler {key}={val:?} to be preserved"
            );
        }
    }

    #[test]
    fn is_competing_wrapper_command_distinguishes_kache_runner_from_qemu() {
        for val in [
            "kache",
            "kache cc",
            "kache test-runner",
            "/usr/local/bin/kache test-runner",
            "'/usr/local/bin/kache' test-runner",
            "\"/usr/bin/kache\" cc",
            "sccache",
            "sccache gcc",
            "/home/user/.local/lib/kache/shims/cargo",
            "/home/user/.local/lib/kache/shims-host/cc",
            "/usr/lib/kache/cc",
        ] {
            assert!(
                is_competing_wrapper_command(val),
                "expected {val:?} to be detected as competing wrapper"
            );
        }

        for val in [
            "",
            "   \t  ",
            "qemu-x86_64",
            "wasmtime run",
            "cross",
            "sudo -E",
            "musl-gcc",
            "/home/user/kache-project/target/debug/cargo",
            "/home/user/github/kache/target/debug/cargo",
            "/usr/lib/kache-other/cc",
            "kache-my-runner",
        ] {
            assert!(
                !is_competing_wrapper_command(val),
                "expected {val:?} NOT to be detected as competing wrapper"
            );
        }
    }

    #[test]
    fn plan_wrapper_env_sanitization_strips_competing_rustdoc_and_preserves_custom_known_wrapper() {
        use std::ffi::OsString;

        let make_vars = |pairs: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            pairs
                .iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect()
        };

        // Unset CC_KNOWN_WRAPPER_CUSTOM -> cleared to "" to block ~/.cargo/config.toml [env]
        let unset_plan = plan_wrapper_env_sanitization(make_vars(&[
            ("RUSTDOC", "/home/user/.local/lib/kache/shims/rustdoc"),
            ("CARGO_BUILD_RUSTDOC", "/usr/bin/sccache"),
            ("HOST_CC", "kache cc"),
            ("CC", "/home/user/kache-project/bin/cc"),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
                "kache test-runner",
            ),
            (
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER",
                "kache-my-runner",
            ),
        ]));
        assert!(unset_plan.clear_cc_known_wrapper_custom);
        assert_eq!(
            unset_plan.remove_keys,
            vec![
                "RUSTDOC",
                "CARGO_BUILD_RUSTDOC",
                "HOST_CC",
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            ]
        );

        // Empty or competing CC_KNOWN_WRAPPER_CUSTOM -> cleared to ""
        for val in ["", "   ", "kache", "/usr/bin/sccache"] {
            let plan =
                plan_wrapper_env_sanitization(make_vars(&[("CC_KNOWN_WRAPPER_CUSTOM", val)]));
            assert!(
                plan.clear_cc_known_wrapper_custom,
                "expected CC_KNOWN_WRAPPER_CUSTOM={val:?} to be cleared"
            );
        }

        // Legitimate non-competing CC_KNOWN_WRAPPER_CUSTOM and RUSTDOC -> preserved
        let custom_plan = plan_wrapper_env_sanitization(make_vars(&[
            ("CC_KNOWN_WRAPPER_CUSTOM", "/opt/wrappers/my-cc-wrapper"),
            ("RUSTDOC", "/Users/kache/.rustup/toolchains/stable/bin/rustdoc"),
            ("CARGO_BUILD_RUSTDOC", "/usr/local/bin/custom-rustdoc"),
        ]));
        assert!(!custom_plan.clear_cc_known_wrapper_custom);
        assert!(custom_plan.remove_keys.is_empty());
    }

    #[test]
    fn format_auto_install_notice_covers_missing_installed_cross_clippy_and_disabled() {
        let tc = |commit: &str, targets: &[&str], clippy: bool| crate::proto::ToolchainInfo {
            rustc_release: "1.101.0-nightly".to_string(),
            commit_hash: commit.to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triples: targets.iter().map(|s| (*s).to_string()).collect(),
            clippy_supported: clippy,
            ..Default::default()
        };
        let worker = |auto_install: bool, toolchains: Vec<crate::proto::ToolchainInfo>| {
            crate::proto::WorkerSummary {
                worker_id: "w-1".to_string(),
                auto_install_toolchains: auto_install,
                toolchains,
                ..Default::default()
            }
        };

        // 1. Missing toolchain on auto-install cluster -> host notice
        let status_missing = ClusterStatus {
            supports_auto_install: true,
            workers: vec![worker(true, vec![])],
            ..Default::default()
        };
        assert_eq!(
            format_auto_install_notice(
                &status_missing,
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            Some("shardc: installing rustc 1.101.0-nightly on cluster...".to_string())
        );

        // 2. Missing cross-target -> includes target triple
        assert_eq!(
            format_auto_install_notice(
                &status_missing,
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "wasm32-unknown-unknown",
                false,
            ),
            Some(
                "shardc: installing rustc 1.101.0-nightly (wasm32-unknown-unknown) on cluster..."
                    .to_string()
            )
        );

        // 3. Toolchain + target present, clippy not required -> None
        let status_present = ClusterStatus {
            supports_auto_install: true,
            workers: vec![worker(
                true,
                vec![tc("abc123", &["x86_64-unknown-linux-gnu"], false)],
            )],
            ..Default::default()
        };
        assert_eq!(
            format_auto_install_notice(
                &status_present,
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            None
        );

        // 4. Toolchain + target present, clippy required but missing -> clippy notice
        assert_eq!(
            format_auto_install_notice(
                &status_present,
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                true,
            ),
            Some("shardc: installing clippy for rustc 1.101.0-nightly on cluster...".to_string())
        );

        // 5. Auto-install disabled -> None
        let status_disabled = ClusterStatus {
            supports_auto_install: false,
            workers: vec![worker(false, vec![])],
            ..Default::default()
        };
        assert_eq!(
            format_auto_install_notice(
                &status_disabled,
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            None
        );

        // 6. No online workers or unknown commit -> None
        assert_eq!(
            format_auto_install_notice(
                &ClusterStatus {
                    supports_auto_install: true,
                    workers: vec![],
                    ..Default::default()
                },
                "1.101.0-nightly",
                "abc123",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            None
        );
        assert_eq!(
            format_auto_install_notice(
                &status_missing,
                "1.101.0-nightly",
                "unknown",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            None
        );
    }

    #[tokio::test]
    async fn resolve_workspace_key_matches_across_git_worktrees_and_manifest_path() {
        let dir = tempfile::tempdir().unwrap();
        let main_repo = dir.path().join("repo-main");
        std::fs::create_dir_all(main_repo.join("crates/sub")).unwrap();
        std::fs::write(main_repo.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/sub\"]\n")
            .unwrap();
        std::fs::write(main_repo.join("Cargo.lock"), "# lock\n").unwrap();
        std::fs::write(
            main_repo.join("crates/sub/Cargo.toml"),
            "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let run_git = |cwd: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_git(&main_repo, &["init"]);
        run_git(&main_repo, &["add", "."]);
        run_git(&main_repo, &["commit", "-m", "init"]);

        let wt2 = dir.path().join("repo-wt2");
        run_git(
            &main_repo,
            &["worktree", "add", "-b", "wt2", wt2.to_str().unwrap()],
        );

        let external_cwd = dir.path().join("outside");
        std::fs::create_dir_all(&external_cwd).unwrap();

        let k_main = resolve_workspace_key(&main_repo, &["build".to_string()]).await;
        let k_sub = resolve_workspace_key(&main_repo.join("crates/sub"), &["build".to_string()]).await;
        let k_wt2 = resolve_workspace_key(&wt2, &["build".to_string()]).await;
        let k_manifest = resolve_workspace_key(
            &external_cwd,
            &[
                "build".to_string(),
                "--manifest-path".to_string(),
                wt2.join("Cargo.toml").to_string_lossy().to_string(),
            ],
        )
        .await;
        let k_manifest_eq = resolve_workspace_key(
            &external_cwd,
            &[
                "build".to_string(),
                format!("--manifest-path={}", main_repo.join("crates/sub/Cargo.toml").display()),
            ],
        )
        .await;

        assert!(k_main.starts_with("git:"), "unexpected key: {k_main}");
        assert_eq!(k_main, k_sub);
        assert_eq!(k_main, k_wt2);
        assert_eq!(k_main, k_manifest);
        assert_eq!(k_main, k_manifest_eq);

        // Non-git workspace falls back to Cargo.lock, then dir:.
        let non_git = dir.path().join("plain-ws");
        let non_git_sub = non_git.join("member");
        std::fs::create_dir_all(&non_git_sub).unwrap();
        std::fs::write(non_git.join("Cargo.lock"), "# lock\n").unwrap();
        let k_lock_root = resolve_workspace_key(&non_git, &["build".to_string()]).await;
        let k_lock_sub = resolve_workspace_key(&non_git_sub, &["build".to_string()]).await;
        assert!(k_lock_root.starts_with("lock:"), "unexpected key: {k_lock_root}");
        assert_eq!(k_lock_root, k_lock_sub);

        let bare_dir = dir.path().join("bare-dir");
        std::fs::create_dir_all(&bare_dir).unwrap();
        let k_dir = resolve_workspace_key(&bare_dir, &["build".to_string()]).await;
        assert!(k_dir.starts_with("dir:"), "unexpected key: {k_dir}");
    }

    #[test]
    fn resolve_canonical_shardc_exe_windows_from_handles_direct_sibling_and_bin_dir_install() {
        let dir = tempfile::tempdir().unwrap();
        let fallback_bin = dir.path().join("client/bin");

        // 1. Direct shardc.exe invocation returns canonical path without touching fallback_bin.
        let direct_dir = dir.path().join("direct/bin");
        std::fs::create_dir_all(&direct_dir).unwrap();
        let direct_exe = direct_dir.join("SHARDC.EXE");
        std::fs::write(&direct_exe, b"shardc-bin-v1").unwrap();
        let res_direct =
            resolve_canonical_shardc_exe_windows_from(&direct_exe, &fallback_bin).unwrap();
        assert_eq!(
            res_direct,
            crate::platform::canonicalize_clean(&direct_exe).unwrap()
        );
        assert!(!fallback_bin.exists());

        // 2. Shim invocation with matching sibling ../bin/shardc.exe returns sibling path.
        let root_with_sibling = dir.path().join("portable");
        std::fs::create_dir_all(root_with_sibling.join("shims")).unwrap();
        std::fs::create_dir_all(root_with_sibling.join("bin")).unwrap();
        let shim_cargo = root_with_sibling.join("shims/cargo.exe");
        let sibling_shardc = root_with_sibling.join("bin/shardc.exe");
        std::fs::write(&shim_cargo, b"shardc-bin-v2").unwrap();
        std::fs::copy(&shim_cargo, &sibling_shardc).unwrap();
        let res_sibling =
            resolve_canonical_shardc_exe_windows_from(&shim_cargo, &fallback_bin).unwrap();
        assert_eq!(
            res_sibling,
            crate::platform::canonicalize_clean(&sibling_shardc).unwrap()
        );
        assert!(!fallback_bin.exists());

        // 3. Shim invocation without matching sibling installs into fallback_bin/shardc[.exe].
        let orphan_shims = dir.path().join("orphan/shims");
        std::fs::create_dir_all(&orphan_shims).unwrap();
        let orphan_cargo = orphan_shims.join("cargo.exe");
        std::fs::write(&orphan_cargo, b"shardc-bin-v3").unwrap();
        let res_installed =
            resolve_canonical_shardc_exe_windows_from(&orphan_cargo, &fallback_bin).unwrap();
        let expected_dest = fallback_bin.join(crate::platform::exe_name("shardc"));
        assert_eq!(res_installed, expected_dest);
        assert!(crate::platform::files_match_by_identity_or_hash(
            &expected_dest,
            &orphan_cargo
        ));

        // Re-running is idempotent and short-circuits cleanly.
        let res_installed_again =
            resolve_canonical_shardc_exe_windows_from(&orphan_cargo, &fallback_bin).unwrap();
        assert_eq!(res_installed_again, expected_dest);
    }

    #[test]
    fn parse_env_flag_parses_bool_variants() {
        assert!(parse_env_flag(DISABLE_STUB_SWEEP_ENV, Some("1")));
        assert!(parse_env_flag(DISABLE_STUB_SWEEP_ENV, Some("true")));
        assert!(parse_env_flag(DISABLE_STUB_RETRY_ENV, Some(" TRUE ")));
        assert!(!parse_env_flag(DISABLE_STUB_SWEEP_ENV, Some("0")));
        assert!(!parse_env_flag(DISABLE_STUB_SWEEP_ENV, Some("false")));
        assert!(!parse_env_flag(DISABLE_STUB_SWEEP_ENV, Some("invalid")));
        assert!(!parse_env_flag(DISABLE_STUB_SWEEP_ENV, None));
    }

    #[test]
    fn thinlto_scope_marker_handles_fresh_empty_profile_custom_profile_mismatch_and_concurrency() {
        // 1. Fresh dir with empty `release/deps/` + workspace succeeds and writes `"workspace\n"`.
        let tmp_fresh = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp_fresh.path().join("release/deps")).unwrap();
        check_or_write_thinlto_scope_marker(tmp_fresh.path(), "workspace").unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp_fresh.path().join(THINLTO_SCOPE_MARKER_FILE)).unwrap(),
            "workspace\n"
        );
        // Re-running with identical scope succeeds.
        check_or_write_thinlto_scope_marker(tmp_fresh.path(), "workspace").unwrap();

        // 2. Existing `"workspace\n"` marker + `"full"` or `"workspace:deadbeef"` fails with remediation.
        for bad in ["full", "workspace:deadbeef"] {
            let err = check_or_write_thinlto_scope_marker(tmp_fresh.path(), bad).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("workspace"), "missing old scope in: {msg}");
            assert!(msg.contains(bad), "missing new scope in: {msg}");
            assert!(
                msg.contains("--target-dir") && msg.contains("cargo clean"),
                "missing remediation hint in: {msg}"
            );
        }

        // 3. Unmarked dir containing `.rlib` inside custom profile or `<triple>/<profile>/deps` fails for workspace.
        let tmp_custom = tempfile::tempdir().unwrap();
        let custom_deps = tmp_custom.path().join("custom-release/deps");
        std::fs::create_dir_all(&custom_deps).unwrap();
        std::fs::write(custom_deps.join("libfoo.rlib"), b"rlib").unwrap();
        let err_custom =
            check_or_write_thinlto_scope_marker(tmp_custom.path(), "workspace").unwrap_err();
        let msg_custom = format!("{err_custom:#}");
        assert!(msg_custom.contains("full") && msg_custom.contains("workspace"));

        let tmp_triple = tempfile::tempdir().unwrap();
        let triple_deps = tmp_triple.path().join("x86_64-unknown-linux-gnu/release/deps");
        std::fs::create_dir_all(&triple_deps).unwrap();
        std::fs::write(triple_deps.join("libfoo.rlib"), b"rlib").unwrap();
        let err_triple =
            check_or_write_thinlto_scope_marker(tmp_triple.path(), "workspace").unwrap_err();
        let msg_triple = format!("{err_triple:#}");
        assert!(msg_triple.contains("full") && msg_triple.contains("workspace"));

        // 4. Unmarked dir with `.rlib` + `"full"` succeeds and writes `"full\n"`.
        check_or_write_thinlto_scope_marker(tmp_custom.path(), "full").unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp_custom.path().join(THINLTO_SCOPE_MARKER_FILE)).unwrap(),
            "full\n"
        );

        // 5. Concurrent 8-thread check_or_write with matching `"workspace"` succeeds with zero temp leftovers.
        let tmp_conc = tempfile::tempdir().unwrap();
        let td = tmp_conc.path().to_path_buf();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let td = td.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                check_or_write_thinlto_scope_marker(&td, "workspace")
            }));
        }
        for h in handles {
            h.join().unwrap().unwrap();
        }
        let entries: Vec<String> = std::fs::read_dir(&td)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![THINLTO_SCOPE_MARKER_FILE.to_string()]);
        assert_eq!(
            std::fs::read_to_string(td.join(THINLTO_SCOPE_MARKER_FILE)).unwrap(),
            "workspace\n"
        );

        // Concurrent mismatched scope fails closed without clobbering existing marker.
        let barrier_mix = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut mix_handles = Vec::new();
        for i in 0..8 {
            let td = td.clone();
            let barrier_mix = barrier_mix.clone();
            let fp = if i % 2 == 0 { "workspace" } else { "full" };
            mix_handles.push(std::thread::spawn(move || {
                barrier_mix.wait();
                (fp, check_or_write_thinlto_scope_marker(&td, fp))
            }));
        }
        for h in mix_handles {
            let (fp, res) = h.join().unwrap();
            if fp == "workspace" {
                assert!(res.is_ok());
            } else {
                assert!(res.is_err());
            }
        }
        assert_eq!(
            std::fs::read_to_string(td.join(THINLTO_SCOPE_MARKER_FILE)).unwrap(),
            "workspace\n"
        );

        // 6. Nested Cargo target roots (`shardc/`, `shardc-ws/`, `shardc-wsl/`, `shardc-al/`,
        // and `-<8hex>` variants) inside `target/` are skipped by `has_existing_cargo_build_artifacts`
        // when `target/` itself has no direct `<profile>/deps` artifacts, while unrelated custom
        // profiles like `shardc-alpha` or `shardc-wsfoo` are NOT skipped.
        for nested_dir in [
            "shardc",
            "shardc-full-libs",
            "shardc-ws",
            "shardc-wsl",
            "shardc-al",
            "shardc-wsl-deadbeef",
            "shardc-al-12345678",
        ] {
            let tmp_nested = tempfile::tempdir().unwrap();
            let nested_deps = tmp_nested
                .path()
                .join(nested_dir)
                .join("release/deps");
            std::fs::create_dir_all(&nested_deps).unwrap();
            std::fs::write(nested_deps.join("libfoo.rlib"), b"rlib").unwrap();
            assert!(
                !has_existing_cargo_build_artifacts(tmp_nested.path()),
                "nested target root `{nested_dir}` should not trigger false positive"
            );
        }
        for custom_profile in ["shardc-alpha", "shardc-wsfoo"] {
            let tmp_custom_name = tempfile::tempdir().unwrap();
            let custom_name_deps = tmp_custom_name
                .path()
                .join(custom_profile)
                .join("release/deps");
            std::fs::create_dir_all(&custom_name_deps).unwrap();
            std::fs::write(custom_name_deps.join("libfoo.rlib"), b"rlib").unwrap();
            assert!(
                has_existing_cargo_build_artifacts(tmp_custom_name.path()),
                "unrelated custom dir `{custom_profile}` should trigger existing artifacts check"
            );
        }
    }

    #[test]
    fn default_thinlto_scope_marker_allows_unmarked_cargo_dir_and_rejects_switch() {
        let tmp = tempfile::tempdir().unwrap();
        let deps = tmp.path().join("release/deps");
        std::fs::create_dir_all(&deps).unwrap();
        std::fs::write(deps.join("libexisting.rlib"), b"rlib").unwrap();

        check_or_write_default_thinlto_scope_marker(tmp.path(), "workspace-libs").unwrap();
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(THINLTO_SCOPE_MARKER_FILE)).unwrap(),
            "workspace-libs\n"
        );

        let err = check_or_write_thinlto_scope_marker(tmp.path(), "full").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("workspace-libs"), "missing old scope in: {msg}");
        assert!(msg.contains("full"), "missing new scope in: {msg}");
    }

    #[test]
    fn thinlto_scope_target_subdir_and_no_nesting() {
        let mut cfg = ClientConfig::default();
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc");

        cfg.thinlto_scope = ThinLtoScope::FullLibs;
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc-full-libs");

        cfg.thinlto_scope = ThinLtoScope::Full;
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc-full");

        cfg.thinlto_scope = ThinLtoScope::Workspace;
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc-ws");

        cfg.thinlto_crates = vec!["arrow-arith".to_string()];
        let subdir = thinlto_scope_target_subdir(&cfg);
        assert!(subdir.starts_with("shardc-ws-"), "got {subdir}");
        assert_eq!(subdir.len(), "shardc-ws-".len() + 8);

        cfg.thinlto_scope = ThinLtoScope::WorkspaceLibs;
        cfg.thinlto_crates.clear();
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc");
        cfg.thinlto_crates = vec!["arrow-arith".to_string()];
        let subdir_wsl = thinlto_scope_target_subdir(&cfg);
        assert!(subdir_wsl.starts_with("shardc-wsl-"), "got {subdir_wsl}");
        assert_eq!(subdir_wsl.len(), "shardc-wsl-".len() + 8);

        cfg.thinlto_scope = ThinLtoScope::Allowlist;
        cfg.thinlto_crates.clear();
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc-al");
        cfg.thinlto_crates = vec!["arrow-arith".to_string()];
        let subdir_al = thinlto_scope_target_subdir(&cfg);
        assert!(subdir_al.starts_with("shardc-al-"), "got {subdir_al}");
        assert_eq!(subdir_al.len(), "shardc-al-".len() + 8);

        let existing_shardc = PathBuf::from("/repo/target/shardc");
        assert_eq!(
            apply_target_dir_subdir(existing_shardc.clone(), "shardc-ws"),
            PathBuf::from("/repo/target/shardc-ws")
        );
        assert_eq!(
            apply_target_dir_subdir(existing_shardc, "shardc"),
            PathBuf::from("/repo/target/shardc")
        );
        assert_eq!(
            apply_target_dir_subdir(PathBuf::from("/repo/target"), "shardc-ws"),
            PathBuf::from("/repo/target/shardc-ws")
        );

        let managed = [
            "shardc",
            "shardc-full",
            "shardc-full-libs",
            "shardc-ws",
            "shardc-ws-deadbeef",
            "shardc-wsl",
            "shardc-al-12345678",
        ];
        for from in managed {
            for to in managed {
                assert_eq!(
                    apply_target_dir_subdir(PathBuf::from(format!("/repo/target/{from}")), to),
                    PathBuf::from(format!("/repo/target/{to}")),
                    "switching {from} -> {to} should produce a sibling subdir"
                );
            }
        }

        assert!(should_skip_thinlto_scope_marker(Some("clean")));
        assert!(should_skip_thinlto_scope_marker(Some("metadata")));
        assert!(!should_skip_thinlto_scope_marker(Some("build")));
    }

    #[test]
    fn thinlto_codegen_units_target_subdir_and_managed_detection() {
        let default_cfg = ClientConfig::default();
        assert_eq!(thinlto_scope_target_subdir(&default_cfg), "shardc");
        assert!(is_managed_target_subdir("shardc"));

        let off_cfg = ClientConfig {
            thinlto_codegen_units: ThinLtoCodegenUnits::Off,
            ..ClientConfig::default()
        };
        assert_eq!(thinlto_scope_target_subdir(&off_cfg), "shardc-cguoff");
        assert!(is_managed_target_subdir("shardc-cguoff"));

        let cgu32_cfg = ClientConfig {
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(32),
            ..ClientConfig::default()
        };
        assert_eq!(thinlto_scope_target_subdir(&cgu32_cfg), "shardc-cgu32");
        assert!(is_managed_target_subdir("shardc-cgu32"));

        let full_off_nosd = ClientConfig {
            thinlto_scope: ThinLtoScope::Full,
            thinlto_codegen_units: ThinLtoCodegenUnits::Off,
            split_debuginfo: SplitDebuginfoMode::Off,
            ..ClientConfig::default()
        };
        let expected_full_off_nosd = if cfg!(target_os = "linux") {
            "shardc-full-cguoff-nosd"
        } else {
            "shardc-full-cguoff"
        };
        assert_eq!(
            thinlto_scope_target_subdir(&full_off_nosd),
            expected_full_off_nosd
        );
        assert!(is_managed_target_subdir("shardc-full-cguoff-nosd"));

        let mut cfg = ClientConfig {
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc-cgu64");
        assert!(is_managed_target_subdir("shardc-cgu64"));

        cfg.thinlto_scope = ThinLtoScope::FullLibs;
        assert_eq!(
            thinlto_scope_target_subdir(&cfg),
            "shardc-full-libs-cgu64"
        );
        assert!(is_managed_target_subdir("shardc-full-libs-cgu64"));

        cfg.thinlto_scope = ThinLtoScope::WorkspaceLibs;
        cfg.thinlto_crates = vec!["arrow-arith".to_string()];
        let subdir = thinlto_scope_target_subdir(&cfg);
        assert!(
            subdir.starts_with("shardc-wsl-") && subdir.ends_with("-cgu64"),
            "got {subdir}"
        );
        assert_eq!(
            subdir.len(),
            "shardc-wsl-".len() + 8 + "-cgu64".len()
        );
        assert!(is_managed_target_subdir(&subdir));

        assert_eq!(
            apply_target_dir_subdir(PathBuf::from("/repo/target/shardc-cgu64"), "shardc"),
            PathBuf::from("/repo/target/shardc")
        );
        assert_eq!(
            apply_target_dir_subdir(PathBuf::from("/repo/target/shardc"), &subdir),
            PathBuf::from(format!("/repo/target/{subdir}"))
        );
    }

    #[test]
    fn split_debuginfo_managed_subdir_and_marker_isolation() {
        for managed in [
            "shardc-nosd",
            "shardc-full-libs-nosd",
            "shardc-full-libs-cgu64-nosd",
            "shardc-ws-nosd",
            "shardc-wsl-nosd",
            "shardc-al-nosd",
            "shardc-wsl-deadbeef-nosd",
            "shardc-wsl-cgu64-nosd",
            "shardc-cgu64-nosd",
        ] {
            assert!(
                is_managed_target_subdir(managed),
                "expected `{managed}` to be recognized as managed subdir"
            );
        }
        assert!(!is_managed_target_subdir("shardc-alpha-nosd"));

        let mut cfg = ClientConfig::default();
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc");
        cfg.split_debuginfo = SplitDebuginfoMode::Unpacked;
        assert_eq!(thinlto_scope_target_subdir(&cfg), "shardc");

        cfg.split_debuginfo = SplitDebuginfoMode::Off;
        let expected_default = if cfg!(target_os = "linux") {
            "shardc-nosd"
        } else {
            "shardc"
        };
        assert_eq!(thinlto_scope_target_subdir(&cfg), expected_default);

        cfg.thinlto_scope = ThinLtoScope::FullLibs;
        let expected_full_libs = if cfg!(target_os = "linux") {
            "shardc-full-libs-nosd"
        } else {
            "shardc-full-libs"
        };
        assert_eq!(thinlto_scope_target_subdir(&cfg), expected_full_libs);

        cfg.thinlto_scope = ThinLtoScope::WorkspaceLibs;
        cfg.thinlto_crates = vec!["arrow-arith".to_string()];
        let subdir_wsl = thinlto_scope_target_subdir(&cfg);
        if cfg!(target_os = "linux") {
            assert!(
                subdir_wsl.starts_with("shardc-wsl-") && subdir_wsl.ends_with("-nosd"),
                "got {subdir_wsl}"
            );
        } else {
            assert!(subdir_wsl.starts_with("shardc-wsl-"), "got {subdir_wsl}");
        }

        #[cfg(target_os = "linux")]
        {
            let tmp_fresh = tempfile::tempdir().unwrap();
            check_or_write_split_debuginfo_marker(tmp_fresh.path(), "unpacked").unwrap();
            assert_eq!(
                std::fs::read_to_string(tmp_fresh.path().join(SPLIT_DEBUGINFO_MARKER_FILE))
                    .unwrap(),
                "unpacked\n"
            );
            // Idempotent re-check succeeds.
            check_or_write_split_debuginfo_marker(tmp_fresh.path(), "unpacked").unwrap();

            // Mismatch fails with actionable remediation naming `.shardc-split-debuginfo`.
            let err = check_or_write_split_debuginfo_marker(tmp_fresh.path(), "off").unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains(SPLIT_DEBUGINFO_MARKER_FILE),
                "missing marker name in: {msg}"
            );
            assert!(
                msg.contains("unpacked") && msg.contains("off"),
                "missing mode values in: {msg}"
            );
            assert!(
                msg.contains("conflicts with current split-debuginfo"),
                "missing conflict phrase in: {msg}"
            );
            assert!(
                msg.contains("--target-dir") && msg.contains("cargo clean"),
                "missing remediation hint in: {msg}"
            );

            // Unmarked pre-existing Cargo dir with compiled `.rlib` is allowed seamlessly.
            let tmp_preexisting = tempfile::tempdir().unwrap();
            let deps = tmp_preexisting.path().join("debug/deps");
            std::fs::create_dir_all(&deps).unwrap();
            std::fs::write(deps.join("libexisting.rlib"), b"rlib").unwrap();
            check_or_write_split_debuginfo_marker(tmp_preexisting.path(), "unpacked").unwrap();
            assert_eq!(
                std::fs::read_to_string(tmp_preexisting.path().join(SPLIT_DEBUGINFO_MARKER_FILE))
                    .unwrap(),
                "unpacked\n"
            );
        }
    }

    #[test]
    fn is_speculative_eligible_cargo_subcommand_allows_build_test_and_blocks_check_clippy_doc() {
        for allowed in [
            "build", "b", "test", "t", "run", "r", "bench", "nextest", "install",
        ] {
            assert!(
                is_speculative_eligible_cargo_subcommand(Some(allowed)),
                "expected `{allowed}` to be speculative-eligible"
            );
        }
        for blocked in ["check", "c", "clippy", "doc", "fix", "metadata", "clean"] {
            assert!(
                !is_speculative_eligible_cargo_subcommand(Some(blocked)),
                "expected `{blocked}` to NOT be speculative-eligible"
            );
        }
        assert!(!is_speculative_eligible_cargo_subcommand(None));
    }

    #[test]
    fn offline_env_flags_parse_bool_variants() {
        assert!(parse_env_flag(DISABLE_OFFLINE_FALLBACK_ENV, Some("1")));
        assert!(parse_env_flag(DISABLE_OFFLINE_FALLBACK_ENV, Some("true")));
        assert!(parse_env_flag(
            TEST_SKIP_STARTUP_OFFLINE_CHECK_ENV,
            Some(" TRUE ")
        ));
        assert!(!parse_env_flag(DISABLE_OFFLINE_FALLBACK_ENV, Some("0")));
        assert!(!parse_env_flag(DISABLE_OFFLINE_FALLBACK_ENV, Some("false")));
        assert!(!parse_env_flag(
            TEST_SKIP_STARTUP_OFFLINE_CHECK_ENV,
            Some("invalid")
        ));
        assert!(!parse_env_flag(TEST_SKIP_STARTUP_OFFLINE_CHECK_ENV, None));
    }

    #[tokio::test]
    async fn run_local_cargo_passthrough_executes_without_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        let cargo_bin = resolve_real_cargo(dir.path()).unwrap_or_else(|_| PathBuf::from("cargo"));
        let args = vec_args(&["--version"]);
        let code = run_local_cargo_passthrough(&cargo_bin, &args, dir.path())
            .await
            .unwrap();
        assert_eq!(code, 0);
    }
}
