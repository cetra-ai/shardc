use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::Context;

use crate::client::cargo_cmd::CC_WRAP_SUBDIR;
use crate::client::classify::lexical_normalize;
use crate::client::daemon::{CObjectGetOutcome, CrateSpanWire, DaemonClient, ExecuteCRemoteOutcome};
use crate::config::{Config, MAX_C_OBJECT_STDIO_BYTES};
#[cfg(all(test, unix))]
use crate::proto::BuildSourceProto;
use crate::proto::{CrateKindProto, CrateOutcomeProto};
use crate::toolchain::is_safe_filename;

const CC_CACHE_KEY_DOMAIN: &str = "shardc-cc-key-v1";
const MSVC_CC_CACHE_KEY_DOMAIN: &str = "shardc-msvc-cc-key-v1";
const MAX_MSVC_DATE_TIME_SCAN_BYTES: u64 = 16 * 1024 * 1024;

const POST_PREPROCESS_ENV_VARS: &[&str] = &[
    "COMPILER_PATH",
    "GCC_EXEC_PREFIX",
    "IPHONEOS_DEPLOYMENT_TARGET",
    "MACOSX_DEPLOYMENT_TARGET",
    "SDKROOT",
    "SOURCE_DATE_EPOCH",
];

const CANONICAL_PLACEHOLDER_ORDER: &[&str] = &[
    "/__mr_out__",
    "/__mr_target__",
    "/__mr_manifest__",
    "/__mr_cargo_home__",
    "/__mr_cwd__",
];

const SEPARATE_VALUE_FLAGS: &[&str] = &[
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-iprefix",
    "-iwithprefix",
    "-iwithprefixbefore",
    "-D",
    "-U",
    "-include",
    "-imacros",
    "-F",
    "-iframework",
    "-o",
    "-MF",
    "-MT",
    "-MQ",
    "-x",
    "-target",
    "--target",
    "-arch",
    "-Xclang",
    "-mllvm",
    "-param",
    "--param",
    "-G",
    "-B",
    "--sysroot",
    "-isysroot",
];

const STRIPPED_VALUE_FLAGS: &[&str] = &[
    "-o",
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-iprefix",
    "-iwithprefixbefore",
    "-iwithprefix",
    "-D",
    "-U",
    "-include",
    "-imacros",
    "-F",
    "-iframework",
    "-MF",
    "-MT",
    "-MQ",
    "-isysroot",
];

const NON_STRIPPED_VALUE_FLAGS: &[&str] = &[
    "-x", "-target", "--target", "-arch", "-Xclang", "-mllvm", "-param", "--param", "-G",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CcClassification {
    Eligible(CcInvocation),
    PassThrough(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcInvocation {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub language_mode: String, // "c" | "c++" | "objective-c" | "objective-c++"
    pub depfile_path: Option<PathBuf>,
    pub has_mt_or_mq: bool,
    pub debuginfo_enabled: bool,
    pub explicit_target: Option<String>,
    pub explicit_arch: Option<String>,
    pub deployment_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompilerIdentity {
    pub version_banner: String,
    pub target_triple: String,
    pub default_defines_digest: String, // BLAKE3 hex of `-dM -E -x <lang> /dev/null`
    pub supports_debug_prefix_map: bool,
    // Intentionally NO `#[serde(default)]` so legacy `cc_probe_cache.json`
    // entries fail deserialization and trigger a clean one-time re-probe.
    pub supports_macro_prefix_map: bool,
}

fn is_executable_file(path: &Path) -> bool {
    crate::platform::is_executable_file(path)
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    crate::platform::exit_code_from_status(&status)
}

/// Returns `true` iff `candidate` points to `shardc`'s own C/C++ wrapper shim
/// (`shardc-cc`, `shardc-cxx`, `self_exe`, `<client_bin_dir>/cc-wrap/{cc,c++,cl,clang-cl}`,
/// or Windows binary identity match). Intentionally EXCLUDES competing wrappers
/// (`sccache`, `kache`, `ccache`) so Tier 2 normalization never conflates them with unset `CC`.
pub(crate) fn is_shardc_cc_wrapper_path(
    candidate: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> bool {
    let base_lower = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| crate::platform::strip_exe_suffix(n).to_ascii_lowercase());
    if matches!(base_lower.as_deref(), Some("shardc-cc" | "shardc-cxx")) {
        return true;
    }
    let legacy_cc_link = client_bin_dir.join("shardc-cc");
    let legacy_cxx_link = client_bin_dir.join("shardc-cxx");
    let cc_wrap_dir = client_bin_dir.join(CC_WRAP_SUBDIR);
    let wrap_cc_link = cc_wrap_dir.join("cc");
    let wrap_cxx_link = cc_wrap_dir.join("c++");
    let wrap_cl_link = cc_wrap_dir.join(crate::platform::exe_name("cl"));
    let wrap_clang_cl_link = cc_wrap_dir.join(crate::platform::exe_name("clang-cl"));
    if candidate == self_exe
        || candidate == legacy_cc_link
        || candidate == legacy_cxx_link
        || candidate == wrap_cc_link
        || candidate == wrap_cxx_link
        || candidate == wrap_cl_link
        || candidate == wrap_clang_cl_link
    {
        return true;
    }
    let norm_candidate = lexical_normalize(candidate);
    if norm_candidate == lexical_normalize(&wrap_cc_link)
        || norm_candidate == lexical_normalize(&wrap_cxx_link)
        || norm_candidate == lexical_normalize(&wrap_cl_link)
        || norm_candidate == lexical_normalize(&wrap_clang_cl_link)
    {
        return true;
    }
    if let Ok(canon_candidate) = crate::platform::canonicalize_clean(candidate) {
        for known in [
            self_exe,
            &legacy_cc_link,
            &legacy_cxx_link,
            &wrap_cc_link,
            &wrap_cxx_link,
            &wrap_cl_link,
            &wrap_clang_cl_link,
        ] {
            if let Ok(canon_known) = crate::platform::canonicalize_clean(known)
                && canon_candidate == canon_known
            {
                return true;
            }
        }
    }
    if matches!(
        base_lower.as_deref(),
        Some("cc" | "c++" | "cl" | "clang-cl")
    ) && let (Some(cand_parent), Ok(canon_wrap_dir)) = (
        candidate
            .parent()
            .and_then(|p| crate::platform::canonicalize_clean(p).ok()),
        crate::platform::canonicalize_clean(&cc_wrap_dir),
    ) && cand_parent == canon_wrap_dir
    {
        return true;
    }
    if cfg!(windows)
        && (crate::platform::files_match_by_identity_or_hash(candidate, self_exe)
            || crate::platform::is_likely_shardc_binary(candidate))
    {
        return true;
    }
    false
}

fn is_shardc_cc_wrapper_no_config(
    candidate: &Path,
    invoked_arg0: Option<&Path>,
    cwd: &Path,
    self_exe: &Path,
) -> bool {
    let base_lower = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| crate::platform::strip_exe_suffix(n).to_ascii_lowercase());
    if matches!(base_lower.as_deref(), Some("shardc-cc" | "shardc-cxx")) {
        return true;
    }
    if let Some(arg0) = invoked_arg0
        && !arg0.as_os_str().is_empty()
    {
        let arg0_lossy = arg0.to_string_lossy();
        if arg0_lossy.contains('/') || arg0_lossy.contains('\\') {
            let arg0_abs = lexical_normalize(&cwd.join(arg0));
            if candidate == arg0_abs || lexical_normalize(candidate) == arg0_abs {
                return true;
            }
            if let Some(arg0_parent) = arg0_abs.parent()
                && arg0_parent.file_name().and_then(|n| n.to_str()) == Some(CC_WRAP_SUBDIR)
            {
                if candidate.parent().map(lexical_normalize).as_deref() == Some(arg0_parent) {
                    return true;
                }
                if let (Some(cand_parent), Ok(canon_arg0_parent)) = (
                    candidate
                        .parent()
                        .and_then(|p| crate::platform::canonicalize_clean(p).ok()),
                    crate::platform::canonicalize_clean(arg0_parent),
                ) && cand_parent == canon_arg0_parent
                {
                    return true;
                }
            }
        }
    }
    if !self_exe.as_os_str().is_empty() {
        if candidate == self_exe || lexical_normalize(candidate) == lexical_normalize(self_exe) {
            return true;
        }
        // Check canonical equality before files_match_by_identity_or_hash to avoid
        // unnecessary openat syscalls on symlinks to self_exe inside build_script_observer.
        if let (Ok(canon_cand), Ok(canon_self)) = (
            crate::platform::canonicalize_clean(candidate),
            crate::platform::canonicalize_clean(self_exe),
        ) && canon_cand == canon_self
        {
            return true;
        }
        if crate::platform::files_match_by_identity_or_hash(candidate, self_exe) {
            return true;
        }
    }
    if cfg!(windows) && crate::platform::is_likely_shardc_binary(candidate) {
        return true;
    }
    false
}

/// Resolves the real C or C++ compiler on `PATH` without loading `Config`.
/// Skips `self_exe` (by path, canonical path, and identity/hash), `shardc-cc`/`shardc-cxx`,
/// any sibling shim in the `cc-wrap` directory of `invoked_arg0`, and competing wrappers.
pub fn resolve_real_compiler_no_config(
    is_cxx: bool,
    cwd: &Path,
    invoked_arg0: Option<&Path>,
    self_exe: &Path,
    path_env: Option<&OsStr>,
) -> anyhow::Result<PathBuf> {
    let candidates: &[&str] = if is_cxx {
        &["c++", "g++", "clang++"]
    } else {
        &["cc", "gcc", "clang"]
    };
    let Some(path_val) = path_env.filter(|s| !s.is_empty()) else {
        anyhow::bail!(
            "failed to locate real {} compiler: PATH is empty",
            if is_cxx { "C++" } else { "C" }
        );
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(path_val).collect();
    for name in candidates {
        for dir in &dirs {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(dir)
            } else {
                dir.clone()
            };
            let candidate = lexical_normalize(&base.join(name));
            if is_executable_file(&candidate)
                && !crate::client::cargo_cmd::is_competing_wrapper_path(&candidate)
                && !is_shardc_cc_wrapper_no_config(&candidate, invoked_arg0, cwd, self_exe)
            {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!(
        "failed to locate real {} compiler on PATH (tried {})",
        if is_cxx { "C++" } else { "C" },
        candidates.join(", ")
    )
}

fn is_wrapper_compiler_path(
    candidate: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> bool {
    is_shardc_cc_wrapper_path(candidate, client_bin_dir, self_exe)
        || crate::client::cargo_cmd::is_competing_wrapper_path(candidate)
}

/// Resolves the real C or C++ compiler binary on `PATH`, skipping our own
/// `cc-wrap/cc`, `cc-wrap/c++`, `shardc-cc`/`shardc-cxx` symlinks and `self_exe`
/// to prevent recursion.
pub fn resolve_real_compiler(
    is_cxx: bool,
    cwd: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
    path_env: Option<&OsStr>,
) -> anyhow::Result<PathBuf> {
    let candidates: &[&str] = if is_cxx {
        &["c++", "g++", "clang++"]
    } else {
        &["cc", "gcc", "clang"]
    };
    let Some(path_val) = path_env.filter(|s| !s.is_empty()) else {
        anyhow::bail!(
            "failed to locate real {} compiler: PATH is empty",
            if is_cxx { "C++" } else { "C" }
        );
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(path_val).collect();
    for name in candidates {
        for dir in &dirs {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(dir)
            } else {
                dir.clone()
            };
            let candidate = lexical_normalize(&base.join(name));
            if is_executable_file(&candidate)
                && !is_wrapper_compiler_path(&candidate, client_bin_dir, self_exe)
            {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!(
        "failed to locate real {} compiler on PATH (tried {})",
        if is_cxx { "C++" } else { "C" },
        candidates.join(", ")
    )
}

fn is_rejected_output_path(val: &str) -> bool {
    val.is_empty()
        || val == "-"
        || val == "/dev/null"
        || val.starts_with("/dev/")
        || val.eq_ignore_ascii_case("nul")
}

fn is_rejected_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-E" | "-M"
            | "-MM"
            | "-fsyntax-only"
            | "-S"
            | "-save-temps"
            | "-emit-llvm"
            | "-ftime-trace"
            | "--coverage"
            | "-ftest-coverage"
            | "-Xpreprocessor"
            | "-include-pch"
            | "-gsplit-dwarf"
            | "--version"
            | "-v"
            | "-###"
            | "-dumpmachine"
            | "-dumpversion"
            | "-B"
            | "--sysroot"
    ) || arg.starts_with("-save-temps=")
        || arg.starts_with("-fcoverage-")
        || arg.starts_with("-fprofile-")
        || arg.starts_with("-gsplit-dwarf=")
        || arg.starts_with("-Wp,")
        || arg.starts_with("-include-pch")
        || arg.starts_with("-fmodules")
        || arg.starts_with("-fmodule-")
        || arg.starts_with("-B")
        || arg.starts_with("-specs=")
        || arg.starts_with("--sysroot=")
}

fn parse_supported_x_lang(lang: &str) -> Option<&'static str> {
    match lang {
        "c" => Some("c"),
        "c++" => Some("c++"),
        "objective-c" => Some("objective-c"),
        "objective-c++" => Some("objective-c++"),
        _ => None,
    }
}

fn is_pure_dotted_version(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn extract_macos_deployment_flag(arg: &str) -> Option<&str> {
    if let Some(ver) = arg
        .strip_prefix("-mmacosx-version-min=")
        .or_else(|| arg.strip_prefix("-mmacos-version-min="))
        .or_else(|| arg.strip_prefix("-mtargetos=macos"))
    {
        return is_pure_dotted_version(ver).then_some(ver);
    }
    None
}

fn is_darwin_deployment_cli_flag(arg: &str) -> bool {
    arg.starts_with("-mmacosx-version-min=")
        || arg.starts_with("-mmacos-version-min=")
        || arg.starts_with("-mtargetos=macos")
}

/// Returns `true` when `input_path` is an ephemeral configure/CMake feature-probe
/// source file (`conftest.*`, `CMakeTmp`, or `cmTC_*`) that should always pass
/// through directly to the local compiler.
fn is_ephemeral_probe_input(input_path: &Path) -> bool {
    if input_path
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "conftest")
    {
        return true;
    }
    input_path.components().any(|comp| {
        comp.as_os_str()
            .to_str()
            .is_some_and(|s| s == "CMakeTmp" || s.starts_with("cmTC_"))
    })
}

/// Classifies a C/C++/Objective-C compiler invocation as eligible for `-E`
/// preprocessed caching / remote execution or pass-through to the real local compiler.
pub fn classify_cc_args(
    args: &[String],
    is_cxx: bool,
    env: &HashMap<String, String>,
) -> CcClassification {
    if env.get("DEPENDENCIES_OUTPUT").is_some_and(|v| !v.is_empty())
        || env.get("SUNPRO_DEPENDENCIES").is_some_and(|v| !v.is_empty())
    {
        return CcClassification::PassThrough("dependency output env var set");
    }

    let mut saw_c = false;
    let mut output_path: Option<PathBuf> = None;
    let mut input_paths: Vec<PathBuf> = Vec::new();
    let mut explicit_lang: Option<&str> = None;
    let mut has_md_or_mmd = false;
    let mut depfile_path: Option<PathBuf> = None;
    let mut has_mt_or_mq = false;
    let mut debuginfo_enabled = false;
    let mut explicit_target: Option<String> = None;
    let mut explicit_arch: Option<String> = None;
    let mut cli_deployment_target: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg.starts_with('@') {
            return CcClassification::PassThrough("response file");
        }
        if arg == "-" {
            return CcClassification::PassThrough("stdin input");
        }
        if arg == "--" {
            return CcClassification::PassThrough("double dash");
        }
        if is_rejected_flag(arg) {
            return CcClassification::PassThrough("unsupported compiler flag");
        }

        if arg == "-o" {
            let Some(val) = args.get(i + 1) else {
                return CcClassification::PassThrough("dangling flag value");
            };
            if is_rejected_output_path(val) {
                return CcClassification::PassThrough("rejected output path");
            }
            if output_path.is_some() {
                return CcClassification::PassThrough("duplicate -o");
            }
            output_path = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-o") {
            if is_rejected_output_path(val) {
                return CcClassification::PassThrough("rejected output path");
            }
            if output_path.is_some() {
                return CcClassification::PassThrough("duplicate -o");
            }
            output_path = Some(PathBuf::from(val));
            i += 1;
            continue;
        }

        if arg == "-MF" {
            let Some(val) = args.get(i + 1) else {
                return CcClassification::PassThrough("dangling flag value");
            };
            depfile_path = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-MF") {
            depfile_path = Some(PathBuf::from(val));
            i += 1;
            continue;
        }

        if arg == "-MT" || arg == "-MQ" {
            if i + 1 >= args.len() {
                return CcClassification::PassThrough("dangling flag value");
            }
            has_mt_or_mq = true;
            i += 2;
            continue;
        }
        if (arg.starts_with("-MT") && arg.len() > 3) || (arg.starts_with("-MQ") && arg.len() > 3) {
            has_mt_or_mq = true;
            i += 1;
            continue;
        }

        if arg == "-MD" || arg == "-MMD" {
            has_md_or_mmd = true;
            i += 1;
            continue;
        }

        if arg == "-x" {
            let Some(lang) = args.get(i + 1).map(String::as_str) else {
                return CcClassification::PassThrough("dangling flag value");
            };
            let Some(canon) = parse_supported_x_lang(lang) else {
                return CcClassification::PassThrough("unsupported -x language");
            };
            explicit_lang = Some(canon);
            i += 2;
            continue;
        }
        if let Some(lang) = arg.strip_prefix("-x") {
            let Some(canon) = parse_supported_x_lang(lang) else {
                return CcClassification::PassThrough("unsupported -x language");
            };
            explicit_lang = Some(canon);
            i += 1;
            continue;
        }

        // Must run BEFORE SEPARATE_VALUE_FLAGS so -arch/-target/--target are recorded.
        if arg == "-arch" {
            let Some(val) = args.get(i + 1) else {
                return CcClassification::PassThrough("dangling flag value");
            };
            if explicit_arch.is_some() {
                return CcClassification::PassThrough("universal multi-arch build");
            }
            explicit_arch = Some(val.clone());
            i += 2;
            continue;
        }
        if arg == "-target" || arg == "--target" {
            let Some(val) = args.get(i + 1) else {
                return CcClassification::PassThrough("dangling flag value");
            };
            explicit_target = Some(val.clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            if val.is_empty() {
                return CcClassification::PassThrough("empty --target value");
            }
            explicit_target = Some(val.to_string());
            i += 1;
            continue;
        }

        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            if i + 1 >= args.len() {
                return CcClassification::PassThrough("dangling flag value");
            }
            i += 2;
            continue;
        }

        if arg == "-c" {
            saw_c = true;
            i += 1;
            continue;
        }

        if let Some(ver) = extract_macos_deployment_flag(arg) {
            cli_deployment_target = Some(ver.to_string());
            i += 1;
            continue;
        }

        if arg.starts_with("-g") {
            if arg != "-gz" && !arg.starts_with("-gz=") {
                debuginfo_enabled = !matches!(arg, "-g0" | "-gnone");
            }
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            i += 1;
            continue;
        }

        input_paths.push(PathBuf::from(arg));
        i += 1;
    }

    if !saw_c {
        return CcClassification::PassThrough("missing -c");
    }
    let Some(output_path) = output_path else {
        return CcClassification::PassThrough("missing -o");
    };
    if input_paths.len() != 1 {
        return CcClassification::PassThrough("expected single input file");
    }
    let input_path = input_paths.into_iter().next().expect("checked len == 1");
    let ext = input_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if !matches!(ext, "c" | "cc" | "cpp" | "cxx" | "C" | "m" | "mm") {
        return CcClassification::PassThrough("non-C/C++ input extension");
    }
    if is_ephemeral_probe_input(&input_path) {
        return CcClassification::PassThrough("ephemeral configure probe");
    }
    if has_md_or_mmd && depfile_path.is_none() {
        return CcClassification::PassThrough("-MD/-MMD without -MF");
    }

    let language_mode = if let Some(lang) = explicit_lang {
        lang.to_string()
    } else if ext == "m" {
        if is_cxx {
            "objective-c++".to_string()
        } else {
            "objective-c".to_string()
        }
    } else if ext == "mm" {
        "objective-c++".to_string()
    } else if is_cxx || ext != "c" {
        "c++".to_string()
    } else {
        "c".to_string()
    };

    let deployment_target = cli_deployment_target.or_else(|| {
        env.get("MACOSX_DEPLOYMENT_TARGET")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    });

    CcClassification::Eligible(CcInvocation {
        input_path,
        output_path,
        language_mode,
        depfile_path,
        has_mt_or_mq,
        debuginfo_enabled,
        explicit_target,
        explicit_arch,
        deployment_target,
    })
}

async fn run_probe_cmd(
    real_compiler: &Path,
    args: &[&str],
    cwd: &Path,
) -> anyhow::Result<std::process::Output> {
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd.output().await.with_context(|| {
        format!(
            "failed to run compiler probe {} {}",
            real_compiler.display(),
            args.join(" ")
        )
    })
}

fn should_resolve_via_xcrun(path: &Path) -> bool {
    let normalized = lexical_normalize(path);
    matches!(
        normalized.to_str(),
        Some("/usr/bin/cc" | "/usr/bin/c++" | "/usr/bin/clang" | "/usr/bin/clang++")
    )
}

async fn resolve_macos_xcrun_compiler(real_compiler: &Path, language_mode: &str) -> PathBuf {
    if !cfg!(target_os = "macos") || !should_resolve_via_xcrun(real_compiler) {
        return real_compiler.to_path_buf();
    }
    let is_cxx_tool = matches!(
        real_compiler.file_name().and_then(|n| n.to_str()),
        Some("c++" | "clang++")
    ) || matches!(language_mode, "c++" | "objective-c++");
    let tool = if is_cxx_tool { "clang++" } else { "clang" };
    let mut cmd = tokio::process::Command::new("xcrun");
    cmd.args(["--find", tool])
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match cmd.output().await {
        Ok(out) if out.status.success() => {
            let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if resolved.is_empty() {
                real_compiler.to_path_buf()
            } else {
                PathBuf::from(resolved)
            }
        }
        _ => real_compiler.to_path_buf(),
    }
}

fn compiler_probe_cache_key(real_compiler: &Path, language_mode: &str) -> anyhow::Result<String> {
    let canon = std::fs::canonicalize(real_compiler).unwrap_or_else(|_| real_compiler.to_path_buf());
    let meta = std::fs::metadata(&canon)
        .with_context(|| format!("failed to stat compiler {}", canon.display()))?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(format!(
        "{}\t{}\t{}\t{}",
        canon.display(),
        language_mode,
        mtime_ns,
        meta.len()
    ))
}

fn write_json_cache_atomic<T: serde::Serialize>(
    cache_path: &Path,
    tmp_prefix: &str,
    map: &HashMap<String, T>,
) -> anyhow::Result<()> {
    let parent = cache_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("probe cache path {} has no parent", cache_path.display()))?;
    std::fs::create_dir_all(parent)?;
    let encoded = serde_json::to_vec(map)?;
    let tmp_path = parent.join(format!(
        "{tmp_prefix}.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let write_res = (|| -> anyhow::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&encoded)?;
        f.flush()?;
        drop(f);
        std::fs::rename(&tmp_path, cache_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Probes compiler identity (`--version`, `-dumpmachine`, `-dM -E`,
/// `-fdebug-prefix-map`, and `-fmacro-prefix-map` support) with an atomic JSON
/// disk cache under `<data_dir>/client/cc_probe_cache.json`.
pub async fn probe_compiler_identity(
    config: &Config,
    real_compiler: &Path,
    language_mode: &str,
    cwd: &Path,
) -> anyhow::Result<CompilerIdentity> {
    let cache_path = config
        .resolved_data_dir()
        .join("client")
        .join("cc_probe_cache.json");
    let probe_key_compiler = resolve_macos_xcrun_compiler(real_compiler, language_mode).await;
    let cache_key = compiler_probe_cache_key(&probe_key_compiler, language_mode)?;

    let mut cache_map: HashMap<String, CompilerIdentity> = match std::fs::read(&cache_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => HashMap::new(),
    };
    if let Some(hit) = cache_map.get(&cache_key) {
        return Ok(hit.clone());
    }

    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let defs_args = ["-dM", "-E", "-x", language_mode, null_device];
    let dbg_args = [
        "-fdebug-prefix-map=/a=/b",
        "-x",
        language_mode,
        "-fsyntax-only",
        null_device,
    ];
    let macro_args = [
        "-fmacro-prefix-map=/a=/b",
        "-x",
        language_mode,
        "-fsyntax-only",
        null_device,
    ];
    let (ver_out, mach_out, defs_out, dbg_out, macro_out) = tokio::try_join!(
        run_probe_cmd(real_compiler, &["--version"], cwd),
        run_probe_cmd(real_compiler, &["-dumpmachine"], cwd),
        run_probe_cmd(real_compiler, &defs_args, cwd),
        run_probe_cmd(real_compiler, &dbg_args, cwd),
        run_probe_cmd(real_compiler, &macro_args, cwd),
    )?;

    anyhow::ensure!(
        ver_out.status.success(),
        "{} --version exited with {:?}",
        real_compiler.display(),
        ver_out.status.code()
    );
    anyhow::ensure!(
        mach_out.status.success(),
        "{} -dumpmachine exited with {:?}",
        real_compiler.display(),
        mach_out.status.code()
    );
    anyhow::ensure!(
        defs_out.status.success(),
        "{} -dM -E exited with {:?}",
        real_compiler.display(),
        defs_out.status.code()
    );

    let identity = CompilerIdentity {
        version_banner: String::from_utf8_lossy(&ver_out.stdout).trim().to_string(),
        target_triple: String::from_utf8_lossy(&mach_out.stdout).trim().to_string(),
        default_defines_digest: blake3::hash(&defs_out.stdout).to_hex().to_string(),
        supports_debug_prefix_map: dbg_out.status.success(),
        supports_macro_prefix_map: macro_out.status.success(),
    };

    cache_map.insert(cache_key, identity.clone());
    if let Err(err) = write_json_cache_atomic(&cache_path, ".cc_probe_cache.json.tmp", &cache_map) {
        tracing::debug!(
            error = %err,
            path = %cache_path.display(),
            "failed to persist cc_probe_cache.json (continuing)"
        );
    }

    Ok(identity)
}

fn env_lookup_ci<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(String::as_str).or_else(|| {
        if cfg!(windows) {
            env.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.as_str())
        } else {
            None
        }
    })
}

fn is_hex_hash(s: &str) -> bool {
    s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn starts_with_major_minor_version(ver: &str) -> bool {
    let bytes = ver.as_bytes();
    let major_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    major_len > 0
        && bytes.get(major_len) == Some(&b'.')
        && bytes.get(major_len + 1).is_some_and(u8::is_ascii_digit)
}

/// Returns true iff:
/// - `env_key` starts with `"DEP_"`, has `env_key.len() > 4`, and every byte of
///   `env_key` satisfies `b.is_ascii_alphanumeric() || b == b'_' || b == b'-'`;
/// - `value` is non-empty, contains neither `'\0'` nor `'='`, is absolute
///   (`Path::new(value).is_absolute()`), and contains no `Component::ParentDir`;
/// - after `lexical_normalize(Path::new(value))`, the `Component::Normal` UTF-8
///   segments (`normal_segs`) match at least one of:
///   1. Cargo `< 1.100` build dir: exists `i >= 1` with `normal_segs[i] == "build"`
///      and `normal_segs.get(i + 1)` splitting via `rsplit_once('-')` into
///      `(!pkg.is_empty(), hash)` where `hash.len() >= 8 && hash.bytes().all(|b| b.is_ascii_hexdigit())`;
///   2. Cargo `>= 1.100` build dir: exists `i >= 1` with `normal_segs[i] == "build"`,
///      non-empty `normal_segs[i + 1]`, and `normal_segs[i + 2]` matching hex hash
///      (`len >= 8 && all is_ascii_hexdigit`);
///   3. Immutable crates.io registry dir: exists `i` with
///      `normal_segs.get(i..i + 2) == Some(&["registry", "src"])`, non-empty
///      `normal_segs[i + 2]`, and `normal_segs[i + 3]` having a `'-'` split into
///      `(!crate_name.is_empty(), ver)` where `ver` starts with `<ascii_digit>+.<ascii_digit>+`
///      (accepts both `zstd-sys-2.0.0` and pre-release `foo-sys-1.0.0-alpha.1` while rejecting `foo-bar`).
pub fn is_relocatable_dep_root_env(env_key: &str, value: &str) -> bool {
    if !env_key.starts_with("DEP_")
        || env_key.len() <= 4
        || !env_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    if value.is_empty() || value.contains('\0') || value.contains('=') {
        return false;
    }
    let path = Path::new(value);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let norm = lexical_normalize(path);
    let mut normal_segs = Vec::new();
    for comp in norm.components() {
        if let std::path::Component::Normal(seg) = comp {
            let Some(s) = seg.to_str() else {
                return false;
            };
            normal_segs.push(s);
        }
    }

    for i in 1..normal_segs.len() {
        if normal_segs[i] == "build" {
            if let Some(pkg_hash) = normal_segs.get(i + 1)
                && let Some((pkg, hash)) = pkg_hash.rsplit_once('-')
                && !pkg.is_empty()
                && is_hex_hash(hash)
            {
                return true;
            }
            if let (Some(pkg), Some(hash)) = (normal_segs.get(i + 1), normal_segs.get(i + 2))
                && !pkg.is_empty()
                && is_hex_hash(hash)
            {
                return true;
            }
        }
    }

    for i in 0..normal_segs.len() {
        if normal_segs.get(i..i + 2) == Some(&["registry", "src"][..])
            && normal_segs.get(i + 2).is_some_and(|reg| !reg.is_empty())
            && let Some(crate_ver) = normal_segs.get(i + 3)
            && crate_ver.match_indices('-').any(|(idx, _)| {
                let crate_name = &crate_ver[..idx];
                let ver = &crate_ver[idx + 1..];
                !crate_name.is_empty() && starts_with_major_minor_version(ver)
            })
        {
            return true;
        }
    }

    false
}

fn register_root_candidate(
    map: &mut HashMap<String, (usize, Cow<'static, str>)>,
    path: &Path,
    prio: usize,
    placeholder: Cow<'static, str>,
) {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return;
    }
    map.entry(trimmed.to_string())
        .or_insert((prio, placeholder));
}

/// Builds the priority-ordered, deduplicated, longest-first path normalization
/// root table for `#line` rewriting, `-fdebug-prefix-map`/`-fmacro-prefix-map`,
/// and cache-key framing.
pub fn build_normalization_roots(
    cwd: &Path,
    env: &HashMap<String, String>,
) -> Vec<(String, Cow<'static, str>)> {
    let sources: [(usize, &'static str, Option<&str>); 5] = [
        (0, "/__mr_out__", env_lookup_ci(env, "OUT_DIR")),
        (
            1,
            "/__mr_target__",
            env_lookup_ci(env, "CARGO_TARGET_DIR"),
        ),
        (
            2,
            "/__mr_manifest__",
            env_lookup_ci(env, "CARGO_MANIFEST_DIR"),
        ),
        (
            3,
            "/__mr_cargo_home__",
            env_lookup_ci(env, "CARGO_HOME"),
        ),
        (4, "/__mr_cwd__", Some("")),
    ];

    let mut dedup: HashMap<String, (usize, Cow<'static, str>)> = HashMap::new();
    for (prio, placeholder, maybe_val) in sources {
        let base_path = match (prio, maybe_val) {
            (4, _) => lexical_normalize(cwd),
            (_, Some(val)) if !val.is_empty() => lexical_normalize(&cwd.join(val)),
            _ => continue,
        };
        let ph = Cow::Borrowed(placeholder);
        register_root_candidate(&mut dedup, &base_path, prio, ph.clone());
        if let Ok(canon) = crate::platform::canonicalize_clean(&base_path)
            && canon != base_path
        {
            register_root_candidate(&mut dedup, &canon, prio, ph);
        }
    }

    let mut dep_entries: Vec<(&str, &str)> = env
        .iter()
        .filter(|(k, v)| is_relocatable_dep_root_env(k, v))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    dep_entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
    for (k, v) in dep_entries {
        let ph: Cow<'static, str> = Cow::Owned(format!("/__mr_dep_{k}__"));
        let base_path = lexical_normalize(Path::new(v));
        register_root_candidate(&mut dedup, &base_path, 5, ph.clone());
        if let Ok(canon) = crate::platform::canonicalize_clean(&base_path)
            && canon != base_path
        {
            register_root_candidate(&mut dedup, &canon, 5, ph);
        }
    }

    let mut entries: Vec<(String, usize, Cow<'static, str>)> = dedup
        .into_iter()
        .map(|(root, (prio, ph))| (root, prio, ph))
        .collect();
    entries.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    entries
        .into_iter()
        .map(|(root, _prio, ph)| (root, ph))
        .collect()
}

fn rewrite_path_with_roots(
    path: &str,
    roots: &[(String, Cow<'static, str>)],
) -> Option<String> {
    for (root, placeholder) in roots {
        if let Some(rest) = path.strip_prefix(root.as_str())
            && (rest.is_empty() || rest.starts_with('/'))
        {
            return Some(format!("{placeholder}{rest}"));
        }
    }
    None
}

fn find_first_quoted_span(line: &[u8]) -> Option<(usize, usize)> {
    let start = line.iter().position(|&b| b == b'"')?;
    let mut idx = start + 1;
    while idx < line.len() {
        match line[idx] {
            b'\\' => idx += 2,
            b'"' => return Some((start, idx)),
            _ => idx += 1,
        }
    }
    None
}

/// Normalizes `# <line> "<path>"` and `#line <line> "<path>"` directives in
/// preprocessed output against `roots` at path boundaries, keeping line numbers
/// and trailing flags intact.
pub fn normalize_preprocessed_lines(
    raw: &[u8],
    roots: &[(String, Cow<'static, str>)],
) -> Vec<u8> {
    if roots.is_empty() || raw.is_empty() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let is_hash_line =
            (line.starts_with(b"# ") && line.get(2).is_some_and(u8::is_ascii_digit))
                || line.starts_with(b"#line ");
        if is_hash_line
            && let Some((q_start, q_end)) = find_first_quoted_span(line)
            && let Ok(quoted_str) = std::str::from_utf8(&line[q_start + 1..q_end])
        {
            let candidate: Cow<'_, str> =
                if quoted_str.starts_with('/') && quoted_str.contains("/..") {
                    Cow::Owned(
                        lexical_normalize(Path::new(quoted_str))
                            .to_string_lossy()
                            .into_owned(),
                    )
                } else {
                    Cow::Borrowed(quoted_str)
                };
            if let Some(rewritten) = rewrite_path_with_roots(&candidate, roots) {
                out.extend_from_slice(&line[..q_start + 1]);
                out.extend_from_slice(rewritten.as_bytes());
                out.extend_from_slice(&line[q_end..]);
                continue;
            }
        }
        out.extend_from_slice(line);
    }
    out
}

/// Builds the `-E -Wdate-time` preprocessor argument vector from `args` (stripping
/// `-o`, `-w`, and `-Wno-date-time`, adding `-MT <obj>` when `-MD`/`-MMD` is
/// used without `-MT`/`-MQ`, and appending `-fmacro-prefix-map` rules when
/// `supports_macro_prefix_map` is true).
pub fn build_preprocess_args(
    args: &[String],
    inv: &CcInvocation,
    supports_macro_prefix_map: bool,
    roots: &[(String, Cow<'static, str>)],
) -> Vec<String> {
    let mut out = Vec::with_capacity(
        args.len()
            + 4
            + if supports_macro_prefix_map {
                roots.len()
            } else {
                0
            },
    );
    let mut has_md_or_mmd = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-c" {
            out.push("-E".to_string());
            i += 1;
            continue;
        }
        if arg == "-o" {
            i += 2;
            continue;
        }
        if arg.starts_with("-o") && arg.len() > 2 {
            i += 1;
            continue;
        }
        if arg == "-w" || arg == "-Wno-date-time" {
            i += 1;
            continue;
        }
        if arg == "-MD" || arg == "-MMD" {
            has_md_or_mmd = true;
            out.push(args[i].clone());
            i += 1;
            continue;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            out.push(args[i].clone());
            if let Some(val) = args.get(i + 1) {
                out.push(val.clone());
            }
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out.push("-Wdate-time".to_string());
    if has_md_or_mmd && !inv.has_mt_or_mq {
        out.push("-MT".to_string());
        out.push(inv.output_path.to_string_lossy().into_owned());
    }
    if supports_macro_prefix_map {
        // Shortest root first, longest root last (GCC applies the last matching rule).
        for (root, placeholder) in roots.iter().rev() {
            out.push(format!("-fmacro-prefix-map={root}={placeholder}"));
        }
    }
    out
}

fn stderr_mentions_date_time(stderr: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    lower.contains("__date__")
        || lower.contains("__time__")
        || lower.contains("__timestamp__")
        || lower.contains("-wdate-time")
        || lower.contains("[wdate-time]")
}

enum PreprocessOutcome {
    Ready(Vec<u8>),
    Bypass(&'static str),
}

async fn run_preprocess(
    real_compiler: &Path,
    args: &[String],
    inv: &CcInvocation,
    cwd: &Path,
    supports_macro_prefix_map: bool,
    roots: &[(String, Cow<'static, str>)],
    prepend_flags: &[&str],
) -> PreprocessOutcome {
    let base_pp_args = build_preprocess_args(args, inv, supports_macro_prefix_map, roots);
    let pp_args: Vec<String> = if prepend_flags.is_empty() {
        base_pp_args
    } else {
        let mut combined = Vec::with_capacity(prepend_flags.len() + base_pp_args.len());
        combined.extend(prepend_flags.iter().map(|s| (*s).to_string()));
        combined.extend(base_pp_args);
        combined
    };
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.args(&pp_args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = match cmd.output().await {
        Ok(o) => o,
        Err(err) => {
            tracing::warn!(error = %err, "failed to run -E preprocessor; falling back locally");
            return PreprocessOutcome::Bypass("preprocess spawn error");
        }
    };
    if !out.status.success() {
        return PreprocessOutcome::Bypass("preprocess exited non-zero");
    }
    if stderr_mentions_date_time(&out.stderr) {
        return PreprocessOutcome::Bypass("date/time macro detected");
    }
    PreprocessOutcome::Ready(out.stdout)
}

fn normalize_prefix_map_arg(arg: &str, roots: &[(String, Cow<'static, str>)]) -> String {
    for prefix in ["-fdebug-prefix-map=", "-ffile-prefix-map="] {
        if let Some(rest) = arg.strip_prefix(prefix)
            && let Some((old, new)) = rest.split_once('=')
        {
            let candidate: Cow<'_, str> = if old.starts_with('/') && old.contains("/..") {
                Cow::Owned(
                    lexical_normalize(Path::new(old))
                        .to_string_lossy()
                        .into_owned(),
                )
            } else {
                Cow::Borrowed(old)
            };
            if let Some(rewritten_old) = rewrite_path_with_roots(&candidate, roots) {
                return format!("{prefix}{rewritten_old}={new}");
            }
        }
    }
    arg.to_string()
}

fn normalize_compile_flags_and_placeholders(
    args: &[String],
    inv: &CcInvocation,
    roots: &[(String, Cow<'static, str>)],
) -> (Vec<String>, Vec<Cow<'static, str>>) {
    let mut normalized = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();

        // 1. 0-arg boolean stripped flags (skip 1 token only).
        if matches!(arg, "-MD" | "-MMD" | "-MP") || arg.starts_with("-fmacro-prefix-map=") {
            i += 1;
            continue;
        }

        // 2. Value-taking stripped flags: exact separate-token match BEFORE attached prefix match.
        if STRIPPED_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if STRIPPED_VALUE_FLAGS
            .iter()
            .any(|flag| arg.starts_with(flag) && arg.len() > flag.len())
        {
            i += 1;
            continue;
        }

        // 3. Non-stripped value-taking flags: emit both tokens verbatim.
        if NON_STRIPPED_VALUE_FLAGS.contains(&arg) {
            normalized.push(args[i].clone());
            if let Some(val) = args.get(i + 1) {
                normalized.push(val.clone());
            }
            i += 2;
            continue;
        }

        // Positional source input token (not starting with '-') is omitted because
        // preprocessed source + #line directives already represent it canonically.
        if !arg.starts_with('-') {
            i += 1;
            continue;
        }

        normalized.push(normalize_prefix_map_arg(arg, roots));
        i += 1;
    }

    let debug_prefix_placeholders = if inv.debuginfo_enabled {
        let mut placeholders: Vec<Cow<'static, str>> = CANONICAL_PLACEHOLDER_ORDER
            .iter()
            .copied()
            .filter(|&ph| roots.iter().any(|(_, root_ph)| root_ph.as_ref() == ph))
            .map(Cow::Borrowed)
            .collect();
        let mut dep_placeholders: Vec<Cow<'static, str>> = roots
            .iter()
            .filter_map(|(_, ph)| ph.starts_with("/__mr_dep_").then(|| ph.clone()))
            .collect();
        dep_placeholders.sort_unstable();
        dep_placeholders.dedup();
        placeholders.extend(dep_placeholders);
        placeholders
    } else {
        Vec::new()
    };

    (normalized, debug_prefix_placeholders)
}

fn write_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    write_u64(h, s.len() as u64);
    h.update(s.as_bytes());
}

/// Computes the deterministic BLAKE3 hex cache key for an eligible C/C++ compile.
pub fn compute_cc_cache_key(
    args: &[String],
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    roots: &[(String, Cow<'static, str>)],
    env: &HashMap<String, String>,
    normalized_preprocessed: &[u8],
) -> String {
    let (normalized_compile_flags, debug_prefix_placeholders) =
        normalize_compile_flags_and_placeholders(args, inv, roots);

    let mut h = blake3::Hasher::new();
    write_str(&mut h, CC_CACHE_KEY_DOMAIN);
    write_str(&mut h, &identity.version_banner);
    write_str(&mut h, &identity.target_triple);
    write_str(&mut h, &identity.default_defines_digest);
    write_str(&mut h, &inv.language_mode);
    write_str(&mut h, "macro-prefix-map");
    h.update(&[u8::from(identity.supports_macro_prefix_map)]);

    write_u64(&mut h, normalized_compile_flags.len() as u64);
    for flag in &normalized_compile_flags {
        write_str(&mut h, flag);
    }

    write_u64(&mut h, debug_prefix_placeholders.len() as u64);
    for ph in &debug_prefix_placeholders {
        write_str(&mut h, ph);
    }

    for &var in POST_PREPROCESS_ENV_VARS {
        write_str(&mut h, var);
        match env.get(var) {
            Some(val) => {
                h.update(&[1]);
                write_str(&mut h, val);
            }
            None => {
                h.update(&[0]);
            }
        }
    }

    let pp_hash = blake3::hash(normalized_preprocessed);
    h.update(pp_hash.as_bytes());
    h.finalize().to_hex().to_string()
}

fn normalize_darwin_triple(raw: &str) -> Option<(&'static str, Option<String>)> {
    let rest = raw
        .strip_prefix("arm64-apple-")
        .or_else(|| raw.strip_prefix("aarch64-apple-"))?;
    if let Some(darwin_ver) = rest.strip_prefix("darwin") {
        if darwin_ver.is_empty() {
            return Some(("aarch64-apple-darwin", None));
        }
        if !is_pure_dotted_version(darwin_ver) {
            return None;
        }
        let major: u32 = darwin_ver.split('.').next()?.parse().ok()?;
        let inferred = (major >= 20).then(|| format!("{}.0", major - 9));
        return Some(("aarch64-apple-darwin", inferred));
    }
    if let Some(macos_ver) = rest
        .strip_prefix("macosx")
        .or_else(|| rest.strip_prefix("macos"))
    {
        if macos_ver.is_empty() {
            return Some(("aarch64-apple-darwin", None));
        }
        if !is_pure_dotted_version(macos_ver) {
            return None;
        }
        return Some(("aarch64-apple-darwin", Some(macos_ver.to_string())));
    }
    None
}

fn normalize_linux_host_triple(raw: &str) -> Option<&'static str> {
    if matches!(raw, "x86_64-linux-gnu" | "x86_64-redhat-linux")
        || (raw.starts_with("x86_64-") && raw.ends_with("-linux-gnu"))
    {
        Some("x86_64-unknown-linux-gnu")
    } else if matches!(raw, "aarch64-linux-gnu" | "aarch64-redhat-linux")
        || (raw.starts_with("aarch64-") && raw.ends_with("-linux-gnu"))
    {
        Some("aarch64-unknown-linux-gnu")
    } else {
        None
    }
}

fn is_gcc_compiler_banner(version_banner: &str) -> bool {
    let lower = version_banner.to_ascii_lowercase();
    !lower.contains("clang")
        && (lower.contains("gcc")
            || lower.contains("g++")
            || lower.contains("free software foundation"))
}

fn is_c_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

/// Returns `true` iff `ident` appears as a whole C identifier token in `haystack`.
fn contains_c_ident(haystack: &[u8], ident: &[u8]) -> bool {
    if ident.is_empty() || haystack.len() < ident.len() {
        return false;
    }
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].windows(ident.len()).position(|w| w == ident) {
        let start = pos + rel;
        let end = start + ident.len();
        let left_ok = start == 0 || !is_c_ident_byte(haystack[start - 1]);
        let right_ok = end == haystack.len() || !is_c_ident_byte(haystack[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Returns `true` if `haystack` already contains an explicit `typedef ... <ident>;`
/// declaration on a single statement (e.g. from C++ or custom compat headers).
fn has_existing_typedef_for_ident(haystack: &[u8], ident: &[u8]) -> bool {
    // Look for whole-token `typedef` followed by ASCII whitespace and within 64 bytes
    // (without `;`) by whole-token `ident` + optional whitespace + `;`.
    let needle = b"typedef";
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].windows(needle.len()).position(|w| w == needle) {
        let start = pos + rel;
        let after_kw = start + needle.len();
        let left_ok = start == 0 || !is_c_ident_byte(haystack[start - 1]);
        let right_ws = haystack
            .get(after_kw)
            .is_some_and(u8::is_ascii_whitespace);
        if left_ok && right_ws {
            let window_end = (after_kw + 64).min(haystack.len());
            let slice = &haystack[after_kw..window_end];
            if let Some(semi) = slice.iter().position(|&b| b == b';') {
                let stmt = &slice[..semi];
                let trimmed_end = stmt
                    .iter()
                    .rposition(|b| !b.is_ascii_whitespace())
                    .map(|i| i + 1)
                    .unwrap_or(0);
                let trimmed = &stmt[..trimmed_end];
                if trimmed.len() >= ident.len()
                    && trimmed.ends_with(ident)
                    && (trimmed.len() == ident.len()
                        || !is_c_ident_byte(trimmed[trimmed.len() - ident.len() - 1]))
                {
                    return true;
                }
            }
        }
        pos = start + 1;
    }
    false
}

/// Builds a single-line `__extension__ typedef` compatibility preamble for Linux C
/// translation units preprocessed by GCC whose glibc headers emit GCC-only TS 18661-3
/// keywords (`_Float32`, `_Float64`, `_Float32x`, `_Float64x`, `_Float128`) rejected
/// by Clang in `-x cpp-output` mode. Emitted before line 1 (`# 1 "..."`) so all
/// subsequent line numbers in diagnostics and DWARF debug info remain unchanged.
fn build_gcc_to_clang_compat_preamble(
    target_triple: &str,
    language: &str,
    normalized_preprocessed: &[u8],
) -> Vec<u8> {
    if language != "c" {
        return Vec::new();
    }
    let f128_typedef: &[u8] = match target_triple {
        "x86_64-unknown-linux-gnu" => b"__extension__ typedef __float128 _Float128;",
        "aarch64-unknown-linux-gnu" => b"__extension__ typedef long double _Float128;",
        _ => return Vec::new(),
    };
    let specs: &[(&[u8], &[u8])] = &[
        (b"_Float32", b"__extension__ typedef float _Float32;"),
        (b"_Float64", b"__extension__ typedef double _Float64;"),
        (b"_Float32x", b"__extension__ typedef double _Float32x;"),
        (b"_Float64x", b"__extension__ typedef long double _Float64x;"),
        (b"_Float128", f128_typedef),
    ];
    let mut out = Vec::new();
    for &(ident, decl) in specs {
        if contains_c_ident(normalized_preprocessed, ident)
            && !has_existing_typedef_for_ident(normalized_preprocessed, ident)
        {
            if !out.is_empty() {
                out.push(b' ');
            }
            out.extend_from_slice(decl);
        }
    }
    if !out.is_empty() {
        out.push(b'\n');
    }
    out
}

fn has_explicit_std_flag(flags: &[String]) -> bool {
    flags
        .iter()
        .any(|f| f == "-ansi" || f.starts_with("-std=") || f.starts_with("--std="))
}

/// Returns `true` iff `needle` appears in `input` on a non-`#define` line.
///
/// Under `-g3` (used by e.g. `tikv-jemalloc-sys`), `gcc -E` dumps every `#define` from
/// system headers (including `#define __va_arg_pack() __builtin_va_arg_pack ()` from glibc
/// `<sys/cdefs.h>`) even when `_FORTIFY_SOURCE=0` eliminates every executable call. Because
/// remote Clang compiles with `-x cpp-output` / `-x c++-cpp-output` and ignores `#define`
/// directives, scanning `#define` lines causes false-positive local fallbacks.
fn contains_non_define_subslice(input: &[u8], needle: &[u8]) -> bool {
    if !contains_subslice(input, needle) {
        return false;
    }
    let mut in_continued_define = false;
    for raw_line in input.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let ends_with_backslash = line
            .iter()
            .rev()
            .find(|&&b| !matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c'))
            == Some(&b'\\');
        if in_continued_define {
            in_continued_define = ends_with_backslash;
            continue;
        }
        let trimmed_start = {
            let mut s = line;
            while let Some((&first, rest)) = s.split_first() {
                if matches!(first, b' ' | b'\t' | b'\x0b' | b'\x0c') {
                    s = rest;
                } else {
                    break;
                }
            }
            s
        };
        if let Some(after_hash) = trimmed_start.strip_prefix(b"#") {
            let mut rest = after_hash;
            while let Some((&first, tail)) = rest.split_first() {
                if matches!(first, b' ' | b'\t' | b'\x0b' | b'\x0c') {
                    rest = tail;
                } else {
                    break;
                }
            }
            if let Some(after_def) = rest.strip_prefix(b"define")
                && after_def
                    .first()
                    .is_none_or(|&b| matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c'))
            {
                in_continued_define = ends_with_backslash;
                continue;
            }
        }
        if contains_subslice(line, needle) {
            return true;
        }
    }
    false
}

/// Returns `true` when GCC-preprocessed input references GCC-private header builtins that
/// remote Clang either rejects (`__builtin_ia32_*`, `__builtin_aarch64_*` from GCC's private
/// SIMD intrinsic headers, `__builtin_va_arg_pack` from glibc `_FORTIFY_SOURCE` headers) or
/// would silently lower to an undefined external call in C (`__builtin_c23_va_start` from
/// GCC 15's `<stdarg.h>`). Bailing out upfront avoids both wasted remote round-trips and
/// silent miscompilation.
fn has_gcc_only_remote_clang_incompatible_builtins(input: &[u8]) -> bool {
    contains_non_define_subslice(input, b"__builtin_c23_")
        || contains_non_define_subslice(input, b"__builtin_ia32_")
        || contains_non_define_subslice(input, b"__builtin_aarch64_")
        || contains_non_define_subslice(input, b"__builtin_va_arg_pack")
}

fn args_explicitly_configure_fortify_source(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-D" {
            if args
                .get(i + 1)
                .is_some_and(|v| v == "_FORTIFY_SOURCE" || v.starts_with("_FORTIFY_SOURCE="))
            {
                return true;
            }
            i += 2;
            continue;
        }
        if arg == "-U" {
            if args.get(i + 1).is_some_and(|v| v == "_FORTIFY_SOURCE") {
                return true;
            }
            i += 2;
            continue;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if arg == "-D_FORTIFY_SOURCE"
            || arg.starts_with("-D_FORTIFY_SOURCE=")
            || arg == "-U_FORTIFY_SOURCE"
        {
            return true;
        }
        i += 1;
    }
    false
}

fn args_have_explicit_std_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if arg == "-ansi"
            || arg == "--std"
            || arg.starts_with("-std=")
            || arg.starts_with("--std=")
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` iff the effective `-O*` flag in `args` enables optimization (non-zero),
/// following GCC's last-flag-wins rule (treating `-O0`, `-O00`, etc. as unoptimized).
fn args_enable_optimization(args: &[String]) -> bool {
    let mut enabled = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if arg == "-O" || matches!(arg, "-Os" | "-Oz" | "-Ofast" | "-Og") {
            enabled = true;
        } else if let Some(rest) = arg.strip_prefix("-O")
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            enabled = rest.bytes().any(|b| b != b'0');
        }
        i += 1;
    }
    enabled
}

/// Returns `true` iff `args` requests `-MD` (which records system headers like `<bits/stdio2.h>`
/// in the depfile; `-MMD` excludes system headers and is safe with preflight `_FORTIFY_SOURCE=0`).
fn args_request_system_header_depfile(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            i += 2;
            continue;
        }
        if arg == "-MD" {
            return true;
        }
        i += 1;
    }
    false
}

fn build_repreprocess_args_without_depfiles(
    args: &[String],
    inv: &CcInvocation,
    supports_macro_prefix_map: bool,
    roots: &[(String, Cow<'static, str>)],
    prepend_flags: &[String],
    append_flags: &[String],
) -> Vec<String> {
    let pp_args = build_preprocess_args(args, inv, supports_macro_prefix_map, roots);
    let mut out = Vec::with_capacity(prepend_flags.len() + pp_args.len() + append_flags.len());
    out.extend(prepend_flags.iter().cloned());
    let mut i = 0;
    while i < pp_args.len() {
        let arg = pp_args[i].as_str();
        if matches!(arg, "-MD" | "-MMD" | "-MP" | "-MG" | "-MV") {
            i += 1;
            continue;
        }
        if matches!(arg, "-MF" | "-MT" | "-MQ") {
            i += 2;
            continue;
        }
        if (arg.starts_with("-MF") || arg.starts_with("-MT") || arg.starts_with("-MQ"))
            && arg.len() > 3
        {
            i += 1;
            continue;
        }
        if SEPARATE_VALUE_FLAGS.contains(&arg) {
            out.push(pp_args[i].clone());
            if let Some(val) = pp_args.get(i + 1) {
                out.push(val.clone());
            }
            i += 2;
            continue;
        }
        out.push(pp_args[i].clone());
        i += 1;
    }
    out.extend(append_flags.iter().cloned());
    out
}

fn build_repreprocess_roots_with_shim(
    roots: &[(String, Cow<'static, str>)],
    shim_dir: &Path,
) -> Vec<(String, Cow<'static, str>)> {
    let mut out = roots.to_vec();
    let ph = Cow::Borrowed("/__mr_intrin_shim__");
    let mut push_shim_root = |p: &Path| {
        let raw = p.to_string_lossy();
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if !trimmed.is_empty() && !out.iter().any(|(existing, _)| existing == trimmed) {
            out.push((trimmed.to_string(), ph.clone()));
        }
    };
    let norm = lexical_normalize(shim_dir);
    push_shim_root(&norm);
    if let Ok(canon) = crate::platform::canonicalize_clean(&norm)
        && canon != norm
    {
        push_shim_root(&canon);
    }
    out.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    out
}

fn coalesce_deferred_x86_intrin_markers(normalized_pp: &[u8]) -> (Vec<u8>, bool) {
    const DEFERRED_INTRIN_SHIM_MARKER: &[u8] = b"__SHARDC_DEFER_X86_INTRIN__ ";

    let mut headers: Vec<&'static str> = Vec::new();
    let mut first_marker_line: Option<usize> = None;
    for (idx, line_with_nl) in normalized_pp.split_inclusive(|&b| b == b'\n').enumerate() {
        let without_nl = line_with_nl.strip_suffix(b"\n").unwrap_or(line_with_nl);
        let line = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);
        if let Some(rest) = line.strip_prefix(DEFERRED_INTRIN_SHIM_MARKER)
            && let Ok(name) = std::str::from_utf8(rest)
        {
            let name = name.trim();
            if let Some(&canon) = crate::coordinator::validate::ALLOWED_DEFERRED_X86_INTRIN_HEADERS
                .iter()
                .find(|&&h| h == name)
            {
                if first_marker_line.is_none() {
                    first_marker_line = Some(idx);
                }
                if !headers.contains(&canon) {
                    headers.push(canon);
                }
            }
        }
    }
    let Some(first_idx) = first_marker_line else {
        return (normalized_pp.to_vec(), false);
    };

    let mut out = Vec::with_capacity(normalized_pp.len());
    for (idx, line_with_nl) in normalized_pp.split_inclusive(|&b| b == b'\n').enumerate() {
        let has_nl = line_with_nl.ends_with(b"\n");
        let without_nl = line_with_nl.strip_suffix(b"\n").unwrap_or(line_with_nl);
        let line = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);
        if idx == first_idx {
            out.extend_from_slice(crate::coordinator::validate::X86_INTRIN_SPLICE_PREFIX);
            out.extend_from_slice(headers.join(",").as_bytes());
            out.extend_from_slice(crate::coordinator::validate::X86_INTRIN_SPLICE_SUFFIX);
            if has_nl {
                out.push(b'\n');
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix(DEFERRED_INTRIN_SHIM_MARKER)
            && let Ok(name) = std::str::from_utf8(rest)
            && crate::coordinator::validate::ALLOWED_DEFERRED_X86_INTRIN_HEADERS
                .iter()
                .any(|&h| h == name.trim())
        {
            if has_nl {
                out.push(b'\n');
            }
            continue;
        }
        out.extend_from_slice(line_with_nl);
    }
    (out, true)
}

fn is_linux_x86_64_gcc_remote_candidate(inv: &CcInvocation, identity: &CompilerIdentity) -> bool {
    if !is_gcc_compiler_banner(&identity.version_banner)
        || !matches!(inv.language_mode.as_str(), "c" | "c++")
        || inv.explicit_arch.is_some()
    {
        return false;
    }
    match inv.explicit_target.as_deref() {
        Some(t) => t == "x86_64-unknown-linux-gnu",
        None => {
            normalize_linux_host_triple(&identity.target_triple) == Some("x86_64-unknown-linux-gnu")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GccRemoteClangFixes {
    needs_intrin: bool,
    needs_fortify: bool,
    needs_c17: bool,
}

impl GccRemoteClangFixes {
    const NONE: Self = Self {
        needs_intrin: false,
        needs_fortify: false,
        needs_c17: false,
    };

    fn any(self) -> bool {
        self.needs_intrin || self.needs_fortify || self.needs_c17
    }
}

fn gcc_has_fixable_remote_clang_builtins(
    args: &[String],
    language_mode: &str,
    normalized_pp: &[u8],
) -> GccRemoteClangFixes {
    if contains_non_define_subslice(normalized_pp, b"__builtin_aarch64_") {
        return GccRemoteClangFixes::NONE;
    }
    let has_c23 = contains_non_define_subslice(normalized_pp, b"__builtin_c23_");
    if has_c23 && (language_mode != "c" || args_have_explicit_std_flag(args)) {
        return GccRemoteClangFixes::NONE;
    }
    let has_va_arg_pack = contains_non_define_subslice(normalized_pp, b"__builtin_va_arg_pack");
    if has_va_arg_pack && args_explicitly_configure_fortify_source(args) {
        return GccRemoteClangFixes::NONE;
    }
    let needs_intrin = contains_non_define_subslice(normalized_pp, b"__builtin_ia32_");
    GccRemoteClangFixes {
        needs_intrin,
        needs_fortify: has_va_arg_pack,
        needs_c17: has_c23,
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_repreprocess_gcc_for_remote_clang(
    real_compiler: &Path,
    args: &[String],
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    cwd: &Path,
    roots: &[(String, Cow<'static, str>)],
    fixes: GccRemoteClangFixes,
) -> Option<Vec<u8>> {
    let mut prepend_flags = Vec::new();
    if fixes.needs_fortify {
        prepend_flags.push("-U_FORTIFY_SOURCE".to_string());
        prepend_flags.push("-D_FORTIFY_SOURCE=0".to_string());
    }
    if fixes.needs_c17 {
        prepend_flags.push("-std=gnu17".to_string());
    }
    let mut append_flags = Vec::new();
    let mut _shim_guard: Option<tempfile::TempDir> = None;
    let mut re_roots_owned: Option<Vec<(String, Cow<'static, str>)>> = None;

    if fixes.needs_intrin {
        let td = tempfile::Builder::new()
            .prefix("shardc-intrin-shim-")
            .tempdir()
            .ok()?;
        for &h in crate::coordinator::validate::ALLOWED_DEFERRED_X86_INTRIN_HEADERS {
            let content = if h == "mmintrin.h" {
                "#ifndef __SHARDC_SHIM_MMINTRIN_H__\n\
                 #define __SHARDC_SHIM_MMINTRIN_H__\n\
                 __SHARDC_DEFER_X86_INTRIN__ mmintrin.h\n\
                 #endif\n"
                    .to_string()
            } else {
                let guard = h.to_ascii_uppercase().replace('.', "_");
                format!(
                    "#ifndef __SHARDC_SHIM_{guard}__\n\
                     #define __SHARDC_SHIM_{guard}__\n\
                     #include <mm_malloc.h>\n\
                     #ifndef _MM_HINT_T0\n\
                     #define _MM_HINT_T0 3\n\
                     #define _MM_HINT_T1 2\n\
                     #define _MM_HINT_T2 1\n\
                     #define _MM_HINT_NTA 0\n\
                     #define _MM_HINT_ET0 7\n\
                     #define _MM_HINT_ET1 6\n\
                     #endif\n\
                     #ifndef _MM_SHUFFLE\n\
                     #define _MM_SHUFFLE(fp3,fp2,fp1,fp0) (((fp3) << 6) | ((fp2) << 4) | ((fp1) << 2) | (fp0))\n\
                     #endif\n\
                     #ifndef _mm_prefetch\n\
                     #define _mm_prefetch(P, I) (__builtin_prefetch((const void *)(P), ((I) >> 2) & 1, (I) & 0x3))\n\
                     #endif\n\
                     __SHARDC_DEFER_X86_INTRIN__ {h}\n\
                     #endif\n"
                )
            };
            std::fs::write(td.path().join(h), content).ok()?;
        }
        append_flags.push("-isystem".to_string());
        append_flags.push(td.path().to_string_lossy().into_owned());
        re_roots_owned = Some(build_repreprocess_roots_with_shim(roots, td.path()));
        _shim_guard = Some(td);
    }

    let re_roots_slice = re_roots_owned.as_deref().unwrap_or(roots);
    let pp_args = build_repreprocess_args_without_depfiles(
        args,
        inv,
        identity.supports_macro_prefix_map,
        re_roots_slice,
        &prepend_flags,
        &append_flags,
    );
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.args(&pp_args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = cmd.output().await;
    drop(_shim_guard);
    let out = out.ok()?;
    if !out.status.success() || stderr_mentions_date_time(&out.stderr) {
        return None;
    }

    let re_norm = normalize_preprocessed_lines(&out.stdout, re_roots_slice);
    let rewritten = if fixes.needs_intrin {
        let (coalesced, _found) = coalesce_deferred_x86_intrin_markers(&re_norm);
        coalesced
    } else {
        re_norm
    };
    if has_gcc_only_remote_clang_incompatible_builtins(&rewritten) {
        return None;
    }
    Some(rewritten)
}

/// Strips GCC 11+ glibc `__attr_dealloc` expansions (`__attribute__ ((__malloc__ (dealloc, N)))`)
/// that Clang <= 19 rejects with `error: '__malloc__' attribute takes no arguments`.
/// Replaces each matched span in-place with ASCII spaces (preserving `\n` bytes) so all
/// source line numbers and DWARF debug info remain unchanged. Leaves 0-argument
/// `__attribute__ ((__malloc__))` intact.
fn scrub_gcc_dealloc_malloc_attrs<'a>(input: &'a [u8]) -> Cow<'a, [u8]> {
    const ATTR_KW: &[u8] = b"__attribute__";
    const MALLOC_KW: &[u8] = b"__malloc__";
    if input.len() < ATTR_KW.len() + MALLOC_KW.len() + 6 {
        return Cow::Borrowed(input);
    }

    let skip_ws = |mut i: usize| -> usize {
        while i < input.len() && input[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };

    let mut owned: Option<Vec<u8>> = None;
    let mut pos = 0;
    while pos + ATTR_KW.len() <= input.len() {
        let Some(rel) = input[pos..]
            .windows(ATTR_KW.len())
            .position(|w| w == ATTR_KW)
        else {
            break;
        };
        let start = pos + rel;
        let after_attr = start + ATTR_KW.len();
        let left_ok = start == 0 || !is_c_ident_byte(input[start - 1]);
        let right_ok = after_attr == input.len() || !is_c_ident_byte(input[after_attr]);
        if !left_ok || !right_ok {
            pos = start + 1;
            continue;
        }

        let mut i = skip_ws(after_attr);
        if input.get(i) != Some(&b'(') {
            pos = after_attr;
            continue;
        }
        i = skip_ws(i + 1);
        if input.get(i) != Some(&b'(') {
            pos = after_attr;
            continue;
        }
        i = skip_ws(i + 1);
        if !input[i..].starts_with(MALLOC_KW)
            || input
                .get(i + MALLOC_KW.len())
                .is_some_and(|&b| is_c_ident_byte(b))
        {
            pos = after_attr;
            continue;
        }
        i = skip_ws(i + MALLOC_KW.len());
        // Must have an argument list `(...)`; leave 0-arg `__attribute__((__malloc__))` untouched.
        if input.get(i) != Some(&b'(') {
            pos = after_attr;
            continue;
        }
        i += 1;
        let arg_limit = (i + 128).min(input.len());
        let mut closed_arg = false;
        while i < arg_limit {
            match input[i] {
                b')' => {
                    closed_arg = true;
                    i += 1;
                    break;
                }
                b'(' | b';' | b'{' | b'}' => break,
                _ => i += 1,
            }
        }
        if !closed_arg {
            pos = after_attr;
            continue;
        }
        i = skip_ws(i);
        if input.get(i) != Some(&b')') {
            pos = after_attr;
            continue;
        }
        i = skip_ws(i + 1);
        if input.get(i) != Some(&b')') {
            pos = after_attr;
            continue;
        }
        let end = i + 1;
        let buf = owned.get_or_insert_with(|| input.to_vec());
        for b in &mut buf[start..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
        pos = end;
    }

    match owned {
        Some(v) => Cow::Owned(v),
        None => Cow::Borrowed(input),
    }
}

fn has_forbidden_apple_deployment_env(env: &HashMap<String, String>) -> bool {
    [
        "IPHONEOS_DEPLOYMENT_TARGET",
        "TVOS_DEPLOYMENT_TARGET",
        "WATCHOS_DEPLOYMENT_TARGET",
    ]
    .iter()
    .any(|var| env.get(*var).is_some_and(|v| !v.trim().is_empty()))
}

fn extract_remote_c_compile_flags(
    args: &[String],
    inv: &CcInvocation,
    roots: &[(String, Cow<'static, str>)],
) -> Vec<String> {
    let (normalized_flags, _) = normalize_compile_flags_and_placeholders(args, inv, roots);
    let mut remote_compile_flags = Vec::with_capacity(normalized_flags.len());
    let mut idx = 0;
    while idx < normalized_flags.len() {
        let flag = normalized_flags[idx].as_str();
        if matches!(flag, "-arch" | "-target" | "--target" | "-x") {
            idx += 2;
            continue;
        }
        if flag == "-c"
            || flag.starts_with("--target=")
            || extract_macos_deployment_flag(flag).is_some()
            || flag.starts_with("-x")
            || flag.starts_with("-fdebug-prefix-map=")
            || flag.starts_with("-ffile-prefix-map=")
            || matches!(flag, "-nostdinc" | "-nostdinc++" | "-nobuiltininc")
        {
            idx += 1;
            continue;
        }
        remote_compile_flags.push(normalized_flags[idx].clone());
        idx += 1;
    }
    remote_compile_flags
}

fn can_preflight_disable_fortify_for_remote_clang(
    args: &[String],
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    roots: &[(String, Cow<'static, str>)],
    env: &HashMap<String, String>,
) -> bool {
    if !is_linux_x86_64_gcc_remote_candidate(inv, identity)
        || has_forbidden_apple_deployment_env(env)
        || args.iter().any(|a| is_darwin_deployment_cli_flag(a))
        || args_explicitly_configure_fortify_source(args)
        || !args_enable_optimization(args)
        || args_request_system_header_depfile(args)
    {
        return false;
    }
    let remote_flags = extract_remote_c_compile_flags(args, inv, roots);
    // Worst-case flags added for GCC->remote-Clang:
    // C: -std=gnu17/-std=gnu23 (1) + -Werror=implicit-function-declaration (1) + 5 -Wno-* (5) = 7
    // C++: 5 -Wno-* = 5
    let gcc_extra_flag_headroom = if inv.language_mode == "c" { 7 } else { 5 };
    remote_flags.len() + gcc_extra_flag_headroom
        <= crate::coordinator::validate::MAX_REMOTE_C_COMPILE_FLAGS
        && crate::coordinator::validate::validate_c_compile_flags(&remote_flags).is_ok()
}

/// Builds a pre-validated remote `ExecuteCRequest` when the invocation targets an
/// allowlisted Darwin or Linux target with remote-safe flags, or returns `None`
/// to stay on the local compiler.
#[allow(clippy::too_many_arguments)]
pub fn build_remote_c_request<'a>(
    args: &[String],
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    roots: &[(String, Cow<'static, str>)],
    env: &HashMap<String, String>,
    normalized_preprocessed: &'a [u8],
    output_rel_path: &str,
    no_cache: bool,
) -> Option<(crate::proto::ExecuteCRequest, Cow<'a, [u8]>)> {
    if has_forbidden_apple_deployment_env(env) {
        return None;
    }

    let has_darwin_cli_deploy_flag = args.iter().any(|a| is_darwin_deployment_cli_flag(a));

    let (target_triple, deployment_target) = if let Some(t) = inv.explicit_target.as_deref() {
        if let Some((canon, inferred_deploy)) = normalize_darwin_triple(t) {
            if !inv
                .explicit_arch
                .as_deref()
                .is_none_or(|a| a == "arm64" || a == "aarch64")
            {
                return None;
            }
            let deploy = inv
                .deployment_target
                .clone()
                .or(inferred_deploy)
                .unwrap_or_default();
            (canon.to_string(), deploy)
        } else if matches!(t, "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu")
            && inv.explicit_arch.is_none()
        {
            if has_darwin_cli_deploy_flag {
                return None;
            }
            (t.to_string(), String::new())
        } else {
            return None;
        }
    } else if let Some((canon, inferred_deploy)) = normalize_darwin_triple(&identity.target_triple)
    {
        if !inv
            .explicit_arch
            .as_deref()
            .is_none_or(|a| a == "arm64" || a == "aarch64")
        {
            return None;
        }
        let deploy = inv
            .deployment_target
            .clone()
            .or(inferred_deploy)
            .unwrap_or_default();
        (canon.to_string(), deploy)
    } else if let Some(canon) = normalize_linux_host_triple(&identity.target_triple)
        && inv.explicit_arch.is_none()
    {
        if has_darwin_cli_deploy_flag {
            return None;
        }
        (canon.to_string(), String::new())
    } else {
        return None;
    };

    let mut remote_compile_flags = extract_remote_c_compile_flags(args, inv, roots);

    let remote_preprocessed: Cow<'a, [u8]> = if is_gcc_compiler_banner(&identity.version_banner)
        && matches!(inv.language_mode.as_str(), "c" | "c++")
        && matches!(
            target_triple.as_str(),
            "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu"
        ) {
        if has_gcc_only_remote_clang_incompatible_builtins(normalized_preprocessed) {
            tracing::debug!(
                "GCC-preprocessed input uses GCC-private builtins incompatible with remote Clang; falling back locally"
            );
            return None;
        }
        if inv.language_mode == "c" {
            if !has_explicit_std_flag(&remote_compile_flags)
                && (contains_subslice(normalized_preprocessed, b"typeof(nullptr)")
                    || contains_subslice(normalized_preprocessed, b"__typeof__(nullptr)"))
            {
                remote_compile_flags.push("-std=gnu23".to_string());
            }
            // Never allow an unknown GCC builtin to silently compile into an undefined
            // external symbol call on remote Clang; turn it into a hard error so we fall
            // back cleanly to local GCC.
            remote_compile_flags.push("-Werror=implicit-function-declaration".to_string());
        }
        // Suppress benign GCC-vs-Clang cross-compiler warning noise (unknown GCC -Wno-*
        // flags, gnu_printf format attribute, macro-expanded parenthesized equality, and
        // `-g3` builtin macro redefinitions in preprocessed `.i`) so build scripts stay
        // clean and under build-script stderr cache caps.
        for warn_flag in [
            "-Wno-unknown-warning-option",
            "-Wno-ignored-attributes",
            "-Wno-parentheses-equality",
            "-Wno-macro-redefined",
            "-Wno-builtin-macro-redefined",
        ] {
            if !remote_compile_flags.iter().any(|f| f == warn_flag) {
                remote_compile_flags.push(warn_flag.to_string());
            }
        }
        let scrubbed = scrub_gcc_dealloc_malloc_attrs(normalized_preprocessed);
        let preamble = build_gcc_to_clang_compat_preamble(
            &target_triple,
            &inv.language_mode,
            scrubbed.as_ref(),
        );
        if preamble.is_empty() {
            scrubbed
        } else {
            let mut combined = Vec::with_capacity(preamble.len() + scrubbed.len());
            combined.extend_from_slice(&preamble);
            combined.extend_from_slice(scrubbed.as_ref());
            Cow::Owned(combined)
        }
    } else {
        Cow::Borrowed(normalized_preprocessed)
    };

    if crate::coordinator::validate::find_trusted_x86_intrin_splice_directive(
        &target_triple,
        &inv.language_mode,
        remote_preprocessed.as_ref(),
    )
    .is_err()
    {
        return None;
    }

    let preprocessed_digest = blake3::hash(remote_preprocessed.as_ref())
        .to_hex()
        .to_string();
    let req = crate::proto::ExecuteCRequest {
        protocol_version: crate::proto::PROTOCOL_VERSION,
        target_triple,
        deployment_target,
        language: inv.language_mode.clone(),
        compile_flags: remote_compile_flags,
        preprocessed_digest,
        preprocessed_size_bytes: remote_preprocessed.len() as u64,
        inline_preprocessed: None,
        output_rel_path: output_rel_path.to_string(),
        no_cache,
        session_id: String::new(),
        local_idle_slots: 0,
        prefer_remote_queue: false,
        msvc_compat_version: String::new(),
    };

    if let Err(reason) = crate::coordinator::validate::validate_execute_c_request(&req) {
        tracing::debug!(
            reason,
            "ExecuteC request failed local pre-validation; falling back locally"
        );
        return None;
    }

    Some((req, remote_preprocessed))
}

fn write_stdio(stdout: &[u8], stderr: &[u8]) -> std::io::Result<()> {
    if !stdout.is_empty() {
        let mut out = std::io::stdout().lock();
        out.write_all(stdout)?;
        out.flush()?;
    }
    if !stderr.is_empty() {
        let mut err = std::io::stderr().lock();
        err.write_all(stderr)?;
        err.flush()?;
    }
    Ok(())
}

fn move_staged_object_to_dest(staged_path: &Path, dest: &Path) -> anyhow::Result<()> {
    let dest_parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("object path {} has no parent", dest.display()))?;
    std::fs::create_dir_all(dest_parent)?;
    match std::fs::rename(staged_path, dest) {
        Ok(()) => Ok(()),
        Err(e) if crate::platform::is_cross_device_link_error(&e) => {
            let mut src = std::fs::File::open(staged_path)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
            std::io::copy(&mut src, &mut tmp)?;
            drop(src);
            tmp.as_file().flush()?;
            crate::platform::set_file_unix_mode(tmp.as_file(), 0o644)?;
            tmp.into_temp_path().persist(dest).map_err(|err| err.error)?;
            let _ = std::fs::remove_file(staged_path);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

async fn exec_local_passthrough_with_overlay(
    real_compiler: &Path,
    args: &[String],
    cwd: &Path,
    overlay: Option<&MsvcEnvOverlay>,
) -> anyhow::Result<i32> {
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(ov) = overlay {
        ov.apply(&mut cmd);
    }
    let status = cmd
        .status()
        .await
        .with_context(|| format!("failed to execute {}", real_compiler.display()))?;
    Ok(exit_code_from_status(status))
}

async fn exec_local_passthrough(
    real_compiler: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    exec_local_passthrough_with_overlay(real_compiler, args, cwd, None).await
}

fn build_local_compile_args(
    args: &[String],
    debuginfo_enabled: bool,
    supports_macro_prefix_map: bool,
    roots: &[(String, Cow<'static, str>)],
) -> Vec<String> {
    let mut local_args = args.to_vec();
    if debuginfo_enabled {
        // Shortest root first, longest root last (GCC applies the last matching rule).
        for (root, placeholder) in roots.iter().rev() {
            local_args.push(format!("-fdebug-prefix-map={root}={placeholder}"));
        }
    }
    if supports_macro_prefix_map {
        // Shortest root first, longest root last (GCC applies the last matching rule).
        for (root, placeholder) in roots.iter().rev() {
            local_args.push(format!("-fmacro-prefix-map={root}={placeholder}"));
        }
    }
    local_args
}

async fn run_local_compile_captured_with_overlay(
    real_compiler: &Path,
    local_args: &[String],
    cwd: &Path,
    overlay: Option<&MsvcEnvOverlay>,
) -> anyhow::Result<std::process::Output> {
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.args(local_args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ov) = overlay {
        ov.apply(&mut cmd);
    }
    cmd.output()
        .await
        .with_context(|| format!("failed to execute {}", real_compiler.display()))
}

async fn run_local_compile_captured(
    real_compiler: &Path,
    local_args: &[String],
    cwd: &Path,
) -> anyhow::Result<std::process::Output> {
    run_local_compile_captured_with_overlay(real_compiler, local_args, cwd, None).await
}

fn env_get_ascii_ci<'a>(env: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(String::as_str).or_else(|| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    })
}

#[allow(clippy::too_many_arguments)]
async fn maybe_record_c_telemetry_span(
    config: &Config,
    dc: &DaemonClient,
    cwd: &Path,
    env: &HashMap<String, String>,
    input_path: &Path,
    target_triple: &str,
    start_unix_ms: u64,
    start_instant: std::time::Instant,
    outcome: CrateOutcomeProto,
    offload_category: &str,
    fallback_reason: Option<&str>,
    exit_code: i32,
    stderr: &[u8],
) {
    if !config.client.upload_build_telemetry || config.client.disable {
        return;
    }
    let Some(build_id) = env_get_ascii_ci(env, "SHARDC_BUILD_ID")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return;
    };

    let crate_name = env_get_ascii_ci(env, "CARGO_PKG_NAME")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            input_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "c_object".to_string());

    let cwd_norm = lexical_normalize(cwd);
    let cwd_str = cwd_norm.to_string_lossy();
    let home_str = env_get_ascii_ci(env, "HOME")
        .or_else(|| env_get_ascii_ci(env, "USERPROFILE"))
        .unwrap_or("");
    let prefixes = [(cwd_str.as_ref(), "<workspace>"), (home_str, "<home>")];

    let fallback_reason_str = fallback_reason
        .map(|r| {
            crate::telemetry::scrub_secrets_and_paths(
                r,
                &prefixes,
                crate::telemetry::MAX_REASON_STR_BYTES,
            )
        })
        .unwrap_or_default();

    let stderr_snippet = if exit_code != 0 {
        let diag = crate::telemetry::extract_diagnostic_stderr(stderr);
        crate::telemetry::scrub_secrets_and_paths(
            &diag,
            &prefixes,
            crate::telemetry::MAX_STDERR_SNIPPET_BYTES,
        )
    } else {
        String::new()
    };

    let local_cores = u32::try_from(
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    )
    .unwrap_or(u32::MAX);

    let span = CrateSpanWire {
        crate_name,
        kind: CrateKindProto::CrateKindCObject as i32,
        outcome: outcome as i32,
        start_unix_ms,
        duration_ms: (start_instant.elapsed().as_millis() as u64).max(1),
        orig_compile_ms: 0,
        orig_worker_speed_score: 0.0,
        thin_target_bytes_avoided: 0,
        fallback_reason: fallback_reason_str,
        stderr_snippet,
        local_cores,
        target_triple: target_triple.to_string(),
        link_mode: String::new(),
        shadow_proc_macro_count: 0,
        offload_category: offload_category.to_string(),
        output_artifact_key: String::new(),
        extern_artifact_keys: Vec::new(),
        upload_ms: 0,
        queue_ms: 0,
        compile_ms: 0,
        download_ms: 0,
        download_bytes: 0,
        dtlto_telemetry: None,
    };

    let source = crate::telemetry::detect_build_source_from_env(|k| env.get(k).map(String::as_str));

    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        dc.record_crate_span(
            Some(build_id),
            config.client.coordinator_url.clone(),
            cwd_norm,
            source,
            span,
        ),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn try_local_c_object_cache_hit(
    config: &Config,
    dc: &DaemonClient,
    local_cache_key: &str,
    staging_dir: &Path,
    abs_obj_path: &Path,
    cwd: &Path,
    env: &HashMap<String, String>,
    input_path: &Path,
    target_for_span: &str,
    start_unix_ms: u64,
    start_instant: std::time::Instant,
) -> Option<i32> {
    match dc
        .get_c_object_outcome(&config.client.coordinator_url, local_cache_key, staging_dir)
        .await
    {
        Ok(CObjectGetOutcome::Hit(hit)) => {
            let move_res = move_staged_object_to_dest(&hit.staged_path, abs_obj_path);
            drop(hit.uds_claim_guard);
            match move_res {
                Ok(()) => {
                    maybe_record_c_telemetry_span(
                        config,
                        dc,
                        cwd,
                        env,
                        input_path,
                        target_for_span,
                        start_unix_ms,
                        start_instant,
                        CrateOutcomeProto::CrateOutcomeRemoteHit,
                        "remote_c_obj",
                        None,
                        hit.exit_code,
                        &hit.stderr,
                    )
                    .await;
                    let _ = write_stdio(&hit.stdout, &hit.stderr);
                    Some(hit.exit_code)
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        dest = %abs_obj_path.display(),
                        "failed to move staged C object into place; compiling locally"
                    );
                    None
                }
            }
        }
        Ok(CObjectGetOutcome::Miss { user_notice }) => {
            if let Some(notice) = user_notice {
                eprintln!("shardc: {notice}");
            }
            None
        }
        Err(err) => {
            tracing::debug!(error = %err, "get_c_object failed open; compiling locally");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_cc_with_daemon_client(
    config: &Config,
    dc: &DaemonClient,
    real_compiler: &Path,
    args: &[String],
    cwd: &Path,
    env: &HashMap<String, String>,
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    roots: &[(String, Cow<'static, str>)],
    normalized_pp: &[u8],
    cache_key: Option<&str>,
    allow_remote_c: bool,
    abs_obj_path: &Path,
    staging_dir: &Path,
    rel_path: &str,
    start_unix_ms: u64,
    start_instant: std::time::Instant,
    preflight_has_clang_worker: Option<bool>,
    preflight_disabled_fortify: bool,
) -> anyhow::Result<i32> {
    let mut remote_target: Option<String> = None;
    let mut cached_has_clang_worker = preflight_has_clang_worker;
    let fixes = gcc_has_fixable_remote_clang_builtins(args, &inv.language_mode, normalized_pp);
    let repreprocessed_for_remote = if preflight_disabled_fortify && fixes.needs_fortify {
        None
    } else if allow_remote_c
        && is_linux_x86_64_gcc_remote_candidate(inv, identity)
        && fixes.any()
    {
        let has_worker = match cached_has_clang_worker {
            Some(cached) => cached,
            None => {
                let avail = dc
                    .has_clang_worker(
                        &config.client.coordinator_url,
                        "x86_64-unknown-linux-gnu",
                        &inv.language_mode,
                    )
                    .await
                    .unwrap_or(false);
                cached_has_clang_worker = Some(avail);
                avail
            }
        };
        if has_worker {
            let pass2_fixes = GccRemoteClangFixes {
                needs_fortify: fixes.needs_fortify || preflight_disabled_fortify,
                ..fixes
            };
            try_repreprocess_gcc_for_remote_clang(
                real_compiler,
                args,
                inv,
                identity,
                cwd,
                roots,
                pass2_fixes,
            )
            .await
        } else {
            None
        }
    } else {
        None
    };
    let remote_pp_input = repreprocessed_for_remote
        .as_deref()
        .unwrap_or(normalized_pp);
    let used_c17_repreprocess = repreprocessed_for_remote.is_some() && fixes.needs_c17;
    let remote_args: Cow<'_, [String]> = if used_c17_repreprocess {
        let mut owned = Vec::with_capacity(args.len() + 1);
        owned.push("-std=gnu17".to_string());
        owned.extend(args.iter().cloned());
        Cow::Owned(owned)
    } else {
        Cow::Borrowed(args)
    };

    let c_fallback_reason: Option<String> = if !allow_remote_c {
        Some("remote_c_disabled".to_string())
    } else if let Some((remote_req, remote_pp)) = build_remote_c_request(
        remote_args.as_ref(),
        inv,
        identity,
        roots,
        env,
        remote_pp_input,
        rel_path,
        config.client.no_cache,
    ) {
        remote_target = Some(remote_req.target_triple.clone());
        let has_worker = match cached_has_clang_worker
            .filter(|_| remote_req.target_triple == "x86_64-unknown-linux-gnu")
        {
            Some(cached) => cached,
            None => dc
                .has_clang_worker(
                    &config.client.coordinator_url,
                    &remote_req.target_triple,
                    &remote_req.language,
                )
                .await
                .unwrap_or(false),
        };
        if has_worker {
            match dc
                .execute_c_remote(
                    &config.client.coordinator_url,
                    &remote_req,
                    remote_pp.as_ref(),
                    staging_dir,
                )
                .await
            {
                Ok(ExecuteCRemoteOutcome::Completed { hit, cache_hit }) => {
                    let move_res = move_staged_object_to_dest(&hit.staged_path, abs_obj_path);
                    drop(hit.uds_claim_guard);
                    match move_res {
                        Ok(()) => {
                            let outcome = if cache_hit {
                                CrateOutcomeProto::CrateOutcomeRemoteHit
                            } else {
                                CrateOutcomeProto::CrateOutcomeRemoteMiss
                            };
                            maybe_record_c_telemetry_span(
                                config,
                                dc,
                                cwd,
                                env,
                                &inv.input_path,
                                &remote_req.target_triple,
                                start_unix_ms,
                                start_instant,
                                outcome,
                                "remote_c_obj",
                                None,
                                hit.exit_code,
                                &hit.stderr,
                            )
                            .await;
                            let _ = write_stdio(&hit.stdout, &hit.stderr);
                            return Ok(hit.exit_code);
                        }
                        Err(err) => {
                            tracing::debug!(
                                error = %err,
                                dest = %abs_obj_path.display(),
                                "failed to move remote clang object into place; falling back locally"
                            );
                            Some("remote_c_stage_error".to_string())
                        }
                    }
                }
                Ok(ExecuteCRemoteOutcome::Fallback(reason)) => {
                    tracing::debug!(reason, "remote clang compile fell back to local compiler");
                    Some(format!("remote_c_fallback:{reason}"))
                }
                Ok(ExecuteCRemoteOutcome::FallbackWithNotice {
                    reason,
                    user_notice,
                }) => {
                    eprintln!("shardc: {user_notice}");
                    tracing::debug!(reason, "remote clang compile fell back to local compiler");
                    Some(format!("remote_c_fallback:{reason}"))
                }
                Err(err) => {
                    tracing::debug!(error = %err, "remote clang compile failed; falling back to local compiler");
                    Some("remote_c_rpc_error".to_string())
                }
            }
        } else {
            Some("no_clang_worker".to_string())
        }
    } else {
        Some("remote_c_ineligible".to_string())
    };

    if let Some(local_cache_key) = cache_key {
        let local_target_for_span = inv
            .explicit_target
            .as_deref()
            .unwrap_or(&identity.target_triple);
        if let Some(code) = try_local_c_object_cache_hit(
            config,
            dc,
            local_cache_key,
            staging_dir,
            abs_obj_path,
            cwd,
            env,
            &inv.input_path,
            local_target_for_span,
            start_unix_ms,
            start_instant,
        )
        .await
        {
            return Ok(code);
        }
    }

    let local_args = build_local_compile_args(
        args,
        inv.debuginfo_enabled,
        identity.supports_macro_prefix_map,
        roots,
    );
    let out = run_local_compile_captured(real_compiler, &local_args, cwd).await?;
    let _ = write_stdio(&out.stdout, &out.stderr);
    let code = exit_code_from_status(out.status);

    let target_for_span = remote_target
        .as_deref()
        .or(inv.explicit_target.as_deref())
        .unwrap_or(&identity.target_triple);
    if code == 0 {
        maybe_record_c_telemetry_span(
            config,
            dc,
            cwd,
            env,
            &inv.input_path,
            target_for_span,
            start_unix_ms,
            start_instant,
            CrateOutcomeProto::CrateOutcomeLocalFallback,
            "local_fallback",
            c_fallback_reason.as_deref(),
            code,
            &out.stderr,
        )
        .await;
    } else {
        maybe_record_c_telemetry_span(
            config,
            dc,
            cwd,
            env,
            &inv.input_path,
            target_for_span,
            start_unix_ms,
            start_instant,
            CrateOutcomeProto::CrateOutcomeCompileError,
            "",
            None,
            code,
            &out.stderr,
        )
        .await;
    }

    if code == 0
        && let Some(local_cache_key) = cache_key
        && std::fs::symlink_metadata(abs_obj_path).is_ok_and(|m| m.is_file())
        && out.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES
        && out.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES
    {
        match dc
            .put_c_object_with_mode_outcome(
                &config.client.coordinator_url,
                local_cache_key,
                0,
                out.stdout,
                out.stderr,
                abs_obj_path,
                rel_path,
                config.client.async_c_cache_puts,
            )
            .await
        {
            Ok(put_out) => {
                if let Some(notice) = put_out.user_notice {
                    eprintln!("shardc: {notice}");
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "put_c_object failed open");
            }
        }
    }

    Ok(code)
}

/// Entry point for `shardc-cc` and `shardc-cxx` compiler wrapper shims.
pub async fn run_cc_wrapper(
    config: &Config,
    is_cxx: bool,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    run_cc_wrapper_with_mode(config, is_cxx, false, args, cwd).await
}

fn should_sync_cc_passthrough(
    is_cxx: bool,
    is_msvc: bool,
    args: &[String],
    env: &HashMap<String, String>,
) -> bool {
    if is_msvc {
        return false;
    }
    if env.get("SHARDC_DISABLE").is_some_and(|v| {
        crate::config::parse_env_bool("SHARDC_DISABLE", v.trim()).unwrap_or(false)
    }) {
        return true;
    }
    matches!(
        classify_cc_args(args, is_cxx, env),
        CcClassification::PassThrough(_)
    )
}

/// Synchronous fast-path invoked by `main.rs` before initializing tracing, `Config`,
/// or a Tokio runtime.
///
/// Returns `None` when the invocation is MSVC (`is_msvc == true`), when the invocation
/// is eligible for caching/remote execution (and `SHARDC_DISABLE` is not truthy), or
/// when `resolve_real_compiler_no_config` cannot locate the real compiler (failing open
/// to the standard `Config`-backed path).
///
/// On Unix, replaces the current process via `CommandExt::exec` (returning `Some(Err(..))`
/// only if `exec` itself fails). On non-Unix, spawns synchronously and returns the exit code.
pub fn try_sync_cc_passthrough_fast_path(
    is_cxx: bool,
    is_msvc: bool,
    invoked_arg0: Option<&Path>,
    args: &[String],
    cwd: &Path,
) -> Option<anyhow::Result<i32>> {
    if is_msvc {
        return None;
    }
    let mut minimal_env = HashMap::with_capacity(4);
    for key in [
        "SHARDC_DISABLE",
        "DEPENDENCIES_OUTPUT",
        "SUNPRO_DEPENDENCIES",
        "MACOSX_DEPLOYMENT_TARGET",
    ] {
        if let Ok(val) = std::env::var(key) {
            minimal_env.insert(key.to_string(), val);
        }
    }
    if !should_sync_cc_passthrough(is_cxx, is_msvc, args, &minimal_env) {
        return None;
    }
    let Ok(self_exe) = std::env::current_exe() else {
        return None;
    };
    if self_exe.as_os_str().is_empty() {
        return None;
    }
    let path_env = std::env::var_os("PATH");
    let Ok(real_compiler) = resolve_real_compiler_no_config(
        is_cxx,
        cwd,
        invoked_arg0,
        &self_exe,
        path_env.as_deref(),
    ) else {
        return None;
    };
    let mut cmd = std::process::Command::new(&real_compiler);
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        let err = cmd.exec();
        Some(Err(err).with_context(|| format!("failed to exec {}", real_compiler.display())))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status();
        Some(
            status
                .map(exit_code_from_status)
                .with_context(|| format!("failed to execute {}", real_compiler.display())),
        )
    }
}

/// Entry point for C/C++ compiler wrapper shims (`cc`, `c++`, `cl`, `clang-cl`).
pub async fn run_cc_wrapper_with_mode(
    config: &Config,
    is_cxx: bool,
    is_msvc: bool,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    if is_msvc {
        return run_msvc_cc_wrapper(config, args, cwd).await;
    }
    let self_exe = std::env::current_exe().unwrap_or_default();
    let path_env = std::env::var_os("PATH");
    let real_compiler = resolve_real_compiler(
        is_cxx,
        cwd,
        &config.client_bin_dir(),
        &self_exe,
        path_env.as_deref(),
    )?;

    let allow_local_c_cache = config.client.cache_c_compiles && !config.client.no_cache;
    let allow_remote_c = config.client.remote_c_compiles;

    if config.client.disable
        || (!allow_local_c_cache && !allow_remote_c)
        || config.client.coordinator_url.trim().is_empty()
    {
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    }

    let env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();

    let inv = match classify_cc_args(args, is_cxx, &env) {
        CcClassification::Eligible(inv) => inv,
        CcClassification::PassThrough(reason) => {
            tracing::debug!(reason, "passing through C/C++ invocation locally");
            return exec_local_passthrough(&real_compiler, args, cwd).await;
        }
    };
    let start_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let start_instant = std::time::Instant::now();

    let identity = match probe_compiler_identity(config, &real_compiler, &inv.language_mode, cwd)
        .await
    {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(error = %err, "compiler probe failed; passing through locally");
            return exec_local_passthrough(&real_compiler, args, cwd).await;
        }
    };

    if inv.debuginfo_enabled && !identity.supports_debug_prefix_map {
        tracing::debug!("compiler lacks -fdebug-prefix-map support; passing through locally");
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    }

    let roots = build_normalization_roots(cwd, &env);
    let abs_obj_path = lexical_normalize(&cwd.join(&inv.output_path));
    let staging_dir = abs_obj_path.parent().unwrap_or(cwd);
    let Some(rel_path) = abs_obj_path.file_name().and_then(|n| n.to_str()) else {
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    };
    if !is_safe_filename(rel_path) {
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    }

    let dc_res = if std::env::var_os(
        crate::client::build_script_observer::ENV_IN_BUILD_SCRIPT_OBSERVER,
    )
    .as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        DaemonClient::connect_existing_readonly(config).await
    } else {
        DaemonClient::connect_or_spawn(config).await
    };
    let dc = match dc_res {
        Ok(dc) => dc,
        Err(err) => {
            tracing::debug!(error = %err, "daemon unavailable; compiling locally");
            let local_args = build_local_compile_args(
                args,
                inv.debuginfo_enabled,
                identity.supports_macro_prefix_map,
                &roots,
            );
            return exec_local_passthrough(&real_compiler, &local_args, cwd).await;
        }
    };

    let can_preflight_disable_fortify = allow_remote_c
        && can_preflight_disable_fortify_for_remote_clang(
            args, &inv, &identity, &roots, &env,
        );
    let preflight_has_clang_worker = if can_preflight_disable_fortify {
        Some(
            dc.has_clang_worker(
                &config.client.coordinator_url,
                "x86_64-unknown-linux-gnu",
                &inv.language_mode,
            )
            .await
            .unwrap_or(false),
        )
    } else {
        None
    };
    let preflight_disabled_fortify = preflight_has_clang_worker == Some(true);
    let preflight_prepend_flags: &[&str] = if preflight_disabled_fortify {
        &["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]
    } else {
        &[]
    };

    let raw_preprocessed = match run_preprocess(
        &real_compiler,
        args,
        &inv,
        cwd,
        identity.supports_macro_prefix_map,
        &roots,
        preflight_prepend_flags,
    )
    .await
    {
        PreprocessOutcome::Ready(bytes) => bytes,
        PreprocessOutcome::Bypass(reason) => {
            tracing::debug!(reason, "bypassing C/C++ cache after preprocessing");
            return exec_local_passthrough(&real_compiler, args, cwd).await;
        }
    };

    let normalized_pp = normalize_preprocessed_lines(&raw_preprocessed, &roots);
    let cache_key = (allow_local_c_cache && !preflight_disabled_fortify).then(|| {
        compute_cc_cache_key(args, &inv, &identity, &roots, &env, &normalized_pp)
    });

    execute_cc_with_daemon_client(
        config,
        &dc,
        &real_compiler,
        args,
        cwd,
        &env,
        &inv,
        &identity,
        &roots,
        &normalized_pp,
        cache_key.as_deref(),
        allow_remote_c,
        &abs_obj_path,
        staging_dir,
        rel_path,
        start_unix_ms,
        start_instant,
        preflight_has_clang_worker,
        preflight_disabled_fortify,
    )
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MsvcInvocation {
    pub source_path: PathBuf,
    pub output_path: PathBuf,
    pub language_mode: String, // "c" | "c++"
    pub preprocess_args: Vec<String>,
    pub remote_compile_flags: Vec<String>,
    pub debuginfo_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MsvcClassification {
    Eligible(MsvcInvocation),
    PassThrough(&'static str),
}

fn canonicalize_msvc_flag_body(body: &str) -> Cow<'_, str> {
    if let Some((prefix, val)) = body.split_once(':') {
        if prefix.eq_ignore_ascii_case("arch") {
            return Cow::Owned(format!("arch:{}", val.to_ascii_uppercase()));
        }
        if prefix.eq_ignore_ascii_case("std")
            || prefix.eq_ignore_ascii_case("fp")
            || prefix.eq_ignore_ascii_case("guard")
            || prefix.eq_ignore_ascii_case("volatile")
            || prefix.eq_ignore_ascii_case("diagnostics")
        {
            return Cow::Owned(format!(
                "{}:{}",
                prefix.to_ascii_lowercase(),
                val.to_ascii_lowercase()
            ));
        }
    }
    Cow::Borrowed(body)
}

fn is_invalid_msvc_output_path(val: &str) -> bool {
    let last_seg = val.rsplit(['/', '\\']).next().unwrap_or("");
    is_rejected_output_path(val)
        || val.ends_with('\\')
        || val.ends_with('/')
        || Path::new(val).file_name().is_none()
        || Path::new(last_seg).extension().is_none_or(|e| e.is_empty())
}

pub(crate) fn classify_msvc_args(args: &[String]) -> MsvcClassification {
    let mut saw_compile_only = false;
    let mut forced_lang: Option<&'static str> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut source_path: Option<PathBuf> = None;
    let mut preprocess_args: Vec<String> = Vec::new();
    let mut remote_compile_flags: Vec<String> = Vec::new();
    let mut debuginfo_enabled = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg.is_empty() || arg.starts_with('@') {
            return MsvcClassification::PassThrough("unsupported_msvc_flag");
        }
        if let Some(body) = arg.strip_prefix('/').or_else(|| arg.strip_prefix('-')) {
            if body.is_empty() {
                return MsvcClassification::PassThrough("unsupported_msvc_flag");
            }
            if matches!(
                body,
                "E" | "EP" | "P" | "Zi" | "ZI" | "GL" | "showIncludes" | "link" | "Xclang"
            ) || body.starts_with("Yc")
                || body.starts_with("Yu")
                || body.starts_with("Fp")
                || body.starts_with("FA")
                || body.starts_with("Fa")
                || body.starts_with("Fd")
                || body.starts_with("Fe")
                || body.starts_with("FR")
                || body.starts_with("Fr")
                || body.starts_with("analyze")
                || body.starts_with("DOC")
                || body.starts_with("clang:")
                || body.starts_with("imsvc")
            {
                return MsvcClassification::PassThrough("unsupported_msvc_flag");
            }

            if body == "c" {
                saw_compile_only = true;
                i += 1;
                continue;
            }
            if body == "TC" {
                forced_lang = Some("c");
                preprocess_args.push("/TC".to_string());
                i += 1;
                continue;
            }
            if body == "TP" {
                forced_lang = Some("c++");
                preprocess_args.push("/TP".to_string());
                i += 1;
                continue;
            }
            if body == "Fo" {
                let Some(val) = args.get(i + 1) else {
                    return MsvcClassification::PassThrough("dangling_msvc_flag");
                };
                if output_path.is_some() || is_invalid_msvc_output_path(val) {
                    return MsvcClassification::PassThrough("invalid_msvc_output_path");
                }
                output_path = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            if let Some(rest) = body.strip_prefix("Fo") {
                let val = rest.strip_prefix(':').unwrap_or(rest);
                if output_path.is_some() || is_invalid_msvc_output_path(val) {
                    return MsvcClassification::PassThrough("invalid_msvc_output_path");
                }
                output_path = Some(PathBuf::from(val));
                i += 1;
                continue;
            }
            if matches!(body, "I" | "D" | "U" | "FI") {
                let Some(val) = args.get(i + 1) else {
                    return MsvcClassification::PassThrough("dangling_msvc_flag");
                };
                preprocess_args.push(args[i].clone());
                preprocess_args.push(val.clone());
                i += 2;
                continue;
            }
            if body.starts_with('I')
                || body.starts_with('D')
                || body.starts_with('U')
                || body.starts_with("FI")
            {
                preprocess_args.push(args[i].clone());
                i += 1;
                continue;
            }
            if let Some(rest) = body.strip_prefix("MP")
                && rest.bytes().all(|b| b.is_ascii_digit())
            {
                i += 1;
                continue;
            }

            let canon_body = canonicalize_msvc_flag_body(body);
            let canon_flag = format!("/{canon_body}");
            if !crate::coordinator::validate::is_allowed_remote_msvc_c_flag(&canon_flag) {
                return MsvcClassification::PassThrough("unsupported_msvc_flag");
            }
            if canon_body == "Z7" {
                debuginfo_enabled = true;
            }
            if matches!(
                canon_body.as_ref(),
                "MD" | "MT"
                    | "MDd"
                    | "MTd"
                    | "GR"
                    | "GR-"
                    | "J"
                    | "utf-8"
                    | "permissive"
                    | "permissive-"
                    | "EHs"
                    | "EHsc"
                    | "EHa"
                    | "EHc"
                    | "EHc-"
                    | "EHs-"
                    | "EHa-"
            ) || canon_body.starts_with("std:")
                || canon_body.starts_with("Zc:")
                || canon_body.starts_with("arch:")
                || canon_body.starts_with("fp:")
                || canon_body.starts_with("guard:")
                || canon_body.starts_with("volatile:")
            {
                preprocess_args.push(canon_flag.clone());
            }
            remote_compile_flags.push(canon_flag);
            i += 1;
            continue;
        }

        if source_path.is_some() {
            return MsvcClassification::PassThrough("multiple_sources");
        }
        source_path = Some(PathBuf::from(arg));
        i += 1;
    }

    if !saw_compile_only {
        return MsvcClassification::PassThrough("missing_c_flag");
    }
    let Some(source_path) = source_path else {
        return MsvcClassification::PassThrough("missing_source");
    };
    let Some(output_path) = output_path else {
        return MsvcClassification::PassThrough("missing_output");
    };
    let language_mode = if let Some(lang) = forced_lang {
        lang.to_string()
    } else {
        let ext = source_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        match ext.as_deref() {
            Some("c") => "c".to_string(),
            Some("cpp" | "cc" | "cxx" | "c++") => "c++".to_string(),
            _ => return MsvcClassification::PassThrough("unsupported_source_ext"),
        }
    };

    MsvcClassification::Eligible(MsvcInvocation {
        source_path,
        output_path,
        language_mode,
        preprocess_args,
        remote_compile_flags,
        debuginfo_enabled,
    })
}

fn collapse_slash_path(path: &str) -> String {
    let has_leading_slash = path.starts_with('/');
    let is_drive =
        |s: &str| s.len() == 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':';
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = parts.last() {
                if !(parts.len() == 1 && is_drive(last)) && last != ".." {
                    parts.pop();
                } else if !has_leading_slash && !parts.first().is_some_and(|s| is_drive(s)) {
                    parts.push("..");
                }
            } else if !has_leading_slash {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    if has_leading_slash {
        format!("/{}", parts.join("/"))
    } else if parts.len() == 1 && is_drive(parts[0]) && path.contains('/') {
        format!("{}/", parts[0])
    } else {
        parts.join("/")
    }
}

fn rewrite_msvc_path_with_roots(
    collapsed: &str,
    roots: &[(String, Cow<'static, str>)],
) -> Option<String> {
    for (root, placeholder) in roots {
        let norm_root = root.replace('\\', "/");
        let norm_root = norm_root.trim_end_matches('/');
        if norm_root.is_empty() {
            continue;
        }
        if collapsed.len() >= norm_root.len()
            && collapsed.is_char_boundary(norm_root.len())
            && collapsed[..norm_root.len()].eq_ignore_ascii_case(norm_root)
        {
            let rest = &collapsed[norm_root.len()..];
            if rest.is_empty() || rest.starts_with('/') {
                return Some(format!("{placeholder}{rest}"));
            }
        }
    }
    None
}

pub(crate) fn normalize_msvc_preprocessed_lines(
    raw: &[u8],
    roots: &[(String, Cow<'static, str>)],
) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len());
    for line in raw.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"#line ")
            && let Some((q_start, q_end)) = find_first_quoted_span(line)
            && let Ok(quoted_str) = std::str::from_utf8(&line[q_start + 1..q_end])
        {
            let unescaped = quoted_str.replace("\\\\", "\\").replace('\\', "/");
            let stripped = unescaped.strip_prefix("//?/").unwrap_or(&unescaped);
            let collapsed = collapse_slash_path(stripped);
            let rewritten = rewrite_msvc_path_with_roots(&collapsed, roots).unwrap_or(collapsed);
            out.extend_from_slice(&line[..q_start + 1]);
            out.extend_from_slice(rewritten.as_bytes());
            out.extend_from_slice(&line[q_end..]);
            continue;
        }
        out.extend_from_slice(line);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct MsvcCompilerIdentity {
    msvc_compat_version: String,
    target_triple: String,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Default)]
struct MsvcEnvOverlay {
    include: Option<OsString>,
    lib: Option<OsString>,
    path: Option<OsString>,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl MsvcEnvOverlay {
    fn apply(&self, cmd: &mut tokio::process::Command) {
        if let Some(ref v) = self.include {
            cmd.env("INCLUDE", v);
        }
        if let Some(ref v) = self.lib {
            cmd.env("LIB", v);
        }
        if let Some(ref v) = self.path {
            cmd.env("PATH", v);
        }
    }
}

fn find_non_wrapper_cl_on_path(
    cwd: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    let path_val = path_env.filter(|s| !s.is_empty())?;
    let cl_name = crate::platform::exe_name("cl");
    for dir in std::env::split_paths(path_val) {
        let base = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_relative() {
            cwd.join(dir)
        } else {
            dir
        };
        let candidate = lexical_normalize(&base.join(&cl_name));
        if is_executable_file(&candidate)
            && !is_wrapper_compiler_path(&candidate, client_bin_dir, self_exe)
        {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn has_discoverable_msvc_cl(
    client_bin_dir: &Path,
    self_exe: &Path,
    path_env: Option<&OsStr>,
) -> bool {
    if find_non_wrapper_cl_on_path(Path::new("."), client_bin_dir, self_exe, path_env).is_some() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(paths) = crate::client::sysroot::windows_msvc::discover_windows_msvc_toolchain()
        {
            return paths.msvc_bin_x64.join("cl.exe").is_file();
        }
    }
    false
}

fn resolve_real_msvc_compiler(
    cwd: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
    path_env: Option<&OsStr>,
) -> anyhow::Result<(PathBuf, Option<MsvcEnvOverlay>)> {
    let path_cl = find_non_wrapper_cl_on_path(cwd, client_bin_dir, self_exe, path_env);

    #[cfg(target_os = "windows")]
    {
        let has_include =
            std::env::var_os("INCLUDE").is_some_and(|v| !v.to_string_lossy().trim().is_empty());
        let has_lib =
            std::env::var_os("LIB").is_some_and(|v| !v.to_string_lossy().trim().is_empty());

        let mut compiler = path_cl;
        let mut discovered_from_vs = false;
        let mut maybe_overlay: Option<MsvcEnvOverlay> = None;

        if (compiler.is_none() || !has_include || !has_lib)
            && let Ok(paths) =
                crate::client::sysroot::windows_msvc::discover_windows_msvc_toolchain()
        {
            if compiler.is_none() {
                let candidate = paths.msvc_bin_x64.join("cl.exe");
                if candidate.is_file() {
                    compiler = Some(candidate);
                    discovered_from_vs = true;
                }
            }
            if compiler.is_some() && (discovered_from_vs || !has_include || !has_lib) {
                let mut overlay = MsvcEnvOverlay::default();
                if !has_include {
                    let mut inc_dirs = Vec::with_capacity(1 + paths.sdk_include_dirs.len());
                    inc_dirs.push(paths.msvc_include_dir.clone());
                    inc_dirs.extend(paths.sdk_include_dirs.iter().cloned());
                    if let Ok(joined) = std::env::join_paths(inc_dirs) {
                        overlay.include = Some(joined);
                    }
                }
                if !has_lib {
                    let lib_dirs = [
                        &paths.msvc_lib_x64,
                        &paths.sdk_ucrt_lib_x64,
                        &paths.sdk_um_lib_x64,
                    ];
                    if let Ok(joined) = std::env::join_paths(lib_dirs) {
                        overlay.lib = Some(joined);
                    }
                }
                if discovered_from_vs || overlay.include.is_some() || overlay.lib.is_some() {
                    let new_path = match path_env.filter(|p| !p.is_empty()) {
                        Some(existing) => {
                            let mut dirs = vec![paths.msvc_bin_x64.clone()];
                            dirs.extend(std::env::split_paths(existing));
                            std::env::join_paths(dirs).unwrap_or_else(|_| {
                                let mut combined = paths.msvc_bin_x64.clone().into_os_string();
                                combined.push(";");
                                combined.push(existing);
                                combined
                            })
                        }
                        None => paths.msvc_bin_x64.clone().into_os_string(),
                    };
                    overlay.path = Some(new_path);
                }
                if overlay.include.is_some()
                    || overlay.lib.is_some()
                    || overlay.path.is_some()
                {
                    maybe_overlay = Some(overlay);
                }
            }
        }

        let compiler = compiler.ok_or_else(|| {
            anyhow::anyhow!("failed to locate real MSVC cl.exe on PATH or via Visual Studio discovery")
        })?;
        Ok((compiler, maybe_overlay))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let compiler =
            path_cl.ok_or_else(|| anyhow::anyhow!("failed to locate real MSVC cl.exe on PATH"))?;
        Ok((compiler, None))
    }
}

pub(crate) fn parse_msc_ver_probe_output(stdout: &str) -> Option<String> {
    let mut lines = stdout
        .lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|l| !l.is_empty());
    let ver_str = lines.next()?;
    let ver: u32 = ver_str.parse().ok()?;
    if ver < 1900 {
        return None;
    }
    let formatted = if let Some(full_str) = lines.next()
        && let Ok(full) = full_str.parse::<u32>()
        && full / 100_000 == ver
    {
        format!("{}.{}.{}", ver / 100, ver % 100, full % 100_000)
    } else {
        format!("{}.{}", ver / 100, ver % 100)
    };
    crate::coordinator::validate::validate_c_msvc_compat_version(
        "x86_64-pc-windows-msvc",
        &formatted,
    )
    .ok()?;
    Some(formatted)
}

fn msvc_probe_cache_key(real_compiler: &Path) -> anyhow::Result<String> {
    let canon = crate::platform::canonicalize_clean(real_compiler)
        .unwrap_or_else(|_| real_compiler.to_path_buf());
    let meta = std::fs::metadata(&canon)
        .with_context(|| format!("failed to stat compiler {}", canon.display()))?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(format!("{}\t{}\t{}", canon.display(), mtime_ns, meta.len()))
}

async fn probe_msvc_compiler_identity(
    config: &Config,
    real_compiler: &Path,
    cwd: &Path,
    msvc_env_overlay: Option<&MsvcEnvOverlay>,
) -> anyhow::Result<MsvcCompilerIdentity> {
    let cache_path = config
        .resolved_data_dir()
        .join("client")
        .join("msvc_probe_cache.json");
    let cache_key = msvc_probe_cache_key(real_compiler)?;

    let mut cache_map: HashMap<String, MsvcCompilerIdentity> = match std::fs::read(&cache_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => HashMap::new(),
    };
    if let Some(hit) = cache_map.get(&cache_key) {
        return Ok(hit.clone());
    }

    let mut tmp = tempfile::Builder::new()
        .suffix(".c")
        .tempfile()
        .context("failed to create MSVC _MSC_VER probe file")?;
    tmp.write_all(b"#ifdef _M_X64\n_MSC_VER\n_MSC_FULL_VER\n#endif\n")?;
    tmp.flush()?;
    let temp_path = tmp.into_temp_path();

    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.arg("/nologo")
        .arg("/EP")
        .arg(&temp_path)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .env_remove("CL")
        .env_remove("_CL_")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ov) = msvc_env_overlay {
        ov.apply(&mut cmd);
    }
    let out = cmd.output().await.with_context(|| {
        format!(
            "failed to run MSVC _MSC_VER probe {}",
            real_compiler.display()
        )
    })?;
    drop(temp_path);

    anyhow::ensure!(
        out.status.success(),
        "{} /nologo /EP probe exited with {:?}",
        real_compiler.display(),
        out.status.code()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let msvc_compat_version = parse_msc_ver_probe_output(&stdout)
        .ok_or_else(|| anyhow::anyhow!("failed to parse _MSC_VER from MSVC probe output"))?;
    let identity = MsvcCompilerIdentity {
        msvc_compat_version,
        target_triple: "x86_64-pc-windows-msvc".to_string(),
    };

    cache_map.insert(cache_key, identity.clone());
    if let Err(err) =
        write_json_cache_atomic(&cache_path, ".msvc_probe_cache.json.tmp", &cache_map)
    {
        tracing::debug!(
            error = %err,
            path = %cache_path.display(),
            "failed to persist msvc_probe_cache.json (continuing)"
        );
    }

    Ok(identity)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn source_contains_date_time_macro(abs_src: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(abs_src) else {
        return true;
    };
    if meta.len() > MAX_MSVC_DATE_TIME_SCAN_BYTES {
        return true;
    }
    let Ok(bytes) = std::fs::read(abs_src) else {
        return true;
    };
    contains_subslice(&bytes, b"__DATE__")
        || contains_subslice(&bytes, b"__TIME__")
        || contains_subslice(&bytes, b"__TIMESTAMP__")
}

async fn run_msvc_preprocess(
    real_compiler: &Path,
    inv: &MsvcInvocation,
    cwd: &Path,
    msvc_env_overlay: Option<&MsvcEnvOverlay>,
) -> PreprocessOutcome {
    let mut cmd = tokio::process::Command::new(real_compiler);
    cmd.arg("/nologo")
        .arg("/E")
        .args(&inv.preprocess_args)
        .arg(&inv.source_path)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ov) = msvc_env_overlay {
        ov.apply(&mut cmd);
    }
    let out = match cmd.output().await {
        Ok(o) => o,
        Err(err) => {
            tracing::warn!(error = %err, "failed to run MSVC /E preprocessor; falling back locally");
            return PreprocessOutcome::Bypass("msvc_preprocess_failed");
        }
    };
    if !out.status.success() {
        return PreprocessOutcome::Bypass("msvc_preprocess_failed");
    }
    PreprocessOutcome::Ready(out.stdout)
}

pub(crate) fn compute_msvc_cc_cache_key(
    inv: &MsvcInvocation,
    target_triple: &str,
    msvc_compat_version: &str,
    normalized_pp: &[u8],
) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, MSVC_CC_CACHE_KEY_DOMAIN);
    write_str(&mut h, target_triple);
    write_str(&mut h, msvc_compat_version);
    write_str(&mut h, &inv.language_mode);
    write_u64(&mut h, inv.remote_compile_flags.len() as u64);
    for flag in &inv.remote_compile_flags {
        write_str(&mut h, flag);
    }
    let pp_hash = blake3::hash(normalized_pp);
    h.update(pp_hash.as_bytes());
    h.finalize().to_hex().to_string()
}

fn is_msvc_cl_env_pair(k: &OsStr, v: &OsStr) -> bool {
    let is_cl_key = k
        .to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("CL") || s.eq_ignore_ascii_case("_CL_"));
    if !is_cl_key {
        return false;
    }
    match v.to_str() {
        Some(s) => !s.trim().is_empty(),
        None => !v.is_empty(),
    }
}

fn has_non_empty_msvc_cl_env_os<I>(vars: I) -> bool
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    vars.into_iter().any(|(k, v)| is_msvc_cl_env_pair(&k, &v))
}

#[cfg(test)]
fn has_non_empty_msvc_cl_env(env: &HashMap<String, String>) -> bool {
    env.iter()
        .any(|(k, v)| is_msvc_cl_env_pair(OsStr::new(k), OsStr::new(v)))
}

async fn run_msvc_cc_wrapper(
    config: &Config,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let self_exe = std::env::current_exe().unwrap_or_default();
    let path_env = std::env::var_os("PATH");
    let (real_compiler, msvc_env_overlay) =
        resolve_real_msvc_compiler(cwd, &config.client_bin_dir(), &self_exe, path_env.as_deref())?;

    let allow_local_c_cache = config.client.cache_c_compiles && !config.client.no_cache;
    let allow_remote_c = config.client.remote_c_compiles;

    if config.client.disable
        || (!allow_local_c_cache && !allow_remote_c)
        || config.client.coordinator_url.trim().is_empty()
    {
        return exec_local_passthrough_with_overlay(
            &real_compiler,
            args,
            cwd,
            msvc_env_overlay.as_ref(),
        )
        .await;
    }

    if has_non_empty_msvc_cl_env_os(std::env::vars_os()) {
        tracing::debug!("CL/_CL_ environment variable set; passing through to local cl.exe");
        return exec_local_passthrough_with_overlay(
            &real_compiler,
            args,
            cwd,
            msvc_env_overlay.as_ref(),
        )
        .await;
    }

    let env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();

    let inv = match classify_msvc_args(args) {
        MsvcClassification::Eligible(inv) => inv,
        MsvcClassification::PassThrough(reason) => {
            tracing::debug!(reason, "passing through MSVC C/C++ invocation locally");
            return exec_local_passthrough_with_overlay(
                &real_compiler,
                args,
                cwd,
                msvc_env_overlay.as_ref(),
            )
            .await;
        }
    };

    let abs_src = cwd.join(&inv.source_path);
    if source_contains_date_time_macro(&abs_src) {
        tracing::debug!("MSVC source may use date/time macros or failed scan; passing through locally");
        return exec_local_passthrough_with_overlay(
            &real_compiler,
            args,
            cwd,
            msvc_env_overlay.as_ref(),
        )
        .await;
    }

    let start_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let start_instant = std::time::Instant::now();

    let identity = match probe_msvc_compiler_identity(
        config,
        &real_compiler,
        cwd,
        msvc_env_overlay.as_ref(),
    )
    .await
    {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(error = %err, "MSVC _MSC_VER probe failed; passing through locally");
            return exec_local_passthrough_with_overlay(
                &real_compiler,
                args,
                cwd,
                msvc_env_overlay.as_ref(),
            )
            .await;
        }
    };

    let raw_preprocessed = match run_msvc_preprocess(
        &real_compiler,
        &inv,
        cwd,
        msvc_env_overlay.as_ref(),
    )
    .await
    {
        PreprocessOutcome::Ready(bytes) => bytes,
        PreprocessOutcome::Bypass(reason) => {
            tracing::debug!(reason, "bypassing MSVC C/C++ cache after preprocessing");
            return exec_local_passthrough_with_overlay(
                &real_compiler,
                args,
                cwd,
                msvc_env_overlay.as_ref(),
            )
            .await;
        }
    };

    let roots = build_normalization_roots(cwd, &env);
    let normalized_pp = normalize_msvc_preprocessed_lines(&raw_preprocessed, &roots);
    let cache_key = (allow_local_c_cache && !inv.debuginfo_enabled).then(|| {
        compute_msvc_cc_cache_key(
            &inv,
            &identity.target_triple,
            &identity.msvc_compat_version,
            &normalized_pp,
        )
    });

    let abs_obj_path = lexical_normalize(&cwd.join(&inv.output_path));
    let staging_dir = abs_obj_path.parent().unwrap_or(cwd);
    let Some(rel_path) = abs_obj_path.file_name().and_then(|n| n.to_str()) else {
        return exec_local_passthrough_with_overlay(
            &real_compiler,
            args,
            cwd,
            msvc_env_overlay.as_ref(),
        )
        .await;
    };
    if !is_safe_filename(rel_path) {
        return exec_local_passthrough_with_overlay(
            &real_compiler,
            args,
            cwd,
            msvc_env_overlay.as_ref(),
        )
        .await;
    }

    let dc_res = if std::env::var_os(
        crate::client::build_script_observer::ENV_IN_BUILD_SCRIPT_OBSERVER,
    )
    .as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        DaemonClient::connect_existing_readonly(config).await
    } else {
        DaemonClient::connect_or_spawn(config).await
    };
    let dc = match dc_res {
        Ok(dc) => dc,
        Err(err) => {
            tracing::debug!(error = %err, "daemon unavailable; compiling locally with cl.exe");
            return exec_local_passthrough_with_overlay(
                &real_compiler,
                args,
                cwd,
                msvc_env_overlay.as_ref(),
            )
            .await;
        }
    };

    let c_fallback_reason: Option<String> = if !allow_remote_c {
        Some("remote_c_disabled".to_string())
    } else {
        let preprocessed_digest = blake3::hash(&normalized_pp).to_hex().to_string();
        let remote_req = crate::proto::ExecuteCRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            target_triple: identity.target_triple.clone(),
            deployment_target: String::new(),
            language: inv.language_mode.clone(),
            compile_flags: inv.remote_compile_flags.clone(),
            preprocessed_digest,
            preprocessed_size_bytes: normalized_pp.len() as u64,
            inline_preprocessed: None,
            output_rel_path: rel_path.to_string(),
            no_cache: config.client.no_cache,
            session_id: String::new(),
            local_idle_slots: 0,
            prefer_remote_queue: false,
            msvc_compat_version: identity.msvc_compat_version.clone(),
        };
        if let Err(reason) = crate::coordinator::validate::validate_execute_c_request(&remote_req) {
            tracing::debug!(
                reason,
                "MSVC ExecuteC request failed local pre-validation; falling back locally"
            );
            Some("remote_c_ineligible".to_string())
        } else if dc
            .has_clang_worker(
                &config.client.coordinator_url,
                &identity.target_triple,
                &inv.language_mode,
            )
            .await
            .unwrap_or(false)
        {
            match dc
                .execute_c_remote(
                    &config.client.coordinator_url,
                    &remote_req,
                    &normalized_pp,
                    staging_dir,
                )
                .await
            {
                Ok(ExecuteCRemoteOutcome::Completed { hit, cache_hit }) if hit.exit_code == 0 => {
                    let move_res = move_staged_object_to_dest(&hit.staged_path, &abs_obj_path);
                    drop(hit.uds_claim_guard);
                    match move_res {
                        Ok(()) => {
                            let outcome = if cache_hit {
                                CrateOutcomeProto::CrateOutcomeRemoteHit
                            } else {
                                CrateOutcomeProto::CrateOutcomeRemoteMiss
                            };
                            maybe_record_c_telemetry_span(
                                config,
                                &dc,
                                cwd,
                                &env,
                                &inv.source_path,
                                &identity.target_triple,
                                start_unix_ms,
                                start_instant,
                                outcome,
                                "remote_c_obj",
                                None,
                                hit.exit_code,
                                &hit.stderr,
                            )
                            .await;
                            let _ = write_stdio(&hit.stdout, &hit.stderr);
                            return Ok(hit.exit_code);
                        }
                        Err(err) => {
                            tracing::debug!(
                                error = %err,
                                dest = %abs_obj_path.display(),
                                "failed to move remote MSVC object into place; falling back locally"
                            );
                            Some("remote_c_stage_error".to_string())
                        }
                    }
                }
                Ok(ExecuteCRemoteOutcome::Completed { hit, .. }) => {
                    let code = hit.exit_code;
                    drop(hit.uds_claim_guard);
                    tracing::debug!(
                        exit_code = code,
                        "remote clang-cl compile exited non-zero; falling back to local cl.exe"
                    );
                    Some(format!("remote_c_nonzero_exit:{code}"))
                }
                Ok(ExecuteCRemoteOutcome::Fallback(reason)) => {
                    tracing::debug!(reason, "remote clang-cl compile fell back to local cl.exe");
                    Some(format!("remote_c_fallback:{reason}"))
                }
                Ok(ExecuteCRemoteOutcome::FallbackWithNotice {
                    reason,
                    user_notice,
                }) => {
                    eprintln!("shardc: {user_notice}");
                    tracing::debug!(reason, "remote clang-cl compile fell back to local cl.exe");
                    Some(format!("remote_c_fallback:{reason}"))
                }
                Err(err) => {
                    tracing::debug!(error = %err, "remote clang-cl compile failed; falling back locally");
                    Some("remote_c_rpc_error".to_string())
                }
            }
        } else {
            Some("no_clang_worker".to_string())
        }
    };

    if let Some(ref local_cache_key) = cache_key
        && let Some(code) = try_local_c_object_cache_hit(
            config,
            &dc,
            local_cache_key,
            staging_dir,
            &abs_obj_path,
            cwd,
            &env,
            &inv.source_path,
            &identity.target_triple,
            start_unix_ms,
            start_instant,
        )
        .await
    {
        return Ok(code);
    }

    let out = run_local_compile_captured_with_overlay(
        &real_compiler,
        args,
        cwd,
        msvc_env_overlay.as_ref(),
    )
    .await?;
    let _ = write_stdio(&out.stdout, &out.stderr);
    let code = exit_code_from_status(out.status);

    let diag_bytes = if out.stderr.is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    if code == 0 {
        maybe_record_c_telemetry_span(
            config,
            &dc,
            cwd,
            &env,
            &inv.source_path,
            &identity.target_triple,
            start_unix_ms,
            start_instant,
            CrateOutcomeProto::CrateOutcomeLocalFallback,
            "local_fallback",
            c_fallback_reason.as_deref(),
            code,
            diag_bytes,
        )
        .await;
    } else {
        maybe_record_c_telemetry_span(
            config,
            &dc,
            cwd,
            &env,
            &inv.source_path,
            &identity.target_triple,
            start_unix_ms,
            start_instant,
            CrateOutcomeProto::CrateOutcomeCompileError,
            "",
            None,
            code,
            diag_bytes,
        )
        .await;
    }

    if code == 0
        && let Some(ref local_cache_key) = cache_key
        && std::fs::symlink_metadata(&abs_obj_path).is_ok_and(|m| m.is_file())
        && out.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES
        && out.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES
    {
        match dc
            .put_c_object_with_mode_outcome(
                &config.client.coordinator_url,
                local_cache_key,
                0,
                out.stdout,
                out.stderr,
                &abs_obj_path,
                rel_path,
                config.client.async_c_cache_puts,
            )
            .await
        {
            Ok(put_out) => {
                if let Some(notice) = put_out.user_notice {
                    eprintln!("shardc: {notice}");
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "put_c_object failed open");
            }
        }
    }

    Ok(code)
}

#[cfg(test)]
mod msvc_tests {
    use super::*;

    fn sargs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn classify_msvc_args_allows_safe_flags_propagates_macro_flags_and_passes_through_unsupported()
    {
        // 1. Slash-prefixed C++ invocation with colon flags, mixed casing, /I, /D
        match classify_msvc_args(&sargs(&[
            "/c",
            "/Fo:out.obj",
            "/O2",
            "/MD",
            "/Z7",
            "/std:C++20",
            "/EHsc",
            "/GR",
            "/arch:avx2",
            "/VOLATILE:ISO",
            "/I",
            "inc",
            "/D",
            "FOO=1",
            "src.cpp",
        ])) {
            MsvcClassification::Eligible(inv) => {
                assert_eq!(inv.source_path, PathBuf::from("src.cpp"));
                assert_eq!(inv.output_path, PathBuf::from("out.obj"));
                assert_eq!(inv.language_mode, "c++");
                assert!(inv.debuginfo_enabled);
                assert_eq!(
                    inv.remote_compile_flags,
                    sargs(&[
                        "/O2",
                        "/MD",
                        "/Z7",
                        "/std:c++20",
                        "/EHsc",
                        "/GR",
                        "/arch:AVX2",
                        "/volatile:iso",
                    ])
                );
                assert_eq!(
                    inv.preprocess_args,
                    sargs(&[
                        "/MD",
                        "/std:c++20",
                        "/EHsc",
                        "/GR",
                        "/arch:AVX2",
                        "/volatile:iso",
                        "/I",
                        "inc",
                        "/D",
                        "FOO=1",
                    ])
                );
            }
            other => panic!("expected Eligible for slash-prefixed C++, got {other:?}"),
        }

        // 2. cc-rs style dash-prefixed C invocation + /TC override
        match classify_msvc_args(&sargs(&[
            "-nologo",
            "-MD",
            "-Z7",
            "-Brepro",
            "-O2",
            "-Foout.obj",
            "-c",
            "-I",
            "inc",
            "-D",
            "FOO=1",
            "src.c",
        ])) {
            MsvcClassification::Eligible(inv) => {
                assert_eq!(inv.source_path, PathBuf::from("src.c"));
                assert_eq!(inv.output_path, PathBuf::from("out.obj"));
                assert_eq!(inv.language_mode, "c");
                assert!(inv.debuginfo_enabled);
                assert_eq!(
                    inv.remote_compile_flags,
                    sargs(&["/nologo", "/MD", "/Z7", "/Brepro", "/O2"])
                );
                assert_eq!(
                    inv.preprocess_args,
                    sargs(&["/MD", "-I", "inc", "-D", "FOO=1"])
                );
            }
            other => panic!("expected Eligible for cc-rs dash-prefixed C, got {other:?}"),
        }

        // /TC and /TP go ONLY into preprocess_args, never into remote_compile_flags
        match classify_msvc_args(&sargs(&["/c", "/TP", "/Foout.obj", "src.c"])) {
            MsvcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "c++");
                assert!(inv.remote_compile_flags.is_empty());
                assert_eq!(inv.preprocess_args, sargs(&["/TP"]));
            }
            other => panic!("expected Eligible for /TP override, got {other:?}"),
        }
        match classify_msvc_args(&sargs(&["/c", "/TC", "/Foout.obj", "src.cpp"])) {
            MsvcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "c");
                assert!(inv.remote_compile_flags.is_empty());
                assert_eq!(inv.preprocess_args, sargs(&["/TC"]));
            }
            other => panic!("expected Eligible for /TC override, got {other:?}"),
        }

        // 3. Unsupported flags and invalid outputs fall through cleanly per DW-11
        for bad_args in [
            sargs(&["/c", "/Zi", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/GL", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/Yc", "/Foout.obj", "src.c"]),
            sargs(&["@response.rsp"]),
            sargs(&["/c", "/Qspectre", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/clang:-foo", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/Fo", "dir\\", "src.c"]),
            sargs(&["/c", "/Fo:out", "src.c"]),
            sargs(&["/c", "/Fo:out.", "src.c"]),
            sargs(&["/c", "/MPfoo", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/DOC", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/DOCout.xdc", "/Foout.obj", "src.c"]),
            sargs(&["/c", "/Foout.obj", "startup.asm"]),
        ] {
            assert!(
                matches!(
                    classify_msvc_args(&bad_args),
                    MsvcClassification::PassThrough(_)
                ),
                "expected PassThrough for {bad_args:?}"
            );
        }
    }

    #[test]
    fn normalize_msvc_preprocessed_lines_rewrites_escaped_windows_paths_case_insensitively() {
        let roots = vec![(
            r"C:\Users\Dev\proj".to_string(),
            Cow::Borrowed("/__mr_manifest__"),
        )];
        let raw = concat!(
            "#line 42 \"C:\\\\Users\\\\Dev\\\\proj\\\\src\\\\foo.c\"\r\n",
            "#line 9 \"\\\\\\\\?\\\\c:\\\\users\\\\dev\\\\proj\\\\src\\\\foo.c\"\r\n",
            "#line 12 \"C:\\\\Users\\\\Dev\\\\proj\\\\src\\\\..\\\\inc\\\\foo.h\"\r\n",
            "int x = 1;\r\n",
        );
        let norm = String::from_utf8(normalize_msvc_preprocessed_lines(raw.as_bytes(), &roots))
            .unwrap();
        assert_eq!(
            norm,
            concat!(
                "#line 42 \"/__mr_manifest__/src/foo.c\"\r\n",
                "#line 9 \"/__mr_manifest__/src/foo.c\"\r\n",
                "#line 12 \"/__mr_manifest__/inc/foo.h\"\r\n",
                "int x = 1;\r\n",
            )
        );
        assert!(!norm.contains("/__shardc__"));

        // Empty roots must still unescape \\ -> /, strip //?/, and collapse ..
        let empty_norm =
            String::from_utf8(normalize_msvc_preprocessed_lines(raw.as_bytes(), &[])).unwrap();
        assert_eq!(
            empty_norm,
            concat!(
                "#line 42 \"C:/Users/Dev/proj/src/foo.c\"\r\n",
                "#line 9 \"c:/users/dev/proj/src/foo.c\"\r\n",
                "#line 12 \"C:/Users/Dev/proj/inc/foo.h\"\r\n",
                "int x = 1;\r\n",
            )
        );
    }

    #[test]
    fn parse_msc_ver_probe_output_parses_full_and_short_versions_and_rejects_invalid() {
        assert_eq!(
            parse_msc_ver_probe_output("1944\r\n194435207\r\n").as_deref(),
            Some("19.44.35207")
        );
        assert_eq!(
            parse_msc_ver_probe_output("1905\n190500042\n").as_deref(),
            Some("19.5.42")
        );
        assert_eq!(
            parse_msc_ver_probe_output("1944\r\n").as_deref(),
            Some("19.44")
        );
        assert_eq!(parse_msc_ver_probe_output("1800\r\n"), None);
        assert_eq!(parse_msc_ver_probe_output(""), None);
    }

    #[test]
    fn compute_msvc_cc_cache_key_is_deterministic_and_sensitive_to_msc_ver_and_flags() {
        let MsvcClassification::Eligible(inv1) = classify_msvc_args(&sargs(&[
            "/c",
            "/O2",
            "/MD",
            "/Foout.obj",
            "src.c",
        ])) else {
            panic!("expected Eligible");
        };
        let MsvcClassification::Eligible(inv2) = classify_msvc_args(&sargs(&[
            "/c",
            "/Od",
            "/MD",
            "/Foout.obj",
            "src.c",
        ])) else {
            panic!("expected Eligible");
        };

        let pp = b"#line 1 \"/__mr_manifest__/src/src.c\"\nint f(void) { return 1; }\n";
        let k1a = compute_msvc_cc_cache_key(&inv1, "x86_64-pc-windows-msvc", "19.44.35207", pp);
        let k1b = compute_msvc_cc_cache_key(&inv1, "x86_64-pc-windows-msvc", "19.44.35207", pp);
        let k_ver = compute_msvc_cc_cache_key(&inv1, "x86_64-pc-windows-msvc", "19.43.34808", pp);
        let k_flag = compute_msvc_cc_cache_key(&inv2, "x86_64-pc-windows-msvc", "19.44.35207", pp);

        assert_eq!(k1a, k1b);
        assert_ne!(k1a, k_ver);
        assert_ne!(k1a, k_flag);
    }

    #[test]
    fn has_non_empty_msvc_cl_env_detects_case_insensitive_cl_and_underscore_cl() {
        let mut env = HashMap::new();
        assert!(!has_non_empty_msvc_cl_env(&env));

        env.insert("CL".to_string(), "   \t ".to_string());
        env.insert("_CL_".to_string(), "".to_string());
        assert!(!has_non_empty_msvc_cl_env(&env));

        for key in ["CL", "cl", "_CL_", "_cl_"] {
            let mut active = HashMap::new();
            active.insert(key.to_string(), "/DFOO=1".to_string());
            assert!(
                has_non_empty_msvc_cl_env(&active),
                "expected {key} to trigger local bypass"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = vec![(OsString::from("_CL_"), OsString::from_vec(vec![0xff]))];
            assert!(has_non_empty_msvc_cl_env_os(non_utf8));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sargs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn make_executable(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn classify_cc_args_accepts_c_cpp_and_rejects_asm_dev_null_probes_driver_flags_and_md_without_mf()
     {
        let env = HashMap::new();

        // Eligible C compile with -g and -MD -MF
        match classify_cc_args(
            &sargs(&[
                "-O2", "-g", "-MD", "-MF", "foo.d", "-I", "inc", "-c", "src/foo.c", "-o",
                "out/foo.o",
            ]),
            false,
            &env,
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.input_path, PathBuf::from("src/foo.c"));
                assert_eq!(inv.output_path, PathBuf::from("out/foo.o"));
                assert_eq!(inv.language_mode, "c");
                assert_eq!(inv.depfile_path, Some(PathBuf::from("foo.d")));
                assert!(!inv.has_mt_or_mq);
                assert!(inv.debuginfo_enabled);
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // Eligible C++ compile via is_cxx=true even with .c extension, and attached -MT/-o, -g -> -g0 -> -gdwarf-4
        match classify_cc_args(
            &sargs(&[
                "-g2",
                "-g0",
                "-gz=zlib",
                "-gdwarf-4",
                "-MTfoo.o",
                "-c",
                "foo.c",
                "-ofoo.o",
            ]),
            true,
            &env,
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "c++");
                assert!(inv.has_mt_or_mq);
                assert!(inv.debuginfo_enabled);
                assert_eq!(inv.output_path, PathBuf::from("foo.o"));
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // -g followed by -gnone disables debuginfo; -gz alone doesn't enable it
        match classify_cc_args(
            &sargs(&["-g", "-gnone", "-gz", "-c", "foo.cpp", "-o", "foo.o"]),
            false,
            &env,
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "c++");
                assert!(!inv.debuginfo_enabled);
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // -x c overrides is_cxx=true; -x objective-c is eligible; -xc-header rejected
        match classify_cc_args(
            &sargs(&["-x", "c", "-c", "foo.cc", "-o", "foo.o"]),
            true,
            &env,
        ) {
            CcClassification::Eligible(inv) => assert_eq!(inv.language_mode, "c"),
            other => panic!("expected Eligible, got {other:?}"),
        }
        match classify_cc_args(
            &sargs(&["-x", "objective-c", "-c", "foo.m", "-o", "foo.o"]),
            false,
            &env,
        ) {
            CcClassification::Eligible(inv) => assert_eq!(inv.language_mode, "objective-c"),
            other => panic!("expected Eligible, got {other:?}"),
        }
        assert!(matches!(
            classify_cc_args(
                &sargs(&["-xc-header", "-c", "foo.h", "-o", "foo.pch"]),
                false,
                &env
            ),
            CcClassification::PassThrough(_)
        ));

        // Rejects assembly, /dev/*, -, probes, driver overrides, PCH, split-dwarf, coverage, @rsp, -MD without -MF
        let rejected_cases: Vec<Vec<String>> = vec![
            sargs(&["-c", "asm.S", "-o", "asm.o"]),
            sargs(&["-c", "asm.s", "-o", "asm.o"]),
            sargs(&["-c", "foo.c", "-o", "/dev/null"]),
            sargs(&["-c", "foo.c", "-o/dev/stdout"]),
            sargs(&["-c", "foo.c", "-o", "-"]),
            sargs(&["--version"]),
            sargs(&["-v", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-dumpmachine"]),
            sargs(&["-E", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-S", "-c", "foo.c", "-o", "foo.s"]),
            sargs(&["-fsyntax-only", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-save-temps", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-gsplit-dwarf", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-gsplit-dwarf=single", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-include-pch", "a.pch", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-include-pcha.pch", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["--sysroot=/sys", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-B/custom/bin", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-specs=nano.specs", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-fprofile-generate", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["--coverage", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-MD", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-MMD", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["@args.rsp", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-c", "-", "-o", "foo.o"]),
            sargs(&["-c", "a.c", "b.c", "-o", "ab.o"]),
            sargs(&["-c", "foo.c", "-o", "a.o", "-o", "b.o"]),
            sargs(&["foo.c", "-o", "foo"]), // linking without -c
            sargs(&["-c", "foo.c", "-o"]),  // dangling flag
        ];
        for case in &rejected_cases {
            assert!(
                matches!(
                    classify_cc_args(case, false, &env),
                    CcClassification::PassThrough(_)
                ),
                "expected PassThrough for {case:?}"
            );
        }

        let mut dep_env = HashMap::new();
        dep_env.insert("DEPENDENCIES_OUTPUT".to_string(), "out.d".to_string());
        assert!(matches!(
            classify_cc_args(&sargs(&["-c", "foo.c", "-o", "foo.o"]), false, &dep_env),
            CcClassification::PassThrough(_)
        ));
    }

    #[test]
    fn normalize_preprocessed_lines_rewrites_out_dir_respects_boundaries_and_preserves_line_numbers()
     {
        let mut env1 = HashMap::new();
        env1.insert(
            "OUT_DIR".to_string(),
            "/tmp/build-a/target/debug/build/lib-111/out".to_string(),
        );
        env1.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/tmp/build-a/target".to_string(),
        );
        env1.insert("CARGO_MANIFEST_DIR".to_string(), "/ws/crate".to_string());
        env1.insert("CARGO_HOME".to_string(), "/home/u/.cargo".to_string());

        let roots1 = build_normalization_roots(Path::new("/ws/crate/sub"), &env1);

        let raw = concat!(
            "# 1 \"/tmp/build-a/target/debug/build/lib-111/out/gen.c\"\n",
            "# 1 \"/ws/crate/sub//\"\n",
            "# 42 \"/tmp/build-a/target/debug/build/lib-111/out/include/h.h\" 1 3\n",
            "#line 99 \"/home/u/.cargo/registry/src/c/src/x.h\"\n",
            "# 7 \"/tmp/build-a/target/debug/build/lib-111/output/other.h\"\n",
            "# 8 \"/tmp/build-a/target_other/foo.h\"\n",
            "# 10 \"/usr/include/stdio.h\" 3 4\n",
            "const char *s = \"/tmp/build-a/target/debug/build/lib-111/out/literal\";\n",
        );

        let norm = normalize_preprocessed_lines(raw.as_bytes(), &roots1);
        let norm_str = String::from_utf8(norm).unwrap();

        let expected = concat!(
            "# 1 \"/__mr_out__/gen.c\"\n",
            "# 1 \"/__mr_cwd__//\"\n",
            "# 42 \"/__mr_out__/include/h.h\" 1 3\n",
            "#line 99 \"/__mr_cargo_home__/registry/src/c/src/x.h\"\n",
            "# 7 \"/__mr_target__/debug/build/lib-111/output/other.h\"\n",
            "# 8 \"/tmp/build-a/target_other/foo.h\"\n",
            "# 10 \"/usr/include/stdio.h\" 3 4\n",
            "const char *s = \"/tmp/build-a/target/debug/build/lib-111/out/literal\";\n",
        );
        assert_eq!(norm_str, expected);

        // Identical root paths prefer higher priority (CARGO_MANIFEST_DIR over cwd).
        let roots_same = build_normalization_roots(Path::new("/ws/crate"), &env1);
        let same_norm = String::from_utf8(normalize_preprocessed_lines(
            b"# 1 \"/ws/crate/lib.c\"\n",
            &roots_same,
        ))
        .unwrap();
        assert_eq!(same_norm, "# 1 \"/__mr_manifest__/lib.c\"\n");
    }

    #[test]
    fn compute_cc_cache_key_stable_across_out_dir_and_sensitive_to_flags_and_env() {
        let identity = CompilerIdentity {
            version_banner: "gcc (GCC) 13.2.0".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            default_defines_digest: "deadbeef".to_string(),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };

        let mut env1 = HashMap::new();
        env1.insert("OUT_DIR".to_string(), "/tmp/t1/out".to_string());
        env1.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/tmp/t1/target".to_string(),
        );
        env1.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            "/ws/crate".to_string(),
        );
        let roots1 = build_normalization_roots(Path::new("/ws/crate"), &env1);
        let args1 = sargs(&[
            "-O2",
            "-g",
            "-MD",
            "-MF",
            "/tmp/t1/out/foo.d",
            "-MT",
            "/tmp/t1/out/foo.o",
            "-I",
            "/tmp/t1/out/inc",
            "-iwithprefixbefore",
            "/tmp/t1/out/pre",
            "-DFOO=1",
            "-fmacro-prefix-map=/tmp/t1/out=.",
            "-fdebug-prefix-map=/tmp/t1/out=/dbg",
            "-c",
            "/tmp/t1/out/foo.c",
            "-o",
            "/tmp/t1/out/foo.o",
        ]);
        let inv1 = match classify_cc_args(&args1, false, &env1) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let pp1 = normalize_preprocessed_lines(
            b"# 1 \"/tmp/t1/out/foo.c\"\nint x(void) { return 1; }\n",
            &roots1,
        );
        let key1 = compute_cc_cache_key(&args1, &inv1, &identity, &roots1, &env1, &pp1);

        // Different OUT_DIR / CARGO_TARGET_DIR / -I / -D / -MF / -o / -fmacro-prefix-map, same preprocessed code & flags
        let mut env2 = HashMap::new();
        env2.insert(
            "OUT_DIR".to_string(),
            "/var/very/long/different/path/target/debug/build/pkg-999/out".to_string(),
        );
        env2.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/var/very/long/different/path/target".to_string(),
        );
        env2.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            "/ws/crate".to_string(),
        );
        let roots2 = build_normalization_roots(Path::new("/ws/crate"), &env2);
        let args2 = sargs(&[
            "-O2",
            "-g",
            "-MMD",
            "-MP",
            "-MF",
            "/var/very/long/different/path/out/foo.d",
            "-I/other/inc",
            "-iwithprefixbefore/other/pre",
            "-D",
            "BAR=2",
            "-fmacro-prefix-map=/other=.",
            "-fdebug-prefix-map=/var/very/long/different/path/target/debug/build/pkg-999/out=/dbg",
            "-c",
            "/var/very/long/different/path/target/debug/build/pkg-999/out/foo.c",
            "-o",
            "/var/very/long/different/path/out/foo.o",
        ]);
        let inv2 = match classify_cc_args(&args2, false, &env2) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let pp2 = normalize_preprocessed_lines(
            b"# 1 \"/var/very/long/different/path/target/debug/build/pkg-999/out/foo.c\"\nint x(void) { return 1; }\n",
            &roots2,
        );
        let key2 = compute_cc_cache_key(&args2, &inv2, &identity, &roots2, &env2, &pp2);
        assert_eq!(key1, key2, "cache key must be stable across OUT_DIR changes");

        // Changing optimization flag changes key
        let mut args3 = args2.clone();
        args3[0] = "-O3".to_string();
        let inv3 = match classify_cc_args(&args3, false, &env2) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let key3 = compute_cc_cache_key(&args3, &inv3, &identity, &roots2, &env2, &pp2);
        assert_ne!(key1, key3);

        // Changing tracked post-preprocess env var changes key
        let mut env4 = env2.clone();
        env4.insert("SOURCE_DATE_EPOCH".to_string(), "1700000000".to_string());
        let key4 = compute_cc_cache_key(&args2, &inv2, &identity, &roots2, &env4, &pp2);
        assert_ne!(key1, key4);

        // Changing debuginfo changes key
        let args5 = sargs(&["-O2", "-c", "/tmp/t1/out/foo.c", "-o", "/tmp/t1/out/foo.o"]);
        let inv5 = match classify_cc_args(&args5, false, &env1) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let key5 = compute_cc_cache_key(&args5, &inv5, &identity, &roots1, &env1, &pp1);
        assert_ne!(key1, key5);
    }

    #[tokio::test]
    async fn preprocess_detects_date_time_macros_even_with_dash_w_and_generates_depfile_with_mt() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let fake_bin = cwd.join("bin");
        let self_exe = cwd.join("shardc");
        make_executable(&self_exe, "#!/bin/sh\nexit 0\n");

        let real_cc = match resolve_real_compiler(
            false,
            cwd,
            &fake_bin,
            &self_exe,
            std::env::var_os("PATH").as_deref(),
        ) {
            Ok(p) => p,
            Err(_) => return, // Skip if no system C compiler in PATH
        };

        let header = cwd.join("inc.h");
        std::fs::write(&header, "#define VAL 7\n").unwrap();

        let clean_c = cwd.join("clean.c");
        std::fs::write(&clean_c, "#include \"inc.h\"\nint f(void) { return VAL; }\n").unwrap();
        let clean_obj = cwd.join("build/clean.o");
        let clean_dep = cwd.join("build/clean.d");
        std::fs::create_dir_all(cwd.join("build")).unwrap();

        let env = HashMap::new();
        let clean_args = sargs(&[
            "-w",
            "-MD",
            "-MF",
            "build/clean.d",
            "-c",
            "clean.c",
            "-o",
            "build/clean.o",
        ]);
        let clean_inv = match classify_cc_args(&clean_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        match run_preprocess(&real_cc, &clean_args, &clean_inv, cwd, false, &[], &[]).await {
            PreprocessOutcome::Ready(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                assert!(text.contains("return 7;"), "unexpected preprocessed output: {text}");
                let dep_contents = std::fs::read_to_string(&clean_dep).unwrap();
                assert!(
                    dep_contents.contains("build/clean.o:"),
                    "depfile missing -MT target: {dep_contents}"
                );
                assert!(
                    dep_contents.contains("inc.h"),
                    "depfile missing header dependency: {dep_contents}"
                );
                assert!(!clean_obj.exists(), "-E must not emit object file");
            }
            PreprocessOutcome::Bypass(reason) => {
                panic!("expected clean.c preprocessing to succeed, got bypass: {reason}");
            }
        }

        // __DATE__ with -w and -Wno-date-time must STILL be detected and bypassed!
        let dt_c = cwd.join("dt.c");
        std::fs::write(&dt_c, "const char *d(void) { return __DATE__; }\n").unwrap();
        let dt_args = sargs(&[
            "-w",
            "-Wno-date-time",
            "-c",
            "dt.c",
            "-o",
            "build/dt.o",
        ]);
        let dt_inv = match classify_cc_args(&dt_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        match run_preprocess(&real_cc, &dt_args, &dt_inv, cwd, false, &[], &[]).await {
            PreprocessOutcome::Bypass(_) => {}
            PreprocessOutcome::Ready(_) => {
                panic!("expected __DATE__ with -w -Wno-date-time to be detected and bypassed");
            }
        }
    }

    #[tokio::test]
    async fn resolve_real_compiler_skips_wrapper_and_probe_cache_recovers_from_corrupt_json() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let real_data = cwd.join("real_data");
        let real_bin_dir = real_data.join("client/bin");
        let cc_wrap_dir = real_bin_dir.join("cc-wrap");
        std::fs::create_dir_all(&cc_wrap_dir).unwrap();
        // Symlinked parent mimics macOS `/var` -> `/private/var` for `client_bin_dir`.
        std::os::unix::fs::symlink(&real_data, cwd.join("data")).unwrap();
        let bin_dir = cwd.join("data/client/bin");

        let self_exe = cwd.join("shardc");
        let distinct_exe = cwd.join("other-shardc");
        make_executable(&self_exe, "#!/bin/sh\nexit 0\n");
        make_executable(&distinct_exe, "#!/bin/sh\nexit 0\n");

        std::os::unix::fs::symlink(&self_exe, cc_wrap_dir.join("cc")).unwrap();
        // Distinct non-self_exe target via canonicalized parent dir must also be skipped.
        std::os::unix::fs::symlink(&distinct_exe, cc_wrap_dir.join("c++")).unwrap();

        let hijack_dir = cwd.join("hijack");
        std::fs::create_dir_all(&hijack_dir).unwrap();
        // A `cc`/`c++` in PATH pointing to self_exe must be skipped.
        std::os::unix::fs::symlink(&self_exe, hijack_dir.join("cc")).unwrap();
        std::os::unix::fs::symlink(&self_exe, hijack_dir.join("c++")).unwrap();
        // Real `cc` and `c++` in the last PATH directory should be found.
        let real_dir = cwd.join("fake_usr_bin");
        let fake_cc = real_dir.join("cc");
        let fake_cxx = real_dir.join("c++");
        let fake_script = "#!/bin/sh\ncase \"$1\" in\n--version) echo 'fakecc 1.0';;\n-dumpmachine) echo 'x86_64-linux-gnu';;\n-dM) echo '#define __FAKE__ 1';;\n-fdebug-prefix-map=*) exit 0;;\n-fmacro-prefix-map=*) exit 0;;\n*) exit 1;;\nesac\n";
        make_executable(&fake_cc, fake_script);
        make_executable(&fake_cxx, fake_script);

        let path_env = std::env::join_paths([
            &cc_wrap_dir,
            &bin_dir.join("cc-wrap"),
            &hijack_dir,
            &real_dir,
        ])
        .unwrap();
        let resolved_cc =
            resolve_real_compiler(false, cwd, &bin_dir, &self_exe, Some(path_env.as_os_str()))
                .unwrap();
        assert_eq!(resolved_cc, fake_cc);
        let resolved_cxx =
            resolve_real_compiler(true, cwd, &bin_dir, &self_exe, Some(path_env.as_os_str()))
                .unwrap();
        assert_eq!(resolved_cxx, fake_cxx);

        // Corrupt cc_probe_cache.json should be tolerated and atomically rewritten.
        let cfg = Config {
            data_dir: Some(cwd.join("data")),
            ..Default::default()
        };
        let cache_path = cwd.join("data/client/cc_probe_cache.json");
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
        std::fs::write(&cache_path, b"{not valid json").unwrap();

        let id_c = probe_compiler_identity(&cfg, &fake_cc, "c", cwd)
            .await
            .unwrap();
        assert_eq!(id_c.version_banner, "fakecc 1.0");
        assert_eq!(id_c.target_triple, "x86_64-linux-gnu");
        assert!(id_c.supports_debug_prefix_map);
        assert!(id_c.supports_macro_prefix_map);

        let id_cxx = probe_compiler_identity(&cfg, &fake_cc, "c++", cwd)
            .await
            .unwrap();
        let cached: HashMap<String, CompilerIdentity> =
            serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
        assert_eq!(cached.len(), 2, "c and c++ keys must not collide");
        assert_eq!(id_c, id_cxx);

        // Verify local debug-prefix-map order is shortest-first, longest-last.
        let mut env = HashMap::new();
        env.insert("OUT_DIR".to_string(), "/tmp/t/out".to_string());
        env.insert("CARGO_TARGET_DIR".to_string(), "/tmp/t".to_string());
        let roots = build_normalization_roots(cwd, &env);
        let local_args = build_local_compile_args(
            &sargs(&["-g", "-c", "a.c", "-o", "a.o"]),
            true,
            true,
            &roots,
        );
        let maps: Vec<&str> = local_args
            .iter()
            .filter_map(|a| a.strip_prefix("-fdebug-prefix-map="))
            .collect();
        let out_pos = maps.iter().position(|m| m.ends_with("=/__mr_out__")).unwrap();
        let tgt_pos = maps.iter().position(|m| m.ends_with("=/__mr_target__")).unwrap();
        assert!(tgt_pos < out_pos, "shortest root must precede longest root: {maps:?}");
    }

    #[test]
    fn resolve_real_compiler_skips_kache_cc_shim() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let bin_dir = cwd.join("data/client/bin");
        let self_exe = cwd.join("shardc");
        make_executable(&self_exe, "#!/bin/sh\nexit 0\n");
        std::fs::create_dir_all(&bin_dir).unwrap();

        let kache_shims = cwd.join("home/.local/lib/kache/shims");
        let kache_host_shims = cwd.join("home/.local/lib/kache/shims-host");
        let sym_dir = cwd.join("sym");
        let kache_bin = cwd.join("kache_bin/kache");
        make_executable(&kache_bin, "#!/bin/sh\nexit 0\n");
        std::fs::create_dir_all(&sym_dir).unwrap();
        for dir in [&kache_shims, &kache_host_shims] {
            make_executable(&dir.join("cc"), "#!/bin/sh\nexit 0\n");
            make_executable(&dir.join("c++"), "#!/bin/sh\nexit 0\n");
        }
        std::os::unix::fs::symlink(&kache_bin, sym_dir.join("cc")).unwrap();
        std::os::unix::fs::symlink(&kache_bin, sym_dir.join("c++")).unwrap();

        let real_dir = cwd.join("real");
        let real_cc = real_dir.join("cc");
        let real_cxx = real_dir.join("c++");
        make_executable(&real_cc, "#!/bin/sh\nexit 0\n");
        make_executable(&real_cxx, "#!/bin/sh\nexit 0\n");

        let path_env =
            std::env::join_paths([&kache_shims, &kache_host_shims, &sym_dir, &real_dir]).unwrap();
        assert_eq!(
            resolve_real_compiler(false, cwd, &bin_dir, &self_exe, Some(path_env.as_os_str()))
                .unwrap(),
            real_cc
        );
        assert_eq!(
            resolve_real_compiler(true, cwd, &bin_dir, &self_exe, Some(path_env.as_os_str()))
                .unwrap(),
            real_cxx
        );
    }

    #[test]
    fn should_resolve_via_xcrun_detects_apple_usr_bin_shims_only() {
        for shim in [
            "/usr/bin/cc",
            "/usr/bin/c++",
            "/usr/bin/clang",
            "/usr/bin/clang++",
            "/usr/bin/./cc",
        ] {
            assert!(
                should_resolve_via_xcrun(Path::new(shim)),
                "expected {shim} to resolve via xcrun"
            );
        }
        for non_shim in [
            "/opt/homebrew/bin/gcc-14",
            "/usr/local/bin/clang",
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang",
            "cc",
            "/usr/bin/gcc",
        ] {
            assert!(
                !should_resolve_via_xcrun(Path::new(non_shim)),
                "expected {non_shim} NOT to resolve via xcrun"
            );
        }
    }

    #[test]
    fn classify_cc_args_accepts_isysroot_objc_single_arch_and_rejects_universal_pch_modules() {
        let mut env = HashMap::new();
        env.insert("MACOSX_DEPLOYMENT_TARGET".to_string(), " 13.5 ".to_string());

        // -isysroot (separate & attached), .m, single -arch arm64, --target <val>, env deployment target
        match classify_cc_args(
            &sargs(&[
                "-isysroot",
                "/Applications/Xcode.app/SDKs/MacOSX.sdk",
                "-arch",
                "arm64",
                "--target",
                "arm64-apple-darwin",
                "-fobjc-arc",
                "-c",
                "src/view.m",
                "-o",
                "out/view.o",
            ]),
            false,
            &env,
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "objective-c");
                assert_eq!(inv.explicit_arch.as_deref(), Some("arm64"));
                assert_eq!(inv.explicit_target.as_deref(), Some("arm64-apple-darwin"));
                assert_eq!(inv.deployment_target.as_deref(), Some("13.5"));
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // .mm + -isysroot/sdk + CLI -mmacosx-version-min overrides env
        match classify_cc_args(
            &sargs(&[
                "-isysroot/sdk",
                "-target",
                "aarch64-apple-darwin",
                "-mmacosx-version-min=14.0",
                "-c",
                "src/bridge.mm",
                "-o",
                "out/bridge.o",
            ]),
            false,
            &env,
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "objective-c++");
                assert_eq!(
                    inv.explicit_target.as_deref(),
                    Some("aarch64-apple-darwin")
                );
                assert_eq!(inv.deployment_target.as_deref(), Some("14.0"));
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // -x objective-c++ and -mtargetos=macos14.2
        match classify_cc_args(
            &sargs(&[
                "-xobjective-c++",
                "--target=arm64-apple-macos14.2",
                "-mtargetos=macos15.1",
                "-c",
                "src/foo.c",
                "-o",
                "out/foo.o",
            ]),
            false,
            &HashMap::new(),
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.language_mode, "objective-c++");
                assert_eq!(
                    inv.explicit_target.as_deref(),
                    Some("arm64-apple-macos14.2")
                );
                assert_eq!(inv.deployment_target.as_deref(), Some("15.1"));
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // Non-macOS -mtargetos does NOT populate deployment_target
        match classify_cc_args(
            &sargs(&[
                "-mtargetos=macos14.0-simulator",
                "-c",
                "foo.c",
                "-o",
                "foo.o",
            ]),
            false,
            &HashMap::new(),
        ) {
            CcClassification::Eligible(inv) => {
                assert_eq!(inv.deployment_target, None);
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // Universal multi-arch, PCH, Clang modules, @rsp, .s/.S are PassThrough
        for rejected in [
            sargs(&[
                "-arch",
                "arm64",
                "-arch",
                "x86_64",
                "-c",
                "foo.c",
                "-o",
                "foo.o",
            ]),
            sargs(&["-include-pch", "prefix.pch", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-fmodules", "-c", "foo.m", "-o", "foo.o"]),
            sargs(&["-fmodule-name=MyMod", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["@flags.rsp", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-c", "boot.S", "-o", "boot.o"]),
            sargs(&["-c", "boot.s", "-o", "boot.o"]),
        ] {
            assert!(
                matches!(
                    classify_cc_args(&rejected, false, &env),
                    CcClassification::PassThrough(_)
                ),
                "expected PassThrough for {rejected:?}"
            );
        }
    }

    #[test]
    fn build_remote_c_request_translates_darwin_arch_and_deployment_target_and_strips_isysroot() {
        let darwin_identity = CompilerIdentity {
            version_banner: "Apple clang version 16.0.0".to_string(),
            target_triple: "arm64-apple-darwin23.6.0".to_string(),
            default_defines_digest: "a".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let env = HashMap::new();
        let roots = vec![("/ws".to_string(), Cow::Borrowed("/__mr_cwd__"))];
        let pp = b"# 1 \"/__mr_cwd__/foo.m\"\nint f(void) { return 1; }\n";

        // 1. Darwin host + -arch arm64 + -isysroot + prefix-map + -nostdinc -> inferred 14.0, stripped flags, valid ExecuteCRequest
        let args_darwin = sargs(&[
            "-isysroot",
            "/Applications/Xcode.app/SDKs/MacOSX.sdk",
            "-arch",
            "arm64",
            "-O2",
            "-g",
            "-fobjc-arc",
            "-fdebug-prefix-map=/ws=/src",
            "-ffile-prefix-map=/ws=/src",
            "-nostdinc",
            "-c",
            "foo.m",
            "-o",
            "foo.o",
        ]);
        let inv_darwin = match classify_cc_args(&args_darwin, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_darwin, _) = build_remote_c_request(
            &args_darwin,
            &inv_darwin,
            &darwin_identity,
            &roots,
            &env,
            pp,
            "foo.o",
            false,
        )
        .expect("darwin invocation should build valid ExecuteCRequest");
        assert_eq!(req_darwin.target_triple, "aarch64-apple-darwin");
        assert_eq!(req_darwin.deployment_target, "14.0");
        assert_eq!(req_darwin.language, "objective-c");
        assert_eq!(req_darwin.compile_flags, vec!["-O2", "-g", "-fobjc-arc"]);
        assert_eq!(
            crate::coordinator::validate::validate_execute_c_request(&req_darwin),
            Ok(())
        );

        // 2. Explicit -target arm64-apple-macos15.1 + -mmacos-version-min=14.5 + -x objective-c++
        let args_macos = sargs(&[
            "-target",
            "arm64-apple-macos15.1",
            "-mmacos-version-min=14.5",
            "-x",
            "objective-c++",
            "-std=c++20",
            "-isysroot/sdk",
            "-c",
            "foo.mm",
            "-o",
            "foo.o",
        ]);
        let inv_macos = match classify_cc_args(&args_macos, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_macos, _) = build_remote_c_request(
            &args_macos,
            &inv_macos,
            &darwin_identity,
            &roots,
            &env,
            pp,
            "foo.o",
            true,
        )
        .expect("explicit macos target should build valid ExecuteCRequest");
        assert_eq!(req_macos.target_triple, "aarch64-apple-darwin");
        assert_eq!(req_macos.deployment_target, "14.5");
        assert_eq!(req_macos.language, "objective-c++");
        assert!(req_macos.no_cache);
        assert_eq!(req_macos.compile_flags, vec!["-std=c++20"]);
        assert_eq!(
            crate::coordinator::validate::validate_execute_c_request(&req_macos),
            Ok(())
        );

        // 3. -mtargetos=macos14.2 stripped cleanly; simulator / ios rejected
        let args_mtarget = sargs(&[
            "-mtargetos=macos14.2",
            "-O2",
            "-c",
            "foo.c",
            "-o",
            "foo.o",
        ]);
        let inv_mtarget = match classify_cc_args(&args_mtarget, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_mtarget, _) = build_remote_c_request(
            &args_mtarget,
            &inv_mtarget,
            &darwin_identity,
            &roots,
            &env,
            pp,
            "foo.o",
            false,
        )
        .expect("-mtargetos=macos14.2 should build valid ExecuteCRequest");
        assert_eq!(req_mtarget.deployment_target, "14.2");
        assert_eq!(req_mtarget.compile_flags, vec!["-O2"]);
        assert_eq!(
            crate::coordinator::validate::validate_execute_c_request(&req_mtarget),
            Ok(())
        );

        assert!(extract_macos_deployment_flag("-mmacosx-version-min=14.0-simulator").is_none());
        for bad_args in [
            sargs(&["-mtargetos=macos14.0-simulator", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-mmacosx-version-min=14.0-simulator", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-mmacosx-version-min=bad", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-mtargetos=ios17.0", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&[
                "-target",
                "aarch64-apple-darwin",
                "-arch",
                "x86_64",
                "-c",
                "foo.c",
                "-o",
                "foo.o",
            ]),
        ] {
            let inv = match classify_cc_args(&bad_args, false, &env) {
                CcClassification::Eligible(inv) => inv,
                other => panic!("expected Eligible for {bad_args:?}, got {other:?}"),
            };
            assert!(
                build_remote_c_request(
                    &bad_args,
                    &inv,
                    &darwin_identity,
                    &roots,
                    &env,
                    pp,
                    "foo.o",
                    false,
                )
                .is_none(),
                "expected None for {bad_args:?}"
            );
        }

        // 4. Non-macOS Apple deployment env var forces None
        let mut ios_env = HashMap::new();
        ios_env.insert("IPHONEOS_DEPLOYMENT_TARGET".to_string(), "17.0".to_string());
        assert!(
            build_remote_c_request(
                &args_darwin,
                &inv_darwin,
                &darwin_identity,
                &roots,
                &ios_env,
                pp,
                "foo.o",
                false,
            )
            .is_none()
        );

        // 5. Linux host + --target x86_64-unknown-linux-gnu (also verifies --target value isn't dropped!)
        let linux_identity = CompilerIdentity {
            version_banner: "Ubuntu clang version 19.1.7".to_string(),
            target_triple: "x86_64-linux-gnu".to_string(),
            default_defines_digest: "b".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let mut mac_env = HashMap::new();
        mac_env.insert("MACOSX_DEPLOYMENT_TARGET".to_string(), "14.0".to_string());
        let args_linux = sargs(&[
            "--target",
            "x86_64-unknown-linux-gnu",
            "-O2",
            "-c",
            "foo.c",
            "-o",
            "foo.o",
        ]);
        let inv_linux = match classify_cc_args(&args_linux, false, &mac_env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_linux, _) = build_remote_c_request(
            &args_linux,
            &inv_linux,
            &linux_identity,
            &roots,
            &mac_env,
            pp,
            "foo.o",
            false,
        )
        .expect("linux target should ignore MACOSX_DEPLOYMENT_TARGET env var");
        assert_eq!(req_linux.target_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(req_linux.deployment_target, "");
        assert_eq!(
            crate::coordinator::validate::validate_execute_c_request(&req_linux),
            Ok(())
        );
        // Also verify compute_cc_cache_key keeps both tokens of `--target <val>`.
        let (norm_local_flags, _) =
            normalize_compile_flags_and_placeholders(&args_linux, &inv_linux, &roots);
        assert_eq!(
            norm_local_flags,
            vec!["--target", "x86_64-unknown-linux-gnu", "-O2", "-c"]
        );

        // Explicit Darwin CLI deployment flag on Linux target returns None.
        let args_linux_bad = sargs(&[
            "--target",
            "x86_64-unknown-linux-gnu",
            "-mmacosx-version-min=14.0",
            "-c",
            "foo.c",
            "-o",
            "foo.o",
        ]);
        let inv_linux_bad = match classify_cc_args(&args_linux_bad, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(
            build_remote_c_request(
                &args_linux_bad,
                &inv_linux_bad,
                &linux_identity,
                &roots,
                &env,
                pp,
                "foo.o",
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn gcc_to_clang_compat_preamble_and_gnu23_propagation() {
        assert_eq!(
            normalize_linux_host_triple("x86_64-redhat-linux"),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            normalize_linux_host_triple("aarch64-redhat-linux"),
            Some("aarch64-unknown-linux-gnu")
        );

        let gcc_x86_identity = CompilerIdentity {
            version_banner: "gcc (GCC) 15.1.1 20250425 (Red Hat 15.1.1-1)".to_string(),
            target_triple: "x86_64-redhat-linux".to_string(),
            default_defines_digest: "c".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let gcc_aarch64_identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0".to_string(),
            target_triple: "aarch64-redhat-linux".to_string(),
            default_defines_digest: "d".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let clang_identity = CompilerIdentity {
            version_banner: "Ubuntu clang version 19.1.1".to_string(),
            target_triple: "x86_64-linux-gnu".to_string(),
            default_defines_digest: "e".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };

        let env = HashMap::new();
        let roots = vec![("/ws".to_string(), Cow::Borrowed("/__mr_cwd__"))];
        let base_args = sargs(&["-O2", "-c", "src/jemalloc.c", "-o", "jemalloc.o"]);
        let inv = match classify_cc_args(&base_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };

        // 1. GCC x86_64 + C + _Float32/_Float64/_Float128 (with non-matching _Float32_t)
        let pp_x86 = b"# 1 \"src/jemalloc.c\"\ntypedef _Float32 f32;\ntypedef _Float64 f64;\ntypedef _Float128 f128;\ntypedef float _Float32_t;\n";
        let (req_x86, remote_pp_x86) = build_remote_c_request(
            &base_args,
            &inv,
            &gcc_x86_identity,
            &roots,
            &env,
            pp_x86,
            "jemalloc.o",
            false,
        )
        .expect("GCC x86_64 invocation should produce remote request");
        let expected_preamble_x86 = b"__extension__ typedef float _Float32; __extension__ typedef double _Float64; __extension__ typedef __float128 _Float128;\n";
        assert!(remote_pp_x86.starts_with(expected_preamble_x86));
        assert_eq!(
            &remote_pp_x86[expected_preamble_x86.len()..],
            pp_x86.as_slice()
        );
        assert_eq!(
            req_x86.preprocessed_digest,
            blake3::hash(remote_pp_x86.as_ref()).to_hex().to_string()
        );
        assert_eq!(req_x86.preprocessed_size_bytes, remote_pp_x86.len() as u64);

        // 2. GCC aarch64 + C + _Float128 emits `long double _Float128;` (not `__float128`)
        let pp_arm = b"# 1 \"src/jemalloc.c\"\ntypedef _Float128 f128;\n";
        let (req_arm, remote_pp_arm) = build_remote_c_request(
            &base_args,
            &inv,
            &gcc_aarch64_identity,
            &roots,
            &env,
            pp_arm,
            "jemalloc.o",
            false,
        )
        .expect("GCC aarch64 invocation should produce remote request");
        assert_eq!(req_arm.target_triple, "aarch64-unknown-linux-gnu");
        let expected_preamble_arm = b"__extension__ typedef long double _Float128;\n";
        assert!(remote_pp_arm.starts_with(expected_preamble_arm));
        assert_eq!(
            &remote_pp_arm[expected_preamble_arm.len()..],
            pp_arm.as_slice()
        );

        // 3. Already-defined `typedef float _Float32;` is NOT duplicated
        let pp_existing = b"# 1 \"src/jemalloc.c\"\ntypedef float _Float32;\ntypedef _Float32 my_f32;\ntypedef _Float64 my_f64;\n";
        let (_req_existing, remote_pp_existing) = build_remote_c_request(
            &base_args,
            &inv,
            &gcc_x86_identity,
            &roots,
            &env,
            pp_existing,
            "jemalloc.o",
            false,
        )
        .expect("existing typedef case should succeed");
        let expected_preamble_existing = b"__extension__ typedef double _Float64;\n";
        assert!(remote_pp_existing.starts_with(expected_preamble_existing));
        assert_eq!(
            &remote_pp_existing[expected_preamble_existing.len()..],
            pp_existing.as_slice()
        );

        // 4. Clang banner returns borrowed normalized_preprocessed with no preamble and no -std=gnu23
        let pp_c23 = b"# 1 \"src/ring.c\"\ntypedef typeof(nullptr) nullptr_t;\ntypedef _Float32 f32;\n";
        let (req_clang, remote_pp_clang) = build_remote_c_request(
            &base_args,
            &inv,
            &clang_identity,
            &roots,
            &env,
            pp_c23,
            "ring.o",
            false,
        )
        .expect("Clang invocation should succeed");
        assert!(matches!(remote_pp_clang, Cow::Borrowed(_)));
        assert_eq!(remote_pp_clang.as_ref(), pp_c23.as_slice());
        assert!(!req_clang.compile_flags.iter().any(|f| f == "-std=gnu23"));

        // 5. GCC 15 `<stddef.h>` `typeof(nullptr)` without `-std=` appends `-std=gnu23`;
        //    with explicit `-std=gnu11` does NOT append `-std=gnu23`.
        let (req_gnu23, _) = build_remote_c_request(
            &base_args,
            &inv,
            &gcc_x86_identity,
            &roots,
            &env,
            pp_c23,
            "ring.o",
            false,
        )
        .expect("GCC C23 propagation case should succeed");
        assert!(req_gnu23.compile_flags.iter().any(|f| f == "-std=gnu23"));

        let gnu11_args = sargs(&["-std=gnu11", "-O2", "-c", "src/ring.c", "-o", "ring.o"]);
        let inv_gnu11 = match classify_cc_args(&gnu11_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_gnu11, _) = build_remote_c_request(
            &gnu11_args,
            &inv_gnu11,
            &gcc_x86_identity,
            &roots,
            &env,
            pp_c23,
            "ring.o",
            false,
        )
        .expect("explicit -std=gnu11 case should succeed");
        assert_eq!(
            req_gnu11
                .compile_flags
                .iter()
                .filter(|f| f.starts_with("-std="))
                .collect::<Vec<_>>(),
            vec!["-std=gnu11"]
        );

        // 6. If `clang` is available on the test host, verify a synthetic GCC-style `.i`
        //    compiles cleanly under `clang -x cpp-output -c` with the generated preamble + flags.
        if cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
            && std::process::Command::new("clang")
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            let host_gcc_identity = if cfg!(target_arch = "aarch64") {
                &gcc_aarch64_identity
            } else {
                &gcc_x86_identity
            };
            let synthetic_pp = b"# 1 \"synthetic.c\"\ntypedef _Float32 f32_t;\ntypedef _Float64 f64_t;\ntypedef _Float128 f128_t;\ntypedef typeof(nullptr) my_np_t;\nint f(void) { return 42; }\n";
            let (req_compile, remote_pp_compile) = build_remote_c_request(
                &base_args,
                &inv,
                host_gcc_identity,
                &roots,
                &env,
                synthetic_pp,
                "synthetic.o",
                false,
            )
            .expect("synthetic GCC C23 + float compat request should succeed");
            assert!(
                req_compile
                    .compile_flags
                    .iter()
                    .any(|f| f == "-std=gnu23")
            );
            let tmp = tempfile::tempdir().unwrap();
            let pp_file = tmp.path().join("synthetic.i");
            let obj_file = tmp.path().join("synthetic.o");
            std::fs::write(&pp_file, remote_pp_compile.as_ref()).unwrap();
            let out = std::process::Command::new("clang")
                .args(&req_compile.compile_flags)
                .arg("-x")
                .arg("cpp-output")
                .arg("-c")
                .arg(&pp_file)
                .arg("-o")
                .arg(&obj_file)
                .output()
                .expect("failed to invoke host clang");
            assert!(
                out.status.success(),
                "host clang failed on compat-preambled .i (exit {:?}):\nstderr:\n{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // 7. GCC glibc 2-arg `__attribute__ ((__malloc__ (dealloc, 1)))` is scrubbed to spaces
        //    (preserving 0-arg `__attribute__ ((__malloc__))` and exact newline count), while
        //    Clang pass-through leaves it untouched.
        let pp_dealloc = b"# 1 \"stdlib.h\"\nextern void *my_alloc(unsigned long)\n  __attribute__ ((__malloc__)) __attribute__ ((__malloc__\n    (__builtin_free, 1)));\n";
        let scrubbed = scrub_gcc_dealloc_malloc_attrs(pp_dealloc);
        assert!(matches!(scrubbed, Cow::Owned(_)));
        let scrubbed_str = std::str::from_utf8(scrubbed.as_ref()).unwrap();
        assert!(
            scrubbed_str.contains("__attribute__ ((__malloc__))"),
            "0-arg __malloc__ must be preserved: {scrubbed_str}"
        );
        assert!(
            !scrubbed_str.contains("__builtin_free"),
            "2-arg __malloc__ must be scrubbed: {scrubbed_str}"
        );
        assert_eq!(
            pp_dealloc.iter().filter(|&&b| b == b'\n').count(),
            scrubbed.iter().filter(|&&b| b == b'\n').count(),
            "line count must be preserved"
        );
        assert_eq!(pp_dealloc.len(), scrubbed.len());

        let (req_dealloc, remote_pp_dealloc) = build_remote_c_request(
            &base_args,
            &inv,
            &gcc_x86_identity,
            &roots,
            &env,
            pp_dealloc,
            "dealloc.o",
            false,
        )
        .expect("GCC dealloc scrub request should succeed");
        assert!(!contains_subslice(remote_pp_dealloc.as_ref(), b"__builtin_free"));
        assert_eq!(
            req_dealloc.preprocessed_digest,
            blake3::hash(remote_pp_dealloc.as_ref()).to_hex().to_string()
        );
        assert_eq!(
            req_dealloc.preprocessed_size_bytes,
            remote_pp_dealloc.len() as u64
        );

        let (_, remote_pp_clang_dealloc) = build_remote_c_request(
            &base_args,
            &inv,
            &clang_identity,
            &roots,
            &env,
            pp_dealloc,
            "dealloc.o",
            false,
        )
        .expect("Clang dealloc pass-through should succeed");
        assert!(matches!(remote_pp_clang_dealloc, Cow::Borrowed(_)));
        assert!(contains_subslice(
            remote_pp_clang_dealloc.as_ref(),
            b"__builtin_free"
        ));

        // 8. GCC-private builtins (`__builtin_c23_`, `__builtin_ia32_`, `__builtin_aarch64_`)
        //    bail out immediately (None -> local GCC), and GCC C requests carry
        //    `-Werror=implicit-function-declaration` + benign cross-compiler `-Wno-*` flags.
        for bad_pp in [
            b"# 1 \"a.c\"\nvoid f(int x, ...) { __builtin_c23_va_start(ap, x); }\n".as_slice(),
            b"# 1 \"b.c\"\nint g(void) { return __builtin_ia32_packsswb(a, b); }\n".as_slice(),
            b"# 1 \"c.c\"\nint h(void) { return __builtin_aarch64_im_lane_boundsi(1, 0); }\n"
                .as_slice(),
        ] {
            assert!(
                build_remote_c_request(
                    &base_args,
                    &inv,
                    &gcc_x86_identity,
                    &roots,
                    &env,
                    bad_pp,
                    "bad.o",
                    false,
                )
                .is_none(),
                "GCC-private builtin input must bail out locally"
            );
        }
        assert!(
            req_dealloc
                .compile_flags
                .iter()
                .any(|f| f == "-Werror=implicit-function-declaration")
        );
        assert!(
            req_dealloc
                .compile_flags
                .iter()
                .any(|f| f == "-Wno-unknown-warning-option")
        );
        assert!(
            req_dealloc
                .compile_flags
                .iter()
                .any(|f| f == "-Wno-ignored-attributes")
        );
        assert!(
            req_dealloc
                .compile_flags
                .iter()
                .any(|f| f == "-Wno-parentheses-equality")
        );
        assert!(
            !req_clang
                .compile_flags
                .iter()
                .any(|f| f == "-Werror=implicit-function-declaration")
        );
    }

    #[tokio::test]
    async fn cc_wrap_records_c_object_telemetry_span_when_build_id_present() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
            Option<String>,
            i32,
            CrateSpanWire,
        )>::new()));
        let recorded_srv = std::sync::Arc::clone(&recorded);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded_conn = std::sync::Arc::clone(&recorded_srv);
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    if let Ok(crate::client::daemon::DaemonRequest::RecordCrateSpan {
                        build_id,
                        source,
                        span,
                        ..
                    }) = serde_json::from_slice::<crate::client::daemon::DaemonRequest>(&payload)
                    {
                        recorded_conn.lock().unwrap().push((build_id, source, span));
                    }
                    let ack = serde_json::to_vec(&crate::client::daemon::DaemonResponse::Ack)
                        .unwrap();
                    let _ = stream
                        .write_all(&(ack.len() as u32).to_be_bytes())
                        .await;
                    let _ = stream.write_all(&ack).await;
                });
            }
        });

        let dc = DaemonClient::for_socket(&sock_path);
        let mut cfg = Config::default();
        cfg.client.coordinator_url = "https://coord.example:9876".to_string();
        cfg.client.upload_build_telemetry = true;
        cfg.client.disable = false;

        let inv = CcInvocation {
            input_path: PathBuf::from("vendor/zstd/decompress.c"),
            output_path: PathBuf::from("decompress.o"),
            language_mode: "c".to_string(),
            depfile_path: None,
            has_mt_or_mq: false,
            debuginfo_enabled: false,
            explicit_target: Some("aarch64-apple-darwin".to_string()),
            explicit_arch: None,
            deployment_target: None,
        };
        let cwd = dir.path();
        let started_at = std::time::Instant::now();

        // 1. Without SHARDC_BUILD_ID, nothing is recorded.
        let env_no_id = HashMap::new();
        maybe_record_c_telemetry_span(
            &cfg,
            &dc,
            cwd,
            &env_no_id,
            &inv.input_path,
            "aarch64-apple-darwin",
            1_700_000_000_000,
            started_at,
            CrateOutcomeProto::CrateOutcomeRemoteHit,
            "remote_c_obj",
            None,
            0,
            b"",
        )
        .await;
        assert!(recorded.lock().unwrap().is_empty());

        // 2. With SHARDC_BUILD_ID and GITHUB_ACTIONS=true, records CRATE_KIND_C_OBJECT span.
        let mut env_with_id = HashMap::new();
        env_with_id.insert("SHARDC_BUILD_ID".to_string(), "bld-mac-1".to_string());
        env_with_id.insert("CARGO_PKG_NAME".to_string(), "zstd-sys".to_string());
        env_with_id.insert("GITHUB_ACTIONS".to_string(), "true".to_string());

        maybe_record_c_telemetry_span(
            &cfg,
            &dc,
            cwd,
            &env_with_id,
            &inv.input_path,
            "aarch64-apple-darwin",
            1_700_000_000_000,
            started_at,
            CrateOutcomeProto::CrateOutcomeRemoteMiss,
            "remote_c_obj",
            None,
            0,
            b"",
        )
        .await;

        maybe_record_c_telemetry_span(
            &cfg,
            &dc,
            cwd,
            &env_with_id,
            &inv.input_path,
            "aarch64-apple-darwin",
            1_700_000_000_010,
            started_at,
            CrateOutcomeProto::CrateOutcomeLocalFallback,
            "local_fallback",
            Some("no_clang_worker"),
            0,
            b"",
        )
        .await;

        let got = recorded.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0.as_deref(), Some("bld-mac-1"));
        assert_eq!(
            got[0].1,
            BuildSourceProto::BuildSourceGithubActions as i32
        );
        assert_eq!(got[0].2.crate_name, "zstd-sys");
        assert_eq!(got[0].2.kind, CrateKindProto::CrateKindCObject as i32);
        assert_eq!(
            got[0].2.outcome,
            CrateOutcomeProto::CrateOutcomeRemoteMiss as i32
        );
        assert_eq!(got[0].2.target_triple, "aarch64-apple-darwin");
        assert_eq!(got[0].2.link_mode, "");
        assert_eq!(got[0].2.shadow_proc_macro_count, 0);
        assert_eq!(got[0].2.offload_category, "remote_c_obj");

        assert_eq!(
            got[1].2.outcome,
            CrateOutcomeProto::CrateOutcomeLocalFallback as i32
        );
        assert_eq!(got[1].2.offload_category, "local_fallback");
        assert_eq!(got[1].2.fallback_reason, "no_clang_worker");

        srv.abort();
    }

    #[test]
    fn is_relocatable_dep_root_env_accepts_cargo_build_and_registry_and_rejects_system_and_scalars() {
        // Accepted Cargo < 1.100 build dir
        assert!(is_relocatable_dep_root_env(
            "DEP_FOO_INCLUDE",
            "/tmp/target/debug/build/foo-0123456789abcdef/out/include"
        ));
        // Accepted Cargo >= 1.100 build dir
        assert!(is_relocatable_dep_root_env(
            "DEP_FOO-BAR_ROOT",
            "/tmp/target/debug/build/foo/0123456789abcdef/out"
        ));
        // Accepted immutable crates.io registry dir (standard & pre-release)
        assert!(is_relocatable_dep_root_env(
            "DEP_ZSTD_INCLUDE",
            "/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/zstd-sys-2.0.0/zstd/lib"
        ));
        assert!(is_relocatable_dep_root_env(
            "DEP_FOO_INCLUDE",
            "/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/foo-sys-1.0.0-alpha.1/include"
        ));

        // Rejected paths and scalars
        for (k, v) in [
            ("DEP_FOO_INCLUDE", "/usr/include"),
            ("DEP_FOO_INCLUDE", "/usr/build/foo"),
            ("DEP_FOO_INCLUDE", "/build/foo-0123456789abcdef"),
            (
                "DEP_FOO_INCLUDE",
                "/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/foo-bar/include",
            ),
            (
                "DEP_FOO_INCLUDE",
                "/tmp/target/debug/build/foo-0123456789abcdef/../etc",
            ),
            (
                "DEP_FOO_INCLUDE",
                "/tmp/target/debug/build/foo-0123456789abcdef/out=1",
            ),
            (
                "DEP_FOO_INCLUDE",
                "/tmp/target/debug/build/foo-0123456789abcdef/out\0x",
            ),
            ("DEP_FOO_STATIC", "1"),
            ("DEP_FOO_BOOL", "true"),
            ("DEP_FOO_VER", "1.2.3"),
            ("DEP_", "/tmp/target/debug/build/foo-0123456789abcdef/out"),
            (
                "DEP_FOO BAR",
                "/tmp/target/debug/build/foo-0123456789abcdef/out",
            ),
            (
                "FOO_INCLUDE",
                "/tmp/target/debug/build/foo-0123456789abcdef/out",
            ),
            (
                "DEP_FOO_INCLUDE",
                "relative/build/foo-0123456789abcdef/out",
            ),
        ] {
            assert!(
                !is_relocatable_dep_root_env(k, v),
                "expected rejection for ({k:?}, {v:?})"
            );
        }
    }

    #[test]
    fn build_preprocess_args_and_local_compile_args_inject_macro_prefix_map_independently_of_debuginfo() {
        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            "/tmp/target/debug/build/my-crate-0123456789abcdef/out".to_string(),
        );
        env.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/tmp/target".to_string(),
        );
        env.insert(
            "DEP_ZSTD_INCLUDE".to_string(),
            "/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/zstd-sys-2.0.0/zstd/lib"
                .to_string(),
        );
        // Equal-length prio-5 DEP_* roots to verify deterministic tie-break ordering
        env.insert(
            "DEP_B_INC".to_string(),
            "/tmp/target/debug/build/dep-11111111/incb".to_string(),
        );
        env.insert(
            "DEP_A_INC".to_string(),
            "/tmp/target/debug/build/dep-11111111/inca".to_string(),
        );
        let roots = build_normalization_roots(Path::new("/ws/crate"), &env);

        let args = sargs(&["-O2", "-c", "foo.c", "-o", "foo.o"]);
        let inv = match classify_cc_args(&args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(!inv.debuginfo_enabled);

        // 1. Both build_preprocess_args and build_local_compile_args inject -fmacro-prefix-map when debuginfo=false
        let pp_args = build_preprocess_args(&args, &inv, true, &roots);
        let pp_maps: Vec<&str> = pp_args
            .iter()
            .filter_map(|a| a.strip_prefix("-fmacro-prefix-map="))
            .collect();
        assert!(!pp_maps.is_empty());

        let local_args = build_local_compile_args(&args, false, true, &roots);
        assert!(
            !local_args.iter().any(|a| a.starts_with("-fdebug-prefix-map=")),
            "debuginfo=false must not inject -fdebug-prefix-map"
        );
        let local_maps: Vec<&str> = local_args
            .iter()
            .filter_map(|a| a.strip_prefix("-fmacro-prefix-map="))
            .collect();
        assert_eq!(pp_maps, local_maps);

        // Shortest-first, longest-last order, including dynamic DEP_* roots
        let tgt_pos = local_maps
            .iter()
            .position(|m| m.ends_with("=/__mr_target__"))
            .unwrap();
        let out_pos = local_maps
            .iter()
            .position(|m| m.ends_with("=/__mr_out__"))
            .unwrap();
        let zstd_pos = local_maps
            .iter()
            .position(|m| m.ends_with("=/__mr_dep_DEP_ZSTD_INCLUDE__"))
            .unwrap();
        assert!(tgt_pos < out_pos);
        assert!(out_pos < zstd_pos);

        // Equal-length prio-5 DEP_* roots: roots has lexical ascending path tie-break, so rev() is descending
        let dep_a_pos = local_maps
            .iter()
            .position(|m| m.ends_with("=/__mr_dep_DEP_A_INC__"))
            .unwrap();
        let dep_b_pos = local_maps
            .iter()
            .position(|m| m.ends_with("=/__mr_dep_DEP_B_INC__"))
            .unwrap();
        assert!(dep_b_pos < dep_a_pos);

        // Also check normalized preprocessed lines rewrite DEP_* roots
        let norm = String::from_utf8(normalize_preprocessed_lines(
            b"# 1 \"/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/zstd-sys-2.0.0/zstd/lib/zstd.h\"\n",
            &roots,
        ))
        .unwrap();
        assert_eq!(norm, "# 1 \"/__mr_dep_DEP_ZSTD_INCLUDE__/zstd.h\"\n");

        // 2. Omitted when supports_macro_prefix_map = false
        let pp_no_macro = build_preprocess_args(&args, &inv, false, &roots);
        assert!(!pp_no_macro.iter().any(|a| a.starts_with("-fmacro-prefix-map=")));
        let local_no_macro = build_local_compile_args(&args, false, false, &roots);
        assert!(!local_no_macro.iter().any(|a| a.starts_with("-fmacro-prefix-map=")));
    }

    #[test]
    fn compute_cc_cache_key_sensitive_to_supports_macro_prefix_map() {
        let mut id_with = CompilerIdentity {
            version_banner: "clang 19.1.7".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            default_defines_digest: "deadbeef".to_string(),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let env = HashMap::new();
        let roots = build_normalization_roots(Path::new("/ws"), &env);
        let args = sargs(&["-O2", "-c", "foo.c", "-o", "foo.o"]);
        let inv = match classify_cc_args(&args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let pp = b"# 1 \"/__mr_cwd__/foo.c\"\nint x(void) { return 1; }\n";
        let key_with = compute_cc_cache_key(&args, &inv, &id_with, &roots, &env, pp);
        id_with.supports_macro_prefix_map = false;
        let key_without = compute_cc_cache_key(&args, &inv, &id_with, &roots, &env, pp);
        assert_ne!(key_with, key_without);
    }

    #[tokio::test]
    async fn probe_cache_invalidates_legacy_json_missing_supports_macro_prefix_map() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let fake_cc = cwd.join("cc");
        let fake_script = "#!/bin/sh\ncase \"$1\" in\n--version) echo 'fakecc 2.0';;\n-dumpmachine) echo 'x86_64-linux-gnu';;\n-dM) echo '#define __FAKE__ 2';;\n-fdebug-prefix-map=*) exit 0;;\n-fmacro-prefix-map=*) exit 0;;\n*) exit 1;;\nesac\n";
        make_executable(&fake_cc, fake_script);

        let cfg = Config {
            data_dir: Some(cwd.join("data")),
            ..Default::default()
        };
        let cache_path = cwd.join("data/client/cc_probe_cache.json");
        std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();

        let key = compiler_probe_cache_key(&fake_cc, "c").unwrap();
        let legacy_json = serde_json::json!({
            key.clone(): {
                "version_banner": "stale-legacy-banner",
                "target_triple": "stale-triple",
                "default_defines_digest": "0000",
                "supports_debug_prefix_map": false
            }
        });
        std::fs::write(&cache_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();

        let id = probe_compiler_identity(&cfg, &fake_cc, "c", cwd)
            .await
            .unwrap();
        assert_eq!(id.version_banner, "fakecc 2.0");
        assert!(id.supports_debug_prefix_map);
        assert!(id.supports_macro_prefix_map);

        let rewritten: HashMap<String, CompilerIdentity> =
            serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
        assert_eq!(rewritten.get(&key), Some(&id));
    }

    #[test]
    fn classify_cc_args_treats_conftest_and_cmake_tmp_as_passthrough() {
        let env = HashMap::new();
        for probe in [
            sargs(&["-c", "conftest.c", "-o", "conftest.o"]),
            sargs(&["-c", "conftest.cpp", "-o", "conftest.o"]),
            sargs(&["-c", "/tmp/foo/CMakeTmp/testCCompiler.c", "-o", "test.o"]),
            sargs(&["-c", "build/CMakeFiles/cmTC_12ab3.dir/src.c", "-o", "src.o"]),
        ] {
            assert_eq!(
                classify_cc_args(&probe, false, &env),
                CcClassification::PassThrough("ephemeral configure probe"),
                "expected ephemeral configure probe passthrough for {probe:?}"
            );
        }

        // Non-C/C++ conftest.S must keep its extension passthrough reason.
        assert_eq!(
            classify_cc_args(&sargs(&["-c", "conftest.S", "-o", "conftest.o"]), false, &env),
            CcClassification::PassThrough("non-C/C++ input extension")
        );

        for normal in [
            sargs(&["-c", "src/conftest_helper.c", "-o", "conftest_helper.o"]),
            sargs(&["-c", "src/jemalloc.c", "-o", "jemalloc.o"]),
        ] {
            assert!(
                matches!(
                    classify_cc_args(&normal, false, &env),
                    CcClassification::Eligible(_)
                ),
                "expected Eligible for {normal:?}"
            );
        }
    }

    #[test]
    fn resolve_real_compiler_no_config_skips_self_exe_and_cc_wrap_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();

        let self_exe = cwd.join("shardc");
        make_executable(&self_exe, "#!/bin/sh\n# shardc-self\nexit 0\n");

        let cc_wrap_dir = cwd.join("bin/cc-wrap");
        std::fs::create_dir_all(&cc_wrap_dir).unwrap();
        let wrap_cc = cc_wrap_dir.join("cc");
        let wrap_cxx = cc_wrap_dir.join("c++");
        std::os::unix::fs::symlink(&self_exe, &wrap_cc).unwrap();
        // Distinct target inside cc-wrap/ must still be skipped via sibling check.
        make_executable(&wrap_cxx, "#!/bin/sh\n# wrap-cxx\nexit 0\n");

        let shardc_dir = cwd.join("shardc_dir");
        let shardc_cc = shardc_dir.join("shardc-cc");
        let shardc_cxx = shardc_dir.join("shardc-cxx");
        make_executable(&shardc_cc, "#!/bin/sh\n# shardc-cc\nexit 0\n");
        make_executable(&shardc_cxx, "#!/bin/sh\n# shardc-cxx\nexit 0\n");
        assert!(is_shardc_cc_wrapper_no_config(
            &shardc_cc,
            Some(&wrap_cc),
            cwd,
            &self_exe
        ));
        assert!(is_shardc_cc_wrapper_no_config(
            &shardc_cxx,
            Some(&wrap_cc),
            cwd,
            &self_exe
        ));

        let self_copy_dir = cwd.join("self_copy");
        let copied_cc = self_copy_dir.join("cc");
        std::fs::create_dir_all(&self_copy_dir).unwrap();
        std::fs::copy(&self_exe, &copied_cc).unwrap();
        let mut perms = std::fs::metadata(&copied_cc).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&copied_cc, perms).unwrap();

        let real_dir = cwd.join("real");
        let real_cc = real_dir.join("cc");
        let real_cxx = real_dir.join("c++");
        make_executable(&real_cc, "#!/bin/sh\n# real-cc\nexit 0\n");
        make_executable(&real_cxx, "#!/bin/sh\n# real-cxx\nexit 0\n");

        let path_env =
            std::env::join_paths([&cc_wrap_dir, &shardc_dir, &self_copy_dir, &real_dir]).unwrap();
        assert_eq!(
            resolve_real_compiler_no_config(
                false,
                cwd,
                Some(&wrap_cc),
                &self_exe,
                Some(path_env.as_os_str()),
            )
            .unwrap(),
            real_cc
        );
        assert_eq!(
            resolve_real_compiler_no_config(
                true,
                cwd,
                Some(&wrap_cc),
                &self_exe,
                Some(path_env.as_os_str()),
            )
            .unwrap(),
            real_cxx
        );
    }

    #[test]
    fn should_sync_cc_passthrough_handles_disable_eligible_passthrough_and_msvc() {
        let eligible_args = sargs(&["-c", "foo.c", "-o", "foo.o"]);
        let empty_env = HashMap::new();
        assert!(!should_sync_cc_passthrough(false, false, &eligible_args, &empty_env));

        let mut disable_one = HashMap::new();
        disable_one.insert("SHARDC_DISABLE".to_string(), "1".to_string());
        assert!(should_sync_cc_passthrough(false, false, &eligible_args, &disable_one));

        let mut disable_zero = HashMap::new();
        disable_zero.insert("SHARDC_DISABLE".to_string(), "0".to_string());
        assert!(!should_sync_cc_passthrough(false, false, &eligible_args, &disable_zero));

        for pt_args in [
            sargs(&["-E", "foo.c"]),
            sargs(&["--version"]),
            sargs(&["-c", "conftest.c", "-o", "conftest.o"]),
        ] {
            assert!(
                should_sync_cc_passthrough(false, false, &pt_args, &empty_env),
                "expected sync passthrough for {pt_args:?}"
            );
        }

        // MSVC invocations never use the GNU/Clang sync fast-path.
        assert!(!should_sync_cc_passthrough(false, true, &eligible_args, &disable_one));
        assert!(!should_sync_cc_passthrough(
            false,
            true,
            &sargs(&["-E", "foo.c"]),
            &empty_env
        ));
    }

    #[tokio::test]
    async fn cc_wrap_prefers_remote_clang_before_local_c_object_cache_and_falls_back_to_local_cache()
     {
        use crate::client::daemon::{DaemonRequest, DaemonResponse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let remote_obj_bytes = b"remote-clang-elf-object".to_vec();
        let remote_staged = staging_dir.join("remote_staged.o");
        std::fs::write(&remote_staged, &remote_obj_bytes).unwrap();
        let remote_digest = blake3::hash(&remote_obj_bytes).to_hex().to_string();

        let local_obj_bytes = b"local-gcc-cached-object".to_vec();
        let local_staged = staging_dir.join("local_staged.o");
        std::fs::write(&local_staged, &local_obj_bytes).unwrap();
        let local_digest = blake3::hash(&local_obj_bytes).to_hex().to_string();

        let sock_path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let remote_should_fallback =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let recorded_srv = std::sync::Arc::clone(&recorded);
        let fallback_srv = std::sync::Arc::clone(&remote_should_fallback);
        let remote_staged_srv = remote_staged.clone();
        let remote_digest_srv = remote_digest.clone();
        let local_staged_srv = local_staged.clone();
        let local_digest_srv = local_digest.clone();

        let remote_size_srv = remote_obj_bytes.len() as u64;
        let local_size_srv = local_obj_bytes.len() as u64;

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded_conn = std::sync::Arc::clone(&recorded_srv);
                let fallback_conn = std::sync::Arc::clone(&fallback_srv);
                let remote_staged_conn = remote_staged_srv.clone();
                let remote_digest_conn = remote_digest_srv.clone();
                let local_staged_conn = local_staged_srv.clone();
                let local_digest_conn = local_digest_srv.clone();
                let remote_size = remote_size_srv;
                let local_size = local_size_srv;
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    let req: DaemonRequest = serde_json::from_slice(&payload).unwrap();
                    let resp = match req {
                        DaemonRequest::HasClangWorker { .. } => {
                            recorded_conn.lock().unwrap().push("HasClangWorker");
                            DaemonResponse::ClangWorkerAvailable { available: true }
                        }
                        DaemonRequest::ExecuteCRemote { .. } => {
                            recorded_conn.lock().unwrap().push("ExecuteCRemote");
                            if fallback_conn.load(std::sync::atomic::Ordering::SeqCst) {
                                DaemonResponse::ExecuteCRemoteResult {
                                    cache_hit: false,
                                    exit_code: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    staged_path: None,
                                    digest: None,
                                    size_bytes: 0,
                                    fallback_reason: Some("busy".to_string()),
                                    user_notice: None,
                                }
                            } else {
                                DaemonResponse::ExecuteCRemoteResult {
                                    cache_hit: true,
                                    exit_code: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    staged_path: Some(remote_staged_conn),
                                    digest: Some(remote_digest_conn),
                                    size_bytes: remote_size,
                                    fallback_reason: None,
                                    user_notice: None,
                                }
                            }
                        }
                        DaemonRequest::GetCObject { .. } => {
                            recorded_conn.lock().unwrap().push("GetCObject");
                            DaemonResponse::CObjectHit {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                staged_path: local_staged_conn,
                                digest: local_digest_conn,
                                size_bytes: local_size,
                            }
                        }
                        other => panic!("unexpected DaemonRequest: {other:?}"),
                    };
                    let encoded = serde_json::to_vec(&resp).unwrap();
                    let _ = stream
                        .write_all(&(encoded.len() as u32).to_be_bytes())
                        .await;
                    let _ = stream.write_all(&encoded).await;
                });
            }
        });

        let dc = DaemonClient::for_socket(&sock_path);
        let mut cfg = Config::default();
        cfg.client.coordinator_url = "https://coord.example:9876".to_string();
        cfg.client.upload_build_telemetry = false;
        cfg.client.disable = false;

        let args = sargs(&["-O2", "-c", "foo.c", "-o", "foo.o"]);
        let env = HashMap::new();
        let inv = match classify_cc_args(&args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 13.2.0) 13.2.0".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            default_defines_digest: "0".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let roots = vec![(
            dir.path().to_string_lossy().to_string(),
            Cow::Borrowed("/__mr_cwd__"),
        )];
        let normalized_pp = b"# 1 \"/__mr_cwd__/foo.c\"\nint foo(void) { return 1; }\n";
        let non_existent_compiler = dir.path().join("nonexistent-gcc");

        // Case 1: remote clang succeeds -> zero GetCObject requests.
        let abs_obj_1 = dir.path().join("out1/foo.o");
        let code1 = execute_cc_with_daemon_client(
            &cfg,
            &dc,
            &non_existent_compiler,
            &args,
            dir.path(),
            &env,
            &inv,
            &identity,
            &roots,
            normalized_pp,
            Some("local-c-cache-key"),
            true,
            &abs_obj_1,
            &staging_dir,
            "foo.o",
            1_700_000_000_000,
            std::time::Instant::now(),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(std::fs::read(&abs_obj_1).unwrap(), remote_obj_bytes);
        assert_eq!(
            *recorded.lock().unwrap(),
            vec!["HasClangWorker", "ExecuteCRemote"]
        );

        // Case 2: remote clang falls back -> local C cache hits without running local compiler.
        recorded.lock().unwrap().clear();
        remote_should_fallback.store(true, std::sync::atomic::Ordering::SeqCst);
        let abs_obj_2 = dir.path().join("out2/foo.o");
        let code2 = execute_cc_with_daemon_client(
            &cfg,
            &dc,
            &non_existent_compiler,
            &args,
            dir.path(),
            &env,
            &inv,
            &identity,
            &roots,
            normalized_pp,
            Some("local-c-cache-key"),
            true,
            &abs_obj_2,
            &staging_dir,
            "foo.o",
            1_700_000_000_000,
            std::time::Instant::now(),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(std::fs::read(&abs_obj_2).unwrap(), local_obj_bytes);
        assert_eq!(
            *recorded.lock().unwrap(),
            vec!["HasClangWorker", "ExecuteCRemote", "GetCObject"]
        );

        srv.abort();
    }

    #[test]
    fn coalesce_deferred_x86_intrin_markers_normalizes_shim_and_builds_remote_c_request() {
        let shim_dir = PathBuf::from("/tmp/shardc-intrin-shim-xyz");
        let base_roots = vec![(
            "/workspace/project".to_string(),
            Cow::Borrowed("/__mr_cwd__"),
        )];
        let re_roots = build_repreprocess_roots_with_shim(&base_roots, &shim_dir);
        let raw = format!(
            "# 1 \"/workspace/project/src/simd.c\"\n\
             # 1 \"{}/emmintrin.h\" 1 3 4\n\
             __SHARDC_DEFER_X86_INTRIN__ emmintrin.h\n\
             # 2 \"/workspace/project/src/simd.c\" 2\n\
             # 1 \"{}/smmintrin.h\" 1 3 4\n\
             __SHARDC_DEFER_X86_INTRIN__ smmintrin.h\n\
             # 1 \"{}/emmintrin.h\" 1 3 4\n\
             __SHARDC_DEFER_X86_INTRIN__ emmintrin.h\n\
             int simd_ok(void) {{ return 0; }}\n",
            shim_dir.display(),
            shim_dir.display(),
            shim_dir.display(),
        );
        let norm = normalize_preprocessed_lines(raw.as_bytes(), &re_roots);
        let norm_str = String::from_utf8(norm.clone()).unwrap();
        assert!(norm_str.contains("# 1 \"/__mr_intrin_shim__/emmintrin.h\" 1 3 4"));
        assert!(norm_str.contains("# 1 \"/__mr_intrin_shim__/smmintrin.h\" 1 3 4"));
        assert!(!norm_str.contains("/tmp/shardc-intrin-shim-xyz"));

        let (coalesced, found) = coalesce_deferred_x86_intrin_markers(&norm);
        assert!(found);
        let coalesced_str = String::from_utf8(coalesced.clone()).unwrap();
        assert_eq!(
            coalesced_str.matches('\n').count(),
            norm_str.matches('\n').count(),
            "coalescing must preserve line count"
        );
        assert_eq!(
            coalesced_str
                .matches("/* shardc:splice-x86-intrin:v1 emmintrin.h,smmintrin.h */")
                .count(),
            1
        );
        assert!(!coalesced_str.contains("__SHARDC_DEFER_X86_INTRIN__"));

        // Accepted by build_remote_c_request for x86_64 C and C++
        let env = HashMap::new();
        let gcc_c_identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 15.1.0) 15.1.0".to_string(),
            target_triple: "x86_64-linux-gnu".to_string(),
            default_defines_digest: "0".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let args_c = sargs(&["-O3", "-c", "simd.c", "-o", "simd.o"]);
        let inv_c = match classify_cc_args(&args_c, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let (req_c, out_c) = build_remote_c_request(
            &args_c,
            &inv_c,
            &gcc_c_identity,
            &base_roots,
            &env,
            &coalesced,
            "simd.o",
            false,
        )
        .expect("x86_64 C with valid splice directive must build ExecuteCRequest");
        assert_eq!(req_c.target_triple, "x86_64-unknown-linux-gnu");
        assert!(String::from_utf8_lossy(&out_c).contains("/* shardc:splice-x86-intrin:v1 emmintrin.h,smmintrin.h */"));

        let args_cpp = sargs(&["-O3", "-c", "simd.cc", "-o", "simd.o"]);
        let inv_cpp = match classify_cc_args(&args_cpp, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(
            build_remote_c_request(
                &args_cpp,
                &inv_cpp,
                &gcc_c_identity,
                &base_roots,
                &env,
                &coalesced,
                "simd.o",
                false,
            )
            .is_some(),
            "x86_64 C++ with valid splice directive must build ExecuteCRequest"
        );

        // Rejected by build_remote_c_request for Darwin
        let darwin_identity = CompilerIdentity {
            version_banner: "Apple clang version 16.0.0".to_string(),
            target_triple: "arm64-apple-darwin24.0.0".to_string(),
            default_defines_digest: "a".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        assert!(
            build_remote_c_request(
                &args_c,
                &inv_c,
                &darwin_identity,
                &base_roots,
                &env,
                &coalesced,
                "simd.o",
                false,
            )
            .is_none(),
            "Darwin must reject x86 intrinsic splice directives"
        );
    }

    #[test]
    fn has_gcc_only_builtins_fortify_flag_and_depfile_stripping() {
        assert!(has_gcc_only_remote_clang_incompatible_builtins(
            b"extern __inline void f() { __builtin_va_arg_pack(); }"
        ));

        let no_fortify_args = sargs(&["-O3", "-c", "dict.c", "-o", "dict.o"]);
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(
                &no_fortify_args,
                "c",
                b"__builtin_ia32_paddb128 __builtin_va_arg_pack()",
            ),
            GccRemoteClangFixes {
                needs_intrin: true,
                needs_fortify: true,
                needs_c17: false,
            }
        );
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(
                &no_fortify_args,
                "c",
                b"__builtin_c23_va_start __builtin_ia32_paddb128 __builtin_va_arg_pack()",
            ),
            GccRemoteClangFixes {
                needs_intrin: true,
                needs_fortify: true,
                needs_c17: true,
            }
        );
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(
                &no_fortify_args,
                "c",
                b"__builtin_aarch64_ __builtin_ia32_paddb128 __builtin_va_arg_pack()",
            ),
            GccRemoteClangFixes::NONE
        );

        assert!(args_explicitly_configure_fortify_source(&sargs(&[
            "-D_FORTIFY_SOURCE=2",
            "-c",
            "a.c"
        ])));
        assert!(args_explicitly_configure_fortify_source(&sargs(&[
            "-D",
            "_FORTIFY_SOURCE",
            "-c",
            "a.c"
        ])));
        assert!(args_explicitly_configure_fortify_source(&sargs(&[
            "-U",
            "_FORTIFY_SOURCE",
            "-c",
            "a.c"
        ])));
        assert!(!args_explicitly_configure_fortify_source(&sargs(&[
            "-U",
            "_FORTIFY_SOURCE_CUSTOM",
            "-o",
            "-D_FORTIFY_SOURCE",
            "-c",
            "a.c"
        ])));

        let env = HashMap::new();
        let gcc_arm_identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 15.1.0) 15.1.0".to_string(),
            target_triple: "aarch64-linux-gnu".to_string(),
            default_defines_digest: "0".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let gcc_x86_identity = CompilerIdentity {
            target_triple: "x86_64-linux-gnu".to_string(),
            ..gcc_arm_identity.clone()
        };
        let inv_no_target = match classify_cc_args(&no_fortify_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(is_linux_x86_64_gcc_remote_candidate(
            &inv_no_target,
            &gcc_x86_identity
        ));
        assert!(!is_linux_x86_64_gcc_remote_candidate(
            &inv_no_target,
            &gcc_arm_identity
        ));
        let args_explicit_x86 = sargs(&[
            "--target=x86_64-unknown-linux-gnu",
            "-c",
            "dict.c",
            "-o",
            "dict.o",
        ]);
        let inv_explicit_x86 = match classify_cc_args(&args_explicit_x86, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(is_linux_x86_64_gcc_remote_candidate(
            &inv_explicit_x86,
            &gcc_arm_identity
        ));
        let args_explicit_arm = sargs(&[
            "--target=aarch64-unknown-linux-gnu",
            "-c",
            "dict.c",
            "-o",
            "dict.o",
        ]);
        let inv_explicit_arm = match classify_cc_args(&args_explicit_arm, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(!is_linux_x86_64_gcc_remote_candidate(
            &inv_explicit_arm,
            &gcc_x86_identity
        ));

        let dep_args = sargs(&[
            "-O3",
            "-MD",
            "-MMD",
            "-MP",
            "-MF",
            "dict.d",
            "-MT",
            "dict.o",
            "-MQ",
            "dict.o",
            "-MFattached.d",
            "-include",
            "config.h",
            "-I",
            "/inc",
            "-c",
            "dict.c",
            "-o",
            "dict.o",
        ]);
        let dep_inv = match classify_cc_args(&dep_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let re_args = build_repreprocess_args_without_depfiles(
            &dep_args,
            &dep_inv,
            false,
            &[],
            &sargs(&["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0"]),
            &sargs(&["-isystem", "/tmp/shim"]),
        );
        assert_eq!(
            re_args,
            vec![
                "-U_FORTIFY_SOURCE",
                "-D_FORTIFY_SOURCE=0",
                "-O3",
                "-include",
                "config.h",
                "-I",
                "/inc",
                "-E",
                "dict.c",
                "-Wdate-time",
                "-isystem",
                "/tmp/shim",
            ]
        );
    }

    #[test]
    fn gcc_builtin_scan_ignores_g3_define_lines_and_short_circuits_explicit_fortify() {
        let g3_define_only = b"#define __va_arg_pack() __builtin_va_arg_pack ()\n\
            #  define __va_arg_pack_len() __builtin_va_arg_pack_len ()\n\
            int f(void) { return 0; }\n";
        assert!(!has_gcc_only_remote_clang_incompatible_builtins(
            g3_define_only
        ));
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&[], "c", g3_define_only),
            GccRemoteClangFixes::NONE
        );

        let multiline_define = b"#define FOO(x) \\\n\
              __builtin_ia32_foo(x)\n\
            int f(void) { return 0; }\n";
        assert!(!has_gcc_only_remote_clang_incompatible_builtins(
            multiline_define
        ));

        let define_plus_call = b"#define __va_arg_pack() __builtin_va_arg_pack ()\n\
            int f(void) { return __printf_chk(1, \"\", __builtin_va_arg_pack()); }\n";
        assert!(has_gcc_only_remote_clang_incompatible_builtins(
            define_plus_call
        ));
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&[], "c", define_plus_call),
            GccRemoteClangFixes {
                needs_intrin: false,
                needs_fortify: true,
                needs_c17: false,
            }
        );

        let explicit_fortify = sargs(&["-D_FORTIFY_SOURCE=2"]);
        let intrin_plus_va_arg =
            b"int f(void) { __builtin_ia32_foo(); return __builtin_va_arg_pack(); }\n";
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&explicit_fortify, "c", intrin_plus_va_arg),
            GccRemoteClangFixes::NONE
        );

        let not_a_define = b"#define_not_a_directive __builtin_ia32_foo()\n";
        assert!(has_gcc_only_remote_clang_incompatible_builtins(
            not_a_define
        ));
    }

    #[test]
    fn args_enable_optimization_follows_last_flag_wins_and_skips_values() {
        assert!(args_enable_optimization(&sargs(&["-O2"])));
        assert!(!args_enable_optimization(&sargs(&["-O3", "-O0"])));
        assert!(!args_enable_optimization(&sargs(&["-O2", "-O00"])));
        assert!(args_enable_optimization(&sargs(&["-O0", "-Os"])));
        assert!(!args_enable_optimization(&sargs(&["-D", "-O2"])));
        assert!(!args_enable_optimization(&sargs(&["-c", "foo.c"])));
        assert!(args_enable_optimization(&sargs(&["-O2", "--", "-O0"])));
    }

    #[test]
    fn args_request_system_header_depfile_distinguishes_md_and_mmd() {
        assert!(args_request_system_header_depfile(&sargs(&[
            "-MD", "-MF", "a.d"
        ])));
        assert!(!args_request_system_header_depfile(&sargs(&[
            "-MMD", "-MF", "a.d"
        ])));
        assert!(!args_request_system_header_depfile(&sargs(&["-D", "-MD"])));
    }

    #[test]
    fn args_have_explicit_std_flag_detects_std_and_skips_flag_values() {
        assert!(args_have_explicit_std_flag(&sargs(&["-std=gnu11"])));
        assert!(args_have_explicit_std_flag(&sargs(&["--std=c23"])));
        assert!(args_have_explicit_std_flag(&sargs(&["--std", "c17"])));
        assert!(args_have_explicit_std_flag(&sargs(&["-ansi"])));
        assert!(!args_have_explicit_std_flag(&sargs(&["-D", "-std=c99"])));
        assert!(!args_have_explicit_std_flag(&sargs(&["-O3", "-c", "a.c"])));
    }

    #[test]
    fn can_preflight_disable_fortify_rejects_remote_ineligible_flags_and_env() {
        let env = HashMap::new();
        let identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 15.1.0) 15.1.0".to_string(),
            target_triple: "x86_64-linux-gnu".to_string(),
            default_defines_digest: "0".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let roots = vec![("/ws".to_string(), Cow::Borrowed("/__mr_cwd__"))];

        let eligible_args = sargs(&["-O3", "-fPIC", "-c", "a.c", "-o", "a.o"]);
        let eligible_inv = match classify_cc_args(&eligible_args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        assert!(can_preflight_disable_fortify_for_remote_clang(
            &eligible_args,
            &eligible_inv,
            &identity,
            &roots,
            &env,
        ));

        for bad_flag in ["-march=native", "-flto", "-fopenmp"] {
            let bad_args = sargs(&["-O3", bad_flag, "-c", "a.c", "-o", "a.o"]);
            let bad_inv = match classify_cc_args(&bad_args, false, &env) {
                CcClassification::Eligible(inv) => inv,
                other => panic!("expected Eligible, got {other:?}"),
            };
            assert!(
                !can_preflight_disable_fortify_for_remote_clang(
                    &bad_args,
                    &bad_inv,
                    &identity,
                    &roots,
                    &env,
                ),
                "{bad_flag} must reject preflight fortify disable"
            );
        }

        let mut apple_env = HashMap::new();
        apple_env.insert("IPHONEOS_DEPLOYMENT_TARGET".to_string(), "17.0".to_string());
        assert!(!can_preflight_disable_fortify_for_remote_clang(
            &eligible_args,
            &eligible_inv,
            &identity,
            &roots,
            &apple_env,
        ));

        for disallowed_args in [
            sargs(&["-O3", "-D_FORTIFY_SOURCE=2", "-c", "a.c", "-o", "a.o"]),
            sargs(&["-O3", "-MD", "-MF", "a.d", "-c", "a.c", "-o", "a.o"]),
            sargs(&["-O3", "-O0", "-c", "a.c", "-o", "a.o"]),
        ] {
            let inv_disallowed = match classify_cc_args(&disallowed_args, false, &env) {
                CcClassification::Eligible(inv) => inv,
                other => panic!("expected Eligible, got {other:?}"),
            };
            assert!(
                !can_preflight_disable_fortify_for_remote_clang(
                    &disallowed_args,
                    &inv_disallowed,
                    &identity,
                    &roots,
                    &env,
                ),
                "{disallowed_args:?} must reject preflight fortify disable"
            );
        }
    }

    #[test]
    fn gcc_has_fixable_remote_clang_builtins_handles_c23_va_start_gating() {
        let plain_args = sargs(&["-O2", "-c", "a.c", "-o", "a.o"]);
        let c23_pp = b"void f(int x, ...) { __builtin_c23_va_start(ap); }\n";
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&plain_args, "c", c23_pp),
            GccRemoteClangFixes {
                needs_intrin: false,
                needs_fortify: false,
                needs_c17: true,
            }
        );

        let explicit_std_args = sargs(&["-O2", "-std=gnu23", "-c", "a.c", "-o", "a.o"]);
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&explicit_std_args, "c", c23_pp),
            GccRemoteClangFixes::NONE
        );

        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&plain_args, "c++", c23_pp),
            GccRemoteClangFixes::NONE
        );

        let both_pp =
            b"void f(int x, ...) { __builtin_c23_va_start(ap); __builtin_va_arg_pack(); }\n";
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&plain_args, "c", both_pp),
            GccRemoteClangFixes {
                needs_intrin: false,
                needs_fortify: true,
                needs_c17: true,
            }
        );

        let g3_c23_define = b"#define va_start(ap, ...) __builtin_c23_va_start(ap)\nint ok(void) { return 0; }\n";
        assert_eq!(
            gcc_has_fixable_remote_clang_builtins(&plain_args, "c", g3_c23_define),
            GccRemoteClangFixes::NONE
        );
    }

    #[tokio::test]
    async fn execute_cc_with_daemon_client_reuses_preflight_clang_worker_and_preserves_fortify_on_pass2()
     {
        use crate::client::daemon::{DaemonRequest, DaemonResponse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let remote_obj_bytes = b"remote-clang-elf-object".to_vec();
        let remote_staged = staging_dir.join("remote_staged.o");
        std::fs::write(&remote_staged, &remote_obj_bytes).unwrap();
        let remote_digest = blake3::hash(&remote_obj_bytes).to_hex().to_string();
        let remote_size_srv = remote_obj_bytes.len() as u64;

        let sock_path = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let recorded_compile_flags =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));

        let recorded_srv = std::sync::Arc::clone(&recorded);
        let flags_srv = std::sync::Arc::clone(&recorded_compile_flags);
        let remote_staged_srv = remote_staged.clone();
        let remote_digest_srv = remote_digest.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded_conn = std::sync::Arc::clone(&recorded_srv);
                let flags_conn = std::sync::Arc::clone(&flags_srv);
                let remote_staged_conn = remote_staged_srv.clone();
                let remote_digest_conn = remote_digest_srv.clone();
                let remote_size = remote_size_srv;
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    let req: DaemonRequest = serde_json::from_slice(&payload).unwrap();
                    let resp = match req {
                        DaemonRequest::HasClangWorker { .. } => {
                            recorded_conn.lock().unwrap().push("HasClangWorker");
                            DaemonResponse::ClangWorkerAvailable { available: true }
                        }
                        DaemonRequest::ExecuteCRemote { request, .. } => {
                            recorded_conn.lock().unwrap().push("ExecuteCRemote");
                            flags_conn
                                .lock()
                                .unwrap()
                                .push(request.compile_flags);
                            std::fs::write(&remote_staged_conn, b"remote-clang-elf-object").unwrap();
                            DaemonResponse::ExecuteCRemoteResult {
                                cache_hit: false,
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                staged_path: Some(remote_staged_conn),
                                digest: Some(remote_digest_conn),
                                size_bytes: remote_size,
                                fallback_reason: None,
                                user_notice: None,
                            }
                        }
                        other => panic!("unexpected DaemonRequest: {other:?}"),
                    };
                    let encoded = serde_json::to_vec(&resp).unwrap();
                    let _ = stream
                        .write_all(&(encoded.len() as u32).to_be_bytes())
                        .await;
                    let _ = stream.write_all(&encoded).await;
                });
            }
        });

        let dc = DaemonClient::for_socket(&sock_path);
        let mut cfg = Config::default();
        cfg.client.coordinator_url = "https://coord.example:9876".to_string();
        cfg.client.upload_build_telemetry = false;
        cfg.client.disable = false;

        let args = sargs(&["-O2", "-c", "foo.c", "-o", "foo.o"]);
        let env = HashMap::new();
        let inv = match classify_cc_args(&args, false, &env) {
            CcClassification::Eligible(inv) => inv,
            other => panic!("expected Eligible, got {other:?}"),
        };
        let identity = CompilerIdentity {
            version_banner: "gcc (Ubuntu 15.1.0) 15.1.0".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            default_defines_digest: "0".repeat(64),
            supports_debug_prefix_map: true,
            supports_macro_prefix_map: true,
        };
        let roots = vec![(
            dir.path().to_string_lossy().to_string(),
            Cow::Borrowed("/__mr_cwd__"),
        )];
        let non_existent_compiler = dir.path().join("nonexistent-gcc");

        // Subcase 1: preflight_has_clang_worker = Some(true) sends ExecuteCRemote with zero HasClangWorker RPCs.
        let clean_pp = b"# 1 \"/__mr_cwd__/foo.c\"\nint foo(void) { return 1; }\n";
        let abs_obj_1 = dir.path().join("out1/foo.o");
        let code1 = execute_cc_with_daemon_client(
            &cfg,
            &dc,
            &non_existent_compiler,
            &args,
            dir.path(),
            &env,
            &inv,
            &identity,
            &roots,
            clean_pp,
            None,
            true,
            &abs_obj_1,
            &staging_dir,
            "foo.o",
            1_700_000_000_000,
            std::time::Instant::now(),
            Some(true),
            true,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(std::fs::read(&abs_obj_1).unwrap(), remote_obj_bytes);
        assert_eq!(*recorded.lock().unwrap(), vec!["ExecuteCRemote"]);

        #[cfg(unix)]
        {
            let log_path = dir.path().join("fake_gcc_calls.log");
            let fake_gcc = dir.path().join("fake-gcc");
            let fake_script = format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 is_pp=0\n\
                 out=\"\"\n\
                 prev=\"\"\n\
                 for a in \"$@\"; do\n\
                   if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n\
                   if [ \"$a\" = \"-E\" ]; then is_pp=1; fi\n\
                   prev=\"$a\"\n\
                 done\n\
                 if [ \"$is_pp\" = \"1\" ]; then\n\
                   printf '# 1 \"foo.c\"\\nint foo(void) {{ return 1; }}\\n'\n\
                   exit 0\n\
                 fi\n\
                 if [ -n \"$out\" ]; then\n\
                   mkdir -p \"$(dirname \"$out\")\"\n\
                   printf 'local-gcc-obj' > \"$out\"\n\
                 fi\n\
                 exit 0\n",
                log_path.display()
            );
            make_executable(&fake_gcc, &fake_script);

            // Subcase 2: preflight_disabled_fortify = true + __builtin_c23_va_start -> Pass 2
            // prepends -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 AND -std=gnu17, and remote request
            // compile_flags contains -std=gnu17 (and NOT -std=gnu23).
            recorded.lock().unwrap().clear();
            recorded_compile_flags.lock().unwrap().clear();
            let c23_pp = b"# 1 \"/__mr_cwd__/foo.c\"\nvoid f(int x, ...) { __builtin_c23_va_start(ap); }\n";
            let abs_obj_2 = dir.path().join("out2/foo.o");
            let code2 = execute_cc_with_daemon_client(
                &cfg,
                &dc,
                &fake_gcc,
                &args,
                dir.path(),
                &env,
                &inv,
                &identity,
                &roots,
                c23_pp,
                None,
                true,
                &abs_obj_2,
                &staging_dir,
                "foo.o",
                1_700_000_000_000,
                std::time::Instant::now(),
                Some(true),
                true,
            )
            .await
            .unwrap();
            assert_eq!(code2, 0);
            assert_eq!(std::fs::read(&abs_obj_2).unwrap(), remote_obj_bytes);
            assert_eq!(*recorded.lock().unwrap(), vec!["ExecuteCRemote"]);
            let sent_flags = recorded_compile_flags.lock().unwrap();
            assert_eq!(sent_flags.len(), 1);
            assert!(
                sent_flags[0].iter().any(|f| f == "-std=gnu17"),
                "expected -std=gnu17 in remote compile_flags, got {:?}",
                sent_flags[0]
            );
            assert!(
                !sent_flags[0].iter().any(|f| f == "-std=gnu23"),
                "unexpected -std=gnu23 in remote compile_flags: {:?}",
                sent_flags[0]
            );
            drop(sent_flags);

            let log_pass2 = std::fs::read_to_string(&log_path).unwrap();
            let lines: Vec<&str> = log_pass2.lines().collect();
            assert_eq!(lines.len(), 1, "expected 1 Pass 2 -E invocation: {log_pass2}");
            assert!(lines[0].contains("-E"));
            assert!(lines[0].contains("-U_FORTIFY_SOURCE"));
            assert!(lines[0].contains("-D_FORTIFY_SOURCE=0"));
            assert!(lines[0].contains("-std=gnu17"));

            // Subcase 3: preflight_disabled_fortify = true and Pass 1 output STILL contains
            // __builtin_va_arg_pack -> skips Pass 2 (no -E invocation) and falls back locally.
            let _ = std::fs::remove_file(&log_path);
            recorded.lock().unwrap().clear();
            let va_arg_pp = b"# 1 \"/__mr_cwd__/foo.c\"\nint f(void) { return __builtin_va_arg_pack(); }\n";
            let abs_obj_3 = dir.path().join("out3/foo.o");
            std::fs::create_dir_all(abs_obj_3.parent().unwrap()).unwrap();
            let local_args = sargs(&["-O2", "-c", "foo.c", "-o", abs_obj_3.to_str().unwrap()]);
            let local_inv = match classify_cc_args(&local_args, false, &env) {
                CcClassification::Eligible(inv) => inv,
                other => panic!("expected Eligible, got {other:?}"),
            };
            let code3 = execute_cc_with_daemon_client(
                &cfg,
                &dc,
                &fake_gcc,
                &local_args,
                dir.path(),
                &env,
                &local_inv,
                &identity,
                &roots,
                va_arg_pp,
                None,
                true,
                &abs_obj_3,
                &staging_dir,
                "foo.o",
                1_700_000_000_000,
                std::time::Instant::now(),
                Some(true),
                true,
            )
            .await
            .unwrap();
            assert_eq!(code3, 0);
            assert_eq!(std::fs::read(&abs_obj_3).unwrap(), b"local-gcc-obj");
            assert!(
                recorded.lock().unwrap().is_empty(),
                "expected no remote or cache RPCs on local fallback, got {:?}",
                *recorded.lock().unwrap()
            );
            let log_local = std::fs::read_to_string(&log_path).unwrap();
            let local_lines: Vec<&str> = log_local.lines().collect();
            assert_eq!(
                local_lines.len(),
                1,
                "expected only 1 local compile invocation (no Pass 2 -E): {log_local}"
            );
            assert!(
                !local_lines[0].split_whitespace().any(|t| t == "-E"),
                "Pass 2 -E must be skipped when preflight fortify still left __builtin_va_arg_pack: {log_local}"
            );
        }

        srv.abort();
    }
}
