use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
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
}

fn is_executable_file(path: &Path) -> bool {
    crate::platform::is_executable_file(path)
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    crate::platform::exit_code_from_status(&status)
}

fn is_wrapper_compiler_path(
    candidate: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> bool {
    if matches!(
        candidate.file_name().and_then(|n| n.to_str()),
        Some("shardc-cc" | "shardc-cxx")
    ) {
        return true;
    }
    if crate::client::cargo_cmd::is_competing_wrapper_path(candidate) {
        return true;
    }
    let legacy_cc_link = client_bin_dir.join("shardc-cc");
    let legacy_cxx_link = client_bin_dir.join("shardc-cxx");
    let cc_wrap_dir = client_bin_dir.join(CC_WRAP_SUBDIR);
    let wrap_cc_link = cc_wrap_dir.join("cc");
    let wrap_cxx_link = cc_wrap_dir.join("c++");
    if candidate == self_exe
        || candidate == legacy_cc_link
        || candidate == legacy_cxx_link
        || candidate == wrap_cc_link
        || candidate == wrap_cxx_link
    {
        return true;
    }
    let norm_candidate = lexical_normalize(candidate);
    if norm_candidate == lexical_normalize(&wrap_cc_link)
        || norm_candidate == lexical_normalize(&wrap_cxx_link)
    {
        return true;
    }
    if let Ok(canon_candidate) = std::fs::canonicalize(candidate) {
        if let Ok(canon_self) = std::fs::canonicalize(self_exe)
            && canon_candidate == canon_self
        {
            return true;
        }
        if let Ok(canon_cc) = std::fs::canonicalize(&legacy_cc_link)
            && canon_candidate == canon_cc
        {
            return true;
        }
        if let Ok(canon_cxx) = std::fs::canonicalize(&legacy_cxx_link)
            && canon_candidate == canon_cxx
        {
            return true;
        }
        if let Ok(canon_wrap_cc) = std::fs::canonicalize(&wrap_cc_link)
            && canon_candidate == canon_wrap_cc
        {
            return true;
        }
        if let Ok(canon_wrap_cxx) = std::fs::canonicalize(&wrap_cxx_link)
            && canon_candidate == canon_wrap_cxx
        {
            return true;
        }
    }
    if matches!(
        candidate.file_name().and_then(|s| s.to_str()),
        Some("cc" | "c++")
    ) && let (Some(cand_parent), Ok(canon_wrap_dir)) = (
        candidate.parent().and_then(|p| std::fs::canonicalize(p).ok()),
        std::fs::canonicalize(&cc_wrap_dir),
    ) && cand_parent == canon_wrap_dir
    {
        return true;
    }
    false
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

fn write_probe_cache_atomic(
    cache_path: &Path,
    map: &HashMap<String, CompilerIdentity>,
) -> anyhow::Result<()> {
    let parent = cache_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("probe cache path {} has no parent", cache_path.display()))?;
    std::fs::create_dir_all(parent)?;
    let encoded = serde_json::to_vec(map)?;
    let tmp_path = parent.join(format!(
        ".cc_probe_cache.json.tmp.{}.{}",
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

/// Probes compiler identity (`--version`, `-dumpmachine`, `-dM -E`, and
/// `-fdebug-prefix-map` support) with an atomic JSON disk cache under
/// `<data_dir>/client/cc_probe_cache.json`.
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
    let (ver_out, mach_out, defs_out, dbg_out) = tokio::try_join!(
        run_probe_cmd(real_compiler, &["--version"], cwd),
        run_probe_cmd(real_compiler, &["-dumpmachine"], cwd),
        run_probe_cmd(real_compiler, &defs_args, cwd),
        run_probe_cmd(real_compiler, &dbg_args, cwd),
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
    };

    cache_map.insert(cache_key, identity.clone());
    if let Err(err) = write_probe_cache_atomic(&cache_path, &cache_map) {
        tracing::debug!(
            error = %err,
            path = %cache_path.display(),
            "failed to persist cc_probe_cache.json (continuing)"
        );
    }

    Ok(identity)
}

fn register_root_candidate(
    map: &mut HashMap<String, (usize, &'static str)>,
    path: &Path,
    prio: usize,
    placeholder: &'static str,
) {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return;
    }
    map.entry(trimmed.to_string())
        .or_insert((prio, placeholder));
}

/// Builds the priority-ordered, deduplicated, longest-first path normalization
/// root table for `#line` rewriting, `-fdebug-prefix-map`, and cache-key framing.
pub fn build_normalization_roots(
    cwd: &Path,
    env: &HashMap<String, String>,
) -> Vec<(String, &'static str)> {
    let sources: [(usize, &'static str, Option<&str>); 5] = [
        (0, "/__mr_out__", env.get("OUT_DIR").map(String::as_str)),
        (
            1,
            "/__mr_target__",
            env.get("CARGO_TARGET_DIR").map(String::as_str),
        ),
        (
            2,
            "/__mr_manifest__",
            env.get("CARGO_MANIFEST_DIR").map(String::as_str),
        ),
        (
            3,
            "/__mr_cargo_home__",
            env.get("CARGO_HOME").map(String::as_str),
        ),
        (4, "/__mr_cwd__", Some("")),
    ];

    let mut dedup: HashMap<String, (usize, &'static str)> = HashMap::new();
    for (prio, placeholder, maybe_val) in sources {
        let base_path = match (prio, maybe_val) {
            (4, _) => lexical_normalize(cwd),
            (_, Some(val)) if !val.is_empty() => lexical_normalize(&cwd.join(val)),
            _ => continue,
        };
        register_root_candidate(&mut dedup, &base_path, prio, placeholder);
        if let Ok(canon) = std::fs::canonicalize(&base_path)
            && canon != base_path
        {
            register_root_candidate(&mut dedup, &canon, prio, placeholder);
        }
    }

    let mut entries: Vec<(String, usize, &'static str)> = dedup
        .into_iter()
        .map(|(root, (prio, ph))| (root, prio, ph))
        .collect();
    entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.1.cmp(&b.1)));
    entries
        .into_iter()
        .map(|(root, _prio, ph)| (root, ph))
        .collect()
}

fn rewrite_path_with_roots(path: &str, roots: &[(String, &'static str)]) -> Option<String> {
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
pub fn normalize_preprocessed_lines(raw: &[u8], roots: &[(String, &'static str)]) -> Vec<u8> {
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
/// `-o`, `-w`, and `-Wno-date-time`, and adding `-MT <obj>` when `-MD`/`-MMD` is
/// used without `-MT`/`-MQ`).
pub fn build_preprocess_args(args: &[String], inv: &CcInvocation) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 4);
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
) -> PreprocessOutcome {
    let pp_args = build_preprocess_args(args, inv);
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

fn normalize_prefix_map_arg(arg: &str, roots: &[(String, &'static str)]) -> String {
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
    roots: &[(String, &'static str)],
) -> (Vec<String>, Vec<&'static str>) {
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
        CANONICAL_PLACEHOLDER_ORDER
            .iter()
            .copied()
            .filter(|ph| roots.iter().any(|(_, root_ph)| root_ph == ph))
            .collect()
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
    roots: &[(String, &'static str)],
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
    if raw == "x86_64-linux-gnu" || (raw.starts_with("x86_64-") && raw.ends_with("-linux-gnu")) {
        Some("x86_64-unknown-linux-gnu")
    } else if raw == "aarch64-linux-gnu"
        || (raw.starts_with("aarch64-") && raw.ends_with("-linux-gnu"))
    {
        Some("aarch64-unknown-linux-gnu")
    } else {
        None
    }
}

/// Builds a pre-validated remote `ExecuteCRequest` when the invocation targets an
/// allowlisted Darwin or Linux target with remote-safe flags, or returns `None`
/// to stay on the local compiler.
#[allow(clippy::too_many_arguments)]
pub fn build_remote_c_request(
    args: &[String],
    inv: &CcInvocation,
    identity: &CompilerIdentity,
    roots: &[(String, &'static str)],
    env: &HashMap<String, String>,
    normalized_preprocessed: &[u8],
    output_rel_path: &str,
    no_cache: bool,
) -> Option<crate::proto::ExecuteCRequest> {
    for var in [
        "IPHONEOS_DEPLOYMENT_TARGET",
        "TVOS_DEPLOYMENT_TARGET",
        "WATCHOS_DEPLOYMENT_TARGET",
    ] {
        if env.get(var).is_some_and(|v| !v.trim().is_empty()) {
            return None;
        }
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

    let preprocessed_digest = blake3::hash(normalized_preprocessed).to_hex().to_string();
    let req = crate::proto::ExecuteCRequest {
        protocol_version: crate::proto::PROTOCOL_VERSION,
        target_triple,
        deployment_target,
        language: inv.language_mode.clone(),
        compile_flags: remote_compile_flags,
        preprocessed_digest,
        preprocessed_size_bytes: normalized_preprocessed.len() as u64,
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

    Some(req)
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
            tmp.as_file().flush()?;
            crate::platform::set_file_unix_mode(tmp.as_file(), 0o644)?;
            tmp.persist(dest).map_err(|err| err.error)?;
            let _ = std::fs::remove_file(staged_path);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

async fn exec_local_passthrough(
    real_compiler: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let status = tokio::process::Command::new(real_compiler)
        .args(args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to execute {}", real_compiler.display()))?;
    Ok(exit_code_from_status(status))
}

fn build_local_compile_args(
    args: &[String],
    debuginfo_enabled: bool,
    roots: &[(String, &'static str)],
) -> Vec<String> {
    let mut local_args = args.to_vec();
    if debuginfo_enabled {
        // Shortest root first, longest root last (GCC applies the last matching rule).
        for (root, placeholder) in roots.iter().rev() {
            local_args.push(format!("-fdebug-prefix-map={root}={placeholder}"));
        }
    }
    local_args
}

async fn run_local_compile_captured(
    real_compiler: &Path,
    local_args: &[String],
    cwd: &Path,
) -> anyhow::Result<std::process::Output> {
    tokio::process::Command::new(real_compiler)
        .args(local_args)
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to execute {}", real_compiler.display()))
}

#[allow(clippy::too_many_arguments)]
async fn maybe_record_c_telemetry_span(
    config: &Config,
    dc: &DaemonClient,
    cwd: &Path,
    env: &HashMap<String, String>,
    inv: &CcInvocation,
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
    let Some(build_id) = env
        .get("SHARDC_BUILD_ID")
        .filter(|s| !s.is_empty())
        .cloned()
    else {
        return;
    };

    let crate_name = env
        .get("CARGO_PKG_NAME")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            inv.input_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "c_object".to_string());

    let cwd_norm = lexical_normalize(cwd);
    let cwd_str = cwd_norm.to_string_lossy();
    let home_str = env.get("HOME").map(String::as_str).unwrap_or("");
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

/// Entry point for `shardc-cc` and `shardc-cxx` compiler wrapper shims.
pub async fn run_cc_wrapper(
    config: &Config,
    is_cxx: bool,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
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

    let raw_preprocessed = match run_preprocess(&real_compiler, args, &inv, cwd).await {
        PreprocessOutcome::Ready(bytes) => bytes,
        PreprocessOutcome::Bypass(reason) => {
            tracing::debug!(reason, "bypassing C/C++ cache after preprocessing");
            return exec_local_passthrough(&real_compiler, args, cwd).await;
        }
    };

    let roots = build_normalization_roots(cwd, &env);
    let normalized_pp = normalize_preprocessed_lines(&raw_preprocessed, &roots);
    let cache_key = allow_local_c_cache.then(|| {
        compute_cc_cache_key(args, &inv, &identity, &roots, &env, &normalized_pp)
    });

    let abs_obj_path = lexical_normalize(&cwd.join(&inv.output_path));
    let staging_dir = abs_obj_path.parent().unwrap_or(cwd);
    let Some(rel_path) = abs_obj_path.file_name().and_then(|n| n.to_str()) else {
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    };
    if !is_safe_filename(rel_path) {
        return exec_local_passthrough(&real_compiler, args, cwd).await;
    }

    let dc = match DaemonClient::connect_or_spawn(config).await {
        Ok(dc) => dc,
        Err(err) => {
            tracing::debug!(error = %err, "daemon unavailable; compiling locally");
            let local_args = build_local_compile_args(args, inv.debuginfo_enabled, &roots);
            return exec_local_passthrough(&real_compiler, &local_args, cwd).await;
        }
    };

    if let Some(ref local_cache_key) = cache_key {
        match dc
            .get_c_object_outcome(&config.client.coordinator_url, local_cache_key, staging_dir)
            .await
        {
            Ok(CObjectGetOutcome::Hit(hit)) => {
                let move_res = move_staged_object_to_dest(&hit.staged_path, &abs_obj_path);
                drop(hit.uds_claim_guard);
                match move_res {
                    Ok(()) => {
                        let target_for_span = inv
                            .explicit_target
                            .as_deref()
                            .unwrap_or(&identity.target_triple);
                        maybe_record_c_telemetry_span(
                            config,
                            &dc,
                            cwd,
                            &env,
                            &inv,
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
                        return Ok(hit.exit_code);
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            dest = %abs_obj_path.display(),
                            "failed to move staged C object into place; compiling locally"
                        );
                    }
                }
            }
            Ok(CObjectGetOutcome::Miss { user_notice }) => {
                if let Some(notice) = user_notice {
                    eprintln!("shardc: {notice}");
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "get_c_object failed open; compiling locally");
            }
        }
    }

    let mut remote_target: Option<String> = None;
    let c_fallback_reason: Option<String> = if !allow_remote_c {
        Some("remote_c_disabled".to_string())
    } else if let Some(remote_req) = build_remote_c_request(
        args,
        &inv,
        &identity,
        &roots,
        &env,
        &normalized_pp,
        rel_path,
        config.client.no_cache,
    ) {
        remote_target = Some(remote_req.target_triple.clone());
        if dc
            .has_clang_worker(
                &config.client.coordinator_url,
                &remote_req.target_triple,
                &remote_req.language,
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
                Ok(ExecuteCRemoteOutcome::Completed { hit, cache_hit }) => {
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
                                &inv,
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

    let local_args = build_local_compile_args(args, inv.debuginfo_enabled, &roots);
    let out = run_local_compile_captured(&real_compiler, &local_args, cwd).await?;
    let _ = write_stdio(&out.stdout, &out.stderr);
    let code = exit_code_from_status(out.status);

    let target_for_span = remote_target
        .as_deref()
        .or(inv.explicit_target.as_deref())
        .unwrap_or(&identity.target_triple);
    if code == 0 {
        maybe_record_c_telemetry_span(
            config,
            &dc,
            cwd,
            &env,
            &inv,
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
            &dc,
            cwd,
            &env,
            &inv,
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
        match run_preprocess(&real_cc, &clean_args, &clean_inv, cwd).await {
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
        match run_preprocess(&real_cc, &dt_args, &dt_inv, cwd).await {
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
        let fake_script = "#!/bin/sh\ncase \"$1\" in\n--version) echo 'fakecc 1.0';;\n-dumpmachine) echo 'x86_64-linux-gnu';;\n-dM) echo '#define __FAKE__ 1';;\n-fdebug-prefix-map=*) exit 0;;\n*) exit 1;;\nesac\n";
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
        let local_args = build_local_compile_args(&sargs(&["-g", "-c", "a.c", "-o", "a.o"]), true, &roots);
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
        };
        let env = HashMap::new();
        let roots = vec![("/ws".to_string(), "/__mr_cwd__")];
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
        let req_darwin = build_remote_c_request(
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
        let req_macos = build_remote_c_request(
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
        let req_mtarget = build_remote_c_request(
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
        let req_linux = build_remote_c_request(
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
            &inv,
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
            &inv,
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
            &inv,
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
}
