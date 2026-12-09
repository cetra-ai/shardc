use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::Context;

use crate::client::classify::lexical_normalize;
use crate::client::daemon::DaemonClient;
use crate::config::{Config, MAX_C_OBJECT_STDIO_BYTES};
use crate::worker::codegen_plugin::is_safe_filename;

const CC_CACHE_KEY_DOMAIN: &str = "many-rusts-cc-key-v1";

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
];

const NON_STRIPPED_VALUE_FLAGS: &[&str] = &[
    "-x", "-target", "-arch", "-Xclang", "-mllvm", "-param", "--param", "-G",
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
    pub language_mode: String, // "c" or "c++"
    pub depfile_path: Option<PathBuf>,
    pub has_mt_or_mq: bool,
    pub debuginfo_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompilerIdentity {
    pub version_banner: String,
    pub target_triple: String,
    pub default_defines_digest: String, // BLAKE3 hex of `-dM -E -x <lang> /dev/null`
    pub supports_debug_prefix_map: bool,
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
}

fn is_wrapper_compiler_path(
    candidate: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> bool {
    if matches!(
        candidate.file_name().and_then(|n| n.to_str()),
        Some("many-rusts-cc" | "many-rusts-cxx")
    ) {
        return true;
    }
    let cc_link = client_bin_dir.join("many-rusts-cc");
    let cxx_link = client_bin_dir.join("many-rusts-cxx");
    if candidate == self_exe || candidate == cc_link || candidate == cxx_link {
        return true;
    }
    if let Ok(canon_candidate) = std::fs::canonicalize(candidate) {
        if let Ok(canon_self) = std::fs::canonicalize(self_exe)
            && canon_candidate == canon_self
        {
            return true;
        }
        if let Ok(canon_cc) = std::fs::canonicalize(&cc_link)
            && canon_candidate == canon_cc
        {
            return true;
        }
        if let Ok(canon_cxx) = std::fs::canonicalize(&cxx_link)
            && canon_candidate == canon_cxx
        {
            return true;
        }
    }
    false
}

/// Resolves the real C or C++ compiler binary on `PATH`, skipping our own
/// `many-rusts-cc`/`many-rusts-cxx` symlinks and `self_exe` to prevent recursion.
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
    val.is_empty() || val == "-" || val == "/dev/null" || val.starts_with("/dev/")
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
            | "-isysroot"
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
        || arg.starts_with("-isysroot")
}

/// Classifies a C/C++ compiler invocation as eligible for `-E` preprocessed
/// action caching or pass-through to the real local compiler.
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
            if lang != "c" && lang != "c++" {
                return CcClassification::PassThrough("unsupported -x language");
            }
            explicit_lang = Some(if lang == "c++" { "c++" } else { "c" });
            i += 2;
            continue;
        }
        if let Some(lang) = arg.strip_prefix("-x") {
            if lang != "c" && lang != "c++" {
                return CcClassification::PassThrough("unsupported -x language");
            }
            explicit_lang = Some(if lang == "c++" { "c++" } else { "c" });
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
    if !matches!(ext, "c" | "cc" | "cpp" | "cxx" | "C") {
        return CcClassification::PassThrough("non-C/C++ input extension");
    }
    if has_md_or_mmd && depfile_path.is_none() {
        return CcClassification::PassThrough("-MD/-MMD without -MF");
    }

    let language_mode = if let Some(lang) = explicit_lang {
        lang.to_string()
    } else if is_cxx || ext != "c" {
        "c++".to_string()
    } else {
        "c".to_string()
    };

    CcClassification::Eligible(CcInvocation {
        input_path,
        output_path,
        language_mode,
        depfile_path,
        has_mt_or_mq,
        debuginfo_enabled,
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
        .env_remove("MANY_RUSTS_AUTH_TOKEN")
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
    let cache_key = compiler_probe_cache_key(real_compiler, language_mode)?;

    let mut cache_map: HashMap<String, CompilerIdentity> = match std::fs::read(&cache_path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => HashMap::new(),
    };
    if let Some(hit) = cache_map.get(&cache_key) {
        return Ok(hit.clone());
    }

    let defs_args = ["-dM", "-E", "-x", language_mode, "/dev/null"];
    let dbg_args = [
        "-fdebug-prefix-map=/a=/b",
        "-x",
        language_mode,
        "-fsyntax-only",
        "/dev/null",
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
        .env_remove("MANY_RUSTS_AUTH_TOKEN")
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
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let mut src = std::fs::File::open(staged_path)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
            std::io::copy(&mut src, &mut tmp)?;
            tmp.as_file().flush()?;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))?;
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
        .env_remove("MANY_RUSTS_AUTH_TOKEN")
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
        .env_remove("MANY_RUSTS_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to execute {}", real_compiler.display()))
}

/// Entry point for `many-rusts-cc` and `many-rusts-cxx` compiler wrapper shims.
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

    if config.client.disable
        || config.client.no_cache
        || !config.client.cache_c_compiles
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
    let cache_key = compute_cc_cache_key(args, &inv, &identity, &roots, &env, &normalized_pp);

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

    match dc
        .get_c_object(&config.client.coordinator_url, &cache_key, staging_dir)
        .await
    {
        Ok(Some(hit)) => {
            let move_res = move_staged_object_to_dest(&hit.staged_path, &abs_obj_path);
            drop(hit.uds_claim_guard);
            match move_res {
                Ok(()) => {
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
        Ok(None) => {}
        Err(err) => {
            tracing::debug!(error = %err, "get_c_object failed open; compiling locally");
        }
    }

    let local_args = build_local_compile_args(args, inv.debuginfo_enabled, &roots);
    let out = run_local_compile_captured(&real_compiler, &local_args, cwd).await?;
    let _ = write_stdio(&out.stdout, &out.stderr);
    let code = exit_code_from_status(out.status);

    if code == 0
        && std::fs::symlink_metadata(&abs_obj_path).is_ok_and(|m| m.is_file())
        && out.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES
        && out.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES
        && let Err(err) = dc
            .put_c_object_with_mode(
                &config.client.coordinator_url,
                &cache_key,
                0,
                out.stdout,
                out.stderr,
                &abs_obj_path,
                rel_path,
                config.client.async_c_cache_puts,
            )
            .await
    {
        tracing::debug!(error = %err, "put_c_object failed open");
    }

    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // -x c overrides is_cxx=true; -x objective-c rejected
        match classify_cc_args(
            &sargs(&["-x", "c", "-c", "foo.cc", "-o", "foo.o"]),
            true,
            &env,
        ) {
            CcClassification::Eligible(inv) => assert_eq!(inv.language_mode, "c"),
            other => panic!("expected Eligible, got {other:?}"),
        }
        assert!(matches!(
            classify_cc_args(
                &sargs(&["-x", "objective-c", "-c", "foo.m", "-o", "foo.o"]),
                false,
                &env
            ),
            CcClassification::PassThrough(_)
        ));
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
            sargs(&["-isysroot", "/sdk", "-c", "foo.c", "-o", "foo.o"]),
            sargs(&["-isysroot/sdk", "-c", "foo.c", "-o", "foo.o"]),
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
        let self_exe = cwd.join("many-rusts");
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
        let bin_dir = cwd.join("data/client/bin");
        let self_exe = cwd.join("many-rusts");
        make_executable(&self_exe, "#!/bin/sh\nexit 0\n");

        std::fs::create_dir_all(&bin_dir).unwrap();
        let cc_shim = bin_dir.join("many-rusts-cc");
        std::os::unix::fs::symlink(&self_exe, &cc_shim).unwrap();

        let hijack_dir = cwd.join("hijack");
        std::fs::create_dir_all(&hijack_dir).unwrap();
        // A `cc` in PATH pointing to self_exe must be skipped.
        std::os::unix::fs::symlink(&self_exe, hijack_dir.join("cc")).unwrap();
        // A real `cc` in the second PATH directory should be found.
        let real_dir = cwd.join("real");
        let fake_cc = real_dir.join("cc");
        make_executable(
            &fake_cc,
            "#!/bin/sh\ncase \"$1\" in\n--version) echo 'fakecc 1.0';;\n-dumpmachine) echo 'x86_64-linux-gnu';;\n-dM) echo '#define __FAKE__ 1';;\n-fdebug-prefix-map=*) exit 0;;\n*) exit 1;;\nesac\n",
        );

        let path_env = std::env::join_paths([&bin_dir, &hijack_dir, &real_dir]).unwrap();
        let resolved =
            resolve_real_compiler(false, cwd, &bin_dir, &self_exe, Some(path_env.as_os_str()))
                .unwrap();
        assert_eq!(resolved, fake_cc);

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
}
