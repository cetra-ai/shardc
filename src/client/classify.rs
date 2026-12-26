use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::client::dag::{NativeLibKind, NativeLibSpec, is_standard_os_runtime_lib_for_target};
use crate::coordinator::validate::{
    DarwinLinkArgValidator, MsvcLinkArgValidator, is_allowed_link_arg_token,
};
use crate::proto::CANONICAL_PREFIX;

const MAX_RESPONSE_FILE_DEPTH: usize = 16;
const MAX_EXPANDED_ARG_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectExtern {
    pub arg_idx: usize,
    pub attached_eq: bool,
    pub prefix_with_eq: String,
    pub crate_name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SearchDir {
    pub path: PathBuf,
    pub idx: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagLocalContext {
    pub is_proc_macro_crate: bool,
    pub json_artifacts_requested: bool,
    pub direct_extern_paths: Vec<PathBuf>,
    pub out_dir: PathBuf,
    pub has_untracked_externs: bool,
    pub cli_native_libs: Vec<NativeLibSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLinkKind {
    None,
    ProcMacro,
    Bin,
    Test,
    Cdylib,
}

#[derive(Debug, Clone)]
pub struct ClassifiedRemote {
    pub input_rs_abs: PathBuf,
    pub input_rs_arg_idx: usize,
    pub input_rs_is_relative: bool,
    pub client_out_dir: PathBuf,
    pub derived_target_root: Option<PathBuf>,
    pub cargo_target_dir: Option<PathBuf>,
    pub target_triple: Option<String>,
    pub crate_name: Option<String>,
    pub opt_level: String,
    pub split_debuginfo: Option<String>,
    pub is_metadata_only: bool,
    pub is_proc_macro_crate: bool,
    pub crate_time_kind: CrateTimeKind,
    pub remote_link_kind: RemoteLinkKind,
    pub json_artifacts_requested: bool,
    pub direct_externs: Vec<DirectExtern>,
    pub dep_search_dirs: Vec<SearchDir>,
    pub native_search_dirs: Vec<SearchDir>,
    pub verbatim_static_files: Vec<String>,
    pub cli_native_libs: Vec<NativeLibSpec>,
    pub external_native_search_dirs: Vec<PathBuf>,
    pub external_framework_search_dirs: Vec<PathBuf>,
    pub requires_external_native_linking: bool,
    /// True iff user supplied a `--remap-path-prefix` whose source matched `manifest_dir`.
    pub has_user_src_remap: bool,
    /// True iff user supplied any `--remap-path-prefix` flag (including inside `@response` files).
    pub has_any_user_remap_prefix: bool,
    /// True when `-g` or `-C debuginfo=<non-zero>` is active (last flag wins).
    pub debuginfo_enabled: bool,
    pub linker_plugin_lto: bool,
    pub transparent_thinlto_eligible_args: bool,
    pub extra_filename: Option<String>,
    pub normalized_args: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ClassifiedLocalLink {
    pub remote_shard: ClassifiedRemote,
    pub dag_ctx: DagLocalContext,
    pub crate_time_kind: CrateTimeKind,
    pub is_test_crate: bool,
    pub input_rs_raw: String,
    pub inject_lto_off: bool,
    pub explicit_codegen_units: Option<u32>,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Classification {
    RemoteEligible(ClassifiedRemote),
    RemoteLinkable {
        remote: ClassifiedRemote,
        shardable_fallback: Option<ClassifiedLocalLink>,
        dag_ctx: DagLocalContext,
    },
    ShardableLocalLink(ClassifiedLocalLink),
    LocalOnly {
        reason: &'static str,
        dag_ctx: DagLocalContext,
    },
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let cleaned = crate::platform::strip_verbatim_prefix(path.to_path_buf());
    let mut out = PathBuf::new();
    for comp in cleaned.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                None | Some(Component::ParentDir) => {
                    out.push("..");
                }
                Some(Component::CurDir) => unreachable!(),
            },
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn expand_response_files(args: &[String], cwd: &Path) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::with_capacity(args.len());
    let mut active_stack = Vec::new();
    expand_response_files_rec(args, cwd, &mut active_stack, &mut out)?;
    let total_bytes: usize = out.iter().map(String::len).sum();
    if total_bytes > MAX_EXPANDED_ARG_BYTES
        && out.iter().any(|s| s.contains('\n') || s.contains('\r'))
    {
        return Err("oversized args with newline");
    }
    Ok(out)
}

fn expand_response_files_rec(
    args: &[String],
    cwd: &Path,
    active_stack: &mut Vec<PathBuf>,
    out: &mut Vec<String>,
) -> Result<(), &'static str> {
    for arg in args {
        if let Some(rsp_rel) = arg.strip_prefix('@')
            && !rsp_rel.is_empty()
        {
            let rsp_abs = lexical_normalize(&cwd.join(rsp_rel));
            if active_stack.len() >= MAX_RESPONSE_FILE_DEPTH || active_stack.contains(&rsp_abs) {
                return Err("response file cycle/depth");
            }
            let contents =
                fs::read_to_string(&rsp_abs).map_err(|_| "failed to read response file")?;
            let nested_args: Vec<String> = contents.lines().map(ToOwned::to_owned).collect();
            active_stack.push(rsp_abs);
            let res = expand_response_files_rec(&nested_args, cwd, active_stack, out);
            active_stack.pop();
            res?;
        } else {
            out.push(arg.clone());
        }
    }
    Ok(())
}

fn is_two_arg_value_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--crate-name"
            | "--crate-type"
            | "--edition"
            | "--out-dir"
            | "--target"
            | "--emit"
            | "-C"
            | "--codegen"
            | "--cfg"
            | "--check-cfg"
            | "--error-format"
            | "--json"
            | "--color"
            | "--diagnostic-width"
            | "--remap-path-prefix"
            | "--remap-path-scope"
            | "--cap-lints"
            | "-W"
            | "-A"
            | "-D"
            | "-F"
            | "--allow"
            | "--warn"
            | "--deny"
            | "--forbid"
            | "--force-warn"
            | "--sysroot"
            | "--extern"
            | "--print"
            | "--explain"
            | "-o"
            | "-L"
            | "-l"
            | "-Z"
    )
}

pub(crate) fn take_eq_or_next<'a>(
    args: &'a [String],
    i: usize,
    flag: &str,
) -> Option<Result<(&'a str, bool), &'static str>> {
    let arg = &args[i];
    if arg == flag {
        match args.get(i + 1) {
            Some(val) => Some(Ok((val.as_str(), true))),
            None => Some(Err("missing flag value")),
        }
    } else if let Some(rest) = arg.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
        Some(Ok((rest, false)))
    } else {
        None
    }
}

fn is_safe_link_lib_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.contains('"')
        && !name.chars().any(char::is_control)
}

pub(crate) enum ParsedLinkLib {
    EmptyValue,
    EmptyName,
    Spec {
        spec: NativeLibSpec,
        safe: bool,
    },
    OtherKind,
}

pub(crate) fn parse_link_lib_value(val: &str) -> ParsedLinkLib {
    if val.is_empty() {
        return ParsedLinkLib::EmptyValue;
    }
    if let Some((kind_mods, name_rename)) = val.split_once('=') {
        let (name, rename) = name_rename
            .split_once(':')
            .map(|(n, r)| (n, Some(r)))
            .unwrap_or((name_rename, None));
        if name.is_empty() || rename.is_some_and(str::is_empty) {
            return ParsedLinkLib::EmptyName;
        }
        let lookup_name = rename.unwrap_or(name);
        let (kind, mods_opt) = kind_mods
            .split_once(':')
            .map(|(k, m)| (k, Some(m)))
            .unwrap_or((kind_mods, None));
        let safe = is_safe_link_lib_name(lookup_name);
        if kind == "static" {
            let mut bundle = true;
            let mut verbatim = false;
            if let Some(mods) = mods_opt {
                for m in mods.split(',') {
                    match m {
                        "+bundle" => bundle = true,
                        "-bundle" => bundle = false,
                        "+verbatim" => verbatim = true,
                        "-verbatim" => verbatim = false,
                        _ => {}
                    }
                }
            }
            ParsedLinkLib::Spec {
                spec: NativeLibSpec {
                    kind: NativeLibKind::Static,
                    name: lookup_name.to_string(),
                    verbatim,
                    bundle,
                },
                safe,
            }
        } else if kind == "dylib" {
            let mut verbatim = false;
            if let Some(mods) = mods_opt {
                for m in mods.split(',') {
                    match m {
                        "+verbatim" => verbatim = true,
                        "-verbatim" => verbatim = false,
                        _ => {}
                    }
                }
            }
            ParsedLinkLib::Spec {
                spec: NativeLibSpec {
                    kind: NativeLibKind::Dylib,
                    name: lookup_name.to_string(),
                    verbatim,
                    bundle: false,
                },
                safe,
            }
        } else if kind == "framework" {
            ParsedLinkLib::Spec {
                spec: NativeLibSpec {
                    kind: NativeLibKind::Framework,
                    name: lookup_name.to_string(),
                    verbatim: false,
                    bundle: false,
                },
                safe,
            }
        } else {
            ParsedLinkLib::OtherKind
        }
    } else {
        let (name, rename) = val
            .split_once(':')
            .map(|(n, r)| (n, Some(r)))
            .unwrap_or((val, None));
        if name.is_empty() || rename.is_some_and(str::is_empty) {
            return ParsedLinkLib::EmptyName;
        }
        let lookup_name = rename.unwrap_or(name);
        let safe = is_safe_link_lib_name(lookup_name);
        ParsedLinkLib::Spec {
            spec: NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: lookup_name.to_string(),
                verbatim: false,
                bundle: false,
            },
            safe,
        }
    }
}

fn extract_target_triple_pass1(args: &[String]) -> Option<String> {
    let mut target_triple = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(res) = take_eq_or_next(args, i, "--target") {
            match res {
                Ok((val, two)) => {
                    target_triple = Some(val.to_string());
                    i += if two { 2 } else { 1 };
                }
                Err(_) => break,
            }
            continue;
        }
        if is_two_arg_value_flag(arg) {
            i += if i + 1 < args.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    target_triple
}

pub(crate) fn extract_dag_context(args: &[String], cwd: &Path) -> (DagLocalContext, Option<PathBuf>) {
    let mut is_proc_macro_crate = false;
    let mut json_artifacts_requested = false;
    let mut direct_extern_paths = Vec::new();
    let mut explicit_out_dir = None;
    let mut has_untracked_externs = false;
    let mut cli_native_libs = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }

        if let Some(res) = take_eq_or_next(args, i, "--crate-type") {
            match res {
                Ok((val, two)) => {
                    if val.split(',').any(|ct| ct == "proc-macro") {
                        is_proc_macro_crate = true;
                    }
                    i += if two { 2 } else { 1 };
                }
                Err(_) => break,
            }
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--json") {
            match res {
                Ok((val, two)) => {
                    if val.split(',').any(|item| item == "artifacts") {
                        json_artifacts_requested = true;
                    }
                    i += if two { 2 } else { 1 };
                }
                Err(_) => break,
            }
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--extern") {
            match res {
                Ok((val, two)) => {
                    if let Some((_, path_part)) = val.split_once('=') {
                        if !path_part.is_empty() {
                            direct_extern_paths.push(lexical_normalize(&cwd.join(path_part)));
                        }
                    } else {
                        let crate_name = val.rsplit(':').next().unwrap_or(val);
                        if !matches!(
                            crate_name,
                            "std" | "core" | "alloc" | "proc_macro" | "test"
                        ) {
                            has_untracked_externs = true;
                        }
                    }
                    i += if two { 2 } else { 1 };
                }
                Err(_) => break,
            }
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--out-dir") {
            match res {
                Ok((val, two)) => {
                    if !val.is_empty() {
                        explicit_out_dir = Some(lexical_normalize(&cwd.join(val)));
                    }
                    i += if two { 2 } else { 1 };
                }
                Err(_) => break,
            }
            continue;
        }

        if arg == "-l" || arg.starts_with("-l") {
            let (val, two) = if arg == "-l" {
                match args.get(i + 1) {
                    Some(v) => (v.as_str(), true),
                    None => break,
                }
            } else {
                (&arg["-l".len()..], false)
            };
            if let ParsedLinkLib::Spec { spec, safe: true } = parse_link_lib_value(val) {
                cli_native_libs.push(spec);
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if is_two_arg_value_flag(arg) {
            i += if i + 1 < args.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }

    let out_dir = explicit_out_dir
        .clone()
        .unwrap_or_else(|| lexical_normalize(cwd));

    (
        DagLocalContext {
            is_proc_macro_crate,
            json_artifacts_requested,
            direct_extern_paths,
            out_dir,
            has_untracked_externs,
            cli_native_libs,
        },
        explicit_out_dir,
    )
}

fn is_cargo_hex_hash(s: &str) -> bool {
    (8..=64).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn extract_cargo_101_profile_root(hash_dir: &Path) -> Option<PathBuf> {
    let hash_name = hash_dir.file_name()?.to_str()?;
    if !is_cargo_hex_hash(hash_name) {
        return None;
    }
    let pkg_dir = hash_dir.parent()?;
    pkg_dir.file_name()?;
    let build_dir = pkg_dir.parent()?;
    if build_dir.file_name() != Some(std::ffi::OsStr::new("build")) {
        return None;
    }
    let profile_root = build_dir.parent()?;
    profile_root.parent()?;
    Some(profile_root.to_path_buf())
}

/// Derives the Cargo profile target root from a `--out-dir` or `-L dependency=` directory.
/// - Cargo 1.101+ new build-dir layout: `<profile_root>/build/<pkg>/<hex-hash>` (and
///   `.../out` or `.../build-script-*` leaf) -> `<profile_root>`.
/// - Classic Cargo build-script layout: `<profile_root>/build/<pkg>-<hex-hash>`
///   (where `<hex-hash>` is 8..=64 lowercase ASCII hex digits) -> `<profile_root>`.
/// - Classic Cargo layout: `<profile_root>/deps` (or `<profile_root>/examples`, etc.)
///   -> `out_dir.parent()`.
/// Returns `None` if the derived path would be a filesystem root (no parent, e.g. `/` or `C:\`).
pub(crate) fn derive_target_root_from_out_dir(out_dir: &Path) -> Option<PathBuf> {
    // Cargo 1.101+ build-dir layout: <profile_root>/build/<pkg>/<hex-hash>[/out|/build-script-*]
    if out_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|leaf| leaf == "out" || leaf.starts_with("build-script-"))
        && let Some(hash_dir) = out_dir.parent()
        && let Some(profile_root) = extract_cargo_101_profile_root(hash_dir)
    {
        return Some(profile_root);
    }
    if let Some(profile_root) = extract_cargo_101_profile_root(out_dir) {
        return Some(profile_root);
    }
    // Classic Cargo build-script layout: <profile_root>/build/<pkg>-<hex-hash>
    if let Some(dir_name) = out_dir.file_name().and_then(|s| s.to_str())
        && let Some((pkg, hash)) = dir_name.rsplit_once('-')
        && !pkg.is_empty()
        && is_cargo_hex_hash(hash)
        && let Some(build_dir) = out_dir.parent()
        && build_dir.file_name() == Some(std::ffi::OsStr::new("build"))
        && let Some(profile_root) = build_dir.parent()
        && profile_root.parent().is_some()
    {
        return Some(profile_root.to_path_buf());
    }
    out_dir
        .parent()
        .filter(|p| p.parent().is_some())
        .map(Path::to_path_buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrateTimeKind {
    Lib,
    Bin,
    Test,
}

impl CrateTimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::Test => "test",
        }
    }
}

pub fn crate_time_key(
    crate_name: &str,
    kind: CrateTimeKind,
    opt_level: &str,
    target_triple: &str,
    is_metadata_only: bool,
) -> String {
    let mode = if is_metadata_only { "check" } else { "build" };
    format!("{crate_name}|{}|{opt_level}|{target_triple}|{mode}", kind.as_str())
}

pub(crate) fn maybe_update_opt_level(val: &str, opt_level: &mut String) {
    if let Some(lvl) = val
        .strip_prefix("opt-level=")
        .or_else(|| val.strip_prefix("opt_level="))
        && !lvl.is_empty()
    {
        *opt_level = lvl.to_string();
    }
}

pub(crate) fn maybe_update_split_debuginfo(val: &str, split_debuginfo: &mut Option<String>) {
    if let Some(mode) = val
        .strip_prefix("split-debuginfo=")
        .or_else(|| val.strip_prefix("split_debuginfo="))
        && !mode.is_empty()
    {
        *split_debuginfo = Some(mode.to_string());
    }
}

/// Parses `-C debuginfo[=<val>]` (and underscore/hyphen spellings `debug_info` / `debug-info`):
/// bare `debuginfo` enables it; `"0"` or `"none"` disables it; any other level (`"1"`, `"2"`,
/// `"limited"`, `"full"`, `"line-tables-only"`, `"line-directives-only"`) enables it.
/// Last flag wins.
pub(crate) fn maybe_update_debuginfo(val: &str, debuginfo_enabled: &mut bool) {
    let (raw_key, opt_rhs) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    if !matches!(raw_key.replace('_', "-").as_str(), "debuginfo" | "debug-info") {
        return;
    }
    *debuginfo_enabled = match opt_rhs {
        None => true,
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "none"),
    };
}

fn is_cgu_off_value(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "off" | "false" | "no" | "n")
}

fn update_bool_codegen_flag(val: &str, target_key: &str, out: &mut bool) {
    let (raw_key, opt_val) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    if raw_key.replace('_', "-") != target_key {
        return;
    }
    *out = match opt_val {
        None => true,
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "n" | "off"),
    };
}

fn update_cgu_codegen_flags(
    val: &str,
    explicit_lto: &mut Option<String>,
    linker_plugin_lto: &mut bool,
    explicit_codegen_units: &mut Option<u32>,
) {
    let (raw_key, opt_val) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    match raw_key.replace('_', "-").as_str() {
        "lto" => {
            *explicit_lto = Some(
                opt_val
                    .map(|v| v.to_ascii_lowercase())
                    .unwrap_or_else(|| "yes".to_string()),
            );
        }
        "linker-plugin-lto" => {
            *linker_plugin_lto = opt_val.is_none_or(|v| !is_cgu_off_value(v));
        }
        "codegen-units" => {
            *explicit_codegen_units = opt_val.and_then(|v| v.parse::<u32>().ok()).or(Some(1));
        }
        _ => {}
    }
}

fn is_linker_only_codegen_val(val: &str) -> bool {
    let key = val.split_once('=').map(|(k, _)| k).unwrap_or(val);
    matches!(
        key.replace('_', "-").as_str(),
        "linker" | "linker-flavor" | "link-arg" | "link-args"
    )
}

fn extract_extra_filename_codegen_val(val: &str) -> Option<&str> {
    let (k, v) = val.split_once('=')?;
    let key_norm = k.replace('_', "-");
    (key_norm == "extra-filename").then_some(v)
}

fn is_safe_extra_filename(val: &str) -> bool {
    !val.contains('/')
        && !val.contains('\\')
        && !val.contains("..")
        && !val.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
}

fn is_unsafe_link_arg_token(tok: &str) -> bool {
    tok == "-static-libgcc" || !is_allowed_link_arg_token(tok)
}

fn check_link_arg_token(tok: &str) -> bool {
    !is_unsafe_link_arg_token(tok)
}

fn is_strippable_remote_linker_driver(driver: &str) -> bool {
    matches!(driver, "cc" | "gcc" | "clang")
        || driver
            .strip_prefix("clang-")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

fn is_strippable_fuse_ld_token(tok: &str) -> bool {
    tok.strip_prefix("-fuse-ld=")
        .is_some_and(|v| matches!(v, "mold" | "lld" | "ld.lld" | "gold" | "bfd"))
}

pub fn args_contain_link_arg_b(args: &[String], cwd: &Path) -> bool {
    let Ok(expanded) = expand_response_files(args, cwd) else {
        return false;
    };
    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            break;
        }
        let (cg_val, step) = if arg == "-C" || arg == "--codegen" {
            let Some(next) = expanded.get(i + 1) else {
                break;
            };
            (Some(next.as_str()), 2)
        } else if let Some(rest) = arg.strip_prefix("--codegen=") {
            (Some(rest), 1)
        } else if let Some(rest) = arg.strip_prefix("-C") {
            (Some(rest), 1)
        } else if is_two_arg_value_flag(arg) {
            (None, if i + 1 < expanded.len() { 2 } else { 1 })
        } else {
            (None, 1)
        };
        if let Some(val) = cg_val
            && let Some((raw_key, opt_val)) = val.split_once('=')
        {
            match raw_key.replace('_', "-").as_str() {
                "link-arg" => {
                    if opt_val.starts_with("-B") {
                        return true;
                    }
                }
                "link-args" => {
                    if opt_val.split_ascii_whitespace().any(|t| t.starts_with("-B")) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        i += step;
    }
    false
}

fn is_verified_sysroot_gcc_ld(path_str: &str, sysroot: &Path) -> bool {
    if path_str.is_empty() || path_str.contains('\0') {
        return false;
    }
    let candidate = Path::new(path_str);
    let (norm_path, norm_sysroot) = match (fs::canonicalize(candidate), fs::canonicalize(sysroot)) {
        (Ok(cp), Ok(cs)) => (cp, cs),
        _ => (lexical_normalize(candidate), lexical_normalize(sysroot)),
    };
    let Ok(rel) = norm_path.strip_prefix(&norm_sysroot) else {
        return false;
    };
    let mut comps = rel.components();
    let (
        Some(Component::Normal(c0)),
        Some(Component::Normal(c1)),
        Some(Component::Normal(c2)),
        Some(Component::Normal(c3)),
        Some(Component::Normal(c4)),
        None,
    ) = (
        comps.next(),
        comps.next(),
        comps.next(),
        comps.next(),
        comps.next(),
        comps.next(),
    )
    else {
        return false;
    };
    c0 == "lib"
        && c1 == "rustlib"
        && c2.to_str().is_some_and(crate::toolchain::validate_toolchain_spec)
        && c3 == "bin"
        && c4 == "gcc-ld"
}

fn is_valid_thinlto_val(v: &str) -> bool {
    !v.is_empty()
        && !v
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LinuxPendingLinkArg {
    #[default]
    None,
    ExpectBPath,
    ExpectThinLtoVal,
}

#[derive(Debug, PartialEq, Eq)]
enum LinuxTokenAction {
    Keep,
    Strip,
    Replace(String),
    Disqualify,
}

#[derive(Debug, Clone)]
pub(crate) struct LinuxLinkArgNormalizer {
    rustc_sysroot: Option<PathBuf>,
    pending: LinuxPendingLinkArg,
}

impl LinuxLinkArgNormalizer {
    pub(crate) fn new(rustc_sysroot: Option<&Path>) -> Self {
        Self {
            rustc_sysroot: rustc_sysroot.map(Path::to_path_buf),
            pending: LinuxPendingLinkArg::None,
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.pending == LinuxPendingLinkArg::None
    }

    pub(crate) fn finish(&self) -> Result<(), ()> {
        if self.pending == LinuxPendingLinkArg::None {
            Ok(())
        } else {
            Err(())
        }
    }

    fn push_token(&mut self, tok: &str) -> LinuxTokenAction {
        match self.pending {
            LinuxPendingLinkArg::ExpectBPath => {
                if self
                    .rustc_sysroot
                    .as_deref()
                    .is_some_and(|s| is_verified_sysroot_gcc_ld(tok, s))
                {
                    self.pending = LinuxPendingLinkArg::None;
                    LinuxTokenAction::Strip
                } else {
                    LinuxTokenAction::Disqualify
                }
            }
            LinuxPendingLinkArg::ExpectThinLtoVal => {
                let Some(rest) = tok.strip_prefix("-Wl,") else {
                    return LinuxTokenAction::Disqualify;
                };
                let mut subs = rest.split(',');
                let Some(first) = subs.next() else {
                    return LinuxTokenAction::Disqualify;
                };
                if !is_valid_thinlto_val(first) {
                    return LinuxTokenAction::Disqualify;
                }
                self.pending = LinuxPendingLinkArg::None;
                self.process_wl_subtokens(tok, subs, true)
            }
            LinuxPendingLinkArg::None => {
                if self.is_idle() && is_strippable_fuse_ld_token(tok) {
                    return LinuxTokenAction::Strip;
                }
                if tok == "-B" {
                    if self.rustc_sysroot.is_none() {
                        return LinuxTokenAction::Disqualify;
                    }
                    self.pending = LinuxPendingLinkArg::ExpectBPath;
                    return LinuxTokenAction::Strip;
                }
                if let Some(path) = tok.strip_prefix("-B") {
                    return if self
                        .rustc_sysroot
                        .as_deref()
                        .is_some_and(|s| is_verified_sysroot_gcc_ld(path, s))
                    {
                        LinuxTokenAction::Strip
                    } else {
                        LinuxTokenAction::Disqualify
                    };
                }
                if let Some(rest) = tok.strip_prefix("-Wl,") {
                    if rest.is_empty() {
                        return LinuxTokenAction::Disqualify;
                    }
                    return self.process_wl_subtokens(tok, rest.split(','), false);
                }
                if check_link_arg_token(tok) {
                    LinuxTokenAction::Keep
                } else {
                    LinuxTokenAction::Disqualify
                }
            }
        }
    }

    fn process_wl_subtokens<'a>(
        &mut self,
        original_tok: &str,
        subs: impl Iterator<Item = &'a str>,
        mut stripped_any: bool,
    ) -> LinuxTokenAction {
        let mut expect_z_val = false;
        let mut expect_u_val = false;
        let mut expect_thinlto_val = false;
        let mut kept_subs: Vec<&str> = Vec::new();

        for sub in subs {
            if sub.is_empty() {
                return LinuxTokenAction::Disqualify;
            }
            if expect_z_val {
                kept_subs.push(sub);
                expect_z_val = false;
                continue;
            }
            if expect_u_val {
                kept_subs.push(sub);
                expect_u_val = false;
                continue;
            }
            if expect_thinlto_val {
                if !is_valid_thinlto_val(sub) {
                    return LinuxTokenAction::Disqualify;
                }
                expect_thinlto_val = false;
                stripped_any = true;
                continue;
            }
            if sub == "-z" {
                expect_z_val = true;
                kept_subs.push(sub);
                continue;
            }
            if sub == "-u" || sub == "--undefined" {
                expect_u_val = true;
                kept_subs.push(sub);
                continue;
            }
            if let Some(val) = sub
                .strip_prefix("--thinlto-jobs=")
                .or_else(|| sub.strip_prefix("--thinlto-cache-dir="))
                .or_else(|| sub.strip_prefix("--thinlto-cache-policy="))
            {
                if !is_valid_thinlto_val(val) {
                    return LinuxTokenAction::Disqualify;
                }
                stripped_any = true;
                continue;
            }
            if matches!(
                sub,
                "--thinlto-jobs" | "--thinlto-cache-dir" | "--thinlto-cache-policy"
            ) {
                expect_thinlto_val = true;
                stripped_any = true;
                continue;
            }
            kept_subs.push(sub);
        }

        if expect_z_val || expect_u_val {
            return LinuxTokenAction::Disqualify;
        }
        if expect_thinlto_val {
            self.pending = LinuxPendingLinkArg::ExpectThinLtoVal;
        }

        if kept_subs.is_empty() {
            return LinuxTokenAction::Strip;
        }
        if !stripped_any {
            return if check_link_arg_token(original_tok) {
                LinuxTokenAction::Keep
            } else {
                LinuxTokenAction::Disqualify
            };
        }
        let rewritten = format!("-Wl,{}", kept_subs.join(","));
        if check_link_arg_token(&rewritten) {
            LinuxTokenAction::Replace(rewritten)
        } else {
            LinuxTokenAction::Disqualify
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RemoteLinkCodegenAction {
    Keep,
    StripWhole,
    ReplaceValue(String),
    Disqualify,
}

pub(crate) enum TargetLinkArgValidator<'a> {
    Linux(&'a mut LinuxLinkArgNormalizer),
    Darwin(&'a mut DarwinLinkArgValidator),
    WindowsMsvc(&'a mut MsvcLinkArgValidator),
}

fn classify_remote_link_codegen_val(
    val: &str,
    mut link_arg_validator: TargetLinkArgValidator<'_>,
    is_self_contained_wasm: bool,
) -> RemoteLinkCodegenAction {
    let (raw_key, opt_val) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    match raw_key.replace('_', "-").as_str() {
        "linker" => {
            if is_self_contained_wasm {
                RemoteLinkCodegenAction::Disqualify
            } else if opt_val.is_some_and(is_strippable_remote_linker_driver) {
                RemoteLinkCodegenAction::StripWhole
            } else {
                RemoteLinkCodegenAction::Disqualify
            }
        }
        "linker-flavor" => RemoteLinkCodegenAction::Disqualify,
        "link-self-contained" => {
            if is_self_contained_wasm {
                RemoteLinkCodegenAction::Disqualify
            } else {
                RemoteLinkCodegenAction::Keep
            }
        }
        "target-feature" => {
            if opt_val.is_some_and(|v| v.split(',').any(|item| item == "+crt-static")) {
                RemoteLinkCodegenAction::Disqualify
            } else {
                RemoteLinkCodegenAction::Keep
            }
        }
        "link-arg" => {
            if is_self_contained_wasm {
                return RemoteLinkCodegenAction::Disqualify;
            }
            let Some(v) = opt_val else {
                return RemoteLinkCodegenAction::Disqualify;
            };
            match link_arg_validator {
                TargetLinkArgValidator::Darwin(validator) => {
                    if v.is_empty() {
                        RemoteLinkCodegenAction::Disqualify
                    } else if validator.is_idle() && is_strippable_fuse_ld_token(v) {
                        RemoteLinkCodegenAction::StripWhole
                    } else if validator.push_token(v).is_ok() {
                        RemoteLinkCodegenAction::Keep
                    } else {
                        RemoteLinkCodegenAction::Disqualify
                    }
                }
                TargetLinkArgValidator::WindowsMsvc(validator) => {
                    if v.is_empty() {
                        RemoteLinkCodegenAction::Disqualify
                    } else if validator.push_token(v).is_ok() {
                        RemoteLinkCodegenAction::Keep
                    } else {
                        RemoteLinkCodegenAction::Disqualify
                    }
                }
                TargetLinkArgValidator::Linux(normalizer) => match normalizer.push_token(v) {
                    LinuxTokenAction::Keep => RemoteLinkCodegenAction::Keep,
                    LinuxTokenAction::Strip => RemoteLinkCodegenAction::StripWhole,
                    LinuxTokenAction::Replace(new_tok) => {
                        RemoteLinkCodegenAction::ReplaceValue(format!("link-arg={new_tok}"))
                    }
                    LinuxTokenAction::Disqualify => RemoteLinkCodegenAction::Disqualify,
                },
            }
        }
        "link-args" => {
            if is_self_contained_wasm {
                return RemoteLinkCodegenAction::Disqualify;
            }
            let Some(v) = opt_val else {
                return RemoteLinkCodegenAction::Disqualify;
            };
            let mut total = 0usize;
            let mut kept: Vec<String> = Vec::new();
            let mut modified = false;
            let is_target_validated = matches!(
                link_arg_validator,
                TargetLinkArgValidator::Darwin(_) | TargetLinkArgValidator::WindowsMsvc(_)
            );
            for tok in v.split_ascii_whitespace() {
                total += 1;
                match &mut link_arg_validator {
                    TargetLinkArgValidator::Darwin(validator) => {
                        if validator.is_idle() && is_strippable_fuse_ld_token(tok) {
                            modified = true;
                            continue;
                        }
                        if validator.push_token(tok).is_err() {
                            return RemoteLinkCodegenAction::Disqualify;
                        }
                        kept.push(tok.to_string());
                    }
                    TargetLinkArgValidator::WindowsMsvc(validator) => {
                        if validator.push_token(tok).is_err() {
                            return RemoteLinkCodegenAction::Disqualify;
                        }
                        kept.push(tok.to_string());
                    }
                    TargetLinkArgValidator::Linux(normalizer) => match normalizer.push_token(tok) {
                        LinuxTokenAction::Keep => kept.push(tok.to_string()),
                        LinuxTokenAction::Strip => {
                            modified = true;
                        }
                        LinuxTokenAction::Replace(new_tok) => {
                            modified = true;
                            kept.push(new_tok);
                        }
                        LinuxTokenAction::Disqualify => return RemoteLinkCodegenAction::Disqualify,
                    },
                }
            }
            if is_target_validated && total == 0 {
                return RemoteLinkCodegenAction::Disqualify;
            }
            if !modified {
                RemoteLinkCodegenAction::Keep
            } else if kept.is_empty() {
                RemoteLinkCodegenAction::StripWhole
            } else {
                RemoteLinkCodegenAction::ReplaceValue(format!("link-args={}", kept.join(" ")))
            }
        }
        _ => RemoteLinkCodegenAction::Keep,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_remote_link_codegen_action(
    val: &str,
    base_idx: usize,
    two_arg: bool,
    prefix: &str,
    remote_link_disqualified: &mut bool,
    remote_link_strip_indices: &mut Vec<usize>,
    remote_link_value_replacements: &mut Vec<(usize, String)>,
    link_arg_validator: TargetLinkArgValidator<'_>,
    is_self_contained_wasm: bool,
) {
    match classify_remote_link_codegen_val(val, link_arg_validator, is_self_contained_wasm) {
        RemoteLinkCodegenAction::Keep => {}
        RemoteLinkCodegenAction::StripWhole => {
            remote_link_strip_indices.push(base_idx);
            if two_arg {
                remote_link_strip_indices.push(base_idx + 1);
            }
        }
        RemoteLinkCodegenAction::ReplaceValue(new_val) => {
            if two_arg {
                remote_link_value_replacements.push((base_idx + 1, new_val));
            } else {
                remote_link_value_replacements.push((base_idx, format!("{prefix}{new_val}")));
            }
        }
        RemoteLinkCodegenAction::Disqualify => {
            *remote_link_disqualified = true;
        }
    }
}

fn partition_static_libs_in_native_dirs(
    libs: &[(String, bool)],
    native_search_dirs: &[SearchDir],
    target_triple: &str,
) -> (Vec<String>, bool) {
    let mut verbatim_static_files = Vec::new();
    let mut has_missing = false;
    for (name, is_verbatim) in libs {
        let matched = native_search_dirs.iter().find_map(|d| {
            crate::toolchain::find_static_lib_in_dir(&d.path, name, *is_verbatim, target_triple)
        });
        if let Some(matched_filename) = matched {
            if *is_verbatim {
                if !verbatim_static_files.contains(&matched_filename) {
                    verbatim_static_files.push(matched_filename);
                }
                if !verbatim_static_files.contains(name) {
                    verbatim_static_files.push(name.clone());
                }
            }
        } else {
            has_missing = true;
        }
    }
    (verbatim_static_files, has_missing)
}

fn resolve_static_libs_in_native_dirs(
    libs: &[(String, bool)],
    native_search_dirs: &[SearchDir],
    target_triple: &str,
) -> Option<Vec<String>> {
    let (verbatim_static_files, has_missing) =
        partition_static_libs_in_native_dirs(libs, native_search_dirs, target_triple);
    if has_missing {
        None
    } else {
        Some(verbatim_static_files)
    }
}

pub(crate) fn check_codegen_value(val: &str) -> bool {
    let (key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    let norm_key = key.replace('_', "-");
    match norm_key.as_str() {
        "help"
        | "incremental"
        | "save-temps"
        | "profile-use"
        | "profile-sample-use"
        | "ar"
        | "profile-generate"
        | "llvm-args"
        | "passes"
        | "dlltool"
        | "remark-dir" => false,
        "linker-plugin-lto" => opt_rhs.is_none_or(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "yes" | "no" | "true" | "false" | "y" | "n" | "on" | "off"
            )
        }),
        "target-cpu" if opt_rhs.is_some_and(|v| v.eq_ignore_ascii_case("native")) => false,
        "split-debuginfo" => matches!(opt_rhs, Some("off" | "packed" | "unpacked")),
        _ => true,
    }
}

struct NativeCpuArgScan<'a> {
    has_rsp: bool,
    missing_target: bool,
    last_target: Option<&'a str>,
    target_cpu_occurrences: Vec<(std::ops::Range<usize>, Option<&'a str>)>,
    first_user_target_feature_idx: Option<usize>,
}

fn scan_target_cpu_native_args(args: &[String]) -> NativeCpuArgScan<'_> {
    let mut scan = NativeCpuArgScan {
        has_rsp: false,
        missing_target: false,
        last_target: None,
        target_cpu_occurrences: Vec::new(),
        first_user_target_feature_idx: None,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg.starts_with('@') {
            scan.has_rsp = true;
            i += 1;
            continue;
        }
        if arg == "--target" {
            if let Some(val) = args.get(i + 1) {
                scan.last_target = Some(val.as_str());
                i += 2;
            } else {
                scan.missing_target = true;
                i += 1;
            }
            continue;
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            scan.last_target = Some(val);
            i += 1;
            continue;
        }

        let codegen_match: Option<(std::ops::Range<usize>, &str)> =
            if arg == "-C" || arg == "--codegen" {
                args.get(i + 1).map(|val| (i..i + 2, val.as_str()))
            } else if let Some(val) = arg.strip_prefix("--codegen=") {
                Some((i..i + 1, val))
            } else {
                arg.strip_prefix("-C").map(|val| (i..i + 1, val))
            };

        if let Some((span, kv)) = codegen_match {
            let next_i = span.end;
            let (raw_opt, opt_val) = kv
                .split_once('=')
                .map(|(k, v)| (k, Some(v)))
                .unwrap_or((kv, None));
            match raw_opt.replace('_', "-").as_str() {
                "target-cpu" => {
                    scan.target_cpu_occurrences.push((span, opt_val));
                }
                "target-feature" => {
                    scan.first_user_target_feature_idx.get_or_insert(span.start);
                }
                _ => {}
            }
            i = next_i;
            continue;
        }

        if is_two_arg_value_flag(arg) {
            i += if i + 1 < args.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    scan
}

/// Returns `true` if `args` contains any `-C target-cpu=native` (or `target_cpu=native`,
/// `-C` / `--codegen` attached or separate forms, exact lowercase `"native"` only).
pub fn args_contain_target_cpu_native(args: &[String]) -> bool {
    scan_target_cpu_native_args(args)
        .target_cpu_occurrences
        .iter()
        .any(|(_, v)| *v == Some("native"))
}

/// Rewrites `-C target-cpu=native` occurrences in `args` using `resolution`:
/// - If no `target-cpu=native` / `target_cpu=native` is present, returns `Some(args.to_vec())`.
/// - If any token before `"--"` starts with `'@'` (response file), returns `None` (caller stays LocalOnly so hidden `--target` or `-C target-feature` flags inside `@file` cannot bypass guards or precedence).
/// - If `args` specifies an explicit `--target` whose last value is missing or `!= host_triple`,
///   returns `None` (caller stays LocalOnly).
/// - If a later explicit `-C target-cpu=<non-native>` overrides an earlier `native`, strips all
///   earlier `native` occurrences and injects NO feature delta.
/// - If the last `-C target-cpu=...` is `"native"`, strips any earlier `native` occurrences,
///   replaces the last one with `-C`, `target-cpu=<resolution.cpu>`, and if `resolution.feature_delta`
///   is `Some(delta)`, inserts `"-C", format!("target-feature={delta}")` immediately before the
///   first user `-C target-feature` / `target_feature` flag (across all 4 spellings), or immediately
///   after the replaced `-C target-cpu=<cpu>` if no user `target-feature` flag exists.
pub fn rewrite_target_cpu_native_args(
    args: &[String],
    host_triple: &str,
    resolution: &crate::client::cache::NativeTargetCpuResolution,
) -> Option<Vec<String>> {
    let scan = scan_target_cpu_native_args(args);
    let has_native = scan
        .target_cpu_occurrences
        .iter()
        .any(|(_, v)| *v == Some("native"));
    if !has_native {
        return Some(args.to_vec());
    }
    if scan.has_rsp || scan.missing_target {
        return None;
    }
    if scan.last_target.is_some_and(|t| t != host_triple) {
        return None;
    }

    let (last_span, last_val) = scan
        .target_cpu_occurrences
        .last()
        .expect("has_native implies at least one target-cpu occurrence");
    let replace_last = *last_val == Some("native");
    let delta = resolution.feature_delta.as_deref().filter(|d| !d.is_empty());

    let mut skip = vec![false; args.len()];
    let last_idx = scan.target_cpu_occurrences.len() - 1;
    for (occ_idx, (span, val)) in scan.target_cpu_occurrences.iter().enumerate() {
        let should_strip = if occ_idx == last_idx {
            replace_last
        } else {
            *val == Some("native")
        };
        if should_strip {
            for flag in &mut skip[span.start..span.end] {
                *flag = true;
            }
        }
    }

    let mut out = Vec::with_capacity(args.len() + 4);
    for (idx, arg) in args.iter().enumerate() {
        if replace_last
            && let Some(delta_str) = delta
            && scan.first_user_target_feature_idx == Some(idx)
        {
            out.push("-C".to_string());
            out.push(format!("target-feature={delta_str}"));
        }
        if replace_last && idx == last_span.start {
            out.push("-C".to_string());
            out.push(format!("target-cpu={}", resolution.cpu));
            if scan.first_user_target_feature_idx.is_none()
                && let Some(delta_str) = delta
            {
                out.push("-C".to_string());
                out.push(format!("target-feature={delta_str}"));
            }
            continue;
        }
        if skip[idx] {
            continue;
        }
        out.push(arg.clone());
    }
    Some(out)
}

fn is_strippable_incremental_codegen_val(val: &str) -> bool {
    val.strip_prefix("incremental=")
        .is_some_and(|dir| !dir.is_empty())
}

/// Strips `-C incremental=<non-empty-dir>` / `--codegen incremental=<non-empty-dir>` flags
/// (all 4 spellings) before `"--"`, skipping two-token option values via `is_two_arg_value_flag`.
/// Bare `-C incremental` (no `=`) and empty `-C incremental=` are NOT stripped so local `rustc`
/// still reports its CLI error.
/// Returns `Some(stripped)` if at least one incremental flag was removed, or `None` if
/// `args` contains no strippable incremental codegen flags (zero-allocation fast path).
pub fn strip_incremental_codegen_args(args: &[String]) -> Option<Vec<String>> {
    let mut out: Option<Vec<String>> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if let Some(ref mut buf) = out {
                buf.extend_from_slice(&args[i..]);
            }
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(next) = args.get(i + 1)
                && is_strippable_incremental_codegen_val(next)
            {
                out.get_or_insert_with(|| args[..i].to_vec());
                i += 2;
                continue;
            }
            let step = if i + 1 < args.len() { 2 } else { 1 };
            if let Some(ref mut buf) = out {
                buf.extend_from_slice(&args[i..i + step]);
            }
            i += step;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C").filter(|v| !v.is_empty())
            && is_strippable_incremental_codegen_val(val)
        {
            out.get_or_insert_with(|| args[..i].to_vec());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=")
            && is_strippable_incremental_codegen_val(val)
        {
            out.get_or_insert_with(|| args[..i].to_vec());
            i += 1;
            continue;
        }
        let step = if is_two_arg_value_flag(arg) && i + 1 < args.len() {
            2
        } else {
            1
        };
        if let Some(ref mut buf) = out {
            buf.extend_from_slice(&args[i..i + step]);
        }
        i += step;
    }
    out
}

pub(crate) fn strip_indices_and_remap(
    args: &[String],
    strip: &[usize],
    input_rs_arg_idx: &mut usize,
    direct_externs: &mut [DirectExtern],
    last_emit_val_idx: Option<&mut Option<usize>>,
) -> Vec<String> {
    if strip.is_empty() {
        return args.to_vec();
    }
    let mut is_stripped = vec![false; args.len()];
    for &idx in strip {
        is_stripped[idx] = true;
    }
    let mut filtered_args = Vec::with_capacity(args.len());
    let mut old_to_new: Vec<Option<usize>> = Vec::with_capacity(args.len());
    for (old_idx, arg) in args.iter().enumerate() {
        if is_stripped[old_idx] {
            old_to_new.push(None);
        } else {
            old_to_new.push(Some(filtered_args.len()));
            filtered_args.push(arg.clone());
        }
    }
    *input_rs_arg_idx = old_to_new[*input_rs_arg_idx].expect("input_rs_arg_idx not stripped");
    for ext in direct_externs {
        ext.arg_idx = old_to_new[ext.arg_idx].expect("extern arg_idx not stripped");
    }
    if let Some(emit_idx_slot) = last_emit_val_idx {
        *emit_idx_slot = emit_idx_slot.and_then(|idx| old_to_new[idx]);
    }
    filtered_args
}

pub(crate) fn intern_search_dir(dirs: &mut Vec<SearchDir>, path: PathBuf) -> usize {
    if let Some(existing) = dirs.iter().find(|d| d.path == path) {
        existing.idx
    } else {
        let idx = dirs.len();
        dirs.push(SearchDir { path, idx });
        idx
    }
}

pub(crate) fn path_to_unix_rel_string(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => parts.push("..".to_string()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

fn join_remap_target(to: &str, rel_suffix: &str) -> String {
    if rel_suffix.is_empty() {
        to.to_string()
    } else if to.is_empty() {
        rel_suffix.to_string()
    } else {
        format!("{}/{}", to.trim_end_matches(['/', '\\']), rel_suffix)
    }
}

pub(crate) fn push_remap_for_root(
    normalized_args: &mut Vec<String>,
    from_abs: &Path,
    to: &str,
    root: &Path,
    canon_root: &str,
) {
    if let Ok(rel_suffix) = root.strip_prefix(from_abs) {
        let suffix_str = path_to_unix_rel_string(rel_suffix);
        let target = join_remap_target(to, &suffix_str);
        normalized_args.push("--remap-path-prefix".to_string());
        normalized_args.push(format!("{canon_root}={target}"));
    } else if let Ok(subpath) = from_abs.strip_prefix(root) {
        let subpath_str = path_to_unix_rel_string(subpath);
        normalized_args.push("--remap-path-prefix".to_string());
        normalized_args.push(format!("{canon_root}/{subpath_str}={to}"));
    }
}

enum LibSearchKind<'a> {
    Dependency(&'a str),
    Crate(&'a str),
    Native(&'a str),
    Framework(&'a str),
    All(&'a str),
}

fn is_hashed_rust_dylib_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stem = if let Some(s) = lower.strip_suffix(".so") {
        s.strip_prefix("lib")
    } else if let Some(s) = lower.strip_suffix(".dylib") {
        s.strip_prefix("lib")
    } else if let Some(s) = lower.strip_suffix(".dll") {
        Some(s)
    } else {
        None
    };
    let Some(stem) = stem else {
        return false;
    };
    let Some((prefix, hash)) = stem.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_rust_crate_artifact_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".rlib") || lower.ends_with(".rmeta") {
        return true;
    }
    if is_hashed_rust_dylib_name(&lower) {
        return true;
    }
    // Unhashed Rust toolchain / compiler dylibs (e.g. libstd.so, librustc_driver.so,
    // std.dll, rustc_driver.dll, libproc_macro.so).
    let dylib_stem = if let Some(s) = lower.strip_suffix(".so") {
        s.strip_prefix("lib")
    } else if let Some(s) = lower.strip_suffix(".dylib") {
        s.strip_prefix("lib")
    } else if let Some(s) = lower.strip_suffix(".dll") {
        Some(s.strip_prefix("lib").unwrap_or(s))
    } else {
        None
    };
    dylib_stem.is_some_and(|stem| {
        stem == "std"
            || stem.starts_with("std-")
            || stem.starts_with("rustc_")
            || stem == "test"
            || stem.starts_with("test-")
            || stem == "proc_macro"
            || stem.starts_with("proc_macro-")
    })
}

/// Returns `true` iff `dir` exists as a readable directory and its top-level entries
/// contain no Rust crate artifacts (`.rlib`, `.rmeta`, hashed Rust dylibs/proc-macros,
/// or Rust toolchain dylibs). Nonexistent or unreadable directories return `false`
/// (fail-closed -> `local_only`).
fn is_external_native_only_search_dir(dir: &Path) -> bool {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in read_dir {
        let Ok(entry) = entry else {
            return false;
        };
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            // Non-UTF-8 entry name: fail closed.
            return false;
        };
        if is_rust_crate_artifact_filename(name) {
            return false;
        }
    }
    true
}

pub fn classify_rustc_args(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
) -> Classification {
    classify_rustc_args_for_host(
        args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        exclude_crates,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn classify_rustc_args_for_host(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
    default_target_triple: Option<&str>,
) -> Classification {
    classify_driver_args_for_host(
        args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        exclude_crates,
        default_target_triple,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn classify_driver_args_for_host(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
    default_target_triple: Option<&str>,
    is_clippy: bool,
) -> Classification {
    classify_driver_args_for_host_with_sysroot(
        args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        exclude_crates,
        default_target_triple,
        is_clippy,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn classify_driver_args_for_host_with_sysroot(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
    default_target_triple: Option<&str>,
    is_clippy: bool,
    rustc_sysroot: Option<&Path>,
) -> Classification {
    let manifest_dir_norm = manifest_dir.map(|p| lexical_normalize(&cwd.join(p)));
    let out_dir_env_norm = out_dir_env.map(|p| lexical_normalize(&cwd.join(p)));
    let cargo_target_dir_norm = cargo_target_dir_env.map(|p| lexical_normalize(&cwd.join(p)));

    // Pass 1: @<file> expansion and DAG local context extraction.
    let mut expanded = match expand_response_files(args, cwd) {
        Ok(exp) => exp,
        Err(reason) => {
            let mut dag_ctx = extract_dag_context(args, cwd).0;
            dag_ctx.has_untracked_externs = true;
            return Classification::LocalOnly { reason, dag_ctx };
        }
    };

    if is_clippy
        && expanded.first().is_some_and(|first| {
            !first.is_empty()
                && !first.starts_with('-')
                && !first.starts_with('@')
                && !first.ends_with(".rs")
        })
    {
        expanded.remove(0);
    }

    let (dag_ctx, explicit_out_dir) = extract_dag_context(&expanded, cwd);
    let pre_target_triple = extract_target_triple_pass1(&expanded);
    let effective_target = pre_target_triple
        .as_deref()
        .or(default_target_triple)
        .unwrap_or("");
    let is_darwin = crate::toolchain::is_darwin_target(effective_target);
    let is_windows_msvc = crate::toolchain::is_windows_msvc_target(effective_target);
    let is_self_contained_wasm =
        crate::toolchain::is_self_contained_wasm_target(effective_target);
    let derived_target_root = explicit_out_dir
        .as_deref()
        .and_then(derive_target_root_from_out_dir)
        .or_else(|| {
            cargo_target_dir_norm
                .clone()
                .filter(|p| *p != Path::new("/"))
        });

    let is_in_allowed_target_roots = |dir_abs: &Path| -> bool {
        derived_target_root
            .as_ref()
            .is_some_and(|r| *r != Path::new("/") && dir_abs.starts_with(r))
            || cargo_target_dir_norm
                .as_ref()
                .is_some_and(|r| *r != Path::new("/") && dir_abs.starts_with(r))
            || out_dir_env_norm
                .as_ref()
                .is_some_and(|r| *r != Path::new("/") && dir_abs.starts_with(r))
    };

    // Pass 2: Main rewrite & classification loop.
    let mut normalized_args = Vec::with_capacity(expanded.len() + 2);
    let mut crate_types: Vec<String> = Vec::new();
    let mut emit_kinds: Vec<String> = Vec::new();
    let mut target_triple: Option<String> = None;
    let mut crate_name: Option<String> = None;
    let mut opt_level = "0".to_string();
    let mut split_debuginfo: Option<String> = None;
    let mut debuginfo_enabled = false;
    let mut saw_out_dir = false;
    let mut has_user_src_remap = false;
    let mut has_any_user_remap_prefix = false;
    let mut is_test_crate = false;
    let mut input_rs_abs: Option<PathBuf> = None;
    let mut input_rs_raw: Option<String> = None;
    let mut input_rs_arg_idx: Option<usize> = None;
    let mut direct_externs: Vec<DirectExtern> = Vec::new();
    let mut dep_search_dirs: Vec<SearchDir> = Vec::new();
    let mut native_search_dirs: Vec<SearchDir> = Vec::new();
    let mut cli_native_libs: Vec<NativeLibSpec> = Vec::new();
    let mut external_native_search_dirs: Vec<PathBuf> = Vec::new();
    let mut verified_external_native_only_dirs: HashSet<PathBuf> = HashSet::new();
    let mut external_framework_search_dirs: Vec<PathBuf> = Vec::new();
    let mut has_external_native_search_dir = false;
    let mut has_external_dylib_lib = false;
    let mut has_framework_lib = false;
    let mut pending_static_libs: Vec<(String, bool)> = Vec::new();
    let mut remote_link_static_libs: Vec<(String, bool)> = Vec::new();
    let mut remote_link_disqualified = false;
    let mut darwin_link_arg_validator = DarwinLinkArgValidator::default();
    let mut msvc_link_arg_validator = MsvcLinkArgValidator::default();
    let mut linux_link_arg_normalizer = LinuxLinkArgNormalizer::new(rustc_sysroot);
    let mut remote_link_strip_indices: Vec<usize> = Vec::new();
    let mut remote_link_value_replacements: Vec<(usize, String)> = Vec::new();
    let mut linker_only_indices: Vec<usize> = Vec::new();
    let mut linker_only_codegen_indices: Vec<usize> = Vec::new();
    let mut extra_filename_indices: Vec<usize> = Vec::new();
    let mut last_extra_filename: Option<String> = None;
    let mut last_emit_val_idx: Option<usize> = None;
    let mut explicit_lto: Option<String> = None;
    let mut linker_plugin_lto = false;
    let mut rpath_enabled = false;
    let mut prefer_dynamic_enabled = false;
    let mut has_explicit_codegen_backend = false;
    let mut explicit_codegen_units: Option<u32> = None;
    let mut after_double_dash = false;

    macro_rules! local_only {
        ($reason:expr) => {
            return Classification::LocalOnly {
                reason: $reason,
                dag_ctx,
            }
        };
    }

    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];

        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if after_double_dash {
            if arg == "-" {
                local_only!("stdin input");
            }
            if input_rs_abs.is_some() || !arg.ends_with(".rs") {
                local_only!("expected single .rs input");
            }
            input_rs_abs = Some(lexical_normalize(&cwd.join(arg)));
            input_rs_raw = Some(arg.clone());
            input_rs_arg_idx = Some(normalized_args.len());
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Allow only the safe, non-path Cargo nightly `-Z embed-metadata[=...]` flag
        // and the strict `-Z codegen-backend=cranelift|llvm` allowlist;
        // all other `-Z` flags remain hard local-only.
        if arg == "-Z" || arg.starts_with("-Z") {
            let (z_val, two) = if arg == "-Z" {
                let Some(next) = expanded.get(i + 1) else {
                    local_only!("local-only probe, help, or unsupported flag");
                };
                (next.as_str(), true)
            } else {
                (&arg[2..], false)
            };
            let (raw_key, opt_val) = match z_val.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (z_val, None),
            };
            let key_norm = raw_key.replace('_', "-");
            let allowed = (key_norm == "embed-metadata"
                && opt_val.is_none_or(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "yes" | "no" | "true" | "false" | "y" | "n" | "on" | "off"
                    )
                }))
                || (key_norm == "codegen-backend" && matches!(opt_val, Some("cranelift" | "llvm")));
            if allowed && key_norm == "codegen-backend" {
                has_explicit_codegen_backend = true;
            }
            if !allowed {
                local_only!("local-only probe, help, or unsupported flag");
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(z_val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if arg == "--test" {
            is_test_crate = true;
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Probe / help / stdin / hard unsupported flags
        if matches!(
            arg.as_str(),
            "-" | "-vV" | "-Vv" | "-V" | "--version" | "-h" | "--help"
        ) || arg == "--print"
            || arg.starts_with("--print=")
            || arg == "--explain"
            || arg.starts_with("--explain=")
            || arg == "--sysroot"
            || arg.starts_with("--sysroot=")
            || arg == "-o"
            || arg.starts_with("-o")
        {
            local_only!("local-only probe, help, or unsupported flag");
        }

        if is_clippy && (arg == "--rustc" || arg == "--fix") {
            local_only!("clippy --rustc/--fix invocation");
        }

        // --crate-name
        if let Some(res) = take_eq_or_next(&expanded, i, "--crate-name") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --crate-name");
            }
            if exclude_crates.iter().any(|c| c == val) {
                local_only!("excluded crate");
            }
            crate_name = Some(val.to_string());
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // --crate-type
        if let Some(res) = take_eq_or_next(&expanded, i, "--crate-type") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --crate-type");
            }
            for ct in val.split(',') {
                if ct.is_empty() {
                    local_only!("empty --crate-type item");
                }
                crate_types.push(ct.to_string());
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // --out-dir
        if let Some(res) = take_eq_or_next(&expanded, i, "--out-dir") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --out-dir");
            }
            saw_out_dir = true;
            normalized_args.push("--out-dir".to_string());
            normalized_args.push(format!("{CANONICAL_PREFIX}/emit"));
            i += if two { 2 } else { 1 };
            continue;
        }

        // --target
        if let Some(res) = take_eq_or_next(&expanded, i, "--target") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() || val.ends_with(".json") {
                local_only!("custom or empty target");
            }
            target_triple = Some(val.to_string());
            i += if two { 2 } else { 1 };
            continue;
        }

        // --emit
        if let Some(res) = take_eq_or_next(&expanded, i, "--emit") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --emit");
            }
            for item in val.split(',') {
                if item.is_empty() || item.contains('=') {
                    local_only!("explicit emit output path");
                }
                emit_kinds.push(item.to_string());
            }
            if two {
                normalized_args.push(arg.clone());
                last_emit_val_idx = Some(normalized_args.len());
                normalized_args.push(val.to_string());
            } else {
                last_emit_val_idx = Some(normalized_args.len());
                normalized_args.push(arg.clone());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // -C / --codegen
        if arg == "-C" || arg == "--codegen" {
            let Some(val) = expanded.get(i + 1) else {
                local_only!("missing -C value");
            };
            if !check_codegen_value(val) {
                local_only!("unsupported codegen flag");
            }
            maybe_update_opt_level(val, &mut opt_level);
            maybe_update_split_debuginfo(val, &mut split_debuginfo);
            maybe_update_debuginfo(val, &mut debuginfo_enabled);
            update_cgu_codegen_flags(
                val,
                &mut explicit_lto,
                &mut linker_plugin_lto,
                &mut explicit_codegen_units,
            );
            update_bool_codegen_flag(val, "rpath", &mut rpath_enabled);
            update_bool_codegen_flag(val, "prefer-dynamic", &mut prefer_dynamic_enabled);
            apply_remote_link_codegen_action(
                val,
                normalized_args.len(),
                true,
                "",
                &mut remote_link_disqualified,
                &mut remote_link_strip_indices,
                &mut remote_link_value_replacements,
                if is_darwin {
                    TargetLinkArgValidator::Darwin(&mut darwin_link_arg_validator)
                } else if is_windows_msvc {
                    TargetLinkArgValidator::WindowsMsvc(&mut msvc_link_arg_validator)
                } else {
                    TargetLinkArgValidator::Linux(&mut linux_link_arg_normalizer)
                },
                is_self_contained_wasm,
            );
            if is_linker_only_codegen_val(val) {
                linker_only_indices.push(normalized_args.len());
                linker_only_indices.push(normalized_args.len() + 1);
                linker_only_codegen_indices.push(normalized_args.len());
                linker_only_codegen_indices.push(normalized_args.len() + 1);
            }
            if let Some(ef_val) = extract_extra_filename_codegen_val(val) {
                if !is_safe_extra_filename(ef_val) {
                    local_only!("unsafe -C extra-filename value");
                }
                extra_filename_indices.push(normalized_args.len());
                extra_filename_indices.push(normalized_args.len() + 1);
                last_extra_filename = (!ef_val.is_empty()).then(|| ef_val.to_string());
            }
            normalized_args.push(arg.clone());
            normalized_args.push(val.clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            if val.is_empty() || !check_codegen_value(val) {
                local_only!("unsupported codegen flag");
            }
            maybe_update_opt_level(val, &mut opt_level);
            maybe_update_split_debuginfo(val, &mut split_debuginfo);
            maybe_update_debuginfo(val, &mut debuginfo_enabled);
            update_cgu_codegen_flags(
                val,
                &mut explicit_lto,
                &mut linker_plugin_lto,
                &mut explicit_codegen_units,
            );
            update_bool_codegen_flag(val, "rpath", &mut rpath_enabled);
            update_bool_codegen_flag(val, "prefer-dynamic", &mut prefer_dynamic_enabled);
            apply_remote_link_codegen_action(
                val,
                normalized_args.len(),
                false,
                "--codegen=",
                &mut remote_link_disqualified,
                &mut remote_link_strip_indices,
                &mut remote_link_value_replacements,
                if is_darwin {
                    TargetLinkArgValidator::Darwin(&mut darwin_link_arg_validator)
                } else if is_windows_msvc {
                    TargetLinkArgValidator::WindowsMsvc(&mut msvc_link_arg_validator)
                } else {
                    TargetLinkArgValidator::Linux(&mut linux_link_arg_normalizer)
                },
                is_self_contained_wasm,
            );
            if is_linker_only_codegen_val(val) {
                linker_only_indices.push(normalized_args.len());
                linker_only_codegen_indices.push(normalized_args.len());
            }
            if let Some(ef_val) = extract_extra_filename_codegen_val(val) {
                if !is_safe_extra_filename(ef_val) {
                    local_only!("unsafe -C extra-filename value");
                }
                extra_filename_indices.push(normalized_args.len());
                last_extra_filename = (!ef_val.is_empty()).then(|| ef_val.to_string());
            }
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            if val.is_empty() || !check_codegen_value(val) {
                local_only!("unsupported codegen flag");
            }
            maybe_update_opt_level(val, &mut opt_level);
            maybe_update_split_debuginfo(val, &mut split_debuginfo);
            maybe_update_debuginfo(val, &mut debuginfo_enabled);
            update_cgu_codegen_flags(
                val,
                &mut explicit_lto,
                &mut linker_plugin_lto,
                &mut explicit_codegen_units,
            );
            update_bool_codegen_flag(val, "rpath", &mut rpath_enabled);
            update_bool_codegen_flag(val, "prefer-dynamic", &mut prefer_dynamic_enabled);
            apply_remote_link_codegen_action(
                val,
                normalized_args.len(),
                false,
                "-C",
                &mut remote_link_disqualified,
                &mut remote_link_strip_indices,
                &mut remote_link_value_replacements,
                if is_darwin {
                    TargetLinkArgValidator::Darwin(&mut darwin_link_arg_validator)
                } else if is_windows_msvc {
                    TargetLinkArgValidator::WindowsMsvc(&mut msvc_link_arg_validator)
                } else {
                    TargetLinkArgValidator::Linux(&mut linux_link_arg_normalizer)
                },
                is_self_contained_wasm,
            );
            if is_linker_only_codegen_val(val) {
                linker_only_indices.push(normalized_args.len());
                linker_only_codegen_indices.push(normalized_args.len());
            }
            if let Some(ef_val) = extract_extra_filename_codegen_val(val) {
                if !is_safe_extra_filename(ef_val) {
                    local_only!("unsafe -C extra-filename value");
                }
                extra_filename_indices.push(normalized_args.len());
                last_extra_filename = (!ef_val.is_empty()).then(|| ef_val.to_string());
            }
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // --remap-path-scope
        if let Some(res) = take_eq_or_next(&expanded, i, "--remap-path-scope") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val != "all" {
                local_only!("unsupported --remap-path-scope");
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // --remap-path-prefix
        if let Some(res) = take_eq_or_next(&expanded, i, "--remap-path-prefix") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            has_any_user_remap_prefix = true;
            let Some((from_raw, to_raw)) = val.rsplit_once('=') else {
                local_only!("malformed --remap-path-prefix");
            };
            if from_raw.is_empty() {
                local_only!("empty --remap-path-prefix source");
            }
            let from_abs = lexical_normalize(&cwd.join(from_raw));
            if let Some(mdir) = manifest_dir_norm.as_deref() {
                let before_len = normalized_args.len();
                push_remap_for_root(
                    &mut normalized_args,
                    &from_abs,
                    to_raw,
                    mdir,
                    &format!("{CANONICAL_PREFIX}/src"),
                );
                if normalized_args.len() > before_len {
                    has_user_src_remap = true;
                }
            }
            if let Some(odir) = out_dir_env_norm.as_deref() {
                push_remap_for_root(
                    &mut normalized_args,
                    &from_abs,
                    to_raw,
                    odir,
                    &format!("{CANONICAL_PREFIX}/out"),
                );
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // -L search paths
        if arg == "-L" || arg.starts_with("-L") {
            let (val, two) = if arg == "-L" {
                let Some(v) = expanded.get(i + 1) else {
                    local_only!("missing -L value");
                };
                (v.as_str(), true)
            } else {
                (&arg["-L".len()..], false)
            };
            if val.is_empty() {
                local_only!("empty -L value");
            }
            let parsed_kind = if let Some(d) = val.strip_prefix("dependency=") {
                LibSearchKind::Dependency(d)
            } else if let Some(d) = val.strip_prefix("crate=") {
                LibSearchKind::Crate(d)
            } else if let Some(d) = val.strip_prefix("native=") {
                LibSearchKind::Native(d)
            } else if let Some(d) = val.strip_prefix("framework=") {
                LibSearchKind::Framework(d)
            } else if let Some(d) = val.strip_prefix("all=") {
                LibSearchKind::All(d)
            } else {
                LibSearchKind::All(val)
            };

            match parsed_kind {
                LibSearchKind::Framework(d) => {
                    if d.is_empty() {
                        local_only!("empty -L framework dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    if !external_framework_search_dirs.contains(&dir_abs) {
                        external_framework_search_dirs.push(dir_abs);
                    }
                    if !is_darwin {
                        remote_link_disqualified = true;
                    }
                    // Strip -L framework=<dir>; frameworks are resolved via sysroot/ext or locally.
                }
                LibSearchKind::Dependency(d) => {
                    if d.is_empty() {
                        local_only!("empty -L dependency dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    let idx = intern_search_dir(&mut dep_search_dirs, dir_abs);
                    normalized_args.push("-L".to_string());
                    normalized_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{idx}"));
                }
                LibSearchKind::Crate(d) => {
                    if d.is_empty() {
                        local_only!("empty -L crate dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    if !is_in_allowed_target_roots(&dir_abs) {
                        local_only!("external -L crate dir");
                    }
                    let idx = intern_search_dir(&mut dep_search_dirs, dir_abs);
                    normalized_args.push("-L".to_string());
                    normalized_args.push(format!("crate={CANONICAL_PREFIX}/deps/{idx}"));
                }
                LibSearchKind::Native(d) => {
                    if d.is_empty() {
                        local_only!("empty -L native dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    if is_in_allowed_target_roots(&dir_abs) {
                        let idx = intern_search_dir(&mut native_search_dirs, dir_abs);
                        linker_only_indices.push(normalized_args.len());
                        normalized_args.push("-L".to_string());
                        linker_only_indices.push(normalized_args.len());
                        normalized_args.push(format!("native={CANONICAL_PREFIX}/native/{idx}"));
                    } else {
                        if !external_native_search_dirs.contains(&dir_abs) {
                            external_native_search_dirs.push(dir_abs);
                        }
                        has_external_native_search_dir = true;
                    }
                    // External -L native=<dir> is stripped from normalized_args.
                }
                LibSearchKind::All(d) => {
                    if d.is_empty() {
                        local_only!("empty -L dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    if is_in_allowed_target_roots(&dir_abs) {
                        let dep_idx = intern_search_dir(&mut dep_search_dirs, dir_abs.clone());
                        let nat_idx = intern_search_dir(&mut native_search_dirs, dir_abs);
                        normalized_args.push("-L".to_string());
                        normalized_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{dep_idx}"));
                        linker_only_indices.push(normalized_args.len());
                        normalized_args.push("-L".to_string());
                        linker_only_indices.push(normalized_args.len());
                        normalized_args.push(format!("native={CANONICAL_PREFIX}/native/{nat_idx}"));
                    } else if verified_external_native_only_dirs.contains(&dir_abs)
                        || is_external_native_only_search_dir(&dir_abs)
                    {
                        verified_external_native_only_dirs.insert(dir_abs.clone());
                        if !external_native_search_dirs.contains(&dir_abs) {
                            external_native_search_dirs.push(dir_abs);
                        }
                        has_external_native_search_dir = true;
                        // External native-only bare -L <dir> is stripped from normalized_args.
                    } else {
                        local_only!("external -L dir");
                    }
                }
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // -l library linking
        if arg == "-l" || arg.starts_with("-l") {
            let (val, two) = if arg == "-l" {
                let Some(v) = expanded.get(i + 1) else {
                    local_only!("missing -l value");
                };
                (v.as_str(), true)
            } else {
                (&arg["-l".len()..], false)
            };
            match parse_link_lib_value(val) {
                ParsedLinkLib::EmptyValue => {
                    local_only!("empty -l value");
                }
                ParsedLinkLib::EmptyName => {
                    local_only!("empty -l library name");
                }
                ParsedLinkLib::Spec { spec, safe } => {
                    match spec.kind {
                        NativeLibKind::Static => {
                            if !safe {
                                remote_link_disqualified = true;
                                if spec.bundle {
                                    local_only!("unsafe static library name");
                                }
                            } else {
                                cli_native_libs.push(spec.clone());
                                remote_link_static_libs.push((spec.name.clone(), spec.verbatim));
                                if spec.bundle {
                                    pending_static_libs.push((spec.name, spec.verbatim));
                                }
                            }
                        }
                        NativeLibKind::Dylib => {
                            if !safe {
                                remote_link_disqualified = true;
                            } else {
                                if spec.verbatim
                                    || !is_standard_os_runtime_lib_for_target(
                                        &spec.name,
                                        effective_target,
                                    )
                                {
                                    has_external_dylib_lib = true;
                                }
                                cli_native_libs.push(spec);
                            }
                        }
                        NativeLibKind::Framework => {
                            if !safe {
                                remote_link_disqualified = true;
                            } else {
                                has_framework_lib = true;
                                if !is_darwin {
                                    remote_link_disqualified = true;
                                }
                                cli_native_libs.push(spec);
                            }
                        }
                    }
                }
                ParsedLinkLib::OtherKind => {
                    remote_link_disqualified = true;
                }
            }
            if two {
                linker_only_indices.push(normalized_args.len());
                normalized_args.push(arg.clone());
                linker_only_indices.push(normalized_args.len());
                normalized_args.push(val.to_string());
            } else {
                linker_only_indices.push(normalized_args.len());
                normalized_args.push(arg.clone());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // --extern
        if let Some(res) = take_eq_or_next(&expanded, i, "--extern") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            let attached_eq = !two;
            if let Some((lhs, path_part)) = val.split_once('=') {
                if lhs.is_empty() || path_part.is_empty() {
                    local_only!("malformed --extern");
                }
                let crate_name = lhs.rsplit(':').next().unwrap_or(lhs);
                if crate_name.is_empty() {
                    local_only!("malformed --extern crate name");
                }
                let prefix_with_eq = format!("{lhs}=");
                let path = lexical_normalize(&cwd.join(path_part));
                let arg_idx = if attached_eq {
                    let idx = normalized_args.len();
                    normalized_args.push(arg.clone());
                    idx
                } else {
                    normalized_args.push("--extern".to_string());
                    let idx = normalized_args.len();
                    normalized_args.push(val.to_string());
                    idx
                };
                direct_externs.push(DirectExtern {
                    arg_idx,
                    attached_eq,
                    prefix_with_eq,
                    crate_name: crate_name.to_string(),
                    path,
                });
            } else {
                let crate_name = val.rsplit(':').next().unwrap_or(val);
                if !matches!(
                    crate_name,
                    "std" | "core" | "alloc" | "proc_macro" | "test"
                ) {
                    local_only!("non-sysroot bare --extern");
                }
                normalized_args.push(arg.clone());
                if two {
                    normalized_args.push(val.to_string());
                }
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // Lint flags: -W / -A / -D / -F and long equivalents
        if matches!(arg.as_str(), "-W" | "-A" | "-D" | "-F") {
            let Some(val) = expanded.get(i + 1) else {
                local_only!("missing lint flag value");
            };
            if arg == "-W" && val == "help" {
                local_only!("-W help");
            }
            normalized_args.push(arg.clone());
            normalized_args.push(val.clone());
            i += 2;
            continue;
        }
        if arg.starts_with("-W")
            || arg.starts_with("-A")
            || arg.starts_with("-D")
            || arg.starts_with("-F")
        {
            let rest = &arg[2..];
            if arg.starts_with("-W") && (rest == "help" || rest == "=help") {
                local_only!("-W help");
            }
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "--allow" | "--warn" | "--deny" | "--forbid" | "--force-warn"
        ) {
            let Some(val) = expanded.get(i + 1) else {
                local_only!("missing lint flag value");
            };
            if arg == "--warn" && val == "help" {
                local_only!("--warn help");
            }
            normalized_args.push(arg.clone());
            normalized_args.push(val.clone());
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--warn=") {
            if val == "help" {
                local_only!("--warn=help");
            }
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }
        if arg.starts_with("--allow=")
            || arg.starts_with("--deny=")
            || arg.starts_with("--forbid=")
            || arg.starts_with("--force-warn=")
        {
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // --diagnostic-width (validate and strip so terminal width never splits ActionKeys
        // across resized terminals, CI, or non-TTY prewarm builds)
        if let Some(res) = take_eq_or_next(&expanded, i, "--diagnostic-width") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
                || !val.parse::<u32>().is_ok_and(|n| n > 0)
            {
                local_only!("invalid --diagnostic-width");
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // Remaining 2-arg flags (space-separated and `=`-attached)
        if matches!(
            arg.as_str(),
            "--edition"
                | "--cfg"
                | "--check-cfg"
                | "--error-format"
                | "--json"
                | "--color"
                | "--cap-lints"
        ) {
            let Some(val) = expanded.get(i + 1) else {
                local_only!("missing flag value");
            };
            normalized_args.push(arg.clone());
            normalized_args.push(val.clone());
            i += 2;
            continue;
        }
        if arg.starts_with("--edition=")
            || arg.starts_with("--cfg=")
            || arg.starts_with("--check-cfg=")
            || arg.starts_with("--error-format=")
            || arg.starts_with("--json=")
            || arg.starts_with("--color=")
            || arg.starts_with("--cap-lints=")
        {
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            if arg == "-O" {
                opt_level = "2".to_string();
            } else if arg == "-g" {
                debuginfo_enabled = true;
            }
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Positional argument
        if input_rs_abs.is_some() || !arg.ends_with(".rs") {
            local_only!("expected single .rs input");
        }
        input_rs_abs = Some(lexical_normalize(&cwd.join(arg)));
        input_rs_raw = Some(arg.clone());
        input_rs_arg_idx = Some(normalized_args.len());
        normalized_args.push(arg.clone());
        i += 1;
    }

    if (is_darwin && darwin_link_arg_validator.finish().is_err())
        || (is_windows_msvc && msvc_link_arg_validator.finish().is_err())
        || (!is_darwin && !is_windows_msvc && linux_link_arg_normalizer.finish().is_err())
    {
        remote_link_disqualified = true;
    }

    // Pass 3: Post-loop validation & emit/crate-type rules.
    let is_build_script = crate_name
        .as_deref()
        .is_some_and(|n| n.starts_with("build_script_"));
    if is_build_script && direct_externs.is_empty() {
        local_only!("build script");
    }
    let Some(input_rs_abs) = input_rs_abs else {
        local_only!("missing .rs input");
    };
    let Some(input_rs_raw) = input_rs_raw else {
        local_only!("missing .rs input");
    };
    let Some(mut input_rs_arg_idx) = input_rs_arg_idx else {
        local_only!("missing .rs input index");
    };
    let input_rs_is_relative = !Path::new(&input_rs_raw).is_absolute();

    if let Some(mdir) = manifest_dir_norm.as_deref()
        && !input_rs_abs.starts_with(mdir)
    {
        local_only!("input .rs outside CARGO_MANIFEST_DIR");
    }

    let is_compiled_emit = emit_kinds.is_empty()
        || (emit_kinds
            .iter()
            .all(|k| matches!(k.as_str(), "dep-info" | "metadata" | "link"))
            && emit_kinds.iter().any(|k| k == "link"));

    if is_clippy
        && (emit_kinds.is_empty()
            || !emit_kinds
                .iter()
                .all(|k| k == "metadata" || k == "dep-info"))
    {
        local_only!("clippy linking invocation");
    }

    if (is_clippy || !is_test_crate)
        && !emit_kinds.is_empty()
        && emit_kinds.iter().all(|k| k == "metadata" || k == "dep-info")
    {
        let Some(verbatim_static_files) = resolve_static_libs_in_native_dirs(
            &pending_static_libs,
            &native_search_dirs,
            effective_target,
        ) else {
            local_only!("missing bundling static library in target native search dirs");
        };
        let mut strip_indices = linker_only_codegen_indices;
        let stripped_extra_filename = if crate_name.is_some() {
            strip_indices.extend_from_slice(&extra_filename_indices);
            last_extra_filename
        } else {
            None
        };
        normalized_args = strip_indices_and_remap(
            &normalized_args,
            &strip_indices,
            &mut input_rs_arg_idx,
            &mut direct_externs,
            None,
        );
        if !saw_out_dir {
            normalized_args.splice(
                0..0,
                ["--out-dir".to_string(), format!("{CANONICAL_PREFIX}/emit")],
            );
            input_rs_arg_idx += 2;
            for ext in &mut direct_externs {
                ext.arg_idx += 2;
            }
        }
        return Classification::RemoteEligible(ClassifiedRemote {
            input_rs_abs,
            input_rs_arg_idx,
            input_rs_is_relative,
            client_out_dir: dag_ctx.out_dir.clone(),
            derived_target_root,
            cargo_target_dir: cargo_target_dir_norm,
            target_triple,
            crate_name,
            opt_level,
            split_debuginfo,
            is_metadata_only: true,
            is_proc_macro_crate: dag_ctx.is_proc_macro_crate,
            crate_time_kind: CrateTimeKind::Lib,
            remote_link_kind: RemoteLinkKind::None,
            json_artifacts_requested: dag_ctx.json_artifacts_requested,
            direct_externs,
            dep_search_dirs,
            native_search_dirs,
            verbatim_static_files,
            cli_native_libs,
            external_native_search_dirs,
            external_framework_search_dirs,
            requires_external_native_linking: false,
            has_user_src_remap,
            has_any_user_remap_prefix,
            debuginfo_enabled,
            linker_plugin_lto,
            transparent_thinlto_eligible_args: false,
            extra_filename: stripped_extra_filename,
            normalized_args,
        });
    }

    if !is_test_crate
        && is_compiled_emit
        && !crate_types.is_empty()
        && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib")
        && !(prefer_dynamic_enabled && crate_types.iter().any(|ct| ct == "lib"))
    {
        let Some(verbatim_static_files) = resolve_static_libs_in_native_dirs(
            &pending_static_libs,
            &native_search_dirs,
            effective_target,
        ) else {
            local_only!("missing bundling static library in target native search dirs");
        };
        let mut strip_indices = linker_only_codegen_indices;
        let preserve_extra_filename_for_split_dwarf = (effective_target.contains("linux")
            || (effective_target.is_empty() && cfg!(target_os = "linux")))
            && debuginfo_enabled
            && split_debuginfo.as_deref() == Some("unpacked");
        let stripped_extra_filename =
            if crate_name.is_some() && !preserve_extra_filename_for_split_dwarf {
                strip_indices.extend_from_slice(&extra_filename_indices);
                last_extra_filename
            } else {
                None
            };
        normalized_args = strip_indices_and_remap(
            &normalized_args,
            &strip_indices,
            &mut input_rs_arg_idx,
            &mut direct_externs,
            None,
        );
        if !saw_out_dir {
            normalized_args.splice(
                0..0,
                ["--out-dir".to_string(), format!("{CANONICAL_PREFIX}/emit")],
            );
            input_rs_arg_idx += 2;
            for ext in &mut direct_externs {
                ext.arg_idx += 2;
            }
        }
        return Classification::RemoteEligible(ClassifiedRemote {
            input_rs_abs,
            input_rs_arg_idx,
            input_rs_is_relative,
            client_out_dir: dag_ctx.out_dir.clone(),
            derived_target_root,
            cargo_target_dir: cargo_target_dir_norm,
            target_triple,
            crate_name,
            opt_level,
            split_debuginfo,
            is_metadata_only: false,
            is_proc_macro_crate: dag_ctx.is_proc_macro_crate,
            crate_time_kind: CrateTimeKind::Lib,
            remote_link_kind: RemoteLinkKind::None,
            json_artifacts_requested: dag_ctx.json_artifacts_requested,
            direct_externs,
            dep_search_dirs,
            native_search_dirs,
            verbatim_static_files,
            cli_native_libs,
            external_native_search_dirs,
            external_framework_search_dirs,
            requires_external_native_linking: false,
            has_user_src_remap,
            has_any_user_remap_prefix,
            debuginfo_enabled,
            linker_plugin_lto,
            transparent_thinlto_eligible_args: false,
            extra_filename: stripped_extra_filename,
            normalized_args,
        });
    }

    let (remote_link_kind, remote_crate_time_kind) =
        if is_compiled_emit && !is_test_crate && crate_types.len() == 1 && crate_types[0] == "proc-macro" {
            (RemoteLinkKind::ProcMacro, CrateTimeKind::Lib)
        } else if is_compiled_emit && is_test_crate && crate_types.iter().all(|ct| ct == "bin") {
            (RemoteLinkKind::Test, CrateTimeKind::Test)
        } else if is_compiled_emit
            && !is_test_crate
            && (crate_types.is_empty() || (crate_types.len() == 1 && crate_types[0] == "bin"))
        {
            (RemoteLinkKind::Bin, CrateTimeKind::Bin)
        } else if is_compiled_emit
            && !is_test_crate
            && crate_types.iter().any(|ct| ct == "cdylib")
            && crate_types
                .iter()
                .all(|ct| matches!(ct.as_str(), "cdylib" | "rlib" | "lib"))
        {
            (RemoteLinkKind::Cdylib, CrateTimeKind::Lib)
        } else {
            (RemoteLinkKind::None, CrateTimeKind::Lib)
        };

    let proc_macro_disqualified =
        remote_link_kind == RemoteLinkKind::ProcMacro && (has_external_dylib_lib || has_framework_lib);
    let linker_plugin_lto_allowed = !linker_plugin_lto
        || (!is_darwin
            && !is_windows_msvc
            && !is_self_contained_wasm
            && !effective_target.contains("musl")
            && remote_link_kind != RemoteLinkKind::ProcMacro);
    let remote_link_eligible = remote_link_kind != RemoteLinkKind::None
        && !remote_link_disqualified
        && !proc_macro_disqualified
        && linker_plugin_lto_allowed
        && !rpath_enabled
        && !(prefer_dynamic_enabled && remote_link_kind != RemoteLinkKind::ProcMacro);
    let (in_target_verbatim_static_files, has_external_static_lib) = if remote_link_eligible {
        partition_static_libs_in_native_dirs(
            &remote_link_static_libs,
            &native_search_dirs,
            effective_target,
        )
    } else {
        (Vec::new(), false)
    };
    let requires_external_native_linking = has_external_native_search_dir
        || has_external_dylib_lib
        || has_external_static_lib
        || !external_framework_search_dirs.is_empty();

    let is_local_link_crate_type = !crate_types
        .iter()
        .any(|ct| ct == "proc-macro" || ct == "staticlib")
        && if is_test_crate {
            crate_types.iter().all(|ct| ct == "bin")
        } else {
            crate_types.is_empty()
                || (crate_types
                    .iter()
                    .all(|ct| matches!(ct.as_str(), "bin" | "dylib" | "cdylib" | "lib" | "rlib"))
                    && crate_types
                        .iter()
                        .any(|ct| matches!(ct.as_str(), "bin" | "dylib" | "cdylib")))
        };

    let shardable_disqualify_reason = if is_compiled_emit && is_local_link_crate_type {
        if is_build_script {
            Some("build script")
        } else if matches!(explicit_codegen_units, Some(0 | 1)) {
            Some("cgu sharding disabled for codegen-units <= 1")
        } else if linker_plugin_lto {
            Some("cgu sharding unsupported with linker-plugin-lto")
        } else if explicit_lto
            .as_deref()
            .is_some_and(|v| !is_cgu_off_value(v))
        {
            Some("cgu sharding unsupported with LTO")
        } else if has_explicit_codegen_backend {
            Some("cgu sharding unsupported with explicit -Z codegen-backend")
        } else {
            None
        }
    } else {
        Some("unsupported emit or crate-type")
    };

    let build_shardable_local_link = |shard_args: Vec<String>,
                                      mut shard_input_idx: usize,
                                      mut shard_externs: Vec<DirectExtern>,
                                      shard_dep_dirs: Vec<SearchDir>,
                                      shard_input_abs: PathBuf,
                                      shard_input_raw: String,
                                      shard_derived_root: Option<PathBuf>,
                                      shard_cargo_target: Option<PathBuf>,
                                      shard_target_triple: Option<String>,
                                      shard_crate_name: Option<String>,
                                      shard_opt_level: String,
                                      shard_split_debuginfo: Option<String>,
                                      shard_dag_ctx: DagLocalContext|
     -> ClassifiedLocalLink {
        let inject_lto_off =
            matches!(shard_opt_level.as_str(), "1" | "2" | "3" | "s" | "z") && explicit_lto.is_none();

        let mut remapped_last_emit_val_idx = last_emit_val_idx;
        let mut filtered_args = strip_indices_and_remap(
            &shard_args,
            &linker_only_indices,
            &mut shard_input_idx,
            &mut shard_externs,
            Some(&mut remapped_last_emit_val_idx),
        );

        if emit_kinds.is_empty() {
            filtered_args.splice(0..0, ["--emit=dep-info,link".to_string()]);
            shard_input_idx += 1;
            for ext in &mut shard_externs {
                ext.arg_idx += 1;
            }
        } else if !emit_kinds.iter().any(|k| k == "dep-info")
            && let Some(idx) = remapped_last_emit_val_idx
        {
            filtered_args[idx].push_str(",dep-info");
        }

        if !saw_out_dir {
            filtered_args.splice(
                0..0,
                ["--out-dir".to_string(), format!("{CANONICAL_PREFIX}/emit")],
            );
            shard_input_idx += 2;
            for ext in &mut shard_externs {
                ext.arg_idx += 2;
            }
        }

        let crate_time_kind = if is_test_crate {
            CrateTimeKind::Test
        } else {
            CrateTimeKind::Bin
        };
        let client_out_dir = shard_dag_ctx.out_dir.clone();
        let is_proc_macro_crate = shard_dag_ctx.is_proc_macro_crate;
        let json_artifacts_requested = shard_dag_ctx.json_artifacts_requested;

        ClassifiedLocalLink {
            remote_shard: ClassifiedRemote {
                input_rs_abs: shard_input_abs,
                input_rs_arg_idx: shard_input_idx,
                input_rs_is_relative,
                client_out_dir,
                derived_target_root: shard_derived_root,
                cargo_target_dir: shard_cargo_target,
                target_triple: shard_target_triple,
                crate_name: shard_crate_name,
                opt_level: shard_opt_level,
                split_debuginfo: shard_split_debuginfo,
                is_metadata_only: false,
                is_proc_macro_crate,
                crate_time_kind,
                remote_link_kind: RemoteLinkKind::None,
                json_artifacts_requested,
                direct_externs: shard_externs,
                dep_search_dirs: shard_dep_dirs,
                native_search_dirs: Vec::new(),
                verbatim_static_files: Vec::new(),
                cli_native_libs: Vec::new(),
                external_native_search_dirs: Vec::new(),
                external_framework_search_dirs: Vec::new(),
                requires_external_native_linking: false,
                has_user_src_remap,
                has_any_user_remap_prefix,
                debuginfo_enabled,
                linker_plugin_lto: false,
                transparent_thinlto_eligible_args: false,
                extra_filename: None,
                normalized_args: filtered_args,
            },
            dag_ctx: shard_dag_ctx,
            crate_time_kind,
            is_test_crate,
            input_rs_raw: shard_input_raw,
            inject_lto_off,
            explicit_codegen_units,
        }
    };

    if remote_link_eligible {
        let shardable_fallback = if shardable_disqualify_reason.is_none() {
            Some(build_shardable_local_link(
                normalized_args.clone(),
                input_rs_arg_idx,
                direct_externs.clone(),
                dep_search_dirs.clone(),
                input_rs_abs.clone(),
                input_rs_raw,
                derived_target_root.clone(),
                cargo_target_dir_norm.clone(),
                target_triple.clone(),
                crate_name.clone(),
                opt_level.clone(),
                split_debuginfo.clone(),
                dag_ctx.clone(),
            ))
        } else {
            None
        };

        for (idx, replacement) in remote_link_value_replacements {
            normalized_args[idx] = replacement;
        }
        normalized_args = strip_indices_and_remap(
            &normalized_args,
            &remote_link_strip_indices,
            &mut input_rs_arg_idx,
            &mut direct_externs,
            None,
        );

        if !saw_out_dir {
            normalized_args.splice(
                0..0,
                ["--out-dir".to_string(), format!("{CANONICAL_PREFIX}/emit")],
            );
            input_rs_arg_idx += 2;
            for ext in &mut direct_externs {
                ext.arg_idx += 2;
            }
        }

        let transparent_thinlto_eligible_args = !is_build_script
            && matches!(
                remote_link_kind,
                RemoteLinkKind::Bin | RemoteLinkKind::Test
            )
            && crate::action_key::args_have_effective_thin_lto_only(&normalized_args)
            && (effective_target.is_empty()
                || crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&effective_target));

        let remote = ClassifiedRemote {
            input_rs_abs,
            input_rs_arg_idx,
            input_rs_is_relative,
            client_out_dir: dag_ctx.out_dir.clone(),
            derived_target_root,
            cargo_target_dir: cargo_target_dir_norm,
            target_triple,
            crate_name,
            opt_level,
            split_debuginfo,
            is_metadata_only: false,
            is_proc_macro_crate: dag_ctx.is_proc_macro_crate,
            crate_time_kind: remote_crate_time_kind,
            remote_link_kind,
            json_artifacts_requested: dag_ctx.json_artifacts_requested,
            direct_externs,
            dep_search_dirs,
            native_search_dirs,
            verbatim_static_files: in_target_verbatim_static_files,
            cli_native_libs,
            external_native_search_dirs,
            external_framework_search_dirs,
            requires_external_native_linking,
            has_user_src_remap,
            has_any_user_remap_prefix,
            debuginfo_enabled,
            linker_plugin_lto,
            transparent_thinlto_eligible_args,
            extra_filename: None,
            normalized_args,
        };

        return Classification::RemoteLinkable {
            remote,
            shardable_fallback,
            dag_ctx,
        };
    }

    if let Some(reason) = shardable_disqualify_reason {
        local_only!(reason);
    }

    Classification::ShardableLocalLink(build_shardable_local_link(
        normalized_args,
        input_rs_arg_idx,
        direct_externs,
        dep_search_dirs,
        input_rs_abs,
        input_rs_raw,
        derived_target_root,
        cargo_target_dir_norm,
        target_triple,
        crate_name,
        opt_level,
        split_debuginfo,
        dag_ctx,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn classify_response_file_expansion_and_cycle_guard() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::write(cwd.join("src_main.rs"), "fn main() {}\n").unwrap();

        // Nested response files: outer.rsp -> inner.rsp with -C incremental=...
        fs::write(
            cwd.join("inner.rsp"),
            "--crate-type\nrlib\n-C\nincremental=target/inc\nsrc_main.rs\n",
        )
        .unwrap();
        fs::write(cwd.join("outer.rsp"), "--crate-name\nfoo\n@inner.rsp\n").unwrap();

        let args = s(&["@outer.rsp"]);
        match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { .. } => {}
            Classification::RemoteEligible(_)
            | Classification::RemoteLinkable { .. }
            | Classification::ShardableLocalLink(_) => {
                panic!("expected LocalOnly when -C incremental is inside @file")
            }
        }

        // Sequential reuse of the same @common.rsp is NOT a cycle.
        fs::write(cwd.join("common.rsp"), "--cfg\nfeature=\"a\"\n").unwrap();
        let expanded = expand_response_files(
            &s(&["@common.rsp", "@common.rsp", "--crate-type", "rlib", "src_main.rs"]),
            cwd,
        )
        .expect("sequential @common.rsp should succeed");
        assert_eq!(
            expanded,
            s(&[
                "--cfg",
                "feature=\"a\"",
                "--cfg",
                "feature=\"a\"",
                "--crate-type",
                "rlib",
                "src_main.rs"
            ])
        );

        // Cyclic @a.rsp -> @b.rsp -> @a.rsp must fail.
        fs::write(cwd.join("a.rsp"), "@b.rsp\n").unwrap();
        fs::write(cwd.join("b.rsp"), "@a.rsp\n").unwrap();
        assert_eq!(
            expand_response_files(&s(&["@a.rsp"]), cwd),
            Err("response file cycle/depth")
        );
    }

    #[test]
    fn classify_metadata_only_bin_and_compiled_rlib_precedence() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        // cargo check on --crate-type bin with --emit=dep-info,metadata -> RemoteEligible { is_metadata_only: true }
        let check_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "--emit=dep-info,metadata",
            "src/main.rs",
        ]);
        match classify_rustc_args(&check_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => {
                assert!(c.is_metadata_only);
                assert_eq!(c.crate_name.as_deref(), Some("app"));
                // --out-dir injected at index 0, shifting input_rs_arg_idx by 2.
                assert_eq!(c.normalized_args[0], "--out-dir");
                assert_eq!(c.normalized_args[1], "/__shardc__/emit");
                assert_eq!(c.normalized_args[c.input_rs_arg_idx], "src/main.rs");
            }
            Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                panic!("expected RemoteEligible metadata-only, got ShardableLocalLink/RemoteLinkable")
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible metadata-only, got LocalOnly: {reason}")
            }
        }

        // Same check with -C incremental=... -> LocalOnly
        let inc_check_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "--emit=dep-info,metadata",
            "-Cincremental=/tmp/inc",
            "src/main.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&inc_check_args, cwd, Some(cwd), None, None, &[]),
            Classification::LocalOnly { .. }
        ));

        // --crate-type rlib,cdylib with link -> RemoteLinkable (Cdylib, CrateTimeKind::Lib)
        let cdylib_args = s(&[
            "--crate-name",
            "mixed",
            "--crate-type",
            "rlib,cdylib",
            "--emit=dep-info,link",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&cdylib_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: Some(_),
                ..
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Cdylib);
                assert_eq!(remote.crate_time_kind, CrateTimeKind::Lib);
            }
            other => panic!("expected RemoteLinkable for rlib,cdylib, got {other:?}"),
        }

        // --crate-type lib,rlib with link -> RemoteEligible { is_metadata_only: false }
        let lib_args = s(&[
            "--crate-name",
            "mylib",
            "--crate-type",
            "lib,rlib",
            "--emit=dep-info,metadata,link",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&lib_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => assert!(!c.is_metadata_only),
            Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                panic!("expected RemoteEligible compiled lib, got ShardableLocalLink/RemoteLinkable")
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible compiled lib, got LocalOnly: {reason}")
            }
        }
    }

    #[test]
    fn classify_search_dirs_and_static_bundling() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let target_dir = cwd.join("target/debug");
        let deps_dir = target_dir.join("deps");
        let native_dir = target_dir.join("build/sys-123/out");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(native_dir.join("custom.obj"), b"obj").unwrap();

        let out_dir_flag = deps_dir.to_string_lossy().into_owned();
        let native_flag = format!("native={}", native_dir.display());

        // Missing bundling -l static=z -> LocalOnly
        let missing_static = s(&[
            "--crate-type",
            "rlib",
            "--out-dir",
            &out_dir_flag,
            "-L",
            &native_flag,
            "-L",
            "native=/usr/lib",
            "-l",
            "static=z",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(
                &missing_static,
                cwd,
                Some(cwd),
                Some(&native_dir),
                Some(&target_dir),
                &[]
            ),
            Classification::LocalOnly { .. }
        ));

        // Unsafe non-verbatim bundling static library names (`/` or `..`) -> LocalOnly
        for unsafe_lib in ["static=foo/bar", "static=foo..bar"] {
            let unsafe_args = s(&[
                "--crate-type",
                "rlib",
                "--out-dir",
                &out_dir_flag,
                "-L",
                &native_flag,
                "-l",
                unsafe_lib,
                "src/lib.rs",
            ]);
            assert!(
                matches!(
                    classify_rustc_args(
                        &unsafe_args,
                        cwd,
                        Some(cwd),
                        Some(&native_dir),
                        Some(&target_dir),
                        &[],
                    ),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for -l {unsafe_lib}"
            );
        }

        // -l static:-bundle=z + -l static:+verbatim=orig_alias:custom.obj + -l static=logical:renamed + unqualified in-target -L + external -L native=/usr/lib
        fs::write(native_dir.join("librenamed.a"), b"archive").unwrap();
        let deps_str = deps_dir.to_string_lossy().into_owned();
        let ok_args = s(&[
            "--crate-type",
            "rlib",
            "--out-dir",
            &out_dir_flag,
            "-L",
            "native=/usr/lib",
            "-L",
            &native_flag,
            "-L",
            &deps_str,
            "-l",
            "static:-bundle=z",
            "-l",
            "static:+verbatim=orig_alias:custom.obj",
            "-l",
            "static=logical:renamed",
            "src/lib.rs",
        ]);
        match classify_rustc_args(
            &ok_args,
            cwd,
            Some(cwd),
            Some(&native_dir),
            Some(&target_dir),
            &[],
        ) {
            Classification::RemoteEligible(c) => {
                // External -L native=/usr/lib must be stripped.
                assert!(!c.normalized_args.iter().any(|a| a.contains("/usr/lib")));
                // In-target native dir + unqualified -L deps dir both mapped to native_search_dirs.
                assert_eq!(c.native_search_dirs.len(), 2);
                assert_eq!(c.dep_search_dirs.len(), 1);
                // Unqualified -L <deps_dir> split into both dependency= and native=
                assert!(c
                    .normalized_args
                    .iter()
                    .any(|a| a == "dependency=/__shardc__/deps/0"));
                assert!(c
                    .normalized_args
                    .iter()
                    .any(|a| a == "native=/__shardc__/native/1"));
                assert_eq!(c.verbatim_static_files, vec!["custom.obj".to_string()]);
            }
            Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                panic!("expected RemoteEligible, got ShardableLocalLink/RemoteLinkable")
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible, got LocalOnly: {reason}")
            }
        }
    }

    #[test]
    fn classify_remap_path_prefix_multi_root_and_drop() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let out_dir = cwd.join("target/debug/build/foo/out");

        let remap_manifest = format!("{}=/workspace", cwd.display());
        let args = s(&[
            "--crate-type",
            "rlib",
            "--remap-path-prefix",
            &remap_manifest,
            "--remap-path-prefix=/unrelated/host/path=/other",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&args, cwd, Some(cwd), Some(&out_dir), None, &[]) {
            Classification::RemoteEligible(c) => {
                assert!(c.has_user_src_remap);
                assert!(c.has_any_user_remap_prefix);
                assert!(c
                    .normalized_args
                    .contains(&"/__shardc__/src=/workspace".to_string()));
                assert!(
                    c.normalized_args
                        .contains(&"/__shardc__/out=/workspace/target/debug/build/foo/out".to_string())
                );
                assert!(!c
                    .normalized_args
                    .iter()
                    .any(|a| a.contains("/unrelated/host/path")));
            }
            Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                panic!("expected RemoteEligible, got ShardableLocalLink/RemoteLinkable")
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible, got LocalOnly: {reason}")
            }
        }

        // Unrelated --remap-path-prefix (source outside manifest_dir) leaves has_user_src_remap == false,
        // while still setting has_any_user_remap_prefix == true.
        let unrelated_remap = s(&[
            "--crate-type",
            "rlib",
            "--remap-path-prefix=/unrelated/host/path=/other",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&unrelated_remap, cwd, Some(cwd), Some(&out_dir), None, &[]) {
            Classification::RemoteEligible(c) => {
                assert!(!c.has_user_src_remap);
                assert!(c.has_any_user_remap_prefix);
            }
            other => panic!("expected RemoteEligible, got {other:?}"),
        }

        // --remap-path-scope=debuginfo -> LocalOnly
        let bad_scope = s(&[
            "--crate-type",
            "rlib",
            "--remap-path-scope=debuginfo",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&bad_scope, cwd, Some(cwd), Some(&out_dir), None, &[]),
            Classification::LocalOnly { .. }
        ));
    }

    #[test]
    fn classify_extern_modifiers_and_sysroot_bare() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        let ok_args = s(&[
            "--crate-type",
            "rlib",
            "--extern",
            "noprelude:core=/p/libcore.rlib",
            "--extern=proc_macro",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&ok_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => {
                assert_eq!(c.direct_externs.len(), 1);
                let ext = &c.direct_externs[0];
                assert!(!ext.attached_eq);
                assert_eq!(ext.prefix_with_eq, "noprelude:core=");
                assert_eq!(ext.crate_name, "core");
                assert_eq!(ext.path, lexical_normalize(&cwd.join("/p/libcore.rlib")));
                // --out-dir was prepended, so ext.arg_idx points to the value token in normalized_args.
                assert_eq!(c.normalized_args[ext.arg_idx], "noprelude:core=/p/libcore.rlib");
            }
            Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                panic!("expected RemoteEligible, got ShardableLocalLink/RemoteLinkable")
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible, got LocalOnly: {reason}")
            }
        }

        // Bare non-sysroot --extern serde -> LocalOnly
        let bad_args = s(&[
            "--crate-type",
            "rlib",
            "--extern",
            "serde",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&bad_args, cwd, Some(cwd), None, None, &[]),
            Classification::LocalOnly { .. }
        ));
    }

    #[test]
    fn classify_dag_local_context_for_proc_macro_and_incremental() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        let args = s(&[
            "--crate-name",
            "my_macro",
            "--crate-type",
            "lib,proc-macro",
            "--json=diagnostic-rendered-ansi,artifacts",
            "--diagnostic-width",
            "120",
            "-C",
            "incremental=target/inc",
            "--out-dir",
            "target/debug/deps",
            "--extern",
            "priv:quote=/deps/libquote.rlib",
            "src/lib.rs",
        ]);

        match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert!(dag_ctx.is_proc_macro_crate);
                assert!(dag_ctx.json_artifacts_requested);
                assert!(!dag_ctx.has_untracked_externs);
                assert_eq!(
                    dag_ctx.direct_extern_paths,
                    vec![lexical_normalize(&cwd.join("/deps/libquote.rlib"))]
                );
                assert_eq!(dag_ctx.out_dir, cwd.join("target/debug/deps"));
            }
            Classification::RemoteEligible(_)
            | Classification::RemoteLinkable { .. }
            | Classification::ShardableLocalLink(_) => {
                panic!("expected LocalOnly for proc-macro + incremental")
            }
        }
    }

    #[test]
    fn classify_dag_local_context_marks_untracked_externs() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        // Bare non-sysroot `--extern foo` alongside `-C incremental=...`
        let bare_extern_args = s(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "-C",
            "incremental=target/inc",
            "--extern",
            "foo",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&bare_extern_args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert!(dag_ctx.has_untracked_externs);
                assert!(!dag_ctx.is_proc_macro_crate);
            }
            Classification::RemoteEligible(_)
            | Classification::RemoteLinkable { .. }
            | Classification::ShardableLocalLink(_) => {
                panic!("expected LocalOnly")
            }
        }

        // Unreadable `@missing.rsp` also marks `has_untracked_externs = true`.
        let missing_rsp_args = s(&["@missing.rsp", "--crate-type", "rlib", "src/lib.rs"]);
        match classify_rustc_args(&missing_rsp_args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert!(dag_ctx.has_untracked_externs);
            }
            Classification::RemoteEligible(_)
            | Classification::RemoteLinkable { .. }
            | Classification::ShardableLocalLink(_) => {
                panic!("expected LocalOnly")
            }
        }
    }

    #[test]
    fn classify_extracts_opt_level_variants() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::write(cwd.join("lib.rs"), "pub fn f() {}\n").unwrap();

        let cases: &[(&[&str], &str)] = &[
            (&["--crate-name", "c", "--crate-type", "rlib", "lib.rs"], "0"),
            (&["--crate-name", "c", "--crate-type", "rlib", "-O", "lib.rs"], "2"),
            (
                &["--crate-name", "c", "--crate-type", "rlib", "-C", "opt-level=3", "lib.rs"],
                "3",
            ),
            (
                &["--crate-name", "c", "--crate-type", "rlib", "-Copt-level=s", "lib.rs"],
                "s",
            ),
            (
                &["--crate-name", "c", "--crate-type", "rlib", "--codegen=opt_level=z", "lib.rs"],
                "z",
            ),
            (
                &["--crate-name", "c", "--crate-type", "rlib", "-O", "--codegen", "opt-level=1", "lib.rs"],
                "1",
            ),
        ];

        for (raw_args, expected_opt) in cases {
            let args = s(raw_args);
            match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert_eq!(c.opt_level, *expected_opt, "args={raw_args:?}");
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!("expected RemoteEligible for {raw_args:?}, got ShardableLocalLink/RemoteLinkable");
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {raw_args:?}, got LocalOnly: {reason}");
                }
            }
        }

        assert_eq!(
            crate_time_key(
                "serde",
                CrateTimeKind::Lib,
                "3",
                "x86_64-unknown-linux-gnu",
                false
            ),
            "serde|lib|3|x86_64-unknown-linux-gnu|build"
        );
        assert_eq!(
            crate_time_key(
                "serde",
                CrateTimeKind::Lib,
                "0",
                "x86_64-unknown-linux-gnu",
                true
            ),
            "serde|lib|0|x86_64-unknown-linux-gnu|check"
        );
    }

    #[test]
    fn classify_crate_time_key_separates_lib_bin_and_test() {
        let lib_key = crate_time_key("app", CrateTimeKind::Lib, "3", "x86_64-unknown-linux-gnu", false);
        let bin_key = crate_time_key("app", CrateTimeKind::Bin, "3", "x86_64-unknown-linux-gnu", false);
        let test_key = crate_time_key("app", CrateTimeKind::Test, "3", "x86_64-unknown-linux-gnu", false);
        assert_eq!(lib_key, "app|lib|3|x86_64-unknown-linux-gnu|build");
        assert_eq!(bin_key, "app|bin|3|x86_64-unknown-linux-gnu|build");
        assert_eq!(test_key, "app|test|3|x86_64-unknown-linux-gnu|build");
        assert_ne!(lib_key, bin_key);
        assert_ne!(lib_key, test_key);
        assert_ne!(bin_key, test_key);
    }

    #[test]
    fn classify_strips_target_and_framework_and_records_split_debuginfo() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::write(cwd.join("lib.rs"), "pub fn f() {}\n").unwrap();

        // --target <triple> and --target=<triple> set target_triple and are stripped from normalized_args.
        for target_args in [
            s(&["--crate-type", "rlib", "--target", "aarch64-apple-darwin", "lib.rs"]),
            s(&["--crate-type", "rlib", "--target=aarch64-apple-darwin", "lib.rs"]),
        ] {
            match classify_rustc_args(&target_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert_eq!(c.target_triple.as_deref(), Some("aarch64-apple-darwin"));
                    assert!(!c.normalized_args.iter().any(|a| a.contains("--target")));
                    assert!(!c.normalized_args.iter().any(|a| a == "aarch64-apple-darwin"));
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!("expected RemoteEligible for {target_args:?}, got ShardableLocalLink/RemoteLinkable");
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {target_args:?}, got LocalOnly: {reason}");
                }
            }
        }

        // Custom target spec JSON remains LocalOnly.
        assert!(matches!(
            classify_rustc_args(
                &s(&["--crate-type", "rlib", "--target", "custom.json", "lib.rs"]),
                cwd,
                Some(cwd),
                None,
                None,
                &[],
            ),
            Classification::LocalOnly { .. }
        ));

        // -L framework=<dir> forms are stripped while returning RemoteEligible; empty -L framework= is LocalOnly.
        for fw_args in [
            s(&[
                "--crate-type",
                "rlib",
                "-L",
                "framework=/System/Library/Frameworks",
                "lib.rs",
            ]),
            s(&[
                "--crate-type",
                "rlib",
                "-Lframework=/Library/Frameworks",
                "lib.rs",
            ]),
        ] {
            match classify_rustc_args(&fw_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert!(!c.normalized_args.iter().any(|a| a.contains("framework=")));
                    assert!(!c.normalized_args.iter().any(|a| a == "-L"));
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!("expected RemoteEligible for {fw_args:?}, got ShardableLocalLink/RemoteLinkable");
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {fw_args:?}, got LocalOnly: {reason}");
                }
            }
        }
        assert!(matches!(
            classify_rustc_args(
                &s(&["--crate-type", "rlib", "-L", "framework=", "lib.rs"]),
                cwd,
                Some(cwd),
                None,
                None,
                &[],
            ),
            Classification::LocalOnly { .. }
        ));

        // -C split-debuginfo=unpacked / packed return RemoteEligible with split_debuginfo populated; invalid is LocalOnly.
        for (dbg_args, expected_mode) in [
            (
                s(&["--crate-type", "rlib", "-C", "split-debuginfo=unpacked", "lib.rs"]),
                "unpacked",
            ),
            (
                s(&["--crate-type", "rlib", "-C", "split-debuginfo=packed", "lib.rs"]),
                "packed",
            ),
            (
                s(&["--crate-type", "rlib", "--codegen=split_debuginfo=packed", "lib.rs"]),
                "packed",
            ),
            (
                s(&["--crate-type", "rlib", "-Csplit-debuginfo=unpacked", "lib.rs"]),
                "unpacked",
            ),
        ] {
            match classify_rustc_args(&dbg_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert_eq!(c.split_debuginfo.as_deref(), Some(expected_mode));
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!("expected RemoteEligible for {dbg_args:?}, got ShardableLocalLink/RemoteLinkable");
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {dbg_args:?}, got LocalOnly: {reason}");
                }
            }
        }
        assert!(matches!(
            classify_rustc_args(
                &s(&["--crate-type", "rlib", "-C", "split-debuginfo=bogus", "lib.rs"]),
                cwd,
                Some(cwd),
                None,
                None,
                &[],
            ),
            Classification::LocalOnly { .. }
        ));
    }

    #[test]
    fn classify_allows_cargo_z_embed_metadata_and_rejects_other_z_flags() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        fs::write(cwd.join("lib.rs"), "pub fn f() {}\n").unwrap();

        for ok_args in [
            s(&["--crate-type", "lib", "-Z", "embed-metadata=no", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Zembed-metadata=no", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "embed_metadata=yes", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "embed-metadata", "lib.rs"]),
        ] {
            match classify_rustc_args(&ok_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert!(
                        c.normalized_args
                            .iter()
                            .any(|a| a.contains("embed-metadata") || a.contains("embed_metadata")),
                        "expected -Z embed-metadata preserved in {:?}",
                        c.normalized_args
                    );
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!("expected RemoteEligible for {ok_args:?}, got ShardableLocalLink/RemoteLinkable");
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {ok_args:?}, got LocalOnly: {reason}");
                }
            }
        }

        for bad_args in [
            s(&["--crate-type", "rlib", "-Z", "help", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=gcc", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=/tmp/evil.so", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "embed-metadata=bogus", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z"]),
        ] {
            assert!(
                matches!(
                    classify_rustc_args(&bad_args, cwd, Some(cwd), None, None, &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for {bad_args:?}"
            );
        }
    }

    #[test]
    fn classify_allows_official_cranelift_and_llvm_z_codegen_backend_and_rejects_others() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        fs::write(cwd.join("lib.rs"), "pub fn f() {}\n").unwrap();

        for ok_args in [
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=cranelift", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Zcodegen-backend=cranelift", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen_backend=cranelift", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=llvm", "lib.rs"]),
            s(&[
                "--crate-type",
                "rlib",
                "-Z",
                "embed-metadata=no",
                "-Z",
                "codegen-backend=cranelift",
                "lib.rs",
            ]),
        ] {
            match classify_rustc_args(&ok_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(c) => {
                    assert!(
                        c.normalized_args
                            .iter()
                            .any(|a| a.contains("codegen-backend=") || a.contains("codegen_backend=")),
                        "expected codegen-backend preserved in {:?}",
                        c.normalized_args
                    );
                }
                Classification::RemoteLinkable { .. } | Classification::ShardableLocalLink(_) => {
                    panic!(
                        "expected RemoteEligible for {ok_args:?}, got RemoteLinkable/ShardableLocalLink"
                    );
                }
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {ok_args:?}, got LocalOnly: {reason}");
                }
            }
        }

        for bad_args in [
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=gcc", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=/tmp/evil.so", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=CRANELIFT", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=", "lib.rs"]),
        ] {
            assert!(
                matches!(
                    classify_rustc_args(&bad_args, cwd, Some(cwd), None, None, &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for {bad_args:?}"
            );
        }
    }

    #[test]
    fn classify_disables_shardable_local_link_with_explicit_codegen_backend() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        fs::write(cwd.join("main.rs"), "fn main() {}\n").unwrap();
        fs::write(cwd.join("lib.rs"), "pub fn f() {}\n").unwrap();

        // 1. Remote-link-eligible --crate-type bin and cdylib: Some(shardable_fallback) -> None.
        for (ct, src) in [("bin", "main.rs"), ("cdylib", "lib.rs")] {
            match classify_rustc_args(
                &s(&["--crate-type", ct, src]),
                cwd,
                Some(cwd),
                None,
                None,
                &[],
            ) {
                Classification::RemoteLinkable {
                    shardable_fallback: Some(_),
                    ..
                } => {}
                other => {
                    panic!("expected RemoteLinkable with Some(shardable_fallback) for {ct}, got {other:?}")
                }
            }
            for backend in ["cranelift", "llvm"] {
                let flag = format!("codegen-backend={backend}");
                match classify_rustc_args(
                    &s(&["--crate-type", ct, "-Z", &flag, src]),
                    cwd,
                    Some(cwd),
                    None,
                    None,
                    &[],
                ) {
                    Classification::RemoteLinkable {
                        shardable_fallback: None,
                        ..
                    } => {}
                    other => panic!(
                        "expected RemoteLinkable with shardable_fallback: None for {ct}/{backend}, got {other:?}"
                    ),
                }
            }
        }

        // 2. --crate-type dylib: ShardableLocalLink -> LocalOnly with exact reason.
        match classify_rustc_args(
            &s(&["--crate-type", "dylib", "lib.rs"]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::ShardableLocalLink(_) => {}
            other => panic!("expected ShardableLocalLink without flag, got {other:?}"),
        }
        for backend in ["cranelift", "llvm"] {
            let flag = format!("codegen-backend={backend}");
            match classify_rustc_args(
                &s(&["--crate-type", "dylib", "-Z", &flag, "lib.rs"]),
                cwd,
                Some(cwd),
                None,
                None,
                &[],
            ) {
                Classification::LocalOnly { reason, .. } => {
                    assert_eq!(
                        reason,
                        "cgu sharding unsupported with explicit -Z codegen-backend"
                    );
                }
                other => panic!("expected LocalOnly for dylib with {backend}, got {other:?}"),
            }
        }
    }

    #[test]
    fn classify_shardable_local_link_strips_linker_flags_preserves_link_dead_code_and_injects_dep_info() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let target_dir = cwd.join("target/release");
        let deps_dir = target_dir.join("deps");
        let native_dir = target_dir.join("build/sys/out");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&native_dir).unwrap();

        let deps_str = deps_dir.to_string_lossy().into_owned();
        let native_str = format!("native={}", native_dir.display());

        // 1. bin, cdylib, omitted --crate-type, and --test classify as RemoteLinkable with Some(shardable_fallback),
        //    while dylib classifies as ShardableLocalLink, with accurate CrateTimeKind and index remapping.
        for (raw_args, expected_remote_kind, expected_ll_kind, expected_test, expected_remote_link) in [
            (
                s(&["--crate-name", "app", "--crate-type", "bin", "src/main.rs"]),
                CrateTimeKind::Bin,
                CrateTimeKind::Bin,
                false,
                Some(RemoteLinkKind::Bin),
            ),
            (
                s(&["--crate-name", "dynlib", "--crate-type", "dylib", "src/lib.rs"]),
                CrateTimeKind::Bin,
                CrateTimeKind::Bin,
                false,
                None,
            ),
            (
                s(&["--crate-name", "clib", "--crate-type", "cdylib", "src/lib.rs"]),
                CrateTimeKind::Lib,
                CrateTimeKind::Bin,
                false,
                Some(RemoteLinkKind::Cdylib),
            ),
            (
                s(&["--crate-name", "omitted", "src/main.rs"]),
                CrateTimeKind::Bin,
                CrateTimeKind::Bin,
                false,
                Some(RemoteLinkKind::Bin),
            ),
            (
                s(&["--crate-name", "app_test", "--test", "tests/it.rs"]),
                CrateTimeKind::Test,
                CrateTimeKind::Test,
                true,
                Some(RemoteLinkKind::Test),
            ),
        ] {
            match (
                expected_remote_link,
                classify_rustc_args(&raw_args, cwd, Some(cwd), None, Some(&target_dir), &[]),
            ) {
                (
                    Some(expected_rlk),
                    Classification::RemoteLinkable {
                        remote,
                        shardable_fallback: Some(ll),
                        ..
                    },
                ) => {
                    assert_eq!(remote.remote_link_kind, expected_rlk);
                    assert_eq!(remote.crate_time_kind, expected_remote_kind);
                    assert_eq!(remote.normalized_args[0], "--out-dir");
                    assert_eq!(remote.normalized_args[1], "/__shardc__/emit");
                    assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], ll.input_rs_raw);
                    assert_eq!(ll.crate_time_kind, expected_ll_kind);
                    assert_eq!(ll.is_test_crate, expected_test);
                    assert!(ll.remote_shard.input_rs_is_relative);
                    assert!(!ll.inject_lto_off);
                    assert!(ll.remote_shard.normalized_args.contains(&"--emit=dep-info,link".to_string()));
                    assert_eq!(
                        ll.remote_shard.normalized_args[ll.remote_shard.input_rs_arg_idx],
                        ll.input_rs_raw
                    );
                }
                (None, Classification::ShardableLocalLink(ll)) => {
                    assert_eq!(ll.crate_time_kind, expected_ll_kind);
                    assert_eq!(ll.is_test_crate, expected_test);
                    assert!(ll.remote_shard.input_rs_is_relative);
                    assert!(!ll.inject_lto_off);
                    assert!(ll.remote_shard.normalized_args.contains(&"--emit=dep-info,link".to_string()));
                    assert_eq!(
                        ll.remote_shard.normalized_args[ll.remote_shard.input_rs_arg_idx],
                        ll.input_rs_raw
                    );
                }
                (_, other) => panic!("unexpected classification for {raw_args:?}: {other:?}"),
            }
        }

        // 2. Linker-only flags (-l, -L native=, -L framework=, -L <deps_dir> native= pair,
        //    -C linker=, -C link-arg=, -C link-args= in all forms) are stripped while
        //    -C link-dead-code and duplicate --extern foo=...rlib / ...rmeta are preserved,
        //    --emit=link becomes --emit=link,dep-info, and --out-dir + -- double-dash indices stay exact.
        let rlib_path = deps_dir.join("libfoo.rlib");
        let rmeta_path = deps_dir.join("libfoo.rmeta");
        let args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-C",
            "opt-level=3",
            "-C",
            "linker=clang",
            "--codegen",
            "link_arg=-Wl,-z,relro",
            "--codegen=link-args=-lm -lpthread",
            "-Clink-arg=-fuse-ld=lld",
            "-C",
            "link-dead-code",
            "-L",
            &deps_str,
            "-L",
            &native_str,
            "-L",
            "native=/usr/lib",
            "-Lframework=/Library/Frameworks",
            "-l",
            "static=missing_locally",
            "-lssl",
            "--emit=link",
            "--extern",
            &format!("foo={}", rlib_path.display()),
            "--extern",
            &format!("foo={}", rmeta_path.display()),
            "--",
            "src/main.rs",
        ]);
        match classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::ShardableLocalLink(ll) => {
                assert!(ll.inject_lto_off);
                assert!(ll.remote_shard.native_search_dirs.is_empty());
                assert!(ll.remote_shard.verbatim_static_files.is_empty());
                let norm = &ll.remote_shard.normalized_args;
                assert!(!norm.iter().any(|a| a.contains("clang")));
                assert!(!norm.iter().any(|a| a.contains("relro")));
                assert!(!norm.iter().any(|a| a.contains("-lpthread")));
                assert!(!norm.iter().any(|a| a.contains("fuse-ld")));
                assert!(!norm.iter().any(|a| a.starts_with("native=")));
                assert!(!norm.iter().any(|a| a.contains("framework=")));
                assert!(!norm.iter().any(|a| a == "-l" || a.starts_with("-l")));
                assert!(norm.iter().any(|a| a == "link-dead-code"));
                assert!(norm.iter().any(|a| a == "dependency=/__shardc__/deps/0"));
                assert!(norm.iter().any(|a| a == "--emit=link,dep-info"));
                assert_eq!(norm[ll.remote_shard.input_rs_arg_idx], "src/main.rs");
                assert_eq!(ll.remote_shard.direct_externs.len(), 2);
                assert_eq!(
                    norm[ll.remote_shard.direct_externs[0].arg_idx],
                    format!("foo={}", rlib_path.display())
                );
                assert_eq!(
                    norm[ll.remote_shard.direct_externs[1].arg_idx],
                    format!("foo={}", rmeta_path.display())
                );
            }
            other => panic!("expected ShardableLocalLink, got {other:?}"),
        }

        // 3. proc-macro, bin codegen-units=1, and bin lto=thin classify as RemoteLinkable with
        //    shardable_fallback = None, while staticlib, linker-plugin-lto, incremental,
        //    save-temps, --emit=asm, and --test metadata-only remain LocalOnly.
        for (remote_args, expected_rlk, expected_ctk) in [
            (
                s(&["--crate-type", "proc-macro", "src/lib.rs"]),
                RemoteLinkKind::ProcMacro,
                CrateTimeKind::Lib,
            ),
            (
                s(&["--crate-type", "bin", "-C", "codegen-units=1", "src/main.rs"]),
                RemoteLinkKind::Bin,
                CrateTimeKind::Bin,
            ),
            (
                s(&["--crate-type", "bin", "-C", "lto=thin", "src/main.rs"]),
                RemoteLinkKind::Bin,
                CrateTimeKind::Bin,
            ),
            (
                s(&["--crate-type", "bin", "-C", "linker-plugin-lto", "src/main.rs"]),
                RemoteLinkKind::Bin,
                CrateTimeKind::Bin,
            ),
        ] {
            match classify_rustc_args(&remote_args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteLinkable {
                    remote,
                    shardable_fallback: None,
                    ..
                } => {
                    assert_eq!(remote.remote_link_kind, expected_rlk);
                    assert_eq!(remote.crate_time_kind, expected_ctk);
                }
                other => panic!(
                    "expected RemoteLinkable with shardable_fallback: None for {remote_args:?}, got {other:?}"
                ),
            }
        }

        for local_args in [
            s(&["--crate-type", "staticlib", "src/lib.rs"]),
            s(&[
                "--crate-type",
                "proc-macro",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "x86_64-pc-windows-msvc",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "wasm32-unknown-unknown",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "x86_64-unknown-linux-musl",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&["--crate-type", "bin", "-C", "incremental=/tmp/inc", "src/main.rs"]),
            s(&["--crate-type", "bin", "-C", "save-temps", "src/main.rs"]),
            s(&["--crate-type", "bin", "--emit=asm", "src/main.rs"]),
            s(&["--test", "--emit=dep-info,metadata", "tests/it.rs"]),
        ] {
            assert!(
                matches!(
                    classify_rustc_args(&local_args, cwd, Some(cwd), None, None, &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for {local_args:?}"
            );
        }
    }

    #[test]
    fn classify_remote_linkable_proc_macro_bin_test_and_disqualifiers() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let target_dir = cwd.join("target/release");
        let deps_dir = target_dir.join("deps");
        let native_dir = target_dir.join("build/sys/out");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(native_dir.join("libfoo.a"), b"archive").unwrap();

        let native_str = format!("native={}", native_dir.display());
        let dep_rlib = deps_dir.join("libdep.rlib");

        // 1. proc-macro -> RemoteLinkable { ProcMacro, shardable_fallback: None }, shifting indices when --out-dir omitted
        let pm_args = s(&[
            "--crate-name",
            "my_macro",
            "--crate-type",
            "proc-macro",
            "--extern",
            &format!("dep={}", dep_rlib.display()),
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pm_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: None,
                dag_ctx,
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::ProcMacro);
                assert_eq!(remote.crate_time_kind, CrateTimeKind::Lib);
                assert!(remote.is_proc_macro_crate);
                assert!(dag_ctx.is_proc_macro_crate);
                assert_eq!(remote.normalized_args[0], "--out-dir");
                assert_eq!(remote.normalized_args[1], "/__shardc__/emit");
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/lib.rs");
                assert_eq!(
                    remote.normalized_args[remote.direct_externs[0].arg_idx],
                    format!("dep={}", dep_rlib.display())
                );
            }
            other => panic!("expected RemoteLinkable ProcMacro, got {other:?}"),
        }

        // 2. bin with -C lto=thin -> RemoteLinkable { Bin, shardable_fallback: None }
        let lto_bin_args = s(&[
            "--crate-name",
            "app_lto",
            "--crate-type",
            "bin",
            "-C",
            "lto=thin",
            "src/main.rs",
        ]);
        match classify_rustc_args(&lto_bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: None,
                ..
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Bin);
                assert_eq!(remote.crate_time_kind, CrateTimeKind::Bin);
            }
            other => panic!("expected RemoteLinkable Bin for -C lto=thin, got {other:?}"),
        }

        // 3. bin with -l static:-bundle=foo (in-target native dir) + -l m + safe -C link-arg=-Wl,-z,relro -> RemoteLinkable
        //    preserving -L native= and -l flags in remote.normalized_args while stripping them in shardable_fallback.
        let ok_static_bin_args = s(&[
            "--crate-name",
            "app_static",
            "--crate-type",
            "bin",
            "-L",
            &native_str,
            "-l",
            "static:-bundle=foo",
            "-l",
            "alias:m",
            "-l",
            "dylib=pthread",
            "-C",
            "link-arg=-Wl,-z,relro",
            "-C",
            "link_args=-Wl,--as-needed -Wl,-z,now",
            "--extern",
            &format!("dep={}", dep_rlib.display()),
            "src/main.rs",
        ]);
        match classify_rustc_args(
            &ok_static_bin_args,
            cwd,
            Some(cwd),
            None,
            Some(&target_dir),
            &[],
        ) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: Some(ll),
                ..
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Bin);
                assert_eq!(remote.crate_time_kind, CrateTimeKind::Bin);
                assert_eq!(remote.native_search_dirs.len(), 1);
                assert!(remote.normalized_args.iter().any(|a| a == "native=/__shardc__/native/0"));
                assert!(remote.normalized_args.iter().any(|a| a == "static:-bundle=foo"));
                assert!(remote.normalized_args.iter().any(|a| a == "alias:m"));
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/main.rs");
                assert_eq!(
                    remote.normalized_args[remote.direct_externs[0].arg_idx],
                    format!("dep={}", dep_rlib.display())
                );
                assert!(!ll.remote_shard.normalized_args.iter().any(|a| a.starts_with("native=")));
                assert!(!ll.remote_shard.normalized_args.iter().any(|a| a == "-l"));
            }
            other => panic!("expected RemoteLinkable with Some(shardable_fallback), got {other:?}"),
        }

        // 4. External dynamic -l flags disqualify proc-macro (LocalOnly) while permitting bin
        //    (RemoteLinkable with requires_external_native_linking == true).
        for ext_dylib in [&["-l", "ssl"], &["-l", "alias:ssl"], &["-l", "dylib=ssl"]] {
            let mut bin_args = s(&["--crate-name", "app", "--crate-type", "bin"]);
            bin_args.extend(s(ext_dylib));
            bin_args.push("src/main.rs".to_string());
            match classify_rustc_args(&bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert!(
                        remote.requires_external_native_linking,
                        "expected requires_external_native_linking for bin with {ext_dylib:?}"
                    );
                }
                other => panic!(
                    "expected RemoteLinkable for bin with {ext_dylib:?}, got {other:?}"
                ),
            }

            let mut pm_args = s(&["--crate-name", "pm", "--crate-type", "proc-macro"]);
            pm_args.extend(s(ext_dylib));
            pm_args.push("src/lib.rs".to_string());
            assert!(
                matches!(
                    classify_rustc_args(&pm_args, cwd, Some(cwd), None, Some(&target_dir), &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly (not RemoteLinkable) for proc-macro with {ext_dylib:?}"
            );
        }

        // 5. External -L native= and missing/external static:-bundle become RemoteLinkable with
        //    requires_external_native_linking == true for both bin and proc-macro.
        let ext_static_or_dir_flags: &[&[&str]] = &[
            &["-L", "native=/usr/lib"],
            &["-L", &native_str, "-l", "static:-bundle=missing_foo"],
        ];
        for extra in ext_static_or_dir_flags {
            let mut bin_args = s(&["--crate-name", "app", "--crate-type", "bin"]);
            bin_args.extend(s(extra));
            bin_args.push("src/main.rs".to_string());
            match classify_rustc_args(&bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert!(
                        remote.requires_external_native_linking,
                        "expected requires_external_native_linking for bin with {extra:?}"
                    );
                }
                other => panic!("expected RemoteLinkable for bin with {extra:?}, got {other:?}"),
            }

            let mut pm_args = s(&["--crate-name", "pm", "--crate-type", "proc-macro"]);
            pm_args.extend(s(extra));
            pm_args.push("src/lib.rs".to_string());
            match classify_rustc_args(&pm_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert!(
                        remote.requires_external_native_linking,
                        "expected requires_external_native_linking for proc-macro with {extra:?}"
                    );
                }
                other => {
                    panic!("expected RemoteLinkable for proc-macro with {extra:?}, got {other:?}")
                }
            }
        }

        // 6. Disqualifiers: -l framework=, -L framework=, -C linker=, -C linker-flavor=,
        //    -C target-feature=+crt-static, unsafe -C link-arg/link-args -> NEVER RemoteLinkable
        //    (ShardableLocalLink for bin, LocalOnly for proc-macro).
        let disqualifier_flags: &[&[&str]] = &[
            &["-l", "framework=Security"],
            &["-L", "framework=/Library/Frameworks"],
            &["-C", "linker=custom-ld"],
            &["-C", "linker=/opt/bin/clang"],
            &["-C", "linker_flavor=ld.lld"],
            &["-C", "target-feature=+crt-static"],
            &["-C", "target_feature=+avx2,+crt-static"],
            &["-C", "link-arg=-fuse-ld=/tmp/evil-ld"],
            &["-C", "link-arg=-fuse-ld=custom"],
            &["-C", "link-arg=-static"],
            &["-C", "link-arg=-Wl,--static"],
            &["-C", "link-arg=-static-pie"],
            &["-C", "link-arg=-static-libgcc"],
            &["-C", "link-arg=-Wl,--as-needed,-static"],
            &["-C", "link-arg=-Wl,-z,relro,-lssl"],
            &["-C", "link-arg=-Wl,-soname,libfoo.so.1"],
            &["-C", "link-arg=-Tscript.ld"],
            &["-C", "link-arg=--prefix=x"],
            &["-C", "link-arg=--for-linker=-plugin"],
            &["-C", "link-arg=-Wl,-dT=evil"],
            &["-C", "link-arg"],
            &["-C", "link_args"],
            &["-C", "link-args=-Wl,-z,relro -lssl"],
        ];

        for extra in disqualifier_flags {
            let mut bin_args = s(&["--crate-name", "app", "--crate-type", "bin"]);
            bin_args.extend(s(extra));
            bin_args.push("src/main.rs".to_string());
            assert!(
                matches!(
                    classify_rustc_args(&bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]),
                    Classification::ShardableLocalLink(_)
                ),
                "expected ShardableLocalLink (not RemoteLinkable) for bin with {extra:?}"
            );

            let mut pm_args = s(&["--crate-name", "pm", "--crate-type", "proc-macro"]);
            pm_args.extend(s(extra));
            pm_args.push("src/lib.rs".to_string());
            assert!(
                matches!(
                    classify_rustc_args(&pm_args, cwd, Some(cwd), None, Some(&target_dir), &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly (not RemoteLinkable) for proc-macro with {extra:?}"
            );
        }
    }

    #[test]
    fn classify_external_native_libs_bin_vs_proc_macro_and_modifiers() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        // 1. bin with -L native=/opt/ext/lib (plus duplicate to verify dedup order) and
        //    -l ssl -l dylib:+verbatim=libcustom.so.1 -l static:-bundle=foo -> RemoteLinkable
        //    with requires_external_native_linking == true, external_native_search_dirs stripped
        //    from normalized_args, and exact cli_native_libs.
        let bin_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-L",
            "native=/opt/ext/lib",
            "-L",
            "native=/opt/ext/other",
            "-Lnative=/opt/ext/lib",
            "-l",
            "ssl",
            "-ldylib:+verbatim=libcustom.so.1",
            "-l",
            "static:-bundle=foo",
            "src/main.rs",
        ]);
        match classify_rustc_args(&bin_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, dag_ctx, .. } => {
                assert!(remote.requires_external_native_linking);
                assert_eq!(
                    remote.external_native_search_dirs,
                    vec![
                        lexical_normalize(&cwd.join("/opt/ext/lib")),
                        lexical_normalize(&cwd.join("/opt/ext/other")),
                    ]
                );
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("/opt/ext"))
                );
                let expected_libs = vec![
                    NativeLibSpec {
                        kind: NativeLibKind::Dylib,
                        name: "ssl".to_string(),
                        verbatim: false,
                        bundle: false,
                    },
                    NativeLibSpec {
                        kind: NativeLibKind::Dylib,
                        name: "libcustom.so.1".to_string(),
                        verbatim: true,
                        bundle: false,
                    },
                    NativeLibSpec {
                        kind: NativeLibKind::Static,
                        name: "foo".to_string(),
                        verbatim: false,
                        bundle: false,
                    },
                ];
                assert_eq!(remote.cli_native_libs, expected_libs);
                assert_eq!(dag_ctx.cli_native_libs, expected_libs);
            }
            other => panic!("expected RemoteLinkable for bin with external libs, got {other:?}"),
        }

        // 2. proc-macro with -l ssl -> disqualified (LocalOnly, NOT RemoteLinkable!).
        let pm_dylib_args = s(&[
            "--crate-name",
            "pm_bad",
            "--crate-type",
            "proc-macro",
            "-l",
            "ssl",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&pm_dylib_args, cwd, Some(cwd), None, None, &[]),
            Classification::LocalOnly { .. }
        ));

        // 3. proc-macro with -L native=/opt/ext/lib -l static=my_static -> RemoteLinkable
        //    with requires_external_native_linking == true.
        let pm_static_args = s(&[
            "--crate-name",
            "pm_static",
            "--crate-type",
            "proc-macro",
            "-L",
            "native=/opt/ext/lib",
            "-l",
            "static=my_static",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pm_static_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.requires_external_native_linking);
                assert_eq!(
                    remote.external_native_search_dirs,
                    vec![lexical_normalize(&cwd.join("/opt/ext/lib"))]
                );
                assert_eq!(
                    remote.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Static,
                        name: "my_static".to_string(),
                        verbatim: false,
                        bundle: true,
                    }]
                );
            }
            other => panic!("expected RemoteLinkable for proc-macro static lib, got {other:?}"),
        }

        // 4. rlib with -l static:-bundle=foo -l z -> RemoteEligible with cli_native_libs preserved.
        let rlib_args = s(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-l",
            "static:-bundle=foo",
            "-l",
            "z",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&rlib_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert!(!remote.requires_external_native_linking);
                assert_eq!(
                    remote.cli_native_libs,
                    vec![
                        NativeLibSpec {
                            kind: NativeLibKind::Static,
                            name: "foo".to_string(),
                            verbatim: false,
                            bundle: false,
                        },
                        NativeLibSpec {
                            kind: NativeLibKind::Dylib,
                            name: "z".to_string(),
                            verbatim: false,
                            bundle: false,
                        },
                    ]
                );
            }
            other => panic!("expected RemoteEligible for rlib, got {other:?}"),
        }

        // 5. LocalOnly crate where -C incremental=/tmp/inc precedes -l z -> DagLocalContext
        //    still preserves z in cli_native_libs.
        let inc_args = s(&[
            "--crate-name",
            "inc_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "incremental=/tmp/inc",
            "-l",
            "z",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&inc_args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert_eq!(
                    dag_ctx.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Dylib,
                        name: "z".to_string(),
                        verbatim: false,
                        bundle: false,
                    }]
                );
            }
            other => panic!("expected LocalOnly for incremental rlib, got {other:?}"),
        }

        // 6. On Linux, -l framework=Security still disqualifies RemoteLinkable while recording
        //    NativeLibKind::Framework in DagLocalContext.cli_native_libs; unsafe -l ../evil / -l .
        //    also disqualify and are excluded from cli_native_libs.
        let bin_fw = s(&[
            "--crate-name",
            "app_fw",
            "--crate-type",
            "bin",
            "-l",
            "framework=Security",
            "src/main.rs",
        ]);
        match classify_rustc_args(&bin_fw, cwd, Some(cwd), None, None, &[]) {
            Classification::ShardableLocalLink(ll) => {
                assert_eq!(
                    ll.dag_ctx.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "Security".to_string(),
                        verbatim: false,
                        bundle: false,
                    }]
                );
            }
            other => {
                panic!("expected ShardableLocalLink for Linux bin with -l framework=Security, got {other:?}")
            }
        }
        let pm_fw = s(&[
            "--crate-name",
            "pm_fw",
            "--crate-type",
            "proc-macro",
            "-l",
            "framework=Security",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pm_fw, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert_eq!(
                    dag_ctx.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "Security".to_string(),
                        verbatim: false,
                        bundle: false,
                    }]
                );
            }
            other => panic!("expected LocalOnly for proc-macro with -l framework=Security, got {other:?}"),
        }

        for bad_l in ["../evil", "."] {
            let bin_bad = s(&[
                "--crate-name",
                "app_bad",
                "--crate-type",
                "bin",
                "-l",
                bad_l,
                "src/main.rs",
            ]);
            match classify_rustc_args(&bin_bad, cwd, Some(cwd), None, None, &[]) {
                Classification::ShardableLocalLink(ll) => {
                    assert!(
                        ll.dag_ctx.cli_native_libs.is_empty(),
                        "expected unsafe -l {bad_l} omitted from cli_native_libs"
                    );
                }
                other => {
                    panic!("expected ShardableLocalLink for bin with -l {bad_l}, got {other:?}")
                }
            }

            let pm_bad = s(&[
                "--crate-name",
                "pm_bad",
                "--crate-type",
                "proc-macro",
                "-l",
                bad_l,
                "src/lib.rs",
            ]);
            assert!(matches!(
                classify_rustc_args(&pm_bad, cwd, Some(cwd), None, None, &[]),
                Classification::LocalOnly { .. }
            ));
        }
    }

    #[test]
    fn remote_eligible_strips_linker_only_codegen_flags_and_preserves_native_libs() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path();
        let target_dir = cwd.join("target");
        let deps_dir = target_dir.join("debug/deps");
        let native_dir = target_dir.join("debug/build/foo-123/out");
        std::fs::create_dir_all(&deps_dir).unwrap();
        std::fs::create_dir_all(&native_dir).unwrap();
        std::fs::write(native_dir.join("libfoo.a"), b"!<arch>\n").unwrap();

        let dep_rmeta = deps_dir.join("libbar.rmeta");
        let dep_rmeta_str = format!("bar={}", dep_rmeta.display());
        let native_arg = format!("native={}", native_dir.display());
        let out_dir_str = target_dir.join("debug/deps").to_string_lossy().into_owned();

        // Check both --crate-type lib and --emit=metadata, with and without --out-dir.
        for (mode_flag, is_meta) in [
            (&["--crate-type", "lib"][..], false),
            (&["--emit=metadata"][..], true),
        ] {
            for with_out_dir in [false, true] {
                let mut args = vec![
                    "--crate-name".to_string(),
                    "my_crate".to_string(),
                ];
                args.extend(mode_flag.iter().map(|s| (*s).to_string()));
                if with_out_dir {
                    args.push("--out-dir".to_string());
                    args.push(out_dir_str.clone());
                }
                args.extend(s(&[
                    "-C",
                    "linker=clang",
                    "-C",
                    "linker-flavor=ld.lld",
                    "-C",
                    "link-arg=-fuse-ld=mold",
                    "--codegen=link-args=-Wl,-z,relro",
                    "-Clinker_flavor=gcc",
                    "-C",
                    "opt-level=2",
                    "-L",
                    &native_arg,
                    "-l",
                    "static=foo",
                    "--extern",
                    &dep_rmeta_str,
                    "src/lib.rs",
                ]));

                match classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
                    Classification::RemoteEligible(remote) => {
                        assert_eq!(remote.is_metadata_only, is_meta);
                        assert_eq!(remote.remote_link_kind, RemoteLinkKind::None);
                        assert!(
                            !remote.normalized_args.iter().any(|a| {
                                a.contains("linker")
                                    || a.contains("link-arg")
                                    || a.contains("link-args")
                                    || a == "clang"
                                    || a == "ld.lld"
                                    || a.contains("fuse-ld")
                                    || a.contains("relro")
                            }),
                            "unexpected linker flag left in {:?}",
                            remote.normalized_args
                        );
                        assert!(remote.normalized_args.iter().any(|a| a == "opt-level=2"));
                        assert!(
                            remote
                                .normalized_args
                                .iter()
                                .any(|a| a == "native=/__shardc__/native/0")
                        );
                        assert!(remote.normalized_args.iter().any(|a| a == "static=foo"));
                        assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/lib.rs");
                        assert_eq!(remote.direct_externs.len(), 1);
                        assert_eq!(
                            remote.normalized_args[remote.direct_externs[0].arg_idx],
                            dep_rmeta_str
                        );
                        assert!(
                            remote
                                .normalized_args
                                .windows(2)
                                .any(|w| w == ["--out-dir", "/__shardc__/emit"])
                        );
                        if !with_out_dir {
                            assert_eq!(
                                &remote.normalized_args[0..2],
                                &["--out-dir", "/__shardc__/emit"]
                            );
                        }
                    }
                    other => panic!(
                        "expected RemoteEligible for mode={mode_flag:?} with_out_dir={with_out_dir}, got {other:?}"
                    ),
                }
            }
        }

        // Unsafe / local-only -C flags classify as LocalOnly.
        for bad_cg in [
            "ar=x",
            "profile-generate=/tmp",
            "llvm-args=-foo",
            "passes=inline",
            "dlltool=dlltool",
            "remark-dir=/tmp/rem",
            "linker-plugin-lto=/tmp/plugin.so",
        ] {
            let args = s(&[
                "--crate-name",
                "bad_cg",
                "--crate-type",
                "lib",
                "-C",
                bad_cg,
                "src/lib.rs",
            ]);
            assert!(
                matches!(
                    classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for -C {bad_cg}"
            );
        }

        // Bare and boolean linker-plugin-lto remain accepted.
        for ok_lpl in [
            "linker-plugin-lto",
            "linker-plugin-lto=yes",
            "linker-plugin-lto=off",
        ] {
            let args = s(&[
                "--crate-name",
                "ok_lpl",
                "--crate-type",
                "lib",
                "-C",
                ok_lpl,
                "src/lib.rs",
            ]);
            assert!(
                matches!(
                    classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]),
                    Classification::RemoteEligible(_)
                ),
                "expected RemoteEligible for -C {ok_lpl}"
            );
        }
    }

    #[test]
    fn remote_link_strips_standard_fuse_ld_and_linker_drivers() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let target_dir = cwd.join("target");
        let deps_dir = target_dir.join("debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        let dep_rlib = deps_dir.join("libdep.rlib");
        fs::write(&dep_rlib, b"rlib").unwrap();
        let extern_val = format!("dep={}", dep_rlib.display());

        for (crate_name, crate_type, input_rs) in [
            ("app", "bin", "src/main.rs"),
            ("pm", "proc-macro", "src/lib.rs"),
        ] {
            let baseline_args = s(&[
                "--crate-name",
                crate_name,
                "--crate-type",
                crate_type,
                "-C",
                "opt-level=2",
                "--extern",
                &extern_val,
                input_rs,
            ]);
            let baseline_remote = match classify_rustc_args(
                &baseline_args,
                cwd,
                Some(cwd),
                None,
                Some(&target_dir),
                &[],
            ) {
                Classification::RemoteLinkable { remote, .. } => remote,
                other => panic!("expected baseline RemoteLinkable for {crate_type}, got {other:?}"),
            };

            let stripped_args = s(&[
                "--crate-name",
                crate_name,
                "--crate-type",
                crate_type,
                "-C",
                "opt-level=2",
                "-C",
                "link-arg=-fuse-ld=mold",
                "-Clink-arg=-fuse-ld=lld",
                "--codegen=link-arg=-fuse-ld=ld.lld",
                "-C",
                "link-arg=-fuse-ld=gold",
                "-C",
                "link-arg=-fuse-ld=bfd",
                "-C",
                "linker=clang",
                "-C",
                "linker=gcc",
                "-C",
                "linker=cc",
                "--extern",
                &extern_val,
                input_rs,
            ]);
            match classify_rustc_args(
                &stripped_args,
                cwd,
                Some(cwd),
                None,
                Some(&target_dir),
                &[],
            ) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert!(
                        !remote.normalized_args.iter().any(|a| {
                            a.contains("fuse-ld")
                                || a.contains("linker=")
                                || matches!(a.as_str(), "clang" | "gcc" | "cc")
                        }),
                        "stripped flag leaked into remote.normalized_args for {crate_type}: {:?}",
                        remote.normalized_args
                    );
                    assert_eq!(remote.normalized_args, baseline_remote.normalized_args);
                    assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], input_rs);
                    assert_eq!(remote.direct_externs.len(), 1);
                    assert_eq!(
                        remote.normalized_args[remote.direct_externs[0].arg_idx],
                        extern_val
                    );
                }
                other => panic!("expected RemoteLinkable for {crate_type}, got {other:?}"),
            }

            // Mixed -C link-args / --codegen=link-args / -Clink-args strips -fuse-ld=* and preserves safe tokens.
            for (mixed_flags, expected_arg) in [
                (
                    vec!["-C", "link-args=-fuse-ld=mold -Wl,-z,relro"],
                    vec!["-C", "link-args=-Wl,-z,relro"],
                ),
                (
                    vec!["--codegen=link-args=-fuse-ld=lld -Wl,-z,now"],
                    vec!["--codegen=link-args=-Wl,-z,now"],
                ),
                (
                    vec!["-Clink-args=-fuse-ld=mold -Wl,-z,relro"],
                    vec!["-Clink-args=-Wl,-z,relro"],
                ),
            ] {
                let mut mixed_args = s(&[
                    "--crate-name",
                    crate_name,
                    "--crate-type",
                    crate_type,
                    "-C",
                    "opt-level=2",
                ]);
                mixed_args.extend(s(&mixed_flags));
                mixed_args.extend(s(&["--extern", &extern_val, input_rs]));

                match classify_rustc_args(
                    &mixed_args,
                    cwd,
                    Some(cwd),
                    None,
                    Some(&target_dir),
                    &[],
                ) {
                    Classification::RemoteLinkable { remote, .. } => {
                        assert!(
                            !remote.normalized_args.iter().any(|a| a.contains("fuse-ld")),
                            "fuse-ld leaked into remote.normalized_args for {crate_type}: {:?}",
                            remote.normalized_args
                        );
                        assert!(
                            remote
                                .normalized_args
                                .windows(expected_arg.len())
                                .any(|w| w.iter().map(String::as_str).eq(expected_arg.iter().copied())),
                            "expected {expected_arg:?} in {:?} for {crate_type}",
                            remote.normalized_args
                        );
                        assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], input_rs);
                        assert_eq!(
                            remote.normalized_args[remote.direct_externs[0].arg_idx],
                            extern_val
                        );
                    }
                    other => panic!(
                        "expected RemoteLinkable for {crate_type} with {mixed_flags:?}, got {other:?}"
                    ),
                }
            }

            // Mixed -C link-args with an unsafe token still disqualifies remote linking.
            let unsafe_mixed_args = s(&[
                "--crate-name",
                crate_name,
                "--crate-type",
                crate_type,
                "-C",
                "link-args=-fuse-ld=mold -lssl",
                input_rs,
            ]);
            let res = classify_rustc_args(
                &unsafe_mixed_args,
                cwd,
                Some(cwd),
                None,
                Some(&target_dir),
                &[],
            );
            if crate_type == "bin" {
                assert!(
                    matches!(res, Classification::ShardableLocalLink(_)),
                    "expected ShardableLocalLink for bin with unsafe mixed link-args, got {res:?}"
                );
            } else {
                assert!(
                    matches!(res, Classification::LocalOnly { .. }),
                    "expected LocalOnly for proc-macro with unsafe mixed link-args, got {res:?}"
                );
            }
        }
    }

    #[test]
    fn classify_sets_input_rs_is_relative_for_remote_variants() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let member_dir = cwd.join("lib/expect-test");
        let registry_dir = cwd.join(".cargo/registry/src/index/foo-0.1.0");
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::create_dir_all(member_dir.join("src")).unwrap();
        fs::create_dir_all(registry_dir.join("src")).unwrap();
        fs::write(cwd.join("src/lib.rs"), "").unwrap();
        fs::write(cwd.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(member_dir.join("src/lib.rs"), "").unwrap();
        fs::write(registry_dir.join("src/lib.rs"), "").unwrap();

        // Relative lib input -> RemoteEligible with input_rs_is_relative == true.
        match classify_rustc_args(
            &s(&["--crate-name", "root", "--crate-type", "rlib", "src/lib.rs"]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => assert!(r.input_rs_is_relative),
            other => panic!("expected RemoteEligible, got {other:?}"),
        }

        // Workspace member relative input -> RemoteEligible with input_rs_is_relative == true.
        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "expect_test",
                "--crate-type",
                "lib",
                "lib/expect-test/src/lib.rs",
            ]),
            cwd,
            Some(&member_dir),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => assert!(r.input_rs_is_relative),
            other => panic!("expected RemoteEligible, got {other:?}"),
        }

        // Relative bin input -> RemoteLinkable with input_rs_is_relative == true on both remote and fallback.
        match classify_rustc_args(
            &s(&["--crate-name", "app", "--crate-type", "bin", "src/main.rs"]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback,
                ..
            } => {
                assert!(remote.input_rs_is_relative);
                if let Some(fb) = shardable_fallback {
                    assert!(fb.remote_shard.input_rs_is_relative);
                }
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        // Metadata-only RemoteEligible (--emit=dep-info,metadata): relative -> true.
        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "root",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata",
                "src/lib.rs",
            ]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => {
                assert!(r.is_metadata_only);
                assert!(r.input_rs_is_relative);
            }
            other => panic!("expected metadata-only RemoteEligible, got {other:?}"),
        }

        // ShardableLocalLink (--crate-type dylib): relative -> true.
        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "dyn",
                "--crate-type",
                "dylib",
                "src/lib.rs",
            ]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::ShardableLocalLink(ll) => {
                assert!(ll.remote_shard.input_rs_is_relative);
            }
            other => panic!("expected ShardableLocalLink, got {other:?}"),
        }

        // RemoteLinkable (--crate-type cdylib): relative -> true.
        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "cdy",
                "--crate-type",
                "cdylib",
                "src/lib.rs",
            ]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.input_rs_is_relative);
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        // .rs input passed after `--`: relative -> true.
        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "root",
                "--crate-type",
                "rlib",
                "--",
                "src/lib.rs",
            ]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => assert!(r.input_rs_is_relative),
            other => panic!("expected RemoteEligible after `--`, got {other:?}"),
        }

        // Absolute input (e.g. crates.io registry path) -> input_rs_is_relative == false across
        // RemoteEligible (compiled & metadata-only), RemoteLinkable, ShardableLocalLink, and `--`.
        let abs_lib = registry_dir.join("src/lib.rs");
        let abs_lib_str = abs_lib.to_string_lossy().into_owned();
        match classify_rustc_args(
            &s(&["--crate-name", "foo", "--crate-type", "rlib", &abs_lib_str]),
            cwd,
            Some(&registry_dir),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => assert!(!r.input_rs_is_relative),
            other => panic!("expected RemoteEligible, got {other:?}"),
        }

        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata",
                &abs_lib_str,
            ]),
            cwd,
            Some(&registry_dir),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => {
                assert!(r.is_metadata_only);
                assert!(!r.input_rs_is_relative);
            }
            other => panic!("expected metadata-only RemoteEligible, got {other:?}"),
        }

        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "dyn_abs",
                "--crate-type",
                "dylib",
                &abs_lib_str,
            ]),
            cwd,
            Some(&registry_dir),
            None,
            None,
            &[],
        ) {
            Classification::ShardableLocalLink(ll) => {
                assert!(!ll.remote_shard.input_rs_is_relative);
            }
            other => panic!("expected ShardableLocalLink, got {other:?}"),
        }

        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "cdy_abs",
                "--crate-type",
                "cdylib",
                &abs_lib_str,
            ]),
            cwd,
            Some(&registry_dir),
            None,
            None,
            &[],
        ) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(!remote.input_rs_is_relative);
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        match classify_rustc_args(
            &s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "--",
                &abs_lib_str,
            ]),
            cwd,
            Some(&registry_dir),
            None,
            None,
            &[],
        ) {
            Classification::RemoteEligible(r) => assert!(!r.input_rs_is_relative),
            other => panic!("expected RemoteEligible after `--`, got {other:?}"),
        }

        let abs_main = cwd.join("src/main.rs");
        let abs_main_str = abs_main.to_string_lossy().into_owned();
        match classify_rustc_args(
            &s(&["--crate-name", "app", "--crate-type", "bin", &abs_main_str]),
            cwd,
            Some(cwd),
            None,
            None,
            &[],
        ) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback,
                ..
            } => {
                assert!(!remote.input_rs_is_relative);
                if let Some(fb) = shardable_fallback {
                    assert!(!fb.remote_shard.input_rs_is_relative);
                }
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }
    }

    #[test]
    fn classify_darwin_stateful_link_args_matches_coordinator_validator() {
        use crate::coordinator::validate::validate_execute_request_args_and_env;
        use crate::proto::{ExecuteRequest, LinkMode};

        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::write(cwd.join("src/main.rs"), "fn main() {}\n").unwrap();

        let validate_remote = |remote: &ClassifiedRemote, fallback_target: &str| {
            let req = ExecuteRequest {
                protocol_version: 1,
                rustc_release: "1.88.0".to_string(),
                rustc_commit_hash: "0123456789abcdef".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                target_triple: remote
                    .target_triple
                    .clone()
                    .unwrap_or_else(|| fallback_target.to_string()),
                llvm_version: "20.1.0".to_string(),
                normalized_args: remote.normalized_args.clone(),
                link_mode: LinkMode::ClientVirtualSysroot as i32,
                ..Default::default()
            };
            assert_eq!(
                validate_execute_request_args_and_env(&req),
                Ok(()),
                "coordinator validator rejected classified args: {:?}",
                remote.normalized_args
            );
        };

        // 1. --target placed AFTER -C link-arg flags (order-independent Pass 1),
        //    paired two-token flags, -Wl,... form, -C link-args with strippable -fuse-ld=lld,
        //    and --cfg --target spoofing attempt.
        let darwin_ordered_after = s(&[
            "--crate-name",
            "mac_app",
            "--crate-type",
            "bin",
            "--cfg",
            "--target",
            "-C",
            "link-arg=-framework",
            "-C",
            "link-arg=Security",
            "-C",
            "link-args=-fuse-ld=lld -rpath @loader_path/../lib -dead_strip",
            "-C",
            "link-arg=-Wl,-undefined,dynamic_lookup,-weak_framework,Metal",
            "--target",
            "aarch64-apple-darwin",
            "src/main.rs",
        ]);
        match classify_rustc_args(&darwin_ordered_after, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.target_triple.as_deref(), Some("aarch64-apple-darwin"));
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("-fuse-ld=lld")),
                    "expected idle -fuse-ld=lld stripped: {:?}",
                    remote.normalized_args
                );
                validate_remote(&remote, "aarch64-apple-darwin");
            }
            other => panic!("expected RemoteLinkable for Darwin bin, got {other:?}"),
        }

        // 2. Native macOS host build omitting --target via classify_rustc_args_for_host.
        let no_target_args = s(&[
            "--crate-name",
            "native_mac",
            "--crate-type",
            "bin",
            "-C",
            "link-arg=-framework",
            "-C",
            "link-arg=CoreFoundation",
            "-C",
            "link-arg=-rpath",
            "-C",
            "link-arg=@executable_path/../Frameworks",
            "-C",
            "link-arg=-ObjC",
            "src/main.rs",
        ]);
        match classify_rustc_args_for_host(
            &no_target_args,
            cwd,
            Some(cwd),
            None,
            None,
            &[],
            Some("aarch64-apple-darwin"),
        ) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.target_triple, None);
                validate_remote(&remote, "aarch64-apple-darwin");
            }
            other => panic!("expected RemoteLinkable for host Darwin default, got {other:?}"),
        }

        // Same args without default_target_triple (Linux default) must disqualify remote link.
        let linux_default_res =
            classify_rustc_args(&no_target_args, cwd, Some(cwd), None, None, &[]);
        assert!(
            matches!(linux_default_res, Classification::ShardableLocalLink(_)),
            "expected Linux default to disqualify Darwin link args, got {linux_default_res:?}"
        );

        // Positional `-- --target aarch64-apple-darwin` and `--cfg --target` must NOT fool Pass 1.
        assert_eq!(
            extract_target_triple_pass1(&s(&[
                "--cfg",
                "--target",
                "--",
                "--target",
                "aarch64-apple-darwin",
            ])),
            None
        );
        assert_eq!(
            extract_target_triple_pass1(&s(&[
                "--target",
                "x86_64-unknown-linux-gnu",
                "--target=aarch64-apple-darwin",
                "--",
                "--target",
                "x86_64-unknown-linux-gnu",
            ]))
            .as_deref(),
            Some("aarch64-apple-darwin")
        );
        let spoof_target_args = s(&[
            "--crate-name",
            "linux_app",
            "--crate-type",
            "bin",
            "--target",
            "x86_64-unknown-linux-gnu",
            "-C",
            "link-arg=-dead_strip",
            "src/main.rs",
        ]);
        let linux_explicit_res =
            classify_rustc_args(&spoof_target_args, cwd, Some(cwd), None, None, &[]);
        assert!(
            matches!(linux_explicit_res, Classification::ShardableLocalLink(_)),
            "expected Linux target to disqualify -dead_strip, got {linux_explicit_res:?}"
        );

        // 3. Disqualified Darwin cases: dangling pair, -fuse-ld=lld in value slot,
        //    raw @ token, forbidden flags, Linux -Wl,-z,relro, empty -C link-args.
        let bad_darwin_cases: &[&[&str]] = &[
            &[
                "--crate-name",
                "dangling",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-arg=-framework",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "fuse_ld_value",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-args=-framework -fuse-ld=lld",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "raw_at",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-arg=@loader_path/../lib",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "forbidden_sym",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-arg=-exported_symbols_list",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "forbidden_fw_dir",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-arg=-F/opt/homebrew/Frameworks",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "linux_wl_z",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-arg=-Wl,-z,relro",
                "src/main.rs",
            ],
            &[
                "--crate-name",
                "empty_link_args",
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "link-args=   ",
                "src/main.rs",
            ],
        ];
        for bad in bad_darwin_cases {
            let res = classify_rustc_args(&s(bad), cwd, Some(cwd), None, None, &[]);
            assert!(
                matches!(res, Classification::ShardableLocalLink(_)),
                "expected ShardableLocalLink disqualification for {bad:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn classify_parses_framework_lib_and_handles_target_flag_after_dash_l() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::write(cwd.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(cwd.join("src/lib.rs"), "pub fn f() {}\n").unwrap();

        // 1. Darwin bin with -l framework= and -l dylib=System BEFORE --target aarch64-apple-darwin:
        //    Pass 1 detects Darwin before Pass 2 evaluates -l and -L framework=, so standard SDK
        //    frameworks + Darwin runtime libs keep requires_external_native_linking == false.
        let sdk_only_args = s(&[
            "--crate-name",
            "mac_sdk",
            "--crate-type",
            "bin",
            "-l",
            "framework=CoreFoundation",
            "-l",
            "framework=Security:Sec",
            "-l",
            "dylib=System",
            "--target",
            "aarch64-apple-darwin",
            "src/main.rs",
        ]);
        match classify_rustc_args(&sdk_only_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable {
                remote, dag_ctx, ..
            } => {
                assert!(!remote.requires_external_native_linking);
                assert!(remote.external_framework_search_dirs.is_empty());
                let expected = vec![
                    NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "CoreFoundation".to_string(),
                        verbatim: false,
                        bundle: false,
                    },
                    NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "Sec".to_string(),
                        verbatim: false,
                        bundle: false,
                    },
                    NativeLibSpec {
                        kind: NativeLibKind::Dylib,
                        name: "System".to_string(),
                        verbatim: false,
                        bundle: false,
                    },
                ];
                assert_eq!(remote.cli_native_libs, expected);
                assert_eq!(dag_ctx.cli_native_libs, expected);
            }
            other => panic!("expected RemoteLinkable for Darwin bin, got {other:?}"),
        }

        // 2. Adding -L framework=<dir> (even before --target, and with duplicate unnormalized path)
        //    sets requires_external_native_linking = true, deduplicates/normalizes into
        //    external_framework_search_dirs, and strips -L framework= from normalized_args.
        let ext_fw_args = s(&[
            "--crate-name",
            "mac_ext_fw",
            "--crate-type",
            "bin",
            "-L",
            "framework=/opt/homebrew/./Frameworks",
            "-Lframework=/opt/homebrew/Frameworks",
            "-l",
            "framework=Sparkle",
            "--target",
            "aarch64-apple-darwin",
            "src/main.rs",
        ]);
        match classify_rustc_args(&ext_fw_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.requires_external_native_linking);
                assert_eq!(
                    remote.external_framework_search_dirs,
                    vec![lexical_normalize(&cwd.join("/opt/homebrew/Frameworks"))]
                );
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("homebrew")),
                    "expected -L framework= stripped: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteLinkable with -L framework=, got {other:?}"),
        }

        // 3. Target-aware OS runtime libs:
        //    - `-l dylib=c` on Darwin is NOT a Darwin standard runtime lib -> requires_external_native_linking = true.
        //    - `-l dylib=System` on Linux is NOT a Linux standard runtime lib -> requires_external_native_linking = true.
        let darwin_lib_c = s(&[
            "--crate-name",
            "mac_c",
            "--crate-type",
            "bin",
            "-l",
            "dylib=c",
            "--target",
            "aarch64-apple-darwin",
            "src/main.rs",
        ]);
        match classify_rustc_args(&darwin_lib_c, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.requires_external_native_linking);
            }
            other => panic!("expected RemoteLinkable for Darwin -l dylib=c, got {other:?}"),
        }

        let linux_lib_sys = s(&[
            "--crate-name",
            "lin_sys",
            "--crate-type",
            "bin",
            "-l",
            "dylib=System",
            "--target",
            "x86_64-unknown-linux-gnu",
            "src/main.rs",
        ]);
        match classify_rustc_args(&linux_lib_sys, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.requires_external_native_linking);
            }
            other => panic!("expected RemoteLinkable for Linux -l dylib=System, got {other:?}"),
        }

        // 4. On Linux, -L framework= disqualifies RemoteLinkable -> ShardableLocalLink.
        let linux_fw_dir = s(&[
            "--crate-name",
            "lin_fw_dir",
            "--crate-type",
            "bin",
            "-L",
            "framework=/opt/fw",
            "--target",
            "x86_64-unknown-linux-gnu",
            "src/main.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&linux_fw_dir, cwd, Some(cwd), None, None, &[]),
            Classification::ShardableLocalLink(_)
        ));

        // 5. On Darwin, proc-macro with -l framework=Security is disqualified -> LocalOnly.
        let darwin_pm_fw = s(&[
            "--crate-name",
            "mac_pm_fw",
            "--crate-type",
            "proc-macro",
            "-l",
            "framework=Security",
            "--target",
            "aarch64-apple-darwin",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&darwin_pm_fw, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert_eq!(
                    dag_ctx.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "Security".to_string(),
                        verbatim: false,
                        bundle: false,
                    }]
                );
            }
            other => panic!("expected LocalOnly for Darwin proc-macro with framework, got {other:?}"),
        }

        // 6. rlib with -l framework=CoreFoundation -> RemoteEligible preserving Framework spec.
        let rlib_fw = s(&[
            "--crate-name",
            "fw_rlib",
            "--crate-type",
            "rlib",
            "-l",
            "framework=CoreFoundation",
            "--target",
            "aarch64-apple-darwin",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&rlib_fw, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert_eq!(
                    remote.cli_native_libs,
                    vec![NativeLibSpec {
                        kind: NativeLibKind::Framework,
                        name: "CoreFoundation".to_string(),
                        verbatim: false,
                        bundle: false,
                    }]
                );
            }
            other => panic!("expected RemoteEligible for rlib with framework, got {other:?}"),
        }
    }

    #[test]
    fn classify_parses_debuginfo_enabled_last_flag_wins() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::write(cwd.join("main.rs"), "fn main() {}\n").unwrap();

        let assert_debuginfo = |extra: &[&str], expected: bool| {
            let mut args = s(&["--crate-name", "app", "--crate-type", "bin"]);
            args.extend(extra.iter().map(|v| (*v).to_string()));
            args.push("main.rs".to_string());
            match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteLinkable {
                    remote,
                    shardable_fallback,
                    ..
                } => {
                    assert_eq!(
                        remote.debuginfo_enabled, expected,
                        "args {extra:?} remote.debuginfo_enabled"
                    );
                    if let Some(fb) = shardable_fallback {
                        assert_eq!(
                            fb.remote_shard.debuginfo_enabled, expected,
                            "args {extra:?} shardable_fallback.debuginfo_enabled"
                        );
                    }
                }
                other => panic!("expected RemoteLinkable for {extra:?}, got {other:?}"),
            }
        };

        assert_debuginfo(&[], false);
        assert_debuginfo(&["-g"], true);
        assert_debuginfo(&["-C", "debuginfo=2"], true);
        assert_debuginfo(&["--codegen=debuginfo=limited"], true);
        assert_debuginfo(&["-Cdebug_info=full"], true);
        assert_debuginfo(&["-C", "debuginfo"], true);
        assert_debuginfo(&["-g", "-C", "debuginfo=0"], false);
        assert_debuginfo(&["-C", "debuginfo=2", "-C", "debuginfo=none"], false);
        assert_debuginfo(&["-C", "debuginfo=0", "-g"], true);
    }

    #[test]
    fn classify_clippy_strips_shifted_rustc_allows_test_metadata_and_rejects_link() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::create_dir_all(cwd.join("tests")).unwrap();
        fs::write(cwd.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(cwd.join("tests/it.rs"), "#[test] fn t() {}\n").unwrap();

        // 1. Shifted leading `/usr/bin/rustc` arg is stripped and metadata-only clippy is RemoteEligible.
        let lib_args = s(&[
            "/usr/bin/rustc",
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata",
            "src/lib.rs",
        ]);
        match classify_driver_args_for_host(&lib_args, cwd, Some(cwd), None, None, &[], None, true)
        {
            Classification::RemoteEligible(remote) => {
                assert!(remote.is_metadata_only);
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/lib.rs");
                assert!(!remote.normalized_args.iter().any(|a| a == "/usr/bin/rustc"));
            }
            other => panic!("expected RemoteEligible for clippy lib metadata, got {other:?}"),
        }

        // 2. `--test --emit=dep-info,metadata` is RemoteEligible for clippy, LocalOnly for rustc.
        let test_args = s(&[
            "rustc",
            "--crate-name",
            "it",
            "--test",
            "--emit=dep-info,metadata",
            "tests/it.rs",
        ]);
        match classify_driver_args_for_host(&test_args, cwd, Some(cwd), None, None, &[], None, true)
        {
            Classification::RemoteEligible(remote) => {
                assert!(remote.is_metadata_only);
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "tests/it.rs");
                assert!(!remote.normalized_args.iter().any(|a| a == "rustc"));
            }
            other => panic!("expected RemoteEligible for clippy --test metadata, got {other:?}"),
        }

        let rustc_test_args = s(&["--test", "--emit=dep-info,metadata", "tests/it.rs"]);
        assert!(matches!(
            classify_driver_args_for_host(
                &rustc_test_args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                None,
                false
            ),
            Classification::LocalOnly { .. }
        ));

        // 3. `--emit=link` (or empty emit) is rejected as LocalOnly("clippy linking invocation").
        for link_args in [
            s(&[
                "/usr/bin/rustc",
                "--crate-type",
                "bin",
                "--emit=dep-info,link",
                "src/lib.rs",
            ]),
            s(&["/usr/bin/rustc", "--crate-type", "lib", "src/lib.rs"]),
        ] {
            match classify_driver_args_for_host(
                &link_args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                None,
                true,
            ) {
                Classification::LocalOnly { reason, .. } => {
                    assert_eq!(reason, "clippy linking invocation");
                }
                other => panic!("expected LocalOnly for clippy link {link_args:?}, got {other:?}"),
            }
        }

        // 4. `--rustc` and `--fix` under clippy are immediately rejected as LocalOnly.
        for clippy_local_args in [
            s(&["--rustc"]),
            s(&["/usr/bin/rustc", "--fix", "--crate-type", "lib", "--emit=metadata", "src/lib.rs"]),
        ] {
            match classify_driver_args_for_host(
                &clippy_local_args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                None,
                true,
            ) {
                Classification::LocalOnly { reason, .. } => {
                    assert_eq!(reason, "clippy --rustc/--fix invocation");
                }
                other => panic!(
                    "expected LocalOnly for clippy --rustc/--fix {clippy_local_args:?}, got {other:?}"
                ),
            }
        }
    }

    #[test]
    fn remote_eligible_strips_extra_filename_and_preserves_for_linkable() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::create_dir_all(cwd.join("deps")).unwrap();
        fs::write(cwd.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(cwd.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(cwd.join("deps/libdep.rlib"), b"rlib").unwrap();

        // 1. Multiple forms (-C extra-filename=..., --codegen extra_filename=..., -Cextra-filename=...)
        //    on RemoteEligible rlib: last wins, all stripped, input_rs_arg_idx and direct_externs remapped.
        let rlib_args = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "rlib",
            "-C",
            "extra-filename=-abc",
            "--codegen",
            "extra_filename=-def",
            "-Cextra-filename=-ghi",
            "--extern",
            "dep=deps/libdep.rlib",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&rlib_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert_eq!(remote.extra_filename.as_deref(), Some("-ghi"));
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("extra-filename") || a.contains("extra_filename")),
                    "expected all extra-filename flags stripped: {:?}",
                    remote.normalized_args
                );
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/lib.rs");
                assert_eq!(remote.direct_externs.len(), 1);
                let ext = &remote.direct_externs[0];
                assert!(
                    remote.normalized_args[ext.arg_idx].starts_with("dep="),
                    "expected remapped direct_extern idx {} in {:?}",
                    ext.arg_idx,
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteEligible for rlib, got {other:?}"),
        }

        // 2. Metadata-only RemoteEligible strips --codegen=extra-filename=... as well,
        //    and empty `-C extra-filename=` resets to None while still stripping.
        let meta_args = s(&[
            "--crate-name",
            "foo",
            "--emit=dep-info,metadata",
            "--codegen=extra-filename=-xyz",
            "-C",
            "extra-filename=",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&meta_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert!(remote.is_metadata_only);
                assert_eq!(remote.extra_filename, None);
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("extra-filename")),
                    "expected empty extra-filename stripped too: {:?}",
                    remote.normalized_args
                );
                assert_eq!(remote.normalized_args[remote.input_rs_arg_idx], "src/lib.rs");
            }
            other => panic!("expected RemoteEligible for metadata-only, got {other:?}"),
        }

        // 3. Unsafe `-C extra-filename=../x` is rejected as LocalOnly.
        for bad in ["-C", "--codegen="] {
            let unsafe_args = if bad == "-C" {
                s(&[
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-C",
                    "extra-filename=../x",
                    "src/lib.rs",
                ])
            } else {
                s(&[
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "--codegen=extra-filename=../x",
                    "src/lib.rs",
                ])
            };
            match classify_rustc_args(&unsafe_args, cwd, Some(cwd), None, None, &[]) {
                Classification::LocalOnly { reason, .. } => {
                    assert_eq!(reason, "unsafe -C extra-filename value");
                }
                other => panic!("expected LocalOnly for unsafe extra-filename, got {other:?}"),
            }
        }

        // 4. RemoteLinkable preserves `-C extra-filename` verbatim and sets extra_filename == None.
        let bin_args = s(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-C",
            "extra-filename=-bin123",
            "src/main.rs",
        ]);
        match classify_rustc_args(&bin_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.extra_filename, None);
                assert!(
                    remote
                        .normalized_args
                        .windows(2)
                        .any(|w| w == ["-C", "extra-filename=-bin123"]),
                    "expected RemoteLinkable to preserve -C extra-filename: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteLinkable for bin, got {other:?}"),
        }

        // 5. Linux rlib with debuginfo enabled + split-debuginfo=unpacked preserves `-C extra-filename`
        //    and sets extra_filename == None, whereas debuginfo=0 or split-debuginfo=off strips it.
        let unpacked_rlib_args = s(&[
            "--target",
            "x86_64-unknown-linux-gnu",
            "--crate-name",
            "foo",
            "--crate-type",
            "rlib",
            "-C",
            "debuginfo=2",
            "-C",
            "split-debuginfo=unpacked",
            "-C",
            "extra-filename=-abc123",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&unpacked_rlib_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert_eq!(remote.extra_filename, None);
                assert!(
                    remote
                        .normalized_args
                        .windows(2)
                        .any(|w| w == ["-C", "extra-filename=-abc123"]),
                    "expected Linux unpacked rlib with debuginfo to preserve -C extra-filename: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteEligible for unpacked Linux rlib, got {other:?}"),
        }

        for extra_args in [
            vec![
                "--target",
                "x86_64-unknown-linux-gnu",
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=0",
                "-C",
                "split-debuginfo=unpacked",
                "-C",
                "extra-filename=-abc123",
                "src/lib.rs",
            ],
            vec![
                "--target",
                "x86_64-unknown-linux-gnu",
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
                "-C",
                "split-debuginfo=off",
                "-C",
                "extra-filename=-abc123",
                "src/lib.rs",
            ],
        ] {
            let args_vec = s(&extra_args);
            match classify_rustc_args(&args_vec, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(remote) => {
                    assert_eq!(remote.extra_filename.as_deref(), Some("-abc123"));
                    assert!(
                        !remote
                            .normalized_args
                            .iter()
                            .any(|a| a.contains("extra-filename")),
                        "expected -C extra-filename stripped for {extra_args:?}: {:?}",
                        remote.normalized_args
                    );
                }
                other => panic!("expected RemoteEligible for {extra_args:?}, got {other:?}"),
            }
        }

        // 6. Linux metadata-only (`--emit=metadata,dep-info`) with debuginfo=2 + split-debuginfo=unpacked
        //    still strips `-C extra-filename` and populates `extra_filename`.
        let unpacked_meta_args = s(&[
            "--target",
            "x86_64-unknown-linux-gnu",
            "--crate-name",
            "foo",
            "--emit=metadata,dep-info",
            "-C",
            "debuginfo=2",
            "-C",
            "split-debuginfo=unpacked",
            "-C",
            "extra-filename=-abc12345",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&unpacked_meta_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(remote) => {
                assert!(remote.is_metadata_only);
                assert_eq!(remote.extra_filename.as_deref(), Some("-abc12345"));
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("extra-filename")),
                    "expected Linux metadata-only unpacked to strip -C extra-filename: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteEligible for unpacked Linux metadata-only, got {other:?}"),
        }

        // 7. Native Linux host without `--target` (`default_target_triple = None`) with
        //    debuginfo=2 + split-debuginfo=unpacked preserves `-C extra-filename` on `.rlib`.
        if cfg!(target_os = "linux") {
            let native_unpacked_rlib_args = s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
                "-C",
                "split-debuginfo=unpacked",
                "-C",
                "extra-filename=-native123",
                "src/lib.rs",
            ]);
            match classify_rustc_args(&native_unpacked_rlib_args, cwd, Some(cwd), None, None, &[])
            {
                Classification::RemoteEligible(remote) => {
                    assert_eq!(remote.extra_filename, None);
                    assert!(
                        remote
                            .normalized_args
                            .windows(2)
                            .any(|w| w == ["-C", "extra-filename=-native123"]),
                        "expected native Linux unpacked rlib without --target to preserve -C extra-filename: {:?}",
                        remote.normalized_args
                    );
                }
                other => {
                    panic!("expected RemoteEligible for native unpacked Linux rlib, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn rewrite_target_cpu_native_handles_all_spellings_override_feature_precedence_and_cross_target()
    {
        use crate::client::cache::NativeTargetCpuResolution;
        use crate::coordinator::validate::validate_execute_request_args_and_env;
        use crate::proto::{ExecuteRequest, LinkMode};

        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::write(cwd.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

        let host = "x86_64-unknown-linux-gnu";
        let res_with_delta = NativeTargetCpuResolution {
            cpu: "znver4".to_string(),
            feature_delta: Some("-avx512f,+sha".to_string()),
        };
        let res_no_delta = NativeTargetCpuResolution {
            cpu: "znver4".to_string(),
            feature_delta: None,
        };

        // 1. All 4 flag spellings (and target_cpu=native) rewrite and pass classify + coordinator validator.
        let spellings = [
            vec!["-C", "target-cpu=native"],
            vec!["-Ctarget-cpu=native"],
            vec!["--codegen", "target_cpu=native"],
            vec!["--codegen=target-cpu=native"],
        ];
        for flag_tokens in spellings {
            let mut raw = vec!["--crate-name", "foo", "--crate-type", "lib"];
            raw.extend(flag_tokens);
            raw.push("src/lib.rs");
            let args = s(&raw);
            assert!(args_contain_target_cpu_native(&args));

            let rewritten = rewrite_target_cpu_native_args(&args, host, &res_with_delta)
                .expect("expected rewrite for host target");
            assert_eq!(
                rewritten,
                s(&[
                    "--crate-name",
                    "foo",
                    "--crate-type",
                    "lib",
                    "-C",
                    "target-cpu=znver4",
                    "-C",
                    "target-feature=-avx512f,+sha",
                    "src/lib.rs",
                ])
            );

            match classify_rustc_args(&rewritten, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(remote) => {
                    let req = ExecuteRequest {
                        protocol_version: 1,
                        rustc_release: "1.88.0".to_string(),
                        rustc_commit_hash: "0123456789abcdef".to_string(),
                        host_triple: host.to_string(),
                        target_triple: host.to_string(),
                        llvm_version: "20.1.0".to_string(),
                        normalized_args: remote.normalized_args,
                        link_mode: LinkMode::None as i32,
                        ..Default::default()
                    };
                    assert_eq!(validate_execute_request_args_and_env(&req), Ok(()));
                }
                other => panic!("expected RemoteEligible, got {other:?}"),
            }
        }

        // 2. Non-empty feature_delta is inserted immediately before the first user target-feature
        //    flag (hyphen and underscore spellings), preserving user override precedence.
        let user_feat_after = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=native",
            "-C",
            "target-feature=-avx2",
            "-Ctarget_feature=+fma",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&user_feat_after, host, &res_with_delta),
            Some(s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "target-cpu=znver4",
                "-C",
                "target-feature=-avx512f,+sha",
                "-C",
                "target-feature=-avx2",
                "-Ctarget_feature=+fma",
                "src/lib.rs",
            ]))
        );

        let user_feat_before = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-Ctarget_feature=-avx2",
            "--codegen=target-cpu=native",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&user_feat_before, host, &res_with_delta),
            Some(s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "target-feature=-avx512f,+sha",
                "-Ctarget_feature=-avx2",
                "-C",
                "target-cpu=znver4",
                "src/lib.rs",
            ]))
        );

        // 3. Empty feature_delta inserts no -C target-feature.
        let no_delta_args = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-Ctarget-cpu=native",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&no_delta_args, host, &res_no_delta),
            Some(s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "target-cpu=znver4",
                "src/lib.rs",
            ]))
        );

        // 4. Later explicit target-cpu overrides earlier native, stripping earlier native with no delta.
        let overridden_args = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=native",
            "--codegen=target_cpu=native",
            "-C",
            "target-cpu=x86-64-v3",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&overridden_args, host, &res_with_delta),
            Some(s(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "target-cpu=x86-64-v3",
                "src/lib.rs",
            ]))
        );

        // 5. Cross-target returns None (including last-wins --target).
        let cross_args = s(&[
            "--crate-name",
            "foo",
            "--target",
            "aarch64-apple-darwin",
            "-C",
            "target-cpu=native",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&cross_args, host, &res_with_delta),
            None
        );
        let last_wins_cross = s(&[
            "--crate-name",
            "foo",
            "--target",
            host,
            "--target=aarch64-apple-darwin",
            "-C",
            "target-cpu=native",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&last_wins_cross, host, &res_with_delta),
            None
        );
        let last_wins_host = s(&[
            "--crate-name",
            "foo",
            "--target=aarch64-apple-darwin",
            "--target",
            host,
            "-C",
            "target-cpu=native",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_target_cpu_native_args(&last_wins_host, host, &res_with_delta),
            Some(s(&[
                "--crate-name",
                "foo",
                "--target=aarch64-apple-darwin",
                "--target",
                host,
                "-C",
                "target-cpu=znver4",
                "-C",
                "target-feature=-avx512f,+sha",
                "src/lib.rs",
            ]))
        );
        let missing_target_val = s(&["-C", "target-cpu=native", "--target"]);
        assert_eq!(
            rewrite_target_cpu_native_args(&missing_target_val, host, &res_with_delta),
            None
        );

        // 6. Two-token option values are skipped and not misparsed as target-cpu=native.
        let spoofed_cfg = s(&[
            "--crate-name",
            "foo",
            "--cfg",
            "-Ctarget-cpu=native",
            "--extern",
            "foo=libfoo.rlib",
            "src/lib.rs",
        ]);
        assert!(!args_contain_target_cpu_native(&spoofed_cfg));
        assert_eq!(
            rewrite_target_cpu_native_args(&spoofed_cfg, host, &res_with_delta),
            Some(spoofed_cfg)
        );

        // 7. Response file (@args.rsp) combined with -C target-cpu=native returns None.
        let rsp_args = s(&[
            "--crate-name",
            "foo",
            "@args.rsp",
            "-C",
            "target-cpu=native",
            "src/lib.rs",
        ]);
        assert!(args_contain_target_cpu_native(&rsp_args));
        assert_eq!(
            rewrite_target_cpu_native_args(&rsp_args, host, &res_with_delta),
            None
        );

        // 8. No target-cpu=native returns Some(args.to_vec()) unchanged (also ignores post-"--" and NATIVE).
        let plain_args = s(&[
            "--crate-name",
            "foo",
            "--",
            "-C",
            "target-cpu=native",
        ]);
        assert!(!args_contain_target_cpu_native(&plain_args));
        assert_eq!(
            rewrite_target_cpu_native_args(&plain_args, host, &res_with_delta),
            Some(plain_args)
        );

        let uppercase_native = s(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "target-cpu=NATIVE",
            "src/lib.rs",
        ]);
        assert!(!args_contain_target_cpu_native(&uppercase_native));
        assert_eq!(
            rewrite_target_cpu_native_args(&uppercase_native, host, &res_with_delta),
            Some(uppercase_native.clone())
        );
        assert!(matches!(
            classify_rustc_args(&uppercase_native, cwd, Some(cwd), None, None, &[]),
            Classification::LocalOnly {
                reason: "unsupported codegen flag",
                ..
            }
        ));
    }

    #[test]
    fn strip_incremental_codegen_args_handles_all_spellings_two_arg_values_and_double_dash() {
        use crate::coordinator::validate::validate_execute_request_args_and_env;
        use crate::proto::{ExecuteRequest, LinkMode};

        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::write(cwd.join("src/lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();

        // 1. Returns None when no strippable -C incremental=<dir> is present.
        let plain = s(&["--crate-name", "foo", "--crate-type", "lib", "src/lib.rs"]);
        assert_eq!(strip_incremental_codegen_args(&plain), None);

        // 2. Strips all 4 spellings and passes classify_rustc_args + coordinator validator.
        let spellings = [
            vec!["-C", "incremental=/tmp/inc"],
            vec!["-Cincremental=/tmp/inc"],
            vec!["--codegen", "incremental=/tmp/inc"],
            vec!["--codegen=incremental=/tmp/inc"],
        ];
        for flag_tokens in spellings {
            let mut raw = vec!["--crate-name", "foo", "--crate-type", "lib"];
            raw.extend(flag_tokens);
            raw.push("src/lib.rs");
            let args = s(&raw);

            let stripped = strip_incremental_codegen_args(&args)
                .expect("expected incremental flag to be stripped");
            assert_eq!(stripped, plain);

            match classify_rustc_args(&stripped, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteEligible(remote) => {
                    let req = ExecuteRequest {
                        protocol_version: 1,
                        rustc_release: "1.88.0".to_string(),
                        rustc_commit_hash: "0123456789abcdef".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        target_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "20.1.0".to_string(),
                        normalized_args: remote.normalized_args,
                        link_mode: LinkMode::None as i32,
                        ..Default::default()
                    };
                    assert_eq!(validate_execute_request_args_and_env(&req), Ok(()));
                }
                other => panic!("expected RemoteEligible after stripping, got {other:?}"),
            }
        }

        // 3. Preserves bare `-C incremental` (no `=`) and empty `-C incremental=`,
        //    so classify_rustc_args stays LocalOnly.
        for unstripped_case in [
            vec!["--crate-name", "foo", "--crate-type", "lib", "-C", "incremental", "src/lib.rs"],
            vec!["--crate-name", "foo", "--crate-type", "lib", "--codegen", "incremental", "src/lib.rs"],
            vec!["--crate-name", "foo", "--crate-type", "lib", "-C", "incremental=", "src/lib.rs"],
            vec!["--crate-name", "foo", "--crate-type", "lib", "-Cincremental=", "src/lib.rs"],
            vec!["--crate-name", "foo", "--crate-type", "lib", "--codegen=incremental=", "src/lib.rs"],
        ] {
            let args = s(&unstripped_case);
            assert_eq!(
                strip_incremental_codegen_args(&args),
                None,
                "must not strip bare/empty incremental flag: {args:?}"
            );
            assert!(
                matches!(
                    classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]),
                    Classification::LocalOnly {
                        reason: "unsupported codegen flag",
                        ..
                    }
                ),
                "expected LocalOnly for {args:?}"
            );
        }

        // 4. Preserves `-Cincremental=/tmp/inc` when it is the value of a two-arg flag or after `--`.
        let spoofed_only = s(&[
            "--crate-name",
            "foo",
            "--cfg",
            "-Cincremental=/tmp/inc",
            "--",
            "-C",
            "incremental=/tmp/inc",
        ]);
        assert_eq!(strip_incremental_codegen_args(&spoofed_only), None);

        let mixed_with_spoof_and_double_dash = s(&[
            "--crate-name",
            "foo",
            "--cfg",
            "-Cincremental=/tmp/inc",
            "-C",
            "incremental=/tmp/real",
            "src/lib.rs",
            "--",
            "-C",
            "incremental=/tmp/post",
        ]);
        assert_eq!(
            strip_incremental_codegen_args(&mixed_with_spoof_and_double_dash),
            Some(s(&[
                "--crate-name",
                "foo",
                "--cfg",
                "-Cincremental=/tmp/inc",
                "src/lib.rs",
                "--",
                "-C",
                "incremental=/tmp/post",
            ]))
        );

        // 5. Strips CLI `-C incremental=/tmp/inc` when `@args.rsp` is present and when clippy's
        //    leading `"rustc"` arg is present.
        let with_rsp = s(&[
            "--crate-name",
            "foo",
            "@args.rsp",
            "-C",
            "incremental=/tmp/inc",
            "src/lib.rs",
        ]);
        assert_eq!(
            strip_incremental_codegen_args(&with_rsp),
            Some(s(&["--crate-name", "foo", "@args.rsp", "src/lib.rs"]))
        );

        let clippy_args = s(&[
            "rustc",
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "incremental=/tmp/inc",
            "src/lib.rs",
        ]);
        assert_eq!(
            strip_incremental_codegen_args(&clippy_args),
            Some(s(&[
                "rustc",
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "src/lib.rs",
            ]))
        );
    }

    #[test]
    fn classify_strips_valid_diagnostic_width_and_rejects_invalid() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        let base = s(&[
            "--crate-name",
            "cfg_if",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "--out-dir",
            "target/release/deps",
            "src/lib.rs",
        ]);
        let eq_80 = s(&[
            "--crate-name",
            "cfg_if",
            "--diagnostic-width=80",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "--out-dir",
            "target/release/deps",
            "src/lib.rs",
        ]);
        let sep_180 = s(&[
            "--crate-name",
            "cfg_if",
            "--diagnostic-width",
            "180",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "--out-dir",
            "target/release/deps",
            "src/lib.rs",
        ]);

        let c_base = match classify_rustc_args(&base, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => c,
            other => panic!("expected RemoteEligible for base, got {other:?}"),
        };
        let c_eq = match classify_rustc_args(&eq_80, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => c,
            other => panic!("expected RemoteEligible for --diagnostic-width=80, got {other:?}"),
        };
        let c_sep = match classify_rustc_args(&sep_180, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(c) => c,
            other => panic!("expected RemoteEligible for --diagnostic-width 180, got {other:?}"),
        };

        assert_eq!(c_eq.normalized_args, c_base.normalized_args);
        assert_eq!(c_sep.normalized_args, c_base.normalized_args);
        assert!(
            !c_eq
                .normalized_args
                .iter()
                .any(|a| a.starts_with("--diagnostic-width")),
            "normalized_args must not contain --diagnostic-width: {:?}",
            c_eq.normalized_args
        );

        for bad in [
            s(&[
                "--crate-name",
                "cfg_if",
                "--diagnostic-width=0",
                "--crate-type",
                "lib",
                "--out-dir",
                "target/release/deps",
                "src/lib.rs",
            ]),
            s(&[
                "--crate-name",
                "cfg_if",
                "--diagnostic-width=abc",
                "--crate-type",
                "lib",
                "--out-dir",
                "target/release/deps",
                "src/lib.rs",
            ]),
            s(&[
                "--crate-name",
                "cfg_if",
                "--crate-type",
                "lib",
                "--out-dir",
                "target/release/deps",
                "src/lib.rs",
                "--diagnostic-width",
            ]),
        ] {
            match classify_rustc_args(&bad, cwd, Some(cwd), None, None, &[]) {
                Classification::LocalOnly { .. } => {}
                other => panic!("expected LocalOnly for invalid {bad:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn classify_cdylib_and_mixed_rlib_cdylib_remote_linkable_and_rpath_prefer_dynamic_guards() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        for ct in ["cdylib", "rlib,cdylib", "cdylib,rlib", "lib,cdylib"] {
            let args = s(&["--crate-name", "cdy", "--crate-type", ct, "src/lib.rs"]);
            match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
                Classification::RemoteLinkable {
                    remote,
                    shardable_fallback: Some(_),
                    ..
                } => {
                    assert_eq!(remote.remote_link_kind, RemoteLinkKind::Cdylib, "crate-type={ct}");
                    assert_eq!(remote.crate_time_kind, CrateTimeKind::Lib, "crate-type={ct}");
                }
                other => panic!("expected RemoteLinkable for crate-type={ct}, got {other:?}"),
            }
        }

        for extra_args in [
            s(&["--crate-name", "c1", "--crate-type", "cdylib,bin", "src/lib.rs"]),
            s(&["--crate-name", "c2", "--crate-type", "cdylib,dylib", "src/lib.rs"]),
            s(&["--crate-name", "c3", "--crate-type", "cdylib,staticlib", "src/lib.rs"]),
            s(&["--crate-name", "c4", "--test", "--crate-type", "cdylib", "src/lib.rs"]),
        ] {
            let class = classify_rustc_args(&extra_args, cwd, Some(cwd), None, None, &[]);
            assert!(
                !matches!(class, Classification::RemoteLinkable { .. }),
                "expected NOT RemoteLinkable for {extra_args:?}, got {class:?}"
            );
        }

        for flag_args in [
            vec!["--crate-name", "cdy", "--crate-type", "cdylib", "-C", "rpath", "src/lib.rs"],
            vec!["--crate-name", "cdy", "--crate-type", "cdylib", "-Crpath=yes", "src/lib.rs"],
            vec![
                "--crate-name",
                "cdy",
                "--crate-type",
                "cdylib",
                "--codegen=rpath=on",
                "src/lib.rs",
            ],
        ] {
            let args = s(&flag_args);
            match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
                Classification::ShardableLocalLink(_) => {}
                other => panic!("expected ShardableLocalLink for {flag_args:?}, got {other:?}"),
            }
        }

        // Last-wins `-C rpath=yes -C rpath=no` stays RemoteLinkable.
        let rpath_off_args = s(&[
            "--crate-name",
            "cdy",
            "--crate-type",
            "cdylib",
            "-C",
            "rpath=yes",
            "-Crpath=no",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&rpath_off_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: Some(_),
                ..
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Cdylib);
            }
            other => panic!("expected RemoteLinkable for rpath last-wins no, got {other:?}"),
        }

        // `-C prefer-dynamic` disqualifies remote linking on cdylib...
        let pd_cdylib = s(&[
            "--crate-name",
            "cdy",
            "--crate-type",
            "cdylib",
            "-C",
            "prefer-dynamic",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pd_cdylib, cwd, Some(cwd), None, None, &[]) {
            Classification::ShardableLocalLink(_) => {}
            other => panic!("expected ShardableLocalLink for cdylib -C prefer-dynamic, got {other:?}"),
        }

        // ...and prevents `--crate-type lib` from classifying as RemoteEligible.
        let pd_lib = s(&[
            "--crate-name",
            "mylib",
            "--crate-type",
            "lib",
            "--codegen=prefer_dynamic=yes",
            "src/lib.rs",
        ]);
        let pd_lib_class = classify_rustc_args(&pd_lib, cwd, Some(cwd), None, None, &[]);
        assert!(
            !matches!(pd_lib_class, Classification::RemoteEligible(_)),
            "expected --crate-type lib -C prefer-dynamic not RemoteEligible, got {pd_lib_class:?}"
        );

        // Last-wins `-C prefer-dynamic=yes -C prefer-dynamic=no` restores eligibility.
        let pd_cdylib_off = s(&[
            "--crate-name",
            "cdy",
            "--crate-type",
            "cdylib",
            "-C",
            "prefer-dynamic=yes",
            "--codegen=prefer-dynamic=no",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pd_cdylib_off, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Cdylib);
            }
            other => panic!("expected RemoteLinkable for prefer-dynamic last-wins no, got {other:?}"),
        }

        let pd_lib_off = s(&[
            "--crate-name",
            "mylib",
            "--crate-type",
            "lib",
            "-Cprefer-dynamic=yes",
            "-C",
            "prefer-dynamic=no",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pd_lib_off, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteEligible(_) => {}
            other => panic!("expected RemoteEligible for lib prefer-dynamic last-wins no, got {other:?}"),
        }

        // Cargo always passes `-C prefer-dynamic` on `--crate-type proc-macro`; keep ProcMacro RemoteLinkable.
        let pd_proc_macro = s(&[
            "--crate-name",
            "my_macros",
            "--crate-type",
            "proc-macro",
            "--emit=dep-info,link",
            "-C",
            "prefer-dynamic",
            "--extern",
            "proc_macro",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&pd_proc_macro, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::ProcMacro);
            }
            other => panic!("expected RemoteLinkable for proc-macro with -C prefer-dynamic, got {other:?}"),
        }
    }

    #[test]
    fn wasm32_remote_link_disqualifies_link_arg_and_linker_but_allows_lto_and_strip() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        let eligible_args = s(&[
            "--crate-name",
            "fuel_core_wasm_executor",
            "--crate-type",
            "bin",
            "--target",
            "wasm32-unknown-unknown",
            "-C",
            "lto=true",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=1",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
            "src/main.rs",
        ]);
        match classify_rustc_args(&eligible_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Bin);
                assert_eq!(
                    remote.target_triple.as_deref(),
                    Some("wasm32-unknown-unknown")
                );
            }
            other => panic!("expected RemoteLinkable for wasm32 bin, got {other:?}"),
        }

        for disqualifying in [
            vec![
                "--crate-name",
                "w",
                "--crate-type",
                "bin",
                "--target",
                "wasm32-unknown-unknown",
                "-C",
                "link-arg=-s",
                "src/main.rs",
            ],
            vec![
                "--crate-name",
                "w",
                "--crate-type",
                "bin",
                "-C",
                "link-arg=-s",
                "--target",
                "wasm32-unknown-unknown",
                "src/main.rs",
            ],
            vec![
                "--crate-name",
                "w",
                "--crate-type",
                "bin",
                "-C",
                "link-args=--export=foo",
                "--target",
                "wasm32-unknown-unknown",
                "src/main.rs",
            ],
            vec![
                "--crate-name",
                "w",
                "--crate-type",
                "bin",
                "-C",
                "linker=cc",
                "--target",
                "wasm32-unknown-unknown",
                "src/main.rs",
            ],
            vec![
                "--crate-name",
                "w",
                "--crate-type",
                "bin",
                "-C",
                "link-self-contained=no",
                "--target",
                "wasm32-unknown-unknown",
                "src/main.rs",
            ],
        ] {
            let args = s(&disqualifying);
            let class = classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]);
            assert!(
                !matches!(class, Classification::RemoteLinkable { .. }),
                "expected remote linking disqualified for {disqualifying:?}, got {class:?}"
            );
        }
    }

    #[test]
    fn path_to_unix_rel_string_and_push_remap_emit_forward_slashes() {
        let rel = PathBuf::from("crates").join("sub").join("lib.rs");
        assert_eq!(path_to_unix_rel_string(&rel), "crates/sub/lib.rs");

        let parent_rel = PathBuf::from("..").join("shared").join("mod.rs");
        assert_eq!(path_to_unix_rel_string(&parent_rel), "../shared/mod.rs");

        let mut args = Vec::new();
        let from_abs = PathBuf::from("ws").join("crates").join("foo");
        let root = PathBuf::from("ws");
        push_remap_for_root(
            &mut args,
            &from_abs,
            r"/__shardc__/ws/crates/foo\",
            &root,
            "/__shardc__/ws",
        );
        assert_eq!(
            args,
            vec![
                "--remap-path-prefix",
                r"/__shardc__/ws/crates/foo=/__shardc__/ws/crates/foo\",
            ]
        );

        let mut args2 = Vec::new();
        let root_sub = PathBuf::from("ws").join("crates").join("foo");
        let from_parent = PathBuf::from("ws");
        push_remap_for_root(
            &mut args2,
            &from_parent,
            r"/__shardc__/src\",
            &root_sub,
            "/__shardc__/ws",
        );
        assert_eq!(
            args2,
            vec![
                "--remap-path-prefix",
                "/__shardc__/ws=/__shardc__/src/crates/foo",
            ]
        );

        assert!(!is_safe_link_lib_name(r"foo\bar"));
    }

    #[test]
    fn classify_windows_msvc_static_lib_resolves_dot_lib_and_fallback_dot_a() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let target_dir = cwd.join("target");
        let native_dir = target_dir.join("debug/build/pkg/out");
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(native_dir.join("foo.lib"), b"coff lib").unwrap();
        fs::write(native_dir.join("libbar.a"), b"gnu ar").unwrap();
        fs::write(native_dir.join("BAZ.LIB"), b"verbatim upper").unwrap();

        let native_arg = format!("native={}", native_dir.display());
        let out_dir = target_dir.join("debug/deps");
        fs::create_dir_all(&out_dir).unwrap();
        let out_dir_str = out_dir.display().to_string();

        // 1. Resolves `.lib`, fallback `lib<name>.a`, and case-insensitive `+verbatim`.
        let ok_args = s(&[
            "--crate-name",
            "win_consumer",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "--target",
            "x86_64-pc-windows-msvc",
            "--out-dir",
            &out_dir_str,
            "-L",
            &native_arg,
            "-l",
            "static=foo",
            "-l",
            "static=bar",
            "-l",
            "static:+verbatim=baz.lib",
            "src/lib.rs",
        ]);
        match classify_rustc_args(&ok_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteEligible(c) => {
                assert!(c.verbatim_static_files.contains(&"BAZ.LIB".to_string()));
                assert!(c.verbatim_static_files.contains(&"baz.lib".to_string()));
            }
            other => panic!("expected RemoteEligible for Windows static libs, got {other:?}"),
        }

        // 2. Missing static lib on Windows falls back to LocalOnly.
        let missing_args = s(&[
            "--crate-name",
            "win_consumer",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "--target",
            "x86_64-pc-windows-msvc",
            "--out-dir",
            &out_dir_str,
            "-L",
            &native_arg,
            "-l",
            "static=missing_lib",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&missing_args, cwd, Some(cwd), None, Some(&target_dir), &[]),
            Classification::LocalOnly { .. }
        ));

        // 3. Remote-linkable bin with resolved `.lib` does not mark requires_external_native_linking.
        let bin_args = s(&[
            "--crate-name",
            "win_bin",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--target",
            "x86_64-pc-windows-msvc",
            "--out-dir",
            &out_dir_str,
            "-L",
            &native_arg,
            "-l",
            "static=foo",
            "src/main.rs",
        ]);
        match classify_rustc_args(&bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(!remote.requires_external_native_linking);
            }
            other => panic!("expected RemoteLinkable with resolved .lib, got {other:?}"),
        }
    }

    #[test]
    fn classify_windows_msvc_link_args_uses_msvc_validator_and_standard_win32_libs() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        // 1. Valid MSVC link-arg flags and standard Win32 runtime libs stay RemoteLinkable
        //    without setting requires_external_native_linking.
        let ok_args = s(&[
            "--crate-name",
            "win_app",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--target",
            "x86_64-pc-windows-msvc",
            "-C",
            "link-arg=/STACK:8388608",
            "-C",
            "link-args=/SUBSYSTEM:CONSOLE /NXCOMPAT",
            "-l",
            "kernel32",
            "-l",
            "dylib=ws2_32",
            "src/main.rs",
        ]);
        match classify_rustc_args(&ok_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(!remote.requires_external_native_linking);
                assert!(remote.normalized_args.contains(&"link-arg=/STACK:8388608".to_string()));
                assert!(remote.normalized_args.contains(&"link-args=/SUBSYSTEM:CONSOLE /NXCOMPAT".to_string()));
            }
            other => panic!("expected RemoteLinkable for valid MSVC link-args, got {other:?}"),
        }

        // 2. Disallowed MSVC link-arg tokens disqualify remote linking -> ShardableLocalLink.
        for bad_flag in [
            "link-arg=/LIBPATH:C:\\foo",
            "link-arg=@rsp",
            "link-arg=/DELAYLOAD:foo.dll",
            "link-arg=-fuse-ld=lld",
            "link-args=",
            "link-args=-fuse-ld=lld",
        ] {
            let bad_args = s(&[
                "--crate-name",
                "win_app",
                "--crate-type",
                "bin",
                "--emit=dep-info,link",
                "--target",
                "x86_64-pc-windows-msvc",
                "-C",
                bad_flag,
                "src/main.rs",
            ]);
            match classify_rustc_args(&bad_args, cwd, Some(cwd), None, None, &[]) {
                Classification::ShardableLocalLink(_) => {}
                other => panic!(
                    "expected ShardableLocalLink (disqualified remote link) for {bad_flag:?}, got {other:?}"
                ),
            }
        }

        // 3. Non-standard external library `-l custom_ext` marks requires_external_native_linking.
        let ext_args = s(&[
            "--crate-name",
            "win_ext",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--target",
            "x86_64-pc-windows-msvc",
            "-l",
            "custom_ext",
            "src/main.rs",
        ]);
        match classify_rustc_args(&ext_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.requires_external_native_linking);
            }
            other => panic!("expected RemoteLinkable with requires_external_native_linking, got {other:?}"),
        }
    }

    #[test]
    fn external_bare_l_dir_with_only_native_libs_allows_remote_rlib_and_records_external_native_dir() {
        let proj_dir = TempDir::new().unwrap();
        let cwd = proj_dir.path();
        let target_dir = cwd.join("target");
        let ext_temp = TempDir::new().unwrap();
        let ext_dir = ext_temp.path();
        fs::write(ext_dir.join("libLLVMCore.a"), b"").unwrap();
        fs::write(ext_dir.join("libLLVM-23.so"), b"").unwrap();
        fs::write(ext_dir.join("LLVMPolly.so"), b"").unwrap();
        fs::create_dir(ext_dir.join("cmake")).unwrap();

        let ext_dir_str = ext_dir.to_str().unwrap();
        let ext_dir_norm = lexical_normalize(ext_dir);

        let lib_args = s(&[
            "--crate-name",
            "reth_jit",
            "--crate-type",
            "lib",
            "-L",
            ext_dir_str,
            "src/lib.rs",
        ]);
        match classify_rustc_args(&lib_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteEligible(remote) => {
                assert!(remote.external_native_search_dirs.contains(&ext_dir_norm));
                assert!(!remote.requires_external_native_linking);
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains(ext_dir_str))
                );
            }
            other => panic!("expected RemoteEligible for lib with native-only -L dir, got {other:?}"),
        }

        let bin_args = s(&[
            "--crate-name",
            "reth",
            "--crate-type",
            "bin",
            "-L",
            ext_dir_str,
            "src/main.rs",
        ]);
        match classify_rustc_args(&bin_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(remote.external_native_search_dirs.contains(&ext_dir_norm));
                assert!(remote.requires_external_native_linking);
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains(ext_dir_str))
                );
            }
            other => panic!("expected RemoteLinkable for bin with native-only -L dir, got {other:?}"),
        }
    }

    #[test]
    fn external_bare_l_dir_with_rlib_rmeta_hashed_dylib_or_missing_stays_local_only() {
        let proj_dir = TempDir::new().unwrap();
        let cwd = proj_dir.path();
        let target_dir = cwd.join("target");

        // 1. Nonexistent directory.
        let missing_dir = proj_dir.path().join("nonexistent_ext_dir");
        let missing_args = s(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "-L",
            missing_dir.to_str().unwrap(),
            "src/lib.rs",
        ]);
        match classify_rustc_args(&missing_args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::LocalOnly { reason, .. } => {
                assert_eq!(reason, "external -L dir");
            }
            other => panic!("expected LocalOnly for missing external -L dir, got {other:?}"),
        }

        // 2. Directories containing Rust crate artifacts or toolchain dylibs.
        for artifact in [
            "libfoo-0123456789abcdef.rlib",
            "libfoo-0123456789abcdef.rmeta",
            "libfoo_macro-0123456789abcdef.so",
            "librustc_driver.so",
        ] {
            let ext_temp = TempDir::new().unwrap();
            let ext_dir = ext_temp.path();
            fs::write(ext_dir.join(artifact), b"").unwrap();
            let args = s(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "-L",
                ext_dir.to_str().unwrap(),
                "src/lib.rs",
            ]);
            match classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
                Classification::LocalOnly { reason, .. } => {
                    assert_eq!(reason, "external -L dir", "unexpected reason for {artifact}");
                }
                other => {
                    panic!("expected LocalOnly for external -L dir with {artifact}, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn duplicate_bare_external_native_only_search_dir_classified_remote() {
        let proj_dir = TempDir::new().unwrap();
        let cwd = proj_dir.path();
        let target_dir = cwd.join("target");
        let ext_temp = TempDir::new().unwrap();
        let ext_dir = ext_temp.path();
        fs::write(ext_dir.join("libz.so"), b"").unwrap();

        let ext_dir_str = ext_dir.to_str().unwrap();
        let ext_dir_norm = lexical_normalize(ext_dir);

        let args = s(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "lib",
            "-L",
            ext_dir_str,
            "-L",
            ext_dir_str,
            "src/lib.rs",
        ]);
        match classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::RemoteEligible(remote) => {
                assert_eq!(remote.external_native_search_dirs, vec![ext_dir_norm]);
                assert!(
                    !remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains(ext_dir_str))
                );
            }
            other => panic!("expected RemoteEligible for duplicate native-only -L dir, got {other:?}"),
        }
    }

    #[test]
    fn native_then_bare_external_dir_with_rlib_still_local_only() {
        let proj_dir = TempDir::new().unwrap();
        let cwd = proj_dir.path();
        let target_dir = cwd.join("target");
        let ext_temp = TempDir::new().unwrap();
        let ext_dir = ext_temp.path();
        fs::write(ext_dir.join("libfoo-0123456789abcdef.rlib"), b"").unwrap();

        let ext_dir_str = ext_dir.to_str().unwrap();
        let native_flag = format!("native={ext_dir_str}");

        let args = s(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "lib",
            "-L",
            &native_flag,
            "-L",
            ext_dir_str,
            "src/lib.rs",
        ]);
        match classify_rustc_args(&args, cwd, Some(cwd), None, Some(&target_dir), &[]) {
            Classification::LocalOnly { reason, .. } => {
                assert_eq!(reason, "external -L dir");
            }
            other => panic!(
                "expected LocalOnly when -L native=<dir_with_rlib> is followed by bare -L <dir_with_rlib>, got {other:?}"
            ),
        }
    }

    #[test]
    fn linker_plugin_lto_linux_bin_test_cdylib_remote_linkable_and_others_local_only() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        for (args, expected_kind) in [
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "linker-plugin-lto",
                    "src/main.rs",
                ]),
                RemoteLinkKind::Bin,
            ),
            (
                s(&[
                    "--test",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-Clinker-plugin-lto=yes",
                    "tests/it.rs",
                ]),
                RemoteLinkKind::Test,
            ),
            (
                s(&[
                    "--crate-type",
                    "cdylib",
                    "--target",
                    "aarch64-unknown-linux-gnu",
                    "--codegen=linker_plugin_lto=on",
                    "src/lib.rs",
                ]),
                RemoteLinkKind::Cdylib,
            ),
        ] {
            match classify_driver_args_for_host_with_sysroot(
                &args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                Some("x86_64-unknown-linux-gnu"),
                false,
                None,
            ) {
                Classification::RemoteLinkable {
                    remote,
                    shardable_fallback: None,
                    ..
                } => {
                    assert_eq!(remote.remote_link_kind, expected_kind);
                    assert!(remote.linker_plugin_lto);
                }
                other => panic!("expected RemoteLinkable for {args:?}, got {other:?}"),
            }
        }

        for local_args in [
            s(&[
                "--crate-type",
                "proc-macro",
                "--target",
                "x86_64-unknown-linux-gnu",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "x86_64-pc-windows-msvc",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "wasm32-unknown-unknown",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "--target",
                "x86_64-unknown-linux-musl",
                "-C",
                "linker-plugin-lto",
                "src/main.rs",
            ]),
        ] {
            assert!(
                matches!(
                    classify_driver_args_for_host_with_sysroot(
                        &local_args,
                        cwd,
                        Some(cwd),
                        None,
                        None,
                        &[],
                        Some("x86_64-unknown-linux-gnu"),
                        false,
                        None,
                    ),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for {local_args:?}"
            );
        }
    }

    #[test]
    fn strips_verified_sysroot_gcc_ld_b_and_rejects_unverified_b() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let sysroot = cwd.join("toolchain");
        let gcc_ld = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld");
        fs::create_dir_all(&gcc_ld).unwrap();
        let gcc_ld_str = gcc_ld.to_string_lossy().to_string();

        // 1. 1-token -B<sysroot>/.../gcc-ld, 2-token -B <path>, and inside -C link-args="..."
        for args in [
            s(&[
                "--crate-type",
                "bin",
                "-C",
                &format!("link-arg=-B{gcc_ld_str}"),
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "link-arg=-B",
                "-C",
                &format!("link-arg={gcc_ld_str}"),
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                &format!("link-args=-B {gcc_ld_str} -Wl,-z,relro"),
                "src/main.rs",
            ]),
        ] {
            assert!(args_contain_link_arg_b(&args, cwd));
            match classify_driver_args_for_host_with_sysroot(
                &args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                Some("x86_64-unknown-linux-gnu"),
                false,
                Some(&sysroot),
            ) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert!(
                        !remote.normalized_args.iter().any(|a| a.contains("-B")),
                        "expected -B to be stripped from {:?}",
                        remote.normalized_args
                    );
                }
                other => panic!("expected RemoteLinkable for {args:?}, got {other:?}"),
            }
        }

        // 2. Rejects -B when rustc_sysroot == None, arbitrary -B/usr/bin, wrong suffix, and dangling -B at EOF.
        let verified_1tok = s(&[
            "--crate-type",
            "bin",
            "-C",
            &format!("link-arg=-B{gcc_ld_str}"),
            "src/main.rs",
        ]);
        assert!(matches!(
            classify_driver_args_for_host_with_sysroot(
                &verified_1tok,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                Some("x86_64-unknown-linux-gnu"),
                false,
                None,
            ),
            Classification::ShardableLocalLink(_)
        ));

        let wrong_suffix = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/other");
        fs::create_dir_all(&wrong_suffix).unwrap();
        let bad_cases = vec![
            s(&["--crate-type", "bin", "-C", "link-arg=-B/usr/bin", "src/main.rs"]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                &format!("link-arg=-B{}", wrong_suffix.display()),
                "src/main.rs",
            ]),
            s(&["--crate-type", "bin", "-C", "link-arg=-B", "src/main.rs"]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "link-arg=-B",
                "-C",
                "link-arg=-fuse-ld=lld",
                "src/main.rs",
            ]),
        ];
        for bad in bad_cases {
            assert!(
                matches!(
                    classify_driver_args_for_host_with_sysroot(
                        &bad,
                        cwd,
                        Some(cwd),
                        None,
                        None,
                        &[],
                        Some("x86_64-unknown-linux-gnu"),
                        false,
                        Some(&sysroot),
                    ),
                    Classification::ShardableLocalLink(_)
                ),
                "expected ShardableLocalLink (disqualified) for {bad:?}"
            );
        }

        // 3. Rejects symlink escape outside sysroot.
        #[cfg(unix)]
        {
            let outside = cwd.join("outside_bin");
            fs::create_dir_all(&outside).unwrap();
            let esc_sysroot = cwd.join("esc_sysroot");
            let esc_bin = esc_sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/bin");
            fs::create_dir_all(&esc_bin).unwrap();
            let esc_gcc_ld = esc_bin.join("gcc-ld");
            std::os::unix::fs::symlink(&outside, &esc_gcc_ld).unwrap();
            let esc_args = s(&[
                "--crate-type",
                "bin",
                "-C",
                &format!("link-arg=-B{}", esc_gcc_ld.display()),
                "src/main.rs",
            ]);
            assert!(matches!(
                classify_driver_args_for_host_with_sysroot(
                    &esc_args,
                    cwd,
                    Some(cwd),
                    None,
                    None,
                    &[],
                    Some("x86_64-unknown-linux-gnu"),
                    false,
                    Some(&esc_sysroot),
                ),
                Classification::ShardableLocalLink(_)
            ));
        }
    }

    #[test]
    fn strips_thinlto_wl_flags_all_forms_and_rejects_malformed() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let sysroot = cwd.join("toolchain");
        let gcc_ld = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld");
        fs::create_dir_all(&gcc_ld).unwrap();
        let gcc_ld_str = gcc_ld.to_string_lossy().to_string();

        // 1. Fully stripped forms + -C linker=clang-22
        let full_strip_args = s(&[
            "--crate-type",
            "bin",
            "-C",
            "linker=clang-22",
            "-C",
            "linker-plugin-lto",
            "-C",
            "link-arg=-Wl,--thinlto-jobs=16",
            "-C",
            "link-arg=-Wl,--thinlto-cache-dir=/tmp/c",
            "-C",
            "link-arg=-Wl,--thinlto-cache-policy=cache_size_bytes=8g",
            "-C",
            "link-arg=-Wl,--thinlto-jobs,16",
            "-C",
            "link-arg=-Wl,--thinlto-jobs",
            "-C",
            "link-arg=-Wl,16",
            "src/main.rs",
        ]);
        match classify_driver_args_for_host_with_sysroot(
            &full_strip_args,
            cwd,
            Some(cwd),
            None,
            None,
            &[],
            Some("x86_64-unknown-linux-gnu"),
            false,
            Some(&sysroot),
        ) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback: None,
                ..
            } => {
                assert!(remote.linker_plugin_lto);
                assert!(!remote.normalized_args.iter().any(|a| a.contains("clang-22")));
                assert!(!remote.normalized_args.iter().any(|a| a.contains("thinlto")));
                assert!(!remote.normalized_args.iter().any(|a| a.contains("-Wl,16")));
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        // 2. Mixed -Wl,--as-needed,--thinlto-jobs=16,-z,relro -> ReplaceValue
        let mixed_wl = s(&[
            "--crate-type",
            "bin",
            "-C",
            "linker-plugin-lto",
            "-C",
            "link-arg=-Wl,--as-needed,--thinlto-jobs=16,-z,relro",
            "src/main.rs",
        ]);
        match classify_driver_args_for_host_with_sysroot(
            &mixed_wl,
            cwd,
            Some(cwd),
            None,
            None,
            &[],
            Some("x86_64-unknown-linux-gnu"),
            false,
            Some(&sysroot),
        ) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(
                    remote
                        .normalized_args
                        .iter()
                        .any(|a| a == "link-arg=-Wl,--as-needed,-z,relro"),
                    "unexpected normalized_args: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        // 3. Mixed -C link-args="-fuse-ld=lld -B<sysroot>/.../gcc-ld -Wl,--thinlto-jobs=16 -Wl,-z,relro"
        let mixed_link_args = s(&[
            "--crate-type",
            "bin",
            "-C",
            "linker-plugin-lto",
            "-C",
            &format!("link-args=-fuse-ld=lld -B{gcc_ld_str} -Wl,--thinlto-jobs=16 -Wl,-z,relro"),
            "src/main.rs",
        ]);
        match classify_driver_args_for_host_with_sysroot(
            &mixed_link_args,
            cwd,
            Some(cwd),
            None,
            None,
            &[],
            Some("x86_64-unknown-linux-gnu"),
            false,
            Some(&sysroot),
        ) {
            Classification::RemoteLinkable { remote, .. } => {
                assert!(
                    remote
                        .normalized_args
                        .iter()
                        .any(|a| a == "link-args=-Wl,-z,relro"),
                    "unexpected normalized_args: {:?}",
                    remote.normalized_args
                );
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }

        // 4. Rejects malformed thinlto flags (with linker-plugin-lto -> LocalOnly because disqualified & shardable_fallback=None).
        for malformed in [
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "link-arg=-Wl,--thinlto-jobs=",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "link-arg=-Wl,-z,--thinlto-jobs=16",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "link-arg=-Wl,--thinlto-jobs=16,-T,evil.ld",
                "src/main.rs",
            ]),
            s(&[
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "link-arg=-Wl,--thinlto-cache-dir",
                "src/main.rs",
            ]),
        ] {
            assert!(
                matches!(
                    classify_driver_args_for_host_with_sysroot(
                        &malformed,
                        cwd,
                        Some(cwd),
                        None,
                        None,
                        &[],
                        Some("x86_64-unknown-linux-gnu"),
                        false,
                        Some(&sysroot),
                    ),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for malformed {malformed:?}"
            );
        }
    }

    #[test]
    fn transparent_thinlto_eligibility_matrix() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();

        let classify_linux = |args: &[String], default_target: Option<&str>| {
            classify_driver_args_for_host_with_sysroot(
                args,
                cwd,
                Some(cwd),
                None,
                None,
                &[],
                default_target,
                false,
                None,
            )
        };

        // 1. Eligible bin with explicit --target, default native host without --target,
        //    --test, and last-flag-wins (-C lto=fat -C lto=thin).
        for (args, default_target, expected_kind) in [
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "src/main.rs",
                ]),
                Some("x86_64-unknown-linux-gnu"),
                RemoteLinkKind::Bin,
            ),
            (
                s(&["--crate-type", "bin", "-C", "lto=thin", "src/main.rs"]),
                Some("aarch64-unknown-linux-gnu"),
                RemoteLinkKind::Bin,
            ),
            (
                // Native Linux host without explicit `--target` (`native_host_default_target_triple() == None`);
                // target triple is resolved from `toolchain.host_triple` and validated by `select_request_thinlto_mode`.
                s(&["--crate-type", "bin", "-C", "lto=thin", "src/main.rs"]),
                None,
                RemoteLinkKind::Bin,
            ),
            (
                s(&["--test", "-Clto=thin", "tests/it.rs"]),
                Some("x86_64-unknown-linux-gnu"),
                RemoteLinkKind::Test,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "-C",
                    "lto=fat",
                    "--codegen=lto=thin",
                    "src/main.rs",
                ]),
                Some("x86_64-unknown-linux-gnu"),
                RemoteLinkKind::Bin,
            ),
        ] {
            match classify_linux(&args, default_target) {
                Classification::RemoteLinkable { remote, .. } => {
                    assert_eq!(remote.remote_link_kind, expected_kind);
                    assert!(
                        remote.transparent_thinlto_eligible_args,
                        "expected transparent_thinlto_eligible_args for {args:?}"
                    );
                    assert!(
                        !remote.linker_plugin_lto,
                        "transparent -C lto=thin must not set linker_plugin_lto: {args:?}"
                    );
                    assert!(
                        remote.normalized_args.iter().any(|a| a.contains("lto=thin")),
                        "must preserve literal lto=thin in normalized_args: {:?}",
                        remote.normalized_args
                    );
                }
                other => panic!("expected RemoteLinkable for {args:?}, got {other:?}"),
            }
        }

        // 2. Disqualified RemoteLinkable / RemoteEligible targets & flags must be false
        //    (and preserve -C lto=thin untouched).
        for (args, expected_remote_linkable) in [
            (
                s(&[
                    "--crate-type",
                    "cdylib",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "src/lib.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=fat",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "linker-plugin-lto",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "-C",
                    "instrument-coverage",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "-Z",
                    "codegen-backend=cranelift",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "bin",
                    "--target",
                    "aarch64-apple-darwin",
                    "-C",
                    "lto=thin",
                    "src/main.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "proc-macro",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "src/lib.rs",
                ]),
                true,
            ),
            (
                s(&[
                    "--crate-type",
                    "rlib",
                    "--target",
                    "x86_64-unknown-linux-gnu",
                    "-C",
                    "lto=thin",
                    "src/lib.rs",
                ]),
                false,
            ),
        ] {
            match classify_linux(&args, Some("x86_64-unknown-linux-gnu")) {
                Classification::RemoteLinkable { remote, .. } if expected_remote_linkable => {
                    assert!(
                        !remote.transparent_thinlto_eligible_args,
                        "expected ineligible for {args:?}"
                    );
                }
                Classification::RemoteEligible(remote) if !expected_remote_linkable => {
                    assert!(!remote.transparent_thinlto_eligible_args);
                }
                other => panic!("unexpected classification for {args:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn derive_target_root_from_out_dir_handles_new_build_dir_layout_and_classic() {
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/repo/target/shardc/release/build/rquickjs-macro/532ce5775b25f75f/out"
            )),
            Some(PathBuf::from("/repo/target/shardc/release"))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/repo/target/x86_64-unknown-linux-gnu/release/build/foo/0123456789abcdef/out"
            )),
            Some(PathBuf::from(
                "/repo/target/x86_64-unknown-linux-gnu/release"
            ))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new("/repo/target/release/deps")),
            Some(PathBuf::from("/repo/target/release"))
        );
        // Root-escape guard: never return Some("/")
        assert_eq!(
            derive_target_root_from_out_dir(Path::new("/build/pkg/532ce5775b25f75f/out")),
            Some(PathBuf::from("/build/pkg/532ce5775b25f75f"))
        );
        // Non-hex hash guard
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/repo/target/release/build/pkg/not-a-hex-hash!!/out"
            )),
            Some(PathBuf::from(
                "/repo/target/release/build/pkg/not-a-hex-hash!!"
            ))
        );
        // Short hash guard (< 8 hex chars)
        assert_eq!(
            derive_target_root_from_out_dir(Path::new("/repo/target/release/build/pkg/dead/out")),
            Some(PathBuf::from("/repo/target/release/build/pkg/dead"))
        );
    }

    #[test]
    fn classify_proc_macro_new_build_dir_layout_keeps_sibling_native_dir_in_target() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let profile_root = lexical_normalize(&cwd.join("target").join("shardc").join("release"));
        let out_dir = profile_root
            .join("build")
            .join("rquickjs-macro")
            .join("532ce5775b25f75f")
            .join("out");
        let native_dir = profile_root
            .join("build")
            .join("rquickjs-sys")
            .join("01a66baf870cb78c")
            .join("out");

        let out_dir_str = out_dir.to_string_lossy().into_owned();
        let native_flag = format!("native={}", native_dir.display());
        let args = s(&[
            "--crate-name",
            "rquickjs_macro",
            "--crate-type",
            "proc-macro",
            "--out-dir",
            &out_dir_str,
            "-L",
            &native_flag,
            "src/lib.rs",
        ]);

        match classify_rustc_args(&args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable { remote, .. } => {
                assert_eq!(remote.derived_target_root, Some(profile_root));
                assert!(!remote.requires_external_native_linking);
                assert!(remote.external_native_search_dirs.is_empty());
                assert!(
                    remote.native_search_dirs.iter().any(|d| d.path == native_dir),
                    "expected sibling native dir in native_search_dirs: {:?}",
                    remote.native_search_dirs
                );
            }
            other => panic!("expected RemoteLinkable, got {other:?}"),
        }
    }

    #[test]
    fn derive_target_root_from_out_dir_handles_classic_and_cargo_1_101_build_script_dirs() {
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/ws/target/release/build/foo-0123456789abcdef"
            )),
            Some(PathBuf::from("/ws/target/release"))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/ws/target/release/build/foo/0123456789abcdef"
            )),
            Some(PathBuf::from("/ws/target/release"))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/ws/target/release/build/foo/0123456789abcdef/build-script-build"
            )),
            Some(PathBuf::from("/ws/target/release"))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new(
                "/ws/target/release/build/foo/0123456789abcdef/out"
            )),
            Some(PathBuf::from("/ws/target/release"))
        );
        assert_eq!(
            derive_target_root_from_out_dir(Path::new("/repo/build/deps")),
            Some(PathBuf::from("/repo/build"))
        );
    }

    #[test]
    fn classify_build_script_zero_dep_stays_local_and_with_extern_is_remote_linkable() {
        let dir = TempDir::new().unwrap();
        let cwd = dir.path();
        let profile_root = lexical_normalize(&cwd.join("target").join("release"));
        let out_dir = profile_root.join("build").join("foo-0123456789abcdef");
        let deps_dir = profile_root.join("deps");
        let cc_rlib = deps_dir.join("libcc.rlib");

        let out_dir_str = out_dir.to_string_lossy().into_owned();
        let deps_flag = format!("dependency={}", deps_dir.display());
        let extern_cc = format!("cc={}", cc_rlib.display());

        let local_args = s(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--out-dir",
            &out_dir_str,
            "-L",
            &deps_flag,
            "build.rs",
        ]);
        match classify_rustc_args(&local_args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { reason, .. } => assert_eq!(reason, "build script"),
            other => panic!("expected LocalOnly for 0-dep build script, got {other:?}"),
        }

        let remote_args = s(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--out-dir",
            &out_dir_str,
            "-L",
            &deps_flag,
            "--extern",
            &extern_cc,
            "-C",
            "lto=thin",
            "build.rs",
        ]);
        match classify_rustc_args(&remote_args, cwd, Some(cwd), None, None, &[]) {
            Classification::RemoteLinkable {
                remote,
                shardable_fallback,
                ..
            } => {
                assert_eq!(remote.remote_link_kind, RemoteLinkKind::Bin);
                assert_eq!(remote.derived_target_root, Some(profile_root));
                assert!(shardable_fallback.is_none());
                assert!(!remote.transparent_thinlto_eligible_args);
            }
            other => panic!("expected RemoteLinkable for extern build script, got {other:?}"),
        }
    }
}
