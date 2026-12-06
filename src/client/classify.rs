use std::fs;
use std::path::{Component, Path, PathBuf};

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

#[derive(Debug, Clone, PartialEq, Eq)]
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
}

#[derive(Debug, Clone)]
pub struct ClassifiedRemote {
    pub input_rs_abs: PathBuf,
    pub input_rs_arg_idx: usize,
    pub client_out_dir: PathBuf,
    pub derived_target_root: Option<PathBuf>,
    pub cargo_target_dir: Option<PathBuf>,
    pub target_triple: Option<String>,
    pub crate_name: Option<String>,
    pub opt_level: String,
    pub split_debuginfo: Option<String>,
    pub is_metadata_only: bool,
    pub is_proc_macro_crate: bool,
    pub json_artifacts_requested: bool,
    pub direct_externs: Vec<DirectExtern>,
    pub dep_search_dirs: Vec<SearchDir>,
    pub native_search_dirs: Vec<SearchDir>,
    pub verbatim_static_files: Vec<String>,
    pub normalized_args: Vec<String>,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Classification {
    RemoteEligible(ClassifiedRemote),
    LocalOnly {
        reason: &'static str,
        dag_ctx: DagLocalContext,
    },
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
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

fn take_eq_or_next<'a>(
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

fn extract_dag_context(args: &[String], cwd: &Path) -> (DagLocalContext, Option<PathBuf>) {
    let mut is_proc_macro_crate = false;
    let mut json_artifacts_requested = false;
    let mut direct_extern_paths = Vec::new();
    let mut explicit_out_dir = None;
    let mut has_untracked_externs = false;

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
        },
        explicit_out_dir,
    )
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

fn maybe_update_opt_level(val: &str, opt_level: &mut String) {
    if let Some(lvl) = val
        .strip_prefix("opt-level=")
        .or_else(|| val.strip_prefix("opt_level="))
        && !lvl.is_empty()
    {
        *opt_level = lvl.to_string();
    }
}

fn maybe_update_split_debuginfo(val: &str, split_debuginfo: &mut Option<String>) {
    if let Some(mode) = val
        .strip_prefix("split-debuginfo=")
        .or_else(|| val.strip_prefix("split_debuginfo="))
        && !mode.is_empty()
    {
        *split_debuginfo = Some(mode.to_string());
    }
}

fn check_codegen_value(val: &str) -> bool {
    let (key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    let norm_key = key.replace('_', "-");
    match norm_key.as_str() {
        "help" | "incremental" | "save-temps" | "profile-use" | "profile-sample-use" => false,
        "target-cpu" if opt_rhs == Some("native") => false,
        "split-debuginfo" => matches!(opt_rhs, Some("off" | "packed" | "unpacked")),
        _ => true,
    }
}

fn intern_search_dir(dirs: &mut Vec<SearchDir>, path: PathBuf) -> usize {
    if let Some(existing) = dirs.iter().find(|d| d.path == path) {
        existing.idx
    } else {
        let idx = dirs.len();
        dirs.push(SearchDir { path, idx });
        idx
    }
}

fn join_remap_target(to: &str, rel_suffix: &str) -> String {
    if rel_suffix.is_empty() {
        to.to_string()
    } else if to.is_empty() {
        rel_suffix.to_string()
    } else {
        format!("{}/{}", to.trim_end_matches('/'), rel_suffix)
    }
}

fn push_remap_for_root(
    normalized_args: &mut Vec<String>,
    from_abs: &Path,
    to: &str,
    root: &Path,
    canon_root: &str,
) {
    if let Ok(rel_suffix) = root.strip_prefix(from_abs) {
        let suffix_str = rel_suffix.to_string_lossy();
        let target = join_remap_target(to, &suffix_str);
        normalized_args.push("--remap-path-prefix".to_string());
        normalized_args.push(format!("{canon_root}={target}"));
    } else if let Ok(subpath) = from_abs.strip_prefix(root) {
        normalized_args.push("--remap-path-prefix".to_string());
        normalized_args.push(format!("{canon_root}/{}={to}", subpath.to_string_lossy()));
    }
}

enum LibSearchKind<'a> {
    Dependency(&'a str),
    Crate(&'a str),
    Native(&'a str),
    Framework(&'a str),
    All(&'a str),
}

pub fn classify_rustc_args(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
) -> Classification {
    let manifest_dir_norm = manifest_dir.map(|p| lexical_normalize(&cwd.join(p)));
    let out_dir_env_norm = out_dir_env.map(|p| lexical_normalize(&cwd.join(p)));
    let cargo_target_dir_norm = cargo_target_dir_env.map(|p| lexical_normalize(&cwd.join(p)));

    // Pass 1: @<file> expansion and DAG local context extraction.
    let expanded = match expand_response_files(args, cwd) {
        Ok(exp) => exp,
        Err(reason) => {
            let mut dag_ctx = extract_dag_context(args, cwd).0;
            dag_ctx.has_untracked_externs = true;
            return Classification::LocalOnly { reason, dag_ctx };
        }
    };

    let (dag_ctx, explicit_out_dir) = extract_dag_context(&expanded, cwd);
    let derived_target_root = explicit_out_dir
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .filter(|p| *p != Path::new("/"))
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
    let mut saw_out_dir = false;
    let mut input_rs_abs: Option<PathBuf> = None;
    let mut input_rs_arg_idx: Option<usize> = None;
    let mut direct_externs: Vec<DirectExtern> = Vec::new();
    let mut dep_search_dirs: Vec<SearchDir> = Vec::new();
    let mut native_search_dirs: Vec<SearchDir> = Vec::new();
    let mut pending_static_libs: Vec<(String, bool)> = Vec::new();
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
            input_rs_arg_idx = Some(normalized_args.len());
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        // Allow only the safe, non-path Cargo nightly `-Z embed-metadata[=...]` flag;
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
            let allowed = key_norm == "embed-metadata"
                && opt_val.is_none_or(|v| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "yes" | "no" | "true" | "false" | "y" | "n" | "on" | "off"
                    )
                });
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

        // Probe / help / stdin / hard unsupported flags
        if matches!(
            arg.as_str(),
            "-" | "-vV" | "-Vv" | "-V" | "--version" | "-h" | "--help" | "--test"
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

        // --crate-name
        if let Some(res) = take_eq_or_next(&expanded, i, "--crate-name") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --crate-name");
            }
            if val.starts_with("build_script_") {
                local_only!("build script");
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
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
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
            let Some((from_raw, to_raw)) = val.rsplit_once('=') else {
                local_only!("malformed --remap-path-prefix");
            };
            if from_raw.is_empty() {
                local_only!("empty --remap-path-prefix source");
            }
            let from_abs = lexical_normalize(&cwd.join(from_raw));
            if let Some(mdir) = manifest_dir_norm.as_deref() {
                push_remap_for_root(
                    &mut normalized_args,
                    &from_abs,
                    to_raw,
                    mdir,
                    &format!("{CANONICAL_PREFIX}/src"),
                );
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
                    // Strip -L framework=<dir>; frameworks are resolved during final local linking.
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
                        normalized_args.push("-L".to_string());
                        normalized_args.push(format!("native={CANONICAL_PREFIX}/native/{idx}"));
                    }
                    // External -L native=<dir> is stripped from normalized_args.
                }
                LibSearchKind::All(d) => {
                    if d.is_empty() {
                        local_only!("empty -L dir");
                    }
                    let dir_abs = lexical_normalize(&cwd.join(d));
                    if !is_in_allowed_target_roots(&dir_abs) {
                        local_only!("external -L dir");
                    }
                    let dep_idx = intern_search_dir(&mut dep_search_dirs, dir_abs.clone());
                    let nat_idx = intern_search_dir(&mut native_search_dirs, dir_abs);
                    normalized_args.push("-L".to_string());
                    normalized_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{dep_idx}"));
                    normalized_args.push("-L".to_string());
                    normalized_args.push(format!("native={CANONICAL_PREFIX}/native/{nat_idx}"));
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
            if val.is_empty() {
                local_only!("empty -l value");
            }
            if let Some((kind_mods, name_rename)) = val.split_once('=') {
                let (name, rename) = name_rename
                    .split_once(':')
                    .map(|(n, r)| (n, Some(r)))
                    .unwrap_or((name_rename, None));
                if name.is_empty() || rename.is_some_and(str::is_empty) {
                    local_only!("empty -l library name");
                }
                let lookup_name = rename.unwrap_or(name);
                let (kind, mods_opt) = kind_mods
                    .split_once(':')
                    .map(|(k, m)| (k, Some(m)))
                    .unwrap_or((kind_mods, None));
                if kind == "static" {
                    let mut bundle = true;
                    let mut is_verbatim = false;
                    if let Some(mods) = mods_opt {
                        for m in mods.split(',') {
                            match m {
                                "+bundle" => bundle = true,
                                "-bundle" => bundle = false,
                                "+verbatim" => is_verbatim = true,
                                "-verbatim" => is_verbatim = false,
                                _ => {}
                            }
                        }
                    }
                    if bundle {
                        if lookup_name.contains('/') || lookup_name.contains("..") {
                            local_only!("unsafe static library name");
                        }
                        pending_static_libs.push((lookup_name.to_string(), is_verbatim));
                    }
                }
            } else {
                let (name, rename) = val
                    .split_once(':')
                    .map(|(n, r)| (n, Some(r)))
                    .unwrap_or((val, None));
                if name.is_empty() || rename.is_some_and(str::is_empty) {
                    local_only!("empty -l library name");
                }
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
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

        // Remaining 2-arg flags (space-separated and `=`-attached)
        if matches!(
            arg.as_str(),
            "--edition"
                | "--cfg"
                | "--check-cfg"
                | "--error-format"
                | "--json"
                | "--color"
                | "--diagnostic-width"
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
            || arg.starts_with("--diagnostic-width=")
            || arg.starts_with("--cap-lints=")
        {
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            if arg == "-O" {
                opt_level = "2".to_string();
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
        input_rs_arg_idx = Some(normalized_args.len());
        normalized_args.push(arg.clone());
        i += 1;
    }

    // Pass 3: Post-loop validation & emit/crate-type rules.
    let Some(input_rs_abs) = input_rs_abs else {
        local_only!("missing .rs input");
    };
    let Some(mut input_rs_arg_idx) = input_rs_arg_idx else {
        local_only!("missing .rs input index");
    };

    if let Some(mdir) = manifest_dir_norm.as_deref()
        && !input_rs_abs.starts_with(mdir)
    {
        local_only!("input .rs outside CARGO_MANIFEST_DIR");
    }

    let mut verbatim_static_files = Vec::new();
    for (name, is_verbatim) in pending_static_libs {
        let filename = if is_verbatim {
            name.clone()
        } else {
            format!("lib{name}.a")
        };
        let found = native_search_dirs
            .iter()
            .any(|d| d.path.join(&filename).is_file());
        if !found {
            local_only!("missing bundling static library in target native search dirs");
        }
        if is_verbatim && !verbatim_static_files.contains(&name) {
            verbatim_static_files.push(name);
        }
    }

    let is_metadata_only =
        if !emit_kinds.is_empty() && emit_kinds.iter().all(|k| k == "metadata" || k == "dep-info") {
            true
        } else if (emit_kinds.is_empty()
            || emit_kinds
                .iter()
                .all(|k| matches!(k.as_str(), "dep-info" | "metadata" | "link")))
            && !crate_types.is_empty()
            && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib")
        {
            false
        } else {
            local_only!("unsupported emit or crate-type");
        };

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

    Classification::RemoteEligible(ClassifiedRemote {
        input_rs_abs,
        input_rs_arg_idx,
        client_out_dir: dag_ctx.out_dir.clone(),
        derived_target_root,
        cargo_target_dir: cargo_target_dir_norm,
        target_triple,
        crate_name,
        opt_level,
        split_debuginfo,
        is_metadata_only,
        is_proc_macro_crate: dag_ctx.is_proc_macro_crate,
        json_artifacts_requested: dag_ctx.json_artifacts_requested,
        direct_externs,
        dep_search_dirs,
        native_search_dirs,
        verbatim_static_files,
        normalized_args,
    })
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
            Classification::RemoteEligible(_) => {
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
                assert_eq!(c.normalized_args[1], "/__many_rusts__/emit");
                assert_eq!(c.normalized_args[c.input_rs_arg_idx], "src/main.rs");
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

        // --crate-type rlib,cdylib with link -> LocalOnly
        let cdylib_args = s(&[
            "--crate-name",
            "mixed",
            "--crate-type",
            "rlib,cdylib",
            "--emit=dep-info,link",
            "src/lib.rs",
        ]);
        assert!(matches!(
            classify_rustc_args(&cdylib_args, cwd, Some(cwd), None, None, &[]),
            Classification::LocalOnly { .. }
        ));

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
                    .any(|a| a == "dependency=/__many_rusts__/deps/0"));
                assert!(c
                    .normalized_args
                    .iter()
                    .any(|a| a == "native=/__many_rusts__/native/1"));
                assert_eq!(c.verbatim_static_files, vec!["custom.obj".to_string()]);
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
                assert!(c
                    .normalized_args
                    .contains(&"/__many_rusts__/src=/workspace".to_string()));
                assert!(
                    c.normalized_args
                        .contains(&"/__many_rusts__/out=/workspace/target/debug/build/foo/out".to_string())
                );
                assert!(!c
                    .normalized_args
                    .iter()
                    .any(|a| a.contains("/unrelated/host/path")));
            }
            Classification::LocalOnly { reason, .. } => {
                panic!("expected RemoteEligible, got LocalOnly: {reason}")
            }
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
                assert_eq!(ext.path, PathBuf::from("/p/libcore.rlib"));
                // --out-dir was prepended, so ext.arg_idx points to the value token in normalized_args.
                assert_eq!(c.normalized_args[ext.arg_idx], "noprelude:core=/p/libcore.rlib");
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
                assert_eq!(dag_ctx.direct_extern_paths, vec![PathBuf::from("/deps/libquote.rlib")]);
                assert_eq!(dag_ctx.out_dir, cwd.join("target/debug/deps"));
            }
            Classification::RemoteEligible(_) => panic!("expected LocalOnly for proc-macro + incremental"),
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
            Classification::RemoteEligible(_) => panic!("expected LocalOnly"),
        }

        // Unreadable `@missing.rsp` also marks `has_untracked_externs = true`.
        let missing_rsp_args = s(&["@missing.rsp", "--crate-type", "rlib", "src/lib.rs"]);
        match classify_rustc_args(&missing_rsp_args, cwd, Some(cwd), None, None, &[]) {
            Classification::LocalOnly { dag_ctx, .. } => {
                assert!(dag_ctx.has_untracked_externs);
            }
            Classification::RemoteEligible(_) => panic!("expected LocalOnly"),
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
                Classification::LocalOnly { reason, .. } => {
                    panic!("expected RemoteEligible for {ok_args:?}, got LocalOnly: {reason}");
                }
            }
        }

        for bad_args in [
            s(&["--crate-type", "rlib", "-Z", "help", "lib.rs"]),
            s(&["--crate-type", "rlib", "-Z", "codegen-backend=cranelift", "lib.rs"]),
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
}
