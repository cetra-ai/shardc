use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use anyhow::Context;
use tempfile::NamedTempFile;

use crate::client::classify::{
    ClassifiedRemote, CrateTimeKind, DirectExtern, LinuxLinkArgNormalizer, RemoteLinkKind,
    SearchDir, TargetLinkArgValidator, apply_remote_link_codegen_action, check_codegen_value,
    expand_response_files, intern_search_dir, lexical_normalize, maybe_update_debuginfo,
    maybe_update_opt_level, maybe_update_split_debuginfo, push_remap_for_root,
    strip_indices_and_remap, take_eq_or_next,
};
use crate::client::collect::{
    CollectOptions, WorkspaceExtraFile, WorkspaceRootManifest,
    append_in_target_native_so_stubs_daemon, attach_ws_extra_entries, attach_ws_manifest_entry,
    detect_is_workspace_crate, discover_workspace_extra_files, discover_workspace_root_manifest,
    remove_ws_extra_entries, try_collect_cargo_inputs_with_daemon_options,
};
use crate::client::daemon::{DaemonClient, RemoteDaemonOutcome};
use crate::client::dag::DagStore;
use crate::client::env::{
    EnvDiscoveryOptions, can_use_real_manifest_dir_mount,
    can_use_real_manifest_dir_mount_any_crate, can_use_real_out_dir_mount,
    collect_normalized_env_with_options, detect_direct_manifest_env_macro_key_with_doc_comments,
    real_manifest_and_out_dir_mounts_overlap,
};
use crate::client::hydrate::{resolve_real_rustdoc, run_local_rustdoc_with_hydration};
use crate::client::remote_exec::{
    canonical_manifest_dir_for_ws_rel, ensure_split_debuginfo_mode, portable_canonical_remap_args,
    sync_preserved_real_ws_manifest, workspace_relative_subdir,
};
use crate::client::remote_link::{
    DaemonSysrootRequest, SysrootManifestDigests, build_extra_dep_args,
    build_proactive_external_lib_requests, collect_crates_io_hints, collect_mapping_dep_dirs,
    compute_needs_external_sysroot, forced_remote_split_debuginfo_mode,
    has_non_portable_local_so_dep, is_remote_link_target_eligible,
    is_split_debuginfo_remote_supported, prepare_daemon_remote_link_sysroot,
    resolve_transitive_deps, rewrite_direct_extern_args, should_prefer_remote_queue,
    should_set_no_cache_for_remote_link, try_reactive_daemon_sysroot_upgrade,
    upsert_sysroot_manifest_entries,
};
use crate::client::rewrite::{
    PathMapping, extract_missing_compile_env_keys_streams, rewrite_stderr,
    should_fallback_on_compile_error_streams,
};
use crate::client::shadow::{
    ShadowResolveContext, apply_shadow_substitutions_to_resolved_deps, resolve_shadow_proc_macros,
};
use crate::client::trace::TraceSession;
use crate::client::wrap::{crate_learned_env_key, record_learned_env_and_warn_secrets};
use crate::client::wrap_common::{
    WrapOutput, exit_code_from_status, finish_trace_and_upload_span, maybe_codesign_staged_macho,
    missing_stub_wrap_output, probe_driver_with_daemon_or_local,
    start_trace_session_for_invocation, stderr_indicates_crate_svh_mismatch,
};
use crate::config::Config;
use crate::doctest::{DOCTEST_MANIFEST_FILENAME, DoctestManifest, validate_doctest_manifest};
use crate::proto::{
    ActionResult, CANONICAL_PREFIX, DriverKind, ExecuteRequest, GlibcVersion, LinkMode, OutputFile,
    PROTOCOL_VERSION, RustdocMergeMode,
};

pub(crate) const MAX_DOCTEST_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ClassifiedRustdocTest {
    pub(crate) remote: ClassifiedRemote,
    pub(crate) test_run_directory: Option<PathBuf>,
    pub(crate) merge_mode: RustdocMergeMode,
    pub(crate) has_unmerged_unsupported_test_args: bool,
}

#[derive(Debug)]
pub(crate) enum RustdocClassification {
    Remote(Box<ClassifiedRustdocTest>),
    LocalOnly(&'static str),
}

pub(crate) struct MaterializedDoctestExe {
    pub(crate) rel_path: String,
    pub(crate) local_path: PathBuf,
    pub(crate) is_merged: bool,
}

fn is_two_arg_rustdoc_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--crate-name"
            | "--crate-type"
            | "--edition"
            | "--crate-version"
            | "--out-dir"
            | "--output"
            | "-o"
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
            | "-L"
            | "--library-path"
            | "-l"
            | "-Z"
            | "--test-args"
            | "--test-run-directory"
            | "--merge-doctests"
            | "--test-runtool"
            | "--test-runtool-arg"
            | "--test-builder"
            | "--test-builder-wrapper"
            | "--persist-doctests"
    )
}

pub(crate) fn args_has_test_flag(args: &[String], cwd: &Path) -> bool {
    let tokens: Cow<'_, [String]> = if args.iter().any(|a| a.starts_with('@')) {
        match expand_response_files(args, cwd) {
            Ok(exp) => Cow::Owned(exp),
            Err(_) => return false,
        }
    } else {
        Cow::Borrowed(args)
    };

    let mut i = 0;
    while i < tokens.len() {
        let arg = tokens[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--test" {
            return true;
        }
        if is_two_arg_rustdoc_flag(arg) {
            i += if i + 1 < tokens.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    false
}

fn has_unmerged_unsupported_test_args(test_args_values: &[String]) -> bool {
    for val in test_args_values {
        let toks: Vec<&str> = val.split(' ').filter(|s| !s.is_empty()).collect();
        for (i, &tok) in toks.iter().enumerate() {
            if matches!(
                tok,
                "--list"
                    | "--quiet"
                    | "--nocapture"
                    | "--show-output"
                    | "--test-threads"
                    | "--format=json"
                    | "--format=terse"
            ) || tok.starts_with("--test-threads=")
                || (tok == "--format"
                    && matches!(toks.get(i + 1).copied(), Some("json" | "terse")))
            {
                return true;
            }
        }
    }
    false
}

fn select_rustdoc_merge_mode(
    edition: u32,
    rustc_release: &str,
    merge_bootstrap: bool,
) -> (RustdocMergeMode, bool) {
    if edition >= 2024 {
        (RustdocMergeMode::RustdocMergeDefault, true)
    } else if (rustc_release.contains("-nightly")
        || rustc_release.contains("-dev")
        || merge_bootstrap)
        && crate::action_key::rustdoc_supports_merge_doctests(rustc_release)
    {
        (RustdocMergeMode::RustdocMergeForceMerged, true)
    } else {
        (RustdocMergeMode::RustdocMergeDefault, false)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_rustdoc_test_args(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
    host_triple: &str,
    rustc_release: &str,
    client_glibc: Option<GlibcVersion>,
    merge_bootstrap: bool,
) -> RustdocClassification {
    let manifest_dir_norm = manifest_dir.map(|p| lexical_normalize(&cwd.join(p)));
    let out_dir_env_norm = out_dir_env.map(|p| lexical_normalize(&cwd.join(p)));
    let cargo_target_dir_norm = cargo_target_dir_env.map(|p| lexical_normalize(&cwd.join(p)));

    let expanded = match expand_response_files(args, cwd) {
        Ok(exp) => exp,
        Err(reason) => return RustdocClassification::LocalOnly(reason),
    };
    if expanded
        .iter()
        .any(|arg| arg.contains(['\0', '\n', '\r']))
    {
        return RustdocClassification::LocalOnly("forbidden_control_char_in_arg");
    }

    // Pass 1: extract `--target` and first `-L`/`--library-path` `dependency=<dir>`.
    let mut pre_target_triple: Option<String> = None;
    let mut first_dep_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            break;
        }
        if let Some(res) = take_eq_or_next(&expanded, i, "--target") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => return RustdocClassification::LocalOnly(r),
            };
            if val.is_empty()
                || val.to_ascii_lowercase().ends_with(".json")
                || !crate::toolchain::validate_toolchain_spec(val)
            {
                return RustdocClassification::LocalOnly("custom or empty target");
            }
            pre_target_triple = Some(val.to_string());
            i += if two { 2 } else { 1 };
            continue;
        }
        if arg == "-L" || arg.starts_with("-L") {
            let (val, two) = if arg == "-L" {
                let Some(next) = expanded.get(i + 1) else {
                    return RustdocClassification::LocalOnly("missing -L value");
                };
                (next.as_str(), true)
            } else {
                (&arg["-L".len()..], false)
            };
            if first_dep_dir.is_none()
                && let Some(dir) = val.strip_prefix("dependency=")
                && !dir.is_empty()
            {
                first_dep_dir = Some(lexical_normalize(&cwd.join(dir)));
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if let Some(res) = take_eq_or_next(&expanded, i, "--library-path") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => return RustdocClassification::LocalOnly(r),
            };
            if first_dep_dir.is_none()
                && let Some(dir) = val.strip_prefix("dependency=")
                && !dir.is_empty()
            {
                first_dep_dir = Some(lexical_normalize(&cwd.join(dir)));
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if is_two_arg_rustdoc_flag(arg) {
            i += if i + 1 < expanded.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }

    let derived_target_root = first_dep_dir
        .as_deref()
        .and_then(crate::client::classify::derive_target_root_from_out_dir)
        .or_else(|| {
            cargo_target_dir_norm
                .clone()
                .filter(|p| *p != Path::new("/"))
        });
    let client_out_dir = first_dep_dir
        .clone()
        .or_else(|| derived_target_root.clone())
        .unwrap_or_else(|| lexical_normalize(cwd));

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

    let effective_target = pre_target_triple.as_deref().unwrap_or(host_triple);
    if crate::toolchain::is_windows_msvc_target(effective_target) {
        return RustdocClassification::LocalOnly("windows_rustdoc_local");
    }
    if let Err(reason) = is_remote_link_target_eligible(
        host_triple,
        effective_target,
        client_glibc,
        RemoteLinkKind::Test,
        false,
        None,
        false,
        false,
    ) {
        return RustdocClassification::LocalOnly(reason);
    }

    let is_darwin = crate::toolchain::is_darwin_target(effective_target);
    let mut darwin_link_arg_validator =
        crate::coordinator::validate::DarwinLinkArgValidator::default();
    let mut linux_link_arg_normalizer = LinuxLinkArgNormalizer::new(None);
    let mut external_framework_search_dirs: Vec<PathBuf> = Vec::new();

    // Pass 2: validate and normalize rustdoc --test args.
    let mut normalized_args = Vec::with_capacity(expanded.len());
    let mut after_double_dash = false;
    let mut saw_test = false;
    let mut test_run_directory: Option<PathBuf> = None;
    let mut edition: u32 = 2015;
    let mut crate_name: Option<String> = None;
    let mut opt_level = "0".to_string();
    let mut split_debuginfo: Option<String> = None;
    let mut debuginfo_enabled = false;
    let mut has_user_src_remap = false;
    let mut has_any_user_remap_prefix = false;
    let mut input_rs_abs: Option<PathBuf> = None;
    let mut input_rs_arg_idx: Option<usize> = None;
    let mut input_rs_is_relative = false;
    let mut direct_externs: Vec<DirectExtern> = Vec::new();
    let mut dep_search_dirs: Vec<SearchDir> = Vec::new();
    let mut native_search_dirs: Vec<SearchDir> = Vec::new();
    let mut external_native_search_dirs: Vec<PathBuf> = Vec::new();
    let mut requires_external_native_linking = false;
    let mut remote_link_disqualified = false;
    let mut remote_link_strip_indices: Vec<usize> = Vec::new();
    let mut remote_link_value_replacements: Vec<(usize, String)> = Vec::new();
    let mut test_args_values: Vec<String> = Vec::new();

    macro_rules! local_only {
        ($reason:expr) => {
            return RustdocClassification::LocalOnly($reason)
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

        if after_double_dash || !arg.starts_with('-') {
            if arg.is_empty()
                || arg == "-"
                || arg.starts_with('@')
                || !arg.ends_with(".rs")
                || input_rs_abs.is_some()
            {
                local_only!("expected single .rs input");
            }
            let abs = lexical_normalize(&cwd.join(arg));
            if let Some(mdir) = manifest_dir_norm.as_deref()
                && !abs.starts_with(mdir)
            {
                local_only!("input_outside_manifest_dir");
            }
            input_rs_abs = Some(abs);
            input_rs_is_relative = !Path::new(arg).is_absolute();
            input_rs_arg_idx = Some(normalized_args.len());
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg == "--test" {
            saw_test = true;
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg == "-g" {
            local_only!(if is_darwin {
                "darwin_rustdoc_debuginfo_local"
            } else {
                "unsupported_rustdoc_flag"
            });
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--target") {
            let (_, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--test-run-directory") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() {
                local_only!("empty --test-run-directory");
            }
            test_run_directory = Some(lexical_normalize(&cwd.join(val)));
            i += if two { 2 } else { 1 };
            continue;
        }

        if matches!(
            arg.as_str(),
            "--display-doctest-warnings" | "--document-private-items" | "--document-hidden-items"
        ) {
            normalized_args.push(arg.clone());
            i += 1;
            continue;
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--edition") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                local_only!("unsupported_rustdoc_edition");
            }
            let Ok(parsed_ed) = val.parse::<u32>() else {
                local_only!("unsupported_rustdoc_edition");
            };
            edition = parsed_ed;
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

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

        if let Some(res) = take_eq_or_next(&expanded, i, "--crate-type") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if val.is_empty() || val.split(',').any(str::is_empty) {
                local_only!("empty --crate-type");
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        let mut matched_simple_long = false;
        for flag in [
            "--crate-version",
            "--cfg",
            "--check-cfg",
            "--error-format",
            "--json",
            "--color",
        ] {
            if let Some(res) = take_eq_or_next(&expanded, i, flag) {
                let (val, two) = match res {
                    Ok(v) => v,
                    Err(r) => local_only!(r),
                };
                if val.is_empty() {
                    local_only!("empty rustdoc flag value");
                }
                normalized_args.push(arg.clone());
                if two {
                    normalized_args.push(val.to_string());
                }
                i += if two { 2 } else { 1 };
                matched_simple_long = true;
                break;
            }
        }
        if matched_simple_long {
            continue;
        }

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
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--cap-lints") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if !matches!(val, "allow" | "warn" | "deny" | "forbid") {
                local_only!("invalid --cap-lints");
            }
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // Lint flags: -W, -A, -D, -F (attached or 2-arg) and --warn, --allow, --deny, --forbid, --force-warn
        let mut matched_lint = false;
        for short_flag in ["-W", "-A", "-D", "-F"] {
            if arg == short_flag {
                let Some(val) = expanded.get(i + 1) else {
                    local_only!("missing lint flag value");
                };
                if val.is_empty() || val == "help" || val == "=help" {
                    local_only!("invalid lint flag value");
                }
                normalized_args.push(arg.clone());
                normalized_args.push(val.clone());
                i += 2;
                matched_lint = true;
                break;
            }
            if let Some(val) = arg.strip_prefix(short_flag) {
                if val.is_empty() || val == "help" || val == "=help" {
                    local_only!("invalid lint flag value");
                }
                normalized_args.push(arg.clone());
                i += 1;
                matched_lint = true;
                break;
            }
        }
        if matched_lint {
            continue;
        }
        for long_flag in ["--warn", "--allow", "--deny", "--forbid", "--force-warn"] {
            if let Some(res) = take_eq_or_next(&expanded, i, long_flag) {
                let (val, two) = match res {
                    Ok(v) => v,
                    Err(r) => local_only!(r),
                };
                if val.is_empty() || val == "help" || val == "=help" {
                    local_only!("invalid lint flag value");
                }
                normalized_args.push(arg.clone());
                if two {
                    normalized_args.push(val.to_string());
                }
                i += if two { 2 } else { 1 };
                matched_lint = true;
                break;
            }
        }
        if matched_lint {
            continue;
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--test-args") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if crate::action_key::validate_rustdoc_test_args(val).is_err() {
                local_only!("unsupported_rustdoc_test_args");
            }
            test_args_values.push(val.to_string());
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(&expanded, i, "--remap-path-prefix") {
            let (val, two) = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            if !crate::action_key::rustdoc_supports_remap_path_prefix(rustc_release) {
                local_only!("unsupported_rustdoc_remap_path_prefix");
            }
            let Some((from_raw, to_raw)) = val.rsplit_once('=') else {
                local_only!("malformed --remap-path-prefix");
            };
            has_any_user_remap_prefix = true;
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

        // -C / --codegen
        if arg == "-C"
            || arg == "--codegen"
            || arg.starts_with("--codegen=")
            || arg.starts_with("-C")
        {
            let (val, two, prefix): (&str, bool, &str) = if arg == "-C" || arg == "--codegen" {
                let Some(next) = expanded.get(i + 1) else {
                    local_only!("missing -C value");
                };
                (next.as_str(), true, "")
            } else if let Some(v) = arg.strip_prefix("--codegen=") {
                (v, false, "--codegen=")
            } else {
                (&arg["-C".len()..], false, "-C")
            };

            if val.is_empty() || val.starts_with('=') || !check_codegen_value(val) {
                local_only!("unsupported codegen flag");
            }
            let (raw_key, opt_rhs) = match val.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (val, None),
            };
            let norm_key = raw_key.replace('_', "-");
            if norm_key.is_empty()
                || norm_key.starts_with('-')
                || !norm_key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                local_only!("unsupported codegen flag");
            }
            match norm_key.as_str() {
                "extra-filename"
                    if opt_rhs.is_some_and(|rhs| {
                        rhs.contains('/') || rhs.contains('\\') || rhs.contains("..")
                    }) =>
                {
                    local_only!("unsupported codegen flag");
                }
                "target-cpu" if opt_rhs.is_some_and(|v| v.eq_ignore_ascii_case("native")) => {
                    local_only!("unsupported codegen flag");
                }
                "linker-plugin-lto" => {
                    local_only!("unsupported codegen flag");
                }
                "link-args"
                    if !opt_rhs.is_some_and(|v| v.split_ascii_whitespace().next().is_some()) =>
                {
                    local_only!("unsupported codegen flag");
                }
                _ => {}
            }

            maybe_update_opt_level(val, &mut opt_level);
            maybe_update_split_debuginfo(val, &mut split_debuginfo);
            maybe_update_debuginfo(val, &mut debuginfo_enabled);
            apply_remote_link_codegen_action(
                val,
                normalized_args.len(),
                two,
                prefix,
                &mut remote_link_disqualified,
                &mut remote_link_strip_indices,
                &mut remote_link_value_replacements,
                if is_darwin {
                    TargetLinkArgValidator::Darwin(&mut darwin_link_arg_validator)
                } else {
                    TargetLinkArgValidator::Linux(&mut linux_link_arg_normalizer)
                },
                false,
            );
            normalized_args.push(arg.clone());
            if two {
                normalized_args.push(val.to_string());
            }
            if remote_link_disqualified
                || !is_split_debuginfo_remote_supported(
                    split_debuginfo.as_deref(),
                    effective_target,
                    false,
                    true,
                )
            {
                local_only!("unsupported codegen flag");
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        // -L / --library-path
        let lib_search_val = if arg == "-L" || arg.starts_with("-L") {
            if arg == "-L" {
                let Some(v) = expanded.get(i + 1) else {
                    local_only!("missing -L value");
                };
                Some((v.as_str(), true))
            } else {
                Some((&arg["-L".len()..], false))
            }
        } else if let Some(res) = take_eq_or_next(&expanded, i, "--library-path") {
            let pair = match res {
                Ok(v) => v,
                Err(r) => local_only!(r),
            };
            Some(pair)
        } else {
            None
        };
        if let Some((val, two)) = lib_search_val {
            if val.is_empty() {
                local_only!("empty -L value");
            }
            if let Some(d) = val.strip_prefix("framework=") {
                if !is_darwin {
                    local_only!("unsupported_rustdoc_flag");
                }
                if d.is_empty() {
                    local_only!("empty -L framework dir");
                }
                let dir_abs = lexical_normalize(&cwd.join(d));
                if !external_framework_search_dirs.contains(&dir_abs) {
                    external_framework_search_dirs.push(dir_abs);
                }
                requires_external_native_linking = true;
            } else if let Some(d) = val.strip_prefix("dependency=") {
                if d.is_empty() {
                    local_only!("empty -L dependency dir");
                }
                let dir_abs = lexical_normalize(&cwd.join(d));
                let idx = intern_search_dir(&mut dep_search_dirs, dir_abs);
                normalized_args.push("-L".to_string());
                normalized_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{idx}"));
            } else if let Some(d) = val.strip_prefix("crate=") {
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
            } else if let Some(d) = val.strip_prefix("native=") {
                if d.is_empty() {
                    local_only!("empty -L native dir");
                }
                let dir_abs = lexical_normalize(&cwd.join(d));
                if is_in_allowed_target_roots(&dir_abs) {
                    let idx = intern_search_dir(&mut native_search_dirs, dir_abs);
                    normalized_args.push("-L".to_string());
                    normalized_args.push(format!("native={CANONICAL_PREFIX}/native/{idx}"));
                } else {
                    if !external_native_search_dirs.contains(&dir_abs) {
                        external_native_search_dirs.push(dir_abs);
                    }
                    requires_external_native_linking = true;
                }
            } else {
                let d = val.strip_prefix("all=").unwrap_or(val);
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
                if lhs.is_empty()
                    || path_part.is_empty()
                    || lhs.contains('/')
                    || lhs.contains('\\')
                    || lhs.contains("..")
                {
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
                if val.is_empty()
                    || val.starts_with('-')
                    || val.contains('/')
                    || val.contains('\\')
                    || val.contains("..")
                {
                    local_only!("invalid bare --extern");
                }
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

        local_only!("unsupported_rustdoc_flag");
    }

    if !saw_test {
        local_only!("missing_test_flag");
    }
    let Some(input_rs_abs) = input_rs_abs else {
        local_only!("missing_rs_input");
    };
    let Some(mut input_rs_arg_idx) = input_rs_arg_idx else {
        local_only!("missing_rs_input");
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

    if !is_darwin && linux_link_arg_normalizer.finish().is_err() {
        local_only!("unsupported codegen flag");
    }

    if is_darwin {
        if darwin_link_arg_validator.finish().is_err() {
            local_only!("unsupported codegen flag");
        }
        if debuginfo_enabled {
            local_only!("darwin_rustdoc_debuginfo_local");
        }
        let insert_at = normalized_args
            .iter()
            .position(|a| a == "--")
            .unwrap_or(normalized_args.len());
        normalized_args.splice(
            insert_at..insert_at,
            ["-C".to_string(), "debuginfo=0".to_string()],
        );
        if insert_at <= input_rs_arg_idx {
            input_rs_arg_idx += 2;
        }
        for ext in &mut direct_externs {
            if insert_at <= ext.arg_idx {
                ext.arg_idx += 2;
            }
        }
    }

    let (merge_mode, expected_merged) =
        select_rustdoc_merge_mode(edition, rustc_release, merge_bootstrap);
    let has_unmerged_unsupported = has_unmerged_unsupported_test_args(&test_args_values);
    if !expected_merged && has_unmerged_unsupported {
        local_only!("unmerged_special_test_args");
    }

    let remote = ClassifiedRemote {
        input_rs_abs,
        input_rs_arg_idx,
        input_rs_is_relative,
        client_out_dir,
        derived_target_root,
        cargo_target_dir: cargo_target_dir_norm,
        target_triple: pre_target_triple,
        crate_name,
        opt_level,
        split_debuginfo,
        is_metadata_only: false,
        is_proc_macro_crate: false,
        crate_time_kind: CrateTimeKind::Test,
        remote_link_kind: RemoteLinkKind::Test,
        json_artifacts_requested: false,
        direct_externs,
        dep_search_dirs,
        native_search_dirs,
        verbatim_static_files: Vec::new(),
        cli_native_libs: Vec::new(),
        external_native_search_dirs,
        external_framework_search_dirs,
        requires_external_native_linking,
        has_user_src_remap,
        has_any_user_remap_prefix,
        debuginfo_enabled,
        linker_plugin_lto: false,
        transparent_thinlto_eligible_args: false,
        extra_filename: None,
        normalized_args,
    };

    RustdocClassification::Remote(Box::new(ClassifiedRustdocTest {
        remote,
        test_run_directory,
        merge_mode,
        has_unmerged_unsupported_test_args: has_unmerged_unsupported,
    }))
}

fn build_rustdoc_normalized_args(
    base_normalized_args: &[String],
    input_rs_arg_idx: usize,
    rel_rs_canonical: &str,
    ws_rel: Option<&str>,
    remap_args: &[String],
    extra_dep_args: &[String],
    forced_split_debuginfo: Option<&str>,
) -> Vec<String> {
    let mut out = base_normalized_args.to_vec();
    out[input_rs_arg_idx] = match ws_rel {
        None | Some("") => rel_rs_canonical.to_string(),
        Some(rel) => format!("{rel}/{rel_rs_canonical}"),
    };
    if !remap_args.is_empty() {
        out.splice(0..0, remap_args.iter().cloned());
    }
    if !extra_dep_args.is_empty() {
        let insert_at = out.iter().position(|a| a == "--").unwrap_or(0);
        out.splice(insert_at..insert_at, extra_dep_args.iter().cloned());
    }
    if let Some(mode) = forced_split_debuginfo {
        ensure_split_debuginfo_mode(&mut out, mode);
    }
    out
}

fn read_verified_manifest_bytes(
    manifest_out: &OutputFile,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
) -> anyhow::Result<Vec<u8>> {
    if manifest_out.size_bytes > MAX_DOCTEST_MANIFEST_BYTES {
        anyhow::bail!(
            "doctest manifest size {} exceeds max {}",
            manifest_out.size_bytes,
            MAX_DOCTEST_MANIFEST_BYTES
        );
    }
    let bytes = if let Some(raw) = output_blobs.get(&manifest_out.digest) {
        if raw.len() as u64 != manifest_out.size_bytes {
            anyhow::bail!(
                "doctest manifest blob size mismatch: expected {}, got {}",
                manifest_out.size_bytes,
                raw.len()
            );
        }
        raw.clone()
    } else if let Some(staged_path) = staged_output_files.get(&manifest_out.digest) {
        let meta = fs::symlink_metadata(staged_path).with_context(|| {
            format!(
                "failed to stat staged doctest manifest {}",
                staged_path.display()
            )
        })?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "staged doctest manifest {} is not a regular file",
                staged_path.display()
            );
        }
        if meta.len() != manifest_out.size_bytes {
            anyhow::bail!(
                "staged doctest manifest {} size mismatch: expected {}, got {}",
                staged_path.display(),
                manifest_out.size_bytes,
                meta.len()
            );
        }
        let read_bytes = fs::read(staged_path).with_context(|| {
            format!(
                "failed to read staged doctest manifest {}",
                staged_path.display()
            )
        })?;
        if read_bytes.len() as u64 != manifest_out.size_bytes {
            anyhow::bail!(
                "staged doctest manifest {} read size mismatch: expected {}, got {}",
                staged_path.display(),
                manifest_out.size_bytes,
                read_bytes.len()
            );
        }
        read_bytes
    } else {
        anyhow::bail!(
            "missing doctest manifest blob/staged file for digest {}",
            manifest_out.digest
        );
    };

    let actual_digest = blake3::hash(&bytes).to_hex().to_string();
    if actual_digest != manifest_out.digest {
        anyhow::bail!(
            "doctest manifest BLAKE3 mismatch: expected {}, got {actual_digest}",
            manifest_out.digest
        );
    }
    Ok(bytes)
}

fn materialize_single_doctest_exe(
    output: &OutputFile,
    expected_digest: &str,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    bin_dir: &Path,
    dest: &Path,
) -> anyhow::Result<()> {
    if let Some(raw) = output_blobs.get(expected_digest) {
        if raw.len() as u64 != output.size_bytes {
            anyhow::bail!(
                "doctest blob {} size mismatch: expected {}, got {}",
                expected_digest,
                output.size_bytes,
                raw.len()
            );
        }
        let actual_digest = blake3::hash(raw).to_hex().to_string();
        if actual_digest != expected_digest {
            anyhow::bail!(
                "doctest blob BLAKE3 mismatch: expected {expected_digest}, got {actual_digest}"
            );
        }
        let mut tmp = NamedTempFile::new_in(bin_dir)?;
        tmp.write_all(raw)?;
        tmp.as_file().flush()?;
        crate::platform::set_file_unix_mode(tmp.as_file(), 0o700)?;
        let tmp_path = tmp.into_temp_path();
        maybe_codesign_staged_macho(&tmp_path, true)?;
        tmp_path.persist(dest).map_err(|e| e.error)?;
        return Ok(());
    }

    if let Some(staged_path) = staged_output_files.get(expected_digest) {
        let meta = fs::symlink_metadata(staged_path).with_context(|| {
            format!(
                "failed to stat staged doctest executable {}",
                staged_path.display()
            )
        })?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "staged doctest executable {} is not a regular file",
                staged_path.display()
            );
        }
        if meta.len() != output.size_bytes {
            anyhow::bail!(
                "staged doctest executable {} size mismatch: expected {}, got {}",
                staged_path.display(),
                output.size_bytes,
                meta.len()
            );
        }
        let file = fs::File::open(staged_path).with_context(|| {
            format!(
                "failed to open staged doctest executable {}",
                staged_path.display()
            )
        })?;
        let mut limited = file.take(output.size_bytes.saturating_add(1));
        let mut tmp = NamedTempFile::new_in(bin_dir)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut copied: u64 = 0;
        loop {
            let n = limited.read(&mut buf)?;
            if n == 0 {
                break;
            }
            copied = copied
                .checked_add(n as u64)
                .ok_or_else(|| anyhow::anyhow!("doctest copy byte count overflow"))?;
            if copied > output.size_bytes {
                anyhow::bail!(
                    "staged doctest executable {} exceeded expected size {}",
                    staged_path.display(),
                    output.size_bytes
                );
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])?;
        }
        if copied != output.size_bytes {
            anyhow::bail!(
                "staged doctest executable {} truncated: expected {}, got {copied}",
                staged_path.display(),
                output.size_bytes
            );
        }
        let actual_digest = hasher.finalize().to_hex().to_string();
        if actual_digest != expected_digest {
            anyhow::bail!(
                "staged doctest executable {} BLAKE3 mismatch: expected {expected_digest}, got {actual_digest}",
                staged_path.display()
            );
        }
        tmp.as_file().flush()?;
        crate::platform::set_file_unix_mode(tmp.as_file(), 0o700)?;
        let tmp_path = tmp.into_temp_path();
        maybe_codesign_staged_macho(&tmp_path, true)?;
        tmp_path.persist(dest).map_err(|e| e.error)?;
        return Ok(());
    }

    anyhow::bail!(
        "missing doctest executable {} (digest {expected_digest})",
        output.rel_path
    );
}

pub(crate) fn validate_and_materialize_doctests(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    bin_dir: &Path,
) -> anyhow::Result<Vec<MaterializedDoctestExe>> {
    let mut outputs_by_rel: HashMap<&str, &OutputFile> =
        HashMap::with_capacity(result.outputs.len());
    for out in &result.outputs {
        if outputs_by_rel.insert(out.rel_path.as_str(), out).is_some() {
            anyhow::bail!(
                "duplicate output rel_path in ActionResult: {:?}",
                out.rel_path
            );
        }
    }

    let manifest_out = outputs_by_rel
        .get(DOCTEST_MANIFEST_FILENAME)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("missing {DOCTEST_MANIFEST_FILENAME} in ActionResult"))?;
    let manifest_bytes =
        read_verified_manifest_bytes(manifest_out, output_blobs, staged_output_files)?;
    let manifest: DoctestManifest = serde_json::from_slice(&manifest_bytes)
        .context("failed to deserialize doctest manifest JSON")?;
    validate_doctest_manifest(&manifest).map_err(|e| anyhow::anyhow!(e))?;

    let expected_outputs = manifest
        .executables
        .len()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("doctest output count overflow"))?;
    if outputs_by_rel.len() != expected_outputs {
        anyhow::bail!(
            "doctest output count mismatch: ActionResult has {}, manifest lists {} executable(s)",
            outputs_by_rel.len(),
            manifest.executables.len()
        );
    }

    let mut exes = Vec::with_capacity(manifest.executables.len());
    let mut cumulative_bytes: u64 = 0;
    for (idx, entry) in manifest.executables.iter().enumerate() {
        let output = outputs_by_rel
            .get(entry.rel_path.as_str())
            .copied()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "doctest executable {:?} listed in manifest is missing from ActionResult",
                    entry.rel_path
                )
            })?;
        if output.digest != entry.digest {
            anyhow::bail!(
                "doctest executable {:?} digest mismatch: manifest {}, output {}",
                entry.rel_path,
                entry.digest,
                output.digest
            );
        }
        if output.size_bytes > crate::doctest::MAX_CAPTURED_DOCTEST_BIN_BYTES {
            anyhow::bail!(
                "doctest executable {:?} size {} exceeds max {}",
                entry.rel_path,
                output.size_bytes,
                crate::doctest::MAX_CAPTURED_DOCTEST_BIN_BYTES
            );
        }
        cumulative_bytes = cumulative_bytes
            .checked_add(output.size_bytes)
            .ok_or_else(|| anyhow::anyhow!("doctest cumulative size overflow"))?;
        if cumulative_bytes > crate::doctest::MAX_CAPTURED_DOCTEST_TOTAL_BYTES {
            anyhow::bail!(
                "cumulative doctest executable size {cumulative_bytes} exceeds max {}",
                crate::doctest::MAX_CAPTURED_DOCTEST_TOTAL_BYTES
            );
        }

        let dest = bin_dir.join(format!("doctest_{idx}"));
        materialize_single_doctest_exe(
            output,
            &entry.digest,
            output_blobs,
            staged_output_files,
            bin_dir,
            &dest,
        )?;

        exes.push(MaterializedDoctestExe {
            rel_path: entry.rel_path.clone(),
            local_path: dest,
            is_merged: entry.is_merged,
        });
    }

    Ok(exes)
}

async fn execute_materialized_doctests_with_writers(
    exes: &[MaterializedDoctestExe],
    run_cwd: &Path,
    worker_stdout: &[u8],
    worker_stderr: &[u8],
    stdout_out: &mut impl Write,
    stderr_out: &mut impl Write,
) -> anyhow::Result<i32> {
    let mut first_nonzero_exit: Option<i32> = None;
    let mut standalone_passed: usize = 0;
    let mut standalone_failed: usize = 0;
    let mut failed_outputs: Vec<(&str, i32, Vec<u8>, Vec<u8>)> = Vec::new();

    for exe in exes {
        if exe.is_merged {
            let status = tokio::process::Command::new(&exe.local_path)
                .current_dir(run_cwd)
                .env("RUSTDOC_DOCTEST_BIN_PATH", &exe.local_path)
                .env_remove("SHARDC_AUTH_TOKEN")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .await
                .with_context(|| {
                    format!(
                        "failed to execute merged doctest binary {}",
                        exe.local_path.display()
                    )
                })?;
            let code = exit_code_from_status(status);
            if code != 0 && first_nonzero_exit.is_none() {
                first_nonzero_exit = Some(code);
            }
        } else {
            let output = tokio::process::Command::new(&exe.local_path)
                .current_dir(run_cwd)
                .env_remove("SHARDC_AUTH_TOKEN")
                .env_remove("RUSTDOC_DOCTEST_BIN_PATH")
                .stdin(Stdio::inherit())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
                .with_context(|| {
                    format!(
                        "failed to execute standalone doctest binary {}",
                        exe.local_path.display()
                    )
                })?;
            let code = exit_code_from_status(output.status);
            if code == 0 {
                standalone_passed += 1;
            } else {
                standalone_failed += 1;
                if first_nonzero_exit.is_none() {
                    first_nonzero_exit = Some(code);
                }
                failed_outputs.push((exe.rel_path.as_str(), code, output.stdout, output.stderr));
            }
        }
    }

    if standalone_failed == 0 {
        stdout_out.write_all(worker_stdout)?;
        stdout_out.flush()?;
        stderr_out.write_all(worker_stderr)?;
        stderr_out.flush()?;
    } else {
        if !worker_stderr.is_empty() {
            stderr_out.write_all(worker_stderr)?;
            stderr_out.flush()?;
        }
        for (rel_path, code, out, err) in failed_outputs {
            writeln!(stdout_out, "---- {rel_path} failed (exit code {code}) ----")?;
            if !out.is_empty() {
                stdout_out.write_all(&out)?;
                if !out.ends_with(b"\n") {
                    stdout_out.write_all(b"\n")?;
                }
            }
            if !err.is_empty() {
                stderr_out.write_all(&err)?;
                if !err.ends_with(b"\n") {
                    stderr_out.write_all(b"\n")?;
                }
            }
        }
        writeln!(
            stdout_out,
            "test result: FAILED. {standalone_passed} passed; {standalone_failed} failed"
        )?;
        stdout_out.flush()?;
        stderr_out.flush()?;
    }

    Ok(first_nonzero_exit.unwrap_or(0))
}

pub(crate) async fn execute_materialized_doctests(
    exes: &[MaterializedDoctestExe],
    run_cwd: &Path,
    worker_stdout: &[u8],
    worker_stderr: &[u8],
) -> anyhow::Result<i32> {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    execute_materialized_doctests_with_writers(
        exes,
        run_cwd,
        worker_stdout,
        worker_stderr,
        &mut stdout,
        &mut stderr,
    )
    .await
}

async fn finish_rustdoc_local_fallback(
    mut trace: Option<TraceSession>,
    config: &Config,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
    reason: &str,
) -> anyhow::Result<i32> {
    if let Some(t) = trace.as_mut() {
        t.set_fallback(reason);
    }
    let local_started = Instant::now();
    let res = run_local_rustdoc_with_hydration(config, args, cwd, reason).await;
    if let Some(t) = trace.as_mut() {
        t.add_local_exec_ms(local_started.elapsed().as_millis() as u64);
    }
    let exit_code = match &res {
        Ok(rc) => *rc,
        Err(_) => 1,
    };
    finish_trace_and_upload_span(
        trace,
        &WrapOutput {
            exit_code,
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
        config,
        cwd,
        client_env,
        daemon,
        false,
    )
    .await;
    res
}

pub(crate) async fn run_rustdoc_test_wrapper(
    config: &Config,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let mut trace = start_trace_session_for_invocation(config, args, None, false);
    if let Some(t) = trace.as_mut() {
        t.set_is_rustdoc_test(true);
    }

    let has_non_utf8_critical_env = [
        "CARGO_MANIFEST_DIR",
        "OUT_DIR",
        "CARGO_TARGET_DIR",
        "RUSTC_BOOTSTRAP",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some_and(|v| v.into_string().is_err()));
    if has_non_utf8_critical_env {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &HashMap::new(),
            None,
            "non_utf8_critical_env",
        )
        .await;
    }
    if std::env::var_os("RUSTC_BOOTSTRAP").is_some_and(|v| !v.is_empty()) {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &HashMap::new(),
            None,
            "rustdoc_bootstrap_env",
        )
        .await;
    }

    let client_env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| k != "SHARDC_AUTH_TOKEN")
        .collect();

    let manifest_dir_norm = client_env
        .get("CARGO_MANIFEST_DIR")
        .filter(|s| !s.is_empty())
        .map(|p| lexical_normalize(&cwd.join(p)));
    let out_dir_env_norm = client_env
        .get("OUT_DIR")
        .filter(|s| !s.is_empty())
        .map(|p| lexical_normalize(&cwd.join(p)));
    let cargo_target_dir_norm = client_env
        .get("CARGO_TARGET_DIR")
        .filter(|s| !s.is_empty())
        .map(|p| lexical_normalize(&cwd.join(p)));

    let manifest_dir = manifest_dir_norm.as_deref();
    let out_dir_env = out_dir_env_norm.as_deref();
    let cargo_target_dir_env = cargo_target_dir_norm.as_deref();

    if config.client.coordinator_url.trim().is_empty() {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            None,
            "no_coordinator_url",
        )
        .await;
    }

    let dc = match DaemonClient::connect_or_spawn(config).await {
        Ok(dc) => dc,
        Err(err) => {
            tracing::debug!(error = %err, "daemon unavailable for rustdoc --test; falling back locally");
            return finish_rustdoc_local_fallback(
                trace,
                config,
                args,
                cwd,
                &client_env,
                None,
                "daemon_unavailable",
            )
            .await;
        }
    };
    if trace.is_none() {
        trace = start_trace_session_for_invocation(config, args, Some(&dc), false);
        if let Some(t) = trace.as_mut() {
            t.set_is_rustdoc_test(true);
        }
    }

    let real_rustdoc = resolve_real_rustdoc(config, cwd);
    if !crate::toolchain::driver_basename_matches(&real_rustdoc, "rustdoc") {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "probe_driver_unsupported",
        )
        .await;
    }

    let (toolchain, daemon_glibc) =
        match probe_driver_with_daemon_or_local(Some(&dc), &real_rustdoc, cwd, &client_env, true)
            .await
        {
            Ok(pair) => pair,
            Err(reason) => {
                return finish_rustdoc_local_fallback(
                    trace,
                    config,
                    args,
                    cwd,
                    &client_env,
                    Some(&dc),
                    reason,
                )
                .await;
            }
        };
    if let Some(t) = trace.as_mut() {
        t.set_target_triple_if_missing(&toolchain.host_triple);
    }
    let client_glibc = daemon_glibc
        .flatten()
        .or_else(crate::toolchain::detect_glibc_version);

    let classified = match classify_rustdoc_test_args(
        args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        &config.client.exclude_crates,
        &toolchain.host_triple,
        &toolchain.release,
        client_glibc,
        config.client.remote_rustdoc_merge_bootstrap,
    ) {
        RustdocClassification::Remote(c) => c,
        RustdocClassification::LocalOnly(reason) => {
            return finish_rustdoc_local_fallback(
                trace,
                config,
                args,
                cwd,
                &client_env,
                Some(&dc),
                reason,
            )
            .await;
        }
    };
    let remote = &classified.remote;
    let effective_target = remote
        .target_triple
        .as_deref()
        .unwrap_or(&toolchain.host_triple);
    if let Some(t) = trace.as_mut() {
        t.set_target_triple_if_missing(effective_target);
    }

    let caps = dc
        .cluster_capabilities(&config.client.coordinator_url)
        .await
        .ok()
        .flatten();
    if caps.as_ref().is_some_and(|c| !c.has_rustdoc_worker) {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "no_rustdoc_worker",
        )
        .await;
    }

    let dag_store = DagStore::new(config.client_dag_dir());
    let Some(mut resolved_deps) = resolve_transitive_deps(
        &dag_store,
        Some(&dc),
        &remote.direct_externs,
        &remote.dep_search_dirs,
        false,
    )
    .await
    else {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "dag_closure_incomplete",
        )
        .await;
    };

    if has_non_portable_local_so_dep(&resolved_deps.files) {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "non_portable_local_so",
        )
        .await;
    }

    let mut effective_host_triple = toolchain.host_triple.clone();
    let mut shadow_so_to_macos: HashMap<String, String> = HashMap::new();
    let mut shadow_worker_host: Option<String> = None;
    let mut shadow_fallback_reason: Option<String> = None;

    if resolved_deps.has_dylib_inputs
        && crate::toolchain::is_darwin_target(effective_target)
        && matches!(
            dc.has_matching_host_worker(&config.client.coordinator_url, &toolchain.host_triple)
                .await,
            Ok(Some(false))
        )
        && let Ok(Some(selection)) = dc
            .resolve_shadow_host_for_link(
                &config.client.coordinator_url,
                &toolchain.release,
                &toolchain.commit_hash,
                &toolchain.llvm_version,
                effective_target,
                true,  // require_darwin_lld
                false, // require_msvc_lld
                false, // require_darwin_dsymutil
                false, // require_self_contained_linking
                false, // require_clippy
                true,  // require_rustdoc
            )
            .await
    {
        let shadow_ctx = ShadowResolveContext {
            config,
            daemon: &dc,
            dag_store: &dag_store,
            coordinator_url: &config.client.coordinator_url,
            selection: &selection,
            rustc_release: &toolchain.release,
            rustc_commit_hash: &toolchain.commit_hash,
        };
        match resolve_shadow_proc_macros(&shadow_ctx, &resolved_deps).await {
            Ok(substitutions) => {
                match apply_shadow_substitutions_to_resolved_deps(
                    &mut resolved_deps,
                    &substitutions,
                ) {
                    Ok(entries) => {
                        if let Some(t) = trace.as_mut() {
                            t.set_shadow_proc_macro_count(entries.len() as u32);
                        }
                        for entry in entries {
                            shadow_so_to_macos
                                .insert(entry.shadow_so_digest, entry.macos_digest);
                        }
                        effective_host_triple = selection.worker_host_triple.clone();
                        shadow_worker_host = Some(selection.worker_host_triple);
                    }
                    Err(reason) => {
                        tracing::debug!(
                            reason,
                            "shadow dependency substitution failed for rustdoc; falling back locally"
                        );
                        shadow_fallback_reason = Some(format!("shadow_proc_macro:{reason}"));
                    }
                }
            }
            Err(reason) => {
                tracing::debug!(
                    reason,
                    "shadow proc-macro resolution failed for rustdoc; falling back locally"
                );
                shadow_fallback_reason = Some(format!("shadow_proc_macro:{reason}"));
            }
        }
    }

    let min_worker_glibc = if resolved_deps.has_so_inputs {
        let Some(g) = resolved_deps.min_worker_glibc(client_glibc) else {
            return finish_rustdoc_local_fallback(
                trace,
                config,
                args,
                cwd,
                &client_env,
                Some(&dc),
                "missing_client_glibc",
            )
            .await;
        };
        Some(g)
    } else {
        None
    };
    if resolved_deps.has_host_dylib_inputs()
        && matches!(
            dc.has_matching_host_worker(&config.client.coordinator_url, &effective_host_triple)
                .await,
            Ok(Some(false))
        )
    {
        let reason = shadow_fallback_reason
            .as_deref()
            .unwrap_or("no_matching_host_worker");
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            reason,
        )
        .await;
    }

    let min_macos_version_override: Option<String> =
        if crate::toolchain::is_darwin_target(effective_target) {
            client_env
                .get("MACOSX_DEPLOYMENT_TARGET")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

    let proactive_libs =
        build_proactive_external_lib_requests(&remote.cli_native_libs, &resolved_deps.native_libs);
    let (needs_external_sysroot, _) =
        compute_needs_external_sysroot(remote, &proactive_libs, effective_target);
    let in_target_native_dirs: Vec<PathBuf> = remote
        .native_search_dirs
        .iter()
        .map(|d| d.path.clone())
        .collect();
    let sysroot_req = DaemonSysrootRequest {
        daemon: &dc,
        caps: caps.as_ref(),
        client_glibc,
        is_proc_macro_crate: false,
        target_triple: effective_target,
        external_native_search_dirs: &remote.external_native_search_dirs,
        external_framework_search_dirs: &remote.external_framework_search_dirs,
        in_target_native_dirs: &in_target_native_dirs,
        needs_external_sysroot,
        requires_bundled_rust_lld: false,
        proactive_libs: &proactive_libs,
        max_external_static_bytes: config.client.thin_target_max_external_static_bytes,
        min_macos_version_override: min_macos_version_override.as_deref(),
    };
    let Some(prepared) = prepare_daemon_remote_link_sysroot(&sysroot_req).await else {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "no_compatible_link_worker",
        )
        .await;
    };
    let base_sysroot_meta = prepared.base_sysroot_meta;
    let link_mode = prepared.link_mode;
    if let Some(t) = trace.as_mut() {
        t.set_link_mode(match link_mode {
            LinkMode::ClientVirtualSysroot => Some("client_virtual_sysroot"),
            LinkMode::WorkerNativeLibc => Some("worker_native_libc"),
            LinkMode::SelfContained => Some("self_contained"),
            LinkMode::None => None,
        });
    }

    let max_worker_glibc = if link_mode == LinkMode::WorkerNativeLibc {
        client_glibc
    } else {
        None
    };
    let no_cache = should_set_no_cache_for_remote_link(
        true,
        false,
        Some(link_mode),
        config.client.no_cache,
        config.client.cache_linked_binaries,
    );
    let thin_target_enabled = config.resolved_thin_target(false);
    let prefer_remote_queue = should_prefer_remote_queue(
        thin_target_enabled,
        config.client.thin_target_local_overflow,
        resolved_deps.stub_bytes_to_hydrate,
        config.client.thin_target_max_local_hydrate_bytes,
    );
    let is_workspace_crate = detect_is_workspace_crate(manifest_dir, &client_env);

    let mut base_normalized_args = remote.normalized_args.clone();
    if !rewrite_direct_extern_args(
        &mut base_normalized_args,
        &remote.direct_externs,
        &resolved_deps.direct_extern_canonical,
    ) {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "missing_direct_extern_canonical",
        )
        .await;
    }
    let extra_dep_args = build_extra_dep_args(&resolved_deps.extra_dep_dirs);
    let dep_dirs =
        collect_mapping_dep_dirs(&remote.dep_search_dirs, &resolved_deps.extra_dep_dirs);
    let native_dirs: Vec<(usize, PathBuf)> = remote
        .native_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();

    let direct_extern_crates: Vec<&str> = remote
        .direct_externs
        .iter()
        .map(|e| e.crate_name.as_str())
        .collect();
    let learned_env_key = crate_learned_env_key(
        manifest_dir,
        &remote.input_rs_abs,
        remote.crate_name.as_deref(),
        CrateTimeKind::Test,
    );
    let mut learned_keys = dc
        .get_learned_env(&learned_env_key)
        .await
        .unwrap_or_default();
    let proactive_manifest_env_key = detect_direct_manifest_env_macro_key_with_doc_comments(
        manifest_dir,
        &remote.input_rs_abs,
        true,
    );
    let daemon_can_mount_real_manifest = caps.as_ref().is_some_and(|c| {
        can_use_real_manifest_dir_mount(manifest_dir, &client_env) && c.has_manifest_dir_mount_worker
    });
    let daemon_can_mount_real_manifest_any_crate = caps.as_ref().is_some_and(|c| {
        can_use_real_manifest_dir_mount_any_crate(manifest_dir, &client_env)
            && c.has_manifest_dir_mount_worker
    });
    let daemon_can_mount_real_out_dir = caps.as_ref().is_some_and(|c| {
        can_use_real_out_dir_mount(out_dir_env, &client_env) && c.has_out_dir_mount_worker
    });
    if proactive_manifest_env_key.is_some() && !daemon_can_mount_real_manifest {
        return finish_rustdoc_local_fallback(
            trace,
            config,
            args,
            cwd,
            &client_env,
            Some(&dc),
            "doctest_manifest_env_dep",
        )
        .await;
    }
    let learned_manifest_env = learned_keys
        .iter()
        .any(|k| k == "CARGO_MANIFEST_DIR" || k == "CARGO_MANIFEST_PATH");
    let learned_out_dir_env = learned_keys.iter().any(|k| k == "OUT_DIR");
    let mut preserve_manifest_env_paths = (daemon_can_mount_real_manifest
        && proactive_manifest_env_key.is_some())
        || (daemon_can_mount_real_manifest_any_crate && learned_manifest_env);
    let mut preserve_out_dir_env_path = daemon_can_mount_real_out_dir
        && learned_out_dir_env
        && !(preserve_manifest_env_paths
            && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env));
    let daemon_has_ws_layout_worker = caps.as_ref().is_some_and(|c| c.has_workspace_layout_worker);
    let daemon_has_ws_manifest_worker = caps.as_ref().is_some_and(|c| c.has_ws_manifest_worker);
    let daemon_has_ws_extra_files_worker = caps.as_ref().is_some_and(|c| c.has_ws_extra_files_worker);
    let daemon_has_real_ws_manifest_worker = caps.as_ref().is_some_and(|c| c.has_real_ws_manifest_worker);

    let temp_root = tempfile::Builder::new()
        .prefix("shardc-rustdoc-")
        .tempdir()
        .context("failed creating temporary directory for rustdoc doctests")?;
    crate::platform::set_unix_mode(temp_root.path(), 0o700)?;
    let stage_dir = temp_root.path().join("stage");
    let bin_dir = temp_root.path().join("bin");
    fs::create_dir(&stage_dir)?;
    fs::create_dir(&bin_dir)?;
    crate::platform::set_unix_mode(&stage_dir, 0o700)?;
    crate::platform::set_unix_mode(&bin_dir, 0o700)?;

    let rustup_toolchain_hint = client_env
        .get("RUSTUP_TOOLCHAIN")
        .filter(|s| !s.is_empty())
        .cloned();
    let run_cwd = classified.test_run_directory.as_deref().unwrap_or(cwd);
    let forced_split_debuginfo = forced_remote_split_debuginfo_mode(
        remote.split_debuginfo.as_deref(),
        effective_target,
        false,
        false,
        remote.debuginfo_enabled,
        false,
    );

    let mut fallback_reason = String::from("daemon_execute_error");
    let mut cached_ws_manifest: Option<Option<WorkspaceRootManifest>> = None;
    let mut cached_ws_extra_files: Option<Vec<WorkspaceExtraFile>> = None;

    'bundle: for bundle_attempt in 0..2 {
        let use_bundles_this_attempt =
            caps.as_ref().is_none_or(|c| c.has_tree_bundle_worker) && bundle_attempt == 0;
        let mut collected = match try_collect_cargo_inputs_with_daemon_options(
            remote,
            &resolved_deps,
            manifest_dir,
            out_dir_env,
            config.client.max_source_bytes,
            &dc,
            CollectOptions {
                use_tree_bundles: use_bundles_this_attempt,
                out_dir_hygiene: config.client.out_dir_hygiene,
                skip_unused_out_dir: false,
            },
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                fallback_reason = err.fallback_reason().to_string();
                break 'bundle;
            }
        };

        if link_mode == LinkMode::ClientVirtualSysroot {
            if let Some(ref sysroot_meta) = base_sysroot_meta {
                upsert_sysroot_manifest_entries(
                    &mut collected.input_manifest,
                    &SysrootManifestDigests::from_cached_meta(sysroot_meta),
                );
            }
            if !remote.native_search_dirs.is_empty()
                && let Err(err) = append_in_target_native_so_stubs_daemon(
                    &mut collected,
                    &remote.native_search_dirs,
                    &dc,
                )
                .await
            {
                tracing::debug!(
                    error = %err,
                    "failed to collect in-target native .so stubs for rustdoc; falling back locally"
                );
                fallback_reason = "in_target_native_stubs_failed".to_string();
                break 'bundle;
            }
        }
        if let Some(t) = trace.as_mut() {
            t.set_input_files(collected.input_manifest.len() as u32);
        }

        let crates_io_hints = collect_crates_io_hints(
            manifest_dir,
            &collected.input_manifest,
            &client_env,
            config.client.max_source_bytes,
            use_bundles_this_attempt && caps.as_ref().is_some_and(|c| c.supports_crates_io_fetch),
        );

        let mut ws_rel = if !preserve_manifest_env_paths
            && daemon_has_ws_layout_worker
            && !remote.has_user_src_remap
            && is_workspace_crate
        {
            workspace_relative_subdir(
                manifest_dir,
                remote.input_rs_is_relative,
                &collected.client_src_root,
                cwd,
            )
        } else {
            None
        };
        let mut ws_manifest_bytes_len: Option<u64> = None;
        let mut ws_manifest_host_path: Option<PathBuf> = None;
        let mut real_ws_manifest_root = String::new();
        let mut ws_extra_bytes_len: u64 = 0;
        if preserve_manifest_env_paths {
            sync_preserved_real_ws_manifest(
                &mut collected.input_manifest,
                &mut collected.source_bytes,
                &mut real_ws_manifest_root,
                &mut collected.blob_paths,
                &mut ws_manifest_host_path,
                &mut ws_manifest_bytes_len,
                &mut cached_ws_manifest,
                daemon_has_real_ws_manifest_worker,
                is_workspace_crate,
                remote.has_user_src_remap,
                manifest_dir,
                cwd,
                out_dir_env,
                preserve_out_dir_env_path,
                config.client.max_source_bytes,
                trace.as_mut(),
            );
        } else if daemon_has_ws_manifest_worker
            && ws_rel
                .as_deref()
                .is_some_and(crate::action_key::can_stage_ws_manifest_for_rel)
            && let Some(mdir) = manifest_dir
            && let Some(wm) = cached_ws_manifest
                .get_or_insert_with(|| {
                    discover_workspace_root_manifest(mdir, cwd, config.client.max_source_bytes)
                })
                .as_ref()
            && collected.source_bytes.saturating_add(wm.bytes.len() as u64)
                <= config.client.max_source_bytes
        {
            collected
                .blob_paths
                .insert(wm.digest.clone(), wm.host_path.clone());
            collected.source_bytes = collected
                .source_bytes
                .saturating_add(wm.bytes.len() as u64);
            attach_ws_manifest_entry(&mut collected.input_manifest, wm);
            if let Some(t) = trace.as_mut() {
                t.set_input_files(collected.input_manifest.len() as u32);
            }
            ws_manifest_bytes_len = Some(wm.bytes.len() as u64);
            ws_manifest_host_path = Some(wm.host_path.clone());
        }
        if !preserve_manifest_env_paths
            && daemon_has_ws_extra_files_worker
            && let Some(rel) = ws_rel.as_deref().filter(|r| !r.is_empty())
            && let Some(mdir) = manifest_dir
        {
            let cached = cached_ws_extra_files.get_or_insert_with(|| {
                discover_workspace_extra_files(
                    mdir,
                    cwd,
                    rel,
                    Some(&remote.input_rs_abs),
                    config.client.max_source_bytes,
                )
            });
            let mut remaining_budget = config
                .client
                .max_source_bytes
                .saturating_sub(collected.source_bytes);
            let mut selected_count = 0usize;
            let mut added_bytes = 0u64;
            for f in cached.iter() {
                let len = f.bytes.len() as u64;
                if len > remaining_budget {
                    break;
                }
                remaining_budget -= len;
                added_bytes = added_bytes.saturating_add(len);
                selected_count += 1;
            }
            if selected_count > 0 {
                let selected = &cached[..selected_count];
                for f in selected {
                    collected
                        .blob_paths
                        .insert(f.digest.clone(), f.host_path.clone());
                }
                collected.source_bytes = collected.source_bytes.saturating_add(added_bytes);
                ws_extra_bytes_len = added_bytes;
                attach_ws_extra_entries(&mut collected.input_manifest, selected);
                if let Some(t) = trace.as_mut() {
                    t.set_input_files(collected.input_manifest.len() as u32);
                }
            }
        }

        let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
        let env_result = collect_normalized_env_with_options(
            &client_env,
            manifest_dir,
            out_dir_env,
            &config.client.forward_env,
            &EnvDiscoveryOptions {
                input_rs: Some(&remote.input_rs_abs),
                direct_extern_crates: &direct_extern_crates,
                learned_keys: &learned_keys,
                auto_discovery: config.client.auto_env_discovery,
                preserve_manifest_env_paths,
                preserve_out_dir_env_path,
                canonical_manifest_dir: canon_mdir.as_deref(),
                scan_doc_comments: true,
                strip_rustc_bootstrap: true,
                ..Default::default()
            },
        );
        for k in &env_result.blocked_secret_keys {
            tracing::warn!(
                key = %k,
                "crate references env var blocked from automatic remote forwarding as a potential secret; add it to client.forward_env to opt in, or compile locally"
            );
        }

        let rel_rs_canonical = collected.rel_rs_canonical;
        let rustdoc_supports_remap =
            crate::action_key::rustdoc_supports_remap_path_prefix(&toolchain.release);
        let remap_args = if rustdoc_supports_remap {
            portable_canonical_remap_args(
                manifest_dir,
                remote.input_rs_is_relative,
                is_workspace_crate,
                &collected.client_src_root,
                cwd,
                ws_rel.is_some(),
                out_dir_env.is_some() && !preserve_out_dir_env_path,
            )
        } else {
            Vec::new()
        };
        let normalized_args = build_rustdoc_normalized_args(
            &base_normalized_args,
            remote.input_rs_arg_idx,
            &rel_rs_canonical,
            ws_rel.as_deref(),
            &remap_args,
            &extra_dep_args,
            forced_split_debuginfo,
        );

        let mut mapping = PathMapping {
            src_root: collected.client_src_root,
            out_dir_root: out_dir_env_norm.clone(),
            emit_root: remote.client_out_dir.clone(),
            dep_dirs: dep_dirs.clone(),
            native_dirs: native_dirs.clone(),
            canonical_manifest_dir: canon_mdir,
            canonical_ws_root: ws_rel.as_ref().map(|_| lexical_normalize(cwd)),
            ws_manifest_host_path,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let mut req = ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: toolchain.release.clone(),
            rustc_commit_hash: toolchain.commit_hash.clone(),
            rustc_commit_date: toolchain.commit_date.clone(),
            host_triple: effective_host_triple.clone(),
            target_triple: effective_target.to_string(),
            llvm_version: toolchain.llvm_version.clone(),
            normalized_args,
            normalized_env: env_result.env_vars,
            input_manifest: collected.input_manifest,
            no_cache,
            client_glibc,
            local_idle_slots: 0,
            rustup_toolchain_hint: rustup_toolchain_hint.clone(),
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
            allow_cgu_sharding: false,
            crates_io_hints,
            omit_output_blobs: false,
            session_id: String::new(),
            prefer_remote_queue,
            link_mode: link_mode as i32,
            min_worker_glibc,
            max_worker_glibc,
            source_bytes: collected.source_bytes,
            is_workspace_crate,
            parallel_frontend_threads: 0,
            driver_kind: DriverKind::RustdocTest as i32,
            rustdoc_merge_mode: classified.merge_mode as i32,
            real_ws_manifest_root,
            thinlto_mode: 0,
            delta_base_digest: String::new(),
            disable_fast_rmeta: false,
        };

        let mut reactive_retry_count: u8 = 0;
        let mut env_retry_count: u8 = 0;
        let mut manifest_retry_done = false;
        let mut out_dir_retry_done = false;
        let mut effective_libs = proactive_libs.clone();
        let mut current_sysroot_digests = base_sysroot_meta
            .as_ref()
            .map(SysrootManifestDigests::from_cached_meta);

        'reactive: loop {
            match dc
                .execute_remote_streaming(
                    &config.client.coordinator_url,
                    &req,
                    &collected.blob_paths,
                    &collected.tree_bundle_specs,
                    &collected.stub_input_paths,
                    config.client.colocated_worker,
                    None,
                    None,
                    Some(&stage_dir),
                )
                .await
            {
                Ok(RemoteDaemonOutcome::MissingStubs {
                    missing_stubs,
                    stats,
                }) => {
                    if let Some(t) = trace.as_mut() {
                        t.merge_remote_stats(&stats);
                    }
                    let mut evicted_shadow = false;
                    for (digest, _) in &missing_stubs {
                        if let Some(macos_digest) = shadow_so_to_macos.get(digest) {
                            evicted_shadow = true;
                            if let Some(worker_host) = shadow_worker_host.as_deref() {
                                let _ = dag_store.remove_shadow_mapping(macos_digest, worker_host);
                            }
                        }
                    }
                    if evicted_shadow {
                        fallback_reason = "shadow_proc_macro_cas_evicted".to_string();
                        break 'bundle;
                    }
                    let out = missing_stub_wrap_output(&missing_stubs, &dag_store, true);
                    if let Some(t) = trace.as_mut() {
                        t.set_outcome("error", Some("missing_stubs".to_string()));
                    }
                    finish_trace_and_upload_span(
                        trace,
                        &out,
                        config,
                        cwd,
                        &client_env,
                        Some(&dc),
                        false,
                    )
                    .await;
                    return Ok(1);
                }
                Ok(RemoteDaemonOutcome::Fallback {
                    reason,
                    retry_without_tree_bundles,
                    missing_native_libs,
                    stats,
                    user_notice,
                    ..
                }) => {
                    if let Some(t) = trace.as_mut() {
                        t.merge_remote_stats(&stats);
                    }
                    if retry_without_tree_bundles
                        && use_bundles_this_attempt
                        && link_mode != LinkMode::ClientVirtualSysroot
                    {
                        let _ = dc
                            .invalidate_cluster_status(&config.client.coordinator_url)
                            .await;
                        continue 'bundle;
                    }
                    if link_mode == LinkMode::ClientVirtualSysroot
                        && !missing_native_libs.is_empty()
                        && reactive_retry_count < 2
                        && try_reactive_daemon_sysroot_upgrade(
                            &sysroot_req,
                            &mut effective_libs,
                            &missing_native_libs,
                            &mut req.input_manifest,
                            &mut current_sysroot_digests,
                        )
                        .await
                    {
                        reactive_retry_count += 1;
                        continue 'reactive;
                    }
                    if let Some(notice) = user_notice {
                        eprintln!("shardc: {notice}");
                    }
                    if reason.contains("no eligible") {
                        let _ = dc
                            .invalidate_cluster_status(&config.client.coordinator_url)
                            .await;
                    }
                    fallback_reason = reason;
                    break 'bundle;
                }
                Ok(RemoteDaemonOutcome::Completed {
                    result,
                    output_blobs,
                    staged_output_files,
                    uds_claim_guard,
                    from_action_cache,
                    stats,
                    ..
                }) => {
                    if let Some(t) = trace.as_mut() {
                        t.merge_remote_stats(&stats);
                    }
                    let rewritten_stdout = rewrite_stderr(&result.stdout, &mapping);
                    let rewritten_stderr = rewrite_stderr(&result.stderr, &mapping);

                    if result.exit_code != 0 {
                        drop(uds_claim_guard);
                        let missing_keys = extract_missing_compile_env_keys_streams(
                            &rewritten_stdout,
                            &rewritten_stderr,
                            &client_env,
                        );
                        if config.client.auto_env_discovery
                            && !missing_keys.is_empty()
                            && env_retry_count < 2
                        {
                            let newly_learned = record_learned_env_and_warn_secrets(
                                &dc,
                                &learned_env_key,
                                &missing_keys,
                                &learned_keys,
                                &client_env,
                            )
                            .await;
                            if !newly_learned.is_empty() {
                                learned_keys.extend(newly_learned);
                                let canon_mdir =
                                    canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
                                let updated = collect_normalized_env_with_options(
                                    &client_env,
                                    manifest_dir,
                                    out_dir_env,
                                    &config.client.forward_env,
                                    &EnvDiscoveryOptions {
                                        input_rs: Some(&remote.input_rs_abs),
                                        direct_extern_crates: &direct_extern_crates,
                                        learned_keys: &learned_keys,
                                        auto_discovery: config.client.auto_env_discovery,
                                        preserve_manifest_env_paths,
                                        preserve_out_dir_env_path,
                                        canonical_manifest_dir: canon_mdir.as_deref(),
                                        scan_doc_comments: true,
                                        strip_rustc_bootstrap: true,
                                        ..Default::default()
                                    },
                                );
                                if updated.env_vars != req.normalized_env {
                                    req.normalized_env = updated.env_vars;
                                    env_retry_count += 1;
                                    continue 'reactive;
                                }
                            }
                        }
                        if crate::coordinator::admin_events::is_rust_oom_completion(
                            result.exit_code,
                            &result.stderr,
                        ) {
                            tracing::warn!(
                                exit_code = result.exit_code,
                                "remote rustdoc worker exceeded memory limit; falling back locally"
                            );
                            fallback_reason = "worker_oom".to_string();
                            break 'bundle;
                        }
                        if should_fallback_on_compile_error_streams(
                            &rewritten_stdout,
                            &rewritten_stderr,
                            manifest_dir,
                            cwd,
                            &client_env,
                        ) {
                            fallback_reason = "compile_error_local_fallback".to_string();
                            break 'bundle;
                        }
                        if (!shadow_so_to_macos.is_empty()
                            || resolved_deps.has_shadow_tainted_inputs)
                            && (stderr_indicates_crate_svh_mismatch(&rewritten_stderr)
                                || stderr_indicates_crate_svh_mismatch(&rewritten_stdout))
                        {
                            fallback_reason = "shadow_svh_mismatch_local_fallback".to_string();
                            break 'bundle;
                        }
                        let mut stdout = std::io::stdout().lock();
                        stdout.write_all(&rewritten_stdout)?;
                        stdout.flush()?;
                        let mut stderr = std::io::stderr().lock();
                        stderr.write_all(&rewritten_stderr)?;
                        stderr.flush()?;
                        if let Some(t) = trace.as_mut() {
                            t.set_outcome(
                                if from_action_cache {
                                    "remote_hit"
                                } else {
                                    "remote_miss"
                                },
                                None,
                            );
                            let mut combined = rewritten_stdout;
                            if !combined.is_empty()
                                && !rewritten_stderr.is_empty()
                                && !combined.ends_with(b"\n")
                            {
                                combined.push(b'\n');
                            }
                            combined.extend_from_slice(&rewritten_stderr);
                            if !combined.is_empty() {
                                t.set_telemetry_stderr(combined);
                            }
                        }
                        finish_trace_and_upload_span(
                            trace,
                            &WrapOutput {
                                exit_code: result.exit_code,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                            },
                            config,
                            cwd,
                            &client_env,
                            Some(&dc),
                            false,
                        )
                        .await;
                        return Ok(result.exit_code);
                    }

                    if result.embeds_canonical_out_path && !preserve_out_dir_env_path {
                        drop(uds_claim_guard);
                        if daemon_can_mount_real_out_dir {
                            let _ = dc
                                .record_learned_env(&learned_env_key, &["OUT_DIR".to_string()])
                                .await;
                        }
                        if daemon_can_mount_real_out_dir
                            && !out_dir_retry_done
                            && !(preserve_manifest_env_paths
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    out_dir_env,
                                ))
                        {
                            out_dir_retry_done = true;
                            preserve_out_dir_env_path = true;
                            let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
                            let updated = collect_normalized_env_with_options(
                                &client_env,
                                manifest_dir,
                                out_dir_env,
                                &config.client.forward_env,
                                &EnvDiscoveryOptions {
                                    input_rs: Some(&remote.input_rs_abs),
                                    direct_extern_crates: &direct_extern_crates,
                                    learned_keys: &learned_keys,
                                    auto_discovery: config.client.auto_env_discovery,
                                    preserve_manifest_env_paths,
                                    preserve_out_dir_env_path: true,
                                    canonical_manifest_dir: canon_mdir.as_deref(),
                                    scan_doc_comments: true,
                                    strip_rustc_bootstrap: true,
                                    ..Default::default()
                                },
                            );
                            let remap_args = if rustdoc_supports_remap {
                                portable_canonical_remap_args(
                                    manifest_dir,
                                    remote.input_rs_is_relative,
                                    is_workspace_crate,
                                    &mapping.src_root,
                                    cwd,
                                    ws_rel.is_some(),
                                    out_dir_env.is_some() && !preserve_out_dir_env_path,
                                )
                            } else {
                                Vec::new()
                            };
                            req.normalized_args = build_rustdoc_normalized_args(
                                &base_normalized_args,
                                remote.input_rs_arg_idx,
                                &rel_rs_canonical,
                                ws_rel.as_deref(),
                                &remap_args,
                                &extra_dep_args,
                                forced_split_debuginfo,
                            );
                            if preserve_manifest_env_paths && !req.real_ws_manifest_root.is_empty()
                            {
                                sync_preserved_real_ws_manifest(
                                    &mut req.input_manifest,
                                    &mut req.source_bytes,
                                    &mut req.real_ws_manifest_root,
                                    &mut collected.blob_paths,
                                    &mut mapping.ws_manifest_host_path,
                                    &mut ws_manifest_bytes_len,
                                    &mut cached_ws_manifest,
                                    daemon_has_real_ws_manifest_worker,
                                    is_workspace_crate,
                                    remote.has_user_src_remap,
                                    manifest_dir,
                                    cwd,
                                    out_dir_env,
                                    preserve_out_dir_env_path,
                                    config.client.max_source_bytes,
                                    trace.as_mut(),
                                );
                            }
                            req.normalized_env = updated.env_vars;
                            continue 'reactive;
                        }
                        fallback_reason = "out_dir_path_baked_in_output".to_string();
                        break 'bundle;
                    }

                    if result.embeds_canonical_src_path && !preserve_manifest_env_paths {
                        drop(uds_claim_guard);
                        let _ = dc
                            .record_learned_env(
                                &learned_env_key,
                                &["CARGO_MANIFEST_DIR".to_string()],
                            )
                            .await;
                        if daemon_can_mount_real_manifest_any_crate
                            && !manifest_retry_done
                            && !(preserve_out_dir_env_path
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    out_dir_env,
                                ))
                        {
                            manifest_retry_done = true;
                            preserve_manifest_env_paths = true;
                            ws_rel = None;
                            let updated = collect_normalized_env_with_options(
                                &client_env,
                                manifest_dir,
                                out_dir_env,
                                &config.client.forward_env,
                                &EnvDiscoveryOptions {
                                    input_rs: Some(&remote.input_rs_abs),
                                    direct_extern_crates: &direct_extern_crates,
                                    learned_keys: &learned_keys,
                                    auto_discovery: config.client.auto_env_discovery,
                                    preserve_manifest_env_paths: true,
                                    preserve_out_dir_env_path,
                                    canonical_manifest_dir: None,
                                    scan_doc_comments: true,
                                    strip_rustc_bootstrap: true,
                                    ..Default::default()
                                },
                            );
                            let remap_args = if rustdoc_supports_remap {
                                portable_canonical_remap_args(
                                    manifest_dir,
                                    remote.input_rs_is_relative,
                                    is_workspace_crate,
                                    &mapping.src_root,
                                    cwd,
                                    false,
                                    out_dir_env.is_some() && !preserve_out_dir_env_path,
                                )
                            } else {
                                Vec::new()
                            };
                            req.normalized_args = build_rustdoc_normalized_args(
                                &base_normalized_args,
                                remote.input_rs_arg_idx,
                                &rel_rs_canonical,
                                None,
                                &remap_args,
                                &extra_dep_args,
                                forced_split_debuginfo,
                            );
                            mapping.canonical_manifest_dir = None;
                            mapping.canonical_ws_root = None;
                            if remove_ws_extra_entries(&mut req.input_manifest) {
                                req.source_bytes =
                                    req.source_bytes.saturating_sub(ws_extra_bytes_len);
                                ws_extra_bytes_len = 0;
                                if let Some(t) = trace.as_mut() {
                                    t.set_input_files(req.input_manifest.len() as u32);
                                }
                            }
                            sync_preserved_real_ws_manifest(
                                &mut req.input_manifest,
                                &mut req.source_bytes,
                                &mut req.real_ws_manifest_root,
                                &mut collected.blob_paths,
                                &mut mapping.ws_manifest_host_path,
                                &mut ws_manifest_bytes_len,
                                &mut cached_ws_manifest,
                                daemon_has_real_ws_manifest_worker,
                                is_workspace_crate,
                                remote.has_user_src_remap,
                                manifest_dir,
                                cwd,
                                out_dir_env,
                                preserve_out_dir_env_path,
                                config.client.max_source_bytes,
                                trace.as_mut(),
                            );
                            req.normalized_env = updated.env_vars;
                            continue 'reactive;
                        }
                        fallback_reason = "src_dir_path_baked_in_output".to_string();
                        break 'bundle;
                    }

                    let exes = match validate_and_materialize_doctests(
                        &result,
                        &output_blobs,
                        &staged_output_files,
                        &bin_dir,
                    ) {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "failed to validate/materialize doctest outputs; falling back locally"
                            );
                            drop(uds_claim_guard);
                            fallback_reason = "doctest_materialize_failed".to_string();
                            break 'bundle;
                        }
                    };
                    drop(uds_claim_guard);

                    if classified.has_unmerged_unsupported_test_args
                        && exes.iter().any(|e| !e.is_merged)
                    {
                        return finish_rustdoc_local_fallback(
                            trace,
                            config,
                            args,
                            cwd,
                            &client_env,
                            Some(&dc),
                            "unmerged_special_test_args",
                        )
                        .await;
                    }

                    if let Some(t) = trace.as_mut() {
                        t.set_outcome(
                            if from_action_cache {
                                "remote_hit"
                            } else {
                                "remote_miss"
                            },
                            None,
                        );
                    }
                    let local_started = Instant::now();
                    let test_res = execute_materialized_doctests(
                        &exes,
                        run_cwd,
                        &rewritten_stdout,
                        &rewritten_stderr,
                    )
                    .await;
                    if let Some(t) = trace.as_mut() {
                        t.add_local_exec_ms(local_started.elapsed().as_millis() as u64);
                    }
                    finish_trace_and_upload_span(
                        trace,
                        &WrapOutput {
                            exit_code: 0,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        },
                        config,
                        cwd,
                        &client_env,
                        Some(&dc),
                        false,
                    )
                    .await;
                    return test_res;
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "daemon ExecuteRemote failed for rustdoc --test; falling back locally"
                    );
                    fallback_reason = "daemon_execute_error".to_string();
                    break 'bundle;
                }
            }
        }
    }

    finish_rustdoc_local_fallback(
        trace,
        config,
        args,
        cwd,
        &client_env,
        Some(&dc),
        &fallback_reason,
    )
    .await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use crate::doctest::DoctestExecutableEntry;
    use tempfile::TempDir;

    fn linux_glibc() -> Option<GlibcVersion> {
        Some(GlibcVersion {
            major: 2,
            minor: 35,
        })
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn args_has_test_flag_ignores_flag_values_and_post_double_dash() {
        let dir = TempDir::new().unwrap();
        assert!(args_has_test_flag(
            &[s("--test"), s("src/lib.rs")],
            dir.path()
        ));
        assert!(!args_has_test_flag(
            &[s("--crate-name"), s("--test"), s("src/lib.rs")],
            dir.path()
        ));
        assert!(!args_has_test_flag(
            &[s("--test-args"), s("--test"), s("src/lib.rs")],
            dir.path()
        ));
        assert!(!args_has_test_flag(
            &[s("--"), s("--test"), s("src/lib.rs")],
            dir.path()
        ));

        let rsp_path = dir.path().join("args.rsp");
        fs::write(&rsp_path, "--edition\n2024\n--test\nsrc/lib.rs\n").unwrap();
        assert!(args_has_test_flag(&[s("@args.rsp")], dir.path()));
    }

    #[test]
    fn classify_rustdoc_test_args_accepts_cargo_invocation_and_strips_target_and_run_dir() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        let mdir = ws.join("crates/app");
        let target_dir = ws.join("target");
        let deps_dir = target_dir.join("debug/deps");
        let native_in_target = target_dir.join("debug/build/sys-1/out");
        let run_dir = mdir.clone();

        let args = vec![
            s("--edition"),
            s("2024"),
            s("--crate-type"),
            s("lib"),
            s("--crate-name"),
            s("app_lib"),
            s("--test"),
            s("--test-run-directory"),
            run_dir.to_string_lossy().into_owned(),
            s("--target"),
            s("x86_64-unknown-linux-gnu"),
            s("-L"),
            format!("dependency={}", deps_dir.display()),
            s("--library-path"),
            format!("native={}", native_in_target.display()),
            s("--extern"),
            format!("dep_math={}/libdep_math-abc.rlib", deps_dir.display()),
            s("-C"),
            s("linker=cc"),
            s("-C"),
            s("link-arg=-fuse-ld=lld"),
            s("src/lib.rs"),
        ];

        let classified = match classify_rustdoc_test_args(
            &args,
            &mdir,
            Some(&mdir),
            None,
            Some(&target_dir),
            &[],
            "x86_64-unknown-linux-gnu",
            "1.99.1",
            linux_glibc(),
            false,
        ) {
            RustdocClassification::Remote(c) => c,
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got LocalOnly({r})"),
        };

        assert_eq!(classified.test_run_directory.as_deref(), Some(run_dir.as_path()));
        assert_eq!(classified.merge_mode, RustdocMergeMode::RustdocMergeDefault);
        assert!(!classified.has_unmerged_unsupported_test_args);
        assert_eq!(
            classified.remote.derived_target_root.as_deref(),
            Some(target_dir.join("debug").as_path())
        );
        assert_eq!(classified.remote.client_out_dir, deps_dir);
        assert_eq!(classified.remote.dep_search_dirs.len(), 1);
        assert_eq!(classified.remote.native_search_dirs.len(), 1);
        assert_eq!(classified.remote.direct_externs.len(), 1);
        assert!(
            !classified
                .remote
                .normalized_args
                .iter()
                .any(|a| a == "--target" || a == "--test-run-directory" || a == "linker=cc")
        );
        assert!(
            classified
                .remote
                .normalized_args
                .contains(&format!("dependency={CANONICAL_PREFIX}/deps/0"))
        );
        assert!(
            classified
                .remote
                .normalized_args
                .contains(&format!("native={CANONICAL_PREFIX}/native/0"))
        );
    }

    #[test]
    fn classify_rustdoc_test_args_rejects_forbidden_flags_and_cross_os() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();

        let run_classify = |extra: &[&str], host: &str, release: &str| -> RustdocClassification {
            let mut args: Vec<String> = vec![s("--edition"), s("2024"), s("--test")];
            args.extend(extra.iter().map(|v| (*v).to_string()));
            args.push(s("src/lib.rs"));
            classify_rustdoc_test_args(
                &args,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                host,
                release,
                linux_glibc(),
                false,
            )
        };

        for forbidden in [
            &["-l", "z"][..],
            &["-Z", "unstable-options"],
            &["--remap-path-scope", "all"],
            &["--persist-doctests", "/tmp/d"],
            &["--no-run"],
            &["--merge-doctests=yes"],
            &["--test-runtool", "/bin/true"],
            &["--test-builder", "/bin/true"],
            &["--html-in-header", "head.html"],
            &["-C", "linker-plugin-lto"],
            &["-C", "target-cpu=NATIVE"],
            &["-C", "extra-filename=../x"],
            &["-g"],
            &["-L", "framework=/opt/fw"],
        ] {
            assert!(
                matches!(
                    run_classify(forbidden, "x86_64-unknown-linux-gnu", "1.99.1"),
                    RustdocClassification::LocalOnly(_)
                ),
                "expected {forbidden:?} to be rejected on Linux"
            );
        }

        // --remap-path-prefix rejected on 1.95, accepted on 1.99.1 with has_user_src_remap = true.
        let remap = format!("--remap-path-prefix={}=.", mdir.display());
        assert!(matches!(
            run_classify(&[remap.as_str()], "x86_64-unknown-linux-gnu", "1.95.0"),
            RustdocClassification::LocalOnly("unsupported_rustdoc_remap_path_prefix")
        ));
        match run_classify(&[remap.as_str()], "x86_64-unknown-linux-gnu", "1.99.1") {
            RustdocClassification::Remote(c) => {
                assert!(c.remote.has_user_src_remap);
                assert!(
                    c.remote
                        .normalized_args
                        .contains(&format!("{CANONICAL_PREFIX}/src=."))
                );
            }
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got {r}"),
        }

        // Cross-OS Linux->Darwin and Intel macOS remain ineligible.
        assert!(matches!(
            run_classify(
                &["--target", "aarch64-apple-darwin"],
                "x86_64-unknown-linux-gnu",
                "1.99.1",
            ),
            RustdocClassification::LocalOnly("ineligible_remote_link_target")
        ));
        assert!(matches!(
            classify_rustdoc_test_args(
                &[
                    s("--edition"),
                    s("2024"),
                    s("--test"),
                    s("--target"),
                    s("x86_64-apple-darwin"),
                    s("src/lib.rs"),
                ],
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "x86_64-apple-darwin",
                "1.99.1",
                None,
                false,
            ),
            RustdocClassification::LocalOnly("ineligible_remote_link_target")
        ));
    }

    #[test]
    fn classify_rustdoc_test_args_supports_darwin_arm64_debuginfo_framework_and_link_args() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();

        let run_darwin = |extra: &[&str]| -> RustdocClassification {
            let mut args: Vec<String> = vec![
                s("--edition"),
                s("2024"),
                s("--test"),
                s("--target"),
                s("aarch64-apple-darwin"),
            ];
            args.extend(extra.iter().map(|v| (*v).to_string()));
            args.push(s("--"));
            args.push(s("src/lib.rs"));
            classify_rustdoc_test_args(
                &args,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "aarch64-apple-darwin",
                "1.99.1",
                None,
                false,
            )
        };

        // 1. Default Darwin invocation injects -C debuginfo=0 before `--`, accepts -L framework=
        //    (stripped from normalized_args) and valid Darwin -C link-arg=-Wl,-dead_strip.
        match run_darwin(&[
            "-L",
            "framework=/opt/fw",
            "-C",
            "link-arg=-Wl,-dead_strip",
        ]) {
            RustdocClassification::Remote(c) => {
                assert_eq!(c.remote.external_framework_search_dirs, vec![PathBuf::from("/opt/fw")]);
                assert!(c.remote.requires_external_native_linking);
                assert!(!c.remote.debuginfo_enabled);
                assert!(
                    !c.remote
                        .normalized_args
                        .iter()
                        .any(|a| a.contains("framework=")),
                    "expected -L framework= stripped: {:?}",
                    c.remote.normalized_args
                );
                let ddash_pos = c
                    .remote
                    .normalized_args
                    .iter()
                    .position(|a| a == "--")
                    .unwrap();
                assert_eq!(
                    &c.remote.normalized_args[ddash_pos - 2..ddash_pos],
                    &[s("-C"), s("debuginfo=0")]
                );
                assert_eq!(c.remote.normalized_args[c.remote.input_rs_arg_idx], "src/lib.rs");
            }
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got {r}"),
        }

        // 2. Explicit non-zero debuginfo or -g falls back locally with darwin_rustdoc_debuginfo_local.
        assert!(matches!(
            run_darwin(&["-C", "debuginfo=2"]),
            RustdocClassification::LocalOnly("darwin_rustdoc_debuginfo_local")
        ));
        assert!(matches!(
            run_darwin(&["-g"]),
            RustdocClassification::LocalOnly("darwin_rustdoc_debuginfo_local")
        ));

        // 3. Last debuginfo flag wins (-C debuginfo=2 followed by -C debuginfo=0 -> Remote).
        match run_darwin(&["-C", "debuginfo=2", "-C", "debuginfo=0"]) {
            RustdocClassification::Remote(c) => {
                assert!(!c.remote.debuginfo_enabled);
            }
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got {r}"),
        }

        // 4. Incomplete Darwin link-arg pair fails DarwinLinkArgValidator::finish().
        assert!(matches!(
            run_darwin(&["-C", "link-arg=-framework"]),
            RustdocClassification::LocalOnly("unsupported codegen flag")
        ));
    }

    #[test]
    fn classify_rustdoc_test_args_merge_mode_and_special_test_args() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();

        let args_2021 = vec![
            s("--edition"),
            s("2021"),
            s("--test"),
            s("--test-args"),
            s("--format  json"),
            s("src/lib.rs"),
        ];
        assert!(matches!(
            classify_rustdoc_test_args(
                &args_2021,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "x86_64-unknown-linux-gnu",
                "1.99.1",
                linux_glibc(),
                false,
            ),
            RustdocClassification::LocalOnly("unmerged_special_test_args")
        ));

        match classify_rustdoc_test_args(
            &args_2021,
            mdir,
            Some(mdir),
            None,
            None,
            &[],
            "x86_64-unknown-linux-gnu",
            "1.99.1",
            linux_glibc(),
            true,
        ) {
            RustdocClassification::Remote(c) => {
                assert_eq!(c.merge_mode, RustdocMergeMode::RustdocMergeForceMerged);
                assert!(c.has_unmerged_unsupported_test_args);
            }
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got {r}"),
        }

        let args_2024 = vec![
            s("--edition"),
            s("2024"),
            s("--test"),
            s("--test-args"),
            s("--format  json"),
            s("src/lib.rs"),
        ];
        match classify_rustdoc_test_args(
            &args_2024,
            mdir,
            Some(mdir),
            None,
            None,
            &[],
            "x86_64-unknown-linux-gnu",
            "1.99.1",
            linux_glibc(),
            false,
        ) {
            RustdocClassification::Remote(c) => {
                assert_eq!(c.merge_mode, RustdocMergeMode::RustdocMergeDefault);
                assert!(c.has_unmerged_unsupported_test_args);
            }
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got {r}"),
        }
    }

    #[test]
    fn validate_and_materialize_doctests_enforces_bijection_digest_and_perms() {
        let dir = TempDir::new().unwrap();
        let stage_dir = dir.path().join("stage");
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&stage_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        // 1. Valid 0-exe manifest.
        let empty_manifest = serde_json::to_vec(&DoctestManifest {
            schema_version: crate::doctest::DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: Vec::new(),
        })
        .unwrap();
        let empty_manifest_digest = blake3::hash(&empty_manifest).to_hex().to_string();
        let mut blobs = HashMap::new();
        blobs.insert(empty_manifest_digest.clone(), empty_manifest.clone());
        let empty_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: DOCTEST_MANIFEST_FILENAME.to_string(),
                digest: empty_manifest_digest,
                size_bytes: empty_manifest.len() as u64,
                is_executable: false,
            }],
            ..Default::default()
        };
        let empty_exes =
            validate_and_materialize_doctests(&empty_result, &blobs, &HashMap::new(), &bin_dir)
                .expect("0-exe manifest should succeed");
        assert!(empty_exes.is_empty());

        // 2. Valid 2-exe manifest with duplicate-digest standalone exes (1 staged, 1 in blob).
        let exe_bytes = b"#!/bin/sh\necho ok\n".to_vec();
        let exe_digest = blake3::hash(&exe_bytes).to_hex().to_string();
        let staged_exe_path = stage_dir.join("dup_exe");
        fs::write(&staged_exe_path, &exe_bytes).unwrap();
        let mut staged_files = HashMap::new();
        staged_files.insert(exe_digest.clone(), staged_exe_path.clone());

        let two_manifest = serde_json::to_vec(&DoctestManifest {
            schema_version: crate::doctest::DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: vec![
                DoctestExecutableEntry {
                    rel_path: "doctests/0/rust_out".to_string(),
                    is_merged: false,
                    digest: exe_digest.clone(),
                },
                DoctestExecutableEntry {
                    rel_path: "doctests/1/rust_out".to_string(),
                    is_merged: false,
                    digest: exe_digest.clone(),
                },
            ],
        })
        .unwrap();
        let two_manifest_digest = blake3::hash(&two_manifest).to_hex().to_string();
        let mut two_blobs = HashMap::new();
        two_blobs.insert(two_manifest_digest.clone(), two_manifest.clone());

        let two_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: DOCTEST_MANIFEST_FILENAME.to_string(),
                    digest: two_manifest_digest.clone(),
                    size_bytes: two_manifest.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "doctests/0/rust_out".to_string(),
                    digest: exe_digest.clone(),
                    size_bytes: exe_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "doctests/1/rust_out".to_string(),
                    digest: exe_digest.clone(),
                    size_bytes: exe_bytes.len() as u64,
                    is_executable: true,
                },
            ],
            ..Default::default()
        };
        let two_exes =
            validate_and_materialize_doctests(&two_result, &two_blobs, &staged_files, &bin_dir)
                .expect("2-exe manifest should succeed");
        assert_eq!(two_exes.len(), 2);
        assert!(
            staged_exe_path.exists(),
            "staged file must never be unlinked"
        );
        for exe in &two_exes {
            let mode = fs::metadata(&exe.local_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Also verify inline blob materialization works with 0o700 perms.
        let mut inline_blobs = two_blobs.clone();
        inline_blobs.insert(exe_digest.clone(), exe_bytes.clone());
        let inline_exes =
            validate_and_materialize_doctests(&two_result, &inline_blobs, &HashMap::new(), &bin_dir)
                .expect("inline blob manifest should succeed");
        assert_eq!(inline_exes.len(), 2);

        // 3. Reject symlinked staged file.
        let symlink_path = stage_dir.join("symlink_exe");
        std::os::unix::fs::symlink(&staged_exe_path, &symlink_path).unwrap();
        let mut symlink_staged = HashMap::new();
        symlink_staged.insert(exe_digest.clone(), symlink_path);
        assert!(
            validate_and_materialize_doctests(&two_result, &two_blobs, &symlink_staged, &bin_dir)
                .is_err()
        );

        // 4. Reject extra unlisted output file.
        let mut extra_result = two_result.clone();
        extra_result.outputs.push(OutputFile {
            rel_path: "extra.rlib".to_string(),
            digest: exe_digest.clone(),
            size_bytes: exe_bytes.len() as u64,
            is_executable: false,
        });
        assert!(
            validate_and_materialize_doctests(&extra_result, &two_blobs, &staged_files, &bin_dir)
                .is_err()
        );

        // 5. Reject missing executable output.
        let mut missing_exe_result = two_result.clone();
        missing_exe_result.outputs.pop();
        assert!(
            validate_and_materialize_doctests(
                &missing_exe_result,
                &two_blobs,
                &staged_files,
                &bin_dir,
            )
            .is_err()
        );

        // 6. Reject mismatched size / digest.
        let mut bad_size_result = two_result.clone();
        bad_size_result.outputs[1].size_bytes += 1;
        assert!(
            validate_and_materialize_doctests(
                &bad_size_result,
                &two_blobs,
                &staged_files,
                &bin_dir,
            )
            .is_err()
        );
        let mut bad_digest_result = two_result.clone();
        bad_digest_result.outputs[1].digest = "0".repeat(64);
        assert!(
            validate_and_materialize_doctests(
                &bad_digest_result,
                &two_blobs,
                &staged_files,
                &bin_dir,
            )
            .is_err()
        );

        // 7. Reject invalid rel_path.
        let bad_path_manifest = serde_json::to_vec(&DoctestManifest {
            schema_version: crate::doctest::DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: vec![DoctestExecutableEntry {
                rel_path: "doctests/01/rust_out".to_string(),
                is_merged: false,
                digest: exe_digest.clone(),
            }],
        })
        .unwrap();
        let bad_path_digest = blake3::hash(&bad_path_manifest).to_hex().to_string();
        let mut bad_path_blobs = HashMap::new();
        bad_path_blobs.insert(bad_path_digest.clone(), bad_path_manifest.clone());
        let bad_path_result = ActionResult {
            outputs: vec![
                OutputFile {
                    rel_path: DOCTEST_MANIFEST_FILENAME.to_string(),
                    digest: bad_path_digest,
                    size_bytes: bad_path_manifest.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "doctests/01/rust_out".to_string(),
                    digest: exe_digest,
                    size_bytes: exe_bytes.len() as u64,
                    is_executable: true,
                },
            ],
            ..Default::default()
        };
        assert!(
            validate_and_materialize_doctests(
                &bad_path_result,
                &bad_path_blobs,
                &staged_files,
                &bin_dir,
            )
            .is_err()
        );

        // 8. Reject oversized and corrupted manifest.
        let mut oversized_result = empty_result.clone();
        oversized_result.outputs[0].size_bytes = MAX_DOCTEST_MANIFEST_BYTES + 1;
        assert!(
            validate_and_materialize_doctests(
                &oversized_result,
                &blobs,
                &HashMap::new(),
                &bin_dir,
            )
            .is_err()
        );

        let corrupt = b"{not-json".to_vec();
        let corrupt_digest = blake3::hash(&corrupt).to_hex().to_string();
        let mut corrupt_blobs = HashMap::new();
        corrupt_blobs.insert(corrupt_digest.clone(), corrupt.clone());
        let corrupt_result = ActionResult {
            outputs: vec![OutputFile {
                rel_path: DOCTEST_MANIFEST_FILENAME.to_string(),
                digest: corrupt_digest,
                size_bytes: corrupt.len() as u64,
                is_executable: false,
            }],
            ..Default::default()
        };
        assert!(
            validate_and_materialize_doctests(
                &corrupt_result,
                &corrupt_blobs,
                &HashMap::new(),
                &bin_dir,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn execute_materialized_doctests_composes_merged_standalone_and_failure_output() {
        let dir = TempDir::new().unwrap();
        let run_cwd = dir.path().join("run_cwd");
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&run_cwd).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let merged_marker = dir.path().join("merged_checked.txt");
        let merged_script = bin_dir.join("merged_exe");
        fs::write(
            &merged_script,
            format!(
                "#!/bin/sh\nset -eu\nprintf '%s|%s|%s\\n' \"$RUSTDOC_DOCTEST_BIN_PATH\" \"$(pwd)\" \"${{SHARDC_AUTH_TOKEN:-UNSET}}\" > '{}'\n",
                merged_marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&merged_script, fs::Permissions::from_mode(0o700)).unwrap();

        let pass_script = bin_dir.join("standalone_pass");
        fs::write(&pass_script, "#!/bin/sh\necho 'standalone ok'\nexit 0\n").unwrap();
        fs::set_permissions(&pass_script, fs::Permissions::from_mode(0o700)).unwrap();

        let fail_script = bin_dir.join("standalone_fail");
        fs::write(
            &fail_script,
            "#!/bin/sh\necho 'boom stdout'\necho 'boom stderr' >&2\nexit 101\n",
        )
        .unwrap();
        fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o700)).unwrap();

        // (a) + (b) Merged + standalone pass replays worker_stdout and returns 0.
        let pass_exes = vec![
            MaterializedDoctestExe {
                rel_path: "doctests/0/rust_out".to_string(),
                local_path: merged_script.clone(),
                is_merged: true,
            },
            MaterializedDoctestExe {
                rel_path: "doctests/1/rust_out".to_string(),
                local_path: pass_script.clone(),
                is_merged: false,
            },
        ];
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_materialized_doctests_with_writers(
            &pass_exes,
            &run_cwd,
            b"worker optimistic stdout\n",
            b"worker stderr\n",
            &mut out_buf,
            &mut err_buf,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(out_buf, b"worker optimistic stdout\n");
        assert_eq!(err_buf, b"worker stderr\n");

        let marker = fs::read_to_string(&merged_marker).unwrap();
        let expected_cwd = fs::canonicalize(&run_cwd).unwrap();
        assert_eq!(
            marker.trim(),
            format!(
                "{}|{}|UNSET",
                merged_script.display(),
                expected_cwd.display()
            )
        );

        // (c) Standalone failure suppresses optimistic worker_stdout, prints failing output + FAILED.
        let fail_exes = vec![
            MaterializedDoctestExe {
                rel_path: "doctests/0/rust_out".to_string(),
                local_path: pass_script,
                is_merged: false,
            },
            MaterializedDoctestExe {
                rel_path: "doctests/1/rust_out".to_string(),
                local_path: fail_script,
                is_merged: false,
            },
        ];
        let mut fail_out = Vec::new();
        let mut fail_err = Vec::new();
        let fail_code = execute_materialized_doctests_with_writers(
            &fail_exes,
            &run_cwd,
            b"worker optimistic ok\n",
            b"worker stderr\n",
            &mut fail_out,
            &mut fail_err,
        )
        .await
        .unwrap();
        assert_eq!(fail_code, 101);
        let fail_out_s = String::from_utf8(fail_out).unwrap();
        let fail_err_s = String::from_utf8(fail_err).unwrap();
        assert!(!fail_out_s.contains("worker optimistic ok"));
        assert!(fail_out_s.contains("doctests/1/rust_out failed (exit code 101)"));
        assert!(fail_out_s.contains("boom stdout"));
        assert!(fail_out_s.contains("test result: FAILED. 1 passed; 1 failed"));
        assert!(fail_err_s.contains("worker stderr"));
        assert!(fail_err_s.contains("boom stderr"));
    }

    #[test]
    fn build_rustdoc_normalized_args_prepends_remap_args_before_user_args() {
        let base_args = vec![
            "--crate-name".to_string(),
            "demo".to_string(),
            "--remap-path-prefix".to_string(),
            "/user/custom=.".to_string(),
            "/__shardc__/src/src/lib.rs".to_string(),
        ];
        let remap_args = vec![
            "--remap-path-prefix".to_string(),
            "/__shardc__/ws=".to_string(),
            "--remap-path-prefix".to_string(),
            format!("{}/out=out", crate::proto::CANONICAL_PREFIX),
        ];
        let extra_dep_args = vec!["-L".to_string(), "dependency=/__shardc__/deps/0".to_string()];

        let out = build_rustdoc_normalized_args(
            &base_args,
            4,
            "src/lib.rs",
            Some("crates/demo"),
            &remap_args,
            &extra_dep_args,
            None,
        );
        assert_eq!(
            out,
            vec![
                "-L",
                "dependency=/__shardc__/deps/0",
                "--remap-path-prefix",
                "/__shardc__/ws=",
                "--remap-path-prefix",
                "/__shardc__/out=out",
                "--crate-name",
                "demo",
                "--remap-path-prefix",
                "/user/custom=.",
                "crates/demo/src/lib.rs",
            ]
        );
    }

    #[test]
    fn classify_and_build_rustdoc_normalized_args_normalizes_linux_split_debuginfo_to_off() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();

        for mode in ["unpacked", "packed"] {
            let args = vec![
                s("--edition"),
                s("2021"),
                s("--test"),
                s("--crate-name"),
                s("demo"),
                s("-C"),
                s("debuginfo=2"),
                s("-C"),
                format!("split-debuginfo={mode}"),
                s("--"),
                s("src/lib.rs"),
            ];
            let c = match classify_rustdoc_test_args(
                &args,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "x86_64-unknown-linux-gnu",
                "1.88.0",
                Some(GlibcVersion {
                    major: 2,
                    minor: 35,
                }),
                false,
            ) {
                RustdocClassification::Remote(c) => c,
                RustdocClassification::LocalOnly(r) => {
                    panic!("expected Remote for Linux split-debuginfo={mode}, got {r}")
                }
            };
            assert_eq!(c.remote.split_debuginfo.as_deref(), Some(mode));
            let forced = forced_remote_split_debuginfo_mode(
                c.remote.split_debuginfo.as_deref(),
                "x86_64-unknown-linux-gnu",
                false,
                false,
                c.remote.debuginfo_enabled,
                false,
            );
            assert_eq!(forced, Some("off"));
            let normalized = build_rustdoc_normalized_args(
                &c.remote.normalized_args,
                c.remote.input_rs_arg_idx,
                "src/lib.rs",
                None,
                &[],
                &[],
                forced,
            );
            assert!(
                !normalized.iter().any(|a| a.contains(mode)),
                "expected {mode} stripped from {normalized:?}"
            );
            let ddash = normalized.iter().position(|a| a == "--").unwrap();
            assert_eq!(
                &normalized[ddash - 2..ddash],
                &[s("-C"), s("split-debuginfo=off")]
            );
        }
    }

    #[test]
    fn classify_rustdoc_windows_msvc_returns_local_only_windows_rustdoc_local() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();
        let args = vec![s("--edition"), s("2024"), s("--test"), s("src/lib.rs")];
        assert!(matches!(
            classify_rustdoc_test_args(
                &args,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "x86_64-pc-windows-msvc",
                "1.99.1",
                None,
                false,
            ),
            RustdocClassification::LocalOnly("windows_rustdoc_local")
        ));

        let cross_args = vec![
            s("--edition"),
            s("2024"),
            s("--test"),
            s("--target"),
            s("x86_64-pc-windows-msvc"),
            s("src/lib.rs"),
        ];
        assert!(matches!(
            classify_rustdoc_test_args(
                &cross_args,
                mdir,
                Some(mdir),
                None,
                None,
                &[],
                "x86_64-unknown-linux-gnu",
                "1.99.1",
                linux_glibc(),
                false,
            ),
            RustdocClassification::LocalOnly("windows_rustdoc_local")
        ));
    }

    #[test]
    fn rustdoc_new_build_dir_layout_keeps_sibling_native_dir_in_target() {
        let dir = TempDir::new().unwrap();
        let mdir = dir.path();
        let profile_root = lexical_normalize(&mdir.join("target").join("shardc").join("release"));
        let dep_dir = profile_root
            .join("build")
            .join("foo")
            .join("532ce5775b25f75f")
            .join("out");
        let native_dir = profile_root
            .join("build")
            .join("sys")
            .join("01a66baf870cb78c")
            .join("out");

        let args = vec![
            s("--edition"),
            s("2024"),
            s("--crate-type"),
            s("lib"),
            s("--crate-name"),
            s("foo"),
            s("--test"),
            s("-L"),
            format!("dependency={}", dep_dir.display()),
            s("-L"),
            format!("native={}", native_dir.display()),
            s("src/lib.rs"),
        ];

        let classified = match classify_rustdoc_test_args(
            &args,
            mdir,
            Some(mdir),
            None,
            None,
            &[],
            "x86_64-unknown-linux-gnu",
            "1.99.1",
            linux_glibc(),
            false,
        ) {
            RustdocClassification::Remote(c) => c,
            RustdocClassification::LocalOnly(r) => panic!("expected Remote, got LocalOnly({r})"),
        };

        assert_eq!(classified.remote.derived_target_root, Some(profile_root));
        assert!(!classified.remote.requires_external_native_linking);
        assert!(classified.remote.external_native_search_dirs.is_empty());
        assert!(
            classified
                .remote
                .native_search_dirs
                .iter()
                .any(|d| d.path == native_dir),
            "expected sibling native dir in native_search_dirs: {:?}",
            classified.remote.native_search_dirs
        );
    }
}
